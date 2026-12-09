/*
 * vcrypto_hw.c - virtio-crypto device protocol (virtio spec 1.2, section 5.9)
 *
 * Requests are built in a physically contiguous bounce buffer and handed to
 * the device as descriptor chains. Completion is signalled by the device's
 * INTx interrupt, which a dedicated thread receives with
 * InterruptAttachEvent()/InterruptWait() (no code runs in kernel ISR context).
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include <errno.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/neutrino.h>
#include <sys/procmgr.h>
#include "vcrypto_hw.h"
#include "log.h"

/* 5.9.7 opcodes: VIRTIO_CRYPTO_OPCODE(service, op) = (service << 8) | op */
#define VIRTIO_CRYPTO_SERVICE_CIPHER        0
#define VIRTIO_CRYPTO_CIPHER_CREATE_SESSION 0x02
#define VIRTIO_CRYPTO_CIPHER_DESTROY_SESSION 0x03
#define VIRTIO_CRYPTO_CIPHER_ENCRYPT        0x00
#define VIRTIO_CRYPTO_CIPHER_DECRYPT        0x01
#define VIRTIO_CRYPTO_SYM_OP_CIPHER         1
#define VIRTIO_CRYPTO_OP_ENCRYPT            1
#define VIRTIO_CRYPTO_OP_DECRYPT            2
#define VIRTIO_CRYPTO_OK                    0
#define VIRTIO_CRYPTO_S_HW_READY            1

/* control request: header (16) + 56-byte union = 72 bytes */
struct ctrl_header {
    uint32_t opcode, algo, flag, queue_id;
};
struct cipher_session_para {
    uint32_t algo, keylen, op, padding;
};
struct ctrl_req {
    struct ctrl_header hdr;
    union {
        struct {
            struct cipher_session_para para;
            uint8_t  padding[32];
            uint32_t op_type;
            uint32_t padding2;
        } sym_create;
        struct {
            uint64_t session_id;
        } destroy;
        uint8_t raw[56];
    } u;
};
struct session_input {
    uint64_t session_id;
    uint32_t status;
    uint32_t padding;
};

/* data request: header (24) + 48-byte union = 72 bytes */
struct op_header {
    uint32_t opcode, algo;
    uint64_t session_id;
    uint32_t flag, padding;
};
struct data_req {
    struct op_header hdr;
    union {
        struct {
            struct {
                uint32_t iv_len, src_data_len, dst_data_len, padding;
            } para;
            uint8_t  padding[24];
            uint32_t op_type;
            uint32_t padding2;
        } sym_cipher;
        uint8_t raw[48];
    } u;
};

_Static_assert(sizeof(struct ctrl_req) == 72, "ctrl_req layout");
_Static_assert(sizeof(struct data_req) == 72, "data_req layout");
_Static_assert(sizeof(struct session_input) == 16, "session_input layout");

/* Bounce-buffer layout (offsets into dev->dma) */
#define OFF_REQ     0x0000u      /* request header             */
#define OFF_STATUS  0x0100u      /* device-written status      */
#define OFF_KEY     0x0200u      /* key or IV                  */
#define OFF_SRC     0x1000u
#define OFF_DST     (OFF_SRC + VCRYPTO_MAX_DATA)
#define DMA_SIZE    (OFF_DST + VCRYPTO_MAX_DATA)

/* ---- interrupt thread -------------------------------------------------- */

static void *irq_thread(void *arg)
{
    vcrypto_dev_t *dev = arg;
    struct sigevent ev;
    SIGEV_INTR_INIT(&ev);
    dev->irq_id = InterruptAttachEvent(dev->vp.irq, &ev, _NTO_INTR_FLAGS_TRK_MSK);
    if (dev->irq_id == -1) {
        log_err("InterruptAttachEvent(irq %d) failed: %s - falling back to polling",
                dev->vp.irq, strerror(errno));
        return NULL;
    }
    log_info("attached to IRQ %d", dev->vp.irq);
    for (;;) {
        if (InterruptWait(0, NULL) == -1) {
            continue;
        }
        /* Reading the ISR status register acknowledges the (possibly shared) INTx */
        uint8_t isr = *dev->vp.isr;
        InterruptUnmask(dev->vp.irq, dev->irq_id);
        if (isr & 1u) {
            pthread_mutex_lock(&dev->lock);
            dev->irq_count++;
            pthread_cond_broadcast(&dev->cond);
            pthread_mutex_unlock(&dev->lock);
        }
    }
    return NULL;
}

/* Kick the queue and wait (lock held) until the device returns the chain. */
static int submit_and_wait(vcrypto_dev_t *dev, virtqueue_t *vq, const vq_seg_t *segs, unsigned n)
{
    int rc = vq_submit(vq, segs, n);
    if (rc != EOK) return rc;
    vq_kick(vq);

    /* Hybrid completion: most requests finish within microseconds of the
       kick, so spin briefly before paying for a sleep/wakeup round trip.
       Longer requests fall through to the interrupt (or 1 ms poll) path. */
    for (unsigned spin = 0; spin < 20000; spin++) {
        if (vq_poll_used(vq, NULL, NULL)) {
            dev->polled++;
            return EOK;
        }
        __builtin_ia32_pause();
    }

    struct timespec deadline;
    clock_gettime(CLOCK_MONOTONIC, &deadline);
    deadline.tv_sec += 5;
    for (;;) {
        if (vq_poll_used(vq, NULL, NULL)) {
            dev->waited++;
            return EOK;
        }
        /* Wait for the interrupt thread; short timeout doubles as a polling fallback */
        struct timespec ts;
        clock_gettime(CLOCK_MONOTONIC, &ts);
        if (ts.tv_sec > deadline.tv_sec ||
            (ts.tv_sec == deadline.tv_sec && ts.tv_nsec >= deadline.tv_nsec)) {
            log_err("device timeout on queue %u", vq->index);
            return ETIMEDOUT;
        }
        ts.tv_nsec += 1000 * 1000;
        if (ts.tv_nsec >= 1000000000L) { ts.tv_sec++; ts.tv_nsec -= 1000000000L; }
        pthread_cond_timedwait(&dev->cond, &dev->lock, &ts);
    }
}

/* ---- open / close ------------------------------------------------------ */

int vcrypto_hw_open(vcrypto_dev_t *dev, unsigned pci_index)
{
    memset(dev, 0, sizeof(*dev));
    pthread_condattr_t ca;
    pthread_condattr_init(&ca);
    pthread_condattr_setclock(&ca, CLOCK_MONOTONIC);
    pthread_cond_init(&dev->cond, &ca);
    pthread_mutex_init(&dev->lock, NULL);

    int rc = virtio_pci_find(&dev->vp, VIRTIO_ID_CRYPTO_MODERN, pci_index);
    if (rc != EOK) return rc;
    log_info("virtio-crypto at B%u:D%u:F%u", PCI_BUS(dev->vp.bdf), PCI_DEV(dev->vp.bdf), PCI_FUNC(dev->vp.bdf));

    rc = virtio_pci_init(&dev->vp, 0, NULL);
    if (rc != EOK) return rc;

    /* device config: read it field by field from the device-specific BAR window */
    volatile uint32_t *c32 = (volatile uint32_t *)dev->vp.devcfg;
    uint32_t *dst = (uint32_t *)&dev->cfg;
    for (unsigned i = 0; i < 12; i++) dst[i] = c32[i];
    dev->cfg.max_size = (uint64_t)c32[12] | ((uint64_t)c32[13] << 32);
    log_info("status=%u dataqueues=%u services=0x%x cipher_algos=0x%x:%x maxkey=%u",
             dev->cfg.status, dev->cfg.max_dataqueues, dev->cfg.crypto_services,
             dev->cfg.cipher_algo_h, dev->cfg.cipher_algo_l, dev->cfg.max_cipher_key_len);
    if (dev->cfg.max_dataqueues == 0) {
        log_err("device reports no data queues");
        return ENODEV;
    }

    rc = virtio_pci_setup_queue(&dev->vp, 0, &dev->dataq, 64);
    if (rc == EOK) rc = virtio_pci_setup_queue(&dev->vp, (uint16_t)dev->cfg.max_dataqueues, &dev->ctrlq, 64);
    if (rc != EOK) {
        log_err("virtqueue setup failed: %s", strerror(rc));
        return rc;
    }
    rc = dma_alloc(&dev->dma, DMA_SIZE);
    if (rc != EOK) {
        log_err("DMA buffer allocation failed: %s", strerror(rc));
        return rc;
    }
    virtio_pci_driver_ok(&dev->vp);

    if (!(dev->cfg.status & VIRTIO_CRYPTO_S_HW_READY)) {
        log_err("device not ready (status %u)", dev->cfg.status);
        return EAGAIN;
    }
    if (dev->vp.irq >= 0) {
        pthread_attr_t a;
        pthread_attr_init(&a);
        pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
        pthread_create(&dev->irq_tid, &a, irq_thread, dev);
        pthread_setname_np(dev->irq_tid, "vcrypto-irq");
    }
    return EOK;
}

void vcrypto_hw_close(vcrypto_dev_t *dev)
{
    virtio_pci_release(&dev->vp);
    dma_free(&dev->dma);
}

/* ---- sessions ---------------------------------------------------------- */

int vcrypto_hw_create_session(vcrypto_dev_t *dev, uint32_t algo, uint32_t op,
                              const uint8_t *key, uint32_t keylen, uint64_t *sid)
{
    if (keylen == 0 || keylen > VCRYPTO_MAX_KEY || keylen > dev->cfg.max_cipher_key_len) return EINVAL;
    if (op != VCRYPTO_OP_ENCRYPT && op != VCRYPTO_OP_DECRYPT) return EINVAL;
    if (algo >= 32 || !(dev->cfg.cipher_algo_l & (1u << algo))) return ENOTSUP;

    pthread_mutex_lock(&dev->lock);
    uint8_t *b = dev->dma.va;
    struct ctrl_req *req = (struct ctrl_req *)(b + OFF_REQ);
    struct session_input *in = (struct session_input *)(b + OFF_STATUS);
    memset(req, 0, sizeof(*req));
    req->hdr.opcode = (VIRTIO_CRYPTO_SERVICE_CIPHER << 8) | VIRTIO_CRYPTO_CIPHER_CREATE_SESSION;
    req->hdr.algo = algo;
    req->u.sym_create.para.algo = algo;
    req->u.sym_create.para.keylen = keylen;
    req->u.sym_create.para.op = (op == VCRYPTO_OP_ENCRYPT) ? VIRTIO_CRYPTO_OP_ENCRYPT : VIRTIO_CRYPTO_OP_DECRYPT;
    req->u.sym_create.op_type = VIRTIO_CRYPTO_SYM_OP_CIPHER;
    memcpy(b + OFF_KEY, key, keylen);
    memset(in, 0, sizeof(*in));
    in->status = 0xffffffffu;

    vq_seg_t segs[3] = {
        { dev->dma.pa + OFF_REQ,    sizeof(*req), 0 },
        { dev->dma.pa + OFF_KEY,    keylen,       0 },
        { dev->dma.pa + OFF_STATUS, sizeof(*in),  1 },
    };
    int rc = submit_and_wait(dev, &dev->ctrlq, segs, 3);
    memset(b + OFF_KEY, 0, keylen);     /* don't leave key material in the bounce buffer */
    if (rc == EOK) {
        if (in->status == VIRTIO_CRYPTO_OK) {
            *sid = in->session_id;
            dev->sessions_open++;
        } else {
            log_err("create session failed: virtio status %u", in->status);
            dev->errors++;
            rc = (in->status == 3) ? ENOTSUP : EIO;
        }
    }
    pthread_mutex_unlock(&dev->lock);
    return rc;
}

int vcrypto_hw_destroy_session(vcrypto_dev_t *dev, uint64_t sid)
{
    pthread_mutex_lock(&dev->lock);
    uint8_t *b = dev->dma.va;
    struct ctrl_req *req = (struct ctrl_req *)(b + OFF_REQ);
    volatile uint8_t *st = b + OFF_STATUS;
    memset(req, 0, sizeof(*req));
    req->hdr.opcode = (VIRTIO_CRYPTO_SERVICE_CIPHER << 8) | VIRTIO_CRYPTO_CIPHER_DESTROY_SESSION;
    req->u.destroy.session_id = sid;
    *st = 0xff;
    vq_seg_t segs[2] = {
        { dev->dma.pa + OFF_REQ,    sizeof(*req), 0 },
        { dev->dma.pa + OFF_STATUS, 1,            1 },
    };
    int rc = submit_and_wait(dev, &dev->ctrlq, segs, 2);
    if (rc == EOK) {
        if (*st == VIRTIO_CRYPTO_OK) {
            if (dev->sessions_open) dev->sessions_open--;
        } else {
            rc = EIO;
            dev->errors++;
        }
    }
    pthread_mutex_unlock(&dev->lock);
    return rc;
}

/* ---- data path --------------------------------------------------------- */

int vcrypto_hw_cipher(vcrypto_dev_t *dev, uint64_t sid, uint32_t op, uint32_t algo,
                      const uint8_t *iv, uint32_t ivlen, const uint8_t *src, uint8_t *dst,
                      uint32_t len, int *vstatus)
{
    if (len == 0 || len > VCRYPTO_MAX_DATA || ivlen > VCRYPTO_MAX_IV) return EINVAL;
    if (dev->cfg.max_size && len > dev->cfg.max_size) return EMSGSIZE;

    pthread_mutex_lock(&dev->lock);
    uint8_t *b = dev->dma.va;
    struct data_req *req = (struct data_req *)(b + OFF_REQ);
    volatile uint8_t *st = b + OFF_STATUS;
    memset(req, 0, sizeof(*req));
    req->hdr.opcode = (VIRTIO_CRYPTO_SERVICE_CIPHER << 8) |
                      (op == VCRYPTO_OP_ENCRYPT ? VIRTIO_CRYPTO_CIPHER_ENCRYPT : VIRTIO_CRYPTO_CIPHER_DECRYPT);
    req->hdr.algo = algo;
    req->hdr.session_id = sid;
    req->u.sym_cipher.para.iv_len = ivlen;
    req->u.sym_cipher.para.src_data_len = len;
    req->u.sym_cipher.para.dst_data_len = len;
    req->u.sym_cipher.op_type = VIRTIO_CRYPTO_SYM_OP_CIPHER;
    if (ivlen) memcpy(b + OFF_KEY, iv, ivlen);
    memcpy(b + OFF_SRC, src, len);
    *st = 0xff;

    vq_seg_t segs[5];
    unsigned n = 0;
    segs[n++] = (vq_seg_t){ dev->dma.pa + OFF_REQ, sizeof(*req), 0 };
    if (ivlen) segs[n++] = (vq_seg_t){ dev->dma.pa + OFF_KEY, ivlen, 0 };
    segs[n++] = (vq_seg_t){ dev->dma.pa + OFF_SRC,    len, 0 };
    segs[n++] = (vq_seg_t){ dev->dma.pa + OFF_DST,    len, 1 };
    segs[n++] = (vq_seg_t){ dev->dma.pa + OFF_STATUS, 1,   1 };

    int rc = submit_and_wait(dev, &dev->dataq, segs, n);
    if (rc == EOK) {
        *vstatus = *st;
        if (*st == VIRTIO_CRYPTO_OK) {
            memcpy(dst, b + OFF_DST, len);
            dev->requests++;
            dev->bytes += len;
        } else {
            dev->errors++;
        }
    } else {
        dev->errors++;
    }
    memset(b + OFF_SRC, 0, len);
    memset(b + OFF_DST, 0, len);
    pthread_mutex_unlock(&dev->lock);
    return rc;
}
