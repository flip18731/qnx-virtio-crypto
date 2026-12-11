/*
 * vcrypto_hw.c - virtio-crypto device protocol (virtio spec 1.2, section 5.9)
 *
 * Requests are built in a physically contiguous bounce buffer and handed to
 * the device as descriptor chains. Completion is signalled by the device's
 * INTx interrupt, which a dedicated interrupt service thread receives with
 * InterruptAttachThread()/InterruptWait() (no code runs in kernel ISR context).
 * If the kernel refuses that, the thread falls back to InterruptAttachEvent().
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include <errno.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/mman.h>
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

#define WATCHDOG_MS 100     /* re-check for a lost interrupt (never fires when interrupts work) */
#define POLL_MS     1       /* polling interval when no interrupt thread is attached */

static void *irq_thread(void *arg)
{
    vcrypto_dev_t *dev = arg;
#if defined(__x86_64__)
    /* inherited from main() for libpci; waiting for and unmasking an interrupt
       needs only the interrupt ability, not port I/O */
    (void)ThreadCtl(_NTO_TCTL_IO_LEVEL, (void *)(uintptr_t)_NTO_IO_LEVEL_NONE);
#endif
    /* An interrupt service thread (IST) is the method the QNX 8.0 programmer's
       guide prefers: the kernel masks the interrupt and makes this thread ready,
       with no event to deliver. The attach must come from this thread, which then
       may block only in InterruptWait(). The first attach unmasks the interrupt. */
    const char *how = "interrupt service thread";
    int id = InterruptAttachThread(dev->vp.irq, 0);
    if (id == -1) {
        log_err("InterruptAttachThread(irq %d) failed: %s - trying InterruptAttachEvent",
                dev->vp.irq, strerror(errno));
        struct sigevent ev;
        SIGEV_INTR_INIT(&ev);
        id = InterruptAttachEvent(dev->vp.irq, &ev, _NTO_INTR_FLAGS_TRK_MSK);
        how = "interrupt event";
    }
    pthread_mutex_lock(&dev->lock);
    dev->irq_id = id;
    dev->irq_state = (id == -1) ? -1 : 1;
    dev->irq_how = (id == -1) ? "polled" : how;
    pthread_cond_broadcast(&dev->cond);
    pthread_mutex_unlock(&dev->lock);
    if (id == -1) {
        log_err("InterruptAttachEvent(irq %d) failed: %s - falling back to polling",
                dev->vp.irq, strerror(errno));
        return NULL;
    }
    log_info("attached to IRQ %d (%s)", dev->vp.irq, how);
    for (;;) {
        if (InterruptWait(0, NULL) == -1) {
            if (errno == EINTR) continue;
            if (dev->closing) return NULL;  /* InterruptDetach() at shutdown */
            /* never spin on a persistent error at FIFO priority: the thread
               stops and requesters switch to polling every POLL_MS */
            log_err("InterruptWait failed: %s - interrupt thread stops, completions are polled", strerror(errno));
            pthread_mutex_lock(&dev->lock);
            dev->irq_state = -1;
            pthread_mutex_unlock(&dev->lock);
            return NULL;
        }
        pthread_mutex_lock(&dev->lock);
        if (dev->closing) {                 /* registers are about to be unmapped */
            pthread_mutex_unlock(&dev->lock);
            return NULL;
        }
        /* Reading (PCI) or acking (mmio) the ISR status clears the interrupt line.
           A completion that lands between that read and the unmask raises the line
           while it is masked; if the controller treats the line as edge-triggered,
           that edge is lost and the line stays high, so no further interrupt would
           ever arrive. Reading the ISR status once more after the unmask lowers the
           line again. (Found by guard.sh data: after one lost edge every completion
           went to the watchdog.) */
        uint32_t isr = virtio_isr_ack(&dev->vp);
        InterruptUnmask(dev->vp.irq, dev->irq_id);
        isr |= virtio_isr_ack(&dev->vp);
        if (isr & 1u) {
            dev->irq_count++;
            pthread_cond_broadcast(&dev->cond);
        }
        pthread_mutex_unlock(&dev->lock);
    }
    return NULL;
}

/* The device is not trusted either: it must return the chain we submitted
   (head descriptor 0, one request in flight) and may not claim to have
   written more bytes than the chain's device-writable buffers hold. Anything
   else is a device fault: stop using it, like a timeout. */
static int used_ok(vcrypto_dev_t *dev, const virtqueue_t *vq, uint32_t id, uint32_t len,
                   const vq_seg_t *segs, unsigned n)
{
    uint64_t writable = 0;
    for (unsigned i = 0; i < n; i++) {
        if (segs[i].device_writes) writable += segs[i].len;
    }
    if (id == 0 && len <= writable) return 1;
    log_err("device returned descriptor %u with %u bytes on queue %u (expected 0, at most %llu)"
            " - device marked broken", id, len, vq->index, (unsigned long long)writable);
    dev->broken = 1;
    dev->errors++;
    return 0;
}

/* Kick the queue and wait (lock held) until the device returns the chain. */
static int submit_and_wait(vcrypto_dev_t *dev, virtqueue_t *vq, const vq_seg_t *segs, unsigned n)
{
    if (dev->broken || dev->closing) return EIO;
    int rc = vq_submit(vq, segs, n);
    if (rc != EOK) return rc;
    vq_kick(vq);

    /* Hybrid completion: most requests finish within microseconds of the
       kick, so spin briefly before paying for a sleep/wakeup round trip.
       Longer requests fall through to the interrupt path.
       The spin budget is a command-line option (-s, default 0 = interrupt only). */
    uint32_t uid = 0, ulen = 0;
    for (unsigned spin = 0; spin < dev->spin; spin++) {
        if (vq_poll_used(vq, &uid, &ulen)) {
            dev->polled++;
            return used_ok(dev, vq, uid, ulen, segs, n) ? EOK : EIO;
        }
        cpu_relax();
    }

    struct timespec deadline;
    clock_gettime(CLOCK_MONOTONIC, &deadline);
    deadline.tv_sec += dev->timeout_ms / 1000;
    deadline.tv_nsec += (long)(dev->timeout_ms % 1000) * 1000000L;
    if (deadline.tv_nsec >= 1000000000L) { deadline.tv_sec++; deadline.tv_nsec -= 1000000000L; }
    dev->inflight = 1;      /* the lock is dropped while we sleep: keep close() out */
    int slept = 0, timed_out = 0;
    for (;;) {
        if (vq_poll_used(vq, &uid, &ulen)) {
            if (!slept) dev->at_once++;
            else if (timed_out) dev->by_watchdog++;
            else dev->by_irq++;
            dev->inflight = 0;
            pthread_cond_broadcast(&dev->cond);
            return used_ok(dev, vq, uid, ulen, segs, n) ? EOK : EIO;
        }
        /* Sleep until the interrupt thread signals. The timeout is only a watchdog
           against a lost interrupt (WATCHDOG_MS, counted on the status page); without
           an interrupt thread the driver polls every POLL_MS instead. */
        struct timespec ts;
        clock_gettime(CLOCK_MONOTONIC, &ts);
        if (ts.tv_sec > deadline.tv_sec ||
            (ts.tv_sec == deadline.tv_sec && ts.tv_nsec >= deadline.tv_nsec)) {
            /* The device still owns the descriptor chain and may complete it
               (and DMA into the bounce buffer) at any later time; that late
               completion would be mistaken for the next request's. Stop using
               the device: main() exits, the supervisor starts a fresh driver
               that resets the device, and clients reconnect. */
            log_err("device timeout on queue %u - device marked broken", vq->index);
            dev->broken = 1;
            dev->inflight = 0;
            pthread_cond_broadcast(&dev->cond);
            return ETIMEDOUT;
        }
        ts.tv_nsec += (dev->irq_state == 1 ? WATCHDOG_MS : POLL_MS) * 1000000L;
        while (ts.tv_nsec >= 1000000000L) { ts.tv_sec++; ts.tv_nsec -= 1000000000L; }
        if (ts.tv_sec > deadline.tv_sec || (ts.tv_sec == deadline.tv_sec && ts.tv_nsec > deadline.tv_nsec))
            ts = deadline;
        slept = 1;
        timed_out = pthread_cond_timedwait(&dev->cond, &dev->lock, &ts) == ETIMEDOUT;
        /* The watchdog fired although interrupts are attached: clear the ISR status
           so that a line stuck high cannot block every later interrupt. */
        if (timed_out && dev->irq_state == 1 && !dev->closing) (void)virtio_isr_ack(&dev->vp);
    }
}

/* Requests are refused once the device is broken or vcrypto_hw_close() has
   started: a dispatch thread can reach here after the signal thread closed
   the device (and freed the bounce buffer) but before it calls _exit(). */
static int usable(const vcrypto_dev_t *dev)
{
    return !dev->broken && !dev->closing && dev->dma.va != NULL;
}

/* virtio-crypto status (5.9.7.1) -> errno */
static int vstatus_errno(unsigned st)
{
    switch (st) {
    case 0:  return EOK;
    case 2:  return EBADMSG;    /* VIRTIO_CRYPTO_BADMSG */
    case 3:  return ENOTSUP;    /* VIRTIO_CRYPTO_NOTSUPP */
    case 4:  return ENOENT;     /* VIRTIO_CRYPTO_INVSESS */
    case 5:  return ENOSPC;     /* VIRTIO_CRYPTO_NOSPC */
    case 6:  return EINVAL;     /* VIRTIO_CRYPTO_KEY_REJECTED */
    default: return EIO;        /* VIRTIO_CRYPTO_ERR */
    }
}

/* ---- open / close ------------------------------------------------------ */

/* 4.1.3.1: re-read device config until config_generation is stable */
static void read_config(vcrypto_dev_t *dev)
{
    volatile uint32_t *c32 = (volatile uint32_t *)virtio_devcfg(&dev->vp);
    uint32_t *dst = (uint32_t *)&dev->cfg;
    uint32_t gen;
    do {
        gen = virtio_config_generation(&dev->vp);
        for (unsigned i = 0; i < 12; i++) dst[i] = c32[i];
        dev->cfg.max_size = (uint64_t)c32[12] | ((uint64_t)c32[13] << 32);
    } while (gen != virtio_config_generation(&dev->vp));
}

int vcrypto_hw_open(vcrypto_dev_t *dev, unsigned pci_index)
{
    unsigned spin = dev->spin, timeout_ms = dev->timeout_ms;
    int irq_prio = dev->irq_prio, use_mmio = dev->use_mmio;
    virtio_mmio_window_t mmio = dev->mmio;
    memset(dev, 0, sizeof(*dev));
    dev->use_mmio = use_mmio;
    dev->mmio = mmio;
    dev->spin = spin;
    dev->timeout_ms = timeout_ms ? timeout_ms : 5000;
    dev->irq_prio = irq_prio ? irq_prio : VCRYPTO_IRQ_PRIO;
    dev->irq_id = -1;
    pthread_condattr_t ca;
    pthread_condattr_init(&ca);
    pthread_condattr_setclock(&ca, CLOCK_MONOTONIC);
    pthread_cond_init(&dev->cond, &ca);
    pthread_condattr_destroy(&ca);
    pthread_mutex_init(&dev->lock, NULL);

    int rc;
    if (dev->use_mmio) {
        rc = virtio_mmio_find(&dev->vp, VIRTIO_ID_CRYPTO_MODERN, pci_index, &dev->mmio);
        if (rc != EOK) return rc;
    } else {
        rc = virtio_pci_find(&dev->vp, VIRTIO_ID_CRYPTO_MODERN, pci_index);
        if (rc != EOK) return rc;
        log_info("virtio-crypto at B%u:D%u:F%u", PCI_BUS(dev->vp.bdf), PCI_DEV(dev->vp.bdf), PCI_FUNC(dev->vp.bdf));
    }

    rc = virtio_pci_init(&dev->vp, 0, NULL);
    if (rc != EOK) return rc;

    read_config(dev);
    log_info("status=%u dataqueues=%u services=0x%x cipher_algos=0x%x:%x maxkey=%u",
             dev->cfg.status, dev->cfg.max_dataqueues, dev->cfg.crypto_services,
             dev->cfg.cipher_algo_h, dev->cfg.cipher_algo_l, dev->cfg.max_cipher_key_len);
    if (dev->cfg.max_dataqueues == 0) {
        log_err("device reports no data queues");
        virtio_set_failed(&dev->vp);
        return ENODEV;
    }
    if (!(dev->cfg.status & VIRTIO_CRYPTO_S_HW_READY)) {
        log_err("device not ready (status %u)", dev->cfg.status);
        virtio_set_failed(&dev->vp);
        return EAGAIN;
    }

    rc = virtio_pci_setup_queue(&dev->vp, 0, &dev->dataq, 64);
    if (rc == EOK) rc = virtio_pci_setup_queue(&dev->vp, (uint16_t)dev->cfg.max_dataqueues, &dev->ctrlq, 64);
    if (rc != EOK) {
        log_err("virtqueue setup failed: %s", strerror(rc));
        virtio_set_failed(&dev->vp);
        return rc;
    }
    rc = dma_alloc(&dev->dma, DMA_SIZE);
    if (rc != EOK) {
        log_err("DMA buffer allocation failed: %s", strerror(rc));
        virtio_set_failed(&dev->vp);
        return rc;
    }
    virtio_pci_driver_ok(&dev->vp);

    if (dev->vp.irq >= 0) {
        /* The interrupt thread runs at the top of the unprivileged priority range
           (63), so no application thread can delay the wake-up of a completed
           request, whatever priority the client runs at. It does very little:
           read the ISR status, unmask, wake the requester. */
        pthread_attr_t a;
        struct sched_param sp = { .sched_priority = dev->irq_prio };
        pthread_attr_init(&a);
        pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
        pthread_attr_setinheritsched(&a, PTHREAD_EXPLICIT_SCHED);
        pthread_attr_setschedpolicy(&a, SCHED_FIFO);
        pthread_attr_setschedparam(&a, &sp);
        int e = pthread_create(&dev->irq_tid, &a, irq_thread, dev);
        pthread_attr_destroy(&a);
        if (e == EOK) {
            pthread_setname_np(dev->irq_tid, "vcrypto-irq");
            /* wait until the interrupt is attached: the caller may drop
               PROCMGR_AID_INTERRUPT right after we return */
            pthread_mutex_lock(&dev->lock);
            while (dev->irq_state == 0) pthread_cond_wait(&dev->cond, &dev->lock);
            pthread_mutex_unlock(&dev->lock);
        } else {
            log_err("cannot start interrupt thread: %s - completions are polled", strerror(e));
        }
    }
    return EOK;
}

static int destroy_session_locked(vcrypto_dev_t *dev, uint64_t sid);

/*
 * A virtio reset does not make every backend drop its sessions (QEMU's
 * builtin backend keeps them), so sessions of a previous driver instance
 * that crashed or was killed would leak until the table is full. We own the
 * device exclusively, so any session we did not create is stale: destroy
 * the small ids such backends hand out. Unknown ids just fail with INVSESS.
 */
unsigned vcrypto_hw_reclaim(vcrypto_dev_t *dev, unsigned max_id)
{
    unsigned n = 0;
    pthread_mutex_lock(&dev->lock);
    for (unsigned id = 0; id < max_id && !dev->broken; id++) {
        if (destroy_session_locked(dev, id) == EOK) n++;
    }
    dev->errors = 0;                    /* INVSESS replies above are expected */
    pthread_mutex_unlock(&dev->lock);
    return n;
}

void vcrypto_hw_close(vcrypto_dev_t *dev)
{
    pthread_mutex_lock(&dev->lock);
    while (dev->inflight) pthread_cond_wait(&dev->cond, &dev->lock);
    unsigned n = 0;
    if (!dev->broken && dev->dma.va) {
        while (dev->sessions_open) {
            uint64_t sid = dev->sids[dev->sessions_open - 1];
            if (destroy_session_locked(dev, sid) != EOK) break;
            n++;
        }
    }
    dev->closing = 1;
    if (dev->irq_id != -1) {
        InterruptDetach(dev->irq_id);
        dev->irq_id = -1;
    }
    virtio_pci_release(&dev->vp);       /* reset, bus mastering off, unmap */
    dma_free(&dev->dma);
    /* the device has stopped DMA (reset above): the rings can go too */
    if (dev->dataq.mem) munmap(dev->dataq.mem, dev->dataq.memsize);
    if (dev->ctrlq.mem) munmap(dev->ctrlq.mem, dev->ctrlq.memsize);
    memset(&dev->dataq, 0, sizeof(dev->dataq));
    memset(&dev->ctrlq, 0, sizeof(dev->ctrlq));
    pthread_mutex_unlock(&dev->lock);
    if (n) log_info("shutdown: destroyed %u device session(s)", n);
}

/* ---- sessions ---------------------------------------------------------- */

int vcrypto_hw_create_session(vcrypto_dev_t *dev, uint32_t algo, uint32_t op,
                              const uint8_t *key, uint32_t keylen, uint64_t *sid)
{
    if (keylen == 0 || keylen > VCRYPTO_MAX_KEY || keylen > dev->cfg.max_cipher_key_len) return EINVAL;
    if (op != VCRYPTO_OP_ENCRYPT && op != VCRYPTO_OP_DECRYPT) return EINVAL;
    if (algo >= 32 || !(dev->cfg.cipher_algo_l & (1u << algo))) return ENOTSUP;

    pthread_mutex_lock(&dev->lock);
    if (!usable(dev)) {
        pthread_mutex_unlock(&dev->lock);
        return EIO;
    }
    if (dev->sessions_open >= VCRYPTO_MAX_SESSIONS) {
        pthread_mutex_unlock(&dev->lock);
        return EAGAIN;
    }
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
            dev->sids[dev->sessions_open++] = in->session_id;
        } else {
            log_err("create session failed: virtio status %u", in->status);
            dev->errors++;
            rc = vstatus_errno(in->status);
            if (rc == EOK || rc == ENOENT) rc = EIO;
        }
    }
    pthread_mutex_unlock(&dev->lock);
    return rc;
}

static int destroy_session_locked(vcrypto_dev_t *dev, uint64_t sid)
{
    if (!usable(dev)) return EIO;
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
    if (rc == EOK && *st != VIRTIO_CRYPTO_OK) {
        dev->errors++;
        rc = vstatus_errno(*st);
    }
    /* forget the session unless the request itself failed (it then still exists) */
    if (rc == EOK || rc == ENOENT) {
        for (unsigned i = 0; i < dev->sessions_open; i++) {
            if (dev->sids[i] == sid) {
                dev->sids[i] = dev->sids[--dev->sessions_open];
                break;
            }
        }
    }
    return rc;
}

int vcrypto_hw_destroy_session(vcrypto_dev_t *dev, uint64_t sid)
{
    pthread_mutex_lock(&dev->lock);
    int rc = destroy_session_locked(dev, sid);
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
    if (!usable(dev)) {
        pthread_mutex_unlock(&dev->lock);
        return EIO;
    }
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
