/*
 * vcrypto_hw.c - virtio-crypto device protocol (virtio spec 1.2, section 5.9)
 *
 * Requests are built in a physically contiguous bounce buffer and handed to
 * the device as descriptor chains. Completion is signalled by an interrupt:
 * on PCI an MSI-X vector that only the virtqueues use (configuration changes
 * get a second vector and a thread of their own), or the legacy INTx line if
 * MSI-X cannot be set up; on virtio-mmio the transport's interrupt. A dedicated
 * interrupt service thread receives it with InterruptAttachThread()/
 * InterruptWait() (no code runs in kernel ISR context). If the kernel refuses
 * that, the thread falls back to InterruptAttachEvent().
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include <errno.h>
#include <stdio.h>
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

#define WATCHDOG_MS VCRYPTO_WATCHDOG_MS     /* re-check for a lost interrupt (never fires when interrupts work) */
#define POLL_MS     1       /* polling interval when no interrupt thread is attached */

static uint64_t mono_ns(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000000000ull + (uint64_t)t.tv_nsec;
}

/* Asynchronous data path (lock held): the device returned something while data
   requests are in flight. Wake the dispatch thread with a pulse at the priority
   of the most urgent client that waits, so that a completion for a priority-50
   client is handled at 50 and one for a priority-10 client does not run above
   what that client could. One pulse at a time; the reap collects everything. */
static void pulse_completion(vcrypto_dev_t *dev)
{
    if (dev->busy_now == 0 || dev->pulse_pending || dev->pulse_coid == -1) return;
    int prio = 1;
    for (unsigned i = 0; i < dev->depth; i++) {
        if (dev->slot[i].busy && dev->slot[i].prio > prio) prio = dev->slot[i].prio;
    }
    if (MsgSendPulse(dev->pulse_coid, prio, dev->pulse_code, 0) != -1 ||
        MsgSendPulse(dev->pulse_coid, -1, dev->pulse_code, 0) != -1) dev->pulse_pending = 1;
}

/* The device announced a configuration change (lock held). For virtio-crypto the
   only field that changes is the status, i.e. whether the backend is ready
   (5.9.4, VIRTIO_CRYPTO_S_HW_READY). The status page and DCMD_VCRYPTO_INFO show
   the value read here. Read as 4.1.3.1 asks: until config_generation is stable. */
static void config_changed(vcrypto_dev_t *dev)
{
    volatile uint32_t *c32 = (volatile uint32_t *)virtio_devcfg(&dev->vp);
    uint32_t gen, st;
    do {
        gen = virtio_config_generation(&dev->vp);
        st = c32[0];
    } while (gen != virtio_config_generation(&dev->vp));
    dev->cfg_changes++;
    if (st != dev->status_now) {
        log_info("device configuration changed: status %u -> %u (%s)", (unsigned)dev->status_now, (unsigned)st,
                 (st & VIRTIO_CRYPTO_S_HW_READY) ? "ready" : "NOT READY");
        dev->status_now = st;
    }
}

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
    if (dev->vp.nvec) {
        snprintf(dev->irq_desc, sizeof(dev->irq_desc), "MSI-X, %u vector%s, %s",
                 dev->vp.nvec, dev->vp.nvec > 1 ? "s" : "", how);
        how = dev->irq_desc;
    }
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
        uint32_t isr;
        if (dev->vp.nvec) {
            /* MSI-X: a message on the virtqueues' own vector. No line to lower
               and no status to read; the requester looks at the used ring. */
            InterruptUnmask(dev->vp.irq, dev->irq_id);
            isr = 1u;
        } else {
            isr = virtio_isr_ack(&dev->vp);
            InterruptUnmask(dev->vp.irq, dev->irq_id);
            isr |= virtio_isr_ack(&dev->vp);
            if (isr & 2u) config_changed(dev);  /* bit 1: configuration change (4.1.4.5) */
        }
        if (isr & 1u) {
            dev->irq_count++;
            pthread_cond_broadcast(&dev->cond);
            pulse_completion(dev);
        }
        pthread_mutex_unlock(&dev->lock);
    }
    return NULL;
}

/* The device is not trusted either: it must return the chain we submitted
   (head descriptor 0: this path has one request in flight) and may not claim to have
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
    /* the synchronous path owns descriptor 0 of the data queue: never while slots are busy */
    if (vq == &dev->dataq && dev->busy_now) return EBUSY;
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
        if (timed_out && dev->irq_state == 1 && !dev->closing && !dev->vp.nvec) (void)virtio_isr_ack(&dev->vp);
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

/*
 * MSI-X with two vectors: configuration changes arrive on a vector and a thread
 * of their own, so the thread that wakes requesters is never woken for anything
 * else. Nothing waits for this thread: it runs at an ordinary priority, and
 * since the kernel keeps the vector masked until InterruptUnmask(), a device
 * that sent such interrupts in a storm could not take the CPU from anything
 * above that priority.
 */
static void *cfg_thread(void *arg)
{
    vcrypto_dev_t *dev = arg;
#if defined(__x86_64__)
    (void)ThreadCtl(_NTO_TCTL_IO_LEVEL, (void *)(uintptr_t)_NTO_IO_LEVEL_NONE);
#endif
    int id = InterruptAttachThread(dev->vp.irq_cfg, 0);
    if (id == -1) log_err("InterruptAttachThread(irq %d, configuration vector) failed: %s", dev->vp.irq_cfg, strerror(errno));
    pthread_mutex_lock(&dev->lock);
    dev->cfg_irq_id = id;
    dev->cfg_state = (id == -1) ? -1 : 1;
    pthread_cond_broadcast(&dev->cond);
    pthread_mutex_unlock(&dev->lock);
    while (id != -1) {
        if (InterruptWait(0, NULL) == -1) {
            if (errno == EINTR) continue;
            break;                              /* InterruptDetach() at shutdown, or an error */
        }
        pthread_mutex_lock(&dev->lock);
        if (dev->closing) {                     /* registers are about to be unmapped */
            pthread_mutex_unlock(&dev->lock);
            break;
        }
        config_changed(dev);
        InterruptUnmask(dev->vp.irq_cfg, id);
        pthread_mutex_unlock(&dev->lock);
    }
    return NULL;
}

/* Start an interrupt service thread and wait until it has attached (or failed):
   the caller may drop PROCMGR_AID_INTERRUPT right after vcrypto_hw_open(). */
static int start_ist(vcrypto_dev_t *dev, void *(*fn)(void *), int prio, const char *name, pthread_t *tid, const int *state)
{
    pthread_attr_t a;
    struct sched_param sp = { .sched_priority = prio };
    pthread_attr_init(&a);
    pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
    pthread_attr_setinheritsched(&a, PTHREAD_EXPLICIT_SCHED);
    pthread_attr_setschedpolicy(&a, SCHED_FIFO);
    pthread_attr_setschedparam(&a, &sp);
    int e = pthread_create(tid, &a, fn, dev);
    pthread_attr_destroy(&a);
    if (e != EOK) return e;
    pthread_setname_np(*tid, name);
    pthread_mutex_lock(&dev->lock);
    while (*state == 0) pthread_cond_wait(&dev->cond, &dev->lock);
    pthread_mutex_unlock(&dev->lock);
    return EOK;
}

static void free_queues(vcrypto_dev_t *dev)
{
    if (dev->dataq.mem) munmap(dev->dataq.mem, dev->dataq.memsize);
    if (dev->ctrlq.mem) munmap(dev->ctrlq.mem, dev->ctrlq.memsize);
    memset(&dev->dataq, 0, sizeof(dev->dataq));
    memset(&dev->ctrlq, 0, sizeof(dev->ctrlq));
}

int vcrypto_hw_open(vcrypto_dev_t *dev, unsigned pci_index)
{
    unsigned spin = dev->spin, timeout_ms = dev->timeout_ms, depth = dev->depth;
    int irq_prio = dev->irq_prio, use_mmio = dev->use_mmio, intx_only = dev->intx_only;
    virtio_mmio_window_t mmio = dev->mmio;
    memset(dev, 0, sizeof(*dev));
    dev->intx_only = intx_only;
    dev->cfg_irq_id = -1;
    dev->use_mmio = use_mmio;
    dev->mmio = mmio;
    dev->spin = spin;
    dev->timeout_ms = timeout_ms ? timeout_ms : 5000;
    dev->irq_prio = irq_prio ? irq_prio : VCRYPTO_IRQ_PRIO;
    dev->irq_id = -1;
    dev->depth = depth < 1 ? 1 : depth > VCRYPTO_MAX_DEPTH ? VCRYPTO_MAX_DEPTH : depth;
    dev->pulse_coid = -1;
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
        if (dev->intx_only) log_info("MSI-X not tried (-I intx): INTx line, IRQ %d", dev->vp.irq);
        else if (virtio_pci_msix_on(&dev->vp) == EOK) {
            if (dev->vp.nvec == 2) log_info("MSI-X: 2 vectors, IRQ %d for the virtqueues, IRQ %d for configuration changes",
                                            dev->vp.irq, dev->vp.irq_cfg);
            else log_info("MSI-X: 1 vector, IRQ %d for the virtqueues", dev->vp.irq);
        }
    }

    rc = virtio_pci_init(&dev->vp, 0, NULL);
    if (rc == ENOSPC && dev->vp.nvec) {     /* no configuration vector in the device: INTx line */
        virtio_pci_msix_off(&dev->vp);
        rc = virtio_pci_init(&dev->vp, 0, NULL);
    }
    if (rc != EOK) return rc;

    read_config(dev);
    dev->status_now = dev->cfg.status;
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
    if (rc == ENOSPC && dev->vp.nvec) {
        /* no queue vector in the device: start again on the INTx line (the
           reset in virtio_pci_init() also takes back the queue set up so far) */
        virtio_pci_msix_off(&dev->vp);
        rc = virtio_pci_init(&dev->vp, 0, NULL);
        free_queues(dev);
        if (rc == EOK) rc = virtio_pci_setup_queue(&dev->vp, 0, &dev->dataq, 64);
        if (rc == EOK) rc = virtio_pci_setup_queue(&dev->vp, (uint16_t)dev->cfg.max_dataqueues, &dev->ctrlq, 64);
    }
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
    if (dev->depth > 1) {
        /* each slot needs its own descriptors in the data queue */
        unsigned fit = dev->dataq.size / VCRYPTO_SLOT_DESCS;
        if (dev->depth > fit) {
            log_info("data queue has %u descriptors: %u requests in flight instead of %u", dev->dataq.size, fit, dev->depth);
            dev->depth = fit < 1 ? 1 : fit;
        }
        for (unsigned i = 0; i < dev->depth && dev->depth > 1; i++) {
            rc = dma_alloc(&dev->slot[i].dma, DMA_SIZE);
            if (rc != EOK) {
                log_err("DMA buffer for request slot %u failed: %s - one request in flight", i, strerror(rc));
                for (unsigned j = 0; j < i; j++) dma_free(&dev->slot[j].dma);
                dev->depth = 1;
            }
        }
        if (dev->depth > 1) log_info("up to %u data requests in flight", dev->depth);
    }
    virtio_pci_driver_ok(&dev->vp);

    if (dev->vp.irq >= 0) {
        /* The interrupt thread runs at the top of the unprivileged priority range
           (63), so no application thread can delay the wake-up of a completed
           request, whatever priority the client runs at. It does very little:
           (INTx: read the ISR status,) unmask, wake the requester. */
        int e = start_ist(dev, irq_thread, dev->irq_prio, "vcrypto-irq", &dev->irq_tid, &dev->irq_state);
        if (e != EOK) log_err("cannot start interrupt thread: %s - completions are polled", strerror(e));
    }
    if (dev->vp.irq_cfg >= 0) {
        int e = start_ist(dev, cfg_thread, VCRYPTO_CFG_PRIO, "vcrypto-cfg", &dev->cfg_tid, &dev->cfg_state);
        if (e != EOK) log_err("cannot start the configuration-change thread: %s", strerror(e));
    }
    /* Only now can a message be received. If this fails the driver still works:
       completions are then found by the watchdog, and the status page shows it. */
    if (dev->vp.nvec) (void)virtio_pci_msix_unmask(&dev->vp);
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
    if (dev->cfg_irq_id != -1) {
        InterruptDetach(dev->cfg_irq_id);
        dev->cfg_irq_id = -1;
    }
    virtio_pci_release(&dev->vp);       /* reset, bus mastering off, MSI-X off, unmap */
    dma_free(&dev->dma);
    for (unsigned i = 0; i < VCRYPTO_MAX_DEPTH; i++) {
        if (dev->slot[i].dma.va) dma_free(&dev->slot[i].dma);
        dev->slot[i].busy = 0;
    }
    dev->busy_now = 0;              /* waiting clients are released when the process exits */
    /* the device has stopped DMA (reset above): the rings can go too */
    free_queues(dev);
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

static void drain_locked(vcrypto_dev_t *dev, int all, uint64_t sid);

int vcrypto_hw_destroy_session(vcrypto_dev_t *dev, uint64_t sid)
{
    pthread_mutex_lock(&dev->lock);
    drain_locked(dev, 0, sid);          /* its requests in flight finish first */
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

/* ---- asynchronous data path (-q) --------------------------------------- */

/*
 * Up to dev->depth data requests are in the device at once. Slot k has its own
 * bounce buffer and owns descriptors 5k..5k+4, so the head the device returns
 * names the slot. Control requests (sessions) stay synchronous on the control
 * queue, which they have to themselves. All of this runs on the dispatch
 * thread; the interrupt thread only counts, wakes and sends the pulse.
 */

void vcrypto_hw_async_init(vcrypto_dev_t *dev, int coid, int code, vcrypto_done_fn *done)
{
    pthread_mutex_lock(&dev->lock);
    dev->pulse_coid = coid;
    dev->pulse_code = code;
    dev->done = done;
    pthread_mutex_unlock(&dev->lock);
}

/* only with an interrupt thread: without one, the synchronous path polls */
int vcrypto_hw_async(const vcrypto_dev_t *dev)
{
    return dev->depth > 1 && dev->done != NULL && dev->pulse_coid != -1 && dev->irq_state == 1;
}

/* hand slot k back to its client and wipe it (lock held) */
static void finish_slot(vcrypto_dev_t *dev, unsigned k, int result)
{
    vcrypto_slot_t *s = &dev->slot[k];
    uint8_t *b = s->dma.va;
    if (result == VIRTIO_CRYPTO_OK) {
        dev->requests++;
        dev->bytes += s->len;
    } else {
        dev->errors++;
    }
    dev->done(s->tag, result, result == VIRTIO_CRYPTO_OK ? b + OFF_DST : NULL,
              result == VIRTIO_CRYPTO_OK ? s->len : 0);
    memset(b + OFF_KEY, 0, VCRYPTO_MAX_IV);    /* no plaintext, result or IV left behind */
    memset(b + OFF_SRC, 0, s->len);
    memset(b + OFF_DST, 0, s->len);
    s->busy = 0;
    s->tag = NULL;
    dev->busy_now--;
}

/* the device is broken: every waiting client gets err (lock held) */
static void fail_all(vcrypto_dev_t *dev, int err)
{
    for (unsigned k = 0; k < dev->depth; k++) {
        if (dev->slot[k].busy) finish_slot(dev, k, -err);
    }
}

/* how: 0 found without waiting, 1 woken by the interrupt, 2 found by the watchdog (lock held) */
static void collect_locked(vcrypto_dev_t *dev, int how)
{
    if (dev->closing || dev->busy_now == 0) return;
    uint32_t id = 0, len = 0;
    while (!dev->broken && vq_poll_used(&dev->dataq, &id, &len)) {
        unsigned k = id / VCRYPTO_SLOT_DESCS;
        /* the device is not trusted either: it must return the head of a chain
           that is in flight, with no more bytes than that chain lets it write */
        if (id % VCRYPTO_SLOT_DESCS || k >= dev->depth || !dev->slot[k].busy || len > dev->slot[k].writable) {
            log_err("device returned descriptor %u with %u bytes on queue %u (not a request in flight)"
                    " - device marked broken", id, len, dev->dataq.index);
            dev->broken = 1;
            dev->errors++;
            break;
        }
        if (how == 1) dev->by_irq++;
        else if (how == 2) dev->by_watchdog++;
        else dev->at_once++;
        finish_slot(dev, k, *(volatile uint8_t *)((uint8_t *)dev->slot[k].dma.va + OFF_STATUS));
    }
    if (dev->broken) {
        fail_all(dev, EIO);
        return;
    }
    /* A request older than the device timeout: the device still owns its chain
       and may write into the bounce buffer at any time. Stop using the device,
       as the synchronous path does; main() exits and the supervisor restarts. */
    uint64_t now = mono_ns();
    for (unsigned k = 0; k < dev->depth; k++) {
        if (dev->slot[k].busy && now - dev->slot[k].posted_ns >= (uint64_t)dev->timeout_ms * 1000000ull) {
            log_err("device timeout on queue %u (%u request(s) in flight) - device marked broken",
                    dev->dataq.index, dev->busy_now);
            dev->broken = 1;
            fail_all(dev, ETIMEDOUT);
            pthread_cond_broadcast(&dev->cond);
            return;
        }
    }
}

void vcrypto_hw_reap(vcrypto_dev_t *dev, int why)
{
    pthread_mutex_lock(&dev->lock);
    if (why == VCRYPTO_REAP_PULSE) {
        dev->pulse_pending = 0;             /* from here on, a new completion sends a new pulse */
        collect_locked(dev, 1);
    } else if (dev->busy_now && !dev->closing) {
        /* the watchdog: only for a request that has waited WATCHDOG_MS. If the
           interrupt arrived and its pulse is still queued, that is not a lost one. */
        uint64_t now = mono_ns(), oldest = now;
        for (unsigned k = 0; k < dev->depth; k++) {
            if (dev->slot[k].busy && dev->slot[k].posted_ns < oldest) oldest = dev->slot[k].posted_ns;
        }
        if (now - oldest >= WATCHDOG_MS * 1000000ull) {
            /* clear the ISR status so that a line stuck high cannot block later interrupts */
            if (!dev->pulse_pending && dev->irq_state == 1 && !dev->vp.nvec) (void)virtio_isr_ack(&dev->vp);
            collect_locked(dev, dev->pulse_pending ? 1 : 2);
        }
    }
    pthread_mutex_unlock(&dev->lock);
}

/* wait for one completion, WATCHDOG_MS at most, and collect (lock held) */
static void wait_locked(vcrypto_dev_t *dev)
{
    if (dev->closing || dev->broken || dev->busy_now == 0) return;
    /* already there: woken by an interrupt only if one arrived (its pulse is queued) */
    int how = dev->pulse_pending ? 1 : 0;
    if (*dev->dataq.used_idx == dev->dataq.last_used) {
        how = 1;
        struct timespec ts;
        clock_gettime(CLOCK_MONOTONIC, &ts);
        ts.tv_nsec += WATCHDOG_MS * 1000000L;
        while (ts.tv_nsec >= 1000000000L) { ts.tv_sec++; ts.tv_nsec -= 1000000000L; }
        if (pthread_cond_timedwait(&dev->cond, &dev->lock, &ts) == ETIMEDOUT) {
            how = 2;
            if (dev->irq_state == 1 && !dev->closing && !dev->vp.nvec) (void)virtio_isr_ack(&dev->vp);
        }
    }
    collect_locked(dev, how);
}

void vcrypto_hw_wait_slot(vcrypto_dev_t *dev)
{
    pthread_mutex_lock(&dev->lock);
    dev->slot_waits++;
    wait_locked(dev);
    pthread_mutex_unlock(&dev->lock);
}

static void drain_locked(vcrypto_dev_t *dev, int all, uint64_t sid)
{
    for (;;) {
        int wait = 0;
        for (unsigned k = 0; k < dev->depth && dev->done; k++) {
            if (dev->slot[k].busy && (all || dev->slot[k].sid == sid)) wait = 1;
        }
        if (!wait || dev->closing || dev->broken) return;
        wait_locked(dev);
    }
}

void vcrypto_hw_drain(vcrypto_dev_t *dev, int all, uint64_t sid)
{
    pthread_mutex_lock(&dev->lock);
    drain_locked(dev, all, sid);
    pthread_mutex_unlock(&dev->lock);
}

int vcrypto_hw_cipher_post(vcrypto_dev_t *dev, uint64_t sid, uint32_t op, uint32_t algo,
                           const uint8_t *iv, uint32_t ivlen, const uint8_t *src, uint32_t len,
                           int prio, void *tag)
{
    if (len == 0 || len > VCRYPTO_MAX_DATA || ivlen > VCRYPTO_MAX_IV) return EINVAL;
    if (dev->cfg.max_size && len > dev->cfg.max_size) return EMSGSIZE;

    pthread_mutex_lock(&dev->lock);
    if (!usable(dev) || !vcrypto_hw_async(dev) || dev->inflight) {
        pthread_mutex_unlock(&dev->lock);
        return EIO;
    }
    /* The last free slot is kept for a request more urgent than every request in
       flight: a client at a higher priority never waits for a slot behind a
       queue of less urgent requests (it does wait for the dispatch thread). */
    unsigned freen = dev->depth - dev->busy_now, k = 0;
    int top = 0;
    for (unsigned i = 0; i < dev->depth; i++) {
        if (dev->slot[i].busy && dev->slot[i].prio > top) top = dev->slot[i].prio;
    }
    if (freen == 0 || (freen == 1 && dev->busy_now && prio <= top)) {
        pthread_mutex_unlock(&dev->lock);
        return EAGAIN;
    }
    if (freen == 1 && dev->busy_now) dev->urgent++;
    while (dev->slot[k].busy) k++;

    vcrypto_slot_t *s = &dev->slot[k];
    uint8_t *b = s->dma.va;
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

    vq_seg_t segs[VCRYPTO_SLOT_DESCS];
    unsigned n = 0;
    segs[n++] = (vq_seg_t){ s->dma.pa + OFF_REQ, sizeof(*req), 0 };
    if (ivlen) segs[n++] = (vq_seg_t){ s->dma.pa + OFF_KEY, ivlen, 0 };
    segs[n++] = (vq_seg_t){ s->dma.pa + OFF_SRC,    len, 0 };
    segs[n++] = (vq_seg_t){ s->dma.pa + OFF_DST,    len, 1 };
    segs[n++] = (vq_seg_t){ s->dma.pa + OFF_STATUS, 1,   1 };

    int rc = vq_submit_at(&dev->dataq, (uint16_t)(k * VCRYPTO_SLOT_DESCS), segs, n);
    if (rc != EOK) {
        memset(b + OFF_KEY, 0, VCRYPTO_MAX_IV);
        memset(b + OFF_SRC, 0, len);
        pthread_mutex_unlock(&dev->lock);
        return rc;
    }
    s->busy = 1;
    s->len = len;
    s->writable = len + 1;
    s->sid = sid;
    s->prio = prio;
    s->tag = tag;
    s->posted_ns = mono_ns();
    dev->posted_with[dev->busy_now]++;
    if (++dev->busy_now > dev->busy_peak) dev->busy_peak = dev->busy_now;
    vq_kick(&dev->dataq);
    pthread_mutex_unlock(&dev->lock);
    return EOK;
}
