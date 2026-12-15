/* vcrypto_hw.h - virtio-crypto device protocol. SPDX-License-Identifier: Apache-2.0 */
#ifndef VCRYPTO_HW_H_INCLUDED
#define VCRYPTO_HW_H_INCLUDED

#include <pthread.h>
#include "virtio.h"
#include "../include/vcrypto.h"

#define VCRYPTO_IRQ_PRIO 63    /* default interrupt thread priority (-P): highest unprivileged priority */
#define VCRYPTO_CFG_PRIO 10    /* thread for configuration changes (MSI-X): nothing waits for it */

#define VIRTIO_ID_CRYPTO_MODERN     0x1054  /* 0x1040 + device id 20 */

/* 5.9.4 device configuration layout */
struct virtio_crypto_config {
    uint32_t status;
    uint32_t max_dataqueues;
    uint32_t crypto_services;
    uint32_t cipher_algo_l;
    uint32_t cipher_algo_h;
    uint32_t hash_algo;
    uint32_t mac_algo_l;
    uint32_t mac_algo_h;
    uint32_t aead_algo;
    uint32_t max_cipher_key_len;
    uint32_t max_auth_key_len;
    uint32_t akcipher_algo;
    uint64_t max_size;
};

#define VCRYPTO_MAX_SESSIONS        256     /* device-wide (QEMU builtin backend: 256) */

/* Several data requests in flight (-q): each has a slot with its own bounce
   buffer and its own descriptors in the data queue (VCRYPTO_SLOT_DESCS each,
   slot k owns descriptors 5k..5k+4, so its chain's head is 5k). */
#define VCRYPTO_MAX_DEPTH           8
#define VCRYPTO_SLOT_DESCS          5
#define VCRYPTO_WATCHDOG_MS         100     /* re-check for a lost interrupt */

typedef struct {
    dmabuf_t            dma;        /* this slot's bounce buffer */
    int                 busy;       /* the device owns it */
    uint32_t            len;        /* data bytes */
    uint32_t            writable;   /* device-writable bytes of the chain */
    uint64_t            sid;        /* its session: destroying one waits for its requests */
    uint64_t            posted_ns;
    int                 prio;       /* priority of the client waiting for it */
    void               *tag;        /* the caller's: whom to answer */
} vcrypto_slot_t;

/* Hands a returned request back (dispatch thread, lock held). result: the
   virtio status (0 = VIRTIO_CRYPTO_OK), or -errno if it never completed. out
   points into the slot's bounce buffer and is valid during the call only. */
typedef void vcrypto_done_fn(void *tag, int result, const uint8_t *out, uint32_t len);

typedef struct {
    /* tunables, set before vcrypto_hw_open() (0 = default) */
    unsigned            spin;           /* post-kick spin iterations (0 = interrupt only) */
    unsigned            timeout_ms;     /* device timeout (default 5000) */
    int                 irq_prio;       /* interrupt thread priority (default VCRYPTO_IRQ_PRIO) */
    int                 use_mmio;       /* find the device on virtio-mmio instead of PCI */
    int                 intx_only;      /* PCI: stay on the legacy INTx line, do not try MSI-X */
    virtio_mmio_window_t mmio;          /* where to look when use_mmio is set */

    virtio_pci_t        vp;
    virtqueue_t         dataq;          /* data queue 0 */
    virtqueue_t         ctrlq;          /* control queue (index = max_dataqueues) */
    dmabuf_t            dma;            /* bounce buffer for requests */
    struct virtio_crypto_config cfg;
    pthread_mutex_t     lock;           /* the rings, the bounce buffers and the counters */
    pthread_cond_t      cond;           /* signalled by the interrupt thread */
    pthread_t           irq_tid;
    int                 irq_id;
    volatile uint64_t   irq_count;
    uint64_t            polled;     /* completions found by the optional post-kick spin (-s) */
    uint64_t            at_once;    /* complete when first checked, before any sleep (QEMU's
                                       builtin backend often completes during the kick) */
    uint64_t            by_irq;     /* found after the interrupt thread woke the requester */
    uint64_t            by_watchdog;/* found after a sleep that timed out: a lost interrupt,
                                       or the polling mode when no interrupt is attached */
    uint64_t            requests, bytes, errors;
    uint32_t            startup_requests, startup_bytes; /* excluded from client counters */
    uint32_t            sessions_open;
    uint64_t            sids[VCRYPTO_MAX_SESSIONS];  /* every open device session */
    int                 irq_state;  /* 0 starting, 1 attached, -1 polling only */
    const char         *irq_how;    /* "interrupt service thread", "interrupt event" or "polled",
                                       with "MSI-X, n vectors, " in front where that is used */
    char                irq_desc[64];
    pthread_t           cfg_tid;    /* MSI-X with two vectors: thread on the configuration vector */
    int                 cfg_irq_id;
    int                 cfg_state;  /* 0 starting or not used, 1 attached, -1 failed */
    uint64_t            cfg_changes;/* configuration-change interrupts received */
    volatile uint32_t   status_now; /* device status (5.9.4) at open and after every such interrupt */
    int                 closing;
    int                 inflight;   /* a request is waiting for the device */
    volatile int        broken;     /* ring state unknown after a device timeout */

    /* asynchronous data path, used when depth > 1 (-q) */
    unsigned            depth;      /* data requests in flight at most (1 = one at a time) */
    vcrypto_slot_t      slot[VCRYPTO_MAX_DEPTH];
    unsigned            busy_now, busy_peak;
    uint64_t            posted_with[VCRYPTO_MAX_DEPTH];  /* requests submitted while k others were in flight */
    uint64_t            slot_waits; /* a request waited for a slot */
    uint64_t            urgent;     /* the last slot went to a request more urgent than all in flight */
    vcrypto_done_fn    *done;
    int                 pulse_coid; /* the dispatch channel: completions are pulses to it */
    int                 pulse_code;
    int                 pulse_pending;
} vcrypto_dev_t;

int  vcrypto_hw_open(vcrypto_dev_t *dev, unsigned pci_index);
/* Orderly shutdown: destroys every open device session, resets the device
   and turns off bus mastering. Safe to call from any thread. */
void vcrypto_hw_close(vcrypto_dev_t *dev);
/* Destroy stale device sessions 0..max_id-1 left by a previous instance;
   returns how many existed. Call once after open, before serving clients. */
unsigned vcrypto_hw_reclaim(vcrypto_dev_t *dev, unsigned max_id);
/* Call only before publishing the resource manager, after session reclaim. */
int vcrypto_hw_startup_test(vcrypto_dev_t *dev);
int  vcrypto_hw_create_session(vcrypto_dev_t *dev, uint32_t algo, uint32_t op,
                               const uint8_t *key, uint32_t keylen, uint64_t *sid);
int  vcrypto_hw_destroy_session(vcrypto_dev_t *dev, uint64_t sid);
/* Returns EOK and sets *vstatus to the virtio-crypto status of the operation.
   src and dst may be the same buffer (in-place). */
int  vcrypto_hw_cipher(vcrypto_dev_t *dev, uint64_t sid, uint32_t op, uint32_t algo,
                       const uint8_t *iv, uint32_t ivlen, const uint8_t *src, uint8_t *dst,
                       uint32_t len, int *vstatus);

/*
 * Asynchronous data path (depth > 1, -q). One thread, the resource manager's
 * dispatch thread, posts requests and collects them; the interrupt thread wakes
 * it with a pulse at the priority of the most urgent client waiting. Every
 * function below is for that thread only.
 *   async_init: the pulse to send and the function that answers a client.
 *   post:  copies the request into a free slot and submits it. EAGAIN: no slot
 *          for it now - the last free slot is kept for a request more urgent
 *          than every one in flight. Then wait_slot() and post again.
 *   reap:  hands every returned request to done and frees its slot.
 *          VCRYPTO_REAP_PULSE: the interrupt thread's pulse arrived.
 *          VCRYPTO_REAP_OVERDUE: only if a request has waited
 *          VCRYPTO_WATCHDOG_MS (a lost interrupt). Both end the device after
 *          a device timeout, answering every waiting client.
 *   drain: wait until no request of session sid (or of any, all != 0) is in flight.
 */
#define VCRYPTO_REAP_PULSE   1
#define VCRYPTO_REAP_OVERDUE 2
void     vcrypto_hw_async_init(vcrypto_dev_t *dev, int coid, int code, vcrypto_done_fn *done);
int      vcrypto_hw_async(const vcrypto_dev_t *dev);
int      vcrypto_hw_cipher_post(vcrypto_dev_t *dev, uint64_t sid, uint32_t op, uint32_t algo,
                                const uint8_t *iv, uint32_t ivlen, const uint8_t *src, uint32_t len,
                                int prio, void *tag);
void     vcrypto_hw_reap(vcrypto_dev_t *dev, int why);
void     vcrypto_hw_wait_slot(vcrypto_dev_t *dev);
void     vcrypto_hw_drain(vcrypto_dev_t *dev, int all, uint64_t sid);

#endif
