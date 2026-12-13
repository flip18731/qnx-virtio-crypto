/* vcrypto_hw.h - virtio-crypto device protocol. SPDX-License-Identifier: Apache-2.0 */
#ifndef VCRYPTO_HW_H_INCLUDED
#define VCRYPTO_HW_H_INCLUDED

#include <pthread.h>
#include "virtio.h"
#include "../include/vcrypto.h"

#define VCRYPTO_IRQ_PRIO 63    /* default interrupt thread priority (-P): highest unprivileged priority */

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

typedef struct {
    /* tunables, set before vcrypto_hw_open() (0 = default) */
    unsigned            spin;           /* post-kick spin iterations (0 = interrupt only) */
    unsigned            timeout_ms;     /* device timeout (default 5000) */
    int                 irq_prio;       /* interrupt thread priority (default VCRYPTO_IRQ_PRIO) */
    int                 use_mmio;       /* find the device on virtio-mmio instead of PCI */
    virtio_mmio_window_t mmio;          /* where to look when use_mmio is set */

    virtio_pci_t        vp;
    virtqueue_t         dataq;          /* data queue 0 */
    virtqueue_t         ctrlq;          /* control queue (index = max_dataqueues) */
    dmabuf_t            dma;            /* bounce buffer for requests */
    struct virtio_crypto_config cfg;
    pthread_mutex_t     lock;           /* one request in flight */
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
    const char         *irq_how;    /* "interrupt service thread", "interrupt event" or "polled" */
    int                 closing;
    int                 inflight;   /* a request is waiting for the device */
    volatile int        broken;     /* ring state unknown after a device timeout */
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

#endif
