/* vcrypto_hw.h - virtio-crypto device protocol. SPDX-License-Identifier: Apache-2.0 */
#ifndef VCRYPTO_HW_H_INCLUDED
#define VCRYPTO_HW_H_INCLUDED

#include <pthread.h>
#include "virtio.h"
#include "../include/vcrypto.h"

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

typedef struct {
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
    uint64_t            polled;     /* completions found by the post-kick spin */
    uint64_t            waited;     /* completions after sleeping (irq or 1 ms poll) */
    uint64_t            requests, bytes, errors;
    uint32_t            sessions_open;
} vcrypto_dev_t;

int  vcrypto_hw_open(vcrypto_dev_t *dev, unsigned pci_index);
void vcrypto_hw_close(vcrypto_dev_t *dev);
int  vcrypto_hw_create_session(vcrypto_dev_t *dev, uint32_t algo, uint32_t op,
                               const uint8_t *key, uint32_t keylen, uint64_t *sid);
int  vcrypto_hw_destroy_session(vcrypto_dev_t *dev, uint64_t sid);
/* Returns EOK and sets *vstatus to the virtio-crypto status of the operation */
int  vcrypto_hw_cipher(vcrypto_dev_t *dev, uint64_t sid, uint32_t op, uint32_t algo,
                       const uint8_t *iv, uint32_t ivlen, const uint8_t *src, uint8_t *dst,
                       uint32_t len, int *vstatus);

#endif
