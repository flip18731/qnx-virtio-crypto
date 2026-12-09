/*
 * vcrypto.h - client API of the QNX virtio-crypto driver (devc-vcrypto).
 *
 * The driver is a resource manager that owns the virtio-crypto PCI device and
 * publishes /dev/vcrypto. Clients (e.g. the qcrypto-vcrypto.so plugin) talk to
 * it with devctl() over QNX native message passing.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef VCRYPTO_H_INCLUDED
#define VCRYPTO_H_INCLUDED

#include <stdint.h>
#include <devctl.h>

#define VCRYPTO_PATH            "/dev/vcrypto"
#define VCRYPTO_MAX_KEY         64u
#define VCRYPTO_MAX_IV          16u
#define VCRYPTO_MAX_DATA        (64u * 1024u)   /* bytes per request */

/* Cipher algorithms, numbered as in the virtio-crypto specification (5.9.6) */
#define VCRYPTO_CIPHER_AES_ECB  2u
#define VCRYPTO_CIPHER_AES_CBC  3u
#define VCRYPTO_CIPHER_AES_CTR  4u
#define VCRYPTO_CIPHER_AES_XTS  14u

#define VCRYPTO_OP_ENCRYPT      1u
#define VCRYPTO_OP_DECRYPT      2u

typedef struct {
    uint32_t    device_status;      /* virtio-crypto config.status (1 = HW ready) */
    uint32_t    max_dataqueues;
    uint32_t    crypto_services;    /* bitmask of VIRTIO_CRYPTO_SERVICE_* */
    uint32_t    cipher_algo_l;      /* bitmask of supported cipher algorithms */
    uint32_t    cipher_algo_h;
    uint32_t    max_cipher_key_len;
    uint64_t    max_size;
    uint32_t    sessions_open;
    uint32_t    reserved;
    uint64_t    requests;           /* completed data requests */
    uint64_t    bytes;              /* payload bytes processed by the device */
    uint64_t    errors;
    uint64_t    interrupts;
} vcrypto_info_t;

typedef struct {
    uint32_t    algo;               /* VCRYPTO_CIPHER_* */
    uint32_t    op;                 /* VCRYPTO_OP_ENCRYPT / VCRYPTO_OP_DECRYPT */
    uint32_t    keylen;
    uint32_t    reserved;
    uint8_t     key[VCRYPTO_MAX_KEY];
    uint64_t    session_id;         /* out */
} vcrypto_session_t;

/*
 * Cipher request. Sent as one devctl message:
 *     [vcrypto_cipher_hdr_t][iv (ivlen)][data (len)]
 * The reply carries [vcrypto_cipher_hdr_t][data (len)] with the result.
 */
typedef struct {
    uint64_t    session_id;
    uint32_t    ivlen;
    uint32_t    len;
    int32_t     status;             /* out: 0 = OK, else virtio-crypto status */
    uint32_t    reserved;
} vcrypto_cipher_hdr_t;

#define DCMD_VCRYPTO_INFO            __DIOF(_DCMD_MISC, 0x40, vcrypto_info_t)
#define DCMD_VCRYPTO_SESSION_CREATE  __DIOTF(_DCMD_MISC, 0x41, vcrypto_session_t)
#define DCMD_VCRYPTO_SESSION_DESTROY __DIOT(_DCMD_MISC, 0x42, uint64_t)
#define DCMD_VCRYPTO_CIPHER          __DIOTF(_DCMD_MISC, 0x43, vcrypto_cipher_hdr_t)

#endif
