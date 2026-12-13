/*
 * vcrypto.h - client API of the QNX virtio-crypto driver (devc-vcrypto).
 *
 * The driver is a resource manager that owns the virtio-crypto device (PCI or virtio-mmio) and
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

/*
 * Per-client telemetry for a monitor such as vcguard. The driver keeps
 * cumulative counters per client process (slot); a monitor takes snapshots and
 * works with the differences. Counters only: no timing, no data, no keys.
 * Readable by root or by the uid given to the driver with -G.
 */
#define VCRYPTO_MAX_CLIENTS     32u
#define VCRYPTO_CLIENT_OPEN     1u      /* flags: the process has a descriptor open */
#define VCRYPTO_CLIENT_LIMITED  2u      /* a monitor lowered its session quota or request rate */
#define VCRYPTO_CLIENT_OVERFLOW 4u      /* pid -1: all clients that found no free slot */
#define VCRYPTO_CLIENT_PROFILED 8u      /* a monitor applied its program's learned session quota */

typedef struct {
    int32_t     pid;
    uint32_t    seq;                /* changes when the slot is reused for another process */
    uint32_t    flags;              /* VCRYPTO_CLIENT_* */
    uint32_t    open_fds;           /* descriptors open now */
    uint32_t    sessions;           /* device sessions held now */
    uint32_t    session_limit;      /* current per-process session quota */
    uint32_t    rate_limit;         /* requests per second allowed, 0 = unlimited */
    uint32_t    starved;            /* creates refused because the DEVICE was full, not by this
                                       client's own quota: the client is a victim, not a suspect */
    uint64_t    msgs;               /* devctl and read messages */
    uint64_t    opens;
    uint64_t    creates;            /* sessions created */
    uint64_t    destroys;           /* sessions destroyed by request */
    uint64_t    abandoned;          /* sessions still held when a descriptor closed */
    uint64_t    ciphers;            /* successful cipher requests */
    uint64_t    bytes;              /* payload bytes of those */
    uint64_t    rejected;           /* requests refused as malformed or not allowed */
    uint64_t    quota_hits;         /* session creates refused by the client's own quota (EAGAIN) */
    uint64_t    failed;             /* well-formed requests that failed (device / key errors) */
    uint64_t    throttled;          /* consequences of a monitor's limit, kept apart so that a
                                       limit does not feed the evidence against the client: requests
                                       refused by the rate limit or by a lowered session quota, and
                                       uses of a revoked session */
    uint64_t    revoked;            /* sessions taken away when the quota was lowered */
    /* QNX message-passing view: the priority each request arrived at. The
       driver runs a request at its client's priority (priority inheritance),
       so this is also the priority the driver worked at for this client. */
    uint64_t    prio_sum;           /* sum of the sender thread priorities */
    uint64_t    hi_msgs;            /* messages above VCRYPTO_HI_PRIO */
    uint64_t    tidmask;            /* bit (tid % 64) for every client thread seen */
    uint32_t    prio_max;
    int32_t     tids[4];            /* most recent distinct client threads */
    uint32_t    served_prio_max;    /* highest priority the driver's own dispatch thread ran at
                                       while serving this client: equal to prio_max when
                                       priority inheritance works (vcadv prio checks it) */
} vcrypto_client_stats_t;

#define VCRYPTO_HI_PRIO         20  /* above the default priority of ordinary threads (10) */

typedef struct {
    uint32_t    count;              /* out: entries in c[] */
    uint32_t    untracked;          /* out: opens that found no free slot (still served) */
    vcrypto_client_stats_t c[VCRYPTO_MAX_CLIENTS + 1];  /* + the overflow slot */
    uint32_t    monitor_lost;       /* out: 1 = the fail-safe quota (-F) is in force */
    uint32_t    reserved;
} vcrypto_clients_t;

/*
 * Contain one client process. Both limits can only go down, never up, and only
 * a driver restart resets them:
 *   max_sessions  session quota (>= VCRYPTO_LIMIT_FLOOR, 0 = leave as is); sessions
 *                 it holds above the new quota are revoked, oldest first
 *   max_rate      requests (devctl, read, open) per second (>= VCRYPTO_RATE_FLOOR,
 *                 0 = leave as is); requests above it fail with EAGAIN
 */
#define VCRYPTO_LIMIT_FLOOR     1u
#define VCRYPTO_RATE_FLOOR      5u
#define VCRYPTO_LIMIT_PROFILE   1u      /* flags: a learned per-program quota, applied before any
                                           anomaly (preventive), not a containment: the client is
                                           marked PROFILED, not LIMITED. Still tighten-only. */
typedef struct {
    int32_t     pid;                /* -1: the overflow slot */
    uint32_t    max_sessions;
    uint32_t    max_rate;
    uint32_t    flags;              /* VCRYPTO_LIMIT_* */
} vcrypto_client_limit_t;

/* A stable address within one guest, not a hardware attestation. */
#define VCRYPTO_BUS_MMIO 1u
#define VCRYPTO_BUS_PCI  2u
typedef struct {
    uint64_t address;       /* MMIO base or PCI bus:device:function packed as BDF */
    uint32_t bus;
    uint32_t startup_passed;
} vcrypto_identity_t;

#define DCMD_VCRYPTO_IDENTITY        __DIOF(_DCMD_MISC, 0x47, vcrypto_identity_t)
#define DCMD_VCRYPTO_INFO            __DIOF(_DCMD_MISC, 0x40, vcrypto_info_t)
#define DCMD_VCRYPTO_SESSION_CREATE  __DIOTF(_DCMD_MISC, 0x41, vcrypto_session_t)
#define DCMD_VCRYPTO_SESSION_DESTROY __DIOT(_DCMD_MISC, 0x42, uint64_t)
#define DCMD_VCRYPTO_CIPHER          __DIOTF(_DCMD_MISC, 0x43, vcrypto_cipher_hdr_t)
#define DCMD_VCRYPTO_CLIENTS         __DIOF(_DCMD_MISC, 0x44, vcrypto_clients_t)
#define DCMD_VCRYPTO_CLIENT_LIMIT    __DIOT(_DCMD_MISC, 0x45, vcrypto_client_limit_t)
/*
 * Rollback protection for a monitor's model. In: the version of the model the
 * monitor is about to use. Refused with EACCES if it is older than the driver's
 * minimum; otherwise the minimum is raised to it (never lowered). Out: the
 * minimum. The driver starts with the minimum given by -V (root-owned start-up
 * configuration), so it also holds across driver restarts.
 */
#define DCMD_VCRYPTO_MODEL_MIN       __DIOTF(_DCMD_MISC, 0x46, uint32_t)

#endif
