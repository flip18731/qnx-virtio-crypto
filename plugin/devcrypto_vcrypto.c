/*
 * devcrypto-vcrypto.so - backend plugin for the QNX devcrypto service (/dev/crypto)
 * that runs AES on the virtio-crypto device, through the devc-vcrypto driver.
 *
 *     devcrypto -o <options> /path/to/devcrypto-vcrypto.so
 *
 * /dev/crypto is QNX's cryptodev interface (CIOCGSESSION, CIOCCRYPT, ...). With
 * this plugin loaded, these cryptodev algorithms run on the device:
 *
 *     CRYPTO_AES_CBC, CRYPTO_AES_ECB, CRYPTO_AES_XTS    ciphers
 *     CRYPTO_AES_CMAC                                   MAC, built from device AES-CBC
 *
 * Only what the device offers is registered: the plugin asks the driver for the
 * device's algorithm mask when it is loaded. QEMU's built-in backend, for one,
 * offers AES-CBC only; /dev/crypto then gets AES-CBC and AES-CMAC from it.
 *
 * devcrypto loads exactly one plugin. So that /dev/crypto does not lose its
 * software algorithms (digests, HMAC, AES-GCM, ...), this plugin first loads
 * QNX's own devcr-openssl.so, lets it register everything it has, and then
 * registers the device algorithms on top. The service keeps one table
 * entry per cryptodev id, so the later registration wins.
 *
 * The plugin owns no hardware. It is a client of /dev/vcrypto like any other
 * program: the devcrypto process needs no I/O privilege, no PCI access and no
 * DMA memory, and the driver stays the only owner of the device. A driver
 * restart is not visible to a /dev/crypto client: the plugin reconnects,
 * creates its device sessions again and repeats the request.
 *
 * Device sessions are a small shared pool, not one per /dev/crypto session:
 * devcrypto has no session limit, the device has 256 and the driver gives one
 * process at most 64. A pool entry is found by (algorithm, direction, key); the
 * least recently used idle entry is replaced. If a monitor lowers the quota of
 * the devcrypto process, the pool shrinks to it.
 *
 * Options (-o, comma separated):
 *     stack=PATH    the plugin to load first (default: devcr-openssl.so)
 *     nostack       device algorithms only
 *     sessions=N    pool size, 1..48 (default 16)
 *     wait=MS       how long to wait for the driver when the plugin is loaded
 *                   (default 3000; without the driver: AES-CBC and AES-CMAC)
 *     verbose       log pool and reconnect events
 *
 * Note for accounting: through /dev/crypto the driver sees one client, the
 * devcrypto process. Programs that need their own quota, telemetry and
 * priority record use /dev/vcrypto or the qcrypto plugin.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <devctl.h>
#include <sys/uio.h>
#include <crypto/devcrypto_plugin.h>
#include "../include/vcrypto.h"

#define BLK             16u
#define POOL_MAX        48u     /* below the driver's 64 sessions per process */
#define POOL_DEFAULT    16u
#define ATTEMPTS        4       /* per request: first try + recoveries */
#define VIRTIO_INVSESS  4       /* virtio-crypto status: the device does not know the session */

/* ---- device session pool ------------------------------------------------ */

enum { SLOT_FREE, SLOT_BUILDING, SLOT_LIVE };

typedef struct {
    uint64_t    sid;
    uint64_t    used;           /* pool clock at the last use */
    uint32_t    algo, op, keylen;
    uint32_t    epoch;          /* the connection it was created on */
    unsigned    users;          /* requests using it now: never replaced while > 0 */
    int         state;
    uint8_t     key[VCRYPTO_MAX_KEY];
} slot_t;

static struct {
    pthread_mutex_t     mu;     /* the pool's bookkeeping */
    pthread_cond_t      cv;     /* a slot became idle */
    pthread_rwlock_t    conn;   /* read: a request is at the driver; write: reconnecting */
    int         fd;
    uint32_t    epoch;          /* counts connections; sessions of an older one are gone */
    unsigned    nslot;
    int         verbose;
    uint64_t    clock;
    uint64_t    hits, built, replaced, reconnects;
    slot_t      slot[POOL_MAX];
} P = {
    .mu = PTHREAD_MUTEX_INITIALIZER, .cv = PTHREAD_COND_INITIALIZER,
    .conn = PTHREAD_RWLOCK_INITIALIZER, .fd = -1, .nslot = POOL_DEFAULT,
};

static void wipe(void *p, size_t n)
{
    volatile uint8_t *v = p;
    while (n--) *v++ = 0;
}

/* key material must not leak through timing */
static int same_key(const uint8_t *a, const uint8_t *b, size_t n)
{
    uint8_t d = 0;
    for (size_t i = 0; i < n; i++) d |= (uint8_t)(a[i] ^ b[i]);
    return d == 0;
}

/*
 * Replace the connection that `seen` was, unless another thread already did.
 * Waits up to about 3 s for a supervisor (SLM) to bring the driver back.
 */
static int conn_renew(uint32_t seen)
{
    int rc = EOK;
    pthread_rwlock_wrlock(&P.conn);
    if (P.epoch == seen) {
        if (P.fd >= 0) { close(P.fd); P.fd = -1; }
        for (int i = 0; i < 150; i++) {
            P.fd = open(VCRYPTO_PATH, O_RDWR | O_CLOEXEC);
            if (P.fd >= 0) { rc = EOK; break; }
            rc = errno;
            usleep(20000);
        }
        P.epoch++;              /* also after a failure: the old sessions are gone either way */
        if (rc == EOK && seen != 0) {
            P.reconnects++;
            devcrypto_info("vcrypto: reconnected to %s (connection %u)", VCRYPTO_PATH, (unsigned)P.epoch);
        }
    }
    pthread_rwlock_unlock(&P.conn);
    return rc;
}

static int drv_create(int fd, uint32_t algo, uint32_t op, const uint8_t *key, uint32_t keylen, uint64_t *sid)
{
    vcrypto_session_t s;
    memset(&s, 0, sizeof(s));
    s.algo = algo;
    s.op = op;
    s.keylen = keylen;
    memcpy(s.key, key, keylen);
    int rc = devctl(fd, DCMD_VCRYPTO_SESSION_CREATE, &s, sizeof(s), NULL);
    if (rc == EOK) *sid = s.session_id;
    wipe(&s, sizeof(s));
    return rc;
}

/* Give up one idle session of this connection (least recently used). 0 = there was none. */
static int pool_shed(int fd, uint32_t epoch)
{
    slot_t *lru = NULL;
    pthread_mutex_lock(&P.mu);
    for (unsigned i = 0; i < P.nslot; i++) {
        slot_t *s = &P.slot[i];
        if (s->state != SLOT_LIVE || s->users || s->epoch != epoch) continue;
        if (lru == NULL || s->used < lru->used) lru = s;
    }
    uint64_t sid = 0;
    if (lru) {
        sid = lru->sid;
        lru->state = SLOT_FREE;
        wipe(lru->key, sizeof(lru->key));
        P.replaced++;
    }
    pthread_mutex_unlock(&P.mu);
    if (lru) devctl(fd, DCMD_VCRYPTO_SESSION_DESTROY, &sid, sizeof(sid), NULL);
    return lru != NULL;
}

/*
 * A device session for (algo, op, key) on connection `epoch`: an existing pool
 * entry, or a new one in place of the least recently used idle entry.
 * Called with P.conn read-locked.
 */
static int pool_get(int fd, uint32_t epoch, uint32_t algo, uint32_t op, const uint8_t *key, uint32_t keylen,
                    slot_t **out)
{
    slot_t *pick;
    uint64_t old_sid = 0;
    int had_old = 0;

    pthread_mutex_lock(&P.mu);
    for (;;) {
        pick = NULL;
        for (unsigned i = 0; i < P.nslot; i++) {
            slot_t *s = &P.slot[i];
            if (s->state == SLOT_LIVE && s->epoch == epoch && s->algo == algo && s->op == op &&
                s->keylen == keylen && same_key(s->key, key, keylen)) {
                s->users++;
                s->used = ++P.clock;
                P.hits++;
                pthread_mutex_unlock(&P.mu);
                *out = s;
                return EOK;
            }
        }
        for (unsigned i = 0; i < P.nslot; i++) {
            slot_t *s = &P.slot[i];
            if (s->state == SLOT_BUILDING || s->users) continue;
            int dead = s->state == SLOT_FREE || s->epoch != epoch;     /* costs nothing to take */
            if (dead) { pick = s; break; }
            if (pick == NULL || s->used < pick->used) pick = s;
        }
        if (pick) break;
        pthread_cond_wait(&P.cv, &P.mu);    /* every entry is in use: wait for one */
    }
    if (pick->state == SLOT_LIVE && pick->epoch == epoch) {
        old_sid = pick->sid;
        had_old = 1;
        P.replaced++;
    }
    pick->state = SLOT_BUILDING;
    pick->users = 1;
    pthread_mutex_unlock(&P.mu);

    if (had_old) devctl(fd, DCMD_VCRYPTO_SESSION_DESTROY, &old_sid, sizeof(old_sid), NULL);
    uint64_t sid = 0;
    int rc;
    /* EAGAIN: the device is full or this process is at its quota (a monitor may
       have lowered it). Make room from our own idle sessions and try again. */
    while ((rc = drv_create(fd, algo, op, key, keylen, &sid)) == EAGAIN && pool_shed(fd, epoch)) { }

    pthread_mutex_lock(&P.mu);
    if (rc == EOK) {
        pick->sid = sid;
        pick->algo = algo;
        pick->op = op;
        pick->keylen = keylen;
        memset(pick->key, 0, sizeof(pick->key));
        memcpy(pick->key, key, keylen);
        pick->epoch = epoch;
        pick->used = ++P.clock;
        pick->state = SLOT_LIVE;
        P.built++;
        *out = pick;
    } else {
        pick->state = SLOT_FREE;
        pick->users = 0;
        pthread_cond_broadcast(&P.cv);
    }
    pthread_mutex_unlock(&P.mu);
    return rc;
}

static void pool_put(slot_t *s, int gone)
{
    pthread_mutex_lock(&P.mu);
    if (gone && s->state == SLOT_LIVE) {    /* the driver no longer has it: nothing to destroy */
        s->state = SLOT_FREE;
        wipe(s->key, sizeof(s->key));
    }
    s->users--;
    pthread_cond_broadcast(&P.cv);
    pthread_mutex_unlock(&P.mu);
}

/*
 * One device request of at most VCRYPTO_MAX_DATA bytes. in and out may be the
 * same buffer. Returns an errno value.
 *
 * Recovery, each at most once per attempt: an unknown session id (the driver
 * was restarted, or a monitor revoked the session) -> a new session; a dead
 * connection, or a driver that gave up on the device and exits -> reconnect.
 * Repeating is safe: a failed request has written no output.
 */
static int request(uint32_t algo, uint32_t op, const uint8_t *key, uint32_t keylen,
                   const uint8_t *iv, uint32_t ivlen, const uint8_t *in, uint8_t *out, uint32_t len)
{
    int rc = EIO;
    for (int attempt = 0; attempt < ATTEMPTS; attempt++) {
        pthread_rwlock_rdlock(&P.conn);
        uint32_t epoch = P.epoch;
        int fd = P.fd;
        slot_t *s = NULL;
        vcrypto_cipher_hdr_t h;
        memset(&h, 0, sizeof(h));
        rc = fd < 0 ? EBADF : pool_get(fd, epoch, algo, op, key, keylen, &s);
        if (rc == EOK) {
            iov_t sv[3], rv[2];
            h.session_id = s->sid;
            h.ivlen = ivlen;
            h.len = len;
            SETIOV(&sv[0], &h, sizeof(h));
            SETIOV(&sv[1], (void *)iv, ivlen);
            SETIOV(&sv[2], (void *)in, len);
            SETIOV(&rv[0], &h, sizeof(h));
            SETIOV(&rv[1], out, len);
            rc = devctlv(fd, DCMD_VCRYPTO_CIPHER, 3, 2, sv, rv, NULL);
            pool_put(s, rc == ENOENT || (rc == EOK && h.status == VIRTIO_INVSESS));
        }
        pthread_rwlock_unlock(&P.conn);

        if (rc == EOK && h.status == 0) return EOK;
        if (rc == ENOENT || (rc == EOK && h.status == VIRTIO_INVSESS)) continue;
        if (rc == EBADF || rc == ESRCH || rc == ETIMEDOUT || rc == EIO) {
            if (conn_renew(epoch) != EOK) return EIO;
            continue;
        }
        return rc != EOK ? rc : EIO;    /* EINVAL, EAGAIN (quota or rate limit), a device error */
    }
    return rc != EOK ? rc : EIO;
}

/* ---- per-session state --------------------------------------------------- */

typedef struct {
    uint32_t    algo;           /* VCRYPTO_CIPHER_* that this algorithm runs on the device */
    uint32_t    op, keylen, ivlen;
    uint8_t     key[VCRYPTO_MAX_KEY];
    uint8_t     iv[BLK];
    /* AES-CMAC */
    uint8_t     k1[BLK], k2[BLK];   /* subkeys of the key above */
    uint8_t     x[BLK];             /* running CBC value */
    uint8_t     last[BLK];          /* held back: the final block is treated differently */
    uint32_t    nlast;
    int         have_subkeys;
} st_t;

static int alg_init(devcrypto_state_ctx_t *sctx)
{
    st_t *st = calloc(1, sizeof(*st));
    if (st == NULL) return ENOMEM;
    st->algo = (uint32_t)(uintptr_t)sctx->alg->extra;
    sctx->data = st;
    return EOK;
}

static void alg_uninit(devcrypto_state_ctx_t *sctx)
{
    if (sctx->data) {
        wipe(sctx->data, sizeof(st_t));
        free(sctx->data);
        sctx->data = NULL;
    }
}

/* ---- ciphers ------------------------------------------------------------- */

static int cipher_init(devcrypto_state_ctx_t *sctx, const uint8_t *key, uint32_t keysize,
                       const uint8_t *iv, uint32_t ivsize, int encrypt)
{
    st_t *st = sctx->data;
    const devcrypto_cipher_params_t *p = &sctx->alg->cipher.params;
    if (key == NULL || keysize < p->minkeysize || keysize > p->maxkeysize || keysize > sizeof(st->key)) return EINVAL;
    if (st->algo == VCRYPTO_CIPHER_AES_XTS ? (keysize != 32 && keysize != 64)
                                           : (keysize != 16 && keysize != 24 && keysize != 32)) return EINVAL;
    if (ivsize != p->ivsize || (ivsize && iv == NULL)) return EINVAL;
    st->op = encrypt ? VCRYPTO_OP_ENCRYPT : VCRYPTO_OP_DECRYPT;
    st->keylen = keysize;
    memcpy(st->key, key, keysize);
    st->ivlen = ivsize;
    if (ivsize) memcpy(st->iv, iv, ivsize);
    return EOK;
}

/* devcrypto calls cipher_init() and then this once for every CIOCCRYPT. */
static int cipher_run(devcrypto_state_ctx_t *sctx, const uint8_t *in, uint32_t insize, uint8_t *out, uint32_t *outsize)
{
    st_t *st = sctx->data;
    if (in == NULL || out == NULL || outsize == NULL || *outsize < insize) return EINVAL;
    if (insize == 0) { *outsize = 0; return EOK; }
    if (st->algo == VCRYPTO_CIPHER_AES_XTS) {
        /* one request is one XTS data unit: it cannot be split */
        if (insize < BLK || insize > VCRYPTO_MAX_DATA) return EINVAL;
    } else if (insize % BLK) {
        return EINVAL;          /* devcrypto ciphers run without padding */
    }
    uint8_t iv[BLK], next[BLK];
    memcpy(iv, st->iv, BLK);
    int chain = st->algo == VCRYPTO_CIPHER_AES_CBC;
    for (uint32_t off = 0; off < insize; ) {
        uint32_t n = insize - off;
        if (n > VCRYPTO_MAX_DATA) n = VCRYPTO_MAX_DATA;
        /* decrypting: the next IV is the last ciphertext block of this piece */
        if (chain && st->op == VCRYPTO_OP_DECRYPT) memcpy(next, in + off + n - BLK, BLK);
        int rc = request(st->algo, st->op, st->key, st->keylen, iv, st->ivlen, in + off, out + off, n);
        if (rc != EOK) return rc;
        if (chain) memcpy(iv, st->op == VCRYPTO_OP_ENCRYPT ? out + off + n - BLK : next, BLK);
        off += n;
    }
    *outsize = insize;
    return EOK;
}

/* ---- AES-CMAC (NIST SP 800-38B, RFC 4493) from device AES-CBC -------------- */

/* multiply by x in GF(2^128), without a branch on the secret top bit */
static void cmac_double(const uint8_t in[BLK], uint8_t out[BLK])
{
    uint8_t carry = (uint8_t)(0u - (in[0] >> 7));
    for (unsigned i = 0; i < BLK - 1; i++) out[i] = (uint8_t)((in[i] << 1) | (in[i + 1] >> 7));
    out[BLK - 1] = (uint8_t)((in[BLK - 1] << 1) ^ (carry & 0x87));
}

static int cmac_cbc(st_t *st, const uint8_t *in, uint8_t *out, uint32_t len)
{
    return request(VCRYPTO_CIPHER_AES_CBC, VCRYPTO_OP_ENCRYPT, st->key, st->keylen, st->x, BLK, in, out, len);
}

/* devcrypto calls init, update and final once each for every CIOCCRYPT. */
static int cmac_init(devcrypto_state_ctx_t *sctx, const uint8_t *key, uint32_t keysize)
{
    st_t *st = sctx->data;
    if (key == NULL || (keysize != 16 && keysize != 24 && keysize != 32)) return EINVAL;
    memset(st->x, 0, BLK);
    st->nlast = 0;
    if (!st->have_subkeys || st->keylen != keysize || !same_key(st->key, key, keysize)) {
        uint8_t zero[BLK] = {0}, l[BLK];
        st->have_subkeys = 0;
        st->keylen = keysize;
        memcpy(st->key, key, keysize);
        int rc = cmac_cbc(st, zero, l, BLK);    /* L = AES_K(0): the first CBC block with a zero IV */
        if (rc != EOK) return rc;
        cmac_double(l, st->k1);
        cmac_double(st->k1, st->k2);
        wipe(l, sizeof(l));
        st->have_subkeys = 1;
    }
    return EOK;
}

static int cmac_update(devcrypto_state_ctx_t *sctx, const uint8_t *data, uint32_t size)
{
    st_t *st = sctx->data;
    if (size == 0) return EOK;
    if (data == NULL) return EINVAL;
    uint64_t total = (uint64_t)st->nlast + size;
    if (total <= BLK) {                     /* could still be the final block */
        memcpy(st->last + st->nlast, data, size);
        st->nlast = (uint32_t)total;
        return EOK;
    }
    /* everything except the final 1..16 bytes goes through CBC now */
    uint64_t run = ((total - 1) / BLK) * BLK;
    uint8_t *tmp = malloc((size_t)run);
    if (tmp == NULL) return ENOMEM;
    memcpy(tmp, st->last, st->nlast);
    memcpy(tmp + st->nlast, data, (size_t)(run - st->nlast));
    int rc = EOK;
    for (uint64_t off = 0; off < run && rc == EOK; ) {
        uint32_t n = (run - off > VCRYPTO_MAX_DATA) ? VCRYPTO_MAX_DATA : (uint32_t)(run - off);
        rc = cmac_cbc(st, tmp + off, tmp + off, n);
        if (rc == EOK) memcpy(st->x, tmp + off + n - BLK, BLK);
        off += n;
    }
    wipe(tmp, (size_t)run);
    free(tmp);
    if (rc != EOK) return rc;
    st->nlast = (uint32_t)(total - run);
    memcpy(st->last, data + (size - st->nlast), st->nlast);
    return EOK;
}

static int cmac_final(devcrypto_state_ctx_t *sctx, uint8_t *mac, uint32_t *size)
{
    st_t *st = sctx->data;
    uint8_t m[BLK], tag[BLK];
    if (mac == NULL || size == NULL || *size < BLK || !st->have_subkeys) return EINVAL;
    const uint8_t *k = st->k1;
    memset(m, 0, BLK);
    memcpy(m, st->last, st->nlast);
    if (st->nlast < BLK) {                  /* incomplete (or empty) final block: pad, use K2 */
        m[st->nlast] = 0x80;
        k = st->k2;
    }
    for (unsigned i = 0; i < BLK; i++) m[i] ^= k[i];
    int rc = cmac_cbc(st, m, tag, BLK);
    wipe(m, sizeof(m));
    if (rc != EOK) return rc;
    memcpy(mac, tag, BLK);
    *size = BLK;
    st->nlast = 0;
    memset(st->x, 0, BLK);
    return EOK;
}

/* ---- registration -------------------------------------------------------- */

#define VC_CIPHER(sym, label, id, valgo, minkey, maxkey, ivlen)                     \
    static const devcrypto_algorithm_t sym = {                                      \
        .name = label, .type = id, .init = alg_init, .uninit = alg_uninit,          \
        .extra = (void *)(uintptr_t)(valgo),                                        \
        .cipher = { .params = { minkey, maxkey, ivlen, BLK },                       \
                    .ops = { cipher_init, cipher_run, cipher_run } },               \
    }

VC_CIPHER(vc_aes_cbc, "aes-cbc (virtio-crypto)", CRYPTO_AES_CBC, VCRYPTO_CIPHER_AES_CBC, 16, 32, BLK);
VC_CIPHER(vc_aes_ecb, "aes-ecb (virtio-crypto)", CRYPTO_AES_ECB, VCRYPTO_CIPHER_AES_ECB, 16, 32, 0);
VC_CIPHER(vc_aes_xts, "aes-xts (virtio-crypto)", CRYPTO_AES_XTS, VCRYPTO_CIPHER_AES_XTS, 32, 64, BLK);

static const devcrypto_algorithm_t vc_aes_cmac = {
    .name = "aes-cmac (virtio-crypto)", .type = CRYPTO_AES_CMAC, .init = alg_init, .uninit = alg_uninit,
    .extra = (void *)(uintptr_t)VCRYPTO_CIPHER_AES_CBC,
    .mac = { .params = { BLK }, .ops = { cmac_init, cmac_update, cmac_final } },
};

static void *g_stock;                               /* the plugin loaded underneath */
static const devcrypto_plugin_ops_t *g_stock_ops;

static int plugin_init(const char *opts);
static void plugin_uninit(void);

devcrypto_plugin_ops_t devcrypto_plugin_ops = {
    .version = DEVCRYPTO_PLUGIN_VERSION,
    .init = plugin_init,
    .uninit = plugin_uninit,
};

/* The cipher algorithms the device offers, as the driver reports them. 0: no driver. */
static uint32_t device_algos(long wait_ms)
{
    for (long waited = 0; ; waited += 50) {
        int fd = open(VCRYPTO_PATH, O_RDWR | O_CLOEXEC);
        if (fd >= 0) {
            vcrypto_info_t inf;
            memset(&inf, 0, sizeof(inf));
            int rc = devctl(fd, DCMD_VCRYPTO_INFO, &inf, sizeof(inf), NULL);
            close(fd);      /* not kept: devcrypto becomes a daemon after plugin_init() */
            return rc == EOK ? inf.cipher_algo_l : 0;
        }
        if (waited >= wait_ms) return 0;
        usleep(50000);
    }
}

static int plugin_init(const char *opts)
{
    long wait_ms = 3000;
    char stack[256] = "devcr-openssl.so";
    char *copy = opts ? strdup(opts) : NULL, *save = NULL;
    for (char *o = copy ? strtok_r(copy, ",", &save) : NULL; o; o = strtok_r(NULL, ",", &save)) {
        while (*o == ' ') o++;
        if (!strncmp(o, "stack=", 6) && o[6] && strlen(o + 6) < sizeof(stack)) strcpy(stack, o + 6);
        else if (!strcmp(o, "nostack")) stack[0] = '\0';
        else if (!strncmp(o, "sessions=", 9)) {
            long n = strtol(o + 9, NULL, 10);
            if (n >= 1 && n <= (long)POOL_MAX) P.nslot = (unsigned)n;
            else devcrypto_warn("vcrypto: sessions=%ld ignored (1..%u)", n, POOL_MAX);
        }
        else if (!strncmp(o, "wait=", 5)) wait_ms = strtol(o + 5, NULL, 10);
        else if (!strcmp(o, "verbose")) P.verbose = 1;
        else if (*o) devcrypto_warn("vcrypto: unknown option '%s'", o);
    }
    free(copy);

    /* the software algorithms first: what is registered later replaces them */
    if (stack[0]) {
        g_stock = dlopen(stack, RTLD_NOW | RTLD_LOCAL);
        const devcrypto_plugin_ops_t *ops = g_stock ? dlsym(g_stock, DEVCRYPTO_PLUGIN_ENTRY_NAME) : NULL;
        if (ops == NULL || ops == &devcrypto_plugin_ops || ops->version != DEVCRYPTO_PLUGIN_VERSION || ops->init == NULL) {
            devcrypto_warn("vcrypto: '%s' not loaded (%s): /dev/crypto offers the device algorithms only",
                           stack, g_stock ? "no usable entry point" : dlerror());
        } else {
            int rc = ops->init(NULL);
            if (rc == EOK) g_stock_ops = ops;
            else devcrypto_warn("vcrypto: '%s' failed to initialise (%d)", stack, rc);
        }
    }

    /* Register what the device offers. Without a driver to ask: AES-CBC, which
       every cipher-capable virtio-crypto device seen so far has, and the CMAC
       built from it; a request then fails cleanly if the device says otherwise. */
    uint32_t have = device_algos(wait_ms);
    if (have == 0) {
        devcrypto_warn("vcrypto: %s not there after %ld ms: offering AES-CBC and AES-CMAC only", VCRYPTO_PATH, wait_ms);
        have = 1u << VCRYPTO_CIPHER_AES_CBC;
    }
    const struct { const devcrypto_algorithm_t *alg; uint32_t needs; const char *tag; } mine[] = {
        { &vc_aes_cbc, VCRYPTO_CIPHER_AES_CBC, " AES-CBC" }, { &vc_aes_ecb, VCRYPTO_CIPHER_AES_ECB, " AES-ECB" },
        { &vc_aes_xts, VCRYPTO_CIPHER_AES_XTS, " AES-XTS" }, { &vc_aes_cmac, VCRYPTO_CIPHER_AES_CBC, " AES-CMAC" },
    };
    char list[64] = "";
    for (unsigned i = 0; i < sizeof(mine) / sizeof(mine[0]); i++) {
        if (!(have & (1u << mine[i].needs))) continue;
        int rc = devcrypto_plugin_register_algorithm(mine[i].alg);
        if (rc != EOK) {
            devcrypto_error("vcrypto: registering '%s' failed (%d)", mine[i].alg->name, rc);
            return rc;
        }
        strlcat(list, mine[i].tag, sizeof(list));
    }
    /* The driver is opened again with the first request, not kept from here:
       devcrypto turns itself into a daemon after this function, and a driver
       that starts later (or restarts) is found the same way. */
    devcrypto_info("vcrypto: on the device (%s):%s; pool of %u device sessions%s%s",
                   VCRYPTO_PATH, list[0] ? list : " nothing", P.nslot,
                   g_stock_ops ? "; software algorithms from " : "", g_stock_ops ? stack : "");
    return EOK;
}

static void plugin_uninit(void)
{
    pthread_rwlock_wrlock(&P.conn);
    pthread_mutex_lock(&P.mu);
    if (P.verbose) {
        devcrypto_info("vcrypto: pool hits %llu, sessions created %llu, replaced %llu, reconnects %llu",
                       (unsigned long long)P.hits, (unsigned long long)P.built,
                       (unsigned long long)P.replaced, (unsigned long long)P.reconnects);
    }
    for (unsigned i = 0; i < POOL_MAX; i++) {
        slot_t *s = &P.slot[i];
        if (s->state == SLOT_LIVE && s->epoch == P.epoch && P.fd >= 0) {
            devctl(P.fd, DCMD_VCRYPTO_SESSION_DESTROY, &s->sid, sizeof(s->sid), NULL);
        }
        wipe(s, sizeof(*s));
    }
    if (P.fd >= 0) { close(P.fd); P.fd = -1; }  /* the driver destroys whatever is left */
    pthread_mutex_unlock(&P.mu);
    pthread_rwlock_unlock(&P.conn);
    if (g_stock_ops && g_stock_ops->uninit) g_stock_ops->uninit();
    if (g_stock) dlclose(g_stock);
    g_stock = NULL;
    g_stock_ops = NULL;
}
