/*
 * qcrypto-vcrypto.so - QNX qcrypto plugin that offloads AES to the
 * virtio-crypto device through the devc-vcrypto resource manager.
 *
 * Applications keep using the standard qcrypto API (qcrypto_cipher_request(),
 * ...); /etc/qcrypto.conf decides per program (tag) whether they get this
 * plugin or a software one. The plugin talks to /dev/vcrypto with devctlv()
 * (QNX message passing), so a crash of the driver can never corrupt the
 * application, and the plugin transparently reconnects when the driver is
 * restarted.
 *
 * Build option VCRYPTO_NO_KEY_CACHE (make PLUGIN_NO_KEY_CACHE=1): the plugin
 * then keeps no copy of the key after the session is created. The price is
 * that a driver restart is no longer transparent: the next request fails with
 * QCRYPTO_R_EIO and the application has to re-initialise the context with its
 * key. Re-initialising with the same key also always creates a new session.
 *
 * Padding: libqcrypto applies and strips PKCS#7 / ISO 7816-4 padding in its
 * generic layer and hands the plugin block-aligned data, so this plugin only
 * ever runs the raw block cipher.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <devctl.h>
#include <sys/uio.h>
#include <qcrypto/qcrypto.h>
#include <qcrypto/qcrypto_error.h>
#include <qcrypto/qcrypto_plugin.h>
#include "../include/vcrypto.h"

#define BLK 16u
#define AES_MAX_KEY 32u

typedef struct {
    int         fd;
    uint64_t    sid;
    int         have_session;
    uint32_t    algo;           /* VCRYPTO_CIPHER_* */
    uint32_t    op;             /* VCRYPTO_OP_* */
#ifndef VCRYPTO_NO_KEY_CACHE
    uint8_t     key[AES_MAX_KEY]; /* kept to re-create the session after a driver restart */
#endif
    uint32_t    keylen;
    uint8_t     iv[BLK];        /* running CBC chaining value */
    uint32_t    ivlen;
    uint8_t     buf[BLK];       /* pending partial block */
    uint32_t    buflen;
} vctx_t;

/* ---- connection to the driver ----------------------------------------- */

static int dev_open(vctx_t *c)
{
    if (c->fd >= 0) close(c->fd);
    c->fd = open(VCRYPTO_PATH, O_RDWR | O_CLOEXEC);
    return c->fd >= 0 ? EOK : errno;
}

static void dev_session_drop(vctx_t *c)
{
    if (c->have_session) {
        devctl(c->fd, DCMD_VCRYPTO_SESSION_DESTROY, &c->sid, sizeof(c->sid), NULL);
        c->have_session = 0;
    }
}

static int dev_session(vctx_t *c, const uint8_t *key)
{
    dev_session_drop(c);
    vcrypto_session_t s;
    memset(&s, 0, sizeof(s));
    s.algo = c->algo;
    s.op = c->op;
    s.keylen = c->keylen;
    memcpy(s.key, key, c->keylen);
    int rc = devctl(c->fd, DCMD_VCRYPTO_SESSION_CREATE, &s, sizeof(s), NULL);
    qcrypto_memclear(s.key, sizeof(s.key));
    if (rc == EOK) {
        c->sid = s.session_id;
        c->have_session = 1;
    }
    return rc;
}

/* The driver went away (crash/restart): the kernel reports EBADF/ESRCH on the
   stale connection, a restarted driver ENOENT for the old session id.
   Reconnect and recreate the session from the given key. */
static int reconnect(vctx_t *c, const uint8_t *key)
{
    c->have_session = 0;
    for (int i = 0; i < 150; i++) {         /* up to ~3 s for a restart */
        if (dev_open(c) == EOK && dev_session(c, key) == EOK) return EOK;
        usleep(20000);
    }
    return EIO;
}

#ifndef VCRYPTO_NO_KEY_CACHE
/* constant-time comparison: key material must not leak through timing */
static int ct_equal(const uint8_t *a, const uint8_t *b, size_t n)
{
    uint8_t d = 0;
    for (size_t i = 0; i < n; i++) d |= (uint8_t)(a[i] ^ b[i]);
    return d == 0;
}
#endif

static int is_stale(int rc)
{
    return rc == EBADF || rc == ESRCH || rc == ENOENT;
}

/* the driver gave up on the device (it exits and is restarted) or the device
   forgot our session: worth one reconnect + retry. Retrying is safe because
   a failed request changes neither the IV nor the output buffer. */
static int retryable(int rc, int vstatus)
{
    return is_stale(rc) || rc == ETIMEDOUT || rc == EIO || (rc == EOK && vstatus == 4 /* INVSESS */);
}

/*
 * One device request of <= VCRYPTO_MAX_DATA bytes, CBC/ECB, with IV chaining.
 * No marshalling copy in the plugin: devctlv() gathers [header][iv][in] straight
 * from the caller's buffers and scatters the reply into [header][out].
 * in and out may be the same buffer.
 */
static int dev_cipher(vctx_t *c, const uint8_t *in, uint8_t *out, uint32_t len)
{
    uint8_t next_iv[BLK];
    /* decrypting: the next IV is the last ciphertext (input) block, save it
       before the reply can overwrite it in place */
    if (c->ivlen && c->op == VCRYPTO_OP_DECRYPT) memcpy(next_iv, in + len - BLK, BLK);

    vcrypto_cipher_hdr_t h;
    for (int attempt = 0; ; attempt++) {
        memset(&h, 0, sizeof(h));
        h.session_id = c->sid;
        h.ivlen = c->ivlen;
        h.len = len;
        iov_t sv[3], rv[2];
        SETIOV(&sv[0], &h, sizeof(h));
        SETIOV(&sv[1], c->iv, c->ivlen);
        SETIOV(&sv[2], (void *)in, len);
        SETIOV(&rv[0], &h, sizeof(h));
        SETIOV(&rv[1], out, len);
        int rc = devctlv(c->fd, DCMD_VCRYPTO_CIPHER, 3, 2, sv, rv, NULL);
        if (retryable(rc, h.status) && attempt == 0) {
#ifdef VCRYPTO_NO_KEY_CACHE
            /* no key copy: the session cannot be re-created here; the
               application must call init again with its key */
            c->have_session = 0;
            return QCRYPTO_R_EIO;
#else
            if (reconnect(c, c->key) != EOK) return QCRYPTO_R_EIO;
            continue;
#endif
        }
        if (rc != EOK || h.status != 0) return QCRYPTO_R_ALG_ERROR;
        break;
    }
    if (c->ivlen) {
        memcpy(c->iv, (c->op == VCRYPTO_OP_ENCRYPT) ? out + len - BLK : next_iv, BLK);
    }
    return QCRYPTO_R_EOK;
}

/* Feed bytes; emits whole blocks, keeps a partial block in c->buf. */
static int stream_buf(vctx_t *c, const uint8_t *in, size_t insize, uint8_t *out, size_t emit)
{
    size_t produced = 0;
    /* complete the pending block first */
    if (c->buflen && emit) {
        size_t need = BLK - c->buflen;
        uint8_t blk[BLK];
        memcpy(blk, c->buf, c->buflen);
        memcpy(blk + c->buflen, in, need);
        int rc = dev_cipher(c, blk, out, BLK);
        qcrypto_memclear(blk, sizeof(blk));
        if (rc) return rc;
        in += need; insize -= need; produced += BLK; c->buflen = 0;
    }
    while (produced < emit) {
        size_t n = emit - produced;
        if (n > VCRYPTO_MAX_DATA) n = VCRYPTO_MAX_DATA;
        int rc = dev_cipher(c, in, out + produced, (uint32_t)n);
        if (rc) return rc;
        in += n; insize -= n; produced += n;
    }
    memcpy(c->buf + c->buflen, in, insize);
    c->buflen += (uint32_t)insize;
    return QCRYPTO_R_EOK;
}

static int stream(vctx_t *c, const uint8_t *in, size_t insize, uint8_t *out, size_t *outsize)
{
    /* *outsize is the output capacity on entry; callers that pass 0 promise
       "at least insize + one block", as for the other qcrypto plugins */
    size_t cap = *outsize;
    size_t emit = ((c->buflen + insize) / BLK) * BLK;
    if (cap && emit > cap) return QCRYPTO_R_EOVERFLOW;

    /* Exactly in place with no pending bytes is safe: each request reads its
       input before its reply overwrites it. Any other overlap (or in place
       with a pending partial block, where output runs ahead of input) would
       overwrite input that has not been read yet: work from a copy. */
    int rc;
    int overlap = emit && in < out + emit && out < in + insize;
    if (overlap && !(in == out && c->buflen == 0)) {
        uint8_t *tmp = malloc(insize);
        if (!tmp) return QCRYPTO_R_ENOMEM;
        memcpy(tmp, in, insize);
        rc = stream_buf(c, tmp, insize, out, emit);
        qcrypto_memclear(tmp, insize);
        free(tmp);
    } else {
        rc = stream_buf(c, in, insize, out, emit);
    }
    if (rc == QCRYPTO_R_EOK) *outsize = emit;
    return rc;
}

/* ---- qcrypto cipher ops ------------------------------------------------ */

static int alg_init(qcrypto_state_ctx_t *sctx)
{
    vctx_t *c = calloc(1, sizeof(*c));
    if (!c) return QCRYPTO_R_ENOMEM;
    c->fd = -1;
    if (dev_open(c) != EOK) { free(c); return QCRYPTO_R_EIO; }
    sctx->data = c;
    return QCRYPTO_R_EOK;
}

static int alg_uninit(qcrypto_state_ctx_t *sctx)
{
    vctx_t *c = sctx->data;
    if (c) {
        dev_session_drop(c);
        if (c->fd >= 0) close(c->fd);
        qcrypto_memclear(c, sizeof(*c));
        free(c);
        sctx->data = NULL;
    }
    return QCRYPTO_R_EOK;
}

static int cipher_init(qcrypto_state_ctx_t *sctx, const qcrypto_key_ctx_t *kctx, const qcrypto_cipher_args_t *a)
{
    vctx_t *c = sctx->data;
    const qcrypto_algorithm_t *alg = sctx->alg;
    if (!c) return QCRYPTO_R_EINVAL;
    if (!kctx || kctx->type != QCRYPTO_SYMMETRIC_KEY || kctx->keysize != alg->cipher.params.keysize ||
        kctx->keysize > AES_MAX_KEY) {
        return QCRYPTO_R_KEY_INVALID;
    }
    if (!a || (a->action != QCRYPTO_CIPHER_ENCRYPT && a->action != QCRYPTO_CIPHER_DECRYPT)) return QCRYPTO_R_EINVAL;
    if (a->padding >= QCRYPTO_CIPHER_PADDING_MAX) return QCRYPTO_R_ALG_PAD_INVALID;
    uint32_t ivlen = (uint32_t)alg->cipher.params.ivsize;
    if (ivlen && (!a->iv || a->ivsize != ivlen)) return QCRYPTO_R_ALG_IV_LEN_INVALID;

    uint32_t algo = (uint32_t)(uintptr_t)alg->private;
    uint32_t op = (a->action == QCRYPTO_CIPHER_ENCRYPT) ? VCRYPTO_OP_ENCRYPT : VCRYPTO_OP_DECRYPT;
    uint32_t keylen = (uint32_t)kctx->keysize;
    /* re-initialising with the same key and direction (a new message, new IV)
       keeps the device session: saves two control-queue round trips */
#ifdef VCRYPTO_NO_KEY_CACHE
    int reuse = 0;
#else
    int reuse = c->have_session && c->algo == algo && c->op == op && c->keylen == keylen &&
                ct_equal(c->key, kctx->key, keylen);
    memcpy(c->key, kctx->key, keylen);
#endif
    c->algo = algo;
    c->op = op;
    c->keylen = keylen;
    c->ivlen = ivlen;
    if (ivlen) memcpy(c->iv, a->iv, ivlen);
    qcrypto_memclear(c->buf, sizeof(c->buf));
    c->buflen = 0;
    if (reuse) return QCRYPTO_R_EOK;

    int rc = dev_session(c, kctx->key);
    if (is_stale(rc)) rc = reconnect(c, kctx->key);
    return rc == EOK ? QCRYPTO_R_EOK : (rc == ENOTSUP ? QCRYPTO_R_ALG_ENOTSUP : QCRYPTO_R_EIO);
}

static int cipher_update(qcrypto_state_ctx_t *sctx, const uint8_t *in, size_t insize, uint8_t *out, size_t *outsize)
{
    if (!sctx->data || !outsize || (insize && !in)) return QCRYPTO_R_EINVAL;
    return stream(sctx->data, in, insize, out, outsize);
}

static int cipher_final(qcrypto_state_ctx_t *sctx, uint8_t *out, size_t *outsize)
{
    (void)out;
    vctx_t *c = sctx->data;
    if (!c || !outsize) return QCRYPTO_R_EINVAL;
    *outsize = 0;
    /* block-aligned by contract (padding is done by libqcrypto) */
    return c->buflen == 0 ? QCRYPTO_R_EOK : QCRYPTO_R_ALG_INVALID_STATE;
}

/* ---- registration ------------------------------------------------------ */

#define AES(nm, ksz, ivsz, vid) { \
    .name = nm, .type = QCRYPTO_CIPHER_TYPE, \
    .cipher = { .params = { .keysize = ksz, .ivsize = ivsz, .tagsize = 0, .blocksize = BLK }, \
                .ops = { .init = cipher_init, .encrypt = cipher_update, .decrypt = cipher_update, \
                         .aad = NULL, .get_tag = NULL, .final = cipher_final } }, \
    .init = alg_init, .uninit = alg_uninit, .private = (void *)(uintptr_t)(vid) }

static const qcrypto_algorithm_t algs[] = {
    AES("aes-128-cbc", 16, 16, VCRYPTO_CIPHER_AES_CBC),
    AES("aes-192-cbc", 24, 16, VCRYPTO_CIPHER_AES_CBC),
    AES("aes-256-cbc", 32, 16, VCRYPTO_CIPHER_AES_CBC),
    AES("aes-128-ecb", 16, 0,  VCRYPTO_CIPHER_AES_ECB),
    AES("aes-192-ecb", 24, 0,  VCRYPTO_CIPHER_AES_ECB),
    AES("aes-256-ecb", 32, 0,  VCRYPTO_CIPHER_AES_ECB),
};

static int plugin_init(void)
{
    /* Register only what the device actually offers; if the driver is not
       running, register nothing so qcrypto falls through to the next plugin. */
    int fd = open(VCRYPTO_PATH, O_RDWR | O_CLOEXEC);
    if (fd < 0) return QCRYPTO_R_EOK;
    vcrypto_info_t inf;
    int rc = devctl(fd, DCMD_VCRYPTO_INFO, &inf, sizeof(inf), NULL);
    close(fd);
    if (rc != EOK) return QCRYPTO_R_EOK;
    for (unsigned i = 0; i < sizeof(algs) / sizeof(algs[0]); i++) {
        uint32_t id = (uint32_t)(uintptr_t)algs[i].private;
        if (inf.cipher_algo_l & (1u << id)) {
            int r = register_algorithm(&algs[i]);
            if (r != QCRYPTO_R_EOK) return r;
        }
    }
    return QCRYPTO_R_EOK;
}

static void plugin_uninit(void) {}

static const char *plugin_desc(void)
{
    return "virtio-crypto hardware offload via /dev/vcrypto (devc-vcrypto)";
}

const qcrypto_plugin_ops_t qcrypto_plugin_ops = {
    .version = QCRYPTO_PLUGIN_VERSION,
    .init = plugin_init,
    .uninit = plugin_uninit,
    .get_desc = plugin_desc,
};
