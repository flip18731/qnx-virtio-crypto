/*
 * qcrypto-vcrypto.so - QNX qcrypto plugin that offloads AES to the
 * virtio-crypto device through the devc-vcrypto resource manager.
 *
 * Applications keep using the standard qcrypto API (qcrypto_cipher_request(),
 * ...); /etc/qcrypto.conf decides per program (tag) whether they get this
 * plugin or a software one. The plugin talks to /dev/vcrypto with devctl()
 * (QNX message passing), so a crash of the driver can never corrupt the
 * application, and the plugin transparently reconnects when the driver is
 * restarted.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <devctl.h>
#include <qcrypto/qcrypto.h>
#include <qcrypto/qcrypto_error.h>
#include <qcrypto/qcrypto_plugin.h>
#include "../include/vcrypto.h"

#define BLK 16u

typedef struct {
    int         fd;
    uint64_t    sid;
    int         have_session;
    uint32_t    algo;           /* VCRYPTO_CIPHER_* */
    uint32_t    op;             /* VCRYPTO_OP_* */
    uint32_t    padding;
    uint8_t     key[32];
    uint32_t    keylen;
    uint8_t     iv[BLK];
    uint32_t    ivlen;
    uint8_t     buf[BLK];       /* pending partial / held-back block */
    uint32_t    buflen;
    uint8_t     *scratch;       /* [hdr][iv][data] request buffer */
} vctx_t;

#define SCRATCH_SIZE (sizeof(vcrypto_cipher_hdr_t) + VCRYPTO_MAX_IV + VCRYPTO_MAX_DATA)

/* ---- connection to the driver ----------------------------------------- */

static int dev_open(vctx_t *c)
{
    if (c->fd >= 0) close(c->fd);
    c->fd = open(VCRYPTO_PATH, O_RDWR | O_CLOEXEC);
    return c->fd >= 0 ? EOK : errno;
}

static int dev_session(vctx_t *c)
{
    if (c->have_session) {
        devctl(c->fd, DCMD_VCRYPTO_SESSION_DESTROY, &c->sid, sizeof(c->sid), NULL);
        c->have_session = 0;
    }
    vcrypto_session_t s;
    memset(&s, 0, sizeof(s));
    s.algo = c->algo;
    s.op = c->op;
    s.keylen = c->keylen;
    memcpy(s.key, c->key, c->keylen);
    int rc = devctl(c->fd, DCMD_VCRYPTO_SESSION_CREATE, &s, sizeof(s), NULL);
    qcrypto_memclear(s.key, sizeof(s.key));
    if (rc == EOK) {
        c->sid = s.session_id;
        c->have_session = 1;
    }
    return rc;
}

/* The driver went away (crash/restart): the kernel reports EBADF/ESRCH on the
   stale connection. Reconnect once and recreate the session from our key copy. */
static int reconnect(vctx_t *c)
{
    c->have_session = 0;
    for (int i = 0; i < 50; i++) {          /* up to ~1 s for a restart */
        if (dev_open(c) == EOK && dev_session(c) == EOK) return EOK;
        usleep(20000);
    }
    return EIO;
}

/* One device request of <= VCRYPTO_MAX_DATA bytes, CBC/ECB, with IV chaining */
static int dev_cipher(vctx_t *c, const uint8_t *in, uint8_t *out, uint32_t len)
{
    vcrypto_cipher_hdr_t *h = (vcrypto_cipher_hdr_t *)c->scratch;
    for (int attempt = 0; attempt < 2; attempt++) {
        memset(h, 0, sizeof(*h));
        h->session_id = c->sid;
        h->ivlen = c->ivlen;
        h->len = len;
        memcpy(c->scratch + sizeof(*h), c->iv, c->ivlen);
        memcpy(c->scratch + sizeof(*h) + c->ivlen, in, len);
        int rc = devctl(c->fd, DCMD_VCRYPTO_CIPHER, c->scratch, sizeof(*h) + c->ivlen + len, NULL);
        if ((rc == EBADF || rc == ESRCH || rc == ENOENT) && attempt == 0) {
            if (reconnect(c) != EOK) return QCRYPTO_R_EIO;
            continue;
        }
        if (rc != EOK || h->status != 0) return QCRYPTO_R_ALG_ERROR;
        break;
    }
    const uint8_t *result = c->scratch + sizeof(*h);
    if (c->ivlen) {
        /* CBC chaining: the next IV is the last ciphertext block
           (our output when encrypting, our input when decrypting) */
        const uint8_t *ct = (c->op == VCRYPTO_OP_ENCRYPT) ? result : in;
        memcpy(c->iv, ct + len - BLK, BLK);
    }
    memcpy(out, result, len);
    return QCRYPTO_R_EOK;
}

/* Feed bytes; emits whole blocks, keeps a partial block (and, when decrypting
   with padding, the last full block) in c->buf for final(). */
static int stream(vctx_t *c, const uint8_t *in, size_t insize, uint8_t *out, size_t *outsize)
{
    size_t cap = *outsize, produced = 0;
    int holdback = (c->op == VCRYPTO_OP_DECRYPT && c->padding != QCRYPTO_CIPHER_PADDING_NONE);
    size_t total = c->buflen + insize;
    size_t emit = (total / BLK) * BLK;
    if (holdback && emit == total && emit > 0) emit -= BLK;
    if (cap && emit > cap) return QCRYPTO_R_EOVERFLOW;

    /* complete the pending block first */
    if (c->buflen && emit) {
        size_t need = BLK - c->buflen;
        uint8_t blk[BLK];
        memcpy(blk, c->buf, c->buflen);
        memcpy(blk + c->buflen, in, need);
        int rc = dev_cipher(c, blk, out, BLK);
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
    *outsize = produced;
    return QCRYPTO_R_EOK;
}

/* ---- qcrypto cipher ops ------------------------------------------------ */

static int alg_init(qcrypto_state_ctx_t *sctx)
{
    vctx_t *c = calloc(1, sizeof(*c));
    if (!c) return QCRYPTO_R_ENOMEM;
    c->scratch = malloc(SCRATCH_SIZE);
    if (!c->scratch) { free(c); return QCRYPTO_R_ENOMEM; }
    c->fd = -1;
    if (dev_open(c) != EOK) { free(c->scratch); free(c); return QCRYPTO_R_EIO; }
    sctx->data = c;
    return QCRYPTO_R_EOK;
}

static int alg_uninit(qcrypto_state_ctx_t *sctx)
{
    vctx_t *c = sctx->data;
    if (c) {
        if (c->have_session) devctl(c->fd, DCMD_VCRYPTO_SESSION_DESTROY, &c->sid, sizeof(c->sid), NULL);
        if (c->fd >= 0) close(c->fd);
        qcrypto_memclear(c, sizeof(*c) - sizeof(c->scratch));
        free(c->scratch);
        free(c);
        sctx->data = NULL;
    }
    return QCRYPTO_R_EOK;
}

static int cipher_init(qcrypto_state_ctx_t *sctx, const qcrypto_key_ctx_t *kctx, const qcrypto_cipher_args_t *a)
{
    vctx_t *c = sctx->data;
    const qcrypto_algorithm_t *alg = sctx->alg;
    if (!kctx || kctx->type != QCRYPTO_SYMMETRIC_KEY || kctx->keysize != alg->cipher.params.keysize) {
        return QCRYPTO_R_KEY_INVALID;
    }
    if (!a || (a->action != QCRYPTO_CIPHER_ENCRYPT && a->action != QCRYPTO_CIPHER_DECRYPT)) return QCRYPTO_R_EINVAL;
    if (a->padding >= QCRYPTO_CIPHER_PADDING_MAX) return QCRYPTO_R_ALG_PAD_INVALID;
    c->algo = (uint32_t)(uintptr_t)alg->private;
    c->ivlen = (uint32_t)alg->cipher.params.ivsize;
    if (c->ivlen) {
        if (!a->iv || a->ivsize != c->ivlen) return QCRYPTO_R_ALG_IV_LEN_INVALID;
        memcpy(c->iv, a->iv, c->ivlen);
    }
    c->op = (a->action == QCRYPTO_CIPHER_ENCRYPT) ? VCRYPTO_OP_ENCRYPT : VCRYPTO_OP_DECRYPT;
    /* libqcrypto applies/strips the padding itself (generic layer) and hands
       the plugin block-aligned data, so the device path always runs unpadded */
    c->padding = QCRYPTO_CIPHER_PADDING_NONE;
    c->keylen = (uint32_t)kctx->keysize;
    memcpy(c->key, kctx->key, c->keylen);
    c->buflen = 0;
    int rc = dev_session(c);
    if (rc == EBADF || rc == ESRCH) rc = reconnect(c);
    return rc == EOK ? QCRYPTO_R_EOK : (rc == ENOTSUP ? QCRYPTO_R_ALG_ENOTSUP : QCRYPTO_R_EIO);
}

static int cipher_update(qcrypto_state_ctx_t *sctx, const uint8_t *in, size_t insize, uint8_t *out, size_t *outsize)
{
    if (!sctx->data || !outsize || (insize && !in)) return QCRYPTO_R_EINVAL;
    return stream(sctx->data, in, insize, out, outsize);
}

static int cipher_final(qcrypto_state_ctx_t *sctx, uint8_t *out, size_t *outsize)
{
    vctx_t *c = sctx->data;
    if (!c || !outsize) return QCRYPTO_R_EINVAL;
    size_t cap = *outsize;
    *outsize = 0;
    if (c->padding == QCRYPTO_CIPHER_PADDING_NONE) {
        return c->buflen == 0 ? QCRYPTO_R_EOK : QCRYPTO_R_ALG_INVALID_STATE;
    }
    uint8_t blk[BLK];
    if (c->op == VCRYPTO_OP_ENCRYPT) {
        uint32_t n = c->buflen;
        memcpy(blk, c->buf, n);
        if (c->padding == QCRYPTO_CIPHER_PADDING_PKCS7) {
            memset(blk + n, (int)(BLK - n), BLK - n);
        } else {                                    /* ISO 7816-4 */
            blk[n] = 0x80;
            memset(blk + n + 1, 0, BLK - n - 1);
        }
        if (cap && cap < BLK) return QCRYPTO_R_EOVERFLOW;
        int rc = dev_cipher(c, blk, out, BLK);
        c->buflen = 0;
        if (rc) return rc;
        *outsize = BLK;
        return QCRYPTO_R_EOK;
    }
    if (c->buflen != BLK) return QCRYPTO_R_ALG_PAD_INVALID;
    int rc = dev_cipher(c, c->buf, blk, BLK);
    c->buflen = 0;
    if (rc) return rc;
    uint32_t keep;
    if (c->padding == QCRYPTO_CIPHER_PADDING_PKCS7) {
        uint8_t p = blk[BLK - 1];
        if (p == 0 || p > BLK) return QCRYPTO_R_ALG_PAD_INVALID;
        for (uint32_t i = BLK - p; i < BLK; i++) if (blk[i] != p) return QCRYPTO_R_ALG_PAD_INVALID;
        keep = BLK - p;
    } else {
        int i = BLK - 1;
        while (i >= 0 && blk[i] == 0) i--;
        if (i < 0 || blk[i] != 0x80) return QCRYPTO_R_ALG_PAD_INVALID;
        keep = (uint32_t)i;
    }
    if (cap && cap < keep) return QCRYPTO_R_EOVERFLOW;
    memcpy(out, blk, keep);
    *outsize = keep;
    return QCRYPTO_R_EOK;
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
