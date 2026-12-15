/*
 * vcdevcr - checks the /dev/crypto front door: the QNX devcrypto service with
 * devcrypto-vcrypto.so loaded. A plain cryptodev client (ioctl CIOCGSESSION,
 * CIOCCRYPT, CIOCFSESSION through libdevcr-ioctl), no project API in the
 * requests. OpenSSL in this process is the reference for every result, and
 * the driver's own request counter (/dev/vcrypto) shows where the work was
 * done: it must move for the device algorithms and stand still for the
 * software algorithms of the plugin underneath.
 *
 *   vcdevcr probe            which cryptodev algorithms the running service offers
 *   vcdevcr kat              known answers: NIST SP 800-38A (AES-CBC, AES-ECB),
 *                            RFC 4493 (AES-CMAC), FIPS 180-4 and RFC 4231
 *                            (SHA-256 and HMAC-SHA-256 from the plugin underneath)
 *   vcdevcr cross [N]        N random requests per algorithm against OpenSSL
 *   vcdevcr churn [K]        K sessions with K keys, open at once and used in
 *                            turn: more than the plugin's pool and more than the
 *                            driver's quota for one process
 *   vcdevcr threads [T] [N]  T threads, N round trips each, every thread its own key
 *   vcdevcr loop [N] [MS]    N AES-CBC round trips, MS ms apart (for the restart scene)
 *   vcdevcr all              kat, cross 200, churn 100, threads 4 50
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <devctl.h>
#include <sys/ioctl.h>
#include <crypto/cryptodev.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include "../include/vcrypto.h"

#define BLK 16u

static int g_fd = -1;       /* /dev/crypto */
static int g_vfd = -1;      /* /dev/vcrypto, read-only use: the driver's counters */
static int g_fail, g_checks;

static void check(int ok, const char *what)
{
    g_checks++;
    if (!ok) g_fail++;
    printf("  %-58s %s\n", what, ok ? "ok" : "FAIL");
}

static void skipped(const char *what)
{
    printf("  %-58s skipped: not offered by this device\n", what);
}

static int hex2bin(const char *h, uint8_t *b)
{
    int n = 0;
    for (; h[0] && h[1]; h += 2) {
        unsigned v;
        sscanf(h, "%2x", &v);
        b[n++] = (uint8_t)v;
    }
    return n;
}

/* requests the virtio device has completed so far, as the driver counts them */
static uint64_t device_requests(void)
{
    vcrypto_info_t inf;
    memset(&inf, 0, sizeof(inf));
    if (g_vfd < 0) g_vfd = open(VCRYPTO_PATH, O_RDONLY);
    if (g_vfd >= 0 && devctl(g_vfd, DCMD_VCRYPTO_INFO, &inf, sizeof(inf), NULL) != EOK) {
        close(g_vfd);       /* the driver was restarted: a new connection next time */
        g_vfd = -1;
    }
    return inf.requests;
}

/* ---- cryptodev client ---------------------------------------------------- */

static int ses_open(uint32_t cipher, uint32_t mac, const uint8_t *key, uint32_t keylen, uint64_t *ses)
{
    struct session_op so;
    memset(&so, 0, sizeof(so));
    so.cipher = cipher;
    so.mac = mac;
    if (cipher) { so.key = (uint8_t *)key; so.keylen = keylen; }
    else { so.mackey = (uint8_t *)key; so.mackeylen = keylen; }
    if (ioctl(g_fd, CIOCGSESSION, &so) == -1) return errno ? errno : EIO;
    *ses = so.ses;
    return EOK;
}

static void ses_close(uint64_t ses)
{
    ioctl(g_fd, CIOCFSESSION, &ses);
}

/* The plugin registers only what the device offers (QEMU's built-in backend: AES-CBC). */
static int offered(uint32_t cipher)
{
    uint8_t key[64] = {1};
    uint64_t ses;
    int rc = ses_open(cipher, 0, key, cipher == CRYPTO_AES_XTS ? 32 : 16, &ses);
    if (rc == EOK) ses_close(ses);
    return rc == EOK;
}

static int ses_crypt(uint64_t ses, int op, const uint8_t *iv, const uint8_t *src, uint8_t *dst, uint32_t len, uint8_t *mac)
{
    struct crypt_op co;
    memset(&co, 0, sizeof(co));
    co.ses = ses;
    co.op = (uint16_t)op;
    co.len = len;
    co.src = (uint8_t *)src;
    co.dst = dst;
    co.iv = (uint8_t *)iv;
    co.mac = mac;
    if (ioctl(g_fd, CIOCCRYPT, &co) == -1) return errno ? errno : EIO;
    return EOK;
}

/* one cipher request on a session of its own */
static int dc_cipher(uint32_t id, int op, const uint8_t *key, uint32_t keylen, const uint8_t *iv,
                     const uint8_t *in, uint8_t *out, uint32_t len)
{
    uint64_t ses;
    int rc = ses_open(id, 0, key, keylen, &ses);
    if (rc != EOK) return rc;
    rc = ses_crypt(ses, op, iv, in, out, len, NULL);
    ses_close(ses);
    return rc;
}

static int dc_mac(uint32_t id, const uint8_t *key, uint32_t keylen, const uint8_t *in, uint32_t len, uint8_t *mac)
{
    uint64_t ses;
    int rc = ses_open(0, id, key, keylen, &ses);
    if (rc != EOK) return rc;
    rc = ses_crypt(ses, COP_ENCRYPT, NULL, in, NULL, len, mac);
    ses_close(ses);
    return rc;
}

/* ---- OpenSSL reference --------------------------------------------------- */

static const char *ossl_name(uint32_t id, uint32_t keylen, char *buf, size_t n)
{
    const char *mode = id == CRYPTO_AES_CBC ? "cbc" : id == CRYPTO_AES_ECB ? "ecb" : "xts";
    snprintf(buf, n, "aes-%u-%s", (id == CRYPTO_AES_XTS ? keylen / 2 : keylen) * 8, mode);
    return buf;
}

static int ossl_cipher(uint32_t id, int enc, const uint8_t *key, uint32_t keylen, const uint8_t *iv,
                       const uint8_t *in, uint8_t *out, uint32_t len)
{
    char name[24];
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    int n1 = 0, n2 = 0;
    int ok = c && EVP_CipherInit_ex(c, EVP_get_cipherbyname(ossl_name(id, keylen, name, sizeof(name))), NULL, key, iv, enc) &&
             EVP_CIPHER_CTX_set_padding(c, 0) && EVP_CipherUpdate(c, out, &n1, in, (int)len) &&
             EVP_CipherFinal_ex(c, out + n1, &n2) && (uint32_t)(n1 + n2) == len;
    EVP_CIPHER_CTX_free(c);
    return ok ? EOK : EIO;
}

static int ossl_cmac(const uint8_t *key, uint32_t keylen, const uint8_t *in, size_t len, uint8_t tag[BLK])
{
    char cipher[16];
    snprintf(cipher, sizeof(cipher), "AES-%u-CBC", keylen * 8);
    OSSL_PARAM p[] = { OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_CIPHER, cipher, 0), OSSL_PARAM_construct_end() };
    EVP_MAC *mac = EVP_MAC_fetch(NULL, "CMAC", NULL);
    EVP_MAC_CTX *ctx = mac ? EVP_MAC_CTX_new(mac) : NULL;
    size_t ol = 0;
    int ok = ctx && EVP_MAC_init(ctx, key, keylen, p) && EVP_MAC_update(ctx, in, len) &&
             EVP_MAC_final(ctx, tag, &ol, BLK) && ol == BLK;
    EVP_MAC_CTX_free(ctx);
    EVP_MAC_free(mac);
    return ok ? EOK : EIO;
}

/* ---- probe --------------------------------------------------------------- */

static void probe(void)
{
    static const struct { uint32_t id; const char *name; int mac; uint32_t keylen; } A[] = {
        { CRYPTO_AES_CBC, "CRYPTO_AES_CBC", 0, 16 }, { CRYPTO_AES_ECB, "CRYPTO_AES_ECB", 0, 16 },
        { CRYPTO_AES_XTS, "CRYPTO_AES_XTS", 0, 32 }, { CRYPTO_AES_CTR, "CRYPTO_AES_CTR", 0, 16 },
        { CRYPTO_AES_GCM, "CRYPTO_AES_GCM", 0, 16 }, { CRYPTO_AES_CCM, "CRYPTO_AES_CCM", 0, 16 },
        { CRYPTO_AES_CMAC, "CRYPTO_AES_CMAC", 1, 16 },
        { CRYPTO_MD5, "CRYPTO_MD5", 1, 0 }, { CRYPTO_SHA1, "CRYPTO_SHA1", 1, 0 },
        { CRYPTO_SHA2_224, "CRYPTO_SHA2_224", 1, 0 }, { CRYPTO_SHA2_256, "CRYPTO_SHA2_256", 1, 0 },
        { CRYPTO_SHA2_384, "CRYPTO_SHA2_384", 1, 0 }, { CRYPTO_SHA2_512, "CRYPTO_SHA2_512", 1, 0 },
        { CRYPTO_SHA1_HMAC, "CRYPTO_SHA1_HMAC", 1, 20 }, { CRYPTO_SHA2_256_HMAC, "CRYPTO_SHA2_256_HMAC", 1, 32 },
        { CRYPTO_SHA2_384_HMAC, "CRYPTO_SHA2_384_HMAC", 1, 48 }, { CRYPTO_SHA2_512_HMAC, "CRYPTO_SHA2_512_HMAC", 1, 64 },
    };
    uint8_t key[64];
    RAND_bytes(key, sizeof(key));
    printf("cryptodev algorithms offered by /dev/crypto:\n");
    for (unsigned i = 0; i < sizeof(A) / sizeof(A[0]); i++) {
        uint64_t ses = 0;
        int rc = A[i].mac ? ses_open(0, A[i].id, key, A[i].keylen, &ses) : ses_open(A[i].id, 0, key, A[i].keylen, &ses);
        printf("  %2u %-22s %s%s\n", (unsigned)A[i].id, A[i].name, rc == EOK ? "yes" : "no  ", rc == EOK ? "" : strerror(rc));
        if (rc == EOK) ses_close(ses);
    }
}

/* ---- known answers ------------------------------------------------------- */

static void kat(void)
{
    static const char *PT = "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51"
                            "30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710";
    static const struct { const char *what; uint32_t id; const char *key, *iv, *ct; } C[] = {
        { "AES-128-CBC  SP 800-38A F.2.1/F.2.2", CRYPTO_AES_CBC, "2b7e151628aed2a6abf7158809cf4f3c",
          "000102030405060708090a0b0c0d0e0f",
          "7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b2"
          "73bed6b8e3c1743b7116e69e222295163ff1caa1681fac09120eca307586e1a7" },
        { "AES-192-CBC  SP 800-38A F.2.3/F.2.4", CRYPTO_AES_CBC, "8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b",
          "000102030405060708090a0b0c0d0e0f",
          "4f021db243bc633d7178183a9fa071e8b4d9ada9ad7dedf4e5e738763f69145a"
          "571b242012fb7ae07fa9baac3df102e008b0e27988598881d920a9e64f5615cd" },
        { "AES-256-CBC  SP 800-38A F.2.5/F.2.6", CRYPTO_AES_CBC,
          "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4", "000102030405060708090a0b0c0d0e0f",
          "f58c4c04d6e5f1ba779eabfb5f7bfbd69cfc4e967edb808d679f777bc6702c7d"
          "39f23369a9d9bacfa530e26304231461b2eb05e2c39be9fcda6c19078c6a9d1b" },
        { "AES-128-ECB  SP 800-38A F.1.1/F.1.2", CRYPTO_AES_ECB, "2b7e151628aed2a6abf7158809cf4f3c", "",
          "3ad77bb40d7a3660a89ecaf32466ef97f5d3d58503b9699de785895a96fdbaaf"
          "43b1cd7f598ece23881b00e3ed0306887b0c785e27e8ad3f8223207104725dd4" },
        { "AES-256-ECB  SP 800-38A F.1.5/F.1.6", CRYPTO_AES_ECB,
          "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4", "",
          "f3eed1bdb5d2a03c064b5a7e3db181f8591ccb10d410ed26dc5ba74a31362870"
          "b6ed21b99ca6f4f9f153e7b1beafed1d23304b7a39f9f3ff067d8d8f9e24ecc7" },
    };
    uint8_t pt[64], key[64], iv[16], ct[64], out[64], mac[64];
    hex2bin(PT, pt);

    printf("known answers through /dev/crypto\n");
    uint64_t before = device_requests(), expect = 0;
    for (unsigned i = 0; i < sizeof(C) / sizeof(C[0]); i++) {
        if (!offered(C[i].id)) { skipped(C[i].what); continue; }
        expect += 2;
        uint32_t kl = (uint32_t)hex2bin(C[i].key, key);
        memset(iv, 0, sizeof(iv));
        hex2bin(C[i].iv, iv);
        hex2bin(C[i].ct, ct);
        memset(out, 0, sizeof(out));
        int rc = dc_cipher(C[i].id, COP_ENCRYPT, key, kl, iv, pt, out, 64);
        int ok = rc == EOK && memcmp(out, ct, 64) == 0;
        memset(out, 0, sizeof(out));
        rc = dc_cipher(C[i].id, COP_DECRYPT, key, kl, iv, ct, out, 64);
        check(ok && rc == EOK && memcmp(out, pt, 64) == 0, C[i].what);
    }
    /* RFC 4493: one key, messages of 0, 16, 40 and 64 bytes */
    static const struct { uint32_t len; const char *tag; } M[] = {
        { 0, "bb1d6929e95937287fa37d129b756746" }, { 16, "070a16b46b4d4144f79bdd9dd04a287c" },
        { 40, "dfa66747de9ae63030ca32611497c827" }, { 64, "51f0bebf7e3b9d92fc49741779363cfe" },
    };
    hex2bin("2b7e151628aed2a6abf7158809cf4f3c", key);
    for (unsigned i = 0; i < sizeof(M) / sizeof(M[0]); i++) {
        char what[64];
        uint8_t want[BLK];
        hex2bin(M[i].tag, want);
        memset(mac, 0, sizeof(mac));
        int rc = dc_mac(CRYPTO_AES_CMAC, key, 16, pt, M[i].len, mac);
        snprintf(what, sizeof(what), "AES-CMAC     RFC 4493, %u-byte message", (unsigned)M[i].len);
        check(rc == EOK && memcmp(mac, want, BLK) == 0, what);
    }
    uint64_t dev = device_requests() - before;
    /* CMAC: one request for the subkeys, one for the blocks before the final one (if any), one for the tag */
    expect += 2 + 2 + 3 + 3;
    char line[96];
    snprintf(line, sizeof(line), "the device did the AES: driver counted +%llu, expected %llu",
             (unsigned long long)dev, (unsigned long long)expect);
    check(g_vfd < 0 || dev == expect, line);

    /* the software algorithms of the plugin underneath are still there */
    before = device_requests();
    uint8_t want[32];
    hex2bin("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", want);
    memset(mac, 0, sizeof(mac));
    int rc = dc_mac(CRYPTO_SHA2_256, NULL, 0, (const uint8_t *)"abc", 3, mac);
    check(rc == EOK && memcmp(mac, want, 32) == 0, "SHA-256      FIPS 180-4 \"abc\" (stock plugin)");
    hex2bin("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843", want);
    memset(mac, 0, sizeof(mac));
    rc = dc_mac(CRYPTO_SHA2_256_HMAC, (const uint8_t *)"Jefe", 4, (const uint8_t *)"what do ya want for nothing?", 28, mac);
    check(rc == EOK && memcmp(mac, want, 32) == 0, "HMAC-SHA-256 RFC 4231 case 2 (stock plugin)");
    dev = device_requests() - before;
    check(g_vfd < 0 || dev == 0, "those two stayed in software (driver counter did not move)");
}

/* ---- random cross-check against OpenSSL ---------------------------------- */

static void cross(int n)
{
    static const uint32_t IDS[] = { CRYPTO_AES_CBC, CRYPTO_AES_ECB, CRYPTO_AES_XTS };
    static const uint32_t KL[] = { 16, 24, 32 };
    const uint32_t cap = 5 * VCRYPTO_MAX_DATA / 4;      /* 80 KiB: more than one driver request */
    uint8_t *pt = malloc(cap), *ct = malloc(cap), *ref = malloc(cap), *back = malloc(cap);
    uint8_t key[64], iv[BLK], tag[64], rtag[BLK];
    if (!pt || !ct || !ref || !back) { printf("out of memory\n"); g_fail++; return; }

    printf("random requests against OpenSSL, %d per algorithm\n", n);
    uint64_t before = device_requests();
    for (unsigned a = 0; a < 3; a++) {
        int bad = 0, big = 0;
        if (!offered(IDS[a])) { skipped(a == 1 ? "AES-ECB" : "AES-XTS"); continue; }
        for (int i = 0; i < n && !bad; i++) {
            uint32_t r;
            RAND_bytes((uint8_t *)&r, sizeof(r));
            uint32_t kl = IDS[a] == CRYPTO_AES_XTS ? ((r & 1) ? 32 : 64) : KL[r % 3];
            uint32_t len = ((r >> 8) % 256 + 1) * BLK;                      /* 16 B .. 4 KiB */
            if (IDS[a] != CRYPTO_AES_XTS && i % 16 == 7) { len = cap - ((r >> 8) % 64) * BLK; big++; }
            RAND_bytes(key, kl);
            RAND_bytes(iv, BLK);
            RAND_bytes(pt, (int)len);
            int rc = dc_cipher(IDS[a], COP_ENCRYPT, key, kl, iv, pt, ct, len);
            if (rc == EOK) rc = ossl_cipher(IDS[a], 1, key, kl, iv, pt, ref, len);
            if (rc == EOK && memcmp(ct, ref, len) != 0) rc = EILSEQ;
            if (rc == EOK) rc = dc_cipher(IDS[a], COP_DECRYPT, key, kl, iv, ct, back, len);
            if (rc == EOK && memcmp(back, pt, len) != 0) rc = EILSEQ;
            if (rc != EOK) { bad = 1; printf("    request %d (%u bytes, %u-byte key): %s\n", i, (unsigned)len, (unsigned)kl, strerror(rc)); }
        }
        char what[80];
        snprintf(what, sizeof(what), "%s  %d x encrypt == OpenSSL, decrypt == input%s",
                 a == 0 ? "AES-CBC" : a == 1 ? "AES-ECB" : "AES-XTS", n, big ? " (some > 64 KiB)" : "");
        check(!bad, what);
    }
    int bad = 0;
    for (int i = 0; i < n && !bad; i++) {
        uint32_t r;
        RAND_bytes((uint8_t *)&r, sizeof(r));
        uint32_t kl = KL[r % 3];
        uint32_t len = (i % 16 == 7) ? cap - (r >> 8) % 4096 : (r >> 8) % 600;  /* 0 .. 599 B, sometimes ~80 KiB */
        RAND_bytes(key, kl);
        RAND_bytes(pt, (int)len);
        memset(tag, 0, sizeof(tag));
        int rc = dc_mac(CRYPTO_AES_CMAC, key, kl, pt, len, tag);
        if (rc == EOK) rc = ossl_cmac(key, kl, pt, len, rtag);
        if (rc == EOK && memcmp(tag, rtag, BLK) != 0) rc = EILSEQ;
        if (rc != EOK) { bad = 1; printf("    message %d (%u bytes, %u-byte key): %s\n", i, (unsigned)len, (unsigned)kl, strerror(rc)); }
    }
    char what[80];
    snprintf(what, sizeof(what), "AES-CMAC %d x tag == OpenSSL CMAC (0 B .. 80 KiB)", n);
    check(!bad, what);
    printf("  device requests for these: +%llu\n", (unsigned long long)(device_requests() - before));
    free(pt); free(ct); free(ref); free(back);
}

/* ---- more sessions than device sessions ---------------------------------- */

static void churn(int k)
{
    enum { ROUNDS = 3, LEN = 256 };
    uint64_t *ses = calloc((size_t)k, sizeof(*ses));
    uint8_t (*key)[32] = calloc((size_t)k, 32);
    uint8_t iv[BLK], pt[LEN], ct[LEN], ref[LEN];
    int opened = 0, bad = 0;
    if (!ses || !key) { printf("out of memory\n"); g_fail++; return; }

    printf("%d /dev/crypto sessions with %d keys, open at once\n", k, k);
    for (; opened < k; opened++) {
        RAND_bytes(key[opened], 32);
        int rc = ses_open(CRYPTO_AES_CBC, 0, key[opened], 32, &ses[opened]);
        if (rc != EOK) { printf("    session %d: %s\n", opened, strerror(rc)); break; }
    }
    char what[80];
    snprintf(what, sizeof(what), "%d sessions opened (the driver gives one process 64)", k);
    check(opened == k, what);
    for (int r = 0; r < ROUNDS && !bad; r++) {
        for (int i = 0; i < opened && !bad; i++) {
            RAND_bytes(iv, BLK);
            RAND_bytes(pt, LEN);
            int rc = ses_crypt(ses[i], COP_ENCRYPT, iv, pt, ct, LEN, NULL);
            if (rc == EOK) rc = ossl_cipher(CRYPTO_AES_CBC, 1, key[i], 32, iv, pt, ref, LEN);
            if (rc == EOK && memcmp(ct, ref, LEN) != 0) rc = EILSEQ;
            if (rc != EOK) { bad = 1; printf("    round %d session %d: %s\n", r, i, strerror(rc)); }
        }
    }
    snprintf(what, sizeof(what), "each used %d times in turn, every result == OpenSSL", ROUNDS);
    check(!bad && opened == k, what);
    for (int i = 0; i < opened; i++) ses_close(ses[i]);
    free(ses);
    free(key);
}

/* ---- concurrent clients -------------------------------------------------- */

static int g_tn;

static void *worker(void *arg)
{
    enum { LEN = 1024 };
    uint8_t key[32], iv[BLK], pt[LEN], ct[LEN], ref[LEN], back[LEN];
    uint64_t ses;
    intptr_t bad = 0;
    (void)arg;
    RAND_bytes(key, sizeof(key));
    if (ses_open(CRYPTO_AES_CBC, 0, key, 32, &ses) != EOK) return (void *)1;
    for (int i = 0; i < g_tn && !bad; i++) {
        RAND_bytes(iv, BLK);
        RAND_bytes(pt, LEN);
        int rc = ses_crypt(ses, COP_ENCRYPT, iv, pt, ct, LEN, NULL);
        if (rc == EOK) rc = ossl_cipher(CRYPTO_AES_CBC, 1, key, 32, iv, pt, ref, LEN);
        if (rc == EOK && memcmp(ct, ref, LEN) != 0) rc = EILSEQ;
        if (rc == EOK) rc = ses_crypt(ses, COP_DECRYPT, iv, ct, back, LEN, NULL);
        if (rc == EOK && memcmp(back, pt, LEN) != 0) rc = EILSEQ;
        if (rc != EOK) bad = 1;
    }
    ses_close(ses);
    return (void *)bad;
}

static void threads(int t, int n)
{
    pthread_t th[64];
    int bad = 0;
    if (t > 64) t = 64;
    g_tn = n;
    printf("%d threads, %d AES-256-CBC round trips each, one key per thread\n", t, n);
    for (int i = 0; i < t; i++) pthread_create(&th[i], NULL, worker, NULL);
    for (int i = 0; i < t; i++) {
        void *r;
        pthread_join(th[i], &r);
        if (r) bad++;
    }
    char what[80];
    snprintf(what, sizeof(what), "%d round trips, every result == OpenSSL", t * n);
    check(!bad, what);
}

/* ---- restart scene ------------------------------------------------------- */

static void loop(int n, int ms)
{
    enum { LEN = 4096 };
    uint8_t key[32], iv[BLK], pt[LEN], ct[LEN], ref[LEN], back[LEN];
    uint64_t ses;
    int ok = 0, bad = 0;
    RAND_bytes(key, sizeof(key));
    int rc = ses_open(CRYPTO_AES_CBC, 0, key, 32, &ses);
    if (rc != EOK) { printf("session: %s\n", strerror(rc)); g_fail++; return; }
    printf("%d AES-256-CBC round trips of 4 KiB through /dev/crypto, checked against OpenSSL\n", n);
    for (int i = 1; i <= n; i++) {
        RAND_bytes(iv, BLK);
        RAND_bytes(pt, LEN);
        rc = ses_crypt(ses, COP_ENCRYPT, iv, pt, ct, LEN, NULL);
        if (rc == EOK) rc = ossl_cipher(CRYPTO_AES_CBC, 1, key, 32, iv, pt, ref, LEN);
        if (rc == EOK && memcmp(ct, ref, LEN) != 0) rc = EILSEQ;
        if (rc == EOK) rc = ses_crypt(ses, COP_DECRYPT, iv, ct, back, LEN, NULL);
        if (rc == EOK && memcmp(back, pt, LEN) != 0) rc = EILSEQ;
        if (rc == EOK) ok++;
        else { bad++; printf("  round trip %d: %s\n", i, strerror(rc)); }
        if (i % 10 == 0 || i == n) { printf("  %4d / %d round trips, %d ok, %d failed\n", i, n, ok, bad); fflush(stdout); }
        if (ms > 0) usleep((useconds_t)ms * 1000);
    }
    ses_close(ses);
    char what[80];
    snprintf(what, sizeof(what), "%d of %d round trips correct", ok, n);
    check(bad == 0, what);
}

int main(int argc, char **argv)
{
    const char *cmd = argc > 1 ? argv[1] : "all";
    int a = argc > 2 ? atoi(argv[2]) : 0, b = argc > 3 ? atoi(argv[3]) : 0;
    setvbuf(stdout, NULL, _IOLBF, 0);
    g_fd = open("/dev/crypto", O_RDWR);
    if (g_fd < 0) {
        fprintf(stderr, "vcdevcr: /dev/crypto: %s (is devcrypto running?)\n", strerror(errno));
        return 2;
    }
    if (!strcmp(cmd, "probe")) probe();
    else if (!strcmp(cmd, "kat")) kat();
    else if (!strcmp(cmd, "cross")) cross(a > 0 ? a : 200);
    else if (!strcmp(cmd, "churn")) churn(a > 0 ? a : 100);
    else if (!strcmp(cmd, "threads")) threads(a > 0 ? a : 4, b > 0 ? b : 50);
    else if (!strcmp(cmd, "loop")) loop(a > 0 ? a : 100, b);
    else if (!strcmp(cmd, "all")) { kat(); cross(200); churn(100); threads(4, 50); }
    else {
        fprintf(stderr, "usage: %s probe | kat | cross [N] | churn [K] | threads [T] [N] | loop [N] [MS] | all\n", argv[0]);
        return 2;
    }
    if (strcmp(cmd, "probe")) {
        printf("vcdevcr %s: %d checks, %d failed: %s\n", cmd, g_checks, g_fail, g_fail ? "FAILED" : "PASS");
    }
    return g_fail ? 1 : 0;
}
