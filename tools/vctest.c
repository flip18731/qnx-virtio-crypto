/*
 * vctest - known-answer tests, cross-checks and benchmark for /dev/vcrypto.
 *
 *   vctest info      device information (DCMD_VCRYPTO_INFO)
 *   vctest kat       NIST SP 800-38A known-answer tests through the device
 *   vctest cross N   N random requests per mode: device vs OpenSSL libcrypto
 *   vctest bench     throughput: device vs OpenSSL software, by request size
 *                    (local development only, results are not to be published:
 *                    QNX non-commercial licence, s. 4.6(i))
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <devctl.h>
#include <sys/uio.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include "../include/vcrypto.h"

static int g_fd = -1;

static int hex2bin(const char *h, uint8_t *b)
{
    int n = 0;
    while (h[0] && h[1]) {
        unsigned v;
        sscanf(h, "%2x", &v);
        b[n++] = (uint8_t)v;
        h += 2;
    }
    return n;
}

static void hexdump(const char *label, const uint8_t *b, size_t n)
{
    printf("  %-6s ", label);
    for (size_t i = 0; i < n; i++) printf("%02x", b[i]);
    printf("\n");
}

/* ---- thin client for /dev/vcrypto ---- */

static int vc_session(uint32_t algo, uint32_t op, const uint8_t *key, uint32_t klen, uint64_t *sid)
{
    vcrypto_session_t s = { .algo = algo, .op = op, .keylen = klen };
    memcpy(s.key, key, klen);
    int rc = devctl(g_fd, DCMD_VCRYPTO_SESSION_CREATE, &s, sizeof(s), NULL);
    *sid = s.session_id;
    memset(&s, 0, sizeof(s));
    return rc;
}

static int vc_close(uint64_t sid)
{
    return devctl(g_fd, DCMD_VCRYPTO_SESSION_DESTROY, &sid, sizeof(sid), NULL);
}

static int vc_cipher(uint64_t sid, const uint8_t *iv, uint32_t ivlen, const uint8_t *in, uint8_t *out, uint32_t len)
{
    /* gather [hdr][iv][in], scatter the reply into [hdr][out]: no staging copy */
    vcrypto_cipher_hdr_t h = { .session_id = sid, .ivlen = ivlen, .len = len };
    iov_t sv[3], rv[2];
    SETIOV(&sv[0], &h, sizeof(h));
    SETIOV(&sv[1], (void *)iv, ivlen);
    SETIOV(&sv[2], (void *)in, len);
    SETIOV(&rv[0], &h, sizeof(h));
    SETIOV(&rv[1], out, len);
    int rc = devctlv(g_fd, DCMD_VCRYPTO_CIPHER, 3, 2, sv, rv, NULL);
    if (rc != EOK) return rc;
    return h.status == 0 ? EOK : EIO;
}

/* ---- modes ---- */

typedef struct {
    const char *name;
    uint32_t algo;
    unsigned keylen, ivlen;
    const EVP_CIPHER *(*evp)(void);
} mode_t_;

static const mode_t_ modes[] = {
    { "aes-128-ecb", VCRYPTO_CIPHER_AES_ECB, 16, 0,  EVP_aes_128_ecb },
    { "aes-256-ecb", VCRYPTO_CIPHER_AES_ECB, 32, 0,  EVP_aes_256_ecb },
    { "aes-128-cbc", VCRYPTO_CIPHER_AES_CBC, 16, 16, EVP_aes_128_cbc },
    { "aes-192-cbc", VCRYPTO_CIPHER_AES_CBC, 24, 16, EVP_aes_192_cbc },
    { "aes-256-cbc", VCRYPTO_CIPHER_AES_CBC, 32, 16, EVP_aes_256_cbc },
    { "aes-128-ctr", VCRYPTO_CIPHER_AES_CTR, 16, 16, EVP_aes_128_ctr },
    { "aes-256-ctr", VCRYPTO_CIPHER_AES_CTR, 32, 16, EVP_aes_256_ctr },
};
#define NMODES (sizeof(modes) / sizeof(modes[0]))

static int sw_cipher(const mode_t_ *m, int enc, const uint8_t *key, const uint8_t *iv,
                     const uint8_t *in, uint8_t *out, int len)
{
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    int l1 = 0, l2 = 0, ok;
    ok = EVP_CipherInit_ex(c, m->evp(), NULL, key, m->ivlen ? iv : NULL, enc);
    EVP_CIPHER_CTX_set_padding(c, 0);
    ok = ok && EVP_CipherUpdate(c, out, &l1, in, len);
    ok = ok && EVP_CipherFinal_ex(c, out + l1, &l2);
    EVP_CIPHER_CTX_free(c);
    return ok ? EOK : EIO;
}

static int algo_supported(uint32_t algo)
{
    vcrypto_info_t inf;
    if (devctl(g_fd, DCMD_VCRYPTO_INFO, &inf, sizeof(inf), NULL) != EOK) return 0;
    return (inf.cipher_algo_l >> algo) & 1u;
}

/* ---- commands ---- */

static int cmd_info(void)
{
    vcrypto_info_t inf;
    int rc = devctl(g_fd, DCMD_VCRYPTO_INFO, &inf, sizeof(inf), NULL);
    if (rc != EOK) { fprintf(stderr, "DCMD_VCRYPTO_INFO: %s\n", strerror(rc)); return 1; }
    printf("device status %u, dataqueues %u, services 0x%x, cipher algos 0x%08x, max key %u, max req %llu\n",
           inf.device_status, inf.max_dataqueues, inf.crypto_services, inf.cipher_algo_l,
           inf.max_cipher_key_len, (unsigned long long)inf.max_size);
    printf("sessions %u, requests %llu, bytes %llu, errors %llu, interrupts %llu\n",
           inf.sessions_open, (unsigned long long)inf.requests, (unsigned long long)inf.bytes,
           (unsigned long long)inf.errors, (unsigned long long)inf.interrupts);
    return 0;
}

/* NIST SP 800-38A, appendix F (F.1.1, F.2.1, F.5.1, F.2.5) */
static const struct {
    const char *name; uint32_t algo; const char *key, *iv, *ct;
} kats[] = {
    { "F.1.1 ECB-AES128", VCRYPTO_CIPHER_AES_ECB, "2b7e151628aed2a6abf7158809cf4f3c", "",
      "3ad77bb40d7a3660a89ecaf32466ef97f5d3d58503b9699de785895a96fdbaaf43b1cd7f598ece23881b00e3ed0306887b0c785e27e8ad3f8223207104725dd4" },
    { "F.2.1 CBC-AES128", VCRYPTO_CIPHER_AES_CBC, "2b7e151628aed2a6abf7158809cf4f3c", "000102030405060708090a0b0c0d0e0f",
      "7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b273bed6b8e3c1743b7116e69e222295163ff1caa1681fac09120eca307586e1a7" },
    { "F.2.5 CBC-AES256", VCRYPTO_CIPHER_AES_CBC, "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4", "000102030405060708090a0b0c0d0e0f",
      "f58c4c04d6e5f1ba779eabfb5f7bfbd69cfc4e967edb808d679f777bc6702c7d39f23369a9d9bacfa530e26304231461b2eb05e2c39be9fcda6c19078c6a9d1b" },
    { "F.5.1 CTR-AES128", VCRYPTO_CIPHER_AES_CTR, "2b7e151628aed2a6abf7158809cf4f3c", "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
      "874d6191b620e3261bef6864990db6ce9806f66b7970fdff8617187bb9fffdff5ae4df3edbd5d35e5b4f09020db03eab1e031dda2fbe03d1792170a0f3009cee" },
};
static const char *kat_pt = "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710";

static int cmd_kat(void)
{
    int fails = 0;
    for (unsigned t = 0; t < sizeof(kats) / sizeof(kats[0]); t++) {
        if (!algo_supported(kats[t].algo)) {
            printf("[SKIP] %-17s algorithm not offered by this device\n", kats[t].name);
            continue;
        }
        uint8_t key[32], iv[16], pt[64], ct[64], out[64], back[64];
        int kl = hex2bin(kats[t].key, key), il = hex2bin(kats[t].iv, iv);
        hex2bin(kat_pt, pt);
        hex2bin(kats[t].ct, ct);
        uint64_t se, sd;
        int rc = vc_session(kats[t].algo, VCRYPTO_OP_ENCRYPT, key, (uint32_t)kl, &se);
        rc = rc ? rc : vc_cipher(se, iv, (uint32_t)il, pt, out, 64);
        int enc_ok = (rc == EOK && memcmp(out, ct, 64) == 0);
        int rc2 = vc_session(kats[t].algo, VCRYPTO_OP_DECRYPT, key, (uint32_t)kl, &sd);
        rc2 = rc2 ? rc2 : vc_cipher(sd, iv, (uint32_t)il, ct, back, 64);
        int dec_ok = (rc2 == EOK && memcmp(back, pt, 64) == 0);
        vc_close(se);
        vc_close(sd);
        printf("[%s] %-17s encrypt %s, decrypt %s\n", (enc_ok && dec_ok) ? "PASS" : "FAIL",
               kats[t].name, enc_ok ? "ok" : (rc ? strerror(rc) : "MISMATCH"),
               dec_ok ? "ok" : (rc2 ? strerror(rc2) : "MISMATCH"));
        if (!enc_ok) { hexdump("want", ct, 16); hexdump("got", out, 16); }
        fails += !(enc_ok && dec_ok);
    }
    printf("KAT: %d failed\n", fails);
    return fails ? 1 : 0;
}

static int cmd_cross(int n)
{
    static uint8_t in[VCRYPTO_MAX_DATA], hw[VCRYPTO_MAX_DATA], sw[VCRYPTO_MAX_DATA], back[VCRYPTO_MAX_DATA];
    int fails = 0, total = 0;
    for (unsigned m = 0; m < NMODES; m++) {
        if (!algo_supported(modes[m].algo)) { printf("[SKIP] %-12s not offered by the device\n", modes[m].name); continue; }
        int ok = 0;
        for (int i = 0; i < n; i++) {
            uint8_t key[32], iv[16];
            uint32_t len = 16u * (1u + (uint32_t)(rand() % (VCRYPTO_MAX_DATA / 16)));
            RAND_bytes(key, sizeof(key));
            RAND_bytes(iv, sizeof(iv));
            RAND_bytes(in, (int)len);
            uint64_t se, sd;
            int rc = vc_session(modes[m].algo, VCRYPTO_OP_ENCRYPT, key, modes[m].keylen, &se);
            rc = rc ? rc : vc_cipher(se, iv, modes[m].ivlen, in, hw, len);
            int rs = sw_cipher(&modes[m], 1, key, iv, in, sw, (int)len);
            int r2 = vc_session(modes[m].algo, VCRYPTO_OP_DECRYPT, key, modes[m].keylen, &sd);
            r2 = r2 ? r2 : vc_cipher(sd, iv, modes[m].ivlen, hw, back, len);
            vc_close(se);
            vc_close(sd);
            if (rc == EOK && rs == EOK && r2 == EOK && memcmp(hw, sw, len) == 0 && memcmp(back, in, len) == 0) {
                ok++;
            } else if (ok + 1 == i + 1 || i == 0) {
                printf("  %s: request %d (len %u) differs (rc %d/%d/%d)\n", modes[m].name, i, len, rc, rs, r2);
            }
        }
        printf("[%s] %-12s %d/%d random requests: device == OpenSSL, decrypt(encrypt(x)) == x\n",
               ok == n ? "PASS" : "FAIL", modes[m].name, ok, n);
        fails += (n - ok);
        total += n;
    }
    printf("cross-check: %d/%d requests failed\n", fails, total);
    return fails ? 1 : 0;
}

static double now_s(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec + (double)t.tv_nsec / 1e9;
}

static int cmd_bench(void)
{
    static uint8_t in[VCRYPTO_MAX_DATA], out[VCRYPTO_MAX_DATA];
    uint8_t key[16] = {1}, iv[16] = {2};
    const mode_t_ *m = &modes[2];   /* aes-128-cbc */
    uint64_t sid;
    int rc = vc_session(m->algo, VCRYPTO_OP_ENCRYPT, key, 16, &sid);
    if (rc != EOK) { fprintf(stderr, "session: %s\n", strerror(rc)); return 1; }
    printf("aes-128-cbc encrypt, 1 s per size. QEMU TCG guest: the device runs AES in the host,\n"
           "software runs emulated x86 AES-NI/SSE in the guest - see README for how to read this.\n");
    printf("%8s %14s %14s %14s\n", "size", "device MB/s", "device req/s", "software MB/s");
    static const uint32_t sizes[] = { 64, 1024, 4096, 16384, 65536 };
    for (unsigned s = 0; s < sizeof(sizes) / sizeof(sizes[0]); s++) {
        uint32_t len = sizes[s];
        long n = 0;
        double t0 = now_s(), t;
        do {
            rc = vc_cipher(sid, iv, 16, in, out, len);
            if (rc != EOK) { fprintf(stderr, "device request failed: %s\n", strerror(rc)); vc_close(sid); return 1; }
            n++;
        } while ((t = now_s() - t0) < 1.0);
        double hw_mbs = (double)n * len / t / 1e6, hw_rps = (double)n / t;
        long k = 0;
        t0 = now_s();
        do { sw_cipher(m, 1, key, iv, in, out, (int)len); k++; } while ((t = now_s() - t0) < 1.0);
        printf("%8u %14.2f %14.0f %14.2f\n", len, hw_mbs, hw_rps, (double)k * len / t / 1e6);
    }
    vc_close(sid);
    return 0;
}

int main(int argc, char *argv[])
{
    if (argc < 2) {
        fprintf(stderr, "usage: %s info | kat | cross [N] | bench\n", argv[0]);
        return 2;
    }
    g_fd = open(VCRYPTO_PATH, O_RDWR);
    if (g_fd == -1) { perror(VCRYPTO_PATH); return 1; }
    srand((unsigned)time(NULL));
    if (!strcmp(argv[1], "info"))  return cmd_info();
    if (!strcmp(argv[1], "kat"))   return cmd_kat();
    if (!strcmp(argv[1], "cross")) return cmd_cross(argc > 2 ? atoi(argv[2]) : 20);
    if (!strcmp(argv[1], "bench")) return cmd_bench();
    fprintf(stderr, "unknown command %s\n", argv[1]);
    return 2;
}
