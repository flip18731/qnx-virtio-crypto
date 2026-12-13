/*
 * vcdemo - uses only the standard QNX qcrypto API. Which plugin serves a
 * request is decided by qcrypto.conf tags. The optional provider policy
 * checks the actual result for requests tagged "hw".
 *
 *     vcrypto    tags=hw            <- qcrypto-vcrypto.so: virtio-crypto device
 *     openssl-3  tags=*             <- software fallback
 *
 *   vcdemo check     same data through tag "hw" and tag "sw": outputs must match
 *   vcdemo bench     throughput hw vs sw through qcrypto (local development only:
 *                    the QNX non-commercial licence, s. 4.6(i), forbids publishing
 *                    performance results without BlackBerry's approval)
 *   vcdemo loop N    N encrypt/decrypt round trips through "hw" (for the
 *                    driver-restart demo), prints progress
 *
 * Environment: QCRYPTO_CONF (default ./qcrypto.conf)
 *              VCRYPTO_REQUIRE_DEVICE=1 to refuse software AES on tag "hw"
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <qcrypto/qcrypto.h>
#include <qcrypto/qcrypto_error.h>
#include <qcrypto/qcrypto_keys.h>
#include "vcprovider.h"

#define MAXBUF (256 * 1024)

static double now_s(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec + (double)t.tv_nsec / 1e9;
}

typedef struct {
    qcrypto_ctx_t *cipher;
    qcrypto_ctx_t *keyctx;
    qcrypto_key_t *key;
} job_t;

static int job_open(job_t *j, const char *alg, const char *tag, const uint8_t *key, size_t klen)
{
    memset(j, 0, sizeof(*j));
    int r = vc_request_aes(alg, tag, &j->cipher);
    if (r) { fprintf(stderr, "qcrypto_cipher_request(%s, tag %s): %s\n", alg, tag, qcrypto_strerror(r)); return r; }
    r = qcrypto_keygen_request("symmetric", tag, 0, &j->keyctx);
    if (r) { fprintf(stderr, "qcrypto_keygen_request(symmetric): %s\n", qcrypto_strerror(r)); return r; }
    r = qcrypto_key_from_mem(j->keyctx, &j->key, key, klen);
    if (r) { fprintf(stderr, "qcrypto_key_from_mem: %s\n", qcrypto_strerror(r)); return r; }
    return 0;
}

static void job_close(job_t *j)
{
    if (j->key) qcrypto_release_key(j->key);
    if (j->keyctx) qcrypto_release_ctx(j->keyctx);
    if (j->cipher) qcrypto_release_ctx(j->cipher);
}

/* encrypt or decrypt `in` in chunks of `chunk` bytes into `out` (capacity
   `outcap`); returns the output length or -1 */
static long run(job_t *j, int enc, const uint8_t *iv, uint32_t pad, const uint8_t *in, size_t n,
                uint8_t *out, size_t outcap, size_t chunk)
{
    qcrypto_cipher_args_t a = { .action = enc ? QCRYPTO_CIPHER_ENCRYPT : QCRYPTO_CIPHER_DECRYPT,
                                .iv = iv, .ivsize = 16, .padding = pad };
    int r = qcrypto_cipher_init(j->cipher, j->key, &a);
    if (r) { fprintf(stderr, "qcrypto_cipher_init: %s\n", qcrypto_strerror(r)); return -1; }
    size_t done = 0, total = 0;
    while (done < n) {
        size_t c = n - done < chunk ? n - done : chunk, o = outcap - total;   /* in: capacity */
        r = enc ? qcrypto_cipher_encrypt(j->cipher, in + done, c, out + total, &o)
                : qcrypto_cipher_decrypt(j->cipher, in + done, c, out + total, &o);
        if (r) { fprintf(stderr, "qcrypto_cipher_%scrypt: %s\n", enc ? "en" : "de", qcrypto_strerror(r)); return -1; }
        done += c;
        total += o;
    }
    size_t o = outcap - total;
    r = qcrypto_cipher_final(j->cipher, out + total, &o);
    if (r) { fprintf(stderr, "qcrypto_cipher_final: %s\n", qcrypto_strerror(r)); return -1; }
    return (long)(total + o);
}

static void rnd(uint8_t *b, size_t n)
{
    for (size_t i = 0; i < n; i++) b[i] = (uint8_t)rand();
}

static int cmd_check(void)
{
    static uint8_t in[MAXBUF], hw[MAXBUF + 16], sw[MAXBUF + 16], back[MAXBUF + 16];
    static const struct { const char *alg; size_t klen; } algs[] = {
        { "aes-128-cbc", 16 }, { "aes-192-cbc", 24 }, { "aes-256-cbc", 32 } };
    static const struct { uint32_t pad; const char *name; } pads[] = {
        { QCRYPTO_CIPHER_PADDING_NONE, "none" }, { QCRYPTO_CIPHER_PADDING_PKCS7, "pkcs7" },
        { QCRYPTO_CIPHER_PADDING_ISO7816, "iso7816" } };
    int fails = 0;
    for (unsigned a = 0; a < 3; a++) {
        uint8_t key[32], iv[16];
        rnd(key, sizeof(key));
        rnd(iv, sizeof(iv));
        job_t H, S;
        memset(&S, 0, sizeof(S));
        if (job_open(&H, algs[a].alg, "hw", key, algs[a].klen) || job_open(&S, algs[a].alg, "sw", key, algs[a].klen)) {
            job_close(&H);
            job_close(&S);
            return 1;
        }
        if (a == 0) {
            printf("tag \"hw\" -> plugin %s, tag \"sw\" -> plugin %s\n",
                   qcrypto_plugin_name(H.cipher), qcrypto_plugin_name(S.cipher));
        }
        for (unsigned p = 0; p < 3; p++) {
            int ok = 1;
            for (int t = 0; t < 6 && ok; t++) {
                size_t n = (pads[p].pad == QCRYPTO_CIPHER_PADDING_NONE) ? 16u * (1 + rand() % (MAXBUF / 16))
                                                                       : (size_t)(1 + rand() % MAXBUF);
                size_t chunk = 1 + (size_t)rand() % 70000;      /* odd chunking exercises buffering */
                rnd(in, n);
                long lh = run(&H, 1, iv, pads[p].pad, in, n, hw, sizeof(hw), chunk);
                long ls = run(&S, 1, iv, pads[p].pad, in, n, sw, sizeof(sw), MAXBUF);
                long lb = ls > 0 ? run(&H, 0, iv, pads[p].pad, sw, (size_t)ls, back, sizeof(back), chunk) : -1;
                ok = lh > 0 && lh == ls && memcmp(hw, sw, (size_t)lh) == 0 && lb == (long)n && memcmp(back, in, n) == 0;
                if (!ok) printf("  mismatch: %s pad %s n=%zu chunk=%zu (lh=%ld ls=%ld lb=%ld)\n",
                                algs[a].alg, pads[p].name, n, chunk, lh, ls, lb);
            }
            printf("[%s] %s padding=%-7s hw(encrypt) == sw(encrypt), hw(decrypt(sw)) == plaintext\n",
                   ok ? "PASS" : "FAIL", algs[a].alg, pads[p].name);
            fails += !ok;
        }
        /* in place (in == out) with odd chunks: output lags input inside the buffer */
        {
            static uint8_t ip[MAXBUF + 16];
            size_t n = 16u * (1 + (size_t)rand() % (MAXBUF / 16));
            size_t chunk = 1 + (size_t)rand() % 70000;
            rnd(in, n);
            memcpy(ip, in, n);
            long ls = run(&S, 1, iv, QCRYPTO_CIPHER_PADDING_NONE, in, n, sw, sizeof(sw), MAXBUF);
            long lh = run(&H, 1, iv, QCRYPTO_CIPHER_PADDING_NONE, ip, n, ip, sizeof(ip), chunk);
            int ok = lh > 0 && lh == ls && memcmp(ip, sw, (size_t)lh) == 0;
            long lb = ok ? run(&H, 0, iv, QCRYPTO_CIPHER_PADDING_NONE, ip, (size_t)lh, ip, sizeof(ip), chunk) : -1;
            ok = ok && lb == (long)n && memcmp(ip, in, n) == 0;
            printf("[%s] %s in place, chunk=%-5zu  hw(encrypt) == sw(encrypt), hw(decrypt) == plaintext\n",
                   ok ? "PASS" : "FAIL", algs[a].alg, chunk);
            fails += !ok;
        }
        job_close(&H);
        job_close(&S);
    }
    return fails ? 1 : 0;
}

static int cmd_bench(void)
{
    static uint8_t in[MAXBUF], out[MAXBUF + 16];
    uint8_t key[16] = {7}, iv[16] = {9};
    printf("%-4s %10s %12s\n", "tag", "chunk", "MB/s");
    for (int t = 0; t < 2; t++) {
        const char *tag = t ? "sw" : "hw";
        job_t J;
        if (job_open(&J, "aes-128-cbc", tag, key, 16)) return 1;
        static const size_t chunks[] = { 4096, 65536 };
        for (unsigned c = 0; c < 2; c++) {
            long n = 0;
            double t0 = now_s(), dt;
            do {
                if (run(&J, 1, iv, QCRYPTO_CIPHER_PADDING_NONE, in, MAXBUF, out, sizeof(out), chunks[c]) != MAXBUF) {
                    job_close(&J);
                    return 1;
                }
                n++;
            } while ((dt = now_s() - t0) < 1.5);
            printf("%-4s %10zu %12.2f   (%s)\n", tag, chunks[c], (double)n * MAXBUF / dt / 1e6, qcrypto_plugin_name(J.cipher));
        }
        job_close(&J);
    }
    return 0;
}

static int cmd_loop(int n)
{
    static uint8_t in[16384], ct[16384 + 16], back[16384 + 16];
    uint8_t key[32], iv[16];
    rnd(key, 32);
    rnd(iv, 16);
    job_t J;
    if (job_open(&J, "aes-256-cbc", "hw", key, 32)) return 1;
    const char *strict = getenv("VCRYPTO_REQUIRE_DEVICE");
    if (strict && !strcmp(strict, "1")) {
        printf("round trip provider: %s (tag hw)\n", qcrypto_plugin_name(J.cipher));
        fflush(stdout);
    }
    /* VCDEMO_PACE_MS: pause between round trips (default 10 ms); e.g. 1000 for a
       client that encrypts one record per second */
    long pace = getenv("VCDEMO_PACE_MS") ? atol(getenv("VCDEMO_PACE_MS")) : 10;
    int bad = 0;
    for (int i = 1; i <= n; i++) {
        rnd(in, sizeof(in));
        long l1 = run(&J, 1, iv, QCRYPTO_CIPHER_PADDING_PKCS7, in, sizeof(in), ct, sizeof(ct), 4096);
        long l2 = l1 > 0 ? run(&J, 0, iv, QCRYPTO_CIPHER_PADDING_PKCS7, ct, (size_t)l1, back, sizeof(back), 4096) : -1;
        int ok = l2 == (long)sizeof(in) && memcmp(in, back, sizeof(in)) == 0;
        bad += !ok;
        if (i % 50 == 0 || !ok) {
            printf("round trip %4d: %s (%d failed so far)\n", i, ok ? "ok" : "FAILED", bad);
            fflush(stdout);
        }
        if (pace > 0) usleep((useconds_t)pace * 1000);
    }
    printf("%d round trips, %d failed\n", n, bad);
    job_close(&J);
    return bad ? 1 : 0;
}

int main(int argc, char *argv[])
{
    const char *conf = getenv("QCRYPTO_CONF") ? getenv("QCRYPTO_CONF") : "./qcrypto.conf";
    srand((unsigned)time(NULL));
    int r = qcrypto_set_config_path(conf);
    r = r ? r : qcrypto_init(QCRYPTO_INIT_LAZY, NULL);
    if (r) { fprintf(stderr, "qcrypto init (%s): %s\n", conf, qcrypto_strerror(r)); return 1; }
    int rc = 2;
    if (argc > 1 && !strcmp(argv[1], "check")) rc = cmd_check();
    else if (argc > 1 && !strcmp(argv[1], "bench")) rc = cmd_bench();
    else if (argc > 1 && !strcmp(argv[1], "loop")) rc = cmd_loop(argc > 2 ? atoi(argv[2]) : 100);
    else fprintf(stderr, "usage: %s check | bench | loop [N]\n", argv[0]);
    qcrypto_uninit();
    return rc;
}
