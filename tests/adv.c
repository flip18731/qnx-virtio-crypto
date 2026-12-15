/* adv - adversarial / negative / concurrency regression tests for /dev/vcrypto
 *   adv malformed | session | conc N ITERS | kill N | storm N | io | prio | watch | depth THREADS ITERS
 * SPDX-License-Identifier: Apache-2.0 */
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <devctl.h>
#include <sys/iomsg.h>
#include <sys/neutrino.h>
#include <sys/syspage.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include "vcrypto.h"

#define CBC VCRYPTO_CIPHER_AES_CBC
#define ENC VCRYPTO_OP_ENCRYPT
#define DEC VCRYPTO_OP_DECRYPT

static int npass, nfail;
#define CHECK(name, cond, ...) do { int _c = (cond); printf("[%s] %s: ", _c ? "PASS" : "FAIL", name); \
    printf(__VA_ARGS__); printf("\n"); fflush(stdout); if (_c) npass++; else nfail++; } while (0)
#define NOTE(name, ...) do { printf("[NOTE] %s: ", name); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } while (0)

static const uint8_t K16[16] = {0x2b,0x7e,0x15,0x16,0x28,0xae,0xd2,0xa6,0xab,0xf7,0x15,0x88,0x09,0xcf,0x4f,0x3c};

static int vopen(void) { int fd = open(VCRYPTO_PATH, O_RDWR); if (fd < 0) { perror("open"); } return fd; }

static int sess(int fd, uint32_t algo, uint32_t op, const uint8_t *key, uint32_t kl, uint64_t *sid)
{
    vcrypto_session_t s; memset(&s, 0, sizeof(s));
    s.algo = algo; s.op = op; s.keylen = kl;
    if (key) memcpy(s.key, key, kl > 64 ? 64 : kl);
    int rc = devctl(fd, DCMD_VCRYPTO_SESSION_CREATE, &s, sizeof(s), NULL);
    if (sid) *sid = s.session_id;
    return rc;
}
static int sdestroy(int fd, uint64_t sid) { return devctl(fd, DCMD_VCRYPTO_SESSION_DESTROY, &sid, sizeof(sid), NULL); }

/* returns devctl rc; *st = header status */
static int ciph(int fd, uint64_t sid, const uint8_t *iv, uint32_t ivlen, const uint8_t *in, uint8_t *out, uint32_t len, int *st)
{
    vcrypto_cipher_hdr_t h = { .session_id = sid, .ivlen = ivlen, .len = len, .status = -77 };
    iov_t sv[3], rv[2];
    SETIOV(&sv[0], &h, sizeof(h)); SETIOV(&sv[1], (void *)iv, ivlen); SETIOV(&sv[2], (void *)in, len);
    SETIOV(&rv[0], &h, sizeof(h)); SETIOV(&rv[1], out, len);
    int rc = devctlv(fd, DCMD_VCRYPTO_CIPHER, ivlen ? 3 : 2, 2, ivlen ? sv : (iov_t[]){sv[0], sv[2]}, rv, NULL);
    if (st) *st = h.status;
    return rc;
}

static int info(int fd, vcrypto_info_t *inf) { return devctl(fd, DCMD_VCRYPTO_INFO, inf, sizeof(*inf), NULL); }
static unsigned nsess_dev(void) { int fd = vopen(); vcrypto_info_t i = {0}; info(fd, &i); close(fd); return i.sessions_open; }

static int sw_cbc(int enc, const uint8_t *key, int kl, const uint8_t *iv, const uint8_t *in, uint8_t *out, int len)
{
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    const EVP_CIPHER *e = kl == 16 ? EVP_aes_128_cbc() : kl == 24 ? EVP_aes_192_cbc() : EVP_aes_256_cbc();
    int l1 = 0, l2 = 0, ok = EVP_CipherInit_ex(c, e, NULL, key, iv, enc);
    EVP_CIPHER_CTX_set_padding(c, 0);
    ok = ok && EVP_CipherUpdate(c, out, &l1, in, len) && EVP_CipherFinal_ex(c, out + l1, &l2);
    EVP_CIPHER_CTX_free(c);
    return ok ? 0 : -1;
}

/* raw devctl: header with arbitrary nbytes, send sendlen bytes of payload */
static int raw_devctl(int fd, unsigned dcmd, uint32_t nbytes, const void *payload, size_t sendlen, void *rbuf, size_t rlen)
{
    io_devctl_t m; memset(&m, 0, sizeof(m));
    m.i.type = _IO_DEVCTL; m.i.combine_len = sizeof(m.i); m.i.dcmd = dcmd; m.i.nbytes = nbytes; m.i.zero = 0;
    iov_t sv[2], rv[1];
    SETIOV(&sv[0], &m.i, sizeof(m.i)); SETIOV(&sv[1], (void *)payload, sendlen);
    SETIOV(&rv[0], rbuf, rlen);
    long r = MsgSendv(fd, sv, sendlen ? 2 : 1, rv, 1);
    return r == -1 ? errno : 0;
}

static const char *E(int rc) { static char b[64]; snprintf(b, sizeof b, "%d(%s)", rc, strerror(rc)); return b; }

/* ------------------------------------------------------------------ */
static int t_malformed(void)
{
    int fd = vopen(); uint64_t sid; int rc, st;
    static uint8_t in[VCRYPTO_MAX_DATA + 64], out[VCRYPTO_MAX_DATA + 64], ref[VCRYPTO_MAX_DATA];
    uint8_t iv[64] = {0};
    unsigned s0 = nsess_dev();
    rc = sess(fd, CBC, ENC, K16, 16, &sid);
    CHECK("M0 create CBC-128 session", rc == EOK, "rc=%s sid=%llu", E(rc), (unsigned long long)sid);

    rc = ciph(fd, sid, iv, 16, in, out, 0, &st);
    CHECK("M1 len=0", rc == EINVAL, "rc=%s", E(rc));
    rc = ciph(fd, sid, iv, 16, in, out, 15, &st);
    CHECK("M2 len=15 (not block multiple) rejected or status!=0", rc != EOK || st != 0, "rc=%s status=%d", E(rc), st);
    rc = ciph(fd, sid, iv, 16, in, out, 17, &st);
    CHECK("M2b len=17", rc != EOK || st != 0, "rc=%s status=%d", E(rc), st);
    rc = ciph(fd, sid, iv, 16, in, out, VCRYPTO_MAX_DATA + 16, &st);
    CHECK("M3 len=MAX+16", rc == EINVAL || rc == EMSGSIZE, "rc=%s", E(rc));
    RAND_bytes(in, VCRYPTO_MAX_DATA); RAND_bytes(iv, 16);
    rc = ciph(fd, sid, iv, 16, in, out, VCRYPTO_MAX_DATA, &st);
    sw_cbc(1, K16, 16, iv, in, ref, VCRYPTO_MAX_DATA);
    CHECK("M4 len=MAX (65536) correct", rc == EOK && st == 0 && !memcmp(out, ref, VCRYPTO_MAX_DATA), "rc=%s status=%d", E(rc), st);
    rc = ciph(fd, sid, iv, 8, in, out, 16, &st);
    CHECK("M5 ivlen=8 on CBC rejected", rc != EOK || st != 0, "rc=%s status=%d", E(rc), st);
    rc = ciph(fd, sid, iv, 17, in, out, 16, &st);
    CHECK("M6 ivlen=17", rc == EINVAL, "rc=%s", E(rc));
    rc = ciph(fd, sid, iv, 0, in, out, 16, &st);
    CHECK("M7 ivlen=0 on CBC rejected (no implicit device-side IV chaining)", rc == EINVAL, "rc=%s", E(rc));

    /* header claims more than is sent */
    {
        struct { vcrypto_cipher_hdr_t h; uint8_t iv[16]; uint8_t d[32]; } m = { .h = { .session_id = sid, .ivlen = 16, .len = 4096 } };
        rc = devctl(fd, DCMD_VCRYPTO_CIPHER, &m, sizeof(m), NULL);
        CHECK("M8 hdr.len=4096 but nbytes=hdr+48", rc == EINVAL, "rc=%s", E(rc));
        m.h.len = 0xFFFFFFF0u;
        rc = devctl(fd, DCMD_VCRYPTO_CIPHER, &m, sizeof(m), NULL);
        CHECK("M8b hdr.len=0xFFFFFFF0", rc == EINVAL, "rc=%s", E(rc));
        m.h.len = 16; m.h.ivlen = 0xFFFFFFF0u;
        rc = devctl(fd, DCMD_VCRYPTO_CIPHER, &m, sizeof(m), NULL);
        CHECK("M8c hdr.ivlen=0xFFFFFFF0", rc == EINVAL, "rc=%s", E(rc));
        m.h.ivlen = 16; m.h.len = 32;
        rc = devctl(fd, DCMD_VCRYPTO_CIPHER, &m, 8, NULL);
        CHECK("M9 nbytes=8 < sizeof(hdr)", rc == EINVAL, "rc=%s", E(rc));
        /* raw message: nbytes field lies (claims 64 KiB, sends 72 bytes) */
        uint8_t rb[256];
        rc = raw_devctl(fd, DCMD_VCRYPTO_CIPHER, 65536, &m, sizeof(m), rb, sizeof(rb));
        CHECK("M10 raw nbytes=65536 but 72 bytes sent", rc == EMSGSIZE || rc == EINVAL, "rc=%s", E(rc));
        rc = raw_devctl(fd, DCMD_VCRYPTO_CIPHER, 0xFFFFFFFFu, &m, sizeof(m), rb, sizeof(rb));
        CHECK("M10b raw nbytes=0xFFFFFFFF", rc == EMSGSIZE || rc == EINVAL, "rc=%s", E(rc));
        /* nbytes smaller than actually sent but >= hdr+iv+len: should work */
        rc = raw_devctl(fd, DCMD_VCRYPTO_CIPHER, sizeof(m), &m, sizeof(m), rb, sizeof(rb));
        CHECK("M10c raw nbytes exact", rc == EOK, "rc=%s", E(rc));
        /* raw message whose nbytes claims hdr+iv+len but the message is truncated
           (sender stops after the header) */
        rc = raw_devctl(fd, DCMD_VCRYPTO_CIPHER, sizeof(m), &m, sizeof(m.h), rb, sizeof(rb));
        CHECK("M10d raw nbytes=72 but only 24 bytes sent", rc == EMSGSIZE || rc == EINVAL, "rc=%s", E(rc));
        /* message bigger than the receive buffer: hdr+iv+64K+extra */
        static uint8_t big[24 + 16 + VCRYPTO_MAX_DATA + 4096];
        memcpy(big, &m.h, sizeof(m.h));
        ((vcrypto_cipher_hdr_t *)big)->len = VCRYPTO_MAX_DATA;
        rc = devctl(fd, DCMD_VCRYPTO_CIPHER, big, sizeof(big), NULL);
        CHECK("M11 nbytes > receive buffer (hdr says 64K, sends 64K+4K)", rc == EMSGSIZE || rc == EOK, "rc=%s", E(rc));
        /* zero-length raw with no payload at all */
        rc = raw_devctl(fd, DCMD_VCRYPTO_CIPHER, 0, NULL, 0, rb, sizeof(rb));
        CHECK("M12 raw CIPHER, nbytes=0, no payload", rc == EINVAL, "rc=%s", E(rc));
        rc = raw_devctl(fd, DCMD_VCRYPTO_SESSION_CREATE, 0, NULL, 0, rb, sizeof(rb));
        CHECK("M12b raw SESSION_CREATE, nbytes=0", rc == EINVAL, "rc=%s", E(rc));
        rc = raw_devctl(fd, DCMD_VCRYPTO_SESSION_DESTROY, 4, &sid, 4, rb, sizeof(rb));
        CHECK("M12c raw SESSION_DESTROY, nbytes=4", rc == EINVAL, "rc=%s", E(rc));
        rc = raw_devctl(fd, DCMD_VCRYPTO_INFO, 0, NULL, 0, rb, 8);
        CHECK("M12d INFO with 8-byte reply buffer", rc == EOK, "rc=%s", E(rc));
    }

    /* unknown dcmds */
    rc = devctl(fd, __DIOTF(_DCMD_MISC, 0x44, vcrypto_cipher_hdr_t), in, 64, NULL);
    CHECK("M13 unknown dcmd 0x44", rc == ENOSYS || rc == ENOTTY, "rc=%s", E(rc));
    rc = devctl(fd, __DIOF(_DCMD_MISC, 0x43, vcrypto_cipher_hdr_t), in, 64, NULL);
    CHECK("M13b CIPHER nr with wrong direction bits", rc == ENOSYS || rc == ENOTTY, "rc=%s", E(rc));
    rc = devctl(fd, 0xFFFFFFFF, in, 64, NULL);
    CHECK("M13c dcmd 0xFFFFFFFF", rc != EOK, "rc=%s", E(rc));

    /* keylen / algo / op */
    static const uint32_t kls[] = {0, 1, 15, 17, 23, 31, 33, 48, 64, 65, 1000, 0xFFFFFFFFu};
    for (unsigned i = 0; i < sizeof(kls) / sizeof(kls[0]); i++) {
        uint8_t key[64]; memset(key, 0x11, 64);
        uint64_t x = 0;
        rc = sess(fd, CBC, ENC, key, kls[i], &x);
        char n[64]; snprintf(n, sizeof n, "M14 keylen=%u rejected", kls[i]);
        CHECK(n, rc != EOK, "rc=%s", E(rc));
        if (rc == EOK) sdestroy(fd, x);
    }
    static const uint32_t okls[] = {16, 24, 32};
    for (unsigned i = 0; i < 3; i++) {
        uint64_t x; rc = sess(fd, CBC, DEC, K16, okls[i], &x);
        char n[64]; snprintf(n, sizeof n, "M15 keylen=%u accepted", okls[i]);
        CHECK(n, rc == EOK, "rc=%s", E(rc));
        if (rc == EOK) sdestroy(fd, x);
    }
    static const uint32_t algos[] = {0, 1, 2, 4, 14, 31, 32, 33, 0x80000003u, 0xFFFFFFFFu};
    for (unsigned i = 0; i < sizeof(algos) / sizeof(algos[0]); i++) {
        uint64_t x; rc = sess(fd, algos[i], ENC, K16, 16, &x);
        char n[64]; snprintf(n, sizeof n, "M16 algo=%u (unsupported) rejected", algos[i]);
        CHECK(n, rc != EOK, "rc=%s", E(rc));
        if (rc == EOK) sdestroy(fd, x);
    }
    static const uint32_t ops[] = {0, 3, 0xFFFFFFFFu};
    for (unsigned i = 0; i < 3; i++) {
        uint64_t x; rc = sess(fd, CBC, ops[i], K16, 16, &x);
        char n[64]; snprintf(n, sizeof n, "M17 op=%u rejected", ops[i]);
        CHECK(n, rc != EOK, "rc=%s", E(rc));
        if (rc == EOK) sdestroy(fd, x);
    }
    sdestroy(fd, sid);
    close(fd);
    unsigned s1 = nsess_dev();
    CHECK("M99 sessions_open back to baseline", s1 == s0, "before=%u after=%u", s0, s1);
    return 0;
}

/* ------------------------------------------------------------------ */
static int t_session(void)
{
    int fd = vopen(), fd2 = vopen(); uint64_t sid, sid2; int rc, st;
    uint8_t iv[16] = {0}, in[64] = {0}, out[64];
    unsigned s0 = nsess_dev();
    rc = ciph(fd, 12345, iv, 16, in, out, 16, &st);
    CHECK("S1 cipher with never-created sid", rc == ENOENT, "rc=%s", E(rc));
    rc = ciph(fd, 0, iv, 16, in, out, 16, &st);
    CHECK("S1b cipher sid=0 on fresh fd", rc == ENOENT, "rc=%s", E(rc));
    rc = sdestroy(fd, 777);
    CHECK("S1c destroy never-created sid", rc == ENOENT, "rc=%s", E(rc));
    sess(fd, CBC, ENC, K16, 16, &sid);
    rc = sdestroy(fd, sid);
    CHECK("S2 destroy", rc == EOK, "rc=%s", E(rc));
    rc = ciph(fd, sid, iv, 16, in, out, 16, &st);
    CHECK("S2b cipher on destroyed sid", rc == ENOENT, "rc=%s", E(rc));
    rc = sdestroy(fd, sid);
    CHECK("S2c double destroy", rc == ENOENT, "rc=%s", E(rc));

    sess(fd, CBC, ENC, K16, 16, &sid);
    sess(fd2, CBC, ENC, K16, 16, &sid2);
    rc = ciph(fd2, sid, iv, 16, in, out, 16, &st);
    CHECK("S3 cipher with sid of another fd", rc == ENOENT, "rc=%s (sid=%llu other=%llu)", E(rc), (unsigned long long)sid, (unsigned long long)sid2);
    rc = sdestroy(fd2, sid);
    CHECK("S3b destroy sid of another fd", rc == ENOENT, "rc=%s", E(rc));
    rc = ciph(fd, sid, iv, 16, in, out, 16, &st);
    CHECK("S3c owner still works", rc == EOK && st == 0, "rc=%s st=%d", E(rc), st);
    sdestroy(fd, sid); sdestroy(fd2, sid2);

    /* destroyed sid reused by device for another fd: old owner must not reach it */
    sess(fd, CBC, ENC, K16, 16, &sid);
    sdestroy(fd, sid);
    sess(fd2, CBC, ENC, K16, 16, &sid2);
    rc = ciph(fd, sid2, iv, 16, in, out, 16, &st);
    CHECK("S4 recycled sid not usable by previous owner", rc == ENOENT, "rc=%s (device reused the id: %s)", E(rc), sid == sid2 ? "yes" : "no");
    sdestroy(fd2, sid2);

    /* per-fd limit */
    uint64_t ids[70]; int n = 0;
    for (int i = 0; i < 70; i++) { if (sess(fd, CBC, ENC, K16, 16, &ids[n]) == EOK) n++; else break; }
    rc = sess(fd, CBC, ENC, K16, 16, NULL);
    CHECK("S5 per-fd session cap (64)", n == 64 && rc == EAGAIN, "created=%d next rc=%s", n, E(rc));
    unsigned s1 = nsess_dev();
    close(fd);
    unsigned s2 = nsess_dev();
    CHECK("S6 close fd without destroy frees device sessions", s1 == s0 + 64 && s2 == s0, "base=%u with64=%u afterclose=%u", s0, s1, s2);

    /* global exhaustion across fds */
    int fds[16]; int tot = 0, nf = 0, lastrc = 0;
    for (nf = 0; nf < 16; nf++) {
        fds[nf] = vopen();
        int k;
        for (k = 0; k < 64; k++) { lastrc = sess(fds[nf], CBC, ENC, K16, 16, NULL); if (lastrc) break; tot++; }
        if (k < 64) { nf++; break; }
    }
    /* the victim is a different process (a fork child has its own pid) */
    pid_t vp = fork();
    if (vp == 0) {
        int fdc = vopen(); uint64_t vsc;
        _exit(sess(fdc, CBC, ENC, K16, 16, &vsc) == EOK ? 0 : 1);
    }
    int vst = 0;
    waitpid(vp, &vst, 0);
    rc = (WIFEXITED(vst) && WEXITSTATUS(vst) == 0) ? EOK : EAGAIN;
    CHECK("S7 one process cannot starve others of device sessions", tot <= 64 && rc == EOK, "hog got %d, other process rc=%s", tot, E(rc));
    int fdv = vopen(); uint64_t vs;
    for (int i = 0; i < nf; i++) close(fds[i]);
    rc = sess(fdv, CBC, ENC, K16, 16, &vs);
    CHECK("S7b after hog closes, create works again", rc == EOK, "rc=%s", E(rc));
    close(fdv);
    unsigned s3 = nsess_dev();
    CHECK("S7c sessions_open back to baseline", s3 == s0, "base=%u now=%u", s0, s3);

    /* fork shares the OCB */
    fd = vopen(); sess(fd, CBC, ENC, K16, 16, &sid);
    pid_t p = fork();
    if (p == 0) {
        int r1 = ciph(fd, sid, iv, 16, in, out, 16, &st);
        int r2 = sdestroy(fd, sid);
        _exit((r1 == EOK ? 0 : 1) | (r2 == EOK ? 0 : 2));
    }
    int ws; waitpid(p, &ws, 0);
    rc = ciph(fd, sid, iv, 16, in, out, 16, &st);
    NOTE("S8 fork", "child exit=%d (0=child could use+destroy parent's session); parent cipher afterwards rc=%s", WEXITSTATUS(ws), E(rc));
    close(fd);
    /* dup */
    fd = vopen(); sess(fd, CBC, ENC, K16, 16, &sid);
    int fdd = dup(fd); close(fd);
    rc = ciph(fdd, sid, iv, 16, in, out, 16, &st);
    CHECK("S9 session survives close of one dup'd fd", rc == EOK && st == 0, "rc=%s", E(rc));
    close(fdd);
    close(fd2);
    unsigned s4 = nsess_dev();
    CHECK("S99 sessions_open back to baseline", s4 == s0, "base=%u now=%u", s0, s4);
    return 0;
}

/* ------------------------------------------------------------------ */
static volatile int g_stop;
static int g_iters = 200;
static int g_shared_fd = -1;
static uint64_t g_shared_sid;
static uint8_t g_shared_key[32];

static int verify_loop(int fd, int iters, unsigned seed, int shared, long *bad, long *errs)
{
    static __thread uint8_t in[16384], hw[16384], sw[16384], back[16384];
    for (int i = 0; i < iters && !g_stop; i++) {
        uint8_t key[32], iv[16];
        int kl = shared ? 32 : (int[]){16, 24, 32}[rand_r(&seed) % 3];
        uint32_t len = 16u * (1u + rand_r(&seed) % (sizeof(in) / 16));
        RAND_bytes(iv, 16); RAND_bytes(in, (int)len);
        uint64_t se, sd = 0; int rc, st = -1, st2 = -1;
        if (shared) { memcpy(key, g_shared_key, 32); se = g_shared_sid; rc = 0; }
        else { RAND_bytes(key, kl); rc = sess(fd, CBC, ENC, key, kl, &se); }
        if (rc == 0) rc = ciph(fd, se, iv, 16, in, hw, len, &st);
        if (!shared) {
            int r2 = sess(fd, CBC, DEC, key, kl, &sd);
            if (r2 == 0 && rc == 0) r2 = ciph(fd, sd, iv, 16, hw, back, len, &st2); else st2 = 0, memcpy(back, in, len);
            sdestroy(fd, se); sdestroy(fd, sd);
            if (r2) { (*errs)++; continue; }
        } else st2 = 0, memcpy(back, in, len);
        if (rc || st || st2) { (*errs)++; if (*errs < 4) fprintf(stderr, "  pid %d err rc=%d st=%d st2=%d\n", getpid(), rc, st, st2); continue; }
        sw_cbc(1, key, kl, iv, in, sw, (int)len);
        if (memcmp(hw, sw, len) || memcmp(back, in, len)) { (*bad)++; if (*bad < 4) fprintf(stderr, "  pid %d MISMATCH len=%u\n", getpid(), len); }
    }
    return 0;
}

static void *thr(void *a)
{
    long bad = 0, errs = 0;
    verify_loop(g_shared_fd, g_iters, (unsigned)(uintptr_t)a, ((uintptr_t)a & 1) == 0, &bad, &errs);
    long *r = malloc(2 * sizeof(long)); r[0] = bad; r[1] = errs; return r;
}

static int t_conc(int nproc, int iters)
{
    unsigned s0 = nsess_dev();
    pid_t kids[64];
    /* churner: create/destroy sessions and open/close fds */
    pid_t ch = fork();
    if (ch == 0) {
        long n = 0;
        for (;;) {
            int fd = vopen(); uint64_t s[8];
            for (int i = 0; i < 8; i++) sess(fd, CBC, i & 1 ? ENC : DEC, K16, 16, &s[i]);
            for (int i = 0; i < 8; i += 2) sdestroy(fd, s[i]);
            close(fd); n++;
        }
    }
    for (int p = 0; p < nproc; p++) {
        kids[p] = fork();
        if (kids[p] == 0) {
            int fd = vopen(); long bad = 0, errs = 0;
            verify_loop(fd, iters, (unsigned)getpid(), 0, &bad, &errs);
            printf("  proc %d: iters=%d mismatches=%ld errors=%ld\n", p, iters, bad, errs);
            fflush(stdout);
            _exit(bad ? 2 : errs ? 1 : 0);
        }
    }
    /* threads in this process sharing one fd (even ids share one session too) */
    g_shared_fd = vopen(); RAND_bytes(g_shared_key, 32);
    sess(g_shared_fd, CBC, ENC, g_shared_key, 32, &g_shared_sid);
    g_iters = iters;
    pthread_t t[8];
    for (uintptr_t i = 0; i < 8; i++) pthread_create(&t[i], NULL, thr, (void *)(i + 1000));
    long tb = 0, te = 0;
    for (int i = 0; i < 8; i++) { long *r; pthread_join(t[i], (void **)&r); tb += r[0]; te += r[1]; free(r); }
    int fails = 0;
    for (int p = 0; p < nproc; p++) { int ws; waitpid(kids[p], &ws, 0); if (!WIFEXITED(ws) || WEXITSTATUS(ws)) fails++; }
    kill(ch, SIGKILL); waitpid(ch, NULL, 0);
    close(g_shared_fd);
    CHECK("C1 parallel processes: device == OpenSSL, round-trip ok", fails == 0, "%d/%d procs had errors/mismatches", fails, nproc);
    CHECK("C2 8 threads on one fd (4 share one session)", tb == 0 && te == 0, "mismatches=%ld errors=%ld", tb, te);
    usleep(200000);
    unsigned s1 = nsess_dev();
    CHECK("C3 sessions_open back to baseline after churn+SIGKILL of churner", s1 == s0, "base=%u now=%u", s0, s1);
    return 0;
}

/* ------------------------------------------------------------------ */
/* Priority inheritance through message passing: a client thread at priority P
   sends a request; the driver records the priority its own dispatch thread ran
   at while serving it (served_prio_max). Needs root or the monitor uid. */
static int t_prio(void)
{
    static const int prios[] = { 30, 7 };
    for (unsigned k = 0; k < sizeof(prios) / sizeof(prios[0]); k++) {
        int p = prios[k], pfd[2];
        if (pipe(pfd)) return 1;
        pid_t kid = fork();
        if (kid == 0) {
            struct sched_param sp = { .sched_priority = p };
            pthread_setschedparam(pthread_self(), SCHED_RR, &sp);
            int fd = vopen(); vcrypto_info_t inf; uint64_t sid;
            uint8_t iv[16] = {0}, in[64] = {0}, out[64];
            int ok = fd >= 0 && info(fd, &inf) == EOK && sess(fd, CBC, ENC, K16, 16, &sid) == EOK &&
                     ciph(fd, sid, iv, 16, in, out, sizeof(in), NULL) == EOK;
            char c = ok ? 'y' : 'n'; (void)!write(pfd[1], &c, 1);
            pause();                                  /* stay alive until the parent has looked */
            _exit(0);
        }
        char c = 0; (void)!read(pfd[0], &c, 1); close(pfd[0]); close(pfd[1]);
        /* The viewer's snapshot, not DCMD_VCRYPTO_CLIENTS: that one is a monitor's
           poll, and a test must not arm the driver's fail-safe (-F). */
        static vcrypto_watch_t w;
        int mfd = open(VCRYPTO_PATH, O_RDONLY), rc = devctl(mfd, DCMD_VCRYPTO_WATCH, &w, sizeof(w), NULL);
        close(mfd);
        const vcrypto_clients_t *cl = &w.clients;
        uint32_t sent = 0, served = 0;
        for (unsigned i = 0; rc == EOK && i < cl->count; i++)
            if (cl->c[i].pid == kid) { sent = cl->c[i].prio_max; served = cl->c[i].served_prio_max; }
        kill(kid, SIGKILL); waitpid(kid, NULL, 0);
        char name[96];
        snprintf(name, sizeof(name), "P%u client at priority %d: measured driver thread priority %u", k + 1, p, served);
        CHECK(name, c == 'y' && rc == EOK && sent == (uint32_t)p && served == (uint32_t)p,
              "requests ok=%c, sent at %u, driver thread ran at %u", c, sent, served);
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* -q: several requests in the device at once. For a driver started with
   -q 2..8; the counters come from the driver's own status page. */
typedef struct {
    int ok;
    unsigned depth, now, peak;
    unsigned long long with[8], waits, urgent, wd, errors, requests;
} dstat_t;

static dstat_t dstat(void)
{
    dstat_t d; memset(&d, 0, sizeof(d));
    static char t[4096];
    int fd = open(VCRYPTO_PATH, O_RDONLY);
    ssize_t n = fd >= 0 ? read(fd, t, sizeof(t) - 1) : -1;
    if (fd >= 0) close(fd);
    if (n <= 0) return d;
    t[n] = 0;
    char *l;
    if ((l = strstr(t, "\nrequests       : "))) d.requests = strtoull(l + 18, NULL, 10);
    if ((l = strstr(t, "\nerrors         : "))) d.errors = strtoull(l + 18, NULL, 10);
    if ((l = strstr(t, " woken by interrupt, "))) d.wd = strtoull(l + 21, NULL, 10);
    if ((l = strstr(t, "\nin flight      : at most ")) == NULL) return d;
    d.depth = (unsigned)strtoul(l + 26, &l, 10);
    if (d.depth < 2 || d.depth > 8 || sscanf(l, " (-q), now %u, peak %u", &d.now, &d.peak) != 2) return d;
    if ((l = strstr(l, "were in flight: ")) == NULL) return d;
    l += 16;
    for (unsigned k = 0; k < d.depth; k++) { d.with[k] = strtoull(l, &l, 10); if (*l == '/') l++; }
    if (sscanf(l, "; %llu waits for a slot, %llu urgent", &d.waits, &d.urgent) != 2) return d;
    d.ok = 1;
    return d;
}

typedef struct {
    int fd, kl, prio, iters, tolerant;  /* tolerant: ENOENT / EBADF end the loop (session or fd gone) */
    int flood;                          /* send without pause: no fresh input, result checked once */
    uint32_t maxlen;                    /* 0: always 64 KiB */
    uint64_t sid;
    uint8_t key[32];
    long bad, errs, done, last_rc;
    uint64_t worst;                     /* slowest round trip, ClockCycles */
    volatile int finished;
} dwork_t;

static void *dworker(void *a)
{
    dwork_t *w = a;
    if (w->prio) {
        struct sched_param sp = { .sched_priority = w->prio };
        pthread_setschedparam(pthread_self(), SCHED_FIFO, &sp);
    }
    uint8_t *in = malloc(VCRYPTO_MAX_DATA), *hw = malloc(VCRYPTO_MAX_DATA), *sw = malloc(VCRYPTO_MAX_DATA);
    unsigned seed = (unsigned)(uintptr_t)w ^ (unsigned)getpid();
    for (int i = 0; (w->iters == 0 || i < w->iters) && !g_stop && in && hw && sw; i++) {
        uint8_t iv[16];
        uint32_t len = w->maxlen ? 16u * (1u + (uint32_t)rand_r(&seed) % (w->maxlen / 16)) : VCRYPTO_MAX_DATA;
        if (!w->flood || i == 0) { RAND_bytes(iv, 16); RAND_bytes(in, (int)len); }
        int st = -1;
        uint64_t t0 = ClockCycles();
        int rc = ciph(w->fd, w->sid, iv, 16, in, hw, len, &st);
        uint64_t dt = ClockCycles() - t0;
        w->last_rc = rc;
        if (w->tolerant && (rc == ENOENT || rc == EBADF)) break;
        if (rc || st) { w->errs++; if (w->errs < 4) fprintf(stderr, "  worker rc=%d st=%d\n", rc, st); continue; }
        if (dt > w->worst) w->worst = dt;
        if (!w->flood || i == 0 || (i & 63) == 0) {
            sw_cbc(1, w->key, w->kl, iv, in, sw, (int)len);
            if (memcmp(hw, sw, len)) { w->bad++; if (w->bad < 4) fprintf(stderr, "  MISMATCH len=%u\n", len); }
        }
        w->done++;
    }
    free(in); free(hw); free(sw);
    w->finished = 1;
    return NULL;
}

/* its own descriptor and its own AES-CBC session with a random key */
static int dwork_init(dwork_t *w, int iters, uint32_t maxlen, int prio)
{
    memset(w, 0, sizeof(*w));
    w->fd = vopen();
    w->kl = (int[]){16, 24, 32}[rand() % 3];
    RAND_bytes(w->key, w->kl);
    w->iters = iters; w->maxlen = maxlen; w->prio = prio;
    return w->fd >= 0 ? sess(w->fd, CBC, ENC, w->key, (uint32_t)w->kl, &w->sid) : EBADF;
}

static int wait_finished(dwork_t *w, int ms)
{
    for (int t = 0; t < ms && !w->finished; t += 10) usleep(10000);
    return w->finished;
}

static double us(uint64_t cycles) { return (double)cycles * 1e6 / (double)SYSPAGE_ENTRY(qtime)->cycles_per_sec; }

static int t_depth(int nthreads, int iters)
{
    dstat_t d0 = dstat();
    unsigned s0 = nsess_dev();
    CHECK("D1 the driver keeps several requests in the device (-q)", d0.ok,
          "depth %u, now %u, peak %u (start the driver with -q 2..8)", d0.depth, d0.now, d0.peak);
    if (!d0.ok) return 1;

    /* D2: many clients at once, every result checked against OpenSSL */
    if (nthreads > 32) nthreads = 32;
    static dwork_t w[32];
    pthread_t t[32];
    int setup = 0;
    for (int i = 0; i < nthreads; i++) setup |= dwork_init(&w[i], iters, 16384, 0);
    for (int i = 0; i < nthreads; i++) pthread_create(&t[i], NULL, dworker, &w[i]);
    long bad = 0, errs = 0, done = 0;
    for (int i = 0; i < nthreads; i++) {
        pthread_join(t[i], NULL);
        bad += w[i].bad; errs += w[i].errs; done += w[i].done;
        sdestroy(w[i].fd, w[i].sid); close(w[i].fd);
    }
    dstat_t d1 = dstat();
    CHECK("D2 parallel clients, each result == OpenSSL", setup == 0 && bad == 0 && errs == 0 && done == (long)nthreads * iters,
          "%d threads x %d requests: %ld correct, %ld mismatches, %ld errors", nthreads, iters, done, bad, errs);

    /* D3: they really were in the device together */
    unsigned long long overlapped = 0;
    for (unsigned k = 1; k < d1.depth; k++) overlapped += d1.with[k] - d0.with[k];
    CHECK("D3 requests overlapped in the device", d1.ok && d1.peak >= 2 && overlapped > 0,
          "peak %u of %u; %llu of %llu requests were submitted while others were in flight",
          d1.peak, d1.depth, overlapped, d1.requests - d0.requests);
    CHECK("D4 no device errors, nothing found by the watchdog, nothing left in flight",
          d1.errors == d0.errors && d1.wd == d0.wd && d1.now == 0,
          "errors %llu -> %llu, watchdog %llu -> %llu, in flight now %u", d0.errors, d1.errors, d0.wd, d1.wd, d1.now);

    /* D5: clients killed while their requests are in the device */
    int rounds = 8, kids = 4, killed = 0;
    for (int r = 0; r < rounds; r++) {
        pid_t pid[8];
        for (int k = 0; k < kids; k++) {
            pid[k] = fork();
            if (pid[k] == 0) {
                dwork_t x; dwork_init(&x, 0, 0, 0);
                for (;;) dworker(&x);
            }
        }
        usleep(150000 + 50000 * (r % 4));
        for (int k = 0; k < kids; k++) { kill(pid[k], SIGKILL); waitpid(pid[k], NULL, 0); killed++; }
    }
    usleep(300000);
    dwork_t v; int vr = dwork_init(&v, 50, 16384, 0);
    dworker(&v); sdestroy(v.fd, v.sid); close(v.fd);
    dstat_t d2 = dstat();
    unsigned s2 = nsess_dev();
    CHECK("D5 clients killed with requests in the device: driver serves on, sessions back",
          vr == 0 && v.done == 50 && v.bad == 0 && s2 == s0 && d2.now == 0 && d2.errors == d1.errors,
          "%d clients killed in %d rounds; afterwards %ld/50 correct, sessions %u (start %u), in flight %u, errors %llu -> %llu",
          killed, rounds, v.done, s2, s0, d2.now, d1.errors, d2.errors);

    /* D6: a session destroyed while other threads have requests on it in the device */
    dwork_t a[3]; int fd = vopen(); uint64_t sid; uint8_t key[32]; RAND_bytes(key, 32);
    int rc = sess(fd, CBC, ENC, key, 32, &sid);
    for (int i = 0; i < 3; i++) {
        memset(&a[i], 0, sizeof(a[i]));
        a[i].fd = fd; a[i].sid = sid; a[i].kl = 32; memcpy(a[i].key, key, 32); a[i].tolerant = 1;
        pthread_create(&t[i], NULL, dworker, &a[i]);
    }
    usleep(300000);
    int drc = sdestroy(fd, sid);
    int fin = 1; long d6bad = 0, d6errs = 0, d6done = 0;
    for (int i = 0; i < 3; i++) { fin &= wait_finished(&a[i], 5000); d6bad += a[i].bad; d6errs += a[i].errs; d6done += a[i].done; }
    for (int i = 0; i < 3 && fin; i++) pthread_join(t[i], NULL);
    dstat_t d3 = dstat();
    CHECK("D6 session destroyed under requests in flight: they finish, later ones get ENOENT",
          rc == 0 && drc == 0 && fin && d6bad == 0 && d6errs == 0 && a[0].last_rc == ENOENT && d3.errors == d2.errors && d3.now == 0,
          "destroy rc=%s, %ld correct before it, %ld mismatches, %ld errors, then rc=%ld; device errors %llu -> %llu",
          E(drc), d6done, d6bad, d6errs, a[0].last_rc, d2.errors, d3.errors);

    /* D7: the descriptor closed by another thread while a request is in the device */
    dwork_t c; int crc = dwork_init(&c, 0, 0, 0); c.tolerant = 1;
    pthread_create(&t[0], NULL, dworker, &c);
    usleep(300000);
    close(c.fd);
    int cfin = wait_finished(&c, 5000);
    if (cfin) pthread_join(t[0], NULL);
    dstat_t d4 = dstat();
    CHECK("D7 descriptor closed during a request: the request is answered, nothing hangs",
          crc == 0 && cfin && c.bad == 0 && c.errs == 0 && c.last_rc == EBADF && d4.now == 0 && nsess_dev() == s0,
          "%ld correct, then rc=%ld; finished=%d, in flight %u", c.done, c.last_rc, cfin, d4.now);
    close(fd);

    /* D8: low-priority threads fill the device with 64 KiB requests while a
       priority-30 client sends small ones. How often the kept last slot is needed
       depends on the timing; vcbench load shows it under longer load. */
    int nlow = (int)d0.depth + 2;
    static dwork_t lo[12]; dwork_t hi;
    g_stop = 0;
    for (int i = 0; i < nlow; i++) { dwork_init(&lo[i], 0, 0, 10); lo[i].flood = 1; pthread_create(&t[i], NULL, dworker, &lo[i]); }
    usleep(200000);
    dstat_t d5 = dstat();
    int hrc = dwork_init(&hi, 300, 1024, 30);
    pthread_t ht; pthread_create(&ht, NULL, dworker, &hi); pthread_join(ht, NULL);
    dstat_t d6 = dstat();
    g_stop = 1;
    long lobad = 0, loerrs = 0, lodone = 0;
    for (int i = 0; i < nlow; i++) { pthread_join(t[i], NULL); lobad += lo[i].bad; loerrs += lo[i].errs; lodone += lo[i].done;
                                     sdestroy(lo[i].fd, lo[i].sid); close(lo[i].fd); }
    g_stop = 0;
    sdestroy(hi.fd, hi.sid); close(hi.fd);
    CHECK("D8 a priority-30 client while priority-10 clients fill the device: every result correct",
          hrc == 0 && hi.done == 300 && hi.bad == 0 && hi.errs == 0 && lobad == 0 && loerrs == 0,
          "priority 30: %ld/300 correct, slowest %.0f us; %d priority-10 clients: %ld correct; kept slot used %llu times, %llu waits for a slot",
          hi.done, us(hi.worst), nlow, lodone, d6.urgent - d5.urgent, d6.waits - d5.waits);

    dstat_t d7 = dstat();
    CHECK("D9 afterwards: sessions back to the start, nothing in flight, no device errors",
          nsess_dev() == s0 && d7.now == 0 && d7.errors == d0.errors && d7.wd == d0.wd,
          "sessions %u (start %u), in flight %u, errors %llu, watchdog %llu", nsess_dev(), s0, d7.now, d7.errors - d0.errors, d7.wd - d0.wd);
    printf("  in flight: peak %u of %u; submitted while 0..%u others were in flight:", d7.peak, d7.depth, d7.depth - 1);
    for (unsigned k = 0; k < d7.depth; k++) printf(" %llu", d7.with[k] - d0.with[k]);
    printf("\n");
    return 0;
}

/* ------------------------------------------------------------------ */
/* DCMD_VCRYPTO_WATCH: a viewer's snapshot. Read-only, for root or the monitor
   uid only, and never mistaken for a monitor's poll. */
static const vcrypto_client_stats_t *watch_me(const vcrypto_watch_t *w, pid_t pid)
{
    for (unsigned i = 0; i < w->clients.count; i++)
        if (w->clients.c[i].pid == pid && (w->clients.c[i].flags & VCRYPTO_CLIENT_OPEN)) return &w->clients.c[i];
    return NULL;
}

static int t_watch(void)
{
    static vcrypto_watch_t a, b;
    int ro = open(VCRYPTO_PATH, O_RDONLY);
    int rc = devctl(ro, DCMD_VCRYPTO_WATCH, &a, sizeof(a), NULL);
    CHECK("W1 snapshot on a read-only descriptor", rc == EOK && a.driver_pid > 0 && a.clients.count >= 1 &&
          memchr(a.irq_how, 0, sizeof(a.irq_how)) != NULL && a.irq_how[0] != 0 && watch_me(&a, getpid()) != NULL,
          "rc=%s, driver pid %d, %u client(s), interrupt: %s", E(rc), (int)a.driver_pid, a.clients.count,
          rc == EOK ? a.irq_how : "-");

    int fd = vopen(); uint64_t sid = 0;
    uint8_t iv[16] = {0}, in[64] = {0}, out[64];
    int ok = fd >= 0 && sess(fd, CBC, ENC, K16, 16, &sid) == EOK && ciph(fd, sid, iv, 16, in, out, sizeof(in), NULL) == EOK;
    rc = devctl(ro, DCMD_VCRYPTO_WATCH, &b, sizeof(b), NULL);
    const vcrypto_client_stats_t *m0 = watch_me(&a, getpid()), *m1 = rc == EOK ? watch_me(&b, getpid()) : NULL;
    CHECK("W2 one request moves exactly the counters it should",
          ok && rc == EOK && m0 && m1 && b.requests == a.requests + 1 && b.bytes == a.bytes + sizeof(in) &&
          b.errors == a.errors && m1->ciphers == m0->ciphers + 1 && m1->bytes == m0->bytes + sizeof(in) &&
          m1->sessions == m0->sessions + 1 && b.sessions_open == a.sessions_open + 1,
          "request ok=%d rc=%s; driver requests %llu -> %llu, bytes +%llu; this client's requests +%llu, sessions %u -> %u",
          ok, E(rc), (unsigned long long)a.requests, (unsigned long long)b.requests, (unsigned long long)(b.bytes - a.bytes),
          m0 && m1 ? (unsigned long long)(m1->ciphers - m0->ciphers) : 0ull, m0 ? m0->sessions : 0, m1 ? m1->sessions : 0);
    if (fd >= 0) close(fd);

    if (a.monitor != VCRYPTO_MONITOR_NONE) {
        NOTE("W3 a viewer is not a monitor", "skipped: a monitor is attached to this driver (state %u)", a.monitor);
    } else {
        for (int i = 0; i < 5 && rc == EOK; i++) rc = devctl(ro, DCMD_VCRYPTO_WATCH, &b, sizeof(b), NULL);
        CHECK("W3 a viewer is not a monitor: five snapshots leave the fail-safe unarmed",
              rc == EOK && b.monitor == VCRYPTO_MONITOR_NONE, "rc=%s, monitor state %u (0 = none attached)", E(rc), b.monitor);
    }

    int pfd[2];
    if (pipe(pfd)) return 1;
    pid_t kid = fork();
    if (kid == 0) {
        int r = -1;
        /* gid 100 is the group the demo's driver gives the node to: this user may
           use the device, and still must not see the other clients */
        if (setgid(100) == 0 && setuid(500) == 0) {
            int f = open(VCRYPTO_PATH, O_RDONLY);
            static vcrypto_watch_t c;
            r = f < 0 ? -errno : devctl(f, DCMD_VCRYPTO_WATCH, &c, sizeof(c), NULL);
        }
        (void)!write(pfd[1], &r, sizeof(r));
        _exit(0);
    }
    int r = -1;
    (void)!read(pfd[0], &r, sizeof(r)); close(pfd[0]); close(pfd[1]);
    waitpid(kid, NULL, 0);
    /* a node the user may not open at all (another group) is as good as EPERM */
    CHECK("W4 another user of the device (uid 500, gid 100) gets no snapshot", r == EPERM || r == -EACCES || r == -EPERM,
          "%s", r < 0 ? (r == -1 ? "could not drop to uid 500" : "open refused") : E(r));

    uint32_t small[8];
    rc = devctl(ro, DCMD_VCRYPTO_WATCH, small, sizeof(small), NULL);
    CHECK("W5 a reply buffer that is too small is refused", rc != EOK, "rc=%s", E(rc));
    close(ro);
    return 0;
}

/* ------------------------------------------------------------------ */
static int t_kill(int rounds)
{
    unsigned s0 = nsess_dev();
    for (int r = 0; r < rounds; r++) {
        pid_t p = fork();
        if (p == 0) {
            int fd = vopen(); uint64_t s[10];
            for (int i = 0; i < 10; i++) sess(fd, CBC, ENC, K16, 16, &s[i]);
            static uint8_t b[VCRYPTO_MAX_DATA], o[VCRYPTO_MAX_DATA]; uint8_t iv[16] = {0};
            for (;;) ciph(fd, s[0], iv, 16, b, o, VCRYPTO_MAX_DATA, NULL);
        }
        usleep(1000 * (1 + (rand() % 50)));
        kill(p, SIGKILL); waitpid(p, NULL, 0);
    }
    usleep(300000);
    unsigned s1 = nsess_dev();
    CHECK("R1 SIGKILL clients mid-request: sessions reclaimed", s1 == s0, "rounds=%d base=%u now=%u", rounds, s0, s1);
    return 0;
}

static int t_storm(int n)
{
    unsigned s0 = nsess_dev(); int fails = 0;
    for (int i = 0; i < n; i++) {
        int fd = open(VCRYPTO_PATH, O_RDWR);
        if (fd < 0) { fails++; continue; }
        if (i & 1) sess(fd, CBC, ENC, K16, 16, NULL);
        close(fd);
    }
    /* fd leak: open many without closing */
    int fds[4096]; int k;
    for (k = 0; k < 4096; k++) { fds[k] = open(VCRYPTO_PATH, O_RDWR); if (fds[k] < 0) break; }
    int e = errno;
    for (int i = 0; i < k; i++) close(fds[i]);
    unsigned s1 = nsess_dev();
    CHECK("R2 open/close storm", fails == 0 && s1 == s0, "%d opens, %d failed; base=%u now=%u", n, fails, s0, s1);
    NOTE("R2b simultaneous opens", "opened %d fds before failing (%s)", k, k < 4096 ? strerror(e) : "no failure");
    return 0;
}

static int t_io(void)
{
    int fd = open(VCRYPTO_PATH, O_RDONLY);
    char a[2048], b[2048]; ssize_t na = read(fd, a, sizeof a);
    lseek(fd, 0, SEEK_SET);
    ssize_t nb = 0, r; while ((r = read(fd, b + nb, 1)) == 1) nb++;
    /* The page is built anew for every read and its uptime line grows by a digit
       at 10 s, 100 s, ...: a page read again right after the 1-byte reads may
       be the one they ended on. */
    ssize_t na2 = pread(fd, a, sizeof a, 0);
    CHECK("R3 1-byte reads give same length as bulk read", (nb == na || nb == na2) && na > 0,
          "bulk=%zd bytewise=%zd bulk after=%zd", na, nb, na2);
    off_t o = lseek(fd, 1000000000LL, SEEK_SET); r = read(fd, a, 100);
    CHECK("R3b read at offset 1e9 returns 0", r == 0, "lseek=%lld read=%zd errno=%d", (long long)o, r, r < 0 ? errno : 0);
    o = lseek(fd, 0x7fffffffffffff00LL, SEEK_SET); r = read(fd, a, 100);
    CHECK("R3c read at offset ~2^63 returns 0", r == 0, "lseek=%lld read=%zd", (long long)o, r);
    o = lseek(fd, -10, SEEK_SET);
    CHECK("R3d lseek negative fails", o == -1, "lseek=%lld errno=%d", (long long)o, errno);
    r = pread(fd, a, 100, 5);
    CHECK("R3e pread offset 5", r > 0, "r=%zd errno=%d", r, r < 0 ? errno : 0);
    r = read(fd, a, 0);
    CHECK("R3f read 0 bytes", r == 0, "r=%zd", r);
    close(fd);
    fd = open(VCRYPTO_PATH, O_RDWR);
    r = write(fd, "hello", 5);
    CHECK("R3g write() is refused, not silently discarded", r < 0 && errno == ENOSYS, "write returned %zd errno=%d", r, r < 0 ? errno : 0);
    close(fd);
    fd = open(VCRYPTO_PATH, O_WRONLY);
    r = read(fd, a, 10);
    CHECK("R3h read on O_WRONLY fd fails", r == -1, "r=%zd errno=%d", r, errno);
    uint64_t sid; int rc = sess(fd, CBC, ENC, K16, 16, &sid);
    NOTE("R3i devctl on O_WRONLY fd", "session create rc=%s", E(rc));
    close(fd);
    fd = open(VCRYPTO_PATH, O_RDONLY);
    rc = sess(fd, CBC, ENC, K16, 16, &sid);
    CHECK("R3j devctl on O_RDONLY fd cannot use the device", rc == EBADF, "session create rc=%s", E(rc));
    close(fd);
    /* non-root */
    pid_t p = fork();
    if (p == 0) {
        if (setgid(100) || setuid(100)) _exit(9);
        int f = open(VCRYPTO_PATH, O_RDWR);
        if (f < 0) _exit(10);
        int rr = sess(f, CBC, ENC, K16, 16, &sid);
        _exit(rr == EOK ? 0 : 11);
    }
    int ws; waitpid(p, &ws, 0);
    NOTE("R4 non-root (uid 100)", "exit=%d (0 = unprivileged user can open /dev/vcrypto and create sessions; 9 = setuid failed; 10 = open failed)", WEXITSTATUS(ws));
    return 0;
}

int main(int argc, char **argv)
{
    if (argc < 2) { fprintf(stderr, "usage: adv malformed|session|conc N ITERS|kill N|storm N|io|prio|watch|depth THREADS ITERS\n"); return 2; }
    srand(time(NULL) ^ getpid());
    if (!strcmp(argv[1], "malformed")) t_malformed();
    else if (!strcmp(argv[1], "session")) t_session();
    else if (!strcmp(argv[1], "conc")) t_conc(argc > 2 ? atoi(argv[2]) : 6, argc > 3 ? atoi(argv[3]) : 100);
    else if (!strcmp(argv[1], "kill")) t_kill(argc > 2 ? atoi(argv[2]) : 20);
    else if (!strcmp(argv[1], "storm")) t_storm(argc > 2 ? atoi(argv[2]) : 1000);
    else if (!strcmp(argv[1], "io")) t_io();
    else if (!strcmp(argv[1], "prio")) t_prio();
    else if (!strcmp(argv[1], "watch")) t_watch();
    else if (!strcmp(argv[1], "depth")) t_depth(argc > 2 ? atoi(argv[2]) : 12, argc > 3 ? atoi(argv[3]) : 100);
    printf("summary: %d pass, %d fail\n", npass, nfail);
    return nfail ? 1 : 0;
}
