/* fuzz - randomised robustness test for /dev/vcrypto (devc-vcrypto).
 *
 *   vcfuzz N [seed] [procs]
 *
 * Each of `procs` processes (default 4) sends N randomly chosen messages to the
 * driver: raw _IO_DEVCTL / _IO_READ / _IO_LSEEK messages with random header
 * fields, lengths and payload (some flagged as combine messages), mutated
 * session-create/destroy/cipher requests, and random open/close of descriptors
 * in all open modes. Every 64 messages a process runs an oracle: a valid
 * AES-CBC request whose result must equal OpenSSL.
 *
 * Invariants checked (each is one PASS/FAIL line):
 *   F1  no process hung (a 10 s watchdog per message) or crashed
 *   F2  every oracle request matched OpenSSL
 *   F3  the driver was never restarted (same pid before and after)
 *   F4  device sessions return to the baseline once the fuzzers exit
 *   F5  the driver still serves correct requests afterwards
 *
 * The seed is printed, so a failing run can be repeated exactly.
 * SPDX-License-Identifier: Apache-2.0 */
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <devctl.h>
#include <sys/iomsg.h>
#include <sys/neutrino.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <openssl/evp.h>
#include "vcrypto.h"

#define MAXP 16
#define POOL 6
#define BIG (VCRYPTO_MAX_DATA + 8192)

static uint64_t rs;
static uint64_t rnd(void) { rs ^= rs << 13; rs ^= rs >> 7; rs ^= rs << 17; return rs; }
static uint32_t pick(uint32_t n) { return (uint32_t)(rnd() % n); }
static void fill(uint8_t *p, size_t n) { for (size_t i = 0; i < n; i++) p[i] = (uint8_t)rnd(); }

/* lengths that hit boundaries far more often than uniform random would */
static uint32_t fuzz_len(void)
{
    static const uint32_t edge[] = { 0, 1, 15, 16, 17, 31, 32, 48, 4095, 4096, 4097,
        VCRYPTO_MAX_DATA - 16, VCRYPTO_MAX_DATA - 1, VCRYPTO_MAX_DATA, VCRYPTO_MAX_DATA + 1,
        VCRYPTO_MAX_DATA + 16, 0x7FFFFFFF, 0x80000000u, 0xFFFFFFF0u, 0xFFFFFFFFu };
    switch (pick(4)) {
    case 0: return edge[pick(sizeof(edge) / sizeof(edge[0]))];
    case 1: return pick(256);
    case 2: return pick(8192);
    default: return (uint32_t)rnd();
    }
}

static const unsigned dcmds[] = { DCMD_VCRYPTO_INFO, DCMD_VCRYPTO_SESSION_CREATE,
    DCMD_VCRYPTO_SESSION_DESTROY, DCMD_VCRYPTO_CIPHER };
static unsigned fuzz_dcmd(void)
{
    switch (pick(5)) {
    case 0: return (unsigned)rnd();                                   /* anything */
    case 1: return dcmds[pick(4)] ^ (1u << pick(32));                 /* one bit off */
    default: return dcmds[pick(4)];
    }
}

static uint8_t sbuf[BIG], rbuf[BIG];
static int fds[POOL];
static uint64_t sids[32]; static int nsids;
static long stat_msgs, stat_ok, stat_oracle;

static int open_any(void)
{
    static const int modes[] = { O_RDWR, O_RDONLY, O_WRONLY, O_RDWR | O_NONBLOCK };
    return open(VCRYPTO_PATH, modes[pick(4)]);
}

static int fd_any(void)
{
    int i = (int)pick(POOL);
    if (fds[i] < 0) fds[i] = open_any();
    return fds[i];
}

static long send_raw(int fd, void *hdr, size_t hlen, size_t plen)
{
    iov_t sv[2], rv[1];
    SETIOV(&sv[0], hdr, hlen); SETIOV(&sv[1], sbuf, plen);
    SETIOV(&rv[0], rbuf, pick(4) ? sizeof(rbuf) : pick(64));
    alarm(10);
    long r = MsgSendv(fd, sv, plen ? 2 : 1, rv, 1);
    alarm(0);
    return r;
}

/* one random message */
static void fuzz_one(void)
{
    int fd = fd_any();
    if (fd < 0) return;
    stat_msgs++;
    long r = -1;
    switch (pick(10)) {
    case 0: case 1: case 2: {                       /* raw devctl, random header */
        io_devctl_t m; memset(&m, 0, sizeof(m));
        m.i.type = _IO_DEVCTL;
        m.i.combine_len = sizeof(m.i) | (pick(6) ? 0 : _IO_COMBINE_FLAG);
        m.i.dcmd = fuzz_dcmd();
        m.i.nbytes = fuzz_len();
        m.i.zero = pick(8) ? 0 : (uint32_t)rnd();
        size_t plen = pick(3) ? (m.i.nbytes < BIG ? m.i.nbytes : pick(BIG)) : pick(BIG);
        if (plen > BIG) plen = BIG;
        if (pick(2) && plen >= sizeof(vcrypto_cipher_hdr_t)) {
            /* plausible cipher header with a known or random session id */
            vcrypto_cipher_hdr_t *h = (vcrypto_cipher_hdr_t *)sbuf;
            fill(sbuf, plen);
            h->session_id = nsids && pick(2) ? sids[pick(nsids)] : rnd() % 300;
            h->ivlen = pick(3) ? 16 : fuzz_len();
            h->len = pick(2) ? (uint32_t)(plen - sizeof(*h) - 16) : fuzz_len();
        } else fill(sbuf, plen);
        r = send_raw(fd, &m.i, sizeof(m.i), plen);
        break;
    }
    case 3: {                                       /* raw read */
        io_read_t m; memset(&m, 0, sizeof(m));
        m.i.type = _IO_READ;
        m.i.combine_len = sizeof(m.i) | (pick(6) ? 0 : _IO_COMBINE_FLAG);
        m.i.nbytes = fuzz_len();
        m.i.xtype = pick(4) ? _IO_XTYPE_NONE : (uint32_t)rnd();
        r = send_raw(fd, &m.i, sizeof(m.i), pick(4) ? 0 : pick(64));
        break;
    }
    case 4: {                                       /* combine: lseek + devctl in one message */
        struct { struct _io_lseek l; struct _io_devctl d; vcrypto_cipher_hdr_t h; } c;
        memset(&c, 0, sizeof(c));
        c.l.type = _IO_LSEEK; c.l.combine_len = sizeof(c.l) | _IO_COMBINE_FLAG;
        c.l.whence = (short)pick(4); c.l.offset = (int64_t)rnd();
        c.d.type = _IO_DEVCTL; c.d.combine_len = sizeof(c.d);
        c.d.dcmd = fuzz_dcmd(); c.d.nbytes = fuzz_len();
        c.h.session_id = nsids ? sids[pick(nsids)] : 0; c.h.ivlen = 16; c.h.len = 16 * pick(64);
        fill(sbuf, 4096);
        r = send_raw(fd, &c, sizeof(c), pick(2) ? 4096 : 0);
        break;
    }
    case 5: {                                       /* session create, mutated fields */
        vcrypto_session_t s; memset(&s, 0, sizeof(s));
        s.algo = pick(3) ? VCRYPTO_CIPHER_AES_CBC : (uint32_t)(pick(2) ? pick(20) : rnd());
        s.op = pick(3) ? 1 + pick(2) : (uint32_t)rnd();
        s.keylen = pick(3) ? 16 + 8 * pick(3) : fuzz_len();
        s.reserved = pick(8) ? 0 : (uint32_t)rnd();
        fill(s.key, sizeof(s.key));
        alarm(10);
        r = devctl(fd, DCMD_VCRYPTO_SESSION_CREATE, &s, pick(6) ? sizeof(s) : pick(sizeof(s)), NULL);
        alarm(0);
        if (r == EOK && nsids < 32) sids[nsids++] = s.session_id;
        r = r == EOK ? 0 : -1;
        break;
    }
    case 6: {                                       /* session destroy, known or random id */
        uint64_t id = nsids && pick(2) ? sids[pick(nsids)] : rnd() % 300;
        alarm(10);
        r = devctl(fd, DCMD_VCRYPTO_SESSION_DESTROY, &id, sizeof(id), NULL) == EOK ? 0 : -1;
        alarm(0);
        break;
    }
    case 7: case 8: {                               /* cipher via devctlv, random shapes */
        vcrypto_cipher_hdr_t h = { .session_id = nsids && pick(4) ? sids[pick(nsids)] : rnd() % 300,
                                   .ivlen = pick(3) ? 16 : pick(40), .len = 0 };
        uint32_t len = pick(3) ? 16 * pick(64) : pick(BIG - 64);
        h.len = pick(4) ? len : fuzz_len();
        fill(sbuf, len + 64);
        iov_t sv[3], rv[2];
        SETIOV(&sv[0], &h, sizeof(h)); SETIOV(&sv[1], sbuf, h.ivlen < 64 ? h.ivlen : 64);
        SETIOV(&sv[2], sbuf + 64, len);
        SETIOV(&rv[0], &h, sizeof(h)); SETIOV(&rv[1], rbuf, pick(4) ? len : pick(BIG));
        alarm(10);
        r = devctlv(fd, DCMD_VCRYPTO_CIPHER, 3, 2, sv, rv, NULL) == EOK ? 0 : -1;
        alarm(0);
        break;
    }
    default: {                                      /* drop a descriptor (its sessions go with it) */
        int i = (int)pick(POOL);
        if (fds[i] >= 0) { close(fds[i]); fds[i] = -1; nsids = 0; }
        break;
    }
    }
    if (r >= 0) stat_ok++;
}

static int sw_cbc(const uint8_t *key, const uint8_t *iv, const uint8_t *in, uint8_t *out, int len)
{
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    int l1 = 0, l2 = 0, ok = EVP_EncryptInit_ex(c, EVP_aes_128_cbc(), NULL, key, iv);
    EVP_CIPHER_CTX_set_padding(c, 0);
    ok = ok && EVP_EncryptUpdate(c, out, &l1, in, len) && EVP_EncryptFinal_ex(c, out + l1, &l2);
    EVP_CIPHER_CTX_free(c);
    return ok ? 0 : -1;
}

/* a valid request on a fresh descriptor must still give the right answer.
   0 = match, 1 = mismatch or error */
static int oracle(void)
{
    uint8_t key[16], iv[16], in[1024], out[1024], ref[1024];
    fill(key, 16); fill(iv, 16);
    int len = 16 * (1 + (int)pick(64));
    fill(in, (size_t)len);
    int fd = open(VCRYPTO_PATH, O_RDWR);
    if (fd < 0) return 1;
    vcrypto_session_t s; memset(&s, 0, sizeof(s));
    s.algo = VCRYPTO_CIPHER_AES_CBC; s.op = VCRYPTO_OP_ENCRYPT; s.keylen = 16; memcpy(s.key, key, 16);
    /* the 10 s watchdog covers one message at a time, never several */
    alarm(10);
    int rc = devctl(fd, DCMD_VCRYPTO_SESSION_CREATE, &s, sizeof(s), NULL);
    alarm(0);
    if (rc == EAGAIN) {     /* our fuzz descriptors used up the per-process quota */
        for (int i = 0; i < POOL; i++) if (fds[i] >= 0) { close(fds[i]); fds[i] = -1; }
        nsids = 0;
        alarm(10);
        rc = devctl(fd, DCMD_VCRYPTO_SESSION_CREATE, &s, sizeof(s), NULL);
        alarm(0);
    }
    int bad = 1;
    if (rc == EOK) {
        vcrypto_cipher_hdr_t h = { .session_id = s.session_id, .ivlen = 16, .len = (uint32_t)len };
        iov_t sv[3], rv[2];
        SETIOV(&sv[0], &h, sizeof(h)); SETIOV(&sv[1], iv, 16); SETIOV(&sv[2], in, len);
        SETIOV(&rv[0], &h, sizeof(h)); SETIOV(&rv[1], out, len);
        alarm(10);
        rc = devctlv(fd, DCMD_VCRYPTO_CIPHER, 3, 2, sv, rv, NULL);
        alarm(0);
        bad = rc != EOK || h.status != 0 || sw_cbc(key, iv, in, ref, len) || memcmp(out, ref, (size_t)len);
    }
    close(fd);
    stat_oracle++;
    return bad;
}

static int driver_info(vcrypto_info_t *inf, pid_t *pid)
{
    int fd = open(VCRYPTO_PATH, O_RDONLY);
    if (fd < 0) return errno;
    struct _server_info si;
    int rc = ConnectServerInfo(0, fd, &si) == fd ? EOK : errno;
    if (rc == EOK && pid) *pid = si.pid;
    if (rc == EOK && inf) rc = devctl(fd, DCMD_VCRYPTO_INFO, inf, sizeof(*inf), NULL);
    close(fd);
    return rc;
}

static int npass, nfail;
#define CHECK(name, cond, ...) do { int _c = (cond); printf("[%s] %s: ", _c ? "PASS" : "FAIL", name); \
    printf(__VA_ARGS__); printf("\n"); fflush(stdout); if (_c) npass++; else nfail++; } while (0)

int main(int argc, char *argv[])
{
    if (argc < 2) { fprintf(stderr, "usage: %s N [seed] [procs]\n", argv[0]); return 2; }
    long n = atol(argv[1]);
    uint64_t seed = argc > 2 ? strtoull(argv[2], NULL, 0) : (uint64_t)time(NULL);
    int procs = argc > 3 ? atoi(argv[3]) : 4;
    if (procs < 1) procs = 1;
    if (procs > MAXP) procs = MAXP;
    signal(SIGPIPE, SIG_IGN);

    vcrypto_info_t i0, i1; pid_t pid0 = 0, pid1 = 0;
    if (driver_info(&i0, &pid0) != EOK) { printf("[FAIL] driver not reachable\n"); return 1; }
    printf("fuzzing pid %d: %d processes x %ld messages, seed %llu\n", pid0, procs, n, (unsigned long long)seed);
    fflush(stdout);

    pid_t kids[MAXP];
    for (int p = 0; p < procs; p++) {
        kids[p] = fork();
        if (kids[p] == 0) {
            rs = seed * 0x9E3779B97F4A7C15ull + (uint64_t)p + 1;
            for (int k = 0; k < 8; k++) rnd();
            for (int i = 0; i < POOL; i++) fds[i] = -1;
            int bad = 0;
            for (long it = 1; it <= n; it++) {
                fuzz_one();
                if (it % 64 == 0) bad += oracle();
            }
            bad += oracle();
            printf("  proc %d: %ld messages (%ld accepted, the rest refused), %ld oracle checks, %d wrong\n",
                   p, stat_msgs, stat_ok, stat_oracle, bad);
            fflush(stdout);
            _exit(bad ? 3 : 0);
        }
    }
    int crashed = 0, wrong = 0;
    for (int p = 0; p < procs; p++) {
        int ws; waitpid(kids[p], &ws, 0);
        if (WIFSIGNALED(ws)) { crashed++; printf("  proc %d killed by signal %d%s\n", p, WTERMSIG(ws), WTERMSIG(ws) == SIGALRM ? " (watchdog: request hung)" : ""); }
        else if (WEXITSTATUS(ws) == 3) wrong++;
        else if (WEXITSTATUS(ws)) crashed++;
    }
    usleep(200000);
    int rc = driver_info(&i1, &pid1);
    rs = seed ^ 0xA5A5A5A5u;
    int after = 0;
    for (int k = 0; k < 20; k++) after += oracle();

    CHECK("F1 no fuzzer process hung or crashed", crashed == 0, "%d of %d", crashed, procs);
    CHECK("F2 every oracle request during fuzzing == OpenSSL", wrong == 0, "%d processes saw a wrong result", wrong);
    CHECK("F3 driver never restarted", rc == EOK && pid1 == pid0, "pid before %d, after %d", pid0, pid1);
    CHECK("F4 device sessions back to baseline", rc == EOK && i1.sessions_open == i0.sessions_open,
          "before %u, after %u", i0.sessions_open, i1.sessions_open);
    CHECK("F5 driver still correct after fuzzing", after == 0, "%d of 20 requests wrong", after);
    printf("summary: %d pass, %d fail (%ld messages in total, seed %llu)\n", npass, nfail, n * procs, (unsigned long long)seed);
    return nfail ? 1 : 0;
}
