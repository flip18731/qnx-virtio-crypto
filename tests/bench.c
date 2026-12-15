/* bench - timing of devc-vcrypto itself (this project's driver, not of QNX)
 *   vcbench size  [N]          latency of one encrypt request through /dev/vcrypto, per size
 *   vcbench rate  [S] [K] [B]  throughput: K clients send B-byte requests for S seconds
 *   vcbench load  [N] [K]      a priority-30 client alone, then with K priority-10 clients
 *                              sending 64 KiB requests without pause; also counts how many
 *                              background requests get in between (see below)
 * Each latency is one devctlv() round trip: client -> driver -> device -> interrupt -> reply.
 * Measured with ClockCycles(); results in microseconds (min, median, p99, max).
 * Run it inside a VM: the numbers describe that VM, not real hardware.
 * SPDX-License-Identifier: Apache-2.0 */
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <devctl.h>
#include <sys/neutrino.h>
#include <sys/syspage.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include "vcrypto.h"

static const uint8_t KEY[16] = {0x2b,0x7e,0x15,0x16,0x28,0xae,0xd2,0xa6,0xab,0xf7,0x15,0x88,0x09,0xcf,0x4f,0x3c};

static void setprio(int p)
{
    struct sched_param sp = { .sched_priority = p };
    if (pthread_setschedparam(pthread_self(), SCHED_FIFO, &sp) != EOK) { perror("setschedparam"); exit(2); }
}

static int open_session(uint64_t *sid)
{
    int fd = open(VCRYPTO_PATH, O_RDWR);
    if (fd < 0) { perror("open " VCRYPTO_PATH); exit(2); }
    vcrypto_session_t s; memset(&s, 0, sizeof(s));
    s.algo = VCRYPTO_CIPHER_AES_CBC; s.op = VCRYPTO_OP_ENCRYPT; s.keylen = 16; memcpy(s.key, KEY, 16);
    int rc = devctl(fd, DCMD_VCRYPTO_SESSION_CREATE, &s, sizeof(s), NULL);
    if (rc != EOK) { fprintf(stderr, "session create: %s\n", strerror(rc)); exit(2); }
    *sid = s.session_id;
    return fd;
}

static int vc_encrypt(int fd, uint64_t sid, const uint8_t *in, uint8_t *out, uint32_t len)
{
    static const uint8_t iv[16];
    vcrypto_cipher_hdr_t h = { .session_id = sid, .ivlen = 16, .len = len };
    iov_t sv[3], rv[2];
    SETIOV(&sv[0], &h, sizeof(h)); SETIOV(&sv[1], (void *)iv, 16); SETIOV(&sv[2], (void *)in, len);
    SETIOV(&rv[0], &h, sizeof(h)); SETIOV(&rv[1], out, len);
    int rc = devctlv(fd, DCMD_VCRYPTO_CIPHER, 3, 2, sv, rv, NULL);
    return rc != EOK ? rc : h.status ? EIO : EOK;
}

static int cmp_u64(const void *a, const void *b)
{
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return x < y ? -1 : x > y;
}

/* n timed requests of len bytes; prints one result line */
static int run(int fd, uint64_t sid, uint32_t len, int n, const char *label)
{
    uint8_t *in = calloc(1, len), *out = malloc(len);
    uint64_t *t = malloc(sizeof(*t) * (size_t)n);
    if (!in || !out || !t) { perror("malloc"); exit(2); }
    for (int i = 0; i < 20; i++) vc_encrypt(fd, sid, in, out, len);          /* warm-up */
    int fails = 0;
    for (int i = 0; i < n; i++) {
        uint64_t c0 = ClockCycles();
        if (vc_encrypt(fd, sid, in, out, len) != EOK) fails++;
        t[i] = ClockCycles() - c0;
    }
    qsort(t, (size_t)n, sizeof(*t), cmp_u64);
    double us = 1e6 / (double)SYSPAGE_ENTRY(qtime)->cycles_per_sec;
    printf("%-28s n=%-6d min %8.1f  median %8.1f  p99 %8.1f  max %8.1f us  failed %d\n", label, n,
           t[0] * us, t[n / 2] * us, t[(size_t)n * 99 / 100] * us, t[n - 1] * us, fails);
    fflush(stdout);
    free(in); free(out); free(t);
    return fails;
}

static int cmd_size(int n)
{
    static const uint32_t sizes[] = { 16, 256, 4096, 65536 };
    setprio(30);
    uint64_t sid; int fd = open_session(&sid), fails = 0;
    printf("# one client at priority 30, AES-128-CBC encrypt, one request at a time\n");
    for (unsigned k = 0; k < sizeof(sizes) / sizeof(sizes[0]); k++) {
        char label[40]; snprintf(label, sizeof(label), "request %6u bytes", sizes[k]);
        fails += run(fd, sid, sizes[k], sizes[k] >= 65536 ? n / 4 : n, label);
    }
    close(fd);
    return fails ? 1 : 0;
}

static int cmd_load(int n, int k)
{
    setprio(30);
    uint64_t sid; int fd = open_session(&sid), fails = 0;
    printf("# a client at priority 30 sends 64-byte requests; background clients at priority 10\n");
    printf("# send 64 KiB requests without pause. The driver keeps at most -q requests in the device.\n");
    fails += run(fd, sid, 64, n, "priority 30, alone");
    pid_t kids[16]; if (k > 16) k = 16;
    for (int i = 0; i < k; i++) {
        kids[i] = fork();
        if (kids[i] == 0) {
            setprio(10);
            uint64_t bsid; int bfd = open_session(&bsid);
            static uint8_t in[65536], out[65536];
            for (;;) vc_encrypt(bfd, bsid, in, out, sizeof(in));
        }
    }
    sleep(1);                                       /* let the background load start */
    char label[40]; snprintf(label, sizeof(label), "priority 30, %d x prio-10 load", k);
    fails += run(fd, sid, 64, n, label);

    /* Independent of timing noise: count the background requests the device completed
       between a status read before and a status read after each of our requests. The
       driver has one dispatch thread and QNX hands it waiting messages in priority order,
       so normally at most two slip in, whatever the number of background clients: one
       that the driver took before our request arrived, one before our second status read.
       More can appear if this client's virtual CPU is paused by the host. Reported, not
       asserted. */
    unsigned hist[4] = {0}, worst = 0;
    uint8_t in[64] = {0}, out[64];
    for (int i = 0; i < n; i++) {
        vcrypto_info_t a, b;
        if (devctl(fd, DCMD_VCRYPTO_INFO, &a, sizeof(a), NULL) != EOK) { fails++; continue; }
        if (vc_encrypt(fd, sid, in, out, sizeof(in)) != EOK) { fails++; continue; }
        if (devctl(fd, DCMD_VCRYPTO_INFO, &b, sizeof(b), NULL) != EOK) { fails++; continue; }
        unsigned others = (unsigned)(b.requests - a.requests - 1);
        if (others > worst) worst = others;
        hist[others < 3 ? others : 3]++;
    }
    printf("%-28s n=%-6d background requests in between: 0: %u, 1: %u, 2: %u, 3+: %u (max %u)\n",
           "priority 30, counted", n, hist[0], hist[1], hist[2], hist[3], worst);
    for (int i = 0; i < k; i++) { kill(kids[i], SIGKILL); waitpid(kids[i], NULL, 0); }
    close(fd);
    return fails ? 1 : 0;
}

/* throughput: k client processes, each with its own session, send len-byte
   requests without pause for secs seconds. Run it once with the driver at
   -q 1 and once at -q N: the difference is what requests in flight together buy. */
static int cmd_rate(int secs, int k, uint32_t len)
{
    if (k < 1) k = 1;
    if (k > 16) k = 16;
    if (len < 16 || len > 65536 || len % 16) len = 65536;
    int pfd[2];
    if (pipe(pfd)) return 2;
    pid_t kids[16];
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    for (int i = 0; i < k; i++) {
        kids[i] = fork();
        if (kids[i] == 0) {
            setprio(10);
            uint64_t sid; int fd = open_session(&sid);
            static uint8_t in[65536], out[65536];
            struct timespec now, end = t0;
            end.tv_sec += secs;
            unsigned long n = 0, fails = 0;
            do {
                if (vc_encrypt(fd, sid, in, out, len) == EOK) n++; else fails++;
                clock_gettime(CLOCK_MONOTONIC, &now);
            } while (now.tv_sec < end.tv_sec || (now.tv_sec == end.tv_sec && now.tv_nsec < end.tv_nsec));
            unsigned long r[2] = { n, fails };
            (void)!write(pfd[1], r, sizeof(r));
            _exit(0);
        }
    }
    unsigned long total = 0, fails = 0;
    for (int i = 0; i < k; i++) {
        unsigned long r[2] = { 0, 1 };
        if (read(pfd[0], r, sizeof(r)) != (ssize_t)sizeof(r)) fails++;
        total += r[0]; fails += r[1];
        waitpid(kids[i], NULL, 0);
    }
    clock_gettime(CLOCK_MONOTONIC, &t1);
    double s = (double)(t1.tv_sec - t0.tv_sec) + (double)(t1.tv_nsec - t0.tv_nsec) / 1e9;
    printf("rate: %d client(s) x %u-byte requests for %.1f s: %lu requests, %.0f requests/s, %.1f MB/s, failed %lu\n",
           k, (unsigned)len, s, total, (double)total / s, (double)total * len / s / 1e6, fails);
    return fails ? 1 : 0;
}

int main(int argc, char **argv)
{
    if (argc >= 2 && !strcmp(argv[1], "size"))
        return cmd_size(argc > 2 ? atoi(argv[2]) : 2000);
    if (argc >= 2 && !strcmp(argv[1], "load"))
        return cmd_load(argc > 2 ? atoi(argv[2]) : 2000, argc > 3 ? atoi(argv[3]) : 4);
    if (argc >= 2 && !strcmp(argv[1], "rate"))
        return cmd_rate(argc > 2 ? atoi(argv[2]) : 5, argc > 3 ? atoi(argv[3]) : 4,
                        argc > 4 ? (uint32_t)atoi(argv[4]) : 65536);
    fprintf(stderr, "usage: vcbench size [N] | vcbench load [N] [K] | vcbench rate [SECONDS] [K] [BYTES]\n");
    return 2;
}
