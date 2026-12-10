/* abuse - misbehaving but protocol-valid clients of /dev/vcrypto, for vcguard.
 *
 *   vcabuse MODE SECONDS
 *
 *   churn   create and destroy sessions in a loop, never encrypt anything
 *           (loads the device's control queue; every request succeeds)
 *   squat   hold as many sessions as the quota allows, keep asking for more
 *   scan    probe session ids that belong to other clients (cipher / destroy)
 *   fds     open and close descriptors in a loop, asking only for device info
 *   hoard   4 processes each grab every session their quota allows, then sit idle
 *           (together they can hold every session the device has)
 *   prio    QNX priority-inheritance hog: 2 threads at priority 30 send valid, error-free
 *           cipher requests back to back; the single-threaded driver inherits their
 *           priority and works for them ahead of everyone at normal priority
 *   mix     churn, squat, scan and fds in turn, a few seconds each
 *
 * None of these send a malformed message; churn and fds do not even produce an
 * error, so a rule like "most requests fail" does not see them.
 * Prints how many requests the driver refused because of a quota (EAGAIN).
 * SPDX-License-Identifier: Apache-2.0 */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <pthread.h>
#include <sched.h>
#include <sys/wait.h>
#include <devctl.h>
#include "vcrypto.h"

static double now_s(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec + (double)t.tv_nsec / 1e9;
}

static long eagain;

static int create(int fd, uint64_t *sid)
{
    vcrypto_session_t s = { .algo = VCRYPTO_CIPHER_AES_CBC, .op = VCRYPTO_OP_ENCRYPT, .keylen = 16 };
    memset(s.key, 0x5a, 16);
    int rc = devctl(fd, DCMD_VCRYPTO_SESSION_CREATE, &s, sizeof(s), NULL);
    if (rc == EAGAIN) eagain++;
    if (rc == EOK) *sid = s.session_id;
    return rc;
}

static void churn(double until)
{
    int fd = open(VCRYPTO_PATH, O_RDWR);
    if (fd < 0) { perror(VCRYPTO_PATH); return; }
    uint64_t sid;
    while (now_s() < until) {
        if (create(fd, &sid) == EOK) devctl(fd, DCMD_VCRYPTO_SESSION_DESTROY, &sid, sizeof(sid), NULL);
        else usleep(10000);
    }
    close(fd);
}

static void squat(double until)
{
    int fd[4];
    for (int i = 0; i < 4; i++) fd[i] = open(VCRYPTO_PATH, O_RDWR);
    uint64_t sid;
    while (now_s() < until) {
        for (int i = 0; i < 4; i++) if (fd[i] >= 0) create(fd[i], &sid);
        usleep(20000);
    }
    for (int i = 0; i < 4; i++) if (fd[i] >= 0) close(fd[i]);
}

static void scan(double until)
{
    int fd = open(VCRYPTO_PATH, O_RDWR);
    if (fd < 0) { perror(VCRYPTO_PATH); return; }
    struct { vcrypto_cipher_hdr_t h; uint8_t iv[16], d[16]; } m;
    for (uint64_t id = 0; now_s() < until; id = (id + 1) & 0xff) {
        memset(&m, 0, sizeof(m));
        m.h.session_id = id;
        m.h.ivlen = 16;
        m.h.len = 16;
        devctl(fd, DCMD_VCRYPTO_CIPHER, &m, sizeof(m), NULL);
        devctl(fd, DCMD_VCRYPTO_SESSION_DESTROY, &id, sizeof(id), NULL);
        usleep(2000);
    }
    close(fd);
}

static void fds(double until)
{
    vcrypto_info_t inf;
    while (now_s() < until) {
        int fd = open(VCRYPTO_PATH, O_RDONLY);
        if (fd >= 0) {
            devctl(fd, DCMD_VCRYPTO_INFO, &inf, sizeof(inf), NULL);
            close(fd);
        }
    }
}

static double hog_until;
static void *hog_thread(void *arg)
{
    (void)arg;
    int fd = open(VCRYPTO_PATH, O_RDWR);
    uint64_t sid;
    if (fd < 0 || create(fd, &sid) != EOK) return NULL;
    struct { vcrypto_cipher_hdr_t h; uint8_t iv[16], d[64]; } m;
    while (now_s() < hog_until) {
        memset(&m, 0, sizeof(m));
        m.h.session_id = sid;
        m.h.ivlen = 16;
        m.h.len = sizeof(m.d);
        devctl(fd, DCMD_VCRYPTO_CIPHER, &m, sizeof(m), NULL);
    }
    close(fd);
    return NULL;
}

static void prio(double until)
{
    pthread_t t[2];
    pthread_attr_t a;
    struct sched_param sp = { .sched_priority = 30 };
    hog_until = until;
    pthread_attr_init(&a);
    pthread_attr_setinheritsched(&a, PTHREAD_EXPLICIT_SCHED);
    pthread_attr_setschedpolicy(&a, SCHED_RR);
    pthread_attr_setschedparam(&a, &sp);
    for (int i = 0; i < 2; i++) {
        if (pthread_create(&t[i], &a, hog_thread, NULL) != EOK) { perror("pthread_create"); return; }
    }
    for (int i = 0; i < 2; i++) pthread_join(t[i], NULL);
}

static void hoard_one(double until)
{
    int fd[4];
    uint64_t sid;
    long held = 0;
    for (int i = 0; i < 4; i++) {
        fd[i] = open(VCRYPTO_PATH, O_RDWR);
        while (fd[i] >= 0 && create(fd[i], &sid) == EOK) held++;
    }
    printf("vcabuse hoard: pid %d holds %ld session(s)\n", getpid(), held);
    fflush(stdout);
    while (now_s() < until) usleep(100000);
    for (int i = 0; i < 4; i++) if (fd[i] >= 0) close(fd[i]);
}

static void hoard(double until)
{
    for (int i = 0; i < 4; i++) {
        if (fork() == 0) { hoard_one(until); _exit(0); }
    }
    while (wait(NULL) > 0) {}
}

int main(int argc, char *argv[])
{
    if (argc != 3) { fprintf(stderr, "usage: %s churn|squat|scan|fds|hoard|prio|mix SECONDS\n", argv[0]); return 2; }
    double secs = atof(argv[2]), t0 = now_s();
    void (*f)(double) = NULL;
    if (!strcmp(argv[1], "churn")) f = churn;
    else if (!strcmp(argv[1], "squat")) f = squat;
    else if (!strcmp(argv[1], "scan")) f = scan;
    else if (!strcmp(argv[1], "fds")) f = fds;
    else if (!strcmp(argv[1], "hoard")) f = hoard;
    else if (!strcmp(argv[1], "prio")) f = prio;
    if (f) f(t0 + secs);
    else if (!strcmp(argv[1], "mix")) {
        void (*all[])(double) = { churn, squat, scan, fds };
        for (int i = 0; now_s() < t0 + secs; i = (i + 1) % 4) {
            double end = now_s() + 4;
            all[i](end < t0 + secs ? end : t0 + secs);
        }
    } else { fprintf(stderr, "vcabuse: unknown mode %s\n", argv[1]); return 2; }
    printf("vcabuse %s: done, %ld session request(s) refused by a quota\n", argv[1], eagain);
    return 0;
}
