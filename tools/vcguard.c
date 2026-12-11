/*
 * vcguard - on-device anomaly detection for the clients of /dev/vcrypto.
 *
 * devc-vcrypto keeps cumulative counters per client process (DCMD_VCRYPTO_CLIENTS:
 * messages, sessions created / destroyed / abandoned, cipher requests, rejected
 * requests, quota hits, ...). vcguard samples them once per window, turns each
 * active client's window into a feature vector and scores it with an ensemble
 * of a small autoencoder and a Mahalanobis distance, both fitted to normal
 * clients only (docs/AI.md). A client whose evidence (+1 per anomalous window,
 * -0.5 per normal one) reaches K is limited through the driver
 * (DCMD_VCRYPTO_CLIENT_LIMIT). The driver only ever lowers a limit, never
 * below one session and 5 requests/s, so a false alarm costs a client
 * capacity, not service.
 *
 * Three things beyond a per-window detector:
 *  - temporal memory: each window also carries an exponential memory of the
 *    client's recent creates, rejected requests, error ratio and churn, so an
 *    attack that hides in bursts between ordinary windows still shows;
 *  - learned resource profiles: training records the most sessions each
 *    normal program ever held and derives a session quota per program (a
 *    conservative default for programs the model never saw). vcguard applies
 *    it the moment a process is first seen, before any anomaly: preventive,
 *    tighten-only, sessions only;
 *  - an evasion frontier (vcguard frontier): for real normal windows as cover,
 *    the largest attack intensity that stays below the threshold - what an
 *    attacker who knows the model can get without ever being flagged.
 *
 *   vcguard record OUT.csv [seconds]   write one feature row per active client and window
 *   vcguard train IN.csv MODEL [ver [seed]]  fit the autoencoder to IN.csv (normal clients only);
 *                                      VCGUARD_MASK=i,j,.. trains without those features (ablation)
 *   vcguard eval MODEL IN.csv [K]      per program: windows flagged by the model and by a rule,
 *                                      and processes that run -k K would have limited
 *   vcguard run MODEL [-n] [-k K]      live detection; -n: report only, don't limit
 *   vcguard frontier MODEL IN.csv      largest attack intensity that goes unflagged, per attack,
 *                                      with IN.csv's normal windows as cover
 *   vcguard info MODEL
 *   vcguard selftest MODEL             bounded, fail-closed inference on this target (see cmd_selftest)
 *
 * The model is a plain file (header, weights, CRC-32). It is delivered like any
 * other update with vcota (authenticated, decrypted on the device); vcguard
 * also refuses a model that fails its own checks or is older than the last one
 * it loaded (rollback). Features are counts and ratios per window only: no
 * timing values are recorded or shown.
 *
 * Environment: VCGUARD_WINDOW_MS (default 500), VCGUARD_STATE (default
 * ./vcguard.state, highest model version loaded so far).
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <stddef.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <devctl.h>
#include <sched.h>
#include <sys/neutrino.h>
#include <sys/procmgr.h>
#include "vcrypto.h"

#define NF0 16          /* features of one window */
#define NCTX 4          /* + temporal memory of some of them */
#define NF  (NF0 + NCTX)
#define NH  8           /* hidden layers */
#define NZ  3           /* bottleneck */
#define MAXROWS 200000

static const char *fname[NF] = {
    "messages", "ciphers", "creates", "destroys", "opens", "abandoned", "rejected",
    "quota-hits", "failed", "error-ratio", "churn", "request-size", "sessions-held",
    "priority", "high-priority-share", "threads",
    "recent-creates", "recent-rejected", "recent-error-ratio", "recent-churn"
};

/* the window features that get a memory (features NF0..NF-1): an exponential
   moving average over the client's active windows, half-life about three
   windows, so a burst every few windows keeps it raised in between */
static const int ctx_src[NCTX] = { 2, 6, 9, 10 };
#define CTX_ALPHA 0.2f

/* ---------------------------------------------------------------- model */

/* learned resource profiles: per program the most sessions any of its processes
   held in normal use, turned into a quota (see learn_profiles) */
#define NPROF 16
#define PROF_DEFAULT 16u        /* a program the model never saw */
typedef struct { char exe[24]; uint32_t quota; } prof_t;

typedef struct {
    uint32_t version, window_ms;
    uint32_t nprof, def_quota;              /* (these come before thr: from thr on, all floats) */
    prof_t prof[NPROF];
    float thr;                              /* anomaly threshold on the score */
    uint32_t mask;                          /* bit i set: feature i ignored (ablation runs) */
    float thr_z, thr_maha;                  /* the two baselines, calibrated the same way */
    float mean[NF], sd[NF];                 /* standardisation */
    float icov[NF][NF];                     /* Mahalanobis baseline: inverse covariance of z */
    float w1[NH][NF], b1[NH];
    float w2[NZ][NH], b2[NZ];
    float w3[NH][NZ], b3[NH];
    float w4[NF][NH], b4[NF];
} model_t;

static const char MAGIC[8] = "VCGUARD3";

static uint32_t crc32(const void *p, size_t n)
{
    const uint8_t *b = p;
    uint32_t c = 0xFFFFFFFFu;
    while (n--) {
        c ^= *b++;
        for (int k = 0; k < 8; k++) c = (c >> 1) ^ (0xEDB88320u & (0u - (c & 1u)));
    }
    return ~c;
}

/*
 * Bounded inference. Every window costs the same for every input: the
 * network is 368 multiply-adds + 39 bias adds + 19 activations (plus 400 for
 * the Mahalanobis baseline), there are no
 * data-dependent branches (clamps are fminf/fmaxf), no allocation, and a
 * non-finite or out-of-range input saturates at +-ZMAX - which reconstructs
 * badly, so it fails towards "anomalous", never towards "normal".
 */
#define ZMAX 8.0f
static float clampf(float v, float lo, float hi) { return fmaxf(lo, fminf(hi, v)); }

/* tanh as a Pade(7,6) rational, input clamped: the same fixed number of
   operations for every value (libm's tanhf branches on the argument) */
static float act(float x)
{
    x = clampf(x, -4.97f, 4.97f);
    float x2 = x * x;
    float y = x * (135135.0f + x2 * (17325.0f + x2 * (378.0f + x2))) /
              (135135.0f + x2 * (62370.0f + x2 * (3150.0f + x2 * 28.0f)));
    return clampf(y, -1.0f, 1.0f);
}

static void standardise(const model_t *m, const float x[NF], float z[NF])
{
    for (int i = 0; i < NF; i++) {
        float v = clampf((x[i] - m->mean[i]) / m->sd[i], -ZMAX, ZMAX);     /* NaN -> ZMAX */
        z[i] = (m->mask >> i & 1u) ? 0.0f : v;
    }
}

/* forward pass; returns the score (mean squared reconstruction error of the
   standardised features) and, if err != NULL, the error per feature */
static float score(const model_t *m, const float x[NF], float err[NF])
{
    float z[NF], h1[NH], h2[NZ], h3[NH];
    standardise(m, x, z);
    for (int j = 0; j < NH; j++) { float s = m->b1[j]; for (int i = 0; i < NF; i++) s += m->w1[j][i] * z[i]; h1[j] = act(s); }
    for (int j = 0; j < NZ; j++) { float s = m->b2[j]; for (int i = 0; i < NH; i++) s += m->w2[j][i] * h1[i]; h2[j] = act(s); }
    for (int j = 0; j < NH; j++) { float s = m->b3[j]; for (int i = 0; i < NZ; i++) s += m->w3[j][i] * h2[i]; h3[j] = act(s); }
    float total = 0;
    for (int j = 0; j < NF; j++) {
        float s = m->b4[j];
        for (int i = 0; i < NH; i++) s += m->w4[j][i] * h3[i];
        float e = (s - z[j]) * (s - z[j]);
        if (err) err[j] = e;
        total += e;
    }
    return total / NF;
}

/* baselines: largest |z| of any feature, and the Mahalanobis distance */
static float score_z(const model_t *m, const float x[NF])
{
    float mx = 0;
    for (int i = 0; i < NF; i++) {
        if (m->mask >> i & 1u) continue;
        float v = fabsf((x[i] - m->mean[i]) / m->sd[i]);
        mx = fmaxf(mx, isnan(v) ? 1e30f : v);       /* not clamped: the baseline sees the raw distance */
    }
    return mx;
}

static float score_maha(const model_t *m, const float x[NF])
{
    float z[NF], d = 0;
    standardise(m, x, z);
    for (int i = 0; i < NF; i++) {
        float s = 0;
        for (int j = 0; j < NF; j++) s += m->icov[i][j] * z[j];
        d += z[i] * s;
    }
    return d / NF;
}

/*
 * The detector vcguard acts on: an ensemble of the autoencoder and the
 * Mahalanobis distance, each divided by its own calibrated threshold. A
 * window is anomalous when either is above 1. The autoencoder models
 * non-linear structure and supplies the per-feature explanation; the
 * Mahalanobis distance is the stronger and steadier detector on our attack
 * set (docs/AI.md shows both alone and together).
 */
static float score_ens(const model_t *m, const float x[NF], float err[NF])
{
    return fmaxf(score(m, x, err) / m->thr, score_maha(m, x) / m->thr_maha);
}

/* the largest score any input can get (tanh is bounded): checked at load */
static float score_bound(const model_t *m)
{
    float t = 0;
    for (int j = 0; j < NF; j++) {
        float y = fabsf(m->b4[j]);
        for (int i = 0; i < NH; i++) y += fabsf(m->w4[j][i]);
        t += (y + ZMAX) * (y + ZMAX);
    }
    return t / NF;
}

/* the largest Mahalanobis score any (clamped) input can get */
static float maha_bound(const model_t *m)
{
    float t = 0;
    for (int i = 0; i < NF; i++) for (int j = 0; j < NF; j++) t += fabsf(m->icov[i][j]);
    return t * ZMAX * ZMAX / NF;
}

/*
 * Canaries: three windows of obvious abuse, built from the model's own mean
 * (normal) window - 64 sessions held; a burst of rejected requests and nothing
 * else; churn without cipher work. A model that does not flag all three is
 * refused at load, so a corrupted, poisoned or null model (e.g. all weights
 * and thresholds tuned to pass everything) cannot be installed even with a
 * valid CRC. Returns the first canary not flagged, or -1.
 */
static int canaries(const model_t *m, float out[3])
{
    for (int c = 0; c < 3; c++) {
        float x[NF];
        for (int i = 0; i < NF; i++) x[i] = m->mean[i];
        if (c == 0) { x[12] = 1.0f; x[2] = log1pf(64.0f); }
        if (c == 1) { x[6] = log1pf(30.0f); x[9] = 1.0f; x[1] = 0.0f; }
        if (c == 2) { x[2] = x[3] = log1pf(100.0f); x[10] = 1.0f; x[1] = 0.0f; }
        for (int j = 0; j < NCTX; j++) x[NF0 + j] = x[ctx_src[j]];      /* and has been at it for a while */
        float s = score_ens(m, x, NULL);
        if (out) out[c] = s;
        if (!(s > 1.0f)) return c;
    }
    return -1;
}

static int model_save(const char *path, const model_t *m)
{
    FILE *f = fopen(path, "wb");
    if (!f) { perror(path); return 1; }
    uint32_t c = crc32(m, sizeof(*m));
    int bad = fwrite(MAGIC, 1, 8, f) != 8 || fwrite(m, sizeof(*m), 1, f) != 1 || fwrite(&c, 4, 1, f) != 1;
    if (fclose(f) || bad) { perror(path); return 1; }
    return 0;
}

static int model_load(const char *path, model_t *m)
{
    char mg[8];
    uint32_t c;
    FILE *f = fopen(path, "rb");
    if (!f) { perror(path); return 1; }
    int ok = fread(mg, 1, 8, f) == 8 && !memcmp(mg, MAGIC, 8) && fread(m, sizeof(*m), 1, f) == 1 &&
             fread(&c, 4, 1, f) == 1 && fgetc(f) == EOF && c == crc32(m, sizeof(*m));
    fclose(f);
    if (!ok) { fprintf(stderr, "vcguard: %s: not a valid model (format or checksum)\n", path); return 1; }
    const float *p = (const float *)&m->thr;
    for (size_t i = 0; i < (sizeof(*m) - offsetof(model_t, thr)) / sizeof(float); i++) {
        if (!isfinite(p[i])) { fprintf(stderr, "vcguard: %s: non-finite parameter\n", path); return 1; }
    }
    for (int i = 0; i < NF; i++) if (!(m->sd[i] > 0)) { fprintf(stderr, "vcguard: %s: bad scale\n", path); return 1; }
    int pbad = m->nprof > NPROF || m->def_quota < VCRYPTO_LIMIT_FLOOR || m->def_quota > 64;
    for (uint32_t i = 0; i < m->nprof && !pbad; i++)
        pbad = !memchr(m->prof[i].exe, 0, sizeof(m->prof[i].exe)) || m->prof[i].quota < VCRYPTO_LIMIT_FLOOR || m->prof[i].quota > 64;
    if (pbad) { fprintf(stderr, "vcguard: %s: bad resource profile\n", path); return 1; }
    if (!(m->thr > 0) || !(m->thr < score_bound(m)) || !(m->thr_maha > 0) || !(m->thr_maha < maha_bound(m)) ||
        !(m->thr_z > 0) || m->window_ms < 100 || m->window_ms > 60000) {
        fprintf(stderr, "vcguard: %s: bad threshold or window\n", path);
        return 1;
    }
    int bad = m->mask ? -1 : canaries(m, NULL);
    if (bad >= 0) {
        fprintf(stderr, "vcguard: %s: canary %d (obvious abuse) not flagged: model refused\n", path, bad);
        return 1;
    }
    return 0;
}

/* ------------------------------------------------------------- features */

static void features(const vcrypto_client_stats_t *a, const vcrypto_client_stats_t *b, float x[NF])
{
    double msgs = (double)(b->msgs - a->msgs), ciph = (double)(b->ciphers - a->ciphers);
    double cre = (double)(b->creates - a->creates), des = (double)(b->destroys - a->destroys);
    double opn = (double)(b->opens - a->opens), abd = (double)(b->abandoned - a->abandoned);
    double rej = (double)(b->rejected - a->rejected), quo = (double)(b->quota_hits - a->quota_hits);
    double fai = (double)(b->failed - a->failed), byt = (double)(b->bytes - a->bytes);
    x[0] = (float)log1p(msgs);
    x[1] = (float)log1p(ciph);
    x[2] = (float)log1p(cre);
    x[3] = (float)log1p(des);
    x[4] = (float)log1p(opn);
    x[5] = (float)log1p(abd);
    x[6] = (float)log1p(rej);
    x[7] = (float)log1p(quo);
    x[8] = (float)log1p(fai);
    x[9] = (float)((rej + quo + fai) / (msgs > 1 ? msgs : 1));
    x[10] = (cre + ciph) > 0 ? (float)(cre / (cre + ciph)) : 0.0f;
    x[11] = ciph > 0 ? (float)(log1p(byt / ciph) / log(65537.0)) : 0.0f;
    x[12] = (float)b->sessions / 64.0f;
    /* QNX: the priority the requests arrived at (= the priority the driver then
       ran at for this client), and how many of the client's threads talk to it */
    double ps = (double)(b->prio_sum - a->prio_sum), hi = (double)(b->hi_msgs - a->hi_msgs);
    x[13] = msgs > 0 ? (float)(ps / msgs / 64.0) : 0.0f;
    x[14] = msgs > 0 ? (float)(hi / msgs) : 0.0f;
    int nt = __builtin_popcountll(b->tidmask);
    x[15] = (float)(nt > 16 ? 16 : nt) / 16.0f;
}

/* the hand-written rule vcguard is compared with: "most requests fail" */
static int rule_flags(const float x[NF]) { return x[9] > 0.5f; }

/*
 * A stronger baseline: three hand-written rules, each aimed at one of the
 * abuse patterns of tests/abuse.c (written with those attacks in mind, which
 * favours the rules): a process holds more than 16 sessions; it creates
 * clearly more sessions than it does cipher work; most of its requests fail.
 */
static int rules3_flags(const float x[NF])
{
    return x[12] > 16.0f / 64.0f || expm1f(x[2]) > expm1f(x[1]) + 8.0f || x[9] > 0.5f;
}

/* a window counts if the client did anything, or holds device sessions: a
   client that grabs sessions and then sits on them must not go unscored */
static int active(const vcrypto_client_stats_t *a, const vcrypto_client_stats_t *b)
{
    return b->msgs != a->msgs || b->opens != a->opens || b->sessions > 0;
}

static void exe_name(int pid, char *buf, size_t n)
{
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/exefile", pid);
    snprintf(buf, n, "?");
    FILE *f = fopen(path, "r");
    if (!f) return;
    char full[256];
    if (fgets(full, sizeof(full), f)) {
        full[strcspn(full, "\r\n")] = '\0';
        const char *s = strrchr(full, '/');
        strlcpy(buf, s ? s + 1 : full, n);
    }
    fclose(f);
}

/*
 * Evidence per program as well as per process. A client that forks a new
 * process for every burst never collects K windows in one process; the
 * program does. Same leaky rule (+1 per anomalous window of any of its
 * processes, -0.5 per normal one); at FAM_MUL x K the program is a suspect,
 * and while it is, each new process of it is contained at level 1 as soon as
 * it is seen - a process that lives shorter than a window would otherwise be
 * gone before its first window is scored. Level 1 is the mild one (1 session,
 * RATE_L1 requests/s); the suspicion fades with the program's normal windows.
 * Not for processes whose name could not be read ("?"): that is no program.
 */
#define FAM_MUL 2
#define NFAM 64
typedef struct { char exe[32]; float ev; } fam_t;

static fam_t *fam_get(fam_t *fam, int *nf, const char *exe)
{
    if (!strcmp(exe, "?")) return NULL;
    for (int i = 0; i < *nf; i++) if (!strcmp(fam[i].exe, exe)) return &fam[i];
    int i = *nf;
    if (i == NFAM) {                    /* full: reuse the least suspect entry */
        i = 0;
        for (int j = 1; j < NFAM; j++) if (fam[j].ev < fam[i].ev) i = j;
        if (fam[i].ev > 0.0f) return NULL;
    } else (*nf)++;
    memset(&fam[i], 0, sizeof(fam[0]));
    snprintf(fam[i].exe, sizeof(fam[0].exe), "%s", exe);
    return &fam[i];
}

static float leaky(float ev, int anomalous) { return anomalous ? ev + 1.0f : (ev > 0.5f ? ev - 0.5f : 0.0f); }
/* the program's counter falls only with normal windows of processes that were
   anomalous before: a harmless copy running alongside cannot wash it out */
static float fam_step(float ev, int anomalous, int was_flagged)
{
    return anomalous ? ev + 1.0f : (was_flagged ? leaky(ev, 0) : ev);
}

/* ------------------------------------------------------------ telemetry */

typedef struct {
    vcrypto_client_stats_t base;            /* counters at the start of the current window */
    int32_t pid;
    uint32_t seq;
    int used, open, level, carried, flagged, listed;
    float evidence;                         /* leaky: +1 per anomalous window, -0.5 per normal one */
    float ctx[NCTX];                        /* temporal memory (features NF0..) */
    int nwin, profiled;
    char exe[32];
} track_t;

/* the memory features. The memory starts quiet (all zero) and every window adds
   one fifth of its own value: a client's first window, which often opens and
   creates before any cipher work, weighs no more than any later one. (Seeding
   the memory with the first window kept a normal client's start-up churn in
   memory for seconds and got it contained; scripts/guard.sh live.) */
static void context(track_t *t, float x[NF])
{
    for (int j = 0; j < NCTX; j++) {
        float v = x[ctx_src[j]];
        t->ctx[j] += CTX_ALPHA * (v - t->ctx[j]);
        x[NF0 + j] = t->ctx[j];
    }
    t->nwin++;
}
static track_t trk[VCRYPTO_MAX_CLIENTS * 2];

/* containment levels carried over a driver restart: the new driver instance
   starts without limits, so vcguard applies them again (see run_fn) */
static struct { int32_t pid; int level; } carry[VCRYPTO_MAX_CLIENTS * 2];

static int snapshot(int fd, vcrypto_clients_t *c)
{
    memset(c, 0, sizeof(*c));
    int rc = devctl(fd, DCMD_VCRYPTO_CLIENTS, c, sizeof(*c), NULL);
    if (rc != EOK) fprintf(stderr, "vcguard: DCMD_VCRYPTO_CLIENTS: %s\n", strerror(rc));
    return rc;
}

static track_t *track_find(const vcrypto_client_stats_t *s)
{
    for (unsigned i = 0; i < sizeof(trk) / sizeof(trk[0]); i++) {
        if (trk[i].used && trk[i].pid == s->pid && trk[i].seq == s->seq) return &trk[i];
    }
    return NULL;
}

static track_t *track_new(const vcrypto_client_stats_t *s)
{
    track_t *t = NULL;
    for (unsigned i = 0; i < sizeof(trk) / sizeof(trk[0]) && !t; i++) if (!trk[i].used) t = &trk[i];
    for (unsigned i = 0; i < sizeof(trk) / sizeof(trk[0]) && !t; i++) if (!trk[i].open) t = &trk[i];
    if (!t) t = &trk[0];
    memset(t, 0, sizeof(*t));
    t->used = 1;
    t->pid = s->pid;
    t->seq = s->seq;
    exe_name(s->pid, t->exe, sizeof(t->exe));
    for (unsigned i = 0; i < sizeof(carry) / sizeof(carry[0]); i++) {
        if (carry[i].pid == s->pid && carry[i].level > 0) { t->carried = carry[i].level; carry[i].pid = 0; }
    }
    return t;
}

static volatile sig_atomic_t stop;
static void on_sig(int s) { (void)s; stop = 1; }

static void sleep_ms(unsigned ms)
{
    struct timespec t = { ms / 1000, (long)(ms % 1000) * 1000000L };
    while (nanosleep(&t, &t) == -1 && errno == EINTR && !stop) {}
}

static unsigned window_ms(void)
{
    const char *e = getenv("VCGUARD_WINDOW_MS");
    unsigned w = e ? (unsigned)atoi(e) : 500;
    return (w < 100) ? 100 : (w > 60000 ? 60000 : w);
}

/*
 * One sampling loop for record and run. The driver's counters are polled
 * every POLL_MS, so that even a short-lived client is seen (and named) while
 * it runs; every window, fn() is called for each client that was active in
 * it. Clients that already existed when vcguard started are only baselined in
 * the first window: their history is not one window.
 */
#define POLL_MS 50
typedef void (*window_fn)(track_t *t, const vcrypto_client_stats_t *now, const float x[NF], void *arg);
typedef void (*new_fn)(track_t *t, const vcrypto_client_stats_t *now, void *arg);
static int sample_loop(unsigned wms, long seconds, window_fn fn, new_fn nfn, void *arg)
{
    int fd = open(VCRYPTO_PATH, O_RDWR);
    if (fd < 0) { fprintf(stderr, "vcguard: %s: %s\n", VCRYPTO_PATH, strerror(errno)); return 1; }
    static vcrypto_clients_t c;
    int self = getpid(), first = 1;
    unsigned per = wms / POLL_MS ? wms / POLL_MS : 1, tick = 0;
    long windows = seconds > 0 ? (seconds * 1000 + wms - 1) / wms : -1;
    while (!stop && windows != 0) {
        if (snapshot(fd, &c) != EOK) {
            /* the driver may be restarting: reopen and start again from a baseline */
            close(fd);
            sleep_ms(wms);
            fd = open(VCRYPTO_PATH, O_RDWR);
            if (fd < 0) continue;
            /* keep the levels of limited clients that still live, also those
               not yet restored from an earlier restart */
            for (unsigned i = 0; i < sizeof(trk) / sizeof(trk[0]); i++) {
                if (!trk[i].used || trk[i].level == 0 || trk[i].pid <= 0) continue;
                unsigned j, fr = sizeof(carry) / sizeof(carry[0]);
                for (j = 0; j < sizeof(carry) / sizeof(carry[0]); j++) {
                    if (carry[j].pid == trk[i].pid) break;
                    if (carry[j].pid == 0 && fr == sizeof(carry) / sizeof(carry[0])) fr = j;
                }
                if (j == sizeof(carry) / sizeof(carry[0])) j = fr;
                if (j < sizeof(carry) / sizeof(carry[0])) { carry[j].pid = trk[i].pid; carry[j].level = trk[i].level; }
            }
            for (unsigned j = 0; j < sizeof(carry) / sizeof(carry[0]); j++) {
                if (carry[j].pid > 0 && kill(carry[j].pid, 0) == -1 && errno == ESRCH) carry[j].pid = 0;
            }
            memset(trk, 0, sizeof(trk));
            first = 1;
            tick = 0;
            continue;
        }
        int boundary = (++tick % per) == 0;
        for (unsigned i = 0; i < sizeof(trk) / sizeof(trk[0]); i++) trk[i].listed = 0;
        for (unsigned i = 0; i < c.count; i++) {
            vcrypto_client_stats_t *s = &c.c[i];
            if (s->pid == self) continue;
            track_t *t = track_find(s);
            if (t == NULL) {
                t = track_new(s);
                if (first) t->base = *s;        /* existed before we started */
                else if (nfn) nfn(t, s, arg);
            }
            t->open = (s->flags & VCRYPTO_CLIENT_OPEN) != 0;
            t->listed = 1;
            if (!boundary) continue;
            if (active(&t->base, s)) {
                float x[NF];
                features(&t->base, s, x);
                context(t, x);
                fn(t, s, x, arg);
            }
            t->base = *s;
        }
        /* a client the driver no longer lists is gone: free its track. Otherwise
           the table fills up, a closed client that the driver still lists loses its
           track, and its whole history comes back as one "new" window, every window */
        for (unsigned i = 0; i < sizeof(trk) / sizeof(trk[0]); i++) if (!trk[i].listed) trk[i].used = 0;
        first = 0;
        if (boundary && windows > 0) windows--;
        sleep_ms(POLL_MS);
    }
    close(fd);
    return 0;
}

/* --------------------------------------------------------------- record */

static void rec_fn(track_t *t, const vcrypto_client_stats_t *s, const float x[NF], void *arg)
{
    FILE *f = arg;
    fprintf(f, "%s,%d", t->exe, (int)s->pid);
    for (int i = 0; i < NF; i++) fprintf(f, ",%.6f", x[i]);
    fputc('\n', f);
    fflush(f);
}

static int cmd_record(const char *out, long seconds)
{
    FILE *f = fopen(out, "a");
    if (!f) { perror(out); return 1; }
    printf("vcguard: recording client windows to %s (window %u ms)\n", out, window_ms());
    int rc = sample_loop(window_ms(), seconds, rec_fn, NULL, f);
    fclose(f);
    return rc;
}

/* ---------------------------------------------------------------- data */

typedef struct { char exe[32]; int pid; float x[NF]; } row_t;

static int load_csv(const char *path, row_t **rows)
{
    FILE *f = fopen(path, "r");
    if (!f) { perror(path); return -1; }
    *rows = calloc(MAXROWS, sizeof(row_t));
    if (!*rows) { fclose(f); return -1; }
    char line[1024];
    int n = 0;
    while (n < MAXROWS && fgets(line, sizeof(line), f)) {
        row_t *r = &(*rows)[n];
        char *tok = strtok(line, ",\r\n");
        if (!tok || tok[0] == '#') continue;
        snprintf(r->exe, sizeof(r->exe), "%s", tok);
        if (!(tok = strtok(NULL, ",\r\n"))) continue;
        r->pid = atoi(tok);
        int k = 0;
        for (; k < NF && (tok = strtok(NULL, ",\r\n")); k++) r->x[k] = strtof(tok, NULL);
        if (k == NF) n++;
    }
    fclose(f);
    return n;
}

/* ---------------------------------------------------------------- train */

static uint64_t rs = 0x9E3779B97F4A7C15ull;
static double urand(void) { rs ^= rs << 13; rs ^= rs >> 7; rs ^= rs << 17; return (double)(rs >> 11) / 9007199254740992.0; }


/* Adam on the mean squared reconstruction error; parameters are the floats
   from w1 to b4, updated as one flat vector */
#define PSTART(m) (&(m)->w1[0][0])
#define PCOUNT    ((sizeof(model_t) - offsetof(model_t, w1)) / sizeof(float))

static void grad(const model_t *m, const float z[NF], model_t *g)
{
    float h1[NH], h2[NZ], h3[NH], y[NF], d4[NF], d3[NH], d2[NZ], d1[NH];
    for (int j = 0; j < NH; j++) { float s = m->b1[j]; for (int i = 0; i < NF; i++) s += m->w1[j][i] * z[i]; h1[j] = act(s); }
    for (int j = 0; j < NZ; j++) { float s = m->b2[j]; for (int i = 0; i < NH; i++) s += m->w2[j][i] * h1[i]; h2[j] = act(s); }
    for (int j = 0; j < NH; j++) { float s = m->b3[j]; for (int i = 0; i < NZ; i++) s += m->w3[j][i] * h2[i]; h3[j] = act(s); }
    for (int j = 0; j < NF; j++) { float s = m->b4[j]; for (int i = 0; i < NH; i++) s += m->w4[j][i] * h3[i]; y[j] = s; }
    for (int j = 0; j < NF; j++) d4[j] = 2.0f * (y[j] - z[j]) / NF;
    for (int i = 0; i < NH; i++) { float s = 0; for (int j = 0; j < NF; j++) s += m->w4[j][i] * d4[j]; d3[i] = s * (1 - h3[i] * h3[i]); }
    for (int i = 0; i < NZ; i++) { float s = 0; for (int j = 0; j < NH; j++) s += m->w3[j][i] * d3[j]; d2[i] = s * (1 - h2[i] * h2[i]); }
    for (int i = 0; i < NH; i++) { float s = 0; for (int j = 0; j < NZ; j++) s += m->w2[j][i] * d2[j]; d1[i] = s * (1 - h1[i] * h1[i]); }
    for (int j = 0; j < NF; j++) { g->b4[j] += d4[j]; for (int i = 0; i < NH; i++) g->w4[j][i] += d4[j] * h3[i]; }
    for (int j = 0; j < NH; j++) { g->b3[j] += d3[j]; for (int i = 0; i < NZ; i++) g->w3[j][i] += d3[j] * h2[i]; }
    for (int j = 0; j < NZ; j++) { g->b2[j] += d2[j]; for (int i = 0; i < NH; i++) g->w2[j][i] += d2[j] * h1[i]; }
    for (int j = 0; j < NH; j++) { g->b1[j] += d1[j]; for (int i = 0; i < NF; i++) g->w1[j][i] += d1[j] * z[i]; }
}

/* Gauss-Jordan inverse of a small symmetric positive definite matrix */
static int invert(double a[NF][NF], float out[NF][NF])
{
    double b[NF][2 * NF];
    for (int i = 0; i < NF; i++)
        for (int j = 0; j < 2 * NF; j++) b[i][j] = j < NF ? a[i][j] : (j - NF == i);
    for (int c = 0; c < NF; c++) {
        int piv = c;
        for (int r = c + 1; r < NF; r++) if (fabs(b[r][c]) > fabs(b[piv][c])) piv = r;
        if (fabs(b[piv][c]) < 1e-12) return 1;
        for (int j = 0; j < 2 * NF; j++) { double t = b[c][j]; b[c][j] = b[piv][j]; b[piv][j] = t; }
        double d = b[c][c];
        for (int j = 0; j < 2 * NF; j++) b[c][j] /= d;
        for (int r = 0; r < NF; r++) {
            if (r == c) continue;
            double f = b[r][c];
            for (int j = 0; j < 2 * NF; j++) b[r][j] -= f * b[c][j];
        }
    }
    for (int i = 0; i < NF; i++) for (int j = 0; j < NF; j++) out[i][j] = (float)b[i][j + NF];
    return 0;
}

/*
 * Processes, not windows, are split into training (80 %) and calibration
 * (20 %): windows of one process are alike, so a window split would leak.
 * Every detector's threshold is CAL_MARGIN x the highest calibration score:
 * no threshold is ever fitted on the windows the model was trained on, and
 * no attack is used anywhere (one-class).
 */
/*
 * Learned resource profiles. Per program (by executable name) the most
 * sessions any of its processes held at a window boundary in normal use, over
 * all of IN.csv; its quota is max(2 x that, that + 4), at least 4, at most the
 * driver's 64. Every other program gets PROF_DEFAULT. Only session counts, the
 * one resource a client can hoard; never a rate. Unnamed processes ("?") and
 * processes already gone ("(...)") are no program and teach nothing.
 */
static void learn_profiles(model_t *m, const row_t *rows, int n)
{
    m->nprof = 0;
    m->def_quota = PROF_DEFAULT;
    for (int r = 0; r < n; r++) {
        const char *e = rows[r].exe;
        if (e[0] == '?' || e[0] == '(' || strlen(e) >= sizeof(m->prof[0].exe)) continue;
        uint32_t held = (uint32_t)lrintf(rows[r].x[12] * 64.0f), i;
        for (i = 0; i < m->nprof && strcmp(m->prof[i].exe, e); i++) {}
        if (i == m->nprof) {
            if (m->nprof == NPROF) continue;
            snprintf(m->prof[i].exe, sizeof(m->prof[i].exe), "%s", e);
            m->prof[i].quota = 0;
            m->nprof++;
        }
        if (held > m->prof[i].quota) m->prof[i].quota = held;          /* the most held, for now */
    }
    for (uint32_t i = 0; i < m->nprof; i++) {
        uint32_t h = m->prof[i].quota, q = 2 * h > h + 4 ? 2 * h : h + 4;
        m->prof[i].quota = q < 4 ? 4 : (q > 64 ? 64 : q);
    }
}

static void print_profiles(const model_t *m)
{
    printf("vcguard: learned session quotas:");
    for (uint32_t i = 0; i < m->nprof; i++) printf(" %s %u,", m->prof[i].exe, m->prof[i].quota);
    printf(" any other program %u (driver default 64)\n", m->def_quota);
}

#define CAL_MARGIN 1.5f
static int is_calib(int pid, uint64_t seed) { return ((uint64_t)(uint32_t)pid * 2654435761u ^ seed) % 5 == 0; }

static int cmd_train(const char *in, const char *out, uint32_t version, uint64_t seed)
{
    row_t *rows;
    int n = load_csv(in, &rows);
    if (n < 50) { fprintf(stderr, "vcguard: %s: need at least 50 rows, have %d\n", in, n < 0 ? 0 : n); return 1; }
    static model_t m, g, mo, ve;
    memset(&m, 0, sizeof(m));
    m.version = version;
    m.window_ms = window_ms();
    if (getenv("VCGUARD_MASK")) {                    /* e.g. 6,7,8,9: train without those features */
        char buf[128], *tok;
        snprintf(buf, sizeof(buf), "%s", getenv("VCGUARD_MASK"));
        for (tok = strtok(buf, ","); tok; tok = strtok(NULL, ",")) if (atoi(tok) >= 0 && atoi(tok) < NF) m.mask |= 1u << atoi(tok);
    }
    rs = 0x9E3779B97F4A7C15ull ^ (seed * 0xD1B54A32D192ED03ull);
    if (rs == 0) rs = 1;
    /* split */
    int *tr = malloc(sizeof(int) * (size_t)n), *ca = malloc(sizeof(int) * (size_t)n), ntr = 0, nca = 0;
    if (!tr || !ca) return 1;
    for (int r = 0; r < n; r++) { if (is_calib(rows[r].pid, seed)) ca[nca++] = r; else tr[ntr++] = r; }
    if (ntr < 40 || nca < 5) { fprintf(stderr, "vcguard: split too small (%d train, %d calibration windows)\n", ntr, nca); return 1; }
    for (int i = 0; i < NF; i++) {
        double sm = 0, q = 0;
        for (int k = 0; k < ntr; k++) sm += rows[tr[k]].x[i];
        double mu = sm / ntr;
        for (int k = 0; k < ntr; k++) q += (rows[tr[k]].x[i] - mu) * (rows[tr[k]].x[i] - mu);
        m.mean[i] = (float)mu;
        /* a floor: a feature that never varied in normal use (e.g. quota hits)
           must not get an infinite weight, but any change in it stands out */
        double sd = sqrt(q / ntr);
        m.sd[i] = (float)(sd < 0.1 ? 0.1 : sd);
    }
    float (*z)[NF] = malloc(sizeof(float[NF]) * (size_t)ntr);
    int *idx = malloc(sizeof(int) * (size_t)ntr);
    if (!z || !idx) return 1;
    for (int k = 0; k < ntr; k++) { idx[k] = k; standardise(&m, rows[tr[k]].x, z[k]); }
    /* Mahalanobis baseline: covariance of z (+ a small ridge) */
    static double cov[NF][NF];
    for (int i = 0; i < NF; i++) for (int j = 0; j < NF; j++) {
        double c = 0;
        for (int k = 0; k < ntr; k++) c += (double)z[k][i] * z[k][j];
        cov[i][j] = c / ntr + (i == j ? 1e-2 : 0.0);
    }
    if (invert(cov, m.icov)) { fprintf(stderr, "vcguard: covariance not invertible\n"); return 1; }
    float *p = PSTART(&m);
    for (size_t k = 0; k < PCOUNT; k++) p[k] = (float)((urand() * 2 - 1) * 0.5);
    const int epochs = 300, batch = 32;
    const float lr = 0.005f, b1 = 0.9f, b2 = 0.999f;
    float *gp = PSTART(&g), *mp = PSTART(&mo), *vp = PSTART(&ve);
    memset(&mo, 0, sizeof(mo));
    memset(&ve, 0, sizeof(ve));
    long step = 0;
    printf("vcguard: %d windows from normal clients: %d for training, %d for calibration (split by process, seed %llu)\n",
           n, ntr, nca, (unsigned long long)seed);
    printf("vcguard: %d-%d-%d-%d-%d autoencoder, %zu parameters, %d epochs%s\n", NF, NH, NZ, NH, NF, PCOUNT, epochs,
           m.mask ? " (some features masked)" : "");
    for (int e = 0; e < epochs; e++) {
        for (int r = ntr - 1; r > 0; r--) { int k = (int)(urand() * (r + 1)); int t = idx[r]; idx[r] = idx[k]; idx[k] = t; }
        for (int b0 = 0; b0 < ntr; b0 += batch) {
            memset(&g, 0, sizeof(g));
            int nb = (ntr - b0 < batch) ? ntr - b0 : batch;
            for (int b = 0; b < nb; b++) grad(&m, z[idx[b0 + b]], &g);
            step++;
            for (size_t k = 0; k < PCOUNT; k++) {
                float gk = gp[k] / nb;
                mp[k] = b1 * mp[k] + (1 - b1) * gk;
                vp[k] = b2 * vp[k] + (1 - b2) * gk * gk;
                float mh = mp[k] / (1 - powf(b1, (float)step)), vh = vp[k] / (1 - powf(b2, (float)step));
                p[k] -= lr * mh / (sqrtf(vh) + 1e-8f);
            }
        }
        if (e % 100 == 0 || e == epochs - 1) {
            double l = 0;
            for (int k = 0; k < ntr; k++) l += score(&m, rows[tr[k]].x, NULL);
            printf("  epoch %3d  mean reconstruction error %.4f\n", e, l / ntr);
        }
    }
    float ma = 0, mz = 0, mm = 0;
    for (int k = 0; k < nca; k++) {
        ma = fmaxf(ma, score(&m, rows[ca[k]].x, NULL));
        mz = fmaxf(mz, score_z(&m, rows[ca[k]].x));
        mm = fmaxf(mm, score_maha(&m, rows[ca[k]].x));
    }
    m.thr = CAL_MARGIN * fmaxf(ma, 0.05f);
    m.thr_z = CAL_MARGIN * fmaxf(mz, 0.5f);
    m.thr_maha = CAL_MARGIN * fmaxf(mm, 0.05f);
    printf("vcguard: thresholds (%.1f x highest calibration score): autoencoder %.3f, max-|z| %.2f, Mahalanobis %.3f\n",
           CAL_MARGIN, m.thr, m.thr_z, m.thr_maha);
    learn_profiles(&m, rows, n);
    print_profiles(&m);
    free(z); free(idx); free(tr); free(ca); free(rows);
    if (model_save(out, &m)) return 1;
    printf("vcguard: wrote %s (model version %u)\n", out, m.version);
    return 0;
}

/* ----------------------------------------------------------------- eval */

static int cmd_eval(const char *mpath, const char *in, int k)
{
    static model_t m;
    if (model_load(mpath, &m)) return 1;
    row_t *rows;
    int n = load_csv(in, &rows);
    if (n <= 0) { fprintf(stderr, "vcguard: %s: no rows\n", in); return 1; }
    /* five detectors, each with the same evidence rule as run (per process and per
       program): 0 = vcguard's ensemble, 1 = its Mahalanobis part alone,
       2 = three hand-written rules, 3 = max-|z|, 4 = rules OR max-|z| per window */
    enum { ND = 5 };
    struct { char exe[32]; int n, ae, rule, procs, win[ND], alerted[ND]; } t[64];
    static struct { int pid, alerted[ND], flagged[ND]; float ev[ND]; } p[1024];
    int np = 0, nf[ND] = { 0 };
    static fam_t fam[ND][NFAM];
    const char *show = getenv("VCGUARD_SHOW");      /* print the flagged windows of this program */
    int nt = 0;
    for (int r = 0; r < n; r++) {
        int j;
        for (j = 0; j < nt && strcmp(t[j].exe, rows[r].exe); j++) {}
        if (j == nt) {
            if (nt == 64) continue;
            memset(&t[nt], 0, sizeof(t[0]));
            snprintf(t[nt].exe, sizeof(t[nt].exe), "%s", rows[r].exe);
            nt++;
        }
        float err[NF], sc = score(&m, rows[r].x, err);
        int f[ND] = { score_ens(&m, rows[r].x, NULL) > 1.0f, score_maha(&m, rows[r].x) > m.thr_maha,
                      rules3_flags(rows[r].x), score_z(&m, rows[r].x) > m.thr_z, 0 };
        f[4] = f[2] || f[3];
        if (f[0] && show && !strcmp(show, rows[r].exe)) {
            printf("%s pid %d score %.3f:", rows[r].exe, rows[r].pid, sc);
            for (int i = 0; i < NF; i++) printf(" %s=%.2f(%.1f)", fname[i], rows[r].x[i], err[i]);
            printf("\n");
        }
        t[j].n++;
        t[j].ae += sc > m.thr;
        t[j].rule += rule_flags(rows[r].x);
        int q;
        for (q = 0; q < np && p[q].pid != rows[r].pid; q++) {}
        int fresh = q == np;
        if (fresh) {
            if (np == 1024) continue;
            memset(&p[np], 0, sizeof(p[0]));
            p[np].pid = rows[r].pid;
            np++;
            t[j].procs++;
        }
        for (int d = 0; d < ND; d++) {
            fam_t *fa = fam_get(fam[d], &nf[d], rows[r].exe);
            int sus = fa && fa->ev >= (float)(FAM_MUL * k);
            t[j].win[d] += f[d];
            p[q].ev[d] = leaky(p[q].ev[d], f[d]);
            if (fa) fa->ev = fam_step(fa->ev, f[d], p[q].flagged[d]);
            p[q].flagged[d] |= f[d];
            if ((p[q].ev[d] >= (float)k || (sus && fresh)) && !p[q].alerted[d]) { p[q].alerted[d] = 1; t[j].alerted[d]++; }
        }
    }
    printf("%-12s %7s | %-18s | %-11s | %-18s | %-18s | %-18s | %-18s | %s\n", "", "", "vcguard (ensemble)", "its parts:",
           "", "3 hand-written", "baseline:", "baselines combined:", "rule:");
    printf("%-12s %7s | %-18s | %-11s | %-18s | %-18s | %-18s | %-18s | %s\n", "program", "windows", "", "autoencoder",
           "Mahalanobis", "rules", "max-|z|", "rules OR max-|z|", "errors>50%");
    for (int j = 0; j < nt; j++) {
        printf("%-12s %7d | %4d%% %5d of %-4d | %10d%% ", t[j].exe, t[j].n, 100 * t[j].win[0] / t[j].n, t[j].alerted[0],
               t[j].procs, 100 * t[j].ae / t[j].n);
        for (int d = 1; d < ND; d++) printf("| %4d%% %5d of %-4d ", 100 * t[j].win[d] / t[j].n, t[j].alerted[d], t[j].procs);
        printf("| %9d%%\n", 100 * t[j].rule / t[j].n);
    }
    printf("x%%: share of the program's windows flagged; a of b: processes contained under the evidence\n"
           "rule of vcguard run -k %d (+1 per anomalous window, -0.5 per normal one, per process and per\n"
           "program; a program at %d is a suspect, and its new processes are contained when they first\n"
           "appear), applied to each detector alike. All thresholds: %.1f x the highest score on calibration\n"
           "processes the models never trained on. No attack was used for training or thresholds.%s\n",
           k, FAM_MUL * k, CAL_MARGIN, m.mask ? "\nFeatures masked in this model (ablation)." : "");
    free(rows);
    return 0;
}

/* ------------------------------------------------------------------ run */

typedef struct { const model_t *m; int fd, enforce, k, trace, demote, nf, nsaid; fam_t fam[NFAM]; char said[NFAM][32]; } run_t;

/* DCMD_VCRYPTO_CLIENT_LIMIT, reopening the device once if the driver restarted */
static int set_limit(run_t *r, const vcrypto_client_limit_t *l)
{
    int rc = devctl(r->fd, DCMD_VCRYPTO_CLIENT_LIMIT, (void *)l, sizeof(*l), NULL);
    if (rc == EBADF) {                          /* the driver restarted: this descriptor is dead */
        close(r->fd);
        r->fd = open(VCRYPTO_PATH, O_RDWR);
        rc = r->fd < 0 ? errno : devctl(r->fd, DCMD_VCRYPTO_CLIENT_LIMIT, (void *)l, sizeof(*l), NULL);
    }
    return rc;
}

static uint32_t prof_quota(const model_t *m, const char *exe, int *known)
{
    *known = 0;
    for (uint32_t i = 0; i < m->nprof; i++) if (!strcmp(m->prof[i].exe, exe)) { *known = 1; return m->prof[i].quota; }
    return m->def_quota;
}

/*
 * Preventive: the learned quota of the process's program, applied when the
 * process is first seen - before it has done anything anomalous. A hoarder
 * that grabs sessions faster than any window gets only its program's quota
 * (sessions above it are revoked). Tighten-only like every limit: it can
 * never give a client more than the driver's own 64.
 */
static void profile(run_t *r, track_t *t, const vcrypto_client_stats_t *s)
{
    if (t->profiled || s->pid <= 0) return;
    t->profiled = 1;
    int known;
    uint32_t q = prof_quota(r->m, t->exe, &known);
    if (q >= s->session_limit) return;
    vcrypto_client_limit_t l = { .pid = s->pid, .max_sessions = q, .flags = VCRYPTO_LIMIT_PROFILE };
    int rc = r->enforce ? set_limit(r, &l) : EOK;
    if (rc != EOK) { t->profiled = 0; return; }             /* tried again at its next window */
    int i;
    for (i = 0; i < r->nsaid && strcmp(r->said[i], t->exe); i++) {}
    if (i < r->nsaid) return;                               /* said once per program */
    if (r->nsaid < NFAM) snprintf(r->said[r->nsaid++], sizeof(r->said[0]), "%s", t->exe);
    printf("vcguard: %s quota for %s: %u sessions per process (%s)%s\n", known ? "learned" : "default", t->exe, q,
           known ? "twice the most it held in normal use, +4 at least" : "a program the model never saw",
           r->enforce ? "" : " - report-only, not applied");
}

/*
 * Graded, tighten-only response, enforced by the driver:
 *   level 1  (evidence >= K)      1 session (sessions above it are revoked), RATE_L1 requests/s
 *   level 2  (evidence >= K + 4)  VCRYPTO_RATE_FLOOR requests/s, and a client that sends at
 *                                  high priority has its threads lowered (SchedSet)
 * The driver counts the consequences of a limit (refused by the rate or a
 * lowered quota, a revoked session id) as throttled, which is not a feature:
 * a client climbs only by going on with what made it anomalous. Nothing is
 * ever relaxed.
 */
#define RATE_L1 50u
#define DEMOTE_PRIO 8           /* below the default priority (10) of ordinary threads */
static void demote(run_t *r, track_t *t, const vcrypto_client_stats_t *s);
static void contain(run_t *r, track_t *t, const vcrypto_client_stats_t *s, int level)
{
    static const char *what[] = { "", "1 session, %u requests/s", "%u requests/s" };
    vcrypto_client_limit_t l = { .pid = s->pid };
    unsigned rate = level == 1 ? RATE_L1 : VCRYPTO_RATE_FLOOR;
    if (level == 1) l.max_sessions = VCRYPTO_LIMIT_FLOOR;
    l.max_rate = rate;
    char desc[64];
    snprintf(desc, sizeof(desc), what[level], rate);
    if (!r->enforce) {
        t->level = level;
        printf("vcguard: pid %d (%s) would be contained, level %d: %s (report-only)\n", (int)s->pid, t->exe, level, desc);
        return;
    }
    int rc = set_limit(r, &l);
    if (rc == EOK) t->level = level;            /* else: tried again at the next anomalous window */
    if (rc == EOK) printf("vcguard: pid %d (%s) contained, level %d: %s (enforced by the driver, other clients unaffected)\n",
                          (int)s->pid, t->exe, level, desc);
    else printf("vcguard: containing pid %d failed: %s\n", (int)s->pid, strerror(rc));
    /* through priority inheritance, lowering the client's threads also lowers
       the priority the driver works at for it */
    demote(r, t, s);
}

/* level 2 and the client sends at high priority: lower the threads the
   driver saw it use - only lower, never raise, and keep their policy. Done
   again at each anomalous window, so a client that raises itself back is
   lowered again. */
static void demote(run_t *r, track_t *t, const vcrypto_client_stats_t *s)
{
    if (t->level == 2 && r->enforce && r->demote && s->prio_max > VCRYPTO_HI_PRIO) {
        for (int i = 0; i < 4; i++) {
            if (s->tids[i] <= 0) continue;
            struct sched_param sp;
            int pol = SchedGet(s->pid, s->tids[i], &sp);
            /* the base priority: the current one may be a priority-inheritance boost */
            if (pol == -1 || sp.sched_priority <= DEMOTE_PRIO) continue;
            sp.sched_priority = DEMOTE_PRIO;
            if (SchedSet(s->pid, s->tids[i], pol, &sp) == -1) {
                if (errno != ESRCH) printf("vcguard: demoting pid %d tid %d: %s\n", (int)s->pid, s->tids[i], strerror(errno));
            } else {
                printf("vcguard: pid %d (%s) thread %d demoted to priority %d\n", (int)s->pid, t->exe, s->tids[i], DEMOTE_PRIO);
            }
        }
    }
}

/* a feature value in the client's own units */
static float natural(int f, float v)
{
    if (f <= 8 || f == NF0 || f == NF0 + 1) return expm1f(v);  /* per window */
    if (f == 11) return expm1f(v * logf(65537.0f));             /* bytes per request */
    if (f == 12 || f == 13) return v * 64.0f;                   /* sessions held, priority */
    if (f == 15) return v * 16.0f;                              /* threads */
    return v;                                                   /* ratios */
}

/* a volume relative to its mean in normal use */
static float rel(const model_t *m, int f, float v)
{
    float u = natural(f, m->mean[f]);
    return natural(f, v) / (u > 0.5f ? u : 0.5f);
}

/*
 * Explanation and counterfactual, for the ensemble as a whole: greedily
 * pick the feature whose return to its usual value lowers the ensemble score
 * most, then the next, until the window would be normal (at most EXPL steps).
 * The chosen features are the explanation; for the last one a 16-step grid
 * finds how far it alone would have had to come down. At most
 * EXPL x NF + 16 forward passes: bounded, like the score itself.
 */
#define EXPL 4
static int explain(const model_t *m, const float x[NF], int pick[EXPL], float y[NF])
{
    memcpy(y, x, sizeof(float) * NF);
    int np = 0;
    while (np < EXPL) {
        int best = -1;
        float bs = score_ens(m, y, NULL);
        for (int i = 0; i < NF; i++) {
            if (m->mask >> i & 1u) continue;
            float keep = y[i];
            y[i] = m->mean[i];
            float sc = score_ens(m, y, NULL);
            y[i] = keep;
            if (sc < bs) { bs = sc; best = i; }
        }
        if (best < 0) break;
        pick[np++] = best;
        y[best] = m->mean[best];
        if (bs <= 1.0f) return np;              /* these np features explain it */
    }
    return -np;                                  /* not explained by EXPL features */
}

static void describe(const model_t *m, int f, float v, char *out, size_t n)
{
    if (f <= 4) snprintf(out, n, "%s %.1fx usual", fname[f], (double)rel(m, f, v));
    else snprintf(out, n, "%s %.4g (usual %.3g)", fname[f], (double)natural(f, v), (double)natural(f, m->mean[f]));
}

static void counterfactual(const model_t *m, const float x[NF], int pick[EXPL], int np, char *out, size_t n)
{
    char d[80];
    int k = np < 0 ? -np : np;
    if (k == 0) { snprintf(out, n, "no single feature stands out"); return; }
    if (np == 1) {                               /* one feature: how far would it have had to come down? */
        int f = pick[0];
        float y[NF];
        memcpy(y, x, sizeof(y));
        for (int s = 1; s <= 16; s++) {
            y[f] = x[f] + (m->mean[f] - x[f]) * (float)s / 16.0f;
            if (score_ens(m, y, NULL) <= 1.0f) {
                if (f <= 4) snprintf(out, n, "normal at %s %.1fx usual (now %.1fx)", fname[f], (double)rel(m, f, y[f]), (double)rel(m, f, x[f]));
                else snprintf(out, n, "normal at %s %.4g (now %.4g)", fname[f], (double)natural(f, y[f]), (double)natural(f, x[f]));
                return;
            }
        }
    }
    size_t w = (size_t)snprintf(out, n, "%s", np > 0 ? "normal if usual:" : "most unusual:");
    for (int c = 0; c < k && w < n; c++) {
        describe(m, pick[c], x[pick[c]], d, sizeof(d));
        w += (size_t)snprintf(out + w, n - w, "%s %s", c ? "," : "", d);
    }
}

static void run_fn(track_t *t, const vcrypto_client_stats_t *s, const float x[NF], void *arg)
{
    run_t *r = arg;
    profile(r, t, s);                               /* a process seen before its first window, or after a restart */
    if (t->carried) {                               /* the driver restarted: restore its limits */
        int lv = t->carried;
        t->carried = 0;
        printf("vcguard: driver restarted, limits of pid %d (%s) restored\n", (int)s->pid, t->exe);
        contain(r, t, s, 1);
        if (lv >= 2 && t->level == 1) contain(r, t, s, 2);
    }
    float err[NF];
    float sc = score_ens(r->m, x, err);
    int anomalous = sc > 1.0f;
    fam_t *fa = fam_get(r->fam, &r->nf, t->exe);
    t->evidence = leaky(t->evidence, anomalous);
    if (fa) fa->ev = fam_step(fa->ev, anomalous, t->flagged);
    t->flagged |= anomalous;
    if (r->trace) printf("T %d %s %.3f 1.000 %d\n", (int)s->pid, t->exe, sc, t->level);
    if (!anomalous) return;
    int pick[EXPL];
    float y[NF];
    int np = explain(r->m, x, pick, y);
    char why[240];
    counterfactual(r->m, x, pick, np, why, sizeof(why));
    printf("vcguard: ANOMALY pid %d (%s) score %.1f x threshold  evidence %.1f\n"
           "         why: %s\n", (int)s->pid, t->exe, sc, t->evidence, why);
    /* the overflow slot (pid -1) mixes processes that found no slot of their
       own: reported, never contained (the driver gives it a small quota) */
    if (s->pid <= 0) return;
    if (t->level < 1 && t->evidence >= (float)r->k) contain(r, t, s, 1);
    else if (t->level == 1 && t->evidence >= (float)r->k + 4.0f) contain(r, t, s, 2);
    else if (t->level == 2) demote(r, t, s);
}

/* a new process of a suspect program: contained at level 1 on sight */
static void run_new(track_t *t, const vcrypto_client_stats_t *s, void *arg)
{
    run_t *r = arg;
    profile(r, t, s);
    fam_t *fa = fam_get(r->fam, &r->nf, t->exe);
    /* a process that reconnects after a driver restart gets its own levels back (run_fn) */
    if (s->pid <= 0 || t->carried || fa == NULL || fa->ev < (float)(FAM_MUL * r->k)) return;
    printf("vcguard: new pid %d of %s, a suspect program (evidence %.1f over its processes)\n", (int)s->pid, t->exe, fa->ev);
    contain(r, t, s, 1);
}

/* rollback protection, first layer: refuse a model older than the newest one
   loaded before from this directory. The driver holds the second, authoritative
   layer (DCMD_VCRYPTO_MODEL_MIN in cmd_run). */
static int check_version(uint32_t v)
{
    const char *st = getenv("VCGUARD_STATE") ? getenv("VCGUARD_STATE") : "./vcguard.state";
    unsigned have = 0;
    FILE *f = fopen(st, "r");
    if (f) { if (fscanf(f, "%u", &have) != 1) have = 0; fclose(f); }
    if (v < have) {
        fprintf(stderr, "vcguard: REJECTED: model version %u is older than version %u loaded before (rollback)\n", v, have);
        return 1;
    }
    if (v > have && (f = fopen(st, "w"))) { fprintf(f, "%u\n", v); fclose(f); }
    return 0;
}

/*
 * Least privilege: after start-up the guard keeps a read-only ability to
 * query other processes (their names, through /proc) and at most one more, to
 * change the scheduling of other processes' threads (for level 2; QNX has no
 * subrange for it, so it is not limited to low priorities - the code only
 * ever sets DEMOTE_PRIO). With -D it keeps none. Everything else - spawning,
 * mapping memory, I/O privilege, changing ids, ... - is denied and locked,
 * and with -U uid:gid it also stops running as root. The guard can read
 * telemetry and lower limits because the driver allows root or its -G uid
 * to; it cannot raise anything there.
 */
static int drop_privileges(int demote, int set_ids, uid_t uid, gid_t gid)
{
    const unsigned keep = PROCMGR_ADN_ROOT | PROCMGR_ADN_NONROOT | PROCMGR_AOP_ALLOW | PROCMGR_AOP_LOCK;
    const unsigned deny = PROCMGR_ADN_ROOT | PROCMGR_ADN_NONROOT | PROCMGR_AOP_DENY | PROCMGR_AOP_LOCK;
    /* -U: become uid:gid first (that needs SETUID/SETGID once), then lock everything */
    /* XPROCESS_QUERY (read-only): name the clients through /proc after leaving root */
    int rc = procmgr_ability(0, (demote ? keep : deny) | PROCMGR_AID_SCHEDULE, keep | PROCMGR_AID_XPROCESS_QUERY,
                             PROCMGR_ADN_ROOT | PROCMGR_AOP_ALLOW | PROCMGR_AID_SETUID,
                             PROCMGR_ADN_ROOT | PROCMGR_AOP_ALLOW | PROCMGR_AID_SETGID, deny | PROCMGR_AID_EOL);
    if (rc != EOK) return rc;
    if (set_ids && (setgroups(0, NULL) == -1 || setgid(gid) == -1 || setuid(uid) == -1)) return errno;
    return procmgr_ability(0, deny | PROCMGR_AID_SETUID, deny | PROCMGR_AID_SETGID, PROCMGR_AID_EOL);
}

static int cmd_run(const char *mpath, int enforce, int k, int trace, int demote, int set_ids, uid_t uid, gid_t gid)
{
    static model_t m;
    if (model_load(mpath, &m)) return 1;
    if (m.mask) { fprintf(stderr, "vcguard: %s: features masked (an ablation model): not for run\n", mpath); return 1; }
    if (check_version(m.version)) return 1;
    int prc = drop_privileges(demote, set_ids, uid, gid);
    if (prc != EOK) { fprintf(stderr, "vcguard: cannot drop privileges: %s\n", strerror(prc)); return 1; }
    static run_t r;
    r = (run_t){ .m = &m, .enforce = enforce, .k = k, .trace = trace, .demote = demote };
    r.fd = open(VCRYPTO_PATH, O_RDWR);
    if (r.fd < 0) { fprintf(stderr, "vcguard: %s: %s\n", VCRYPTO_PATH, strerror(errno)); return 1; }
    /* the driver keeps the authoritative minimum version (raise-only; its start-up
       floor -V comes from root-owned configuration): a deleted or edited state
       file cannot roll the model back */
    uint32_t vmin = m.version;
    int vrc = devctl(r.fd, DCMD_VCRYPTO_MODEL_MIN, &vmin, sizeof(vmin), NULL);
    if (vrc == EACCES) {
        fprintf(stderr, "vcguard: REJECTED by the driver: model version %u is older than the minimum it holds (rollback)\n", m.version);
        return 1;
    }
    if (vrc != EOK) { fprintf(stderr, "vcguard: DCMD_VCRYPTO_MODEL_MIN: %s\n", strerror(vrc)); return 1; }
    printf("vcguard: model v%u loaded (%zu parameters, threshold %.3f), watching %s, %s\n", m.version, PCOUNT, m.thr,
           VCRYPTO_PATH, enforce ? "containing at evidence" : "report only");
    if (enforce) printf("         %d (+1 per anomalous window, -0.5 per normal one)\n", k);
    fflush(stdout);
    int rc = sample_loop(m.window_ms, -1, run_fn, run_new, &r);
    close(r.fd);
    return rc;
}

/* ------------------------------------------------------------- frontier */

/*
 * The evasion frontier: how much can an attacker who knows the model get
 * without ever being flagged? Every normal window of IN.csv is used as cover
 * for each attack: the attack's own requests are added to the cover's counts,
 * all features are recomputed, and the memory features are set to their
 * steady state (an attacker who keeps it up). The frontier of one cover is
 * the largest intensity up to which no window is flagged; below it the
 * attacker's evidence never grows and it is never contained. Covers that
 * are flagged on their own (intensity 0) are left out and counted.
 */
#define FMAX 256
enum { F_HOARD, F_CHURN, F_PROBE, F_LEAK, F_OPEN, NFR };
static const struct { const char *name, *unit; int max, src; } frt[NFR] = {
    { "hoard", "sessions held", 64, 12 },
    { "churn", "creates+destroys / window, no cipher work", FMAX, 2 },
    { "probe", "rejected requests / window", FMAX, 6 },
    { "leak", "sessions abandoned / window", FMAX, 5 },
    { "open", "descriptors opened / window", FMAX, 4 },
};

static void inject(const float c[NF], int a, int kind, float x[NF])
{
    memcpy(x, c, sizeof(float) * NF);
    if (kind == F_HOARD) { x[12] = fmaxf(c[12], (float)a / 64.0f); return; }
    double msgs = expm1(c[0]), ciph = expm1(c[1]), cre = expm1(c[2]), des = expm1(c[3]), opn = expm1(c[4]);
    double abd = expm1(c[5]), rej = expm1(c[6]), quo = expm1(c[7]), fai = expm1(c[8]);
    if (kind == F_CHURN) { cre += a; des += a; msgs += 2.0 * a; }
    if (kind == F_PROBE) { rej += a; msgs += a; }
    if (kind == F_LEAK) { cre += a; abd += a; msgs += a; opn += a > 0; }
    if (kind == F_OPEN) opn += a;
    x[0] = (float)log1p(msgs); x[2] = (float)log1p(cre); x[3] = (float)log1p(des); x[4] = (float)log1p(opn);
    x[5] = (float)log1p(abd); x[6] = (float)log1p(rej);
    x[9] = (float)((rej + quo + fai) / (msgs > 1 ? msgs : 1));
    x[10] = (cre + ciph) > 0 ? (float)(cre / (cre + ciph)) : 0.0f;
    if (kind != F_OPEN) for (int j = 0; j < NCTX; j++) x[NF0 + j] = x[ctx_src[j]];
}

static int cmp_int(const void *a, const void *b) { return *(const int *)a - *(const int *)b; }

static int cmd_frontier(const char *mpath, const char *in)
{
    static model_t m;
    if (model_load(mpath, &m)) return 1;
    row_t *rows;
    int n = load_csv(in, &rows);
    if (n <= 0) { fprintf(stderr, "vcguard: %s: no rows\n", in); return 1; }
    int *fr = malloc(sizeof(int) * (size_t)n), *nv = malloc(sizeof(int) * (size_t)n), skip = 0;
    if (!fr || !nv) return 1;
    float x[NF];
    for (int r = 0; r < n; r++) skip += score_ens(&m, rows[r].x, NULL) > 1.0f;
    printf("vcguard frontier: %d normal windows of %s as cover (%d flagged on their own, left out)\n", n, in, skip);
    printf("%-6s %-44s | %8s %8s | %-14s | %s\n", "attack", "intensity", "median", "worst", "normal median", "covers never flagged");
    int hoard_worst = 0;
    for (int k = 0; k < NFR; k++) {
        int nc = 0, never = 0;
        for (int r = 0; r < n; r++) {
            if (score_ens(&m, rows[r].x, NULL) > 1.0f) continue;
            int a;
            for (a = 1; a <= frt[k].max; a++) {
                inject(rows[r].x, a, k, x);
                if (score_ens(&m, x, NULL) > 1.0f) break;
            }
            never += a > frt[k].max;
            nv[nc] = (int)lrintf(frt[k].src == 12 ? rows[r].x[12] * 64.0f : expm1f(rows[r].x[frt[k].src]));
            fr[nc++] = a - 1;
        }
        if (nc == 0) continue;
        qsort(fr, (size_t)nc, sizeof(int), cmp_int);
        qsort(nv, (size_t)nc, sizeof(int), cmp_int);
        if (k == F_HOARD) hoard_worst = fr[nc - 1];
        printf("%-6s %-44s | %8d %8d | %14d | %d of %d\n", frt[k].name, frt[k].unit, fr[nc / 2], fr[nc - 1], nv[nc / 2], never, nc);
    }
    int q = hoard_worst < (int)m.def_quota ? hoard_worst : (int)m.def_quota;
    printf("median / worst: the largest intensity that is never flagged, over all covers (worst = the cover\n"
           "that hides the most). Below it an attacker is never contained.\n"
           "Harm bound, hoarding: unflagged, one process holds at most %d sessions; the learned quota caps a\n"
           "process of a program the model never saw at %u anyway, so it gets at most %d of the device's %d\n"
           "sessions without being flagged (%d such processes at once to take them all).\n",
           hoard_worst, m.def_quota, q, 256, q > 0 ? (256 + q - 1) / q : 0);
    free(fr); free(nv); free(rows);
    return 0;
}

/*
 * Checks the safety properties of a loaded model on this target: inputs that
 * are not finite or far out of range must score finite, not above the static
 * bound, and above the threshold (fail towards anomalous); scoring must be
 * deterministic; the threshold must lie below the bound.
 */
static int cmd_selftest(const char *mpath)
{
    static model_t m;
    if (model_load(mpath, &m)) return 1;
    float bound = score_bound(&m);
    int fails = 0;
    const float bad[] = { NAN, INFINITY, -INFINITY, 1e30f, -1e30f, 1e-40f };
    for (unsigned b = 0; b < sizeof(bad) / sizeof(bad[0]); b++) {
        for (int i = 0; i < NF; i++) {
            float x[NF];
            for (int k = 0; k < NF; k++) x[k] = m.mean[k];
            x[i] = bad[b];
            float s1 = score(&m, x, NULL), s2 = score(&m, x, NULL), e = score_ens(&m, x, NULL);
            int tiny = b == 5;                       /* a denormal is a legal, in-range value */
            if (!isfinite(s1) || !isfinite(e) || s1 > bound || memcmp(&s1, &s2, sizeof(s1)) ||
                (!tiny && !(m.mask >> i & 1u) && e <= 1.0f)) {
                printf("FAIL input %g in feature %s: score %g (bound %g, threshold %g)\n", (double)bad[b], fname[i], (double)s1,
                       (double)bound, (double)m.thr);
                fails++;
            }
        }
    }
    uint64_t r = 12345;
    for (int t = 0; t < 100000; t++) {
        float x[NF];
        for (int i = 0; i < NF; i++) { r ^= r << 13; r ^= r >> 7; r ^= r << 17; x[i] = (float)((int64_t)(r % 2000001) - 1000000) / 1000.0f; }
        float s1 = score(&m, x, NULL);
        if (!isfinite(s1) || s1 > bound || !isfinite(score_ens(&m, x, NULL))) { fails++; if (fails < 5) printf("FAIL random input: score %g\n", (double)s1); }
    }
    float cs[3] = { 0, 0, 0 };
    int cb = canaries(&m, cs);
    if (cb >= 0) fails++;
    printf("[%s] canaries: 64 sessions held %.1fx, rejected burst %.1fx, churn without cipher work %.1fx the threshold\n",
           cb >= 0 ? "FAIL" : "PASS", (double)cs[0], (double)cs[1], (double)cs[2]);
    printf("[%s] selftest: non-finite and out-of-range inputs score finite (autoencoder <= bound %.1f) and are\n"
           "       flagged by the ensemble (fail towards anomalous, autoencoder threshold %.3f);\n"
           "       100000 random inputs finite and bounded; scoring deterministic. Per window and client: %d multiply-adds,\n"
           "       %d activations, no allocation, no data-dependent branches.\n", fails ? "FAIL" : "PASS", (double)bound,
           (double)m.thr, NH * NF + NZ * NH + NH * NZ + NF * NH + NF * NF, NH + NZ + NH);
    return fails ? 1 : 0;
}

static int cmd_info(const char *mpath)
{
    static model_t m;
    if (model_load(mpath, &m)) return 1;
    printf("model version %u, window %u ms, %d-%d-%d-%d-%d autoencoder, %zu parameters, threshold %.3f\n",
           m.version, m.window_ms, NF, NH, NZ, NH, NF, PCOUNT, m.thr);
    printf("features:");
    for (int i = 0; i < NF; i++) printf(" %s", fname[i]);
    printf("\n");
    print_profiles(&m);
    return 0;
}

int main(int argc, char *argv[])
{
    signal(SIGINT, on_sig);
    signal(SIGTERM, on_sig);
    setvbuf(stdout, NULL, _IOLBF, 0);
    if (argc >= 3 && !strcmp(argv[1], "record")) return cmd_record(argv[2], argc > 3 ? atol(argv[3]) : 0);
    if (argc >= 4 && !strcmp(argv[1], "train"))
        return cmd_train(argv[2], argv[3], argc > 4 ? (uint32_t)atoi(argv[4]) : 1, argc > 5 ? strtoull(argv[5], NULL, 0) : 1);
    if (argc >= 4 && !strcmp(argv[1], "eval")) return cmd_eval(argv[2], argv[3], argc > 4 ? atoi(argv[4]) : 2);
    if (argc == 4 && !strcmp(argv[1], "frontier")) return cmd_frontier(argv[2], argv[3]);
    if (argc == 3 && !strcmp(argv[1], "info")) return cmd_info(argv[2]);
    if (argc == 3 && !strcmp(argv[1], "selftest")) return cmd_selftest(argv[2]);
    if (argc >= 3 && !strcmp(argv[1], "run")) {
        int enforce = 1, k = 2, trace = 0, demote = 1, set_ids = 0;
        uid_t uid = 0;
        gid_t gid = 0;
        for (int i = 3; i < argc; i++) {
            if (!strcmp(argv[i], "-n")) enforce = 0;
            else if (!strcmp(argv[i], "-t")) trace = 1;
            else if (!strcmp(argv[i], "-D")) demote = 0;     /* no level-2 demotion: no scheduling ability at all */
            else if (!strcmp(argv[i], "-k") && i + 1 < argc) k = atoi(argv[++i]);
            else if (!strcmp(argv[i], "-U") && i + 1 < argc) {
                unsigned u, g;
                if (sscanf(argv[++i], "%u:%u", &u, &g) != 2) { fprintf(stderr, "vcguard: -U uid:gid\n"); return 2; }
                uid = (uid_t)u; gid = (gid_t)g; set_ids = 1;
            }
        }
        return cmd_run(argv[2], enforce, k < 1 ? 1 : k, trace, demote, set_ids, uid, gid);
    }
    fprintf(stderr, "usage: %s record OUT.csv [seconds] | train IN.csv MODEL [version [seed]] | eval MODEL IN.csv\n"
                    "       %s run MODEL [-n] [-t] [-k K] [-U uid:gid] [-D] | frontier MODEL IN.csv | info MODEL | selftest MODEL\n", argv[0], argv[0]);
    return 2;
}
