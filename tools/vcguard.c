/*
 * vcguard - on-device anomaly detection for the clients of /dev/vcrypto.
 *
 * devc-vcrypto keeps cumulative counters per client process (DCMD_VCRYPTO_CLIENTS:
 * messages, sessions created / destroyed / abandoned, cipher requests, rejected
 * requests, quota hits, ...). vcguard samples them once per window, turns each
 * active client's window into a feature vector and scores it with a small
 * autoencoder that was trained on normal clients only. A client the model
 * cannot reconstruct - one that behaves unlike anything it has seen - is
 * reported, and after K anomalous windows in a row its session quota is lowered
 * (DCMD_VCRYPTO_CLIENT_LIMIT). The driver allows that only to go down, never
 * below one session, so a false alarm costs a client capacity, not service.
 *
 *   vcguard record OUT.csv [seconds]   write one feature row per active client and window
 *   vcguard train IN.csv MODEL [ver [seed]]  fit the autoencoder to IN.csv (normal clients only);
 *                                      VCGUARD_MASK=i,j,.. trains without those features (ablation)
 *   vcguard eval MODEL IN.csv [K]      per program: windows flagged by the model and by a rule,
 *                                      and processes that run -k K would have limited
 *   vcguard run MODEL [-n] [-k K]      live detection; -n: report only, don't limit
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

#define NF  16          /* features */
#define NH  8           /* hidden layers */
#define NZ  3           /* bottleneck */
#define MAXROWS 200000

static const char *fname[NF] = {
    "messages", "ciphers", "creates", "destroys", "opens", "abandoned", "rejected",
    "quota-hits", "failed", "error-ratio", "churn", "request-size", "sessions-held",
    "priority", "high-priority-share", "threads"
};

/* ---------------------------------------------------------------- model */

typedef struct {
    uint32_t version, window_ms;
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

static const char MAGIC[8] = "VCGUARD2";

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
 * network is 256 multiply-adds + 32 bias adds + 19 activations, there are no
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
    if (!(m->thr > 0) || !(m->thr < score_bound(m)) || !(m->thr_maha > 0) || !(m->thr_z > 0) || m->window_ms < 100 || m->window_ms > 60000) {
        fprintf(stderr, "vcguard: %s: bad threshold or window\n", path);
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

/* ------------------------------------------------------------ telemetry */

typedef struct {
    vcrypto_client_stats_t base;            /* counters at the start of the current window */
    int32_t pid;
    uint32_t seq;
    int used, open, level;
    float evidence;                         /* leaky: +1 per anomalous window, -0.5 per normal one */
    char exe[32];
} track_t;
static track_t trk[VCRYPTO_MAX_CLIENTS * 2];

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
static int sample_loop(unsigned wms, long seconds, window_fn fn, void *arg)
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
            memset(trk, 0, sizeof(trk));
            first = 1;
            tick = 0;
            continue;
        }
        int boundary = (++tick % per) == 0;
        for (unsigned i = 0; i < c.count; i++) {
            vcrypto_client_stats_t *s = &c.c[i];
            if (s->pid == self) continue;
            track_t *t = track_find(s);
            if (t == NULL) {
                t = track_new(s);
                if (first) t->base = *s;        /* existed before we started */
            }
            t->open = (s->flags & VCRYPTO_CLIENT_OPEN) != 0;
            if (!boundary) continue;
            if (active(&t->base, s)) {
                float x[NF];
                features(&t->base, s, x);
                fn(t, s, x, arg);
            }
            t->base = *s;
        }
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
    int rc = sample_loop(window_ms(), seconds, rec_fn, f);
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
    struct { char exe[32]; int n, ae, z, maha, ens, rule, procs, alerted; } t[64];
    static struct { int pid, alerted; float ev; } p[1024];
    int np = 0;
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
        int flag = score_ens(&m, rows[r].x, NULL) > 1.0f;
        if (flag && show && !strcmp(show, rows[r].exe)) {
            printf("%s pid %d score %.3f:", rows[r].exe, rows[r].pid, sc);
            for (int i = 0; i < NF; i++) printf(" %s=%.2f(%.1f)", fname[i], rows[r].x[i], err[i]);
            printf("\n");
        }
        t[j].n++;
        t[j].ae += sc > m.thr;
        t[j].ens += flag;
        t[j].z += score_z(&m, rows[r].x) > m.thr_z;
        t[j].maha += score_maha(&m, rows[r].x) > m.thr_maha;
        t[j].rule += rule_flags(rows[r].x);
        /* per process: would vcguard run -k K have contained it? (same evidence rule as run) */
        int q;
        for (q = 0; q < np && p[q].pid != rows[r].pid; q++) {}
        if (q == np) {
            if (np == 1024) continue;
            memset(&p[np], 0, sizeof(p[0]));
            p[np].pid = rows[r].pid;
            np++;
            t[j].procs++;
        }
        p[q].ev = flag ? p[q].ev + 1.0f : (p[q].ev > 0.5f ? p[q].ev - 0.5f : 0.0f);
        if (p[q].ev >= (float)k && !p[q].alerted) { p[q].alerted = 1; t[j].alerted++; }
    }
    printf("%-10s %7s | %-24s | %-23s | %10s %10s\n", "", "", "vcguard (ensemble)", "its two parts", "baseline:", "rule:");
    printf("%-10s %7s | %8s %15s | %11s %11s | %10s %10s\n", "program", "windows", "windows", "processes", "autoencoder",
           "Mahalanobis", "max-|z|", "errors>50%");
    for (int j = 0; j < nt; j++) {
        printf("%-10s %7d | %7d%% %7d of %-5d | %10d%% %10d%% | %9d%% %9d%%\n", t[j].exe, t[j].n, 100 * t[j].ens / t[j].n,
               t[j].alerted, t[j].procs, 100 * t[j].ae / t[j].n, 100 * t[j].maha / t[j].n, 100 * t[j].z / t[j].n,
               100 * t[j].rule / t[j].n);
    }
    printf("windows: share of the program's windows flagged; processes: contained by vcguard run -k %d\n"
           "(evidence +1 per anomalous window, -0.5 per normal one). All thresholds: %.1f x the highest score\n"
           "on calibration processes the models never trained on. No attack was used for training or thresholds.%s\n",
           k, CAL_MARGIN, m.mask ? "\nFeatures masked in this model (ablation)." : "");
    free(rows);
    return 0;
}

/* ------------------------------------------------------------------ run */

typedef struct { const model_t *m; int fd, enforce, k, trace; } run_t;

/*
 * Graded, tighten-only response, enforced by the driver:
 *   level 1  (evidence >= K)      1 session (sessions above it are revoked), RATE_L1 requests/s
 *   level 2  (evidence >= K + 4)  VCRYPTO_RATE_FLOOR requests/s, and a client that sends at
 *                                  high priority has its threads lowered (SchedSet)
 * Throttled requests count as quota hits, so a client that keeps pushing stays
 * anomalous and climbs; one that behaves stays where it is - nothing is ever relaxed.
 */
#define RATE_L1 50u
#define DEMOTE_PRIO 8           /* below the default priority (10) of ordinary threads */
static void contain(run_t *r, track_t *t, const vcrypto_client_stats_t *s, int level)
{
    static const char *what[] = { "", "1 session, %u requests/s", "%u requests/s" };
    vcrypto_client_limit_t l = { .pid = s->pid };
    unsigned rate = level == 1 ? RATE_L1 : VCRYPTO_RATE_FLOOR;
    if (level == 1) l.max_sessions = VCRYPTO_LIMIT_FLOOR;
    l.max_rate = rate;
    t->level = level;
    char desc[64];
    snprintf(desc, sizeof(desc), what[level], rate);
    if (!r->enforce) {
        printf("vcguard: pid %d (%s) would be contained, level %d: %s (report-only)\n", (int)s->pid, t->exe, level, desc);
        return;
    }
    int rc = devctl(r->fd, DCMD_VCRYPTO_CLIENT_LIMIT, &l, sizeof(l), NULL);
    if (rc == EOK) printf("vcguard: pid %d (%s) contained, level %d: %s (enforced by the driver, other clients unaffected)\n",
                          (int)s->pid, t->exe, level, desc);
    else printf("vcguard: containing pid %d failed: %s\n", (int)s->pid, strerror(rc));
    /* level 2 and the client sends at high priority: lower the threads the
       driver saw it use. Through priority inheritance this also lowers the
       priority the driver works at for it - the kernel does the rest. */
    if (level == 2 && s->prio_max > VCRYPTO_HI_PRIO) {
        for (int i = 0; i < 4; i++) {
            if (s->tids[i] <= 0) continue;
            struct sched_param sp = { .sched_priority = DEMOTE_PRIO };
            if (SchedSet(s->pid, s->tids[i], SCHED_RR, &sp) == -1) {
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
    if (f <= 8) return expm1f(v);                               /* per window */
    if (f == 11) return expm1f(v * logf(65537.0f));             /* bytes per request */
    if (f == 12 || f == 13) return v * 64.0f;                   /* sessions held, priority */
    if (f == 15) return v * 16.0f;                              /* threads */
    return v;                                                   /* ratios */
}

/*
 * Counterfactual explanation: what would have to change for this window to
 * score normal, everything else unchanged. First the largest value of the
 * most suspicious feature that is normal (a 16-step grid); if no single
 * feature suffices, the fewest suspicious features (up to 4, by
 * reconstruction error) that, at their usual level, make it normal. At most
 * 20 forward passes: bounded, like the score itself.
 */
static void counterfactual(const model_t *m, const float x[NF], const float err[NF], char *out, size_t n)
{
    int ord[NF];
    for (int i = 0; i < NF; i++) ord[i] = i;
    for (int i = 1; i < NF; i++)
        for (int j = i; j > 0 && err[ord[j]] > err[ord[j - 1]]; j--) { int t = ord[j]; ord[j] = ord[j - 1]; ord[j - 1] = t; }
    int f = ord[0];
    float y[NF];
    memcpy(y, x, sizeof(y));
    for (int k = 1; k <= 15; k++) {
        y[f] = x[f] * (float)(15 - k) / 15.0f;
        if (score_ens(m, y, NULL) <= 1.0f) {
            snprintf(out, n, "normal at %s <= %.4g (now %.4g)", fname[f], (double)natural(f, y[f]), (double)natural(f, x[f]));
            return;
        }
    }
    memcpy(y, x, sizeof(y));
    size_t w = (size_t)snprintf(out, n, "normal only if");
    for (int c = 0; c < 4 && w < n; c++) {
        int g = ord[c];
        y[g] = m->mean[g];
        w += (size_t)snprintf(out + w, n - w, "%s %s %.4g (usual %.3g)", c ? "," : "", fname[g], (double)natural(g, x[g]),
                              (double)natural(g, m->mean[g]));
        if (score_ens(m, y, NULL) <= 1.0f) { if (w < n) snprintf(out + w, n - w, " were usual"); return; }
    }
    snprintf(out, n, "far from normal in more than 4 features");
}

static void run_fn(track_t *t, const vcrypto_client_stats_t *s, const float x[NF], void *arg)
{
    run_t *r = arg;
    float err[NF];
    float sc = score_ens(r->m, x, err);
    int anomalous = sc > 1.0f;
    t->evidence = anomalous ? t->evidence + 1.0f : (t->evidence > 0.5f ? t->evidence - 0.5f : 0.0f);
    if (r->trace) printf("T %d %s %.3f 1.000 %d\n", (int)s->pid, t->exe, sc, t->level);
    if (!anomalous) return;
    int a = 0, b = 1;
    if (err[b] > err[a]) { a = 1; b = 0; }
    for (int i = 2; i < NF; i++) {
        if (err[i] > err[a]) { b = a; a = i; } else if (err[i] > err[b]) b = i;
    }
    char why[200];
    counterfactual(r->m, x, err, why, sizeof(why));
    printf("vcguard: ANOMALY pid %d (%s) score %.1f x threshold  [%s, %s]  evidence %.1f\n"
           "         why: %s\n", (int)s->pid, t->exe, sc, fname[a], fname[b], t->evidence, why);
    if (t->level < 1 && t->evidence >= (float)r->k) contain(r, t, s, 1);
    else if (t->level == 1 && t->evidence >= (float)r->k + 4.0f) contain(r, t, s, 2);
}

/* rollback protection: refuse a model older than the newest one loaded before */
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
 * Least privilege: after start-up the guard keeps exactly one ability, to
 * change the scheduling of other processes' threads (for level 2), and that
 * only for priorities at or below DEMOTE_PRIO is ever used. Everything else
 * - spawning, mapping memory, I/O privilege, changing ids, ... - is denied
 * and locked. The guard can read telemetry and lower limits because the
 * driver allows root or its -G uid to; it cannot raise anything there.
 */
static int drop_privileges(void)
{
    const unsigned keep = PROCMGR_ADN_ROOT | PROCMGR_ADN_NONROOT | PROCMGR_AOP_ALLOW | PROCMGR_AOP_LOCK;
    const unsigned deny = PROCMGR_ADN_ROOT | PROCMGR_ADN_NONROOT | PROCMGR_AOP_DENY | PROCMGR_AOP_LOCK;
    return procmgr_ability(0, keep | PROCMGR_AID_SCHEDULE, deny | PROCMGR_AID_EOL);
}

static int cmd_run(const char *mpath, int enforce, int k, int trace)
{
    static model_t m;
    if (model_load(mpath, &m) || check_version(m.version)) return 1;
    int prc = drop_privileges();
    if (prc != EOK) { fprintf(stderr, "vcguard: cannot drop privileges: %s\n", strerror(prc)); return 1; }
    run_t r = { .m = &m, .enforce = enforce, .k = k, .trace = trace };
    r.fd = open(VCRYPTO_PATH, O_RDWR);
    if (r.fd < 0) { fprintf(stderr, "vcguard: %s: %s\n", VCRYPTO_PATH, strerror(errno)); return 1; }
    printf("vcguard: model v%u loaded (%zu parameters, threshold %.3f), watching %s, %s\n", m.version, PCOUNT, m.thr,
           VCRYPTO_PATH, enforce ? "containing at evidence" : "report only");
    if (enforce) printf("         %d (+1 per anomalous window, -0.5 per normal one)\n", k);
    fflush(stdout);
    int rc = sample_loop(m.window_ms, -1, run_fn, &r);
    close(r.fd);
    return rc;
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
    if (argc == 3 && !strcmp(argv[1], "info")) return cmd_info(argv[2]);
    if (argc == 3 && !strcmp(argv[1], "selftest")) return cmd_selftest(argv[2]);
    if (argc >= 3 && !strcmp(argv[1], "run")) {
        int enforce = 1, k = 2, trace = 0;
        for (int i = 3; i < argc; i++) {
            if (!strcmp(argv[i], "-n")) enforce = 0;
            else if (!strcmp(argv[i], "-t")) trace = 1;
            else if (!strcmp(argv[i], "-k") && i + 1 < argc) k = atoi(argv[++i]);
        }
        return cmd_run(argv[2], enforce, k < 1 ? 1 : k, trace);
    }
    fprintf(stderr, "usage: %s record OUT.csv [seconds] | train IN.csv MODEL [version [seed]] | eval MODEL IN.csv\n"
                    "       %s run MODEL [-n] [-t] [-k K] | info MODEL | selftest MODEL\n", argv[0], argv[0]);
    return 2;
}
