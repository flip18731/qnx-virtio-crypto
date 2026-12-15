/*
 * vctop - live view of the virtio-crypto driver: device, interrupts, clients, events.
 *
 * One read-only devctl (DCMD_VCRYPTO_WATCH) per refresh returns a consistent
 * snapshot of the driver. Everything on the screen is either in that snapshot
 * or the difference between two of them: vctop holds no session, changes
 * nothing in the driver and is not taken for a monitor. When the driver dies
 * it says so, waits for the next one and reports how long the gap was.
 *
 *   vctop [-i ms] [-f FILE] [-a] [-g COLSxROWS] [-n frames] [-p path]    live
 *   vctop -1 [-p path]                     one snapshot as plain text (for scripts)
 *
 *   -i  refresh interval in ms (default 250)
 *   -f  show the end of FILE below the events (the output of a scenario that runs
 *       in the background: one terminal shows cause and effect)
 *   -a  ASCII only (no box-drawing characters)
 *   -g  do not ask the terminal for its size
 *   -n  stop after this many frames
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <termios.h>
#include "vcrypto.h"

/* ---- frame buffer: one write() per frame, lines cut at the right edge ---- */

static char     *g_out;
static size_t    g_len, g_cap;
static int       g_cols = 100, g_rows = 30;     /* terminal size */
static int       g_col, g_row;                  /* position inside the frame */
static int       g_plain, g_ascii;

static void raw(const char *s, size_t n)
{
    if (g_len + n + 1 > g_cap) {
        size_t cap = (g_cap ? g_cap * 2 : 16384) + n;
        char *p = realloc(g_out, cap);
        if (p == NULL) return;
        g_out = p;
        g_cap = cap;
    }
    memcpy(g_out + g_len, s, n);
    g_len += n;
}

static const char *U(const char *unicode, const char *ascii) { return g_ascii ? ascii : unicode; }

/* colours: d dim, b bold, g green, y yellow, r red, c cyan, R white on red, G black on green, 0 none */
static void colour(char c)
{
    const char *s = NULL;
    if (g_plain) return;
    switch (c) {
    case 'd': s = "\x1b[2m"; break;
    case 'b': s = "\x1b[1m"; break;
    case 'g': s = "\x1b[32m"; break;
    case 'y': s = "\x1b[33m"; break;
    case 'r': s = "\x1b[1;31m"; break;
    case 'c': s = "\x1b[1;36m"; break;
    case 'R': s = "\x1b[1;97;41m"; break;
    case 'G': s = "\x1b[30;42m"; break;
    default:  s = "\x1b[0m"; break;
    }
    raw(s, strlen(s));
}

static size_t cp_len(unsigned char c) { return c >= 0xf0 ? 4 : c >= 0xe0 ? 3 : c >= 0xc0 ? 2 : 1; }

static int width_of(const char *s)
{
    int w = 0;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) if ((*p & 0xc0) != 0x80) w++;
    return w;
}

/* visible text: one column per code point, nothing beyond the right edge */
static void text(const char *s)
{
    const unsigned char *p = (const unsigned char *)s;
    while (*p && g_col < g_cols) {
        size_t n = cp_len(*p);
        for (size_t i = 1; i < n; i++) if (p[i] == 0) return;
        raw((const char *)p, n);
        g_col++;
        p += n;
    }
}

static void put(char c, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static void put(char c, const char *fmt, ...)
{
    char tmp[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(tmp, sizeof(tmp), fmt, ap);
    va_end(ap);
    if (c != '0') colour(c);
    text(tmp);
    if (c != '0') colour('0');
}

static void pad_to(int col) { while (g_col < col && g_col < g_cols) { raw(" ", 1); g_col++; } }

/* right-aligned in the field that ends before column `end` */
static void put_right(char c, int end, const char *s)
{
    pad_to(end - width_of(s));
    put(c, "%s", s);
}

static int room(void) { return g_plain || g_row < g_rows - 1; }

static void eol(void)
{
    if (g_plain) raw("\n", 1);
    else raw("\x1b[0m\x1b[K\r\n", 9);
    g_col = 0;
    g_row++;
}

static void rule(const char *title)
{
    if (!room()) return;
    colour('d');
    if (title && *title) {
        text(U("── ", "-- "));
        text(title);
        text(" ");
    }
    while (g_col < g_cols) text(U("─", "-"));
    colour('0');
    eol();
}

/* ---- small formatters ---- */

static const char *num(uint64_t v, char *buf, size_t n)
{
    char t[32];
    int len = snprintf(t, sizeof(t), "%llu", (unsigned long long)v), o = 0;
    for (int i = 0; i < len && (size_t)o + 2 < n; i++) {
        if (i && (len - i) % 3 == 0) buf[o++] = ',';
        buf[o++] = t[i];
    }
    buf[o] = '\0';
    return buf;
}

static const char *bytes_h(double v, char *buf, size_t n)
{
    static const char *const unit[] = { "B", "KiB", "MiB", "GiB", "TiB" };
    int u = 0;
    while (v >= 1024.0 && u < 4) { v /= 1024.0; u++; }
    if (u == 0) snprintf(buf, n, "%.0f B", v);
    else snprintf(buf, n, v >= 100 ? "%.0f %s" : v >= 10 ? "%.1f %s" : "%.2f %s", v, unit[u]);
    return buf;
}

static uint64_t mono_ns(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000000000ull + (uint64_t)t.tv_nsec;
}

/* ---- what vctop remembers between snapshots ---- */

#define SAMPLES 24              /* enough for a one-second window at 50 ms */
typedef struct {
    uint64_t t[SAMPLES], v[SAMPLES];
    unsigned n;
} window_t;

static void window_reset(window_t *w) { w->n = 0; }

/* per second, over about the last second */
static double window_rate(window_t *w, uint64_t now, uint64_t value)
{
    w->t[w->n % SAMPLES] = now;
    w->v[w->n % SAMPLES] = value;
    w->n++;
    unsigned have = w->n < SAMPLES ? w->n : SAMPLES;
    int best = -1;
    for (unsigned i = 0; i < have; i++) {
        if (w->t[i] == now || now - w->t[i] > 1300000000ull) continue;
        if (best < 0 || w->t[i] < w->t[best]) best = (int)i;
    }
    if (best < 0 || value < w->v[best]) return 0.0;
    return (double)(value - w->v[best]) * 1e9 / (double)(now - w->t[best]);
}

typedef struct {
    int         used, seen;
    char        name[20];
    window_t    rate;
    double      per_s;
    uint64_t    refused_at;         /* when one of the refusal counters last moved */
    vcrypto_client_stats_t s;       /* its entry in the previous snapshot */
} track_t;
#define TRACKS (VCRYPTO_MAX_CLIENTS + 1)
static track_t g_trk[TRACKS];

enum { K_PLAIN, K_REJECTED, K_QUOTA, K_THROTTLED, K_STARVED, K_FAILED, K_ERRORS, K_WATCHDOG };
typedef struct {
    time_t      at;
    uint64_t    mono;
    char        col;
    int         kind;
    int32_t     pid;
    uint64_t    count;
    char        who[40], what[112];
} event_t;
#define EVENTS 64
static event_t  g_ev[EVENTS];
static unsigned g_nev;

static event_t *event_new(char col, int kind, int32_t pid)
{
    event_t *e = &g_ev[g_nev++ % EVENTS];
    memset(e, 0, sizeof(*e));
    e->at = time(NULL);
    e->mono = mono_ns();
    e->col = col;
    e->kind = kind;
    e->pid = pid;
    return e;
}

static void event(char col, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static void event(char col, const char *fmt, ...)
{
    event_t *e = event_new(col, K_PLAIN, 0);
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(e->what, sizeof(e->what), fmt, ap);
    va_end(ap);
}

/* "<who>: <count> <what>"; a burst from one client becomes one line that counts up */
static void event_count(char col, int kind, int32_t pid, uint64_t add, const char *who, const char *what)
{
    uint64_t now = mono_ns();
    unsigned have = g_nev < EVENTS ? g_nev : EVENTS;
    for (unsigned back = 1; back <= have && back <= 8; back++) {
        event_t *e = &g_ev[(g_nev - back) % EVENTS];
        if (e->kind == kind && e->pid == pid && now - e->mono < 5000000000ull) {
            e->count += add;
            return;
        }
    }
    event_t *e = event_new(col, kind, pid);
    e->count = add;
    snprintf(e->who, sizeof(e->who), "%s", who);
    snprintf(e->what, sizeof(e->what), "%s", what);
}

static void prog_name(int pid, char *out, size_t n)
{
    char path[48], buf[256];
    snprintf(out, n, "-");
    snprintf(path, sizeof(path), "/proc/%d/exefile", pid);
    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        /* a client that came and went between two snapshots has no name left to read */
        if (errno == ENOENT || errno == ESRCH) snprintf(out, n, "(exited)");
        return;
    }
    ssize_t k = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (k <= 0) return;
    buf[k] = '\0';
    const char *b = strrchr(buf, '/');
    b = b ? b + 1 : buf;
    if (*b) strlcpy(out, b, n);
}

static track_t *track_of(const vcrypto_client_stats_t *c, int create)
{
    track_t *freeslot = NULL;
    for (unsigned i = 0; i < TRACKS; i++) {
        if (g_trk[i].used && g_trk[i].s.pid == c->pid && g_trk[i].s.seq == c->seq) return &g_trk[i];
        if (!g_trk[i].used && freeslot == NULL) freeslot = &g_trk[i];
    }
    if (!create || freeslot == NULL) return NULL;
    memset(freeslot, 0, sizeof(*freeslot));
    freeslot->used = 1;
    freeslot->s = *c;
    if (c->flags & VCRYPTO_CLIENT_OVERFLOW) snprintf(freeslot->name, sizeof(freeslot->name), "(untracked)");
    else prog_name(c->pid, freeslot->name, sizeof(freeslot->name));
    return freeslot;
}

/* ---- the driver connection and what changed since the last snapshot ---- */

static const char *g_path = VCRYPTO_PATH;
static int       g_fd = -1;
static int       g_state;           /* 0 no driver seen yet, 1 connected, 2 it was there and is gone */
static uint64_t  g_down_since;
static unsigned  g_restarts;
static vcrypto_watch_t g_w, g_last;
static window_t  g_req_rate, g_byte_rate;
static double    g_req_s, g_byte_s, g_peak;
#define HISTORY 160
static double    g_hist[HISTORY];
static unsigned  g_nhist;
static uint64_t  g_hist_reqs;
static int       g_hist_valid;
static void      leave(void);

static int snapshot(vcrypto_watch_t *w)
{
    if (g_fd < 0) {
        g_fd = open(g_path, O_RDONLY);
        if (g_fd < 0) return 0;
    }
    int rc = devctl(g_fd, DCMD_VCRYPTO_WATCH, w, sizeof(*w), NULL);
    if (rc == EOK) return 1;
    if (rc == EPERM) {
        leave();
        fprintf(stderr, "vctop: %s: not allowed - run as root or as the monitor uid given to the driver with -G\n", g_path);
        exit(EXIT_FAILURE);
    }
    if (rc == ENOSYS || rc == ENOTTY) {
        leave();
        fprintf(stderr, "vctop: %s: this driver has no DCMD_VCRYPTO_WATCH (older build?)\n", g_path);
        exit(EXIT_FAILURE);
    }
    close(g_fd);            /* the driver behind this connection is gone */
    g_fd = -1;
    return 0;
}

static void who_is(const track_t *t, char *buf, size_t n)
{
    if (t->s.flags & VCRYPTO_CLIENT_OVERFLOW) snprintf(buf, n, "untracked clients");
    else snprintf(buf, n, "%s (pid %d)", t->name, (int)t->s.pid);
}

static void forget_instance(void)
{
    memset(g_trk, 0, sizeof(g_trk));
    window_reset(&g_req_rate);
    window_reset(&g_byte_rate);
    g_hist_valid = 0;
}

static void analyse(const vcrypto_watch_t *w, uint64_t now)
{
    int same = g_state == 1 && w->driver_pid == g_last.driver_pid && w->uptime_s + 2 >= g_last.uptime_s;
    if (g_state == 0) {
        event('d', "watching driver pid %d on %s", (int)w->driver_pid, g_path);
    } else if (!same) {
        if (w->driver_pid != g_last.driver_pid) g_restarts++;
        if (g_state == 2) {
            event('g', "driver is back as pid %d, about %llu ms after pid %d was gone", (int)w->driver_pid,
                  (unsigned long long)((now - g_down_since) / 1000000ull), (int)g_last.driver_pid);
        } else {
            event('g', "driver restarted: pid %d is now pid %d", (int)g_last.driver_pid, (int)w->driver_pid);
        }
    }
    if (!same) forget_instance();
    g_state = 1;

    if (same) {
        if (w->errors > g_last.errors)
            event_count('r', K_ERRORS, 0, w->errors - g_last.errors, "device", "request(s) failed at the device");
        if (w->by_watchdog > g_last.by_watchdog)
            event_count('y', K_WATCHDOG, 0, w->by_watchdog - g_last.by_watchdog, "interrupts",
                        "completion(s) found by the lost-interrupt watchdog");
        if (w->config_changes > g_last.config_changes || w->device_status != g_last.device_status)
            event((w->device_status & 1u) ? 'g' : 'r', "device configuration changed: %s",
                  (w->device_status & 1u) ? "ready" : "NOT READY");
        if (w->monitor != g_last.monitor) {
            if (w->monitor == VCRYPTO_MONITOR_POLLING && g_last.monitor == VCRYPTO_MONITOR_NONE)
                event('g', "a monitor is polling the client table");
            else if (w->monitor == VCRYPTO_MONITOR_POLLING)
                event('g', "monitor is back%s", g_last.monitor == VCRYPTO_MONITOR_FAILSAFE ? ": fail-safe quota lifted" : "");
            else if (w->monitor == VCRYPTO_MONITOR_FAILSAFE)
                event('r', "monitor is silent: fail-safe quota of %u session(s) per process in force", w->failsafe_quota);
            else if (w->monitor == VCRYPTO_MONITOR_LOST)
                event('y', "monitor is silent (no fail-safe quota configured)");
        }
    }

    for (unsigned i = 0; i < TRACKS; i++) g_trk[i].seen = 0;
    for (unsigned i = 0; i < w->clients.count && i <= VCRYPTO_MAX_CLIENTS; i++) {
        const vcrypto_client_stats_t *c = &w->clients.c[i];
        track_t *t = track_of(c, 0);
        if (t == NULL) {                    /* first sight: nothing to compare with */
            t = track_of(c, 1);
            if (t == NULL) continue;
        } else {
            const vcrypto_client_stats_t *o = &t->s;
            char who[40];
            who_is(t, who, sizeof(who));
            uint32_t gained = c->flags & ~o->flags;
            if ((gained & VCRYPTO_CLIENT_LIMITED) ||
                ((c->flags & VCRYPTO_CLIENT_LIMITED) && (c->session_limit < o->session_limit || c->rate_limit != o->rate_limit))) {
                char rate[40] = "";
                unsigned long long gone = c->revoked - o->revoked;
                if (c->rate_limit) snprintf(rate, sizeof(rate), ", %u req/s", c->rate_limit);
                event('r', "monitor LIMITED %s: %u session%s%s, %llu session%s revoked", who, c->session_limit,
                      c->session_limit == 1 ? "" : "s", rate, gone, gone == 1 ? "" : "s");
            } else if (gained & VCRYPTO_CLIENT_PROFILED) {
                event('c', "monitor set the quota of %s: %u session%s", who, c->session_limit, c->session_limit == 1 ? "" : "s");
            }
            if (c->rejected > o->rejected)
                event_count('y', K_REJECTED, c->pid, c->rejected - o->rejected, who, "malformed or forbidden request(s) refused");
            if (c->quota_hits > o->quota_hits)
                event_count('y', K_QUOTA, c->pid, c->quota_hits - o->quota_hits, who, "session create(s) refused: its own quota is full");
            if (c->throttled > o->throttled)
                event_count('y', K_THROTTLED, c->pid, c->throttled - o->throttled, who, "request(s) refused by the monitor's limit");
            if (c->starved > o->starved)
                event_count('y', K_STARVED, c->pid, c->starved - o->starved, who, "create(s) refused: the device is full (a victim)");
            if (c->failed > o->failed)
                event_count('y', K_FAILED, c->pid, c->failed - o->failed, who, "request(s) failed (device or key error)");
            if (c->rejected + c->quota_hits + c->throttled + c->starved > o->rejected + o->quota_hits + o->throttled + o->starved)
                t->refused_at = now;
        }
        t->seen = 1;
        t->per_s = window_rate(&t->rate, now, c->ciphers);
        t->s = *c;
    }
    for (unsigned i = 0; i < TRACKS; i++) if (g_trk[i].used && !g_trk[i].seen) g_trk[i].used = 0;

    g_req_s = window_rate(&g_req_rate, now, w->requests);
    g_byte_s = window_rate(&g_byte_rate, now, w->bytes);
    /* one bar per refresh: requests completed since the previous one */
    static uint64_t prev_t;
    if (g_hist_valid && now > prev_t && w->requests >= g_hist_reqs)
        g_hist[g_nhist++ % HISTORY] = (double)(w->requests - g_hist_reqs) * 1e9 / (double)(now - prev_t);
    g_hist_reqs = w->requests;
    prev_t = now;
    g_hist_valid = 1;
    g_last = *w;
}

static void gone(uint64_t now)
{
    if (g_state != 1) return;
    g_state = 2;
    g_down_since = now;
    g_req_s = g_byte_s = 0.0;
    g_hist[g_nhist++ % HISTORY] = 0.0;
    event('r', "driver pid %d is GONE - clients are waiting", (int)g_last.driver_pid);
}

/* ---- drawing ---- */

static const char *g_follow;

static void algo_list(uint32_t mask, char *buf, size_t n)
{
    static const struct { unsigned bit; const char *name; } t[] = {
        { VCRYPTO_CIPHER_AES_ECB, "AES-ECB" }, { VCRYPTO_CIPHER_AES_CBC, "AES-CBC" },
        { VCRYPTO_CIPHER_AES_CTR, "AES-CTR" }, { VCRYPTO_CIPHER_AES_XTS, "AES-XTS" },
    };
    buf[0] = '\0';
    for (unsigned i = 0; i < sizeof(t) / sizeof(t[0]); i++) {
        if (!(mask & (1u << t[i].bit))) continue;
        if (buf[0]) strlcat(buf, " ", n);
        strlcat(buf, t[i].name, n);
    }
    if (!buf[0]) snprintf(buf, n, "no AES cipher");
}

static void sparkline(int width)
{
    static const char *const uni[] = { "▁", "▂", "▃", "▄", "▅", "▆", "▇", "█" };
    static const char asc[] = "_.:-=+*#";
    unsigned have = g_nhist < HISTORY ? g_nhist : HISTORY;
    if (width > HISTORY) width = HISTORY;
    double max = 0.0;
    for (int i = 0; i < width && (unsigned)i < have; i++) {
        double v = g_hist[(g_nhist - 1 - (unsigned)i) % HISTORY];
        if (v > max) max = v;
    }
    g_peak = max;
    char cur = 0;
    for (int i = width - 1; i >= 0; i--) {
        double v = (unsigned)i < have ? g_hist[(g_nhist - 1 - (unsigned)i) % HISTORY] : 0.0;
        int k = max > 0.0 ? (int)(v / max * 7.999) : 0;
        char want = v > 0.0 ? 'g' : 'd';        /* nothing (yet): a dim base line */
        if (want != cur) { colour('0'); colour(want); cur = want; }
        if (g_ascii) { char s[2] = { asc[k], 0 }; text(s); }
        else text(uni[k]);
    }
    colour('0');
}

static int g_self;
static unsigned g_fs_cap;       /* the driver's fail-safe quota while it is in force, else 0 */

static int by_rank(const void *a, const void *b)
{
    const track_t *x = *(const track_t *const *)a, *y = *(const track_t *const *)b;
    int xo = x->s.open_fds != 0, yo = y->s.open_fds != 0;
    if (xo != yo) return yo - xo;                           /* connected clients first */
    if (xo && (x->s.pid == g_self) != (y->s.pid == g_self)) return x->s.pid == g_self ? 1 : -1;  /* this viewer after them */
    if (!xo) return x->s.seq < y->s.seq ? 1 : -1;           /* then the most recent of the others */
    return x->s.seq < y->s.seq ? -1 : 1;                    /* in the order they arrived */
}

static void client_row(const track_t *t, uint64_t now, int wide)
{
    const vcrypto_client_stats_t *c = &t->s;
    char a[32], b[32];
    int closed = c->open_fds == 0, self = c->pid == g_self;
    char base = (closed || self) ? 'd' : '0';
    int col = 0;
    put(base, " ");
    if (c->flags & VCRYPTO_CLIENT_OVERFLOW) put_right(base, col += 8, "-");
    else { snprintf(a, sizeof(a), "%d", (int)c->pid); put_right(base, col += 8, a); }
    pad_to(col += 2);
    snprintf(a, sizeof(a), "%.14s", t->name);
    put(self ? 'd' : closed ? 'd' : 'b', "%s", a);
    pad_to(col += 15);
    /* the priority the client sent at, and the priority the driver served it at */
    if (c->msgs) {
        snprintf(a, sizeof(a), "%u%s%u", c->prio_max, U("→", ">"), c->served_prio_max);
        put(c->prio_max == c->served_prio_max ? base : 'r', "%s", a);
    }
    pad_to(col += 8);
    /* the quota in force: while the monitor is silent the driver caps new sessions at
       its fail-safe quota (the same rule as session_limit() in the driver) */
    unsigned limit = c->session_limit;
    int capped = g_fs_cap && limit > g_fs_cap && !(c->flags & VCRYPTO_CLIENT_OVERFLOW);
    if (capped) limit = g_fs_cap;
    snprintf(a, sizeof(a), "%u/%u", c->sessions, limit);
    put_right(c->sessions && c->sessions >= limit ? 'y' : base, col += 6, a);
    snprintf(a, sizeof(a), "%.0f", t->per_s);
    put_right(t->per_s >= 0.5 && !closed ? 'g' : 'd', col += 8, a);
    if (wide) put_right(base, col += 11, num(c->ciphers, b, sizeof(b)));
    put_right(base, col += 10, bytes_h((double)c->bytes, b, sizeof(b)));
    uint64_t refused = c->rejected + c->quota_hits + c->throttled;
    put_right(refused == 0 ? 'd' : now - t->refused_at < 1500000000ull ? 'r' : 'y', col += 9, num(refused, b, sizeof(b)));
    pad_to(col += 2);
    if (c->flags & VCRYPTO_CLIENT_LIMITED) {
        put('R', " LIMITED ");
        if (c->rate_limit) put('r', " %u req/s", c->rate_limit);
        if (c->revoked && g_cols - g_col >= 16) put('r', " %llu revoked", (unsigned long long)c->revoked);
    } else if (self) {
        put('d', "this viewer");
    } else if (c->flags & VCRYPTO_CLIENT_OVERFLOW) {
        put('y', "no free slot: shared quota");
    } else if (closed) {
        put('d', "closed");
    } else if (capped && c->sessions >= limit) {
        put('y', "at fail-safe quota");
    } else if (c->flags & VCRYPTO_CLIENT_PROFILED) {
        /* not a penalty: the monitor gave this program a session quota of its own */
        put('g', "ok");
        put('c', " %s monitor quota", U("·", "-"));
    } else if (c->starved && now - t->refused_at < 3000000000ull) {
        put('y', "device full (victim)");
    } else {
        put('g', "ok");
    }
    eol();
}

static void follow_pane(int lines)
{
    static char buf[8193];
    char *line[64];
    int n = 0;
    if (lines > 64) lines = 64;
    int fd = open(g_follow, O_RDONLY);
    if (fd >= 0) {
        struct stat st;
        off_t off = 0;
        if (fstat(fd, &st) == 0 && st.st_size > (off_t)(sizeof(buf) - 1)) off = st.st_size - (off_t)(sizeof(buf) - 1);
        ssize_t k = pread(fd, buf, sizeof(buf) - 1, off);
        close(fd);
        if (k < 0) k = 0;
        buf[k] = '\0';
        char *p = buf;
        if (off > 0) {                              /* drop the first, cut, line */
            p = strchr(buf, '\n');
            p = p ? p + 1 : buf + k;
        }
        while (*p) {
            char *e = strchr(p, '\n');
            if (e) *e = '\0';
            /* keep printable text only: no escape sequences, no control characters */
            char *o = p;
            for (char *s = p; *s; s++) {
                if (*s == '\x1b' && s[1] == '[') {
                    s += 2;
                    while (*s && !(*s >= '@' && *s <= '~')) s++;
                    if (!*s) break;
                } else if (*s == '\t') {
                    *o++ = ' ';
                } else if ((unsigned char)*s >= 0x20 && *s != 0x7f) {
                    *o++ = *s;
                }
            }
            *o = '\0';
            if (n == 64) { memmove(line, line + 1, 63 * sizeof(line[0])); n--; }
            line[n++] = p;
            if (!e) break;
            p = e + 1;
        }
        if (n && line[n - 1][0] == '\0') n--;       /* the file ends with a newline */
    }
    int first = n > lines ? n - lines : 0;
    for (int i = 0; i < lines && room(); i++) {
        const char *s = first + i < n ? line[first + i] : "";
        char c = '0';
        if (!strncmp(s, ">>>", 3)) c = 'y';
        else if (!strncmp(s, "===", 3) || !strncmp(s, "---", 3)) c = 'c';
        else if (!strncmp(s, "$ ", 2)) c = 'b';
        else if (strstr(s, "FAIL") || strstr(s, "error:") || strstr(s, "Error") || strstr(s, "differs")) c = 'r';
        else if (strstr(s, "PASS") || strstr(s, " 0 failed") || strstr(s, ", 0 fail") || strstr(s, ": 0/") ||
                 strstr(s, "identical")) c = 'g';
        put(c, " %s", s);
        eol();
    }
}

static void render(int up, uint64_t now)
{
    const vcrypto_watch_t *w = &g_last;
    char a[64], b[64], c[64];
    g_len = 0;
    g_col = g_row = 0;
    if (!g_plain) raw("\x1b[H", 3);

    /* title */
    put('b', " devc-vcrypto");
    put('d', "  virtio-crypto driver %s QNX OS 8.0", U("·", "-"));
    if (up) {
        snprintf(a, sizeof(a), "pid %d %s up %02u:%02u:%02u %s restarts seen %u ", (int)w->driver_pid, U("·", "-"),
                 w->uptime_s / 3600u, w->uptime_s / 60u % 60u, w->uptime_s % 60u, U("·", "-"), g_restarts);
        put_right('0', g_cols, a);
    } else if (g_state == 2) {
        snprintf(a, sizeof(a), " DRIVER DOWN %.1f s ", (double)(now - g_down_since) / 1e9);
        pad_to(g_cols - width_of(a) - 1);
        put('R', "%s", a);
    } else {
        snprintf(a, sizeof(a), " waiting for %s ", g_path);
        pad_to(g_cols - width_of(a) - 1);
        put('y', "%s", a);
    }
    eol();
    rule(NULL);

    if (g_state == 0) {
        put('d', " no driver yet");
        eol();
    } else {
        char dim = up ? '0' : 'd';
        /* device */
        put('c', " DEVICE   ");
        if (w->bus == VCRYPTO_BUS_MMIO) put(dim, "virtio-mmio 0x%llx", (unsigned long long)w->address);
        else put(dim, "pci B%u:D%u:F%u", (unsigned)(w->address >> 8) & 0xffu, (unsigned)(w->address >> 3) & 0x1fu,
                 (unsigned)w->address & 7u);
        put('0', "  ");
        if (!up) put('R', " GONE ");
        else if (w->device_status & 1u) put('G', " READY ");
        else put('R', " NOT READY ");
        algo_list(w->cipher_algo_l, a, sizeof(a));
        put(dim, "  %s", a);
        put('d', "   sessions ");
        put(dim, "%u", w->sessions_open);
        put('d', "   timeout %u ms   start-up check %s", w->timeout_ms, w->startup_passed ? "passed" : "off");
        eol();
        put('c', " IRQ      ");
        if (w->irq >= 0) put(dim, "%d %s %s %s priority %u", (int)w->irq, U("·", "-"), w->irq_how, U("·", "-"), w->irq_prio);
        else put('y', "none: completions are polled");
        put('d', "   config changes ");
        put(dim, "%s", num(w->config_changes, a, sizeof(a)));
        eol();

        /* work */
        put('c', " WORK     ");
        put(up ? 'b' : 'd', "%s req/s", num((uint64_t)(g_req_s + 0.5), a, sizeof(a)));
        put(dim, "  %s/s", bytes_h(g_byte_s, b, sizeof(b)));
        put('d', "   total ");
        put(dim, "%s requests, %s", num(w->requests, a, sizeof(a)), bytes_h((double)w->bytes, b, sizeof(b)));
        put('d', "   errors ");
        put(w->errors ? 'r' : 'g', "%s", num(w->errors, a, sizeof(a)));
        eol();
        if (!g_plain) {         /* requests per second, one bar per refresh */
            int sw = g_cols - 30;
            if (sw > 72) sw = 72;
            if (sw < 16) sw = 16;
            put('0', "          ");
            sparkline(sw);
            put('d', "  peak %s/s", num((uint64_t)(g_peak + 0.5), a, sizeof(a)));
            eol();
        }

        /* how completions were found */
        uint64_t all = w->by_irq + w->at_once + w->by_watchdog + w->by_spin;
        put('c', " DONE BY  ");
        put(dim, "interrupt %s", num(w->by_irq, a, sizeof(a)));
        if (all) put('d', " (%.1f %%)", 100.0 * (double)w->by_irq / (double)all);
        put(dim, "   at once %s   watchdog ", num(w->at_once, b, sizeof(b)));
        put(w->by_watchdog ? 'r' : 'g', "%s", num(w->by_watchdog, c, sizeof(c)));
        put(dim, "   spin %s", num(w->by_spin, a, sizeof(a)));
        if (g_cols - g_col >= 48) put('d', "   (how each device request was found complete)");
        eol();
        if (w->depth > 1) {     /* -q: several requests in the device at once */
            put('c', " INFLIGHT ");
            put(dim, "%u", w->in_flight);
            put('d', " of %u   peak ", w->depth);
            put(dim, "%u", w->in_flight_peak);
            put('d', "   overlapped ");
            put(dim, "%s", num(w->overlapped, a, sizeof(a)));
            if (w->requests) put('d', " (%.1f %%)", 100.0 * (double)w->overlapped / (double)w->requests);
            put('d', "   kept slot used ");
            put(dim, "%s", num(w->urgent, b, sizeof(b)));
            if (g_cols - g_col >= 40) put('d', "   (the last slot waits for a more urgent client)");
            eol();
        }

        /* monitor */
        put('c', " MONITOR  ");
        switch (w->monitor) {
        case VCRYPTO_MONITOR_POLLING:  put('g', "polling"); break;
        case VCRYPTO_MONITOR_LOST:     put('y', "SILENT"); break;
        case VCRYPTO_MONITOR_FAILSAFE: put('R', " SILENT: fail-safe quota of %u session(s) per process in force ", w->failsafe_quota); break;
        default:                       put('d', "none attached"); break;
        }
        if (w->failsafe_quota && w->monitor != VCRYPTO_MONITOR_FAILSAFE)
            put('d', "   fail-safe quota %u %s", w->failsafe_quota, w->monitor == VCRYPTO_MONITOR_POLLING ? "armed" : "configured");
        put('d', "   model version >= %u", w->model_min);
        eol();
    }

    /* clients */
    g_fs_cap = (up && w->monitor == VCRYPTO_MONITOR_FAILSAFE) ? w->failsafe_quota : 0;
    int wide = g_cols >= 96;
    track_t *order[TRACKS];
    int n = 0;
    for (unsigned i = 0; i < TRACKS; i++) if (g_trk[i].used && up) order[n++] = &g_trk[i];
    qsort(order, (size_t)n, sizeof(order[0]), by_rank);
    int connected = 0;
    for (int i = 0; i < n; i++) if (order[i]->s.open_fds) connected++;
    snprintf(a, sizeof(a), "clients: %d connected, %d in the table", connected, n);
    rule(a);
    if (room()) {
        int col = 0;
        colour('d');
        text(" ");
        put_right('d', col += 8, "PID");
        pad_to(col += 2);
        colour('d'); text("PROGRAM"); pad_to(col += 15);
        colour('d'); text(g_ascii ? "PRIO" : "PRIO c→d"); pad_to(col += 8);
        put_right('d', col += 6, "SESS");
        put_right('d', col += 8, "REQ/S");
        if (wide) put_right('d', col += 11, "REQUESTS");
        put_right('d', col += 10, "DATA");
        put_right('d', col += 9, "REFUSED");
        pad_to(col += 2);
        put('d', "STATE");
        eol();
    }
    /* Share out the rows that are left between the clients, the events and the
       followed file. The shares depend on the terminal's height only, so nothing
       on the screen moves when clients come and go. */
    int ev_rows = 4, pane_rows = 0;
    int rows_for_clients = n > 0 ? n : 1;
    if (!g_plain) {
        int left = g_rows - 1 - g_row - 1 - (g_follow ? 1 : 0);    /* without the two rules */
        if (g_follow) {
            pane_rows = left * 3 / 7;
            if (pane_rows < 8) pane_rows = 8;
        } else {
            ev_rows = left / 3;
            if (ev_rows < 4) ev_rows = 4;
        }
        rows_for_clients = left - ev_rows - pane_rows;
        if (rows_for_clients < 2) rows_for_clients = 2;
    }
    int shown = 0;
    for (int i = 0; i < n && room(); i++) {
        if (shown == rows_for_clients - 1 && n - i > 1) {
            put('d', "          ... and %d more", n - i);
            eol();
            shown++;
            break;
        }
        client_row(order[i], now, wide);
        shown++;
    }
    if (n == 0 && room()) {
        put('d', up ? "          no client yet" : "          (the client table comes back with the driver)");
        eol();
        shown++;
    }
    while (!g_plain && shown < rows_for_clients && room()) { eol(); shown++; }

    /* events */
    unsigned have = g_nev < EVENTS ? g_nev : EVENTS;
    if (g_plain) ev_rows = (int)have;
    rule("events");
    for (int i = 0; i < ev_rows && room(); i++) {
        int idx = (int)have > ev_rows ? (int)have - ev_rows + i : i;    /* the newest ones, oldest first */
        if (idx >= 0 && idx < (int)have) {
            const event_t *e = &g_ev[(g_nev - have + (unsigned)idx) % EVENTS];
            struct tm tm;
            localtime_r(&e->at, &tm);
            put('d', " %02d:%02d:%02d  ", tm.tm_hour, tm.tm_min, tm.tm_sec);
            if (e->kind == K_PLAIN) put(e->col, "%s", e->what);
            else put(e->col, "%s: %s %s", e->who, num(e->count, a, sizeof(a)), e->what);
        }
        if (!g_plain || idx < (int)have) eol();
    }

    /* the scenario that is running */
    if (g_follow && room()) {
        snprintf(a, sizeof(a), "running: %.48s", g_follow);
        rule(a);
        follow_pane(pane_rows > g_rows - 1 - g_row ? g_rows - 1 - g_row : pane_rows);
    }
    if (!g_plain) raw("\x1b[J", 3);
    size_t off = 0;
    while (off < g_len) {
        ssize_t k = write(STDOUT_FILENO, g_out + off, g_len - off);
        if (k <= 0) {
            if (k < 0 && errno == EINTR) continue;
            break;
        }
        off += (size_t)k;
    }
}

/* ---- terminal ---- */

static volatile sig_atomic_t g_stop;
static int g_live;

static void on_signal(int sig) { (void)sig; g_stop = 1; }

static void enter(void)
{
    static const char s[] = "\x1b[?1049h\x1b[?25l\x1b[2J";      /* alternate screen, no cursor */
    g_live = 1;
    (void)!write(STDOUT_FILENO, s, sizeof(s) - 1);
}

static void leave(void)
{
    static const char s[] = "\x1b[0m\x1b[?25h\x1b[?1049l";
    if (!g_live) return;
    g_live = 0;
    (void)!write(STDOUT_FILENO, s, sizeof(s) - 1);
}

static void size_from_terminal(void)
{
    struct winsize ws;
    if (ioctl(STDOUT_FILENO, TIOCGWINSZ, &ws) == 0 && ws.ws_col >= 40 && ws.ws_row >= 10) {
        g_cols = ws.ws_col;
        g_rows = ws.ws_row;
    } else {                    /* a terminal that reports no size (a serial console): the shell may know */
        const char *c = getenv("COLUMNS"), *r = getenv("LINES");
        if (c && atoi(c) >= 40) g_cols = atoi(c);
        if (r && atoi(r) >= 10) g_rows = atoi(r);
    }
    if (g_cols > 200) g_cols = 200;
    if (g_rows > 100) g_rows = 100;
}

int main(int argc, char *argv[])
{
    int opt, interval = 250, fixed_size = 0;
    long frames = 0;
    while ((opt = getopt(argc, argv, "1ai:f:g:n:p:")) != -1) {
        switch (opt) {
        case '1': g_plain = 1; break;
        case 'a': g_ascii = 1; break;
        case 'i': interval = atoi(optarg); break;
        case 'f': g_follow = optarg; break;
        case 'g':
            if (sscanf(optarg, "%dx%d", &g_cols, &g_rows) != 2 || g_cols < 40 || g_rows < 10) {
                fprintf(stderr, "vctop: -g COLSxROWS, at least 40x10\n");
                return EXIT_FAILURE;
            }
            fixed_size = 1;
            break;
        case 'n': frames = atol(optarg); break;
        case 'p': g_path = optarg; break;
        default:
            fprintf(stderr, "usage: %s [-i ms] [-f FILE] [-a] [-g COLSxROWS] [-n frames] [-p path]\n"
                            "       %s -1 [-p path]      one snapshot as plain text\n", argv[0], argv[0]);
            return EXIT_FAILURE;
        }
    }
    if (interval < 50) interval = 50;
    if (interval > 5000) interval = 5000;
    g_self = getpid();

    if (g_plain) {
        g_ascii = 1;
        g_cols = 160;
        g_follow = NULL;
        vcrypto_watch_t w;
        if (!snapshot(&w)) {
            fprintf(stderr, "vctop: %s: no driver (%s)\n", g_path, strerror(errno));
            return EXIT_FAILURE;
        }
        /* two snapshots a little apart, so that the rates mean something */
        analyse(&w, mono_ns());
        usleep(300000);
        if (snapshot(&w)) analyse(&w, mono_ns());
        render(1, mono_ns());
        return EXIT_SUCCESS;
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_signal;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGHUP, &sa, NULL);
    sigaction(SIGPIPE, &sa, NULL);
    enter();
    for (long f = 0; !g_stop && (frames == 0 || f < frames); f++) {
        uint64_t now = mono_ns();
        if (!fixed_size) size_from_terminal();
        int up = snapshot(&g_w);
        if (up) analyse(&g_w, now);
        else gone(now);
        render(up, now);
        /* while the driver is away, look for it more often: the gap is then measured more closely */
        int ms = up ? interval : interval < 25 ? interval : 25;
        struct timespec ts = { ms / 1000, (long)(ms % 1000) * 1000000L };
        nanosleep(&ts, NULL);
    }
    leave();
    return EXIT_SUCCESS;
}
