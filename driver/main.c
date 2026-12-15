/*
 * devc-vcrypto - QNX 8.0 driver for the virtio-crypto device (PCI or virtio-mmio).
 *
 * A user-space resource manager that owns the device and publishes
 * /dev/vcrypto. Clients use devctl() (see include/vcrypto.h):
 *   DCMD_VCRYPTO_INFO, DCMD_VCRYPTO_SESSION_CREATE / _DESTROY, DCMD_VCRYPTO_CIPHER
 * and, for a monitor such as vcguard, DCMD_VCRYPTO_CLIENTS / _CLIENT_LIMIT / _MODEL_MIN.
 * `cat /dev/vcrypto` prints a human-readable status page.
 *
 * Sessions belong to the open file descriptor (OCB): when a client closes the
 * device or dies, the kernel closes its connection and the driver destroys
 * that client's device sessions.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/iofunc.h>
#include <sys/dispatch.h>
#include <sys/neutrino.h>
#include <sys/procmgr.h>
#include <sys/slog2.h>
#include "vcrypto_hw.h"
#include "log.h"

#define MAX_SESSIONS_PER_OCB  64
#define EXIT_DEVICE_REJECTED 78  /* -K only, before registration. See vcrypto-supervise.sh */
#define MAX_SESSIONS_PER_PROC 64     /* across all fds: one client can't take the whole device */

slog2_buffer_t g_slog;
int g_verbose;

static vcrypto_dev_t g_dev;
static struct timespec g_start;

/*
 * Per-client telemetry (see vcrypto_client_stats_t): one slot per client
 * process, cumulative counters only. A slot is reused for another process only
 * when its own process has no descriptor open; limited slots are reused last.
 * If every slot is in use the client is still served, just not tracked.
 */
typedef struct {
    vcrypto_client_stats_t s;
    uint64_t        last_use;
    double          tokens;         /* rate limit: token bucket */
    uint64_t        refill_ns;
#define GONE_IDS 64             /* a revocation takes at most 63 sessions from one client */
    uint64_t        gone[GONE_IDS]; /* session ids a monitor revoked (ring): using one again is */
    unsigned        ngone;          /* a consequence of the limit; any other unknown id is not */
} client_t;
static client_t g_cli[VCRYPTO_MAX_CLIENTS];
/* clients that find no free slot share this one: they are not invisible, and
   one session quota (OVERFLOW_SESSIONS in total, kept under pid -1) and one
   rate limit cover all of them together */
#define OVERFLOW_SESSIONS 4
static client_t g_over = { .s = { .pid = -1, .flags = VCRYPTO_CLIENT_OVERFLOW, .session_limit = OVERFLOW_SESSIONS } };
static uint32_t g_cli_seq, g_untracked;
static uint64_t g_tick;
static uid_t    g_monitor_uid;       /* -G: besides root, this uid may read telemetry and set limits */
static int      g_monitor_set;
/* -F: fail-safe. Once a monitor has polled, a monitor that stops polling for
   MONITOR_GRACE_S makes the driver more conservative, never less. */
#define MONITOR_GRACE_S 5
static unsigned g_failsafe;
static uint32_t g_model_min;            /* oldest monitor model version accepted (-V, raise-only) */
static int      g_monitor_seen, g_monitor_lost;
static struct timespec g_monitor_last;

typedef struct {
    iofunc_ocb_t    hdr;            /* must be first */
    pid_t           pid;            /* process that opened it (for the per-process quota) */
    client_t       *cli;            /* its telemetry slot (or the overflow slot) */
    void           *next, *prev;    /* all open OCBs, for revoking sessions */
    unsigned        nsess;
    uint64_t        sid[MAX_SESSIONS_PER_OCB];
    uint32_t        algo[MAX_SESSIONS_PER_OCB];
    uint32_t        op[MAX_SESSIONS_PER_OCB];      /* direction fixed at creation */
} vc_ocb_t;

/*
 * Requests in the device (-q > 1): the client stays reply-blocked (QNX
 * message passing: _RESMGR_NOREPLY) while the dispatch thread receives the
 * next message. One record per request in flight says whom to answer.
 */
typedef struct {
    int                  used;
    int                  rcvid;
    vc_ocb_t            *ocb;           /* for its client's counters; NULL once the descriptor is closed */
    vcrypto_cipher_hdr_t h;
} pending_t;
static pending_t g_pend[VCRYPTO_MAX_DEPTH + 1];     /* + the one waiting for a slot */

/* sessions held per process; at most VCRYPTO_MAX_SESSIONS processes hold any */
static struct { pid_t pid; unsigned n; } g_quota[VCRYPTO_MAX_SESSIONS];

static unsigned *quota(pid_t pid, int create)
{
    int freeslot = -1;
    for (int i = 0; i < VCRYPTO_MAX_SESSIONS; i++) {
        if (g_quota[i].n && g_quota[i].pid == pid) return &g_quota[i].n;
        if (!g_quota[i].n && freeslot < 0) freeslot = i;
    }
    if (!create || freeslot < 0) return NULL;
    g_quota[freeslot].pid = pid;
    return &g_quota[freeslot].n;
}

static void quota_put(pid_t pid, unsigned n)
{
    unsigned *q = quota(pid, 0);
    if (q) *q = (*q > n) ? *q - n : 0;
}

static client_t *client_find(pid_t pid)
{
    if (pid == -1) return &g_over;
    for (unsigned i = 0; i < VCRYPTO_MAX_CLIENTS; i++) {
        if (g_cli[i].s.pid == pid && pid != 0) return &g_cli[i];
    }
    return NULL;
}

static client_t *client_get(pid_t pid)
{
    client_t *c = client_find(pid), *best = NULL;
    if (c) return c;
    for (unsigned i = 0; i < VCRYPTO_MAX_CLIENTS; i++) {
        client_t *x = &g_cli[i];
        if (x->s.pid == 0) { best = x; break; }
        if (x->s.open_fds) continue;
        /* a limited process that closed its descriptors must not come back unlimited */
        if ((x->s.flags & VCRYPTO_CLIENT_LIMITED) && (kill(x->s.pid, 0) == 0 || errno != ESRCH)) continue;
        /* least recently used, and a slot that carries a limit only as a last resort */
        if (best == NULL ||
            (best->s.flags & VCRYPTO_CLIENT_LIMITED) > (x->s.flags & VCRYPTO_CLIENT_LIMITED) ||
            ((best->s.flags & VCRYPTO_CLIENT_LIMITED) == (x->s.flags & VCRYPTO_CLIENT_LIMITED) &&
             x->last_use < best->last_use)) {
            best = x;
        }
    }
    if (best == NULL) return NULL;
    memset(best, 0, sizeof(*best));
    best->s.pid = pid;
    best->s.seq = ++g_cli_seq;
    best->s.session_limit = MAX_SESSIONS_PER_PROC;
    return best;
}

static uint64_t now_ns(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000000000ull + (uint64_t)t.tv_nsec;
}

/* token bucket, one second of burst; refuses (and counts) a request over the rate */
static int rate_ok(client_t *c)
{
    if (c == NULL || c->s.rate_limit == 0) return 1;
    uint64_t now = now_ns();
    double rate = c->s.rate_limit;
    c->tokens += (double)(now - c->refill_ns) * rate / 1e9;
    if (c->tokens > rate) c->tokens = rate;
    c->refill_ns = now;
    if (c->tokens >= 1.0) { c->tokens -= 1.0; return 1; }
    c->s.throttled++;                  /* not a quota hit: the monitor's own limit at work */
    return 0;
}

/* has the monitor that used to poll gone silent? (evaluated whenever it matters:
   status page, telemetry, every session create) */
static int monitor_lost(void)
{
    if (!g_monitor_seen) return 0;
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    int lost = now.tv_sec - g_monitor_last.tv_sec > MONITOR_GRACE_S;
    if (lost != g_monitor_lost) {
        g_monitor_lost = lost;
        if (lost && g_failsafe) log_info("monitor silent for %d s: fail-safe quota %u in force", MONITOR_GRACE_S, g_failsafe);
        else if (lost) log_info("monitor silent for %d s (no fail-safe quota configured)", MONITOR_GRACE_S);
        else log_info("monitor back%s", g_failsafe ? ": fail-safe quota lifted" : "");
    }
    return lost;
}

/* the session quota in force for a client right now; the fail-safe quota
   applies to new sessions, sessions already held are left alone */
static unsigned session_limit(const client_t *c)
{
    unsigned lim = c ? c->s.session_limit : MAX_SESSIONS_PER_PROC;
    if (g_failsafe && monitor_lost() && lim > g_failsafe) lim = g_failsafe;
    return lim;
}

static vc_ocb_t *g_ocbs;            /* list of open OCBs */

static void ocb_drop_session(vc_ocb_t *ocb, unsigned i)
{
    ocb->nsess--;
    quota_put(ocb->cli == &g_over ? -1 : ocb->pid, 1);
    ocb->sid[i] = ocb->sid[ocb->nsess];
    ocb->algo[i] = ocb->algo[ocb->nsess];
    ocb->op[i] = ocb->op[ocb->nsess];
}

/* take sessions away from pid until it holds at most keep */
static unsigned revoke(pid_t pid, unsigned keep)
{
    unsigned n = 0, *q = quota(pid, 0);
    for (vc_ocb_t *o = g_ocbs; o && q && *q > keep; o = o->next) {
        if (o->pid != pid) continue;
        while (o->nsess && *q > keep) {
            int rc = vcrypto_hw_destroy_session(&g_dev, o->sid[0]);
            if (rc != EOK && rc != ENOENT) return n;    /* device trouble: stop here */
            if (o->cli) o->cli->gone[o->cli->ngone++ % GONE_IDS] = o->sid[0];
            ocb_drop_session(o, 0);
            n++;
        }
    }
    return n;
}

/* every message: count it, and note the priority and thread it came from (O(1)) */
static void note_msg(client_t *c, const resmgr_context_t *ctp)
{
    int prio = ctp->info.priority, tid = ctp->info.tid;
    c->s.msgs++;
    c->s.prio_sum += (uint64_t)(prio > 0 ? prio : 0);
    if ((uint32_t)prio > c->s.prio_max) c->s.prio_max = (uint32_t)prio;
    /* the priority this dispatch thread runs at right now: QNX message passing
       has lent it the sender's priority (priority inheritance) */
    struct sched_param sp; int pol;
    if (pthread_getschedparam(pthread_self(), &pol, &sp) == EOK && (uint32_t)sp.sched_priority > c->s.served_prio_max)
        c->s.served_prio_max = (uint32_t)sp.sched_priority;
    if (prio > VCRYPTO_HI_PRIO) c->s.hi_msgs++;
    c->s.tidmask |= 1ull << ((unsigned)tid & 63u);
    if (c->s.tids[0] != tid && c->s.tids[1] != tid && c->s.tids[2] != tid && c->s.tids[3] != tid) {
        memmove(&c->s.tids[1], &c->s.tids[0], 3 * sizeof(c->s.tids[0]));
        c->s.tids[0] = tid;
    }
}

/* set by the request handler when an EAGAIN was the device's doing (all
   device sessions taken by others), so that it is not held against the client */
static int g_starved;
/* set when an EAGAIN came from a quota a monitor (or the fail-safe) lowered,
   or an ENOENT from a session id a monitor revoked: a consequence of the
   limit, not new evidence against the client */
static int g_enforced;

static void client_error(client_t *c, int rc);

/* the device returned a request posted by the cipher handler: answer its client
   from the slot's bounce buffer (one copy, straight into the client) */
static void cipher_done(void *tag, int result, const uint8_t *out, uint32_t len)
{
    pending_t *p = tag;
    client_t *c = p->ocb ? p->ocb->cli : NULL;
    if (result < 0) {                   /* never completed: the device is being given up */
        MsgError(p->rcvid, -result);
        if (c) client_error(c, -result);
    } else {
        p->h.status = result;
        if (c && result == 0) { c->s.ciphers++; c->s.bytes += len; }
        else if (c) c->s.failed++;
        struct _io_devctl_reply o;
        memset(&o, 0, sizeof(o));
        o.nbytes = (uint32_t)(sizeof(p->h) + len);
        iov_t iov[3];
        SETIOV(&iov[0], &o, sizeof(o));
        SETIOV(&iov[1], &p->h, sizeof(p->h));
        SETIOV(&iov[2], (void *)(uintptr_t)out, len);       /* only read: the reply copies from it */
        /* fails with ESRCH if the client died meanwhile: nothing to answer */
        (void)MsgReplyv(p->rcvid, EOK, iov, out ? 3 : 2);
    }
    memset(p, 0, sizeof(*p));
}

/* the interrupt thread's pulse: the device returned something */
static int completion_pulse(message_context_t *ctp, int code, unsigned flags, void *handle)
{
    (void)ctp; (void)code; (void)flags; (void)handle;
    vcrypto_hw_reap(&g_dev, VCRYPTO_REAP_PULSE);
    return 0;
}

static void client_error(client_t *c, int rc)
{
    int starved = g_starved, enforced = g_enforced;
    g_starved = g_enforced = 0;
    if (c == NULL) return;
    if (rc == EAGAIN && starved) c->s.starved++;
    else if ((rc == EAGAIN || rc == ENOENT) && enforced) c->s.throttled++;
    else if (rc == EAGAIN) c->s.quota_hits++;
    else if (rc == EINVAL || rc == ENOENT || rc == EBADF || rc == ENOSYS || rc == EMSGSIZE ||
             rc == EPERM || rc == ESRCH) c->s.rejected++;
    else c->s.failed++;
}

/* root, or the monitor uid given with -G */
static int monitor_ok(resmgr_context_t *ctp)
{
    struct _client_info ci;
    if (ConnectClientInfo(ctp->info.scoid, &ci, 0) == -1) return 0;
    return ci.cred.euid == 0 || (g_monitor_set && ci.cred.euid == g_monitor_uid);
}

static IOFUNC_OCB_T *ocb_calloc(resmgr_context_t *ctp, IOFUNC_ATTR_T *attr)
{
    (void)attr;
    vc_ocb_t *ocb = calloc(1, sizeof(vc_ocb_t));
    if (ocb == NULL) return NULL;
    ocb->pid = ctp->info.pid;
    ocb->cli = client_get(ocb->pid);
    if (ocb->cli == NULL) {
        ocb->cli = &g_over;
        g_untracked++;
    }
    ocb->cli->s.open_fds++;
    ocb->cli->s.opens++;
    ocb->cli->s.flags |= VCRYPTO_CLIENT_OPEN;
    ocb->cli->last_use = ++g_tick;
    ocb->next = g_ocbs;
    if (g_ocbs) g_ocbs->prev = ocb;
    g_ocbs = ocb;
    return (IOFUNC_OCB_T *)ocb;
}

static void ocb_free(IOFUNC_OCB_T *o)
{
    vc_ocb_t *ocb = (vc_ocb_t *)o;
    /* each destroy first waits for that session's requests in flight */
    for (unsigned i = 0; i < ocb->nsess; i++) {
        vcrypto_hw_destroy_session(&g_dev, ocb->sid[i]);
    }
    for (unsigned k = 0; k < VCRYPTO_MAX_DEPTH + 1; k++) {
        if (g_pend[k].used && g_pend[k].ocb == ocb) g_pend[k].ocb = NULL;  /* still answered, not counted */
    }
    quota_put(ocb->cli == &g_over ? -1 : ocb->pid, ocb->nsess);
    ocb->cli->s.abandoned += ocb->nsess;
    if (--ocb->cli->s.open_fds == 0) ocb->cli->s.flags &= ~VCRYPTO_CLIENT_OPEN;
    if (ocb->prev) ((vc_ocb_t *)ocb->prev)->next = ocb->next;
    else g_ocbs = ocb->next;
    if (ocb->next) ((vc_ocb_t *)ocb->next)->prev = ocb->prev;
    if (ocb->nsess) {
        log_info("client closed: destroyed %u session(s)", ocb->nsess);
    }
    free(ocb);
}

static iofunc_funcs_t ocb_funcs = { .nfuncs = _IOFUNC_NFUNCS, .ocb_calloc = ocb_calloc, .ocb_free = ocb_free };
static iofunc_mount_t mountpoint = { .funcs = &ocb_funcs };

/* an unknown session id: one a monitor revoked from this client, or not? */
static void note_unknown_sid(const vc_ocb_t *ocb, uint64_t sid)
{
    const client_t *c = ocb->cli;
    for (unsigned i = 0; c && i < GONE_IDS && i < c->ngone; i++) {
        if (c->gone[i] == sid) { g_enforced = 1; return; }
    }
}

static int find_session(vc_ocb_t *ocb, uint64_t sid)
{
    for (unsigned i = 0; i < ocb->nsess; i++) {
        if (ocb->sid[i] == sid) return (int)i;
    }
    return -1;
}

static void algo_names(uint32_t mask, char *buf, size_t n)
{
    static const struct { uint32_t id; const char *name; } t[] = {
        {1, "arc4"}, {2, "aes-ecb"}, {3, "aes-cbc"}, {4, "aes-ctr"}, {5, "des-ecb"},
        {7, "des-cbc"}, {8, "3des-ecb"}, {9, "3des-cbc"}, {10, "3des-ctr"},
        {11, "kasumi-f8"}, {12, "snow3g-uea2"}, {13, "aes-f8"}, {14, "aes-xts"}, {15, "zuc-eea3"},
    };
    buf[0] = '\0';
    for (unsigned i = 0; i < sizeof(t) / sizeof(t[0]); i++) {
        if (mask & (1u << t[i].id)) {
            strlcat(buf, t[i].name, n);
            strlcat(buf, " ", n);
        }
    }
}

static int status_text(char *buf, size_t n)
{
    char algos[160], where[64];
    if (g_dev.vp.mmio)
        snprintf(where, sizeof(where), "virtio-mmio    : 0x%llx", (unsigned long long)g_dev.vp.mmio_pa);
    else
        snprintf(where, sizeof(where), "pci            : B%u:D%u:F%u (1af4:1054)",
                 PCI_BUS(g_dev.vp.bdf), PCI_DEV(g_dev.vp.bdf), PCI_FUNC(g_dev.vp.bdf));
    algo_names(g_dev.cfg.cipher_algo_l, algos, sizeof(algos));
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    unsigned ntracked = 0, nlimited = 0, nprofiled = 0;
    int lost = monitor_lost();
    for (unsigned i = 0; i < VCRYPTO_MAX_CLIENTS; i++) {
        if (g_cli[i].s.pid == 0) continue;
        ntracked++;
        /* a limit counts while its process lives (its slot is kept until then) */
        if ((g_cli[i].s.flags & VCRYPTO_CLIENT_LIMITED) &&
            (g_cli[i].s.open_fds || kill(g_cli[i].s.pid, 0) == 0 || errno != ESRCH)) nlimited++;
        else if ((g_cli[i].s.flags & VCRYPTO_CLIENT_PROFILED) && g_cli[i].s.open_fds) nprofiled++;
    }
    pthread_mutex_lock(&g_dev.lock);
    /* with -q: how many requests were in the device together */
    char depth[256] = "";
    if (g_dev.depth > 1) {
        int m = snprintf(depth, sizeof(depth), "in flight      : at most %u (-q), now %u, peak %u; submitted while 0",
                         g_dev.depth, g_dev.busy_now, g_dev.busy_peak);
        for (unsigned k = 1; k < g_dev.depth && m > 0 && (size_t)m < sizeof(depth); k++)
            m += snprintf(depth + m, sizeof(depth) - (size_t)m, "/%u", k);
        if (m > 0 && (size_t)m < sizeof(depth))
            m += snprintf(depth + m, sizeof(depth) - (size_t)m, " others were in flight:");
        for (unsigned k = 0; k < g_dev.depth && m > 0 && (size_t)m < sizeof(depth); k++)
            m += snprintf(depth + m, sizeof(depth) - (size_t)m, "%s%llu", k ? "/" : " ", (unsigned long long)g_dev.posted_with[k]);
        if (m > 0 && (size_t)m < sizeof(depth))
            snprintf(depth + m, sizeof(depth) - (size_t)m, "; %llu waits for a slot, %llu urgent%s\n",
                     (unsigned long long)g_dev.slot_waits, (unsigned long long)g_dev.urgent,
                     vcrypto_hw_async(&g_dev) ? "" : " (now one at a time: no interrupt thread)");
    }
    int len = snprintf(buf, n,
        "devc-vcrypto: virtio-crypto driver for QNX OS 8.0\n"
        "%s irq %d (%s)\n"
        "device status  : %s\n"
        "services       : 0x%x%s\n"
        "cipher algos   : %s\n"
        "max key / req  : %u bytes / %llu bytes (device: %llu)\n"
        "sessions open  : %u\n"
        "requests       : %llu\n"
        "bytes          : %llu\n"
        "errors         : %llu\n"
        "interrupts     : %llu\n"
        "completions    : %llu at once, %llu woken by interrupt, %llu by the lost-interrupt watchdog, %llu by spin (-s)\n"
        "%s"
        "clients        : %u tracked, %u limited by a monitor, %u under a learned quota, %u untracked opens\n"
        "monitor        : %s, model version >= %u\n"
        "uptime         : %ld s\n"
        "startup AES-CBC: %s (%u requests, %u bytes)\n",
        where, g_dev.vp.irq, g_dev.irq_how ? g_dev.irq_how : "polled",
        (g_dev.status_now & 1u) ? "ready" : "NOT READY",
        g_dev.cfg.crypto_services, (g_dev.cfg.crypto_services & 1u) ? " (cipher)" : "",
        algos, g_dev.cfg.max_cipher_key_len,
        (unsigned long long)(g_dev.cfg.max_size < VCRYPTO_MAX_DATA ? g_dev.cfg.max_size : VCRYPTO_MAX_DATA),
        (unsigned long long)g_dev.cfg.max_size,
        g_dev.sessions_open, (unsigned long long)g_dev.requests,
        (unsigned long long)g_dev.bytes, (unsigned long long)g_dev.errors,
        (unsigned long long)g_dev.irq_count,
        (unsigned long long)g_dev.at_once, (unsigned long long)g_dev.by_irq,
        (unsigned long long)g_dev.by_watchdog, (unsigned long long)g_dev.polled, depth, ntracked, nlimited, nprofiled, g_untracked,
        !g_monitor_seen ? "none" : (!lost ? "polling" : g_failsafe ? "LOST (fail-safe quota in force)" : "LOST"),
        (unsigned)g_model_min,
        (long)(now.tv_sec - g_start.tv_sec),
        g_dev.startup_requests ? "PASS" : "disabled", g_dev.startup_requests, g_dev.startup_bytes);
    pthread_mutex_unlock(&g_dev.lock);
    return len;
}

static int io_read(resmgr_context_t *ctp, io_read_t *msg, RESMGR_OCB_T *o)
{
    iofunc_ocb_t *ocb = (iofunc_ocb_t *)o;
    client_t *cli = ((vc_ocb_t *)o)->cli;
    note_msg(cli, ctp);
    if (!rate_ok(cli)) return EAGAIN;
    int rc = iofunc_read_verify(ctp, msg, ocb, NULL);
    if (rc != EOK) return rc;
    off_t off;
    switch (msg->i.xtype & _IO_XTYPE_MASK) {
    case _IO_XTYPE_NONE:   off = ocb->offset; break;
    case _IO_XTYPE_OFFSET: off = (off_t)((struct _xtype_offset *)(&msg->i + 1))->offset; break;   /* pread() */
    default:               return ENOSYS;
    }

    /* static, not on the stack: the resmgr layer sends the reply from
       ctp->iov after this function has returned (dispatch is single-threaded) */
    static char buf[1536];
    int len = status_text(buf, sizeof(buf));
    if (len < 0) len = 0;
    if (len >= (int)sizeof(buf)) len = (int)sizeof(buf) - 1;     /* truncated */
    size_t nbytes = 0;
    if (off >= 0 && off < len) {
        nbytes = (size_t)(len - off);
        if (nbytes > (size_t)msg->i.nbytes) nbytes = msg->i.nbytes;
    }
    if ((msg->i.xtype & _IO_XTYPE_MASK) == _IO_XTYPE_NONE) ocb->offset += (off_t)nbytes;
    _IO_SET_READ_NBYTES(ctp, nbytes);
    SETIOV(ctp->iov, buf + (nbytes ? off : 0), nbytes);
    return _RESMGR_NPARTS(nbytes ? 1 : 0);
}

static int io_write(resmgr_context_t *ctp, io_write_t *msg, RESMGR_OCB_T *o)
{
    (void)ctp; (void)msg; (void)o;
    return ENOSYS;          /* the device is driven with devctl() only */
}

/* AES: 16/24/32-byte keys (XTS: two keys); the device's own checks come later */
static int key_ok(uint32_t algo, uint32_t keylen)
{
    if (algo == VCRYPTO_CIPHER_AES_XTS) return keylen == 32 || keylen == 64;
    return keylen == 16 || keylen == 24 || keylen == 32;
}

static int devctl_handler(resmgr_context_t *ctp, io_devctl_t *msg, vc_ocb_t *ocb, void *data, size_t inlen)
{
    int rc;
    switch (msg->i.dcmd) {
    case DCMD_VCRYPTO_IDENTITY: {
        vcrypto_identity_t id = {0};
        id.bus = g_dev.vp.mmio ? VCRYPTO_BUS_MMIO : VCRYPTO_BUS_PCI;
        id.address = g_dev.vp.mmio ? (uint64_t)g_dev.vp.mmio_pa :
            (uint64_t)((PCI_BUS(g_dev.vp.bdf) << 8) | (PCI_DEV(g_dev.vp.bdf) << 3) | PCI_FUNC(g_dev.vp.bdf));
        id.startup_passed = g_dev.startup_requests != 0;
        memset(&msg->o, 0, sizeof(msg->o));
        msg->o.nbytes = sizeof(id);
        memcpy(_DEVCTL_DATA(msg->o), &id, sizeof(id));
        return _RESMGR_PTR(ctp, &msg->o, sizeof(msg->o) + sizeof(id));
    }
    case DCMD_VCRYPTO_INFO: {
        vcrypto_info_t inf = {0};
        pthread_mutex_lock(&g_dev.lock);
        inf.device_status = g_dev.status_now;
        inf.max_dataqueues = g_dev.cfg.max_dataqueues;
        inf.crypto_services = g_dev.cfg.crypto_services;
        inf.cipher_algo_l = g_dev.cfg.cipher_algo_l;
        inf.cipher_algo_h = g_dev.cfg.cipher_algo_h;
        inf.max_cipher_key_len = g_dev.cfg.max_cipher_key_len;
        inf.max_size = g_dev.cfg.max_size;
        inf.sessions_open = g_dev.sessions_open;
        inf.requests = g_dev.requests;
        inf.bytes = g_dev.bytes;
        inf.errors = g_dev.errors;
        inf.interrupts = g_dev.irq_count;
        pthread_mutex_unlock(&g_dev.lock);
        memset(&msg->o, 0, sizeof(msg->o));
        msg->o.nbytes = sizeof(inf);
        memcpy(_DEVCTL_DATA(msg->o), &inf, sizeof(inf));
        return _RESMGR_PTR(ctp, &msg->o, sizeof(msg->o) + sizeof(inf));
    }
    case DCMD_VCRYPTO_SESSION_CREATE: {
        if (inlen < sizeof(vcrypto_session_t)) return EINVAL;
        if (ocb->nsess >= MAX_SESSIONS_PER_OCB) return EAGAIN;
        unsigned *q = quota(ocb->cli == &g_over ? -1 : ocb->pid, 1);    /* overflow: one shared quota */
        unsigned limit = session_limit(ocb->cli);
        if (q == NULL || *q >= limit) {
            /* the quota table is full: the device's doing, like a full device */
            if (q == NULL) g_starved = 1;
            /* a quota a monitor or the fail-safe lowered (the overflow slot's own
               quota of OVERFLOW_SESSIONS is not a consequence of a limit) */
            else if (limit < (ocb->cli == &g_over ? OVERFLOW_SESSIONS : MAX_SESSIONS_PER_PROC)) g_enforced = 1;
            return EAGAIN;
        }
        vcrypto_session_t s;
        memcpy(&s, data, sizeof(s));
        memset(data, 0, sizeof(s));
        if (!key_ok(s.algo, s.keylen)) rc = EINVAL;
        else rc = vcrypto_hw_create_session(&g_dev, s.algo, s.op, s.key, s.keylen, &s.session_id);
        memset(s.key, 0, sizeof(s.key));
        if (rc == EAGAIN) g_starved = 1;           /* this client is within its quota; the device is full */
        if (rc != EOK) return rc;
        ocb->sid[ocb->nsess] = s.session_id;
        ocb->algo[ocb->nsess] = s.algo;
        ocb->op[ocb->nsess] = s.op;
        ocb->nsess++;
        (*q)++;
        ocb->cli->s.creates++;
        memset(&msg->o, 0, sizeof(msg->o));
        msg->o.nbytes = sizeof(s);
        memcpy(_DEVCTL_DATA(msg->o), &s, sizeof(s));
        return _RESMGR_PTR(ctp, &msg->o, sizeof(msg->o) + sizeof(s));
    }
    case DCMD_VCRYPTO_SESSION_DESTROY: {
        if (inlen < sizeof(uint64_t)) return EINVAL;
        uint64_t sid;
        memcpy(&sid, data, sizeof(sid));
        int i = find_session(ocb, sid);
        if (i < 0) { note_unknown_sid(ocb, sid); return ENOENT; }  /* only its own sessions */
        rc = vcrypto_hw_destroy_session(&g_dev, sid);
        if (rc != EOK && rc != ENOENT) return rc;   /* keep it: ocb_free retries */
        ocb_drop_session(ocb, (unsigned)i);
        ocb->cli->s.destroys++;
        memset(&msg->o, 0, sizeof(msg->o));
        return _RESMGR_PTR(ctp, &msg->o, sizeof(msg->o));
    }
    case DCMD_VCRYPTO_CIPHER: {
        if (inlen < sizeof(vcrypto_cipher_hdr_t)) return EINVAL;
        vcrypto_cipher_hdr_t *h = data;
        if (h->ivlen > VCRYPTO_MAX_IV || h->len == 0 || h->len > VCRYPTO_MAX_DATA ||
            sizeof(*h) + h->ivlen + h->len > inlen) {
            return EINVAL;
        }
        int i = find_session(ocb, h->session_id);
        if (i < 0) { note_unknown_sid(ocb, h->session_id); return ENOENT; }
        /* the IV must be explicit: an empty IV would make the device continue
           from the session's internal chaining state */
        uint32_t algo = ocb->algo[i];
        if (h->ivlen != (algo == VCRYPTO_CIPHER_AES_ECB ? 0u : 16u)) return EINVAL;
        if ((algo == VCRYPTO_CIPHER_AES_ECB || algo == VCRYPTO_CIPHER_AES_CBC) && (h->len % 16u) != 0) {
            return EINVAL;
        }
        const uint8_t *iv = (const uint8_t *)(h + 1);
        uint8_t *payload = (uint8_t *)iv + h->ivlen;
        int vstatus = -1;
        if (vcrypto_hw_async(&g_dev)) {
            /* into a slot of its own; the answer comes from cipher_done() */
            pending_t *p = NULL;
            for (unsigned k = 0; k < VCRYPTO_MAX_DEPTH + 1 && p == NULL; k++) {
                if (!g_pend[k].used) p = &g_pend[k];
            }
            if (p == NULL) return EAGAIN;           /* never: one record per slot */
            p->used = 1;
            p->rcvid = ctp->rcvid;
            p->ocb = ocb;
            p->h = *h;
            for (;;) {
                rc = vcrypto_hw_cipher_post(&g_dev, h->session_id, ocb->op[i], algo, iv, h->ivlen,
                                            payload, h->len, ctp->info.priority, p);
                if (rc != EAGAIN || g_dev.broken) break;
                vcrypto_hw_wait_slot(&g_dev);       /* answers whatever completes meanwhile */
            }
            if (rc != EOK) {
                memset(p, 0, sizeof(*p));
                return rc == EAGAIN ? EIO : rc;
            }
            memset(data, 0, inlen);                 /* the slot has its own copy */
            return _RESMGR_NOREPLY;
        }
        /* one at a time; slots of the asynchronous path still in flight first */
        if (g_dev.busy_now) vcrypto_hw_drain(&g_dev, 1, 0);
        /* the result overwrites the input in the receive buffer and the reply is
           gathered from there: no intermediate output buffer, one copy less */
        rc = vcrypto_hw_cipher(&g_dev, h->session_id, ocb->op[i], algo, iv, h->ivlen,
                               payload, payload, h->len, &vstatus);
        if (rc != EOK) return rc;
        h->status = vstatus;
        uint32_t outlen = (vstatus == 0) ? h->len : 0;
        if (vstatus == 0) { ocb->cli->s.ciphers++; ocb->cli->s.bytes += h->len; }
        else ocb->cli->s.failed++;
        memset(&msg->o, 0, sizeof(msg->o));
        msg->o.nbytes = (uint32_t)(sizeof(*h) + outlen);
        SETIOV(&ctp->iov[0], &msg->o, sizeof(msg->o));
        SETIOV(&ctp->iov[1], h, sizeof(*h));
        SETIOV(&ctp->iov[2], payload, outlen);
        MsgReplyv(ctp->rcvid, EOK, ctp->iov, 3);
        memset(data, 0, inlen);                     /* don't keep plaintext or IV around */
        return _RESMGR_NOREPLY;
    }
    case DCMD_VCRYPTO_WATCH:        /* a viewer: the same table and the driver's state, nothing changes */
    case DCMD_VCRYPTO_CLIENTS: {
        if (!monitor_ok(ctp)) return EPERM;
        const int viewer = msg->i.dcmd == DCMD_VCRYPTO_WATCH;
        static vcrypto_watch_t w;           /* ~6 KiB: not on the stack */
        if (viewer && (size_t)msg->i.nbytes < sizeof(w)) return EINVAL;    /* a snapshot is never cut short */
        vcrypto_clients_t *out = &w.clients;
        memset(&w, 0, sizeof(w));
        if (!viewer) {                      /* only a monitor's own poll counts as one */
            clock_gettime(CLOCK_MONOTONIC, &g_monitor_last);
            g_monitor_seen = 1;
            (void)session_limit(NULL);              /* leaves fail-safe at once, and logs it */
        }
        for (unsigned k = 0; k <= VCRYPTO_MAX_CLIENTS; k++) {
            client_t *x = (k < VCRYPTO_MAX_CLIENTS) ? &g_cli[k] : &g_over;
            if (x->s.pid == 0 || (x == &g_over && x->s.opens == 0)) continue;
            vcrypto_client_stats_t *e = &out->c[out->count++];
            *e = x->s;
            unsigned *q = (x == &g_over) ? NULL : quota(e->pid, 0);
            e->sessions = q ? *q : 0;
        }
        out->untracked = g_untracked;
        out->monitor_lost = (uint32_t)monitor_lost();
        const void *reply = out;
        size_t n = sizeof(*out);
        if (viewer) {
            struct timespec now;
            clock_gettime(CLOCK_MONOTONIC, &now);
            w.driver_pid = (int32_t)getpid();
            w.uptime_s = (uint32_t)(now.tv_sec - g_start.tv_sec);
            w.bus = g_dev.vp.mmio ? VCRYPTO_BUS_MMIO : VCRYPTO_BUS_PCI;
            w.address = g_dev.vp.mmio ? (uint64_t)g_dev.vp.mmio_pa :
                (uint64_t)((PCI_BUS(g_dev.vp.bdf) << 8) | (PCI_DEV(g_dev.vp.bdf) << 3) | PCI_FUNC(g_dev.vp.bdf));
            w.monitor = !g_monitor_seen ? VCRYPTO_MONITOR_NONE : !out->monitor_lost ? VCRYPTO_MONITOR_POLLING :
                        g_failsafe ? VCRYPTO_MONITOR_FAILSAFE : VCRYPTO_MONITOR_LOST;
            w.failsafe_quota = g_failsafe;
            w.model_min = g_model_min;
            w.startup_passed = g_dev.startup_requests != 0;
            w.irq_prio = (uint32_t)g_dev.irq_prio;
            w.timeout_ms = g_dev.timeout_ms;
            w.cipher_algo_l = g_dev.cfg.cipher_algo_l;
            pthread_mutex_lock(&g_dev.lock);
            w.irq = g_dev.irq_state == 1 ? g_dev.vp.irq : -1;
            w.msix_vectors = g_dev.vp.nvec;
            w.device_status = g_dev.status_now;
            w.sessions_open = g_dev.sessions_open;
            w.requests = g_dev.requests;
            w.bytes = g_dev.bytes;
            w.errors = g_dev.errors;
            w.interrupts = g_dev.irq_count;
            w.at_once = g_dev.at_once;
            w.by_irq = g_dev.by_irq;
            w.by_watchdog = g_dev.by_watchdog;
            w.by_spin = g_dev.polled;
            w.config_changes = g_dev.cfg_changes;
            w.depth = g_dev.depth ? g_dev.depth : 1;
            w.in_flight = g_dev.busy_now;
            w.in_flight_peak = g_dev.busy_peak;
            for (unsigned k = 1; k < VCRYPTO_MAX_DEPTH; k++) w.overlapped += g_dev.posted_with[k];
            w.urgent = g_dev.urgent;
            strlcpy(w.irq_how, g_dev.irq_state == 1 && g_dev.irq_how ? g_dev.irq_how : "polled", sizeof(w.irq_how));
            pthread_mutex_unlock(&g_dev.lock);
            reply = &w;
            n = sizeof(w);
        }
        memset(&msg->o, 0, sizeof(msg->o));
        msg->o.nbytes = (uint32_t)n;
        memcpy(_DEVCTL_DATA(msg->o), reply, n);
        return _RESMGR_PTR(ctp, &msg->o, sizeof(msg->o) + n);
    }
    case DCMD_VCRYPTO_CLIENT_LIMIT: {
        if (!monitor_ok(ctp)) return EPERM;
        if (inlen < sizeof(vcrypto_client_limit_t)) return EINVAL;
        vcrypto_client_limit_t l;
        memcpy(&l, data, sizeof(l));
        client_t *c = client_find(l.pid);
        if (c == NULL) return ESRCH;
        /* tighten only, never relax; 0 = leave that limit alone */
        if (l.max_sessions) {
            uint32_t m = l.max_sessions < VCRYPTO_LIMIT_FLOOR ? VCRYPTO_LIMIT_FLOOR : l.max_sessions;
            if (m < c->s.session_limit) {
                int prof = (l.flags & VCRYPTO_LIMIT_PROFILE) != 0;
                c->s.session_limit = m;
                c->s.flags |= prof ? VCRYPTO_CLIENT_PROFILED : VCRYPTO_CLIENT_LIMITED;
                unsigned n = (c == &g_over) ? 0 : revoke(l.pid, m);
                c->s.revoked += n;
                log_info("monitor %s pid %d to %u session(s), revoked %u", prof ? "applied the learned quota of" : "limited",
                         (int)l.pid, (unsigned)m, n);
            }
        }
        if (l.max_rate) {
            uint32_t r = l.max_rate < VCRYPTO_RATE_FLOOR ? VCRYPTO_RATE_FLOOR : l.max_rate;
            if (c->s.rate_limit == 0 || r < c->s.rate_limit) {
                c->s.rate_limit = r;
                c->tokens = 1.0;           /* no burst saved up: the limit bites at once */
                c->refill_ns = now_ns();
                c->s.flags |= VCRYPTO_CLIENT_LIMITED;
                log_info("monitor limited pid %d to %u request(s)/s", (int)l.pid, (unsigned)r);
            }
        }
        memset(&msg->o, 0, sizeof(msg->o));
        return _RESMGR_PTR(ctp, &msg->o, sizeof(msg->o));
    }
    case DCMD_VCRYPTO_MODEL_MIN: {
        if (!monitor_ok(ctp)) return EPERM;
        if (inlen < sizeof(uint32_t)) return EINVAL;
        uint32_t v;
        memcpy(&v, data, sizeof(v));
        if (v < g_model_min) {
            log_info("monitor model version %u refused: older than %u (rollback)", (unsigned)v, (unsigned)g_model_min);
            return EACCES;
        }
        if (v > g_model_min) {
            log_info("monitor model version minimum raised from %u to %u", (unsigned)g_model_min, (unsigned)v);
            g_model_min = v;
        }
        memset(&msg->o, 0, sizeof(msg->o));
        msg->o.nbytes = sizeof(uint32_t);
        memcpy(_DEVCTL_DATA(msg->o), &g_model_min, sizeof(uint32_t));
        return _RESMGR_PTR(ctp, &msg->o, sizeof(msg->o) + sizeof(uint32_t));
    }
    default:
        return ENOSYS;
    }
}

static int devctl_checked(resmgr_context_t *ctp, io_devctl_t *msg, vc_ocb_t *ocb)
{
    int dcmd = (int)msg->i.dcmd;
    if (dcmd != DCMD_VCRYPTO_INFO && dcmd != DCMD_VCRYPTO_SESSION_CREATE &&
        dcmd != DCMD_VCRYPTO_SESSION_DESTROY && dcmd != DCMD_VCRYPTO_CIPHER &&
        dcmd != DCMD_VCRYPTO_CLIENTS && dcmd != DCMD_VCRYPTO_CLIENT_LIMIT &&
        dcmd != DCMD_VCRYPTO_MODEL_MIN && dcmd != DCMD_VCRYPTO_IDENTITY && dcmd != DCMD_VCRYPTO_WATCH) {
        return ENOSYS;
    }
    /* Our requests are never part of a combine message: the devctl must start
       at the beginning of the receive buffer, so the bounds below and the
       in-place reply both stay inside it. */
    if (ctp->offset != 0) return EINVAL;
    /* anything that uses the device or changes state needs a descriptor opened for writing */
    if (dcmd != DCMD_VCRYPTO_INFO && dcmd != DCMD_VCRYPTO_IDENTITY && dcmd != DCMD_VCRYPTO_WATCH &&
        dcmd != DCMD_VCRYPTO_CLIENTS && !(ocb->hdr.ioflag & _IO_FLAG_WR)) return EBADF;

    void *data = _DEVCTL_DATA(msg->i);
    size_t inlen = msg->i.nbytes;
    /* data sent to us must have arrived completely in the receive buffer (msg_max_size) */
    if ((get_device_direction(msg->i.dcmd) & DEVDIR_TO) &&
        sizeof(msg->i) + inlen > (size_t)ctp->info.msglen) {
        return EMSGSIZE;
    }
    int rc = devctl_handler(ctp, msg, ocb, data, inlen);
    if (rc > 0 && (dcmd == DCMD_VCRYPTO_SESSION_CREATE || dcmd == DCMD_VCRYPTO_CIPHER)) {
        memset(data, 0, inlen);                     /* error: scrub key / plaintext */
    }
    return rc;
}

/* a rate-limited client cannot flood open() either */
static int io_open(resmgr_context_t *ctp, io_open_t *msg, RESMGR_HANDLE_T *handle, void *extra)
{
    client_t *c = client_find(ctp->info.pid);
    /* not counted as a message: the features must mean the same before and
       after a limit (rate_ok counts a refusal as throttled) */
    if (c && c->s.rate_limit && !rate_ok(c)) return EAGAIN;
    return iofunc_open_default(ctp, msg, handle, extra);
}

static int io_devctl(resmgr_context_t *ctp, io_devctl_t *msg, RESMGR_OCB_T *o)
{
    vc_ocb_t *ocb = (vc_ocb_t *)o;
    note_msg(ocb->cli, ctp);
    ocb->cli->last_use = ++g_tick;
    if (!rate_ok(ocb->cli)) return EAGAIN;
    int rc = iofunc_devctl_default(ctp, msg, &ocb->hdr);
    if (rc != _RESMGR_DEFAULT) return rc;
    /* Generic devctls of other classes (e.g. DCMD_CHR_ISATTY, which the C library
       sends for isatty()) come from ordinary tools such as grep reading the status
       page. They are answered "not a terminal" and are not counted as client
       errors: an error count there made the guard contain grep in guard.sh soak. */
    if (((unsigned)msg->i.dcmd >> 8 & 0xffu) != _DCMD_MISC) return ENOTTY;
    rc = devctl_checked(ctp, msg, ocb);
    if (rc > 0) client_error(ocb->cli, rc);
    return rc;
}

/* SIGTERM/SIGINT/SIGHUP: give every device session back and reset the device
   before exiting, instead of leaving them to the next instance. */
static void *signal_thread(void *arg)
{
    sigset_t *set = arg;
    int sig = 0;
    while (sigwait(set, &sig) != 0) {}
    int failed = g_dev.broken;
    log_info("signal %d: shutting down", sig);
    vcrypto_hw_close(&g_dev);
    _exit(failed ? EXIT_FAILURE : EXIT_SUCCESS);
    return NULL;
}

/*
 * Least privilege: after initialisation the driver needs only interrupt
 * handling. Everything else - port I/O, spawning, mapping physical memory,
 * changing ids, ... - is denied and locked, and with -U the process also
 * stops running as root. On x86 only the signal thread keeps the I/O
 * privilege level it got before this call: it needs PCI config space for the
 * orderly shutdown and never handles a client message.
 */
static int drop_privileges(int set_ids, uid_t uid, gid_t gid)
{
    const unsigned keep = PROCMGR_ADN_ROOT | PROCMGR_ADN_NONROOT | PROCMGR_AOP_ALLOW | PROCMGR_AOP_LOCK;
    const unsigned deny = PROCMGR_ADN_ROOT | PROCMGR_ADN_NONROOT | PROCMGR_AOP_DENY | PROCMGR_AOP_LOCK;
    int rc = procmgr_ability(0,
                             keep | PROCMGR_AID_INTERRUPT,
                             PROCMGR_ADN_ROOT | PROCMGR_AOP_ALLOW | PROCMGR_AID_SETUID,
                             PROCMGR_ADN_ROOT | PROCMGR_AOP_ALLOW | PROCMGR_AID_SETGID,
                             deny | PROCMGR_AID_EOL);
    if (rc != EOK) return rc;
    if (set_ids && (setgroups(0, NULL) == -1 || setgid(gid) == -1 || setuid(uid) == -1)) return errno;
    return procmgr_ability(0, deny | PROCMGR_AID_SETUID, deny | PROCMGR_AID_SETGID, PROCMGR_AID_EOL);
}

/* -M qemu-virt | base,slots,stride,irq0 */
static int parse_mmio(const char *arg, virtio_mmio_window_t *w)
{
    const virtio_mmio_window_t qemu = VIRTIO_MMIO_QEMU_VIRT;
    if (strcmp(arg, "qemu-virt") == 0) {
        *w = qemu;
        return EOK;
    }
    char *e;
    w->base = strtoull(arg, &e, 0);
    if (*e != ',') return EINVAL;
    w->count = (unsigned)strtoul(e + 1, &e, 0);
    if (*e != ',') return EINVAL;
    w->stride = (uint32_t)strtoul(e + 1, &e, 0);
    if (*e != ',') return EINVAL;
    w->irq0 = (int)strtol(e + 1, &e, 0);
    if (*e != '\0' || w->count == 0 || w->count > 256 || w->stride < 0x100) return EINVAL;
    return EOK;
}

static void usage(const char *p)
{
    fprintf(stderr, "usage: %s [-v] [-d] [-i index] [-M mmio] [-p path] [-U uid[:gid]] [-G uid] [-F n] [-V n] [-m mode]\n"
                    "          [-s spins] [-t timeout_ms] [-P irq_prio] [-I intx] [-q depth] [-K]\n"
                    "  -K  require AES-CBC startup checks before registering the device path\n"
                    "  -v  verbose (log to stderr as well as slog2)\n"
                    "  -d  stay in the foreground (don't daemonize)\n"
                    "  -i  index of the virtio-crypto device to use (default 0)\n"
                    "  -M  use the virtio-mmio transport instead of PCI: \"qemu-virt\" or\n"
                    "      base,slots,stride,irq0 (e.g. 0x0a000000,32,0x200,48; irq0 -1 = poll)\n"
                    "  -p  path to register (default " VCRYPTO_PATH ")\n"
                    "  -U  run as uid:gid after initialisation; the node is owned by them\n"
                    "  -G  uid of a monitor (e.g. vcguard) allowed to read client telemetry and\n"
                    "      lower session quotas (root always is)\n"
                    "  -F  fail-safe: if a monitor that was polling stops for 5 s, new sessions\n"
                    "      are limited to this many per process until it is back (default off)\n"
                    "  -V  oldest monitor model version accepted (rollback protection; a monitor\n"
                    "      can raise it at run time, nothing can lower it; default 0)\n"
                    "  -m  permissions of the node (octal, default 0660)\n"
                    "  -s  completion spin budget after a kick (default 0 = interrupt only)\n"
                    "  -t  device timeout in ms; the driver exits after one (default 5000)\n"
                    "  -P  priority of the interrupt thread (default 63)\n"
                    "  -I  \"intx\": use the legacy PCI interrupt line and do not try MSI-X\n"
                    "      (default: MSI-X where the device and libpci offer it, else the line)\n"
                    "  -q  data requests in the device at once, 1-8 (default 1: one at a time).\n"
                    "      Above 1 the last free slot is kept for a request more urgent than\n"
                    "      every request in flight.\n", p);
}

int main(int argc, char *argv[])
{
    int opt, foreground = 0, set_ids = 0, check_device = 0;
    unsigned idx = 0;
    uid_t uid = 0;
    gid_t gid = 0;
    mode_t mode = 0660;
    const char *path = VCRYPTO_PATH;
    char *end;
    g_dev.spin = 0;          /* interrupt-driven by default: no busy-waiting */
    while ((opt = getopt(argc, argv, "vdKi:M:p:U:G:F:V:m:s:t:P:I:q:")) != -1) {
        switch (opt) {
        case 'v': g_verbose = 1; break;
        case 'd': foreground = 1; break;
        case 'K': check_device = 1; break;
        case 'i': idx = (unsigned)strtoul(optarg, NULL, 0); break;
        case 'M':
            if (parse_mmio(optarg, &g_dev.mmio) != EOK) { usage(argv[0]); return EXIT_FAILURE; }
            g_dev.use_mmio = 1;
            break;
        case 'p': path = optarg; break;
        case 'U':
            uid = (uid_t)strtoul(optarg, &end, 10);
            gid = (*end == ':') ? (gid_t)strtoul(end + 1, NULL, 10) : (gid_t)uid;
            set_ids = 1;
            break;
        case 'G': g_monitor_uid = (uid_t)strtoul(optarg, NULL, 10); g_monitor_set = 1; break;
        case 'F': g_failsafe = (unsigned)strtoul(optarg, NULL, 0); break;
        case 'V': g_model_min = (uint32_t)strtoul(optarg, NULL, 0); break;
        case 'm': mode = (mode_t)strtoul(optarg, NULL, 8) & 0777; break;
        case 's': g_dev.spin = (unsigned)strtoul(optarg, NULL, 0); break;
        case 't': g_dev.timeout_ms = (unsigned)strtoul(optarg, NULL, 0); break;
        case 'P': g_dev.irq_prio = (int)strtol(optarg, NULL, 0); break;
        case 'q':
            g_dev.depth = (unsigned)strtoul(optarg, &end, 0);
            if (*end || g_dev.depth < 1 || g_dev.depth > VCRYPTO_MAX_DEPTH) { usage(argv[0]); return EXIT_FAILURE; }
            break;
        case 'I':
            if (strcmp(optarg, "intx") && strcmp(optarg, "auto")) { usage(argv[0]); return EXIT_FAILURE; }
            g_dev.intx_only = !strcmp(optarg, "intx");
            break;
        default: usage(argv[0]); return EXIT_FAILURE;
        }
    }
    clock_gettime(CLOCK_MONOTONIC, &g_start);

#if defined(__x86_64__)
    /* libpci accesses x86 config space through I/O ports from our process: request
       I/O privilege (needs PROCMGR_AID_IO) for this and every thread we create */
    if (ThreadCtl(_NTO_TCTL_IO_LEVEL, (void *)(uintptr_t)(_NTO_IO_LEVEL_1 | _NTO_TCTL_IO_LEVEL_INHERIT)) == -1) {
        fprintf(stderr, "devc-vcrypto: ThreadCtl(_NTO_TCTL_IO_LEVEL) failed: %s (run as root)\n", strerror(errno));
        return EXIT_FAILURE;
    }
#endif

    /* termination signals are handled synchronously by one thread; block them
       before any thread exists so every thread inherits the mask */
    static sigset_t sigs;
    sigemptyset(&sigs);
    sigaddset(&sigs, SIGTERM);
    sigaddset(&sigs, SIGINT);
    sigaddset(&sigs, SIGHUP);
    pthread_sigmask(SIG_BLOCK, &sigs, NULL);

    slog2_buffer_set_config_t sc = {0};
    sc.buffer_set_name = "devc-vcrypto";
    sc.num_buffers = 1;
    sc.verbosity_level = SLOG2_INFO;
    sc.buffer_config[0].buffer_name = "vcrypto";
    sc.buffer_config[0].num_pages = 4;
    if (slog2_register(&sc, &g_slog, 0) == -1) g_slog = NULL;

    int rc = vcrypto_hw_open(&g_dev, idx);
    if (rc != EOK) {
        log_err("cannot initialise virtio-crypto device #%u: %s", idx, strerror(rc));
        vcrypto_hw_close(&g_dev);
        if (check_device && rc == ENODEV) return EXIT_DEVICE_REJECTED;
        return EXIT_FAILURE;
    }
    unsigned stale = vcrypto_hw_reclaim(&g_dev, VCRYPTO_MAX_SESSIONS);
    if (stale) log_info("reclaimed %u stale device session(s) of a previous instance", stale);

    if (check_device) {
        rc = vcrypto_hw_startup_test(&g_dev);
        if (rc != EOK) {
            log_err("device #%u refused before registration: %s", idx, strerror(rc));
            vcrypto_hw_close(&g_dev);
            return EXIT_DEVICE_REJECTED;
        }
        log_info("device #%u startup AES-CBC passed: %u checks", idx, g_dev.startup_requests);
    }

    pthread_t st;
    if ((rc = pthread_create(&st, NULL, signal_thread, &sigs)) != EOK) {
        log_err("cannot start signal thread: %s", strerror(rc));
        vcrypto_hw_close(&g_dev);
        return EXIT_FAILURE;
    }
    pthread_setname_np(st, "vcrypto-signal");

    dispatch_t *dpp = dispatch_create_channel(-1, DISPATCH_FLAG_NOLOCK);
    if (dpp == NULL) {
        log_err("dispatch_create_channel failed: %s", strerror(errno));
        vcrypto_hw_close(&g_dev);
        return EXIT_FAILURE;
    }
    resmgr_attr_t rattr = {0};
    rattr.nparts_max = 4;
    rattr.msg_max_size = sizeof(io_devctl_t) + sizeof(vcrypto_cipher_hdr_t) + VCRYPTO_MAX_IV + VCRYPTO_MAX_DATA + 64;

    static resmgr_connect_funcs_t cfuncs;
    static resmgr_io_funcs_t ifuncs;
    iofunc_func_init(_RESMGR_CONNECT_NFUNCS, &cfuncs, _RESMGR_IO_NFUNCS, &ifuncs);
    ifuncs.read = io_read;
    ifuncs.write = io_write;
    ifuncs.devctl = io_devctl;
    cfuncs.open = io_open;

    static iofunc_attr_t attr;
    iofunc_attr_init(&attr, S_IFCHR | mode, NULL, NULL);
    attr.uid = uid;
    attr.gid = gid;
    attr.mount = &mountpoint;

    if (resmgr_attach(dpp, &rattr, path, _FTYPE_ANY, 0, &cfuncs, &ifuncs, &attr) == -1) {
        log_err("resmgr_attach(%s) failed: %s", path, strerror(errno));
        vcrypto_hw_close(&g_dev);
        return EXIT_FAILURE;
    }
    if (g_dev.depth > 1) {
        /* the interrupt thread wakes this one with a pulse on its own channel */
        int code = pulse_attach(dpp, MSG_FLAG_ALLOC_PULSE, 0, completion_pulse, NULL);
        int coid = code == -1 ? -1 : message_connect(dpp, MSG_FLAG_SIDE_CHANNEL);
        if (coid == -1) log_err("no completion pulse (%s): one request at a time", strerror(errno));
        else vcrypto_hw_async_init(&g_dev, coid, code, cipher_done);
    }
    dispatch_context_t *ctp = dispatch_context_alloc(dpp);
    if (ctp == NULL) {
        log_err("dispatch_context_alloc failed: %s", strerror(errno));
        vcrypto_hw_close(&g_dev);
        return EXIT_FAILURE;
    }
    if (!foreground) {
        /* stdio -> /dev/null; logs go to slog2. NOCLOSE keeps libpci's connection to
           pci-server open: without it the orderly shutdown could not turn off bus
           mastering (PCI_ERR_SERVER_NOT_AVAILABLE). */
        procmgr_daemon(EXIT_SUCCESS, PROCMGR_DAEMON_NOCLOSE);
    }
#if defined(__x86_64__)
    /* this thread parses untrusted client messages from now on: no port I/O */
    if (ThreadCtl(_NTO_TCTL_IO_LEVEL, (void *)(uintptr_t)_NTO_IO_LEVEL_NONE) == -1) {
        log_err("cannot drop the I/O privilege level: %s", strerror(errno));
        vcrypto_hw_close(&g_dev);
        return EXIT_FAILURE;
    }
#endif
    if ((rc = drop_privileges(set_ids, uid, gid)) != EOK) {
        log_err("cannot drop privileges: %s", strerror(rc));
        vcrypto_hw_close(&g_dev);
        return EXIT_FAILURE;
    }
    log_info("ready: %s (mode %03o, uid %d, gid %d)", path, (unsigned)mode, (int)getuid(), (int)getgid());

    /* while requests are in the device, dispatch_block() returns after
       VCRYPTO_WATCHDOG_MS without a message: the lost-interrupt watchdog */
    struct timespec wd = { 0, VCRYPTO_WATCHDOG_MS * 1000000L };
    int wd_on = 0;
    while (!g_dev.broken) {
        if ((g_dev.busy_now != 0) != wd_on) {
            wd_on = !wd_on;
            dispatch_timeout(dpp, wd_on ? &wd : NULL);
        }
        if (dispatch_block(ctp) == NULL) continue;
        dispatch_handler(ctp);              /* a timeout (rcvid -1) is ignored here */
        if (g_dev.busy_now) vcrypto_hw_reap(&g_dev, VCRYPTO_REAP_OVERDUE);
    }
    /* fail fast: a fresh instance (started by the supervisor) resets the device.
       The signal thread does the shutdown: it alone may still touch PCI config. */
    log_err("exiting after device failure");
    kill(getpid(), SIGTERM);
    pthread_join(st, NULL);             /* the signal thread calls _exit() */
    return EXIT_FAILURE;
}
