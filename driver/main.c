/*
 * devc-vcrypto - QNX 8.0 driver for the virtio-crypto PCI device.
 *
 * A user-space resource manager that owns the device and publishes
 * /dev/vcrypto. Clients use devctl() (see include/vcrypto.h):
 *   DCMD_VCRYPTO_INFO, DCMD_VCRYPTO_SESSION_CREATE / _DESTROY, DCMD_VCRYPTO_CIPHER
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

#define MAX_SESSIONS_PER_OCB 64

slog2_buffer_t g_slog;
int g_verbose;

static vcrypto_dev_t g_dev;
static struct timespec g_start;

typedef struct {
    iofunc_ocb_t    hdr;            /* must be first */
    unsigned        nsess;
    uint64_t        sid[MAX_SESSIONS_PER_OCB];
    uint32_t        algo[MAX_SESSIONS_PER_OCB];
    uint32_t        op[MAX_SESSIONS_PER_OCB];      /* direction fixed at creation */
} vc_ocb_t;

static IOFUNC_OCB_T *ocb_calloc(resmgr_context_t *ctp, IOFUNC_ATTR_T *attr)
{
    (void)ctp; (void)attr;
    return calloc(1, sizeof(vc_ocb_t));
}

static void ocb_free(IOFUNC_OCB_T *o)
{
    vc_ocb_t *ocb = (vc_ocb_t *)o;
    for (unsigned i = 0; i < ocb->nsess; i++) {
        vcrypto_hw_destroy_session(&g_dev, ocb->sid[i]);
    }
    if (ocb->nsess) {
        log_info("client closed: destroyed %u session(s)", ocb->nsess);
    }
    free(ocb);
}

static iofunc_funcs_t ocb_funcs = { .nfuncs = _IOFUNC_NFUNCS, .ocb_calloc = ocb_calloc, .ocb_free = ocb_free };
static iofunc_mount_t mountpoint = { .funcs = &ocb_funcs };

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
    char algos[160];
    algo_names(g_dev.cfg.cipher_algo_l, algos, sizeof(algos));
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    pthread_mutex_lock(&g_dev.lock);
    int len = snprintf(buf, n,
        "devc-vcrypto: virtio-crypto driver for QNX OS 8.0\n"
        "pci            : B%u:D%u:F%u (1af4:1054) irq %d\n"
        "device status  : %s\n"
        "services       : 0x%x%s\n"
        "cipher algos   : %s\n"
        "max key / req  : %u bytes / %llu bytes\n"
        "sessions open  : %u\n"
        "requests       : %llu\n"
        "bytes          : %llu\n"
        "errors         : %llu\n"
        "interrupts     : %llu\n"
        "completions    : %llu by spin-poll, %llu after sleep\n"
        "uptime         : %ld s\n",
        PCI_BUS(g_dev.vp.bdf), PCI_DEV(g_dev.vp.bdf), PCI_FUNC(g_dev.vp.bdf), g_dev.vp.irq,
        (g_dev.cfg.status & 1u) ? "ready" : "NOT READY",
        g_dev.cfg.crypto_services, (g_dev.cfg.crypto_services & 1u) ? " (cipher)" : "",
        algos, g_dev.cfg.max_cipher_key_len, (unsigned long long)g_dev.cfg.max_size,
        g_dev.sessions_open, (unsigned long long)g_dev.requests,
        (unsigned long long)g_dev.bytes, (unsigned long long)g_dev.errors,
        (unsigned long long)g_dev.irq_count,
        (unsigned long long)g_dev.polled, (unsigned long long)g_dev.waited, (long)(now.tv_sec - g_start.tv_sec));
    pthread_mutex_unlock(&g_dev.lock);
    return len;
}

static int io_read(resmgr_context_t *ctp, io_read_t *msg, RESMGR_OCB_T *o)
{
    iofunc_ocb_t *ocb = (iofunc_ocb_t *)o;
    int rc = iofunc_read_verify(ctp, msg, ocb, NULL);
    if (rc != EOK) return rc;
    if ((msg->i.xtype & _IO_XTYPE_MASK) != _IO_XTYPE_NONE) return ENOSYS;

    char buf[1024];
    int len = status_text(buf, sizeof(buf));
    off_t off = ocb->offset;
    size_t nbytes = 0;
    if (off < len) {
        nbytes = (size_t)(len - off);
        if (nbytes > (size_t)msg->i.nbytes) nbytes = msg->i.nbytes;
        ocb->offset += (off_t)nbytes;
    }
    _IO_SET_READ_NBYTES(ctp, nbytes);
    SETIOV(ctp->iov, buf + off, nbytes);
    return _RESMGR_NPARTS(nbytes ? 1 : 0);
}

static int io_devctl(resmgr_context_t *ctp, io_devctl_t *msg, RESMGR_OCB_T *o)
{
    vc_ocb_t *ocb = (vc_ocb_t *)o;
    int rc = iofunc_devctl_default(ctp, msg, &ocb->hdr);
    if (rc != _RESMGR_DEFAULT) return rc;

    void *data = _DEVCTL_DATA(msg->i);
    size_t inlen = msg->i.nbytes;
    /* data sent to us must have arrived completely in the receive buffer (msg_max_size) */
    if ((get_device_direction(msg->i.dcmd) & DEVDIR_TO) &&
        sizeof(msg->i) + inlen > (size_t)ctp->info.msglen) {
        return EMSGSIZE;
    }

    switch (msg->i.dcmd) {
    case DCMD_VCRYPTO_INFO: {
        vcrypto_info_t inf = {0};
        pthread_mutex_lock(&g_dev.lock);
        inf.device_status = g_dev.cfg.status;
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
        vcrypto_session_t s;
        memcpy(&s, data, sizeof(s));
        rc = vcrypto_hw_create_session(&g_dev, s.algo, s.op, s.key, s.keylen, &s.session_id);
        memset(s.key, 0, sizeof(s.key));
        memset(data, 0, sizeof(s));
        if (rc != EOK) return rc;
        ocb->sid[ocb->nsess] = s.session_id;
        ocb->algo[ocb->nsess] = s.algo;
        ocb->op[ocb->nsess] = s.op;
        ocb->nsess++;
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
        if (i < 0) return ENOENT;   /* a client can only destroy its own sessions */
        rc = vcrypto_hw_destroy_session(&g_dev, sid);
        ocb->nsess--;
        ocb->sid[i] = ocb->sid[ocb->nsess];
        ocb->algo[i] = ocb->algo[ocb->nsess];
        ocb->op[i] = ocb->op[ocb->nsess];
        if (rc != EOK) return rc;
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
        if (i < 0) return ENOENT;
        const uint8_t *iv = (const uint8_t *)(h + 1);
        const uint8_t *src = iv + h->ivlen;
        static uint8_t out[VCRYPTO_MAX_DATA];       /* single-threaded dispatch */
        int vstatus = -1;
        rc = vcrypto_hw_cipher(&g_dev, h->session_id, ocb->op[i], ocb->algo[i], iv, h->ivlen, src, out, h->len, &vstatus);
        if (rc != EOK) return rc;
        h->status = vstatus;
        uint32_t outlen = (vstatus == 0) ? h->len : 0;
        memset(&msg->o, 0, sizeof(msg->o));
        msg->o.nbytes = (uint32_t)(sizeof(*h) + outlen);
        SETIOV(&ctp->iov[0], &msg->o, sizeof(msg->o));
        SETIOV(&ctp->iov[1], h, sizeof(*h));
        SETIOV(&ctp->iov[2], out, outlen);
        MsgReplyv(ctp->rcvid, EOK, ctp->iov, 3);
        memset(out, 0, outlen);
        return _RESMGR_NOREPLY;
    }
    default:
        return ENOSYS;
    }
}

static void usage(const char *p)
{
    fprintf(stderr, "usage: %s [-v] [-d] [-i pci_index] [-p path]\n"
                    "  -v  verbose (log to stderr as well as slog2)\n"
                    "  -d  stay in the foreground (don't daemonize)\n"
                    "  -i  index of the virtio-crypto device to use (default 0)\n"
                    "  -p  path to register (default " VCRYPTO_PATH ")\n", p);
}

int main(int argc, char *argv[])
{
    int opt, foreground = 0;
    unsigned idx = 0;
    const char *path = VCRYPTO_PATH;
    while ((opt = getopt(argc, argv, "vdi:p:")) != -1) {
        switch (opt) {
        case 'v': g_verbose = 1; break;
        case 'd': foreground = 1; break;
        case 'i': idx = (unsigned)strtoul(optarg, NULL, 0); break;
        case 'p': path = optarg; break;
        default: usage(argv[0]); return EXIT_FAILURE;
        }
    }
    clock_gettime(CLOCK_MONOTONIC, &g_start);

    /* libpci accesses x86 config space through I/O ports from our process: request
       I/O privilege (needs PROCMGR_AID_IO) for this and every thread we create */
    if (ThreadCtl(_NTO_TCTL_IO_LEVEL, (void *)(uintptr_t)(_NTO_IO_LEVEL_1 | _NTO_TCTL_IO_LEVEL_INHERIT)) == -1) {
        fprintf(stderr, "devc-vcrypto: ThreadCtl(_NTO_TCTL_IO_LEVEL) failed: %s (run as root)\n", strerror(errno));
        return EXIT_FAILURE;
    }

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
        return EXIT_FAILURE;
    }

    dispatch_t *dpp = dispatch_create_channel(-1, DISPATCH_FLAG_NOLOCK);
    resmgr_attr_t rattr = {0};
    rattr.nparts_max = 4;
    rattr.msg_max_size = sizeof(io_devctl_t) + sizeof(vcrypto_cipher_hdr_t) + VCRYPTO_MAX_IV + VCRYPTO_MAX_DATA + 64;

    static resmgr_connect_funcs_t cfuncs;
    static resmgr_io_funcs_t ifuncs;
    iofunc_func_init(_RESMGR_CONNECT_NFUNCS, &cfuncs, _RESMGR_IO_NFUNCS, &ifuncs);
    ifuncs.read = io_read;
    ifuncs.devctl = io_devctl;

    static iofunc_attr_t attr;
    iofunc_attr_init(&attr, S_IFCHR | 0666, NULL, NULL);
    attr.mount = &mountpoint;

    if (resmgr_attach(dpp, &rattr, path, _FTYPE_ANY, 0, &cfuncs, &ifuncs, &attr) == -1) {
        log_err("resmgr_attach(%s) failed: %s", path, strerror(errno));
        return EXIT_FAILURE;
    }
    log_info("ready: %s", path);
    if (!foreground) {
        procmgr_daemon(EXIT_SUCCESS, 0);   /* stdio -> /dev/null; logs go to slog2 */
    }

    dispatch_context_t *ctp = dispatch_context_alloc(dpp);
    for (;;) {
        if (dispatch_block(ctp) == NULL) continue;
        dispatch_handler(ctp);
    }
    return EXIT_SUCCESS;
}
