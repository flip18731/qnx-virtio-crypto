/*
 * vcsecoc - SecOC-style message authentication between two "ECUs", with the
 * MAC built from AES on the selected qcrypto provider.
 *
 * Demo, not AUTOSAR SecOC: the frame layout, the freshness handling and the
 * key handling are simplified (see "Limits" below). Two QNX guests play two
 * ECUs; a UDP link between them plays the bus.
 *
 * The device only does AES-CBC. AES-CMAC (RFC 4493, the MAC that SecOC
 * profiles usually use) is composed here, in the client, from AES-CBC:
 *     L  = AES-CBC(K, IV=0, 0^128)        subkeys K1 = dbl(L), K2 = dbl(K1)
 *     last block: XOR K1 if complete, else pad 0x80 00.. and XOR K2
 *     T  = last block of AES-CBC(K, IV=0, M')
 * Sender and receiver use the qcrypto tag "hw". The sample configuration
 * permits software at startup. VCRYPTO_REQUIRE_DEVICE=1 rejects a cipher
 * context whose provider is not vcrypto. selftest checks the result against
 * the RFC 4493 vectors and OpenSSL's own CMAC.
 *
 *   vcsecoc selftest [N]                  RFC 4493 vectors + N random messages vs OpenSSL
 *   vcsecoc keygen KEYFILE                16 random bytes (AES-128 key, mode 0600)
 *   vcsecoc send KEYFILE HOST PORT COUNT MS [TAPFILE]
 *                                         sender ECU: speed and brake frames every MS ms;
 *                                         TAPFILE: the sender's record of every frame it sent
 *   vcsecoc recv KEYFILE PORT [IDLE_S [EVERY [VERDICTS]]]
 *                                         receiver ECU: verify, print ACCEPT / REJECT / DROP;
 *                                         ends IDLE_S s after the last frame (default 5);
 *                                         prints 1 in EVERY accepted frames; VERDICTS: file
 *                                         for `score`
 *   vcsecoc score TAPFILE VERDICTS [ATTACKS]
 *                                         compare the verdicts with what the sender sent;
 *                                         ATTACKS: the attacker's record (campaign), for a
 *                                         verdict per kind of attack
 *   vcsecoc attack HOST PORT TAPFILE MS KIND...
 *                                         attacker without the key: forge | wrongkey |
 *                                         bitflip | replay | all, MS ms apart; it reads the
 *                                         frames on the bus from TAPFILE
 *
 * For the measurement series (scripts/secoc-series.sh, docs/SECOC.md):
 *   vcsecoc bench-send KEYFILE HOST PORT COUNT PERIOD_US TAPFILE
 *                                         sender on a fixed schedule (absolute times, no
 *                                         catching up in bursts), no line per frame; the
 *                                         rate reached and the MAC time per frame
 *   vcsecoc bench-recv KEYFILE PORT IDLE_S VERDICTS
 *                                         receiver with no line per accepted frame; the
 *                                         verify time per frame, every verification that
 *                                         took over 100 ms, and every drop
 *   vcsecoc campaign HOST PORT TAPFILE MS N ATTACKS
 *                                         N attack frames MS ms apart, of six kinds in a fixed
 *                                         rotation (a bit flip at every position of a recorded
 *                                         frame in turn); ATTACKS: its own record of each
 *                                         frame it sent
 *
 * Frame (24 bytes, big endian), "secured PDU":
 *     ver u8 | data_id u16 | len u8 | payload[8] | freshness u32 | mac[8]
 * The MAC is AES-CMAC truncated to its first 64 bits over data_id | payload[len] | freshness.
 * Parsing is strict: exact length, version 1, len <= 8, unused payload bytes zero.
 *
 * Receiver rules: only the configured data ids (0x101 speed, 0x102 brake) are
 * accepted, each with its own freshness counter. The MAC is checked first
 * (constant-time compare); a frame that fails any check changes no state. Then
 * the freshness value must be greater than the last accepted one for that id,
 * else "replay". If the device cannot be reached (driver restarting for longer
 * than the plugin's ~3 s reconnect) the frame is dropped, never accepted
 * ("fail closed").
 *
 * Limits: the key is a file in the guest (no HSM, no key handles); freshness
 * is a plain 32-bit counter kept in memory and sent in full (no truncated
 * freshness, no persistence, no resynchronisation, no wrap-around); the MAC
 * is 64 bits; UDP between two QEMU guests is not CAN.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <stdint.h>
#include <qcrypto/qcrypto.h>
#include <qcrypto/qcrypto_error.h>
#include <qcrypto/qcrypto_keys.h>
#include "vcprovider.h"
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/params.h>

#define BLK       16
#define KEYLEN    16
#define MACLEN    8            /* transmitted (truncated) MAC */
#define MAXPAY    8            /* classic CAN payload size */
#define FRAMELEN  24
#define MAXMSG    256          /* selftest message limit */
#define VER       1
#define ID_SPEED  0x101
#define ID_BRAKE  0x102

static const char *GREEN = "\033[1;32m", *RED = "\033[1;31m", *YEL = "\033[1;33m", *OFF = "\033[0m";

/* ---- small helpers ------------------------------------------------------ */

static int random_bytes(uint8_t *b, size_t n)
{
    int fd = open("/dev/random", O_RDONLY);
    if (fd < 0) { perror("/dev/random"); return 1; }
    size_t got = 0;
    while (got < n) {
        ssize_t r = read(fd, b + got, n - got);
        if (r <= 0) { close(fd); perror("/dev/random"); return 1; }
        got += (size_t)r;
    }
    close(fd);
    return 0;
}

static int load_key(const char *path, uint8_t k[KEYLEN])
{
    FILE *f = fopen(path, "rb");
    if (!f) { perror(path); return 1; }
    size_t n = fread(k, 1, KEYLEN, f);
    fclose(f);
    if (n != KEYLEN) { fprintf(stderr, "vcsecoc: %s: need %d key bytes\n", path, KEYLEN); return 1; }
    return 0;
}

static int ct_equal(const uint8_t *a, const uint8_t *b, size_t n)
{
    uint8_t d = 0;
    for (size_t i = 0; i < n; i++) d |= (uint8_t)(a[i] ^ b[i]);
    return d == 0;
}

static void hex(char *out, const uint8_t *b, size_t n)
{
    for (size_t i = 0; i < n; i++) sprintf(out + 2 * i, "%02x", b[i]);
}

static void msleep(long ms)
{
    struct timespec ts = { ms / 1000, (ms % 1000) * 1000000L };
    while (nanosleep(&ts, &ts) == -1 && errno == EINTR) { }
}

/* ---- AES-CMAC from AES-CBC via qcrypto ---------------------------------- */

typedef struct {
    qcrypto_ctx_t *kctx;
    qcrypto_key_t *key;
    qcrypto_ctx_t *c;
    uint8_t        k1[BLK], k2[BLK];
} cmac_t;

/* AES-CBC with a zero IV and no padding over n bytes (n % 16 == 0) */
static int cbc0(cmac_t *m, const uint8_t *in, size_t n, uint8_t *out)
{
    uint8_t iv[BLK] = { 0 };
    qcrypto_cipher_args_t a = { .action = QCRYPTO_CIPHER_ENCRYPT, .iv = iv, .ivsize = BLK,
                                .padding = QCRYPTO_CIPHER_PADDING_NONE };
    int r = qcrypto_cipher_init(m->c, m->key, &a);
    size_t o = n;
    if (!r) r = qcrypto_cipher_encrypt(m->c, in, n, out, &o);
    if (!r && o != n) r = QCRYPTO_R_ALG_ERROR;
    uint8_t rest[BLK];
    size_t f = sizeof(rest);
    if (!r) r = qcrypto_cipher_final(m->c, rest, &f);
    if (!r && f != 0) r = QCRYPTO_R_ALG_ERROR;
    return r;
}

/* multiply by x in GF(2^128) (RFC 4493 subkey generation) */
static void dbl(const uint8_t in[BLK], uint8_t out[BLK])
{
    uint8_t carry = in[0] >> 7;
    for (int i = 0; i < BLK - 1; i++) out[i] = (uint8_t)((in[i] << 1) | (in[i + 1] >> 7));
    out[BLK - 1] = (uint8_t)(in[BLK - 1] << 1);
    if (carry) out[BLK - 1] ^= 0x87;
}

static void cmac_close(cmac_t *m)
{
    if (m->c) qcrypto_release_ctx(m->c);
    if (m->key) qcrypto_release_key(m->key);
    if (m->kctx) qcrypto_release_ctx(m->kctx);
    memset(m, 0, sizeof(*m));
}

/* tag "hw": the device; tag "sw": OpenSSL (used only by the attacker's wrong key) */
static int cmac_open(cmac_t *m, const char *tag, const uint8_t key[KEYLEN])
{
    memset(m, 0, sizeof(*m));
    int r = vc_request_aes("aes-128-cbc", tag, &m->c);
    if (!r) r = qcrypto_keygen_request("symmetric", tag, 0, &m->kctx);
    if (!r) r = qcrypto_key_from_mem(m->kctx, &m->key, key, KEYLEN);
    uint8_t zero[BLK] = { 0 }, L[BLK];
    if (!r) r = cbc0(m, zero, BLK, L);
    if (r) { cmac_close(m); return r; }
    dbl(L, m->k1);
    dbl(m->k1, m->k2);
    memset(L, 0, sizeof(L));
    return 0;
}

/* full 16-byte AES-CMAC of msg[0..n) */
static int cmac(cmac_t *m, const uint8_t *msg, size_t n, uint8_t tag[BLK])
{
    uint8_t buf[MAXMSG + BLK], out[MAXMSG + BLK];
    if (n > MAXMSG) return QCRYPTO_R_EINVAL;
    size_t nb = n ? (n + BLK - 1) / BLK : 1;
    int complete = n && n % BLK == 0;
    memset(buf, 0, nb * BLK);
    memcpy(buf, msg, n);
    if (!complete) buf[n] = 0x80;
    const uint8_t *k = complete ? m->k1 : m->k2;
    for (int i = 0; i < BLK; i++) buf[(nb - 1) * BLK + i] ^= k[i];
    int r = cbc0(m, buf, nb * BLK, out);
    if (!r) memcpy(tag, out + (nb - 1) * BLK, BLK);
    return r;
}

/* OpenSSL's own CMAC, the reference for selftest */
static int ossl_cmac(const uint8_t key[KEYLEN], const uint8_t *msg, size_t n, uint8_t tag[BLK])
{
    char cipher[] = "AES-128-CBC";
    OSSL_PARAM p[] = { OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_CIPHER, cipher, 0),
                       OSSL_PARAM_construct_end() };
    EVP_MAC *mac = EVP_MAC_fetch(NULL, "CMAC", NULL);
    EVP_MAC_CTX *ctx = mac ? EVP_MAC_CTX_new(mac) : NULL;
    size_t ol = 0;
    int ok = ctx && EVP_MAC_init(ctx, key, KEYLEN, p) && EVP_MAC_update(ctx, msg, n) &&
             EVP_MAC_final(ctx, tag, &ol, BLK) && ol == BLK;
    EVP_MAC_CTX_free(ctx);
    EVP_MAC_free(mac);
    return ok ? 0 : -1;
}

/* ---- frames ------------------------------------------------------------- */

typedef struct {
    uint16_t id;
    uint8_t  len;
    uint8_t  payload[MAXPAY];
    uint32_t fv;
    uint8_t  mac[MACLEN];
} frame_t;

static void frame_pack(const frame_t *f, uint8_t b[FRAMELEN])
{
    memset(b, 0, FRAMELEN);
    b[0] = VER;
    b[1] = (uint8_t)(f->id >> 8); b[2] = (uint8_t)f->id;
    b[3] = f->len;
    memcpy(b + 4, f->payload, f->len);
    for (int i = 0; i < 4; i++) b[12 + i] = (uint8_t)(f->fv >> (24 - 8 * i));
    memcpy(b + 16, f->mac, MACLEN);
}

/* strict parsing: exact length, known version, len <= 8, unused payload bytes zero */
static int frame_unpack(const uint8_t *b, size_t n, frame_t *f)
{
    if (n != FRAMELEN || b[0] != VER || b[3] > MAXPAY) return -1;
    for (int i = 4 + b[3]; i < 4 + MAXPAY; i++) if (b[i]) return -1;
    memset(f, 0, sizeof(*f));
    f->id = (uint16_t)((b[1] << 8) | b[2]);
    f->len = b[3];
    memcpy(f->payload, b + 4, f->len);
    for (int i = 0; i < 4; i++) f->fv = (f->fv << 8) | b[12 + i];
    memcpy(f->mac, b + 16, MACLEN);
    return 0;
}

/* authenticated data: data_id | payload[len] | freshness (fixed widths, so len is bound too) */
static size_t auth_data(const frame_t *f, uint8_t *d)
{
    size_t n = 0;
    d[n++] = (uint8_t)(f->id >> 8); d[n++] = (uint8_t)f->id;
    memcpy(d + n, f->payload, f->len); n += f->len;
    for (int i = 0; i < 4; i++) d[n++] = (uint8_t)(f->fv >> (24 - 8 * i));
    return n;
}

static int frame_mac(cmac_t *m, const frame_t *f, uint8_t mac[MACLEN])
{
    uint8_t d[2 + MAXPAY + 4], t[BLK];
    int r = cmac(m, d, auth_data(f, d), t);
    if (!r) memcpy(mac, t, MACLEN);
    return r;
}

static void describe(const frame_t *f, char *s, size_t n)
{
    if (f->id == ID_SPEED && f->len == 2)
        snprintf(s, n, "0x%03x speed %3u km/h", f->id, (unsigned)((f->payload[0] << 8) | f->payload[1]));
    else if (f->id == ID_BRAKE && f->len == 1)
        snprintf(s, n, "0x%03x brake %3u %%   ", f->id, (unsigned)f->payload[0]);
    else
        snprintf(s, n, "0x%03x (%u bytes)     ", f->id, (unsigned)f->len);
}

static int udp_peer(const char *host, const char *port, struct sockaddr_in *sa)
{
    memset(sa, 0, sizeof(*sa));
    sa->sin_family = AF_INET;
    sa->sin_port = htons((uint16_t)atoi(port));
    if (inet_pton(AF_INET, host, &sa->sin_addr) != 1) { fprintf(stderr, "vcsecoc: bad address %s\n", host); return -1; }
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0) perror("socket");
    return s;
}

/* ---- commands ----------------------------------------------------------- */

static int cmd_selftest(int n)
{
    static const uint8_t K[KEYLEN] = { 0x2b,0x7e,0x15,0x16,0x28,0xae,0xd2,0xa6,0xab,0xf7,0x15,0x88,0x09,0xcf,0x4f,0x3c };
    static const uint8_t M[64] = {
        0x6b,0xc1,0xbe,0xe2,0x2e,0x40,0x9f,0x96,0xe9,0x3d,0x7e,0x11,0x73,0x93,0x17,0x2a,
        0xae,0x2d,0x8a,0x57,0x1e,0x03,0xac,0x9c,0x9e,0xb7,0x6f,0xac,0x45,0xaf,0x8e,0x51,
        0x30,0xc8,0x1c,0x46,0xa3,0x5c,0xe4,0x11,0xe5,0xfb,0xc1,0x19,0x1a,0x0a,0x52,0xef,
        0xf6,0x9f,0x24,0x45,0xdf,0x4f,0x9b,0x17,0xad,0x2b,0x41,0x7b,0xe6,0x6c,0x37,0x10 };
    static const struct { size_t len; const char *tag; } V[] = {
        { 0,  "bb1d6929e95937287fa37d129b756746" },
        { 16, "070a16b46b4d4144f79bdd9dd04a287c" },
        { 40, "dfa66747de9ae63030ca32611497c827" },
        { 64, "51f0bebf7e3b9d92fc49741779363cfe" } };
    cmac_t m;
    int r = cmac_open(&m, "hw", K), fail = 0;
    if (r) { fprintf(stderr, "vcsecoc: device CMAC setup: %s (is devc-vcrypto running?)\n", qcrypto_strerror(r)); return 1; }
    printf("AES-CMAC composed from AES-CBC on %s (tag hw)\n", qcrypto_plugin_name(m.c));
    char got[33], k1[33];
    hex(k1, m.k1, BLK);
    printf("  RFC 4493 subkey K1   %s  %s\n", k1, strcmp(k1, "fbeed618357133667c85e08f7236a8de") ? "FAIL" : "ok");
    fail += strcmp(k1, "fbeed618357133667c85e08f7236a8de") != 0;
    for (size_t i = 0; i < sizeof(V) / sizeof(V[0]); i++) {
        uint8_t t[BLK];
        r = cmac(&m, M, V[i].len, t);
        hex(got, t, BLK);
        int ok = !r && !strcmp(got, V[i].tag);
        fail += !ok;
        printf("  RFC 4493 example %zu   len %2zu  %s  %s\n", i + 1, V[i].len, r ? qcrypto_strerror(r) : got, ok ? "ok" : "FAIL");
    }
    cmac_close(&m);

    /* random keys and messages: device CMAC == OpenSSL CMAC */
    int same = 0, errs = 0;
    uint8_t key[KEYLEN], msg[MAXMSG];
    for (int i = 0; i < n; i++) {
        if (i % 100 == 0) {             /* a new key (and device session) every 100 messages */
            if (i) cmac_close(&m);
            if (random_bytes(key, KEYLEN)) return 1;
            if ((r = cmac_open(&m, "hw", key))) { errs++; fprintf(stderr, "cmac_open: %s\n", qcrypto_strerror(r)); break; }
        }
        uint8_t lb;
        if (random_bytes(&lb, 1)) return 1;
        size_t len = lb % 65;           /* 0..64 bytes: empty, partial and complete last blocks */
        if (random_bytes(msg, len ? len : 1)) return 1;
        uint8_t a[BLK], b[BLK];
        if (cmac(&m, msg, len, a) || ossl_cmac(key, msg, len, b)) { errs++; continue; }
        same += ct_equal(a, b, BLK);
    }
    cmac_close(&m);
    printf("  random keys, 0..64-byte messages: %d/%d device CMAC == OpenSSL CMAC (%d errors)\n", same, n, errs);
    fail += (same != n);
    printf("selftest %s\n", fail ? "FAILED" : "PASS");
    return fail ? 1 : 0;
}

static int cmd_keygen(const char *path)
{
    uint8_t k[KEYLEN];
    if (random_bytes(k, KEYLEN)) return 1;
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) { perror(path); return 1; }
    int ok = write(fd, k, KEYLEN) == KEYLEN;
    close(fd);
    memset(k, 0, sizeof(k));
    if (!ok) { perror(path); return 1; }
    printf("wrote %s (AES-128 key, mode 0600)\n", path);
    return 0;
}

/* frame i of the sender's stream: speed and brake in turn, each with its own counter */
static void make_frame(int i, uint32_t *fv_speed, uint32_t *fv_brake, frame_t *f)
{
    memset(f, 0, sizeof(*f));
    if (i % 2 == 0) {                   /* speed: ramps 0..130..0 km/h */
        unsigned v = (unsigned)((i / 2) % 52) * 5;
        if (v > 130) v = 260 - v;
        f->id = ID_SPEED; f->len = 2; f->payload[0] = (uint8_t)(v >> 8); f->payload[1] = (uint8_t)v;
        f->fv = ++*fv_speed;
    } else {                            /* brake pressure */
        f->id = ID_BRAKE; f->len = 1; f->payload[0] = (uint8_t)((i / 2) % 10 == 0 ? 80 : 0);
        f->fv = ++*fv_brake;
    }
}

static int cmd_send(const char *keyfile, const char *host, const char *port, int count, long ms, const char *tap)
{
    uint8_t key[KEYLEN];
    if (load_key(keyfile, key)) return 1;
    struct sockaddr_in sa;
    int s = udp_peer(host, port, &sa);
    if (s < 0) return 1;
    FILE *tf = tap ? fopen(tap, "wb") : NULL;
    if (tap && !tf) { perror(tap); return 1; }
    cmac_t m;
    int r = cmac_open(&m, "hw", key);
    memset(key, 0, sizeof(key));
    if (r) { fprintf(stderr, "vcsecoc: device CMAC setup: %s (is devc-vcrypto running?)\n", qcrypto_strerror(r)); return 1; }
    printf("sender ECU: MAC on %s (tag hw), to %s:%s, every %ld ms\n", qcrypto_plugin_name(m.c), host, port, ms);
    fflush(stdout);
    uint32_t fv_speed = 0, fv_brake = 0;
    int sent = 0, skipped = 0;
    for (int i = 0; i < count; i++) {
        frame_t f;
        make_frame(i, &fv_speed, &fv_brake, &f);
        char d[40], mh[2 * MACLEN + 1];
        describe(&f, d, sizeof(d));
        if ((r = frame_mac(&m, &f, f.mac))) {
            printf("TX  %s  fv=%-4u not sent: crypto device unavailable (%s)\n", d, (unsigned)f.fv, qcrypto_strerror(r));
            skipped++;
        } else {
            uint8_t b[FRAMELEN];
            frame_pack(&f, b);
            if (sendto(s, b, FRAMELEN, 0, (struct sockaddr *)&sa, sizeof(sa)) != FRAMELEN) perror("sendto");
            else sent++;
            if (tf) { fwrite(b, 1, FRAMELEN, tf); fflush(tf); }
            hex(mh, f.mac, MACLEN);
            printf("TX  %s  fv=%-4u mac=%s\n", d, (unsigned)f.fv, mh);
        }
        fflush(stdout);
        msleep(ms);
    }
    printf("sender: %d frames sent, %d not sent\n", sent, skipped);
    if (tf) fclose(tf);
    cmac_close(&m);
    close(s);
    return 0;
}

enum { V_ACCEPT, V_BADMAC, V_REPLAY, V_MALFORMED, V_UNKNOWN, V_DROPPED, V_N };
static const char *VNAME[V_N] = { "accepted", "bad MAC", "replay", "malformed", "unknown data id", "dropped" };

/* The receiver's decision, from the frame alone. A frame that fails any check
   changes no state; the device being unreachable never leads to ACCEPT. */
static int verify_frame(cmac_t *m, const frame_t *f, uint32_t *last_fv, uint32_t *prev, int *err)
{
    uint8_t want[MACLEN];
    if ((*err = frame_mac(m, f, want))) return V_DROPPED;             /* fail closed */
    if (!ct_equal(want, f->mac, MACLEN)) return V_BADMAC;
    *prev = *last_fv;
    if (f->fv <= *last_fv) return V_REPLAY;
    *last_fv = f->fv;
    return V_ACCEPT;
}

/* verdict record for `score`: verdict u8 | received length u8 | first FRAMELEN bytes */
#define RECLEN (2 + FRAMELEN)

static int cmd_recv(const char *keyfile, const char *port, int idle_s, int every, const char *out)
{
    uint8_t key[KEYLEN];
    if (load_key(keyfile, key)) return 1;
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)atoi(port));
    sa.sin_addr.s_addr = htonl(INADDR_ANY);
    if (s < 0 || bind(s, (struct sockaddr *)&sa, sizeof(sa))) { perror("vcsecoc: bind"); return 1; }
    FILE *of = out ? fopen(out, "wb") : NULL;
    if (out && !of) { perror(out); return 1; }
    cmac_t m;
    int r = cmac_open(&m, "hw", key);
    memset(key, 0, sizeof(key));
    if (r) { fprintf(stderr, "vcsecoc: device CMAC setup: %s (is devc-vcrypto running?)\n", qcrypto_strerror(r)); return 1; }
    printf("receiver ECU: verifying on %s (tag hw), udp port %s\n", qcrypto_plugin_name(m.c), port);
    fflush(stdout);

    /* only the configured data ids are accepted, each with its own freshness counter */
    uint32_t last_speed = 0, last_brake = 0;
    int got = 0, count[V_N] = { 0 }, prev_v = V_ACCEPT;
    for (;;) {
        struct pollfd p = { s, POLLIN, 0 };
        int pr = poll(&p, 1, (got ? idle_s : 30) * 1000);
        if (pr == 0) break;
        if (pr < 0) { if (errno == EINTR) continue; perror("poll"); break; }
        uint8_t b[64];
        ssize_t n = recv(s, b, sizeof(b), 0);
        if (n < 0) continue;
        got++;
        frame_t f;
        char d[40];
        int v, err = 0;
        uint32_t prev = 0;
        memset(&f, 0, sizeof(f));
        if (frame_unpack(b, (size_t)n, &f)) {
            v = V_MALFORMED;
            snprintf(d, sizeof(d), "(%zd bytes)            ", n);
        } else {
            describe(&f, d, sizeof(d));
            if (f.id == ID_SPEED) v = verify_frame(&m, &f, &last_speed, &prev, &err);
            else if (f.id == ID_BRAKE) v = verify_frame(&m, &f, &last_brake, &prev, &err);
            else v = V_UNKNOWN;
        }
        count[v]++;
        switch (v) {
        case V_ACCEPT:
            /* every: print 1 in N accepted frames (and the first after a non-accept) */
            if (every <= 1 || count[V_ACCEPT] % every == 1 || prev_v != V_ACCEPT)
                printf("%sRX  %s  fv=%-4u ACCEPT%s  (%d accepted)\n", GREEN, d, (unsigned)f.fv, OFF, count[V_ACCEPT]);
            break;
        case V_REPLAY:
            printf("%sRX  %s  fv=%-4u REJECT replay (fv %u <= last %u)%s\n", RED, d, (unsigned)f.fv, (unsigned)f.fv, (unsigned)prev, OFF);
            break;
        case V_DROPPED:
            printf("%sRX  %s  fv=%-4u DROP   crypto device unavailable, not accepted%s\n", YEL, d, (unsigned)f.fv, OFF);
            (void)err;
            break;
        default:
            printf("%sRX  %s  fv=%-4u REJECT %s%s\n", RED, d, (unsigned)f.fv, VNAME[v], OFF);
        }
        prev_v = v;
        fflush(stdout);
        if (of) {
            uint8_t rec[RECLEN] = { 0 };
            rec[0] = (uint8_t)v;
            rec[1] = (uint8_t)(n > 255 ? 255 : n);
            memcpy(rec + 2, b, (size_t)n < FRAMELEN ? (size_t)n : FRAMELEN);
            fwrite(rec, 1, RECLEN, of);
            fflush(of);
        }
    }
    printf("---- receiver ----\n");
    printf("frames received : %d\n", got);
    printf("accepted %d, rejected %d (bad MAC %d, replay %d, malformed %d, unknown id %d), dropped %d\n",
           count[V_ACCEPT], count[V_BADMAC] + count[V_REPLAY] + count[V_MALFORMED] + count[V_UNKNOWN],
           count[V_BADMAC], count[V_REPLAY], count[V_MALFORMED], count[V_UNKNOWN], count[V_DROPPED]);
    if (of) fclose(of);
    cmac_close(&m);
    close(s);
    return got ? 0 : 1;
}

/* ---- score: compare the receiver's verdicts with what the sender really sent

   Ground truth comes from outside the protocol: SENT is the sender's own record
   of every frame it put on the bus. A received frame is genuine if it is the
   first arrival of one of those frames; anything else (forged, modified, or a
   second copy of a sent frame, i.e. a replay) is an attack.
   Wrong verdict: a genuine frame rejected, or an attack accepted. A dropped
   frame (device unavailable) is counted on its own: not accepted, not wrong.
   With ATTACKS (the campaign's own record of each frame it sent) every attack
   frame received is also matched to its kind. One case needs that record: a
   genuine frame lost on the bus whose copy the attacker replays later. Its
   first arrival is the replay; it is counted as the replay (and the genuine
   frame as lost) when the receiver did not accept it. */

/* the attacker's record: kind u8 | param u16 (big endian) | len u8 | frame[32] */
enum { A_OTHER, A_FORGE, A_WRONGKEY, A_BITFLIP, A_REPLAY, A_MALFORMED, A_UNKNOWN, A_N };
static const char *ANAME[A_N] = { "unlisted", "forge", "wrongkey", "bitflip", "replay", "malformed", "unknown id" };
#define ATKREC  36
#define ATKMAX  32
#define NBITS   (FRAMELEN * 8)

typedef struct { uint8_t *rec; size_t n, cap; } recs_t;

static int read_recs(const char *path, size_t reclen, recs_t *r)
{
    FILE *f = fopen(path, "rb");
    if (!f) { perror(path); return -1; }
    memset(r, 0, sizeof(*r));
    uint8_t b[64];
    while (fread(b, 1, reclen, f) == reclen) {
        if (r->n == r->cap) {
            size_t cap = r->cap ? 2 * r->cap : 4096;
            uint8_t *p = realloc(r->rec, cap * reclen);
            if (!p) { fclose(f); fprintf(stderr, "%s: out of memory\n", path); return -1; }
            r->rec = p;
            r->cap = cap;
        }
        memcpy(r->rec + r->n * reclen, b, reclen);
        r->n++;
    }
    fclose(f);
    return 0;
}

/* FNV-1a over the frame's length and bytes */
static uint32_t fhash(const uint8_t *b, size_t n, size_t len)
{
    uint32_t h = 2166136261u ^ (uint32_t)len;
    for (size_t i = 0; i < n; i++) h = (h ^ b[i]) * 16777619u;
    return h;
}

/* chained hash index: head[h] and next[i] hold record index + 1 */
typedef struct { uint32_t *head, *next, mask; } hindex_t;

static int hindex_init(hindex_t *x, size_t n)
{
    uint32_t m = 1;
    while (m < 2 * n + 2) m <<= 1;
    x->mask = m - 1;
    x->head = calloc(m, sizeof(uint32_t));
    x->next = calloc(n + 1, sizeof(uint32_t));
    return x->head && x->next ? 0 : -1;
}

static void hindex_add(hindex_t *x, uint32_t h, size_t i)
{
    x->next[i] = x->head[h & x->mask];
    x->head[h & x->mask] = (uint32_t)i + 1;
}

/* an unused attack record with this length and these (first 24) bytes, or -1 */
static long find_attack(const recs_t *A, const hindex_t *ax, const uint8_t *used, const uint8_t *b, size_t len, int kind)
{
    size_t k = len < FRAMELEN ? len : FRAMELEN;
    for (uint32_t e = ax->head[fhash(b, k, len) & ax->mask]; e; e = ax->next[e - 1]) {
        const uint8_t *a = A->rec + (size_t)(e - 1) * ATKREC;
        if (!used[e - 1] && a[3] == len && !memcmp(a + 4, b, k) && (kind < 0 || a[0] == kind)) return (long)e - 1;
    }
    return -1;
}

static int cmd_score(const char *sentpath, const char *verdictpath, const char *attackpath)
{
    recs_t S, V, A = { 0 };
    hindex_t sx, ax;
    if (read_recs(sentpath, FRAMELEN, &S) || read_recs(verdictpath, RECLEN, &V)) return 1;
    if (attackpath && read_recs(attackpath, ATKREC, &A)) return 1;
    uint8_t *seen = calloc(S.n + 1, 1), *used = calloc(A.n + 1, 1);
    if (!seen || !used || hindex_init(&sx, S.n) || hindex_init(&ax, A.n)) { fprintf(stderr, "score: out of memory\n"); return 1; }
    for (size_t i = 0; i < S.n; i++) hindex_add(&sx, fhash(S.rec + i * FRAMELEN, FRAMELEN, FRAMELEN), i);
    for (size_t i = 0; i < A.n; i++) {
        const uint8_t *a = A.rec + i * ATKREC;
        size_t len = a[3] <= ATKMAX ? a[3] : ATKMAX;
        hindex_add(&ax, fhash(a + 4, len < FRAMELEN ? len : FRAMELEN, a[3]), i);
    }

    int gen = 0, gen_ok = 0, gen_drop = 0, att = 0, att_rej = 0, att_drop = 0, wrong = 0, lost_replayed = 0;
    int kv[A_N][V_N], ksent[A_N];
    uint8_t flipped[NBITS], flip_sent[NBITS];
    memset(kv, 0, sizeof(kv)); memset(ksent, 0, sizeof(ksent));
    memset(flipped, 0, sizeof(flipped)); memset(flip_sent, 0, sizeof(flip_sent));
    for (size_t i = 0; i < A.n; i++) {
        const uint8_t *a = A.rec + i * ATKREC;
        ksent[a[0] < A_N ? a[0] : A_OTHER]++;
        unsigned p = (unsigned)(a[1] << 8 | a[2]);
        if (a[0] == A_BITFLIP && p < NBITS) flip_sent[p] = 1;
    }
    for (size_t j = 0; j < V.n; j++) {
        const uint8_t *rec = V.rec + j * RECLEN;
        int v = rec[0] < V_N ? rec[0] : V_MALFORMED;
        long match = -1;
        if (rec[1] == FRAMELEN) {
            for (uint32_t e = sx.head[fhash(rec + 2, FRAMELEN, FRAMELEN) & sx.mask]; e; e = sx.next[e - 1])
                if (!seen[e - 1] && !memcmp(S.rec + (size_t)(e - 1) * FRAMELEN, rec + 2, FRAMELEN)) { match = (long)e - 1; break; }
        }
        long ai = -1;
        if (match >= 0 && attackpath && v != V_ACCEPT && v != V_DROPPED &&
            (ai = find_attack(&A, &ax, used, rec + 2, FRAMELEN, A_REPLAY)) >= 0) {
            match = -1;                 /* the genuine copy was lost on the bus: this is the replay */
            lost_replayed++;
        }
        if (match >= 0) {
            seen[match] = 1;
            gen++;
            if (v == V_ACCEPT) gen_ok++;
            else if (v == V_DROPPED) gen_drop++;
            else wrong++;
            continue;
        }
        att++;
        if (v == V_ACCEPT) wrong++;
        else if (v == V_DROPPED) att_drop++;
        else att_rej++;
        int kind = A_OTHER;
        if (attackpath) {
            if (ai < 0) ai = find_attack(&A, &ax, used, rec + 2, rec[1], -1);
            if (ai >= 0) {
                const uint8_t *a = A.rec + (size_t)ai * ATKREC;
                used[ai] = 1;
                kind = a[0] < A_N ? a[0] : A_OTHER;
                unsigned p = (unsigned)(a[1] << 8 | a[2]);
                if (kind == A_BITFLIP && p < NBITS && v != V_ACCEPT && v != V_DROPPED) flipped[p] = 1;
            }
        }
        kv[kind][v]++;
    }
    printf("---- score (receiver's verdicts vs. the sender's own record) ----\n");
    printf("frames sent by ECU A          : %d, received: %d\n", (int)S.n, gen);
    printf("genuine frames accepted       : %d / %d\n", gen_ok, gen);
    if (gen_drop) printf("genuine frames dropped        : %d  (device unavailable: fail closed)\n", gen_drop);
    printf("attack frames rejected        : %d / %d%s\n", att_rej, att, att_drop ? "  (+ dropped, fail closed)" : "");
    if (att_drop) printf("attack frames dropped         : %d\n", att_drop);
    if (attackpath) {
        int npos = 0, nsentpos = 0;
        for (int p = 0; p < NBITS; p++) { npos += flipped[p]; nsentpos += flip_sent[p]; }
        printf("genuine frames lost on the bus: %d%s\n", (int)S.n - gen,
               lost_replayed ? "  (of these, replayed by the attacker later: see replay)" : "");
        if (lost_replayed) printf("replays of a lost frame       : %d  (first arrival was the attacker's copy)\n", lost_replayed);
        printf("attack frames sent            : %d (the attacker's own record), received: %d\n", (int)A.n, att);
        for (int k = 0; k < A_N; k++) {
            int recv = 0;
            for (int v = 0; v < V_N; v++) recv += kv[k][v];
            if (k == A_OTHER && !recv) continue;
            printf("  %-11s: %5d sent, %5d received: %5d rejected (bad MAC %d, replay %d, malformed %d, unknown id %d), %d dropped, %d accepted\n",
                   ANAME[k], ksent[k], recv,
                   kv[k][V_BADMAC] + kv[k][V_REPLAY] + kv[k][V_MALFORMED] + kv[k][V_UNKNOWN],
                   kv[k][V_BADMAC], kv[k][V_REPLAY], kv[k][V_MALFORMED], kv[k][V_UNKNOWN],
                   kv[k][V_DROPPED], kv[k][V_ACCEPT]);
        }
        printf("bit positions flipped         : %d / %d sent, %d / %d received and rejected\n", nsentpos, NBITS, npos, NBITS);
    }
    printf("%swrong verdicts                : %d%s\n", wrong ? RED : GREEN, wrong, OFF);
    free(S.rec); free(V.rec); free(A.rec); free(seen); free(used);
    free(sx.head); free(sx.next); free(ax.head); free(ax.next);
    return wrong ? 1 : 0;
}

/* ---- attacker: can read and write the bus, does not have the key -------- */

static int read_tap(const char *tap, frame_t *first_speed, frame_t *last_speed)
{
    FILE *f = fopen(tap, "rb");
    if (!f) { perror(tap); return -1; }
    uint8_t b[FRAMELEN];
    int have = 0;
    frame_t fr;
    while (fread(b, 1, FRAMELEN, f) == FRAMELEN) {
        if (frame_unpack(b, FRAMELEN, &fr) || fr.id != ID_SPEED) continue;
        if (!have) *first_speed = fr;
        *last_speed = fr;
        have = 1;
    }
    fclose(f);
    if (!have) fprintf(stderr, "vcsecoc: %s: no speed frame recorded yet\n", tap);
    return have ? 0 : -1;
}

static int attack_one(int s, struct sockaddr_in *sa, const char *tap, const char *kind)
{
    frame_t first, last, f;
    if (read_tap(tap, &first, &last)) return 1;
    char d[40];
    if (!strcmp(kind, "forge")) {
        f = last; f.fv = last.fv + 1;
        f.payload[0] = 0; f.payload[1] = 250;
        if (random_bytes(f.mac, MACLEN)) return 1;
        describe(&f, d, sizeof(d));
        printf(">>> attack forge   : %s  fv=%u, a guessed MAC\n", d, (unsigned)f.fv);
    } else if (!strcmp(kind, "wrongkey")) {
        uint8_t k[KEYLEN];
        cmac_t m;
        f = last; f.fv = last.fv + 1;
        f.payload[0] = 0; f.payload[1] = 250;
        if (random_bytes(k, KEYLEN)) return 1;
        int r = cmac_open(&m, "sw", k);     /* the attacker's own key, in software */
        if (!r) r = frame_mac(&m, &f, f.mac);
        cmac_close(&m);
        if (r) { fprintf(stderr, "wrongkey: %s\n", qcrypto_strerror(r)); return 1; }
        describe(&f, d, sizeof(d));
        printf(">>> attack wrongkey: %s  fv=%u, a correct CMAC under the attacker's own key\n", d, (unsigned)f.fv);
    } else if (!strcmp(kind, "bitflip")) {
        f = last;
        f.payload[1] ^= 0x40;               /* +-64 km/h, MAC and freshness unchanged */
        describe(&f, d, sizeof(d));
        printf(">>> attack bitflip : recorded frame fv=%u with one payload bit flipped -> %s\n", (unsigned)f.fv, d);
    } else if (!strcmp(kind, "replay")) {
        f = first;
        describe(&f, d, sizeof(d));
        printf(">>> attack replay  : the first recorded frame, unchanged: %s  fv=%u\n", d, (unsigned)f.fv);
    } else {
        fprintf(stderr, "vcsecoc: unknown attack %s\n", kind);
        return 1;
    }
    uint8_t b[FRAMELEN];
    frame_pack(&f, b);
    fflush(stdout);
    if (sendto(s, b, FRAMELEN, 0, (struct sockaddr *)sa, sizeof(*sa)) != FRAMELEN) { perror("sendto"); return 1; }
    return 0;
}

static int cmd_attack(const char *host, const char *port, const char *tap, long ms, int n, char **kinds)
{
    static const char *all[] = { "forge", "wrongkey", "bitflip", "replay" };
    struct sockaddr_in sa;
    int s = udp_peer(host, port, &sa), rc = 0;
    if (s < 0) return 1;
    for (int i = 0; i < n; i++) {
        if (!strcmp(kinds[i], "all")) {
            for (int j = 0; j < 4; j++) { rc |= attack_one(s, &sa, tap, all[j]); msleep(ms); }
        } else {
            rc |= attack_one(s, &sa, tap, kinds[i]);
            if (i + 1 < n) msleep(ms);
        }
    }
    close(s);
    return rc;
}

/* ---- measurement series: bench-send, bench-recv, campaign --------------- */

typedef struct { uint32_t *v; size_t n, cap; } samples_t;

static uint64_t now_us(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000000u + (uint64_t)t.tv_nsec / 1000u;
}

static void sample_add(samples_t *s, uint64_t us)
{
    if (s->n == s->cap) {
        size_t cap = s->cap ? 2 * s->cap : 4096;
        uint32_t *v = realloc(s->v, cap * sizeof(*v));
        if (!v) return;
        s->v = v;
        s->cap = cap;
    }
    s->v[s->n++] = us > UINT32_MAX ? UINT32_MAX : (uint32_t)us;
}

static int cmp_u32(const void *a, const void *b)
{
    uint32_t x = *(const uint32_t *)a, y = *(const uint32_t *)b;
    return (x > y) - (x < y);
}

/* nearest-rank percentiles of the samples, in microseconds */
static void sample_print(const char *label, samples_t *s)
{
    if (!s->n) { printf("%-15s: no samples\n", label); return; }
    qsort(s->v, s->n, sizeof(*s->v), cmp_u32);
    size_t n = s->n;
#define Q(p) s->v[(size_t)((double)(n - 1) * (p) + 0.5)]
    printf("%-15s: n=%zu  min %u  median %u  p99 %u  p99.9 %u  max %u us\n",
           label, n, s->v[0], Q(0.5), Q(0.99), Q(0.999), s->v[n - 1]);
#undef Q
    free(s->v);
    memset(s, 0, sizeof(*s));
}

/* sender on a fixed schedule: frame i is due at start + i * period. A frame
   that is late is sent at once and the schedule restarts from there: a slow
   sender shows as a lower rate and as overruns, never as a burst. */
static int cmd_bench_send(const char *keyfile, const char *host, const char *port, int count, long period_us, const char *tap)
{
    if (count < 1 || period_us < 100) { fprintf(stderr, "vcsecoc: need COUNT >= 1 and PERIOD_US >= 100\n"); return 2; }
    uint8_t key[KEYLEN];
    if (load_key(keyfile, key)) return 1;
    struct sockaddr_in sa;
    int s = udp_peer(host, port, &sa);
    if (s < 0) return 1;
    FILE *tf = fopen(tap, "wb");
    if (!tf) { perror(tap); return 1; }
    cmac_t m;
    int r = cmac_open(&m, "hw", key);
    memset(key, 0, sizeof(key));
    if (r) { fprintf(stderr, "vcsecoc: device CMAC setup: %s (is devc-vcrypto running?)\n", qcrypto_strerror(r)); return 1; }
    printf("sender ECU: MAC on %s (tag hw), to %s:%s, %d frames, one every %ld us\n",
           qcrypto_plugin_name(m.c), host, port, count, period_us);
    fflush(stdout);
    samples_t mac = { 0 };
    uint32_t fv_speed = 0, fv_brake = 0;
    int sent = 0, skipped = 0, overrun = 0;
    uint64_t t0 = now_us();
    struct timespec due;
    clock_gettime(CLOCK_MONOTONIC, &due);
    for (int i = 0; i < count; i++) {
        frame_t f;
        make_frame(i, &fv_speed, &fv_brake, &f);
        uint64_t a = now_us();
        r = frame_mac(&m, &f, f.mac);
        uint64_t b = now_us();
        if (r) {
            printf("TX  %+9.3f s  frame %d (fv %u) not sent: crypto device unavailable for %.1f s (%s)\n",
                   (double)(a - t0) / 1e6, i, (unsigned)f.fv, (double)(b - a) / 1e6, qcrypto_strerror(r));
            fflush(stdout);
            skipped++;
        } else {
            sample_add(&mac, b - a);
            uint8_t fb[FRAMELEN];
            frame_pack(&f, fb);
            if (sendto(s, fb, FRAMELEN, 0, (struct sockaddr *)&sa, sizeof(sa)) != FRAMELEN) perror("sendto");
            else sent++;
            fwrite(fb, 1, FRAMELEN, tf);
            fflush(tf);
        }
        due.tv_nsec += period_us * 1000L;
        while (due.tv_nsec >= 1000000000L) { due.tv_sec++; due.tv_nsec -= 1000000000L; }
        struct timespec now;
        clock_gettime(CLOCK_MONOTONIC, &now);
        if (now.tv_sec > due.tv_sec || (now.tv_sec == due.tv_sec && now.tv_nsec >= due.tv_nsec)) {
            overrun++;
            due = now;
        } else {
            while (clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &due, NULL) == EINTR) { }
        }
    }
    double secs = (double)(now_us() - t0) / 1e6;
    printf("send rate      : %d frames in %.2f s = %.0f frames/s (schedule %.0f frames/s), %d late\n",
           count, secs, count / secs, 1e6 / (double)period_us, overrun);
    sample_print("MAC time (send)", &mac);
    printf("sender: %d frames sent, %d not sent\n", sent, skipped);
    fclose(tf);
    cmac_close(&m);
    close(s);
    return 0;
}

/* receiver for the series: the same rules and verdicts as recv, no line per
   accepted frame, the time each verification took */
static int cmd_bench_recv(const char *keyfile, const char *port, int idle_s, const char *out)
{
    uint8_t key[KEYLEN];
    if (load_key(keyfile, key)) return 1;
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)atoi(port));
    sa.sin_addr.s_addr = htonl(INADDR_ANY);
    if (s < 0 || bind(s, (struct sockaddr *)&sa, sizeof(sa))) { perror("vcsecoc: bind"); return 1; }
    /* frames that arrive while a verification waits for a restarting driver
       queue in the socket: ask for room for a few seconds of traffic */
    int want = 1 << 20, got_buf = 0;
    socklen_t gl = sizeof(got_buf);
    while (want >= 65536 && setsockopt(s, SOL_SOCKET, SO_RCVBUF, &want, sizeof(want))) want >>= 1;
    (void)getsockopt(s, SOL_SOCKET, SO_RCVBUF, &got_buf, &gl);
    FILE *of = fopen(out, "wb");
    if (!of) { perror(out); return 1; }
    cmac_t m;
    int r = cmac_open(&m, "hw", key);
    memset(key, 0, sizeof(key));
    if (r) { fprintf(stderr, "vcsecoc: device CMAC setup: %s (is devc-vcrypto running?)\n", qcrypto_strerror(r)); return 1; }
    printf("receiver ECU: verifying on %s (tag hw), udp port %s, receive buffer %d bytes\n",
           qcrypto_plugin_name(m.c), port, got_buf);
    fflush(stdout);
    uint32_t last_speed = 0, last_brake = 0;
    int got = 0, count[V_N] = { 0 }, slow = 0;
    samples_t vt = { 0 };
    uint64_t first = 0, last = 0;
    for (;;) {
        struct pollfd p = { s, POLLIN, 0 };
        int pr = poll(&p, 1, (got ? idle_s : 60) * 1000);
        if (pr == 0) break;
        if (pr < 0) { if (errno == EINTR) continue; perror("poll"); break; }
        uint8_t b[64];
        ssize_t n = recv(s, b, sizeof(b), 0);
        if (n < 0) continue;
        uint64_t t = now_us();
        if (!got) first = t;
        last = t;
        got++;
        frame_t f;
        int v, err = 0;
        uint32_t prev = 0;
        memset(&f, 0, sizeof(f));
        if (frame_unpack(b, (size_t)n, &f)) v = V_MALFORMED;
        else if (f.id != ID_SPEED && f.id != ID_BRAKE) v = V_UNKNOWN;
        else {
            v = verify_frame(&m, &f, f.id == ID_SPEED ? &last_speed : &last_brake, &prev, &err);
            uint64_t dt = now_us() - t;
            char d[40];
            describe(&f, d, sizeof(d));
            if (v == V_DROPPED) {
                printf("%sRX  %+9.3f s  %s  fv=%-6u DROP   crypto device unavailable for %.1f s, not accepted%s\n",
                       YEL, (double)(t - first) / 1e6, d, (unsigned)f.fv, (double)dt / 1e6, OFF);
            } else {
                sample_add(&vt, dt);
                if (dt > 100000) {
                    slow++;
                    printf("RX  %+9.3f s  %s  fv=%-6u %s after %.0f ms (the driver was restarting)\n",
                           (double)(t - first) / 1e6, d, (unsigned)f.fv, v == V_ACCEPT ? "ACCEPT" : VNAME[v], (double)dt / 1e3);
                }
            }
            fflush(stdout);
        }
        count[v]++;
        uint8_t rec[RECLEN] = { 0 };
        rec[0] = (uint8_t)v;
        rec[1] = (uint8_t)(n > 255 ? 255 : n);
        memcpy(rec + 2, b, (size_t)n < FRAMELEN ? (size_t)n : FRAMELEN);
        fwrite(rec, 1, RECLEN, of);
    }
    printf("---- receiver ----\n");
    printf("frames received : %d\n", got);
    printf("accepted %d, rejected %d (bad MAC %d, replay %d, malformed %d, unknown id %d), dropped %d\n",
           count[V_ACCEPT], count[V_BADMAC] + count[V_REPLAY] + count[V_MALFORMED] + count[V_UNKNOWN],
           count[V_BADMAC], count[V_REPLAY], count[V_MALFORMED], count[V_UNKNOWN], count[V_DROPPED]);
    double win = got > 1 ? (double)(last - first) / 1e6 : 0;
    printf("receive window : %.2f s from the first frame to the last, %.0f frames/s\n", win, win > 0 ? (got - 1) / win : 0);
    sample_print("verify time", &vt);
    printf("verify > 100 ms: %d frame(s)\n", slow);
    fclose(of);
    cmac_close(&m);
    close(s);
    return got ? 0 : 1;
}

/* recorded frames, read from the tap as the sender appends to it */
typedef struct { FILE *f; uint8_t (*fr)[FRAMELEN]; size_t n, cap; } tapview_t;

static void tap_refresh(tapview_t *t)
{
    uint8_t b[FRAMELEN];
    clearerr(t->f);
    while (fread(b, 1, FRAMELEN, t->f) == FRAMELEN) {
        if (t->n == t->cap) {
            size_t cap = t->cap ? 2 * t->cap : 4096;
            void *p = realloc(t->fr, cap * FRAMELEN);
            if (!p) return;
            t->fr = p;
            t->cap = cap;
        }
        memcpy(t->fr[t->n++], b, FRAMELEN);
    }
}

static uint32_t rnd32(void)
{
    uint32_t x = 0;
    (void)random_bytes((uint8_t *)&x, sizeof(x));
    return x;
}

/* N attack frames in a fixed rotation of six kinds, each recorded with its kind */
static int cmd_campaign(const char *host, const char *port, const char *tap, long ms, int n, const char *logpath)
{
    static const int rot[10] = { A_BITFLIP, A_FORGE, A_REPLAY, A_BITFLIP, A_WRONGKEY,
                                 A_MALFORMED, A_BITFLIP, A_REPLAY, A_UNKNOWN, A_BITFLIP };
    struct sockaddr_in sa;
    int s = udp_peer(host, port, &sa);
    if (s < 0) return 1;
    tapview_t t = { 0 };
    for (int w = 0; w < 600 && !(t.f = fopen(tap, "rb")); w++) msleep(100);
    if (!t.f) { perror(tap); return 1; }
    for (int w = 0; w < 600 && (tap_refresh(&t), t.n < 4); w++) msleep(100);
    if (t.n < 4) { fprintf(stderr, "vcsecoc: %s: the sender recorded no frames\n", tap); return 1; }
    FILE *lf = fopen(logpath, "wb");
    if (!lf) { perror(logpath); return 1; }
    printf("attacker: %d frames, one every %ld ms, reading the bus from %s\n", n, ms, tap);
    fflush(stdout);
    int sentk[A_N] = { 0 }, nbit = 0, nmal = 0, wk_uses = 0, rc = 0;
    cmac_t wk;
    memset(&wk, 0, sizeof(wk));
    for (int i = 0; i < n; i++) {
        tap_refresh(&t);
        int kind = rot[i % 10];
        const uint8_t *newest = t.fr[t.n - 1];
        frame_t f;
        if (frame_unpack(newest, FRAMELEN, &f)) { rc = 1; break; }
        uint8_t b[ATKMAX];
        memset(b, 0, sizeof(b));
        size_t len = FRAMELEN;
        unsigned param = 0;
        switch (kind) {
        case A_FORGE:                   /* the next freshness value, a guessed MAC */
        case A_WRONGKEY:                /* the next freshness value, a CMAC under the attacker's own key */
            f.fv++;
            if (f.id == ID_SPEED) { f.payload[0] = 0; f.payload[1] = 250; } else f.payload[0] = 100;
            if (kind == A_FORGE) {
                if (random_bytes(f.mac, MACLEN)) { rc = 1; break; }
            } else {
                if (wk_uses++ % 50 == 0) {      /* a fresh key every 50 frames */
                    uint8_t k[KEYLEN];
                    cmac_close(&wk);
                    if (random_bytes(k, KEYLEN) || cmac_open(&wk, "sw", k)) { rc = 1; break; }
                    memset(k, 0, sizeof(k));
                }
                if (frame_mac(&wk, &f, f.mac)) { rc = 1; break; }
            }
            frame_pack(&f, b);
            break;
        case A_BITFLIP:                 /* every bit position of the newest frame in turn */
            param = (unsigned)(nbit++ % NBITS);
            memcpy(b, newest, FRAMELEN);
            b[param / 8] ^= (uint8_t)(0x80 >> (param % 8));
            break;
        case A_REPLAY:                  /* an older recorded frame, unchanged */
            param = (unsigned)(rnd32() % (t.n - 1));
            memcpy(b, t.fr[param], FRAMELEN);
            param &= 0xffff;
            break;
        case A_MALFORMED:               /* five ways to break the frame format */
            param = (unsigned)(nmal++ % 5);
            memcpy(b, newest, FRAMELEN);
            if (param == 0) len = FRAMELEN - 1;                     /* one byte short */
            else if (param == 1) { len = FRAMELEN + 1; b[FRAMELEN] = (uint8_t)rnd32(); }  /* one byte long */
            else if (param == 2) b[0] = VER + 1;                    /* unknown version */
            else if (param == 3) b[3] = MAXPAY + 1;                 /* payload length 9 */
            else b[4 + MAXPAY - 1] = 1;                             /* an unused payload byte set */
            break;
        case A_UNKNOWN:                 /* a well-formed frame with a data id the receiver does not know */
            f.id = (uint16_t)(0x200 + rnd32() % 0x100);
            if (random_bytes(f.mac, MACLEN)) { rc = 1; break; }
            frame_pack(&f, b);
            break;
        }
        if (rc) break;
        if (sendto(s, b, len, 0, (struct sockaddr *)&sa, sizeof(sa)) != (ssize_t)len) { perror("sendto"); rc = 1; break; }
        uint8_t rec[ATKREC] = { (uint8_t)kind, (uint8_t)(param >> 8), (uint8_t)param, (uint8_t)len };
        memcpy(rec + 4, b, len);
        fwrite(rec, 1, ATKREC, lf);
        sentk[kind]++;
        if (i + 1 < n) msleep(ms);
    }
    fclose(lf);
    fclose(t.f);
    free(t.fr);
    cmac_close(&wk);
    close(s);
    printf("attacker: sent forge %d, wrongkey %d, bitflip %d (%d bit positions), replay %d, malformed %d, unknown id %d\n",
           sentk[A_FORGE], sentk[A_WRONGKEY], sentk[A_BITFLIP], nbit < NBITS ? nbit : NBITS,
           sentk[A_REPLAY], sentk[A_MALFORMED], sentk[A_UNKNOWN]);
    return rc;
}

int main(int argc, char *argv[])
{
    if (getenv("NO_COLOR")) GREEN = RED = YEL = OFF = "";
    const char *conf = getenv("QCRYPTO_CONF") ? getenv("QCRYPTO_CONF") : "./qcrypto.conf";
    int r = qcrypto_set_config_path(conf);
    r = r ? r : qcrypto_init(QCRYPTO_INIT_LAZY, NULL);
    if (r) { fprintf(stderr, "qcrypto_init(%s): %s\n", conf, qcrypto_strerror(r)); return 1; }
    int rc = 2;
    if (argc >= 2 && argc <= 3 && !strcmp(argv[1], "selftest")) rc = cmd_selftest(argc == 3 ? atoi(argv[2]) : 1000);
    else if (argc == 3 && !strcmp(argv[1], "keygen")) rc = cmd_keygen(argv[2]);
    else if ((argc == 7 || argc == 8) && !strcmp(argv[1], "send"))
        rc = cmd_send(argv[2], argv[3], argv[4], atoi(argv[5]), atol(argv[6]), argc == 8 ? argv[7] : NULL);
    else if (argc >= 4 && argc <= 7 && !strcmp(argv[1], "recv"))
        rc = cmd_recv(argv[2], argv[3], argc >= 5 ? atoi(argv[4]) : 5, argc >= 6 ? atoi(argv[5]) : 1, argc >= 7 ? argv[6] : NULL);
    else if ((argc == 4 || argc == 5) && !strcmp(argv[1], "score")) rc = cmd_score(argv[2], argv[3], argc == 5 ? argv[4] : NULL);
    else if (argc >= 7 && !strcmp(argv[1], "attack")) rc = cmd_attack(argv[2], argv[3], argv[4], atol(argv[5]), argc - 6, argv + 6);
    else if (argc == 8 && !strcmp(argv[1], "bench-send"))
        rc = cmd_bench_send(argv[2], argv[3], argv[4], atoi(argv[5]), atol(argv[6]), argv[7]);
    else if (argc == 6 && !strcmp(argv[1], "bench-recv")) rc = cmd_bench_recv(argv[2], argv[3], atoi(argv[4]), argv[5]);
    else if (argc == 8 && !strcmp(argv[1], "campaign"))
        rc = cmd_campaign(argv[2], argv[3], argv[4], atol(argv[5]), atoi(argv[6]), argv[7]);
    else fprintf(stderr, "usage: %s selftest [N] | keygen KEYFILE | send KEYFILE HOST PORT COUNT MS [TAPFILE]\n"
                         "       | recv KEYFILE PORT [IDLE_S [EVERY [VERDICTS]]] | score TAPFILE VERDICTS [ATTACKS]\n"
                         "       | attack HOST PORT TAPFILE MS forge|wrongkey|bitflip|replay|all...\n"
                         "       | bench-send KEYFILE HOST PORT COUNT PERIOD_US TAPFILE\n"
                         "       | bench-recv KEYFILE PORT IDLE_S VERDICTS | campaign HOST PORT TAPFILE MS N ATTACKS\n", argv[0]);
    qcrypto_uninit();
    return rc;
}
