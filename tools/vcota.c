/*
 * vcota - an over-the-air (OTA) update use case on top of the standard qcrypto API.
 *
 * A build server seals an update image. The ECU verifies and decrypts it.
 * The demo configuration prefers the virtual device for AES on "hw" but
 * also permits software at cold start. VCRYPTO_REQUIRE_DEVICE=1 requires
 * the vcrypto AES provider before the installer creates OUT.part.
 *     tag "hw"  -> prefer qcrypto-vcrypto.so for AES-256-CBC
 *     tag "sw"  -> qcrypto-openssl-3.so (HMAC-SHA256, SHA-256, and the build server's encryption)
 *
 *   vcota keygen KEYS                  64 random bytes: AES-256 key + HMAC key
 *   vcota seal KEYS IMAGE SEALED       build server: encrypt (sw), then MAC
 *   vcota install KEYS SEALED OUT      ECU: verify MAC first, then decrypt (hw) to OUT.part,
 *                                      rename to OUT only when everything succeeded
 *   vcota sha256 FILE                  digest for comparing image and installed result
 *
 * VCOTA_FLASH_MS=N pauses N ms after every 2 MiB (simulated flash writes), so the
 * driver-crash demo can kill the driver while an install is in progress.
 *
 * Sealed format (encrypt-then-MAC):
 *     "VCOTA1\0\0" | u64 image length (LE) | IV (16) | AES-256-CBC(PKCS#7) ciphertext | HMAC-SHA256 (32)
 * The HMAC covers everything before it. Nothing is decrypted before the HMAC
 * has been checked, and a failed install never leaves a partial OUT behind.
 * The decrypt pass reads the file a second time, so it computes the HMAC again
 * over exactly the bytes it decrypts: if the file was changed between the two
 * passes, OUT.part is deleted and OUT never appears.
 *
 * This is a demo of the crypto path, not a complete OTA system: real systems
 * also sign the manifest with an asymmetric key, protect against rollback,
 * and keep the keys in a secure element.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include <qcrypto/qcrypto.h>
#include <qcrypto/qcrypto_error.h>
#include <qcrypto/qcrypto_keys.h>
#include "vcprovider.h"
#include "vcota2.h"

#define CHUNK   (64 * 1024)
#define HDRLEN  32
#define MACLEN  32
#define MiB     (1024 * 1024)
static const char MAGIC[8] = "VCOTA1\0";

static int die(const char *what, int r)
{
    fprintf(stderr, "vcota: %s: %s\n", what, r ? qcrypto_strerror(r) : strerror(errno));
    return 1;
}

static int load_keys(const char *path, uint8_t k[64])
{
    FILE *f = fopen(path, "rb");
    if (!f) return die(path, 0);
    size_t n = fread(k, 1, 64, f);
    fclose(f);
    if (n != 64) { fprintf(stderr, "vcota: %s: need 64 key bytes\n", path); return 1; }
    return 0;
}

static int random_bytes(uint8_t *b, size_t n)
{
    int fd = open("/dev/random", O_RDONLY);
    if (fd < 0) return die("/dev/random", 0);
    size_t got = 0;
    while (got < n) {
        ssize_t r = read(fd, b + got, n - got);
        if (r <= 0) { close(fd); return die("/dev/random", 0); }
        got += (size_t)r;
    }
    close(fd);
    return 0;
}

/* a qcrypto key object for raw key bytes, from the provider behind `tag` */
typedef struct { qcrypto_ctx_t *kctx; qcrypto_key_t *key; } key_t_;
static int key_open(key_t_ *k, const char *tag, const uint8_t *bytes, size_t n)
{
    memset(k, 0, sizeof(*k));
    int r = qcrypto_keygen_request("symmetric", tag, 0, &k->kctx);
    if (!r) r = qcrypto_key_from_mem(k->kctx, &k->key, bytes, n);
    return r;
}
static void key_close(key_t_ *k)
{
    if (k->key) qcrypto_release_key(k->key);
    if (k->kctx) qcrypto_release_ctx(k->kctx);
}

static int ct_equal(const uint8_t *a, const uint8_t *b, size_t n)
{
    uint8_t d = 0;
    for (size_t i = 0; i < n; i++) d |= (uint8_t)(a[i] ^ b[i]);
    return d == 0;
}

static void put64(uint8_t *p, uint64_t v) { for (int i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (8 * i)); }
static uint64_t get64(const uint8_t *p) { uint64_t v = 0; for (int i = 7; i >= 0; i--) v = (v << 8) | p[i]; return v; }

static int cmd_keygen(const char *path)
{
    uint8_t k[64];
    if (random_bytes(k, sizeof(k))) return 1;
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) return die(path, 0);
    int ok = write(fd, k, sizeof(k)) == (ssize_t)sizeof(k);
    close(fd);
    memset(k, 0, sizeof(k));
    if (!ok) return die(path, 0);
    printf("wrote %s (AES-256 key + HMAC-SHA256 key, mode 0600)\n", path);
    return 0;
}

static int cmd_seal(const char *keys, const char *in, const char *out)
{
    static uint8_t buf[CHUNK], ct[CHUNK + 16];
    uint8_t k[64], hdr[HDRLEN], mac[MACLEN];
    if (load_keys(keys, k)) return 1;
    FILE *fi = fopen(in, "rb"), *fo = fi ? fopen(out, "wb") : NULL;
    if (!fi || !fo) { if (fi) fclose(fi); return die(fi ? out : in, 0); }
    struct stat st;
    if (fstat(fileno(fi), &st)) return die(in, 0);

    memcpy(hdr, MAGIC, 8);
    put64(hdr + 8, (uint64_t)st.st_size);
    if (random_bytes(hdr + 16, 16)) return 1;

    key_t_ ek, mk;
    qcrypto_ctx_t *c = NULL, *m = NULL;
    int r = key_open(&ek, "sw", k, 32);
    if (!r) r = key_open(&mk, "sw", k + 32, 32);
    if (!r) r = qcrypto_cipher_request("aes-256-cbc", "sw", 0, &c);
    if (!r) r = qcrypto_mac_request("hmac-sha256", "sw", 0, &m);
    qcrypto_cipher_args_t a = { .action = QCRYPTO_CIPHER_ENCRYPT, .iv = hdr + 16, .ivsize = 16,
                                .padding = QCRYPTO_CIPHER_PADDING_PKCS7 };
    if (!r) r = qcrypto_cipher_init(c, ek.key, &a);
    if (!r) r = qcrypto_mac_init(m, mk.key);
    if (!r) r = qcrypto_mac_update(m, hdr, HDRLEN);
    if (r) return die("seal setup", r);
    fwrite(hdr, 1, HDRLEN, fo);
    size_t n, o;
    while ((n = fread(buf, 1, sizeof(buf), fi)) > 0) {
        o = sizeof(ct);
        if ((r = qcrypto_cipher_encrypt(c, buf, n, ct, &o))) return die("encrypt", r);
        if ((r = qcrypto_mac_update(m, ct, o))) return die("seal hmac", r);
        fwrite(ct, 1, o, fo);
    }
    if (ferror(fi)) return die(in, 0);
    o = sizeof(ct);
    if ((r = qcrypto_cipher_final(c, ct, &o))) return die("encrypt final", r);
    if ((r = qcrypto_mac_update(m, ct, o))) return die("seal hmac", r);
    fwrite(ct, 1, o, fo);
    size_t ml = sizeof(mac);
    if ((r = qcrypto_mac_final(m, mac, &ml)) || ml != MACLEN) return die("hmac", r ? r : QCRYPTO_R_ALG_ERROR);
    fwrite(mac, 1, MACLEN, fo);
    int bad = ferror(fo);
    fclose(fi);
    if (fclose(fo) || bad) return die(out, 0);
    qcrypto_release_ctx(c); qcrypto_release_ctx(m);
    key_close(&ek); key_close(&mk);
    memset(k, 0, sizeof(k));
    printf("sealed %s -> %s: %lld bytes, AES-256-CBC + HMAC-SHA256 (tag sw)\n",
           in, out, (long long)st.st_size);
    return 0;
}

static int cmd_install(const char *keys, const char *in, const char *out)
{
    static uint8_t buf[CHUNK], pt[CHUNK + 16];
    uint8_t k[64], hdr[HDRLEN], mac[MACLEN], want[MACLEN];
    char part[1024];
    if (load_keys(keys, k)) return 1;
    FILE *fi = fopen(in, "rb");
    if (!fi) return die(in, 0);
    struct stat st;
    if (fstat(fileno(fi), &st)) return die(in, 0);
    if (st.st_size < HDRLEN + 16 + MACLEN || fread(hdr, 1, HDRLEN, fi) != HDRLEN || memcmp(hdr, MAGIC, 8)) {
        fprintf(stderr, "vcota: %s: not a sealed update\n", in);
        return 1;
    }
    uint64_t body = (uint64_t)st.st_size - HDRLEN - MACLEN, imglen = get64(hdr + 8);
    if (body % 16 || imglen >= body || body - imglen > 16) {   /* PKCS#7 adds 1..16 bytes */
        fprintf(stderr, "vcota: %s: inconsistent lengths\n", in);
        return 1;
    }

    /* 1. authenticate everything before decrypting anything */
    key_t_ mk, dk;
    qcrypto_ctx_t *m = NULL, *c = NULL, *m2 = NULL;
    int r = key_open(&mk, "sw", k + 32, 32);
    if (!r) r = qcrypto_mac_request("hmac-sha256", "sw", 0, &m);
    if (!r) r = qcrypto_mac_init(m, mk.key);
    if (!r) r = qcrypto_mac_update(m, hdr, HDRLEN);
    if (r) return die("hmac setup", r);
    for (uint64_t left = body; left; ) {
        size_t n = left < sizeof(buf) ? (size_t)left : sizeof(buf);
        if (fread(buf, 1, n, fi) != n) return die(in, 0);
        if ((r = qcrypto_mac_update(m, buf, n))) return die("verify hmac", r);
        left -= n;
    }
    size_t ml = sizeof(want);
    if (fread(mac, 1, MACLEN, fi) != MACLEN || (r = qcrypto_mac_final(m, want, &ml))) return die("hmac", r);
    if (ml != MACLEN || !ct_equal(mac, want, MACLEN)) {
        printf("REJECTED: authentication failed, the image was modified. Nothing was written.\n");
        return 2;
    }
    printf("authenticated: HMAC-SHA256 ok (tag sw), %llu-byte image\n", (unsigned long long)imglen);
    fflush(stdout);

    /* 2. decrypt on the device into OUT.part */
    int plen = snprintf(part, sizeof(part), "%s.part", out);
    if (plen < 0 || (size_t)plen >= sizeof(part)) return die("output path too long", QCRYPTO_R_EINVAL);
    r = vc_request_aes("aes-256-cbc", "hw", &c);
    if (!r) r = key_open(&dk, "hw", k, 32);
    qcrypto_cipher_args_t a = { .action = QCRYPTO_CIPHER_DECRYPT, .iv = hdr + 16, .ivsize = 16,
                                .padding = QCRYPTO_CIPHER_PADDING_PKCS7 };
    if (!r) r = qcrypto_cipher_init(c, dk.key, &a);
    /* the second pass is authenticated again: these are the bytes that get decrypted */
    if (!r) r = qcrypto_mac_request("hmac-sha256", "sw", 0, &m2);
    if (!r) r = qcrypto_mac_init(m2, mk.key);
    if (!r) r = qcrypto_mac_update(m2, hdr, HDRLEN);
    if (r) return die("decrypt setup (is devc-vcrypto running?)", r);
    FILE *fo = fopen(part, "wb");
    if (!fo) return die(part, 0);
    printf("decrypting on %s (tag hw)\n", qcrypto_plugin_name(c));
    fflush(stdout);
    if (fseek(fi, HDRLEN, SEEK_SET)) r = -1;
    uint64_t done = 0, next = 2 * MiB;
    /* VCOTA_FLASH_MS: simulated flash write time per 2 MiB, so that a demo can
       kill the driver while the install is still in progress */
    long flash_ms = getenv("VCOTA_FLASH_MS") ? atol(getenv("VCOTA_FLASH_MS")) : 0;
    size_t o;
    for (uint64_t left = body; left && !r; ) {
        size_t n = left < sizeof(buf) ? (size_t)left : sizeof(buf);
        if (fread(buf, 1, n, fi) != n) { r = -1; break; }
        if ((r = qcrypto_mac_update(m2, buf, n))) break;
        o = sizeof(pt);
        if ((r = qcrypto_cipher_decrypt(c, buf, n, pt, &o))) break;
        fwrite(pt, 1, o, fo);
        left -= n;
        done += o;
        if (done >= next) {
            printf("  %3llu MiB decrypted\n", (unsigned long long)(done / MiB));
            fflush(stdout);
            next += 2 * MiB;
            if (flash_ms) usleep((useconds_t)flash_ms * 1000);
        }
    }
    if (!r) {
        o = sizeof(pt);
        r = qcrypto_cipher_final(c, pt, &o);
        if (!r) { fwrite(pt, 1, o, fo); done += o; }
    }
    int changed = 0;
    if (!r) {
        uint8_t mac2[MACLEN], want2[MACLEN];
        size_t ml2 = sizeof(want2);
        if (fread(mac2, 1, MACLEN, fi) != MACLEN || (r = qcrypto_mac_final(m2, want2, &ml2))) { if (!r) r = -1; }
        else changed = ml2 != MACLEN || !ct_equal(mac2, want2, MACLEN) || !ct_equal(mac2, mac, MACLEN);
    }
    /* the image must be on stable storage before it gets its real name */
    int bad = ferror(fo) || fflush(fo) || fsync(fileno(fo));
    fclose(fi);
    if (changed) {
        fclose(fo);
        unlink(part);
        printf("REJECTED: the file changed after it was authenticated. %s removed, nothing installed.\n", part);
        return 2;
    }
    if (fclose(fo) || bad || r || done != imglen) {
        unlink(part);
        fprintf(stderr, "vcota: install failed (%s), %s removed\n", r > 0 ? qcrypto_strerror(r) : "I/O", part);
        return 1;
    }
    /* 3. only a complete, verified image gets the real name */
    if (rename(part, out)) { unlink(part); return die(out, 0); }
    qcrypto_release_ctx(c); qcrypto_release_ctx(m); qcrypto_release_ctx(m2);
    key_close(&dk); key_close(&mk);
    memset(k, 0, sizeof(k));
    printf("installed %s: %llu bytes\n", out, (unsigned long long)done);
    return 0;
}

static int cmd_sha256(const char *path)
{
    static uint8_t buf[CHUNK];
    qcrypto_ctx_t *d = NULL;
    int r = qcrypto_digest_request("sha256", "sw", 0, &d);
    if (!r) r = qcrypto_digest_init(d);
    if (r) return die("sha256", r);
    FILE *f = fopen(path, "rb");
    if (!f) return die(path, 0);
    size_t n;
    while ((n = fread(buf, 1, sizeof(buf), f)) > 0) {
        r = qcrypto_digest_update(d, buf, n);
        if (r) return die("sha256 update", r);
    }
    if (ferror(f)) return die(path, 0);
    fclose(f);
    uint8_t h[32];
    size_t hl = sizeof(h);
    if ((r = qcrypto_digest_final(d, h, &hl)) || hl != sizeof(h)) return die("sha256", r ? r : QCRYPTO_R_ALG_ERROR);
    for (size_t i = 0; i < hl; i++) printf("%02x", h[i]);
    printf("  %s\n", path);
    qcrypto_release_ctx(d);
    return 0;
}

int main(int argc, char *argv[])
{
    if (argc == 5 && (!strcmp(argv[1], "seal2") || !strcmp(argv[1], "install2")))
        return vcota2_run(!strcmp(argv[1], "seal2"), argv[2], argv[3], argv[4]);
    const char *conf = getenv("QCRYPTO_CONF") ? getenv("QCRYPTO_CONF") : "./qcrypto.conf";
    int r = qcrypto_set_config_path(conf);
    r = r ? r : qcrypto_init(QCRYPTO_INIT_LAZY, NULL);
    if (r) { fprintf(stderr, "qcrypto_init(%s): %s\n", conf, qcrypto_strerror(r)); return 1; }
    int rc = 2;
    if (argc == 3 && !strcmp(argv[1], "keygen")) rc = cmd_keygen(argv[2]);
    else if (argc == 5 && !strcmp(argv[1], "seal")) rc = cmd_seal(argv[2], argv[3], argv[4]);
    else if (argc == 5 && !strcmp(argv[1], "install")) rc = cmd_install(argv[2], argv[3], argv[4]);
    else if (argc == 3 && !strcmp(argv[1], "sha256")) rc = cmd_sha256(argv[2]);
    else fprintf(stderr, "usage: %s keygen KEYS | seal[2] KEYS IMAGE SEALED | install[2] KEYS SEALED OUT | sha256 FILE\n", argv[0]);
    qcrypto_uninit();
    return rc;
}
