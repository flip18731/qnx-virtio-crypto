/* SPDX-License-Identifier: Apache-2.0
 * VCOTA2: a bounded, authenticated snapshot and two independent QNX resource
 * managers. No device output is published until the staged file is read back.
 * Header: magic[8], length LE64, IV[16], SHA256(image)[32].
 * Then SHA256 per padded plaintext chunk, CBC ciphertext, HMAC-SHA256 of all
 * preceding bytes. One CBC stream. Replay uses the preceding ciphertext as IV.
 */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include "../include/vcrypto.h"
#include "vcota2.h"

#define UNIT (32u * 1024u)
#define LIMIT (64u * 1024u * 1024u)
#define HEADER 64u
#define HASH 32u
#define BLOCK 16u
static const unsigned char magic[8] = "VCOTA2\0";
typedef unsigned char byte;
typedef struct {
    const char *path;
    int fd;
    uint64_t sid;
    vcrypto_identity_t id;
    int isolated;
    unsigned long reqs, bytes;  /* requests dispatched to this device (cost, not time) */
    uint64_t sent, waited;      /* last request: dispatch time and how long it took (us) */
} lane;

static size_t padded(size_t n) { return n + BLOCK - n % BLOCK; }
static size_t chunks(size_t n) { return (padded(n) + UNIT - 1) / UNIT; }
static size_t package_size(size_t n) { return HEADER + chunks(n)*HASH + padded(n) + HASH; }
static size_t portion(size_t n) { return n < UNIT ? n : UNIT; }
static int same(const byte *a, const byte *b, size_t n) { return CRYPTO_memcmp(a,b,n) == 0; }

static int digest(const byte *data, size_t len, byte out[HASH])
{
    unsigned n = 0;
    return EVP_Digest(data, len, out, &n, EVP_sha256(), NULL) == 1 && n == HASH;
}

static int mac(const byte *key, const byte *data, size_t len, byte out[HASH])
{
    unsigned n = 0;
    return HMAC(EVP_sha256(), key+32, 32, data, len, out, &n) && n == HASH;
}

/* Encryption for sealing and independent adjudication only. Never use
 * software output as a replacement for missing or incorrect device output. */
static int software(int encrypt, const byte *key, const byte *iv,
                    const byte *src, size_t len, byte *dst)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int n = 0, tail = 0;
    byte end[BLOCK];
    int ok = ctx && EVP_CipherInit_ex(ctx, EVP_aes_256_cbc(), NULL, key, iv, encrypt) &&
             EVP_CIPHER_CTX_set_padding(ctx, 0) &&
             EVP_CipherUpdate(ctx, dst, &n, src, (int)len) && n == (int)len &&
             EVP_CipherFinal_ex(ctx, end, &tail) && !tail;
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

static int build(byte *pkg, size_t len, const byte *key)
{
    byte *data = pkg + HEADER + HASH * chunks(len);
    memcpy(pkg, magic, 8);
    for (unsigned i = 0; i < 8; ++i) pkg[8+i] = (byte)((uint64_t)len >> (8*i));
    if (RAND_bytes(pkg+16, BLOCK) != 1 || !digest(data, len, pkg+32)) return 0;
    size_t body = padded(len);
    memset(data+len, (int)(body-len), body-len);
    for (size_t off = 0; off < body; off += UNIT)
        if (!digest(data+off, portion(body-off), pkg+HEADER+(off/UNIT)*HASH)) return 0;
    return software(1, key, pkg+16, data, body, data) &&
           mac(key, pkg, package_size(len)-HASH, data+body);
}

static int authenticated(const byte *pkg, size_t size, const byte *key, size_t *len)
{
    byte tag[HASH];
    if (size < package_size(0) || !same(pkg,magic,8) ||
        !mac(key, pkg, size-HASH, tag) || !same(tag, pkg+size-HASH, HASH)) return 0;
    uint64_t n = 0;
    for (int i = 7; i >= 0; --i) n = (n<<8) | pkg[8+i];
    if (n > LIMIT || package_size((size_t)n) != size) return 0;
    *len = (size_t)n;
    return 1;
}

static void drop(lane *d)
{
    if (d->fd < 0) return;
    devctl(d->fd, DCMD_VCRYPTO_SESSION_DESTROY, &d->sid, sizeof(d->sid), NULL);
    close(d->fd);
    d->fd = -1;
}

static int connect_lane(lane *d, const byte *key)
{
    int fd = open(d->path, O_RDWR | O_CLOEXEC);
    if (fd < 0) return 0;
    vcrypto_identity_t id = {0};
    if (devctl(fd, DCMD_VCRYPTO_IDENTITY, &id, sizeof(id), NULL) != EOK ||
        !id.startup_passed || (id.bus != VCRYPTO_BUS_MMIO && id.bus != VCRYPTO_BUS_PCI) ||
        (d->id.bus && (d->id.bus != id.bus || d->id.address != id.address))) {
        close(fd);
        return 0;
    }
    vcrypto_session_t s = {.algo=VCRYPTO_CIPHER_AES_CBC, .op=VCRYPTO_OP_DECRYPT, .keylen=32};
    memcpy(s.key, key, 32);
    int rc = devctl(fd, DCMD_VCRYPTO_SESSION_CREATE, &s, sizeof(s), NULL);
    OPENSSL_cleanse(s.key, sizeof(s.key));
    if (rc != EOK) { close(fd); return 0; }
    d->id = id;
    d->sid = s.session_id;
    d->fd = fd;
    return 1;
}

static uint64_t micros(void);

static int request(lane *d, const byte *iv, const byte *src, size_t n, byte *dst)
{
    vcrypto_cipher_hdr_t h = {.session_id=d->sid, .ivlen=BLOCK, .len=(uint32_t)n, .status=-1};
    iov_t send[3], reply[2];
    SETIOV(&send[0], &h, sizeof(h));
    SETIOV(&send[1], (void *)iv, BLOCK);
    SETIOV(&send[2], (void *)src, n);
    SETIOV(&reply[0], &h, sizeof(h));
    SETIOV(&reply[1], dst, n);
    d->reqs++;
    d->bytes += n;
    d->sent = micros();
    int rc = devctlv(d->fd, DCMD_VCRYPTO_CIPHER, 3, 2, send, reply, NULL);
    d->waited = micros() - d->sent;
    if (rc != EOK) return rc;
    return h.status == 0 && h.len == n && h.session_id == d->sid ? EOK : EIO;
}

static uint64_t micros(void)
{
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t)) return 0;
    return (uint64_t)t.tv_sec*1000000u + t.tv_nsec/1000u;
}

/* A request the driver gave up on after its device timeout: say how long it waited. */
static void note_timeout(const lane *d, int rc, unsigned chunk)
{
    if (rc == ETIMEDOUT)
        printf("TIMEOUT lane=%s chunk=%u waited_us=%llu\n", d->path, chunk, (unsigned long long)d->waited);
}

static int recover(lane *d, int rc, uint64_t start, const byte *key, const byte *iv, const byte *src, size_t n,
                 byte *dst, const byte *hash, unsigned chunk, unsigned *recoveries)
{
    if (rc != EBADF && rc != ESRCH && rc != ENOENT && rc != EIO && rc != ETIMEDOUT) return 0;
    note_timeout(d, rc, chunk);
    drop(d);
    for (unsigned i = 0; i < 300; ++i) {
        if (connect_lane(d,key)) break;
        usleep(10000);
    }
    byte check[HASH];
    if (d->fd < 0 || request(d,iv,src,n,dst) != EOK ||
        !digest(dst,n,check) || !same(check,hash,HASH)) return 0;
    ++*recoveries;
    if (start) printf("RECOVER lane=%s chunk=%u us=%llu\n", d->path, chunk,
                      (unsigned long long)(micros()-start));
    else printf("RECOVER lane=%s chunk=%u\n", d->path, chunk);
    return 1;
}

static void cost(const char *strategy, const lane dev[2])
{
    printf("COST strategy=%s requests_a=%lu requests_b=%lu bytes_a=%lu bytes_b=%lu\n", strategy,
           dev[0].reqs, dev[1].reqs, dev[0].bytes, dev[1].bytes);
}

/* Accept one device answer for a chunk only if it matches the authenticated
 * chunk digest. Returns 1 when result holds a verified answer. */
static int verified(const byte *result, size_t n, const byte *want)
{
    byte h[HASH];
    return digest(result,n,h) && same(h,want,HASH);
}

static int put(FILE *stage, const byte *result, size_t n, size_t off, size_t len, size_t body)
{
    size_t take = portion(len-off);
    for (size_t i = take; i < n; ++i) if (result[i] != body-len) return 0;
    return fwrite(result,1,take,stage) == take;
}

/* Strategy "single": one device. A lost connection is retried on the same
 * device after its driver restarts; a wrong answer has no second source. */
static int restore_single(FILE *stage, const byte *pkg, size_t len, const byte *key)
{
    lane dev[2] = {{.path="/dev/vcrypto-a",.fd=-1}, {.path="/dev/vcrypto-b",.fd=-1}};
    byte answer[UNIT];
    unsigned recoveries = 0;
    int ok = 0;
    if (!connect_lane(&dev[0],key)) { puts("REFUSE need one startup-checked device"); goto done; }
    const byte *data = pkg + HEADER + chunks(len)*HASH;
    size_t body = padded(len);
    for (size_t off = 0; off < body; off += UNIT) {
        unsigned chunk = (unsigned)(off/UNIT)+1;
        size_t n = portion(body-off);
        const byte *iv = off ? data+off-BLOCK : pkg+16, *want = pkg+HEADER+(chunk-1)*HASH;
        int rc = request(&dev[0],iv,data+off,n,answer);
        if (rc && !recover(&dev[0],rc,micros(),key,iv,data+off,n,answer,want,chunk,&recoveries)) {
            printf("REFUSE device=A chunk=%u\n",chunk); goto done;
        }
        if (!verified(answer,n,want)) { printf("REFUSE chunk=%u digest mismatch, no second device\n",chunk); goto done; }
        if (!put(stage,answer,n,off,len,body)) goto done;
    }
    printf("VERIFIED pid=%d chunks=%zu recoveries=%u\n",(int)getpid(),chunks(len),recoveries);
    ok = 1;
done:
    cost("single",dev);
    drop(&dev[0]);
    OPENSSL_cleanse(answer, sizeof(answer));
    return ok;
}

/* Strategy "standby": A computes, B is asked only when A fails or its answer
 * does not match the authenticated chunk digest. No waiting for A to restart. */
/* Strategy "adaptive": standby, but when B also fails or answers wrongly, B is
 * isolated and A gets one bounded recovery (wait for its restart, up to 3 s);
 * the chunk is accepted only if it matches the authenticated digest. */
static int restore_standby(FILE *stage, const byte *pkg, size_t len, const byte *key, int adaptive)
{
    lane dev[2] = {{.path="/dev/vcrypto-a",.fd=-1}, {.path="/dev/vcrypto-b",.fd=-1}};
    byte answer[UNIT];
    unsigned takeovers = 0, isolations = 0, recoveries = 0;
    int ok = 0, a_up = 1;
    if (!connect_lane(&dev[0],key) || !connect_lane(&dev[1],key) ||
        dev[0].id.bus != dev[1].id.bus || dev[0].id.address == dev[1].id.address) {
        puts("REFUSE need two distinct startup-checked devices"); goto done;
    }
    const byte *data = pkg + HEADER + chunks(len)*HASH;
    size_t body = padded(len);
    for (size_t off = 0; off < body; off += UNIT) {
        unsigned chunk = (unsigned)(off/UNIT)+1;
        size_t n = portion(body-off);
        const byte *iv = off ? data+off-BLOCK : pkg+16, *want = pkg+HEADER+(chunk-1)*HASH;
        /* A restarted driver on A is used again once it answers; one try, no sleep. */
        if (!a_up && !dev[0].isolated && connect_lane(&dev[0],key)) a_up = 1;
        int good = 0;
        if (a_up && !dev[0].isolated) {
            int rc = request(&dev[0],iv,data+off,n,answer);
            if (rc) { note_timeout(&dev[0], rc, chunk); drop(&dev[0]); a_up = 0;
                      printf("TAKEOVER chunk=%u reason=A-error\n",chunk); }
            else if (verified(answer,n,want)) good = 1;
            else { dev[0].isolated = 1; drop(&dev[0]); isolations++;
                   printf("ISOLATE lane=A chunk=%u reason=digest\n",chunk); }
        }
        if (!good) {
            takeovers++;
            int rb = dev[1].isolated ? EIO : request(&dev[1],iv,data+off,n,answer);
            if (!rb && verified(answer,n,want)) good = 1;
            else if (!adaptive) {
                if (rb) printf("REFUSE device=B chunk=%u\n",chunk);
                else printf("REFUSE chunk=%u digest mismatch on both devices\n",chunk);
                goto done;
            } else {
                if (!dev[1].isolated) {
                    dev[1].isolated = 1; drop(&dev[1]); isolations++;
                    printf("ISOLATE lane=B chunk=%u reason=%s\n",chunk, rb ? "error" : "digest");
                }
                if (dev[0].isolated ||
                    !recover(&dev[0],EIO,0,key,iv,data+off,n,answer,want,chunk,&recoveries)) {
                    printf("REFUSE chunk=%u no device produced a verified answer\n",chunk); goto done;
                }
                a_up = 1;
            }
        }
        if (!put(stage,answer,n,off,len,body)) goto done;
    }
    if (adaptive) printf("VERIFIED pid=%d chunks=%zu takeovers=%u isolations=%u recoveries=%u\n",
                         (int)getpid(),chunks(len),takeovers,isolations,recoveries);
    else printf("VERIFIED pid=%d chunks=%zu takeovers=%u isolations=%u\n",(int)getpid(),chunks(len),takeovers,isolations);
    ok = 1;
done:
    cost(adaptive ? "adaptive" : "standby",dev);
    drop(&dev[0]);
    drop(&dev[1]);
    OPENSSL_cleanse(answer, sizeof(answer));
    return ok;
}

static int restore_dual(FILE *stage, const byte *pkg, size_t len, const byte *key);

/* VCOTA2_STRATEGY selects how device answers are obtained: dual (default,
 * both devices compute every chunk), standby, adaptive or single. See docs/STRATEGY.md. */
static int restore(FILE *stage, const byte *pkg, size_t len, const byte *key)
{
    const char *s = getenv("VCOTA2_STRATEGY");
    if (!s || !strcmp(s,"dual")) return restore_dual(stage,pkg,len,key);
    if (!strcmp(s,"standby")) return restore_standby(stage,pkg,len,key,0);
    if (!strcmp(s,"adaptive")) return restore_standby(stage,pkg,len,key,1);
    if (!strcmp(s,"single")) return restore_single(stage,pkg,len,key);
    puts("REFUSE VCOTA2_STRATEGY must be dual, standby, adaptive or single");
    return 0;
}

static int restore_dual(FILE *stage, const byte *pkg, size_t len, const byte *key)
{
    lane dev[2] = {{.path="/dev/vcrypto-a",.fd=-1}, {.path="/dev/vcrypto-b",.fd=-1}};
    byte answer[2][UNIT], ref[UNIT], hash[HASH];
    unsigned recoveries = 0, repairs = 0, dual = 0;
    int ok = 0;
    if (!connect_lane(&dev[0],key) || !connect_lane(&dev[1],key) ||
        dev[0].id.bus != dev[1].id.bus || dev[0].id.address == dev[1].id.address) {
        puts("REFUSE need two distinct startup-checked devices");
        goto done;
    }
    printf("PAIR pid=%d bus=%u A=0x%llx B=0x%llx\n", (int)getpid(), dev[0].id.bus,
           (unsigned long long)dev[0].id.address, (unsigned long long)dev[1].id.address);
    const byte *data = pkg + HEADER + chunks(len)*HASH;
    size_t body = padded(len);
    for (size_t off = 0; off < body; off += UNIT) {
        unsigned chunk = (unsigned)(off/UNIT)+1;
        size_t n = portion(body-off);
        const byte *iv = off ? data+off-BLOCK : pkg+16;
        const byte *want = pkg+HEADER+(chunk-1)*HASH;
        int status[2] = {0,0};
        uint64_t start[2] = {0,0};
        /* Dispatch to the other device before waiting for a replacement.
         * Keep both replies private until the chunk has been adjudicated. */
        for (int i = 0; i < 2; ++i) {
            if (dev[i].isolated) continue;
            status[i] = request(&dev[i],iv,data+off,n,answer[i]);
            if (status[i]) start[i] = micros();
        }
        for (int i = 0; i < 2; ++i) {
            if (status[i] && !recover(&dev[i],status[i],start[i],key,iv,data+off,n,answer[i],want,chunk,&recoveries)) {
                printf("REFUSE device=%c chunk=%u\n",'A'+i,chunk);
                goto done;
            }
        }
        int use = dev[0].isolated || (status[0] && !dev[1].isolated && !status[1]) ? 1 : 0;
        if (!dev[0].isolated && !dev[1].isolated) {
            dual++;
            if (!same(answer[0],answer[1],n)) {
                if (!software(0,key,iv,data+off,n,ref) ||
                    !digest(ref,n,hash) || !same(hash,want,HASH)) goto done;
                int a = same(answer[0],ref,n), b = same(answer[1],ref,n);
                if (a == b) { puts("REFUSE no unique device matches reference"); goto done; }
                use = a ? 0 : 1;
                dev[1-use].isolated = 1;
                drop(&dev[1-use]);
                printf("ISOLATE lane=%c chunk=%u reference=verified\n",'A'+1-use,chunk);
                /* Require a fresh device reply for this chunk. */
                if (request(&dev[use],iv,data+off,n,answer[use]) != EOK ||
                    !same(answer[use],ref,n)) {
                    printf("REFUSE repair lane=%c chunk=%u\n",'A'+use,chunk);
                    goto done;
                }
                ++repairs;
                printf("REPAIR lane=%c chunk=%u bytes=%zu\n",'A'+use,chunk,n);
            }
        }
        byte *result = answer[use];
        if (!digest(result,n,hash) || !same(hash,want,HASH)) {
            printf("REFUSE chunk=%u digest mismatch\n",chunk);
            goto done;
        }
        size_t take = portion(len-off);
        for (size_t i = take; i < n; ++i) if (result[i] != body-len) goto done;
        if (fwrite(result,1,take,stage) != take) goto done;
    }
    printf("VERIFIED pid=%d chunks=%zu dual=%u recoveries=%u repairs=%u\n",
           (int)getpid(), chunks(len), dual, recoveries, repairs);
    ok = 1;
done:
    if (getenv("VCOTA2_STRATEGY")) cost("dual",dev);
    drop(&dev[0]);
    drop(&dev[1]);
    OPENSSL_cleanse(answer, sizeof(answer));
    OPENSSL_cleanse(ref, sizeof(ref));
    return ok;
}

static int readback(FILE *stage, size_t len, const byte *want)
{
    byte buf[UNIT], got[HASH];
    unsigned n = 0;
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    int ok = ctx && !fseek(stage,0,SEEK_SET) && EVP_DigestInit_ex(ctx,EVP_sha256(),NULL);
    while (ok && len) {
        size_t count = portion(len);
        ok = fread(buf,1,count,stage) == count && EVP_DigestUpdate(ctx,buf,count);
        len -= count;
    }
    ok = ok && fgetc(stage) == EOF && !ferror(stage) &&
         EVP_DigestFinal_ex(ctx,got,&n) && n == HASH && same(got,want,HASH);
    OPENSSL_cleanse(buf, sizeof(buf));
    EVP_MD_CTX_free(ctx);
    return ok;
}

int vcota2_run(int seal, const char *keyfile, const char *source, const char *target)
{
    int rc = 1, staged = 0;
    byte key[64], *pkg = NULL;
    char part[1024];
    struct stat st;
    size_t size = 0, len = 0;
    FILE *stage = NULL, *in = fopen(keyfile,"rb");
    if (!strcmp(target,keyfile) || !strcmp(target,source) || !in ||
        fread(key,1,64,in) != 64 || fgetc(in) != EOF || ferror(in)) goto done;
    fclose(in);
    in = fopen(source,"rb");
    if (!in || fstat(fileno(in),&st) || st.st_size < 0 ||
        (uint64_t)st.st_size > (seal ? LIMIT : package_size(LIMIT))) goto done;
    len = (size_t)st.st_size;
    size = seal ? package_size(len) : len;
    pkg = OPENSSL_malloc(size ? size : 1);
    if (!pkg || fread(pkg+(seal ? HEADER+chunks(len)*HASH : 0),1,len,in) != len ||
        fgetc(in) != EOF || ferror(in)) goto done;
    if (seal) {
        if (!build(pkg,len,key)) goto done;
    } else if (!authenticated(pkg,size,key,&len)) {
        puts("REFUSE package authentication or layout");
        goto done;
    }
    int written = snprintf(part,sizeof(part),"%s.part.XXXXXX",target);
    if (written < 0 || (size_t)written >= sizeof(part)) goto done;
    int fd = mkstemp(part);
    if (fd < 0) goto done;
    staged = 1;
    stage = fdopen(fd,"w+b");
    if (!stage) { close(fd); goto done; }
    if (seal ? fwrite(pkg,1,size,stage) != size : !restore(stage,pkg,len,key)) goto done;
    if (fflush(stage) || fsync(fd)) goto done;
    if (!seal && !readback(stage,len,pkg+32)) {
        puts("REFUSE staged image digest mismatch");
        goto done;
    }
    int err = fclose(stage);
    stage = NULL;
    if (err || rename(part,target)) goto done;
    staged = 0;
    printf("%s bytes=%zu\n",seal ? "SEALED2" : "INSTALLED2 readback=verified",len);
    rc = 0;
done:
    if (in) fclose(in);
    if (stage) fclose(stage);
    if (staged && unlink(part)) perror("vcota2: staging cleanup");
    if (pkg) OPENSSL_clear_free(pkg,size);
    OPENSSL_cleanse(key,sizeof(key));
    if (rc) fprintf(stderr,"vcota2: %s aborted before publication\n",seal ? "seal" : "install");
    return rc;
}
