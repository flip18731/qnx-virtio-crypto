/* combo - regression test: a combine message [N x io_lseek][io_devctl CIPHER] must be rejected
 * (it used to make the driver read and write past its receive buffer).  SPDX-License-Identifier: Apache-2.0
 * Checks whether the driver's "message fully received" check (io_devctl() in driver/main.c) accounts for
 * the offset of the devctl inside a combine message.
 *   combo N LEN
 */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <devctl.h>
#include <sys/iomsg.h>
#include <sys/neutrino.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include "vcrypto.h"

static const uint8_t K16[16] = {0x2b,0x7e,0x15,0x16,0x28,0xae,0xd2,0xa6,0xab,0xf7,0x15,0x88,0x09,0xcf,0x4f,0x3c};

int main(int argc, char **argv)
{
    int nl = argc > 1 ? atoi(argv[1]) : 1;
    uint32_t len = argc > 2 ? (uint32_t)atoi(argv[2]) : 16;
    int fd = open(VCRYPTO_PATH, O_RDWR);
    vcrypto_session_t s; memset(&s, 0, sizeof s);
    s.algo = VCRYPTO_CIPHER_AES_CBC; s.op = VCRYPTO_OP_DECRYPT; s.keylen = 16; memcpy(s.key, K16, 16);
    int rc = devctl(fd, DCMD_VCRYPTO_SESSION_CREATE, &s, sizeof s, NULL);
    if (rc) { printf("session: %s\n", strerror(rc)); return 1; }

    struct _io_lseek *ls = calloc(nl ? nl : 1, sizeof *ls);
    for (int i = 0; i < nl; i++) { ls[i].type = _IO_LSEEK; ls[i].combine_len = sizeof(ls[i]) | _IO_COMBINE_FLAG; ls[i].whence = SEEK_SET; ls[i].offset = 0; }
    struct _io_devctl dv = { .type = _IO_DEVCTL, .combine_len = sizeof(dv), .dcmd = DCMD_VCRYPTO_CIPHER };
    vcrypto_cipher_hdr_t h = { .session_id = s.session_id, .ivlen = 16, .len = len };
    dv.nbytes = sizeof h + 16 + len;
    uint8_t iv[16]; RAND_bytes(iv, 16);
    /* we DECRYPT a known ciphertext. Plaintext we send: ct. Device output = D(ct).
       Encrypting the device output with OpenSSL gives back what the device actually read. */
    uint8_t *ct = malloc(len), *out = malloc(len), *seen = malloc(len);
    RAND_bytes(ct, (int)len);
    memset(out, 0xEE, len);
    iov_t sv[5], rv[3];
    int n = 0;
    if (nl) SETIOV(&sv[n++], ls, nl * sizeof *ls);
    SETIOV(&sv[n++], &dv, sizeof dv);
    SETIOV(&sv[n++], &h, sizeof h);
    SETIOV(&sv[n++], iv, 16);
    SETIOV(&sv[n++], ct, len);
    struct _io_devctl_reply rep; memset(&rep, 0, sizeof rep);
    vcrypto_cipher_hdr_t rh; memset(&rh, 0, sizeof rh); rh.status = -77;
    SETIOV(&rv[0], &rep, sizeof rep); SETIOV(&rv[1], &rh, sizeof rh); SETIOV(&rv[2], out, len);
    size_t total = nl * sizeof *ls + sizeof dv + sizeof h + 16 + len;
    long r = MsgSendv(fd, sv, n, rv, 3);
    int send_err = (r == -1) ? errno : 0;
    printf("combo: %d lseek parts (%zu bytes) + devctl, total msg %zu bytes, len %u -> MsgSendv=%ld errno=%d(%s) ret_val=%d status=%d nbytes=%u\n",
           nl, nl * sizeof *ls, total, len, r, r == -1 ? errno : 0, r == -1 ? strerror(errno) : "", rep.ret_val, rh.status, rep.nbytes);
    if (r != -1 && rh.status == 0) {
        EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new(); int l1, l2;
        EVP_EncryptInit_ex(c, EVP_aes_128_cbc(), NULL, K16, iv); EVP_CIPHER_CTX_set_padding(c, 0);
        EVP_EncryptUpdate(c, seen, &l1, out, (int)len); EVP_EncryptFinal_ex(c, seen + l1, &l2); EVP_CIPHER_CTX_free(c);
        long first = -1, cnt = 0;
        for (uint32_t i = 0; i < len; i++) if (seen[i] != ct[i]) { cnt++; if (first < 0) first = i; }
        printf("  bytes the device processed that differ from what we sent: %ld (first at offset %ld of %u)\n", cnt, first, len);
        if (first >= 0) {
            printf("  driver-memory bytes processed instead of ours (from %ld): ", first);
            for (long i = first; i < first + 48 && i < (long)len; i++) printf("%02x", seen[i]);
            printf("\n");
        }
    }
    /* driver still alive? */
    int fd2 = open(VCRYPTO_PATH, O_RDWR);
    vcrypto_info_t inf; int ri = devctl(fd2, DCMD_VCRYPTO_INFO, &inf, sizeof inf, NULL);
    printf("  after: INFO rc=%d\n", ri);
    int ok = send_err == EINVAL && ri == EOK;
    printf("[%s] combine message with %d parts rejected, driver alive\n", ok ? "PASS" : "FAIL", nl);
    return ok ? 0 : 1;
}
