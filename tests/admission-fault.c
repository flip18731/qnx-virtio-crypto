/* SPDX-License-Identifier: Apache-2.0
 * Isolated test binary ONLY. Link wrapping is not used by devc-vcrypto.
 * The standard executable and the standard IFS contain neither wrapper.
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/neutrino.h>
#include "../driver/vcrypto_hw.h"

extern int __real_MsgReplyv(rcvid_t, long, const struct iovec *, size_t);
int __wrap_MsgReplyv(rcvid_t id, long status, const struct iovec *iov, size_t count)
{
    static unsigned completed;
    const char *test = getenv("VC_LAB_CASE");
    if (test && !strcmp(test, "ota-exit") && status == EOK && count == 3 &&
        iov[1].iov_len == sizeof(vcrypto_cipher_hdr_t) && iov[2].iov_len == 32768) {
        const vcrypto_cipher_hdr_t *h = iov[1].iov_base;
        if (h->status == 0 && h->len == 32768 && ++completed == 2) {
            fprintf(stderr, "LAB lost pid=%d completed=2 replied=1\n", (int)getpid());
            fflush(stderr);
            _exit(77);
        }
    }
    if (test && !strcmp(test, "lost-reply") && status == EOK && count == 3 &&
        iov[1].iov_len == sizeof(vcrypto_cipher_hdr_t) && iov[2].iov_len == 16) {
        const vcrypto_cipher_hdr_t *h = iov[1].iov_base;
        if (h->status == 0 && h->len == 16 && ++completed == 2) {
            fprintf(stderr, "LAB lost reply: completed=2 bytes=32 replied=1\n");
            fflush(stderr);
            _exit(77);
        }
    }
    return __real_MsgReplyv(id, status, iov, count);
}

/* Device hang (SAFETY.md D3): suppress the doorbell for one request, so the
 * device never sees it and never completes it. The driver's own, unchanged
 * timeout in submit_and_wait() has to detect this. */
static volatile int lab_skip_kick;
extern void __real_vq_kick(virtqueue_t *);
void __wrap_vq_kick(virtqueue_t *vq)
{
    if (lab_skip_kick) {
        lab_skip_kick = 0;
        fprintf(stderr, "LAB hang: doorbell suppressed, the device never sees this request\n");
        fflush(stderr);
        return;
    }
    __real_vq_kick(vq);
}

extern int __real_vcrypto_hw_cipher(vcrypto_dev_t *, uint64_t, uint32_t, uint32_t,
    const uint8_t *, uint32_t, const uint8_t *, uint8_t *, uint32_t, int *);

int __wrap_vcrypto_hw_cipher(vcrypto_dev_t *dev, uint64_t sid, uint32_t op, uint32_t algo,
    const uint8_t *iv, uint32_t ivlen, const uint8_t *src, uint8_t *dst, uint32_t len, int *status)
{
    const char *test = getenv("VC_LAB_CASE");
    /* Strategy matrix: the driver dies before the request reaches the device. */
    if (test && !strcmp(test,"ota-exit-before") && dev->startup_requests &&
        op == VCRYPTO_OP_DECRYPT && len == 32768 && dev->requests == 1) {
        fprintf(stderr, "LAB exit before device request=2 pid=%d\n", (int)getpid());
        fflush(stderr);
        _exit(77);
    }
    /* Strategy matrix: as above, at request VC_LAB_INDEX instead of request 2. */
    if (test && !strcmp(test,"ota-exit-at") && dev->startup_requests && getenv("VC_LAB_INDEX") &&
        op == VCRYPTO_OP_DECRYPT && len == 32768 &&
        dev->requests + 1 == strtoul(getenv("VC_LAB_INDEX"),NULL,10)) {
        fprintf(stderr, "LAB exit before device request=%llu pid=%d\n",
                (unsigned long long)dev->requests + 1, (int)getpid());
        fflush(stderr);
        _exit(77);
    }
    if (test && !strcmp(test,"hang") && dev->startup_requests && getenv("VC_LAB_INDEX") &&
        op == VCRYPTO_OP_DECRYPT && len == 32768 &&
        dev->requests + 1 == strtoul(getenv("VC_LAB_INDEX"),NULL,10)) {
        fprintf(stderr, "LAB hang request=%llu pid=%d\n", (unsigned long long)dev->requests + 1, (int)getpid());
        lab_skip_kick = 1;
    }
    int rc = __real_vcrypto_hw_cipher(dev, sid, op, algo, iv, ivlen, src, dst, len, status);
    /* Strategy matrix: a latent fault, every answer has one flipped bit. */
    if (test && !strcmp(test,"ota-flip-all") && rc == EOK && *status == 0 &&
        dev->startup_requests && op == VCRYPTO_OP_DECRYPT && len == 32768) {
        dst[17] ^= 1;
        fprintf(stderr, "LAB flip-all request=%llu status=0\n", (unsigned long long)dev->requests);
    }
    /* Strategy matrix: the device completes but reports an error status. */
    if (test && !strcmp(test,"ota-error") && rc == EOK && *status == 0 &&
        dev->startup_requests && op == VCRYPTO_OP_DECRYPT && len == 32768 && dev->requests == 2) {
        *status = 1;
        fprintf(stderr, "LAB device error status request=2\n");
    }
    if (test && !strcmp(test,"ota-flip") && rc == EOK && *status == 0 &&
        dev->startup_requests && op == VCRYPTO_OP_DECRYPT && len == 32768 &&
        getenv("VC_LAB_INDEX") && dev->requests == strtoul(getenv("VC_LAB_INDEX"),NULL,10)) {
        dst[17] ^= 1;
        fprintf(stderr, "LAB flip request=%llu status=0\n", (unsigned long long)dev->requests);
    }
    if (test && !strcmp(test, "bad-answer") && rc == EOK && *status == 0 &&
        !dev->startup_requests && dev->requests == 6 && len == 32 && op == VCRYPTO_OP_DECRYPT) {
        /* Change one bit only in the public startup known-answer output. */
        dst[31] ^= 1;
        fprintf(stderr, "LAB altered self-test result: operation=6 status=0\n");
    }
    return rc;
}
