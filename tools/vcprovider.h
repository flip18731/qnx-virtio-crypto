/* SPDX-License-Identifier: Apache-2.0
 * A qcrypto tag selects candidates. Check the actual AES provider on the
 * context we will use, before importing the cipher key or creating an output.
 * The key object and the software HMAC still need the OpenSSL provider.
 */
#ifndef VC_PROVIDER_H
#define VC_PROVIDER_H
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <qcrypto/qcrypto.h>
#include <qcrypto/qcrypto_error.h>

static int vc_request_aes(const char *algorithm, const char *tag, qcrypto_ctx_t **ctx)
{
    const char *mode = getenv("VCRYPTO_REQUIRE_DEVICE");
    int hw = !strcmp(tag, "hw");
    if (hw && mode && strcmp(mode, "0") && strcmp(mode, "1")) {
        fprintf(stderr, "VCRYPTO_REQUIRE_DEVICE must be 0 or 1\n");
        return QCRYPTO_R_EINVAL;
    }
    int rc = qcrypto_cipher_request(algorithm, tag, 0, ctx);
    if (rc || !hw || !mode || !strcmp(mode, "0")) return rc;

    const char *name = qcrypto_plugin_name(*ctx);
    if (name && !strcmp(name, "vcrypto")) return QCRYPTO_R_EOK;
    fprintf(stderr, "provider policy: refused %s for %s (tag hw), vcrypto required\n",
            name ? name : "unknown provider", algorithm);
    qcrypto_release_ctx(*ctx);
    *ctx = NULL;
    return QCRYPTO_R_ALG_ENOTSUP;
}
#endif
