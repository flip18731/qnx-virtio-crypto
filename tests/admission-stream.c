/* SPDX-License-Identifier: Apache-2.0
 * A single qcrypto context, three separate updates, no application retry.
 * Reference data: NIST SP 800-38A F.2.1, blocks 1 through 3.
 */
#include <stdint.h>
#include <unistd.h>
#include <qcrypto/qcrypto_keys.h>
#include "../tools/vcprovider.h"

static const uint8_t key[16] = {0x2b,0x7e,0x15,0x16,0x28,0xae,0xd2,0xa6,0xab,0xf7,0x15,0x88,0x09,0xcf,0x4f,0x3c};
static const uint8_t iv[16] = {0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15};
static const uint8_t plain[3][16] = {
    {0x6b,0xc1,0xbe,0xe2,0x2e,0x40,0x9f,0x96,0xe9,0x3d,0x7e,0x11,0x73,0x93,0x17,0x2a},
    {0xae,0x2d,0x8a,0x57,0x1e,0x03,0xac,0x9c,0x9e,0xb7,0x6f,0xac,0x45,0xaf,0x8e,0x51},
    {0x30,0xc8,0x1c,0x46,0xa3,0x5c,0xe4,0x11,0xe5,0xfb,0xc1,0x19,0x1a,0x0a,0x52,0xef}
};
static const uint8_t cipher[3][16] = {
    {0x76,0x49,0xab,0xac,0x81,0x19,0xb2,0x46,0xce,0xe9,0x8e,0x9b,0x12,0xe9,0x19,0x7d},
    {0x50,0x86,0xcb,0x9b,0x50,0x72,0x19,0xee,0x95,0xdb,0x11,0x3a,0x91,0x76,0x78,0xb2},
    {0x73,0xbe,0xd6,0xb8,0xe3,0xc1,0x74,0x3b,0x71,0x16,0xe6,0x9e,0x22,0x22,0x95,0x16}
};
int main(void)
{
    qcrypto_ctx_t *c = NULL, *kc = NULL;
    qcrypto_key_t *k = NULL;
    const char *conf = getenv("QCRYPTO_CONF");
    if (!conf || qcrypto_set_config_path(conf) || qcrypto_init(QCRYPTO_INIT_LAZY, NULL)) return 1;
    qcrypto_cipher_args_t args = {.action = QCRYPTO_CIPHER_ENCRYPT,
        .iv = iv, .ivsize = sizeof(iv), .padding = QCRYPTO_CIPHER_PADDING_NONE};
    int result = 1;
    if (vc_request_aes("aes-128-cbc", "hw", &c) || !qcrypto_plugin_name(c) ||
        strcmp(qcrypto_plugin_name(c), "vcrypto") ||
        qcrypto_keygen_request("symmetric", "hw", 0, &kc) ||
        qcrypto_key_from_mem(kc, &k, key, sizeof(key)) ||
        qcrypto_cipher_init(c, k, &args)) goto out;
    printf("CLIENT pid=%d provider=vcrypto\n", (int)getpid());
    uint8_t output[32];
    for (unsigned i = 0; i < 3; i++) {
        memset(output, 0x5a, sizeof(output));
        size_t size = sizeof(output);
        int rc = qcrypto_cipher_encrypt(c, plain[i], 16, output, &size);
        if (rc) {
            printf("CLIENT failed block=%u error=%d verified=%u\n", i+1, rc, i);
            if (i == 1 && rc == QCRYPTO_R_EIO) result = 2;
            goto out;
        }
        if (size != 16 || memcmp(output, cipher[i], 16)) goto out;
        printf("CLIENT block=%u matches NIST\n", i+1);
    }
    size_t tail = sizeof(output);
    if (qcrypto_cipher_final(c, output, &tail) || tail) goto out;
    printf("CLIENT pid=%d verified=3 bytes=48\n", (int)getpid());
    result = 0;
out:
    if (c) qcrypto_release_ctx(c);
    if (k) qcrypto_release_key(k);
    if (kc) qcrypto_release_ctx(kc);
    qcrypto_uninit();
    return result;
}
