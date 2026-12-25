#ifndef SHELL_CRYPTO_H
#define SHELL_CRYPTO_H

#include <stdint.h>
#include <stddef.h>

uint32_t shell_crc32(const uint8_t *data, uint32_t len);
void shell_hmac_sha256(const uint8_t *key, uint32_t keylen,
                       const uint8_t *msg, uint32_t len, uint8_t out[32]);
void shell_hmac_sha256_meta(const uint8_t *key, uint32_t keylen,
                            const uint8_t *meta, uint32_t total,
                            uint32_t skip_off, uint32_t skip_len, uint8_t out[32]);
void shell_hkdf_sha256(const uint8_t *ikm, uint32_t ikmlen,
                       const uint8_t *salt, uint32_t saltlen,
                       const uint8_t *info, uint32_t infolen,
                       uint8_t *out, uint32_t outlen);
int shell_ct_memcmp(const uint8_t *a, const uint8_t *b, uint32_t len);
void shell_wipe(void *p, uint32_t n);

#endif
