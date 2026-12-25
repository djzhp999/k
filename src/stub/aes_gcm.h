#ifndef SHELL_AES_GCM_H
#define SHELL_AES_GCM_H
#include <stdint.h>

/* AES-256-GCM, 12-byte IV, 16-byte tag, optional AAD. Returns 0 on success. */
int shell_aes256_gcm_encrypt(const uint8_t key[32], const uint8_t iv[12],
                             const uint8_t *pt, uint32_t len,
                             const uint8_t *aad, uint32_t aad_len,
                             uint8_t *ct, uint8_t tag[16]);
int shell_aes256_gcm_decrypt(const uint8_t key[32], const uint8_t iv[12],
                             const uint8_t *ct, uint32_t len,
                             const uint8_t *aad, uint32_t aad_len,
                             const uint8_t tag[16], uint8_t *pt);

/* RFC 3394 AES-256 key unwrap: in_len=40 -> out_len=32. Returns 0 on success. */
int shell_aes256_key_unwrap(const uint8_t kek[32], const uint8_t *in,
                            uint32_t in_len, uint8_t *out, uint32_t *out_len);

#endif
