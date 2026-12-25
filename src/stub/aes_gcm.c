#include "aes_gcm.h"
#include "aes.h"
#include <stddef.h>

void *memcpy(void *dst, const void *src, unsigned long long n);
void *memset(void *dst, int c, unsigned long long n);

static uint64_t load_be64(const uint8_t *p)
{
    return ((uint64_t)p[0] << 56) | ((uint64_t)p[1] << 48) |
           ((uint64_t)p[2] << 40) | ((uint64_t)p[3] << 32) |
           ((uint64_t)p[4] << 24) | ((uint64_t)p[5] << 16) |
           ((uint64_t)p[6] << 8) | (uint64_t)p[7];
}
static void store_be64(uint8_t *p, uint64_t v)
{
    p[0] = (uint8_t)(v >> 56); p[1] = (uint8_t)(v >> 48);
    p[2] = (uint8_t)(v >> 40); p[3] = (uint8_t)(v >> 32);
    p[4] = (uint8_t)(v >> 24); p[5] = (uint8_t)(v >> 16);
    p[6] = (uint8_t)(v >> 8);  p[7] = (uint8_t)v;
}

static void gf128_mul(const uint8_t x[16], const uint8_t y[16], uint8_t out[16])
{
    uint64_t vh = load_be64(y), vl = load_be64(y + 8);
    uint64_t zh = 0, zl = 0;
    for (int i = 0; i < 128; i++) {
        if ((x[i >> 3] >> (7 - (i & 7))) & 1) {
            zh ^= vh; zl ^= vl;
        }
        uint64_t carry = vl & 1u;
        vl = (vl >> 1) | (vh << 63);
        vh >>= 1;
        if (carry) vh ^= 0xE100000000000000ULL;
    }
    store_be64(out, zh); store_be64(out + 8, zl);
}

/* Internal variant with H passed explicitly. */
static void ghash_block(const uint8_t H[16], uint8_t Y[16], const uint8_t block[16])
{
    uint8_t x[16];
    for (int i = 0; i < 16; i++) x[i] = Y[i] ^ block[i];
    gf128_mul(x, H, Y);
}

static void ghash_data(const uint8_t H[16], uint8_t Y[16], const uint8_t *data, uint32_t len)
{
    uint32_t i = 0;
    while (i + 16 <= len) {
        ghash_block(H, Y, data + i);
        i += 16;
    }
    if (i < len) {
        uint8_t b[16];
        memset(b, 0, sizeof(b));
        memcpy(b, data + i, len - i);
        ghash_block(H, Y, b);
    }
}

static void inc32(uint8_t ctr[16])
{
    uint32_t v = ((uint32_t)ctr[12] << 24) | ((uint32_t)ctr[13] << 16) |
                 ((uint32_t)ctr[14] << 8) | ctr[15];
    v++;
    ctr[12] = (uint8_t)(v >> 24); ctr[13] = (uint8_t)(v >> 16);
    ctr[14] = (uint8_t)(v >> 8); ctr[15] = (uint8_t)v;
}

static int ct_equal(const uint8_t *a, const uint8_t *b, uint32_t n)
{
    uint8_t d = 0;
    for (uint32_t i = 0; i < n; i++) d |= (uint8_t)(a[i] ^ b[i]);
    return d == 0;
}

static void gcm_ctr(const uint8_t key[32], const uint8_t iv[12],
                    const uint8_t *in, uint32_t len, uint8_t *out)
{
    struct AES_ctx ctx;
    uint8_t ctr[16], ks[16];
    AES_init_ctx(&ctx, key);
    memcpy(ctr, iv, 12); ctr[12] = ctr[13] = ctr[14] = 0; ctr[15] = 1;
    uint32_t i = 0;
    while (i < len) {
        uint32_t n = len - i; if (n > 16) n = 16;
        inc32(ctr);
        memcpy(ks, ctr, 16); AES_ECB_encrypt(&ctx, ks);
        for (uint32_t k = 0; k < n; k++) out[i + k] = in[i + k] ^ ks[k];
        i += n;
    }
}

static void gcm_tag(const uint8_t key[32], const uint8_t iv[12],
                    const uint8_t *aad, uint32_t aad_len,
                    const uint8_t *ct, uint32_t ct_len, uint8_t tag[16])
{
    struct AES_ctx ctx;
    uint8_t H[16], J0[16], Y[16], lenblock[16], tagtmp[16];
    memset(H, 0, 16);
    AES_init_ctx(&ctx, key);
    AES_ECB_encrypt(&ctx, H);
    memcpy(J0, iv, 12); J0[12] = J0[13] = J0[14] = 0; J0[15] = 1;
    memset(Y, 0, 16);
    if (aad_len) ghash_data(H, Y, aad, aad_len);
    if (ct_len) ghash_data(H, Y, ct, ct_len);
    store_be64(lenblock, (uint64_t)aad_len * 8u);
    store_be64(lenblock + 8, (uint64_t)ct_len * 8u);
    ghash_block(H, Y, lenblock);
    memcpy(tagtmp, J0, 16); AES_ECB_encrypt(&ctx, tagtmp);
    for (int j = 0; j < 16; j++) tag[j] = (uint8_t)(Y[j] ^ tagtmp[j]);
}

int shell_aes256_gcm_encrypt(const uint8_t key[32], const uint8_t iv[12],
                             const uint8_t *pt, uint32_t len,
                             const uint8_t *aad, uint32_t aad_len,
                             uint8_t *ct, uint8_t tag[16])
{
    gcm_ctr(key, iv, pt, len, ct);
    gcm_tag(key, iv, aad, aad_len, ct, len, tag);
    return 0;
}

int shell_aes256_gcm_decrypt(const uint8_t key[32], const uint8_t iv[12],
                             const uint8_t *ct, uint32_t len,
                             const uint8_t *aad, uint32_t aad_len,
                             const uint8_t tag[16], uint8_t *pt)
{
    uint8_t calc[16];
    gcm_tag(key, iv, aad, aad_len, ct, len, calc);
    if (!ct_equal(calc, tag, 16)) return -1;
    gcm_ctr(key, iv, ct, len, pt);
    return 0;
}

int shell_aes256_key_unwrap(const uint8_t kek[32], const uint8_t *in,
                            uint32_t in_len, uint8_t *out, uint32_t *out_len)
{
    if (in_len != 40 || !out_len) return -1;
    uint8_t a[8], r[32], b[16];
    memcpy(a, in, 8);
    memcpy(r, in + 8, 32);
    struct AES_ctx ctx;
    AES_init_ctx(&ctx, kek);
    for (int j = 5; j >= 0; j--) {
        for (int i = 4; i >= 1; i--) {
            uint64_t t = 4u * (uint64_t)j + (uint64_t)i;
            for (int k = 0; k < 8; k++)
                b[k] = (uint8_t)(a[k] ^ (uint8_t)(t >> (56 - 8 * k)));
            memcpy(b + 8, r + (size_t)(i - 1) * 8, 8);
            AES_ECB_decrypt(&ctx, b);
            memcpy(a, b, 8);
            memcpy(r + (size_t)(i - 1) * 8, b + 8, 8);
        }
    }
    uint8_t diff = 0;
    for (int i = 0; i < 8; i++) diff |= (uint8_t)(a[i] ^ 0xA6);
    if (diff) return -1;
    memcpy(out, r, 32);
    *out_len = 32;
    return 0;
}
