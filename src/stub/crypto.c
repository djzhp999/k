#include "crypto.h"
#include "sha256.h"

void *memcpy(void *dst, const void *src, unsigned long long n);
void *memset(void *dst, int c, unsigned long long n);

void shell_wipe(void *p, uint32_t n)
{
    volatile unsigned char *v = (volatile unsigned char *)p;
    while (n--) *v++ = 0;
}

uint32_t shell_crc32(const uint8_t *data, uint32_t len)
{
    uint32_t crc = 0xFFFFFFFFu;
    uint32_t i, j;
    for (i = 0; i < len; i++) {
        crc ^= data[i];
        for (j = 0; j < 8; j++) {
            uint32_t mask = -(crc & 1u);
            crc = (crc >> 1) ^ (0xEDB88320u & mask);
        }
    }
    return ~crc;
}

void shell_hmac_sha256(const uint8_t *key, uint32_t keylen,
                       const uint8_t *msg, uint32_t len, uint8_t out[32])
{
    uint8_t k[64], ipad[64], opad[64], inner[32];
    shell_sha256_ctx ctx;
    uint32_t i;

    memset(k, 0, sizeof(k));
    if (keylen > 64) shell_sha256(key, keylen, k);
    else memcpy(k, key, keylen);
    for (i = 0; i < 64; i++) { ipad[i] = k[i] ^ 0x36; opad[i] = k[i] ^ 0x5c; }

    shell_sha256_init(&ctx);
    shell_sha256_update(&ctx, ipad, 64);
    shell_sha256_update(&ctx, msg, len);
    shell_sha256_final(&ctx, inner);

    shell_sha256_init(&ctx);
    shell_sha256_update(&ctx, opad, 64);
    shell_sha256_update(&ctx, inner, 32);
    shell_sha256_final(&ctx, out);
    shell_wipe(k, sizeof(k));
    shell_wipe(ipad, sizeof(ipad));
    shell_wipe(opad, sizeof(opad));
    shell_wipe(inner, sizeof(inner));
    shell_wipe(&ctx, sizeof(ctx));
}

void shell_hmac_sha256_meta(const uint8_t *key, uint32_t keylen,
                            const uint8_t *meta, uint32_t total,
                            uint32_t skip_off, uint32_t skip_len, uint8_t out[32])
{
    uint8_t k[64], ipad[64], opad[64], inner[32];
    shell_sha256_ctx ctx;
    uint32_t i, after = skip_off + skip_len;

    memset(k, 0, sizeof(k));
    if (keylen > 64) shell_sha256(key, keylen, k);
    else memcpy(k, key, keylen);
    for (i = 0; i < 64; i++) { ipad[i] = k[i] ^ 0x36; opad[i] = k[i] ^ 0x5c; }

    shell_sha256_init(&ctx);
    shell_sha256_update(&ctx, ipad, 64);
    shell_sha256_update(&ctx, meta, skip_off);
    if (after < total) shell_sha256_update(&ctx, meta + after, total - after);
    shell_sha256_final(&ctx, inner);

    shell_sha256_init(&ctx);
    shell_sha256_update(&ctx, opad, 64);
    shell_sha256_update(&ctx, inner, 32);
    shell_sha256_final(&ctx, out);
    shell_wipe(k, sizeof(k));
    shell_wipe(ipad, sizeof(ipad));
    shell_wipe(opad, sizeof(opad));
    shell_wipe(inner, sizeof(inner));
    shell_wipe(&ctx, sizeof(ctx));
}

void shell_hkdf_sha256(const uint8_t *ikm, uint32_t ikmlen,
                       const uint8_t *salt, uint32_t saltlen,
                       const uint8_t *info, uint32_t infolen,
                       uint8_t *out, uint32_t outlen)
{
    uint8_t prk[32], t[32], block[32 + 256 + 1];
    uint32_t done = 0, counter = 1, i, blen;

    if (saltlen == 0) {
        uint8_t zero[32];
        memset(zero, 0, sizeof(zero));
        shell_hmac_sha256(zero, 32, ikm, ikmlen, prk);
    } else {
        shell_hmac_sha256(salt, saltlen, ikm, ikmlen, prk);
    }
    while (done < outlen) {
        uint32_t pos = 0;
        if (counter != 1) { memcpy(block, t, 32); pos = 32; }
        if (infolen > 256) infolen = 256; /* not expected */
        memcpy(block + pos, info, infolen); pos += infolen;
        block[pos++] = (uint8_t)counter;
        blen = pos;
        shell_hmac_sha256(prk, 32, block, blen, t);
        i = outlen - done;
        if (i > 32) i = 32;
        memcpy(out + done, t, i);
        done += i;
        counter++;
    }
    shell_wipe(prk, sizeof(prk));
    shell_wipe(t, sizeof(t));
    shell_wipe(block, sizeof(block));
}

int shell_ct_memcmp(const uint8_t *a, const uint8_t *b, uint32_t len)
{
    uint8_t diff = 0;
    uint32_t i;
    for (i = 0; i < len; i++) diff |= (uint8_t)(a[i] ^ b[i]);
    return diff != 0;
}
