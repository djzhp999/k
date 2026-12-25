#ifndef SHELL_SHA256_H
#define SHELL_SHA256_H

#include <stdint.h>
#include <stddef.h>

typedef struct {
    uint32_t h[8];
    uint64_t total;
    uint8_t buf[64];
    uint32_t used;
} shell_sha256_ctx;

void shell_sha256_init(shell_sha256_ctx *ctx);
void shell_sha256_update(shell_sha256_ctx *ctx, const uint8_t *data, uint32_t len);
void shell_sha256_final(shell_sha256_ctx *ctx, uint8_t out[32]);
void shell_sha256(const uint8_t *data, uint32_t len, uint8_t out[32]);

#endif
