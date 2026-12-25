#include "compress.h"
#include <stdint.h>
int shell_lzss_decompress(const uint8_t *src, uint32_t src_size,
                          uint8_t *dst, uint32_t dst_size)
{
    uint32_t ip = 0, op = 0;
    while (ip < src_size) {
        uint8_t token = src[ip++];
        if (token == 0) {
            if (ip >= src_size || op >= dst_size) return 0;
            dst[op++] = src[ip++];
        } else if (token == 1) {
            if (ip + 4 > src_size) return 0;
            uint32_t len = (uint32_t)src[ip] | ((uint32_t)src[ip + 1] << 8);
            uint32_t dist = (uint32_t)src[ip + 2] | ((uint32_t)src[ip + 3] << 8);
            ip += 4;
            if (len < 3 || dist == 0 || dist > op || len > dst_size - op) return 0;
            for (uint32_t i = 0; i < len; i++) dst[op + i] = dst[op - dist + i];
            op += len;
        } else {
            return 0;
        }
    }
    return op == dst_size;
}
