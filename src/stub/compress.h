#ifndef SHELL_COMPRESS_H
#define SHELL_COMPRESS_H
#include <stdint.h>
int shell_lzss_decompress(const uint8_t *src, uint32_t src_size,
                          uint8_t *dst, uint32_t dst_size);
#endif
