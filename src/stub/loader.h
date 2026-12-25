#ifndef SHELL_LOADER_H
#define SHELL_LOADER_H
#include <stdint.h>

/* Restore a decrypted full payload blob into the original image sections,
 * apply relocations and rebuild the original IAT. Metadata-derived tables
 * are passed directly (already authenticated by the caller). */
int shell_restore_full_payload(uint8_t *payload, uint32_t payload_size,
                               const uint8_t *section_table, uint32_t section_table_size,
                               const uint8_t *import_meta, uint32_t import_meta_size,
                               const uint8_t *reloc_meta, uint32_t reloc_meta_size,
                               const uint8_t *datadir_table, uint32_t datadir_size);
#endif
