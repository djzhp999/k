#ifndef SHELL_PEB_API_H
#define SHELL_PEB_API_H
#include <stdint.h>

/* Resolve an export from a loaded module by walking PEB/Ldr and the export
 * directory. No Windows API or CRT is used. Returns NULL on failure. */
void *shell_find_module(const char *module_name);
void *shell_load_module(const char *module_name);
void *shell_resolve_export_by_name(void *module_base, const char *export_name);
void *shell_resolve_export_by_ordinal(void *module_base, uint32_t ordinal);
void *shell_resolve_module_export(const char *module_name, const char *export_name);

/* Resolve ntdll!NtProtectVirtualMemory and change page protection for a range.
 * base must be page-aligned (the kernel rounds boundaries). Returns 0 on success. */
int shell_protect_memory(void *base, uint64_t size, uint32_t new_protect, uint32_t *old_protect);

void *shell_alloc_pages(uint64_t size);
void shell_free_pages(void *ptr);

/* Debug/failure helper: resolve ntdll!NtTerminateProcess and exit the process with code. */
int shell_terminate_process(uint32_t code);

#endif
