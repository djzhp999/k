#include "loader.h"
#include "peb_api.h"
#include "crypto.h"
#include "stub_arch.h"
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

void *memcpy(void *dst, const void *src, unsigned long long n);
void *memset(void *dst, int c, unsigned long long n);

typedef struct {
    uint32_t va, vsize, rsize;
} LoaderSection;

static uint16_t r16(const uint8_t *p) { return (uint16_t)(p[0] | ((uint16_t)p[1] << 8)); }
static uint32_t r32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static uint64_t loader_image_base(void)
{
    uintptr_t peb = 0, base = 0;
#if SHELL_ARCH_X64
    __asm__ volatile("movq %%gs:0x60, %0" : "=r"(peb));
    if (!peb) return 0;
    memcpy(&base, (const void *)(uintptr_t)(peb + SHELL_PEB_IMAGE_BASE_OFF), 8);
#else
    __asm__ volatile("movl %%fs:0x30, %0" : "=r"(peb));
    if (!peb) return 0;
    uint32_t b32 = 0;
    memcpy(&b32, (const void *)(uintptr_t)(peb + SHELL_PEB_IMAGE_BASE_OFF), 4);
    base = b32;
#endif
    return (uint64_t)base;
}

int shell_register_exceptions(const uint8_t *exception_meta, uint32_t size)
{
    if (!exception_meta || size < 16u) return 0;
    uint32_t pdata_rva = r32(exception_meta + 0);
    uint32_t pdata_size = r32(exception_meta + 4);
    if (!pdata_size) return 1;
    if (!pdata_rva || (pdata_size % 12u) != 0) return 0;
#if SHELL_ARCH_X64
    uint64_t base = loader_image_base();
    if (!base) return 0;
    typedef uint8_t (SHELL_STDCALL *add_fn_t)(void *, uint32_t, uint64_t);
    void *fnp = shell_resolve_module_export("ntdll.dll", "RtlAddFunctionTable");
    if (!fnp) return 0;
    return ((add_fn_t)fnp)((void *)(uintptr_t)(base + pdata_rva), pdata_size / 12u, base) ? 1 : 0;
#else
    return 1;
#endif
}

int shell_call_tls_callbacks(const uint8_t *tls_meta, uint32_t size)
{
    if (!tls_meta || size < 16u) return 0;
    uint32_t count = r32(tls_meta + 8);
    uint32_t flags = r32(tls_meta + 12);
    if (flags != 0u) return 0;
    if ((uint64_t)count * 4u > (uint64_t)(size - 16u)) return 0;
    uint64_t base = loader_image_base();
    if (!base) return 0;
    for (uint32_t i = 0; i < count; i++) {
        uint32_t rva = r32(tls_meta + 16u + i * 4u);
        if (!rva) return 0;
        typedef void (SHELL_STDCALL *tls_cb_t)(void *, uint32_t, void *);
        tls_cb_t cb = (tls_cb_t)(uintptr_t)(base + rva);
        cb((void *)(uintptr_t)base, 1u, (void *)0);
    }
    return 1;
}

static int apply_relocations(uint64_t base, const uint8_t *reloc_meta)
{
    uint32_t reloc_rva = r32(reloc_meta + 0);
    uint32_t reloc_size = r32(reloc_meta + 4);
    uint32_t flags = r32(reloc_meta + 8);
    uint64_t original_base = (uint64_t)r32(reloc_meta + 16) |
                             ((uint64_t)r32(reloc_meta + 20) << 32);
    int64_t delta = (int64_t)(base - original_base);
    if (delta == 0) return 1;
    if (reloc_size == 0 || (flags & 1u)) return 0;
    const uint8_t *rel = (const uint8_t *)(uintptr_t)(base + reloc_rva);
    uint32_t pos = 0;
    while (pos + 8 <= reloc_size) {
        uint32_t page = r32(rel + pos);
        uint32_t block = r32(rel + pos + 4);
        if (block < 8 || (uint64_t)pos + block > reloc_size) return 0;
        for (uint32_t off = 8; off + 2 <= block; off += 2) {
            uint16_t e = r16(rel + pos + off);
            uint32_t type = e >> 12;
            uint32_t ofs = e & 0xFFF;
            uint8_t *loc = (uint8_t *)(uintptr_t)(base + (uint64_t)page + ofs);
            if (type == 0) continue;
            if (type == 10) {
                uint64_t v; memcpy(&v, loc, 8); v += (uint64_t)delta; memcpy(loc, &v, 8);
            } else if (type == 3) {
                uint32_t v; memcpy(&v, loc, 4); v = (uint32_t)((int64_t)v + delta); memcpy(loc, &v, 4);
            } else {
                return 0;
            }
        }
        pos += block;
    }
    return 1;
}

static int rebuild_imports(uint64_t base, const uint8_t *import_meta)
{
    uint32_t imp_rva = r32(import_meta + 0);
    uint32_t imp_size = r32(import_meta + 4);
    if (!imp_rva || !imp_size) return 1;
    for (uint32_t di = 0; di < 1024; di++) {
        const uint8_t *desc = (const uint8_t *)(uintptr_t)(base + imp_rva + (uint64_t)di * 20u);
        uint32_t orig_first = r32(desc + 0);
        uint32_t name_rva = r32(desc + 12);
        uint32_t first = r32(desc + 16);
        bool allzero = true;
        for (int k = 0; k < 20; k++) if (desc[k]) { allzero = false; break; }
        if (allzero) break;
        if (!name_rva || !first) return 0;
        const char *dll = (const char *)(uintptr_t)(base + name_rva);
        void *module = shell_load_module(dll);
        if (!module) return 0;
        uint32_t thunk_rva = orig_first ? orig_first : first;
        for (uint32_t ti = 0; ti < 0x100000u; ti++) {
#if SHELL_ARCH_X64
            uint64_t v = 0;
            memcpy(&v, (const void *)(uintptr_t)(base + thunk_rva + (uint64_t)ti * 8u), 8);
#else
            uint32_t v = 0;
            memcpy(&v, (const void *)(uintptr_t)(base + thunk_rva + (uint64_t)ti * 4u), 4);
#endif
            if (v == 0) break;
            void *fn = NULL;
#if SHELL_ARCH_X64
            if (v & 0x8000000000000000ULL) {
                fn = shell_resolve_export_by_ordinal(module, (uint32_t)(v & 0xFFFFu));
            } else {
                uint32_t nrva = (uint32_t)(v & 0x7FFFFFFFu);
                const char *fname = (const char *)(uintptr_t)(base + nrva + 2u);
                fn = shell_resolve_export_by_name(module, fname);
            }
#else
            if (v & 0x80000000u) {
                fn = shell_resolve_export_by_ordinal(module, (uint32_t)(v & 0xFFFFu));
            } else {
                uint32_t nrva = (uint32_t)(v & 0x7FFFFFFFu);
                const char *fname = (const char *)(uintptr_t)(base + nrva + 2u);
                fn = shell_resolve_export_by_name(module, fname);
            }
#endif
            if (!fn) return 0;
#if SHELL_ARCH_X64
            uint64_t addr = (uint64_t)(uintptr_t)fn;
            memcpy((void *)(uintptr_t)(base + first + (uint64_t)ti * 8u), &addr, 8);
#else
            uint32_t addr = (uint32_t)(uintptr_t)fn;
            memcpy((void *)(uintptr_t)(base + first + (uint64_t)ti * 4u), &addr, 4);
#endif
        }
    }
    return 1;
}

int shell_restore_full_payload(uint8_t *payload, uint32_t payload_size,
                               const uint8_t *section_table, uint32_t section_table_size,
                               const uint8_t *import_meta, uint32_t import_meta_size,
                               const uint8_t *reloc_meta, uint32_t reloc_meta_size,
                               const uint8_t *datadir_table, uint32_t datadir_size)
{
    if (!payload || !section_table || section_table_size < 4) return 0;
    if (import_meta_size < 36 || reloc_meta_size < 24 || datadir_size < 128) return 0;
    uint64_t image_base = loader_image_base();
    if (!image_base) return 0;
    uint32_t count = r32(section_table);
    if (count == 0 || count > 96 || (uint64_t)4u + (uint64_t)count * 28u > section_table_size) return 0;
    LoaderSection secs[96];
    uint32_t old_protect[96];
    int protected_count = 0;
    uint64_t total = 0;
    for (uint32_t i = 0; i < count; i++) {
        const uint8_t *rec = section_table + 4u + (size_t)i * 28u;
        secs[i].va = r32(rec + 0);
        secs[i].vsize = r32(rec + 4);
        secs[i].rsize = r32(rec + 12);
        uint32_t n = secs[i].vsize ? (secs[i].vsize < secs[i].rsize ? secs[i].vsize : secs[i].rsize)
                                   : secs[i].rsize;
        total += n;
    }
    if (total != payload_size) return 0;
    /* Make all original sections writable/executable temporarily. */
    for (uint32_t i = 0; i < count; i++) {
        uint64_t span = secs[i].vsize > secs[i].rsize ? secs[i].vsize : secs[i].rsize;
        if (!span) { old_protect[i] = 0; continue; }
        uint32_t old = 0;
        if (shell_protect_memory((void *)(uintptr_t)(image_base + secs[i].va), span, 0x40u, &old) != 0) {
            for (int j = protected_count - 1; j >= 0; j--)
                shell_protect_memory((void *)(uintptr_t)(image_base + secs[j].va),
                                     secs[j].vsize > secs[j].rsize ? secs[j].vsize : secs[j].rsize,
                                     old_protect[j], NULL);
            return 0;
        }
        old_protect[i] = old;
        protected_count = (int)i + 1;
    }
    /* Copy decrypted section bytes from the payload blob. */
    uint32_t off = 0;
    for (uint32_t i = 0; i < count; i++) {
        uint32_t n = secs[i].vsize ? (secs[i].vsize < secs[i].rsize ? secs[i].vsize : secs[i].rsize)
                                   : secs[i].rsize;
        if (n) {
            memcpy((void *)(uintptr_t)(image_base + secs[i].va), payload + off, n);
            off += n;
        }
    }
    /* Restore all data directories before resolving mscoree/_CorExeMain.  CLR
       components can read their COM descriptor as soon as mscoree is loaded. */
    {
        const uint8_t *hdr = (const uint8_t *)(uintptr_t)image_base;
        uint32_t e_lfanew = r32(hdr + 0x3C);
        if (e_lfanew >= 0x40 && e_lfanew <= 0x10000) {
            uint64_t dd_addr = image_base + e_lfanew + 24 + SHELL_OPT_DATA_DIR_OFF;
            uint32_t old_dd = 0;
            if (shell_protect_memory((void *)(uintptr_t)dd_addr, 128, 0x04u, &old_dd) == 0) {
                memcpy((void *)(uintptr_t)dd_addr, datadir_table, 128);
                shell_protect_memory((void *)(uintptr_t)dd_addr, 128, old_dd, NULL);
            }
        }
    }
    /* Zero the plaintext payload blob after the sections have been restored. */
    {
        uint32_t oldp = 0;
        if (shell_protect_memory(payload, payload_size, 0x04u, &oldp) == 0) {
            shell_wipe(payload, payload_size);
            shell_protect_memory(payload, payload_size, oldp, NULL);
        }
    }
    if (!apply_relocations(image_base, reloc_meta)) goto fail;
    if (!rebuild_imports(image_base, import_meta)) goto fail;
    /* Restore the original data directories in the in-memory optional header. */
    {
        const uint8_t *hdr = (const uint8_t *)(uintptr_t)image_base;
        uint32_t e_lfanew = r32(hdr + 0x3C);
        if (e_lfanew < 0x40 || e_lfanew > 0x10000) goto fail;
        uint64_t dd_addr = image_base + e_lfanew + 24 + SHELL_OPT_DATA_DIR_OFF;
        uint32_t old_dd = 0;
        if (shell_protect_memory((void *)(uintptr_t)dd_addr, 128, 0x04u, &old_dd) != 0) goto fail;
        memcpy((void *)(uintptr_t)dd_addr, datadir_table, 128);
        memset((void *)(uintptr_t)(dd_addr + 9u * 8u), 0, 8); /* TLS stays 0 */
        memset((void *)(uintptr_t)(dd_addr + 11u * 8u), 0, 8); /* stale Bound imports ignored */
        shell_protect_memory((void *)(uintptr_t)dd_addr, 128, old_dd, NULL);
    }
    for (int i = (int)count - 1; i >= 0; i--) {
        uint64_t span = secs[i].vsize > secs[i].rsize ? secs[i].vsize : secs[i].rsize;
        if (!span) continue;
        shell_protect_memory((void *)(uintptr_t)(image_base + secs[i].va), span, old_protect[i], NULL);
    }
    return 1;

fail:
    for (int i = (int)count - 1; i >= 0; i--) {
        uint64_t span = secs[i].vsize > secs[i].rsize ? secs[i].vsize : secs[i].rsize;
        if (!span) continue;
        shell_protect_memory((void *)(uintptr_t)(image_base + secs[i].va), span, old_protect[i], NULL);
    }
    return 0;
}
