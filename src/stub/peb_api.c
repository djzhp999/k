#include "peb_api.h"
#include "stub_arch.h"
#include <stddef.h>

static int strchr_ascii(const char *s, char c)
{
    while (*s) { if (*s == c) return 1; s++; }
    return 0;
}

static char lower_ascii(char c)
{
    return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c;
}

static int ascii_eq_ci(const char *a, const char *b)
{
    while (*a && *b) {
        if (lower_ascii(*a) != lower_ascii(*b)) return 0;
        a++; b++;
    }
    return *a == 0 && *b == 0;
}

static int wide_name_eq(const uint16_t *w, uint16_t byte_len, const char *name)
{
    uint16_t i = 0;
    while (name[i] && (uint32_t)i * 2u < (uint32_t)byte_len) {
        uint16_t c = w[i];
        if (c >= 'A' && c <= 'Z') c = (uint16_t)(c + 32);
        if ((uint16_t)(uint8_t)lower_ascii(name[i]) != c) return 0;
        i++;
    }
    return name[i] == 0 && (uint32_t)i * 2u == (uint32_t)byte_len;
}

static void *find_module(const char *name)
{
    uintptr_t peb = 0;
#if SHELL_ARCH_X64
    __asm__ volatile("movq %%gs:0x60, %0" : "=r"(peb));
#else
    __asm__ volatile("movl %%fs:0x30, %0" : "=r"(peb));
#endif
    if (!peb) return NULL;
    uintptr_t ldr = *(const uintptr_t *)(uintptr_t)(peb + SHELL_PEB_LDR_OFF);
    if (!ldr) return NULL;
    uintptr_t head = ldr + SHELL_LDR_INMEM_HEAD_OFF;
    uintptr_t link = *(const uintptr_t *)(uintptr_t)head;
    for (int n = 0; n < 256 && link && link != head; n++) {
        uintptr_t entry = link - SHELL_LDR_INMEM_LINK_OFF;
        uintptr_t base = *(const uintptr_t *)(uintptr_t)(entry + SHELL_LDR_DLLBASE_OFF);
        uint16_t len = *(const uint16_t *)(uintptr_t)(entry + SHELL_LDR_BASEDLLNAME_LEN_OFF);
        uintptr_t buf = *(const uintptr_t *)(uintptr_t)(entry + SHELL_LDR_BASEDLLNAME_BUF_OFF);
        if (base && buf && wide_name_eq((const uint16_t *)(uintptr_t)buf, len, name))
            return (void *)(uintptr_t)base;
        link = *(const uintptr_t *)(uintptr_t)link;
    }
    return NULL;
}

void *shell_find_module(const char *name)
{
    return find_module(name);
}

static void *resolve_export_in_module(uint64_t base, const char *name, int depth)
{
    if (!base || !name || depth > 4) return NULL;
    const uint8_t *b = (const uint8_t *)(uintptr_t)base;
    uint32_t e_lfanew = *(const uint32_t *)(b + 0x3C);
    if (e_lfanew < 0x40 || e_lfanew > 0x10000) return NULL;
    if (*(const uint32_t *)(b + e_lfanew) != 0x00004550u) return NULL;
    const uint8_t *opt = b + e_lfanew + 24;
    if (*(const uint16_t *)opt != SHELL_PE_MAGIC) return NULL;
    uint32_t export_rva = *(const uint32_t *)(opt + SHELL_OPT_DATA_DIR_OFF);
    uint32_t export_size = *(const uint32_t *)(opt + SHELL_OPT_DATA_DIR_OFF + 4);
    if (!export_rva || !export_size) return NULL;
    const uint8_t *exp = b + export_rva;
    uint32_t num_names = *(const uint32_t *)(exp + 24);
    uint32_t funcs_rva = *(const uint32_t *)(exp + 28);
    uint32_t names_rva = *(const uint32_t *)(exp + 32);
    uint32_t ords_rva = *(const uint32_t *)(exp + 36);
    if (num_names > 0x10000) return NULL;
    const uint32_t *funcs = (const uint32_t *)(b + funcs_rva);
    const uint32_t *names = (const uint32_t *)(b + names_rva);
    const uint16_t *ords = (const uint16_t *)(b + ords_rva);
    for (uint32_t i = 0; i < num_names; i++) {
        const char *ename = (const char *)(b + names[i]);
        if (!ascii_eq_ci(ename, name)) continue;
        uint16_t ord = ords[i];
        uint32_t frva = funcs[ord];
        if (frva >= export_rva && frva < export_rva + export_size) {
            const char *fwd = (const char *)(b + frva);
            char mod[64];
            size_t j = 0;
            while (fwd[j] && fwd[j] != '.' && j + 1 < sizeof(mod)) { mod[j] = fwd[j]; j++; }
            mod[j] = 0;
            const char *fn = fwd + j + (fwd[j] == '.' ? 1 : 0);
            size_t k = 0;
            while (mod[k]) {
                if ((mod[k] == 'D' && mod[k + 1] == 'L' && mod[k + 2] == 'L') && mod[k + 3] == 0) break;
                k++;
            }
            if (k + 4 < sizeof(mod)) {
                mod[k] = '.';
                mod[k + 1] = 'd';
                mod[k + 2] = 'l';
                mod[k + 3] = 'l';
                mod[k + 4] = 0;
            }
            void *m = find_module(mod);
            return resolve_export_in_module((uint64_t)(uintptr_t)m, fn, depth + 1);
        }
        return (void *)(uintptr_t)(base + frva);
    }
    return NULL;
}

static void *resolve_ordinal_in_module(uint64_t base, uint32_t ordinal, int depth)
{
    if (!base || depth > 4) return NULL;
    const uint8_t *b = (const uint8_t *)(uintptr_t)base;
    uint32_t e_lfanew = *(const uint32_t *)(b + 0x3C);
    if (e_lfanew < 0x40 || e_lfanew > 0x10000) return NULL;
    if (*(const uint32_t *)(b + e_lfanew) != 0x00004550u) return NULL;
    const uint8_t *opt = b + e_lfanew + 24;
    if (*(const uint16_t *)opt != SHELL_PE_MAGIC) return NULL;
    uint32_t export_rva = *(const uint32_t *)(opt + SHELL_OPT_DATA_DIR_OFF);
    uint32_t export_size = *(const uint32_t *)(opt + SHELL_OPT_DATA_DIR_OFF + 4);
    if (!export_rva || !export_size) return NULL;
    const uint8_t *exp = b + export_rva;
    uint32_t base_ord = *(const uint32_t *)(exp + 16);
    uint32_t num_funcs = *(const uint32_t *)(exp + 20);
    uint32_t funcs_rva = *(const uint32_t *)(exp + 28);
    if (ordinal < base_ord || ordinal - base_ord >= num_funcs) return NULL;
    const uint32_t *funcs = (const uint32_t *)(b + funcs_rva);
    uint32_t frva = funcs[ordinal - base_ord];
    if (frva >= export_rva && frva < export_rva + export_size) {
        const char *fwd = (const char *)(b + frva);
        char mod[64]; size_t j = 0;
        while (fwd[j] && fwd[j] != '.' && j + 1 < sizeof(mod)) { mod[j] = fwd[j]; j++; }
        mod[j] = 0;
        const char *fn = fwd + j + (fwd[j] == '.' ? 1 : 0);
        size_t k = 0;
        while (mod[k]) {
            if (mod[k] == 'D' && mod[k + 1] == 'L' && mod[k + 2] == 'L' && mod[k + 3] == 0) break;
            k++;
        }
        if (k + 4 < sizeof(mod)) {
            mod[k] = '.'; mod[k + 1] = 'd'; mod[k + 2] = 'l'; mod[k + 3] = 'l'; mod[k + 4] = 0;
        }
        void *m = find_module(mod);
        if (fn[0] == '#') {
            uint32_t o = 0;
            for (size_t p = 1; fn[p] >= '0' && fn[p] <= '9'; p++) o = o * 10u + (uint32_t)(fn[p] - '0');
            return resolve_ordinal_in_module((uint64_t)(uintptr_t)m, o, depth + 1);
        }
        return resolve_export_in_module((uint64_t)(uintptr_t)m, fn, depth + 1);
    }
    return (void *)(uintptr_t)(base + frva);
}

void *shell_resolve_export_by_ordinal(void *module_base, uint32_t ordinal)
{
    return resolve_ordinal_in_module((uint64_t)(uintptr_t)module_base, ordinal, 0);
}

void *shell_load_module(const char *module_name)
{
    if (!module_name) return NULL;
    char name[260];
    size_t n = 0;
    while (module_name[n] && n + 1 < sizeof(name)) { name[n] = module_name[n]; n++; }
    if (n == 0) return NULL;
    name[n] = 0;
    void *base = find_module(name);
    if (base) return base;
    if (!strchr_ascii(name, '.')) {
        if (n + 5 >= sizeof(name)) return NULL;
        name[n++] = '.'; name[n++] = 'd'; name[n++] = 'l'; name[n++] = 'l'; name[n] = 0;
        base = find_module(name);
        if (base) return base;
    }
    uint16_t wname[260];
    if (n + 1 >= sizeof(wname) / sizeof(wname[0])) return NULL;
    for (size_t i = 0; i <= n; i++) wname[i] = (uint16_t)(uint8_t)name[i];
    uint16_t wlen = (uint16_t)n; // bytes
#if SHELL_ARCH_X64
    struct { uint16_t Length; uint16_t MaximumLength; uint32_t Pad; uint16_t *Buffer; } us;
    us.Pad = 0;
#else
    struct { uint16_t Length; uint16_t MaximumLength; uint16_t *Buffer; } us;
#endif
    us.Length = (uint16_t)(n * 2u);
    us.MaximumLength = (uint16_t)((n + 1u) * 2u);
    us.Buffer = wname;
    typedef int32_t (SHELL_STDCALL *ldr_load_t)(uint16_t *, uint32_t, void *, void **);
    void *fnp = shell_resolve_module_export("ntdll.dll", "LdrLoadDll");
    if (!fnp) return NULL;
    void *handle = NULL;
    int32_t status = ((ldr_load_t)fnp)(NULL, 0, &us, &handle);
    (void)wlen;
    return status >= 0 ? handle : NULL;
}

void *shell_resolve_export_by_name(void *module_base, const char *export_name)
{
    return resolve_export_in_module((uint64_t)(uintptr_t)module_base, export_name, 0);
}

void *shell_resolve_module_export(const char *module_name, const char *export_name)
{
    void *base = shell_load_module(module_name);
    return resolve_export_in_module((uint64_t)(uintptr_t)base, export_name, 0);
}

void *shell_alloc_pages(uint64_t size)
{
    typedef void *(SHELL_STDCALL *va_t)(void *, uintptr_t, uint32_t, uint32_t);
    void *fnp = shell_resolve_module_export("kernel32.dll", "VirtualAlloc");
    if (!fnp || size == 0) return NULL;
    return ((va_t)fnp)(NULL, (uintptr_t)size, 0x3000u, 0x04u);
}

void shell_free_pages(void *ptr)
{
    typedef int32_t (SHELL_STDCALL *vf_t)(void *, uintptr_t, uint32_t);
    if (!ptr) return;
    void *fnp = shell_resolve_module_export("kernel32.dll", "VirtualFree");
    if (fnp) ((vf_t)fnp)(ptr, 0, 0x8000u);
}

int shell_terminate_process(uint32_t code)
{
    typedef int32_t (SHELL_STDCALL *nt_term_t)(void *, uint32_t);
    void *fnp = shell_resolve_module_export("ntdll.dll", "NtTerminateProcess");
    if (!fnp) return -1;
    nt_term_t fn = (nt_term_t)fnp;
    return fn((void *)(intptr_t)-1, code);
}

int shell_protect_memory(void *base, uint64_t size, uint32_t new_protect, uint32_t *old_protect)
{
    typedef int32_t (SHELL_STDCALL *nt_protect_t)(void *, void **, uintptr_t *, uint32_t, uint32_t *);
    void *fnp = shell_resolve_module_export("ntdll.dll", "NtProtectVirtualMemory");
    if (!fnp) return -1;
    nt_protect_t fn = (nt_protect_t)fnp;
    void *addr = base;
    uintptr_t len = (uintptr_t)size;
    uint32_t old = 0;
    int32_t status = fn((void *)(intptr_t)-1, &addr, &len, new_protect, &old);
    if (old_protect) *old_protect = old;
    return status >= 0 ? 0 : -1;
}
