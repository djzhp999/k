/* v1.1 M0 Stub: metadata verification + direct jump to OEP.
 * Freestanding, no imports, no CRT. All code and read-only data are PIC
 * (RIP-relative). The Builder embeds this PE image in a shell section.
 */
#include <stdint.h>
#include <stddef.h>
#include "stub_layout.h"
#include "stub_keys.h"
#include "sha256.h"
#include "crypto.h"
#include "aes_gcm.h"
#include "peb_api.h"
#include "loader.h"
#include "stub_arch.h"
#include "compress.h"

#include "tweetnacl.h"

/* The C runtime symbols the compiler may emit even with -fno-builtin. */
void *memcpy(void *dst, const void *src, unsigned long long n)
{
    unsigned char *d = (unsigned char *)dst;
    const unsigned char *s = (const unsigned char *)src;
    unsigned long long i;
    for (i = 0; i < n; i++) d[i] = s[i];
    return dst;
}

void *memset(void *dst, int c, unsigned long long n)
{
    unsigned char *d = (unsigned char *)dst;
    unsigned long long i;
    for (i = 0; i < n; i++) d[i] = (unsigned char)c;
    return dst;
}

int memcmp(const void *a, const void *b, unsigned long long n)
{
    const unsigned char *x = (const unsigned char *)a;
    const unsigned char *y = (const unsigned char *)b;
    unsigned long long i;
    for (i = 0; i < n; i++) {
        if (x[i] != y[i]) return (int)x[i] - (int)y[i];
    }
    return 0;
}

void randombytes(unsigned char *p, unsigned long long n)
{
    /* Never called by crypto_sign_open; signing happens in the Builder. */
    (void)p; (void)n;
    for (;;) { }
}

typedef struct __attribute__((packed)) {
    uint32_t magic;
    uint16_t format_version;
    uint16_t policy_version;
    uint32_t metadata_size;
    uint32_t tlv_count;
    uint32_t tlv_table_offset;
    uint32_t header_flags;
    uint16_t stub_version;
    uint16_t reserved0;
    uint32_t reserved1;
} MetadataHeader;

typedef struct __attribute__((packed)) {
    uint16_t type;
    uint16_t entry_flags;
    uint32_t offset;
    uint32_t size;
    uint32_t crc32;
} TlvEntry;

typedef struct __attribute__((packed)) {
    uint16_t type;
    uint16_t flags;
    uint32_t offset;
    uint32_t size;
    uint32_t crc32;
} TlvRef;

typedef struct __attribute__((packed)) {
    uint32_t stub_rva;
    uint32_t entry_offset;
    uint32_t stub_size;
    uint32_t metadata_offset;
    uint32_t correction_offset;
    uint32_t correction_size;
} StubEntryTlv;

typedef struct __attribute__((packed)) {
    uint32_t algorithm_id;
    uint16_t key_version;
    uint16_t rk_scheme_id;
    uint8_t  salt[32];
} KdfParamsTlv;

typedef struct __attribute__((packed)) {
    uint32_t payload_rva;
    uint32_t payload_size;
    uint16_t cipher_id;
    uint16_t reserved;
    uint8_t  nonce[12];
    uint8_t  tag[16];
} PayloadTlv;

#define TLV_STUB_ENTRY      0x0001u
#define TLV_PAYLOAD         0x0002u
#define TLV_OEP             0x0003u
#define TLV_SECTION_TABLE   0x0004u
#define TLV_IMAGE_SIZE      0x0005u
#define TLV_DATADIR_TABLE   0x0006u
#define TLV_IMPORT_META     0x0007u
#define TLV_TLS_META        0x0008u
#define TLV_EXCEPTION_META  0x0009u
#define TLV_RELOC_META      0x000Au
#define TLV_VM_ENTRY_TABLE  0x000Bu
#define TLV_OUTER_HEADER_HASH 0x001Bu
#define TLV_LAYOUT_DESC     0x000Cu
#define TLV_KDF_PARAMS      0x000Du
#define TLV_POLICY_BLOB     0x000Eu
#define TLV_AUTH_BLOB       0x000Fu
#define TLV_GUARD_CF_META   0x0010u
#define TLV_LOAD_CONFIG_META 0x0011u
#define TLV_RESOURCE_META   0x0012u
#define TLV_CERT_META       0x0013u
#define TLV_OVERLAY_META    0x0014u
#define TLV_STUB_HASH       0x0015u
#define TLV_RT_MAC          0x0016u
#define TLV_SIGNATURE       0x0017u
#define TLV_WRAPPED_PEK     0x0018u
#define TLV_LOAD_CONFIG_META 0x0011u
#define TLV_DEVICE_BIND     0x0019u
#define TLV_STAGE_MARKER    0x001Au

#define META_MAGIC 0x4C454853u
#define POLICY_MAGIC 0x494C4F50u

static void fail(void)
{
    __builtin_trap();
    for (;;) { }
}

static int is_known_tlv(uint16_t t)
{
    return (t >= 0x0001u && t <= 0x001Bu);
}

static int find_tlv(const TlvRef *refs, uint32_t count, uint16_t type)
{
    uint32_t i;
    for (i = 0; i < count; i++) {
        if (refs[i].type == type) return (int)i;
    }
    return -1;
}

static int verify_ed25519_detached(const uint8_t *msg, uint32_t len,
                                   const uint8_t *sig, const uint8_t *pk)
{
    uint8_t sm[64 + SHELL_MAX_POLICY_MSG];
    uint8_t out[SHELL_MAX_POLICY_MSG];
    unsigned long long mlen = 0;
    if (len > SHELL_MAX_POLICY_MSG) return 0;
    memcpy(sm, sig, 64);
    memcpy(sm + 64, msg, len);
    if (crypto_sign_open(out, &mlen, sm, (unsigned long long)(64 + len), pk) != 0) return 0;
    return (mlen == len && memcmp(out, msg, len) == 0) ? 1 : 0;
}

static uint32_t make_info(uint8_t *dst, const char *label, uint16_t version)
{
    uint32_t i = 0;
    while (label[i]) { dst[i] = (uint8_t)label[i]; i++; }
    dst[i++] = 0;
    dst[i++] = (uint8_t)(version & 0xFFu);
    dst[i++] = (uint8_t)((version >> 8) & 0xFFu);
    return i;
}

/* Hash metadata content excluding the SIGNATURE and RT_MAC data ranges. */
static void metadata_content_hash(const uint8_t *meta, uint32_t size,
                                  uint32_t a_off, uint32_t a_len,
                                  uint32_t b_off, uint32_t b_len,
                                  uint8_t out[32])
{
    uint32_t end = size - 32u;
    uint32_t s1 = a_off, l1 = a_len, s2 = b_off, l2 = b_len;
    shell_sha256_ctx ctx;
    uint8_t tail[64];

    if (s1 > s2) { s1 = b_off; l1 = b_len; s2 = a_off; l2 = a_len; }
    if ((uint64_t)s1 + l1 > (uint64_t)s2) fail(); /* overlapping exclusions */
    if (s2 < s1 || (uint64_t)s2 + l2 > (uint64_t)end) fail();

    shell_sha256_init(&ctx);
    shell_sha256_update(&ctx, meta, s1);
    if (s1 + l1 < s2) shell_sha256_update(&ctx, meta + s1 + l1, s2 - (s1 + l1));
    if (s2 + l2 < end) shell_sha256_update(&ctx, meta + s2 + l2, end - (s2 + l2));
    shell_sha256_final(&ctx, out);
    (void)tail;
}

static uint64_t stub_image_base(void)
{
    uintptr_t peb = 0, image_base = 0;
#if SHELL_ARCH_X64
    __asm__ volatile("movq %%gs:0x60, %0" : "=r"(peb));
    if (!peb) return 0;
    memcpy(&image_base, (const void *)(uintptr_t)(peb + SHELL_PEB_IMAGE_BASE_OFF), 8);
#else
    __asm__ volatile("movl %%fs:0x30, %0" : "=r"(peb));
    if (!peb) return 0;
    uint32_t base32 = 0;
    memcpy(&base32, (const void *)(uintptr_t)(peb + SHELL_PEB_IMAGE_BASE_OFF), 4);
    image_base = base32;
#endif
    return image_base;
}

static int stub_meta_fits(const uint8_t *meta, uint32_t size)
{
    uint64_t image_base = stub_image_base();
    if (!image_base) return 0;
    const uint8_t *base = (const uint8_t *)(uintptr_t)image_base;
    uint32_t e_lfanew = *(const uint32_t *)(base + 0x3C);
    if (e_lfanew < 0x40 || e_lfanew > 0x1000) return 0;
    if (*(const uint32_t *)(base + e_lfanew) != 0x00004550u) return 0;
    uint16_t nsec = *(const uint16_t *)(base + e_lfanew + 6);
    uint16_t opt_size = *(const uint16_t *)(base + e_lfanew + 20);
    const uint8_t *opt = base + e_lfanew + 24;
    uint16_t magic = *(const uint16_t *)opt;
    if (magic != 0x20B && magic != 0x10B) return 0;
    if (nsec == 0 || nsec > 96 || opt_size < (magic == 0x10B ? 0xE0u : 0xF0u)) return 0;
    uint32_t size_headers = *(const uint32_t *)(opt + 60);
    if (size_headers < 0x40 || size_headers > 0x1000000u) return 0;
    uint64_t sec_off = (uint64_t)(opt - base) + opt_size;
    if (sec_off + (uint64_t)nsec * 40 > size_headers) return 0;
    uint64_t meta_rva = (uint64_t)((uintptr_t)meta - (uintptr_t)base);
    if (meta_rva < 0x10000) return 0;
    for (uint16_t i = 0; i < nsec; i++) {
        const uint8_t *s = base + sec_off + (uint64_t)i * 40;
        uint32_t vsize = *(const uint32_t *)(s + 8);
        uint32_t va = *(const uint32_t *)(s + 12);
        uint32_t rsize = *(const uint32_t *)(s + 16);
        uint64_t span = vsize ? (uint64_t)vsize : (uint64_t)rsize;
        if (!span) continue;
        if (meta_rva >= (uint64_t)va && meta_rva < (uint64_t)va + span) {
            if (meta_rva < (uint64_t)va + 0x10000) return 0;
            if (meta_rva + size > (uint64_t)va + span) return 0;
            return 1;
        }
    }
    return 0;
}

static int stub_rva_fits(uint64_t rva, uint64_t size)
{
    uint64_t image_base = stub_image_base();
    if (!image_base) return 0;
    const uint8_t *base = (const uint8_t *)(uintptr_t)image_base;
    uint32_t e_lfanew = *(const uint32_t *)(base + 0x3C);
    if (e_lfanew < 0x40 || e_lfanew > 0x1000) return 0;
    if (*(const uint32_t *)(base + e_lfanew) != 0x00004550u) return 0;
    uint16_t nsec = *(const uint16_t *)(base + e_lfanew + 6);
    uint16_t opt_size = *(const uint16_t *)(base + e_lfanew + 20);
    const uint8_t *opt = base + e_lfanew + 24;
    uint16_t magic = *(const uint16_t *)opt;
    if (magic != 0x20B && magic != 0x10B) return 0;
    if (nsec == 0 || nsec > 96 || opt_size < (magic == 0x10B ? 0xE0u : 0xF0u)) return 0;
    uint32_t size_headers = *(const uint32_t *)(opt + 60);
    if (size_headers < 0x40 || size_headers > 0x1000000u) return 0;
    uint64_t sec_off = (uint64_t)(opt - base) + opt_size;
    if (sec_off + (uint64_t)nsec * 40 > size_headers) return 0;
    for (uint16_t i = 0; i < nsec; i++) {
        const uint8_t *s = base + sec_off + (uint64_t)i * 40;
        uint32_t vsize = *(const uint32_t *)(s + 8);
        uint32_t va = *(const uint32_t *)(s + 12);
        uint32_t rsize = *(const uint32_t *)(s + 16);
        uint64_t span = vsize ? (uint64_t)vsize : (uint64_t)rsize;
        if (!span) continue;
        if (rva >= va && rva + size <= (uint64_t)va + span) return 1;
    }
    return 0;
}

static int stub_payload_bounds_ok(const uint8_t *meta, const TlvRef *refs,
                                  uint32_t count, const PayloadTlv *pl)
{
    int idx = find_tlv(refs, count, TLV_SECTION_TABLE);
    if (idx < 0) return 0;
    const TlvRef *r = &refs[idx];
    if (r->size < 4u) return 0;
    uint32_t n = 0;
    memcpy(&n, meta + r->offset, 4);
    if (n == 0 || (uint64_t)4u + (uint64_t)n * 28u > r->size) return 0;
    uint64_t p0 = pl->payload_rva, p1 = p0 + pl->payload_size;
    if (p1 < p0) return 0;
    for (uint32_t i = 0; i < n; i++) {
        const uint8_t *rec = meta + r->offset + 4u + (size_t)i * 28u;
        uint32_t va, vsize, rsize;
        memcpy(&va, rec, 4); memcpy(&vsize, rec + 4, 4); memcpy(&rsize, rec + 12, 4);
        uint64_t span = vsize ? (uint64_t)vsize : (uint64_t)rsize;
        if (p0 >= va && p1 <= (uint64_t)va + span) return 1;
    }
    return 0;
}

static int stub_section_plain_size(const uint8_t *meta, const TlvRef *refs,
                                   uint32_t count, uint32_t *total_out)
{
    int idx = find_tlv(refs, count, TLV_SECTION_TABLE);
    if (idx < 0) return 0;
    const TlvRef *r = &refs[idx];
    if (r->size < 4u) return 0;
    uint32_t n = 0;
    memcpy(&n, meta + r->offset, 4);
    if (n == 0 || (uint64_t)4u + (uint64_t)n * 28u > r->size) return 0;
    uint64_t sum = 0;
    for (uint32_t i = 0; i < n; i++) {
        const uint8_t *rec = meta + r->offset + 4u + (size_t)i * 28u;
        uint32_t vsize, rsize;
        memcpy(&vsize, rec + 4, 4); memcpy(&rsize, rec + 12, 4);
        uint32_t m = vsize ? (vsize < rsize ? vsize : rsize) : rsize;
        sum += m;
        if (sum > 0xFFFFFFFFu) return 0;
    }
    *total_out = (uint32_t)sum;
    return 1;
}

static int stub_decrypt_payload(const uint8_t *meta, const TlvRef *refs,
                                uint32_t count, const uint8_t *rk,
                                const KdfParamsTlv *kp, const PayloadTlv *pl)
{
    int idx = find_tlv(refs, count, TLV_WRAPPED_PEK);
    if (idx < 0 || refs[idx].size != 40u) return 0;
    const uint8_t *wrapped = meta + refs[idx].offset;
    uint8_t info[32], kek[32], pek[32];
    uint32_t wrap_len = 32;
    int ok = 1;
    uint32_t ilen = make_info(info, "pek-wrap", kp->key_version);
    shell_hkdf_sha256(rk, 32, kp->salt, 32, info, ilen, kek, 32);
    if (shell_aes256_key_unwrap(kek, wrapped, 40, pek, &wrap_len) != 0 || wrap_len != 32) ok = 0;
    if (ok) {
        uint64_t image_base = stub_image_base();
        if (!image_base) ok = 0;
        else {
            uint8_t *addr = (uint8_t *)(uintptr_t)(image_base + pl->payload_rva);
            uint32_t old_protect = 0;
            if (shell_protect_memory(addr, pl->payload_size, 0x40u, &old_protect) != 0) ok = 0;
            else {
                if (shell_aes256_gcm_decrypt(pek, pl->nonce, addr, pl->payload_size,
                                             NULL, 0, pl->tag, addr) != 0) ok = 0;
                if (shell_protect_memory(addr, pl->payload_size, old_protect, NULL) != 0) ok = 0;
            }
        }
    }
    shell_wipe(info, sizeof(info));
    shell_wipe(kek, sizeof(kek));
    shell_wipe(pek, sizeof(pek));
    return ok;
}

static int stub_write_saved_ptr(uint64_t image_base, uint32_t rva, uintptr_t value)
{
    void *p = (void *)(uintptr_t)(image_base + rva);
    uint32_t old = 0;
    if (shell_protect_memory(p, sizeof(value), 0x04u, &old) != 0) return 0;
    memcpy(p, &value, sizeof(value));
    if (shell_protect_memory(p, sizeof(value), old, NULL) != 0) return 0;
    return 1;
}

static uintptr_t stub_peb_ptr(void)
{
    uintptr_t peb = 0;
#if SHELL_ARCH_X64
    __asm__ volatile("movq %%gs:0x60, %0" : "=r"(peb));
#else
    __asm__ volatile("movl %%fs:0x30, %0" : "=r"(peb));
#endif
    return peb;
}

static int stub_risk_check(const uint8_t *rk, const KdfParamsTlv *kp,
                           uint32_t checks, uint32_t response, uint32_t whitelist)
{
    uintptr_t peb = stub_peb_ptr();
    if (!peb) return 0;
    uint32_t flags = 0;
    uint8_t being = 0;
    uint32_t ntg = 0;
    memcpy(&being, (const void *)(peb + 2u), 1);
    memcpy(&ntg, (const void *)(peb + (SHELL_ARCH_X64 ? 0xBCu : 0x68u)), 4);
    if ((checks & 1u) && !(whitelist & 1u) && being) flags |= 1u;
    if ((checks & 2u) && !(whitelist & 2u) && (ntg & 0x70u)) flags |= 2u;
    if ((checks & 0xCu) && !(whitelist & 0xCu)) {
        typedef int32_t (SHELL_STDCALL *ntqip_t)(void *, uint32_t, void *, uint32_t, uint32_t *);
        ntqip_t ntqip = (ntqip_t)shell_resolve_module_export("ntdll.dll", "NtQueryInformationProcess");
        if (ntqip) {
            void *self = (void *)(uintptr_t)-1;
            uintptr_t dp = 0, dobj = 0;
            uint32_t rl = 0, dflags = 1;
            if ((checks & 4u) && !(whitelist & 4u)) {
                if (ntqip(self, 7u, &dp, (uint32_t)sizeof(dp), &rl) == 0 && dp) flags |= 4u;
                if (ntqip(self, 30u, &dobj, (uint32_t)sizeof(dobj), &rl) == 0 && dobj) flags |= 4u;
            }
            if ((checks & 8u) && !(whitelist & 8u)) {
                if (ntqip(self, 31u, &dflags, (uint32_t)sizeof(dflags), &rl) == 0 && dflags == 0) flags |= 8u;
            }
        }
    }
    uint8_t risk[76];
    memset(risk, 0, sizeof(risk));
    risk[0] = 1; risk[2] = 1; /* version=1, seq=1 */
    risk[4] = (flags & 5u) ? 3u : ((flags & 10u) ? 2u : 0u);
    risk[8] = (uint8_t)(flags & 0xFFu);
    risk[9] = (uint8_t)((flags >> 8) & 0xFFu);
    risk[10] = (uint8_t)((flags >> 16) & 0xFFu);
    risk[11] = (uint8_t)((flags >> 24) & 0xFFu);
    uint8_t info[32], rvk[32];
    uint32_t ilen = make_info(info, "risk-vector", kp->key_version);
    shell_hkdf_sha256(rk, 32, kp->salt, 32, info, ilen, rvk, 32);
    shell_hmac_sha256(rvk, 32, risk, 44, risk + 44);
    {
        uint8_t verify_mac[32];
        shell_hmac_sha256(rvk, 32, risk, 44, verify_mac);
        if (shell_ct_memcmp(verify_mac, risk + 44, 32) != 0) {
            shell_wipe(info, sizeof(info));
            shell_wipe(rvk, sizeof(rvk));
            shell_wipe(verify_mac, sizeof(verify_mac));
            return 0;
        }
        shell_wipe(verify_mac, sizeof(verify_mac));
    }
    shell_wipe(info, sizeof(info));
    shell_wipe(rvk, sizeof(rvk));
    if (flags & 5u) return 0;              /* severity 3 is always fatal */
    if ((flags & 10u) && (response & 1u)) return 0; /* optional severity-2 fail */
    return 1;
}

static int stub_outer_header_hash_ok(const uint8_t *expected)
{
    uint64_t base = stub_image_base();
    if (!base) return 0;
    const uint8_t *p = (const uint8_t *)(uintptr_t)base;
    uint32_t e_lfanew = 0;
    memcpy(&e_lfanew, p + 0x3C, 4);
    if (e_lfanew < 0x40 || e_lfanew > 0x1000) return 0;
    uint32_t pe_sig = 0;
    memcpy(&pe_sig, p + e_lfanew, 4);
    if (pe_sig != 0x00004550u) return 0;
    uint16_t opt_size = 0;
    memcpy(&opt_size, p + e_lfanew + 20, 2);
    uint32_t size_headers = 0;
    memcpy(&size_headers, p + e_lfanew + 24 + 60, 4);
    if (size_headers < 0x40 || size_headers > 0x1000000u) return 0;
    uint8_t digest[32];
    shell_sha256(p, size_headers, digest);
    return shell_ct_memcmp(digest, expected, 32) == 0;
}

static int stub_overlay_hash_ok(const uint8_t *om)
{
    uint64_t overlay_size = 0;
    memcpy(&overlay_size, om, 8);
    uint32_t flags = 0;
    memcpy(&flags, om + 40, 4);
    if (!(flags & 1u) || overlay_size == 0) return 2;

    typedef uint32_t (SHELL_STDCALL *gmn_t)(void *, uint16_t *, uint32_t);
    typedef void *(SHELL_STDCALL *cf_t)(const uint16_t *, uint32_t, uint32_t,
                                        void *, uint32_t, uint32_t, void *);
    typedef int32_t (SHELL_STDCALL *gfse_t)(void *, int64_t *);
    typedef int32_t (SHELL_STDCALL *sfpe_t)(void *, int64_t, int64_t *, uint32_t);
    typedef int32_t (SHELL_STDCALL *rf_t)(void *, void *, uint32_t, uint32_t *, void *);
    typedef int32_t (SHELL_STDCALL *ch_t)(void *);
    gmn_t gmn = (gmn_t)shell_resolve_module_export("kernel32.dll", "GetModuleFileNameW");
    cf_t cf = (cf_t)shell_resolve_module_export("kernel32.dll", "CreateFileW");
    gfse_t gfse = (gfse_t)shell_resolve_module_export("kernel32.dll", "GetFileSizeEx");
    sfpe_t sfpe = (sfpe_t)shell_resolve_module_export("kernel32.dll", "SetFilePointerEx");
    rf_t rf = (rf_t)shell_resolve_module_export("kernel32.dll", "ReadFile");
    ch_t ch = (ch_t)shell_resolve_module_export("kernel32.dll", "CloseHandle");
    if (!gmn || !cf || !gfse || !sfpe || !rf || !ch) return 3;
    uint16_t path[1024];
    uint32_t n = gmn((void *)0, path, 1024u);
    if (n == 0 || n >= 1024u) return 4;
    void *h = cf(path, 0x80000000u, 0x7u, (void *)0, 3u, 0x80u, (void *)0);
    if (h == (void *)(uintptr_t)-1) return 5;
    int64_t file_size = 0;
    if (!gfse(h, &file_size) || file_size < (int64_t)overlay_size) { ch(h); return 6; }
    int64_t offset = file_size - (int64_t)overlay_size;
    if (!sfpe(h, offset, (int64_t *)0, 0u)) { ch(h); return 7; }
    shell_sha256_ctx hc;
    shell_sha256_init(&hc);
    uint8_t buf[4096];
    uint64_t left = overlay_size;
    while (left) {
        uint32_t want = (uint32_t)(left > sizeof(buf) ? sizeof(buf) : left);
        uint32_t got = 0;
        if (!rf(h, buf, want, &got, (void *)0) || got == 0) { ch(h); return 8; }
        shell_sha256_update(&hc, buf, got);
        left -= got;
    }
    uint8_t digest[32];
    shell_sha256_final(&hc, digest);
    int match = shell_ct_memcmp(digest, om + 8, 32) == 0;
    ch(h);
    return match ? 1 : 9;
}

static int stub_self_hash_ok(const uint8_t *stub_base, uint32_t stub_size,
                             uint32_t reloc_rva, uint32_t reloc_size,
                             const uint8_t *expected)
{
    uint64_t image_base = stub_image_base();
    if (!image_base || !stub_base) return 0;
    uint32_t preferred = 0;
    {
        const uint8_t *p = (const uint8_t *)(uintptr_t)image_base;
        uint32_t e_lfanew = 0;
        memcpy(&e_lfanew, p + 0x3C, 4);
        if (e_lfanew < 0x40 || e_lfanew > 0x1000) return 0;
        const uint8_t *opt = p + e_lfanew + 24;
        uint16_t magic = 0;
        memcpy(&magic, opt, 2);
        if (magic == 0x10Bu) memcpy(&preferred, opt + 28, 4);
        else if (magic == 0x20Bu) { uint64_t p64 = 0; memcpy(&p64, opt + 24, 8); preferred = (uint32_t)p64; }
        else return 0;
    }
    if (!reloc_size) {
        uint8_t digest[32];
        shell_sha256(stub_base, stub_size, digest);
        return shell_ct_memcmp(digest, expected, 32) == 0;
    }
    int32_t delta = (int32_t)((uint32_t)(uintptr_t)image_base - preferred);
    if (delta == 0) {
        uint8_t digest[32];
        shell_sha256(stub_base, stub_size, digest);
        return shell_ct_memcmp(digest, expected, 32) == 0;
    }
    uint32_t shell_rva = (uint32_t)((uintptr_t)stub_base - (uintptr_t)image_base);
    const uint8_t *rt = (const uint8_t *)(uintptr_t)(image_base + reloc_rva);
    uint32_t left = reloc_size;
    uint32_t pos[512];
    uint32_t npos = 0;
    while (left >= 8u) {
        uint32_t page = 0, bsize = 0;
        memcpy(&page, rt, 4); memcpy(&bsize, rt + 4, 4);
        if (bsize < 8u || bsize > left) return 0;
        for (uint32_t o = 8u; o + 2u <= bsize; o += 2u) {
            uint16_t e = 0; memcpy(&e, rt + o, 2);
            if ((e >> 12) != 3u) continue;
            uint32_t rva = page + (uint32_t)(e & 0x0FFFu);
            if (rva < shell_rva || rva + 4u > shell_rva + stub_size) return 0;
            if (npos >= (uint32_t)(sizeof(pos) / sizeof(pos[0]))) return 0;
            pos[npos++] = rva - shell_rva;
        }
        rt += bsize; left -= bsize;
    }
    if (left != 0u) return 0;
    /* Insertion sort positions (count is small). */
    for (uint32_t i = 1; i < npos; i++) {
        uint32_t v = pos[i], j = i;
        while (j > 0 && pos[j - 1] > v) { pos[j] = pos[j - 1]; j--; }
        pos[j] = v;
    }
    shell_sha256_ctx hc;
    shell_sha256_init(&hc);
    uint32_t last = 0;
    for (uint32_t i = 0; i < npos; i++) {
        uint32_t p = pos[i];
        if (p < last || p + 4u > stub_size) return 0;
        if (p == last) {
            uint32_t w = 0; memcpy(&w, stub_base + p, 4);
            w = (uint32_t)(w - (uint32_t)delta);
            shell_sha256_update(&hc, (const uint8_t *)&w, 4);
            last = p + 4u;
        } else {
            shell_sha256_update(&hc, stub_base + last, p - last);
            uint32_t w = 0; memcpy(&w, stub_base + p, 4);
            w = (uint32_t)(w - (uint32_t)delta);
            shell_sha256_update(&hc, (const uint8_t *)&w, 4);
            last = p + 4u;
        }
    }
    if (last < stub_size) shell_sha256_update(&hc, stub_base + last, stub_size - last);
    uint8_t digest[32];
    shell_sha256_final(&hc, digest);
    return shell_ct_memcmp(digest, expected, 32) == 0;
}

static int stub_ensure_clr_config(void)
{
    typedef uint32_t (SHELL_STDCALL *gmn_t)(void *, uint16_t *, uint32_t);
    typedef void *(SHELL_STDCALL *cf_t)(const uint16_t *, uint32_t, uint32_t,
                                        void *, uint32_t, uint32_t, void *);
    typedef int32_t (SHELL_STDCALL *wf_t)(void *, const void *, uint32_t, uint32_t *, void *);
    typedef int32_t (SHELL_STDCALL *ch_t)(void *);
    gmn_t gmn = (gmn_t)shell_resolve_module_export("kernel32.dll", "GetModuleFileNameW");
    cf_t cf = (cf_t)shell_resolve_module_export("kernel32.dll", "CreateFileW");
    wf_t wf = (wf_t)shell_resolve_module_export("kernel32.dll", "WriteFile");
    ch_t ch = (ch_t)shell_resolve_module_export("kernel32.dll", "CloseHandle");
    if (!gmn || !cf || !wf || !ch) return 0;
    uint16_t path[1024];
    uint32_t n = gmn((void *)0, path, 1024u);
    if (n == 0 || n >= 1024u - 8u) return 0;
    static const uint16_t ext[8] = {'.','c','o','n','f','i','g', 0};
    for (uint32_t i = 0; i < 8u; i++) path[n + i] = ext[i];
    void *h = cf(path, 0x80000000u, 7u, (void *)0, 3u, 0x80u, (void *)0);
    if (h != (void *)(uintptr_t)-1) { ch(h); return 1; } /* existing config: keep it */
    h = cf(path, 0x40000000u, 7u, (void *)0, 2u, 0x80u, (void *)0);
    if (h == (void *)(uintptr_t)-1) return 0;
    const char cfg[] =
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n"
        "<configuration>\n"
        "  <startup>\n"
        "    <supportedRuntime version=\"v4.0\" />\n"
        "  </startup>\n"
        "</configuration>\n";
    uint32_t written = 0;
    int ok = wf(h, cfg, (uint32_t)(sizeof(cfg) - 1u), &written, (void *)0) &&
             written == (uint32_t)(sizeof(cfg) - 1u);
    ch(h);
    return ok;
}

static int stub_call_clr_exe(uint32_t original_oep, uint32_t original_size_image,
                             uint32_t original_size_headers)
{
    uint64_t image_base = stub_image_base();
    if (!image_base) return 0;
    const uint8_t *p = (const uint8_t *)(uintptr_t)image_base;
    uint32_t e_lfanew = 0;
    memcpy(&e_lfanew, p + 0x3C, 4);
    if (e_lfanew < 0x40 || e_lfanew > 0x1000) return 0;
    uint64_t dd = (uint64_t)e_lfanew + 24u + SHELL_OPT_DATA_DIR_OFF + 14u * 8u;
    uint32_t clr_rva = 0, clr_size = 0;
    memcpy(&clr_rva, p + dd, 4);
    memcpy(&clr_size, p + dd + 4, 4);
    if (!clr_rva && !clr_size) return 0;
    if (!stub_ensure_clr_config()) return -1;
    uint32_t opt_off = (uint32_t)e_lfanew + 24u;
    {
        uint32_t oldp = 0;
        if (shell_protect_memory((void *)(uintptr_t)(p + opt_off + 16u), 48, 0x04u, &oldp) == 0) {
            memcpy((void *)(uintptr_t)(p + opt_off + 16u), &original_oep, 4);
            if (original_size_image)
                memcpy((void *)(uintptr_t)(p + opt_off + 56u), &original_size_image, 4);
            if (original_size_headers)
                memcpy((void *)(uintptr_t)(p + opt_off + 60u), &original_size_headers, 4);
            shell_protect_memory((void *)(uintptr_t)(p + opt_off + 16u), 48, oldp, NULL);
        }
    }
    void *fnp = shell_resolve_module_export("mscoree.dll", "_CorExeMain");
    if (!fnp) return -1;
    ((void (SHELL_STDCALL *)(void))fnp)();
    return 1;
}

static int verify_metadata(const uint8_t *meta)
{
    const MetadataHeader *h = (const MetadataHeader *)meta;
    uint32_t size, count, table_end, i, j;
    uint32_t sig_off = 0, sig_len = 0, rt_off = 0, rt_len = 0;
    TlvRef refs[SHELL_MAX_TLV];
    uint8_t digest[32], info[32], rk[32], rik[32], mac[32];
    int idx;
    const StubEntryTlv *se;
    const KdfParamsTlv *kp;
    const PayloadTlv *pl;
    const uint8_t *pold;
    uint8_t content_hash[32];
    uint32_t policy_checks = 0, policy_response = 2, policy_privacy = 0, policy_whitelist = 0;
    uint32_t x86_reloc_rva = 0, x86_reloc_size = 0;

    if (!stub_meta_fits(meta, 32u)) return __LINE__;
    if (h->magic != META_MAGIC) return __LINE__;
    if (h->format_version != SHELL_FORMAT_VERSION) return __LINE__;
    if (h->stub_version != SHELL_STUB_VERSION) return __LINE__;
    if (h->reserved0 != 0 || h->reserved1 != 0) return __LINE__;
    if (h->tlv_table_offset != 32u) return __LINE__;
    if (h->policy_version < SHELL_MIN_POLICY_VERSION) return __LINE__;
    if (h->header_flags & ~0xFu) return __LINE__;
    if (h->header_flags != 0x4u) return __LINE__; /* M0 baseline: policy only */
    size = h->metadata_size;
    count = h->tlv_count;
    if (size < 32u + 16u + 32u || size > SHELL_MAX_METADATA || (size & 3u)) return __LINE__;
    if (!stub_meta_fits(meta, size)) return __LINE__;
    if (count == 0 || count > SHELL_MAX_TLV) return __LINE__;
    if ((uint64_t)32u + (uint64_t)count * 16u > (uint64_t)(size - 32u)) return __LINE__;
    table_end = 32u + count * 16u;

    /* Parse TLV table, validate bounds, duplicate types, and CRC rules. */
    for (i = 0; i < count; i++) {
        const TlvEntry *e = (const TlvEntry *)(meta + 32u + i * 16u);
        uint64_t end;
        if (e->entry_flags & ~0x3u) return __LINE__;
        if (e->entry_flags & 0x2u) return __LINE__; /* M0 does not implement TLV decryption */
        if (!is_known_tlv(e->type) && (e->entry_flags & 0x1u)) return __LINE__; /* unknown required */
        if ((e->offset & 3u) != 0) return __LINE__;
        if (e->offset < table_end) return __LINE__;
        end = (uint64_t)e->offset + (uint64_t)e->size;
        if (end > (uint64_t)(size - 32u)) return __LINE__;
        for (j = 0; j < i; j++) {
            /* duplicate types (only consider parsed entries) */
            if (refs[j].type == e->type) return __LINE__;
        }
        /* fixed-size sanity for the fields consumed in M0 */
        if (e->type == TLV_STUB_ENTRY && e->size != 24u) return __LINE__;
        if (e->type == TLV_PAYLOAD && e->size != 40u) return __LINE__;
        if (e->type == TLV_OEP && e->size != 16u) return __LINE__;
        if (e->type == TLV_KDF_PARAMS && e->size != 40u) return __LINE__;
        if (e->type == TLV_SIGNATURE && e->size != 64u) return __LINE__;
        if (e->type == TLV_RT_MAC && e->size != 32u) return __LINE__;
        if (e->type == TLV_STUB_HASH && e->size != 32u) return __LINE__;
        if (e->type == TLV_WRAPPED_PEK && e->size != 40u) return __LINE__;
        if (e->type == TLV_IMAGE_SIZE && e->size != 20u) return __LINE__;
        if (e->type == TLV_DATADIR_TABLE && e->size != 128u) return __LINE__;
        if (e->type == TLV_IMPORT_META && e->size != 36u) return __LINE__;
        if (e->type == TLV_EXCEPTION_META && e->size != 16u) return __LINE__;
        if (e->type == TLV_RELOC_META && e->size != 24u) return __LINE__;
        if (e->type == TLV_POLICY_BLOB && e->size < 16u + 64u) return __LINE__;
        if (e->type == TLV_SECTION_TABLE && e->size < 4u) return __LINE__;
        if (e->type == TLV_TLS_META && e->size < 16u) return __LINE__;
        if (e->type == TLV_LOAD_CONFIG_META && e->size != 96u) return __LINE__;
        if (e->type == TLV_OUTER_HEADER_HASH && e->size != 32u) return __LINE__;
        if (e->type == TLV_OVERLAY_META && e->size != 48u) return __LINE__;
        refs[i].type = e->type;
        refs[i].flags = e->entry_flags;
        refs[i].offset = e->offset;
        refs[i].size = e->size;
        refs[i].crc32 = e->crc32;
    }

    /* TLV data ranges must not overlap; SIG/RT_MAC CRC rule. */
    for (i = 0; i < count; i++) {
        for (j = i + 1; j < count; j++) {
            uint64_t a0 = refs[i].offset, a1 = a0 + refs[i].size;
            uint64_t b0 = refs[j].offset, b1 = b0 + refs[j].size;
            if (refs[i].size && refs[j].size && a0 < b1 && b0 < a1) return __LINE__;
        }
    }
    for (i = 0; i < count; i++) {
        const TlvEntry *e = (const TlvEntry *)(meta + 32u + i * 16u);
        if (e->type == TLV_SIGNATURE || e->type == TLV_RT_MAC) {
            if (e->crc32 != 0) return __LINE__;
        } else if (shell_crc32(meta + e->offset, e->size) != e->crc32) {
            return __LINE__;
        }
    }

    /* Required TLVs and header flags. */
    {
        static const uint16_t req[] = {
            TLV_STUB_ENTRY, TLV_PAYLOAD, TLV_OEP, TLV_SECTION_TABLE, TLV_IMAGE_SIZE,
            TLV_DATADIR_TABLE, TLV_IMPORT_META, TLV_EXCEPTION_META, TLV_RELOC_META,
            TLV_KDF_PARAMS, TLV_POLICY_BLOB, TLV_STUB_HASH, TLV_RT_MAC,
            TLV_SIGNATURE, TLV_WRAPPED_PEK
        };
        for (i = 0; i < sizeof(req) / sizeof(req[0]); i++) {
            if (find_tlv(refs, count, req[i]) < 0) return __LINE__;
        }
        if (!(h->header_flags & 0x4u)) return __LINE__; /* policy required in v1.1 */
        if (h->header_flags & 0x1u) { if (find_tlv(refs, count, TLV_AUTH_BLOB) < 0) return __LINE__; }
        else if (find_tlv(refs, count, TLV_AUTH_BLOB) >= 0) return __LINE__;
        if (h->header_flags & 0x2u) {
            if (find_tlv(refs, count, TLV_VM_ENTRY_TABLE) < 0 ||
                find_tlv(refs, count, TLV_LAYOUT_DESC) < 0) return __LINE__;
        } else if (find_tlv(refs, count, TLV_VM_ENTRY_TABLE) >= 0 ||
                   find_tlv(refs, count, TLV_LAYOUT_DESC) >= 0) return __LINE__;
        if (h->header_flags & 0x8u) { if (find_tlv(refs, count, TLV_DEVICE_BIND) < 0) return __LINE__; }
        else if (find_tlv(refs, count, TLV_DEVICE_BIND) >= 0) return __LINE__;
    }

    idx = find_tlv(refs, count, TLV_STUB_ENTRY);
    se = (const StubEntryTlv *)(meta + refs[idx].offset);
    if (se->entry_offset != SHELL_STUB_ENTRY_OFFSET) return __LINE__;
    if (se->metadata_offset != SHELL_STUB_METADATA_OFFSET) return __LINE__;
    if (se->stub_size != SHELL_STUB_IMAGE_SIZE) return __LINE__;
    if (se->correction_offset != 0 || se->correction_size != 0) return __LINE__;
    if (se->metadata_offset - se->entry_offset != SHELL_STUB_METADATA_DELTA) return __LINE__;

    idx = find_tlv(refs, count, TLV_KDF_PARAMS);
    kp = (const KdfParamsTlv *)(meta + refs[idx].offset);
    if (kp->algorithm_id != 1u || kp->rk_scheme_id != SHELL_RK_SCHEME_ID) return __LINE__;

    idx = find_tlv(refs, count, TLV_PAYLOAD);
    pl = (const PayloadTlv *)(meta + refs[idx].offset);
    if (pl->reserved & ~3u) return __LINE__;
    if ((pl->reserved & 2u) && !(pl->reserved & 1u)) return __LINE__;
    if (pl->cipher_id == 0u) {
        if (pl->reserved != 0u || pl->payload_rva != 0u || pl->payload_size != 0u) return __LINE__;
    } else if (pl->cipher_id == 1u) {
        if (pl->payload_rva == 0u || pl->payload_size == 0u) return __LINE__;
    } else {
        return __LINE__;
    }

    idx = find_tlv(refs, count, TLV_SIGNATURE);
    sig_off = refs[idx].offset; sig_len = refs[idx].size;
    idx = find_tlv(refs, count, TLV_RT_MAC);
    rt_off = refs[idx].offset; rt_len = refs[idx].size;

    /* Stub image hash.  x86 ASLR may have relocated absolute words; normalize
     * them back to the preferred base before hashing. */
    {
        const uint8_t *stub_base = meta - SHELL_STUB_METADATA_OFFSET;
        idx = find_tlv(refs, count, TLV_STUB_HASH);
        {
            uint64_t ib = stub_image_base();
            if (ib) {
                const uint8_t *hp = (const uint8_t *)(uintptr_t)ib;
                uint32_t e = 0; memcpy(&e, hp + 0x3C, 4);
                if (e >= 0x40 && e <= 0x1000) {
                    uint32_t dd = e + 24u + SHELL_OPT_DATA_DIR_OFF + 5u * 8u;
                    memcpy(&x86_reloc_rva, hp + dd, 4);
                    memcpy(&x86_reloc_size, hp + dd + 4, 4);
                }
            }
        }
        if (!stub_self_hash_ok(stub_base, se->stub_size, x86_reloc_rva, x86_reloc_size,
                               meta + refs[idx].offset)) return __LINE__;
    }

    /* CONTENT_HASH and metadata signature. */
    metadata_content_hash(meta, size, sig_off, sig_len, rt_off, rt_len, content_hash);
    if (shell_ct_memcmp(content_hash, meta + size - 32u, 32)) return __LINE__;
    {
        uint8_t msg[17 + 32];
        memcpy(msg, "shell-metadata-v2", 17);
        memcpy(msg + 17, content_hash, 32);
        idx = find_tlv(refs, count, TLV_SIGNATURE);
        if (!verify_ed25519_detached(msg, sizeof(msg), meta + refs[idx].offset, SHELL_RELEASE_PUBKEY)) return __LINE__;
    }

    /* Outer PE header hash. */
    {
        idx = find_tlv(refs, count, TLV_OUTER_HEADER_HASH);
        if (idx < 0 || refs[idx].size != 32u) return __LINE__;
        if (!stub_outer_header_hash_ok(meta + refs[idx].offset)) return __LINE__;
    }

    /* Overlay hash is checked after dependencies are loaded (file APIs need kernel32). */

    /* Policy blob: signature + version + min_stub_version. */
    {
        idx = find_tlv(refs, count, TLV_POLICY_BLOB);
        pold = meta + refs[idx].offset;
        if (refs[idx].size < 16u + 64u) return __LINE__;
        if (pold[0] != (uint8_t)'P' || pold[1] != (uint8_t)'O' ||
            pold[2] != (uint8_t)'L' || pold[3] != (uint8_t)'I') return __LINE__;
        if (pold[4] != 1 || pold[5] != 0) return __LINE__; /* format_version=1 */
        if (pold[10] != 0 || pold[11] != 0) return __LINE__; /* reserved */
        if (pold[6] != (uint8_t)(h->policy_version & 0xFFu) ||
            pold[7] != (uint8_t)((h->policy_version >> 8) & 0xFFu)) return __LINE__;
        {
            uint16_t min_stub = (uint16_t)(pold[8] | ((uint16_t)pold[9] << 8));
            if (min_stub > (uint16_t)SHELL_STUB_VERSION) return __LINE__;
        }
        {
            uint32_t body = pold[12] | ((uint32_t)pold[13] << 8) |
                            ((uint32_t)pold[14] << 16) | ((uint32_t)pold[15] << 24);
            uint32_t msglen;
            uint8_t msg[SHELL_MAX_POLICY_MSG];
            if ((uint64_t)16u + body + 64u != refs[idx].size) return __LINE__;
            if (15u + 16u + body > SHELL_MAX_POLICY_MSG) return __LINE__;
            {
                uint32_t bp = 0, checks = 0;
                while (bp + 4u <= body) {
                    uint16_t ty = (uint16_t)(pold[16u + bp] | ((uint16_t)pold[17u + bp] << 8));
                    uint16_t ln = (uint16_t)(pold[18u + bp] | ((uint16_t)pold[19u + bp] << 8));
                    if (bp + 4u + ln > body) return __LINE__;
                    if (ty == 1u) {
                        if (ln != 4u) return __LINE__;
                        checks = (uint32_t)pold[20u + bp] |
                                 ((uint32_t)pold[21u + bp] << 8) |
                                 ((uint32_t)pold[22u + bp] << 16) |
                                 ((uint32_t)pold[23u + bp] << 24);
                    } else if (ty == 2u) {
                        if (ln != 4u) return __LINE__;
                        policy_response = (uint32_t)pold[20u + bp] |
                                          ((uint32_t)pold[21u + bp] << 8) |
                                          ((uint32_t)pold[22u + bp] << 16) |
                                          ((uint32_t)pold[23u + bp] << 24);
                    } else if (ty == 3u) {
                        if (ln != 2u) return __LINE__;
                        policy_privacy = (uint32_t)pold[20u + bp] |
                                         ((uint32_t)pold[21u + bp] << 8);
                    } else if (ty == 4u) {
                        if (ln == 0u || (ln & 1u)) return __LINE__;
                        for (uint32_t wi = 0; wi + 1u < ln; wi += 2u) {
                            uint16_t id = (uint16_t)(pold[20u + bp + wi] |
                                                     ((uint16_t)pold[21u + bp + wi] << 8));
                            if (id == 1u) policy_whitelist |= 1u;
                            else if (id == 2u) policy_whitelist |= 2u;
                            else if (id == 3u) policy_whitelist |= 4u;
                            else if (id == 4u) policy_whitelist |= 8u;
                        }
                    } else {
                        return __LINE__;
                    }
                    bp += 4u + ln;
                }
                if (bp != body) return __LINE__;
                policy_checks = checks;
            }
            memcpy(msg, "shell-policy-v1", 15);
            memcpy(msg + 15, pold, 16u + body);
            msglen = 15u + 16u + body;
            {
                int ok = 0;
                if (h->policy_version < SHELL_POLICY_KEY_SWITCH_START)
                    ok = verify_ed25519_detached(msg, msglen, pold + 16u + body, SHELL_POLICY_PUBKEY);
                else if (h->policy_version < SHELL_POLICY_KEY_SWITCH_END)
                    ok = verify_ed25519_detached(msg, msglen, pold + 16u + body, SHELL_POLICY_PUBKEY) ||
                         verify_ed25519_detached(msg, msglen, pold + 16u + body, SHELL_POLICY_NEXT_PUBKEY);
                else
                    ok = verify_ed25519_detached(msg, msglen, pold + 16u + body, SHELL_POLICY_NEXT_PUBKEY);
                if (!ok) return __LINE__;
            }
        }
    }

    /* RT_MAC over storage image, skipping RT_MAC data only. */
    for (i = 0; i < 32; i++) rk[i] = SHELL_RK_SHARDS[0][i] ^ SHELL_RK_SHARDS[1][i] ^
                                   SHELL_RK_SHARDS[2][i] ^ SHELL_RK_SHARDS[3][i];
    {
        uint32_t ilen = make_info(info, "rt-integrity", kp->key_version);
        shell_hkdf_sha256(rk, 32, kp->salt, 32, info, ilen, rik, 32);
        shell_hmac_sha256_meta(rik, 32, meta, size, rt_off, rt_len, mac);
        {
            int mac_bad = shell_ct_memcmp(mac, meta + rt_off, 32);
            if (mac_bad) {
                shell_wipe(rk, sizeof(rk));
                shell_wipe(rik, sizeof(rik));
                shell_wipe(mac, sizeof(mac));
                return __LINE__;
            }
            (void)policy_privacy;
            if (!stub_risk_check(rk, kp, policy_checks, policy_response, policy_whitelist)) {
                shell_wipe(rk, sizeof(rk)); shell_wipe(rik, sizeof(rik)); shell_wipe(mac, sizeof(mac));
                return __LINE__;
            }
            if (pl->cipher_id == 1u) {
                int full = (pl->reserved & 1u) != 0;
                if (full) {
                    if (!stub_rva_fits(pl->payload_rva, pl->payload_size)) {
                        shell_wipe(rk, sizeof(rk)); shell_wipe(rik, sizeof(rik)); shell_wipe(mac, sizeof(mac));
                        return __LINE__;
                    }
                    if (!stub_decrypt_payload(meta, refs, count, rk, kp, pl)) {
                        shell_wipe(rk, sizeof(rk)); shell_wipe(rik, sizeof(rik)); shell_wipe(mac, sizeof(mac));
                        return __LINE__;
                    }
                    int sec_i = find_tlv(refs, count, TLV_SECTION_TABLE);
                    int imp_i = find_tlv(refs, count, TLV_IMPORT_META);
                    int rel_i = find_tlv(refs, count, TLV_RELOC_META);
                    int dd_i = find_tlv(refs, count, TLV_DATADIR_TABLE);
                    int ex_i = find_tlv(refs, count, TLV_EXCEPTION_META);
                    int tls_i = find_tlv(refs, count, TLV_TLS_META);
                    int lc_i = find_tlv(refs, count, TLV_LOAD_CONFIG_META);
                    if (sec_i < 0 || imp_i < 0 || rel_i < 0 || dd_i < 0 || ex_i < 0) {
                        shell_wipe(rk, sizeof(rk)); shell_wipe(rik, sizeof(rik)); shell_wipe(mac, sizeof(mac));
                        return __LINE__;
                    }
                    uint64_t image_base = stub_image_base();
                    uint32_t cfg_check_rva = 0, cfg_dispatch_rva = 0;
                    uintptr_t saved_check = 0, saved_dispatch = 0;
                    int cfg_copy = 0;
                    if (lc_i >= 0) {
                        const uint8_t *lc = meta + refs[lc_i].offset;
                        uint32_t rva_cfg = 0, flags_cfg = 0, shell_rva = 0, shell_size = 0;
                        memcpy(&shell_rva, lc, 4);
                        memcpy(&shell_size, lc + 4, 4);
                        memcpy(&rva_cfg, lc + 16, 4);
                        memcpy(&cfg_dispatch_rva, lc + 20, 4);
                        memcpy(&flags_cfg, lc + 24, 4);
                        cfg_check_rva = rva_cfg;
                        if (flags_cfg & 1u) {
                            uint8_t cfg_digest[32];
                            if (!shell_rva || !shell_size ||
                                !stub_rva_fits(shell_rva, shell_size)) {
                                shell_wipe(rk, sizeof(rk)); shell_wipe(rik, sizeof(rik)); shell_wipe(mac, sizeof(mac));
                                return __LINE__;
                            }
                            shell_sha256((const uint8_t *)(uintptr_t)(image_base + shell_rva),
                                         shell_size, cfg_digest);
                            if (shell_ct_memcmp(cfg_digest, lc + 32, 32)) {
                                shell_wipe(rk, sizeof(rk)); shell_wipe(rik, sizeof(rik)); shell_wipe(mac, sizeof(mac));
                                return __LINE__;
                            }
                            const uint8_t *lc_copy = (const uint8_t *)(uintptr_t)(image_base + shell_rva);
                            uint64_t table_va = 0, table_count = 0;
#if SHELL_ARCH_X64
                            memcpy(&table_va, lc_copy + 128, 8);
                            memcpy(&table_count, lc_copy + 136, 8);
#else
                            {
                                uint32_t tv = 0, tc = 0;
                                memcpy(&tv, lc_copy + 80, 4); memcpy(&tc, lc_copy + 84, 4);
                                table_va = tv; table_count = tc;
                            }
#endif
                            if (table_va < image_base || table_count == 0 ||
                                table_count > 0x100000ULL) {
                                shell_wipe(rk, sizeof(rk)); shell_wipe(rik, sizeof(rik)); shell_wipe(mac, sizeof(mac));
                                return __LINE__;
                            }
                            uint32_t table_rva = (uint32_t)(table_va - image_base);
                            uint32_t table_size = (uint32_t)(table_count * 4u);
                            if (!stub_rva_fits(table_rva, table_size)) {
                                shell_wipe(rk, sizeof(rk)); shell_wipe(rik, sizeof(rik)); shell_wipe(mac, sizeof(mac));
                                return __LINE__;
                            }
                            shell_sha256((const uint8_t *)(uintptr_t)(image_base + table_rva),
                                         table_size, cfg_digest);
                            if (shell_ct_memcmp(cfg_digest, lc + 64, 32)) {
                                shell_wipe(rk, sizeof(rk)); shell_wipe(rik, sizeof(rik)); shell_wipe(mac, sizeof(mac));
                                return __LINE__;
                            }
                            if (cfg_check_rva && !stub_rva_fits(cfg_check_rva, sizeof(uintptr_t))) {
                                shell_wipe(rk, sizeof(rk)); shell_wipe(rik, sizeof(rik)); shell_wipe(mac, sizeof(mac));
                                return __LINE__;
                            }
                            if (cfg_dispatch_rva && !stub_rva_fits(cfg_dispatch_rva, sizeof(uintptr_t))) {
                                shell_wipe(rk, sizeof(rk)); shell_wipe(rik, sizeof(rik)); shell_wipe(mac, sizeof(mac));
                                return __LINE__;
                            }
                            if (cfg_check_rva) memcpy(&saved_check, (const void *)(uintptr_t)(image_base + cfg_check_rva), sizeof(uintptr_t));
                            if (cfg_dispatch_rva) memcpy(&saved_dispatch, (const void *)(uintptr_t)(image_base + cfg_dispatch_rva), sizeof(uintptr_t));
                            cfg_copy = 1;
                        }
                    }
                    uint8_t *blob = (uint8_t *)(uintptr_t)(image_base + pl->payload_rva);
                    uint8_t *decoded = NULL;
                    uint8_t *restore_ptr = blob;
                    uint32_t restore_size = pl->payload_size;
                    if (pl->reserved & 2u) {
                        uint32_t total = 0;
                        if (!stub_section_plain_size(meta, refs, count, &total)) {
                            shell_wipe(rk, sizeof(rk)); shell_wipe(rik, sizeof(rik)); shell_wipe(mac, sizeof(mac));
                            return __LINE__;
                        }
                        decoded = (uint8_t *)shell_alloc_pages(total);
                        if (!decoded || !shell_lzss_decompress(blob, pl->payload_size, decoded, total)) {
                            if (decoded) shell_free_pages(decoded);
                            shell_wipe(rk, sizeof(rk)); shell_wipe(rik, sizeof(rik)); shell_wipe(mac, sizeof(mac));
                            return __LINE__;
                        }
                        restore_ptr = decoded;
                        restore_size = total;
                    }
                    if (!shell_restore_full_payload(restore_ptr, restore_size,
                            meta + refs[sec_i].offset, refs[sec_i].size,
                            meta + refs[imp_i].offset, refs[imp_i].size,
                            meta + refs[rel_i].offset, refs[rel_i].size,
                            meta + refs[dd_i].offset, refs[dd_i].size)) {
                        if (decoded) shell_free_pages(decoded);
                        shell_wipe(rk, sizeof(rk)); shell_wipe(rik, sizeof(rik)); shell_wipe(mac, sizeof(mac));
                        return __LINE__;
                    }
                    {
                        int overl_i = find_tlv(refs, count, TLV_OVERLAY_META);
                        if (overl_i >= 0) {
                            if (refs[overl_i].size != 48u) {
                                if (decoded) shell_free_pages(decoded);
                                shell_wipe(rk, sizeof(rk)); shell_wipe(rik, sizeof(rik)); shell_wipe(mac, sizeof(mac));
                                return __LINE__;
                            }
                            int ov = stub_overlay_hash_ok(meta + refs[overl_i].offset);
                            if (ov != 1) {
                                if (decoded) shell_free_pages(decoded);
                                shell_wipe(rk, sizeof(rk)); shell_wipe(rik, sizeof(rik)); shell_wipe(mac, sizeof(mac));
                                return 1000 + ov;
                            }
                        }
                    }
                    if (cfg_copy) {
                        if (cfg_check_rva && saved_check && !stub_write_saved_ptr(image_base, cfg_check_rva, saved_check)) {
                            if (decoded) shell_free_pages(decoded);
                            shell_wipe(rk, sizeof(rk)); shell_wipe(rik, sizeof(rik)); shell_wipe(mac, sizeof(mac));
                            return __LINE__;
                        }
                        if (cfg_dispatch_rva && saved_dispatch && !stub_write_saved_ptr(image_base, cfg_dispatch_rva, saved_dispatch)) {
                            if (decoded) shell_free_pages(decoded);
                            shell_wipe(rk, sizeof(rk)); shell_wipe(rik, sizeof(rik)); shell_wipe(mac, sizeof(mac));
                            return __LINE__;
                        }
                    }
                    if (!shell_register_exceptions(meta + refs[ex_i].offset, refs[ex_i].size)) {
                        if (decoded) shell_free_pages(decoded);
                        shell_wipe(rk, sizeof(rk)); shell_wipe(rik, sizeof(rik)); shell_wipe(mac, sizeof(mac));
                        return __LINE__;
                    }
                    if (tls_i >= 0) {
                        if (!shell_call_tls_callbacks(meta + refs[tls_i].offset, refs[tls_i].size)) {
                            if (decoded) shell_free_pages(decoded);
                            shell_wipe(rk, sizeof(rk)); shell_wipe(rik, sizeof(rik)); shell_wipe(mac, sizeof(mac));
                            return __LINE__;
                        }
                    }
                    if (decoded) shell_free_pages(decoded);
                } else {
                    if (!stub_payload_bounds_ok(meta, refs, count, pl)) {
                        shell_wipe(rk, sizeof(rk)); shell_wipe(rik, sizeof(rik)); shell_wipe(mac, sizeof(mac));
                        return __LINE__;
                    }
                    if (!stub_decrypt_payload(meta, refs, count, rk, kp, pl)) {
                        shell_wipe(rk, sizeof(rk)); shell_wipe(rik, sizeof(rik)); shell_wipe(mac, sizeof(mac));
                        return __LINE__;
                    }
                }
            }
            /* S14: re-verify storage metadata RT_MAC and Stub image hash after
             * all payload/section/exception/TLS work. */
            {
                int sh_i = find_tlv(refs, count, TLV_STUB_HASH);
                if (sh_i < 0) return __LINE__;
                if (!stub_self_hash_ok(meta - SHELL_STUB_METADATA_OFFSET, se->stub_size,
                                       x86_reloc_rva, x86_reloc_size,
                                       meta + refs[sh_i].offset)) return __LINE__;
                shell_hmac_sha256_meta(rik, 32, meta, size, rt_off, rt_len, mac);
                if (shell_ct_memcmp(mac, meta + rt_off, 32)) return __LINE__;
            }
            shell_wipe(rk, sizeof(rk));
            shell_wipe(rik, sizeof(rik));
            shell_wipe(mac, sizeof(mac));
            {
                uint32_t original_oep = 0, original_size_image = 0, original_size_headers = 0;
                int oi = find_tlv(refs, count, TLV_OEP);
                if (oi >= 0 && refs[oi].size >= 4u)
                    memcpy(&original_oep, meta + refs[oi].offset, 4);
                int zi = find_tlv(refs, count, TLV_IMAGE_SIZE);
                if (zi >= 0 && refs[zi].size >= 12u) {
                    memcpy(&original_size_image, meta + refs[zi].offset, 4);
                    memcpy(&original_size_headers, meta + refs[zi].offset + 4, 4);
                }
                int clr = stub_call_clr_exe(original_oep, original_size_image, original_size_headers);
                if (clr < 0) return __LINE__;
                if (clr > 0) return __LINE__;
            }
        }
    }
    return 0;
}

static void fail_with(int code)
{
    /* Low byte is a fixed sentinel so a diagnostic line number can never be
     * confused with a normal target exit code (for example 42). */
    uint32_t exit_code = 0xE1DE0000u | (((uint32_t)code & 0xFFFFu) << 8) | 0xDEu;
    if (shell_terminate_process(exit_code) == 0) {
        for (;;) { }
    }
    __asm__ volatile("movl %0, %%eax\n\tud2" :: "r"(code) : "rax");
    for (;;) { }
}

void stub_main(const uint8_t *metadata)
{
    int r = verify_metadata(metadata);
    if (r) fail_with(r);
}
