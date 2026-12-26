#include "packer.h"
#include <windows.h>
#include <bcrypt.h>
#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

extern "C" {
#include "crypto.h"
#include "sha256.h"
#include "tweetnacl.h"
#include "aes.h"
#include "aes_gcm.h"
}
#include "stub_keys.h"
#include "stub_layout.h"

namespace {

struct PackError : std::runtime_error { using std::runtime_error::runtime_error; };

static constexpr uint32_t kMetaMagic = 0x4C454853u; // 'SHEL'
static constexpr uint32_t kPolicyMagic = 0x494C4F50u; // 'POLI'
static constexpr uint16_t kPolicyFormat = 1;
static constexpr uint16_t kPolicyVersion = 2;
static constexpr uint16_t kKeyVersion = 1;

static constexpr uint16_t T_STUB_ENTRY = 0x0001;
static constexpr uint16_t T_PAYLOAD = 0x0002;
static constexpr uint16_t T_OEP = 0x0003;
static constexpr uint16_t T_SECTION_TABLE = 0x0004;
static constexpr uint16_t T_IMAGE_SIZE = 0x0005;
static constexpr uint16_t T_DATADIR_TABLE = 0x0006;
static constexpr uint16_t T_IMPORT_META = 0x0007;
static constexpr uint16_t T_TLS_META = 0x0008;
static constexpr uint16_t T_LOAD_CONFIG_META = 0x0011;
static constexpr uint16_t T_EXCEPTION_META = 0x0009;
static constexpr uint16_t T_RELOC_META = 0x000A;
static constexpr uint16_t T_KDF_PARAMS = 0x000D;
static constexpr uint16_t T_POLICY_BLOB = 0x000E;
static constexpr uint16_t T_STUB_HASH = 0x0015;
static constexpr uint16_t T_RT_MAC = 0x0016;
static constexpr uint16_t T_SIGNATURE = 0x0017;
static constexpr uint16_t T_WRAPPED_PEK = 0x0018;
static constexpr uint16_t T_OUTER_HEADER_HASH = 0x001B;
static constexpr uint16_t T_OVERLAY_META = 0x0014;

static uint16_t rd16(const std::vector<uint8_t>& b, size_t off)
{
    if (off + 2 > b.size()) throw PackError("truncated input");
    return (uint16_t)(b[off] | ((uint16_t)b[off + 1] << 8));
}
static uint32_t rd32(const std::vector<uint8_t>& b, size_t off)
{
    if (off + 4 > b.size()) throw PackError("truncated input");
    return (uint32_t)b[off] | ((uint32_t)b[off + 1] << 8) |
           ((uint32_t)b[off + 2] << 16) | ((uint32_t)b[off + 3] << 24);
}
static uint64_t rd64(const std::vector<uint8_t>& b, size_t off)
{
    return (uint64_t)rd32(b, off) | ((uint64_t)rd32(b, off + 4) << 32);
}
static void wr16(std::vector<uint8_t>& b, size_t off, uint16_t v)
{
    if (off + 2 > b.size()) throw PackError("buffer overflow");
    b[off] = (uint8_t)(v & 0xFF); b[off + 1] = (uint8_t)(v >> 8);
}
static void wr32(std::vector<uint8_t>& b, size_t off, uint32_t v)
{
    if (off + 4 > b.size()) throw PackError("buffer overflow");
    b[off] = (uint8_t)v; b[off + 1] = (uint8_t)(v >> 8);
    b[off + 2] = (uint8_t)(v >> 16); b[off + 3] = (uint8_t)(v >> 24);
}
static void add16(std::vector<uint8_t>& v, uint16_t x)
{
    v.push_back((uint8_t)(x & 0xFF)); v.push_back((uint8_t)(x >> 8));
}
static void add32(std::vector<uint8_t>& v, uint32_t x)
{
    v.push_back((uint8_t)x); v.push_back((uint8_t)(x >> 8));
    v.push_back((uint8_t)(x >> 16)); v.push_back((uint8_t)(x >> 24));
}
static void add64(std::vector<uint8_t>& v, uint64_t x)
{
    add32(v, (uint32_t)x); add32(v, (uint32_t)(x >> 32));
}
static uint64_t align_up(uint64_t x, uint64_t a)
{
    if (!a) throw PackError("zero alignment");
    return (x + a - 1) / a * a;
}

static std::wstring widen_ascii(const std::string& s)
{
    return std::wstring(s.begin(), s.end());
}

static std::vector<uint8_t> read_file(const std::wstring& path)
{
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE)
        throw PackError("open failed (Win32 error " + std::to_string(GetLastError()) + ")");
    LARGE_INTEGER sz{};
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart < 0 || sz.QuadPart > 0x40000000LL) {
        CloseHandle(h);
        throw PackError("bad file size");
    }
    std::vector<uint8_t> data((size_t)sz.QuadPart);
    size_t done = 0;
    while (done < data.size()) {
        DWORD got = 0;
        DWORD want = (DWORD)std::min<size_t>(data.size() - done, 0x40000000u);
        if (!ReadFile(h, data.data() + done, want, &got, nullptr) || got == 0) {
            CloseHandle(h);
            throw PackError("read failed (Win32 error " + std::to_string(GetLastError()) + ")");
        }
        done += got;
    }
    CloseHandle(h);
    return data;
}

static void write_file(const std::wstring& path, const std::vector<uint8_t>& data)
{
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE)
        throw PackError("create output failed (Win32 error " + std::to_string(GetLastError()) + ")");
    size_t done = 0;
    while (done < data.size()) {
        DWORD put = 0;
        DWORD want = (DWORD)std::min<size_t>(data.size() - done, 0x40000000u);
        if (!WriteFile(h, data.data() + done, want, &put, nullptr) || put == 0) {
            CloseHandle(h);
            throw PackError("write failed (Win32 error " + std::to_string(GetLastError()) + ")");
        }
        done += put;
    }
    CloseHandle(h);
}

static void random_bytes(uint8_t* p, size_t n)
{
    while (n) {
        ULONG chunk = (ULONG)std::min<size_t>(n, 0x40000000u);
        if (BCryptGenRandom(nullptr, p, chunk, BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0)
            throw PackError("BCryptGenRandom failed");
        p += chunk; n -= chunk;
    }
}

static std::wstring join_path(const std::wstring& dir, const std::wstring& name)
{
    if (dir.empty()) return name;
    wchar_t last = dir.back();
    if (last == L'\\' || last == L'/') return dir + name;
    return dir + L"\\" + name;
}

static std::wstring to_wide_error(const std::exception& e)
{
    return widen_ascii(e.what());
}

// ---------------------------------------------------------------------------
// PE32+ parsing / section append
// ---------------------------------------------------------------------------
struct Section {
    std::string name;
    uint32_t vsize = 0, va = 0, rsize = 0, roff = 0, chars = 0;
};
struct PEInfo {
    std::vector<uint8_t> data;
    uint32_t e_lfanew = 0, coff = 0, opt = 0, opt_size = 0;
    uint16_t machine = 0, characteristics = 0, num_sections = 0;
    uint32_t entry = 0, section_align = 0, file_align = 0;
    uint64_t image_base = 0;
    uint32_t size_image = 0, size_headers = 0, checksum = 0;
    uint16_t subsystem = 0, dll_chars = 0;
    bool x64 = true;
    uint32_t data_dir_offset = 0;
    std::array<std::pair<uint32_t, uint32_t>, 16> dirs{};
    std::vector<Section> sections;
    uint32_t section_table = 0;
};

static PEInfo parse_pe(std::vector<uint8_t> data)
{
    if (data.size() < 0x40 || data[0] != 'M' || data[1] != 'Z') throw PackError("not an MZ file");
    PEInfo pe;
    pe.data = std::move(data);
    pe.e_lfanew = rd32(pe.data, 0x3C);
    if ((uint64_t)pe.e_lfanew + 24 > pe.data.size()) throw PackError("truncated PE header");
    if (std::memcmp(pe.data.data() + pe.e_lfanew, "PE\0\0", 4) != 0) throw PackError("not a PE file");
    pe.coff = pe.e_lfanew + 4;
    pe.machine = rd16(pe.data, pe.coff);
    pe.num_sections = rd16(pe.data, pe.coff + 2);
    uint32_t symptr = rd32(pe.data, pe.coff + 8);
    pe.opt_size = rd16(pe.data, pe.coff + 16);
    pe.characteristics = rd16(pe.data, pe.coff + 18);
    pe.opt = pe.coff + 20;
    if ((uint64_t)pe.opt + pe.opt_size > pe.data.size()) throw PackError("truncated optional header");
    uint16_t magic = rd16(pe.data, pe.opt);
    pe.x64 = magic == 0x20B;
    if (!pe.x64 && magic != 0x10B) throw PackError("only PE32 (x86) or PE32+ (x64) is supported");
    if (pe.opt_size < (pe.x64 ? 0xF0u : 0xE0u)) throw PackError("optional header too small");
    pe.entry = rd32(pe.data, pe.opt + 16);
    pe.image_base = pe.x64 ? rd64(pe.data, pe.opt + 24) : (uint64_t)rd32(pe.data, pe.opt + 28);
    pe.section_align = rd32(pe.data, pe.opt + 32);
    pe.file_align = rd32(pe.data, pe.opt + 36);
    pe.size_image = rd32(pe.data, pe.opt + 56);
    pe.size_headers = rd32(pe.data, pe.opt + 60);
    pe.checksum = rd32(pe.data, pe.opt + 64);
    pe.subsystem = rd16(pe.data, pe.opt + 68);
    pe.dll_chars = rd16(pe.data, pe.opt + 70);
    pe.data_dir_offset = pe.x64 ? 112u : 96u;
    uint32_t num_dirs = rd32(pe.data, pe.opt + (pe.x64 ? 108u : 92u));
    for (uint32_t i = 0; i < 16; i++) {
        if (i < num_dirs && (uint64_t)pe.opt + pe.data_dir_offset + i * 8 + 8 <= pe.data.size())
            pe.dirs[i] = {rd32(pe.data, pe.opt + pe.data_dir_offset + i * 8),
                          rd32(pe.data, pe.opt + pe.data_dir_offset + i * 8 + 4)};
        else
            pe.dirs[i] = {0, 0};
    }
    pe.section_table = pe.opt + pe.opt_size;
    if ((uint64_t)pe.section_table + pe.num_sections * 40 > pe.data.size())
        throw PackError("truncated section table");
    for (uint16_t i = 0; i < pe.num_sections; i++) {
        size_t o = pe.section_table + i * 40;
        Section s;
        size_t n = 0;
        while (n < 8 && pe.data[o + n] != 0) n++;
        s.name.assign((const char*)pe.data.data() + o, n);
        s.vsize = rd32(pe.data, o + 8);
        s.va = rd32(pe.data, o + 12);
        s.rsize = rd32(pe.data, o + 16);
        s.roff = rd32(pe.data, o + 20);
        s.chars = rd32(pe.data, o + 36);
        pe.sections.push_back(s);
    }
    (void)symptr;
    return pe;
}

static void check_m0_supported(const PEInfo& pe, bool allow_overlay = false)
{
    if (pe.x64) {
        if (pe.machine != 0x8664) throw PackError("PE32+ image is not AMD64");
    } else {
        if (pe.machine != 0x14C) throw PackError("PE32 image is not x86");
    }
    if (pe.characteristics & 0x2000) throw PackError("E_DLL_UNSUPPORTED: M0 supports EXE only");
    if (pe.size_headers > pe.data.size() || pe.size_headers < pe.opt) throw PackError("bad SizeOfHeaders");
    if (pe.section_align < pe.file_align || pe.file_align == 0) throw PackError("bad alignment");
    if (pe.dirs[4].first != 0 || pe.dirs[4].second != 0) throw PackError("E_CERT_UNSUPPORTED: certificate table present");
    if (rd32(pe.data, pe.coff + 8) != 0) throw PackError("E_SYMTAB_UNSUPPORTED: COFF symbol table present");
    uint64_t end = pe.size_headers;
    for (const auto& s : pe.sections) {
        if (s.rsize) end = std::max<uint64_t>(end, (uint64_t)s.roff + s.rsize);
        if (s.rsize && s.roff < pe.size_headers) throw PackError("section raw data overlaps headers");
    }
    if (pe.data.size() > end && !allow_overlay) {
        for (size_t i = (size_t)end; i < pe.data.size(); i++)
            if (pe.data[i] != 0) throw PackError("E_OVERLAY_UNSUPPORTED: overlay data present");
    }
    if (pe.size_image == 0) throw PackError("bad SizeOfImage");
}

static uint32_t new_section_rva(const PEInfo& pe)
{
    uint64_t end = pe.size_image;
    for (const auto& s : pe.sections) {
        uint64_t se = (uint64_t)s.va + std::max(s.vsize, s.rsize);
        end = std::max(end, align_up(se, pe.section_align));
    }
    return (uint32_t)align_up(end, pe.section_align);
}

static bool rva_to_raw(const PEInfo& pe, uint32_t rva, uint32_t& out)
{
    for (const auto& s : pe.sections) {
        uint64_t span = std::max(s.vsize, s.rsize);
        if (s.rsize && rva >= s.va && rva < (uint64_t)s.va + span) {
            out = (uint32_t)(s.roff + (rva - s.va));
            return true;
        }
    }
    return false;
}

static void shift_pointer_fields(std::vector<uint8_t>& f, const PEInfo& pe, uint32_t delta)
{
    if (!delta) return;
    for (uint16_t i = 0; i < pe.num_sections; i++) {
        size_t off = pe.section_table + i * 40;
        for (size_t field : {24u, 28u}) {
            uint32_t p = rd32(f, off + field);
            if (p) wr32(f, off + field, p + delta);
        }
    }
    uint32_t debug_rva = pe.dirs[6].first, debug_size = pe.dirs[6].second;
    if (debug_rva && debug_size && debug_size % 28 == 0) {
        uint32_t raw = 0;
        if (!rva_to_raw(pe, debug_rva, raw)) return;
        for (uint32_t i = 0; i < debug_size / 28; i++) {
            size_t off = (size_t)raw + delta + (size_t)i * 28;
            if (off + 28 > f.size()) throw PackError("debug directory out of range");
            uint32_t p = rd32(f, off + 24);
            if (p) wr32(f, off + 24, p + delta);
        }
    }
}

static std::vector<uint8_t> build_packed_pe(const PEInfo& pe, const std::vector<uint8_t>& shell, uint32_t entry_offset)
{
    if (shell.empty()) throw PackError("empty shell data");
    if (pe.num_sections > 0xFFFF - 1) throw PackError("too many sections");
    const uint32_t nsec = pe.num_sections;
    const uint32_t old_headers = pe.size_headers;
    const size_t old_header_end = (size_t)pe.section_table + (size_t)nsec * 40;
    const size_t new_header_end = old_header_end + 40;
    uint32_t new_headers = (uint32_t)align_up(std::max<uint32_t>(old_headers, (uint32_t)new_header_end), pe.file_align);
    if (new_headers < old_headers) throw PackError("size overflow");
    uint32_t delta = new_headers - old_headers;
    uint32_t rva = new_section_rva(pe);
    uint32_t vsize = (uint32_t)shell.size();
    uint32_t rsize = (uint32_t)align_up(vsize, pe.file_align);
    uint64_t new_size_image = align_up((uint64_t)rva + vsize, pe.section_align);
    if ((uint64_t)rva + vsize > 0xFFFFFFFFULL || new_size_image > 0x80000000ULL)
        throw PackError("packed image too large");
    std::vector<uint8_t> header(pe.data.begin(), pe.data.begin() + old_headers);
    if (delta) header.resize(header.size() + delta, 0);
    std::vector<uint8_t> tail(pe.data.begin() + old_headers, pe.data.end());
    for (uint16_t i = 0; i < nsec; i++) {
        size_t off = (size_t)pe.section_table + i * 40;
        uint32_t ptr = rd32(header, off + 20);
        if (ptr) wr32(header, off + 20, ptr + delta);
    }
    std::vector<uint8_t> f;
    f.reserve(header.size() + tail.size() + shell.size() + pe.file_align);
    f.insert(f.end(), header.begin(), header.end());
    f.insert(f.end(), tail.begin(), tail.end());
    shift_pointer_fields(f, pe, delta);
    uint32_t new_raw = (uint32_t)align_up(f.size(), pe.file_align);
    if (f.size() < new_raw) f.resize(new_raw, 0);
    f.insert(f.end(), shell.begin(), shell.end());
    if (f.size() < (size_t)new_raw + rsize) f.resize((size_t)new_raw + rsize, 0);
    wr16(f, pe.coff + 2, (uint16_t)(nsec + 1));
    wr32(f, pe.opt + 16, rva + entry_offset);
    wr32(f, pe.opt + 56, (uint32_t)new_size_image);
    wr32(f, pe.opt + 60, new_headers);
    wr32(f, pe.opt + 64, 0);
    size_t ns = old_header_end;
    const char nm[8] = {'.', 's', 'h', 'l', 0, 0, 0, 0};
    for (size_t i = 0; i < 8; i++) f[ns + i] = (uint8_t)nm[i];
    wr32(f, ns + 8, vsize); wr32(f, ns + 12, rva); wr32(f, ns + 16, rsize); wr32(f, ns + 20, new_raw);
    wr32(f, ns + 24, 0); wr32(f, ns + 28, 0); wr16(f, ns + 32, 0); wr16(f, ns + 34, 0);
    wr32(f, ns + 36, 0x60000060u);
    return f;
}

// ---------------------------------------------------------------------------
// Crypto helpers
// ---------------------------------------------------------------------------
struct Keys {
    std::vector<uint8_t> rel_seed, rel_pub, pol_seed, pol_pub, pol_next_seed, pol_next_pub, rk;
};

static Keys load_keys(const std::wstring& data_dir)
{
    Keys k;
    auto rd = [&](const wchar_t* name, size_t want) {
        auto d = read_file(join_path(data_dir, name));
        if (d.size() != want) throw PackError("bad key file size");
        return d;
    };
    k.rel_seed = rd(L"release_priv.bin", 32);
    k.rel_pub = rd(L"release_pub.bin", 32);
    k.pol_seed = rd(L"policy_priv.bin", 32);
    k.pol_pub = rd(L"policy_pub.bin", 32);
    if (GetFileAttributesW(join_path(data_dir, L"policy_next_priv.bin").c_str()) != INVALID_FILE_ATTRIBUTES &&
        GetFileAttributesW(join_path(data_dir, L"policy_next_pub.bin").c_str()) != INVALID_FILE_ATTRIBUTES) {
        k.pol_next_seed = rd(L"policy_next_priv.bin", 32);
        k.pol_next_pub = rd(L"policy_next_pub.bin", 32);
        if (std::memcmp(k.pol_next_pub.data(), SHELL_POLICY_NEXT_PUBKEY, 32) != 0)
            throw PackError("policy_next_pub.bin does not match stub_keys.h");
    }
    k.rk = rd(L"rk.bin", 32);
    // The builder is compiled with stub_keys.h; ensure the data files match it.
    if (std::memcmp(k.rel_pub.data(), SHELL_RELEASE_PUBKEY, 32) != 0 ||
        std::memcmp(k.pol_pub.data(), SHELL_POLICY_PUBKEY, 32) != 0)
        throw PackError("key files do not match stub_keys.h (rebuild stub with tools/build_stub.py)");
    {
        std::array<uint8_t, 32> acc{};
        for (int n = 0; n < 4; n++)
            for (int i = 0; i < 32; i++) acc[i] ^= SHELL_RK_SHARDS[n][i];
        if (std::memcmp(acc.data(), k.rk.data(), 32) != 0)
            throw PackError("rk.bin does not match SHELL_RK_SHARDS (rebuild stub)");
    }
    return k;
}

static std::array<uint8_t, 64> make_sign_key(const std::vector<uint8_t>& seed, const std::vector<uint8_t>& pub)
{
    std::array<uint8_t, 64> sk{};
    std::copy(seed.begin(), seed.end(), sk.begin());
    std::copy(pub.begin(), pub.end(), sk.begin() + 32);
    return sk;
}

static std::vector<uint8_t> ed_sign_detached(const std::vector<uint8_t>& msg, const std::array<uint8_t, 64>& sk)
{
    std::vector<uint8_t> sm(64 + msg.size());
    unsigned long long smlen = 0;
    if (crypto_sign(sm.data(), &smlen, msg.data(), (unsigned long long)msg.size(), sk.data()) != 0)
        throw PackError("Ed25519 sign failed");
    if (smlen != 64 + msg.size()) throw PackError("Ed25519 sign length mismatch");
    return std::vector<uint8_t>(sm.begin(), sm.begin() + 64);
}

static std::vector<uint8_t> kdf_info(const char* label, uint16_t ver)
{
    std::vector<uint8_t> v;
    while (*label) v.push_back((uint8_t)*label++);
    v.push_back(0);
    add16(v, ver);
    return v;
}

static std::vector<uint8_t> hkdf(const std::vector<uint8_t>& ikm, const std::vector<uint8_t>& salt,
                                 const char* label, uint16_t ver)
{
    auto info = kdf_info(label, ver);
    std::vector<uint8_t> out(32);
    if (ikm.size() > 0xFFFFFFFFULL || salt.size() > 0xFFFFFFFFULL || info.size() > 0xFFFFFFFFULL)
        throw PackError("kdf input too large");
    shell_hkdf_sha256(ikm.data(), (uint32_t)ikm.size(), salt.data(), (uint32_t)salt.size(),
                      info.data(), (uint32_t)info.size(), out.data(), 32);
    return out;
}

static std::vector<uint8_t> aes_key_wrap_256(const std::vector<uint8_t>& kek, const std::vector<uint8_t>& plain)
{
    if (kek.size() != 32 || plain.empty() || plain.size() % 8 != 0)
        throw PackError("bad AES-KW input");
    const size_t n = plain.size() / 8;
    if (n < 2) throw PackError("AES-KW needs at least 2 blocks");
    uint8_t a[8];
    std::memset(a, 0xA6, sizeof(a));
    std::vector<uint8_t> r(plain.begin(), plain.end());
    struct AES_ctx ctx;
    AES_init_ctx(&ctx, kek.data());
    uint8_t b[16];
    for (int j = 0; j < 6; j++) {
        for (size_t i = 1; i <= n; i++) {
            std::memcpy(b, a, 8);
            std::memcpy(b + 8, r.data() + (i - 1) * 8, 8);
            AES_ECB_encrypt(&ctx, b);
            uint64_t t = (uint64_t)n * (uint64_t)j + i;
            for (size_t k = 0; k < 8; k++) a[k] = (uint8_t)(b[k] ^ (uint8_t)(t >> (56 - 8 * k)));
            std::memcpy(r.data() + (i - 1) * 8, b + 8, 8);
        }
    }
    std::vector<uint8_t> out;
    out.reserve(plain.size() + 8);
    out.insert(out.end(), a, a + 8);
    out.insert(out.end(), r.begin(), r.end());
    return out;
}

// ---------------------------------------------------------------------------
// Metadata (format 2)
// ---------------------------------------------------------------------------
struct TlvIn {
    uint16_t type;
    std::vector<uint8_t> data;
};

static std::vector<uint8_t> build_policy_blob(const Keys& keys, uint16_t policy_version, bool use_next)
{
    if (use_next && keys.pol_next_seed.empty())
        throw PackError("policy_next_priv.bin is required for --policy-next");
    std::vector<uint8_t> h;
    add32(h, kPolicyMagic);
    add16(h, kPolicyFormat);
    add16(h, policy_version);
    add16(h, (uint16_t)SHELL_STUB_VERSION);
    add16(h, 0);
    // Policy body TLV: type 0x0001 (checks), length 4, u32 flags.
    const uint8_t body[22] = {
        0x01, 0x00, 0x04, 0x00, 0x0F, 0x00, 0x00, 0x00,
        0x02, 0x00, 0x04, 0x00, 0x02, 0x00, 0x00, 0x00,
        0x03, 0x00, 0x02, 0x00, 0x00, 0x00};
    add32(h, sizeof(body));
    std::vector<uint8_t> msg;
    const char label[] = "shell-policy-v1";
    msg.insert(msg.end(), label, label + sizeof(label) - 1);
    msg.insert(msg.end(), h.begin(), h.end());
    msg.insert(msg.end(), body, body + sizeof(body));
    auto sk = use_next ? make_sign_key(keys.pol_next_seed, keys.pol_next_pub)
                       : make_sign_key(keys.pol_seed, keys.pol_pub);
    auto sig = ed_sign_detached(msg, sk);
    h.insert(h.end(), body, body + sizeof(body));
    h.insert(h.end(), sig.begin(), sig.end());
    return h;
}

static void resign_metadata(std::vector<uint8_t>& meta, const Keys& keys)
{
    uint32_t count = rd32(meta, 12);
    struct Entry { uint16_t t; uint32_t off, sz; };
    std::vector<Entry> es;
    for (uint32_t i = 0; i < count; i++) {
        size_t o = 32 + (size_t)i * 16;
        Entry e{rd16(meta, o), rd32(meta, o + 4), rd32(meta, o + 8)};
        es.push_back(e);
        uint32_t crc = (e.t == T_SIGNATURE || e.t == T_RT_MAC) ? 0
                      : shell_crc32(meta.data() + e.off, e.sz);
        wr32(meta, o + 12, crc);
    }
    auto find = [&](uint16_t t) -> Entry {
        for (const auto& e : es) if (e.t == t) return e;
        throw PackError("metadata resign: missing TLV");
    };
    Entry sig = find(T_SIGNATURE), rt = find(T_RT_MAC), kdf = find(T_KDF_PARAMS);
    uint32_t size = (uint32_t)meta.size(), end = size - 32;
    std::array<std::pair<uint32_t,uint32_t>,2> ranges{{
        {sig.off, sig.off + sig.sz}, {rt.off, rt.off + rt.sz}
    }};
    std::sort(ranges.begin(), ranges.end());
    shell_sha256_ctx hc; shell_sha256_init(&hc);
    uint32_t pos = 0;
    for (auto& r : ranges) {
        if (r.first > end) throw PackError("metadata resign: bad range");
        if (pos < r.first) shell_sha256_update(&hc, meta.data() + pos, r.first - pos);
        pos = std::max(pos, r.second);
    }
    if (pos < end) shell_sha256_update(&hc, meta.data() + pos, end - pos);
    uint8_t ch[32]; shell_sha256_final(&hc, ch);
    std::copy(ch, ch + 32, meta.begin() + end);
    std::vector<uint8_t> msg;
    const char label[] = "shell-metadata-v2";
    msg.insert(msg.end(), label, label + sizeof(label) - 1);
    msg.insert(msg.end(), ch, ch + 32);
    auto sigv = ed_sign_detached(msg, make_sign_key(keys.rel_seed, keys.rel_pub));
    std::copy(sigv.begin(), sigv.end(), meta.begin() + sig.off);
    std::vector<uint8_t> salt(meta.begin() + kdf.off + 8, meta.begin() + kdf.off + 40);
    auto rik = hkdf(keys.rk, salt, "rt-integrity", kKeyVersion);
    std::vector<uint8_t> skip;
    skip.reserve(size - rt.sz);
    skip.insert(skip.end(), meta.begin(), meta.begin() + rt.off);
    skip.insert(skip.end(), meta.begin() + rt.off + rt.sz, meta.end());
    uint8_t mac[32];
    shell_hmac_sha256(rik.data(), 32, skip.data(), (uint32_t)skip.size(), mac);
    std::copy(mac, mac + 32, meta.begin() + rt.off);
}

struct TlvOut {
    uint16_t type;
    uint16_t flags;
    uint32_t off;
    uint32_t size;
    uint32_t crc;
};

struct M1aPayload {
    uint32_t rva = 0;
    uint32_t size = 0;
    uint16_t reserved = 0;
    uint8_t nonce[12]{};
    uint8_t tag[16]{};
};
struct M1aContext {
    M1aPayload payload;
    std::vector<uint8_t> pek;
    std::vector<uint8_t> salt;
    std::vector<uint8_t> blob;
};

static std::vector<uint8_t> _pack(const PEInfo& pe, const Keys& keys,
                                  const std::vector<uint8_t>& stub_hash, uint32_t stub_rva,
                                  const M1aContext *m1a, const std::vector<uint8_t> *tls_meta,
                                  const std::vector<uint8_t> *loadcfg_meta,
                                  const std::vector<uint8_t> *overlay_meta,
                                  uint16_t policy_version, bool policy_next)
{
    std::vector<TlvIn> tlvs;
    auto add = [&](uint16_t t, std::vector<uint8_t> d) {
        tlvs.push_back(TlvIn{t, std::move(d)});
    };

    std::vector<uint8_t> stub_entry;
    add32(stub_entry, stub_rva);
    add32(stub_entry, (uint32_t)SHELL_STUB_ENTRY_OFFSET);
    add32(stub_entry, (uint32_t)SHELL_STUB_IMAGE_SIZE);
    add32(stub_entry, (uint32_t)SHELL_STUB_METADATA_OFFSET);
    add32(stub_entry, 0);
    add32(stub_entry, 0);
    add(T_STUB_ENTRY, stub_entry);

    std::vector<uint8_t> payload;
    if (m1a) {
        add32(payload, m1a->payload.rva); add32(payload, m1a->payload.size);
        add16(payload, 1); add16(payload, m1a->payload.reserved);
        payload.insert(payload.end(), m1a->payload.nonce, m1a->payload.nonce + 12);
        payload.insert(payload.end(), m1a->payload.tag, m1a->payload.tag + 16);
    } else {
        add32(payload, 0); add32(payload, 0); add16(payload, 0); add16(payload, 0);
        payload.insert(payload.end(), 12, 0);
        payload.insert(payload.end(), 16, 0);
    }
    add(T_PAYLOAD, payload);

    std::vector<uint8_t> oep;
    add32(oep, pe.entry); add32(oep, 0); add64(oep, pe.image_base);
    add(T_OEP, oep);

    std::vector<uint8_t> st;
    add32(st, (uint32_t)pe.sections.size());
    for (const auto& s : pe.sections) {
        add32(st, s.va); add32(st, s.vsize); add32(st, s.roff); add32(st, s.rsize); add32(st, s.chars);
        uint8_t nm[8] = {0};
        size_t n = std::min<size_t>(s.name.size(), 8);
        std::memcpy(nm, s.name.data(), n);
        st.insert(st.end(), nm, nm + 8);
    }
    add(T_SECTION_TABLE, st);

    std::vector<uint8_t> isz;
    add32(isz, pe.size_image); add32(isz, pe.size_headers); add32(isz, pe.section_align);
    add32(isz, pe.file_align); add32(isz, pe.checksum);
    add(T_IMAGE_SIZE, isz);

    std::vector<uint8_t> dd;
    for (auto d : pe.dirs) { add32(dd, d.first); add32(dd, d.second); }
    add(T_DATADIR_TABLE, dd);

    std::vector<uint8_t> imp;
    add32(imp, pe.dirs[1].first); add32(imp, pe.dirs[1].second);
    add32(imp, pe.dirs[12].first); add32(imp, pe.dirs[12].second);
    add32(imp, pe.dirs[11].first); add32(imp, pe.dirs[11].second);
    add32(imp, pe.dirs[13].first); add32(imp, pe.dirs[13].second);
    uint32_t imp_flags = (pe.dirs[11].first || pe.dirs[11].second ? 1u : 0u) |
                         (pe.dirs[13].first || pe.dirs[13].second ? 2u : 0u);
    add32(imp, imp_flags);
    add(T_IMPORT_META, imp);

    std::vector<uint8_t> ex;
    add32(ex, pe.dirs[3].first); add32(ex, pe.dirs[3].second); add32(ex, 0); add32(ex, 0);
    add(T_EXCEPTION_META, ex);

    std::vector<uint8_t> rel;
    add32(rel, pe.dirs[5].first); add32(rel, pe.dirs[5].second);
    add32(rel, (pe.characteristics & 0x0001) ? 1u : 0u); add32(rel, 0); add64(rel, pe.image_base);
    add(T_RELOC_META, rel);

    std::vector<uint8_t> salt(32);
    if (m1a) salt = m1a->salt; else random_bytes(salt.data(), salt.size());
    std::vector<uint8_t> kdf;
    add32(kdf, 1); add16(kdf, kKeyVersion); add16(kdf, (uint16_t)SHELL_RK_SCHEME_ID);
    kdf.insert(kdf.end(), salt.begin(), salt.end());
    add(T_KDF_PARAMS, kdf);

    add(T_POLICY_BLOB, build_policy_blob(keys, policy_version, policy_next));

    // WRAPPED_PEK: random PEK wrapped with KEK = HKDF(RK, salt, "pek-wrap", version).
    std::vector<uint8_t> pek(32);
    if (m1a) pek = m1a->pek; else random_bytes(pek.data(), pek.size());
    auto kek = hkdf(keys.rk, salt, "pek-wrap", kKeyVersion);
    auto wrapped = aes_key_wrap_256(kek, pek);
    add(T_WRAPPED_PEK, wrapped);
    add(T_OUTER_HEADER_HASH, std::vector<uint8_t>(32, 0));
    if (tls_meta && !tls_meta->empty()) add(T_TLS_META, *tls_meta);
    if (loadcfg_meta && !loadcfg_meta->empty()) add(T_LOAD_CONFIG_META, *loadcfg_meta);
    if (overlay_meta && !overlay_meta->empty()) add(T_OVERLAY_META, *overlay_meta);

    add(T_STUB_HASH, stub_hash);
    add(T_RT_MAC, std::vector<uint8_t>(32, 0));
    add(T_SIGNATURE, std::vector<uint8_t>(64, 0));

    std::sort(tlvs.begin(), tlvs.end(), [](const TlvIn& a, const TlvIn& b) { return a.type < b.type; });
    const uint32_t n = (uint32_t)tlvs.size();
    const uint32_t table_end = 32u + 16u * n;
    std::vector<uint8_t> data_area;
    std::vector<TlvOut> out;
    out.reserve(n);
    for (auto& t : tlvs) {
        while ((table_end + data_area.size()) % 4) data_area.push_back(0);
        uint32_t off = (uint32_t)(table_end + data_area.size());
        data_area.insert(data_area.end(), t.data.begin(), t.data.end());
        uint32_t crc = (t.type == T_SIGNATURE || t.type == T_RT_MAC) ? 0u :
                       (uint32_t)shell_crc32(t.data.data(), (uint32_t)t.data.size());
        out.push_back(TlvOut{t.type, 1, off, (uint32_t)t.data.size(), crc});
    }
    while ((table_end + data_area.size()) % 4) data_area.push_back(0);
    uint32_t meta_size = (uint32_t)(table_end + data_area.size() + 32);
    if (meta_size > 64u * 1024u * 1024u) throw PackError("metadata too large");
    std::vector<uint8_t> meta(meta_size, 0);
    wr32(meta, 0, kMetaMagic);
    wr16(meta, 4, (uint16_t)SHELL_FORMAT_VERSION);
    wr16(meta, 6, policy_version);
    wr32(meta, 8, meta_size);
    wr32(meta, 12, n);
    wr32(meta, 16, 32);
    wr32(meta, 20, 0x4); // policy only (M0)
    wr16(meta, 24, (uint16_t)SHELL_STUB_VERSION);
    wr16(meta, 26, 0);
    wr32(meta, 28, 0);
    for (uint32_t i = 0; i < n; i++) {
        size_t o = 32 + (size_t)i * 16;
        wr16(meta, o, out[i].type); wr16(meta, o + 2, out[i].flags);
        wr32(meta, o + 4, out[i].off); wr32(meta, o + 8, out[i].size); wr32(meta, o + 12, out[i].crc);
    }
    std::copy(data_area.begin(), data_area.end(), meta.begin() + table_end);

    auto find_out = [&](uint16_t t) -> TlvOut {
        for (const auto& o : out) if (o.type == t) return o;
        throw PackError("internal: TLV not found");
    };
    TlvOut sig_t = find_out(T_SIGNATURE);
    TlvOut rt_t = find_out(T_RT_MAC);
    uint32_t end = meta_size - 32;
    std::array<std::pair<uint32_t, uint32_t>, 2> ranges{{
        {sig_t.off, sig_t.off + sig_t.size},
        {rt_t.off, rt_t.off + rt_t.size}
    }};
    std::sort(ranges.begin(), ranges.end());
    shell_sha256_ctx hc;
    shell_sha256_init(&hc);
    uint32_t pos = 0;
    for (auto& r : ranges) {
        if (r.first > end) throw PackError("bad excluded range");
        if (pos < r.first) shell_sha256_update(&hc, meta.data() + pos, r.first - pos);
        pos = std::max(pos, r.second);
    }
    if (pos < end) shell_sha256_update(&hc, meta.data() + pos, end - pos);
    uint8_t content_hash[32];
    shell_sha256_final(&hc, content_hash);
    std::copy(content_hash, content_hash + 32, meta.begin() + end);

    std::vector<uint8_t> msg;
    const char mlabel[] = "shell-metadata-v2";
    msg.insert(msg.end(), mlabel, mlabel + sizeof(mlabel) - 1);
    msg.insert(msg.end(), content_hash, content_hash + 32);
    auto rel_sk = make_sign_key(keys.rel_seed, keys.rel_pub);
    auto sig = ed_sign_detached(msg, rel_sk);
    std::copy(sig.begin(), sig.end(), meta.begin() + sig_t.off);

    auto rik = hkdf(keys.rk, salt, "rt-integrity", kKeyVersion);
    std::vector<uint8_t> skip;
    skip.reserve(meta_size - rt_t.size);
    skip.insert(skip.end(), meta.begin(), meta.begin() + rt_t.off);
    skip.insert(skip.end(), meta.begin() + rt_t.off + rt_t.size, meta.end());
    uint8_t mac[32];
    shell_hmac_sha256(rik.data(), 32, skip.data(), (uint32_t)skip.size(), mac);
    std::copy(mac, mac + 32, meta.begin() + rt_t.off);
    return meta;
}

static std::wstring hex_w(const uint8_t* p, size_t n)
{
    static const wchar_t* digits = L"0123456789abcdef";
    std::wstring s;
    s.reserve(n * 2);
    for (size_t i = 0; i < n; i++) {
        s.push_back(digits[p[i] >> 4]);
        s.push_back(digits[p[i] & 0xF]);
    }
    return s;
}

} // namespace

extern "C" void randombytes(unsigned char* p, unsigned long long n)
{
    while (n) {
        ULONG chunk = (ULONG)(n > 0x40000000ULL ? 0x40000000ULL : n);
        if (BCryptGenRandom(nullptr, p, chunk, BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0)
            TerminateProcess(GetCurrentProcess(), 0xE0000001u);
        p += chunk; n -= chunk;
    }
}

std::wstring kw_selftest_hex()
{
    std::vector<uint8_t> kek(32), plain(32);
    for (size_t i = 0; i < 32; i++) { kek[i] = (uint8_t)i; plain[i] = (uint8_t)(32 + i); }
    return hex_w(aes_key_wrap_256(kek, plain).data(), 40);
}

std::wstring kw_unwrap_selftest_hex()
{
    std::vector<uint8_t> kek(32), plain(32);
    for (size_t i = 0; i < 32; i++) { kek[i] = (uint8_t)i; plain[i] = (uint8_t)(32 + i); }
    auto wrapped = aes_key_wrap_256(kek, plain);
    uint8_t out[32]; uint32_t outlen = 0;
    if (shell_aes256_key_unwrap(kek.data(), wrapped.data(), (uint32_t)wrapped.size(), out, &outlen) != 0 || outlen != 32)
        throw PackError("AES-KW unwrap selftest failed");
    return hex_w(out, 32);
}

std::wstring gcm_selftest_hex()
{
    uint8_t key[32], iv[12], pt[100], ct[100], tag[16];
    for (size_t i = 0; i < 32; i++) key[i] = (uint8_t)i;
    for (size_t i = 0; i < 12; i++) iv[i] = (uint8_t)i;
    for (size_t i = 0; i < 100; i++) pt[i] = (uint8_t)i;
    if (shell_aes256_gcm_encrypt(key, iv, pt, 100, nullptr, 0, ct, tag) != 0)
        throw PackError("GCM encrypt selftest failed");
    std::vector<uint8_t> out(ct, ct + 100);
    out.insert(out.end(), tag, tag + 16);
    return hex_w(out.data(), out.size());
}

std::wstring exe_dir_w()
{
    wchar_t buf[32768];
    DWORD n = GetModuleFileNameW(nullptr, buf, (DWORD)(sizeof(buf) / sizeof(buf[0])));
    if (!n || n >= sizeof(buf) / sizeof(buf[0])) return L".";
    std::wstring s(buf, n);
    size_t pos = s.find_last_of(L"\\/");
    return pos == std::wstring::npos ? L"." : s.substr(0, pos);
}

bool data_files_ready(const std::wstring& dataDir)
{
    static const wchar_t* names[] = {
        L"stub_image.bin", L"stub_image_x86.bin", L"stub_x86_relocs.bin",
        L"release_priv.bin", L"release_pub.bin",
        L"policy_priv.bin", L"policy_pub.bin", L"rk.bin",
    };
    for (const wchar_t* name : names) {
        if (GetFileAttributesW(join_path(dataDir, name).c_str()) == INVALID_FILE_ATTRIBUTES)
            return false;
    }
    return true;
}

static void prepare_m1a(PEInfo& pe, M1aContext& out)
{
    if (pe.dirs[5].first != 0 || pe.dirs[5].second != 0)
        throw PackError("E_M1_RELOC_UNSUPPORTED: M1a requires no base relocation directory");
    Section *target = nullptr;
    for (auto& s : pe.sections) {
        uint64_t span = std::max<uint32_t>(s.vsize, s.rsize);
        if (pe.entry >= s.va && (uint64_t)pe.entry < (uint64_t)s.va + span) { target = &s; break; }
    }
    if (!target) throw PackError("E_M1: OEP not inside a section");
    uint64_t tspan = std::max<uint32_t>(target->vsize, target->rsize);
    for (int idx : {1, 3, 5, 9, 10, 11, 12, 13}) {
        uint32_t rva = pe.dirs[idx].first, size = pe.dirs[idx].second;
        if ((rva || size) && rva >= target->va && (uint64_t)rva < (uint64_t)target->va + tspan)
            throw PackError("E_M1_SECTION_IN_USE: loader data directory inside encrypted section");
    }
    uint32_t n = target->vsize ? std::min<uint32_t>(target->vsize, target->rsize) : target->rsize;
    if (n == 0) throw PackError("E_M1: empty primary section");
    if ((uint64_t)(pe.entry - target->va) >= n) throw PackError("E_M1: OEP outside section raw payload");
    if ((uint64_t)target->roff + n > pe.data.size()) throw PackError("E_M1: truncated primary section");
    std::vector<uint8_t> plain(pe.data.begin() + target->roff, pe.data.begin() + target->roff + n);
    std::vector<uint8_t> pek(32), salt(32);
    random_bytes(pek.data(), pek.size());
    random_bytes(salt.data(), salt.size());
    random_bytes(out.payload.nonce, 12);
    std::vector<uint8_t> ct(n);
    if (shell_aes256_gcm_encrypt(pek.data(), out.payload.nonce, plain.data(), n,
                                 nullptr, 0, ct.data(), out.payload.tag) != 0)
        throw PackError("M1a AES-GCM encrypt failed");
    std::copy(ct.begin(), ct.end(), pe.data.begin() + target->roff);
    out.payload.rva = target->va;
    out.payload.size = n;
    out.pek = std::move(pek);
    out.salt = std::move(salt);
}

static bool lzss_compress(const std::vector<uint8_t>& in, std::vector<uint8_t>& out)
{
    const size_t n = in.size();
    if (n < 3) return false;
    std::vector<uint32_t> table(1u << 16, 0xFFFFFFFFu);
    out.clear();
    out.reserve(n);
    auto hash3 = [&](size_t i) -> uint32_t {
        uint32_t k = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8) | in[i + 2];
        return ((k * 2654435761u) >> 16) & 0xFFFFu;
    };
    size_t i = 0;
    while (i < n) {
        bool matched = false;
        if (i + 2 < n) {
            uint32_t h = hash3(i);
            uint32_t j = table[h];
            if (j != 0xFFFFFFFFu && j < i && i - j <= 65535u &&
                in[j] == in[i] && in[j + 1] == in[i + 1] && in[j + 2] == in[i + 2]) {
                uint32_t len = 3;
                while (len < 65535u && i + len < n && in[j + len] == in[i + len]) len++;
                if (len >= 4) {
                    out.push_back(1);
                    out.push_back((uint8_t)(len & 0xFF));
                    out.push_back((uint8_t)(len >> 8));
                    uint32_t dist = (uint32_t)(i - j);
                    out.push_back((uint8_t)(dist & 0xFF));
                    out.push_back((uint8_t)(dist >> 8));
                    for (size_t k = i; k < i + len && k + 2 < n; k++) table[hash3(k)] = (uint32_t)k;
                    i += len;
                    matched = true;
                }
            }
        }
        if (matched) continue;
        out.push_back(0);
        out.push_back(in[i]);
        if (i + 2 < n) table[hash3(i)] = (uint32_t)i;
        i++;
    }
    return out.size() < n;
}

struct CfgCopy {
    std::vector<uint8_t> lc_copy;
    std::vector<uint8_t> table;
    uint32_t lc_rva = 0, lc_size = 0;
    uint32_t check_rva = 0, dispatch_rva = 0;
    size_t table_off = 0;
};

static bool parse_loadcfg(const PEInfo& pe, CfgCopy& out)
{
    uint32_t lc_rva = pe.dirs[10].first, lc_size = pe.dirs[10].second;
    if (!lc_rva && !lc_size) return false;
    if (!lc_rva || lc_size < (pe.x64 ? 0x98u : 0x60u))
        throw PackError("E_CFG_UNSUPPORTED: malformed LoadConfig directory");
    uint32_t raw = 0;
    if (!rva_to_raw(pe, lc_rva, raw)) throw PackError("E_CFG_UNSUPPORTED: LoadConfig not in a section");
    uint64_t check_va, dispatch_va, table_va, count;
    uint32_t flags;
    if (pe.x64) {
        check_va = rd64(pe.data, raw + 112);
        dispatch_va = rd64(pe.data, raw + 120);
        table_va = rd64(pe.data, raw + 128);
        count = rd64(pe.data, raw + 136);
        flags = rd32(pe.data, raw + 144);
    } else {
        check_va = rd32(pe.data, raw + 72);
        dispatch_va = rd32(pe.data, raw + 76);
        table_va = rd32(pe.data, raw + 80);
        count = rd32(pe.data, raw + 84);
        flags = rd32(pe.data, raw + 88);
    }
    if (!(flags & 0x100u) || !table_va || count == 0 || count > 0x100000ULL) return false;
    if (table_va < pe.image_base) throw PackError("E_CFG_UNSUPPORTED: Guard CF table below image base");
    uint32_t table_rva = (uint32_t)(table_va - pe.image_base);
    uint32_t table_raw = 0;
    if (!rva_to_raw(pe, table_rva, table_raw) ||
        (uint64_t)table_raw + count * 4u > pe.data.size())
        throw PackError("E_CFG_UNSUPPORTED: Guard CF function table not in image");
    out.lc_rva = lc_rva; out.lc_size = lc_size;
    out.lc_copy.assign(pe.data.begin() + raw, pe.data.begin() + raw + lc_size);
    out.table.assign(pe.data.begin() + table_raw, pe.data.begin() + table_raw + (size_t)count * 4u);
    out.table_off = pe.x64 ? 128u : 80u;
    auto to_rva = [&](uint64_t va) -> uint32_t {
        if (va < pe.image_base || va >= pe.image_base + pe.size_image) return 0;
        return (uint32_t)(va - pe.image_base);
    };
    out.check_rva = to_rva(check_va);
    out.dispatch_rva = to_rva(dispatch_va);
    return true;
}

static std::pair<uint32_t, uint32_t> build_x86_outer_reloc_table(
        std::vector<uint8_t>& stub, const std::vector<uint32_t>& relocs,
        uint32_t magic_off, uint32_t rva)
{
    std::vector<uint32_t> pos = relocs;
    pos.push_back(magic_off);
    std::sort(pos.begin(), pos.end());
    pos.erase(std::unique(pos.begin(), pos.end()), pos.end());
    std::vector<std::pair<uint32_t, std::vector<uint16_t>>> blocks;
    for (uint32_t p : pos) {
        if ((uint64_t)p + 4 > stub.size()) throw PackError("x86 stub relocation outside image");
        uint32_t va = rva + p;
        uint32_t page = va & ~0xFFFu;
        uint16_t off = (uint16_t)(va & 0xFFFu);
        auto it = std::find_if(blocks.begin(), blocks.end(), [&](const auto& b) { return b.first == page; });
        if (it == blocks.end()) blocks.push_back({page, {off}});
        else it->second.push_back(off);
    }
    std::vector<uint8_t> table;
    for (auto& b : blocks) {
        std::sort(b.second.begin(), b.second.end());
        b.second.erase(std::unique(b.second.begin(), b.second.end()), b.second.end());
        uint32_t size = (uint32_t)((8u + 2u * b.second.size() + 3u) & ~3u);
        add32(table, b.first); add32(table, size);
        for (uint16_t off : b.second) { uint16_t e = (uint16_t)(0x3000u | off); table.push_back((uint8_t)(e & 0xFF)); table.push_back((uint8_t)(e >> 8)); }
        while (table.size() % 4u) table.push_back(0);
    }
    const uint32_t table_off = 0xF000u;
    if (table_off + table.size() > stub.size()) throw PackError("x86 outer reloc table does not fit");
    std::copy(table.begin(), table.end(), stub.begin() + table_off);
    return {rva + table_off, (uint32_t)table.size()};
}

static std::vector<uint8_t> parse_tls(const PEInfo& pe)
{
    uint32_t rva = pe.dirs[9].first, size = pe.dirs[9].second;
    if (!rva && !size) return {};
    if (!rva || size < (pe.x64 ? 40u : 24u))
        throw PackError("E_TLS_UNSUPPORTED: malformed TLS directory");
    uint32_t raw = 0;
    if (!rva_to_raw(pe, rva, raw))
        throw PackError("E_TLS_UNSUPPORTED: TLS directory not in a section");
    uint64_t start = 0, end = 0, callbacks = 0;
    uint32_t zero_fill = 0;
    if (pe.x64) {
        start = rd64(pe.data, raw);
        end = rd64(pe.data, raw + 8);
        callbacks = rd64(pe.data, raw + 24);
        zero_fill = rd32(pe.data, raw + 32);
    } else {
        start = rd32(pe.data, raw);
        end = rd32(pe.data, raw + 4);
        callbacks = rd32(pe.data, raw + 12);
        zero_fill = rd32(pe.data, raw + 20);
    }
    if (end < start || end - start != 0 || zero_fill != 0)
        throw PackError("E_TLS_UNSUPPORTED: TLS raw data or zero-fill is not supported");
    std::vector<uint32_t> cbs;
    if (callbacks) {
        if (callbacks < pe.image_base) throw PackError("E_TLS_UNSUPPORTED: bad TLS callback address");
        uint32_t cb_rva = (uint32_t)(callbacks - pe.image_base);
        uint32_t cb_raw = 0;
        if (!rva_to_raw(pe, cb_rva, cb_raw))
            throw PackError("E_TLS_UNSUPPORTED: TLS callback array not in a section");
        uint32_t step = pe.x64 ? 8u : 4u;
        for (uint32_t i = 0; i < 1024; i++) {
            size_t off = (size_t)cb_raw + (size_t)i * step;
            if (off + step > pe.data.size())
                throw PackError("E_TLS_UNSUPPORTED: TLS callback array truncated");
            uint64_t va = pe.x64 ? rd64(pe.data, off) : (uint64_t)rd32(pe.data, off);
            if (!va) break;
            if (va < pe.image_base) throw PackError("E_TLS_UNSUPPORTED: bad TLS callback RVA");
            uint64_t r = va - pe.image_base;
            if (r == 0 || r > pe.size_image) throw PackError("E_TLS_UNSUPPORTED: TLS callback outside image");
            cbs.push_back((uint32_t)r);
        }
        if (cbs.size() >= 1024) throw PackError("E_TLS_UNSUPPORTED: too many TLS callbacks");
    }
    std::vector<uint8_t> out;
    add32(out, rva); add32(out, size); add32(out, (uint32_t)cbs.size()); add32(out, 0);
    for (uint32_t r : cbs) add32(out, r);
    return out;
}

static void strip_certificate(PEInfo& pe)
{
    uint32_t off = pe.dirs[4].first, size = pe.dirs[4].second;
    if (!off && !size) return;
    if (!size || (uint64_t)off + size > pe.data.size())
        throw PackError("E_CERT_UNSUPPORTED: malformed certificate table");
    uint64_t end = pe.size_headers;
    for (const auto& s : pe.sections) if (s.rsize) end = std::max<uint64_t>(end, (uint64_t)s.roff + s.rsize);
    if (off < end || (uint64_t)off + size != pe.data.size())
        throw PackError("E_OVERLAY_UNSUPPORTED: certificate table is not the final file payload");
    pe.data.resize(off);
    pe.dirs[4] = {0, 0};
    wr32(pe.data, pe.opt + pe.data_dir_offset + 4 * 8, 0);
    wr32(pe.data, pe.opt + pe.data_dir_offset + 4 * 8 + 4, 0);
}

static void prepare_m1b(PEInfo& pe, M1aContext& out)
{
    std::vector<uint8_t> plain;
    for (const auto& sec : pe.sections) {
        uint32_t n = sec.vsize ? std::min(sec.vsize, sec.rsize) : sec.rsize;
        if (!n) continue;
        if ((uint64_t)sec.roff + n > pe.data.size()) throw PackError("E_M1b: truncated section");
        plain.insert(plain.end(), pe.data.begin() + sec.roff, pe.data.begin() + sec.roff + n);
    }
    if (plain.empty()) throw PackError("E_M1b: empty payload");
    std::vector<uint8_t> pek(32), salt(32);
    random_bytes(pek.data(), pek.size());
    random_bytes(salt.data(), salt.size());
    random_bytes(out.payload.nonce, 12);
    std::vector<uint8_t> compressed;
    bool use_compressed = lzss_compress(plain, compressed);
    const std::vector<uint8_t>& enc_plain = use_compressed ? compressed : plain;
    std::vector<uint8_t> ct(enc_plain.size());
    if (shell_aes256_gcm_encrypt(pek.data(), out.payload.nonce, enc_plain.data(), (uint32_t)enc_plain.size(),
                                 nullptr, 0, ct.data(), out.payload.tag) != 0)
        throw PackError("E_M1b: AES-GCM encrypt failed");
    // Zero original raw data; Loader will map zeros, Stub restores from blob.
    for (const auto& sec : pe.sections) {
        if (sec.rsize && (uint64_t)sec.roff + sec.rsize <= pe.data.size())
            std::fill(pe.data.begin() + sec.roff, pe.data.begin() + sec.roff + sec.rsize, 0);
    }
    // Remove Loader-facing tables; Stub restores the original header at the end.
    for (int idx : {1, 3, 5, 9, 10, 11, 12, 13, 14}) {
        wr32(pe.data, pe.opt + pe.data_dir_offset + idx * 8, 0);
        wr32(pe.data, pe.opt + pe.data_dir_offset + idx * 8 + 4, 0);
    }
    out.payload.rva = 1; // placeholder; final rva is computed from metadata size
    out.payload.size = (uint32_t)ct.size();
    out.payload.reserved = (uint16_t)(1u | (use_compressed ? 2u : 0u));
    out.pek = std::move(pek);
    out.salt = std::move(salt);
    out.blob = std::move(ct);
}

bool pack_m0(const std::wstring& inputPath, const std::wstring& outputPath,
             const std::wstring& dataDir, PackReport& report, std::wstring& error,
             bool m1a, bool m1b, uint16_t policy_version, bool policy_next)
{
    try {
        auto input = read_file(inputPath);
        PEInfo pe = parse_pe(std::move(input));
        if (m1b) strip_certificate(pe);
        check_m0_supported(pe, m1b);
        for (const auto& s : pe.sections)
            if (s.name == ".shl") throw PackError("input already contains .shl");
        CfgCopy cfg;
        bool cfg_found = m1b && parse_loadcfg(pe, cfg);
        bool x86_aslr = m1b && !pe.x64 && !cfg_found &&
                        pe.dirs[14].first == 0 && pe.dirs[14].second == 0;
        if (!pe.x64 || cfg_found) {
            if (x86_aslr) {
                wr16(pe.data, pe.opt + 70, (uint16_t)(rd16(pe.data, pe.opt + 70) | 0x40u));
            } else {
                // CFG LoadConfig copies use absolute VAs; force the preferred base.
                wr16(pe.data, pe.opt + 70, (uint16_t)(rd16(pe.data, pe.opt + 70) & ~0x40u));
                wr32(pe.data, pe.opt + pe.data_dir_offset + 5 * 8, 0);
                wr32(pe.data, pe.opt + pe.data_dir_offset + 5 * 8 + 4, 0);
            }
        }
        std::vector<uint8_t> tls_meta;
        if (m1b) tls_meta = parse_tls(pe);
        else if (pe.dirs[9].first || pe.dirs[9].second)
            throw PackError("E_TLS_UNSUPPORTED: TLS is only supported in M1b");
        std::vector<uint8_t> overlay, overlay_meta;
        uint64_t overlay_end = 0;
        if (m1b) {
            overlay_end = pe.size_headers;
            for (const auto& sec : pe.sections)
                if (sec.rsize) overlay_end = std::max<uint64_t>(overlay_end, (uint64_t)sec.roff + sec.rsize);
            if (pe.data.size() > overlay_end) {
                overlay.assign(pe.data.begin() + (size_t)overlay_end, pe.data.end());
                if (!overlay.empty()) {
                    uint8_t oh[32];
                    shell_sha256(overlay.data(), (uint32_t)overlay.size(), oh);
                    add64(overlay_meta, (uint64_t)overlay.size());
                    overlay_meta.insert(overlay_meta.end(), oh, oh + 32);
                    add32(overlay_meta, 1); add32(overlay_meta, 0);
                }
            }
        }
        Keys keys = load_keys(dataDir);
        M1aContext m1actx;
        if (m1a && m1b) throw PackError("choose one payload mode");
        if (m1b) prepare_m1b(pe, m1actx);
        else if (m1a) prepare_m1a(pe, m1actx);
        auto stub = read_file(join_path(dataDir, pe.x64 ? L"stub_image.bin" : L"stub_image_x86.bin"));
        if (stub.size() != SHELL_STUB_IMAGE_SIZE) throw PackError("stub image size mismatch");
        std::vector<uint32_t> stub_relocs;
        if (!pe.x64) {
            auto rb = read_file(join_path(dataDir, L"stub_x86_relocs.bin"));
            if (rb.size() < 4) throw PackError("bad x86 relocation file");
            uint32_t cnt = rd32(rb, 0);
            if (rb.size() != 4u + (size_t)cnt * 4u) throw PackError("bad x86 relocation file size");
            for (uint32_t i = 0; i < cnt; i++) stub_relocs.push_back(rd32(rb, 4u + i * 4u));
        }
        uint32_t rva = new_section_rva(pe);
        uint32_t x86_reloc_rva = 0, x86_reloc_size = 0;
        if (!pe.x64) {
            uint32_t delta = (uint32_t)(pe.image_base + rva - 0x10000000u);
            for (uint32_t rel : stub_relocs) {
                if ((uint64_t)rel + 4 > stub.size()) throw PackError("x86 stub relocation outside image");
                wr32(stub, rel, rd32(stub, rel) + delta);
            }
            const uint8_t magic[4] = {0x41, 0x54, 0x45, 0x4D};
            size_t mp = std::string::npos;
            for (size_t i = 0; i + 4 <= stub.size(); i++) {
                if (std::memcmp(stub.data() + i, magic, 4) == 0) {
                    if (mp != std::string::npos) throw PackError("duplicate x86 metadata magic");
                    mp = i;
                }
            }
            if (mp == std::string::npos) throw PackError("x86 metadata magic not found");
            uint32_t meta_va = (uint32_t)(pe.image_base + rva + 0x10000u);
            wr32(stub, mp, meta_va);
            if (x86_aslr) {
                auto rr = build_x86_outer_reloc_table(stub, stub_relocs, (uint32_t)mp, rva);
                x86_reloc_rva = rr.first; x86_reloc_size = rr.second;
            }
        }
        const uint8_t marker[5] = {0xE9, 0x53, 0x48, 0x4D, 0x4A};
        size_t marker_pos = std::string::npos;
        for (size_t i = 0; i + sizeof(marker) <= stub.size(); i++) {
            if (std::memcmp(stub.data() + i, marker, sizeof(marker)) == 0) {
                if (marker_pos != std::string::npos) throw PackError("duplicate stub tail marker");
                marker_pos = i;
            }
        }
        if (marker_pos == std::string::npos) throw PackError("stub tail marker not found");
        uint32_t tail_rva = (uint32_t)marker_pos;
        if ((uint64_t)tail_rva + 5 > stub.size()) throw PackError("bad tail marker position");
        int64_t disp = (int64_t)pe.entry - ((int64_t)rva + (int64_t)tail_rva + 5);
        if (disp < INT32_MIN || disp > INT32_MAX) throw PackError("OEP jump out of rel32 range");
        wr32(stub, marker_pos + 1, (uint32_t)(int32_t)disp);
        uint8_t stub_hash[32];
        shell_sha256(stub.data(), (uint32_t)stub.size(), stub_hash);
        std::vector<uint8_t> sh(stub_hash, stub_hash + 32);
        std::vector<uint8_t> meta, shell;
        if (m1b) {
            std::vector<uint8_t> lc_placeholder, lc_actual;
            if (cfg_found) {
                add32(lc_placeholder, 1); add32(lc_placeholder, cfg.lc_size);
                add32(lc_placeholder, cfg.lc_rva); add32(lc_placeholder, cfg.lc_size);
                add32(lc_placeholder, cfg.check_rva); add32(lc_placeholder, cfg.dispatch_rva);
                add32(lc_placeholder, 1); add32(lc_placeholder, 0);
                lc_placeholder.insert(lc_placeholder.end(), 64, 0);
            }
            auto meta1 = _pack(pe, keys, sh, rva, &m1actx, &tls_meta,
                               cfg_found ? &lc_placeholder : nullptr,
                               overlay_meta.empty() ? nullptr : &overlay_meta,
                               policy_version, policy_next);
            uint64_t blob_offset = align_up(0x10000u + meta1.size(), 16u);
            uint64_t blob_rva64 = (uint64_t)rva + blob_offset;
            if (blob_rva64 > 0xFFFFFFFFULL) throw PackError("E_M1b: blob RVA overflow");
            uint64_t cfg_table_offset = 0, cfg_lc_offset = 0;
            uint32_t cfg_table_rva = 0, cfg_lc_rva = 0;
            if (cfg_found) {
                cfg_table_offset = align_up(blob_offset + m1actx.blob.size(), 16u);
                cfg_lc_offset = align_up(cfg_table_offset + cfg.table.size(), 16u);
                if ((uint64_t)rva + cfg_lc_offset > 0xFFFFFFFFULL)
                    throw PackError("E_CFG_UNSUPPORTED: CFG shell data RVA overflow");
                cfg_table_rva = (uint32_t)((uint64_t)rva + cfg_table_offset);
                cfg_lc_rva = (uint32_t)((uint64_t)rva + cfg_lc_offset);
                uint64_t table_va = pe.image_base + cfg_table_rva;
                std::memcpy(cfg.lc_copy.data() + cfg.table_off, &table_va, 8);
                add32(lc_actual, cfg_lc_rva); add32(lc_actual, cfg.lc_size);
                add32(lc_actual, cfg.lc_rva); add32(lc_actual, cfg.lc_size);
                add32(lc_actual, cfg.check_rva); add32(lc_actual, cfg.dispatch_rva);
                add32(lc_actual, 1); add32(lc_actual, 0);
                uint8_t lc_hash[32], table_hash[32];
                shell_sha256(cfg.lc_copy.data(), (uint32_t)cfg.lc_copy.size(), lc_hash);
                shell_sha256(cfg.table.data(), (uint32_t)cfg.table.size(), table_hash);
                lc_actual.insert(lc_actual.end(), lc_hash, lc_hash + 32);
                lc_actual.insert(lc_actual.end(), table_hash, table_hash + 32);
                wr32(pe.data, pe.opt + pe.data_dir_offset + 10 * 8, cfg_lc_rva);
                wr32(pe.data, pe.opt + pe.data_dir_offset + 10 * 8 + 4, cfg.lc_size);
            }
            m1actx.payload.rva = (uint32_t)blob_rva64;
            meta = _pack(pe, keys, sh, rva, &m1actx, &tls_meta,
                         cfg_found ? &lc_actual : nullptr,
                         overlay_meta.empty() ? nullptr : &overlay_meta,
                         policy_version, policy_next);
            if (meta.size() != meta1.size()) throw PackError("E_M1b: metadata size changed");
            shell.reserve((size_t)cfg_lc_offset + cfg.lc_copy.size() + 0x1000);
            shell.insert(shell.end(), stub.begin(), stub.end());
            shell.insert(shell.end(), meta.begin(), meta.end());
            if (shell.size() > blob_offset) throw PackError("E_M1b: metadata overruns blob offset");
            shell.resize((size_t)blob_offset, 0);
            shell.insert(shell.end(), m1actx.blob.begin(), m1actx.blob.end());
            if (cfg_found) {
                if (shell.size() > cfg_table_offset) throw PackError("E_CFG: shell layout overrun");
                shell.resize((size_t)cfg_table_offset, 0);
                shell.insert(shell.end(), cfg.table.begin(), cfg.table.end());
                if (shell.size() > cfg_lc_offset) throw PackError("E_CFG: table overrun");
                shell.resize((size_t)cfg_lc_offset, 0);
                shell.insert(shell.end(), cfg.lc_copy.begin(), cfg.lc_copy.end());
            }
        } else {
            meta = _pack(pe, keys, sh, rva, (m1a ? &m1actx : nullptr), nullptr, nullptr,
                         overlay_meta.empty() ? nullptr : &overlay_meta,
                         policy_version, policy_next);
            shell.reserve(stub.size() + meta.size());
            shell.insert(shell.end(), stub.begin(), stub.end());
            shell.insert(shell.end(), meta.begin(), meta.end());
        }
        PEInfo pack_pe = pe;
        if (m1b && overlay_end && pe.data.size() > overlay_end)
            pack_pe.data.resize((size_t)overlay_end);
        if (x86_aslr) {
            wr32(pack_pe.data, pe.opt + pe.data_dir_offset + 5 * 8, x86_reloc_rva);
            wr32(pack_pe.data, pe.opt + pe.data_dir_offset + 5 * 8 + 4, x86_reloc_size);
        }
        auto packed = build_packed_pe(pack_pe, shell, (uint32_t)SHELL_STUB_ENTRY_OFFSET);
        if (!overlay.empty()) packed.insert(packed.end(), overlay.begin(), overlay.end());
        PEInfo outp = parse_pe(packed);
        if (outp.sections.back().name != ".shl") throw PackError("new section missing");
        if (outp.entry != rva + SHELL_STUB_ENTRY_OFFSET) throw PackError("entry patch failed");
        {
            uint8_t header_hash[32];
            shell_sha256(packed.data(), outp.size_headers, header_hash);
            std::vector<uint8_t> final_meta = meta;
            uint32_t cnt = rd32(final_meta, 12);
            bool found = false;
            for (uint32_t i = 0; i < cnt; i++) {
                size_t o = 32 + (size_t)i * 16;
                if (rd16(final_meta, o) == T_OUTER_HEADER_HASH) {
                    uint32_t off = rd32(final_meta, o + 4);
                    uint32_t sz = rd32(final_meta, o + 8);
                    if (sz != 32) throw PackError("OUTER_HEADER_HASH size");
                    std::memcpy(final_meta.data() + off, header_hash, 32);
                    found = true; break;
                }
            }
            if (!found) throw PackError("OUTER_HEADER_HASH missing");
            resign_metadata(final_meta, keys);
            size_t meta_off = (size_t)outp.sections.back().roff + SHELL_STUB_IMAGE_SIZE;
            if (meta_off + final_meta.size() > packed.size()) throw PackError("metadata patch out of range");
            std::copy(final_meta.begin(), final_meta.end(), packed.begin() + meta_off);
            meta.swap(final_meta);
            uint8_t check[32];
            shell_sha256(packed.data(), outp.size_headers, check);
            if (std::memcmp(check, header_hash, 32) != 0) throw PackError("outer header changed during re-sign");
        }
        write_file(outputPath, packed);
        if (pe.dirs[14].first || pe.dirs[14].second) {
            std::wstring src_cfg = inputPath + L".config";
            std::wstring out_cfg = outputPath + L".config";
            if (GetFileAttributesW(src_cfg.c_str()) != INVALID_FILE_ATTRIBUTES) {
                write_file(out_cfg, read_file(src_cfg));
            } else {
                const char cfg[] =
                    "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n"
                    "<configuration>\n"
                    "  <startup>\n"
                    "    <supportedRuntime version=\"v4.0\" />\n"
                    "  </startup>\n"
                    "</configuration>\n";
                write_file(out_cfg, std::vector<uint8_t>(cfg, cfg + sizeof(cfg) - 1));
            }
        }

        report = {};
        report.input = inputPath;
        report.output = outputPath;
        report.original_entry = pe.entry;
        report.new_section_rva = rva;
        report.new_entry = outp.entry;
        report.new_section_raw = outp.sections.back().roff;
        report.shell_size = (uint32_t)shell.size();
        report.metadata_size = (uint32_t)meta.size();
        report.size_of_image = outp.size_image;
        report.metadata_tlv_count = rd32(meta, 12);
        report.stub_hash_hex = hex_w(stub_hash, 32);
        // recompute content hash from metadata tail
        uint8_t ch[32];
        std::memcpy(ch, meta.data() + meta.size() - 32, 32);
        report.content_hash_hex = hex_w(ch, 32);
        uint32_t count = rd32(meta, 12);
        for (uint32_t i = 0; i < count; i++) {
            size_t o = 32 + (size_t)i * 16;
            if (rd16(meta, o) == T_SIGNATURE) {
                report.signature_hex = hex_w(meta.data() + rd32(meta, o + 4), rd32(meta, o + 8));
                break;
            }
        }
        return true;
    } catch (const std::exception& e) {
        error = to_wide_error(e);
        return false;
    }
}
