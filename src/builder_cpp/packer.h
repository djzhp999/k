#pragma once
#include <cstdint>
#include <string>

struct PackReport {
    std::wstring input;
    std::wstring output;
    uint32_t original_entry = 0;
    uint32_t new_section_rva = 0;
    uint32_t new_entry = 0;
    uint32_t new_section_raw = 0;
    uint32_t shell_size = 0;
    uint32_t metadata_size = 0;
    uint32_t size_of_image = 0;
    uint32_t metadata_tlv_count = 0;
    std::wstring stub_hash_hex;
    std::wstring content_hash_hex;
    std::wstring signature_hex;
};

// Pack one M0 x64 EXE. dataDir contains the generated keys and stub_image.bin.
// Returns false and fills error (wide, UTF-16) on failure.
bool pack_m0(const std::wstring& inputPath, const std::wstring& outputPath,
             const std::wstring& dataDir, PackReport& report, std::wstring& error,
             bool m1a = false, bool m1b = false, uint16_t policy_version = 1,
             bool policy_next = false);

std::wstring exe_dir_w();
bool data_files_ready(const std::wstring& dataDir);
std::wstring kw_selftest_hex();
std::wstring kw_unwrap_selftest_hex();
std::wstring gcm_selftest_hex();
