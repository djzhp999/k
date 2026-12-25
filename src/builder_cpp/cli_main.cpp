#include "packer.h"
#include <windows.h>
#include <cstdio>
#include <string>
#include <vector>

int wmain(int argc, wchar_t** argv)
{
    if (argc >= 2 && std::wstring(argv[1]) == L"--kw-selftest") {
        wprintf(L"%ls\n", kw_selftest_hex().c_str());
        return 0;
    }
    if (argc >= 2 && std::wstring(argv[1]) == L"--kw-unwrap-selftest") {
        wprintf(L"%ls\n", kw_unwrap_selftest_hex().c_str());
        return 0;
    }
    if (argc >= 2 && std::wstring(argv[1]) == L"--gcm-selftest") {
        try { wprintf(L"%ls\n", gcm_selftest_hex().c_str()); return 0; }
        catch (const std::exception& e) { fwprintf(stderr, L"%s\n", e.what()); return 2; }
    }
    std::vector<std::wstring> pos;
    std::wstring data;
    bool m1a = false, m1b = false, policy_next = false;
    uint16_t policy_version = 1;
    for (int i = 1; i < argc; i++) {
        std::wstring a(argv[i]);
        if (a == L"--data") {
            if (i + 1 >= argc) { fwprintf(stderr, L"missing value for --data\n"); return 2; }
            data = argv[++i];
        } else if (a == L"--m1a") {
            m1a = true;
        } else if (a == L"--m1b") {
            m1b = true;
        } else if (a == L"--policy-next") {
            policy_next = true;
        } else if (a == L"--policy-version") {
            if (i + 1 >= argc) { fwprintf(stderr, L"missing value for --policy-version\n"); return 2; }
            policy_version = (uint16_t)wcstoul(argv[++i], nullptr, 10);
        } else {
            pos.push_back(a);
        }
    }
    if (pos.size() != 2) {
        fwprintf(stderr, L"usage: shellpack.exe <input.exe> <output.exe> [--data <dir>]\n");
        return 2;
    }
    if (data.empty()) {
        std::wstring base = exe_dir_w();
        data = base + L"\\data";
        if (!data_files_ready(data) && data_files_ready(base)) data = base;
    }
    PackReport rep;
    std::wstring err;
    if (!pack_m0(pos[0], pos[1], data, rep, err, m1a, m1b, policy_version, policy_next)) {
        fwprintf(stderr, L"pack failed: %ls\n", err.c_str());
        return 2;
    }
    wprintf(L"packed OK\n");
    wprintf(L"  input:  %ls\n", rep.input.c_str());
    wprintf(L"  output: %ls\n", rep.output.c_str());
    if (m1b) wprintf(L"  payload: M1b AES-256-GCM (full sections + IAT/reloc restore)\n");
    else if (m1a) wprintf(L"  payload: M1a AES-256-GCM (OEP section)\n");
    wprintf(L"  original OEP: 0x%x, new entry: 0x%x, new section RVA: 0x%x\n",
            rep.original_entry, rep.new_entry, rep.new_section_rva);
    wprintf(L"  shell size: %u, metadata size: %u, TLV count: %u\n",
            rep.shell_size, rep.metadata_size, rep.metadata_tlv_count);
    wprintf(L"  size of image: 0x%x\n", rep.size_of_image);
    return 0;
}
