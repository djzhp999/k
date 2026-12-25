#include "packer.h"
#include <windows.h>
#include <commdlg.h>
#include <string>
#include <vector>

namespace {
enum : int {
    IDC_EDIT_IN = 101,
    IDC_BTN_IN,
    IDC_EDIT_OUT,
    IDC_BTN_OUT,
    IDC_BTN_PACK,
    IDC_STATIC_STATUS,
    IDC_RADIO_M0,
    IDC_RADIO_M1A,
    IDC_RADIO_M1B,
};

HINSTANCE g_inst = nullptr;
HWND g_in = nullptr, g_out = nullptr, g_status = nullptr;

std::wstring text_of(HWND h)
{
    int n = GetWindowTextLengthW(h);
    if (n <= 0) return L"";
    std::wstring s((size_t)n + 1, L'\0');
    GetWindowTextW(h, &s[0], n + 1);
    s.resize((size_t)std::char_traits<wchar_t>::length(s.c_str()));
    return s;
}

void set_text(HWND h, const std::wstring& s)
{
    SetWindowTextW(h, s.c_str());
}

std::wstring suggested_output(std::wstring in)
{
    size_t dot = in.find_last_of(L'.');
    size_t sep = in.find_last_of(L"\\/");
    if (dot != std::wstring::npos && (sep == std::wstring::npos || dot > sep))
        return in.substr(0, dot) + L"_packed" + in.substr(dot);
    return in + L"_packed";
}

bool browse(bool save, std::wstring& path)
{
    wchar_t buf[32768];
    if (!path.empty()) wcsncpy_s(buf, path.c_str(), _TRUNCATE);
    else buf[0] = 0;
    OPENFILENAMEW ofn{};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = GetActiveWindow();
    ofn.lpstrFilter = L"可执行文件 (*.exe)\0*.exe\0所有文件 (*.*)\0*.*\0\0";
    ofn.lpstrFile = buf;
    ofn.nMaxFile = (DWORD)(sizeof(buf) / sizeof(buf[0]));
    ofn.lpstrDefExt = L"exe";
    ofn.Flags = OFN_EXPLORER | OFN_NOCHANGEDIR | OFN_HIDEREADONLY |
                (save ? (OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST)
                      : (OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST));
    BOOL ok = save ? GetSaveFileNameW(&ofn) : GetOpenFileNameW(&ofn);
    if (!ok) return false;
    path = buf;
    return true;
}

void set_font(HWND h, HFONT f)
{
    SendMessageW(h, WM_SETFONT, (WPARAM)f, TRUE);
}

HWND make_edit(HWND parent, int id, int x, int y, int w, int h, HFONT f)
{
    HWND e = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
                             WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL,
                             x, y, w, h, parent, (HMENU)(INT_PTR)id, g_inst, nullptr);
    set_font(e, f);
    return e;
}

HWND make_button(HWND parent, int id, const wchar_t* label, int x, int y, int w, int h, HFONT f)
{
    HWND b = CreateWindowExW(0, L"BUTTON", label,
                             WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
                             x, y, w, h, parent, (HMENU)(INT_PTR)id, g_inst, nullptr);
    set_font(b, f);
    return b;
}

void do_pack(HWND hwnd)
{
    std::wstring in = text_of(g_in);
    std::wstring out = text_of(g_out);
    if (in.empty()) {
        MessageBoxW(hwnd, L"请先选择输入 EXE。", L"提示", MB_ICONWARNING | MB_OK);
        return;
    }
    if (out.empty()) {
        out = suggested_output(in);
        set_text(g_out, out);
    }
    if (_wcsicmp(in.c_str(), out.c_str()) == 0) {
        MessageBoxW(hwnd, L"输入和输出不能是同一个文件。", L"提示", MB_ICONWARNING | MB_OK);
        return;
    }
    std::wstring base = exe_dir_w();
    std::wstring data = base + L"\\data";
    if (!data_files_ready(data)) {
        if (data_files_ready(base)) data = base;
        else {
            static const wchar_t* names[] = {
                L"stub_image.bin", L"stub_image_x86.bin", L"stub_x86_relocs.bin",
                L"release_priv.bin", L"release_pub.bin",
                L"policy_priv.bin", L"policy_pub.bin", L"rk.bin",
            };
            std::wstring msg = L"未找到完整的数据文件。\n\n已查找：\n  ";
            msg += data;
            msg += L"\n  ";
            msg += base;
            msg += L"\n\n需要以下 6 个文件：\n";
            for (const wchar_t* name : names) { msg += L"  "; msg += name; msg += L"\n"; }
            msg += L"\n请把 data 文件夹（含上述文件）放到 shellpack-gui.exe 同目录；\n"
                   L"或把 6 个文件直接与 exe 放同一目录（后者不需要 data 子文件夹）。";
            MessageBoxW(hwnd, msg.c_str(), L"缺少数据文件", MB_ICONERROR | MB_OK);
            return;
        }
    }
    PackReport rep;
    std::wstring err;
    EnableWindow(GetDlgItem(hwnd, IDC_BTN_PACK), FALSE);
    set_text(g_status, L"正在加壳，请稍候...");
    UpdateWindow(hwnd);
    bool m1a = IsDlgButtonChecked(hwnd, IDC_RADIO_M1A) == BST_CHECKED;
    bool m1b = IsDlgButtonChecked(hwnd, IDC_RADIO_M1B) == BST_CHECKED;
    bool ok = pack_m0(in, out, data, rep, err, m1a, m1b);
    EnableWindow(GetDlgItem(hwnd, IDC_BTN_PACK), TRUE);
    if (!ok) {
        set_text(g_status, L"失败：" + err);
        MessageBoxW(hwnd, (L"加壳失败：\n" + err).c_str(), L"错误", MB_ICONERROR | MB_OK);
        return;
    }
    std::wstring summary =
        L"加壳成功。\n\n"
        L"输出：" + out + L"\n"
        L"原 OEP：0x" + std::to_wstring(rep.original_entry) +
        L"，新入口：0x" + std::to_wstring(rep.new_entry) + L"\n"
        L"元数据：" + std::to_wstring(rep.metadata_size) + L" 字节，TLV：" +
        std::to_wstring(rep.metadata_tlv_count) + L"\n"
        L"Stub 哈希：" + rep.stub_hash_hex.substr(0, 16) + L"...\n\n" +
        (m1b ? L"模式：M1b（AES-256-GCM 完整载荷；Stub 还原 IAT/重定位）"
             : (m1a ? L"模式：M1a（AES-256-GCM 加密 OEP 段）" : L"模式：M0 明文基线")) +
        std::wstring(L"\n\n提示：M1b 目前不含异常/TLS；仍属开发阶段。");
    set_text(g_status, L"成功：" + out);
    MessageBoxW(hwnd, summary.c_str(), L"加壳完成", MB_ICONINFORMATION | MB_OK);
}

LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam)
{
    switch (msg) {
    case WM_CREATE: {
        HFONT font = (HFONT)GetStockObject(DEFAULT_GUI_FONT);
        HWND l1 = CreateWindowExW(0, L"STATIC", L"输入 EXE", WS_CHILD | WS_VISIBLE,
                                  16, 18, 70, 20, hwnd, nullptr, g_inst, nullptr);
        set_font(l1, font);
        g_in = make_edit(hwnd, IDC_EDIT_IN, 90, 14, 380, 24, font);
        make_button(hwnd, IDC_BTN_IN, L"浏览...", 480, 12, 80, 26, font);
        HWND l2 = CreateWindowExW(0, L"STATIC", L"输出 EXE", WS_CHILD | WS_VISIBLE,
                                  16, 54, 70, 20, hwnd, nullptr, g_inst, nullptr);
        set_font(l2, font);
        g_out = make_edit(hwnd, IDC_EDIT_OUT, 90, 50, 380, 24, font);
        make_button(hwnd, IDC_BTN_OUT, L"浏览...", 480, 48, 80, 26, font);
        HWND warn = CreateWindowExW(0, L"STATIC",
                                    L"开发阶段：M0 明文 / M1a 加密 OEP 段 / M1b 完整加密（无异常/TLS）；请勿用于生产发布。",
                                    WS_CHILD | WS_VISIBLE, 16, 92, 590, 20, hwnd, nullptr, g_inst, nullptr);
        set_font(warn, font);
        make_button(hwnd, IDC_BTN_PACK, L"开始加壳", 16, 126, 120, 32, font);
        struct { int id; const wchar_t *label; int x; } modes[] = {
            {IDC_RADIO_M0, L"M0 明文", 156},
            {IDC_RADIO_M1A, L"M1a 加密 OEP 段", 270},
            {IDC_RADIO_M1B, L"M1b 完整加密（IAT/重定位）", 420},
        };
        for (auto &m : modes) {
            HWND rb = CreateWindowExW(0, L"BUTTON", m.label,
                                      WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTORADIOBUTTON |
                                      (m.id == IDC_RADIO_M0 ? WS_GROUP : 0),
                                      m.x, 132, 200, 22, hwnd, (HMENU)(INT_PTR)m.id, g_inst, nullptr);
            set_font(rb, font);
        }
        CheckRadioButton(hwnd, IDC_RADIO_M0, IDC_RADIO_M1B, IDC_RADIO_M1B);
        g_status = CreateWindowExW(0, L"STATIC", L"就绪", WS_CHILD | WS_VISIBLE | SS_LEFT,
                                   16, 174, 560, 56, hwnd, (HMENU)(INT_PTR)IDC_STATIC_STATUS,
                                   g_inst, nullptr);
        set_font(g_status, font);
        return 0;
    }
    case WM_COMMAND: {
        int id = LOWORD(wParam);
        if (id == IDC_BTN_IN) {
            std::wstring p = text_of(g_in);
            if (browse(false, p)) {
                set_text(g_in, p);
                if (text_of(g_out).empty()) set_text(g_out, suggested_output(p));
            }
        } else if (id == IDC_BTN_OUT) {
            std::wstring p = text_of(g_out);
            if (browse(true, p)) set_text(g_out, p);
        } else if (id == IDC_BTN_PACK) {
            do_pack(hwnd);
        }
        return 0;
    }
    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

} // namespace

int WINAPI WinMain(HINSTANCE inst, HINSTANCE, LPSTR, int show)
{
    g_inst = inst;
    WNDCLASSW wc{};
    wc.lpfnWndProc = WndProc;
    wc.hInstance = inst;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hIcon = LoadIconW(nullptr, IDI_APPLICATION);
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    wc.lpszClassName = L"ShellPackGuiM0";
    if (!RegisterClassW(&wc)) return 1;
    HWND hwnd = CreateWindowExW(0, wc.lpszClassName, L"商业加密壳 M0 - 加壳工具",
                                WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX,
                                CW_USEDEFAULT, CW_USEDEFAULT, 600, 280,
                                nullptr, nullptr, inst, nullptr);
    if (!hwnd) return 1;
    ShowWindow(hwnd, show);
    UpdateWindow(hwnd);
    MSG msg;
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    return (int)msg.wParam;
}
