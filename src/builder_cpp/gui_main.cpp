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

const COLORREF kHeader = RGB(15, 35, 62);
const COLORREF kAccent = RGB(37, 99, 235);
const COLORREF kText = RGB(31, 41, 55);
const COLORREF kMuted = RGB(100, 116, 139);
const COLORREF kOk = RGB(22, 163, 74);
const COLORREF kErr = RGB(220, 38, 38);
const COLORREF kWarn = RGB(180, 83, 9);
const COLORREF kWhite = RGB(255, 255, 255);
const COLORREF kGray = RGB(148, 163, 184);

HINSTANCE g_inst = nullptr;
HWND g_in = nullptr, g_out = nullptr, g_status = nullptr;
HWND g_group1 = nullptr, g_group2 = nullptr, g_desc = nullptr, g_footer = nullptr;
HFONT g_font = nullptr, g_small = nullptr, g_bold = nullptr;
HFONT g_title = nullptr, g_subtitle = nullptr, g_button = nullptr;
HBRUSH g_bg = nullptr, g_accent = nullptr, g_disabled = nullptr;
COLORREF g_status_color = kMuted;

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

void set_status(const std::wstring& text, COLORREF color)
{
    g_status_color = color;
    if (g_status) {
        set_text(g_status, text);
        InvalidateRect(g_status, nullptr, TRUE);
        UpdateWindow(g_status);
    }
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

HFONT make_font(int height, int weight, const wchar_t* face)
{
    return CreateFontW(height, 0, 0, 0, weight, FALSE, FALSE, FALSE,
                       DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                       CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_DONTCARE, face);
}

HWND make_label(HWND parent, int id, const wchar_t* text, int x, int y, int w, int h,
                HFONT font, DWORD style = SS_LEFT)
{
    HWND s = CreateWindowExW(0, L"STATIC", text, WS_CHILD | WS_VISIBLE | style,
                             x, y, w, h, parent, (HMENU)(INT_PTR)id, g_inst, nullptr);
    set_font(s, font);
    return s;
}

HWND make_edit(HWND parent, int id, int x, int y, int w, int h, HFONT f)
{
    HWND e = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
                             WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL,
                             x, y, w, h, parent, (HMENU)(INT_PTR)id, g_inst, nullptr);
    set_font(e, f);
    SendMessageW(e, EM_SETMARGINS, EC_LEFTMARGIN | EC_RIGHTMARGIN, MAKELPARAM(6, 6));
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
        set_status(L"请先选择输入 EXE。", kWarn);
        MessageBoxW(hwnd, L"请先选择输入 EXE。", L"提示", MB_ICONWARNING | MB_OK);
        return;
    }
    if (out.empty()) {
        out = suggested_output(in);
        set_text(g_out, out);
    }
    if (_wcsicmp(in.c_str(), out.c_str()) == 0) {
        set_status(L"输入和输出不能相同。", kErr);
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
            msg += L"\n\n需要以下 8 个文件：\n";
            for (const wchar_t* name : names) { msg += L"  "; msg += name; msg += L"\n"; }
            msg += L"\n请把 data 文件夹（含上述文件）放到 shellpack-gui.exe 同目录；\n"
                   L"或把 8 个文件直接与 exe 放同一目录（后者不需要 data 子文件夹）。";
            set_status(L"缺少数据文件。", kErr);
            MessageBoxW(hwnd, msg.c_str(), L"缺少数据文件", MB_ICONERROR | MB_OK);
            return;
        }
    }
    PackReport rep;
    std::wstring err;
    HWND btn = GetDlgItem(hwnd, IDC_BTN_PACK);
    EnableWindow(btn, FALSE);
    if (btn) InvalidateRect(btn, nullptr, TRUE);
    set_status(L"正在加壳，请稍候...", kWarn);
    UpdateWindow(hwnd);
    bool m1a = IsDlgButtonChecked(hwnd, IDC_RADIO_M1A) == BST_CHECKED;
    bool m1b = IsDlgButtonChecked(hwnd, IDC_RADIO_M1B) == BST_CHECKED;
    bool ok = pack_m0(in, out, data, rep, err, m1a, m1b);
    EnableWindow(btn, TRUE);
    if (btn) InvalidateRect(btn, nullptr, TRUE);
    if (!ok) {
        set_status(L"失败：" + err, kErr);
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
        std::wstring(L"\n\n提示：M1b 当前支持异常 / TLS / CFG / 资源 / 证书 / Overlay / CLR；CLR 输出需保留同名 .config。");
    set_status(L"成功：" + out, kOk);
    MessageBoxW(hwnd, summary.c_str(), L"加壳完成", MB_ICONINFORMATION | MB_OK);
}

LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam)
{
    switch (msg) {
    case WM_CREATE: {
        g_bg = CreateSolidBrush(kWhite);
        g_accent = CreateSolidBrush(kAccent);
        g_disabled = CreateSolidBrush(kGray);
        g_font = make_font(-15, FW_NORMAL, L"Segoe UI");
        g_small = make_font(-13, FW_NORMAL, L"Segoe UI");
        g_bold = make_font(-15, FW_BOLD, L"Segoe UI");
        g_title = make_font(-30, FW_BOLD, L"Segoe UI");
        g_subtitle = make_font(-14, FW_NORMAL, L"Segoe UI");
        g_button = make_font(-18, FW_BOLD, L"Segoe UI");

        g_group1 = CreateWindowExW(0, L"BUTTON", L"文件", WS_CHILD | WS_VISIBLE | BS_GROUPBOX,
                                   20, 104, 644, 126, hwnd, nullptr, g_inst, nullptr);
        set_font(g_group1, g_bold);
        make_label(hwnd, 201, L"输入 EXE", 36, 134, 72, 20, g_font);
        g_in = make_edit(hwnd, IDC_EDIT_IN, 116, 128, 420, 28, g_font);
        make_button(hwnd, IDC_BTN_IN, L"浏览...", 548, 127, 96, 30, g_font);
        make_label(hwnd, 202, L"输出 EXE", 36, 174, 72, 20, g_font);
        g_out = make_edit(hwnd, IDC_EDIT_OUT, 116, 168, 420, 28, g_font);
        make_button(hwnd, IDC_BTN_OUT, L"浏览...", 548, 167, 96, 30, g_font);

        g_group2 = CreateWindowExW(0, L"BUTTON", L"保护模式", WS_CHILD | WS_VISIBLE | BS_GROUPBOX,
                                   20, 240, 644, 96, hwnd, nullptr, g_inst, nullptr);
        set_font(g_group2, g_bold);
        struct { int id; const wchar_t *label; int x; int w; } modes[] = {
            {IDC_RADIO_M0, L"M0 明文", 40, 80},
            {IDC_RADIO_M1A, L"M1a 加密 OEP 段", 128, 200},
            {IDC_RADIO_M1B, L"M1b 完整加密（推荐）", 336, 300},
        };
        for (auto &m : modes) {
            HWND rb = CreateWindowExW(0, L"BUTTON", m.label,
                                      WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTORADIOBUTTON |
                                      (m.id == IDC_RADIO_M0 ? WS_GROUP : 0),
                                      m.x, 266, m.w, 24, hwnd, (HMENU)(INT_PTR)m.id, g_inst, nullptr);
            set_font(rb, g_font);
        }
        CheckRadioButton(hwnd, IDC_RADIO_M0, IDC_RADIO_M1B, IDC_RADIO_M1B);
        g_desc = make_label(hwnd, 203,
                            L"M1b：AES-256-GCM + 压缩 + IAT/重定位还原；实际加密请选 M1b。",
                            40, 300, 600, 18, g_small);
        (void)g_desc;

        HWND pack = CreateWindowExW(0, L"BUTTON", L"开始加壳",
                                    WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW,
                                    20, 348, 152, 44, hwnd, (HMENU)(INT_PTR)IDC_BTN_PACK,
                                    g_inst, nullptr);
        set_font(pack, g_button);
        g_status = CreateWindowExW(0, L"STATIC", L"就绪", WS_CHILD | WS_VISIBLE |
                                   SS_LEFT | SS_NOPREFIX,
                                   188, 350, 470, 38, hwnd, (HMENU)(INT_PTR)IDC_STATIC_STATUS,
                                   g_inst, nullptr);
        set_font(g_status, g_font);
        g_footer = make_label(hwnd, 204,
                              L"开发版：请使用 M1b 做加密测试；当前支持异常 / TLS / CFG / 资源 / 证书 / Overlay / CLR；CLR 输出需保留同名 .config。\n"
                              L"请勿用于生产发布；仍为开发原型。",
                              20, 394, 650, 34, g_small);
        (void)g_footer;

        SetFocus(g_in);
        return 0;
    }
    case WM_ERASEBKGND: {
        HDC dc = (HDC)wParam;
        RECT rc;
        GetClientRect(hwnd, &rc);
        FillRect(dc, &rc, g_bg ? g_bg : (HBRUSH)GetStockObject(WHITE_BRUSH));
        return 1;
    }
    case WM_PAINT: {
        PAINTSTRUCT ps;
        HDC dc = BeginPaint(hwnd, &ps);
        RECT rc;
        GetClientRect(hwnd, &rc);
        RECT hdr = {0, 0, rc.right, 92};
        HBRUSH header = CreateSolidBrush(kHeader);
        FillRect(dc, &hdr, header);
        DeleteObject(header);
        HBRUSH accent = CreateSolidBrush(kAccent);
        RECT line = {0, 89, rc.right, 92};
        FillRect(dc, &line, accent);
        DeleteObject(accent);

        SetBkMode(dc, TRANSPARENT);
        SetTextColor(dc, kWhite);
        HFONT old = (HFONT)SelectObject(dc, g_title);
        RECT tr = {24, 14, rc.right - 190, 52};
        DrawTextW(dc, L"ShellPack 加壳工具", -1, &tr, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        SelectObject(dc, g_subtitle);
        SetTextColor(dc, RGB(203, 213, 225));
        RECT sr = {26, 50, rc.right - 190, 74};
        DrawTextW(dc, L"Windows x64 / x86 PE 保护壳 · 开发版", -1, &sr, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        SelectObject(dc, g_font);
        SetTextColor(dc, RGB(148, 163, 184));
        RECT rr = {rc.right - 180, 20, rc.right - 24, 46};
        DrawTextW(dc, L"x64  ·  x86", -1, &rr, DT_RIGHT | DT_VCENTER | DT_SINGLELINE);
        SelectObject(dc, old);
        EndPaint(hwnd, &ps);
        // Header brushes are intentionally short-lived; delete the rectangle brush.
        // (CreateSolidBrush above is deleted by the temporary below.)
        return 0;
    }
    case WM_CTLCOLORSTATIC: {
        HDC dc = (HDC)wParam;
        HWND ctl = (HWND)lParam;
        if (ctl == g_status) SetTextColor(dc, g_status_color);
        else if (ctl == g_footer || ctl == g_desc) SetTextColor(dc, kMuted);
        else SetTextColor(dc, kText);
        SetBkMode(dc, TRANSPARENT);
        return (LRESULT)(g_bg ? g_bg : (HBRUSH)GetStockObject(WHITE_BRUSH));
    }
    case WM_CTLCOLORBTN: {
        HWND ctl = (HWND)lParam;
        if (ctl == g_group1 || ctl == g_group2) {
            HDC dc = (HDC)wParam;
            SetBkMode(dc, TRANSPARENT);
            return (LRESULT)g_bg;
        }
        break;
    }
    case WM_DRAWITEM: {
        DRAWITEMSTRUCT *dis = (DRAWITEMSTRUCT *)lParam;
        if (dis && dis->CtlID == IDC_BTN_PACK) {
            RECT r = dis->rcItem;
            bool disabled = (dis->itemState & ODS_DISABLED) != 0;
            HBRUSH br = disabled ? g_disabled : g_accent;
            HBRUSH oldb = (HBRUSH)SelectObject(dis->hDC, br);
            HPEN oldp = (HPEN)SelectObject(dis->hDC, GetStockObject(NULL_PEN));
            RoundRect(dis->hDC, r.left, r.top, r.right, r.bottom, 10, 10);
            SelectObject(dis->hDC, oldb);
            SelectObject(dis->hDC, oldp);
            SetBkMode(dis->hDC, TRANSPARENT);
            SetTextColor(dis->hDC, disabled ? RGB(248, 250, 252) : kWhite);
            HFONT oldf = (HFONT)SelectObject(dis->hDC, g_button);
            RECT tr = r;
            DrawTextW(dis->hDC, L"开始加壳", -1, &tr,
                      DT_CENTER | DT_VCENTER | DT_SINGLELINE);
            SelectObject(dis->hDC, oldf);
            if (dis->itemState & ODS_FOCUS)
                DrawFocusRect(dis->hDC, &r);
            return TRUE;
        }
        break;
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
        if (g_font) DeleteObject(g_font);
        if (g_small) DeleteObject(g_small);
        if (g_bold) DeleteObject(g_bold);
        if (g_title) DeleteObject(g_title);
        if (g_subtitle) DeleteObject(g_subtitle);
        if (g_button) DeleteObject(g_button);
        if (g_bg) DeleteObject(g_bg);
        if (g_accent) DeleteObject(g_accent);
        if (g_disabled) DeleteObject(g_disabled);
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
    wc.lpszClassName = L"ShellPackGui";
    if (!RegisterClassW(&wc)) return 1;
    HWND hwnd = CreateWindowExW(WS_EX_COMPOSITED, wc.lpszClassName, L"ShellPack 加壳工具",
                                WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX,
                                CW_USEDEFAULT, CW_USEDEFAULT, 700, 490,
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
