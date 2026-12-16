#include "launcher_cmd.h"

#include <windows.h>
#include <commdlg.h>
#include <objbase.h>
#include <shellapi.h>
#include <shlobj.h>

#include <atomic>
#include <cstdio>
#include <cwchar>
#include <memory>
#include <string>
#include <thread>
#include <vector>

namespace {

using namespace syscea32;

constexpr wchar_t kWndClass[] = L"SysCEa32ClassicLauncherWnd";
constexpr wchar_t kAppTitle[] = L"SysCEa32 - Windows CE ARM Launcher (x64)";

constexpr UINT WM_APP_LOG = WM_APP + 1;
constexpr UINT WM_APP_EXITED = WM_APP + 2;

enum ControlId : int {
    IDC_TARGET_EDIT = 1001,
    IDC_TARGET_BROWSE = 1002,
    IDC_ARGS_EDIT = 1003,
    IDC_WORKDIR_EDIT = 1004,
    IDC_WORKDIR_BROWSE = 1005,

    IDC_CHK_WINDOWED = 1010,
    IDC_CHK_NO_WINDOWED = 1011,
    IDC_CHK_SCREEN_SIZE = 1012,
    IDC_CMB_SCREEN_SIZE = 1013,
    IDC_CHK_HIGH_DPI = 1014,

    IDC_CHK_VERBOSE = 1020,
    IDC_CHK_TRACE_UNIMPL = 1021,
    IDC_CHK_TRACE_CALLS = 1022,
    IDC_CHK_PLATFORM = 1023,
    IDC_CMB_PLATFORM = 1024,
    IDC_CHK_KEEP_OPEN = 1025,

    IDC_CMD_PREVIEW = 1030,
    IDC_BTN_LAUNCH = 1031,
    IDC_BTN_TERMINATE = 1032,
    IDC_BTN_CLEAR = 1033,
    IDC_BTN_CLOSE = 1034,
    IDC_LOG_EDIT = 1035,
    IDC_STATUS_LABEL = 1036,
};

struct LauncherState {
    HWND hwnd = nullptr;
    HFONT ui_font = nullptr;
    HFONT mono_font = nullptr;
    std::wstring runtime_exe;

    HANDLE child_process = nullptr;
    HANDLE pipe_read = nullptr;
    DWORD child_pid = 0;
    std::atomic<bool> closing{false};
    std::thread reader_thread;
};

std::wstring GetControlText(HWND parent, int id) {
    HWND ctrl = GetDlgItem(parent, id);
    if (!ctrl) return {};
    const int len = GetWindowTextLengthW(ctrl);
    if (len <= 0) return {};
    std::wstring buf(static_cast<size_t>(len), L'\0');
    GetWindowTextW(ctrl, buf.data(), len + 1);
    return buf;
}

bool IsChecked(HWND parent, int id) {
    HWND ctrl = GetDlgItem(parent, id);
    return ctrl && SendMessageW(ctrl, BM_GETCHECK, 0, 0) == BST_CHECKED;
}

void SetChecked(HWND parent, int id, bool checked) {
    if (HWND ctrl = GetDlgItem(parent, id)) {
        SendMessageW(ctrl, BM_SETCHECK, checked ? BST_CHECKED : BST_UNCHECKED, 0);
    }
}

std::wstring FindRuntimeExe() {
    std::wstring self(MAX_PATH, L'\0');
    DWORD len = GetModuleFileNameW(nullptr, self.data(), static_cast<DWORD>(self.size()));
    while (len == self.size() && self.size() < 32768) {
        self.resize(self.size() * 2);
        len = GetModuleFileNameW(nullptr, self.data(), static_cast<DWORD>(self.size()));
    }
    self.resize(len);
    const std::wstring dir = DirectoryOfPath(self);
    if (dir.empty()) return L"wcecl_x64.exe";
    if (dir.back() == L'\\' || dir.back() == L'/') return dir + L"wcecl_x64.exe";
    return dir + L"\\wcecl_x64.exe";
}

bool FileExists(const std::wstring& path) {
    if (path.empty()) return false;
    const DWORD attrs = GetFileAttributesW(path.c_str());
    return attrs != INVALID_FILE_ATTRIBUTES && !(attrs & FILE_ATTRIBUTE_DIRECTORY);
}

bool DirectoryExists(const std::wstring& path) {
    if (path.empty()) return false;
    const DWORD attrs = GetFileAttributesW(path.c_str());
    return attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_DIRECTORY);
}

size_t CompleteUtf8PrefixLength(const std::string& pending) {
    const size_t len = pending.size();
    if (len == 0) return 0;

    size_t scan = len;
    size_t continuation_count = 0;
    while (scan > 0 && continuation_count < 3) {
        const unsigned char byte = static_cast<unsigned char>(pending[scan - 1]);
        if ((byte & 0xC0) != 0x80) break;
        --scan;
        ++continuation_count;
    }
    if (scan == 0) return len;

    const unsigned char lead = static_cast<unsigned char>(pending[scan - 1]);
    size_t expected = 0;
    if (lead >= 0xC2 && lead <= 0xDF) {
        expected = 2;
    } else if (lead >= 0xE0 && lead <= 0xEF) {
        expected = 3;
    } else if (lead >= 0xF0 && lead <= 0xF4) {
        expected = 4;
    } else {
        return len;
    }

    const size_t actual = continuation_count + 1;
    if (actual >= expected) return len;

    if (continuation_count > 0) {
        const unsigned char first = static_cast<unsigned char>(pending[scan]);
        if ((lead == 0xE0 && first < 0xA0) ||
            (lead == 0xED && first > 0x9F) ||
            (lead == 0xF0 && first < 0x90) ||
            (lead == 0xF4 && first > 0x8F)) {
            return len;
        }
    }
    return scan - 1;
}

std::wstring DecodeOutputChunk(const char* data, int size) {
    if (!data || size <= 0) return {};
    int wlen = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, data, size, nullptr, 0);
    UINT cp = CP_UTF8;
    DWORD flags = MB_ERR_INVALID_CHARS;
    if (wlen <= 0) {
        cp = CP_ACP;
        flags = 0;
        wlen = MultiByteToWideChar(cp, flags, data, size, nullptr, 0);
    }
    if (wlen <= 0) return {};
    std::wstring raw(static_cast<size_t>(wlen), L'\0');
    MultiByteToWideChar(cp, flags, data, size, raw.data(), wlen);

    std::wstring out;
    out.reserve(raw.size() + 16);
    for (size_t i = 0; i < raw.size(); ++i) {
        if (raw[i] == L'\n' && (i == 0 || raw[i - 1] != L'\r')) {
            out.push_back(L'\r');
        }
        out.push_back(raw[i]);
    }
    return out;
}

void AppendLogText(HWND hwnd, const std::wstring& text) {
    HWND log = GetDlgItem(hwnd, IDC_LOG_EDIT);
    if (!log || text.empty()) return;
    const int cur_len = GetWindowTextLengthW(log);
    if (cur_len > 200000) {
        SendMessageW(log, EM_SETSEL, 0, cur_len / 2);
        SendMessageW(log, EM_REPLACESEL, FALSE, reinterpret_cast<LPARAM>(L""));
    }
    const int end = GetWindowTextLengthW(log);
    SendMessageW(log, EM_SETSEL, end, end);
    SendMessageW(log, EM_REPLACESEL, FALSE, reinterpret_cast<LPARAM>(text.c_str()));
    SendMessageW(log, EM_SCROLLCARET, 0, 0);
}

void AppendLogLine(HWND hwnd, const std::wstring& line) {
    AppendLogText(hwnd, line + L"\r\n");
}

void SetStatusText(HWND hwnd, const std::wstring& text) {
    if (HWND ctrl = GetDlgItem(hwnd, IDC_STATUS_LABEL)) {
        SetWindowTextW(ctrl, text.c_str());
    }
}

LauncherOptions GatherOptions(HWND hwnd) {
    LauncherOptions opts;
    opts.target_exe = GetControlText(hwnd, IDC_TARGET_EDIT);
    opts.guest_args = GetControlText(hwnd, IDC_ARGS_EDIT);
    opts.working_dir = GetControlText(hwnd, IDC_WORKDIR_EDIT);

    opts.force_windowed = IsChecked(hwnd, IDC_CHK_WINDOWED);
    opts.disable_windowed = IsChecked(hwnd, IDC_CHK_NO_WINDOWED);
    opts.override_screen_size = IsChecked(hwnd, IDC_CHK_SCREEN_SIZE);
    opts.screen_size = GetControlText(hwnd, IDC_CMB_SCREEN_SIZE);
    opts.high_dpi = IsChecked(hwnd, IDC_CHK_HIGH_DPI);

    opts.verbose = IsChecked(hwnd, IDC_CHK_VERBOSE);
    opts.trace_unimpl = IsChecked(hwnd, IDC_CHK_TRACE_UNIMPL);
    opts.trace_calls = IsChecked(hwnd, IDC_CHK_TRACE_CALLS);
    opts.override_platform_type = IsChecked(hwnd, IDC_CHK_PLATFORM);
    opts.platform_type = GetControlText(hwnd, IDC_CMB_PLATFORM);
    opts.keep_open = IsChecked(hwnd, IDC_CHK_KEEP_OPEN);
    return opts;
}

void UpdateDynamicState(LauncherState& st) {
    const bool running = (st.child_process != nullptr);
    const LauncherOptions opts = GatherOptions(st.hwnd);

    EnableWindow(GetDlgItem(st.hwnd, IDC_CMB_SCREEN_SIZE), !running && opts.override_screen_size);
    EnableWindow(GetDlgItem(st.hwnd, IDC_CMB_PLATFORM), !running && opts.override_platform_type);
    EnableWindow(GetDlgItem(st.hwnd, IDC_BTN_LAUNCH), !running && !TrimWide(opts.target_exe).empty());
    EnableWindow(GetDlgItem(st.hwnd, IDC_BTN_TERMINATE), running);

    std::wstring preview;
    std::wstring err;
    if (BuildLauncherCommandLine(st.runtime_exe, opts, preview, err)) {
        const auto env = BuildLauncherEnvOverrides(opts);
        std::wstring env_prefix;
        for (const auto& ov : env) {
            if (!ov.value.empty()) {
                env_prefix += ov.key + L"=" + ov.value + L" ";
            }
        }
        SetWindowTextW(GetDlgItem(st.hwnd, IDC_CMD_PREVIEW), (env_prefix + preview).c_str());
    } else {
        SetWindowTextW(GetDlgItem(st.hwnd, IDC_CMD_PREVIEW), err.c_str());
    }
}

void SetControlsEnabledForRun(HWND hwnd, bool enabled) {
    const int ids[] = {
        IDC_TARGET_EDIT,     IDC_TARGET_BROWSE,   IDC_ARGS_EDIT,     IDC_WORKDIR_EDIT,
        IDC_WORKDIR_BROWSE,  IDC_CHK_WINDOWED,    IDC_CHK_NO_WINDOWED,
        IDC_CHK_SCREEN_SIZE, IDC_CHK_HIGH_DPI,    IDC_CHK_VERBOSE,   IDC_CHK_TRACE_UNIMPL,
        IDC_CHK_TRACE_CALLS, IDC_CHK_PLATFORM,    IDC_CHK_KEEP_OPEN,
    };
    for (int id : ids) {
        if (HWND c = GetDlgItem(hwnd, id)) EnableWindow(c, enabled);
    }
}

void JoinReaderThread(LauncherState& st) {
    if (st.reader_thread.joinable()) {
        st.reader_thread.join();
    }
    if (st.pipe_read) {
        CloseHandle(st.pipe_read);
        st.pipe_read = nullptr;
    }
    if (st.child_process) {
        CloseHandle(st.child_process);
        st.child_process = nullptr;
    }
    st.child_pid = 0;
}

void BrowseForExecutable(LauncherState& st) {
    wchar_t path[4096]{};
    const std::wstring cur = TrimWide(GetControlText(st.hwnd, IDC_TARGET_EDIT));
    if (!cur.empty() && cur.size() < std::size(path)) {
        std::wmemcpy(path, cur.c_str(), cur.size() + 1);
    }

    OPENFILENAMEW ofn{};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = st.hwnd;
    ofn.lpstrFilter = L"WinCE ARM Executables (*.exe)\0*.exe\0All Files (*.*)\0*.*\0";
    ofn.lpstrFile = path;
    ofn.nMaxFile = static_cast<DWORD>(std::size(path));
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_HIDEREADONLY;
    ofn.lpstrTitle = L"Select WinCE ARM Executable";

    if (GetOpenFileNameW(&ofn)) {
        SetWindowTextW(GetDlgItem(st.hwnd, IDC_TARGET_EDIT), path);
        UpdateDynamicState(st);
    }
}

void BrowseForWorkingDir(LauncherState& st) {
    BROWSEINFOW bi{};
    bi.hwndOwner = st.hwnd;
    bi.lpszTitle = L"Select Working Directory (leave blank to use executable directory)";
    bi.ulFlags = BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE;
    if (PIDLIST_ABSOLUTE pidl = SHBrowseForFolderW(&bi)) {
        std::wstring dir(4096, L'\0');
        if (SHGetPathFromIDListEx(pidl, dir.data(), static_cast<DWORD>(dir.size()), GPFIDL_DEFAULT)) {
            SetWindowTextW(GetDlgItem(st.hwnd, IDC_WORKDIR_EDIT), dir.c_str());
            UpdateDynamicState(st);
        }
        CoTaskMemFree(pidl);
    }
}

void LaunchTarget(LauncherState& st) {
    if (st.child_process) return;

    if (!FileExists(st.runtime_exe)) {
        const std::wstring msg =
            L"Runtime executable not found:\r\n" + st.runtime_exe +
            L"\r\n\r\nPlace wcecl_x64.exe next to SysCEa32.exe.";
        MessageBoxW(st.hwnd, msg.c_str(), kAppTitle, MB_OK | MB_ICONERROR);
        return;
    }

    const LauncherOptions opts = GatherOptions(st.hwnd);
    std::wstring cmdline;
    std::wstring err;
    if (!BuildLauncherCommandLine(st.runtime_exe, opts, cmdline, err)) {
        MessageBoxW(st.hwnd, err.c_str(), kAppTitle, MB_OK | MB_ICONWARNING);
        return;
    }

    const std::wstring target = TrimWide(opts.target_exe);
    if (!FileExists(target)) {
        const std::wstring msg = L"Target executable does not exist:\r\n" + target;
        MessageBoxW(st.hwnd, msg.c_str(), kAppTitle, MB_OK | MB_ICONERROR);
        return;
    }

    std::wstring workdir = TrimWide(opts.working_dir);
    if (workdir.empty()) {
        workdir = DirectoryOfPath(target);
    } else if (!DirectoryExists(workdir)) {
        const std::wstring msg = L"Working directory does not exist:\r\n" + workdir;
        MessageBoxW(st.hwnd, msg.c_str(), kAppTitle, MB_OK | MB_ICONWARNING);
        return;
    }

    auto env_overrides = BuildLauncherEnvOverrides(opts);
    auto env_block = BuildMergedEnvironmentBlock(env_overrides);

    std::vector<wchar_t> mutable_cmd(cmdline.begin(), cmdline.end());
    mutable_cmd.push_back(L'\0');

    // If user unchecked "Keep launcher open after launch", launch detached without
    // holding a pipe open, then close the launcher cleanly.
    if (!opts.keep_open) {
        STARTUPINFOW si{};
        si.cb = sizeof(si);
        PROCESS_INFORMATION pi{};
        BOOL ok = CreateProcessW(
            st.runtime_exe.c_str(),
            mutable_cmd.data(),
            nullptr,
            nullptr,
            FALSE,
            CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT,
            env_block.data(),
            workdir.empty() ? nullptr : workdir.c_str(),
            &si,
            &pi);
        if (!ok) {
            const DWORD gle = GetLastError();
            wchar_t buf[128]{};
            std::swprintf(buf, std::size(buf), L"CreateProcessW failed (error %lu).", gle);
            MessageBoxW(st.hwnd, buf, kAppTitle, MB_OK | MB_ICONERROR);
            return;
        }
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        DestroyWindow(st.hwnd);
        return;
    }

    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;

    HANDLE read_end = nullptr;
    HANDLE write_end = nullptr;
    if (!CreatePipe(&read_end, &write_end, &sa, 0)) {
        MessageBoxW(st.hwnd, L"Failed to create output pipe.", kAppTitle, MB_OK | MB_ICONERROR);
        return;
    }
    SetHandleInformation(read_end, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = write_end;
    si.hStdError = write_end;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);

    PROCESS_INFORMATION pi{};
    BOOL ok = CreateProcessW(
        st.runtime_exe.c_str(),
        mutable_cmd.data(),
        nullptr,
        nullptr,
        TRUE,
        CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT,
        env_block.data(),
        workdir.empty() ? nullptr : workdir.c_str(),
        &si,
        &pi);
    CloseHandle(write_end);

    if (!ok) {
        const DWORD gle = GetLastError();
        CloseHandle(read_end);
        wchar_t buf[128]{};
        std::swprintf(buf, std::size(buf), L"CreateProcessW failed (error %lu).", gle);
        AppendLogLine(st.hwnd, std::wstring(L"[SysCEa32] ") + buf);
        MessageBoxW(st.hwnd, buf, kAppTitle, MB_OK | MB_ICONERROR);
        return;
    }

    CloseHandle(pi.hThread);
    st.child_process = pi.hProcess;
    st.child_pid = pi.dwProcessId;
    st.pipe_read = read_end;

    AppendLogLine(st.hwnd, L"[SysCEa32] Launching: " + cmdline);
    if (!workdir.empty()) {
        AppendLogLine(st.hwnd, L"[SysCEa32] Working dir: " + workdir);
    }
    wchar_t status[128]{};
    std::swprintf(status, std::size(status), L"Running (PID %lu)...", st.child_pid);
    SetStatusText(st.hwnd, status);

    SetControlsEnabledForRun(st.hwnd, false);
    UpdateDynamicState(st);

    HWND target_hwnd = st.hwnd;
    HANDLE h_pipe = st.pipe_read;
    HANDLE h_proc = st.child_process;
    st.reader_thread = std::thread([&st, target_hwnd, h_pipe, h_proc]() {
        auto emit_chunk = [target_hwnd](const char* data, size_t size) -> bool {
            if (!data || size == 0) return true;
            auto chunk = std::make_unique<std::wstring>(
                DecodeOutputChunk(data, static_cast<int>(size)));
            if (chunk->empty()) return true;
            if (!PostMessageW(target_hwnd, WM_APP_LOG, 0, reinterpret_cast<LPARAM>(chunk.get()))) {
                return false;
            }
            chunk.release();
            return true;
        };

        char buf[2048];
        std::string pending;
        DWORD read_bytes = 0;
        bool stream_ok = true;
        while (!st.closing.load() &&
               ReadFile(h_pipe, buf, sizeof(buf), &read_bytes, nullptr) &&
               read_bytes > 0) {
            if (st.closing.load()) break;
            pending.append(buf, static_cast<size_t>(read_bytes));
            const size_t prefix_len = CompleteUtf8PrefixLength(pending);
            if (prefix_len == 0) continue;
            if (!emit_chunk(pending.data(), prefix_len)) {
                stream_ok = false;
                break;
            }
            pending.erase(0, prefix_len);
        }
        if (stream_ok && !st.closing.load() && !pending.empty()) {
            emit_chunk(pending.data(), pending.size());
        }
        while (!st.closing.load()) {
            const DWORD wait_rc = WaitForSingleObject(h_proc, 100);
            if (wait_rc == WAIT_TIMEOUT) continue;
            DWORD exit_code = 0;
            GetExitCodeProcess(h_proc, &exit_code);
            PostMessageW(target_hwnd, WM_APP_EXITED, static_cast<WPARAM>(exit_code), 0);
            break;
        }
    });
}

void TerminateTarget(LauncherState& st) {
    if (!st.child_process) return;
    AppendLogLine(st.hwnd, L"[SysCEa32] Terminating guest process...");
    TerminateProcess(st.child_process, 1);
}

HWND AddCtrl(HWND parent, HFONT font, DWORD ex_style, const wchar_t* cls, const wchar_t* text,
             DWORD style, int x, int y, int w, int h, int id) {
    HWND ctrl = CreateWindowExW(
        ex_style, cls, text, style | WS_CHILD | WS_VISIBLE,
        x, y, w, h, parent, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)),
        GetModuleHandleW(nullptr), nullptr);
    if (ctrl && font) {
        SendMessageW(ctrl, WM_SETFONT, reinterpret_cast<WPARAM>(font), FALSE);
    }
    return ctrl;
}

void BuildFormControls(LauncherState& st) {
    NONCLIENTMETRICSW ncm{};
    ncm.cbSize = sizeof(ncm);
    if (SystemParametersInfoW(SPI_GETNONCLIENTMETRICS, sizeof(ncm), &ncm, 0)) {
        st.ui_font = CreateFontIndirectW(&ncm.lfMessageFont);
    }
    if (!st.ui_font) {
        st.ui_font = static_cast<HFONT>(GetStockObject(DEFAULT_GUI_FONT));
    }

    HDC dc = GetDC(st.hwnd);
    const int log_px = dc ? GetDeviceCaps(dc, LOGPIXELSY) : 96;
    if (dc) ReleaseDC(st.hwnd, dc);
    st.mono_font = CreateFontW(
        -MulDiv(9, log_px, 72), 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
        DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
        CLEARTYPE_QUALITY, FIXED_PITCH | FF_MODERN, L"Consolas");
    if (!st.mono_font) {
        st.mono_font = static_cast<HFONT>(GetStockObject(ANSI_FIXED_FONT));
    }

    HFONT f = st.ui_font;
    HWND p = st.hwnd;

    // Group 1: Target Executable
    AddCtrl(p, f, 0, L"BUTTON", L"Target WinCE ARM Executable (Drag && Drop supported)",
            BS_GROUPBOX, 12, 8, 616, 114, 0);

    AddCtrl(p, f, 0, L"STATIC", L"&Executable:", SS_LEFT, 24, 31, 76, 18, 0);
    AddCtrl(p, f, WS_EX_CLIENTEDGE, L"EDIT", L"", ES_AUTOHSCROLL | WS_TABSTOP,
            104, 28, 424, 22, IDC_TARGET_EDIT);
    AddCtrl(p, f, 0, L"BUTTON", L"&Browse...", BS_PUSHBUTTON | WS_TABSTOP,
            536, 27, 80, 24, IDC_TARGET_BROWSE);

    AddCtrl(p, f, 0, L"STATIC", L"&Arguments:", SS_LEFT, 24, 61, 76, 18, 0);
    AddCtrl(p, f, WS_EX_CLIENTEDGE, L"EDIT", L"", ES_AUTOHSCROLL | WS_TABSTOP,
            104, 58, 512, 22, IDC_ARGS_EDIT);

    AddCtrl(p, f, 0, L"STATIC", L"&Working Dir:", SS_LEFT, 24, 91, 76, 18, 0);
    AddCtrl(p, f, WS_EX_CLIENTEDGE, L"EDIT", L"", ES_AUTOHSCROLL | WS_TABSTOP,
            104, 88, 424, 22, IDC_WORKDIR_EDIT);
    AddCtrl(p, f, 0, L"BUTTON", L"F&older...", BS_PUSHBUTTON | WS_TABSTOP,
            536, 87, 80, 24, IDC_WORKDIR_BROWSE);

    // Group 2: Display & Window Options
    AddCtrl(p, f, 0, L"BUTTON", L"Display && Window Options",
            BS_GROUPBOX, 12, 130, 302, 146, 0);

    AddCtrl(p, f, 0, L"BUTTON", L"Force &windowed mode (--windowed)",
            BS_AUTOCHECKBOX | WS_TABSTOP, 24, 152, 278, 20, IDC_CHK_WINDOWED);
    AddCtrl(p, f, 0, L"BUTTON", L"Disable windowed mode (--&no-windowed)",
            BS_AUTOCHECKBOX | WS_TABSTOP, 24, 176, 278, 20, IDC_CHK_NO_WINDOWED);
    AddCtrl(p, f, 0, L"BUTTON", L"Virtual &screen size (--screen-size):",
            BS_AUTOCHECKBOX | WS_TABSTOP, 24, 200, 278, 20, IDC_CHK_SCREEN_SIZE);
    HWND cmb_screen = AddCtrl(p, f, 0, L"COMBOBOX", L"",
            CBS_DROPDOWN | WS_VSCROLL | WS_TABSTOP, 42, 222, 256, 180, IDC_CMB_SCREEN_SIZE);
    const wchar_t* presets[] = {
        L"240x320 (QVGA Portrait)",
        L"320x240 (QVGA Landscape)",
        L"320x480 (HVGA)",
        L"480x640 (VGA Portrait)",
        L"640x480 (VGA Landscape)",
        L"800x480 (WVGA)",
        L"480x800 (WVGA Portrait)",
        L"800x600 (SVGA)",
    };
    for (const wchar_t* item : presets) {
        SendMessageW(cmb_screen, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(item));
    }
    SendMessageW(cmb_screen, CB_SETCURSEL, 5, 0); // default 800x480 when enabled

    AddCtrl(p, f, 0, L"BUTTON", L"Enable High &DPI (--high-dpi)",
            BS_AUTOCHECKBOX | WS_TABSTOP, 24, 250, 278, 20, IDC_CHK_HIGH_DPI);

    // Group 3: Compatibility & Diagnostics
    AddCtrl(p, f, 0, L"BUTTON", L"Compatibility && Diagnostics",
            BS_GROUPBOX, 326, 130, 302, 146, 0);

    AddCtrl(p, f, 0, L"BUTTON", L"&Verbose output (--verbose)",
            BS_AUTOCHECKBOX | WS_TABSTOP, 338, 152, 278, 20, IDC_CHK_VERBOSE);
    AddCtrl(p, f, 0, L"BUTTON", L"Trace &unimplemented APIs (--trace-unimpl)",
            BS_AUTOCHECKBOX | WS_TABSTOP, 338, 176, 278, 20, IDC_CHK_TRACE_UNIMPL);
    AddCtrl(p, f, 0, L"BUTTON", L"Trace all HLE &calls (WCECL_TRACE_CALLS=1)",
            BS_AUTOCHECKBOX | WS_TABSTOP, 338, 200, 278, 20, IDC_CHK_TRACE_CALLS);
    AddCtrl(p, f, 0, L"BUTTON", L"&Platform type:",
            BS_AUTOCHECKBOX | WS_TABSTOP, 338, 224, 110, 20, IDC_CHK_PLATFORM);
    HWND cmb_plat = AddCtrl(p, f, 0, L"COMBOBOX", L"",
            CBS_DROPDOWN | WS_VSCROLL | WS_TABSTOP, 452, 222, 164, 120, IDC_CMB_PLATFORM);
    const wchar_t* platforms[] = {L"PocketPC", L"WinCE", L"Smartphone", L"HPC"};
    for (const wchar_t* item : platforms) {
        SendMessageW(cmb_plat, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(item));
    }
    SendMessageW(cmb_plat, CB_SETCURSEL, 0, 0);

    AddCtrl(p, f, 0, L"BUTTON", L"&Keep launcher open after launch",
            BS_AUTOCHECKBOX | WS_TABSTOP, 338, 250, 278, 20, IDC_CHK_KEEP_OPEN);
    SetChecked(p, IDC_CHK_KEEP_OPEN, true);

    // Command Preview
    AddCtrl(p, f, 0, L"STATIC", L"Command:", SS_LEFT, 14, 287, 64, 18, 0);
    AddCtrl(p, st.mono_font, WS_EX_CLIENTEDGE, L"EDIT", L"",
            ES_READONLY | ES_AUTOHSCROLL | WS_TABSTOP, 82, 284, 546, 22, IDC_CMD_PREVIEW);

    // Action Bar
    AddCtrl(p, f, 0, L"BUTTON", L"&Launch", BS_DEFPUSHBUTTON | WS_TABSTOP,
            12, 316, 108, 28, IDC_BTN_LAUNCH);
    AddCtrl(p, f, 0, L"BUTTON", L"&Terminate", BS_PUSHBUTTON | WS_TABSTOP,
            128, 316, 92, 28, IDC_BTN_TERMINATE);
    AddCtrl(p, f, 0, L"BUTTON", L"Clear &Log", BS_PUSHBUTTON | WS_TABSTOP,
            228, 316, 86, 28, IDC_BTN_CLEAR);
    AddCtrl(p, f, 0, L"STATIC", L"Ready.", SS_LEFT | SS_NOPREFIX,
            326, 322, 210, 18, IDC_STATUS_LABEL);
    AddCtrl(p, f, 0, L"BUTTON", L"Close", BS_PUSHBUTTON | WS_TABSTOP,
            544, 316, 84, 28, IDC_BTN_CLOSE);

    // Runtime Output Log
    AddCtrl(p, f, 0, L"BUTTON", L"Runtime Output (wcecl_x64.exe)",
            BS_GROUPBOX, 12, 352, 616, 198, 0);
    HWND log = AddCtrl(p, st.mono_font, WS_EX_CLIENTEDGE, L"EDIT", L"",
            ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL | ES_AUTOHSCROLL | WS_VSCROLL | WS_HSCROLL,
            22, 372, 596, 168, IDC_LOG_EDIT);
    SendMessageW(log, EM_SETLIMITTEXT, 262144, 0);
}

LRESULT CALLBACK LauncherWndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    auto* st = reinterpret_cast<LauncherState*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    switch (msg) {
    case WM_NCCREATE: {
        auto* cs = reinterpret_cast<CREATESTRUCTW*>(lp);
        auto* created = static_cast<LauncherState*>(cs->lpCreateParams);
        created->hwnd = hwnd;
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(created));
        return DefWindowProcW(hwnd, msg, wp, lp);
    }
    case WM_CREATE:
        if (st) {
            BuildFormControls(*st);
            DragAcceptFiles(hwnd, TRUE);
            AppendLogLine(hwnd, L"[SysCEa32] Runtime: " + st->runtime_exe);
            if (!FileExists(st->runtime_exe)) {
                AppendLogLine(hwnd, L"[SysCEa32] WARNING: wcecl_x64.exe not found next to SysCEa32.exe.");
            }
            UpdateDynamicState(*st);
        }
        return 0;

    case WM_DROPFILES: {
        auto hdrop = reinterpret_cast<HDROP>(wp);
        if (st && !st->child_process) {
            wchar_t file[4096]{};
            if (DragQueryFileW(hdrop, 0, file, static_cast<UINT>(std::size(file))) > 0) {
                SetWindowTextW(GetDlgItem(hwnd, IDC_TARGET_EDIT), file);
                UpdateDynamicState(*st);
            }
        }
        DragFinish(hdrop);
        return 0;
    }

    case WM_COMMAND: {
        if (!st) break;
        const int id = LOWORD(wp);
        const int code = HIWORD(wp);
        switch (id) {
        case IDC_TARGET_BROWSE:
            if (code == BN_CLICKED) BrowseForExecutable(*st);
            return 0;
        case IDC_WORKDIR_BROWSE:
            if (code == BN_CLICKED) BrowseForWorkingDir(*st);
            return 0;
        case IDC_BTN_LAUNCH:
        case IDOK:
            if (code == BN_CLICKED) LaunchTarget(*st);
            return 0;
        case IDC_BTN_TERMINATE:
            if (code == BN_CLICKED) TerminateTarget(*st);
            return 0;
        case IDC_BTN_CLEAR:
            if (code == BN_CLICKED) SetWindowTextW(GetDlgItem(hwnd, IDC_LOG_EDIT), L"");
            return 0;
        case IDC_BTN_CLOSE:
        case IDCANCEL:
            if (code == BN_CLICKED) DestroyWindow(hwnd);
            return 0;
        case IDC_CHK_WINDOWED:
            if (code == BN_CLICKED) {
                if (IsChecked(hwnd, IDC_CHK_WINDOWED)) SetChecked(hwnd, IDC_CHK_NO_WINDOWED, false);
                UpdateDynamicState(*st);
            }
            return 0;
        case IDC_CHK_NO_WINDOWED:
            if (code == BN_CLICKED) {
                if (IsChecked(hwnd, IDC_CHK_NO_WINDOWED)) SetChecked(hwnd, IDC_CHK_WINDOWED, false);
                UpdateDynamicState(*st);
            }
            return 0;
        case IDC_CHK_SCREEN_SIZE:
        case IDC_CHK_HIGH_DPI:
        case IDC_CHK_VERBOSE:
        case IDC_CHK_TRACE_UNIMPL:
        case IDC_CHK_TRACE_CALLS:
        case IDC_CHK_PLATFORM:
        case IDC_CHK_KEEP_OPEN:
            if (code == BN_CLICKED) UpdateDynamicState(*st);
            return 0;
        case IDC_TARGET_EDIT:
        case IDC_ARGS_EDIT:
        case IDC_WORKDIR_EDIT:
            if (code == EN_CHANGE) UpdateDynamicState(*st);
            return 0;
        case IDC_CMB_SCREEN_SIZE:
        case IDC_CMB_PLATFORM:
            if (code == CBN_SELCHANGE || code == CBN_EDITCHANGE) {
                // On CBN_SELCHANGE, GetWindowTextW may still return the old text until selection completes;
                // read selected item text explicitly if needed.
                if (code == CBN_SELCHANGE) {
                    HWND cmb = GetDlgItem(hwnd, id);
                    const LRESULT idx = SendMessageW(cmb, CB_GETCURSEL, 0, 0);
                    if (idx != CB_ERR) {
                        const LRESULT len = SendMessageW(cmb, CB_GETLBTEXTLEN, static_cast<WPARAM>(idx), 0);
                        if (len > 0 && len < 256) {
                            std::wstring item(static_cast<size_t>(len), L'\0');
                            SendMessageW(cmb, CB_GETLBTEXT, static_cast<WPARAM>(idx),
                                         reinterpret_cast<LPARAM>(item.data()));
                            SetWindowTextW(cmb, item.c_str());
                        }
                    }
                }
                UpdateDynamicState(*st);
            }
            return 0;
        default:
            break;
        }
        break;
    }

    case WM_APP_LOG: {
        std::unique_ptr<std::wstring> chunk(reinterpret_cast<std::wstring*>(lp));
        if (chunk) AppendLogText(hwnd, *chunk);
        return 0;
    }

    case WM_APP_EXITED:
        if (st) {
            const DWORD code = static_cast<DWORD>(wp);
            JoinReaderThread(*st);
            wchar_t exit_msg[128]{};
            std::swprintf(exit_msg, std::size(exit_msg), L"[SysCEa32] Process exited with code %lu (0x%08lX).", code, code);
            AppendLogLine(hwnd, exit_msg);
            SetStatusText(hwnd, L"Ready.");
            SetControlsEnabledForRun(hwnd, true);
            UpdateDynamicState(*st);
        }
        return 0;

    case WM_DESTROY:
        if (st) {
            st->closing.store(true);
            if (st->reader_thread.joinable()) {
                HANDLE h_thr = static_cast<HANDLE>(st->reader_thread.native_handle());
                for (int attempt = 0; attempt < 40; ++attempt) {
                    if (st->pipe_read) {
                        CancelIoEx(st->pipe_read, nullptr);
                    }
                    if (h_thr) {
                        CancelSynchronousIo(h_thr);
                        if (WaitForSingleObject(h_thr, 50) == WAIT_OBJECT_0) {
                            break;
                        }
                    } else {
                        break;
                    }
                }
            }
            JoinReaderThread(*st);
            if (st->ui_font && st->ui_font != GetStockObject(DEFAULT_GUI_FONT)) {
                DeleteObject(st->ui_font);
                st->ui_font = nullptr;
            }
            if (st->mono_font && st->mono_font != GetStockObject(ANSI_FIXED_FONT)) {
                DeleteObject(st->mono_font);
                st->mono_font = nullptr;
            }
        }
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

} // namespace

int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE, PWSTR, int nCmdShow) {
    struct ComGuard {
        bool initialized = false;
        ComGuard() { initialized = SUCCEEDED(CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED)); }
        ~ComGuard() {
            if (initialized) CoUninitialize();
        }
    } com_guard;

    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = LauncherWndProc;
    wc.hInstance = hInstance;
    wc.hIcon = LoadIconW(nullptr, IDI_APPLICATION);
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_BTNFACE + 1);
    wc.lpszClassName = kWndClass;
    if (!RegisterClassExW(&wc)) {
        return 1;
    }

    LauncherState state;
    state.runtime_exe = FindRuntimeExe();

    const DWORD style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX;
    RECT rc{0, 0, 640, 560};
    AdjustWindowRectEx(&rc, style, FALSE, 0);

    HWND hwnd = CreateWindowExW(
        0, kWndClass, kAppTitle, style,
        CW_USEDEFAULT, CW_USEDEFAULT, rc.right - rc.left, rc.bottom - rc.top,
        nullptr, nullptr, hInstance, &state);
    if (!hwnd) {
        return 1;
    }

    // Pre-fill target executable if passed on SysCEa32.exe command line.
    int argc = 0;
    if (LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc)) {
        if (argc >= 2 && argv[1] && argv[1][0] != L'\0') {
            SetWindowTextW(GetDlgItem(hwnd, IDC_TARGET_EDIT), argv[1]);
            if (argc >= 3) {
                std::wstring extra;
                for (int i = 2; i < argc; ++i) {
                    if (i > 2) extra.push_back(L' ');
                    extra += QuoteWin32Arg(argv[i]);
                }
                SetWindowTextW(GetDlgItem(hwnd, IDC_ARGS_EDIT), extra.c_str());
            }
            UpdateDynamicState(state);
        }
        LocalFree(argv);
    }

    ShowWindow(hwnd, nCmdShow);
    UpdateWindow(hwnd);

    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        if (!IsDialogMessageW(hwnd, &msg)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    return static_cast<int>(msg.wParam);
}
