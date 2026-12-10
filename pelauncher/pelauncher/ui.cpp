#include "stdafx.h"
#include "resource.h"

#include "state.h"
#include "logging.h"
#include "util.h"
#include "loader.h"
#include "platform.h"
#include "wce_window_mode.h"

static HFONT g_hLogFont = NULL;
static bool g_highDpiExplicit = false;
static bool g_forceWindowedExplicit = false;
static bool g_screenSizeExplicit = false;

static std::wstring TrimAsciiWs(const std::wstring& in)
{
    auto isWs = [](wchar_t c) { return c == L' ' || c == L'\t' || c == L'\r' || c == L'\n'; };
    size_t begin = 0;
    size_t end = in.size();
    while (begin < end && isWs(in[begin]))
        ++begin;
    while (end > begin && isWs(in[end - 1]))
        --end;
    return in.substr(begin, end - begin);
}

static std::wstring GetEnvStringW(const WCHAR* name)
{
    DWORD n = GetEnvironmentVariableW(name, NULL, 0);
    if (n <= 1)
        return L"";
    std::wstring val(n, L'\0');
    DWORD got = GetEnvironmentVariableW(name, &val[0], n);
    if (got == 0 || got >= n)
        return L"";
    val.resize(got);
    return TrimAsciiWs(val);
}

// Canonical launcher form: L"auto" for 0x0 (explicit disable), else L"<W>x<H>".
static std::wstring FormatScreenSizeSpec(int32_t w, int32_t h)
{
    if (w == 0 && h == 0)
        return L"auto";
    WCHAR buf[32] = { };
    swprintf_s(buf, 32, L"%dx%d", (int)w, (int)h);
    return buf;
}

static VOID UpdatePath(HWND hDlg)
{
    SetWindowText(GetDlgItem(hDlg, IDC_EXE_PATH), FilePathSafe);
}

static VOID UpdateStub(HWND hDlg)
{
    WCHAR str[256] = { };
    PCWSTR StubName = wcsrchr((wchar_t*)StubPath, L'\\');
    if (StubName)
    {
        ++StubName;
        swprintf_s(str, 256, L"<a>%s</a>", StubName);
    }
    else
    {
        swprintf_s(str, 256, L"<a>%s</a>", (wchar_t*)StubPath);
    }
    SetWindowText(GetDlgItem(hDlg, IDC_LINK_STUB), str);
}

static VOID UpdateButton(HWND hDlg)
{
    TCHAR Path[MAX_PATH];
    GetWindowText(GetDlgItem(hDlg, IDC_EXE_PATH), Path, MAX_PATH);
    BOOL enable = FileExists((TCHAR*)Path);
    EnableWindow(GetDlgItem(hDlg, IDLAUNCH), enable);
}

DWORD WINAPI ProcessThreadProc(CONST LPVOID lpParam)
{
    HWND hDlg = (HWND)lpParam;
    BOOL WaitForExitPreviousState = FALSE;

    GetWindowText(GetDlgItem(hDlg, IDC_EXE_PATH), FilePathSafe, MAX_PATH);
    GetWindowText(GetDlgItem(hDlg, IDC_EXE_ARGS), FilePathArgs, ARGS_LEN);

    if (_tcslen(FilePathSafe) > 0)
        Logf(hDlg, L"Selected file: %s", FilePathSafe);
    if (_tcslen(FilePathArgs) > 0)
        Logf(hDlg, L"Arguments: %s", FilePathArgs);

    if (_tcslen(FilePathSafe) <= 0) return TRUE;

    EnableWindow(GetDlgItem(hDlg, IDLAUNCH), FALSE);
    EnableWindow(GetDlgItem(hDlg, IDSELECT), FALSE);
    EnableWindow(GetDlgItem(hDlg, IDC_EXE_PATH), FALSE);
    EnableWindow(GetDlgItem(hDlg, IDC_EXE_ARGS), FALSE);
    WaitForExitPreviousState = IsWindowEnabled(GetDlgItem(hDlg, IDC_WAIT_FOR_EXIT));
    EnableWindow(GetDlgItem(hDlg, IDC_DO_NOT_EXIT), FALSE);
    EnableWindow(GetDlgItem(hDlg, IDC_WAIT_FOR_EXIT), FALSE);
    EnableWindow(GetDlgItem(hDlg, IDC_USE_DLL_CACHE), FALSE);
    EnableWindow(GetDlgItem(hDlg, IDC_HIGH_DPI), FALSE);
    EnableWindow(GetDlgItem(hDlg, IDC_FORCE_WINDOWED), FALSE);
    EnableWindow(GetDlgItem(hDlg, IDC_SCREEN_SIZE), FALSE);
    EnableWindow(GetDlgItem(hDlg, IDCLEAR_CACHE), FALSE);

    SetStatus(hDlg, L"Initializing...");

    DisableDllCache = (SendMessage(GetDlgItem(hDlg, IDC_USE_DLL_CACHE), BM_GETCHECK, 0, 0) != BST_CHECKED);
    if (g_highDpiExplicit)
        HighDpiMode = (SendMessage(GetDlgItem(hDlg, IDC_HIGH_DPI), BM_GETCHECK, 0, 0) == BST_CHECKED) ? 1 : 0;
    else
        HighDpiMode = -1;
    if (g_forceWindowedExplicit)
        ForceWindowedMode = (SendMessage(GetDlgItem(hDlg, IDC_FORCE_WINDOWED), BM_GETCHECK, 0, 0) == BST_CHECKED) ? 1 : 0;
    else
        ForceWindowedMode = -1;
    // ScreenSizeSpec was validated and normalized by DoLaunch; when the user
    // did not touch the control, leave it empty so wcecl.ini still applies.
    if (!g_screenSizeExplicit)
        ScreenSizeSpec.clear();
    SetEnvironmentVariableW(L"WCECL_NO_DLL_CACHE", DisableDllCache ? L"1" : NULL);
    int result = RunPortableExecutable(hDlg);
    ClearDllCache = FALSE;

    if (result == 0)
    {
        if (SendMessage(GetDlgItem(hDlg, IDC_DO_NOT_EXIT), BM_GETCHECK, 0, 0) != BST_CHECKED)
            EndDialog(hDlg, 0);
    }
    else
    {
        Display32ErrorDialog(hDlg, result);
    }

    EnableWindow(GetDlgItem(hDlg, IDLAUNCH), TRUE);
    EnableWindow(GetDlgItem(hDlg, IDSELECT), TRUE);
    EnableWindow(GetDlgItem(hDlg, IDC_EXE_PATH), TRUE);
    EnableWindow(GetDlgItem(hDlg, IDC_EXE_ARGS), TRUE);
    EnableWindow(GetDlgItem(hDlg, IDC_DO_NOT_EXIT), TRUE);
    EnableWindow(GetDlgItem(hDlg, IDC_WAIT_FOR_EXIT), WaitForExitPreviousState);
    EnableWindow(GetDlgItem(hDlg, IDC_USE_DLL_CACHE), TRUE);
    EnableWindow(GetDlgItem(hDlg, IDC_HIGH_DPI), TRUE);
    EnableWindow(GetDlgItem(hDlg, IDC_FORCE_WINDOWED), TRUE);
    EnableWindow(GetDlgItem(hDlg, IDC_SCREEN_SIZE), TRUE);
    EnableWindow(GetDlgItem(hDlg, IDCLEAR_CACHE), TRUE);

    SetStatusInitial(hDlg);

    return TRUE;
}

VOID DoLaunch(HWND hDlg)
{
    // Never fall back to using pelauncher.exe itself as the host stub (#38):
    // without pelauncher_stub.exe there is no valid launch, so fail loudly
    // like pelauncher_cli does instead of mapping the target over the GUI.
    if (!FileExists(StubPath))
    {
        Logf(hDlg, L"Error: pelauncher_stub.exe not found (expected next to pelauncher.exe). Launch aborted.");
        MessageBox(hDlg,
            L"pelauncher_stub.exe was not found next to pelauncher.exe.\n\nLaunching is not possible without the stub executable.",
            L"PELauncher", MB_OK | MB_ICONERROR);
        return;
    }

    // Validate the optional screen-size override before any launch state is
    // touched, so a typo aborts cleanly with all controls still enabled.
    if (g_screenSizeExplicit)
    {
        WCHAR screenText[64] = { };
        GetWindowTextW(GetDlgItem(hDlg, IDC_SCREEN_SIZE), screenText, 64);
        int32_t screenW = 0;
        int32_t screenH = 0;
        if (!WceParseScreenSizeStringW(screenText, &screenW, &screenH))
        {
            Logf(hDlg, L"Error: invalid screen size '%s' (expected Auto, a preset name, or <W>x<H> in 160..4096); launch aborted.",
                screenText);
            MessageBox(hDlg,
                L"Invalid screen size.\n\n"
                L"Use Auto, a preset such as vga or wvga, or a <width>x<height> value such as 480x640.\n"
                L"Each dimension must be between 160 and 4096.",
                L"PELauncher", MB_OK | MB_ICONWARNING);
            return;
        }
        ScreenSizeSpec = FormatScreenSizeSpec(screenW, screenH);
    }

    HANDLE hThread = CreateThread(
        NULL,
        0,
        &ProcessThreadProc,
        hDlg,
        0,
        NULL);
    if (hThread)
        CloseHandle(hThread);
}

LRESULT CALLBACK DlgProc(HWND hDlg, UINT Msg, WPARAM wParam, LPARAM lParam)
{
    if (Msg == WM_INITDIALOG)
    {
        SetStatusInitial(hDlg);

        if (!PendingLaunchWarning.empty())
        {
            Logf(hDlg, L"%s", PendingLaunchWarning.c_str());
            PendingLaunchWarning.clear();
        }

        if (!g_hLogFont)
        {
            HDC hdc = GetDC(hDlg);
            int height = -MulDiv(10, GetDeviceCaps(hdc, LOGPIXELSY), 72);
            ReleaseDC(hDlg, hdc);
            g_hLogFont = CreateFont(
                height, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                DEFAULT_CHARSET, OUT_OUTLINE_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
                FIXED_PITCH | FF_MODERN, L"Courier New");
        }
        if (g_hLogFont)
        {
            SendMessage(GetDlgItem(hDlg, IDC_LOGBOX), WM_SETFONT, (WPARAM)g_hLogFont, TRUE);
        }

        SendMessage(GetDlgItem(hDlg, IDC_LOGBOX), EM_SETLIMITTEXT, 0, 0);

        if (StubPath[0] == L'\0')
        {
            // Only adopt the default stub when it actually exists; if it is
            // missing, StubPath stays empty and DoLaunch reports the error
            // instead of silently using pelauncher.exe itself as the stub (#38).
            WCHAR candidate[MAX_PATH] = { };
            if (GetModuleFileNameW(NULL, candidate, MAX_PATH))
            {
                WCHAR* slash = wcsrchr(candidate, L'\\');
                if (slash)
                {
                    wcscpy_s(slash + 1, MAX_PATH - (slash + 1 - candidate), L"pelauncher_stub.exe");
                    if (FileExists(candidate))
                        wcscpy_s(StubPath, MAX_PATH, candidate);
                }
            }
        }
        UpdateStub(hDlg);

#if defined (Unsupported)
        MessageBox(hDlg, L"Current platform is unsupported.", L"PELauncher", 0);
#endif
        UpdateButton(hDlg);

        SendMessage(GetDlgItem(hDlg, IDC_DO_NOT_EXIT), BM_SETCHECK, BST_CHECKED, 0);
        EnableWindow(GetDlgItem(hDlg, IDC_WAIT_FOR_EXIT), TRUE);
        SendMessage(GetDlgItem(hDlg, IDC_WAIT_FOR_EXIT), BM_SETCHECK, BST_CHECKED, 0);
        WCHAR noCacheEnv[8] = {};
        if (GetEnvironmentVariableW(L"WCECL_NO_DLL_CACHE", noCacheEnv, 8) && wcscmp(noCacheEnv, L"1") == 0) DisableDllCache = TRUE;
        SendMessage(GetDlgItem(hDlg, IDC_USE_DLL_CACHE), BM_SETCHECK, DisableDllCache ? BST_UNCHECKED : BST_CHECKED, 0);

        BOOL initHighDpi = FALSE;
        g_highDpiExplicit = (HighDpiMode >= 0);
        if (HighDpiMode >= 0)
        {
            initHighDpi = (HighDpiMode != 0);
        }
        else
        {
            WCHAR highDpiEnv[32] = {};
            DWORD nDpi = GetEnvironmentVariableW(L"WCECL_HIGH_DPI", highDpiEnv, 32);
            if (nDpi > 0 && nDpi < 32)
            {
                WCHAR* s = highDpiEnv;
                while (*s == L' ' || *s == L'\t')
                    ++s;
                WCHAR* e = s + wcslen(s);
                while (e > s && (e[-1] == L' ' || e[-1] == L'\t' || e[-1] == L'\r' || e[-1] == L'\n'))
                    *--e = L'\0';
                if (_wcsicmp(s, L"1") == 0 || _wcsicmp(s, L"true") == 0 ||
                    _wcsicmp(s, L"on") == 0 || _wcsicmp(s, L"yes") == 0)
                {
                    initHighDpi = TRUE;
                }
            }
        }
        SendMessage(GetDlgItem(hDlg, IDC_HIGH_DPI), BM_SETCHECK, initHighDpi ? BST_CHECKED : BST_UNCHECKED, 0);

        // Screen: editable dropdown of common virtual resolutions.
        HWND hScreenSize = GetDlgItem(hDlg, IDC_SCREEN_SIZE);
        static const WCHAR* const kScreenSizePresets[] =
        {
            L"Auto", L"240x320", L"320x240", L"320x480",
            L"480x640", L"640x480", L"800x480", L"800x600"
        };
        for (size_t i = 0; i < _countof(kScreenSizePresets); ++i)
            SendMessage(hScreenSize, CB_ADDSTRING, 0, (LPARAM)(LPCWSTR)kScreenSizePresets[i]);

        BOOL initForceWindowed = FALSE;
        g_forceWindowedExplicit = (ForceWindowedMode >= 0);
        if (ForceWindowedMode >= 0)
        {
            initForceWindowed = (ForceWindowedMode != 0);
        }
        else
        {
            std::wstring forceWindowedEnv = GetEnvStringW(WCECL_ENV_FORCE_WINDOWED);
            if (_wcsicmp(forceWindowedEnv.c_str(), L"1") == 0 || _wcsicmp(forceWindowedEnv.c_str(), L"true") == 0 ||
                _wcsicmp(forceWindowedEnv.c_str(), L"on") == 0 || _wcsicmp(forceWindowedEnv.c_str(), L"yes") == 0)
            {
                initForceWindowed = TRUE;
            }
        }
        SendMessage(GetDlgItem(hDlg, IDC_FORCE_WINDOWED), BM_SETCHECK, initForceWindowed ? BST_CHECKED : BST_UNCHECKED, 0);

        const bool cliScreenSizeExplicit = !ScreenSizeSpec.empty();
        std::wstring initScreenSize;
        if (cliScreenSizeExplicit)
            initScreenSize = ScreenSizeSpec;
        else
            initScreenSize = GetEnvStringW(WCECL_ENV_SCREEN_SIZE);
        if (initScreenSize.empty())
            initScreenSize = L"Auto";
        // SetWindowTextW on a CBS_DROPDOWN combobox synchronously triggers
        // CBN_EDITCHANGE, so establish g_screenSizeExplicit AFTER populating it.
        SetWindowTextW(hScreenSize, initScreenSize.c_str());
        g_screenSizeExplicit = cliScreenSizeExplicit;

        if (RunArgument)
        {
            SetWindowText(GetDlgItem(hDlg, IDC_EXE_PATH), RunArgumentExe);
            if (RunArgumentArgs[0])
                SetWindowText(GetDlgItem(hDlg, IDC_EXE_ARGS), RunArgumentArgs);
            UpdateButton(hDlg);
            DoLaunch(hDlg);
        }

        return TRUE;
    }
    else if (Msg == WM_CLOSE)
    {
        if (g_hLogFont) { DeleteObject(g_hLogFont); g_hLogFont = NULL; }
        EndDialog(hDlg, 0);
        return TRUE;
    }
    else if (Msg == WM_NOTIFY)
    {
        switch (((NMHDR*)lParam)->code)
        {
        case NM_CLICK:
        {
            switch (wParam)
            {
            case IDC_LINK_STUB:
            {
                OPENFILENAME ofn;

                ZeroMemory(&ofn, sizeof(ofn));
                ofn.lStructSize = sizeof(ofn);
                ofn.hwndOwner = hDlg;
                ofn.lpstrFile = StubPath;
                ofn.nMaxFile = _countof(StubPath);
                ofn.lpstrFilter = TEXT("Executables (*.exe)\0*.exe\0All Files (*.*)\0*.*\0");
                ofn.nFilterIndex = 1;
                ofn.lpstrFileTitle = NULL;
                ofn.nMaxFileTitle = 0;
                ofn.lpstrInitialDir = NULL;
                ofn.Flags = OFN_PATHMUSTEXIST | OFN_FILEMUSTEXIST | OFN_NOCHANGEDIR;

                if (GetOpenFileName(&ofn))
                    UpdateStub(hDlg);

                return TRUE;
            }
            }
        }
        }
    }
    else if (Msg == WM_COMMAND)
    {
        if (HIWORD(wParam) == EN_CHANGE && LOWORD(wParam) == IDC_EXE_PATH)
        {
            UpdateButton(hDlg);
            return TRUE;
        }
        else if (HIWORD(wParam) == BN_CLICKED && LOWORD(wParam) == IDC_HIGH_DPI)
        {
            g_highDpiExplicit = true;
            return TRUE;
        }
        else if (HIWORD(wParam) == BN_CLICKED && LOWORD(wParam) == IDC_FORCE_WINDOWED)
        {
            g_forceWindowedExplicit = true;
            return TRUE;
        }
        else if ((HIWORD(wParam) == CBN_SELCHANGE || HIWORD(wParam) == CBN_EDITCHANGE) && LOWORD(wParam) == IDC_SCREEN_SIZE)
        {
            g_screenSizeExplicit = true;
            return TRUE;
        }
        else if (HIWORD(wParam) == BN_CLICKED && LOWORD(wParam) == IDC_DO_NOT_EXIT)
        {
            if (SendMessage(GetDlgItem(hDlg, IDC_DO_NOT_EXIT), BM_GETCHECK, 0, 0) == BST_UNCHECKED)
            {
                SendMessage(GetDlgItem(hDlg, IDC_WAIT_FOR_EXIT), BM_SETCHECK, BST_UNCHECKED, 0);
                EnableWindow(GetDlgItem(hDlg, IDC_WAIT_FOR_EXIT), FALSE);
            }
            else EnableWindow(GetDlgItem(hDlg, IDC_WAIT_FOR_EXIT), TRUE);

            return TRUE;
        }

        switch (LOWORD(wParam))
        {
        case IDLAUNCH:
            DoLaunch(hDlg);
            return TRUE;

        case IDCANCEL:
            EndDialog(hDlg, 0);
            return TRUE;

        case IDCLEAR_CACHE:
        {
            EnableWindow(GetDlgItem(hDlg, IDCLEAR_CACHE), FALSE);
            BOOL ok = WceClearPersistentDllCache();
            EnableWindow(GetDlgItem(hDlg, IDCLEAR_CACHE), TRUE);
            Logf(hDlg, ok ? L"Persistent WinCE DLL cache cleared." : L"Failed to clear persistent WinCE DLL cache.");
            return TRUE;
        }

        case IDSELECT:
        {
            OPENFILENAME ofn;

            ZeroMemory(&ofn, sizeof(ofn));
            ofn.lStructSize = sizeof(ofn);
            ofn.hwndOwner = hDlg;
            ofn.lpstrFile = FilePathSafe;
            ofn.nMaxFile = _countof(FilePathSafe);
            ofn.lpstrFilter = TEXT("Executables (*.exe)\0*.exe\0All Files (*.*)\0*.*\0");
            ofn.nFilterIndex = 1;
            ofn.lpstrFileTitle = NULL;
            ofn.nMaxFileTitle = 0;
            ofn.lpstrInitialDir = NULL;
            ofn.Flags = OFN_PATHMUSTEXIST | OFN_FILEMUSTEXIST | OFN_NOCHANGEDIR;

            if (GetOpenFileName(&ofn))
                UpdatePath(hDlg);

            return TRUE;
        }
        }
    }
    return 0;
}

