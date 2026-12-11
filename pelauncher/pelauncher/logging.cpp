#include "stdafx.h"
#include "resource.h"
#include "logging.h"
#include "platform.h"
#include "state.h"
#include <stdio.h>

// Append with EM_SETSEL + EM_REPLACESEL instead of GetWindowText/SetWindowText
// so each line costs O(1) instead of copying the whole log buffer (O(N^2)
// overall). Keep a generous cap and trim the oldest half in one operation long
// before the edit control's own limit, so long-running child logs cannot grow
// without bound.
static const int kLogMaxChars = 1024 * 1024;
static const int kLogKeepChars = 512 * 1024;

VOID AppendLog(HWND hDlg, LPCWSTR Text)
{
    if (!Text) return;

    if (!hDlg)
    {
        if (QuietMode)
            return;
        fputws(Text, stdout);
        fflush(stdout);
        return;
    }

    HWND hwndOutput = GetDlgItem(hDlg, IDC_LOGBOX);
    if (!hwndOutput)
        return;

    LRESULT length = SendMessageW(hwndOutput, WM_GETTEXTLENGTH, 0, 0);
    if (length < 0)
        length = 0;

    if (length > kLogMaxChars)
    {
        const LRESULT keepFrom = length - kLogKeepChars;
        SendMessageW(hwndOutput, EM_SETSEL, 0, (LPARAM)keepFrom);
        SendMessageW(hwndOutput, EM_REPLACESEL, FALSE, (LPARAM)L"");
        length = kLogKeepChars;
    }

    SendMessageW(hwndOutput, EM_SETSEL, (WPARAM)length, (LPARAM)length);
    SendMessageW(hwndOutput, EM_REPLACESEL, FALSE, (LPARAM)Text);
    SendMessageW(hwndOutput, WM_VSCROLL, SB_BOTTOM, 0);
}

VOID SetStatus(HWND hDlg, LPCWSTR Text)
{
    // --quiet console runs have no log sink; skip the work entirely.
    if (!hDlg && QuietMode)
        return;
    AppendLog(hDlg, Text);
    AppendLog(hDlg, hDlg ? L"\r\n" : L"\n");
}

VOID SetStatusInitial(HWND hDlg)
{
    AppendLog(hDlg, L"Ready. ");

#if defined (Env86)
    SetStatus(hDlg, L"Current platform: x86");
#elif defined (Env64)
    SetStatus(hDlg, L"Current platform: x64");
#elif defined (EnvARM)
    SetStatus(hDlg, L"Current platform: ARMNT");
#else
    SetStatus(hDlg, L"Current platform: ???");
#endif
}

VOID Logf(HWND hDlg, LPCWSTR fmt, ...)
{
    // Avoid formatting (vswprintf_s) when nothing would be shown.
    if (!hDlg && QuietMode)
        return;

    WCHAR buf[1024] = { };
    va_list args;
    va_start(args, fmt);
    vswprintf_s(buf, _countof(buf) - 1, fmt, args);
    va_end(args);
    SetStatus(hDlg, buf);
}
