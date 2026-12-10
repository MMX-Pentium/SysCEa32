// pelauncher.cpp : Defines the entry point for the application.
//

#include "stdafx.h"
#include "resource.h"
#include <string>

#include "state.h"
#include "ui.h"
#include "wce_window_mode.h"

// Global instance
HINSTANCE hInst;

static void AppendQuotedArg(std::wstring& out, LPCWSTR arg)
{
    if (!out.empty())
        out.push_back(L' ');
    if (!arg || !arg[0])
    {
        out.append(L"\"\"");
        return;
    }
    bool needQuote = false;
    for (LPCWSTR p = arg; *p; ++p)
    {
        if (*p == L' ' || *p == L'\t' || *p == L'"')
        {
            needQuote = true;
            break;
        }
    }
    if (!needQuote)
    {
        out.append(arg);
        return;
    }
    out.push_back(L'"');
    size_t backslashes = 0;
    for (LPCWSTR p = arg; *p; ++p)
    {
        if (*p == L'\\')
        {
            ++backslashes;
        }
        else if (*p == L'"')
        {
            out.append(backslashes * 2 + 1, L'\\');
            out.push_back(L'"');
            backslashes = 0;
        }
        else
        {
            if (backslashes)
            {
                out.append(backslashes, L'\\');
                backslashes = 0;
            }
            out.push_back(*p);
        }
    }
    if (backslashes)
        out.append(backslashes * 2, L'\\');
    out.push_back(L'"');
}

// Record a startup warning for the dialog log box (the GUI has no stderr) and
// mirror it to the debugger output.
static void AddLaunchWarning(const std::wstring& text)
{
    if (!PendingLaunchWarning.empty())
        PendingLaunchWarning += L"\r\n";
    PendingLaunchWarning += text;
    OutputDebugStringW((L"PELauncher: " + text + L"\n").c_str());
}

// Parse a --screen-size value into the canonical launcher form. Invalid
// values are logged and ignored so the GUI still starts and falls back to
// WCECL_SCREEN_SIZE / wcecl.ini.
static void ApplyScreenSizeArg(LPCWSTR value)
{
    int32_t w = 0;
    int32_t h = 0;
    if (!WceParseScreenSizeStringW(value, &w, &h))
    {
        std::wstring msg = L"Warning: invalid --screen-size '";
        msg += value ? value : L"";
        msg += L"' (use auto, a preset name, or <W>x<H>); ignored.";
        AddLaunchWarning(msg);
        return;
    }
    if (w == 0 && h == 0)
        ScreenSizeSpec = L"auto";
    else
    {
        WCHAR buf[32] = { };
        swprintf_s(buf, 32, L"%dx%d", (int)w, (int)h);
        ScreenSizeSpec = buf;
    }
    OutputDebugStringW((L"PELauncher: screen-size=" + ScreenSizeSpec + L"\n").c_str());
}

int APIENTRY wWinMain(_In_ HINSTANCE hInstance,
    _In_opt_ HINSTANCE /*hPrevInstance*/,
    _In_ LPWSTR    lpCmdLine,
    _In_ int       /*nCmdShow*/)
{
    hInst = hInstance;

    int pNumArgs = 0;
    LPWSTR* szArglist = (lpCmdLine && lpCmdLine[0]) ? CommandLineToArgvW(lpCmdLine, &pNumArgs) : nullptr;
    if (szArglist)
    {
        std::wstring joinedArgs;
        for (int i = 0; i < pNumArgs; ++i)
        {
            if (!RunArgument)
            {
                if (wcscmp(szArglist[i], L"--no-dll-cache") == 0)
                    DisableDllCache = TRUE;
                else if (wcscmp(szArglist[i], L"--clear-dll-cache") == 0)
                    ClearDllCache = TRUE;
                else if (wcscmp(szArglist[i], L"--debug") == 0)
                    DebugTraceChild = TRUE;
                else if (wcscmp(szArglist[i], L"--force-unmap") == 0)
                    ForceUnmapStub = TRUE;
                else if (wcscmp(szArglist[i], L"--skip-peb64") == 0)
                    SkipPeb64Update = TRUE;
                else if (wcscmp(szArglist[i], L"--high-dpi") == 0)
                    HighDpiMode = 1;
                else if (wcscmp(szArglist[i], L"--no-high-dpi") == 0)
                    HighDpiMode = 0;
                else if (wcscmp(szArglist[i], L"--windowed") == 0)
                    ForceWindowedMode = 1;
                else if (wcscmp(szArglist[i], L"--no-windowed") == 0)
                    ForceWindowedMode = 0;
                else if (wcscmp(szArglist[i], L"--screen-size") == 0)
                {
                    if (i + 1 < pNumArgs)
                        ApplyScreenSizeArg(szArglist[++i]);
                    else
                        AddLaunchWarning(L"Warning: --screen-size requires a value; ignored.");
                }
                else if (wcsncmp(szArglist[i], L"--screen-size=", 14) == 0)
                    ApplyScreenSizeArg(szArglist[i] + 14);
                else if (wcscmp(szArglist[i], L"--stub") == 0)
                {
                    if (i + 1 < pNumArgs)
                    {
                        wcsncpy(StubPath, szArglist[++i], MAX_PATH - 1);
                        StubPath[MAX_PATH - 1] = L'\0';
                    }
                }
                else if (wcscmp(szArglist[i], L"--dll-dir") == 0)
                {
                    if (i + 1 < pNumArgs) ExtraDllDirs.emplace_back(szArglist[++i]);
                }
                else if (wcsncmp(szArglist[i], L"--dll-dir=", 10) == 0)
                {
                    if (szArglist[i][10]) ExtraDllDirs.emplace_back(szArglist[i] + 10);
                }
                else
                {
                    RunArgument = TRUE;
                    wcsncpy(RunArgumentExe, szArglist[i], MAX_PATH - 1);
                    RunArgumentExe[MAX_PATH - 1] = L'\0';
                }
            }
            else
                AppendQuotedArg(joinedArgs, szArglist[i]);
        }
        wcsncpy(RunArgumentArgs, joinedArgs.c_str(), ARGS_LEN - 1);
        RunArgumentArgs[ARGS_LEN - 1] = L'\0';
    }

    if (ClearDllCache && !RunArgument)
    {
        WceClearPersistentDllCache();
        if (szArglist) LocalFree(szArglist);
        return 0;
    }

    INITCOMMONCONTROLSEX icce = { };
    icce.dwSize = sizeof(icce);
    icce.dwICC = ICC_LINK_CLASS;
    InitCommonControlsEx(&icce);

    DialogBox(hInst, MAKEINTRESOURCE(IDD_MAIN), NULL, (DLGPROC)DlgProc);

    if (szArglist)
        LocalFree(szArglist);

    return 0;
}
