// pelauncher_cli.cpp : console front-end for the RunPE loader.
//
// Usage:
//   pelauncher_cli.exe [--stub <stub.exe>] <target.exe> [target args...]
//
// All loader diagnostics go to stdout (AppendLog falls back to fputws when
// hDlg == NULL), so a plain `cmd.exe` redirect captures the full log.

#include "stdafx.h"
#include "state.h"
#include "logging.h"
#include "loader.h"
#include "util.h"
#include "wce_window_mode.h"

#include <stdio.h>
#include <string>
#include <vector>

static VOID PrintUsage()
{
    fputws(L"Usage: pelauncher_cli.exe [options] <target.exe> [target args...]\n", stdout);
    fputws(L"  --stub <stub.exe>  Host process template (default: pelauncher_stub.exe next to this exe)\n", stdout);
    fputws(L"  --dll-dir <dir>    Additional directory to search for WinCE DLLs (repeatable)\n", stdout);
    fputws(L"  --debug            Attach as debugger and trace child debug events\n", stdout);
    fputws(L"  --quiet            Suppress loader stdout banner/logs and propagate child exit code\n", stdout);
    fputws(L"  --force-unmap      Unmap the stub image even when the preferred base is free\n", stdout);
    fputws(L"  --skip-peb64       Do not update the WOW64 PEB64 ImageBaseAddress\n", stdout);
    fputws(L"  --no-dll-cache     Disable the persistent WinCE DLL cache\n", stdout);
    fputws(L"  --clear-dll-cache  Clear the persistent WinCE DLL cache (may be used alone)\n", stdout);
    fputws(L"  --high-dpi         Enable Per-Monitor High-DPI awareness (WinCE targets)\n", stdout);
    fputws(L"  --no-high-dpi      Force DPI-unaware scaling (WinCE targets; overrides env/wcecl.ini)\n", stdout);
    fputws(L"  --windowed         Force WinCE targets into windowed mode\n", stdout);
    fputws(L"  --no-windowed      Force windowed mode off (WinCE targets; overrides env/wcecl.ini)\n", stdout);
    fputws(L"  --screen-size <v>  Virtual screen size: <W>x<H>, a preset name, or auto\n", stdout);
    fputws(L"                     (qvga, qvga-land, hvga, vga, vga-land, wvga, wvga-port, svga;\n", stdout);
    fputws(L"                     each dimension 160..4096; overrides env/wcecl.ini)\n", stdout);
    fflush(stdout);
}

// Parse a --screen-size value into the canonical form (L"auto" for 0x0,
// otherwise L"<W>x<H>"). Prints a clear error and returns FALSE when invalid.
static BOOL SetScreenSizeFromArg(LPCWSTR Value)
{
    int32_t W = 0;
    int32_t H = 0;
    if (!WceParseScreenSizeStringW(Value, &W, &H))
    {
        fwprintf(stderr, L"error: invalid --screen-size value: %s\n", Value);
        fputws(L"       expected auto, a preset (qvga, vga, wvga, ...), or <W>x<H> with W,H in 160..4096\n", stderr);
        return FALSE;
    }
    if (W == 0 && H == 0)
        ScreenSizeSpec = L"auto";
    else
    {
        WCHAR Buf[32] = { };
        swprintf_s(Buf, 32, L"%dx%d", (int)W, (int)H);
        ScreenSizeSpec = Buf;
    }
    return TRUE;
}

// Default stub lives in the same directory as the CLI executable.
static BOOL ResolveDefaultStub(LPWSTR Buffer, size_t Count)
{
    WCHAR ModulePath[MAX_PATH] = { };
    if (!GetModuleFileNameW(NULL, ModulePath, MAX_PATH))
        return FALSE;

    WCHAR* Slash = wcsrchr(ModulePath, L'\\');
    if (!Slash)
        return FALSE;
    *(Slash + 1) = L'\0';

    if (wcscat_s(ModulePath, MAX_PATH, L"pelauncher_stub.exe") != 0)
        return FALSE;

    return wcscpy_s(Buffer, Count, ModulePath) == 0;
}

// Serialize one argument using the standard Windows command-line quoting
// rules (the inverse of CommandLineToArgvW): quote when the argument is
// empty or contains space/tab/quote, escape embedded quotes as \", and
// double any run of backslashes that immediately precedes a quote or the
// closing quote (#37).
static BOOL AppendTargetArg(LPWSTR Buffer, size_t Count, LPCWSTR Arg)
{
    std::wstring Piece;
    if (Buffer[0])
        Piece += L' ';

    BOOL Quote = (Arg[0] == L'\0' || wcschr(Arg, L' ') != NULL || wcschr(Arg, L'\t') != NULL || wcschr(Arg, L'"') != NULL);
    if (!Quote)
    {
        Piece += Arg;
    }
    else
    {
        Piece += L'"';
        size_t Backslashes = 0;
        for (const WCHAR* p = Arg; *p; ++p)
        {
            if (*p == L'\\')
            {
                ++Backslashes;
                continue;
            }
            if (*p == L'"')
                Piece.append(Backslashes * 2 + 1, L'\\');
            else
                Piece.append(Backslashes, L'\\');
            Backslashes = 0;
            Piece += *p;
        }
        Piece.append(Backslashes * 2, L'\\');
        Piece += L'"';
    }
    return wcscat_s(Buffer, Count, Piece.c_str()) == 0;
}

int main()
{
    int argc = 0;
    LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (!argv)
    {
        fprintf(stderr, "CommandLineToArgvW failed: %lu\n", (unsigned long)GetLastError());
        return 2;
    }

    LPCWSTR Target = NULL;
    LPCWSTR Stub = NULL;
    std::vector<LPCWSTR> TargetArgs;

    for (int i = 1; i < argc; ++i)
    {
        if (Target)
        {
            TargetArgs.push_back(argv[i]);
            continue;
        }

        if (wcscmp(argv[i], L"--stub") == 0)
        {
            if (i + 1 >= argc)
            {
                fputws(L"error: --stub requires a path\n", stderr);
                PrintUsage();
                LocalFree(argv);
                return 2;
            }
            Stub = argv[++i];
            continue;
        }

        if (wcscmp(argv[i], L"--dll-dir") == 0)
        {
            if (i + 1 >= argc)
            {
                fputws(L"error: --dll-dir requires a directory path\n", stderr);
                PrintUsage();
                LocalFree(argv);
                return 2;
            }
            ExtraDllDirs.emplace_back(argv[++i]);
            continue;
        }

        if (wcsncmp(argv[i], L"--dll-dir=", 10) == 0)
        {
            if (argv[i][10] == L'\0')
            {
                fputws(L"error: --dll-dir= requires a directory path\n", stderr);
                PrintUsage();
                LocalFree(argv);
                return 2;
            }
            ExtraDllDirs.emplace_back(argv[i] + 10);
            continue;
        }

        if (wcscmp(argv[i], L"--help") == 0 || wcscmp(argv[i], L"-h") == 0 || wcscmp(argv[i], L"/?") == 0)
        {
            PrintUsage();
            LocalFree(argv);
            return 0;
        }

        if (wcscmp(argv[i], L"--debug") == 0)
        {
            DebugTraceChild = TRUE;
            continue;
        }

        if (wcscmp(argv[i], L"--quiet") == 0)
        {
            QuietMode = TRUE;
            continue;
        }

        if (wcscmp(argv[i], L"--force-unmap") == 0)
        {
            ForceUnmapStub = TRUE;
            continue;
        }

        if (wcscmp(argv[i], L"--skip-peb64") == 0)
        {
            SkipPeb64Update = TRUE;
            continue;
        }

        if (wcscmp(argv[i], L"--no-dll-cache") == 0)
        {
            DisableDllCache = TRUE;
            continue;
        }

        if (wcscmp(argv[i], L"--clear-dll-cache") == 0)
        {
            ClearDllCache = TRUE;
            continue;
        }

        if (wcscmp(argv[i], L"--high-dpi") == 0)
        {
            HighDpiMode = 1;
            continue;
        }

        if (wcscmp(argv[i], L"--no-high-dpi") == 0)
        {
            HighDpiMode = 0;
            continue;
        }

        if (wcscmp(argv[i], L"--windowed") == 0)
        {
            ForceWindowedMode = 1;
            continue;
        }

        if (wcscmp(argv[i], L"--no-windowed") == 0)
        {
            ForceWindowedMode = 0;
            continue;
        }

        if (wcscmp(argv[i], L"--screen-size") == 0)
        {
            if (i + 1 >= argc)
            {
                fputws(L"error: --screen-size requires a value (WxH, preset, or auto)\n", stderr);
                PrintUsage();
                LocalFree(argv);
                return 2;
            }
            if (!SetScreenSizeFromArg(argv[++i]))
            {
                LocalFree(argv);
                return 2;
            }
            continue;
        }

        if (wcsncmp(argv[i], L"--screen-size=", 14) == 0)
        {
            if (!SetScreenSizeFromArg(argv[i] + 14))
            {
                LocalFree(argv);
                return 2;
            }
            continue;
        }

        Target = argv[i];
    }

    if (!Target)
    {
        if (ClearDllCache)
        {
            if (!WceClearPersistentDllCache())
            {
                fputws(L"error: unable to clear persistent DLL cache\n", stderr);
                LocalFree(argv);
                return 1;
            }
            fputws(L"Persistent WinCE DLL cache cleared.\n", stdout);
            LocalFree(argv);
            return 0;
        }
        fputws(L"error: no target executable given\n", stderr);
        PrintUsage();
        LocalFree(argv);
        return 2;
    }

    if (wcscpy_s(FilePathSafe, MAX_PATH, Target) != 0)
    {
        fputws(L"error: target path is too long\n", stderr);
        LocalFree(argv);
        return 2;
    }

    FilePathArgs[0] = L'\0';
    for (size_t i = 0; i < TargetArgs.size(); ++i)
    {
        if (!AppendTargetArg(FilePathArgs, ARGS_LEN, TargetArgs[i]))
        {
            fputws(L"error: target arguments are too long\n", stderr);
            LocalFree(argv);
            return 2;
        }
    }

    if (Stub)
    {
        if (wcscpy_s(StubPath, MAX_PATH, Stub) != 0)
        {
            fputws(L"error: stub path is too long\n", stderr);
            LocalFree(argv);
            return 2;
        }
    }
    else if (!ResolveDefaultStub(StubPath, MAX_PATH))
    {
        fputws(L"error: cannot locate the default pelauncher_stub.exe\n", stderr);
        LocalFree(argv);
        return 2;
    }

    if (!FileExists(FilePathSafe))
    {
        fwprintf(stderr, L"error: target not found: %s\n", FilePathSafe);
        LocalFree(argv);
        return 2;
    }

    if (!FileExists(StubPath))
    {
        fwprintf(stderr, L"error: stub not found: %s\n", StubPath);
        LocalFree(argv);
        return 2;
    }

    if (ClearDllCache)
    {
        if (!WceClearPersistentDllCache())
        {
            fputws(L"error: unable to clear persistent DLL cache\n", stderr);
            LocalFree(argv);
            return 1;
        }
        ClearDllCache = FALSE;
        fputws(L"Persistent WinCE DLL cache cleared.\n", stdout);
    }

    if (!QuietMode)
    {
        fputws(L"=== pelauncher_cli (ARMNT) ===\n", stdout);
        fwprintf(stdout, L"Target : %s\n", FilePathSafe);
        fwprintf(stdout, L"Stub   : %s\n", StubPath);
        fwprintf(stdout, L"Args   : %s\n", FilePathArgs);
        fwprintf(stdout, L"Options: debug=%d force-unmap=%d skip-peb64=%d high-dpi=%s windowed=%s screen-size=%s\n",
            (int)DebugTraceChild, (int)ForceUnmapStub, (int)SkipPeb64Update,
            HighDpiMode < 0 ? L"auto" : (HighDpiMode ? L"on" : L"off"),
            ForceWindowedMode < 0 ? L"auto" : (ForceWindowedMode ? L"on" : L"off"),
            ScreenSizeSpec.empty() ? L"auto" : ScreenSizeSpec.c_str());
        fputws(L"------------------------------\n", stdout);
        fflush(stdout);
    }

    int result = RunPortableExecutable(NULL);

    if (!QuietMode)
    {
        fputws(L"------------------------------\n", stdout);
        fwprintf(stdout, L"pelauncher_cli: result=%d (0x%08X)\n", result, (unsigned)result);
        fflush(stdout);
    }

    LocalFree(argv);
    if (result != 0)
        return 1;
    return QuietMode ? (int)LastChildExitCode : 0;
}
