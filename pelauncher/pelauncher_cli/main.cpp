// pelauncher_cli.cpp : console front-end for the RunPE loader.
//
// Usage:
//   pelauncher_cli.exe [--stub <stub.exe>] <target.exe> [target args...]
//
// All loader diagnostics go to stdout (AppendLog falls back to fputws when
// hDlg == NULL), so a plain `cmd.exe` redirect captures the full log.

#include "stdafx.h"
#include "cli_options.h"
#include "state.h"
#include "loader.h"
#include "util.h"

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

static int ReportParseError(const LaunchParseResult& parsed)
{
    fputws(parsed.errorMessage.c_str(), stderr);
    fputwc(L'\n', stderr);
    if (!parsed.errorHint.empty())
    {
        fputws(parsed.errorHint.c_str(), stderr);
        fputwc(L'\n', stderr);
    }
    if (parsed.showUsage)
        PrintUsage();
    return 2;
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

    const LaunchParseResult parsed = ParseLaunchCommandLine(argc - 1, argv + 1, LaunchCommandLineMode::Console);
    if (parsed.status == LaunchParseResult::Status::HelpRequested)
    {
        PrintUsage();
        LocalFree(argv);
        return 0;
    }
    if (parsed.status == LaunchParseResult::Status::Error)
    {
        const int result = ReportParseError(parsed);
        LocalFree(argv);
        return result;
    }

    ApplyLaunchOptionsToState(parsed.options);
    const LaunchOptions& options = parsed.options;

    if (!options.hasTarget)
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

    if (wcscpy_s(FilePathSafe, MAX_PATH, options.target.c_str()) != 0)
    {
        fputws(L"error: target path is too long\n", stderr);
        LocalFree(argv);
        return 2;
    }

    const std::wstring targetArgs = JoinQuotedArgs(options.targetArgs);
    if (targetArgs.size() >= ARGS_LEN)
    {
        fputws(L"error: target arguments are too long\n", stderr);
        LocalFree(argv);
        return 2;
    }
    FilePathArgs[0] = L'\0';
    wcscpy_s(FilePathArgs, ARGS_LEN, targetArgs.c_str());

    if (options.stubSpecified)
    {
        if (wcscpy_s(StubPath, MAX_PATH, options.stubPath.c_str()) != 0)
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
