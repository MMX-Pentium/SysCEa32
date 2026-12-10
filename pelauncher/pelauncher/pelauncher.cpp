// pelauncher.cpp : Defines the entry point for the application.
//

#include "stdafx.h"
#include "resource.h"
#include <string>

#include "cli_options.h"
#include "state.h"
#include "ui.h"
#include "wce_window_mode.h"

// Global instance
HINSTANCE hInst;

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
        const LaunchParseResult parsed = ParseLaunchCommandLine(pNumArgs, szArglist, LaunchCommandLineMode::Gui);
        const LaunchOptions& options = parsed.options;

        // Invalid --screen-size values are non-fatal in the GUI: report them
        // in the log box once the dialog exists, then keep the fallback to
        // WCECL_SCREEN_SIZE / wcecl.ini.
        for (const std::wstring& warning : options.warnings)
            AddLaunchWarning(warning);
        if (options.screenSizeSpecified)
            OutputDebugStringW((L"PELauncher: screen-size=" + options.screenSizeSpec + L"\n").c_str());

        ApplyLaunchOptionsToState(options);

        if (options.hasTarget)
        {
            RunArgument = TRUE;
            wcsncpy(RunArgumentExe, options.target.c_str(), MAX_PATH - 1);
            RunArgumentExe[MAX_PATH - 1] = L'\0';

            const std::wstring joinedArgs = JoinQuotedArgs(options.targetArgs);
            wcsncpy(RunArgumentArgs, joinedArgs.c_str(), ARGS_LEN - 1);
            RunArgumentArgs[ARGS_LEN - 1] = L'\0';
        }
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
