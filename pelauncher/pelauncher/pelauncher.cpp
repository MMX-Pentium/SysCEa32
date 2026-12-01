// pelauncher.cpp : Defines the entry point for the application.
//

#include "stdafx.h"
#include "resource.h"
#include <string>

#include "state.h"
#include "ui.h"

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

int APIENTRY wWinMain(_In_ HINSTANCE hInstance,
    _In_opt_ HINSTANCE /*hPrevInstance*/,
    _In_ LPWSTR    lpCmdLine,
    _In_ int       /*nCmdShow*/)
{
    hInst = hInstance;

    int pNumArgs = 0;
    LPWSTR* szArglist = (lpCmdLine && lpCmdLine[0]) ? CommandLineToArgvW(lpCmdLine, &pNumArgs) : nullptr;
    if (szArglist && pNumArgs >= 1 && szArglist[0] && szArglist[0][0])
    {
        RunArgument = TRUE;
        wcsncpy(RunArgumentExe, szArglist[0], MAX_PATH - 1);
        RunArgumentExe[MAX_PATH - 1] = L'\0';
        std::wstring joinedArgs;
        for (int i = 1; i < pNumArgs; ++i)
            AppendQuotedArg(joinedArgs, szArglist[i]);
        wcsncpy(RunArgumentArgs, joinedArgs.c_str(), ARGS_LEN - 1);
        RunArgumentArgs[ARGS_LEN - 1] = L'\0';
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
