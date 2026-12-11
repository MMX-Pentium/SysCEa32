#include "stdafx.h"
#include "util.h"

BOOL FileExists(LPCTSTR szPath)
{
    DWORD dwAttrib = GetFileAttributes(szPath);
    return (dwAttrib != INVALID_FILE_ATTRIBUTES && !(dwAttrib & FILE_ATTRIBUTE_DIRECTORY));
}

VOID Display32ErrorDialog(HWND Parent, DWORD code)
{
    WCHAR Buffer[512] = { }, ErrorBuffer[256] = { };

    if (code == 0) wcscpy_s(ErrorBuffer, 256, L"Unknown");
    else if (code == (DWORD)-1) wcscpy_s(ErrorBuffer, 256, L"Wrong platform");
    else if (code == (DWORD)-2) wcscpy_s(ErrorBuffer, 256, L"Invalid executable (PE)");
    else FormatMessageW(
        FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
        NULL,
        code,
        MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT),
        ErrorBuffer,
        (sizeof(ErrorBuffer) / sizeof(WCHAR)),
        NULL);

    swprintf_s(Buffer, 512, L"Error %d - %s", code, ErrorBuffer);
    MessageBoxW(Parent, Buffer, L"PE Launcher", MB_OK);
}

// Pure arithmetic formatter so --quiet launches never load shlwapi.dll.
// Kept under the historical StrFormatByteSizeW name/signature (util.h) so the
// loader call sites stay unchanged.
PWSTR WINAPI StrFormatByteSizeW(HWND hDlg, LONGLONG qdw, PWSTR pszBuf, UINT cchBuf)
{
    (void)hDlg;
    if (!pszBuf || cchBuf == 0)
        return NULL;

    const unsigned long long bytes = qdw > 0 ? (unsigned long long)qdw : 0ULL;
    static const wchar_t* const kUnits[] = { L"KB", L"MB", L"GB" };

    unsigned long long unit = 1024ULL;
    int unitIndex = 0;
    while (unitIndex < 2 && bytes >= unit * 1024ULL)
    {
        unit *= 1024ULL;
        ++unitIndex;
    }

    int written = 0;
    if (bytes < 1024ULL)
    {
        written = swprintf_s(pszBuf, cchBuf, L"%llu B", bytes);
    }
    else
    {
        const unsigned long long whole = bytes / unit;
        const unsigned int frac = (unsigned int)(((bytes % unit) * 100ULL) / unit);
        written = swprintf_s(pszBuf, cchBuf, L"%llu.%02u %s", whole, frac, kUnits[unitIndex]);
    }

    if (written < 0)
    {
        pszBuf[0] = L'\0';
        return NULL;
    }
    return pszBuf;
}
