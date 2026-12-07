// Native ARMNT WinCE shcore.dll compatibility shim (built as wceshc.dll).
// WinCE shcore.dll exports 31 path utility APIs at ordinals @1..@31 which
// Desktop SysArm32\SHCore.dll lacks. Implemented directly on kernel32 / gdi32 /
// user32 / advapi32 with zero dependency on Desktop SHCore.dll or shlwapi.dll,
// and dynamically routes file attribute checks through COREDLL!GetFileAttributesW
// so WinCE virtual root paths (\Windows\..., \Storage Card\...) work properly.

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <wctype.h>

#ifndef _countof
#define _countof(arr) (sizeof(arr) / sizeof((arr)[0]))
#endif

BOOL APIENTRY DllMain(HMODULE hModule, DWORD reason, LPVOID reserved)
{
    (void)hModule;
    (void)reason;
    (void)reserved;
    return TRUE;
}

static DWORD GetFileAttributesViaCoredll(LPCWSTR pszPath)
{
    if (!pszPath || !pszPath[0])
        return INVALID_FILE_ATTRIBUTES;

    typedef DWORD (WINAPI *PFN_GetFileAttributesW)(LPCWSTR);
    static volatile PFN_GetFileAttributesW s_pfnGetFileAttributesW = NULL;

    PFN_GetFileAttributesW pfn = s_pfnGetFileAttributesW;
    if (!pfn)
    {
        HMODULE hCore = ::GetModuleHandleW(L"COREDLL.dll");
        if (hCore)
        {
            pfn = reinterpret_cast<PFN_GetFileAttributesW>(
                ::GetProcAddress(hCore, "GetFileAttributesW"));
            if (pfn)
                s_pfnGetFileAttributesW = pfn;
        }
    }

    if (pfn)
        return pfn(pszPath);
    return ::GetFileAttributesW(pszPath);
}

static bool IsSep(WCHAR ch)
{
    return ch == L'\\' || ch == L'/';
}

static bool IsAsciiAlpha(WCHAR ch)
{
    return (ch >= L'A' && ch <= L'Z') || (ch >= L'a' && ch <= L'z');
}

static bool FitsWidth(HDC hdc, LPCWSTR str, size_t len, UINT dx)
{
    SIZE sz = { 0, 0 };
    if (!::GetTextExtentPoint32W(hdc, str, static_cast<int>(len), &sz))
        return false;
    return sz.cx <= static_cast<LONG>(dx);
}

static bool WildcardMatchI(LPCWSTR pattern, LPCWSTR text)
{
    LPCWSTR starPat = NULL;
    LPCWSTR starText = NULL;

    while (*text)
    {
        if (*pattern == L'*')
        {
            starPat = pattern++;
            starText = text;
        }
        else if (*pattern == L'?' || towlower(*pattern) == towlower(*text))
        {
            ++pattern;
            ++text;
        }
        else if (starPat)
        {
            pattern = starPat + 1;
            text = ++starText;
        }
        else
        {
            return false;
        }
    }

    while (*pattern == L'*')
        ++pattern;

    return *pattern == L'\0';
}

static bool RegQueryDefaultStringW(HKEY hRoot, LPCWSTR subKey, LPWSTR outBuf, DWORD outChars)
{
    if (!outBuf || outChars == 0)
        return false;
    outBuf[0] = L'\0';

    HKEY hKey = NULL;
    if (::RegOpenKeyExW(hRoot, subKey, 0, KEY_READ, &hKey) != ERROR_SUCCESS)
        return false;

    DWORD type = 0;
    DWORD cb = outChars * sizeof(WCHAR);
    LONG rc = ::RegQueryValueExW(hKey, NULL, NULL, &type, reinterpret_cast<LPBYTE>(outBuf), &cb);
    ::RegCloseKey(hKey);

    if (rc != ERROR_SUCCESS || (type != REG_SZ && type != REG_EXPAND_SZ))
    {
        outBuf[0] = L'\0';
        return false;
    }

    outBuf[outChars - 1] = L'\0';
    if (type == REG_EXPAND_SZ)
    {
        WCHAR expanded[MAX_PATH * 2] = {};
        DWORD n = ::ExpandEnvironmentStringsW(outBuf, expanded, MAX_PATH * 2);
        if (n > 0 && n <= outChars)
        {
            wcsncpy(outBuf, expanded, outChars - 1);
            outBuf[outChars - 1] = L'\0';
        }
    }
    return outBuf[0] != L'\0';
}

static size_t ExtractDeviceRoot(LPCWSTR path, WCHAR* outBuf, size_t outCap)
{
    if (!path || !path[0] || !outBuf || outCap == 0)
        return 0;

    if (IsAsciiAlpha(path[0]) && path[1] == L':')
    {
        if (outCap < 3)
            return 0;
        outBuf[0] = static_cast<WCHAR>(towlower(path[0]));
        outBuf[1] = L':';
        outBuf[2] = L'\0';
        return 2;
    }

    LPCWSTR p = path;
    while (*p && IsSep(*p))
        ++p;

    size_t n = 0;
    while (p[n] && !IsSep(p[n]) && n + 1 < outCap)
    {
        outBuf[n] = static_cast<WCHAR>(towlower(p[n]));
        ++n;
    }
    outBuf[n] = L'\0';
    return n;
}

extern "C" {

// @1
BOOL WINAPI PathCompactPathW_WCE(HDC hdc, LPWSTR pszPath, UINT dx)
{
    if (!pszPath)
        return FALSE;
    size_t len = wcslen(pszPath);
    if (len == 0)
        return TRUE;

    HDC useDc = hdc;
    bool ownDc = false;
    if (!useDc)
    {
        useDc = ::GetDC(NULL);
        ownDc = (useDc != NULL);
    }
    if (!useDc)
        return FALSE;

    BOOL result = FALSE;
    if (FitsWidth(useDc, pszPath, len, dx))
    {
        result = TRUE;
    }
    else
    {
        // Locate last separator separating directory prefix from filename.
        size_t lastSep = static_cast<size_t>(-1);
        for (size_t i = 0; i < len; ++i)
        {
            if (IsSep(pszPath[i]))
                lastSep = i;
        }

        WCHAR scratch[MAX_PATH * 2] = {};
        if (lastSep != static_cast<size_t>(-1) && lastSep + 1 < len && len < MAX_PATH * 2)
        {
            LPCWSTR tail = pszPath + lastSep; // includes leading separator + filename
            size_t tailLen = len - lastSep;
            // Ensure candidate never exceeds original length `len` to avoid buffer overrun.
            size_t maxPrefix = (len >= tailLen + 3) ? (len - tailLen - 3) : 0;
            if (maxPrefix > lastSep)
                maxPrefix = lastSep;

            for (size_t p = maxPrefix + 1; p > 0; --p)
            {
                size_t prefLen = p - 1;
                memcpy(scratch, pszPath, prefLen * sizeof(WCHAR));
                scratch[prefLen] = L'.';
                scratch[prefLen + 1] = L'.';
                scratch[prefLen + 2] = L'.';
                memcpy(scratch + prefLen + 3, tail, (tailLen + 1) * sizeof(WCHAR));
                size_t candLen = prefLen + 3 + tailLen;
                if (FitsWidth(useDc, scratch, candLen, dx))
                {
                    memcpy(pszPath, scratch, (candLen + 1) * sizeof(WCHAR));
                    result = TRUE;
                    break;
                }
            }
        }

        if (!result)
        {
            // Fall back to truncating the filename/path itself with trailing "...".
            LPCWSTR src = (lastSep != static_cast<size_t>(-1) && lastSep + 1 < len)
                ? (pszPath + lastSep + 1)
                : pszPath;
            size_t srcLen = wcslen(src);
            if (srcLen >= MAX_PATH * 2)
                srcLen = MAX_PATH * 2 - 1;

            if (len >= 3)
            {
                size_t maxKeep = (srcLen + 3 <= len) ? srcLen : (len - 3);
                for (size_t k = maxKeep + 1; k > 0; --k)
                {
                    size_t keep = k - 1;
                    memcpy(scratch, src, keep * sizeof(WCHAR));
                    scratch[keep] = L'.';
                    scratch[keep + 1] = L'.';
                    scratch[keep + 2] = L'.';
                    scratch[keep + 3] = L'\0';
                    if (FitsWidth(useDc, scratch, keep + 3, dx))
                    {
                        memcpy(pszPath, scratch, (keep + 4) * sizeof(WCHAR));
                        result = TRUE;
                        break;
                    }
                }
            }
            if (!result)
            {
                pszPath[0] = L'\0';
            }
        }
    }

    if (ownDc)
        ::ReleaseDC(NULL, useDc);
    return result;
}

// @2
BOOL WINAPI PathCompactSlashes_WCE(LPWSTR lpszPath)
{
    if (!lpszPath)
        return FALSE;

    LPWSTR dst = lpszPath;
    LPCWSTR src = lpszPath;
    bool prevSep = false;
    while (*src)
    {
        if (IsSep(*src))
        {
            if (!prevSep)
            {
                *dst++ = L'\\';
                prevSep = true;
            }
        }
        else
        {
            *dst++ = *src;
            prevSep = false;
        }
        ++src;
    }
    *dst = L'\0';
    return TRUE;
}

// @3
BOOL WINAPI PathFileExistsW_WCE(LPCWSTR lpszPath)
{
    if (!lpszPath || !lpszPath[0])
        return FALSE;
    return GetFileAttributesViaCoredll(lpszPath) != INVALID_FILE_ATTRIBUTES;
}

// @4
LPWSTR WINAPI PathFindExtensionW_WCE(LPCWSTR lpszPath)
{
    if (!lpszPath)
        return NULL;

    LPCWSTR lastDot = NULL;
    LPCWSTR p = lpszPath;
    while (*p)
    {
        if (IsSep(*p) || *p == L':')
            lastDot = NULL;
        else if (*p == L'.')
            lastDot = p;
        ++p;
    }
    return const_cast<LPWSTR>(lastDot ? lastDot : p);
}

// @5
LPWSTR WINAPI PathFindFileNameW_WCE(LPCWSTR lpszPath)
{
    if (!lpszPath)
        return NULL;

    LPCWSTR last = lpszPath;
    for (LPCWSTR p = lpszPath; *p; ++p)
    {
        if ((IsSep(*p) || *p == L':') && p[1] != L'\0')
            last = p + 1;
    }
    return const_cast<LPWSTR>(last);
}

// @6
LPWSTR WINAPI PathFindRootDevice_WCE(LPWSTR pszPath)
{
    if (!pszPath)
        return NULL;

    LPWSTR p = pszPath;
    while (*p && IsSep(*p))
        ++p;
    while (*p && !IsSep(*p))
        ++p;
    return p;
}

// @7
LPWSTR WINAPI PathGetArgsW_WCE(LPCWSTR pszPath)
{
    if (!pszPath)
        return NULL;

    LPCWSTR p = pszPath;
    if (*p == L'"')
    {
        ++p;
        while (*p && *p != L'"')
            ++p;
        if (*p == L'"')
            ++p;
    }
    else
    {
        while (*p && *p != L' ' && *p != L'\t')
            ++p;
    }

    while (*p == L' ' || *p == L'\t')
        ++p;

    return const_cast<LPWSTR>(p);
}

// @8
BOOL WINAPI PathGetAssociation_WCE(LPCWSTR pszPath, LPWSTR pszAssoc)
{
    if (!pszPath || !pszAssoc)
        return FALSE;

    pszAssoc[0] = L'\0';
    LPCWSTR ext = PathFindExtensionW_WCE(pszPath);
    if (!ext || !ext[0])
        return FALSE;

    WCHAR progId[MAX_PATH] = {};
    WCHAR cmdBuf[MAX_PATH * 2] = {};
    bool haveCmd = false;

    if (RegQueryDefaultStringW(HKEY_CLASSES_ROOT, ext, progId, MAX_PATH))
    {
        WCHAR subKey[MAX_PATH + 32] = {};
        _snwprintf(subKey, _countof(subKey) - 1, L"%s\\shell\\open\\command", progId);
        haveCmd = RegQueryDefaultStringW(HKEY_CLASSES_ROOT, subKey, cmdBuf, _countof(cmdBuf));
    }

    if (!haveCmd)
    {
        WCHAR subKey[MAX_PATH + 32] = {};
        _snwprintf(subKey, _countof(subKey) - 1, L"%s\\shell\\open\\command", ext);
        haveCmd = RegQueryDefaultStringW(HKEY_CLASSES_ROOT, subKey, cmdBuf, _countof(cmdBuf));
    }

    if (!haveCmd || !cmdBuf[0])
        return FALSE;

    LPCWSTR start = cmdBuf;
    while (*start == L' ' || *start == L'\t')
        ++start;

    size_t len = 0;
    if (*start == L'"')
    {
        ++start;
        while (start[len] && start[len] != L'"')
            ++len;
    }
    else
    {
        while (start[len] && start[len] != L' ' && start[len] != L'\t')
            ++len;
    }

    if (len == 0)
        return FALSE;
    if (len >= MAX_PATH)
        len = MAX_PATH - 1;
    memcpy(pszAssoc, start, len * sizeof(WCHAR));
    pszAssoc[len] = L'\0';
    return TRUE;
}

// @9
BOOL WINAPI PathIsDatabase_WCE(LPCWSTR pszPath)
{
    (void)pszPath;
    return FALSE;
}

// @10
BOOL WINAPI PathIsDirectoryW_WCE(LPCWSTR pszPath)
{
    if (!pszPath || !pszPath[0])
        return FALSE;
    DWORD attr = GetFileAttributesViaCoredll(pszPath);
    return (attr != INVALID_FILE_ATTRIBUTES) && ((attr & FILE_ATTRIBUTE_DIRECTORY) != 0);
}

// @11
BOOL WINAPI PathIsExe_WCE(LPCWSTR pszPath)
{
    if (!pszPath || !pszPath[0])
        return FALSE;
    LPCWSTR ext = PathFindExtensionW_WCE(pszPath);
    if (!ext || !ext[0])
        return FALSE;
    return (_wcsicmp(ext, L".exe") == 0 ||
            _wcsicmp(ext, L".com") == 0 ||
            _wcsicmp(ext, L".bat") == 0 ||
            _wcsicmp(ext, L".cmd") == 0 ||
            _wcsicmp(ext, L".pif") == 0) ? TRUE : FALSE;
}

// @12
BOOL WINAPI PathIsExtension_WCE(LPCWSTR pszPath, LPCWSTR pszExt)
{
    if (!pszPath || !pszExt)
        return FALSE;
    LPCWSTR ext = PathFindExtensionW_WCE(pszPath);
    if (_wcsicmp(ext, pszExt) == 0)
        return TRUE;
    if (pszExt[0] != L'.' && ext[0] == L'.' && _wcsicmp(ext + 1, pszExt) == 0)
        return TRUE;
    return FALSE;
}

// @13
BOOL WINAPI PathIsGUID_WCE(LPCWSTR pszPath)
{
    if (!pszPath)
        return FALSE;
    // Expected format: {xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx} (38 chars)
    if (wcslen(pszPath) != 38)
        return FALSE;
    if (pszPath[0] != L'{' || pszPath[37] != L'}')
        return FALSE;
    for (int i = 1; i < 37; ++i)
    {
        if (i == 9 || i == 14 || i == 19 || i == 24)
        {
            if (pszPath[i] != L'-')
                return FALSE;
        }
        else if (!iswxdigit(pszPath[i]))
        {
            return FALSE;
        }
    }
    return TRUE;
}

// @14
BOOL WINAPI PathIsLink_WCE(LPCWSTR pszPath)
{
    if (!pszPath || !pszPath[0])
        return FALSE;
    LPCWSTR ext = PathFindExtensionW_WCE(pszPath);
    return (ext && _wcsicmp(ext, L".lnk") == 0) ? TRUE : FALSE;
}

// @15
static BOOL PathIsAbsoluteDrivePath(LPCWSTR pszPath)
{
    if (!pszPath)
        return FALSE;
    const WCHAR* p = pszPath;
    if (IsSep(*p))
        ++p;
    return IsAsciiAlpha(p[0]) && p[1] == L':' && IsSep(p[2]);
}

static BOOL DriveRootIsRemovableOrCdrom(LPCWSTR pszPath)
{
    const WCHAR* p = pszPath;
    if (p[0] == L'\\' && p[1] == L'\\' && p[2] == L'?' && p[3] == L'\\')
        p += 4;
    else if (IsSep(*p))
        ++p;
    if (!IsAsciiAlpha(p[0]) || p[1] != L':')
        return FALSE;
    WCHAR root[4] = { p[0], L':', L'\\', L'\0' };
    UINT type = ::GetDriveTypeW(root);
    return (type == DRIVE_REMOVABLE || type == DRIVE_CDROM) ? TRUE : FALSE;
}

static DWORD ResolveReadPathViaCoredll(LPCWSTR pszPath, LPWSTR outBuf, DWORD outChars)
{
    typedef DWORD (WINAPI *PFN_WceclResolveReadPathW)(LPCWSTR, LPWSTR, DWORD);
    static PFN_WceclResolveReadPathW s_pfnResolve = NULL;
    static BOOL s_resolved = FALSE;

    if (!s_resolved)
    {
        HMODULE hCore = ::GetModuleHandleW(L"COREDLL.dll");
        if (hCore)
        {
            s_pfnResolve = reinterpret_cast<PFN_WceclResolveReadPathW>(
                ::GetProcAddress(hCore, "WceclResolveReadPathW"));
            s_resolved = TRUE;
        }
    }

    if (!s_pfnResolve)
        return 0;
    return s_pfnResolve(pszPath, outBuf, outChars);
}

BOOL WINAPI PathIsRemovableDevice_WCE(LPCWSTR pszPath)
{
    if (!pszPath || !pszPath[0])
        return FALSE;
    static const WCHAR kPrefix1[] = L"\\Storage Card";
    static const WCHAR kPrefix2[] = L"/Storage Card";
    const size_t prefixLen = 13;
    if (_wcsnicmp(pszPath, kPrefix1, prefixLen) == 0 ||
        _wcsnicmp(pszPath, kPrefix2, prefixLen) == 0)
    {
        WCHAR next = pszPath[prefixLen];
        return (next == L'\0' || IsSep(next)) ? TRUE : FALSE;
    }

    if (PathIsAbsoluteDrivePath(pszPath))
        return DriveRootIsRemovableOrCdrom(pszPath);

    WCHAR hostPath[1024] = {};
    DWORD n = ResolveReadPathViaCoredll(pszPath, hostPath,
                                        static_cast<DWORD>(_countof(hostPath)));
    if (n > 0)
        return DriveRootIsRemovableOrCdrom(hostPath);
    return FALSE;
}

// @16
BOOL WINAPI PathIsSameDevice_WCE(LPCWSTR psz1, LPCWSTR psz2)
{
    if (!psz1 || !psz2 || !psz1[0] || !psz2[0])
        return FALSE;
    WCHAR dev1[MAX_PATH] = {};
    WCHAR dev2[MAX_PATH] = {};
    size_t n1 = ExtractDeviceRoot(psz1, dev1, MAX_PATH);
    size_t n2 = ExtractDeviceRoot(psz2, dev2, MAX_PATH);
    if (n1 == 0 || n2 == 0)
        return FALSE;
    return wcscmp(dev1, dev2) == 0;
}

// @17
BOOL WINAPI PathIsURLW_WCE(LPCWSTR pszPath)
{
    if (!pszPath || !IsAsciiAlpha(pszPath[0]))
        return FALSE;

    size_t i = 1;
    while (pszPath[i] &&
           (IsAsciiAlpha(pszPath[i]) ||
            (pszPath[i] >= L'0' && pszPath[i] <= L'9') ||
            pszPath[i] == L'+' || pszPath[i] == L'-' || pszPath[i] == L'.'))
    {
        ++i;
    }
    // Require at least 2 scheme characters before ':' so drive paths like "C:\" are excluded.
    return (i >= 2 && pszPath[i] == L':') ? TRUE : FALSE;
}

// @18
BOOL WINAPI PathIsValidFileName_WCE(LPCWSTR pPath)
{
    if (!pPath || !pPath[0])
        return FALSE;

    for (LPCWSTR p = pPath; *p; ++p)
    {
        WCHAR c = *p;
        if (c < 0x20 || c == L'<' || c == L'>' || c == L':' || c == L'"' ||
            c == L'/' || c == L'\\' || c == L'|' || c == L'?' || c == L'*')
        {
            return FALSE;
        }
    }
    return TRUE;
}

// @19
BOOL WINAPI PathIsValidPath_WCE(LPCWSTR pPath)
{
    if (!pPath || !pPath[0])
        return FALSE;

    for (size_t i = 0; pPath[i]; ++i)
    {
        WCHAR c = pPath[i];
        if (c < 0x20 || c == L'<' || c == L'>' || c == L'"' ||
            c == L'|' || c == L'?' || c == L'*')
        {
            return FALSE;
        }
        if (c == L':')
        {
            if (!(i == 1 && IsAsciiAlpha(pPath[0]) && (IsSep(pPath[2]) || pPath[2] == L'\0')))
                return FALSE;
        }
    }
    return TRUE;
}

// @20
BOOL WINAPI PathMakePrettyW_WCE(LPWSTR pszPath)
{
    if (!pszPath || !pszPath[0])
        return FALSE;

    bool hasUpper = false;
    for (LPCWSTR p = pszPath; *p; ++p)
    {
        if (iswlower(*p))
            return FALSE;
        if (iswupper(*p))
            hasUpper = true;
    }
    if (!hasUpper)
        return FALSE;

    for (LPWSTR p = pszPath + 1; *p; ++p)
        *p = static_cast<WCHAR>(towlower(*p));
    return TRUE;
}

// @22
BOOL WINAPI PathMakeUniqueNameEx_WCE(
    LPCWSTR lpszPath,
    LPCWSTR lpszT1,
    LPCWSTR lpszT2,
    BOOL bLink,
    LPWSTR lpszUniqueName,
    UINT cchUniqueName)
{
    if (!lpszPath || !lpszUniqueName || cchUniqueName == 0)
        return FALSE;

    lpszUniqueName[0] = L'\0';

    WCHAR baseName[MAX_PATH] = {};
    if (lpszT1 && lpszT1[0])
    {
        LPCWSTR pct = wcsstr(lpszT1, L"%s");
        if (pct && lpszT2 && lpszT2[0])
        {
            size_t prefixLen = static_cast<size_t>(pct - lpszT1);
            size_t t2Len = wcslen(lpszT2);
            LPCWSTR suffix = pct + 2;
            size_t suffixLen = wcslen(suffix);
            if (prefixLen + t2Len + suffixLen >= MAX_PATH)
                return FALSE;
            memcpy(baseName, lpszT1, prefixLen * sizeof(WCHAR));
            memcpy(baseName + prefixLen, lpszT2, t2Len * sizeof(WCHAR));
            memcpy(baseName + prefixLen + t2Len, suffix, (suffixLen + 1) * sizeof(WCHAR));
        }
        else
        {
            wcsncpy(baseName, lpszT1, MAX_PATH - 1);
            baseName[MAX_PATH - 1] = L'\0';
        }
    }
    else if (lpszT2 && lpszT2[0])
    {
        wcsncpy(baseName, lpszT2, MAX_PATH - 1);
        baseName[MAX_PATH - 1] = L'\0';
    }
    else
    {
        wcscpy(baseName, L"New File");
    }

    if (bLink)
    {
        LPCWSTR ext = PathFindExtensionW_WCE(baseName);
        if (!ext || _wcsicmp(ext, L".lnk") != 0)
        {
            size_t blen = wcslen(baseName);
            if (blen + 4 < MAX_PATH)
                wcscat(baseName, L".lnk");
        }
    }

    WCHAR dirBuf[MAX_PATH * 2] = {};
    wcsncpy(dirBuf, lpszPath, _countof(dirBuf) - 1);
    dirBuf[_countof(dirBuf) - 1] = L'\0';
    size_t dirLen = wcslen(dirBuf);
    while (dirLen > 1 && IsSep(dirBuf[dirLen - 1]))
    {
        if (dirLen == 3 && IsAsciiAlpha(dirBuf[0]) && dirBuf[1] == L':')
            break;
        dirBuf[--dirLen] = L'\0';
    }
    const bool needSep = (dirLen > 0 && !IsSep(dirBuf[dirLen - 1]));

    WCHAR cand[MAX_PATH * 3] = {};
    _snwprintf(cand, _countof(cand) - 1, L"%s%s%s",
        dirBuf, needSep ? L"\\" : L"", baseName);
    cand[_countof(cand) - 1] = L'\0';

    if (!PathFileExistsW_WCE(cand))
    {
        size_t need = wcslen(cand) + 1;
        if (need > cchUniqueName)
            return FALSE;
        memcpy(lpszUniqueName, cand, need * sizeof(WCHAR));
        return TRUE;
    }

    LPCWSTR extPtr = PathFindExtensionW_WCE(baseName);
    size_t stemLen = static_cast<size_t>(extPtr - baseName);
    WCHAR stem[MAX_PATH] = {};
    if (stemLen >= MAX_PATH)
        stemLen = MAX_PATH - 1;
    memcpy(stem, baseName, stemLen * sizeof(WCHAR));
    stem[stemLen] = L'\0';

    for (int idx = 2; idx <= 999; ++idx)
    {
        _snwprintf(cand, _countof(cand) - 1, L"%s%s%s (%d)%s",
            dirBuf, needSep ? L"\\" : L"", stem, idx, extPtr);
        cand[_countof(cand) - 1] = L'\0';
        if (!PathFileExistsW_WCE(cand))
        {
            size_t need = wcslen(cand) + 1;
            if (need > cchUniqueName)
                return FALSE;
            memcpy(lpszUniqueName, cand, need * sizeof(WCHAR));
            return TRUE;
        }
    }

    return FALSE;
}

// @21
BOOL WINAPI PathMakeUniqueName_WCE(
    LPCWSTR lpszPath,
    LPCWSTR lpszT1,
    LPCWSTR lpszT2,
    BOOL bLink,
    LPWSTR lpszUniqueName)
{
    return PathMakeUniqueNameEx_WCE(lpszPath, lpszT1, lpszT2, bLink, lpszUniqueName, MAX_PATH);
}

// @23
BOOL WINAPI PathMatchSpecW_WCE(LPCWSTR pszFile, LPCWSTR pszSpec)
{
    if (!pszFile || !pszSpec)
        return FALSE;

    WCHAR specBuf[MAX_PATH * 2] = {};
    LPCWSTR cur = pszSpec;
    while (*cur)
    {
        LPCWSTR semi = wcschr(cur, L';');
        size_t segLen = semi ? static_cast<size_t>(semi - cur) : wcslen(cur);
        if (segLen > 0)
        {
            if (segLen >= _countof(specBuf))
                segLen = _countof(specBuf) - 1;
            memcpy(specBuf, cur, segLen * sizeof(WCHAR));
            specBuf[segLen] = L'\0';
            if (WildcardMatchI(specBuf, pszFile))
                return TRUE;
        }
        if (!semi)
            break;
        cur = semi + 1;
    }
    return FALSE;
}

// @24
void WINAPI PathRemoveArgsW_WCE(LPWSTR pszPath)
{
    if (!pszPath || !pszPath[0])
        return;

    LPWSTR p = pszPath;
    if (*p == L'"')
    {
        ++p;
        while (*p && *p != L'"')
            ++p;
        if (*p == L'"')
            ++p;
    }
    else
    {
        while (*p && *p != L' ' && *p != L'\t')
            ++p;
    }
    *p = L'\0';
}

// @25
void WINAPI PathRemoveBlanks_WCE(LPWSTR pszPath)
{
    if (!pszPath || !pszPath[0])
        return;

    LPCWSTR start = pszPath;
    while (*start == L' ' || *start == L'\t')
        ++start;

    size_t len = wcslen(start);
    if (start != pszPath)
        memmove(pszPath, start, (len + 1) * sizeof(WCHAR));

    while (len > 0 && (pszPath[len - 1] == L' ' || pszPath[len - 1] == L'\t'))
        pszPath[--len] = L'\0';
}

// @26
void WINAPI PathRemoveExtensionW_WCE(LPWSTR pszPath)
{
    if (!pszPath)
        return;
    LPWSTR ext = PathFindExtensionW_WCE(pszPath);
    if (ext && *ext)
        *ext = L'\0';
}

// @27
BOOL WINAPI PathRemoveFileSpecW_WCE(LPWSTR pszPath)
{
    if (!pszPath || !pszPath[0])
        return FALSE;

    size_t len = wcslen(pszPath);
    LPWSTR p = pszPath + len;
    while (p > pszPath)
    {
        --p;
        if (IsSep(*p) || *p == L':')
            break;
    }

    if (p == pszPath && IsSep(*p))
    {
        if (len > 1)
        {
            p[1] = L'\0';
            return TRUE;
        }
        return FALSE;
    }

    if (p == pszPath + 2 && IsAsciiAlpha(pszPath[0]) && pszPath[1] == L':' && IsSep(*p))
    {
        if (len > 3)
        {
            p[1] = L'\0';
            return TRUE;
        }
        return FALSE;
    }

    if (p == pszPath + 1 && IsAsciiAlpha(pszPath[0]) && *p == L':')
    {
        if (len > 2)
        {
            p[1] = L'\0';
            return TRUE;
        }
        return FALSE;
    }

    if (IsSep(*p))
    {
        *p = L'\0';
        return TRUE;
    }

    pszPath[0] = L'\0';
    return TRUE;
}

// @28
BOOL WINAPI PathRemoveQuotes_WCE(LPWSTR pszPath)
{
    if (!pszPath || !pszPath[0])
        return FALSE;

    size_t len = wcslen(pszPath);
    if (len >= 2 && pszPath[0] == L'"' && pszPath[len - 1] == L'"')
    {
        memmove(pszPath, pszPath + 1, (len - 2) * sizeof(WCHAR));
        pszPath[len - 2] = L'\0';
        return TRUE;
    }
    return FALSE;
}

// @29
BOOL WINAPI PathRemoveQuotesAndArgs_WCE(LPWSTR pszPath)
{
    if (!pszPath || !pszPath[0])
        return FALSE;
    PathRemoveArgsW_WCE(pszPath);
    return PathRemoveQuotes_WCE(pszPath);
}

// @30
void WINAPI PathRemoveTrailingSlashes_WCE(LPWSTR lpszPath)
{
    if (!lpszPath || !lpszPath[0])
        return;

    size_t len = wcslen(lpszPath);
    while (len > 1 && IsSep(lpszPath[len - 1]))
    {
        if (len == 3 && IsAsciiAlpha(lpszPath[0]) && lpszPath[1] == L':')
            break;
        lpszPath[--len] = L'\0';
    }
}

// @31
void WINAPI PathStripPathW_WCE(LPWSTR pszPath)
{
    if (!pszPath || !pszPath[0])
        return;
    LPWSTR fn = PathFindFileNameW_WCE(pszPath);
    if (fn && fn != pszPath)
        memmove(pszPath, fn, (wcslen(fn) + 1) * sizeof(WCHAR));
}

} // extern "C"
