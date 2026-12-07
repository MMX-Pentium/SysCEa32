// Native ARMNT WinCE shlwapi.dll compatibility shim (wceshlw.dll).
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <shlwapi.h>
#include <docobj.h>
#include <ocidl.h>
#include <urlmon.h>
#include <wininet.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>
#include <wctype.h>

static HMODULE LoadSystemDll(LPCWSTR name)
{
    HMODULE module = LoadLibraryExW(name, NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!module)
    {
        WCHAR path[MAX_PATH];
        UINT n = GetSystemDirectoryW(path, MAX_PATH);
        size_t length = wcslen(name) + 1;
        if (n && n + 1 + length <= MAX_PATH)
        {
            path[n++] = L'\\';
            memcpy(path + n, name, length * sizeof(WCHAR));
            module = LoadLibraryExW(path, NULL, 0);
        }
    }
    return module;
}

#define SYSTEM_DLL(id, name) \
    static BOOL CALLBACK Init##id(PINIT_ONCE, PVOID, PVOID* context) \
    { \
        *context = LoadSystemDll(name); \
        return TRUE; \
    } \
    static HMODULE System##id() \
    { \
        static INIT_ONCE once = INIT_ONCE_STATIC_INIT; \
        PVOID context = NULL; \
        InitOnceExecuteOnce(&once, Init##id, NULL, &context); \
        return static_cast<HMODULE>(context); \
    }

SYSTEM_DLL(Shlwapi, L"shlwapi.dll")
SYSTEM_DLL(Advapi32, L"advapi32.dll")
SYSTEM_DLL(Wininet, L"wininet.dll")
#undef SYSTEM_DLL

static void* ResolveProc(void* volatile* cache, HMODULE module, LPCSTR name, WORD ordinal = 0)
{
    void* proc = InterlockedCompareExchangePointer(cache, NULL, NULL);
    if (proc || !module)
        return proc;
    proc = reinterpret_cast<void*>(GetProcAddress(module, name));
    if (!proc && ordinal)
        proc = reinterpret_cast<void*>(GetProcAddress(module, MAKEINTRESOURCEA(ordinal)));
    if (proc)
    {
        void* previous = InterlockedCompareExchangePointer(cache, proc, NULL);
        if (previous)
            proc = previous;
    }
    return proc;
}

static void* ResolveShlwapi(void* volatile* cache, LPCSTR name, WORD ordinal)
{
    // CE ROM auto-ordinals 1..108 are unrelated to the Desktop ordinal table.
    return ResolveProc(cache, SystemShlwapi(), name,
                       ordinal >= 151 && ordinal <= 476 ? ordinal : 0);
}

extern "C" {

BOOL APIENTRY DllMain(HMODULE, DWORD, LPVOID) { return TRUE; }

#define FORWARD(ret, name, ordinal, params, args, missing) \
    ret WINAPI name##_WCE params \
    { \
        static PVOID cache = NULL; \
        auto fn = reinterpret_cast<ret (WINAPI*) params>(ResolveShlwapi(&cache, #name, ordinal)); \
        if (fn) return fn args; \
        SetLastError(ERROR_CALL_NOT_IMPLEMENTED); \
        return missing; \
    }

#define FORWARD_VOID(name, ordinal, params, args) \
    void WINAPI name##_WCE params \
    { \
        static PVOID cache = NULL; \
        auto fn = reinterpret_cast<void (WINAPI*) params>(ResolveShlwapi(&cache, #name, ordinal)); \
        if (fn) fn args; \
    }

#define FORWARD_REG(name, params, args) \
    LONG WINAPI name##_WCE params \
    { \
        static PVOID cache = NULL; \
        auto fn = reinterpret_cast<decltype(&::name)>(ResolveProc(&cache, SystemAdvapi32(), #name)); \
        return fn ? fn args : ERROR_CALL_NOT_IMPLEMENTED; \
    }

// VFS lookups must use COREDLL when it is present, including negative results.
BOOL WINAPI PathFileExistsW_WCE(LPCWSTR path)
{
    if (!path)
        return FALSE;
    static PVOID coreCache = NULL, hostCache = NULL;
    auto attributes = reinterpret_cast<decltype(&GetFileAttributesW)>(
        ResolveProc(&coreCache, GetModuleHandleW(L"COREDLL.dll"), "GetFileAttributesW"));
    if (attributes)
        return attributes(path) != INVALID_FILE_ATTRIBUTES;
    auto fn = reinterpret_cast<decltype(&PathFileExistsW)>(
        ResolveShlwapi(&hostCache, "PathFileExistsW", 10));
    if (fn)
        return fn(path);
    SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return FALSE;
}

BOOL WINAPI PathFileExistsA_WCE(LPCSTR path)
{
    if (!path)
        return FALSE;
    static PVOID coreCache = NULL, hostCache = NULL;
    auto attributes = reinterpret_cast<decltype(&GetFileAttributesW)>(
        ResolveProc(&coreCache, GetModuleHandleW(L"COREDLL.dll"), "GetFileAttributesW"));
    if (attributes)
    {
        int length = MultiByteToWideChar(CP_ACP, 0, path, -1, NULL, 0);
        if (!length)
            return FALSE;
        auto wide = static_cast<LPWSTR>(HeapAlloc(GetProcessHeap(), 0, length * sizeof(WCHAR)));
        if (!wide)
        {
            SetLastError(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        BOOL exists = MultiByteToWideChar(CP_ACP, 0, path, -1, wide, length) &&
                      attributes(wide) != INVALID_FILE_ATTRIBUTES;
        HeapFree(GetProcessHeap(), 0, wide);
        return exists;
    }
    auto fn = reinterpret_cast<decltype(&PathFileExistsA)>(
        ResolveShlwapi(&hostCache, "PathFileExistsA", 9));
    if (fn)
        return fn(path);
    SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return FALSE;
}

BOOL WINAPI IsCharSpaceW_WCE(WCHAR ch) { return iswspace(ch) != 0; }
BOOL WINAPI IsCharBlankW_WCE(WCHAR ch) { return iswblank(ch) != 0; }
BOOL WINAPI IsCharCntrlW_WCE(WCHAR ch) { return iswcntrl(ch) != 0; }
BOOL WINAPI IsCharDigitW_WCE(WCHAR ch) { return iswdigit(ch) != 0; }
BOOL WINAPI IsCharXDigitW_WCE(WCHAR ch) { return iswxdigit(ch) != 0; }

LONG WINAPI RegEnumKeyW_WCE(HKEY key, DWORD index, LPWSTR name, DWORD count)
{
    static PVOID coreCache = NULL, hostCache = NULL;
    auto enumerate = reinterpret_cast<decltype(&RegEnumKeyExW)>(
        ResolveProc(&coreCache, GetModuleHandleW(L"COREDLL.dll"), "RegEnumKeyExW"));
    if (enumerate)
        return enumerate(key, index, name, &count, NULL, NULL, NULL, NULL);
    auto fn = reinterpret_cast<decltype(&RegEnumKeyW)>(
        ResolveProc(&hostCache, SystemAdvapi32(), "RegEnumKeyW"));
    return fn ? fn(key, index, name, count) : ERROR_CALL_NOT_IMPLEMENTED;
}

PVOID WINAPI SHInterlockedCompareExchange_WCE(PVOID* dest, PVOID exchange, PVOID compare)
{
    return reinterpret_cast<PVOID>(InterlockedCompareExchange(
        reinterpret_cast<LONG volatile*>(dest), reinterpret_cast<LONG>(exchange),
        reinterpret_cast<LONG>(compare)));
}

BOOL WINAPI SHGetPathFromIDListWrapW_WCE(LPCITEMIDLIST pidl, LPWSTR path)
{
    using Fn = BOOL (WINAPI*)(LPCITEMIDLIST, LPWSTR);
    static PVOID shellCache = NULL, hostCache = NULL;
    auto fn = reinterpret_cast<Fn>(
        ResolveProc(&shellCache, GetModuleHandleW(L"ceshell.dll"), "SHGetPathFromIDList"));
    if (!fn)
        fn = reinterpret_cast<Fn>(ResolveShlwapi(&hostCache, "SHGetPathFromIDListWrapW", 334));
    if (fn)
        return fn(pidl, path);
    SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return FALSE;
}

BOOL WINAPI UrlCrackW_WCE(LPCWSTR url, DWORD length, DWORD flags, LPURL_COMPONENTSW components)
{
    static PVOID hostCache = NULL;
    auto fn = reinterpret_cast<decltype(&InternetCrackUrlW)>(
        ResolveProc(&hostCache, SystemWininet(), "InternetCrackUrlW"));
    if (fn)
        return fn(url, length, flags, components);
    SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return FALSE;
}

int WINAPI wvnsprintfA_WCE(LPSTR out, int count, LPCSTR format, va_list args)
{
    static PVOID cache = NULL;
    auto fn = reinterpret_cast<decltype(&wvnsprintfA)>(ResolveShlwapi(&cache, "wvnsprintfA", 108));
    if (fn)
        return fn(out, count, format, args);
    return count > 0 ? _vsnprintf(out, count, format, args) : -1;
}

int WINAPIV wnsprintfA_WCE(LPSTR out, int count, LPCSTR format, ...)
{
    va_list args;
    va_start(args, format);
    int result = wvnsprintfA_WCE(out, count, format, args);
    va_end(args);
    return result;
}

int WINAPIV wnsprintfW_WCE(LPWSTR out, int count, LPCWSTR format, ...)
{
    static PVOID cache = NULL;
    auto fn = reinterpret_cast<decltype(&wvnsprintfW)>(ResolveShlwapi(&cache, "wvnsprintfW", 0));
    va_list args;
    va_start(args, format);
    int result = fn ? fn(out, count, format, args) :
                     (count > 0 ? _vsnwprintf(out, count, format, args) : -1);
    va_end(args);
    return result;
}

FORWARD(HRESULT, SHPackDispParamsV, 281,
    (DISPPARAMS* params, VARIANTARG* args, UINT count, va_list values),
    (params, args, count, values), E_NOTIMPL)

HRESULT WINAPIV SHPackDispParams_WCE(DISPPARAMS* params, VARIANTARG* args, UINT count, ...)
{
    va_list values;
    va_start(values, count);
    HRESULT result = SHPackDispParamsV_WCE(params, args, count, values);
    va_end(values);
    return result;
}

// Public entry points use the parameter types declared by the MinGW SDK.
FORWARD(HRESULT, ParseURLA, 1,
    (LPCSTR pcszURL, PARSEDURLA *ppu),
    (pcszURL, ppu), E_NOTIMPL)

FORWARD(HRESULT, ParseURLW, 2,
    (LPCWSTR pcszURL, PARSEDURLW *ppu),
    (pcszURL, ppu), E_NOTIMPL)

FORWARD(LPWSTR, PathAddBackslashW, 3,
    (LPWSTR pszPath),
    (pszPath), NULL)

FORWARD(WINBOOL, PathCanonicalizeW, 4,
    (LPWSTR pszBuf, LPCWSTR pszPath),
    (pszBuf, pszPath), FALSE)

FORWARD(LPWSTR, PathCombineW, 5,
    (LPWSTR pszDest, LPCWSTR pszDir, LPCWSTR pszFile),
    (pszDest, pszDir, pszFile), NULL)

FORWARD(int, PathCommonPrefixW, 6,
    (LPCWSTR pszFile1, LPCWSTR pszFile2, LPWSTR achPath),
    (pszFile1, pszFile2, achPath), 0)

FORWARD(HRESULT, PathCreateFromUrlA, 7,
    (LPCSTR pszUrl, LPSTR pszPath, LPDWORD pcchPath, DWORD dwFlags),
    (pszUrl, pszPath, pcchPath, dwFlags), E_NOTIMPL)

FORWARD(HRESULT, PathCreateFromUrlW, 8,
    (LPCWSTR pszUrl, LPWSTR pszPath, LPDWORD pcchPath, DWORD dwFlags),
    (pszUrl, pszPath, pcchPath, dwFlags), E_NOTIMPL)

FORWARD(LPSTR, PathFindExtensionA, 11,
    (LPCSTR pszPath),
    (pszPath), NULL)

FORWARD(LPWSTR, PathFindExtensionW, 12,
    (LPCWSTR pszPath),
    (pszPath), NULL)

FORWARD(LPWSTR, PathFindFileNameW, 14,
    (LPCWSTR pszPath),
    (pszPath), NULL)

FORWARD(HRESULT, GetAcceptLanguagesW, 15,
    (LPWSTR psz, DWORD *pcch),
    (psz, pcch), E_NOTIMPL)

FORWARD(LPWSTR, PathGetArgsW, 16,
    (LPCWSTR pszPath),
    (pszPath), NULL)

FORWARD(WINBOOL, PathIsUNCServerA, 17,
    (LPCSTR pszPath),
    (pszPath), FALSE)

FORWARD(WINBOOL, PathIsUNCW, 18,
    (LPCWSTR pszPath),
    (pszPath), FALSE)

FORWARD(WINBOOL, PathIsURLW, 19,
    (LPCWSTR pszPath),
    (pszPath), FALSE)

FORWARD(WINBOOL, PathQuoteSpacesW, 20,
    (LPWSTR lpsz),
    (lpsz), FALSE)

FORWARD_VOID(PathRemoveArgsW, 21, (LPWSTR pszPath), (pszPath))

FORWARD(LPSTR, PathRemoveBackslashA, 22,
    (LPSTR pszPath),
    (pszPath), NULL)

FORWARD(LPWSTR, PathRemoveBackslashW, 23,
    (LPWSTR pszPath),
    (pszPath), NULL)

FORWARD_VOID(PathRemoveExtensionW, 25, (LPWSTR pszPath), (pszPath))

FORWARD(WINBOOL, PathRemoveFileSpecA, 26,
    (LPSTR pszPath),
    (pszPath), FALSE)

FORWARD(WINBOOL, PathRemoveFileSpecW, 27,
    (LPWSTR pszPath),
    (pszPath), FALSE)

FORWARD(WINBOOL, PathRenameExtensionW, 28,
    (LPWSTR pszPath, LPCWSTR pszExt),
    (pszPath, pszExt), FALSE)

FORWARD_VOID(PathUndecorateW, 31, (LPWSTR pszPath), (pszPath))

FORWARD_VOID(PathUnquoteSpacesW, 35, (LPWSTR lpsz), (lpsz))

FORWARD_REG(RegCreateKeyExA,
    (HKEY hKey, LPCSTR lpSubKey, DWORD Reserved, LPSTR lpClass, DWORD dwOptions, REGSAM samDesired, LPSECURITY_ATTRIBUTES lpSecurityAttributes, PHKEY phkResult, LPDWORD lpdwDisposition),
    (hKey, lpSubKey, Reserved, lpClass, dwOptions, samDesired, lpSecurityAttributes, phkResult, lpdwDisposition))

FORWARD_REG(RegDeleteKeyA,
    (HKEY hKey, LPCSTR lpSubKey),
    (hKey, lpSubKey))

FORWARD_REG(RegDeleteValueA,
    (HKEY hKey, LPCSTR lpValueName),
    (hKey, lpValueName))

FORWARD_REG(RegEnumKeyA,
    (HKEY hKey, DWORD dwIndex, LPSTR lpName, DWORD cchName),
    (hKey, dwIndex, lpName, cchName))

FORWARD_REG(RegEnumKeyExA,
    (HKEY hKey, DWORD dwIndex, LPSTR lpName, LPDWORD lpcchName, LPDWORD lpReserved, LPSTR lpClass, LPDWORD lpcchClass, PFILETIME lpftLastWriteTime),
    (hKey, dwIndex, lpName, lpcchName, lpReserved, lpClass, lpcchClass, lpftLastWriteTime))

FORWARD_REG(RegEnumValueA,
    (HKEY hKey, DWORD dwIndex, LPSTR lpValueName, LPDWORD lpcchValueName, LPDWORD lpReserved, LPDWORD lpType, LPBYTE lpData, LPDWORD lpcbData),
    (hKey, dwIndex, lpValueName, lpcchValueName, lpReserved, lpType, lpData, lpcbData))

FORWARD_REG(RegOpenKeyExA,
    (HKEY hKey, LPCSTR lpSubKey, DWORD ulOptions, REGSAM samDesired, PHKEY phkResult),
    (hKey, lpSubKey, ulOptions, samDesired, phkResult))

FORWARD_REG(RegQueryValueA,
    (HKEY hKey, LPCSTR lpSubKey, LPSTR lpData, PLONG lpcbData),
    (hKey, lpSubKey, lpData, lpcbData))

FORWARD_REG(RegQueryValueExA,
    (HKEY hKey, LPCSTR lpValueName, LPDWORD lpReserved, LPDWORD lpType, LPBYTE lpData, LPDWORD lpcbData),
    (hKey, lpValueName, lpReserved, lpType, lpData, lpcbData))

FORWARD_REG(RegSetValueExA,
    (HKEY hKey, LPCSTR lpValueName, DWORD Reserved, DWORD dwType, CONST BYTE *lpData, DWORD cbData),
    (hKey, lpValueName, Reserved, dwType, lpData, cbData))

FORWARD(DWORD, SHDeleteValueW, 47,
    (HKEY hkey, LPCWSTR pszSubKey, LPCWSTR pszValue),
    (hkey, pszSubKey, pszValue), ERROR_CALL_NOT_IMPLEMENTED)

FORWARD(HRESULT, SHGetInverseCMAP, 48,
    (BYTE *pbMap, ULONG cbMap),
    (pbMap, cbMap), E_NOTIMPL)

FORWARD(DWORD, SHGetValueA, 49,
    (HKEY hkey, LPCSTR pszSubKey, LPCSTR pszValue, DWORD *pdwType, void *pvData, DWORD *pcbData),
    (hkey, pszSubKey, pszValue, pdwType, pvData, pcbData), ERROR_CALL_NOT_IMPLEMENTED)

FORWARD(DWORD, SHGetValueW, 50,
    (HKEY hkey, LPCWSTR pszSubKey, LPCWSTR pszValue, DWORD *pdwType, void *pvData, DWORD *pcbData),
    (hkey, pszSubKey, pszValue, pdwType, pvData, pcbData), ERROR_CALL_NOT_IMPLEMENTED)

FORWARD(DWORD, SHQueryValueExA, 51,
    (HKEY hkey, LPCSTR pszValue, DWORD *pdwReserved, DWORD *pdwType, void *pvData, DWORD *pcbData),
    (hkey, pszValue, pdwReserved, pdwType, pvData, pcbData), ERROR_CALL_NOT_IMPLEMENTED)

FORWARD(DWORD, SHQueryValueExW, 52,
    (HKEY hkey, LPCWSTR pszValue, DWORD *pdwReserved, DWORD *pdwType, void *pvData, DWORD *pcbData),
    (hkey, pszValue, pdwReserved, pdwType, pvData, pcbData), ERROR_CALL_NOT_IMPLEMENTED)

FORWARD(LONG, SHRegGetUSValueW, 53,
    (LPCWSTR pwzSubKey, LPCWSTR pwzValue, LPDWORD pdwType, void *pvData, LPDWORD pcbData, WINBOOL fIgnoreHKCU, void *pvDefaultData, DWORD dwDefaultDataSize),
    (pwzSubKey, pwzValue, pdwType, pvData, pcbData, fIgnoreHKCU, pvDefaultData, dwDefaultDataSize), ERROR_CALL_NOT_IMPLEMENTED)

FORWARD(LONG, SHRegOpenUSKeyW, 54,
    (LPCWSTR pwzPath, REGSAM samDesired, HUSKEY hRelativeUSKey, PHUSKEY phNewUSKey, WINBOOL fIgnoreHKCU),
    (pwzPath, samDesired, hRelativeUSKey, phNewUSKey, fIgnoreHKCU), ERROR_CALL_NOT_IMPLEMENTED)

FORWARD(DWORD, SHSetValueA, 55,
    (HKEY hkey, LPCSTR pszSubKey, LPCSTR pszValue, DWORD dwType, LPCVOID pvData, DWORD cbData),
    (hkey, pszSubKey, pszValue, dwType, pvData, cbData), ERROR_CALL_NOT_IMPLEMENTED)

FORWARD(DWORD, SHSetValueW, 56,
    (HKEY hkey, LPCWSTR pszSubKey, LPCWSTR pszValue, DWORD dwType, LPCVOID pvData, DWORD cbData),
    (hkey, pszSubKey, pszValue, dwType, pvData, cbData), ERROR_CALL_NOT_IMPLEMENTED)

FORWARD(WINBOOL, SHSkipJunction, 57,
    (struct IBindCtx *pbc, const CLSID *pclsid),
    (pbc, pclsid), FALSE)

FORWARD(HRESULT, SHStrDupW, 58,
    (LPCWSTR psz, WCHAR **ppwsz),
    (psz, ppwsz), E_NOTIMPL)

FORWARD(LPSTR, StrCatBuffA, 59,
    (LPSTR pszDest, LPCSTR pszSrc, int cchDestBuffSize),
    (pszDest, pszSrc, cchDestBuffSize), NULL)

FORWARD(LPWSTR, StrCatBuffW, 60,
    (LPWSTR pszDest, LPCWSTR pszSrc, int cchDestBuffSize),
    (pszDest, pszSrc, cchDestBuffSize), NULL)

FORWARD(LPWSTR, StrCatW, 61,
    (LPWSTR psz1, LPCWSTR psz2),
    (psz1, psz2), NULL)

FORWARD(LPSTR, StrChrA, 62,
    (LPCSTR lpStart, WORD wMatch),
    (lpStart, wMatch), NULL)

FORWARD(LPWSTR, StrChrIW, 63,
    (LPCWSTR lpStart, WCHAR wMatch),
    (lpStart, wMatch), NULL)

FORWARD(LPWSTR, StrChrW, 64,
    (LPCWSTR lpStart, WCHAR wMatch),
    (lpStart, wMatch), NULL)

FORWARD(int, StrCmpIW, 65,
    (LPCWSTR psz1, LPCWSTR psz2),
    (psz1, psz2), 0)

FORWARD(int, StrCmpNA, 66,
    (LPCSTR lpStr1, LPCSTR lpStr2, int nChar),
    (lpStr1, lpStr2, nChar), 0)

FORWARD(int, StrCmpNIA, 67,
    (LPCSTR lpStr1, LPCSTR lpStr2, int nChar),
    (lpStr1, lpStr2, nChar), 0)

FORWARD(int, StrCmpNIW, 68,
    (LPCWSTR lpStr1, LPCWSTR lpStr2, int nChar),
    (lpStr1, lpStr2, nChar), 0)

FORWARD(int, StrCmpNW, 69,
    (LPCWSTR lpStr1, LPCWSTR lpStr2, int nChar),
    (lpStr1, lpStr2, nChar), 0)

FORWARD(int, StrCmpW, 70,
    (LPCWSTR psz1, LPCWSTR psz2),
    (psz1, psz2), 0)

FORWARD(LPWSTR, StrCpyNW, 71,
    (LPWSTR psz1, LPCWSTR psz2, int cchMax),
    (psz1, psz2, cchMax), NULL)

FORWARD(LPWSTR, StrCpyW, 72,
    (LPWSTR psz1, LPCWSTR psz2),
    (psz1, psz2), NULL)

FORWARD(LPSTR, StrDupA, 73,
    (LPCSTR lpSrch),
    (lpSrch), NULL)

FORWARD(LPWSTR, StrDupW, 74,
    (LPCWSTR lpSrch),
    (lpSrch), NULL)

FORWARD(LPWSTR, StrFormatByteSizeW, 75,
    (LONGLONG qdw, LPWSTR szBuf, UINT uiBufSize),
    (qdw, szBuf, uiBufSize), NULL)

FORWARD(int, StrFromTimeIntervalW, 76,
    (LPWSTR pszOut, UINT cchMax, DWORD dwTimeMS, int digits),
    (pszOut, cchMax, dwTimeMS, digits), 0)

FORWARD(LPSTR, StrNCatA, 77,
    (LPSTR psz1, LPCSTR psz2, int cchMax),
    (psz1, psz2, cchMax), NULL)

FORWARD(LPWSTR, StrPBrkW, 78,
    (LPCWSTR psz, LPCWSTR pszSet),
    (psz, pszSet), NULL)

FORWARD(LPSTR, StrRChrA, 79,
    (LPCSTR lpStart, LPCSTR lpEnd, WORD wMatch),
    (lpStart, lpEnd, wMatch), NULL)

FORWARD(LPWSTR, StrRChrW, 80,
    (LPCWSTR lpStart, LPCWSTR lpEnd, WCHAR wMatch),
    (lpStart, lpEnd, wMatch), NULL)

FORWARD(HRESULT, StrRetToBufW, 81,
    (STRRET *pstr, LPCITEMIDLIST pidl, LPWSTR pszBuf, UINT cchBuf),
    (pstr, pidl, pszBuf, cchBuf), E_NOTIMPL)

FORWARD(LPSTR, StrStrA, 82,
    (LPCSTR lpFirst, LPCSTR lpSrch),
    (lpFirst, lpSrch), NULL)

FORWARD(LPSTR, StrStrIA, 83,
    (LPCSTR lpFirst, LPCSTR lpSrch),
    (lpFirst, lpSrch), NULL)

FORWARD(LPWSTR, StrStrIW, 84,
    (LPCWSTR lpFirst, LPCWSTR lpSrch),
    (lpFirst, lpSrch), NULL)

FORWARD(LPWSTR, StrStrW, 85,
    (LPCWSTR lpFirst, LPCWSTR lpSrch),
    (lpFirst, lpSrch), NULL)

FORWARD(int, StrToIntA, 86,
    (LPCSTR lpSrc),
    (lpSrc), 0)

FORWARD(int, StrToIntW, 87,
    (LPCWSTR lpSrc),
    (lpSrc), 0)

FORWARD(WINBOOL, StrTrimW, 88,
    (LPWSTR psz, LPCWSTR pszTrimChars),
    (psz, pszTrimChars), FALSE)

FORWARD(HRESULT, UrlApplySchemeW, 90,
    (LPCWSTR pszIn, LPWSTR pszOut, LPDWORD pcchOut, DWORD dwFlags),
    (pszIn, pszOut, pcchOut, dwFlags), E_NOTIMPL)

FORWARD(HRESULT, UrlCanonicalizeA, 91,
    (LPCSTR pszUrl, LPSTR pszCanonicalized, LPDWORD pcchCanonicalized, DWORD dwFlags),
    (pszUrl, pszCanonicalized, pcchCanonicalized, dwFlags), E_NOTIMPL)

FORWARD(HRESULT, UrlCanonicalizeW, 92,
    (LPCWSTR pszUrl, LPWSTR pszCanonicalized, LPDWORD pcchCanonicalized, DWORD dwFlags),
    (pszUrl, pszCanonicalized, pcchCanonicalized, dwFlags), E_NOTIMPL)

FORWARD(HRESULT, UrlCombineA, 93,
    (LPCSTR pszBase, LPCSTR pszRelative, LPSTR pszCombined, LPDWORD pcchCombined, DWORD dwFlags),
    (pszBase, pszRelative, pszCombined, pcchCombined, dwFlags), E_NOTIMPL)

FORWARD(HRESULT, UrlCombineW, 94,
    (LPCWSTR pszBase, LPCWSTR pszRelative, LPWSTR pszCombined, LPDWORD pcchCombined, DWORD dwFlags),
    (pszBase, pszRelative, pszCombined, pcchCombined, dwFlags), E_NOTIMPL)

FORWARD(int, UrlCompareW, 95,
    (LPCWSTR psz1, LPCWSTR psz2, WINBOOL fIgnoreSlash),
    (psz1, psz2, fIgnoreSlash), 0)

FORWARD(HRESULT, UrlCreateFromPathW, 96,
    (LPCWSTR pszPath, LPWSTR pszUrl, LPDWORD pcchUrl, DWORD dwFlags),
    (pszPath, pszUrl, pcchUrl, dwFlags), E_NOTIMPL)

FORWARD(HRESULT, UrlEscapeW, 97,
    (LPCWSTR pszUrl, LPWSTR pszEscaped, LPDWORD pcchEscaped, DWORD dwFlags),
    (pszUrl, pszEscaped, pcchEscaped, dwFlags), E_NOTIMPL)

FORWARD(LPCSTR, UrlGetLocationA, 98,
    (LPCSTR psz1),
    (psz1), NULL)

FORWARD(LPCWSTR, UrlGetLocationW, 99,
    (LPCWSTR psz1),
    (psz1), NULL)

FORWARD(HRESULT, UrlGetPartW, 100,
    (LPCWSTR pszIn, LPWSTR pszOut, LPDWORD pcchOut, DWORD dwPart, DWORD dwFlags),
    (pszIn, pszOut, pcchOut, dwPart, dwFlags), E_NOTIMPL)

FORWARD(WINBOOL, UrlIsNoHistoryW, 101,
    (LPCWSTR pszURL),
    (pszURL), FALSE)

FORWARD(WINBOOL, UrlIsOpaqueW, 102,
    (LPCWSTR pszURL),
    (pszURL), FALSE)

FORWARD(WINBOOL, UrlIsW, 103,
    (LPCWSTR pszUrl, URLIS UrlIs),
    (pszUrl, UrlIs), FALSE)

FORWARD(HRESULT, UrlUnescapeA, 104,
    (LPSTR pszUrl, LPSTR pszUnescaped, LPDWORD pcchUnescaped, DWORD dwFlags),
    (pszUrl, pszUnescaped, pcchUnescaped, dwFlags), E_NOTIMPL)

FORWARD(HRESULT, UrlUnescapeW, 105,
    (LPWSTR pszUrl, LPWSTR pszUnescaped, LPDWORD pcchUnescaped, DWORD dwFlags),
    (pszUrl, pszUnescaped, pcchUnescaped, dwFlags), E_NOTIMPL)

FORWARD(int, StrCmpNCA, 151,
    (LPCSTR pszStr1, LPCSTR pszStr2, int nChar),
    (pszStr1, pszStr2, nChar), 0)

FORWARD(int, StrCmpNICA, 153,
    (LPCSTR pszStr1, LPCSTR pszStr2, int nChar),
    (pszStr1, pszStr2, nChar), 0)

FORWARD(int, StrCmpNICW, 154,
    (LPCWSTR pszStr1, LPCWSTR pszStr2, int nChar),
    (pszStr1, pszStr2, nChar), 0)

FORWARD(int, StrCmpCA, 155,
    (LPCSTR pszStr1, LPCSTR pszStr2),
    (pszStr1, pszStr2), 0)

FORWARD(int, StrCmpCW, 156,
    (LPCWSTR pszStr1, LPCWSTR pszStr2),
    (pszStr1, pszStr2), 0)

FORWARD(int, StrCmpICW, 158,
    (LPCWSTR pszStr1, LPCWSTR pszStr2),
    (pszStr1, pszStr2), 0)

FORWARD(HRESULT, ConnectToConnectionPoint, 168,
    (IUnknown *punk, REFIID riidEvent, WINBOOL fConnect, IUnknown *punkTarget, DWORD *pdwCookie, IConnectionPoint **ppcpOut),
    (punk, riidEvent, fConnect, punkTarget, pdwCookie, ppcpOut), E_NOTIMPL)

FORWARD_VOID(IUnknown_AtomicRelease, 169, (void **ppunk), (ppunk))

FORWARD(HRESULT, IUnknown_GetWindow, 172,
    (IUnknown *punk, HWND *phwnd),
    (punk, phwnd), E_NOTIMPL)

FORWARD(HRESULT, IUnknown_SetSite, 174,
    (IUnknown *punk, IUnknown *punkSite),
    (punk, punkSite), E_NOTIMPL)

FORWARD(HRESULT, IUnknown_QueryService, 176,
    (IUnknown *punk, REFGUID guidService, REFIID riid, void **ppvOut),
    (punk, guidService, riid, ppvOut), E_NOTIMPL)

FORWARD(HRESULT, IStream_Read, 184,
    (IStream *pstm, void *pv, ULONG cb),
    (pstm, pv, cb), E_NOTIMPL)

FORWARD_VOID(IUnknown_Set, 199, (IUnknown **ppunk, IUnknown *punk), (ppunk, punk))

FORWARD(HRESULT, IStream_Write, 212,
    (IStream *pstm, const void *pv, ULONG cb),
    (pstm, pv, cb), E_NOTIMPL)

FORWARD(int, SHAnsiToUnicode, 215,
    (PCSTR pszSrc, PWSTR pwszDst, int cwchBuf),
    (pszSrc, pwszDst, cwchBuf), 0)

FORWARD(int, SHUnicodeToAnsi, 217,
    (PCWSTR pwszSrc, PSTR pszDst, int cchBuf),
    (pwszSrc, pszDst, cchBuf), 0)

FORWARD(HRESULT, QISearch, 219,
    (void *that, LPCQITAB pqit, REFIID riid, void **ppv),
    (that, pqit, riid, ppv), E_NOTIMPL)

FORWARD(HRESULT, WhichPlatform, 276,
    (void),
    (), E_NOTIMPL)

FORWARD(int, SHUnicodeToUnicode, 346,
    (PCWSTR pwzSrc, PWSTR pwzDst, int cwchBuf),
    (pwzSrc, pwzDst, cwchBuf), 0)

FORWARD(HRESULT, UrlFixupW, 462,
    (PCWSTR pcszUrl, PWSTR pszTranslatedUrl, DWORD cchMax),
    (pcszUrl, pszTranslatedUrl, cchMax), E_NOTIMPL)

// Private entry points (ROM names below 109; fixed Desktop ordinals above 150).

FORWARD(HRESULT, RegisterDefaultAcceptHeaders, 13,
    (IBindCtx* context, IUnknown* browser), (context, browser), E_NOTIMPL)
int WINAPI SHStringFromGUIDW_WCE(REFGUID guid, LPWSTR out, int count)
{
    if (!out || count < 39)
        return 0;
    int n = _snwprintf(
        out, static_cast<size_t>(count),
        L"{%08lX-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}",
        static_cast<unsigned long>(guid.Data1), guid.Data2, guid.Data3,
        guid.Data4[0], guid.Data4[1], guid.Data4[2], guid.Data4[3],
        guid.Data4[4], guid.Data4[5], guid.Data4[6], guid.Data4[7]);
    out[count - 1] = 0;
    return n == 38 ? 39 : 0;
}
FORWARD_VOID(TermPalette, 89, (void), ())

FORWARD(HRESULT, IUnknown_QueryStatus, 163,
    (IUnknown* object, REFGUID group, ULONG count, OLECMD* commands, OLECMDTEXT* text),
    (object, group, count, commands, text), E_NOTIMPL)
FORWARD(HRESULT, IUnknown_Exec, 164,
    (IUnknown* object, REFGUID group, DWORD command, DWORD options, VARIANT* in, VARIANT* out),
    (object, group, command, options, in, out), E_NOTIMPL)
FORWARD(HWND, SHSetParentHwnd, 167,
    (HWND window, HWND parent), (window, parent), NULL)
FORWARD(BOOL, SHIsSameObject, 171,
    (IUnknown* first, IUnknown* second), (first, second), FALSE)
FORWARD(HRESULT, IUnknown_SetOwner, 173,
    (IUnknown* object, IUnknown* owner), (object, owner), E_NOTIMPL)
FORWARD(HRESULT, IUnknown_GetClassID, 175,
    (IUnknown* object, CLSID* clsid), (object, clsid), E_NOTIMPL)
FORWARD_VOID(SHPropagateMessage, 178,
    (HWND window, UINT message, WPARAM wparam, LPARAM lparam, BOOL send),
    (window, message, wparam, lparam, send))
FORWARD(BOOL, SHSimulateDrop, 186,
    (IDropTarget* target, IDataObject* data, DWORD keys, POINTL* point, DWORD* effect),
    (target, data, keys, point, effect), FALSE)
FORWARD(HRESULT, IUnknown_TranslateAcceleratorOCS, 188,
    (IUnknown* object, MSG* message, DWORD modifiers), (object, message, modifiers), E_NOTIMPL)
FORWARD(HRESULT, IUnknown_OnFocusOCS, 189,
    (IUnknown* object, BOOL focus), (object, focus), E_NOTIMPL)
FORWARD(int, SHSearchMapInt, 198,
    (const int* keys, const int* values, int count, int key), (keys, values, count, key), -1)
FORWARD(BOOL, SHIsChildOrSelf, 204,
    (HWND parent, HWND child), (parent, child), FALSE)
FORWARD(int, SHAnsiToUnicodeCP, 216,
    (UINT codepage, LPCSTR source, LPWSTR dest, int count), (codepage, source, dest, count), 0)
FORWARD(int, SHUnicodeToAnsiCP, 218,
    (UINT codepage, LPCWSTR source, LPSTR dest, int count), (codepage, source, dest, count), 0)
FORWARD_VOID(SHSetDefaultDialogFont, 220, (HWND window, int id), (window, id))
FORWARD(HANDLE, SHRemoveDefaultDialogFont, 221, (HWND window), (window), NULL)
FORWARD(HRESULT, ZoneCheckUrlExW, 231,
    (LPCWSTR url, BYTE* policy, DWORD policySize, BYTE* context, DWORD contextSize,
     DWORD action, DWORD flags, IInternetSecurityMgrSite* site),
    (url, policy, policySize, context, contextSize, action, flags, site), E_NOTIMPL)
FORWARD(HRESULT, ZoneCheckHost, 234,
    (IInternetSecurityManager* manager, LPCWSTR url, DWORD action),
    (manager, url, action), E_NOTIMPL)
FORWARD(DWORD, SHRegisterClassW, 237, (WNDCLASSW* windowClass), (windowClass), 0)
FORWARD_VOID(SHUnregisterClassesW, 239,
    (HINSTANCE instance, LPCWSTR* classes, int count), (instance, classes, count))
FORWARD(LRESULT, SHDefWindowProc, 240,
    (HWND window, UINT message, WPARAM wparam, LPARAM lparam),
    (window, message, wparam, lparam), 0)

// The host owns the policy table layout; this shim only passes its pointer.
struct WcePolicyData;
FORWARD(DWORD, SHRestrictionLookup, 266,
    (DWORD policy, LPCWSTR key, const WcePolicyData* table, DWORD* values),
    (policy, key, table, values), 0)
FORWARD(BOOL, GUIDFromStringA, 269, (LPCSTR text, CLSID* clsid), (text, clsid), FALSE)
FORWARD(BOOL, GUIDFromStringW, 270, (LPCWSTR text, CLSID* clsid), (text, clsid), FALSE)
FORWARD(HRESULT, IConnectionPoint_InvokeWithCancel, 283,
    (IConnectionPoint* point, DISPID id, DISPPARAMS* params, DWORD cancelIndex, DWORD cancelValue),
    (point, id, params, cancelIndex, cancelValue), E_NOTIMPL)
FORWARD(HRESULT, IConnectionPoint_SimpleInvoke, 284,
    (IConnectionPoint* point, DISPID id, DISPPARAMS* params), (point, id, params), E_NOTIMPL)

// This entry is also variadic: pack the arguments before invoking the sinks.
HRESULT WINAPIV IUnknown_CPContainerInvokeParam_WCE(
    IUnknown* container, REFIID iid, DISPID id, VARIANTARG* buffer, DWORD count, ...)
{
    if (!container)
        return E_NOINTERFACE;
    IConnectionPointContainer* points;
    HRESULT result = container->QueryInterface(__uuidof(IConnectionPointContainer),
                                               reinterpret_cast<void**>(&points));
    if (FAILED(result))
        return result;
    IConnectionPoint* point;
    result = points->FindConnectionPoint(iid, &point);
    points->Release();
    if (FAILED(result))
        return result;
    DISPPARAMS params;
    va_list values;
    va_start(values, count);
    result = SHPackDispParamsV_WCE(&params, buffer, count, values);
    va_end(values);
    if (SUCCEEDED(result))
        result = IConnectionPoint_SimpleInvoke_WCE(point, id, &params);
    point->Release();
    return result;
}

FORWARD(HRESULT, IUnknown_CPContainerOnChanged, 287,
    (IUnknown* container, DISPID id), (container, id), E_NOTIMPL)
FORWARD(BOOL, MIME_GetExtensionW, 331,
    (LPCWSTR type, LPWSTR extension, int count), (type, extension, count), FALSE)
FORWARD(HRESULT, IUnknown_EnableModless, 355,
    (IUnknown* object, BOOL modeless), (object, modeless), E_NOTIMPL)
FORWARD(LPSECURITY_ATTRIBUTES, CreateAllAccessSecurityAttributes, 356,
    (LPSECURITY_ATTRIBUTES attributes, PSECURITY_DESCRIPTOR descriptor, PACL* dacl),
    (attributes, descriptor, dacl), NULL)
FORWARD(HMODULE, MLLoadLibraryW, 378,
    (LPCWSTR name, HMODULE module, DWORD flags, LPCWSTR dir, BOOL crossThread),
    (name, module, flags, dir, crossThread), NULL)
FORWARD(UINT, ZoneComputePaneSize, 382, (HWND window), (window), 0)
FORWARD_VOID(ZoneConfigureW, 383, (HWND window, LPCWSTR url), (window, url))
FORWARD(int, SHRestrictedMessageBox, 384, (HWND window), (window), 0)
FORWARD_VOID(SHChangeNotifyWrap, 394,
    (LONG event, UINT flags, LPCVOID first, LPCVOID second), (event, flags, first, second))
FORWARD(HRESULT, MLBuildResURLW, 406,
    (LPCWSTR name, HMODULE module, DWORD flags, LPCWSTR resource, LPWSTR out, DWORD count),
    (name, module, flags, resource, out, count), E_NOTIMPL)
FORWARD(BOOL, MLFreeLibrary, 418, (HMODULE module), (module), FALSE)
FORWARD(DWORD, SHGetObjectCompatFlags, 476,
    (IUnknown* object, const CLSID* clsid), (object, clsid), 0)
#undef FORWARD_REG
#undef FORWARD_VOID
#undef FORWARD
} // extern "C"
