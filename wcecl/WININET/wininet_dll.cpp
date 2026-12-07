// Native ARMNT WinCE wininet.dll compatibility shim (wceinet.dll).
//
// WinCE applications import WinInet by name/ordinal from the ROM wininet.dll.
// This shim exports the complete CE wininet surface and lazily forwards every
// host-present call to the Desktop SysArm32 wininet.dll.  The Desktop DLL is
// resolved by name through LoadLibraryExW with LOAD_LIBRARY_SEARCH_SYSTEM32 so
// that a stray WinCE wininet.dll placed next to the application can never be
// loaded.  No import library is linked: every host API is resolved with
// GetProcAddress, and missing host exports degrade to
// ERROR_CALL_NOT_IMPLEMENTED instead of failing DLL load.

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wininet.h>

// Keep the CE-only entry points and the private/undocumented WinInet APIs that
// are absent from the MinGW wininet.h/winineti.h headers.
#ifndef INVALID_SET_FILE_POINTER
#define INVALID_SET_FILE_POINTER ((DWORD)-1)
#endif

// winineti.h (not pulled in by wininet.h) supplies these opaque pointer types.
typedef struct _WCE_INTERNET_CACHE_CONFIG_INFOA
    INTERNET_CACHE_CONFIG_INFOA, *LPINTERNET_CACHE_CONFIG_INFOA;
typedef struct _WCE_INTERNET_CACHE_CONFIG_INFOW
    INTERNET_CACHE_CONFIG_INFOW, *LPINTERNET_CACHE_CONFIG_INFOW;
typedef struct _WCE_INTERNET_SECURITY_INFO
    INTERNET_SECURITY_INFO, *LPINTERNET_SECURITY_INFO;

static PVOID s_hHostWininet = nullptr;

// Lazy, thread-safe load of the Desktop SysArm32 wininet.dll.
static HMODULE WceHostWininet(void)
{
    HMODULE module = reinterpret_cast<HMODULE>(
        InterlockedCompareExchangePointer(&s_hHostWininet, nullptr, nullptr));
    if (module)
        return module;

    module = LoadLibraryExW(L"wininet.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!module)
    {
        WCHAR path[MAX_PATH];
        UINT length = GetSystemDirectoryW(path, MAX_PATH);
        if (length > 0 && length < MAX_PATH - 12)
        {
            if (path[length - 1] != L'\\')
                path[length++] = L'\\';
            const WCHAR suffix[] = L"wininet.dll";
            for (UINT i = 0; i < (sizeof(suffix) / sizeof(suffix[0])); ++i)
                path[length + i] = suffix[i];
            module = LoadLibraryExW(path, nullptr, 0);
        }
    }
    if (!module)
        return nullptr;

    PVOID previous = InterlockedCompareExchangePointer(&s_hHostWininet, module, nullptr);
    if (previous)
    {
        FreeLibrary(module);
        return static_cast<HMODULE>(previous);
    }
    return module;
}

// Resolve one host export once.  The cache slot is published with
// InterlockedCompareExchangePointer so concurrent callers never see a
// partially written pointer.
static void *WceResolveExport(void *volatile *cache, const char *name)
{
    void *proc = InterlockedCompareExchangePointer(cache, nullptr, nullptr);
    if (proc)
        return proc;

    HMODULE module = WceHostWininet();
    if (!module)
        return nullptr;

    proc = reinterpret_cast<void *>(GetProcAddress(module, name));
    if (proc)
    {
        void *previous = InterlockedCompareExchangePointer(cache, proc, nullptr);
        if (previous)
            proc = previous;
    }
    return proc;
}

#define WCE_FORWARD(ret, name, fail_value, params, args)                    \
    extern "C" ret WINAPI name##_WCE params                                 \
    {                                                                       \
        typedef ret (WINAPI *WceFn) params;                                 \
        static PVOID s_pfn = nullptr;                                       \
        WceFn fn = reinterpret_cast<WceFn>(WceResolveExport(&s_pfn, #name));\
        if (!fn)                                                            \
        {                                                                   \
            SetLastError(ERROR_CALL_NOT_IMPLEMENTED);                       \
            return fail_value;                                              \
        }                                                                   \
        return fn args;                                                     \
    }

#define WCE_FORWARD_VOID(name, params, args)                                \
    extern "C" void WINAPI name##_WCE params                                \
    {                                                                       \
        typedef void (WINAPI *WceFn) params;                                \
        static PVOID s_pfn = nullptr;                                       \
        WceFn fn = reinterpret_cast<WceFn>(WceResolveExport(&s_pfn, #name));\
        if (!fn)                                                            \
        {                                                                   \
            SetLastError(ERROR_CALL_NOT_IMPLEMENTED);                       \
            return;                                                         \
        }                                                                   \
        fn args;                                                            \
    }

// Resolve one COREDLL export once.  COREDLL is always present in a WinCE
// process, but a failed lookup is retried rather than cached as "missing".
static void *WceResolveCoreExport(void *volatile *cache, const char *name)
{
    void *proc = InterlockedCompareExchangePointer(cache, nullptr, nullptr);
    if (proc)
        return proc;

    HMODULE module = GetModuleHandleW(L"COREDLL.dll");
    if (!module)
        return nullptr;

    proc = reinterpret_cast<void *>(GetProcAddress(module, name));
    if (proc)
    {
        void *previous = InterlockedCompareExchangePointer(cache, proc, nullptr);
        if (previous)
            proc = previous;
    }
    return proc;
}

// Translate a WinCE local file path to its host path through the COREDLL VFS
// resolver.  Returns the original path when the resolver is unavailable or
// declines the path (for example, when it is already a host path).
static LPCWSTR WceResolveLocalPathW(LPCWSTR path, WCHAR (&host)[MAX_PATH * 2])
{
    if (!path)
        return path;
    typedef DWORD (WINAPI *WceResolveFn)(LPCWSTR, LPWSTR, DWORD);
    static PVOID s_pfnResolve = nullptr;
    WceResolveFn resolve = reinterpret_cast<WceResolveFn>(
        WceResolveCoreExport(&s_pfnResolve, "WceclResolveReadPathW"));
    if (!resolve)
        return path;
    DWORD length = resolve(path, host, ARRAYSIZE(host));
    return (length > 0 && length < ARRAYSIZE(host)) ? host : path;
}

static LPCSTR WceResolveLocalPathA(LPCSTR path, char (&host)[MAX_PATH * 4])
{
    if (!path)
        return path;

    WCHAR wide[MAX_PATH * 2];
    int wideChars = MultiByteToWideChar(CP_ACP, 0, path, -1, wide, ARRAYSIZE(wide));
    if (wideChars <= 0)
        return path;

    WCHAR resolved[MAX_PATH * 2];
    if (WceResolveLocalPathW(wide, resolved) == wide)
        return path;

    int bytes = WideCharToMultiByte(CP_ACP, 0, resolved, -1, host,
                                    static_cast<int>(ARRAYSIZE(host)), nullptr, nullptr);
    return (bytes > 0) ? host : path;
}

BOOL APIENTRY DllMain(HMODULE hModule, DWORD reason, LPVOID reserved)
{
    (void)hModule;
    (void)reason;
    (void)reserved;
    return TRUE;
}

// Windows CE-only profile helper: the Desktop host has no equivalent.
extern "C" WINBOOL WINAPI IsProfilesEnabled_WCE(void)
{
    return FALSE;
}

WCE_FORWARD(WINBOOL, CommitUrlCacheEntryA, FALSE, (LPCSTR p0, LPCSTR p1, FILETIME p2, FILETIME p3, DWORD p4, LPBYTE p5, DWORD p6, LPCSTR p7, LPCSTR p8), (p0, p1, p2, p3, p4, p5, p6, p7, p8))

WCE_FORWARD(WINBOOL, CommitUrlCacheEntryW, FALSE, (LPCWSTR p0, LPCWSTR p1, FILETIME p2, FILETIME p3, DWORD p4, LPWSTR p5, DWORD p6, LPCWSTR p7, LPCWSTR p8), (p0, p1, p2, p3, p4, p5, p6, p7, p8))

WCE_FORWARD(WINBOOL, CreateUrlCacheEntryA, FALSE, (LPCSTR p0, DWORD p1, LPCSTR p2, LPSTR p3, DWORD p4), (p0, p1, p2, p3, p4))

WCE_FORWARD(WINBOOL, CreateUrlCacheEntryW, FALSE, (LPCWSTR p0, DWORD p1, LPCWSTR p2, LPWSTR p3, DWORD p4), (p0, p1, p2, p3, p4))

WCE_FORWARD(GROUPID, CreateUrlCacheGroup, (GROUPID)0, (DWORD p0, LPVOID p1), (p0, p1))

WCE_FORWARD(WINBOOL, DeleteUrlCacheEntry, FALSE, (LPCSTR p0), (p0))

WCE_FORWARD(WINBOOL, DeleteUrlCacheEntryA, FALSE, (LPCSTR p0), (p0))

WCE_FORWARD(WINBOOL, DeleteUrlCacheEntryW, FALSE, (LPCWSTR p0), (p0))

WCE_FORWARD(WINBOOL, DeleteUrlCacheGroup, FALSE, (GROUPID p0, DWORD p1, LPVOID p2), (p0, p1, p2))

WCE_FORWARD(WINBOOL, FindCloseUrlCache, FALSE, (HANDLE p0), (p0))

WCE_FORWARD(HANDLE, FindFirstUrlCacheEntryA, NULL, (LPCSTR p0, LPINTERNET_CACHE_ENTRY_INFOA p1, LPDWORD p2), (p0, p1, p2))

WCE_FORWARD(HANDLE, FindFirstUrlCacheEntryExA, NULL, (LPCSTR p0, DWORD p1, DWORD p2, GROUPID p3, LPINTERNET_CACHE_ENTRY_INFOA p4, LPDWORD p5, LPVOID p6, LPDWORD p7, LPVOID p8), (p0, p1, p2, p3, p4, p5, p6, p7, p8))

WCE_FORWARD(HANDLE, FindFirstUrlCacheEntryExW, NULL, (LPCWSTR p0, DWORD p1, DWORD p2, GROUPID p3, LPINTERNET_CACHE_ENTRY_INFOW p4, LPDWORD p5, LPVOID p6, LPDWORD p7, LPVOID p8), (p0, p1, p2, p3, p4, p5, p6, p7, p8))

WCE_FORWARD(HANDLE, FindFirstUrlCacheEntryW, NULL, (LPCWSTR p0, LPINTERNET_CACHE_ENTRY_INFOW p1, LPDWORD p2), (p0, p1, p2))

WCE_FORWARD(HANDLE, FindFirstUrlCacheGroup, NULL, (DWORD p0, DWORD p1, LPVOID p2, DWORD p3, GROUPID * p4, LPVOID p5), (p0, p1, p2, p3, p4, p5))

WCE_FORWARD(WINBOOL, FindNextUrlCacheEntryA, FALSE, (HANDLE p0, LPINTERNET_CACHE_ENTRY_INFOA p1, LPDWORD p2), (p0, p1, p2))

WCE_FORWARD(WINBOOL, FindNextUrlCacheEntryExA, FALSE, (HANDLE p0, LPINTERNET_CACHE_ENTRY_INFOA p1, LPDWORD p2, LPVOID p3, LPDWORD p4, LPVOID p5), (p0, p1, p2, p3, p4, p5))

WCE_FORWARD(WINBOOL, FindNextUrlCacheEntryExW, FALSE, (HANDLE p0, LPINTERNET_CACHE_ENTRY_INFOW p1, LPDWORD p2, LPVOID p3, LPDWORD p4, LPVOID p5), (p0, p1, p2, p3, p4, p5))

WCE_FORWARD(WINBOOL, FindNextUrlCacheEntryW, FALSE, (HANDLE p0, LPINTERNET_CACHE_ENTRY_INFOW p1, LPDWORD p2), (p0, p1, p2))

WCE_FORWARD(WINBOOL, FindNextUrlCacheGroup, FALSE, (HANDLE p0, GROUPID * p1, LPVOID p2), (p0, p1, p2))

WCE_FORWARD(WINBOOL, FreeUrlCacheSpaceA, FALSE, (LPCSTR p0, DWORD p1, DWORD p2), (p0, p1, p2))

WCE_FORWARD(WINBOOL, FreeUrlCacheSpaceW, FALSE, (LPCWSTR p0, DWORD p1, DWORD p2), (p0, p1, p2))

WCE_FORWARD(WINBOOL, FtpCommandA, FALSE, (HINTERNET p0, WINBOOL p1, DWORD p2, LPCSTR p3, DWORD_PTR p4, HINTERNET * p5), (p0, p1, p2, p3, p4, p5))

WCE_FORWARD(WINBOOL, FtpCommandW, FALSE, (HINTERNET p0, WINBOOL p1, DWORD p2, LPCWSTR p3, DWORD_PTR p4, HINTERNET * p5), (p0, p1, p2, p3, p4, p5))

WCE_FORWARD(WINBOOL, FtpCreateDirectoryA, FALSE, (HINTERNET p0, LPCSTR p1), (p0, p1))

WCE_FORWARD(WINBOOL, FtpCreateDirectoryW, FALSE, (HINTERNET p0, LPCWSTR p1), (p0, p1))

WCE_FORWARD(WINBOOL, FtpDeleteFileA, FALSE, (HINTERNET p0, LPCSTR p1), (p0, p1))

WCE_FORWARD(WINBOOL, FtpDeleteFileW, FALSE, (HINTERNET p0, LPCWSTR p1), (p0, p1))

WCE_FORWARD(HINTERNET, FtpFindFirstFileA, NULL, (HINTERNET p0, LPCSTR p1, LPWIN32_FIND_DATAA p2, DWORD p3, DWORD_PTR p4), (p0, p1, p2, p3, p4))

WCE_FORWARD(HINTERNET, FtpFindFirstFileW, NULL, (HINTERNET p0, LPCWSTR p1, LPWIN32_FIND_DATAW p2, DWORD p3, DWORD_PTR p4), (p0, p1, p2, p3, p4))

WCE_FORWARD(WINBOOL, FtpGetCurrentDirectoryA, FALSE, (HINTERNET p0, LPSTR p1, LPDWORD p2), (p0, p1, p2))

WCE_FORWARD(WINBOOL, FtpGetCurrentDirectoryW, FALSE, (HINTERNET p0, LPWSTR p1, LPDWORD p2), (p0, p1, p2))

// The local file path of these six FTP transfers is translated through the
// WinCE VFS so the Desktop host opens the mapped host file instead.
extern "C" WINBOOL WINAPI FtpGetFileA_WCE(HINTERNET p0, LPCSTR p1, LPCSTR p2, WINBOOL p3, DWORD p4, DWORD p5, DWORD_PTR p6)
{
    typedef WINBOOL (WINAPI *WceFn)(HINTERNET, LPCSTR, LPCSTR, WINBOOL, DWORD, DWORD, DWORD_PTR);
    static PVOID s_pfn = nullptr;
    WceFn fn = reinterpret_cast<WceFn>(WceResolveExport(&s_pfn, "FtpGetFileA"));
    if (!fn)
    {
        SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
        return FALSE;
    }
    char host[MAX_PATH * 4];
    return fn(p0, p1, WceResolveLocalPathA(p2, host), p3, p4, p5, p6);
}

extern "C" WINBOOL WINAPI FtpGetFileEx_WCE(HINTERNET p0, LPCSTR p1, LPCWSTR p2, WINBOOL p3, DWORD p4, DWORD p5, DWORD_PTR p6)
{
    typedef WINBOOL (WINAPI *WceFn)(HINTERNET, LPCSTR, LPCWSTR, WINBOOL, DWORD, DWORD, DWORD_PTR);
    static PVOID s_pfn = nullptr;
    WceFn fn = reinterpret_cast<WceFn>(WceResolveExport(&s_pfn, "FtpGetFileEx"));
    if (!fn)
    {
        SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
        return FALSE;
    }
    WCHAR host[MAX_PATH * 2];
    return fn(p0, p1, WceResolveLocalPathW(p2, host), p3, p4, p5, p6);
}

WCE_FORWARD(DWORD, FtpGetFileSize, 0, (HINTERNET p0, LPDWORD p1), (p0, p1))

extern "C" WINBOOL WINAPI FtpGetFileW_WCE(HINTERNET p0, LPCWSTR p1, LPCWSTR p2, WINBOOL p3, DWORD p4, DWORD p5, DWORD_PTR p6)
{
    typedef WINBOOL (WINAPI *WceFn)(HINTERNET, LPCWSTR, LPCWSTR, WINBOOL, DWORD, DWORD, DWORD_PTR);
    static PVOID s_pfn = nullptr;
    WceFn fn = reinterpret_cast<WceFn>(WceResolveExport(&s_pfn, "FtpGetFileW"));
    if (!fn)
    {
        SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
        return FALSE;
    }
    WCHAR host[MAX_PATH * 2];
    return fn(p0, p1, WceResolveLocalPathW(p2, host), p3, p4, p5, p6);
}

WCE_FORWARD(HINTERNET, FtpOpenFileA, NULL, (HINTERNET p0, LPCSTR p1, DWORD p2, DWORD p3, DWORD_PTR p4), (p0, p1, p2, p3, p4))

WCE_FORWARD(HINTERNET, FtpOpenFileW, NULL, (HINTERNET p0, LPCWSTR p1, DWORD p2, DWORD p3, DWORD_PTR p4), (p0, p1, p2, p3, p4))

extern "C" WINBOOL WINAPI FtpPutFileA_WCE(HINTERNET p0, LPCSTR p1, LPCSTR p2, DWORD p3, DWORD_PTR p4)
{
    typedef WINBOOL (WINAPI *WceFn)(HINTERNET, LPCSTR, LPCSTR, DWORD, DWORD_PTR);
    static PVOID s_pfn = nullptr;
    WceFn fn = reinterpret_cast<WceFn>(WceResolveExport(&s_pfn, "FtpPutFileA"));
    if (!fn)
    {
        SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
        return FALSE;
    }
    char host[MAX_PATH * 4];
    return fn(p0, WceResolveLocalPathA(p1, host), p2, p3, p4);
}

extern "C" WINBOOL WINAPI FtpPutFileEx_WCE(HINTERNET p0, LPCWSTR p1, LPCSTR p2, DWORD p3, DWORD_PTR p4)
{
    typedef WINBOOL (WINAPI *WceFn)(HINTERNET, LPCWSTR, LPCSTR, DWORD, DWORD_PTR);
    static PVOID s_pfn = nullptr;
    WceFn fn = reinterpret_cast<WceFn>(WceResolveExport(&s_pfn, "FtpPutFileEx"));
    if (!fn)
    {
        SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
        return FALSE;
    }
    WCHAR host[MAX_PATH * 2];
    return fn(p0, WceResolveLocalPathW(p1, host), p2, p3, p4);
}

extern "C" WINBOOL WINAPI FtpPutFileW_WCE(HINTERNET p0, LPCWSTR p1, LPCWSTR p2, DWORD p3, DWORD_PTR p4)
{
    typedef WINBOOL (WINAPI *WceFn)(HINTERNET, LPCWSTR, LPCWSTR, DWORD, DWORD_PTR);
    static PVOID s_pfn = nullptr;
    WceFn fn = reinterpret_cast<WceFn>(WceResolveExport(&s_pfn, "FtpPutFileW"));
    if (!fn)
    {
        SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
        return FALSE;
    }
    WCHAR host[MAX_PATH * 2];
    return fn(p0, WceResolveLocalPathW(p1, host), p2, p3, p4);
}

WCE_FORWARD(WINBOOL, FtpRemoveDirectoryA, FALSE, (HINTERNET p0, LPCSTR p1), (p0, p1))

WCE_FORWARD(WINBOOL, FtpRemoveDirectoryW, FALSE, (HINTERNET p0, LPCWSTR p1), (p0, p1))

WCE_FORWARD(WINBOOL, FtpRenameFileA, FALSE, (HINTERNET p0, LPCSTR p1, LPCSTR p2), (p0, p1, p2))

WCE_FORWARD(WINBOOL, FtpRenameFileW, FALSE, (HINTERNET p0, LPCWSTR p1, LPCWSTR p2), (p0, p1, p2))

WCE_FORWARD(WINBOOL, FtpSetCurrentDirectoryA, FALSE, (HINTERNET p0, LPCSTR p1), (p0, p1))

WCE_FORWARD(WINBOOL, FtpSetCurrentDirectoryW, FALSE, (HINTERNET p0, LPCWSTR p1), (p0, p1))

WCE_FORWARD(WINBOOL, GetUrlCacheConfigInfoA, FALSE, (LPINTERNET_CACHE_CONFIG_INFOA p0, LPDWORD p1, DWORD p2), (p0, p1, p2))

WCE_FORWARD(WINBOOL, GetUrlCacheConfigInfoW, FALSE, (LPINTERNET_CACHE_CONFIG_INFOW p0, LPDWORD p1, DWORD p2), (p0, p1, p2))

WCE_FORWARD(WINBOOL, GetUrlCacheEntryInfoA, FALSE, (LPCSTR p0, LPINTERNET_CACHE_ENTRY_INFOA p1, LPDWORD p2), (p0, p1, p2))

WCE_FORWARD(WINBOOL, GetUrlCacheEntryInfoExA, FALSE, (LPCSTR p0, LPINTERNET_CACHE_ENTRY_INFOA p1, LPDWORD p2, LPSTR p3, LPDWORD p4, LPVOID p5, DWORD p6), (p0, p1, p2, p3, p4, p5, p6))

WCE_FORWARD(WINBOOL, GetUrlCacheEntryInfoExW, FALSE, (LPCWSTR p0, LPINTERNET_CACHE_ENTRY_INFOW p1, LPDWORD p2, LPWSTR p3, LPDWORD p4, LPVOID p5, DWORD p6), (p0, p1, p2, p3, p4, p5, p6))

WCE_FORWARD(WINBOOL, GetUrlCacheEntryInfoW, FALSE, (LPCWSTR p0, LPINTERNET_CACHE_ENTRY_INFOW p1, LPDWORD p2), (p0, p1, p2))

WCE_FORWARD(WINBOOL, GetUrlCacheGroupAttributeA, FALSE, (GROUPID p0, DWORD p1, DWORD p2, LPINTERNET_CACHE_GROUP_INFOA p3, LPDWORD p4, LPVOID p5), (p0, p1, p2, p3, p4, p5))

WCE_FORWARD(WINBOOL, GetUrlCacheGroupAttributeW, FALSE, (GROUPID p0, DWORD p1, DWORD p2, LPINTERNET_CACHE_GROUP_INFOW p3, LPDWORD p4, LPVOID p5), (p0, p1, p2, p3, p4, p5))

WCE_FORWARD(WINBOOL, GetUrlCacheHeaderData, FALSE, (DWORD p0, LPDWORD p1), (p0, p1))

WCE_FORWARD(WINBOOL, HttpAddRequestHeadersA, FALSE, (HINTERNET p0, LPCSTR p1, DWORD p2, DWORD p3), (p0, p1, p2, p3))

WCE_FORWARD(WINBOOL, HttpAddRequestHeadersW, FALSE, (HINTERNET p0, LPCWSTR p1, DWORD p2, DWORD p3), (p0, p1, p2, p3))

WCE_FORWARD(WINBOOL, HttpEndRequestA, FALSE, (HINTERNET p0, LPINTERNET_BUFFERSA p1, DWORD p2, DWORD_PTR p3), (p0, p1, p2, p3))

WCE_FORWARD(WINBOOL, HttpEndRequestW, FALSE, (HINTERNET p0, LPINTERNET_BUFFERSW p1, DWORD p2, DWORD_PTR p3), (p0, p1, p2, p3))

WCE_FORWARD(HINTERNET, HttpOpenRequestA, NULL, (HINTERNET p0, LPCSTR p1, LPCSTR p2, LPCSTR p3, LPCSTR p4, LPCSTR * p5, DWORD p6, DWORD_PTR p7), (p0, p1, p2, p3, p4, p5, p6, p7))

WCE_FORWARD(HINTERNET, HttpOpenRequestW, NULL, (HINTERNET p0, LPCWSTR p1, LPCWSTR p2, LPCWSTR p3, LPCWSTR p4, LPCWSTR * p5, DWORD p6, DWORD_PTR p7), (p0, p1, p2, p3, p4, p5, p6, p7))

WCE_FORWARD(WINBOOL, HttpQueryInfoA, FALSE, (HINTERNET p0, DWORD p1, LPVOID p2, LPDWORD p3, LPDWORD p4), (p0, p1, p2, p3, p4))

WCE_FORWARD(WINBOOL, HttpQueryInfoW, FALSE, (HINTERNET p0, DWORD p1, LPVOID p2, LPDWORD p3, LPDWORD p4), (p0, p1, p2, p3, p4))

WCE_FORWARD(WINBOOL, HttpSendRequestA, FALSE, (HINTERNET p0, LPCSTR p1, DWORD p2, LPVOID p3, DWORD p4), (p0, p1, p2, p3, p4))

WCE_FORWARD(WINBOOL, HttpSendRequestExA, FALSE, (HINTERNET p0, LPINTERNET_BUFFERSA p1, LPINTERNET_BUFFERSA p2, DWORD p3, DWORD_PTR p4), (p0, p1, p2, p3, p4))

WCE_FORWARD(WINBOOL, HttpSendRequestExW, FALSE, (HINTERNET p0, LPINTERNET_BUFFERSW p1, LPINTERNET_BUFFERSW p2, DWORD p3, DWORD_PTR p4), (p0, p1, p2, p3, p4))

WCE_FORWARD(WINBOOL, HttpSendRequestW, FALSE, (HINTERNET p0, LPCWSTR p1, DWORD p2, LPVOID p3, DWORD p4), (p0, p1, p2, p3, p4))

WCE_FORWARD(WINBOOL, IncrementUrlCacheHeaderData, FALSE, (DWORD p0, LPDWORD p1), (p0, p1))

WCE_FORWARD(DWORD, InternetAttemptConnect, ERROR_CALL_NOT_IMPLEMENTED, (DWORD p0), (p0))

WCE_FORWARD(WINBOOL, InternetCanonicalizeUrlA, FALSE, (LPCSTR p0, LPSTR p1, LPDWORD p2, DWORD p3), (p0, p1, p2, p3))

WCE_FORWARD(WINBOOL, InternetCanonicalizeUrlW, FALSE, (LPCWSTR p0, LPWSTR p1, LPDWORD p2, DWORD p3), (p0, p1, p2, p3))

WCE_FORWARD(WINBOOL, InternetCheckConnectionA, FALSE, (LPCSTR p0, DWORD p1, DWORD p2), (p0, p1, p2))

WCE_FORWARD(WINBOOL, InternetCheckConnectionW, FALSE, (LPCWSTR p0, DWORD p1, DWORD p2), (p0, p1, p2))

WCE_FORWARD(WINBOOL, InternetCloseHandle, FALSE, (HINTERNET p0), (p0))

WCE_FORWARD(WINBOOL, InternetCombineUrlA, FALSE, (LPCSTR p0, LPCSTR p1, LPSTR p2, LPDWORD p3, DWORD p4), (p0, p1, p2, p3, p4))

WCE_FORWARD(WINBOOL, InternetCombineUrlW, FALSE, (LPCWSTR p0, LPCWSTR p1, LPWSTR p2, LPDWORD p3, DWORD p4), (p0, p1, p2, p3, p4))

WCE_FORWARD(DWORD, InternetConfirmZoneCrossingW, ERROR_CALL_NOT_IMPLEMENTED, (HWND p0, LPWSTR p1, LPWSTR p2, WINBOOL p3), (p0, p1, p2, p3))

WCE_FORWARD(HINTERNET, InternetConnectA, NULL, (HINTERNET p0, LPCSTR p1, INTERNET_PORT p2, LPCSTR p3, LPCSTR p4, DWORD p5, DWORD p6, DWORD_PTR p7), (p0, p1, p2, p3, p4, p5, p6, p7))

WCE_FORWARD(HINTERNET, InternetConnectW, NULL, (HINTERNET p0, LPCWSTR p1, INTERNET_PORT p2, LPCWSTR p3, LPCWSTR p4, DWORD p5, DWORD p6, DWORD_PTR p7), (p0, p1, p2, p3, p4, p5, p6, p7))

WCE_FORWARD(WINBOOL, InternetCrackUrlA, FALSE, (LPCSTR p0, DWORD p1, DWORD p2, LPURL_COMPONENTSA p3), (p0, p1, p2, p3))

WCE_FORWARD(WINBOOL, InternetCrackUrlW, FALSE, (LPCWSTR p0, DWORD p1, DWORD p2, LPURL_COMPONENTSW p3), (p0, p1, p2, p3))

WCE_FORWARD(WINBOOL, InternetCreateUrlA, FALSE, (LPURL_COMPONENTSA p0, DWORD p1, LPSTR p2, LPDWORD p3), (p0, p1, p2, p3))

WCE_FORWARD(WINBOOL, InternetCreateUrlW, FALSE, (LPURL_COMPONENTSW p0, DWORD p1, LPWSTR p2, LPDWORD p3), (p0, p1, p2, p3))

WCE_FORWARD(DWORD, InternetErrorDlg, ERROR_CALL_NOT_IMPLEMENTED, (HWND p0, HINTERNET p1, DWORD p2, DWORD p3, LPVOID * p4), (p0, p1, p2, p3, p4))

WCE_FORWARD(WINBOOL, InternetFindNextFileA, FALSE, (HINTERNET p0, LPVOID p1), (p0, p1))

WCE_FORWARD(WINBOOL, InternetFindNextFileW, FALSE, (HINTERNET p0, LPVOID p1), (p0, p1))

WCE_FORWARD(WINBOOL, InternetGetCertByURL, FALSE, (LPSTR p0, LPSTR p1, DWORD p2), (p0, p1, p2))

WCE_FORWARD(WINBOOL, InternetGetCertByURLA, FALSE, (LPSTR p0, LPSTR p1, DWORD p2), (p0, p1, p2))

WCE_FORWARD(WINBOOL, InternetGetConnectedState, FALSE, (LPDWORD p0, DWORD p1), (p0, p1))

WCE_FORWARD(WINBOOL, InternetGetConnectedStateEx, FALSE, (LPDWORD p0, LPSTR p1, DWORD p2, DWORD p3), (p0, p1, p2, p3))

WCE_FORWARD(WINBOOL, InternetGetConnectedStateExA, FALSE, (LPDWORD p0, LPSTR p1, DWORD p2, DWORD p3), (p0, p1, p2, p3))

WCE_FORWARD(WINBOOL, InternetGetConnectedStateExW, FALSE, (LPDWORD p0, LPWSTR p1, DWORD p2, DWORD p3), (p0, p1, p2, p3))

WCE_FORWARD(WINBOOL, InternetGetCookieA, FALSE, (LPCSTR p0, LPCSTR p1, LPSTR p2, LPDWORD p3), (p0, p1, p2, p3))

WCE_FORWARD(WINBOOL, InternetGetCookieW, FALSE, (LPCWSTR p0, LPCWSTR p1, LPWSTR p2, LPDWORD p3), (p0, p1, p2, p3))

WCE_FORWARD(WINBOOL, InternetGetLastResponseInfoA, FALSE, (LPDWORD p0, LPSTR p1, LPDWORD p2), (p0, p1, p2))

WCE_FORWARD(WINBOOL, InternetGetLastResponseInfoW, FALSE, (LPDWORD p0, LPWSTR p1, LPDWORD p2), (p0, p1, p2))

WCE_FORWARD(WINBOOL, InternetGoOnline, FALSE, (LPSTR p0, HWND p1, DWORD p2), (p0, p1, p2))

WCE_FORWARD(WINBOOL, InternetGoOnlineA, FALSE, (LPSTR p0, HWND p1, DWORD p2), (p0, p1, p2))

WCE_FORWARD(WINBOOL, InternetGoOnlineW, FALSE, (LPWSTR p0, HWND p1, DWORD p2), (p0, p1, p2))

WCE_FORWARD(WINBOOL, InternetLockRequestFile, FALSE, (HINTERNET p0, HANDLE * p1), (p0, p1))

WCE_FORWARD(HINTERNET, InternetOpenA, NULL, (LPCSTR p0, DWORD p1, LPCSTR p2, LPCSTR p3, DWORD p4), (p0, p1, p2, p3, p4))

WCE_FORWARD(HINTERNET, InternetOpenUrlA, NULL, (HINTERNET p0, LPCSTR p1, LPCSTR p2, DWORD p3, DWORD p4, DWORD_PTR p5), (p0, p1, p2, p3, p4, p5))

WCE_FORWARD(HINTERNET, InternetOpenUrlW, NULL, (HINTERNET p0, LPCWSTR p1, LPCWSTR p2, DWORD p3, DWORD p4, DWORD_PTR p5), (p0, p1, p2, p3, p4, p5))

WCE_FORWARD(HINTERNET, InternetOpenW, NULL, (LPCWSTR p0, DWORD p1, LPCWSTR p2, LPCWSTR p3, DWORD p4), (p0, p1, p2, p3, p4))

WCE_FORWARD(WINBOOL, InternetQueryDataAvailable, FALSE, (HINTERNET p0, LPDWORD p1, DWORD p2, DWORD_PTR p3), (p0, p1, p2, p3))

WCE_FORWARD(WINBOOL, InternetQueryOptionA, FALSE, (HINTERNET p0, DWORD p1, LPVOID p2, LPDWORD p3), (p0, p1, p2, p3))

WCE_FORWARD(WINBOOL, InternetQueryOptionW, FALSE, (HINTERNET p0, DWORD p1, LPVOID p2, LPDWORD p3), (p0, p1, p2, p3))

WCE_FORWARD(WINBOOL, InternetReadFile, FALSE, (HINTERNET p0, LPVOID p1, DWORD p2, LPDWORD p3), (p0, p1, p2, p3))

WCE_FORWARD(WINBOOL, InternetReadFileExA, FALSE, (HINTERNET p0, LPINTERNET_BUFFERSA p1, DWORD p2, DWORD_PTR p3), (p0, p1, p2, p3))

WCE_FORWARD(WINBOOL, InternetReadFileExW, FALSE, (HINTERNET p0, LPINTERNET_BUFFERSW p1, DWORD p2, DWORD_PTR p3), (p0, p1, p2, p3))

WCE_FORWARD(WINBOOL, InternetSetCookieA, FALSE, (LPCSTR p0, LPCSTR p1, LPCSTR p2), (p0, p1, p2))

WCE_FORWARD(DWORD, InternetSetCookieExA, 0, (LPCSTR p0, LPCSTR p1, LPCSTR p2, DWORD p3, DWORD_PTR p4), (p0, p1, p2, p3, p4))

WCE_FORWARD(DWORD, InternetSetCookieExW, 0, (LPCWSTR p0, LPCWSTR p1, LPCWSTR p2, DWORD p3, DWORD_PTR p4), (p0, p1, p2, p3, p4))

WCE_FORWARD(WINBOOL, InternetSetCookieW, FALSE, (LPCWSTR p0, LPCWSTR p1, LPCWSTR p2), (p0, p1, p2))

WCE_FORWARD(DWORD, InternetSetFilePointer, INVALID_SET_FILE_POINTER, (HINTERNET p0, LONG p1, PVOID p2, DWORD p3, DWORD_PTR p4), (p0, p1, p2, p3, p4))

WCE_FORWARD(WINBOOL, InternetSetOptionA, FALSE, (HINTERNET p0, DWORD p1, LPVOID p2, DWORD p3), (p0, p1, p2, p3))

WCE_FORWARD(WINBOOL, InternetSetOptionExA, FALSE, (HINTERNET p0, DWORD p1, LPVOID p2, DWORD p3, DWORD p4), (p0, p1, p2, p3, p4))

WCE_FORWARD(WINBOOL, InternetSetOptionExW, FALSE, (HINTERNET p0, DWORD p1, LPVOID p2, DWORD p3, DWORD p4), (p0, p1, p2, p3, p4))

WCE_FORWARD(WINBOOL, InternetSetOptionW, FALSE, (HINTERNET p0, DWORD p1, LPVOID p2, DWORD p3), (p0, p1, p2, p3))

WCE_FORWARD(INTERNET_STATUS_CALLBACK, InternetSetStatusCallback, INTERNET_INVALID_STATUS_CALLBACK, (HINTERNET p0, INTERNET_STATUS_CALLBACK p1), (p0, p1))

WCE_FORWARD(INTERNET_STATUS_CALLBACK, InternetSetStatusCallbackA, INTERNET_INVALID_STATUS_CALLBACK, (HINTERNET p0, INTERNET_STATUS_CALLBACK p1), (p0, p1))

WCE_FORWARD(INTERNET_STATUS_CALLBACK, InternetSetStatusCallbackW, INTERNET_INVALID_STATUS_CALLBACK, (HINTERNET p0, INTERNET_STATUS_CALLBACK p1), (p0, p1))

WCE_FORWARD(WINBOOL, InternetShowSecurityInfoByURL, FALSE, (LPSTR p0, HWND p1), (p0, p1))

WCE_FORWARD(WINBOOL, InternetShowSecurityInfoByURLW, FALSE, (LPCWSTR p0, HWND p1), (p0, p1))

WCE_FORWARD(WINBOOL, InternetTimeFromSystemTime, FALSE, (const SYSTEMTIME * p0, DWORD p1, LPSTR p2, DWORD p3), (p0, p1, p2, p3))

WCE_FORWARD(WINBOOL, InternetTimeFromSystemTimeA, FALSE, (const SYSTEMTIME * p0, DWORD p1, LPSTR p2, DWORD p3), (p0, p1, p2, p3))

WCE_FORWARD(WINBOOL, InternetTimeFromSystemTimeW, FALSE, (const SYSTEMTIME * p0, DWORD p1, LPWSTR p2, DWORD p3), (p0, p1, p2, p3))

WCE_FORWARD(WINBOOL, InternetTimeToSystemTime, FALSE, (LPCSTR p0, SYSTEMTIME * p1, DWORD p2), (p0, p1, p2))

WCE_FORWARD(WINBOOL, InternetTimeToSystemTimeA, FALSE, (LPCSTR p0, SYSTEMTIME * p1, DWORD p2), (p0, p1, p2))

WCE_FORWARD(WINBOOL, InternetTimeToSystemTimeW, FALSE, (LPCWSTR p0, SYSTEMTIME * p1, DWORD p2), (p0, p1, p2))

WCE_FORWARD(WINBOOL, InternetUnlockRequestFile, FALSE, (HANDLE p0), (p0))

WCE_FORWARD(WINBOOL, InternetWriteFile, FALSE, (HINTERNET p0, LPCVOID p1, DWORD p2, LPDWORD p3), (p0, p1, p2, p3))

WCE_FORWARD(WINBOOL, InternetWriteFileExA, FALSE, (HINTERNET p0, LPINTERNET_BUFFERSA p1, DWORD p2, DWORD_PTR p3), (p0, p1, p2, p3))

WCE_FORWARD(WINBOOL, InternetWriteFileExW, FALSE, (HINTERNET p0, LPINTERNET_BUFFERSW p1, DWORD p2, DWORD_PTR p3), (p0, p1, p2, p3))

WCE_FORWARD(WINBOOL, IsHostInProxyBypassList, FALSE, (INTERNET_SCHEME p0, LPCSTR p1, DWORD p2), (p0, p1, p2))

WCE_FORWARD(WINBOOL, IsUrlCacheEntryExpiredA, FALSE, (LPCSTR p0, DWORD p1, FILETIME * p2), (p0, p1, p2))

WCE_FORWARD(WINBOOL, IsUrlCacheEntryExpiredW, FALSE, (LPCWSTR p0, DWORD p1, FILETIME * p2), (p0, p1, p2))

WCE_FORWARD(WINBOOL, LoadUrlCacheContent, FALSE, (), ())

WCE_FORWARD(WINBOOL, ReadUrlCacheEntryStream, FALSE, (HANDLE p0, DWORD p1, LPVOID p2, LPDWORD p3, DWORD p4), (p0, p1, p2, p3, p4))

WCE_FORWARD(WINBOOL, RegisterUrlCacheNotification, FALSE, (HWND p0, UINT p1, GROUPID p2, DWORD p3, DWORD p4), (p0, p1, p2, p3, p4))

WCE_FORWARD(WINBOOL, ResumeSuspendedDownload, FALSE, (HINTERNET p0, DWORD p1), (p0, p1))

WCE_FORWARD(WINBOOL, RetrieveUrlCacheEntryFileA, FALSE, (LPCSTR p0, LPINTERNET_CACHE_ENTRY_INFOA p1, LPDWORD p2, DWORD p3), (p0, p1, p2, p3))

WCE_FORWARD(WINBOOL, RetrieveUrlCacheEntryFileW, FALSE, (LPCWSTR p0, LPINTERNET_CACHE_ENTRY_INFOW p1, LPDWORD p2, DWORD p3), (p0, p1, p2, p3))

WCE_FORWARD(HANDLE, RetrieveUrlCacheEntryStreamA, NULL, (LPCSTR p0, LPINTERNET_CACHE_ENTRY_INFOA p1, LPDWORD p2, WINBOOL p3, DWORD p4), (p0, p1, p2, p3, p4))

WCE_FORWARD(HANDLE, RetrieveUrlCacheEntryStreamW, NULL, (LPCWSTR p0, LPINTERNET_CACHE_ENTRY_INFOW p1, LPDWORD p2, WINBOOL p3, DWORD p4), (p0, p1, p2, p3, p4))

WCE_FORWARD(WINBOOL, SetUrlCacheConfigInfoA, FALSE, (LPINTERNET_CACHE_CONFIG_INFOA p0, DWORD p1), (p0, p1))

WCE_FORWARD(WINBOOL, SetUrlCacheConfigInfoW, FALSE, (LPINTERNET_CACHE_CONFIG_INFOW p0, DWORD p1), (p0, p1))

WCE_FORWARD(WINBOOL, SetUrlCacheEntryGroup, FALSE, (LPCSTR p0, DWORD p1, GROUPID p2, LPBYTE p3, DWORD p4, LPVOID p5), (p0, p1, p2, p3, p4, p5))

WCE_FORWARD(WINBOOL, SetUrlCacheEntryGroupA, FALSE, (LPCSTR p0, DWORD p1, GROUPID p2, LPBYTE p3, DWORD p4, LPVOID p5), (p0, p1, p2, p3, p4, p5))

WCE_FORWARD(WINBOOL, SetUrlCacheEntryGroupW, FALSE, (LPCWSTR p0, DWORD p1, GROUPID p2, LPBYTE p3, DWORD p4, LPVOID p5), (p0, p1, p2, p3, p4, p5))

WCE_FORWARD(WINBOOL, SetUrlCacheEntryInfoA, FALSE, (LPCSTR p0, LPINTERNET_CACHE_ENTRY_INFOA p1, DWORD p2), (p0, p1, p2))

WCE_FORWARD(WINBOOL, SetUrlCacheEntryInfoW, FALSE, (LPCWSTR p0, LPINTERNET_CACHE_ENTRY_INFOW p1, DWORD p2), (p0, p1, p2))

WCE_FORWARD(WINBOOL, SetUrlCacheGroupAttributeA, FALSE, (GROUPID p0, DWORD p1, DWORD p2, LPINTERNET_CACHE_GROUP_INFOA p3, LPVOID p4), (p0, p1, p2, p3, p4))

WCE_FORWARD(WINBOOL, SetUrlCacheGroupAttributeW, FALSE, (GROUPID p0, DWORD p1, DWORD p2, LPINTERNET_CACHE_GROUP_INFOW p3, LPVOID p4), (p0, p1, p2, p3, p4))

WCE_FORWARD(WINBOOL, SetUrlCacheHeaderData, FALSE, (DWORD p0, DWORD p1), (p0, p1))

WCE_FORWARD(DWORD, ShowClientAuthCerts, ERROR_CALL_NOT_IMPLEMENTED, (HWND p0), (p0))

WCE_FORWARD(DWORD, ShowSecurityInfo, ERROR_CALL_NOT_IMPLEMENTED, (HWND p0, LPINTERNET_SECURITY_INFO p1), (p0, p1))

WCE_FORWARD(DWORD, ShowX509EncodedCertificate, ERROR_CALL_NOT_IMPLEMENTED, (HWND p0, LPBYTE p1, DWORD p2), (p0, p1, p2))

WCE_FORWARD(WINBOOL, UnlockUrlCacheEntryFile, FALSE, (LPCSTR p0, DWORD p1), (p0, p1))

WCE_FORWARD(WINBOOL, UnlockUrlCacheEntryFileA, FALSE, (LPCSTR p0, DWORD p1), (p0, p1))

WCE_FORWARD(WINBOOL, UnlockUrlCacheEntryFileW, FALSE, (LPCWSTR p0, DWORD p1), (p0, p1))

WCE_FORWARD(WINBOOL, UnlockUrlCacheEntryStream, FALSE, (HANDLE p0, DWORD p1), (p0, p1))

WCE_FORWARD(WINBOOL, UpdateUrlCacheContentPath, FALSE, (LPCSTR p0), (p0))

WCE_FORWARD_VOID(UrlZonesDetach, (), ())

WCE_FORWARD(DWORD, ParseX509EncodedCertificateForListBoxEntry, ERROR_CALL_NOT_IMPLEMENTED, (LPBYTE p0, DWORD p1, LPSTR p2, LPDWORD p3), (p0, p1, p2, p3))
