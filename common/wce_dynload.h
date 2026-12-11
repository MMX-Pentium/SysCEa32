#pragma once

#include <windows.h>
#include <stdint.h>
#include <wchar.h>

// Shared dynamic host-DLL loading, lock-free proc caching (with negative-hit
// sentinel), pinned COREDLL.dll bridge, and zero-allocation stack-buffer VFS
// read-path helpers for all WCECL shim DLLs.
//
// Design guarantees:
//   - Zero C++ standard library (<string>) / EH overhead in lightweight shims.
//   - System DLL loading tries LOAD_LIBRARY_SEARCH_SYSTEM32 first and falls
//     back to GetSystemDirectoryW() + dllName on a stack buffer (compatible
//     with Win11 ARMNT and Windows RT 8.1).
//   - System DLL and proc caches are 100% lock-free (InterlockedCompareExchangePointer
//     with a kNotFoundSentinel of 1, ARM32 full barrier, no INIT_ONCE/loader-lock
//     inversion, zero repeated LoadLibrary/GetProcAddress on missing exports).
//   - COREDLL.dll lookups pin COREDLL.dll via GET_MODULE_HANDLE_EX_FLAG_PIN so
//     cached pointers remain valid for process lifetime without per-call
//     GetModuleHandleW overhead.
//   - Cache-fill helpers preserve the caller's thread LastError.

#ifndef LOAD_LIBRARY_SEARCH_SYSTEM32
#define LOAD_LIBRARY_SEARCH_SYSTEM32 0x00000800
#endif

inline HMODULE WceLoadSystemDllW(const wchar_t* dllName)
{
    if (!dllName || !dllName[0])
        return NULL;

    const DWORD savedError = ::GetLastError();

    HMODULE h = ::LoadLibraryExW(dllName, NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!h)
    {
        WCHAR full[MAX_PATH];
        UINT n = ::GetSystemDirectoryW(full, MAX_PATH);
        if (n > 0 && n < MAX_PATH - 2)
        {
            size_t dllLen = wcslen(dllName);
            size_t pos = n;
            if (full[pos - 1] != L'\\')
                full[pos++] = L'\\';
            if (pos + dllLen + 1 <= MAX_PATH)
            {
                memcpy(full + pos, dllName, (dllLen + 1) * sizeof(WCHAR));
                h = ::LoadLibraryW(full);
            }
        }
    }

    ::SetLastError(savedError);
    return h;
}

inline HMODULE WceLoadSystemDllCachedW(const wchar_t* dllName, void* volatile* cacheSlot)
{
    if (!cacheSlot)
        return NULL;

    void* const kNotFoundSentinel = reinterpret_cast<void*>(static_cast<uintptr_t>(1));

    void* ptr = ::InterlockedCompareExchangePointer(cacheSlot, NULL, NULL);
    if (!ptr)
    {
        HMODULE loaded = WceLoadSystemDllW(dllName);
        void* desired = loaded ? static_cast<void*>(loaded) : kNotFoundSentinel;
        void* prev = ::InterlockedCompareExchangePointer(cacheSlot, desired, NULL);
        if (prev)
        {
            if (loaded)
            {
                const DWORD savedError = ::GetLastError();
                ::FreeLibrary(loaded);
                ::SetLastError(savedError);
            }
            ptr = prev;
        }
        else
        {
            ptr = desired;
        }
    }
    return (ptr && ptr != kNotFoundSentinel) ? static_cast<HMODULE>(ptr) : NULL;
}

inline void* WceResolveProcCached(HMODULE hMod, const char* procName, void* volatile* cacheSlot)
{
    if (!cacheSlot)
        return NULL;

    void* const kNotFoundSentinel = reinterpret_cast<void*>(static_cast<uintptr_t>(1));

    void* ptr = ::InterlockedCompareExchangePointer(cacheSlot, NULL, NULL);
    if (!ptr)
    {
        if (!hMod || !procName)
            return NULL;
        const DWORD savedError = ::GetLastError();
        FARPROC proc = ::GetProcAddress(hMod, procName);
        ::SetLastError(savedError);
        void* desired = proc ? reinterpret_cast<void*>(proc) : kNotFoundSentinel;
        void* prev = ::InterlockedCompareExchangePointer(cacheSlot, desired, NULL);
        ptr = prev ? prev : desired;
    }
    return (ptr && ptr != kNotFoundSentinel) ? ptr : NULL;
}

inline HMODULE WceGetPinnedCoredllModule()
{
    static void* volatile s_hCore = NULL;
    void* ptr = ::InterlockedCompareExchangePointer(&s_hCore, NULL, NULL);
    if (!ptr)
    {
        const DWORD savedError = ::GetLastError();
        HMODULE hCore = NULL;
        if (::GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_PIN, L"COREDLL.dll", &hCore) && hCore)
        {
            void* prev = ::InterlockedCompareExchangePointer(&s_hCore, hCore, NULL);
            ptr = prev ? prev : static_cast<void*>(hCore);
        }
        ::SetLastError(savedError);
    }
    return static_cast<HMODULE>(ptr);
}

inline void* WceResolveCoreProcCached(const char* procName, void* volatile* cacheSlot)
{
    if (!cacheSlot)
        return NULL;

    void* const kNotFoundSentinel = reinterpret_cast<void*>(static_cast<uintptr_t>(1));

    void* ptr = ::InterlockedCompareExchangePointer(cacheSlot, NULL, NULL);
    if (!ptr)
    {
        HMODULE hCore = WceGetPinnedCoredllModule();
        if (!hCore || !procName)
            return NULL;
        const DWORD savedError = ::GetLastError();
        FARPROC proc = ::GetProcAddress(hCore, procName);
        ::SetLastError(savedError);
        void* desired = proc ? reinterpret_cast<void*>(proc) : kNotFoundSentinel;
        void* prev = ::InterlockedCompareExchangePointer(cacheSlot, desired, NULL);
        ptr = prev ? prev : desired;
    }
    return (ptr && ptr != kNotFoundSentinel) ? ptr : NULL;
}

// Lock-free cached System32 DLL loader (zero INIT_ONCE / loader-lock inversion).
//   WCE_DEFINE_SYSTEM_DLL_LOADER(GetHostOle32, L"ole32.dll")
#define WCE_DEFINE_SYSTEM_DLL_LOADER(FnName, DllNameW)                         \
    static HMODULE FnName()                                                    \
    {                                                                          \
        static void* volatile s_mod = NULL;                                    \
        return WceLoadSystemDllCachedW((DllNameW), &s_mod);                    \
    }

// Caches a single proc pointer from a loader function or HMODULE expression
// without evaluating ModExpr on warm cache hits.
#define WCE_RESOLVE_PROC_CACHED(ModExpr, ProcNameStr)                          \
    ([&]() -> void*                                                            \
    {                                                                          \
        static void* volatile s_slot = NULL;                                   \
        void* const kMiss = reinterpret_cast<void*>(static_cast<uintptr_t>(1));\
        void* p = ::InterlockedCompareExchangePointer(&s_slot, NULL, NULL);    \
        if (!p)                                                                \
        {                                                                      \
            const DWORD savedError = ::GetLastError();                         \
            HMODULE hMod = (ModExpr);                                          \
            const char* procName = (ProcNameStr);                              \
            if (!hMod || !procName)                                            \
            {                                                                  \
                ::SetLastError(savedError);                                    \
                return NULL;                                                   \
            }                                                                  \
            FARPROC proc = ::GetProcAddress(hMod, procName);                   \
            ::SetLastError(savedError);                                        \
            void* desired = proc ? reinterpret_cast<void*>(proc) : kMiss;      \
            void* prev = ::InterlockedCompareExchangePointer(                  \
                &s_slot, desired, NULL);                                       \
            p = prev ? prev : desired;                                         \
        }                                                                      \
        return (p && p != kMiss) ? p : NULL;                                   \
    }())

// Caches a single proc pointer from pinned COREDLL.dll.
#define WCE_RESOLVE_CORE_PROC_CACHED(ProcNameStr)                              \
    ([&]() -> void*                                                            \
    {                                                                          \
        static void* volatile s_slot = NULL;                                   \
        return WceResolveCoreProcCached((ProcNameStr), &s_slot);               \
    }())

// Zero-allocation VFS read-path resolver via COREDLL.dll!WceclResolveReadPathW.
// Returns resolved character count (> 0 && < outChars) on VFS hit, or 0 if
// COREDLL is unavailable, buffer is too small, or the path was not remapped.
inline DWORD WceTryResolveReadPathBufViaCoredllW(LPCWSTR wcePath, WCHAR* outBuf, DWORD outChars)
{
    if (!wcePath || !wcePath[0] || !outBuf || outChars == 0)
        return 0;

    typedef DWORD (WINAPI *PFN_WceclResolveReadPathW)(LPCWSTR, LPWSTR, DWORD);
    static void* volatile s_slot = NULL;
    PFN_WceclResolveReadPathW fn = reinterpret_cast<PFN_WceclResolveReadPathW>(
        WceResolveCoreProcCached("WceclResolveReadPathW", &s_slot));
    if (!fn)
        return 0;

    const DWORD savedError = ::GetLastError();
    DWORD len = fn(wcePath, outBuf, outChars);
    ::SetLastError(savedError);
    return (len > 0 && len < outChars) ? len : 0;
}

// Returns outBuf if COREDLL remapped wcePath, otherwise returns wcePath untouched.
inline LPCWSTR WceResolveReadPathBufViaCoredllW(LPCWSTR wcePath, WCHAR* outBuf, DWORD outChars)
{
    if (WceTryResolveReadPathBufViaCoredllW(wcePath, outBuf, outChars) > 0)
        return outBuf;
    return wcePath;
}

// ANSI variant: only converts back to CP_ACP when COREDLL actually remaps the
// path; otherwise returns the original wcePath pointer untouched (zero lossy
// ACP roundtrip, zero heap allocation).
inline LPCSTR WceResolveReadPathBufViaCoredllA(LPCSTR wcePath, char* outBuf, DWORD outChars)
{
    if (!wcePath || !wcePath[0] || !outBuf || outChars == 0)
        return wcePath;

    const DWORD savedError = ::GetLastError();
    WCHAR wideIn[1024];
    int wlen = ::MultiByteToWideChar(CP_ACP, 0, wcePath, -1, wideIn, 1024);
    if (wlen <= 1)
    {
        ::SetLastError(savedError);
        return wcePath;
    }

    WCHAR wideOut[1024];
    DWORD rlen = WceTryResolveReadPathBufViaCoredllW(wideIn, wideOut, 1024);
    if (rlen == 0 || wcscmp(wideIn, wideOut) == 0)
    {
        ::SetLastError(savedError);
        return wcePath;
    }

    int alen = ::WideCharToMultiByte(
        CP_ACP, 0, wideOut, -1, outBuf, static_cast<int>(outChars), NULL, NULL);
    ::SetLastError(savedError);
    if (alen <= 1)
        return wcePath;
    return outBuf;
}
