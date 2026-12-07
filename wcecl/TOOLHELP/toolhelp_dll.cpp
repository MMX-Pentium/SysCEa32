// Native ARMNT WinCE toolhelp.dll compatibility shim.
// Real WinCE toolhelp.dll relies on NK kernel traps (THCreateSnapshot) and
// uses WinCE-specific PROCESSENTRY32 / THREADENTRY32 / MODULEENTRY32 layouts
// (always Unicode + extra fields). This shim translates cleanly to Desktop
// Windows kernel32 Toolhelp32 APIs and is exported via A32 veneers.

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>
#include <string.h>
#include <wchar.h>

#ifndef TH32CS_GETALLMODS
#define TH32CS_GETALLMODS 0x80000000u
#endif

// WinCE tlhelp32.h struct layouts (always Unicode, extra trailing fields).
typedef struct tagWCE_PROCESSENTRY32 {
    DWORD dwSize;
    DWORD cntUsage;
    DWORD th32ProcessID;
    DWORD th32DefaultHeapID;
    DWORD th32ModuleID;
    DWORD cntThreads;
    DWORD th32ParentProcessID;
    LONG  pcPriClassBase;
    DWORD dwFlags;
    WCHAR szExeFile[MAX_PATH];
    DWORD th32MemoryBase;
    DWORD th32AccessKey;
} WCE_PROCESSENTRY32;

typedef struct tagWCE_THREADENTRY32 {
    DWORD dwSize;
    DWORD cntUsage;
    DWORD th32ThreadID;
    DWORD th32OwnerProcessID;
    LONG  tpBasePri;
    LONG  tpDeltaPri;
    DWORD dwFlags;
    DWORD th32AccessKey;
    DWORD th32CurrentProcessID;
} WCE_THREADENTRY32;

typedef struct tagWCE_MODULEENTRY32 {
    DWORD   dwSize;
    DWORD   th32ModuleID;
    DWORD   th32ProcessID;
    DWORD   GlblcntUsage;
    DWORD   ProccntUsage;
    BYTE*   modBaseAddr;
    DWORD   modBaseSize;
    HMODULE hModule;
    WCHAR   szModule[MAX_PATH];
    WCHAR   szExePath[MAX_PATH];
    DWORD   dwFlags;
} WCE_MODULEENTRY32;

BOOL APIENTRY DllMain(HMODULE hModule, DWORD reason, LPVOID reserved)
{
    (void)hModule;
    (void)reason;
    (void)reserved;
    return TRUE;
}

extern "C" BOOL WINAPI DllMain_WCE(HMODULE hModule, DWORD reason, LPVOID reserved)
{
    (void)hModule;
    (void)reason;
    (void)reserved;
    return TRUE;
}

// The guest process is really the PELauncher stub host process, so host
// Toolhelp reports the stub's exe name for it. PELauncher propagates the
// real target via the WCECL_TARGET_EXE environment variable (the same
// channel COREDLL's wce_path uses); use it to present the target WinCE
// exe name for the guest's own process / main module (#20).
static WCHAR g_wceTargetExePath[MAX_PATH] = {};
static INIT_ONCE g_wceTargetExeOnce = INIT_ONCE_STATIC_INIT;

static BOOL CALLBACK WceInitTargetExeOnce(PINIT_ONCE initOnce, PVOID parameter, PVOID* context)
{
    (void)initOnce;
    (void)parameter;
    (void)context;
    DWORD n = ::GetEnvironmentVariableW(L"WCECL_TARGET_EXE", g_wceTargetExePath, MAX_PATH);
    if (n == 0 || n >= MAX_PATH)
        g_wceTargetExePath[0] = L'\0';
    return TRUE;
}

static const WCHAR* WceTargetExePath()
{
    // InitOnceExecuteOnce blocks concurrent callers until the callback has
    // fully populated the buffer, so no thread can observe a half-written
    // path (the previous InterlockedCompareExchange flag did not wait).
    ::InitOnceExecuteOnce(&g_wceTargetExeOnce, WceInitTargetExeOnce, NULL, NULL);
    return g_wceTargetExePath[0] ? g_wceTargetExePath : NULL;
}

static const WCHAR* WceTargetExeBaseName()
{
    const WCHAR* path = WceTargetExePath();
    if (!path)
        return NULL;
    const WCHAR* base = wcsrchr(path, L'\\');
    return base ? base + 1 : path;
}

static void CopyProcessEntryToWce(WCE_PROCESSENTRY32* dst, const PROCESSENTRY32W* src)
{
    const DWORD origSize = dst->dwSize;
    dst->cntUsage = src->cntUsage;
    dst->th32ProcessID = src->th32ProcessID;
    dst->th32DefaultHeapID = static_cast<DWORD>(src->th32DefaultHeapID);
    dst->th32ModuleID = src->th32ModuleID;
    dst->cntThreads = src->cntThreads;
    dst->th32ParentProcessID = src->th32ParentProcessID;
    dst->pcPriClassBase = src->pcPriClassBase;
    dst->dwFlags = src->dwFlags;
    wcsncpy(dst->szExeFile, src->szExeFile, MAX_PATH - 1);
    dst->szExeFile[MAX_PATH - 1] = L'\0';
    if (src->th32ProcessID == ::GetCurrentProcessId())
    {
        const WCHAR* targetName = WceTargetExeBaseName();
        if (targetName)
        {
            wcsncpy(dst->szExeFile, targetName, MAX_PATH - 1);
            dst->szExeFile[MAX_PATH - 1] = L'\0';
        }
    }
    if (origSize >= sizeof(WCE_PROCESSENTRY32))
    {
        dst->th32MemoryBase = 0;
        dst->th32AccessKey = 0;
    }
}

static void CopyThreadEntryToWce(WCE_THREADENTRY32* dst, const THREADENTRY32* src)
{
    const DWORD origSize = dst->dwSize;
    dst->cntUsage = src->cntUsage;
    dst->th32ThreadID = src->th32ThreadID;
    dst->th32OwnerProcessID = src->th32OwnerProcessID;
    dst->tpBasePri = src->tpBasePri;
    dst->tpDeltaPri = src->tpDeltaPri;
    dst->dwFlags = src->dwFlags;
    if (origSize >= sizeof(WCE_THREADENTRY32))
    {
        dst->th32AccessKey = 0;
        dst->th32CurrentProcessID = src->th32OwnerProcessID;
    }
}

static void CopyModuleEntryToWce(WCE_MODULEENTRY32* dst, const MODULEENTRY32W* src)
{
    const DWORD origSize = dst->dwSize;
    dst->th32ModuleID = src->th32ModuleID;
    dst->th32ProcessID = src->th32ProcessID;
    dst->GlblcntUsage = src->GlblcntUsage;
    dst->ProccntUsage = src->ProccntUsage;
    dst->modBaseAddr = src->modBaseAddr;
    dst->modBaseSize = src->modBaseSize;
    dst->hModule = src->hModule;
    wcsncpy(dst->szModule, src->szModule, MAX_PATH - 1);
    dst->szModule[MAX_PATH - 1] = L'\0';
    wcsncpy(dst->szExePath, src->szExePath, MAX_PATH - 1);
    dst->szExePath[MAX_PATH - 1] = L'\0';
    // Own process's main module is the stub image; present the target instead (#20).
    if (src->th32ProcessID == ::GetCurrentProcessId() &&
        src->hModule == ::GetModuleHandleW(NULL))
    {
        const WCHAR* targetPath = WceTargetExePath();
        const WCHAR* targetName = WceTargetExeBaseName();
        if (targetName)
        {
            wcsncpy(dst->szModule, targetName, MAX_PATH - 1);
            dst->szModule[MAX_PATH - 1] = L'\0';
        }
        if (targetPath)
        {
            wcsncpy(dst->szExePath, targetPath, MAX_PATH - 1);
            dst->szExePath[MAX_PATH - 1] = L'\0';
        }
    }
    if (origSize >= sizeof(WCE_MODULEENTRY32))
    {
        dst->dwFlags = 0;
    }
}

extern "C" {

HANDLE WINAPI CreateToolhelp32Snapshot_WCE(DWORD dwFlags, DWORD th32ProcessID)
{
    // Strip WinCE-only TH32CS_GETALLMODS (0x80000000) and other non-desktop bits.
    // TH32CS_SNAPMODULE32 is meaningful on the host too; keep it (#48).
    // Flags == 0 is left as-is so the host API applies its own default
    // instead of silently substituting SNAPPROCESS.
    DWORD hostFlags = dwFlags & (TH32CS_SNAPHEAPLIST | TH32CS_SNAPPROCESS | TH32CS_SNAPTHREAD | TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32);
    return ::CreateToolhelp32Snapshot(hostFlags, th32ProcessID);
}

BOOL WINAPI CloseToolhelp32Snapshot_WCE(HANDLE hSnapshot)
{
    if (!hSnapshot || hSnapshot == INVALID_HANDLE_VALUE)
        return FALSE;
    return ::CloseHandle(hSnapshot);
}

BOOL WINAPI Process32First_WCE(HANDLE hSnapshot, WCE_PROCESSENTRY32* lppe)
{
    if (!lppe || lppe->dwSize < sizeof(PROCESSENTRY32W))
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    PROCESSENTRY32W pe = { };
    pe.dwSize = sizeof(pe);
    if (!::Process32FirstW(hSnapshot, &pe))
        return FALSE;
    CopyProcessEntryToWce(lppe, &pe);
    return TRUE;
}

BOOL WINAPI Process32Next_WCE(HANDLE hSnapshot, WCE_PROCESSENTRY32* lppe)
{
    if (!lppe || lppe->dwSize < sizeof(PROCESSENTRY32W))
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    PROCESSENTRY32W pe = { };
    pe.dwSize = sizeof(pe);
    if (!::Process32NextW(hSnapshot, &pe))
        return FALSE;
    CopyProcessEntryToWce(lppe, &pe);
    return TRUE;
}

BOOL WINAPI Thread32First_WCE(HANDLE hSnapshot, WCE_THREADENTRY32* lpte)
{
    if (!lpte || lpte->dwSize < sizeof(THREADENTRY32))
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    THREADENTRY32 te = { };
    te.dwSize = sizeof(te);
    if (!::Thread32First(hSnapshot, &te))
        return FALSE;
    CopyThreadEntryToWce(lpte, &te);
    return TRUE;
}

BOOL WINAPI Thread32Next_WCE(HANDLE hSnapshot, WCE_THREADENTRY32* lpte)
{
    if (!lpte || lpte->dwSize < sizeof(THREADENTRY32))
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    THREADENTRY32 te = { };
    te.dwSize = sizeof(te);
    if (!::Thread32Next(hSnapshot, &te))
        return FALSE;
    CopyThreadEntryToWce(lpte, &te);
    return TRUE;
}

BOOL WINAPI Module32First_WCE(HANDLE hSnapshot, WCE_MODULEENTRY32* lpme)
{
    if (!lpme || lpme->dwSize < sizeof(MODULEENTRY32W))
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    MODULEENTRY32W me = { };
    me.dwSize = sizeof(me);
    if (!::Module32FirstW(hSnapshot, &me))
        return FALSE;
    CopyModuleEntryToWce(lpme, &me);
    return TRUE;
}

BOOL WINAPI Module32Next_WCE(HANDLE hSnapshot, WCE_MODULEENTRY32* lpme)
{
    if (!lpme || lpme->dwSize < sizeof(MODULEENTRY32W))
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    MODULEENTRY32W me = { };
    me.dwSize = sizeof(me);
    if (!::Module32NextW(hSnapshot, &me))
        return FALSE;
    CopyModuleEntryToWce(lpme, &me);
    return TRUE;
}

BOOL WINAPI Heap32ListFirst_WCE(HANDLE hSnapshot, LPHEAPLIST32 lphl)
{
    return ::Heap32ListFirst(hSnapshot, lphl);
}

BOOL WINAPI Heap32ListNext_WCE(HANDLE hSnapshot, LPHEAPLIST32 lphl)
{
    return ::Heap32ListNext(hSnapshot, lphl);
}

BOOL WINAPI Heap32First_WCE(LPHEAPENTRY32 lphe, DWORD th32ProcessID, ULONG_PTR th32HeapID)
{
    return ::Heap32First(lphe, th32ProcessID, th32HeapID);
}

BOOL WINAPI Heap32Next_WCE(LPHEAPENTRY32 lphe)
{
    return ::Heap32Next(lphe);
}

BOOL WINAPI Toolhelp32ReadProcessMemory_WCE(
    DWORD th32ProcessID,
    LPCVOID lpBaseAddress,
    LPVOID lpBuffer,
    SIZE_T cbRead,
    SIZE_T* lpNumberOfBytesRead)
{
    if (th32ProcessID == 0 || th32ProcessID == ::GetCurrentProcessId())
    {
        return ::ReadProcessMemory(
            ::GetCurrentProcess(),
            lpBaseAddress,
            lpBuffer,
            cbRead,
            lpNumberOfBytesRead);
    }
    return ::Toolhelp32ReadProcessMemory(
        th32ProcessID,
        lpBaseAddress,
        lpBuffer,
        cbRead,
        lpNumberOfBytesRead);
}

} // extern "C"
