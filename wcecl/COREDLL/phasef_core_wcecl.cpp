// phasef_core_wcecl.cpp : Phase F COREDLL Tier 1 + Tier 2 Win32 / GDI / User / NLS / CRT exports
// Verified against WinCE 6.0 ARM ROM (wince6_arm_NK.bin) & docviewer.exe / W97READER.dll diagnostics.

#include "stdafx.h"
#include "wce_path.h"
#include "wce_vfs.h"
#include <ctype.h>
#include <float.h>
#include <math.h>
#include <mmsystem.h>
#include <stdlib.h>
#include <string.h>

static inline HANDLE NormalizeWceThreadHandleF(HANDLE hThread)
{
    return (hThread == (HANDLE)0x41) ? ::GetCurrentThread() : hThread;
}

extern "C" {

// ---------------------------------------------------------------------------
// Data export: _HUGE (@1181 DATA)
// ---------------------------------------------------------------------------
extern const double _HUGE_wcecl = HUGE_VAL;

// ---------------------------------------------------------------------------
// GlobalMemoryStatus (@88): clamp 4GB+ host values to 512MB so WinCE apps
// casting dwAvailPhys/dwTotalPhys to signed 32-bit int do not see -1 (OOM).
// ---------------------------------------------------------------------------
void WINAPI GlobalMemoryStatus_WCECL(LPMEMORYSTATUS lpBuffer)
{
    if (!lpBuffer)
        return;
    MEMORYSTATUSEX ex = {};
    ex.dwLength = sizeof(ex);
    if (::GlobalMemoryStatusEx(&ex))
    {
        constexpr DWORDLONG kCap = 512ULL * 1024ULL * 1024ULL;
        lpBuffer->dwLength = sizeof(MEMORYSTATUS);
        lpBuffer->dwMemoryLoad = ex.dwMemoryLoad;
        lpBuffer->dwTotalPhys = static_cast<DWORD>(ex.ullTotalPhys < kCap ? ex.ullTotalPhys : kCap);
        lpBuffer->dwAvailPhys = static_cast<DWORD>(ex.ullAvailPhys < kCap ? ex.ullAvailPhys : kCap);
        lpBuffer->dwTotalPageFile = static_cast<DWORD>(ex.ullTotalPageFile < kCap ? ex.ullTotalPageFile : kCap);
        lpBuffer->dwAvailPageFile = static_cast<DWORD>(ex.ullAvailPageFile < kCap ? ex.ullAvailPageFile : kCap);
        lpBuffer->dwTotalVirtual = static_cast<DWORD>(ex.ullTotalVirtual < 0x7FFF0000ULL ? ex.ullTotalVirtual : 0x7FFF0000ULL);
        lpBuffer->dwAvailVirtual = static_cast<DWORD>(ex.ullAvailVirtual < 0x7FFF0000ULL ? ex.ullAvailVirtual : 0x7FFF0000ULL);
    }
    else
    {
        ::GlobalMemoryStatus(lpBuffer);
    }
}

// ---------------------------------------------------------------------------
// docviewer.exe (W97READER.dll) & GDI / Charset / HAL APIs
// ---------------------------------------------------------------------------
BOOL WINAPI TranslateCharsetInfo_WCECL(DWORD* lpSrc, LPCHARSETINFO lpCs, DWORD dwFlags)
{
    return ::TranslateCharsetInfo(lpSrc, lpCs, dwFlags);
}

BOOL WINAPI IsDBCSLeadByte_WCECL(BYTE TestChar)
{
    return ::IsDBCSLeadByte(TestChar);
}

BOOL WINAPI IsDBCSLeadByteEx_WCECL(UINT CodePage, BYTE TestChar)
{
    return ::IsDBCSLeadByteEx(CodePage, TestChar);
}

int WINAPI ExtEscape_WCECL(
    HDC hdc,
    int nEscape,
    int cbInput,
    LPCSTR lpszInData,
    int cbOutput,
    LPSTR lpszOutData)
{
    // WinCE GETRAWFRAMEBUFFER (0x00020001) is Pocket PC hardware-specific; return 0 (unsupported)
    // so apps fall back cleanly to GDI BitBlt / DIBSection.
    if (nEscape == 0x00020001)
        return 0;
    return ::ExtEscape(hdc, nEscape, cbInput, lpszInData, cbOutput, lpszOutData);
}

BOOL WINAPI KernelIoControl_WCECL(
    DWORD dwIoControlCode,
    LPVOID lpInBuf,
    DWORD nInBufSize,
    LPVOID lpOutBuf,
    DWORD nOutBufSize,
    LPDWORD lpBytesReturned)
{
    (void)lpInBuf;
    (void)nInBufSize;
    if (lpBytesReturned)
        *lpBytesReturned = 0;

    // IOCTL_HAL_GET_UUID (0x01010034): return deterministic 16-byte GUID
    if (dwIoControlCode == 0x01010034u)
    {
        static const BYTE kUuid[16] = {
            0x43, 0x45, 0x43, 0x57, 0x2D, 0x4C, 0x52, 0x41,
            0x4D, 0x4E, 0x54, 0x30, 0x30, 0x30, 0x30, 0x31
        };
        if (!lpOutBuf || nOutBufSize < sizeof(kUuid))
        {
            SetLastError(ERROR_INSUFFICIENT_BUFFER);
            return FALSE;
        }
        memcpy(lpOutBuf, kUuid, sizeof(kUuid));
        if (lpBytesReturned)
            *lpBytesReturned = sizeof(kUuid);
        return TRUE;
    }

    // IOCTL_HAL_GET_DEVICEID (0x01010054): standard WinCE DEVICE_ID (20B header + 8B preset + 8B platform = 36B)
    if (dwIoControlCode == 0x01010054u)
    {
        struct WceDeviceId
        {
            DWORD dwSize;
            DWORD dwPresetIDOffset;
            DWORD dwPresetIDBytes;
            DWORD dwPlatformIDOffset;
            DWORD dwPlatformIDBytes;
            BYTE  presetId[8];
            BYTE  platformId[8];
        };
        if (!lpOutBuf || nOutBufSize < 20u)
        {
            SetLastError(ERROR_INSUFFICIENT_BUFFER);
            return FALSE;
        }
        if (nOutBufSize < sizeof(WceDeviceId))
        {
            DWORD needed = static_cast<DWORD>(sizeof(WceDeviceId));
            memcpy(lpOutBuf, &needed, sizeof(DWORD));
            if (lpBytesReturned)
                *lpBytesReturned = sizeof(DWORD);
            SetLastError(ERROR_INSUFFICIENT_BUFFER);
            return FALSE;
        }
        WceDeviceId id = {};
        id.dwSize = sizeof(WceDeviceId);
        id.dwPresetIDOffset = offsetof(WceDeviceId, presetId);
        id.dwPresetIDBytes = sizeof(id.presetId);
        id.dwPlatformIDOffset = offsetof(WceDeviceId, platformId);
        id.dwPlatformIDBytes = sizeof(id.platformId);
        memcpy(id.presetId, "WCECL001", 8);
        memcpy(id.platformId, "ARMNT001", 8);
        memcpy(lpOutBuf, &id, sizeof(id));
        if (lpBytesReturned)
            *lpBytesReturned = sizeof(id);
        return TRUE;
    }

    // IOCTL_PROCESSOR_INFORMATION (0x01010064)
    if (dwIoControlCode == 0x01010064u)
    {
        struct WceProcessorInfo
        {
            WORD  wVersion;
            WCHAR szProcessCore[40];
            WORD  wCoreRevision;
            WCHAR szProcessorName[40];
            WORD  wProcessorRevision;
            WCHAR szCatalogNumber[100];
            WCHAR szVendor[100];
            DWORD dwInstructionSet;
            DWORD dwClockSpeed;
        };
        if (!lpOutBuf || nOutBufSize < sizeof(WceProcessorInfo))
        {
            SetLastError(ERROR_INSUFFICIENT_BUFFER);
            return FALSE;
        }
        WceProcessorInfo pi = {};
        pi.wVersion = 1;
        wcsncpy_s(pi.szProcessCore, 40, L"ARM", _TRUNCATE);
        wcsncpy_s(pi.szProcessorName, 40, L"ARMv7-ARMNT", _TRUNCATE);
        wcsncpy_s(pi.szVendor, 100, L"WCECL", _TRUNCATE);
        pi.dwInstructionSet = 0x00020004u; // PROCESSOR_ARM_V4I_INSTRUCTION
        pi.dwClockSpeed = 1000000000u;
        memcpy(lpOutBuf, &pi, sizeof(pi));
        if (lpBytesReturned)
            *lpBytesReturned = sizeof(pi);
        return TRUE;
    }

    SetLastError(ERROR_NOT_SUPPORTED);
    return FALSE;
}

// ---------------------------------------------------------------------------
// VFS-aware Win32 File, ChangeNotification, Registry, Font, Memory APIs
// ---------------------------------------------------------------------------
BOOL WINAPI CopyFileExW_WCECL(
    LPCWSTR lpExistingFileName,
    LPCWSTR lpNewFileName,
    LPPROGRESS_ROUTINE lpProgressRoutine,
    LPVOID lpData,
    LPBOOL pbCancel,
    DWORD dwCopyFlags)
{
    VfsResult src = WceVfsResolve(lpExistingFileName, VfsIntent::Read);
    if (src.win32Error != ERROR_SUCCESS)
    {
        SetLastError(src.win32Error);
        return FALSE;
    }
    VfsResult dst = WceVfsResolve(lpNewFileName, VfsIntent::Create);
    if (dst.win32Error != ERROR_SUCCESS)
    {
        SetLastError(dst.win32Error);
        return FALSE;
    }
    if (dst.isMountPoint || (dst.existsInLower && dst.lowerIsDir && !dst.existsInUpper))
    {
        SetLastError(ERROR_ACCESS_DENIED);
        return FALSE;
    }
    if ((dwCopyFlags & COPY_FILE_FAIL_IF_EXISTS) != 0 && (dst.existsInUpper || dst.existsInLower))
    {
        SetLastError(ERROR_FILE_EXISTS);
        return FALSE;
    }
    if (dst.needMaterializeParents && !WceVfsMaterializeParents(dst.hostPath))
        return FALSE;
    return ::CopyFileExW(
        src.hostPath.empty() ? lpExistingFileName : src.hostPath.c_str(),
        dst.hostPath.empty() ? lpNewFileName : dst.hostPath.c_str(),
        lpProgressRoutine,
        lpData,
        pbCancel,
        dwCopyFlags);
}

HANDLE WINAPI FindFirstChangeNotificationW_WCECL(
    LPCWSTR lpPathName,
    BOOL bWatchSubtree,
    DWORD dwNotifyFilter)
{
    VfsResult r = WceVfsResolve(lpPathName, VfsIntent::Lookup);
    if (r.win32Error != ERROR_SUCCESS)
    {
        SetLastError(r.win32Error);
        return INVALID_HANDLE_VALUE;
    }
    if (r.isSynthetic && r.hostPath.empty())
    {
        SetLastError(ERROR_ACCESS_DENIED);
        return INVALID_HANDLE_VALUE;
    }
    if (r.isMountPoint && !r.hostPath.empty())
        WceVfsMaterializeParents(r.hostPath + L"\\_");
    return ::FindFirstChangeNotificationW(
        r.hostPath.empty() ? lpPathName : r.hostPath.c_str(),
        bWatchSubtree,
        dwNotifyFilter);
}

BOOL WINAPI FindNextChangeNotification_WCECL(HANDLE hChangeHandle)
{
    return ::FindNextChangeNotification(hChangeHandle);
}

BOOL WINAPI FindCloseChangeNotification_WCECL(HANDLE hChangeHandle)
{
    return ::FindCloseChangeNotification(hChangeHandle);
}

BOOL WINAPI FlushViewOfFile_WCECL(LPCVOID lpBaseAddress, SIZE_T dwNumberOfBytesToFlush)
{
    return ::FlushViewOfFile(lpBaseAddress, dwNumberOfBytesToFlush);
}

LONG WceRegFlushKey(HKEY hKey);
LONG WINAPI RegFlushKey_WCECL(HKEY hKey)
{
    return WceRegFlushKey(hKey);
}

int WINAPI AddFontResourceW_WCECL(LPCWSTR lpFileName)
{
    std::wstring translated = WceTranslatePath(lpFileName);
    return ::AddFontResourceW(translated.empty() ? lpFileName : translated.c_str());
}

BOOL WINAPI RemoveFontResourceW_WCECL(LPCWSTR lpFileName)
{
    std::wstring translated = WceTranslatePath(lpFileName);
    return ::RemoveFontResourceW(translated.empty() ? lpFileName : translated.c_str());
}

VOID WINAPI FreeLibraryAndExitThread_WCECL(HMODULE hLibModule, DWORD dwExitCode)
{
    ::FreeLibraryAndExitThread(hLibModule, dwExitCode);
}

BOOL WINAPI CeSafeCopyMemory_WCECL(LPVOID pDst, LPCVOID pSrc, DWORD length)
{
    if (length == 0)
        return TRUE;
    if (!pDst || !pSrc)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (::IsBadReadPtr(pSrc, length) || ::IsBadWritePtr(pDst, length))
    {
        SetLastError(ERROR_NOACCESS);
        return FALSE;
    }
    memcpy(pDst, pSrc, length);
    return TRUE;
}

// ---------------------------------------------------------------------------
// WinCE Thread Priority (0..255 <-> Win32 THREAD_PRIORITY_*)
// ---------------------------------------------------------------------------
BOOL WINAPI CeSetThreadPriority_WCECL(HANDLE hThread, int nPriority)
{
    if (nPriority < 0 || nPriority > 255)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    int win32Prio = THREAD_PRIORITY_NORMAL;
    if (nPriority <= 248)      win32Prio = THREAD_PRIORITY_TIME_CRITICAL;
    else if (nPriority == 249) win32Prio = THREAD_PRIORITY_HIGHEST;
    else if (nPriority == 250) win32Prio = THREAD_PRIORITY_ABOVE_NORMAL;
    else if (nPriority == 251) win32Prio = THREAD_PRIORITY_NORMAL;
    else if (nPriority == 252) win32Prio = THREAD_PRIORITY_BELOW_NORMAL;
    else if (nPriority == 253) win32Prio = THREAD_PRIORITY_LOWEST;
    else                       win32Prio = THREAD_PRIORITY_IDLE;
    return ::SetThreadPriority(NormalizeWceThreadHandleF(hThread), win32Prio);
}

int WINAPI CeGetThreadPriority_WCECL(HANDLE hThread)
{
    int p = ::GetThreadPriority(NormalizeWceThreadHandleF(hThread));
    if (p == THREAD_PRIORITY_ERROR_RETURN)
        return THREAD_PRIORITY_ERROR_RETURN;
    if (p >= THREAD_PRIORITY_TIME_CRITICAL) return 248;
    if (p >= THREAD_PRIORITY_HIGHEST)       return 249;
    if (p >= THREAD_PRIORITY_ABOVE_NORMAL)  return 250;
    if (p >= THREAD_PRIORITY_NORMAL)        return 251;
    if (p >= THREAD_PRIORITY_BELOW_NORMAL)  return 252;
    if (p >= THREAD_PRIORITY_LOWEST)        return 253;
    return 255;
}

// ---------------------------------------------------------------------------
// User / Clipboard / Shell / Audio / System info APIs
// ---------------------------------------------------------------------------
BOOL WINAPI InSendMessage_WCECL(void)
{
    return ::InSendMessage();
}

LRESULT WINAPI SendMessageTimeout_WCECL(
    HWND hWnd,
    UINT Msg,
    WPARAM wParam,
    LPARAM lParam,
    UINT fuFlags,
    UINT uTimeout,
    PDWORD_PTR lpdwResult)
{
    return ::SendMessageTimeoutW(hWnd, Msg, wParam, lParam, fuFlags, uTimeout, lpdwResult);
}

HANDLE WINAPI GetClipboardDataAlloc_WCECL(UINT uFormat)
{
    HANDLE hGlobal = ::GetClipboardData(uFormat);
    if (!hGlobal)
        return NULL;
    SIZE_T sz = ::GlobalSize(hGlobal);
    const void* src = ::GlobalLock(hGlobal);
    if (!src)
        return NULL;
    HLOCAL hCopy = ::LocalAlloc(LMEM_FIXED, sz ? sz : 1u);
    if (hCopy && sz > 0)
        memcpy(hCopy, src, sz);
    ::GlobalUnlock(hGlobal);
    return hCopy;
}

MMRESULT WINAPI waveOutGetErrorText_WCECL(MMRESULT mmrError, LPWSTR pszText, UINT cchText)
{
    return ::waveOutGetErrorTextW(mmrError, pszText, cchText);
}

HRESULT WINAPI SHLoadIndirectString_WCECL(
    LPCWSTR pszSource,
    LPWSTR pszOutBuf,
    UINT cchOutBuf,
    void** ppvReserved)
{
    if (!pszSource || !pszOutBuf || cchOutBuf == 0)
        return E_INVALIDARG;

    typedef HRESULT (WINAPI *PFN_SHLoadIndirectString)(LPCWSTR, LPWSTR, UINT, void**);
    static PFN_SHLoadIndirectString pfn = NULL;
    static LONG tried = 0;
    if (::InterlockedCompareExchange(&tried, 1, 0) == 0)
    {
        HMODULE hShlwapi = ::LoadLibraryW(L"shlwapi.dll");
        if (hShlwapi)
            pfn = reinterpret_cast<PFN_SHLoadIndirectString>(::GetProcAddress(hShlwapi, "SHLoadIndirectString"));
    }
    if (pfn)
        return pfn(pszSource, pszOutBuf, cchOutBuf, ppvReserved);

    wcsncpy_s(pszOutBuf, cchOutBuf, pszSource, _TRUNCATE);
    return S_OK;
}

BOOL WINAPI GetUserNameExW_WCECL(int NameFormat, LPWSTR lpNameBuffer, LPDWORD nSize)
{
    if (!nSize)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    typedef BOOLEAN (WINAPI *PFN_GetUserNameExW)(int, LPWSTR, PULONG);
    static PFN_GetUserNameExW pfn = NULL;
    static LONG tried = 0;
    if (::InterlockedCompareExchange(&tried, 1, 0) == 0)
    {
        HMODULE hSec = ::LoadLibraryW(L"secur32.dll");
        if (hSec)
            pfn = reinterpret_cast<PFN_GetUserNameExW>(::GetProcAddress(hSec, "GetUserNameExW"));
    }
    if (pfn)
    {
        ULONG sz = *nSize;
        BOOLEAN ok = pfn(NameFormat, lpNameBuffer, &sz);
        *nSize = sz;
        return ok ? TRUE : FALSE;
    }
    return ::GetUserNameW(lpNameBuffer, nSize);
}

BOOL WINAPI IsProcessorFeaturePresent_WCECL(DWORD dwProcessorFeature)
{
    if ((dwProcessorFeature & 0x80000000u) != 0)
    {
        switch (dwProcessorFeature)
        {
        case 0x80000001u: // PF_ARM_V4
        case 0x80000002u: // PF_ARM_V5
        case 0x80000003u: // PF_ARM_V6
        case 0x80000004u: // PF_ARM_V7
        case 0x80000005u: // PF_ARM_THUMB
        case 0x80000007u: // PF_ARM_DSP
        case 0x80000009u: // PF_ARM_VFP10 / PF_ARM_VFP_SINGLE_PRECISION
        case 0x8000000Bu: // PF_ARM_WRITE_BUFFER
        case 0x8000000Du: // PF_ARM_L2CACHE
        case 0x8000000Eu: // PF_ARM_PHYSICALLY_TAGGED_CACHE
        case 0x8000000Fu: // PF_ARM_VFP_SINGLE_PRECISION (CE6)
        case 0x80000010u: // PF_ARM_VFP_DOUBLE_PRECISION
        case 0x80000014u: // PF_ARM_WRITE_BACK_CACHE
        case 0x80000018u: // PF_ARM_THUMB2
        case 0x8000001Au: // PF_ARM_VFP3
        case 0x8000001Cu: // PF_ARM_UNALIGNED_ACCESS
        case 0x8000001Du: // PF_ARM_VFP_SUPPORT / VFP_32_REGISTERS
            return TRUE;
        case 0x8000001Bu: // PF_ARM_NEON
#ifdef PF_ARM_NEON_INSTRUCTIONS_AVAILABLE
            return ::IsProcessorFeaturePresent(PF_ARM_NEON_INSTRUCTIONS_AVAILABLE);
#else
            return ::IsProcessorFeaturePresent(19);
#endif
        case 0x80000006u: // PF_ARM_JAZELLE
        case 0x80000008u: // PF_ARM_MOVE_CP
        case 0x8000000Au: // PF_ARM_MPU
        case 0x8000000Cu: // PF_ARM_MBX
        case 0x80000011u: // PF_ARM_ITCM
        case 0x80000012u: // PF_ARM_DTCM
        case 0x80000013u: // PF_ARM_UNIFIED_CACHE
        case 0x80000015u: // PF_ARM_CACHE_CAN_BE_LOCKED_DOWN
        case 0x80000016u: // PF_ARM_L2CACHE_MEMORY_MAPPED
        case 0x80000017u: // PF_ARM_L2CACHE_COPROC
        case 0x80000019u: // PF_ARM_T2EE
        case 0x8000001Eu: // PF_ARM_VFP_HALF_PRECISION
        case 0x8000001Fu: // PF_ARM_NEON_HALF_PRECISION
        default:
            return FALSE;
        }
    }
    return ::IsProcessorFeaturePresent(dwProcessorFeature);
}

BOOL WINAPI QueryInstructionSet_WCECL(DWORD dwInstructionSet, LPDWORD lpdwCurrentInstructionSet)
{
    const DWORD kCurSet = 0x00020004u; // PROCESSOR_ARM_V4I_INSTRUCTION
    if (lpdwCurrentInstructionSet)
        *lpdwCurrentInstructionSet = kCurSet;
    if (dwInstructionSet == 0 ||
        dwInstructionSet == 0x00020001u || // PROCESSOR_ARM_V4_INSTRUCTION
        dwInstructionSet == 0x00020003u || // PROCESSOR_ARM_V4T_INSTRUCTION
        dwInstructionSet == kCurSet)
        return TRUE;
    return FALSE;
}

BOOL WINAPI CeEventHasOccurred_WCECL(LONG lEvent, WCHAR* pwszEndOfCommandLine)
{
    (void)lEvent;
    (void)pwszEndOfCommandLine;
    return TRUE;
}

void WINAPI CeLogData_WCECL(
    BOOL fTimeStamp,
    WORD wID,
    PVOID pData,
    WORD wLen,
    DWORD dwZoneUser,
    DWORD dwZoneCE,
    WORD wFlag,
    BOOL fFlagged)
{
    (void)fTimeStamp; (void)wID; (void)pData; (void)wLen;
    (void)dwZoneUser; (void)dwZoneCE; (void)wFlag; (void)fFlagged;
}

// ---------------------------------------------------------------------------
// Tier 2: NLS / Locale / CRT / FP APIs
// ---------------------------------------------------------------------------

// Guest user-default LCID set via SetUserDefaultLCID (#13). 0 = not set.
// Shared with winnls_wcecl.cpp through the two helpers below.
static volatile LONG g_wceUserLcid = 0;

LCID WceGuestUserDefaultLCID()
{
    return static_cast<LCID>(g_wceUserLcid);
}

LCID WceResolveGuestLocale(LCID Locale)
{
    if (Locale == LOCALE_USER_DEFAULT)
    {
        LCID guest = WceGuestUserDefaultLCID();
        if (guest != 0)
            return guest;
    }
    return Locale;
}

BOOL WINAPI SetUserDefaultLCID_WCECL(LCID lcid)
{
    if (!::IsValidLocale(lcid, LCID_SUPPORTED))
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    ::InterlockedExchange(&g_wceUserLcid, static_cast<LONG>(lcid));
    return TRUE;
}

BOOL WINAPI IsValidCodePage_WCECL(UINT CodePage)
{
    return ::IsValidCodePage(CodePage);
}

BOOL WINAPI IsValidLocale_WCECL(LCID Locale, DWORD dwFlags)
{
    return ::IsValidLocale(Locale, dwFlags);
}

// Guest time zone set via SetTimeZoneInformation is kept per-process here.
// The host OS time zone must never be rewritten by a guest app (#30).
// TIME_ZONE_INFORMATION is 172 bytes, so the struct copy must be lock
// protected: an unguarded concurrent read/write could observe a torn mix
// of two time zone settings.
static SRWLOCK g_wceTimeZoneLock = SRWLOCK_INIT;
static TIME_ZONE_INFORMATION g_wceTimeZoneInfo = {};
static volatile LONG g_wceTimeZoneSet = 0;

BOOL WINAPI SetTimeZoneInformation_WCECL(const TIME_ZONE_INFORMATION* lpTimeZoneInformation)
{
    if (!lpTimeZoneInformation)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    ::AcquireSRWLockExclusive(&g_wceTimeZoneLock);
    g_wceTimeZoneInfo = *lpTimeZoneInformation;
    ::InterlockedExchange(&g_wceTimeZoneSet, 1);
    ::ReleaseSRWLockExclusive(&g_wceTimeZoneLock);
    return TRUE;
}

DWORD WINAPI GetTimeZoneInformation_WCECL(LPTIME_ZONE_INFORMATION lpTimeZoneInformation)
{
    if (!lpTimeZoneInformation)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return TIME_ZONE_ID_INVALID;
    }
    if (g_wceTimeZoneSet)
    {
        ::AcquireSRWLockShared(&g_wceTimeZoneLock);
        *lpTimeZoneInformation = g_wceTimeZoneInfo;
        ::ReleaseSRWLockShared(&g_wceTimeZoneLock);
        if (lpTimeZoneInformation->StandardDate.wMonth == 0 && lpTimeZoneInformation->DaylightDate.wMonth == 0)
            return TIME_ZONE_ID_UNKNOWN;
        return TIME_ZONE_ID_STANDARD;
    }
    return ::GetTimeZoneInformation(lpTimeZoneInformation);
}

BOOL WINAPI EnumSystemLocalesW_WCECL(LOCALE_ENUMPROCW lpLocaleEnumProc, DWORD dwFlags)
{
    return ::EnumSystemLocalesW(lpLocaleEnumProc, dwFlags);
}

BOOL WINAPI EnumTimeFormatsW_WCECL(TIMEFMT_ENUMPROCW lpTimeFmtEnumProc, LCID Locale, DWORD dwFlags)
{
    return ::EnumTimeFormatsW(lpTimeFmtEnumProc, WceResolveGuestLocale(Locale), dwFlags);
}

int _isctype_wcecl(int c, int desc)
{
    return ::_isctype(c, desc);
}

const void* memchr_wcecl(const void* ptr, int value, size_t num)
{
    return ::memchr(ptr, value, num);
}

long long _atoi64_wcecl(const char* str)
{
    return str ? ::_atoi64(str) : 0;
}

unsigned int _clearfp_wcecl(void)
{
    return ::_clearfp();
}

unsigned int _controlfp_wcecl(unsigned int newVal, unsigned int mask)
{
    return ::_controlfp(newVal, mask);
}

} // extern "C"
