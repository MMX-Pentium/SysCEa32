// phaseh_core_wcecl.cpp : Phase H (R2) 43 missing COREDLL exports
// Comm, Memory Division, RAS, User Notifications, Shell/Shortcut, Power,
// Keyboard, CRT (_fpreset/_fcloseall/wscanf/_setmode/_strdup), Version,
// C++ nothrow/Xlen/Xran, Exception/TLS/Misc Win32 & GDI/MM wrappers.

#include "stdafx.h"
#include "wce_gdi_internal.h"
#include "stdio_wcecl.h"
#include "wce_path.h"
#include "wce_vfs.h"

#include <errno.h>
#include <fcntl.h>
#include <float.h>
#include <io.h>
#include <mmsystem.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <wincrypt.h>
#include <winver.h>
#include <vector>

namespace {

constexpr DWORD kWceTotalMemDivPages = 65536u; // 256 MB total (safely <= 512 MB)
constexpr DWORD kWcePageSizeBytes = 4096u;
constexpr DWORD kWceMinStorePages = 256u;
constexpr DWORD kWceMinRamPages = 1024u;

SRWLOCK g_memDivLock = SRWLOCK_INIT;
DWORD g_storePages = 16384u;
DWORD g_ramPages = 49152u;

SRWLOCK g_userNotifLock = SRWLOCK_INIT;
std::vector<HANDLE> g_userNotifHandles;
DWORD g_nextUserNotifId = 1u;

volatile LONG g_wceDst = 0;
volatile LONG g_allKeys = 0;

// WinCE KeyStateFlags / shift-state bits used by PostKeybdMessage.
constexpr UINT kKeyStateDownFlag = 0x0080u;      // KeyStateDownFlag
constexpr UINT kKeyStatePrevDownFlag = 0x0040u;  // KeyStatePrevDownFlag
constexpr UINT kKeyStateDeadFlag = 0x0020u;      // KeyStateDeadFlag
constexpr UINT kKeyShiftNoCharacterFlag = 0x10000u; // KeyShiftNoCharacterFlag
constexpr UINT kKeyShiftDeadFlag = 0x20000u;     // KeyShiftDeadFlag

struct WCE_SYSTEM_POWER_STATUS_EX
{
    BYTE  ACLineStatus;
    BYTE  BatteryFlag;
    BYTE  BatteryLifePercent;
    BYTE  Reserved1;
    DWORD BatteryLifeTime;
    DWORD BatteryFullLifeTime;
    BYTE  Reserved2;
    BYTE  BackupBatteryFlag;
    BYTE  BackupBatteryLifePercent;
    BYTE  Reserved3;
    DWORD BackupBatteryLifeTime;
    DWORD BackupBatteryFullLifeTime;
};
static_assert(sizeof(WCE_SYSTEM_POWER_STATUS_EX) == 24, "WCE_SYSTEM_POWER_STATUS_EX must be 24 bytes");

std::wstring ResolveReadableHostPath(LPCWSTR path)
{
    if (!path || !path[0])
        return std::wstring();

    VfsResult vfs = WceVfsResolve(path, VfsIntent::Read);
    if (!vfs.hostPath.empty())
        return vfs.hostPath;

    std::wstring translated = WceTranslatePath(path);
    return !translated.empty() ? translated : std::wstring(path);
}

bool TryMapPseudoHandleToStdFd(int fd, int& outStdFd)
{
    const HANDLE h = reinterpret_cast<HANDLE>(static_cast<INT_PTR>(fd));
    if (!h || h == INVALID_HANDLE_VALUE)
        return false;

    const DWORD stdIds[3] = { STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE };
    for (int i = 0; i < 3; ++i)
    {
        HANDLE hStd = ::GetStdHandle(stdIds[i]);
        if (hStd && hStd != INVALID_HANDLE_VALUE && h == hStd)
        {
            outStdFd = i;
            return true;
        }
        intptr_t osf = ::_get_osfhandle(i);
        if (osf != -1 && osf != -2 && h == reinterpret_cast<HANDLE>(osf))
        {
            outStdFd = i;
            return true;
        }
    }
    return false;
}

} // namespace

extern "C" {

// ---------------------------------------------------------------------------
// Comm forwards (@108, @117, @118, @119, @122)
// ---------------------------------------------------------------------------
BOOL WINAPI ClearCommError_WCECL(HANDLE hFile, LPDWORD lpErrors, LPCOMSTAT lpStat)
{
    return ::ClearCommError(hFile, lpErrors, lpStat);
}

BOOL WINAPI SetCommMask_WCECL(HANDLE hFile, DWORD dwEvtMask)
{
    return ::SetCommMask(hFile, dwEvtMask);
}

BOOL WINAPI SetCommState_WCECL(HANDLE hFile, LPDCB lpDCB)
{
    return ::SetCommState(hFile, lpDCB);
}

BOOL WINAPI SetCommTimeouts_WCECL(HANDLE hFile, LPCOMMTIMEOUTS lpCommTimeouts)
{
    return ::SetCommTimeouts(hFile, lpCommTimeouts);
}

BOOL WINAPI WaitCommEvent_WCECL(HANDLE hFile, LPDWORD lpEvtMask, LPOVERLAPPED lpOverlapped)
{
    return ::WaitCommEvent(hFile, lpEvtMask, lpOverlapped);
}

// ---------------------------------------------------------------------------
// System Memory Division (@336, @337)
// ---------------------------------------------------------------------------
BOOL WINAPI GetSystemMemoryDivision_WCECL(
    LPDWORD lpdwStorePages,
    LPDWORD lpdwRamPages,
    LPDWORD lpdwPageSize)
{
    if (!lpdwStorePages || !lpdwRamPages || !lpdwPageSize)
    {
        ::SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    ::AcquireSRWLockShared(&g_memDivLock);
    const DWORD storePages = g_storePages;
    const DWORD ramPages = g_ramPages;
    ::ReleaseSRWLockShared(&g_memDivLock);

    *lpdwStorePages = storePages;
    *lpdwRamPages = ramPages;
    *lpdwPageSize = kWcePageSizeBytes;
    return TRUE;
}

DWORD WINAPI SetSystemMemoryDivision_WCECL(DWORD dwStorePages)
{
    // SYSMEM_CHANGED = 0, SYSMEM_FAILED = 3
    if (dwStorePages < kWceMinStorePages ||
        dwStorePages > (kWceTotalMemDivPages - kWceMinRamPages))
    {
        ::SetLastError(ERROR_INVALID_PARAMETER);
        return 3u;
    }

    ::AcquireSRWLockExclusive(&g_memDivLock);
    g_storePages = dwStorePages;
    g_ramPages = kWceTotalMemDivPages - dwStorePages;
    ::ReleaseSRWLockExclusive(&g_memDivLock);
    return 0u;
}

// ---------------------------------------------------------------------------
// RAS (@353) — never forward to desktop rasapi32 (struct size mismatch)
// ---------------------------------------------------------------------------
DWORD WINAPI RasEnumConnections_WCECL(
    LPVOID lprasconn,
    LPDWORD lpcb,
    LPDWORD lpcConnections)
{
    (void)lprasconn;
    if (!lpcb || !lpcConnections)
        return ERROR_INVALID_PARAMETER;

    *lpcConnections = 0;
    *lpcb = 0;
    return ERROR_SUCCESS;
}

// ---------------------------------------------------------------------------
// User Notifications (@473, @474, @475, @477, @478)
// ---------------------------------------------------------------------------
HANDLE WINAPI CeSetUserNotification_WCECL(
    HANDLE hNotification,
    LPWSTR pwszAppName,
    LPSYSTEMTIME lpTime,
    LPVOID lpUserNotification)
{
    (void)lpTime;
    (void)lpUserNotification;
    if (!pwszAppName)
    {
        ::SetLastError(ERROR_INVALID_PARAMETER);
        return NULL;
    }

    ::AcquireSRWLockExclusive(&g_userNotifLock);
    HANDLE result = hNotification;
    if (result != NULL)
    {
        bool found = false;
        for (HANDLE existing : g_userNotifHandles)
        {
            if (existing == result)
            {
                found = true;
                break;
            }
        }
        if (!found)
            g_userNotifHandles.push_back(result);
    }
    else
    {
        const DWORD id = g_nextUserNotifId++;
        result = reinterpret_cast<HANDLE>(static_cast<ULONG_PTR>(0xCE473000u + id));
        g_userNotifHandles.push_back(result);
    }
    ::ReleaseSRWLockExclusive(&g_userNotifLock);
    return result;
}

BOOL WINAPI CeClearUserNotification_WCECL(HANDLE hNotification)
{
    if (!hNotification)
    {
        ::SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    ::AcquireSRWLockExclusive(&g_userNotifLock);
    for (auto it = g_userNotifHandles.begin(); it != g_userNotifHandles.end(); ++it)
    {
        if (*it == hNotification)
        {
            g_userNotifHandles.erase(it);
            break;
        }
    }
    ::ReleaseSRWLockExclusive(&g_userNotifLock);
    return TRUE;
}

BOOL WINAPI CeRunAppAtTime_WCECL(LPWSTR pwszAppName, LPSYSTEMTIME lpTime)
{
    (void)lpTime;
    if (!pwszAppName)
    {
        ::SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return TRUE;
}

BOOL WINAPI CeHandleAppNotifications_WCECL(LPWSTR pwszAppName)
{
    if (!pwszAppName)
    {
        ::SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return TRUE;
}

BOOL WINAPI CeGetUserNotificationPreferences_WCECL(HWND hWndParent, LPVOID lpNotification)
{
    (void)hWndParent;
    if (!lpNotification)
    {
        ::SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    ::SetLastError(ERROR_CANCELLED);
    return FALSE;
}

// ---------------------------------------------------------------------------
// Shell / Shortcut / HAL / Reboot / Power / Keyboard (@485..@837)
// ---------------------------------------------------------------------------
BOOL WINAPI SHGetShortcutTarget_WCECL(LPCWSTR szShortcut, LPWSTR szTarget, int cbMax)
{
    if (!szShortcut || !szShortcut[0] || !szTarget || cbMax <= 0)
    {
        ::SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    szTarget[0] = L'\0';

    const std::wstring hostPath = ResolveReadableHostPath(szShortcut);
    if (hostPath.empty())
        return FALSE;

    HANDLE hFile = ::CreateFileW(
        hostPath.c_str(),
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        NULL,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        NULL);
    if (hFile == INVALID_HANDLE_VALUE)
        return FALSE;

    char buf[4096];
    DWORD bytesRead = 0;
    BOOL readOk = ::ReadFile(hFile, buf, sizeof(buf), &bytesRead, NULL);
    ::CloseHandle(hFile);
    if (!readOk || bytesRead == 0)
        return FALSE;

    DWORD pos = 0;
    if (bytesRead >= 3 &&
        static_cast<unsigned char>(buf[0]) == 0xEF &&
        static_cast<unsigned char>(buf[1]) == 0xBB &&
        static_cast<unsigned char>(buf[2]) == 0xBF)
    {
        pos = 3;
    }

    DWORD hashPos = pos;
    while (hashPos < bytesRead && buf[hashPos] != '#')
        ++hashPos;
    if (hashPos >= bytesRead)
        return FALSE;

    DWORD start = hashPos + 1;
    DWORD end = start;
    while (end < bytesRead && buf[end] != '\r' && buf[end] != '\n' && buf[end] != '\0')
        ++end;

    while (end > start &&
           (buf[end - 1] == ' ' || buf[end - 1] == '\t' ||
            buf[end - 1] == '\r' || buf[end - 1] == '\n'))
    {
        --end;
    }

    if (end <= start)
        return FALSE;

    const int srcLen = static_cast<int>(end - start);
    UINT cp = CP_UTF8;
    DWORD flags = MB_ERR_INVALID_CHARS;
    int wlen = ::MultiByteToWideChar(cp, flags, buf + start, srcLen, NULL, 0);
    if (wlen <= 0)
    {
        cp = CP_ACP;
        flags = 0;
        wlen = ::MultiByteToWideChar(cp, flags, buf + start, srcLen, NULL, 0);
        if (wlen <= 0)
            return FALSE;
    }

    std::wstring wtarget(static_cast<size_t>(wlen), L'\0');
    if (::MultiByteToWideChar(cp, flags, buf + start, srcLen, &wtarget[0], wlen) <= 0)
        return FALSE;

    const int copyLen = (wlen < cbMax - 1) ? wlen : (cbMax - 1);
    if (copyLen > 0)
        memcpy(szTarget, wtarget.data(), static_cast<size_t>(copyLen) * sizeof(WCHAR));
    szTarget[copyLen] = L'\0';
    return TRUE;
}

void WINAPI SHShowOutOfMemory_WCECL(HWND hwndOwner, UINT grfFlags)
{
    (void)hwndOwner;
    (void)grfFlags;
    ::OutputDebugStringA("[WCECL] SHShowOutOfMemory invoked\n");
}

void WINAPI SetDaylightTime_WCECL(DWORD dst)
{
    ::InterlockedExchange(&g_wceDst, static_cast<LONG>(dst));
}

BOOL WINAPI VirtualCopy_WCECL(LPVOID lpvDest, LPVOID lpvSrc, DWORD cbSize, DWORD fdwProtect)
{
    (void)lpvDest;
    (void)lpvSrc;
    (void)cbSize;
    (void)fdwProtect;
    ::SetLastError(ERROR_ACCESS_DENIED);
    return FALSE;
}

void WINAPI SetCleanRebootFlag_WCECL(void)
{
    ::OutputDebugStringA("[WCECL] SetCleanRebootFlag invoked (no-op)\n");
}

void WINAPI BatteryNotifyOfTimeChange_WCECL(BOOL fForward, FILETIME* pftDelta)
{
    (void)fForward;
    (void)pftDelta;
}

BOOL WINAPI GetSystemPowerStatusEx_WCECL(LPVOID pstatus, BOOL fUpdate)
{
    (void)fUpdate;
    if (!pstatus)
    {
        ::SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    SYSTEM_POWER_STATUS host = {};
    if (!::GetSystemPowerStatus(&host))
        return FALSE; // Preserve the host GetLastError(); do not invent battery data.

    WCE_SYSTEM_POWER_STATUS_EX* out = static_cast<WCE_SYSTEM_POWER_STATUS_EX*>(pstatus);
    memset(out, 0, sizeof(*out));

    // Forward the six main-battery fields verbatim from the host.
    out->ACLineStatus = host.ACLineStatus;
    out->BatteryFlag = host.BatteryFlag;
    out->BatteryLifePercent = host.BatteryLifePercent;
    out->Reserved1 = 0;
    out->BatteryLifeTime = host.BatteryLifeTime;
    out->BatteryFullLifeTime = host.BatteryFullLifeTime;

    out->Reserved2 = 0;
    out->BackupBatteryFlag = 1; // BATTERY_FLAG_HIGH (never NO_BATTERY 128)
    out->BackupBatteryLifePercent = 100;
    out->Reserved3 = 0;
    out->BackupBatteryLifeTime = 0xFFFFFFFFu;
    out->BackupBatteryFullLifeTime = 0xFFFFFFFFu;
    return TRUE;
}

BOOL WINAPI PostKeybdMessage_WCECL(
    HWND hwnd,
    UINT VKey,
    UINT KeyStateFlags,
    UINT cCharacters,
    UINT* pShiftStateBuffer,
    UINT* pCharacterBuffer)
{
    if (hwnd == NULL)
    {
        hwnd = ::GetFocus();
        if (!hwnd)
            hwnd = ::GetActiveWindow();
    }
    else if (hwnd == reinterpret_cast<HWND>(static_cast<INT_PTR>(-1)))
    {
        hwnd = ::GetForegroundWindow();
    }

    if (!hwnd)
        return FALSE;

    UINT scanCode = 0;
    if (VKey != 0)
    {
        scanCode = ::MapVirtualKeyW(VKey, MAPVK_VK_TO_VSC) & 0xFFu;

        const bool isDown = (KeyStateFlags & kKeyStateDownFlag) != 0;
        const bool prevDown = (KeyStateFlags & kKeyStatePrevDownFlag) != 0;

        LPARAM keyLParam = static_cast<LPARAM>(
            1u |
            (scanCode << 16) |
            (prevDown ? (1u << 30) : 0u) |
            (!isDown ? ((1u << 30) | (1u << 31)) : 0u));

        ::PostMessageW(
            hwnd,
            isDown ? WM_KEYDOWN : WM_KEYUP,
            static_cast<WPARAM>(VKey),
            keyLParam);
    }

    const LPARAM charLParam = static_cast<LPARAM>(1u | (scanCode << 16));
    for (UINT i = 0; i < cCharacters; ++i)
    {
        if (!pCharacterBuffer || pCharacterBuffer[i] == 0)
            continue;

        const UINT shiftFlags = pShiftStateBuffer ? pShiftStateBuffer[i] : KeyStateFlags;
        if ((shiftFlags & kKeyShiftNoCharacterFlag) != 0)
            continue;

        // When pShiftStateBuffer is absent the caller supplies KeyStateFlags:
        // 0x0020 is KeyStateDeadFlag there, while in a shift-state buffer
        // 0x0020 means KeyShiftAltFlag. 0x20000 is KeyShiftDeadFlag in both.
        const bool dead = pShiftStateBuffer
            ? ((shiftFlags & kKeyShiftDeadFlag) != 0)
            : ((shiftFlags & (kKeyShiftDeadFlag | kKeyStateDeadFlag)) != 0);

        ::PostMessageW(
            hwnd,
            dead ? WM_DEADCHAR : WM_CHAR,
            static_cast<WPARAM>(pCharacterBuffer[i]),
            charLParam);
    }
    return TRUE;
}

void WINAPI SystemIdleTimerReset_WCECL(void)
{
    ::SetThreadExecutionState(ES_SYSTEM_REQUIRED | ES_DISPLAY_REQUIRED);
}

// ---------------------------------------------------------------------------
// CRT exports (@1017, @1119, @1133, @1187, @1409)
// ---------------------------------------------------------------------------
void __cdecl _fpreset_WCECL(void)
{
    ::_fpreset();
}

int __cdecl _fcloseall_WCECL(void)
{
    WceclClearStdioFileTracking();
    return ::_fcloseall();
}

int __cdecl wscanf_WCECL(const wchar_t* fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int r = ::vwscanf(fmt, ap);
    va_end(ap);
    return r;
}

int __cdecl _setmode_WCECL(int fd, int mode)
{
    if (fd >= 0 && fd <= 2)
        return ::_setmode(fd, mode);

    int mappedStdFd = -1;
    if (TryMapPseudoHandleToStdFd(fd, mappedStdFd))
        return ::_setmode(mappedStdFd, mode);

    const bool validMode =
        (mode == 0x4000) ||  // _O_TEXT
        (mode == 0x8000) ||  // _O_BINARY
        (mode == 0x10000) || // _O_WTEXT
        (mode == 0x20000) || // _O_U16TEXT
        (mode == 0x40000);   // _O_U8TEXT
    if (!validMode)
    {
        errno = EINVAL;
        return -1;
    }

    // WinCE _fileno returns a Win32 HANDLE, not a CRT fd. Only call the
    // host _setmode with a real host CRT fd recovered from the tracking
    // table; never pass a raw HANDLE value to it.
    int hostFd = -1;
    if (WceclLookupStdioFd(
            reinterpret_cast<HANDLE>(static_cast<intptr_t>(fd)), &hostFd))
        return ::_setmode(hostFd, mode);

    return 0x8000; // _O_BINARY (untracked handle: compatibility fallback)
}

char* __cdecl _strdup_WCECL(const char* s)
{
    return s ? ::_strdup(s) : NULL;
}

// ---------------------------------------------------------------------------
// Random seed, AllKeys, Version Info, Exception/Power/GDI/MM (@1443..@1798)
// ---------------------------------------------------------------------------
UINT64 WINAPI CeGetRandomSeed_WCECL(void)
{
    UINT64 seed = 0;
    HCRYPTPROV hProv = 0;
    if (::CryptAcquireContextW(&hProv, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT))
    {
        BOOL ok = ::CryptGenRandom(hProv, sizeof(seed), reinterpret_cast<BYTE*>(&seed));
        ::CryptReleaseContext(hProv, 0);
        if (ok)
            return seed;
    }

    seed = ::GetTickCount64() ^ static_cast<UINT64>(reinterpret_cast<ULONG_PTR>(&seed));
    return seed;
}

BOOL WINAPI AllKeys_WCECL(BOOL bEnable)
{
    ::InterlockedExchange(&g_allKeys, bEnable ? 1L : 0L);
    return TRUE;
}

BOOL WINAPI VerQueryValueW_WCECL(
    LPCVOID pBlock,
    LPCWSTR lpSubBlock,
    LPVOID* lplpBuffer,
    PUINT puLen)
{
    return ::VerQueryValueW(pBlock, lpSubBlock, lplpBuffer, puLen);
}

BOOL WINAPI GetFileVersionInfoW_WCECL(
    LPCWSTR lptstrFilename,
    DWORD dwHandle,
    DWORD dwLen,
    LPVOID lpData)
{
    if (!lptstrFilename || !lptstrFilename[0])
    {
        ::SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    const std::wstring resolved = ResolveReadableHostPath(lptstrFilename);
    return ::GetFileVersionInfoW(resolved.c_str(), dwHandle, dwLen, lpData);
}

DWORD WINAPI GetFileVersionInfoSizeW_WCECL(
    LPCWSTR lptstrFilename,
    LPDWORD lpdwHandle)
{
    if (!lptstrFilename || !lptstrFilename[0])
    {
        if (lpdwHandle)
            *lpdwHandle = 0;
        ::SetLastError(ERROR_INVALID_PARAMETER);
        return 0;
    }
    const std::wstring resolved = ResolveReadableHostPath(lptstrFilename);
    return ::GetFileVersionInfoSizeW(resolved.c_str(), lpdwHandle);
}

void __cdecl ThreadExceptionExit_WCECL(void)
{
    ::OutputDebugStringA("[WCECL] ThreadExceptionExit invoked -> ExitThread(1)\n");
    ::ExitThread(1);
}

EXCEPTION_DISPOSITION __cdecl __CxxFrameHandler_WCECL(
    void* pExcept,
    void* pRN,
    void* pContext,
    void* pDC)
{
    (void)pExcept;
    (void)pRN;
    (void)pContext;
    (void)pDC;
    return ExceptionContinueSearch;
}

DWORD WINAPI SetSystemPowerState_WCECL(
    LPCWSTR psState,
    DWORD StateFlags,
    DWORD Options)
{
    (void)psState;
    (void)Options;
    if ((StateFlags & (0x00010000u | 0x02000000u)) != 0)
        ::SetThreadExecutionState(ES_SYSTEM_REQUIRED | ES_DISPLAY_REQUIRED);
    return ERROR_SUCCESS;
}

MMRESULT WINAPI mixerOpen_WCECL(
    LPHMIXER phmx,
    UINT uMxId,
    DWORD_PTR dwCallback,
    DWORD_PTR dwInstance,
    DWORD fdwOpen)
{
    return ::mixerOpen(phmx, uMxId, dwCallback, dwInstance, fdwOpen);
}

HRGN WINAPI ExtCreateRegion_WCECL(
    const XFORM* lpx,
    DWORD nCount,
    const RGNDATA* lpData)
{
    return ::ExtCreateRegion(lpx, nCount, lpData);
}

void* __cdecl new_nothrow_WCECL(size_t sz, const void* nothrowTag)
{
    (void)nothrowTag;
    return ::calloc(1, sz ? sz : 1);
}

extern const unsigned char wcecl_std_nothrow = 0;

void __cdecl wcecl_std_Xlen(void)
{
    ::OutputDebugStringA("[WCECL] std::_Xlen invoked\n");
    ::RaiseException(0xE06D7363u, EXCEPTION_NONCONTINUABLE, 0, NULL);
}

void __cdecl wcecl_std_Xran(void)
{
    ::OutputDebugStringA("[WCECL] std::_Xran invoked\n");
    ::RaiseException(0xE06D7363u, EXCEPTION_NONCONTINUABLE, 0, NULL);
}

LONG WINAPI SetBitmapBits_WCECL(HBITMAP hbm, DWORD cb, const VOID* pvBits)
{
    return WceSetBitmapBits(hbm, cb, pvBits);
}

BOOL WINAPI CeGetFileNotificationInfo_WCECL(
    HANDLE h,
    DWORD dwFlags,
    LPVOID lpBuffer,
    DWORD nBufferLength,
    LPDWORD lpBytesReturned,
    LPDWORD lpBytesAvailable)
{
    (void)dwFlags;
    if (!h || h == INVALID_HANDLE_VALUE)
    {
        ::SetLastError(ERROR_INVALID_HANDLE);
        return FALSE;
    }

    if (lpBytesReturned)
        *lpBytesReturned = 0;
    if (lpBytesAvailable)
        *lpBytesAvailable = 0;

    if (lpBuffer == NULL && nBufferLength == 0)
        return TRUE;

    ::SetLastError(ERROR_NO_MORE_ITEMS);
    return FALSE;
}

} // extern "C"
