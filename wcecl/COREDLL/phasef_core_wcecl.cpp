// phasef_core_wcecl.cpp : Phase F COREDLL Tier 1 + Tier 2 Win32 / GDI / User / NLS / CRT exports
// Verified against WinCE 6.0 ARM ROM (wince6_arm_NK.bin) & docviewer.exe / W97READER.dll diagnostics.

#include "stdafx.h"
#include "wce_device_config.h"
#include "wce_path.h"
#include "wce_vfs.h"
#include <ctype.h>
#include <float.h>
#include <math.h>
#include <mmsystem.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unordered_map>

static inline HANDLE NormalizeWceThreadHandleF(HANDLE hThread)
{
    return (hThread == (HANDLE)0x41) ? ::GetCurrentThread() : hThread;
}

// ---------------------------------------------------------------------------
// WinCE thread-priority round-trip table (file-local)
//
// CeSetThreadPriority maps 256 CE levels down to 7 Win32 levels, so the host
// Win32 priority alone cannot recover CE levels 0..247 (or 254).  Remember the
// original CE level per host thread ID and replay it from CeGetThreadPriority
// while the host priority is unchanged.  If an external caller changes the
// host priority, the ceiling mapping below reports it instead.
// ---------------------------------------------------------------------------
struct WceThreadPrioEntry
{
    int cePrio;
    int win32Prio;
};

static SRWLOCK g_wceThreadPrioLock = SRWLOCK_INIT;
static std::unordered_map<DWORD, WceThreadPrioEntry>* g_wceThreadPrioMap = nullptr;

// ---------------------------------------------------------------------------
// KernelIoControl host-information helpers (file-local)
//
// The guest is an ARM32 WOW64 process on Windows 11 ARM, so HKLM\SOFTWARE is
// redirected to the 32-bit view by default.  Prefer KEY_WOW64_64KEY and fall
// back to plain KEY_READ for callers/keys where the flag is not accepted.
// ---------------------------------------------------------------------------
static const BYTE kWceFallbackUuid[16] = {
    0x43, 0x45, 0x43, 0x57, 0x2D, 0x4C, 0x52, 0x41,
    0x4D, 0x4E, 0x54, 0x30, 0x30, 0x30, 0x30, 0x31
};

static LONG WceOpenHostRegistryKey(HKEY root, LPCWSTR subKey, PHKEY outKey)
{
    LONG result = ::RegOpenKeyExW(root, subKey, 0, KEY_READ | KEY_WOW64_64KEY, outKey);
    if (result != ERROR_SUCCESS)
        result = ::RegOpenKeyExW(root, subKey, 0, KEY_READ, outKey);
    return result;
}

static bool WceReadRegistryString(HKEY key, LPCWSTR valueName, std::wstring& value)
{
    DWORD type = 0;
    DWORD bytes = 0;
    LONG result = ::RegQueryValueExW(key, valueName, NULL, &type, NULL, &bytes);
    if (result != ERROR_SUCCESS || (type != REG_SZ && type != REG_EXPAND_SZ) || bytes < sizeof(WCHAR))
        return false;
    if (bytes > 64u * 1024u)
        return false;

    std::wstring buffer;
    buffer.resize(static_cast<size_t>(bytes / sizeof(WCHAR)) + 1);
    DWORD returned = bytes;
    result = ::RegQueryValueExW(
        key, valueName, NULL, &type,
        reinterpret_cast<LPBYTE>(&buffer[0]), &returned);
    if (result != ERROR_SUCCESS)
        return false;

    buffer.resize(static_cast<size_t>(returned / sizeof(WCHAR)));
    while (!buffer.empty() && buffer.back() == L'\0')
        buffer.pop_back();
    while (!buffer.empty() && (buffer.back() == L' ' || buffer.back() == L'\t'))
        buffer.pop_back();
    if (buffer.empty())
        return false;

    value.swap(buffer);
    return true;
}

static bool WceReadRegistryDword(HKEY key, LPCWSTR valueName, DWORD& value)
{
    DWORD type = 0;
    DWORD data = 0;
    DWORD bytes = sizeof(data);
    LONG result = ::RegQueryValueExW(
        key, valueName, NULL, &type,
        reinterpret_cast<LPBYTE>(&data), &bytes);
    if (result != ERROR_SUCCESS || type != REG_DWORD || bytes != sizeof(DWORD))
        return false;
    value = data;
    return true;
}

static int WceHexDigit(wchar_t c)
{
    if (c >= L'0' && c <= L'9')
        return static_cast<int>(c - L'0');
    if (c >= L'a' && c <= L'f')
        return static_cast<int>(c - L'a') + 10;
    if (c >= L'A' && c <= L'F')
        return static_cast<int>(c - L'A') + 10;
    return -1;
}

// "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx" -> Win32 GUID memory layout:
// Data1/Data2/Data3 little-endian, Data4 copied verbatim.
static bool WceParseMachineGuid(const wchar_t* text, BYTE outUuid[16])
{
    if (!text)
        return false;

    size_t length = 0;
    while (length < 37 && text[length] != L'\0')
        ++length;
    if (length != 36)
        return false;

    BYTE raw[16] = {};
    size_t nibbleCount = 0;
    for (size_t i = 0; i < 36; ++i)
    {
        const wchar_t c = text[i];
        if (i == 8 || i == 13 || i == 18 || i == 23)
        {
            if (c != L'-')
                return false;
            continue;
        }

        const int nibble = WceHexDigit(c);
        if (nibble < 0 || nibbleCount >= 32)
            return false;

        const size_t byteIndex = nibbleCount / 2;
        if ((nibbleCount & 1u) != 0)
            raw[byteIndex] = static_cast<BYTE>(raw[byteIndex] | nibble);
        else
            raw[byteIndex] = static_cast<BYTE>(nibble << 4);
        ++nibbleCount;
    }
    if (nibbleCount != 32)
        return false;

    outUuid[0] = raw[3];
    outUuid[1] = raw[2];
    outUuid[2] = raw[1];
    outUuid[3] = raw[0];
    outUuid[4] = raw[5];
    outUuid[5] = raw[4];
    outUuid[6] = raw[7];
    outUuid[7] = raw[6];
    for (size_t i = 8; i < 16; ++i)
        outUuid[i] = raw[i];
    return true;
}

static bool WceReadHostUuid(BYTE outUuid[16])
{
    HKEY key = NULL;
    if (WceOpenHostRegistryKey(
            HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Cryptography", &key) != ERROR_SUCCESS)
        return false;

    std::wstring machineGuid;
    const bool read = WceReadRegistryString(key, L"MachineGuid", machineGuid);
    ::RegCloseKey(key);

    return read && WceParseMachineGuid(machineGuid.c_str(), outUuid);
}

static bool WceUuidIsZero(const BYTE uuid[16])
{
    for (size_t i = 0; i < 16; ++i)
    {
        if (uuid[i] != 0)
            return false;
    }
    return true;
}

struct WceHostProcessor
{
    std::wstring name;
    std::wstring vendor;
    std::wstring identifier;
    DWORD mhz;
};

static void WceReadHostProcessorInfo(WceHostProcessor& info)
{
    info.mhz = 0;
    HKEY key = NULL;
    if (WceOpenHostRegistryKey(
            HKEY_LOCAL_MACHINE,
            L"HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0",
            &key) != ERROR_SUCCESS)
        return;

    WceReadRegistryString(key, L"ProcessorNameString", info.name);
    WceReadRegistryString(key, L"VendorIdentifier", info.vendor);
    WceReadRegistryString(key, L"Identifier", info.identifier);
    WceReadRegistryDword(key, L"~MHz", info.mhz);
    ::RegCloseKey(key);
}

// GETRAWFRAMEBUFFER uses the 32-bit WinCE ABI, not desktop display-driver data.
struct WceRawFrameBufferInfo
{
    WORD wFormat;
    WORD wBPP;
    VOID* pFramePointer;
    int cxStride;
    int cyStride;
    int cxPixels;
    int cyPixels;
};
// Two WORDs, one ARM32 pointer and four ints occupy 24 bytes (not 28).
static_assert(sizeof(WceRawFrameBufferInfo) == 24, "WinCE raw framebuffer ABI");

static const int kWceGetRawFrameBuffer = 0x00020001;
static const WORD kWceFormat565 = 1;
static SRWLOCK g_rfbLock = SRWLOCK_INIT;

struct WceRawFrameBuffer
{
    HDC memDC = NULL;
    HBITMAP dib = NULL;
    HGDIOBJ oldBitmap = NULL;
    void* bits = NULL;
    int width = 0;
    int height = 0;
    int stride = 0;
    HWND targetHwnd = NULL;
    UINT_PTR timerId = 0;
    DWORD lastHash = 0;
    int lastPresentWidth = 0;
    int lastPresentHeight = 0;

    // Global destruction runs under the loader lock. The OS reclaims these
    // process resources at exit; never enter User32/GDI or wait on threads here.
    // Explicit surface replacement below still releases the previous surface.
    ~WceRawFrameBuffer() = default;
};
static WceRawFrameBuffer g_rfb;

// Read every pixel (including isolated writes), without copying the framebuffer.
// Guest writers deliberately access the returned pointer without taking our lock.
static DWORD RfbPixelHashLocked()
{
    __atomic_thread_fence(__ATOMIC_ACQUIRE);
    const uint32_t* pixels = static_cast<const uint32_t*>(g_rfb.bits);
    const size_t count = static_cast<size_t>(g_rfb.stride) * g_rfb.height / sizeof(DWORD);
    uint32_t h0 = 2166136261u, h1 = 2166136261u;
    uint32_t h2 = 2166136261u, h3 = 2166136261u;
    size_t i = 0;
    for (; count - i >= 4; i += 4)
    {
        h0 = (h0 ^ pixels[i]) * 16777619u;
        h1 = (h1 ^ pixels[i + 1]) * 16777619u;
        h2 = (h2 ^ pixels[i + 2]) * 16777619u;
        h3 = (h3 ^ pixels[i + 3]) * 16777619u;
    }
    // Mix in lane order, rather than XORing lanes together (equal changes in
    // two lanes must not systematically cancel one another).
    uint32_t hash = (2166136261u ^ h0) * 16777619u;
    hash = (hash ^ h1) * 16777619u;
    hash = (hash ^ h2) * 16777619u;
    hash = (hash ^ h3) * 16777619u;
    for (; i < count; ++i)
        hash = (hash ^ pixels[i]) * 16777619u;
    // All pixels and stride padding participate. As with the old 32-bit hash,
    // arbitrary multi-pixel changes can collide; this is not a coherent snapshot
    // of guest writers, which intentionally do not acquire g_rfbLock.
    return hash;
}

static void CALLBACK RfbPresentTimerProc(HWND hwnd, UINT, UINT_PTR timerId, DWORD)
{
    ::AcquireSRWLockExclusive(&g_rfbLock);
    // Ignore stale WM_TIMER messages after a target change.
    if (hwnd != g_rfb.targetHwnd || timerId != g_rfb.timerId)
    {
        ::ReleaseSRWLockExclusive(&g_rfbLock);
        return;
    }
    if (!::IsWindow(hwnd))
    {
        ::KillTimer(hwnd, timerId);
        g_rfb.timerId = 0;
        g_rfb.targetHwnd = NULL;
    }
    else if (g_rfb.bits)
    {
        const DWORD hash = RfbPixelHashLocked();
        int vw = 0, vh = 0;
        RECT client = {};
        const bool virtualScreen = WceGetVirtualScreenSize(&vw, &vh) &&
            ::GetClientRect(hwnd, &client) && client.right > 0 && client.bottom > 0;
        const int destWidth = virtualScreen ? client.right : g_rfb.width;
        const int destHeight = virtualScreen ? client.bottom : g_rfb.height;
        if (hash != g_rfb.lastHash || (virtualScreen &&
            (destWidth != g_rfb.lastPresentWidth || destHeight != g_rfb.lastPresentHeight)))
        {
            HDC dst = ::GetDC(hwnd);
            if (dst)
            {
                // A virtual framebuffer can be larger than the host work area.
                // Fit the complete frame into the client instead of clipping it.
                BOOL presented = FALSE;
                if (virtualScreen && (destWidth != g_rfb.width || destHeight != g_rfb.height))
                {
                    const int oldMode = ::SetStretchBltMode(dst, COLORONCOLOR);
                    presented = ::StretchBlt(dst, 0, 0, destWidth, destHeight,
                        g_rfb.memDC, 0, 0, g_rfb.width, g_rfb.height, SRCCOPY);
                    if (oldMode) ::SetStretchBltMode(dst, oldMode);
                }
                else
                    presented = ::BitBlt(dst, 0, 0, g_rfb.width, g_rfb.height,
                        g_rfb.memDC, 0, 0, SRCCOPY);
                if (presented)
                {
                    ::GdiFlush();
                    g_rfb.lastHash = hash;
                    g_rfb.lastPresentWidth = destWidth;
                    g_rfb.lastPresentHeight = destHeight;
                }
                ::ReleaseDC(hwnd, dst);
            }
        }
    }
    ::ReleaseSRWLockExclusive(&g_rfbLock);
}

static bool RfbCreateSurfaceLocked(int width, int height)
{
    if (g_rfb.bits && g_rfb.width == width && g_rfb.height == height)
        return true;

    struct {
        BITMAPINFOHEADER header;
        DWORD masks[3];
    } bmi = {};
    bmi.header.biSize = sizeof(BITMAPINFOHEADER);
    bmi.header.biWidth = width;
    bmi.header.biHeight = -height;
    bmi.header.biPlanes = 1;
    bmi.header.biBitCount = 16;
    bmi.header.biCompression = BI_BITFIELDS;
    const int stride = (width * 2 + 3) & ~3;
    bmi.header.biSizeImage = stride * height;
    bmi.masks[0] = 0xF800;
    bmi.masks[1] = 0x07E0;
    bmi.masks[2] = 0x001F;

    // A DC created with NULL would become invalid when its creating thread exits.
    HDC screenDC = ::GetDC(NULL);
    HDC memDC = screenDC ? ::CreateCompatibleDC(screenDC) : NULL;
    void* bits = NULL;
    HBITMAP dib = ::CreateDIBSection(screenDC, reinterpret_cast<const BITMAPINFO*>(&bmi),
                                   DIB_RGB_COLORS, &bits, NULL, 0);
    if (screenDC) ::ReleaseDC(NULL, screenDC);
    HGDIOBJ oldBitmap = memDC && dib ? ::SelectObject(memDC, dib) : NULL;
    if (!memDC || !dib || !bits || !oldBitmap || oldBitmap == HGDI_ERROR)
    {
        if (memDC) ::DeleteDC(memDC);
        if (dib) ::DeleteObject(dib);
        return false;
    }

    if (g_rfb.memDC && g_rfb.oldBitmap)
        ::SelectObject(g_rfb.memDC, g_rfb.oldBitmap);
    if (g_rfb.memDC) ::DeleteDC(g_rfb.memDC);
    if (g_rfb.dib) ::DeleteObject(g_rfb.dib);
    g_rfb.memDC = memDC;
    g_rfb.dib = dib;
    g_rfb.oldBitmap = oldBitmap;
    g_rfb.bits = bits;
    g_rfb.width = width;
    g_rfb.height = height;
    g_rfb.stride = stride;
    g_rfb.lastPresentWidth = 0;
    g_rfb.lastPresentHeight = 0;
    memset(bits, 0, static_cast<size_t>(stride) * height);
    g_rfb.lastHash = RfbPixelHashLocked();
    return true;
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
    if (nEscape == QUERYESCSUPPORT && cbInput >= static_cast<int>(sizeof(int)) && lpszInData)
    {
        int queried = 0;
        memcpy(&queried, lpszInData, sizeof(int));
        if (queried == kWceGetRawFrameBuffer)
            return 1;
    }
    if (nEscape == kWceGetRawFrameBuffer)
    {
        if (!lpszOutData || cbOutput < static_cast<int>(sizeof(WceRawFrameBufferInfo)))
        {
            ::SetLastError(ERROR_INVALID_PARAMETER);
            return 0;
        }

        HWND hwnd = hdc ? ::WindowFromDC(hdc) : NULL;
        int width = 0;
        int height = 0;
        // GETRAWFRAMEBUFFER must describe the emulated display, not the host
        // window: a guest that asked for an explicit virtual screen draws in
        // those coordinates.  Without an explicit size, preserve the previous
        // target-window/DC sizing heuristic.
        const bool virtualScreen = WceGetVirtualScreenSize(&width, &height);
        if (!virtualScreen)
        {
            width = hdc ? ::GetDeviceCaps(hdc, HORZRES) : 0;
            height = hdc ? ::GetDeviceCaps(hdc, VERTRES) : 0;
            RECT rc = {};
            if (hwnd && ::IsWindow(hwnd) && ::GetClientRect(hwnd, &rc) &&
                rc.right - rc.left >= 16 && rc.bottom - rc.top >= 16)
            {
                width = rc.right - rc.left;
                height = rc.bottom - rc.top;
            }
        }
        if (width < 16) width = 240;
        if (height < 16) height = 320;
        if (width > 4096) width = 4096;
        if (height > 4096) height = 4096;
        if (!virtualScreen && (width & 1)) ++width;

        ::AcquireSRWLockExclusive(&g_rfbLock);
        if (!RfbCreateSurfaceLocked(width, height))
        {
            ::ReleaseSRWLockExclusive(&g_rfbLock);
            ::SetLastError(ERROR_NOT_ENOUGH_MEMORY);
            return 0;
        }
        if (hwnd && ::IsWindow(hwnd))
        {
            if (g_rfb.targetHwnd != hwnd)
            {
                if (g_rfb.timerId)
                    ::KillTimer(g_rfb.targetHwnd, g_rfb.timerId);
                g_rfb.timerId = 0;
                // A new target establishes a probe-only baseline. Re-querying
                // the same surface must not hide writes awaiting presentation.
                g_rfb.lastHash = RfbPixelHashLocked();
            }
            g_rfb.targetHwnd = hwnd;
            if (!g_rfb.timerId)
            {
                const UINT_PTR id = reinterpret_cast<UINT_PTR>(&g_rfb);
                g_rfb.timerId = ::SetTimer(hwnd, id, 33, RfbPresentTimerProc);
                if (!g_rfb.timerId)
                {
                    const DWORD error = ::GetLastError();
                    ::ReleaseSRWLockExclusive(&g_rfbLock);
                    ::SetLastError(error ? error : ERROR_NOT_ENOUGH_MEMORY);
                    return 0;
                }
            }
        }
        WceRawFrameBufferInfo info = {};
        info.wFormat = kWceFormat565;
        info.wBPP = 16;
        info.pFramePointer = g_rfb.bits;
        info.cxStride = 2;
        info.cyStride = g_rfb.stride;
        info.cxPixels = width;
        info.cyPixels = height;
        memcpy(lpszOutData, &info, sizeof(info));
        ::ReleaseSRWLockExclusive(&g_rfbLock);
        return 1;
    }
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

    // IOCTL_HAL_GET_UUID (0x01010034): 16-byte host MachineGuid UUID
    if (dwIoControlCode == 0x01010034u)
    {
        if (!lpOutBuf || nOutBufSize < 16u)
        {
            SetLastError(ERROR_INSUFFICIENT_BUFFER);
            return FALSE;
        }
        BYTE uuid[16];
        if (!WceReadHostUuid(uuid) || WceUuidIsZero(uuid))
            memcpy(uuid, kWceFallbackUuid, sizeof(uuid));

        memcpy(lpOutBuf, uuid, sizeof(uuid));
        if (lpBytesReturned)
            *lpBytesReturned = sizeof(uuid);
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

        BYTE uuid[16];
        if (WceReadHostUuid(uuid) && !WceUuidIsZero(uuid))
            memcpy(id.presetId, uuid, sizeof(id.presetId));
        else
            memcpy(id.presetId, "WCECL001", sizeof(id.presetId));

        WCHAR computerName[MAX_COMPUTERNAME_LENGTH + 1] = {};
        DWORD computerNameLength = MAX_COMPUTERNAME_LENGTH + 1;
        if (::GetComputerNameW(computerName, &computerNameLength) && computerNameLength > 0)
        {
            memset(id.platformId, ' ', sizeof(id.platformId));
            for (DWORD i = 0; i < 8 && i < computerNameLength; ++i)
            {
                const WCHAR c = computerName[i];
                id.platformId[i] = (c >= 0x20 && c <= 0x7E)
                    ? static_cast<BYTE>(c)
                    : static_cast<BYTE>('_');
            }
        }
        else
        {
            memcpy(id.platformId, "ARMNT001", sizeof(id.platformId));
        }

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
        WceHostProcessor host;
        WceReadHostProcessorInfo(host);

        WceProcessorInfo pi = {};
        pi.wVersion = 1;
        wcsncpy_s(pi.szProcessCore, 40, L"ARM", _TRUNCATE);
        wcsncpy_s(
            pi.szProcessorName, 40,
            host.name.empty() ? L"ARMv7-ARMNT" : host.name.c_str(), _TRUNCATE);
        wcsncpy_s(
            pi.szVendor, 100,
            host.vendor.empty() ? L"WCECL" : host.vendor.c_str(), _TRUNCATE);
        if (!host.identifier.empty())
            wcsncpy_s(pi.szCatalogNumber, 100, host.identifier.c_str(), _TRUNCATE);
        pi.dwInstructionSet = 0x00020004u; // PROCESSOR_ARM_V4I_INSTRUCTION

        if (host.mhz == 0)
        {
            pi.dwClockSpeed = 1000000000u;
        }
        else
        {
            const unsigned long long hz = static_cast<unsigned long long>(host.mhz) * 1000000ULL;
            pi.dwClockSpeed = hz > 0xFFFFFFFFull
                ? 0xFFFFFFFFu
                : static_cast<DWORD>(hz);
        }

        SYSTEM_INFO si = {};
        ::GetNativeSystemInfo(&si);
        pi.wCoreRevision = si.wProcessorLevel;
        pi.wProcessorRevision = si.wProcessorRevision;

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

    const HANDLE hNative = NormalizeWceThreadHandleF(hThread);
    if (!::SetThreadPriority(hNative, win32Prio))
        return FALSE;

    // Remember the CE level so CeGetThreadPriority can round-trip 0..247/254.
    const DWORD threadId = ::GetThreadId(hNative);
    if (threadId != 0)
    {
        ::AcquireSRWLockExclusive(&g_wceThreadPrioLock);
        if (!g_wceThreadPrioMap)
            g_wceThreadPrioMap = new std::unordered_map<DWORD, WceThreadPrioEntry>();
        WceThreadPrioEntry entry = { nPriority, win32Prio };
        (*g_wceThreadPrioMap)[threadId] = entry;
        ::ReleaseSRWLockExclusive(&g_wceThreadPrioLock);
    }
    return TRUE;
}

int WINAPI CeGetThreadPriority_WCECL(HANDLE hThread)
{
    const HANDLE hNative = NormalizeWceThreadHandleF(hThread);
    const int hostPrio = ::GetThreadPriority(hNative);
    if (hostPrio == THREAD_PRIORITY_ERROR_RETURN)
        return THREAD_PRIORITY_ERROR_RETURN;

    // Return the original CE level when it still maps to the host priority
    // we recorded; this makes 0..247 (and 254) round-trip cleanly.
    const DWORD threadId = ::GetThreadId(hNative);
    if (threadId != 0)
    {
        int cePrio = -1;
        ::AcquireSRWLockShared(&g_wceThreadPrioLock);
        if (g_wceThreadPrioMap)
        {
            const auto it = g_wceThreadPrioMap->find(threadId);
            if (it != g_wceThreadPrioMap->end() && it->second.win32Prio == hostPrio)
                cePrio = it->second.cePrio;
        }
        ::ReleaseSRWLockShared(&g_wceThreadPrioLock);
        if (cePrio >= 0)
            return cePrio;
    }

    // No usable record (or the host priority was changed externally): map the
    // host level back to the 248..255 CE range.
    if (hostPrio >= THREAD_PRIORITY_TIME_CRITICAL) return 248;
    if (hostPrio >= THREAD_PRIORITY_HIGHEST)       return 249;
    if (hostPrio >= THREAD_PRIORITY_ABOVE_NORMAL)  return 250;
    if (hostPrio >= THREAD_PRIORITY_NORMAL)        return 251;
    if (hostPrio >= THREAD_PRIORITY_BELOW_NORMAL)  return 252;
    if (hostPrio >= THREAD_PRIORITY_LOWEST)        return 253;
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
