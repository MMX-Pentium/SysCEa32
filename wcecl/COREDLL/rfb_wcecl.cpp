// rfb_wcecl.cpp : WinCE GETRAWFRAMEBUFFER / ExtEscape emulation
// (16-bpp RGB565 surface presented to the target window on a 33 ms timer).

#include "stdafx.h"
#include "wce_device_config.h"
#include <stdint.h>
#include <string.h>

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

} // extern "C"
