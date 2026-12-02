// Native ARMNT WinCE gx.dll (GAPI - Game API) compatibility shim.
// Real Pocket PC gx.dll accesses hardware LCD framebuffers via WinCE display
// driver escapes and cannot run on desktop Windows 11. This shim provides a
// live 16-bit RGB565 DIBSection framebuffer (with BitBlt on GXEndDraw) and
// desktop keyboard mapping for GXGetDefaultKeys, exported under both exact
// Pocket PC C++ mangled names and plain C names via A32 veneers.

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <string.h>

#ifndef GX_FULLSCREEN
#define GX_FULLSCREEN    0x01
#define GX_NORMALKEYS    0x02
#define GX_LANDSCAPEKEYS 0x03
#endif

#ifndef kfDirect
#define kfLandscape      0x08
#define kfPalette        0x10
#define kfDirect         0x20
#define kfDirect555      0x40
#define kfDirect565      0x80
#define kfDirect888      0x100
#define kfDirect444      0x200
#define kfDirectInverted 0x400
#endif

struct GXDisplayProperties {
    DWORD cxWidth;
    DWORD cyHeight;
    LONG  cbxPitch;
    LONG  cbyPitch;
    LONG  cBPP;
    DWORD ffFormat;
};
static_assert(sizeof(GXDisplayProperties) == 24, "GXDisplayProperties must be 24 bytes");

struct GXKeyList {
    SHORT vkUp;
    POINT ptUp;
    SHORT vkDown;
    POINT ptDown;
    SHORT vkLeft;
    POINT ptLeft;
    SHORT vkRight;
    POINT ptRight;
    SHORT vkA;
    POINT ptA;
    SHORT vkB;
    POINT ptB;
    SHORT vkC;
    POINT ptC;
    SHORT vkStart;
    POINT ptStart;
};
static_assert(sizeof(GXKeyList) == 96, "GXKeyList must be 96 bytes");

struct GxState {
    CRITICAL_SECTION cs;
    BOOL    csInit;
    BOOL    displayOpen;
    BOOL    inputOpen;
    BOOL    suspended;
    BOOL    inDraw;
    HWND    hwnd;
    DWORD   flags;
    DWORD   width;
    DWORD   height;
    DWORD   vpTop;
    DWORD   vpHeight;
    HDC     memDC;
    HBITMAP hDib;
    HGDIOBJ oldBmp;
    void*   pixels;
};

static GxState g_gx = {};

static void EnsureGxLock()
{
    if (!g_gx.csInit)
    {
        InitializeCriticalSection(&g_gx.cs);
        g_gx.csInit = TRUE;
    }
}

static void DestroySurfaceLocked()
{
    if (g_gx.memDC)
    {
        if (g_gx.oldBmp)
        {
            SelectObject(g_gx.memDC, g_gx.oldBmp);
            g_gx.oldBmp = NULL;
        }
        DeleteDC(g_gx.memDC);
        g_gx.memDC = NULL;
    }
    if (g_gx.hDib)
    {
        DeleteObject(g_gx.hDib);
        g_gx.hDib = NULL;
    }
    g_gx.pixels = NULL;
}

static BOOL CreateRgb565SurfaceLocked(DWORD width, DWORD height)
{
    DestroySurfaceLocked();

    if (width < 16) width = 240;
    if (height < 16) height = 320;
    // Keep stride 4-byte aligned so cbyPitch == width * 2 matches DIBSection row stride.
    if (width & 1u) width += 1u;

    struct {
        BITMAPINFOHEADER bmiHeader;
        DWORD masks[3];
    } bmi = {};

    bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth = static_cast<LONG>(width);
    bmi.bmiHeader.biHeight = -static_cast<LONG>(height); // top-down
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 16;
    bmi.bmiHeader.biCompression = BI_BITFIELDS;
    bmi.bmiHeader.biSizeImage = width * height * 2;
    bmi.masks[0] = 0xF800u; // R (5 bits)
    bmi.masks[1] = 0x07E0u; // G (6 bits)
    bmi.masks[2] = 0x001Fu; // B (5 bits)

    HDC screenDC = GetDC(g_gx.hwnd);
    HDC memDC = CreateCompatibleDC(screenDC);
    void* bits = NULL;
    HBITMAP hDib = CreateDIBSection(
        screenDC,
        reinterpret_cast<const BITMAPINFO*>(&bmi),
        DIB_RGB_COLORS,
        &bits,
        NULL,
        0);
    if (screenDC)
        ReleaseDC(g_gx.hwnd, screenDC);

    if (!memDC || !hDib || !bits)
    {
        if (hDib) DeleteObject(hDib);
        if (memDC) DeleteDC(memDC);
        return FALSE;
    }

    g_gx.memDC = memDC;
    g_gx.hDib = hDib;
    g_gx.oldBmp = SelectObject(memDC, hDib);
    g_gx.pixels = bits;
    g_gx.width = width;
    g_gx.height = height;
    g_gx.vpTop = 0;
    g_gx.vpHeight = height;
    memset(bits, 0, static_cast<size_t>(width) * height * 2);
    return TRUE;
}

BOOL APIENTRY DllMain(HMODULE hModule, DWORD reason, LPVOID reserved)
{
    (void)hModule;
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH)
    {
        EnsureGxLock();
    }
    else if (reason == DLL_PROCESS_DETACH)
    {
        if (g_gx.csInit)
        {
            EnterCriticalSection(&g_gx.cs);
            DestroySurfaceLocked();
            LeaveCriticalSection(&g_gx.cs);
            DeleteCriticalSection(&g_gx.cs);
            g_gx.csInit = FALSE;
        }
    }
    return TRUE;
}

extern "C" {

int __cdecl GXOpenDisplay_WCE(HWND hWnd, DWORD dwFlags)
{
    EnsureGxLock();
    EnterCriticalSection(&g_gx.cs);

    g_gx.hwnd = hWnd;
    g_gx.flags = dwFlags;
    g_gx.suspended = FALSE;
    g_gx.inDraw = FALSE;

    DWORD w = 240;
    DWORD h = 320;
    if (hWnd && IsWindow(hWnd))
    {
        RECT rc = {};
        if (GetClientRect(hWnd, &rc))
        {
            int cw = rc.right - rc.left;
            int ch = rc.bottom - rc.top;
            if (cw >= 32 && ch >= 32)
            {
                w = static_cast<DWORD>(cw);
                h = static_cast<DWORD>(ch);
            }
        }
    }

    BOOL ok = CreateRgb565SurfaceLocked(w, h);
    g_gx.displayOpen = ok;

    LeaveCriticalSection(&g_gx.cs);
    return ok ? 1 : 0;
}

int __cdecl GXCloseDisplay_WCE(void)
{
    EnsureGxLock();
    EnterCriticalSection(&g_gx.cs);

    DestroySurfaceLocked();
    g_gx.displayOpen = FALSE;
    g_gx.inDraw = FALSE;
    g_gx.hwnd = NULL;

    LeaveCriticalSection(&g_gx.cs);
    return 1;
}

void* __cdecl GXBeginDraw_WCE(void)
{
    EnsureGxLock();
    EnterCriticalSection(&g_gx.cs);

    if (!g_gx.displayOpen || g_gx.suspended || !g_gx.pixels)
    {
        LeaveCriticalSection(&g_gx.cs);
        return NULL;
    }

    g_gx.inDraw = TRUE;
    void* ptr = g_gx.pixels;
    LeaveCriticalSection(&g_gx.cs);
    return ptr;
}

int __cdecl GXEndDraw_WCE(void)
{
    EnsureGxLock();
    EnterCriticalSection(&g_gx.cs);

    if (!g_gx.displayOpen || !g_gx.memDC)
    {
        g_gx.inDraw = FALSE;
        LeaveCriticalSection(&g_gx.cs);
        return 0;
    }

    g_gx.inDraw = FALSE;

    if (!g_gx.suspended && g_gx.hwnd && IsWindow(g_gx.hwnd))
    {
        HDC dstDC = GetDC(g_gx.hwnd);
        if (dstDC)
        {
            DWORD top = g_gx.vpTop < g_gx.height ? g_gx.vpTop : 0;
            DWORD h = g_gx.vpHeight;
            if (top + h > g_gx.height)
                h = g_gx.height - top;
            BitBlt(dstDC, 0, static_cast<int>(top), static_cast<int>(g_gx.width), static_cast<int>(h),
                g_gx.memDC, 0, static_cast<int>(top), SRCCOPY);
            ReleaseDC(g_gx.hwnd, dstDC);
        }
    }

    LeaveCriticalSection(&g_gx.cs);
    return 1;
}

int __cdecl GXOpenInput_WCE(void)
{
    EnsureGxLock();
    EnterCriticalSection(&g_gx.cs);
    g_gx.inputOpen = TRUE;
    LeaveCriticalSection(&g_gx.cs);
    return 1;
}

int __cdecl GXCloseInput_WCE(void)
{
    EnsureGxLock();
    EnterCriticalSection(&g_gx.cs);
    g_gx.inputOpen = FALSE;
    LeaveCriticalSection(&g_gx.cs);
    return 1;
}

GXDisplayProperties* __cdecl GXGetDisplayProperties_WCE(GXDisplayProperties* out)
{
    if (!out)
        return NULL;

    EnsureGxLock();
    EnterCriticalSection(&g_gx.cs);

    DWORD w = g_gx.displayOpen && g_gx.width ? g_gx.width : 240;
    DWORD h = g_gx.displayOpen && g_gx.height ? g_gx.height : 320;
    out->cxWidth = w;
    out->cyHeight = h;
    out->cbxPitch = 2;
    out->cbyPitch = static_cast<LONG>(w * 2);
    out->cBPP = 16;
    out->ffFormat = kfDirect | kfDirect565;

    LeaveCriticalSection(&g_gx.cs);
    return out;
}

GXKeyList* __cdecl GXGetDefaultKeys_WCE(GXKeyList* out, int iOptions)
{
    if (!out)
        return NULL;

    memset(out, 0, sizeof(*out));
    if (iOptions == GX_LANDSCAPEKEYS)
    {
        out->vkUp    = VK_LEFT;
        out->vkDown  = VK_RIGHT;
        out->vkLeft  = VK_DOWN;
        out->vkRight = VK_UP;
    }
    else
    {
        out->vkUp    = VK_UP;
        out->vkDown  = VK_DOWN;
        out->vkLeft  = VK_LEFT;
        out->vkRight = VK_RIGHT;
    }
    out->vkA     = 'Z';
    out->vkB     = 'X';
    out->vkC     = 'C';
    out->vkStart = VK_RETURN;
    return out;
}

int __cdecl GXSuspend_WCE(void)
{
    EnsureGxLock();
    EnterCriticalSection(&g_gx.cs);
    g_gx.suspended = TRUE;
    LeaveCriticalSection(&g_gx.cs);
    return 1;
}

int __cdecl GXResume_WCE(void)
{
    EnsureGxLock();
    EnterCriticalSection(&g_gx.cs);
    g_gx.suspended = FALSE;
    LeaveCriticalSection(&g_gx.cs);
    return 1;
}

int __cdecl GXSetViewport_WCE(DWORD dwTop, DWORD dwHeight, DWORD dwReserved1, DWORD dwReserved2)
{
    (void)dwReserved1;
    (void)dwReserved2;
    EnsureGxLock();
    EnterCriticalSection(&g_gx.cs);
    if (g_gx.height > 0)
    {
        if (dwTop >= g_gx.height)
            dwTop = 0;
        if (dwHeight == 0 || dwTop + dwHeight > g_gx.height)
            dwHeight = g_gx.height - dwTop;
    }
    g_gx.vpTop = dwTop;
    g_gx.vpHeight = dwHeight;
    LeaveCriticalSection(&g_gx.cs);
    return 1;
}

BOOL __cdecl GXIsDisplayDRAMBuffer_WCE(void)
{
    return TRUE;
}

} // extern "C"
