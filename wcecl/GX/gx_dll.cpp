// Native ARMNT WinCE gx.dll (GAPI - Game API) compatibility shim.
// Real Pocket PC gx.dll accesses hardware LCD framebuffers via WinCE display
// driver escapes and cannot run on desktop Windows 11. This shim provides a
// live 16-bit RGB565 DIBSection framebuffer (with BitBlt on GXEndDraw),
// desktop keyboard mapping for GXGetDefaultKeys, a thread-local keyboard hook
// for GXOpenInput, and GX_FULLSCREEN window handling, exported under both
// exact Pocket PC C++ mangled names and plain C names via A32 veneers.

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

    // Fullscreen state. savedStyle/savedRect hold the window state from before
    // the first GX_FULLSCREEN transition so repeated opens do not lose it.
    BOOL    fullscreenActive;
    HWND    fullscreenHwnd;
    LONG    savedStyle;
    RECT    savedRect;
    volatile LONG fsBusy;       // serializes window changes without holding cs
    BOOL    fsCancel;           // close/no-fullscreen requested during fsBusy

    // Thread-local WH_KEYBOARD state. GXOpenInput installs the hook for the
    // calling thread and GXCloseInput removes it, independently of the display.
    HHOOK   keyHook;
    DWORD   keyHookThreadId;
    volatile LONG keyState[256];
    volatile LONG hookBusy;     // recursion guard for the hook callback

    // Incremented by GXCloseDisplay so an in-flight GXOpenDisplay that is
    // re-entered by window messages cannot resurrect a closed display.
    volatile LONG displayEpoch;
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

static void GxClearInputStateLocked()
{
    for (int i = 0; i < 256; ++i)
        InterlockedExchange(&g_gx.keyState[i], 0);
    g_gx.keyHook = NULL;
    g_gx.keyHookThreadId = 0;
    g_gx.inputOpen = FALSE;
}

static BOOL GxTakeFullscreenLocked(HWND* hwnd, LONG* style, RECT* rect)
{
    if (!g_gx.fullscreenActive)
        return FALSE;

    if (hwnd)
        *hwnd = g_gx.fullscreenHwnd;
    if (style)
        *style = g_gx.savedStyle;
    if (rect)
        *rect = g_gx.savedRect;

    // Clear the saved state before touching the window. Window messages sent
    // by SetWindowLong/SetWindowPos may re-enter gx.dll, and they must not be
    // able to restore the same state a second time.
    g_gx.fullscreenActive = FALSE;
    g_gx.fullscreenHwnd = NULL;
    g_gx.savedStyle = 0;
    g_gx.savedRect.left = 0;
    g_gx.savedRect.top = 0;
    g_gx.savedRect.right = 0;
    g_gx.savedRect.bottom = 0;
    return TRUE;
}

static void GxRestoreWindowStyleRect(HWND hwnd, LONG style, const RECT& rect)
{
    if (!hwnd || !IsWindow(hwnd))
        return;

    SetWindowLongW(hwnd, GWL_STYLE, style);

    int width = rect.right - rect.left;
    int height = rect.bottom - rect.top;
    if (width > 0 && height > 0)
    {
        SetWindowPos(hwnd, NULL, rect.left, rect.top, width, height,
            SWP_FRAMECHANGED | SWP_NOZORDER | SWP_NOACTIVATE);
    }
    else
    {
        SetWindowPos(hwnd, NULL, 0, 0, 0, 0,
            SWP_NOMOVE | SWP_NOSIZE | SWP_FRAMECHANGED | SWP_NOZORDER | SWP_NOACTIVATE);
    }
}

static BOOL GxReadTopLevelStyleRect(HWND hwnd, LONG* style, RECT* rect)
{
    if (!hwnd || !IsWindow(hwnd) || !style || !rect)
        return FALSE;

    LONG currentStyle = GetWindowLongW(hwnd, GWL_STYLE);
    if (currentStyle & WS_CHILD)
        return FALSE;
    if (!GetWindowRect(hwnd, rect))
        return FALSE;

    *style = currentStyle;
    return TRUE;
}

static BOOL GxApplyFullscreenWindow(HWND hwnd, LONG originalStyle, const RECT& originalRect)
{
    LONG fullscreenStyle = originalStyle & ~(WS_CAPTION | WS_THICKFRAME | WS_BORDER);

    SetLastError(ERROR_SUCCESS);
    LONG previousStyle = SetWindowLongW(hwnd, GWL_STYLE, fullscreenStyle);
    if (previousStyle == 0 && GetLastError() != ERROR_SUCCESS)
        return FALSE;

    MONITORINFO monitorInfo = {};
    monitorInfo.cbSize = sizeof(monitorInfo);
    HMONITOR monitor = MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST);
    BOOL applied = FALSE;
    if (monitor && GetMonitorInfoW(monitor, &monitorInfo))
    {
        int width = monitorInfo.rcMonitor.right - monitorInfo.rcMonitor.left;
        int height = monitorInfo.rcMonitor.bottom - monitorInfo.rcMonitor.top;
        if (width > 0 && height > 0)
        {
            applied = SetWindowPos(hwnd, NULL,
                monitorInfo.rcMonitor.left, monitorInfo.rcMonitor.top, width, height,
                SWP_FRAMECHANGED | SWP_NOZORDER | SWP_NOACTIVATE);
        }
    }

    if (!applied)
    {
        // Best-effort rollback to the exact pre-fullscreen state.
        GxRestoreWindowStyleRect(hwnd, originalStyle, originalRect);
        return FALSE;
    }
    return TRUE;
}

static void GxUpdateFullscreenForOpen(HWND hwnd, BOOL wantFullscreen)
{
    // A re-entrant open triggered by WM_WINDOWPOSCHANGING/CHANGED must not
    // start a second restore/apply cycle on top of the first one.
    if (InterlockedCompareExchange(&g_gx.fsBusy, 1, 0) != 0)
    {
        if (!wantFullscreen)
        {
            EnterCriticalSection(&g_gx.cs);
            g_gx.fsCancel = TRUE;
            LeaveCriticalSection(&g_gx.cs);
        }
        return;
    }

    EnterCriticalSection(&g_gx.cs);
    g_gx.fsCancel = FALSE;
    HWND restoreHwnd = NULL;
    LONG restoreStyle = 0;
    RECT restoreRect = {};
    BOOL haveRestore = FALSE;
    if (g_gx.fullscreenActive && (!wantFullscreen || g_gx.fullscreenHwnd != hwnd))
        haveRestore = GxTakeFullscreenLocked(&restoreHwnd, &restoreStyle, &restoreRect);
    LeaveCriticalSection(&g_gx.cs);

    if (haveRestore)
        GxRestoreWindowStyleRect(restoreHwnd, restoreStyle, restoreRect);

    BOOL shouldApply = FALSE;
    EnterCriticalSection(&g_gx.cs);
    if (wantFullscreen && !g_gx.fsCancel &&
        !(g_gx.fullscreenActive && g_gx.fullscreenHwnd == hwnd))
    {
        shouldApply = TRUE;
    }
    LeaveCriticalSection(&g_gx.cs);

    if (shouldApply)
    {
        LONG originalStyle = 0;
        RECT originalRect = {};
        if (GxReadTopLevelStyleRect(hwnd, &originalStyle, &originalRect) &&
            GxApplyFullscreenWindow(hwnd, originalStyle, originalRect))
        {
            BOOL undo = FALSE;
            EnterCriticalSection(&g_gx.cs);
            if (g_gx.fsCancel || !wantFullscreen)
            {
                undo = TRUE;
            }
            else
            {
                g_gx.fullscreenActive = TRUE;
                g_gx.fullscreenHwnd = hwnd;
                g_gx.savedStyle = originalStyle;
                g_gx.savedRect = originalRect;
            }
            LeaveCriticalSection(&g_gx.cs);

            if (undo)
                GxRestoreWindowStyleRect(hwnd, originalStyle, originalRect);
        }
    }

    // A close (or an open without GX_FULLSCREEN) may have arrived while the
    // window calls above were sending messages. Honor that request now.
    HWND cancelHwnd = NULL;
    LONG cancelStyle = 0;
    RECT cancelRect = {};
    BOOL haveCancelRestore = FALSE;
    EnterCriticalSection(&g_gx.cs);
    if (g_gx.fsCancel && g_gx.fullscreenActive)
        haveCancelRestore = GxTakeFullscreenLocked(&cancelHwnd, &cancelStyle, &cancelRect);
    g_gx.fsCancel = FALSE;
    LeaveCriticalSection(&g_gx.cs);

    if (haveCancelRestore)
        GxRestoreWindowStyleRect(cancelHwnd, cancelStyle, cancelRect);

    InterlockedExchange(&g_gx.fsBusy, 0);
}

static BOOL GxIsMappedKey(DWORD vk)
{
    switch (vk)
    {
    case VK_UP:
    case VK_DOWN:
    case VK_LEFT:
    case VK_RIGHT:
    case 'Z':
    case 'X':
    case 'C':
    case VK_RETURN:
    case VK_ESCAPE:
        return TRUE;
    default:
        return FALSE;
    }
}

static LRESULT CALLBACK GxKeyboardProc(int nCode, WPARAM wParam, LPARAM lParam)
{
    if (nCode < 0)
        return CallNextHookEx(NULL, nCode, wParam, lParam);

    if (nCode != HC_ACTION)
        return CallNextHookEx(NULL, nCode, wParam, lParam);

    if (InterlockedCompareExchange(&g_gx.hookBusy, 1, 0) != 0)
        return CallNextHookEx(NULL, nCode, wParam, lParam);

    DWORD vk = static_cast<DWORD>(wParam);
    DWORD keyData = static_cast<DWORD>(static_cast<DWORD_PTR>(lParam));
    BOOL keyDown = (keyData & 0x80000000u) == 0;

    BOOL enabled = FALSE;
    HWND target = NULL;
    HHOOK self = NULL;
    EnterCriticalSection(&g_gx.cs);
    self = g_gx.keyHook;
    enabled = g_gx.inputOpen && !g_gx.suspended &&
        g_gx.keyHookThreadId == GetCurrentThreadId();
    target = g_gx.hwnd;
    if (enabled && vk < 256 && GxIsMappedKey(vk))
        InterlockedExchange(&g_gx.keyState[vk], keyDown ? 1 : 0);
    LeaveCriticalSection(&g_gx.cs);

    if (enabled && vk < 256 && GxIsMappedKey(vk))
    {
        // Send the key synchronously only when the normal focus path would not
        // already deliver it to the GAPI window. The same-thread check avoids
        // cross-thread SendMessage deadlocks; SendMessage also avoids a queued
        // copy being seen by this same keyboard hook again.
        if (target && IsWindow(target) &&
            GetWindowThreadProcessId(target, NULL) == GetCurrentThreadId())
        {
            HWND focus = GetFocus();
            if (focus != target && !IsChild(target, focus))
            {
                SendMessageW(target, keyDown ? WM_KEYDOWN : WM_KEYUP,
                    static_cast<WPARAM>(vk), static_cast<LPARAM>(keyData));
            }
        }
    }

    InterlockedExchange(&g_gx.hookBusy, 0);
    return CallNextHookEx(self, nCode, wParam, lParam);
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
        HHOOK hook = NULL;
        if (g_gx.csInit)
        {
            EnterCriticalSection(&g_gx.cs);
            hook = g_gx.keyHook;
            GxClearInputStateLocked();
            g_gx.suspended = FALSE;
            g_gx.inDraw = FALSE;
            g_gx.fullscreenActive = FALSE;
            g_gx.fullscreenHwnd = NULL;
            g_gx.savedStyle = 0;
            g_gx.savedRect.left = 0;
            g_gx.savedRect.top = 0;
            g_gx.savedRect.right = 0;
            g_gx.savedRect.bottom = 0;
            g_gx.fsCancel = FALSE;
            InterlockedExchange(&g_gx.fsBusy, 0);
            InterlockedExchange(&g_gx.hookBusy, 0);
            InterlockedExchange(&g_gx.displayEpoch, 0);
            g_gx.displayOpen = FALSE;
            g_gx.hwnd = NULL;
            g_gx.flags = 0;
            DestroySurfaceLocked();
            LeaveCriticalSection(&g_gx.cs);
        }

        // Never call UnhookWindowsHookEx while holding the state lock; the
        // hook may be executing on this thread and re-enter gx.dll.
        if (hook)
            UnhookWindowsHookEx(hook);

        if (g_gx.csInit)
        {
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
    LONG startEpoch = g_gx.displayEpoch;
    LeaveCriticalSection(&g_gx.cs);

    // Window/style changes must happen before measuring the client area, and
    // must never run under the state lock because SetWindowLong/SetWindowPos
    // send messages that can re-enter gx.dll.
    BOOL wantFullscreen = (dwFlags & GX_FULLSCREEN) != 0;
    GxUpdateFullscreenForOpen(hWnd, wantFullscreen);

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

    HWND restoreHwnd = NULL;
    LONG restoreStyle = 0;
    RECT restoreRect = {};
    BOOL haveRestore = FALSE;

    EnterCriticalSection(&g_gx.cs);
    if (g_gx.displayEpoch != startEpoch)
    {
        // GXCloseDisplay ran while we were changing the window (possibly by
        // re-entry). Do not resurrect the display, and undo any fullscreen
        // state this open just installed.
        if (g_gx.fullscreenActive)
            haveRestore = GxTakeFullscreenLocked(&restoreHwnd, &restoreStyle, &restoreRect);
        g_gx.fsCancel = FALSE;
        LeaveCriticalSection(&g_gx.cs);

        if (haveRestore)
            GxRestoreWindowStyleRect(restoreHwnd, restoreStyle, restoreRect);
        return 0;
    }

    g_gx.hwnd = hWnd;
    g_gx.flags = dwFlags;
    g_gx.suspended = FALSE;
    g_gx.inDraw = FALSE;

    BOOL ok = CreateRgb565SurfaceLocked(w, h);
    g_gx.displayOpen = ok;

    LeaveCriticalSection(&g_gx.cs);
    return ok ? 1 : 0;
}

int __cdecl GXCloseDisplay_WCE(void)
{
    EnsureGxLock();

    HWND restoreHwnd = NULL;
    LONG restoreStyle = 0;
    RECT restoreRect = {};
    BOOL haveRestore = FALSE;
    BOOL tookBusy = FALSE;

    EnterCriticalSection(&g_gx.cs);

    // Invalidate any GXOpenDisplay that is currently between its epoch check
    // and its surface publication.
    InterlockedIncrement(&g_gx.displayEpoch);

    DestroySurfaceLocked();
    g_gx.displayOpen = FALSE;
    g_gx.inDraw = FALSE;
    g_gx.hwnd = NULL;
    g_gx.flags = 0;

    if (InterlockedCompareExchange(&g_gx.fsBusy, 1, 0) == 0)
    {
        tookBusy = TRUE;
        if (g_gx.fullscreenActive)
            haveRestore = GxTakeFullscreenLocked(&restoreHwnd, &restoreStyle, &restoreRect);
    }
    else
    {
        // A re-entrant open is mid-transition; ask it to undo fullscreen once
        // it is safe to do so.
        g_gx.fsCancel = TRUE;
    }

    LeaveCriticalSection(&g_gx.cs);

    if (haveRestore)
        GxRestoreWindowStyleRect(restoreHwnd, restoreStyle, restoreRect);

    if (tookBusy)
    {
        EnterCriticalSection(&g_gx.cs);
        g_gx.fsCancel = FALSE;
        LeaveCriticalSection(&g_gx.cs);
        InterlockedExchange(&g_gx.fsBusy, 0);
    }

    // Display close deliberately does not touch input or the keyboard hook.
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

    DWORD threadId = GetCurrentThreadId();
    if (g_gx.keyHook)
    {
        // Input has one independent lifecycle; a second caller must not
        // overwrite (and leak) a hook installed on another UI thread.
        LeaveCriticalSection(&g_gx.cs);
        return 1;
    }

    // SetWindowsHookExW does not dispatch hook callbacks synchronously, so it
    // is safe to install while serializing concurrent open/close calls.
    HHOOK hook = SetWindowsHookExW(WH_KEYBOARD, GxKeyboardProc, NULL, threadId);
    if (!hook)
    {
        LeaveCriticalSection(&g_gx.cs);
        return 0;
    }

    g_gx.keyHook = hook;
    g_gx.keyHookThreadId = threadId;
    g_gx.inputOpen = TRUE;

    LeaveCriticalSection(&g_gx.cs);
    return 1;
}

int __cdecl GXCloseInput_WCE(void)
{
    EnsureGxLock();

    EnterCriticalSection(&g_gx.cs);
    HHOOK hook = g_gx.keyHook;
    GxClearInputStateLocked();
    LeaveCriticalSection(&g_gx.cs);

    // Unhook outside the lock. UnhookWindowsHookEx may synchronize with a
    // callback that re-enters gx.dll.
    if (hook)
        UnhookWindowsHookEx(hook);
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
