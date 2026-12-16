#pragma once

#include <windows.h>

// Shared UI/windowing helper constants and inline utilities across COREDLL,
// AYGSHELL, COMMCTRL, and GX.

// Shared window-property protocol between COREDLL (WS_EX_CAPTIONOKBTN) and
// AYGSHELL (SHDoneButton / SHInitDialog) for the synthetic "OK" menu bar.
#define WCECL_PROP_CAPTION_OK_MENU     L"WCECL.CaptionOkMenu"
#define WCECL_CAPTION_OK_OWNED_MENU    1
#define WCECL_CAPTION_OK_APPENDED_ITEM 2

// Shared window properties for WinCE->Desktop non-client frame and menu bar
// size compensation across COREDLL, COMMCTRL, AYGSHELL, and the x64 backend.
#define WCECL_PROP_EMULATED_MENU       L"WCECL.EmulatedMenu"
#define WCECL_PROP_MENU_COMPENSATED_H  L"WCECL.MenuCompH"
#define WCECL_PROP_CE_ORIG_STYLE       L"WCECL.CeOrigStyle"
#define WCECL_PROP_CE_ORIG_EXSTYLE     L"WCECL.CeOrigExStyle"
#define WCECL_PROP_FRAME_EXCESS_W      L"WCECL.FrameExcessW"
#define WCECL_PROP_FRAME_EXCESS_H      L"WCECL.FrameExcessH"
#define WCECL_PROP_FRAME_EXCESS_SET    L"WCECL.FrameExcessSet"

// ToolbarWindow32 style constants (avoid requiring <commctrl.h> here).
#define WCECL_CCS_TOP                  0x00000001u
#define WCECL_TBSTYLE_TOOLTIPS         0x00000100u
#define WCECL_TBSTYLE_FLAT             0x00000800u
#define WCECL_TBSTYLE_LIST             0x00001000u

// WinCE SYS_COLOR_INDEX_FLAG (0x40000000) normalization.
// Maps WinCE-only COLOR_STATIC (25) -> COLOR_BTNFACE and
// COLOR_STATICTEXT (26) -> COLOR_WINDOWTEXT.
inline int WceNormalizeSysColorIndex(int index)
{
    int idx = index & ~0x40000000;
    if (idx == 25) // WinCE COLOR_STATIC
        return COLOR_BTNFACE;
    if (idx == 26) // WinCE COLOR_STATICTEXT
        return COLOR_WINDOWTEXT;
    return idx;
}

// Normalize a WinCE WNDCLASS::hbrBackground / GCL_HBRBACKGROUND value.
// Only remaps values carrying SYS_COLOR_INDEX_FLAG (0x40000000) with a low
// color index (<= 0x40) so real GDI HBRUSH handles that happen to have bit 30
// set are never corrupted. Clamps 0 or > 31 (COLOR_MENUBAR + 1) to
// COLOR_WINDOW + 1 because desktop RegisterClassW/SetClassLongW reject values
// > 31 as invalid HBRUSH handles.
inline ULONG_PTR WceNormalizeClassBrush(ULONG_PTR val)
{
    if ((val & 0x40000000u) != 0)
    {
        ULONG_PTR stripped = val & ~static_cast<ULONG_PTR>(0x40000000u);
        if (stripped <= 0x40u)
        {
            if (stripped == 0u || stripped > 31u)
                return static_cast<ULONG_PTR>(COLOR_WINDOW + 1);
            int idx = WceNormalizeSysColorIndex(static_cast<int>(stripped - 1));
            return static_cast<ULONG_PTR>(idx + 1);
        }
    }
    return val;
}

// Host desktop work area (bypasses any COREDLL virtual-screen override when
// called directly from Win32 host APIs).
inline void WceGetHostWorkArea(RECT* outWork)
{
    if (!outWork)
        return;
    if (!::SystemParametersInfoW(SPI_GETWORKAREA, 0, outWork, 0))
        ::SetRect(outWork, 0, 0, ::GetSystemMetrics(SM_CXSCREEN), ::GetSystemMetrics(SM_CYSCREEN));
}

inline void WceGetHostMonitorRect(HWND hwnd, RECT* outMonitor, RECT* outWork)
{
    if (!outMonitor && !outWork)
        return;
    MONITORINFO info = {};
    info.cbSize = sizeof(info);
    HMONITOR hMon = ::MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST);
    if (hMon && ::GetMonitorInfoW(hMon, &info))
    {
        if (outMonitor)
            *outMonitor = info.rcMonitor;
        if (outWork)
            *outWork = info.rcWork;
        return;
    }
    RECT mon = { 0, 0, ::GetSystemMetrics(SM_CXSCREEN), ::GetSystemMetrics(SM_CYSCREEN) };
    if (outMonitor)
        *outMonitor = mon;
    if (outWork)
        WceGetHostWorkArea(outWork);
}

// Non-copyable RAII LastError guard for internal shim helpers.
struct WcePreserveLastError
{
    DWORD value;
    WcePreserveLastError() : value(::GetLastError()) {}
    ~WcePreserveLastError() { ::SetLastError(value); }
    WcePreserveLastError(const WcePreserveLastError&) = delete;
    WcePreserveLastError& operator=(const WcePreserveLastError&) = delete;
};

// Standard ToolbarWindow32 style for emulating a WinCE CommandBar.
// TBSTYLE_LIST places button labels to the right of icons (~24-26 px single
// row) matching WinCE CommandBar height instead of stacking text underneath
// icons (~44 px, which overlaps top client controls such as calc.exe's readout).
inline DWORD WceCommandBarToolbarStyle(bool initiallyVisible)
{
    return WS_CHILD | (initiallyVisible ? WS_VISIBLE : 0u) |
           WS_CLIPCHILDREN | WCECL_TBSTYLE_FLAT | WCECL_TBSTYLE_LIST |
           WCECL_TBSTYLE_TOOLTIPS | WCECL_CCS_TOP;
}

// Track the most recent outer sizes returned by host AdjustWindowRectEx() on
// the current thread so apps that already adjusted their client rect against
// desktop metrics are not expanded a second time.
struct WceAdjustedSizeCache
{
    int w[4];
    int h[4];
    int next;
};

inline WceAdjustedSizeCache& WceGetAdjustedSizeCache()
{
    static thread_local WceAdjustedSizeCache cache = { { 0, 0, 0, 0 }, { 0, 0, 0, 0 }, 0 };
    return cache;
}

inline void WceRecordHostAdjustedSize(int w, int h)
{
    if (w <= 0 || h <= 0)
        return;
    WceAdjustedSizeCache& c = WceGetAdjustedSizeCache();
    c.w[c.next & 3] = w;
    c.h[c.next & 3] = h;
    c.next = (c.next + 1) & 3;
}

inline bool WceMatchesHostAdjustedSize(int w, int h)
{
    if (w <= 0 || h <= 0)
        return false;
    const WceAdjustedSizeCache& c = WceGetAdjustedSizeCache();
    for (int i = 0; i < 4; ++i)
    {
        if (c.w[i] == w && c.h[i] == h)
            return true;
    }
    return false;
}

// Estimate the classic Windows CE non-client frame overhead (width, height)
// for a top-level window created with WinCE style/exStyle (without any desktop
// SetMenu() bar, because WinCE renders menus inside the in-client CommandBar).
inline void WceEstimateCeNonClientFrame(DWORD ceStyle, DWORD ceExStyle, int* outW, int* outH)
{
    int borderW = 0;
    int borderH = 0;
    int captionH = 0;
    const bool hasCaption = (ceStyle & WS_CAPTION) == WS_CAPTION;
    if ((ceStyle & WS_THICKFRAME) != 0 || (ceExStyle & WS_EX_DLGMODALFRAME) != 0)
    {
        borderW = 6;
        borderH = 6;
    }
    else if (hasCaption)
    {
        // Classic WinCE/Pocket PC captioned windows without a thick/modal frame
        // (e.g. calc.exe WS_CAPTION|WS_SYSMENU, Pocket PC dialogs) expect full
        // client width (0 px side chrome) and a compact ~22 px title bar,
        // whereas desktop Windows 10/11 takes 16x39 px.
        borderW = 0;
        borderH = 2;
    }
    else if ((ceStyle & WS_DLGFRAME) != 0)
    {
        borderW = 6;
        borderH = 6;
    }
    else if ((ceStyle & WS_BORDER) != 0)
    {
        borderW = 2;
        borderH = 2;
    }

    if (hasCaption)
        captionH = (ceExStyle & WS_EX_TOOLWINDOW) ? 16 : 20;

    if ((ceExStyle & WS_EX_CLIENTEDGE) != 0)
    {
        borderW += 4;
        borderH += 4;
    }

    if (outW)
        *outW = borderW;
    if (outH)
        *outH = borderH + captionH;
}

// Track pending creation-time WinCE styles and frame excess while CreateWindowExW
// is executing WM_CREATE/WM_NCCREATE on the current thread (before
// WceRecordCeWindowStyles can attach properties). Mirrors g_pendingCeExStyleBits.
struct WcePendingCreateExcessState
{
    DWORD ceStyle;
    DWORD ceExStyle;
    int w;
    int h;
    bool active;
};

inline WcePendingCreateExcessState& WceGetPendingCreateExcess()
{
    static thread_local WcePendingCreateExcessState st = { 0, 0, 0, 0, false };
    return st;
}

struct WcePendingCreateExcessScope
{
    WcePendingCreateExcessState prev;
    WcePendingCreateExcessScope(DWORD ceStyle, DWORD ceExStyle, int addedW, int addedH)
        : prev(WceGetPendingCreateExcess())
    {
        WcePendingCreateExcessState& cur = WceGetPendingCreateExcess();
        cur.ceStyle = ceStyle;
        cur.ceExStyle = ceExStyle;
        cur.w = addedW;
        cur.h = addedH;
        cur.active = (addedW > 0 || addedH > 0);
    }
    ~WcePendingCreateExcessScope()
    {
        WceGetPendingCreateExcess() = prev;
    }
    WcePendingCreateExcessScope(const WcePendingCreateExcessScope&) = delete;
    WcePendingCreateExcessScope& operator=(const WcePendingCreateExcessScope&) = delete;
};

inline void WceRecordCeWindowStyles(
    HWND hwnd,
    DWORD ceStyle,
    DWORD ceExStyle,
    int addedW = 0,
    int addedH = 0)
{
    if (!hwnd || !::IsWindow(hwnd))
        return;
    WcePreserveLastError preserveError;
    ::SetPropW(hwnd, WCECL_PROP_CE_ORIG_STYLE,
        reinterpret_cast<HANDLE>(static_cast<uintptr_t>((ceStyle & 0xFFFF0000u) | 1u)));
    ::SetPropW(hwnd, WCECL_PROP_CE_ORIG_EXSTYLE,
        reinterpret_cast<HANDLE>(static_cast<uintptr_t>((ceExStyle & 0xFFFFu) | 0x10000u)));
    // Only record creation-time frame excess if WM_CREATE did not already
    // replace it via MoveWindow / SetWindowPos.
    if (::GetPropW(hwnd, WCECL_PROP_FRAME_EXCESS_SET) == NULL)
    {
        ::SetPropW(hwnd, WCECL_PROP_FRAME_EXCESS_SET,
            reinterpret_cast<HANDLE>(static_cast<uintptr_t>(1)));
        ::SetPropW(hwnd, WCECL_PROP_FRAME_EXCESS_W,
            reinterpret_cast<HANDLE>(static_cast<INT_PTR>(addedW > 0 ? addedW : 0)));
        ::SetPropW(hwnd, WCECL_PROP_FRAME_EXCESS_H,
            reinterpret_cast<HANDLE>(static_cast<INT_PTR>(addedH > 0 ? addedH : 0)));
    }
}

// Expand explicit top-level CreateWindowExW dimensions by the excess desktop
// non-client chrome (Desktop AdjustWindowRectEx minus WinCE classic frame) so
// fixed-size WinCE windows (e.g. calc.exe 480x240) keep their intended client
// area instead of clipping on the right and bottom.
inline void WceCompensateTopLevelCreateSize(
    DWORD ceStyle,
    DWORD ceExStyle,
    DWORD hostStyle,
    DWORD hostExStyle,
    BOOL hasMenu,
    int* ioWidth,
    int* ioHeight,
    int* outAddedW = NULL,
    int* outAddedH = NULL)
{
    if (outAddedW) *outAddedW = 0;
    if (outAddedH) *outAddedH = 0;
    if (!ioWidth || !ioHeight || (hostStyle & WS_CHILD) != 0)
        return;
    const bool explicitW = (*ioWidth != CW_USEDEFAULT && *ioWidth > 0);
    const bool explicitH = (*ioHeight != CW_USEDEFAULT && *ioHeight > 0);
    if (!explicitW && !explicitH)
        return;
    if (explicitW && explicitH && WceMatchesHostAdjustedSize(*ioWidth, *ioHeight))
        return;

    WcePreserveLastError preserveError;
    RECT rcHost = { 0, 0, 0, 0 };
    if (!::AdjustWindowRectEx(&rcHost, hostStyle, hasMenu, hostExStyle))
        return;
    const int hostFrameW = rcHost.right - rcHost.left;
    const int hostFrameH = rcHost.bottom - rcHost.top;

    int ceFrameW = 0, ceFrameH = 0;
    WceEstimateCeNonClientFrame(ceStyle, ceExStyle, &ceFrameW, &ceFrameH);

    const int excessW = hostFrameW > ceFrameW ? (hostFrameW - ceFrameW) : 0;
    const int excessH = hostFrameH > ceFrameH ? (hostFrameH - ceFrameH) : 0;
    if (excessW == 0 && excessH == 0)
        return;

    RECT work = {};
    WceGetHostWorkArea(&work);
    const int workW = work.right - work.left;
    const int workH = work.bottom - work.top;

    if (explicitW && excessW > 0)
    {
        const int origW = *ioWidth;
        int nextW = origW + excessW;
        if (workW > 0 && origW <= workW && nextW > workW)
            nextW = workW;
        *ioWidth = nextW;
        if (outAddedW) *outAddedW = nextW - origW;
    }
    if (explicitH && excessH > 0)
    {
        const int origH = *ioHeight;
        int nextH = origH + excessH;
        if (workH > 0 && origH <= workH && nextH > workH)
            nextH = workH;
        *ioHeight = nextH;
        if (outAddedH) *outAddedH = nextH - origH;
    }
}

// Expand explicit top-level MoveWindow / SetWindowPos dimensions by desktop
// non-client excess (frame excess + any WCE-emulated native menu bar height).
// Frame excess and menu excess are tracked separately so WM_CREATE resizes,
// menu detach/re-attach cycles, AdjustWindowRectEx hits, and GetWindowRect ->
// MoveWindow round-trips never double-count or leave stale compensation state.
inline void WceCompensateTopLevelResize(HWND hwnd, int* ioWidth, int* ioHeight)
{
    if (!hwnd || !ioWidth || !ioHeight || !::IsWindow(hwnd))
        return;
    if (*ioWidth <= 0 || *ioHeight <= 0)
        return;

    WcePreserveLastError preserveError;
    const DWORD hostStyle = static_cast<DWORD>(::GetWindowLongW(hwnd, GWL_STYLE));
    if ((hostStyle & WS_CHILD) != 0 || ::IsIconic(hwnd) || ::IsZoomed(hwnd))
        return;

    const DWORD hostExStyle = static_cast<DWORD>(::GetWindowLongW(hwnd, GWL_EXSTYLE));
    const bool hasEmulatedMenu =
        (::GetMenu(hwnd) != NULL) && (::GetPropW(hwnd, WCECL_PROP_EMULATED_MENU) != NULL);

    RECT work = {};
    WceGetHostMonitorRect(hwnd, NULL, &work);
    const int workW = work.right - work.left;
    const int workH = work.bottom - work.top;

    if (WceMatchesHostAdjustedSize(*ioWidth, *ioHeight))
    {
        // App explicitly adjusted its client rect against desktop frame metrics.
        // Clear any prior frame excess; still preserve emulated menu bar height
        // if an emulated menu is attached (AdjustWindowRectEx was called with
        // bMenu=FALSE under WinCE conventions).
        ::SetPropW(hwnd, WCECL_PROP_FRAME_EXCESS_SET,
            reinterpret_cast<HANDLE>(static_cast<uintptr_t>(1)));
        ::SetPropW(hwnd, WCECL_PROP_FRAME_EXCESS_W, reinterpret_cast<HANDLE>(static_cast<INT_PTR>(0)));
        ::SetPropW(hwnd, WCECL_PROP_FRAME_EXCESS_H, reinterpret_cast<HANDLE>(static_cast<INT_PTR>(0)));
        int appliedMenuH = 0;
        if (hasEmulatedMenu)
        {
            RECT rNoMenu = { 0, 0, 0, 0 }, rMenu = { 0, 0, 0, 0 };
            int menuH = 0;
            if (::AdjustWindowRectEx(&rNoMenu, hostStyle, FALSE, hostExStyle) &&
                ::AdjustWindowRectEx(&rMenu, hostStyle, TRUE, hostExStyle))
            {
                menuH = (rMenu.bottom - rMenu.top) - (rNoMenu.bottom - rNoMenu.top);
            }
            if (menuH > 0)
            {
                const int origH = *ioHeight;
                int nextH = origH + menuH;
                if (workH > 0 && origH <= workH && nextH > workH)
                    nextH = workH;
                *ioHeight = nextH;
                appliedMenuH = nextH - origH;
            }
        }
        ::SetPropW(hwnd, WCECL_PROP_MENU_COMPENSATED_H,
            reinterpret_cast<HANDLE>(static_cast<INT_PTR>(appliedMenuH)));
        return;
    }

    const int prevFrameW = static_cast<int>(
        reinterpret_cast<INT_PTR>(::GetPropW(hwnd, WCECL_PROP_FRAME_EXCESS_W)));
    const int prevFrameH = static_cast<int>(
        reinterpret_cast<INT_PTR>(::GetPropW(hwnd, WCECL_PROP_FRAME_EXCESS_H)));
    const int prevMenuH = static_cast<int>(
        reinterpret_cast<INT_PTR>(::GetPropW(hwnd, WCECL_PROP_MENU_COMPENSATED_H)));

    RECT curRect = {};
    const bool haveCur = ::GetWindowRect(hwnd, &curRect) != FALSE;
    const int curW = haveCur ? (curRect.right - curRect.left) : -1;
    const int curH = haveCur ? (curRect.bottom - curRect.top) : -1;
    // Skip an axis matching the host outer size only when no compensation is
    // currently applied on that axis (when compensation IS applied, guest
    // GetWindowRect already reports cur - excess, so passing cur is a real resize).
    const bool changeW = !haveCur || prevFrameW > 0 || (*ioWidth != curW);
    const bool changeH = !haveCur || (prevFrameH + prevMenuH) > 0 || (*ioHeight != curH);
    if (!changeW && !changeH)
        return;

    HANDLE propStyle = ::GetPropW(hwnd, WCECL_PROP_CE_ORIG_STYLE);
    HANDLE propEx = ::GetPropW(hwnd, WCECL_PROP_CE_ORIG_EXSTYLE);
    DWORD ceStyle = hostStyle;
    DWORD ceExStyle = hostExStyle;
    if (propStyle)
    {
        ceStyle = static_cast<DWORD>(reinterpret_cast<uintptr_t>(propStyle) & 0xFFFF0000u);
        ceExStyle = propEx
            ? static_cast<DWORD>(reinterpret_cast<uintptr_t>(propEx) & 0xFFFFu)
            : hostExStyle;
    }
    else
    {
        const WcePendingCreateExcessState& pending = WceGetPendingCreateExcess();
        if (pending.active &&
            hwnd != ::GetDesktopWindow() &&
            ::GetWindowThreadProcessId(hwnd, NULL) == ::GetCurrentThreadId())
        {
            ceStyle = pending.ceStyle;
            ceExStyle = pending.ceExStyle;
        }
    }

    RECT rcHostNoMenu = { 0, 0, 0, 0 };
    if (!::AdjustWindowRectEx(&rcHostNoMenu, hostStyle, FALSE, hostExStyle))
        return;
    const int hostFrameW = rcHostNoMenu.right - rcHostNoMenu.left;
    const int hostFrameNoMenuH = rcHostNoMenu.bottom - rcHostNoMenu.top;

    int menuExcessH = 0;
    if (hasEmulatedMenu)
    {
        RECT rcHostMenu = { 0, 0, 0, 0 };
        if (::AdjustWindowRectEx(&rcHostMenu, hostStyle, TRUE, hostExStyle))
        {
            const int d = (rcHostMenu.bottom - rcHostMenu.top) - hostFrameNoMenuH;
            if (d > 0)
                menuExcessH = d;
        }
    }

    int ceFrameW = 0, ceFrameH = 0;
    WceEstimateCeNonClientFrame(ceStyle, ceExStyle, &ceFrameW, &ceFrameH);

    const int frameExcessW = hostFrameW > ceFrameW ? (hostFrameW - ceFrameW) : 0;
    const int frameExcessH = hostFrameNoMenuH > ceFrameH ? (hostFrameNoMenuH - ceFrameH) : 0;

    ::SetPropW(hwnd, WCECL_PROP_FRAME_EXCESS_SET,
        reinterpret_cast<HANDLE>(static_cast<uintptr_t>(1)));

    if (changeW)
    {
        int appliedW = 0;
        if (frameExcessW > 0)
        {
            const int origW = *ioWidth;
            int nextW = origW + frameExcessW;
            if (workW > 0 && origW <= workW && nextW > workW)
                nextW = workW;
            *ioWidth = nextW;
            appliedW = nextW - origW;
        }
        ::SetPropW(hwnd, WCECL_PROP_FRAME_EXCESS_W,
            reinterpret_cast<HANDLE>(static_cast<INT_PTR>(appliedW)));
    }
    if (changeH)
    {
        int appliedFrameH = 0;
        int appliedMenuH = 0;
        const int totalExcessH = frameExcessH + menuExcessH;
        if (totalExcessH > 0)
        {
            const int origH = *ioHeight;
            int nextH = origH + totalExcessH;
            if (workH > 0 && origH <= workH && nextH > workH)
                nextH = workH;
            *ioHeight = nextH;
            const int totalApplied = nextH - origH;
            appliedFrameH = totalApplied < frameExcessH ? totalApplied : frameExcessH;
            appliedMenuH = totalApplied - appliedFrameH;
        }
        ::SetPropW(hwnd, WCECL_PROP_FRAME_EXCESS_H,
            reinterpret_cast<HANDLE>(static_cast<INT_PTR>(appliedFrameH)));
        ::SetPropW(hwnd, WCECL_PROP_MENU_COMPENSATED_H,
            reinterpret_cast<HANDLE>(static_cast<INT_PTR>(appliedMenuH)));
    }
}

// Report the logical WinCE outer rectangle from GetWindowRect() for top-level
// windows whose outer size we expanded for desktop chrome/menu excess. This
// prevents WinCE apps that scale layout from GetWindowRect() (e.g. calc.exe
// checking outerWidth > 480 during WM_CREATE) from re-scaling past the client
// area, and keeps GetWindowRect() -> MoveWindow() round-trips exact.
inline void WceAdjustGuestWindowRect(HWND hwnd, RECT* prc)
{
    if (!hwnd || !prc || !::IsWindow(hwnd))
        return;
    WcePreserveLastError preserveError;
    if ((::GetWindowLongW(hwnd, GWL_STYLE) & WS_CHILD) != 0 ||
        ::IsIconic(hwnd) || ::IsZoomed(hwnd))
        return;
    int frameExW = 0;
    int frameExH = 0;
    if (::GetPropW(hwnd, WCECL_PROP_FRAME_EXCESS_SET) != NULL)
    {
        frameExW = static_cast<int>(
            reinterpret_cast<INT_PTR>(::GetPropW(hwnd, WCECL_PROP_FRAME_EXCESS_W)));
        frameExH = static_cast<int>(
            reinterpret_cast<INT_PTR>(::GetPropW(hwnd, WCECL_PROP_FRAME_EXCESS_H)));
    }
    else if (::GetPropW(hwnd, WCECL_PROP_CE_ORIG_STYLE) == NULL)
    {
        const WcePendingCreateExcessState& pending = WceGetPendingCreateExcess();
        if (pending.active &&
            hwnd != ::GetDesktopWindow() &&
            ::GetWindowThreadProcessId(hwnd, NULL) == ::GetCurrentThreadId())
        {
            frameExW = pending.w;
            frameExH = pending.h;
        }
    }
    const int menuCompH = static_cast<int>(
        reinterpret_cast<INT_PTR>(::GetPropW(hwnd, WCECL_PROP_MENU_COMPENSATED_H)));
    const int exW = frameExW;
    const int exH = frameExH + menuCompH;
    if (exW > 0 && (prc->right - prc->left) > exW)
        prc->right -= exW;
    if (exH > 0 && (prc->bottom - prc->top) > exH)
        prc->bottom -= exH;
}

// Attach a desktop HMENU on behalf of a WinCE CommandBar / SHCreateMenuBar /
// WS_EX_CAPTIONOKBTN bar without shrinking the parent's client height.
// Updates WCECL_PROP_MENU_COMPENSATED_H before each SetWindowPos so synchronous
// WM_SIZE handlers see consistent GetWindowRect() values and never double-add.
inline BOOL WceAttachMenuPreservingClientHeight(HWND hwnd, HMENU hMenu)
{
    if (!hwnd || !::IsWindow(hwnd))
        return FALSE;

    const bool isTopLevel = (::GetWindowLongW(hwnd, GWL_STYLE) & WS_CHILD) == 0;
    const bool hadMenu = ::GetMenu(hwnd) != NULL;
    RECT beforeClient = {}, beforeWindow = {};
    const bool trackHeight = isTopLevel && !hadMenu && hMenu != NULL &&
                             !::IsIconic(hwnd) && !::IsZoomed(hwnd) &&
                             ::GetClientRect(hwnd, &beforeClient) &&
                             ::GetWindowRect(hwnd, &beforeWindow) &&
                             (beforeWindow.right > beforeWindow.left) &&
                             (beforeWindow.bottom > beforeWindow.top);

    if (!::SetMenu(hwnd, hMenu))
        return FALSE;

    if (hMenu != NULL)
        ::SetPropW(hwnd, WCECL_PROP_EMULATED_MENU, reinterpret_cast<HANDLE>(static_cast<uintptr_t>(1)));
    else
        ::RemovePropW(hwnd, WCECL_PROP_EMULATED_MENU);

    ::DrawMenuBar(hwnd);

    if (trackHeight)
    {
        WcePreserveLastError preserveError;
        RECT afterClient = {}, afterWindow = {};
        if (::GetClientRect(hwnd, &afterClient) && ::GetWindowRect(hwnd, &afterWindow))
        {
            const int beforeCliH = beforeClient.bottom - beforeClient.top;
            const int afterCliH = afterClient.bottom - afterClient.top;
            const int heightLoss = beforeCliH - afterCliH;
            const int alreadyComp = static_cast<int>(
                reinterpret_cast<INT_PTR>(::GetPropW(hwnd, WCECL_PROP_MENU_COMPENSATED_H)));
            const int toAdd = heightLoss - alreadyComp;
            if (toAdd > 0)
            {
                RECT work = {};
                WceGetHostMonitorRect(hwnd, NULL, &work);
                const int workH = work.bottom - work.top;
                const int curWinW = afterWindow.right - afterWindow.left;
                const int curWinH = afterWindow.bottom - afterWindow.top;
                int newWinH = curWinH + toAdd;
                if (workH > 0 && curWinH <= workH && newWinH > workH)
                    newWinH = workH;
                const int added1 = newWinH - curWinH;
                ::SetPropW(hwnd, WCECL_PROP_MENU_COMPENSATED_H,
                    reinterpret_cast<HANDLE>(static_cast<INT_PTR>(alreadyComp + added1)));
                ::SetWindowPos(hwnd, NULL, 0, 0, curWinW, newWinH,
                    SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE);
                ::DrawMenuBar(hwnd);

                // Reconcile once in case menu wrapping changed after layout.
                RECT finalClient = {}, finalWindow = {};
                if (::GetClientRect(hwnd, &finalClient) && ::GetWindowRect(hwnd, &finalWindow))
                {
                    const int targetCliH = beforeCliH - alreadyComp;
                    const int delta = targetCliH - (finalClient.bottom - finalClient.top);
                    if (delta > 0)
                    {
                        const int fWinH = finalWindow.bottom - finalWindow.top;
                        int adjH = fWinH + delta;
                        if (workH > 0 && fWinH <= workH && adjH > workH)
                            adjH = workH;
                        const int added2 = adjH - fWinH;
                        const int curComp = static_cast<int>(
                            reinterpret_cast<INT_PTR>(::GetPropW(hwnd, WCECL_PROP_MENU_COMPENSATED_H)));
                        ::SetPropW(hwnd, WCECL_PROP_MENU_COMPENSATED_H,
                            reinterpret_cast<HANDLE>(static_cast<INT_PTR>(curComp + added2)));
                        ::SetWindowPos(hwnd, NULL, 0, 0,
                            finalWindow.right - finalWindow.left, adjH,
                            SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE);
                    }
                }
            }
        }
    }
    return TRUE;
}
