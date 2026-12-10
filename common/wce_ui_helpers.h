#pragma once

#include <windows.h>

// Shared UI/windowing helper constants and inline utilities across COREDLL,
// AYGSHELL, COMMCTRL, and GX.

// Shared window-property protocol between COREDLL (WS_EX_CAPTIONOKBTN) and
// AYGSHELL (SHDoneButton / SHInitDialog) for the synthetic "OK" menu bar.
#define WCECL_PROP_CAPTION_OK_MENU     L"WCECL.CaptionOkMenu"
#define WCECL_CAPTION_OK_OWNED_MENU    1
#define WCECL_CAPTION_OK_APPENDED_ITEM 2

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
