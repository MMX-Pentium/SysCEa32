// Fullscreen/dialog/window helpers for the aygshell.dll shim.

#include "aygshell_internal.h"

static const WCHAR kPropFsActive[]      = L"WCECL.AygFsActive";
static const WCHAR kPropFsL[]           = L"WCECL.FsL";
static const WCHAR kPropFsT[]           = L"WCECL.FsT";
static const WCHAR kPropFsR[]           = L"WCECL.FsR";
static const WCHAR kPropFsB[]           = L"WCECL.FsB";
static const WCHAR kPropFsStyle[]       = L"WCECL.FsStyle";

static void SetPropInt(HWND hwnd, const WCHAR* name, int value)
{
    SetPropW(hwnd, name, reinterpret_cast<HANDLE>(static_cast<INT_PTR>(value)));
}

static int GetPropInt(HWND hwnd, const WCHAR* name)
{
    return static_cast<int>(reinterpret_cast<INT_PTR>(GetPropW(hwnd, name)));
}

// Apply a new window style and let the non-client frame follow it.
static void UpdateWindowStyle(HWND hwnd, LONG newStyle)
{
    if (GetWindowLongW(hwnd, GWL_STYLE) == newStyle)
        return;
    SetWindowLongW(hwnd, GWL_STYLE, newStyle);
    SetWindowPos(hwnd, NULL, 0, 0, 0, 0,
        SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED);
}

// Add the synthetic caption "OK" command used by SHDoneButton/SHInitDialog.
// Property value 1 means we created the whole menu bar, 2 means we appended
// IDOK to an application-owned menu bar. We never duplicate an existing IDOK.
static void AddSyntheticCaptionOk(HWND hwnd, LONG style)
{
    if (style & WS_CHILD)
        return;
    if (GetDlgItem(hwnd, IDOK))
        return;
    if (GetPropW(hwnd, WCECL_PROP_CAPTION_OK_MENU) != NULL)
        return;

    HMENU hMenu = GetMenu(hwnd);
    if (!hMenu)
    {
        hMenu = CreateMenu();
        if (!hMenu)
            return;
        if (!AppendMenuW(hMenu, MF_STRING, IDOK, L"OK"))
        {
            DestroyMenu(hMenu);
            return;
        }
        if (!WceAttachMenuPreservingClientHeight(hwnd, hMenu))
        {
            DestroyMenu(hMenu);
            return;
        }
        SetPropW(hwnd, WCECL_PROP_CAPTION_OK_MENU,
                 reinterpret_cast<HANDLE>(WCECL_CAPTION_OK_OWNED_MENU));
        return;
    }
    else
    {
        if (GetMenuState(hMenu, IDOK, MF_BYCOMMAND) != static_cast<UINT>(-1))
            return;
        if (!AppendMenuW(hMenu, MF_STRING | MF_RIGHTJUSTIFY, IDOK, L"OK"))
            return;
        SetPropW(hwnd, WCECL_PROP_CAPTION_OK_MENU,
                 reinterpret_cast<HANDLE>(WCECL_CAPTION_OK_APPENDED_ITEM));
    }
    DrawMenuBar(hwnd);
}

// Remove the synthetic caption OK item and, when we created the menu bar,
// destroy that menu so repeated SHDB_SHOW/SHDB_HIDE cycles cannot leak.
void RemoveSyntheticCaptionOk(HWND hwnd)
{
    HANDLE prop = GetPropW(hwnd, WCECL_PROP_CAPTION_OK_MENU);
    if (!prop)
        return;

    const INT_PTR kind = reinterpret_cast<INT_PTR>(prop);
    HMENU hMenu = GetMenu(hwnd);
    if (kind == WCECL_CAPTION_OK_OWNED_MENU)
    {
        // Only destroy the menu if it still matches our single-item synthetic OK
        // bar; if the app later replaced it with SetMenu / SHCreateMenuBar, leave
        // the application's menu intact.
        if (hMenu &&
            GetMenuItemCount(hMenu) == 1 &&
            GetMenuState(hMenu, IDOK, MF_BYCOMMAND) != static_cast<UINT>(-1) &&
            SetMenu(hwnd, NULL))
        {
            DestroyMenu(hMenu);
        }
    }
    else if (kind == WCECL_CAPTION_OK_APPENDED_ITEM && hMenu)
    {
        DeleteMenu(hMenu, IDOK, MF_BYCOMMAND);
    }
    RemovePropW(hwnd, WCECL_PROP_CAPTION_OK_MENU);
    if (hMenu)
        DrawMenuBar(hwnd);
}

// Keep a dialog on-screen without changing its size. Dialogs larger than the
// work area are aligned to its top-left corner rather than shrunk.
static void ClampDialogToWorkArea(HWND hDlg)
{
    if (GetWindowLongW(hDlg, GWL_STYLE) & WS_CHILD)
        return;

    RECT rcWork = {};
    WceGetHostWorkArea(&rcWork);

    RECT rc = {};
    if (!GetWindowRect(hDlg, &rc))
        return;

    const int cx = rc.right - rc.left;
    const int cy = rc.bottom - rc.top;
    int x = rc.left;
    int y = rc.top;
    if (x + cx > rcWork.right)
        x = rcWork.right - cx;
    if (y + cy > rcWork.bottom)
        y = rcWork.bottom - cy;
    if (x < rcWork.left)
        x = rcWork.left;
    if (y < rcWork.top)
        y = rcWork.top;

    if (x != rc.left || y != rc.top)
        SetWindowPos(hDlg, NULL, x, y, 0, 0,
            SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
}

// Size a dialog to the owner/parent client area for top-level windows, or to
// the desktop work area when there is no usable owner. Under ForceWindowed the
// dialog keeps its own size/frame, and an explicit virtual screen size centers
// the dialog at the emulated resolution instead of filling the desktop.
static void FitDialogFullScreen(HWND hDlg)
{
    RECT rcTarget = {};
    BOOL haveTarget = FALSE;
    const LONG style = GetWindowLongW(hDlg, GWL_STYLE);
    WceWindowModeConfig wm = {};
    WceQueryWindowModeConfigFromCoredll(&wm);

    if (!(style & WS_CHILD))
    {
        HWND hOwner = GetWindow(hDlg, GW_OWNER);
        if (hOwner && !IsIconic(hOwner) && IsWindowVisible(hOwner) &&
            GetClientRect(hOwner, &rcTarget) &&
            rcTarget.right > rcTarget.left && rcTarget.bottom > rcTarget.top)
        {
            MapWindowPoints(hOwner, NULL, reinterpret_cast<POINT*>(&rcTarget), 2);
            haveTarget = TRUE;
        }
    }
    else
    {
        HWND hParent = GetParent(hDlg);
        if (hParent && GetClientRect(hParent, &rcTarget) &&
            rcTarget.right > rcTarget.left && rcTarget.bottom > rcTarget.top)
        {
            // SetWindowPos on a WS_CHILD window uses parent-client coordinates.
            haveTarget = TRUE;
        }
    }

    if (!haveTarget)
    {
        // Top-level dialog without an owner and a configured virtual screen:
        // use the emulated client size and center it in the host work area.
        if (!(style & WS_CHILD) &&
            wm.screenWidth > 0 && wm.screenHeight > 0)
        {
            RECT rcWork = {};
            WceGetHostWorkArea(&rcWork);
            const int workW = rcWork.right - rcWork.left;
            const int workH = rcWork.bottom - rcWork.top;

            RECT rc = {};
            rc.right = wm.screenWidth;
            rc.bottom = wm.screenHeight;
            const LONG exStyle = GetWindowLongW(hDlg, GWL_EXSTYLE);
            AdjustWindowRectEx(&rc, style, GetMenu(hDlg) != NULL, exStyle);

            int cx = rc.right - rc.left;
            int cy = rc.bottom - rc.top;
            if (cx > workW)
                cx = workW;
            if (cy > workH)
                cy = workH;
            if (cx < 0)
                cx = 0;
            if (cy < 0)
                cy = 0;

            const int x = rcWork.left + (workW > cx ? (workW - cx) / 2 : 0);
            const int y = rcWork.top + (workH > cy ? (workH - cy) / 2 : 0);
            SetWindowPos(hDlg, NULL, x, y, cx, cy, SWP_NOZORDER | SWP_NOACTIVATE);
            return;
        }

        // ForceWindowed without a virtual size: keep the dialog's current size
        // when it fits the work area, and clamp only its position.
        if (!(style & WS_CHILD) && wm.forceWindowed != 0)
        {
            RECT rcWork = {};
            WceGetHostWorkArea(&rcWork);
            const int workW = rcWork.right - rcWork.left;
            const int workH = rcWork.bottom - rcWork.top;

            RECT rc = {};
            if (!GetWindowRect(hDlg, &rc))
                SetRect(&rc, rcWork.left, rcWork.top, rcWork.left, rcWork.top);

            int cx = rc.right - rc.left;
            int cy = rc.bottom - rc.top;
            if (cx <= 0 || cy <= 0)
            {
                cx = workW;
                cy = workH;
            }
            if (cx > workW)
                cx = workW;
            if (cy > workH)
                cy = workH;

            SetWindowPos(hDlg, NULL, rc.left, rc.top, cx, cy,
                SWP_NOZORDER | SWP_NOACTIVATE);
            ClampDialogToWorkArea(hDlg);
            return;
        }

        WceGetHostWorkArea(&rcTarget);
    }

    SetWindowPos(hDlg, NULL, rcTarget.left, rcTarget.top,
                 rcTarget.right - rcTarget.left, rcTarget.bottom - rcTarget.top,
                 SWP_NOZORDER | SWP_NOACTIVATE);
}

extern "C" {

BOOL WINAPI SHInitExtraControls_WCE(void)
{
    RegisterPocketPcClasses(g_hModule ? g_hModule : GetModuleHandleW(NULL));
    INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_WIN95_CLASSES | ICC_BAR_CLASSES | ICC_DATE_CLASSES | ICC_UPDOWN_CLASS };
    InitCommonControlsEx(&icc);
    return TRUE;
}

BOOL WINAPI SHDoneButton_WCE(HWND hwndRequester, DWORD dwState)
{
    if (!hwndRequester || !IsWindow(hwndRequester))
        return FALSE;

    if (dwState & (SHDB_SHOW | SHDB_SHOWCANCEL))
    {
        const LONG style = GetWindowLongW(hwndRequester, GWL_STYLE);
        if (!(style & WS_SYSMENU))
            UpdateWindowStyle(hwndRequester, style | WS_SYSMENU);
    }

    if (dwState & SHDB_SHOW)
    {
        const LONG style = GetWindowLongW(hwndRequester, GWL_STYLE);
        AddSyntheticCaptionOk(hwndRequester, style);
    }

    if (dwState & SHDB_SHOWCANCEL)
        RemoveSyntheticCaptionOk(hwndRequester);

    if (dwState & SHDB_HIDE)
    {
        const LONG style = GetWindowLongW(hwndRequester, GWL_STYLE);
        if (style & WS_SYSMENU)
            UpdateWindowStyle(hwndRequester, style & ~WS_SYSMENU);
        RemoveSyntheticCaptionOk(hwndRequester);
        SetWindowPos(hwndRequester, NULL, 0, 0, 0, 0,
            SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED);
    }

    return TRUE;
}

BOOL WINAPI SHInitDialog_WCE(WCE_SHINITDLGINFO* pshidi)
{
    if (!pshidi || !pshidi->hDlg || !IsWindow(pshidi->hDlg))
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    const DWORD flags = pshidi->dwFlags;

    WceWindowModeConfig wm = {};
    WceQueryWindowModeConfigFromCoredll(&wm);

    // ForceWindowed keeps the dialog caption even for a FULLSCREENNOMENUBAR
    // dialog; only the menu bar is removed below. FitDialogFullScreen then
    // applies the windowed or virtual-screen sizing.
    if (wm.forceWindowed != 0 && (flags & SHIDIF_FULLSCREENNOMENUBAR) != 0)
    {
        const LONG style = GetWindowLongW(pshidi->hDlg, GWL_STYLE);
        if (!(style & WS_CHILD) && !(style & WS_CAPTION))
            UpdateWindowStyle(pshidi->hDlg, style | WS_CAPTION | WS_SYSMENU);
    }

    if (flags & (SHIDIF_EMPTYMENU | SHIDIF_FULLSCREENNOMENUBAR))
    {
        RemoveSyntheticCaptionOk(pshidi->hDlg);
        SetMenu(pshidi->hDlg, NULL);
    }

    if (flags & SHIDIF_DONEBUTTON)
        SHDoneButton_WCE(pshidi->hDlg, SHDB_SHOW);

    if (flags & (SHIDIF_SIZEDLGFULLSCREEN | SHIDIF_FULLSCREENNOMENUBAR))
    {
        FitDialogFullScreen(pshidi->hDlg);
    }
    else if (flags & SHIDIF_SIZEDLG)
    {
        ClampDialogToWorkArea(pshidi->hDlg);
    }

    if (flags & SHIDIF_SIPDOWN)
    {
        CoredllSipProcs sip = {};
        EnsureCoredllSipProcs(&sip);
        if (sip.pSipShowIM)
            sip.pSipShowIM(0);
    }

    return TRUE;
}

BOOL WINAPI SHFullScreen_WCE(HWND hwndRequester, DWORD dwState)
{
    if (!hwndRequester || !IsWindow(hwndRequester))
        return FALSE;

    WceWindowModeConfig wm = {};
    WceQueryWindowModeConfigFromCoredll(&wm);

    if (dwState & SHFS_HIDESIPBUTTON)
    {
        CoredllSipProcs sip = {};
        EnsureCoredllSipProcs(&sip);
        if (sip.pSipShowIM)
            sip.pSipShowIM(0);
    }

    if (dwState & SHFS_HIDETASKBAR)
    {
        LONG style = GetWindowLongW(hwndRequester, GWL_STYLE);
        if (!(style & WS_CHILD))
        {
            if (wm.forceWindowed != 0)
            {
                // ForceWindowed never takes over the desktop: keep the window
                // frame and (optionally) size the client area to the virtual
                // screen instead of stripping the frame and covering the
                // monitor.
                if (wm.screenWidth > 0 && wm.screenHeight > 0)
                {
                    if ((style & (WS_CAPTION | WS_SYSMENU)) != (WS_CAPTION | WS_SYSMENU))
                    {
                        style |= WS_CAPTION | WS_SYSMENU;
                        UpdateWindowStyle(hwndRequester, style);
                    }

                    RECT rc = {};
                    rc.right = wm.screenWidth;
                    rc.bottom = wm.screenHeight;
                    const LONG exStyle = GetWindowLongW(hwndRequester, GWL_EXSTYLE);
                    AdjustWindowRectEx(&rc, style, GetMenu(hwndRequester) != NULL, exStyle);

                    int width = rc.right - rc.left;
                    int height = rc.bottom - rc.top;
                    RECT rcWork = {};
                    WceGetHostWorkArea(&rcWork);
                    const int workW = rcWork.right - rcWork.left;
                    const int workH = rcWork.bottom - rcWork.top;
                    if (workW > 0 && width > workW)
                        width = workW;
                    if (workH > 0 && height > workH)
                        height = workH;

                    SetWindowPos(hwndRequester, NULL, 0, 0, width, height,
                        SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE);
                }
            }
            else
            {
                if (GetPropW(hwndRequester, kPropFsActive) == NULL)
                {
                    RECT rc = {};
                    BOOL gotRect = FALSE;
                    if (IsIconic(hwndRequester))
                    {
                        WINDOWPLACEMENT wp = {};
                        wp.length = sizeof(wp);
                        if (GetWindowPlacement(hwndRequester, &wp))
                        {
                            rc = wp.rcNormalPosition;
                            gotRect = TRUE;
                        }
                    }
                    else
                    {
                        gotRect = GetWindowRect(hwndRequester, &rc);
                    }
                    if (gotRect)
                    {
                        SetPropInt(hwndRequester, kPropFsStyle, static_cast<int>(style));
                        SetPropInt(hwndRequester, kPropFsL, rc.left);
                        SetPropInt(hwndRequester, kPropFsT, rc.top);
                        SetPropInt(hwndRequester, kPropFsR, rc.right);
                        SetPropInt(hwndRequester, kPropFsB, rc.bottom);
                        SetPropW(hwndRequester, kPropFsActive, reinterpret_cast<HANDLE>(1));
                    }
                }

                const LONG fsStyle = style & ~(WS_CAPTION | WS_THICKFRAME);
                if (fsStyle != style)
                    SetWindowLongW(hwndRequester, GWL_STYLE, fsStyle);

                RECT target = {};
                WceGetHostMonitorRect(hwndRequester, &target, NULL);

                SetWindowPos(hwndRequester, NULL, target.left, target.top,
                             target.right - target.left, target.bottom - target.top,
                             SWP_FRAMECHANGED | SWP_NOZORDER | SWP_NOACTIVATE);
            }
        }
    }

    if (dwState & SHFS_SHOWTASKBAR)
    {
        if (wm.forceWindowed != 0 &&
            GetPropW(hwndRequester, kPropFsActive) == NULL)
            return TRUE;

        if (GetPropW(hwndRequester, kPropFsActive) != NULL)
        {
            RECT rc = {};
            rc.left = GetPropInt(hwndRequester, kPropFsL);
            rc.top = GetPropInt(hwndRequester, kPropFsT);
            rc.right = GetPropInt(hwndRequester, kPropFsR);
            rc.bottom = GetPropInt(hwndRequester, kPropFsB);
            const LONG savedStyle =
                static_cast<LONG>(GetPropInt(hwndRequester, kPropFsStyle));
            const LONG curStyle = GetWindowLongW(hwndRequester, GWL_STYLE);
            const LONG restoredStyle =
                (curStyle & ~(WS_CAPTION | WS_THICKFRAME)) |
                (savedStyle & (WS_CAPTION | WS_THICKFRAME));

            SetWindowLongW(hwndRequester, GWL_STYLE, restoredStyle);
            SetWindowPos(hwndRequester, NULL, rc.left, rc.top,
                         rc.right - rc.left, rc.bottom - rc.top,
                         SWP_FRAMECHANGED | SWP_NOZORDER | SWP_NOACTIVATE);

            RemovePropW(hwndRequester, kPropFsL);
            RemovePropW(hwndRequester, kPropFsT);
            RemovePropW(hwndRequester, kPropFsR);
            RemovePropW(hwndRequester, kPropFsB);
            RemovePropW(hwndRequester, kPropFsStyle);
            RemovePropW(hwndRequester, kPropFsActive);
        }
    }

    // SHFS_SHOWSTARTICON / SHFS_HIDESTARTICON: the desktop has no Pocket PC
    // start button to toggle, so the state is accepted without side effects.
    return TRUE;
}

BOOL WINAPI SHHandleWMActivate_WCE(HWND hwnd, WPARAM wParam, LPARAM lParam, WCE_SHACTIVATEINFO* psai, DWORD dwFlags)
{
    // WinCE passes the newly activated window in lParam; desktop focus is
    // driven by WM_ACTIVATE itself, so no extra handling is needed.
    (void)lParam;
    if (!psai || psai->cbSize < sizeof(WCE_SHACTIVATEINFO))
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    const BOOL active = (LOWORD(wParam) != WA_INACTIVE);
    const BOOL isInputDialog = (dwFlags & SHA_INPUTDIALOG) != 0;

    if (!active)
    {
        psai->fActive = 0;

        HWND focused = GetFocus();
        if (focused && (focused == hwnd || IsChild(hwnd, focused)))
            psai->hwndLastFocus = focused;

        // Remember the SIP state so activation can restore it.
        WCE_SIPINFO si = {};
        si.cbSize = sizeof(si);
        BOOL sipUp = FALSE;
        if (SHSipInfo_WCE(SPI_GETSIPINFO, 0, &si, 0))
            sipUp = (si.fdwFlags & 1u) != 0;
        psai->fSipUp = sipUp ? 1u : 0u;
        psai->fSipOnDeactivation = sipUp ? 1u : 0u;

        // Input dialogs keep the SIP open across deactivation.
        if (!isInputDialog && sipUp)
            SHSipPreference_WCE(hwnd, SIP_DOWN);
        return TRUE;
    }

    psai->fActive = 1;

    if (psai->hwndLastFocus && IsWindow(psai->hwndLastFocus) &&
        (psai->hwndLastFocus == hwnd || IsChild(hwnd, psai->hwndLastFocus)))
    {
        SetFocus(psai->hwndLastFocus);
    }

    if (!isInputDialog)
    {
        // fSipUp holds the state to restore, whether preset by the app or
        // captured on deactivation.
        SHSipPreference_WCE(hwnd, psai->fSipUp ? SIP_UP : SIP_DOWN);
    }
    return TRUE;
}

BOOL WINAPI SHNavigateBack_WCE(void)
{
    // Process-local back navigation: the desktop shell has no navigation
    // stack, so fall back to the owner window or the preceding top-level
    // window of this process in Z-order.
    const DWORD pid = GetCurrentProcessId();

    HWND hCur = GetActiveWindow();
    if (!hCur)
    {
        HWND hFg = GetForegroundWindow();
        DWORD fgPid = 0;
        if (hFg && GetWindowThreadProcessId(hFg, &fgPid) && fgPid == pid)
            hCur = hFg;
    }
    if (!hCur || !IsWindow(hCur))
        return FALSE;

    HWND hOwner = GetWindow(hCur, GW_OWNER);
    if (hOwner && IsWindow(hOwner) && IsWindowVisible(hOwner) && IsWindowEnabled(hOwner))
    {
        DWORD ownerPid = 0;
        GetWindowThreadProcessId(hOwner, &ownerPid);
        if (ownerPid == pid)
        {
            SetActiveWindow(hOwner);
            SetForegroundWindow(hOwner);
            return TRUE;
        }
    }

    // Bounded Z-order walk towards the bottom of the desktop.
    HWND cand = GetWindow(hCur, GW_HWNDNEXT);
    for (int i = 0; cand && i < 256; ++i, cand = GetWindow(cand, GW_HWNDNEXT))
    {
        DWORD candPid = 0;
        if (cand == hCur)
            continue;
        if (!GetWindowThreadProcessId(cand, &candPid) || candPid != pid)
            continue;
        if (!IsWindowVisible(cand) || !IsWindowEnabled(cand))
            continue;
        if ((GetWindowLongW(cand, GWL_STYLE) & WS_CHILD) != 0)
            continue;
        if ((GetWindowLongW(cand, GWL_EXSTYLE) & WS_EX_TOOLWINDOW) != 0)
            continue;
        SetActiveWindow(cand);
        SetForegroundWindow(cand);
        return TRUE;
    }

    // Never close or hide the only window; just report that there is no
    // previous window to go back to.
    return FALSE;
}

BOOL WINAPI SHHdrGrpSepLineDraw_WCE(HWND hwndDlg, HWND hwndCtrl, HDC hdc, DWORD dwFlags)
{
    (void)dwFlags;
    if (!hdc)
        return FALSE;

    // Derive the header rectangle from the group control, in the coordinate
    // space of the DC. A dialog DC uses dialog-client coordinates; when no
    // dialog is supplied the control's own client rectangle is used.
    RECT rc = {};
    if (hwndDlg && IsWindow(hwndDlg) && hwndCtrl && GetWindowRect(hwndCtrl, &rc))
    {
        MapWindowPoints(NULL, hwndDlg, reinterpret_cast<POINT*>(&rc), 2);
    }
    else if (hwndCtrl && GetClientRect(hwndCtrl, &rc))
    {
        // rc already uses the control's client coordinates.
    }
    else if (hwndDlg && GetClientRect(hwndDlg, &rc))
    {
        // rc already uses the dialog's client coordinates.
    }
    else
    {
        return FALSE;
    }

    if (rc.right <= rc.left || rc.bottom <= rc.top)
        return FALSE;

    const int y = rc.top + (rc.bottom - rc.top) / 2;
    HPEN pen = CreatePen(PS_SOLID, 1, GetSysColor(COLOR_BTNSHADOW));
    if (!pen)
        return FALSE;
    HGDIOBJ oldPen = SelectObject(hdc, pen);
    MoveToEx(hdc, rc.left, y, NULL);
    LineTo(hdc, rc.right, y);
    SelectObject(hdc, oldPen);
    DeleteObject(pen);
    return TRUE;
}

static thread_local WNDPROC g_pendingWorkerWndProc = NULL;
static thread_local LONG_PTR g_pendingWorkerParam = 0;

static LRESULT CALLBACK WorkerWndProcBootstrap(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam)
{
    WNDPROC proc = g_pendingWorkerWndProc;
    LONG_PTR param = g_pendingWorkerParam;
    if (proc)
    {
        g_pendingWorkerWndProc = NULL;
        g_pendingWorkerParam = 0;
        SetWindowLongPtrW(hwnd, 0, param);
        SetWindowLongPtrW(hwnd, GWLP_WNDPROC, reinterpret_cast<LONG_PTR>(proc));
        return CallWindowProcW(proc, hwnd, msg, wParam, lParam);
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

HWND WINAPI SHCreateWorkerWindow_WCE(WNDPROC pfnWndProc, HWND hwndParent, DWORD dwExStyle, DWORD dwStyle, HMENU hmenu, LONG_PTR lParam)
{
    static const WCHAR kWorkerCls[] = L"WCE_AYG_WORKER";
    WNDCLASSW wc = {};
    HINSTANCE hInst = g_hModule ? g_hModule : GetModuleHandleW(NULL);
    if (!GetClassInfoW(hInst, kWorkerCls, &wc))
    {
        wc.lpfnWndProc = WorkerWndProcBootstrap;
        wc.cbWndExtra = sizeof(LONG_PTR);
        wc.hInstance = hInst;
        wc.lpszClassName = kWorkerCls;
        RegisterClassW(&wc);
    }
    WNDPROC targetProc = pfnWndProc ? pfnWndProc : DefWindowProcW;
    WNDPROC prevProc = g_pendingWorkerWndProc;
    LONG_PTR prevParam = g_pendingWorkerParam;
    g_pendingWorkerWndProc = targetProc;
    g_pendingWorkerParam = lParam;
    HWND h = CreateWindowExW(dwExStyle, kWorkerCls, L"", dwStyle,
                             0, 0, 0, 0, hwndParent, hmenu, hInst,
                             reinterpret_cast<LPVOID>(static_cast<INT_PTR>(lParam)));
    if (g_pendingWorkerWndProc == targetProc && h)
    {
        SetWindowLongPtrW(h, 0, lParam);
        SetWindowLongPtrW(h, GWLP_WNDPROC, reinterpret_cast<LONG_PTR>(targetProc));
    }
    g_pendingWorkerWndProc = prevProc;
    g_pendingWorkerParam = prevParam;
    return h;
}

BOOL WINAPI SHHandleActivate_WCE(HWND h, WPARAM w, LPARAM l, WCE_SHACTIVATEINFO* p, DWORD f) { return SHHandleWMActivate_WCE(h, w, l, p, f); }

BOOL WINAPI SHHandleSipChange_WCE(HWND hwnd, WPARAM wParam, LPARAM lParam, WCE_SHACTIVATEINFO* psai)
{
    // Called for SIP state changes regardless of wParam, unlike
    // SHHandleWMSettingChange_WCE which filters on SPI_SETSIPINFO.
    (void)hwnd;
    (void)wParam;
    (void)lParam;
    if (!psai || psai->cbSize < sizeof(WCE_SHACTIVATEINFO))
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    WCE_SIPINFO si = {};
    si.cbSize = sizeof(si);
    if (SHSipInfo_WCE(SPI_GETSIPINFO, 0, &si, 0))
        psai->fSipUp = (si.fdwFlags & 1u) ? 1u : 0u;
    return TRUE;
}

} // extern "C"
