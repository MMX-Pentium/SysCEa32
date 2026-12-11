// Native ARMNT WinCE aygshell.dll compatibility shim: DLL entry point, SIP
// state, and the remaining shell/dialog/notify/clipboard/input APIs. The menu
// bar, image loading and fullscreen/dialog helpers live in their own
// translation units.

#include "aygshell_internal.h"

HMODULE g_hModule = NULL;
static HWND g_appKeyHwnds[256] = {};

BOOL APIENTRY DllMain(HMODULE hModule, DWORD reason, LPVOID reserved)
{
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH)
    {
        g_hModule = hModule;
        RegisterPocketPcClasses(hModule);
    }
    return TRUE;
}

// --- Shared aygshell compatibility helpers ----------------------------------

// The WinCE SIP state is owned by COREDLL.dll on this shim. CoredllSipProcs
// and its PFN typedefs are declared in aygshell_internal.h for the dialog and
// fullscreen helpers.
void EnsureCoredllSipProcs(CoredllSipProcs* procs)
{
    if (!procs)
        return;

    procs->pSipShowIM = reinterpret_cast<PFN_SipShowIM>(
        WCE_RESOLVE_CORE_PROC_CACHED("SipShowIM"));
    procs->pSipGetInfo = reinterpret_cast<PFN_SipGetInfo>(
        WCE_RESOLVE_CORE_PROC_CACHED("SipGetInfo"));
    procs->pSipSetInfo = reinterpret_cast<PFN_SipSetInfo>(
        WCE_RESOLVE_CORE_PROC_CACHED("SipSetInfo"));
}

extern "C" {

BOOL WINAPI SHSipInfo_WCE(UINT uiAction, UINT uiParam, PVOID pvParam, UINT fWinIni)
{
    (void)uiParam;
    (void)fWinIni;
    if (uiAction == SPI_GETSIPINFO)
    {
        WCE_SIPINFO* si = reinterpret_cast<WCE_SIPINFO*>(pvParam);
        if (!si || si->cbSize < offsetof(WCE_SIPINFO, dwImDataSize))
            return FALSE;

        CoredllSipProcs sip = {};
        EnsureCoredllSipProcs(&sip);
        if (sip.pSipGetInfo)
            return sip.pSipGetInfo(si);

        // COREDLL unavailable: report the configured virtual screen when set,
        // otherwise the desktop work area, with the SIP down.
        WceWindowModeConfig wm = {};
        WceQueryWindowModeConfigFromCoredll(&wm);
        si->fdwFlags = 0;
        if (wm.screenWidth > 0 && wm.screenHeight > 0)
        {
            SetRect(&si->rcVisibleDesktop, 0, 0, wm.screenWidth, wm.screenHeight);
        }
        else
        {
            WceGetHostWorkArea(&si->rcVisibleDesktop);
        }
        SetRect(&si->rcSipRect, 0, si->rcVisibleDesktop.bottom, si->rcVisibleDesktop.right, si->rcVisibleDesktop.bottom);
        return TRUE;
    }
    if (uiAction == SPI_SETSIPINFO)
    {
        if (!pvParam)
            return FALSE;

        CoredllSipProcs sip = {};
        EnsureCoredllSipProcs(&sip);
        if (sip.pSipSetInfo)
            return sip.pSipSetInfo(reinterpret_cast<const WCE_SIPINFO*>(pvParam));
        return TRUE;
    }
    return SystemParametersInfoW(uiAction, uiParam, pvParam, fWinIni);
}

BOOL WINAPI SHSipPreference_WCE(HWND hwnd, int st)
{
    // NULL means "the active window"; a non-NULL handle must be a real window.
    if (hwnd && !IsWindow(hwnd))
    {
        SetLastError(ERROR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }

    CoredllSipProcs sip = {};
    EnsureCoredllSipProcs(&sip);
    if (sip.pSipShowIM)
    {
        switch (st)
        {
        case SIP_UP:
            sip.pSipShowIM(1);
            break;
        case SIP_DOWN:
        case SIP_FORCEDOWN:
            sip.pSipShowIM(0);
            break;
        default:
            break;
        }
    }
    return TRUE;
}

BOOL WINAPI SHHandleWMSettingChange_WCE(HWND hwnd, WPARAM wParam, LPARAM lParam, WCE_SHACTIVATEINFO* psai)
{
    (void)hwnd;
    (void)lParam;
    if (!psai || psai->cbSize < sizeof(WCE_SHACTIVATEINFO))
        return FALSE;

    if (wParam == SPI_SETSIPINFO)
    {
        WCE_SIPINFO si = {};
        si.cbSize = sizeof(si);
        if (SHSipInfo_WCE(SPI_GETSIPINFO, 0, &si, 0))
            psai->fSipUp = (si.fdwFlags & 1u) ? 1u : 0u;
    }
    return TRUE;
}

void WINAPI SHSendBackToFocusWindow_WCE(UINT uMsg, WPARAM wp, LPARAM lp)
{
    HWND hFocus = GetFocus();
    if (hFocus && IsWindow(hFocus))
        SendMessageW(hFocus, uMsg, wp, lp);
}

DWORD WINAPI SHRecognizeGesture_WCE(WCE_SHRGINFO* shrg)
{
    if (!shrg || shrg->cbSize < sizeof(WCE_SHRGINFO))
        return 0;
    // Desktop mouse clicks do not trigger Pocket PC tap-and-hold animations by default.
    return 0;
}

BOOL WINAPI SHSetAppKeyWndAssoc_WCE(BYTE bVk, HWND hwnd)
{
    g_appKeyHwnds[bVk] = hwnd;
    return TRUE;
}

// WinCE signature: BYTE SHGetAppKeyAssoc(LPCTSTR ptszApp);
// Returns the hardware app key virtual-key code (VK_APP1..VK_APP6) associated
// with ptszApp, or 0 if no hardware key is associated.
BYTE WINAPI SHGetAppKeyAssoc_WCE(LPCWSTR ptszApp)
{
    if (!ptszApp || !ptszApp[0])
        return 0;
    return 0;
}

BOOL WINAPI SHSetNavBarText_WCE(HWND hwndRequester, LPCTSTR pszText)
{
    if (!hwndRequester || !IsWindow(hwndRequester))
        return FALSE;
    return SetWindowTextW(hwndRequester, pszText ? pszText : L"");
}

BOOL WINAPI SHCloseApps_WCE(DWORD dwMemSought)
{
    (void)dwMemSought;
    return TRUE;
}

HRESULT WINAPI SHCreateNewItem_WCE(HWND hwndOwner, REFCLSID rclsid)
{
    (void)hwndOwner;
    (void)rclsid;
    return E_NOTIMPL;
}

HFONT WINAPI SHCreateSystemFont_WCE(int iSize, int iWeight)
{
    LOGFONTW lf = {};
    lf.lfHeight = iSize ? iSize : -12;
    lf.lfWeight = iWeight ? iWeight : FW_NORMAL;
    lf.lfCharSet = DEFAULT_CHARSET;
    wcscpy(lf.lfFaceName, L"Tahoma");
    return CreateFontIndirectW(&lf);
}

BOOL WINAPI SHTrackPopupMenu_WCE(HMENU hmenu, UINT fuFlags, int x, int y, HWND hwnd, LPTPMPARAMS lptpm)
{
    return TrackPopupMenuEx(hmenu, fuFlags, x, y, hwnd, lptpm);
}

int WINAPI SHMessageBox_WCE(HWND hWnd, LPCWSTR lpText, LPCWSTR lpCaption, UINT uType)
{
    return MessageBoxW(hWnd, lpText, lpCaption, uType);
}

LRESULT WINAPI SHNotificationAdd_WCE(void* pndAdd) { (void)pndAdd; return ERROR_SUCCESS; }
LRESULT WINAPI SHNotificationUpdate_WCE(DWORD grnumUpdateMask, void* pndNew) { (void)grnumUpdateMask; (void)pndNew; return ERROR_SUCCESS; }
LRESULT WINAPI SHNotificationRemove_WCE(const CLSID* pclsid, DWORD dwID) { (void)pclsid; (void)dwID; return ERROR_SUCCESS; }
LRESULT WINAPI SHNotificationGetData_WCE(const CLSID* pclsid, DWORD dwID, void* pndBuffer) { (void)pclsid; (void)dwID; (void)pndBuffer; return ERROR_FILE_NOT_FOUND; }

BOOL WINAPI SHGetInputContext_WCE(HWND hwnd, DWORD dwFeature, LPVOID lpValue, LPDWORD lpdwSize)
{
    (void)hwnd; (void)dwFeature; (void)lpValue;
    if (lpdwSize) *lpdwSize = 0;
    return FALSE;
}

BOOL WINAPI SHSetInputContext_WCE(HWND hwnd, DWORD dwFeature, LPCVOID lpValue)
{
    (void)hwnd; (void)dwFeature; (void)lpValue;
    return TRUE;
}

void WINAPI SHInputDialog_WCE(HWND hwnd, UINT uMsg, WPARAM wParam)
{
    (void)hwnd; (void)uMsg; (void)wParam;
}

BOOL WINAPI SHForceBaseState_WCE(void) { return TRUE; }
BOOL WINAPI SHGetAutoRunPath_WCE(LPWSTR pAutoRunPath)
{
    if (pAutoRunPath) pAutoRunPath[0] = L'\0';
    return FALSE;
}

BOOL WINAPI ExitWindowsEx_WCE(UINT uFlags, DWORD dwReason)
{
    (void)uFlags; (void)dwReason;
    return FALSE;
}

// Shlwapi-style Path / Shell_Alloc helpers exported by Pocket PC aygshell.dll
LPWSTR WINAPI PathAddBackslash_WCE(LPWSTR lpszPath) { return ::PathAddBackslashW(lpszPath); }
LPWSTR WINAPI PathCombine_WCE(LPWSTR lpszDest, LPCWSTR lpszDir, LPCWSTR lpszFile) { return ::PathCombineW(lpszDest, lpszDir, lpszFile); }
LPWSTR WINAPI PathFindExtension_WCE(LPCWSTR pszPath) { return ::PathFindExtensionW(pszPath); }
LPWSTR WINAPI PathFindFileName_WCE(LPCWSTR pPath) { return ::PathFindFileNameW(pPath); }
BOOL WINAPI PathIsRelative_WCE(LPCWSTR lpszPath) { return ::PathIsRelativeW(lpszPath); }
LPWSTR WINAPI PathRemoveBackslash_WCE(LPWSTR lpszPath) { return ::PathRemoveBackslashW(lpszPath); }
void WINAPI PathRemoveBlanks_WCE(LPWSTR lpszString) { ::PathRemoveBlanksW(lpszString); }
LPWSTR WINAPI StrStrI_WCE(LPCWSTR pszFirst, LPCWSTR pszSrch) { return ::StrStrIW(pszFirst, pszSrch); }

LPVOID WINAPI Shell_Alloc_WCE(SIZE_T cb) { return LocalAlloc(LPTR, cb); }
void WINAPI Shell_Free_WCE(LPVOID pv) { if (pv) LocalFree(pv); }
LPWSTR WINAPI Shell_AllocString_WCE(LPCWSTR psz)
{
    if (!psz) return NULL;
    size_t n = wcslen(psz) + 1;
    LPWSTR p = static_cast<LPWSTR>(LocalAlloc(LMEM_FIXED, n * sizeof(WCHAR)));
    if (p) memcpy(p, psz, n * sizeof(WCHAR));
    return p;
}
LPWSTR WINAPI Shell_CatStrAlloc_WCE(LPCWSTR psz1, LPCWSTR psz2)
{
    size_t n1 = psz1 ? wcslen(psz1) : 0;
    size_t n2 = psz2 ? wcslen(psz2) : 0;
    LPWSTR p = static_cast<LPWSTR>(LocalAlloc(LMEM_FIXED, (n1 + n2 + 1) * sizeof(WCHAR)));
    if (!p) return NULL;
    if (n1) memcpy(p, psz1, n1 * sizeof(WCHAR));
    if (n2) memcpy(p + n1, psz2, n2 * sizeof(WCHAR));
    p[n1 + n2] = L'\0';
    return p;
}
LPWSTR WINAPI Shell_LoadStringAlloc_WCE(HINSTANCE hInst, UINT uID)
{
    HINSTANCE h = hInst ? hInst : GetModuleHandleW(NULL);

    // With cchBufferMax == 0, LoadStringW returns the exact length and hands
    // back a read-only pointer to the resource string instead of copying it.
    LPCWSTR pReadOnly = NULL;
    int len = LoadStringW(h, uID, reinterpret_cast<LPWSTR>(&pReadOnly), 0);
    if (len > 0 && pReadOnly)
    {
        const size_t chars = static_cast<size_t>(len);
        LPWSTR p = static_cast<LPWSTR>(LocalAlloc(LMEM_FIXED, (chars + 1) * sizeof(WCHAR)));
        if (!p)
            return NULL;
        memcpy(p, pReadOnly, chars * sizeof(WCHAR));
        p[chars] = L'\0';
        return p;
    }

    // Fallback for hosts that do not support the zero-length pointer trick:
    // grow a temporary buffer until the whole string fits.
    for (int cap = 256; cap <= 1024 * 1024; cap *= 2)
    {
        LPWSTR buf = static_cast<LPWSTR>(LocalAlloc(LMEM_FIXED, static_cast<size_t>(cap) * sizeof(WCHAR)));
        if (!buf)
            return NULL;
        int n = LoadStringW(h, uID, buf, cap);
        if (n <= 0)
        {
            LocalFree(buf);
            return NULL;
        }
        // Grow unless the result clearly fit with room for the terminator;
        // this avoids accepting a silently truncated string.
        if (n < cap - 1)
            return buf;
        LocalFree(buf);
    }
    return NULL;
}

void WINAPI CancelSIPUp_WCE(void) {}
BOOL WINAPI SHAppNotifyDone_WCE(void) { return TRUE; }
BOOL WINAPI SHChangeNotifyRegister_WCE(HWND h, void* p) { (void)h; (void)p; return TRUE; }
BOOL WINAPI SHChangeNotifyDeregister_WCE(HWND h) { (void)h; return TRUE; }
void WINAPI SHChangeNotifyFree_WCE(void* p) { if (p) LocalFree(p); }

// Subclassing helper: WinCE signature-compatible wrapper around
// SetWindowLong(GWLP_WNDPROC). Returns the previous window procedure.
WNDPROC WINAPI SubClassThisWindow_WCE(HWND hwnd, WNDPROC newProc)
{
    if (!hwnd || !newProc) return NULL;
    return reinterpret_cast<WNDPROC>(
        ::SetWindowLongW(hwnd, GWLP_WNDPROC, reinterpret_cast<LONG_PTR>(newProc)));
}

// Standard Pocket PC / WinCE feature level reported by aygshell.
DWORD WINAPI SHGetDeviceFeatureLevel_WCE(void)
{
    return 1u;
}

// Pocket PC had a soft-key context menu helper; no desktop equivalent, and
// callers treat FALSE as "no context menu handling needed".
BOOL WINAPI SHCheckForContextMenu_WCE(HWND hwnd, LPARAM lParam, BOOL fShowMenu)
{
    (void)hwnd; (void)lParam; (void)fShowMenu;
    return FALSE;
}

// The WinCE font manager services are provided by GWES on device only.
HANDLE WINAPI SHFontMgrCreate_WCE(LPVOID pInfo)
{
    (void)pInfo;
    SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return NULL;
}

HRESULT WINAPI SHFontMgrManageFonts_WCE(HANDLE hMgr, DWORD dwOp, LPVOID pData)
{
    (void)hMgr; (void)dwOp; (void)pData;
    return E_NOTIMPL;
}

BOOL WINAPI SHFontMgrDestroy_WCE(HANDLE hMgr)
{
    (void)hMgr;
    SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return FALSE;
}

// Shell context-menu extension hosting is not available off-device.
HRESULT WINAPI SHLoadContextMenuExtensions_WCE(IUnknown* punkOwner, LPCWSTR pszContext,
                                               LPCWSTR pszClass, HMENU hmenu, UINT idCmdFirst,
                                               UINT idCmdLast, HANDLE* phCMExtensions)
{
    (void)punkOwner; (void)pszContext; (void)pszClass; (void)hmenu;
    (void)idCmdFirst; (void)idCmdLast;
    if (phCMExtensions) *phCMExtensions = NULL;
    return E_NOTIMPL;
}

HRESULT WINAPI SHInvokeContextMenuCommand_WCE(HWND hwndOwner, UINT idCmd, HANDLE hCMExtensions)
{
    (void)hwndOwner; (void)idCmd; (void)hCMExtensions;
    return E_NOTIMPL;
}

HRESULT WINAPI SHFreeContextMenuExtensions_WCE(HANDLE hCMExtensions)
{
    (void)hCMExtensions;
    return E_NOTIMPL;
}

// Device-provisioning XML processing requires the WinCE DM service.
HRESULT WINAPI DMProcessConfigXML_WCE(LPCWSTR pszWXMLin, DWORD dwFlags, LPWSTR* ppszwXMLout)
{
    (void)pszWXMLin; (void)dwFlags;
    if (ppszwXMLout) *ppszwXMLout = NULL;
    return E_NOTIMPL;
}

// --- Practical WinCE aygshell UI / helper APIs ---

HANDLE WINAPI Shell_HeapCreate_WCE(DWORD flOptions, SIZE_T dwInit, SIZE_T dwMax)
{
    return ::HeapCreate(flOptions, dwInit, dwMax);
}

// Reads a REG_SZ value and returns a LocalAlloc(LMEM_FIXED) copy. hKey may be
// opened over pszSubKey, or used as-is when pszSubKey is NULL. On any failure
// the result is NULL (and the caller's last error is preserved by the API).
LPWSTR WINAPI Shell_RegAllocString_WCE(HKEY hKey, LPCWSTR pszSubKey, LPCWSTR pszValue)
{
    HKEY key = hKey;
    HKEY opened = NULL;
    if (pszSubKey)
    {
        if (RegOpenKeyExW(hKey, pszSubKey, 0, KEY_QUERY_VALUE, &opened) != ERROR_SUCCESS)
            return NULL;
        key = opened;
    }

    LPWSTR result = NULL;
    DWORD type = 0;
    DWORD cb = 0;
    if (RegQueryValueExW(key, pszValue, NULL, &type, NULL, &cb) == ERROR_SUCCESS &&
        (type == REG_SZ || type == REG_EXPAND_SZ) && cb > 0)
    {
        LPWSTR buffer = static_cast<LPWSTR>(LocalAlloc(LMEM_FIXED, cb + sizeof(WCHAR)));
        if (buffer)
        {
            DWORD got = cb;
            if (RegQueryValueExW(key, pszValue, NULL, &type,
                                 reinterpret_cast<LPBYTE>(buffer), &got) == ERROR_SUCCESS)
            {
                buffer[got / sizeof(WCHAR)] = L'\0';
                result = buffer;
            }
            else
            {
                LocalFree(buffer);
            }
        }
    }

    if (opened)
        RegCloseKey(opened);
    return result;
}

BOOL WINAPI PathIsPrefix_WCE(LPCWSTR pszPrefix, LPCWSTR pszPath)
{
    return ::PathIsPrefixW(pszPrefix, pszPath);
}

BOOL WINAPI SHFillRectClr_WCE(HDC hdc, LPCRECT prc, COLORREF clr)
{
    if (!hdc || !prc)
        return FALSE;
    HBRUSH brush = ::CreateSolidBrush(clr);
    if (!brush)
        return FALSE;
    int filled = ::FillRect(hdc, prc, brush);
    ::DeleteObject(brush);
    return filled != 0;
}

BOOL WINAPI SHColorDisplay_WCE(void)
{
    HDC hdc = ::GetDC(NULL);
    int bpp = hdc ? ::GetDeviceCaps(hdc, BITSPIXEL) : 32;
    if (hdc)
        ::ReleaseDC(NULL, hdc);
    return bpp > 1;
}

DWORD WINAPI SHSetWindowBits_WCE(HWND hwnd, int which, DWORD dwBits, DWORD dwValue)
{
    if (!hwnd)
        return 0;
    DWORD current = static_cast<DWORD>(::GetWindowLongW(hwnd, which));
    DWORD updated = (current & ~dwBits) | (dwValue & dwBits);
    ::SetWindowLongW(hwnd, which, static_cast<LONG>(updated));
    return current;
}

HMENU WINAPI SHMenuBar_GetMenu_WCE(HWND hwndMB, UINT uID)
{
    (void)uID;
    return reinterpret_cast<HMENU>(::SendMessageW(hwndMB, SHCMBM_GETMENU, 0, 0));
}

BOOL WINAPI SHDrawUnderlineColor_WCE(HDC hdc, int x, int y, int cx, COLORREF clr)
{
    if (!hdc || cx <= 0)
        return FALSE;
    HPEN pen = ::CreatePen(PS_SOLID, 1, clr);
    if (!pen)
        return FALSE;
    HGDIOBJ oldPen = ::SelectObject(hdc, pen);
    ::MoveToEx(hdc, x, y, NULL);
    ::LineTo(hdc, x + cx, y);
    ::SelectObject(hdc, oldPen);
    ::DeleteObject(pen);
    return TRUE;
}

BOOL WINAPI SHDrawUnderline_WCE(HDC hdc, int x, int y, int cx)
{
    return SHDrawUnderlineColor_WCE(hdc, x, y, cx, ::GetSysColor(COLOR_WINDOWTEXT));
}

BOOL WINAPI SHBoldFontAllowed_WCE(void)
{
    return TRUE;
}

BOOL WINAPI SHInvalidateScreen_WCE(void)
{
    return ::InvalidateRect(NULL, NULL, TRUE);
}

BOOL WINAPI SHSetForegroundLastActivePopup_WCE(HWND hwnd)
{
    if (!hwnd)
        return FALSE;
    HWND popup = ::GetLastActivePopup(hwnd);
    return ::SetForegroundWindow(popup ? popup : hwnd);
}

HMENU WINAPI SHLoadMenuPopup_WCE(HINSTANCE hInst, UINT idMenu)
{
    HMENU menu = ::LoadMenuW(hInst, MAKEINTRESOURCEW(idMenu));
    if (!menu)
        return NULL;
    HMENU sub = ::GetSubMenu(menu, 0);
    if (!sub)
        ::DestroyMenu(menu);
    return sub;
}

BOOL WINAPI SHIsPreRapierApp_WCE(HWND hwnd)
{
    (void)hwnd;
    return FALSE;
}

int WINAPI SHBox_WCE(HWND hwnd, LPCWSTR pszText, LPCWSTR pszCaption, UINT uType)
{
    return ::MessageBoxW(hwnd, pszText, pszCaption, uType);
}

int WINAPI SHBoxEx_WCE(HWND hwnd, LPCWSTR pszText, LPCWSTR pszCaption, UINT uType,
                       DWORD dwReserved)
{
    (void)dwReserved;
    return ::MessageBoxW(hwnd, pszText, pszCaption, uType);
}

#include "phase4_deferred_aygshell.inc"

} // extern "C"
