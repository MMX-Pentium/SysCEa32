// Native ARMNT WinCE commctrl.dll compatibility wrapper: DLL entry point,
// common-controls initialization, PropertySheet support, toolbar creation
// helpers, and remaining commctrl exports. WinCE CommandBar_* /
// CommandBands_* live in commctrl_cmdbar.cpp, DSA/DPA wrappers in
// commctrl_dpa_dsa.cpp, and the MRU list API in commctrl_mru.cpp.

#include "commctrl_internal.h"

BOOL APIENTRY DllMain(HMODULE hModule, DWORD reason, LPVOID reserved)
{
    (void)hModule;
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH)
    {
        INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_WIN95_CLASSES | ICC_BAR_CLASSES | ICC_COOL_CLASSES };
        InitCommonControlsEx(&icc);
    }
    return TRUE;
}

// --- Common Controls initialization (@1, @2, @34, @49, @63..@79) ---

extern "C" void WINAPI InitCommonControls_WCE(void)
{
    INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_WIN95_CLASSES | ICC_BAR_CLASSES };
    InitCommonControlsEx(&icc);
}

extern "C" BOOL WINAPI InitCommonControlsEx_WCE(const INITCOMMONCONTROLSEX* picce)
{
    if (!picce)
        return FALSE;
    INITCOMMONCONTROLSEX copy = *picce;
    // Mask out WinCE-only bits unknown to desktop comctl32 if needed; keep standard ones.
    if (copy.dwSize != sizeof(INITCOMMONCONTROLSEX))
        copy.dwSize = sizeof(INITCOMMONCONTROLSEX);
    if (!InitCommonControlsEx(&copy))
    {
        INITCOMMONCONTROLSEX fallback = { sizeof(fallback), ICC_WIN95_CLASSES | ICC_BAR_CLASSES };
        return InitCommonControlsEx(&fallback);
    }
    return TRUE;
}

extern "C" void WINAPI InitClassStub_WCE(void)
{
    InitCommonControls_WCE();
}

static BOOL InitIccClass(DWORD dwICC)
{
    INITCOMMONCONTROLSEX icc = { sizeof(icc), dwICC };
    return InitCommonControlsEx(&icc);
}

static BOOL RegisterControlAliasClass(LPCWSTR baseClass, LPCWSTR aliasClass)
{
    WNDCLASSEXW existing = { };
    existing.cbSize = sizeof(existing);
    if (GetClassInfoExW(NULL, aliasClass, &existing))
        return TRUE;

    WNDCLASSEXW wc = { };
    wc.cbSize = sizeof(wc);
    if (!GetClassInfoExW(NULL, baseClass, &wc))
        return FALSE;

    wc.cbSize = sizeof(WNDCLASSEXW);
    wc.lpszClassName = aliasClass;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.style |= CS_GLOBALCLASS;
    if (RegisterClassExW(&wc))
        return TRUE;
    return GetLastError() == ERROR_CLASS_ALREADY_EXISTS ? TRUE : FALSE;
}

extern "C" BOOL WINAPI Header_Init_WCE(void)
{
    return InitIccClass(ICC_LISTVIEW_CLASSES);
}

extern "C" BOOL WINAPI ListView_Init_WCE(void)
{
    return InitIccClass(ICC_LISTVIEW_CLASSES);
}

extern "C" BOOL WINAPI TV_Init_WCE(void)
{
    return InitIccClass(ICC_TREEVIEW_CLASSES);
}

extern "C" BOOL WINAPI Tab_Init_WCE(void)
{
    return InitIccClass(ICC_TAB_CLASSES);
}

extern "C" BOOL WINAPI InitAnimateClass_WCE(void)
{
    return InitIccClass(ICC_ANIMATE_CLASS);
}

extern "C" BOOL WINAPI InitDateClasses_WCE(void)
{
    return InitIccClass(ICC_DATE_CLASSES);
}

extern "C" BOOL WINAPI InitProgressClass_WCE(void)
{
    return InitIccClass(ICC_PROGRESS_CLASS);
}

extern "C" BOOL WINAPI InitReBarClass_WCE(void)
{
    return InitIccClass(ICC_COOL_CLASSES);
}

extern "C" BOOL WINAPI InitStatusClass_WCE(void)
{
    return InitIccClass(ICC_BAR_CLASSES);
}

extern "C" BOOL WINAPI InitToolTipsClass_WCE(void)
{
    return InitIccClass(ICC_BAR_CLASSES | ICC_TAB_CLASSES);
}

extern "C" BOOL WINAPI InitToolbarClass_WCE(void)
{
    return InitIccClass(ICC_BAR_CLASSES);
}

extern "C" BOOL WINAPI InitTrackBar_WCE(void)
{
    return InitIccClass(ICC_BAR_CLASSES);
}

extern "C" BOOL WINAPI InitUpDownClass_WCE(void)
{
    return InitIccClass(ICC_UPDOWN_CLASS);
}

extern "C" BOOL WINAPI InitCapEdit_WCE(void)
{
    return RegisterControlAliasClass(L"EDIT", L"CAPEDIT");
}

extern "C" BOOL WINAPI InitSBEdit_WCE(void)
{
    return RegisterControlAliasClass(L"EDIT", L"SBEDIT");
}

extern "C" BOOL WINAPI InitLabelEditClass_WCE(void)
{
    return RegisterControlAliasClass(L"EDIT", L"LABELEDIT");
}

extern "C" BOOL WINAPI InitTTButton_WCE(void)
{
    return RegisterControlAliasClass(L"BUTTON", L"TTBUTTON");
}

extern "C" BOOL WINAPI InitTTStatic_WCE(void)
{
    return RegisterControlAliasClass(L"STATIC", L"TTSTATIC");
}

// --- Misc helpers (@22, @33, @35, @78) ---

extern "C" BOOL WINAPI InvertRect_WCE(HDC hdc, const RECT* lprc)
{
    return InvertRect(hdc, lprc);
}

extern "C" BOOL WINAPI Str_SetPtrW_WCE(LPWSTR* ppsz, LPCWSTR psz)
{
    if (!ppsz)
        return FALSE;
    if (*ppsz)
    {
        LocalFree(*ppsz);
        *ppsz = NULL;
    }
    if (!psz)
        return TRUE;
    size_t len = wcslen(psz) + 1;
    LPWSTR copy = static_cast<LPWSTR>(LocalAlloc(LMEM_FIXED, len * sizeof(WCHAR)));
    if (!copy)
        return FALSE;
    memcpy(copy, psz, len * sizeof(WCHAR));
    *ppsz = copy;
    return TRUE;
}

extern "C" BOOL WINAPI CenterWindow_WCE(HWND hwnd)
{
    if (!hwnd)
        return FALSE;
    RECT rc = { };
    GetWindowRect(hwnd, &rc);
    int w = rc.right - rc.left;
    int h = rc.bottom - rc.top;
    int sw = GetSystemMetrics(SM_CXSCREEN);
    int sh = GetSystemMetrics(SM_CYSCREEN);
    return SetWindowPos(hwnd, NULL, (sw - w) / 2, (sh - h) / 2, 0, 0, SWP_NOSIZE | SWP_NOZORDER);
}

extern "C" DWORD WINAPI ListView_SetItemSpacing_WCE(HWND hwndLV, int cx, int cy)
{
    return static_cast<DWORD>(SendMessageW(hwndLV, LVM_SETICONSPACING, 0, MAKELPARAM(cx, cy)));
}

extern "C" int WINAPI StrToIntW_WCE(LPCWSTR lpSrc)
{
    return lpSrc ? static_cast<int>(wcstol(lpSrc, NULL, 10)) : 0;
}

extern "C" DWORD WINAPI SHGetSysColor_WCE(int nIndex)
{
    return GetSysColor(WceNormalizeSysColorIndex(nIndex));
}

extern "C" int WINAPI SHGetSystemMetrics_WCE(int nIndex)
{
    return GetSystemMetrics(nIndex);
}

// Owned bitmap cleanup for toolbars created via CreateToolbarEx_WCE when we
// pre-load a guest bitmap resource via LoadImageW to avoid comctl32 walking a
// manually-mapped WinCE PE image.
static const WCHAR kToolbarOwnedBmpProp[] = L"WCECL_ToolbarOwnedBmp";

struct WceToolbarOwnedBmpState
{
    WNDPROC origProc;
    HBITMAP hbm;
};

static LRESULT CALLBACK WceToolbarOwnedBmpProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam)
{
    WceToolbarOwnedBmpState* st = reinterpret_cast<WceToolbarOwnedBmpState*>(
        GetPropW(hwnd, kToolbarOwnedBmpProp));
    if (!st)
        return DefWindowProcW(hwnd, msg, wParam, lParam);
    WNDPROC orig = st->origProc;
    if (msg == WM_NCDESTROY)
    {
        RemovePropW(hwnd, kToolbarOwnedBmpProp);
        SetWindowLongPtrW(hwnd, GWLP_WNDPROC, reinterpret_cast<LONG_PTR>(orig));
        HBITMAP hbm = st->hbm;
        delete st;
        LRESULT res = CallWindowProcW(orig, hwnd, msg, wParam, lParam);
        if (hbm)
            DeleteObject(hbm);
        return res;
    }
    return CallWindowProcW(orig, hwnd, msg, wParam, lParam);
}

static HICON LoadSmallSharedIcon(HINSTANCE hInst, LPCWSTR pszIcon)
{
    const int cx = GetSystemMetrics(SM_CXSMICON);
    const int cy = GetSystemMetrics(SM_CYSMICON);
    HICON hIcon = static_cast<HICON>(LoadImageW(hInst, pszIcon, IMAGE_ICON, cx, cy, LR_SHARED));
    if (!hIcon)
    {
        HMODULE hSelf = GetModuleHandleW(NULL);
        if (hInst != hSelf)
            hIcon = static_cast<HICON>(LoadImageW(hSelf, pszIcon, IMAGE_ICON, cx, cy, LR_SHARED));
    }
    return hIcon;
}

extern "C" HWND WINAPI CreateToolbarEx_WCE(
    HWND hwnd, DWORD ws, UINT wID, int nBitmaps,
    HINSTANCE hBMInst, UINT_PTR wBMID,
    LPCTBBUTTON lpButtons, int iNumButtons,
    int dxButton, int dyButton, int dxBitmap, int dyBitmap,
    UINT uStructSize)
{
    if (uStructSize == 0)
        uStructSize = sizeof(TBBUTTON);

    HBITMAP ownedBmp = NULL;
    if (hBMInst != NULL && hBMInst != HINST_COMMCTRL && wBMID != 0 && wBMID <= 0xFFFFu)
    {
        if (nBitmaps <= 0)
        {
            // Never let desktop comctl32 walk a manually-mapped guest HINSTANCE.
            hBMInst = NULL;
            wBMID = 0;
        }
        else
        {
            ownedBmp = static_cast<HBITMAP>(LoadImageW(
                hBMInst, MAKEINTRESOURCEW(wBMID), IMAGE_BITMAP, 0, 0, LR_LOADMAP3DCOLORS));
            if (!ownedBmp)
            {
                HMODULE hSelf = GetModuleHandleW(NULL);
                if (hBMInst != hSelf)
                {
                    ownedBmp = static_cast<HBITMAP>(LoadImageW(
                        hSelf, MAKEINTRESOURCEW(wBMID), IMAGE_BITMAP, 0, 0, LR_LOADMAP3DCOLORS));
                }
            }
            if (ownedBmp)
            {
                hBMInst = NULL;
                wBMID = reinterpret_cast<UINT_PTR>(ownedBmp);
            }
            else
            {
                // Avoid letting desktop comctl32 dereference a manually-mapped guest HINSTANCE.
                nBitmaps = 0;
                hBMInst = NULL;
                wBMID = 0;
            }
        }
    }

    HWND hwndTB = ::CreateToolbarEx(
        hwnd, ws, wID, nBitmaps, hBMInst, wBMID, lpButtons, iNumButtons,
        dxButton, dyButton, dxBitmap, dyBitmap, uStructSize);
    if (!hwndTB)
    {
        if (ownedBmp)
        {
            const DWORD err = GetLastError();
            DeleteObject(ownedBmp);
            SetLastError(err);
        }
        return NULL;
    }

    if (ownedBmp)
    {
        WceToolbarOwnedBmpState* st = new (std::nothrow) WceToolbarOwnedBmpState();
        if (st)
        {
            st->hbm = ownedBmp;
            st->origProc = reinterpret_cast<WNDPROC>(GetWindowLongPtrW(hwndTB, GWLP_WNDPROC));
            if (st->origProc && SetPropW(hwndTB, kToolbarOwnedBmpProp, st))
            {
                if (!SetWindowLongPtrW(hwndTB, GWLP_WNDPROC, reinterpret_cast<LONG_PTR>(WceToolbarOwnedBmpProc)))
                {
                    RemovePropW(hwndTB, kToolbarOwnedBmpProp);
                    delete st;
                }
            }
            else
            {
                delete st;
                // Keep ownedBmp alive (small leak) rather than blanking toolbar icons.
            }
        }
    }
    return hwndTB;
}

extern "C" HPROPSHEETPAGE WINAPI CreatePropertySheetPageW_WCE(LPCPROPSHEETPAGEW lppsp)
{
    constexpr DWORD kMaxPropSheetPageSize = 64u * 1024u;
    if (!lppsp || lppsp->dwSize < PROPSHEETPAGEW_V1_SIZE || lppsp->dwSize > kMaxPropSheetPageSize)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return NULL;
    }

    // Preserve full caller dwSize (including custom trailing fields passed to
    // WM_INITDIALOG or Vista+ PROPSHEETPAGEW_V4) instead of truncating to sizeof(PROPSHEETPAGEW).
    std::vector<BYTE> buf(lppsp->dwSize, 0);
    memcpy(buf.data(), lppsp, lppsp->dwSize);
    PROPSHEETPAGEW* copy = reinterpret_cast<PROPSHEETPAGEW*>(buf.data());

    // Resolve guest dialog resource into PSP_DLGINDIRECT so desktop comctl32
    // does not try to walk a manually-mapped WinCE PE image.
    if (!(copy->dwFlags & PSP_DLGINDIRECT) && copy->pszTemplate != NULL)
    {
        HINSTANCE resInst = copy->hInstance;
        HRSRC hr = FindResourceW(resInst, copy->pszTemplate, RT_DIALOG);
        if (!hr && resInst != NULL)
        {
            HMODULE hSelf = GetModuleHandleW(NULL);
            if (resInst != hSelf)
            {
                resInst = hSelf;
                hr = FindResourceW(resInst, copy->pszTemplate, RT_DIALOG);
            }
        }
        if (hr)
        {
            HGLOBAL hg = LoadResource(resInst, hr);
            if (hg)
            {
                LPCVOID pRes = LockResource(hg);
                if (pRes)
                {
                    copy->dwFlags |= PSP_DLGINDIRECT;
                    copy->pResource = reinterpret_cast<LPCDLGTEMPLATEW>(pRes);
                }
            }
        }
    }

    if ((copy->dwFlags & PSP_USEICONID) && !(copy->dwFlags & PSP_USEHICON) &&
        copy->pszIcon != NULL && copy->hInstance != NULL)
    {
        HICON hIcon = LoadSmallSharedIcon(copy->hInstance, copy->pszIcon);
        if (hIcon)
        {
            copy->dwFlags = (copy->dwFlags & ~PSP_USEICONID) | PSP_USEHICON;
            copy->hIcon = hIcon;
        }
    }

    return ::CreatePropertySheetPageW(copy);
}

extern "C" INT_PTR WINAPI PropertySheetW_WCE(LPCPROPSHEETHEADERW lppsh)
{
    if (!lppsh || lppsh->dwSize < PROPSHEETHEADERW_V1_SIZE)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return -1;
    }

    const DWORD copyLen = (lppsh->dwSize < sizeof(PROPSHEETHEADERW))
        ? lppsh->dwSize
        : static_cast<DWORD>(sizeof(PROPSHEETHEADERW));
    PROPSHEETHEADERW copy = {};
    memcpy(&copy, lppsh, copyLen);
    copy.dwSize = copyLen;

    // Strip WinCE-only PSH_MAXIMIZE (0x00002000) which does not exist on desktop.
    constexpr DWORD kWcePshMaximize = 0x00002000u;
    copy.dwFlags &= ~kWcePshMaximize;

    if ((copy.dwFlags & PSH_USEICONID) && !(copy.dwFlags & PSH_USEHICON) &&
        copy.pszIcon != NULL && copy.hInstance != NULL)
    {
        HICON hIcon = LoadSmallSharedIcon(copy.hInstance, copy.pszIcon);
        if (hIcon)
        {
            copy.dwFlags = (copy.dwFlags & ~PSH_USEICONID) | PSH_USEHICON;
            copy.hIcon = hIcon;
        }
    }

    // If caller supplied an inline PROPSHEETPAGEW array, materialize each page
    // through CreatePropertySheetPageW_WCE so guest RT_DIALOG resources are resolved.
    if ((copy.dwFlags & PSH_PROPSHEETPAGE) && copy.ppsp != NULL && copy.nPages > 0)
    {
        std::vector<HPROPSHEETPAGE> pages;
        pages.reserve(copy.nPages);
        const BYTE* cur = reinterpret_cast<const BYTE*>(copy.ppsp);
        for (UINT i = 0; i < copy.nPages; ++i)
        {
            const PROPSHEETPAGEW* page = reinterpret_cast<const PROPSHEETPAGEW*>(cur);
            if (page->dwSize < PROPSHEETPAGEW_V1_SIZE)
            {
                for (HPROPSHEETPAGE hp : pages)
                    ::DestroyPropertySheetPage(hp);
                SetLastError(ERROR_INVALID_PARAMETER);
                return -1;
            }
            HPROPSHEETPAGE hpage = CreatePropertySheetPageW_WCE(page);
            if (!hpage)
            {
                for (HPROPSHEETPAGE hp : pages)
                    ::DestroyPropertySheetPage(hp);
                return -1;
            }
            pages.push_back(hpage);
            cur += page->dwSize;
        }
        copy.dwFlags &= ~PSH_PROPSHEETPAGE;
        copy.phpage = pages.data();
        return ::PropertySheetW(&copy);
    }

    return ::PropertySheetW(&copy);
}

// WinCE legacy toolbar creation helper: on WinCE this was a thin wrapper around
// CreateToolbarEx with the Pocket PC default button/bitmap metrics.
extern "C" HWND WINAPI CreateToolbar_WCE(HWND hwnd, DWORD ws, UINT wID, int nBitmaps,
                                         HINSTANCE hBMInst, UINT wBMID,
                                         LPCTBBUTTON lpButtons, int iNumButtons)
{
    return CreateToolbarEx_WCE(hwnd, ws, wID, nBitmaps, hBMInst, wBMID, lpButtons,
                               iNumButtons, 16, 15, 16, 15, sizeof(TBBUTTON));
}

// --- Remaining WinCE commctrl.dll helper APIs ---

extern "C" BOOL WINAPI IsCapEditAvailable_WCE(void)
{
    return TRUE;
}

#ifndef WCE_GRADIENT_HORIZONTAL
#define WCE_GRADIENT_HORIZONTAL 0x00000001u
#endif

// Solid-band gradient using plain GDI (no msimg32 dependency). The requested
// rectangle is split into up to 32 strips whose colour is linearly
// interpolated from crStart to crEnd, which looks smooth enough for the
// WinCE caption gradient usage.
extern "C" BOOL WINAPI SHDrawGradient_WCE(HDC hdc, const RECT* prc, COLORREF crStart,
                                           COLORREF crEnd, DWORD dwFlags)
{
    if (!hdc || !prc)
        return FALSE;

    const RECT rc = *prc;
    if (rc.right <= rc.left || rc.bottom <= rc.top)
        return FALSE;

    const BOOL horizontal = (dwFlags & WCE_GRADIENT_HORIZONTAL) != 0;
    const int strips = 32;
    const int startR = GetRValue(crStart);
    const int startG = GetGValue(crStart);
    const int startB = GetBValue(crStart);
    const int endR = GetRValue(crEnd);
    const int endG = GetGValue(crEnd);
    const int endB = GetBValue(crEnd);

    for (int i = 0; i < strips; ++i)
    {
        RECT band = rc;
        if (horizontal)
        {
            band.left = rc.left + static_cast<int>((static_cast<long long>(rc.right - rc.left) * i) / strips);
            band.right = rc.left + static_cast<int>((static_cast<long long>(rc.right - rc.left) * (i + 1)) / strips);
        }
        else
        {
            band.top = rc.top + static_cast<int>((static_cast<long long>(rc.bottom - rc.top) * i) / strips);
            band.bottom = rc.top + static_cast<int>((static_cast<long long>(rc.bottom - rc.top) * (i + 1)) / strips);
        }
        if (band.right <= band.left || band.bottom <= band.top)
            continue;

        const int num = (i * 255) / (strips - 1);
        const int den = 255 - num;
        const COLORREF cr = RGB(
            (startR * den + endR * num) / 255,
            (startG * den + endG * num) / 255,
            (startB * den + endB * num) / 255);

        HBRUSH brush = CreateSolidBrush(cr);
        if (!brush)
            return FALSE;
        FillRect(hdc, &band, brush);
        DeleteObject(brush);
    }
    return TRUE;
}

extern "C" BOOL WINAPI SHCreateDefaultGradient_WCE(HDC hdc, const RECT* prc, DWORD dwFlags)
{
    return SHDrawGradient_WCE(hdc, prc, GetSysColor(COLOR_ACTIVECAPTION),
                              GetSysColor(COLOR_GRADIENTACTIVECAPTION), dwFlags);
}

extern "C" int WINAPI SHDrawText_WCE(HDC hdc, LPCWSTR pszText, int cchText, LPRECT prc, UINT uFormat)
{
    return ::DrawTextW(hdc, pszText, cchText, prc, uFormat);
}

extern "C" BOOL WINAPI SHSetSysColors_WCE(int cElements, const INT* lpaElements,
                                           const COLORREF* lpaRgbValues)
{
    if (cElements < 0)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (cElements == 0)
        return TRUE;
    if (!lpaElements || !lpaRgbValues)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    // Do not mutate global host OS desktop colors from a WinCE guest app.
    return TRUE;
}

// WinCE allowed per-display-metric overrides through GWES; the desktop has no
// equivalent, so fail explicitly instead of silently ignoring the call.
extern "C" BOOL WINAPI SHSetSystemMetrics_WCE(int nIndex, int nValue)
{
    (void)nIndex;
    (void)nValue;
    SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return FALSE;
}

extern "C" BOOL WINAPI InitBoxSelectClass_WCE(void)
{
    return RegisterControlAliasClass(L"LISTBOX", L"BOXSELECT");
}

// Reader mode is a Pocket PC accessibility feature driven by GWES; a no-op is
// the correct behaviour on the desktop.
extern "C" void WINAPI DoReaderMode_WCE(LPVOID prmi)
{
    (void)prmi;
}
