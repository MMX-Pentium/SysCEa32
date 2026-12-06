// Native ARMNT WinCE commctrl.dll compatibility wrapper.
// Implements WinCE CommandBar_* / CommandBands_* on top of Desktop Win32
// ToolbarWindow32 + SetMenu, and forwards standard Common Controls APIs to
// Desktop comctl32.dll.

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <commctrl.h>
#include <stdlib.h>

#ifndef TB_ADDTOOLTIPS_WCE
// WinCE commctrl.h defines CommandBar_AddToolTips as SendMessage(hwndCB, WM_USER + 81, ...)
#define TB_ADDTOOLTIPS_WCE (WM_USER + 81)
#endif

struct WceCommandBarState
{
    HWND hwndParent;
    HMENU hMenu;
    WNDPROC origProc;
    BOOL hasButtons;
    BOOL hasMenubar;
    BOOL shown;
    // Bitmaps added by handle via TB_ADDBITMAP: desktop comctl32 keeps
    // referencing the handle, so they must stay alive until the toolbar
    // is destroyed (deleting right after the add blanks the icons).
    HBITMAP* bitmaps;
    int bitmapCount;
    int bitmapCap;
};

static const WCHAR kPropName[] = L"WCE_CMDBAR_STATE";

static WceCommandBarState* GetCmdBarState(HWND hwndCB)
{
    if (!hwndCB)
        return NULL;
    return reinterpret_cast<WceCommandBarState*>(GetPropW(hwndCB, kPropName));
}

static LRESULT CALLBACK CommandBarSubclassProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam)
{
    WceCommandBarState* st = GetCmdBarState(hwnd);
    WNDPROC orig = st ? st->origProc : DefWindowProcW;

    if (msg == TB_ADDTOOLTIPS_WCE)
    {
        // WinCE CommandBar_AddToolTips (WM_USER + 81). Desktop ToolbarWindow32 treats
        // WM_USER + 81 as TB_INSERTMARKHITTEST and returns 0, which causes WinCE apps
        // such as calc.exe to abort CommandBar initialization.
        return TRUE;
    }

    if (msg == TB_ADDBUTTONSW || msg == TB_INSERTBUTTONW || msg == TB_ADDBUTTONSA || msg == TB_INSERTBUTTONA)
    {
        if (st)
            st->hasButtons = TRUE;
    }

    if (msg == WM_NCDESTROY)
    {
        if (st)
        {
            RemovePropW(hwnd, kPropName);
            SetWindowLongPtrW(hwnd, GWLP_WNDPROC, reinterpret_cast<LONG_PTR>(orig));
        }
        LRESULT result = CallWindowProcW(orig, hwnd, msg, wParam, lParam);
        if (st)
        {
            // Delete after comctl32's own destroy handling has run.
            for (int i = 0; i < st->bitmapCount; ++i)
                DeleteObject(st->bitmaps[i]);
            free(st->bitmaps);
            free(st);
        }
        return result;
    }

    return CallWindowProcW(orig, hwnd, msg, wParam, lParam);
}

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

// --- CommandBar APIs (@3..@13, @42..@44) ---

extern "C" HWND WINAPI CommandBar_Create_WCE(HINSTANCE hInst, HWND hwndParent, int idCmdBar)
{
    INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_BAR_CLASSES };
    InitCommonControlsEx(&icc);

    HWND hwndCB = CreateWindowExW(
        0,
        TOOLBARCLASSNAMEW,
        NULL,
        // WS_CLIPCHILDREN: inserted controls (e.g. the zoom combo box) are
        // children of the toolbar; without it the toolbar's background
        // erase paints over them, as CE GWES clipping never did.
        WS_CHILD | WS_CLIPCHILDREN | TBSTYLE_FLAT | TBSTYLE_TOOLTIPS | CCS_TOP,
        0, 0, 0, 0,
        hwndParent,
        reinterpret_cast<HMENU>(static_cast<INT_PTR>(idCmdBar)),
        hInst ? hInst : GetModuleHandleW(NULL),
        NULL);
    if (!hwndCB)
        return NULL;

    SendMessageW(hwndCB, TB_BUTTONSTRUCTSIZE, sizeof(TBBUTTON), 0);

    WceCommandBarState* st = static_cast<WceCommandBarState*>(calloc(1, sizeof(WceCommandBarState)));
    if (st)
    {
        st->hwndParent = hwndParent;
        st->origProc = reinterpret_cast<WNDPROC>(
            SetWindowLongPtrW(hwndCB, GWLP_WNDPROC, reinterpret_cast<LONG_PTR>(CommandBarSubclassProc)));
        SetPropW(hwndCB, kPropName, reinterpret_cast<HANDLE>(st));
    }

    return hwndCB;
}

extern "C" BOOL WINAPI CommandBar_Show_WCE(HWND hwndCB, BOOL fShow)
{
    if (!hwndCB)
        return FALSE;
    WceCommandBarState* st = GetCmdBarState(hwndCB);
    if (st)
        st->shown = fShow;

    if (fShow)
    {
        // Only show the toolbar child window when toolbar buttons were actually added;
        // menu-only command bars (e.g. notepad.exe) use the native desktop menu bar via SetMenu().
        if (!st || st->hasButtons || !st->hasMenubar)
        {
            ShowWindow(hwndCB, SW_SHOW);
            SendMessageW(hwndCB, TB_AUTOSIZE, 0, 0);
        }
        else
        {
            ShowWindow(hwndCB, SW_HIDE);
        }
    }
    else
    {
        ShowWindow(hwndCB, SW_HIDE);
    }
    return TRUE;
}

extern "C" int WINAPI CommandBar_AddBitmap_WCE(
    HWND hwndCB,
    HINSTANCE hInst,
    int idBitmap,
    int iNumImages,
    int iImageWidth,
    int iImageHeight)
{
    if (!hwndCB)
        return -1;
    WceCommandBarState* st = GetCmdBarState(hwndCB);
    if (st)
        st->hasButtons = TRUE;

    if (iImageWidth > 0 && iImageHeight > 0)
    {
        SendMessageW(hwndCB, TB_SETBITMAPSIZE, 0, MAKELPARAM(iImageWidth, iImageHeight));
    }

    if (hInst == NULL ||
        hInst == reinterpret_cast<HINSTANCE>(static_cast<INT_PTR>(-1)) ||
        static_cast<UINT_PTR>(static_cast<DWORD>(idBitmap)) > 0xFFFF)
    {
        // hInst == NULL: idBitmap is a caller-owned HBITMAP.
        // hInst == HINST_COMMCTRL: standard toolbar bitmaps.
        // Pass both through as-is; no bitmap lifetime registration.
        TBADDBITMAP tbab = { };
        tbab.hInst = hInst;
        tbab.nID = static_cast<UINT_PTR>(static_cast<DWORD>(idBitmap));
        return static_cast<int>(SendMessageW(hwndCB, TB_ADDBITMAP, static_cast<WPARAM>(iNumImages), reinterpret_cast<LPARAM>(&tbab)));
    }

    // Load the bitmap ourselves and add it by handle. Passing the guest
    // hInst + resource ID to desktop comctl32 TB_ADDBITMAP crashes inside
    // comctl32 (it walks the manually mapped guest image as if it were a
    // loaded module; PPAINT faulted reading past the image end), while
    // loading on the same guest base works. LR_LOADMAP3DCOLORS maps the
    // classic toolbar grays (192,192,192 etc.) to the current system 3D
    // colors, as comctl32's own resource loading does; without it the
    // background stays literal gray and no longer blends/masks correctly
    // (ImgVuePT icons gained a gray box).
    HBITMAP hbm = static_cast<HBITMAP>(LoadImageW(
        hInst, MAKEINTRESOURCEW(idBitmap), IMAGE_BITMAP, 0, 0,
        LR_LOADMAP3DCOLORS));
    if (!hbm)
        return -1;
    TBADDBITMAP tbab = { };
    tbab.hInst = NULL;
    tbab.nID = reinterpret_cast<UINT_PTR>(hbm);
    int idx = static_cast<int>(SendMessageW(hwndCB, TB_ADDBITMAP, static_cast<WPARAM>(iNumImages), reinterpret_cast<LPARAM>(&tbab)));
    if (idx < 0)
    {
        DeleteObject(hbm);
        return idx;
    }
    if (!st)
        return idx; // leak hbm rather than blank the icons
    // comctl32 keeps referencing the bitmap handle; keep it alive until
    // WM_NCDESTROY (see WceCommandBarState::bitmaps).
    if (st->bitmapCount == st->bitmapCap)
    {
        int cap = st->bitmapCap ? st->bitmapCap * 2 : 4;
        HBITMAP* grown = static_cast<HBITMAP*>(realloc(st->bitmaps, cap * sizeof(HBITMAP)));
        if (!grown)
            return idx; // leak hbm rather than blank the icons
        st->bitmaps = grown;
        st->bitmapCap = cap;
    }
    st->bitmaps[st->bitmapCount++] = hbm;
    return idx;
}

extern "C" HWND WINAPI CommandBar_InsertComboBox_WCE(
    HWND hwndCB,
    HINSTANCE hInst,
    int iWidth,
    UINT dwStyle,
    WORD idComboBox,
    WORD iButton)
{
    (void)iButton;
    if (!hwndCB)
        return NULL;
    WceCommandBarState* st = GetCmdBarState(hwndCB);
    if (st)
        st->hasButtons = TRUE;

    return CreateWindowExW(
        0,
        L"COMBOBOX",
        NULL,
        WS_CHILD | WS_VISIBLE | dwStyle,
        0, 0, iWidth > 0 ? iWidth : 100, 120,
        hwndCB,
        reinterpret_cast<HMENU>(static_cast<UINT_PTR>(idComboBox)),
        hInst ? hInst : GetModuleHandleW(NULL),
        NULL);
}

extern "C" BOOL WINAPI CommandBar_InsertControl_WCE(HWND hwndCB, HWND hwndCtrl, WORD iButton)
{
    (void)iButton;
    if (!hwndCB || !hwndCtrl)
        return FALSE;
    SetParent(hwndCtrl, hwndCB);
    return TRUE;
}

static BOOL AttachMenuToParent(HWND hwndCB, HMENU hMenu)
{
    if (!hwndCB || !hMenu)
        return FALSE;
    WceCommandBarState* st = GetCmdBarState(hwndCB);
    HWND hwndParent = st ? st->hwndParent : GetParent(hwndCB);
    if (st)
    {
        st->hMenu = hMenu;
        st->hasMenubar = TRUE;
    }
    if (hwndParent)
    {
        SetMenu(hwndParent, hMenu);
        DrawMenuBar(hwndParent);
    }
    return TRUE;
}

extern "C" BOOL WINAPI CommandBar_InsertMenubar_WCE(
    HWND hwndCB,
    HINSTANCE hInst,
    WORD idMenu,
    WORD iButton)
{
    (void)iButton;
    if (!hwndCB)
        return FALSE;
    HMENU hMenu = LoadMenuW(hInst, MAKEINTRESOURCEW(idMenu));
    if (!hMenu && hInst != GetModuleHandleW(NULL))
        hMenu = LoadMenuW(GetModuleHandleW(NULL), MAKEINTRESOURCEW(idMenu));
    return AttachMenuToParent(hwndCB, hMenu);
}

extern "C" BOOL WINAPI CommandBar_InsertMenubarEx_WCE(
    HWND hwndCB,
    HINSTANCE hInst,
    LPWSTR pszMenu,
    WORD iButton)
{
    (void)iButton;
    if (!hwndCB)
        return FALSE;
    HMENU hMenu = NULL;
    if (hInst == NULL)
    {
        // Per WinCE spec: when hInst is NULL, pszMenu is an HMENU handle.
        HMENU candidate = reinterpret_cast<HMENU>(pszMenu);
        if (candidate && IsMenu(candidate))
            hMenu = candidate;
        else
            hMenu = LoadMenuW(GetModuleHandleW(NULL), pszMenu);
    }
    else
    {
        hMenu = LoadMenuW(hInst, pszMenu);
        if (!hMenu && hInst != GetModuleHandleW(NULL))
            hMenu = LoadMenuW(GetModuleHandleW(NULL), pszMenu);
    }
    return AttachMenuToParent(hwndCB, hMenu);
}

extern "C" HMENU WINAPI CommandBar_GetMenu_WCE(HWND hwndCB, WORD iButton)
{
    (void)iButton;
    WceCommandBarState* st = GetCmdBarState(hwndCB);
    if (st && st->hMenu)
        return st->hMenu;
    HWND hwndParent = st ? st->hwndParent : (hwndCB ? GetParent(hwndCB) : NULL);
    return hwndParent ? GetMenu(hwndParent) : NULL;
}

extern "C" BOOL WINAPI CommandBar_AddAdornments_WCE(HWND hwndCB, DWORD dwFlags, DWORD dwReserved)
{
    (void)dwFlags;
    (void)dwReserved;
    if (!hwndCB)
        return FALSE;
    WceCommandBarState* st = GetCmdBarState(hwndCB);
    if (st && st->hasButtons)
    {
        ShowWindow(hwndCB, SW_SHOW);
        SendMessageW(hwndCB, TB_AUTOSIZE, 0, 0);
    }
    return TRUE;
}

extern "C" HWND WINAPI CommandBar_GetItemWindow_WCE(HWND hwndCB, WORD iButton)
{
    (void)iButton;
    return hwndCB;
}

extern "C" int WINAPI CommandBar_Height_WCE(HWND hwndCB)
{
    if (!hwndCB)
        return 0;
    WceCommandBarState* st = GetCmdBarState(hwndCB);
    if (st && st->hasMenubar && !st->hasButtons)
        return 0;
    if (!IsWindowVisible(hwndCB))
        return 0;
    RECT rc = { };
    if (!GetWindowRect(hwndCB, &rc))
        return 0;
    return rc.bottom - rc.top;
}

extern "C" BOOL WINAPI IsCommandBarMessage_WCE(HWND hwndCB, LPMSG lpMsg)
{
    (void)hwndCB;
    (void)lpMsg;
    return FALSE;
}

extern "C" BOOL WINAPI CommandBar_DrawMenuBar_WCE(HWND hwndCB, WORD iButton)
{
    (void)iButton;
    WceCommandBarState* st = GetCmdBarState(hwndCB);
    HWND hwndParent = st ? st->hwndParent : (hwndCB ? GetParent(hwndCB) : NULL);
    return hwndParent ? DrawMenuBar(hwndParent) : TRUE;
}

extern "C" BOOL WINAPI CommandBar_AlignAdornments_WCE(HWND hwndCB)
{
    if (!hwndCB)
        return FALSE;
    if (IsWindowVisible(hwndCB))
        SendMessageW(hwndCB, TB_AUTOSIZE, 0, 0);
    return TRUE;
}

// --- CommandBands minimal wrappers (@36..@41) ---

extern "C" HWND WINAPI CommandBands_Create_WCE(
    HINSTANCE hInst,
    HWND hwndParent,
    UINT wID,
    DWORD dwStyles,
    HIMAGELIST himl)
{
    (void)dwStyles;
    (void)himl;
    return CommandBar_Create_WCE(hInst, hwndParent, static_cast<int>(wID));
}

extern "C" BOOL WINAPI CommandBands_AddBands_WCE(HWND hwndCmdBands, HINSTANCE hInst, UINT cBands, LPVOID prbbi)
{
    (void)hwndCmdBands;
    (void)hInst;
    (void)cBands;
    (void)prbbi;
    return TRUE;
}

extern "C" HWND WINAPI CommandBands_GetCommandBar_WCE(HWND hwndCmdBands, UINT uBand)
{
    (void)uBand;
    return hwndCmdBands;
}

extern "C" BOOL WINAPI CommandBands_AddAdornments_WCE(HWND hwndCmdBands, HINSTANCE hInst, DWORD dwFlags, LPVOID prbbi)
{
    (void)hInst;
    (void)prbbi;
    return CommandBar_AddAdornments_WCE(hwndCmdBands, dwFlags, 0);
}

extern "C" BOOL WINAPI CommandBands_Show_WCE(HWND hwndCmdBands, BOOL fShow)
{
    return CommandBar_Show_WCE(hwndCmdBands, fShow);
}

extern "C" BOOL WINAPI CommandBands_GetRestoreInformation_WCE(HWND hwndCmdBands, UINT uBand, LPVOID pcbri)
{
    (void)hwndCmdBands;
    (void)uBand;
    (void)pcbri;
    return FALSE;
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

// --- Self-contained DSA / DPA implementations ---
// Windows comctl32.dll v5.82 (loaded when the process has no v6 activation context)
// does not export DSA_* / DPA_* by name, causing STATUS_ENTRYPOINT_NOT_FOUND (0xC0000139)
// if statically imported by name. Implementing them directly here avoids any v5/v6 dependency.

struct WceDsa
{
    int count;
    int alloc;
    int grow;
    int itemSize;
    unsigned char* data;
};

struct WceDpa
{
    int count;
    int alloc;
    int grow;
    void** items;
};

extern "C" HDSA WINAPI DSA_Create_WCE(int cbItem, int cItemGrow)
{
    if (cbItem <= 0)
        return NULL;
    WceDsa* d = static_cast<WceDsa*>(calloc(1, sizeof(WceDsa)));
    if (!d)
        return NULL;
    d->itemSize = cbItem;
    d->grow = cItemGrow > 0 ? cItemGrow : 4;
    return reinterpret_cast<HDSA>(d);
}

extern "C" BOOL WINAPI DSA_Destroy_WCE(HDSA hdsa)
{
    if (!hdsa)
        return TRUE;
    WceDsa* d = reinterpret_cast<WceDsa*>(hdsa);
    free(d->data);
    free(d);
    return TRUE;
}

extern "C" void WINAPI DSA_DestroyCallback_WCE(HDSA hdsa, PFNDAENUMCALLBACK pfnCB, void* pData)
{
    if (!hdsa)
        return;
    WceDsa* d = reinterpret_cast<WceDsa*>(hdsa);
    if (pfnCB)
    {
        for (int i = 0; i < d->count; ++i)
        {
            if (!pfnCB(d->data + i * d->itemSize, pData))
                break;
        }
    }
    DSA_Destroy_WCE(hdsa);
}

extern "C" void WINAPI DSA_EnumCallback_WCE(HDSA hdsa, PFNDAENUMCALLBACK pfnCB, void* pData)
{
    if (!hdsa || !pfnCB)
        return;
    WceDsa* d = reinterpret_cast<WceDsa*>(hdsa);
    for (int i = 0; i < d->count; ++i)
    {
        if (!pfnCB(d->data + i * d->itemSize, pData))
            break;
    }
}

extern "C" void* WINAPI DSA_GetItemPtr_WCE(HDSA hdsa, int i)
{
    WceDsa* d = reinterpret_cast<WceDsa*>(hdsa);
    if (!d || i < 0 || i >= d->count)
        return NULL;
    return d->data + i * d->itemSize;
}

extern "C" BOOL WINAPI DSA_GetItem_WCE(HDSA hdsa, int i, void* pitem)
{
    void* ptr = DSA_GetItemPtr_WCE(hdsa, i);
    if (!ptr || !pitem)
        return FALSE;
    WceDsa* d = reinterpret_cast<WceDsa*>(hdsa);
    memcpy(pitem, ptr, static_cast<size_t>(d->itemSize));
    return TRUE;
}

extern "C" BOOL WINAPI DSA_SetItem_WCE(HDSA hdsa, int i, const void* pitem)
{
    WceDsa* d = reinterpret_cast<WceDsa*>(hdsa);
    if (!d || !pitem || i < 0)
        return FALSE;
    if (i >= d->count)
    {
        int need = i + 1;
        if (need > d->alloc)
        {
            int nextAlloc = d->alloc + d->grow;
            if (nextAlloc < need)
                nextAlloc = need;
            unsigned char* nd = static_cast<unsigned char*>(realloc(d->data, static_cast<size_t>(nextAlloc) * static_cast<size_t>(d->itemSize)));
            if (!nd)
                return FALSE;
            memset(nd + d->alloc * d->itemSize, 0, static_cast<size_t>(nextAlloc - d->alloc) * static_cast<size_t>(d->itemSize));
            d->data = nd;
            d->alloc = nextAlloc;
        }
        d->count = need;
    }
    memcpy(d->data + i * d->itemSize, pitem, static_cast<size_t>(d->itemSize));
    return TRUE;
}

extern "C" int WINAPI DSA_InsertItem_WCE(HDSA hdsa, int i, const void* pitem)
{
    WceDsa* d = reinterpret_cast<WceDsa*>(hdsa);
    if (!d || !pitem)
        return -1;
    if (i < 0 || i > d->count)
        i = d->count;
    if (d->count + 1 > d->alloc)
    {
        int nextAlloc = d->alloc + d->grow;
        unsigned char* nd = static_cast<unsigned char*>(realloc(d->data, static_cast<size_t>(nextAlloc) * static_cast<size_t>(d->itemSize)));
        if (!nd)
            return -1;
        d->data = nd;
        d->alloc = nextAlloc;
    }
    if (i < d->count)
    {
        memmove(
            d->data + (i + 1) * d->itemSize,
            d->data + i * d->itemSize,
            static_cast<size_t>(d->count - i) * static_cast<size_t>(d->itemSize));
    }
    memcpy(d->data + i * d->itemSize, pitem, static_cast<size_t>(d->itemSize));
    d->count++;
    return i;
}

extern "C" BOOL WINAPI DSA_DeleteItem_WCE(HDSA hdsa, int i)
{
    WceDsa* d = reinterpret_cast<WceDsa*>(hdsa);
    if (!d || i < 0 || i >= d->count)
        return FALSE;
    if (i + 1 < d->count)
    {
        memmove(
            d->data + i * d->itemSize,
            d->data + (i + 1) * d->itemSize,
            static_cast<size_t>(d->count - i - 1) * static_cast<size_t>(d->itemSize));
    }
    d->count--;
    return TRUE;
}

extern "C" BOOL WINAPI DSA_DeleteAllItems_WCE(HDSA hdsa)
{
    WceDsa* d = reinterpret_cast<WceDsa*>(hdsa);
    if (!d)
        return FALSE;
    d->count = 0;
    return TRUE;
}

extern "C" HDSA WINAPI DSA_Clone_WCE(HDSA hdsa)
{
    WceDsa* src = reinterpret_cast<WceDsa*>(hdsa);
    if (!src)
        return NULL;
    HDSA dstH = DSA_Create_WCE(src->itemSize, src->grow);
    if (!dstH)
        return NULL;
    WceDsa* dst = reinterpret_cast<WceDsa*>(dstH);
    if (src->count > 0)
    {
        dst->data = static_cast<unsigned char*>(malloc(static_cast<size_t>(src->count) * static_cast<size_t>(src->itemSize)));
        if (!dst->data)
        {
            free(dst);
            return NULL;
        }
        memcpy(dst->data, src->data, static_cast<size_t>(src->count) * static_cast<size_t>(src->itemSize));
        dst->count = src->count;
        dst->alloc = src->count;
    }
    return dstH;
}

#ifndef DPAS_SORTED
#define DPAS_SORTED       0x0001
#endif
#ifndef DPAS_INSERTBEFORE
#define DPAS_INSERTBEFORE 0x0002
#endif
#ifndef DPAS_INSERTAFTER
#define DPAS_INSERTAFTER  0x0004
#endif

extern "C" int WINAPI DSA_Search_WCE(
    HDSA hdsa,
    const void* pFind,
    int iStart,
    PFNDACOMPARE pfnCompare,
    LPARAM lParam,
    UINT options)
{
    WceDsa* d = reinterpret_cast<WceDsa*>(hdsa);
    if (!d || !pfnCompare)
        return -1;

    if ((options & DPAS_SORTED) != 0)
    {
        int lo = 0;
        int hi = d->count;
        while (lo < hi)
        {
            int mid = lo + (hi - lo) / 2;
            int cmp = pfnCompare(
                const_cast<void*>(pFind),
                d->data + static_cast<size_t>(mid) * static_cast<size_t>(d->itemSize),
                lParam);
            if (cmp < 0)
            {
                hi = mid;
            }
            else if (cmp > 0)
            {
                lo = mid + 1;
            }
            else
            {
                if ((options & DPAS_INSERTBEFORE) != 0)
                {
                    while (mid > 0 && pfnCompare(
                        const_cast<void*>(pFind),
                        d->data + static_cast<size_t>(mid - 1) * static_cast<size_t>(d->itemSize),
                        lParam) == 0)
                    {
                        --mid;
                    }
                    return mid;
                }
                if ((options & DPAS_INSERTAFTER) != 0)
                {
                    while (mid + 1 < d->count && pfnCompare(
                        const_cast<void*>(pFind),
                        d->data + static_cast<size_t>(mid + 1) * static_cast<size_t>(d->itemSize),
                        lParam) == 0)
                    {
                        ++mid;
                    }
                    return mid + 1;
                }
                return mid;
            }
        }
        if ((options & (DPAS_INSERTBEFORE | DPAS_INSERTAFTER)) != 0)
            return lo;
        return -1;
    }

    for (int i = iStart < 0 ? 0 : iStart; i < d->count; ++i)
    {
        if (pfnCompare(
            const_cast<void*>(pFind),
            d->data + static_cast<size_t>(i) * static_cast<size_t>(d->itemSize),
            lParam) == 0)
        {
            return i;
        }
    }
    return -1;
}

extern "C" HDPA WINAPI DPA_Create_WCE(int cpGrow)
{
    WceDpa* d = static_cast<WceDpa*>(calloc(1, sizeof(WceDpa)));
    if (!d)
        return NULL;
    d->grow = cpGrow > 0 ? cpGrow : 8;
    return reinterpret_cast<HDPA>(d);
}

extern "C" BOOL WINAPI DPA_Destroy_WCE(HDPA hdpa)
{
    if (!hdpa)
        return TRUE;
    WceDpa* d = reinterpret_cast<WceDpa*>(hdpa);
    free(d->items);
    free(d);
    return TRUE;
}

extern "C" void WINAPI DPA_DestroyCallback_WCE(HDPA hdpa, PFNDAENUMCALLBACK pfnCB, void* pData)
{
    if (!hdpa)
        return;
    WceDpa* d = reinterpret_cast<WceDpa*>(hdpa);
    if (pfnCB)
    {
        for (int i = 0; i < d->count; ++i)
        {
            if (!pfnCB(d->items[i], pData))
                break;
        }
    }
    DPA_Destroy_WCE(hdpa);
}

extern "C" BOOL WINAPI DPA_Grow_WCE(HDPA hdpa, int cp)
{
    WceDpa* d = reinterpret_cast<WceDpa*>(hdpa);
    if (!d)
        return FALSE;
    if (cp <= d->alloc)
        return TRUE;
    int nextAlloc = cp;
    void** ni = static_cast<void**>(realloc(d->items, static_cast<size_t>(nextAlloc) * sizeof(void*)));
    if (!ni)
        return FALSE;
    memset(ni + d->alloc, 0, static_cast<size_t>(nextAlloc - d->alloc) * sizeof(void*));
    d->items = ni;
    d->alloc = nextAlloc;
    return TRUE;
}

extern "C" void* WINAPI DPA_GetPtr_WCE(HDPA hdpa, INT_PTR i)
{
    WceDpa* d = reinterpret_cast<WceDpa*>(hdpa);
    if (!d || i < 0 || i >= d->count)
        return NULL;
    return d->items[i];
}

extern "C" BOOL WINAPI DPA_SetPtr_WCE(HDPA hdpa, int i, void* p)
{
    WceDpa* d = reinterpret_cast<WceDpa*>(hdpa);
    if (!d || i < 0)
        return FALSE;
    if (i >= d->alloc && !DPA_Grow_WCE(hdpa, i + d->grow))
        return FALSE;
    if (i >= d->count)
        d->count = i + 1;
    d->items[i] = p;
    return TRUE;
}

extern "C" int WINAPI DPA_InsertPtr_WCE(HDPA hdpa, int i, void* p)
{
    WceDpa* d = reinterpret_cast<WceDpa*>(hdpa);
    if (!d)
        return -1;
    if (i < 0 || i > d->count)
        i = d->count;
    if (d->count + 1 > d->alloc && !DPA_Grow_WCE(hdpa, d->alloc + d->grow))
        return -1;
    if (i < d->count)
        memmove(d->items + i + 1, d->items + i, static_cast<size_t>(d->count - i) * sizeof(void*));
    d->items[i] = p;
    d->count++;
    return i;
}

extern "C" BOOL WINAPI DPA_Sort_WCE(HDPA hdpa, PFNDACOMPARE pfnCompare, LPARAM lParam)
{
    WceDpa* d = reinterpret_cast<WceDpa*>(hdpa);
    if (!d || !pfnCompare)
        return FALSE;
    for (int i = 1; i < d->count; ++i)
    {
        void* key = d->items[i];
        int j = i - 1;
        while (j >= 0 && pfnCompare(d->items[j], key, lParam) > 0)
        {
            d->items[j + 1] = d->items[j];
            --j;
        }
        d->items[j + 1] = key;
    }
    return TRUE;
}

extern "C" void* WINAPI DPA_DeletePtr_WCE(HDPA hdpa, int i)
{
    WceDpa* d = reinterpret_cast<WceDpa*>(hdpa);
    if (!d || i < 0 || i >= d->count)
        return NULL;
    void* removed = d->items[i];
    if (i + 1 < d->count)
        memmove(d->items + i, d->items + i + 1, static_cast<size_t>(d->count - i - 1) * sizeof(void*));
    d->count--;
    return removed;
}

extern "C" BOOL WINAPI DPA_DeleteAllPtrs_WCE(HDPA hdpa)
{
    WceDpa* d = reinterpret_cast<WceDpa*>(hdpa);
    if (!d)
        return FALSE;
    d->count = 0;
    return TRUE;
}

extern "C" int WINAPI DPA_GetPtrIndex_WCE(HDPA hdpa, const void* p)
{
    WceDpa* d = reinterpret_cast<WceDpa*>(hdpa);
    if (!d)
        return -1;
    for (int i = 0; i < d->count; ++i)
    {
        if (d->items[i] == p)
            return i;
    }
    return -1;
}

extern "C" int WINAPI DPA_Search_WCE(HDPA hdpa, void* pFind, int iStart, PFNDACOMPARE pfnCompare, LPARAM lParam, UINT options)
{
    WceDpa* d = reinterpret_cast<WceDpa*>(hdpa);
    if (!d || !pfnCompare)
        return -1;

    if ((options & DPAS_SORTED) != 0)
    {
        int lo = 0;
        int hi = d->count;
        while (lo < hi)
        {
            int mid = lo + (hi - lo) / 2;
            int cmp = pfnCompare(pFind, d->items[mid], lParam);
            if (cmp < 0)
            {
                hi = mid;
            }
            else if (cmp > 0)
            {
                lo = mid + 1;
            }
            else
            {
                if ((options & DPAS_INSERTBEFORE) != 0)
                {
                    while (mid > 0 && pfnCompare(pFind, d->items[mid - 1], lParam) == 0)
                        --mid;
                    return mid;
                }
                if ((options & DPAS_INSERTAFTER) != 0)
                {
                    while (mid + 1 < d->count && pfnCompare(pFind, d->items[mid + 1], lParam) == 0)
                        ++mid;
                    return mid + 1;
                }
                return mid;
            }
        }
        if ((options & (DPAS_INSERTBEFORE | DPAS_INSERTAFTER)) != 0)
            return lo;
        return -1;
    }

    for (int i = iStart < 0 ? 0 : iStart; i < d->count; ++i)
    {
        if (pfnCompare(pFind, d->items[i], lParam) == 0)
            return i;
    }
    return -1;
}

extern "C" BOOL WINAPI DSA_Sort_WCE(HDSA hdsa, PFNDACOMPARE pfnCompare, LPARAM lParam)
{
    WceDsa* d = reinterpret_cast<WceDsa*>(hdsa);
    if (!d || !pfnCompare)
        return FALSE;
    if (d->count <= 1)
        return TRUE;
    unsigned char* tmp = static_cast<unsigned char*>(malloc(static_cast<size_t>(d->itemSize)));
    if (!tmp)
        return FALSE;
    for (int i = 1; i < d->count; ++i)
    {
        memcpy(tmp, d->data + i * d->itemSize, static_cast<size_t>(d->itemSize));
        int j = i - 1;
        while (j >= 0 && pfnCompare(d->data + j * d->itemSize, tmp, lParam) > 0)
        {
            memcpy(d->data + (j + 1) * d->itemSize, d->data + j * d->itemSize, static_cast<size_t>(d->itemSize));
            --j;
        }
        memcpy(d->data + (j + 1) * d->itemSize, tmp, static_cast<size_t>(d->itemSize));
    }
    free(tmp);
    return TRUE;
}

extern "C" int WINAPI StrToIntW_WCE(LPCWSTR lpSrc)
{
    return lpSrc ? static_cast<int>(wcstol(lpSrc, NULL, 10)) : 0;
}

extern "C" DWORD WINAPI SHGetSysColor_WCE(int nIndex)
{
    return GetSysColor(nIndex & ~0x40000000);
}

extern "C" int WINAPI SHGetSystemMetrics_WCE(int nIndex)
{
    return GetSystemMetrics(nIndex);
}
