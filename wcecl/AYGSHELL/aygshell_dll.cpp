// Native ARMNT WinCE aygshell.dll compatibility shim.
// Real Pocket PC / Windows Mobile aygshell.dll relies on undocumented GWES/Shell
// PSL traps and Pocket PC taskbar/SIP services that do not exist on Windows 11.
// This shim implements core Pocket PC shell UI APIs on top of Desktop Win32
// menus/dialogs/window classes and exports all functions via A32 veneers.

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <wincodec.h>
#include <commctrl.h>
#include <shlwapi.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

// WinCE aygshell.h definitions
#define SHCMBF_EMPTYBAR          0x01
#define SHCMBF_HIDDEN            0x02
#define SHCMBF_HIDESIPBUTTON     0x04
#define SHCMBF_COLORBK           0x08
#define SHCMBF_HMENU             0x10

#define SHCMBM_SETSUBMENU        0x0590
#define SHCMBM_GETSUBMENU        0x0591
#define SHCMBM_GETMENU           0x0592
#define SHCMBM_OVERRIDEKEY       (WM_USER + 403)

#define SHIDIM_FLAGS             0x0001
#define SHIDIF_DONEBUTTON        0x0001
#define SHIDIF_SIZEDLG           0x0002
#define SHIDIF_SIZEDLGFULLSCREEN 0x0004
#define SHIDIF_SIPDOWN           0x0008
#define SHIDIF_FULLSCREENNOMENUBAR 0x0010
#define SHIDIF_EMPTYMENU         0x0020

#define SHDB_SHOW                1
#define SHDB_HIDE                2
#define SHDB_SHOWCANCEL          4

#define SHFS_SHOWTASKBAR         1
#define SHFS_HIDETASKBAR         2
#define SHFS_SHOWSIPBUTTON       4
#define SHFS_HIDESIPBUTTON       8
#define SHFS_SHOWSTARTICON       16
#define SHFS_HIDESTARTICON       32

#define SPI_SETSIPINFO           224
#define SPI_GETSIPINFO           225
#define SHRG_RETURNCMD           0x0001
#define GN_CONTEXTMENU           1000

struct WCE_SHMENUBARINFO {
    DWORD     cbSize;
    HWND      hwndParent;
    DWORD     dwFlags;
    UINT      nToolBarId;
    HINSTANCE hInstRes;
    int       nBmpId;
    int       cBmpImages;
    HWND      hwndMB;
    COLORREF  clrBk;
};

struct WCE_SHINITDLGINFO {
    DWORD dwMask;
    HWND  hDlg;
    DWORD dwFlags;
};

struct WCE_SHACTIVATEINFO {
    DWORD cbSize;
    HWND  hwndLastFocus;
    UINT  fSipUp : 1;
    UINT  fSipOnDeactivation : 1;
    UINT  fActive : 1;
    UINT  fReserved : 29;
};

struct WCE_SIPINFO {
    DWORD cbSize;
    DWORD fdwFlags;
    RECT  rcVisibleDesktop;
    RECT  rcSipRect;
    DWORD dwImDataSize;
    void* pvImData;
};

struct WCE_SHRGINFO {
    DWORD cbSize;
    HWND  hwndClient;
    POINT ptDown;
    DWORD dwFlags;
};

struct WCE_NMRGINFO {
    NMHDR hdr;
    POINT ptAction;
    DWORD dwItemSpec;
};

struct WceMenuBarState {
    HWND  hwndParent;
    HMENU hMenu;
    DWORD flags;
};

static const WCHAR kPropMenuBarHwnd[]  = L"WCE_AYG_MB_HWND";
static const WCHAR kPropMenuBarState[] = L"WCE_AYG_MB_STATE";
static const WCHAR kClassSipPref[]     = L"SIPPREF";
static const WCHAR kClassCapEdit[]     = L"CAPEDIT";
static const WCHAR kClassMenuBar[]     = L"WCE_SHMENUBAR";

static HMODULE g_hModule = NULL;
static HWND g_appKeyHwnds[256] = {};

static const GUID kClsidWicImagingFactory =
    { 0xcacaf262, 0x9370, 0x4615, { 0xa1, 0x3b, 0x9f, 0x55, 0x39, 0xda, 0x4c, 0x0a } };
static const GUID kIidWicImagingFactory =
    { 0xec5ec8a9, 0xc395, 0x4314, { 0x9c, 0x77, 0x54, 0xd7, 0xa9, 0x35, 0xff, 0x70 } };
static const GUID kWicPixelFormat32bppBGRA =
    { 0x6fddc324, 0x4e03, 0x4bfe, { 0xb1, 0x85, 0x3d, 0x77, 0x76, 0x8d, 0xc9, 0x0f } };

static LPCWSTR ResolveWcePathViaCoredll(LPCWSTR wcePath, WCHAR* outBuf, DWORD outChars)
{
    if (!wcePath || !wcePath[0] || !outBuf || outChars == 0)
        return wcePath;

    typedef DWORD (WINAPI *PFN_WceclResolveReadPathW)(LPCWSTR, LPWSTR, DWORD);
    static PFN_WceclResolveReadPathW s_pfnResolve = NULL;
    static BOOL s_resolved = FALSE;
    if (!s_resolved)
    {
        HMODULE hCore = GetModuleHandleW(L"COREDLL.dll");
        if (hCore)
        {
            s_pfnResolve = reinterpret_cast<PFN_WceclResolveReadPathW>(
                GetProcAddress(hCore, "WceclResolveReadPathW"));
            s_resolved = TRUE;
        }
    }

    if (s_pfnResolve)
    {
        DWORD n = s_pfnResolve(wcePath, outBuf, outChars);
        if (n > 0 && n < outChars)
            return outBuf;
    }
    return wcePath;
}

typedef HRESULT (WINAPI *PFN_CoInitializeEx)(LPVOID, DWORD);
typedef void    (WINAPI *PFN_CoUninitialize)(void);
typedef HRESULT (WINAPI *PFN_CoCreateInstance)(REFCLSID, LPUNKNOWN, DWORD, REFIID, LPVOID*);
typedef HRESULT (WINAPI *PFN_CreateStreamOnHGlobal)(HGLOBAL, BOOL, LPSTREAM*);

struct Ole32Procs {
    PFN_CoInitializeEx        pCoInitializeEx;
    PFN_CoUninitialize        pCoUninitialize;
    PFN_CoCreateInstance      pCoCreateInstance;
    PFN_CreateStreamOnHGlobal pCreateStreamOnHGlobal;
};

static BOOL EnsureOle32Procs(Ole32Procs* procs)
{
    static HMODULE s_hOle32 = NULL;
    static PFN_CoInitializeEx s_pCoInitializeEx = NULL;
    static PFN_CoUninitialize s_pCoUninitialize = NULL;
    static PFN_CoCreateInstance s_pCoCreateInstance = NULL;
    static PFN_CreateStreamOnHGlobal s_pCreateStreamOnHGlobal = NULL;
    static BOOL s_oleLoaded = FALSE;

    if (!s_oleLoaded)
    {
        s_hOle32 = LoadLibraryExW(L"ole32.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
        if (!s_hOle32)
            s_hOle32 = LoadLibraryW(L"ole32.dll");
        if (s_hOle32)
        {
            s_pCoInitializeEx = reinterpret_cast<PFN_CoInitializeEx>(
                GetProcAddress(s_hOle32, "CoInitializeEx"));
            s_pCoUninitialize = reinterpret_cast<PFN_CoUninitialize>(
                GetProcAddress(s_hOle32, "CoUninitialize"));
            s_pCoCreateInstance = reinterpret_cast<PFN_CoCreateInstance>(
                GetProcAddress(s_hOle32, "CoCreateInstance"));
            s_pCreateStreamOnHGlobal = reinterpret_cast<PFN_CreateStreamOnHGlobal>(
                GetProcAddress(s_hOle32, "CreateStreamOnHGlobal"));
        }
        s_oleLoaded = TRUE;
    }

    if (!s_pCoInitializeEx || !s_pCoUninitialize ||
        !s_pCoCreateInstance || !s_pCreateStreamOnHGlobal)
        return FALSE;

    if (procs)
    {
        procs->pCoInitializeEx = s_pCoInitializeEx;
        procs->pCoUninitialize = s_pCoUninitialize;
        procs->pCoCreateInstance = s_pCoCreateInstance;
        procs->pCreateStreamOnHGlobal = s_pCreateStreamOnHGlobal;
    }
    return TRUE;
}

static HBITMAP DecodeWicDecoderToBitmap(IWICImagingFactory* pFactory, IWICBitmapDecoder* pDecoder)
{
    if (!pFactory || !pDecoder)
        return NULL;

    IWICBitmapFrameDecode* pFrame = NULL;
    IWICFormatConverter* pConverter = NULL;
    HBITMAP hbm = NULL;

    HRESULT hr = pDecoder->GetFrame(0, &pFrame);
    if (SUCCEEDED(hr) && pFrame)
    {
        hr = pFactory->CreateFormatConverter(&pConverter);
    }
    if (SUCCEEDED(hr) && pConverter)
    {
        hr = pConverter->Initialize(
            pFrame,
            kWicPixelFormat32bppBGRA,
            WICBitmapDitherTypeNone,
            NULL,
            0.0,
            WICBitmapPaletteTypeCustom);
    }
    if (SUCCEEDED(hr) && pConverter)
    {
        UINT width = 0;
        UINT height = 0;
        hr = pConverter->GetSize(&width, &height);
        if (SUCCEEDED(hr) && width > 0 && height > 0 && width <= 16384 && height <= 16384)
        {
            BITMAPINFO bmi = {};
            bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
            bmi.bmiHeader.biWidth = static_cast<LONG>(width);
            bmi.bmiHeader.biHeight = -static_cast<LONG>(height);
            bmi.bmiHeader.biPlanes = 1;
            bmi.bmiHeader.biBitCount = 32;
            bmi.bmiHeader.biCompression = BI_RGB;

            void* pvBits = NULL;
            HDC hdc = GetDC(NULL);
            hbm = CreateDIBSection(hdc, &bmi, DIB_RGB_COLORS, &pvBits, NULL, 0);
            if (hdc)
                ReleaseDC(NULL, hdc);

            if (hbm && pvBits)
            {
                const UINT stride = width * 4;
                const UINT bufSize = stride * height;
                hr = pConverter->CopyPixels(NULL, stride, bufSize, static_cast<BYTE*>(pvBits));
                if (FAILED(hr))
                {
                    DeleteObject(hbm);
                    hbm = NULL;
                }
            }
            else if (hbm)
            {
                DeleteObject(hbm);
                hbm = NULL;
            }
        }
    }

    if (pConverter)
        pConverter->Release();
    if (pFrame)
        pFrame->Release();

    return hbm;
}

static HBITMAP LoadBitmapViaWic(LPCWSTR hostPath)
{
    if (!hostPath || !hostPath[0])
        return NULL;

    Ole32Procs ole = {};
    if (!EnsureOle32Procs(&ole))
        return NULL;

    HRESULT hrCo = ole.pCoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    BOOL needUninit = (hrCo == S_OK || hrCo == S_FALSE);
    if (FAILED(hrCo) && hrCo != RPC_E_CHANGED_MODE)
        return NULL;

    IWICImagingFactory* pFactory = NULL;
    IWICBitmapDecoder* pDecoder = NULL;
    HBITMAP hbm = NULL;

    HRESULT hr = ole.pCoCreateInstance(
        kClsidWicImagingFactory,
        NULL,
        CLSCTX_INPROC_SERVER,
        kIidWicImagingFactory,
        reinterpret_cast<void**>(&pFactory));
    if (SUCCEEDED(hr) && pFactory)
    {
        hr = pFactory->CreateDecoderFromFilename(
            hostPath,
            NULL,
            GENERIC_READ,
            WICDecodeMetadataCacheOnLoad,
            &pDecoder);
    }
    if (SUCCEEDED(hr) && pDecoder)
        hbm = DecodeWicDecoderToBitmap(pFactory, pDecoder);

    if (pDecoder)
        pDecoder->Release();
    if (pFactory)
        pFactory->Release();

    if (needUninit)
        ole.pCoUninitialize();

    return hbm;
}

static HBITMAP LoadBitmapFromMemoryViaWic(const void* data, DWORD size)
{
    if (!data || size == 0)
        return NULL;

    Ole32Procs ole = {};
    if (!EnsureOle32Procs(&ole))
        return NULL;

    HGLOBAL hMem = GlobalAlloc(GMEM_MOVEABLE, size);
    if (!hMem)
        return NULL;

    void* dst = GlobalLock(hMem);
    if (!dst)
    {
        GlobalFree(hMem);
        return NULL;
    }
    memcpy(dst, data, size);
    GlobalUnlock(hMem);

    IStream* pStream = NULL;
    HRESULT hr = ole.pCreateStreamOnHGlobal(hMem, TRUE, &pStream);
    if (FAILED(hr) || !pStream)
    {
        GlobalFree(hMem);
        return NULL;
    }

    HRESULT hrCo = ole.pCoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    BOOL needUninit = (hrCo == S_OK || hrCo == S_FALSE);
    if (FAILED(hrCo) && hrCo != RPC_E_CHANGED_MODE)
    {
        pStream->Release();
        return NULL;
    }

    IWICImagingFactory* pFactory = NULL;
    IWICBitmapDecoder* pDecoder = NULL;
    HBITMAP hbm = NULL;

    hr = ole.pCoCreateInstance(
        kClsidWicImagingFactory,
        NULL,
        CLSCTX_INPROC_SERVER,
        kIidWicImagingFactory,
        reinterpret_cast<void**>(&pFactory));
    if (SUCCEEDED(hr) && pFactory)
    {
        hr = pFactory->CreateDecoderFromStream(
            pStream,
            NULL,
            WICDecodeMetadataCacheOnLoad,
            &pDecoder);
    }
    if (SUCCEEDED(hr) && pDecoder)
        hbm = DecodeWicDecoderToBitmap(pFactory, pDecoder);

    if (pDecoder)
        pDecoder->Release();
    if (pFactory)
        pFactory->Release();
    pStream->Release();

    if (needUninit)
        ole.pCoUninitialize();

    return hbm;
}

static HBITMAP TryLoadImageRes(HINSTANCE mod, UINT id)
{
    if (!mod)
        return NULL;

    HBITMAP hbm = LoadBitmapW(mod, MAKEINTRESOURCEW(id));
    if (hbm)
        return hbm;

    const LPCWSTR kResTypes[] = {
        L"GIF", L"PNG", L"JPG", L"JPEG", MAKEINTRESOURCEW(10) /* RT_RCDATA */, L"IMAGE"
    };
    for (size_t i = 0; i < sizeof(kResTypes) / sizeof(kResTypes[0]); ++i)
    {
        HRSRC hRes = FindResourceW(mod, MAKEINTRESOURCEW(id), kResTypes[i]);
        if (!hRes)
            continue;
        DWORD size = SizeofResource(mod, hRes);
        if (size == 0)
            continue;
        HGLOBAL hData = LoadResource(mod, hRes);
        if (!hData)
            continue;
        const void* bytes = LockResource(hData);
        if (!bytes)
            continue;
        hbm = LoadBitmapFromMemoryViaWic(bytes, size);
        if (hbm)
            return hbm;
    }
    return NULL;
}

static WceMenuBarState* GetMbState(HWND hwndMB)
{
    return hwndMB ? reinterpret_cast<WceMenuBarState*>(GetPropW(hwndMB, kPropMenuBarState)) : NULL;
}

static HMENU FindSubMenuByIdOrIndex(HMENU hMenu, UINT idOrIndex)
{
    if (!hMenu)
        return NULL;
    int count = GetMenuItemCount(hMenu);
    for (int i = 0; i < count; ++i)
    {
        MENUITEMINFOW mii = {};
        mii.cbSize = sizeof(mii);
        mii.fMask = MIIM_ID | MIIM_SUBMENU;
        if (GetMenuItemInfoW(hMenu, static_cast<UINT>(i), TRUE, &mii))
        {
            if (mii.wID == idOrIndex && mii.hSubMenu)
                return mii.hSubMenu;
        }
    }
    if (static_cast<int>(idOrIndex) < count)
        return GetSubMenu(hMenu, static_cast<int>(idOrIndex));
    return NULL;
}

static LRESULT CALLBACK WceMenuBarWndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam)
{
    WceMenuBarState* st = GetMbState(hwnd);

    switch (msg)
    {
    case SHCMBM_GETMENU:
        if (st && st->hMenu)
            return reinterpret_cast<LRESULT>(st->hMenu);
        if (st && st->hwndParent)
            return reinterpret_cast<LRESULT>(GetMenu(st->hwndParent));
        return 0;

    case SHCMBM_GETSUBMENU:
    {
        HMENU hm = (st && st->hMenu) ? st->hMenu : (st && st->hwndParent ? GetMenu(st->hwndParent) : NULL);
        return reinterpret_cast<LRESULT>(FindSubMenuByIdOrIndex(hm, static_cast<UINT>(lParam)));
    }

    case SHCMBM_SETSUBMENU:
        if (st && st->hMenu)
        {
            HMENU oldSub = FindSubMenuByIdOrIndex(st->hMenu, static_cast<UINT>(wParam));
            MENUITEMINFOW mii = {};
            mii.cbSize = sizeof(mii);
            mii.fMask = MIIM_SUBMENU;
            mii.hSubMenu = reinterpret_cast<HMENU>(lParam);
            SetMenuItemInfoW(st->hMenu, static_cast<UINT>(wParam), FALSE, &mii);
            if (st->hwndParent)
                DrawMenuBar(st->hwndParent);
            return reinterpret_cast<LRESULT>(oldSub);
        }
        return 0;

    case SHCMBM_OVERRIDEKEY:
        return TRUE;

    case TB_ENABLEBUTTON:
        if (st && st->hMenu)
        {
            EnableMenuItem(st->hMenu, static_cast<UINT>(wParam),
                MF_BYCOMMAND | (LOWORD(lParam) ? MF_ENABLED : MF_GRAYED));
            if (st->hwndParent)
                DrawMenuBar(st->hwndParent);
            return TRUE;
        }
        return FALSE;

    case WM_NCDESTROY:
        if (st)
        {
            if (st->hwndParent && GetPropW(st->hwndParent, kPropMenuBarHwnd) == hwnd)
                RemovePropW(st->hwndParent, kPropMenuBarHwnd);
            RemovePropW(hwnd, kPropMenuBarState);
            free(st);
        }
        break;
    }

    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

static LRESULT CALLBACK SipPrefWndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam)
{
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

static void RegisterPocketPcClasses(HINSTANCE hInst)
{
    WNDCLASSW wc = {};
    if (!GetClassInfoW(hInst, kClassSipPref, &wc))
    {
        wc.style = CS_GLOBALCLASS;
        wc.lpfnWndProc = SipPrefWndProc;
        wc.hInstance = hInst;
        wc.lpszClassName = kClassSipPref;
        RegisterClassW(&wc);
    }

    WNDCLASSW mb = {};
    if (!GetClassInfoW(hInst, kClassMenuBar, &mb))
    {
        mb.style = CS_GLOBALCLASS;
        mb.lpfnWndProc = WceMenuBarWndProc;
        mb.hInstance = hInst;
        mb.lpszClassName = kClassMenuBar;
        RegisterClassW(&mb);
    }

    WNDCLASSW ce = {};
    if (!GetClassInfoW(hInst, kClassCapEdit, &ce))
    {
        WNDCLASSW editCls = {};
        if (GetClassInfoW(NULL, L"EDIT", &editCls))
        {
            editCls.style |= CS_GLOBALCLASS;
            editCls.hInstance = hInst;
            editCls.lpszClassName = kClassCapEdit;
            RegisterClassW(&editCls);
        }
    }
}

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

extern "C" {

BOOL WINAPI SHInitExtraControls_WCE(void)
{
    RegisterPocketPcClasses(g_hModule ? g_hModule : GetModuleHandleW(NULL));
    INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_WIN95_CLASSES | ICC_BAR_CLASSES | ICC_DATE_CLASSES | ICC_UPDOWN_CLASS };
    InitCommonControlsEx(&icc);
    return TRUE;
}

BOOL WINAPI SHCreateMenuBar_WCE(WCE_SHMENUBARINFO* pmbi)
{
    if (!pmbi || pmbi->cbSize < offsetof(WCE_SHMENUBARINFO, clrBk))
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    RegisterPocketPcClasses(g_hModule ? g_hModule : GetModuleHandleW(NULL));

    HMENU hMenu = NULL;
    if ((pmbi->dwFlags & SHCMBF_HMENU) != 0)
    {
        hMenu = reinterpret_cast<HMENU>(static_cast<UINT_PTR>(pmbi->nToolBarId));
    }
    else if ((pmbi->dwFlags & SHCMBF_EMPTYBAR) == 0 && pmbi->nToolBarId != 0)
    {
        HINSTANCE hRes = pmbi->hInstRes ? pmbi->hInstRes : GetModuleHandleW(NULL);
        hMenu = LoadMenuW(hRes, MAKEINTRESOURCEW(pmbi->nToolBarId));
        if (!hMenu && hRes != GetModuleHandleW(NULL))
            hMenu = LoadMenuW(GetModuleHandleW(NULL), MAKEINTRESOURCEW(pmbi->nToolBarId));
    }

    HWND hwndMB = CreateWindowExW(
        0,
        kClassMenuBar,
        L"",
        WS_CHILD,
        0, 0, 0, 0,
        pmbi->hwndParent,
        NULL,
        g_hModule ? g_hModule : GetModuleHandleW(NULL),
        NULL);
    if (!hwndMB)
        return FALSE;

    WceMenuBarState* st = static_cast<WceMenuBarState*>(calloc(1, sizeof(WceMenuBarState)));
    if (st)
    {
        st->hwndParent = pmbi->hwndParent;
        st->hMenu = hMenu;
        st->flags = pmbi->dwFlags;
        SetPropW(hwndMB, kPropMenuBarState, reinterpret_cast<HANDLE>(st));
    }

    if (pmbi->hwndParent)
    {
        SetPropW(pmbi->hwndParent, kPropMenuBarHwnd, reinterpret_cast<HANDLE>(hwndMB));
        if (hMenu && (pmbi->dwFlags & SHCMBF_HIDDEN) == 0)
        {
            SetMenu(pmbi->hwndParent, hMenu);
            DrawMenuBar(pmbi->hwndParent);
        }
    }

    pmbi->hwndMB = hwndMB;
    return TRUE;
}

HWND WINAPI SHFindMenuBar_WCE(HWND hwnd)
{
    if (!hwnd)
        return NULL;
    return reinterpret_cast<HWND>(GetPropW(hwnd, kPropMenuBarHwnd));
}

BOOL WINAPI SHDoneButton_WCE(HWND hwndRequester, DWORD dwState)
{
    if (!hwndRequester || !IsWindow(hwndRequester))
        return FALSE;
    LONG style = GetWindowLongW(hwndRequester, GWL_STYLE);
    if (dwState == SHDB_SHOW || dwState == SHDB_SHOWCANCEL)
        style |= WS_SYSMENU;
    SetWindowLongW(hwndRequester, GWL_STYLE, style);
    return TRUE;
}

BOOL WINAPI SHInitDialog_WCE(WCE_SHINITDLGINFO* pshidi)
{
    if (!pshidi || !pshidi->hDlg || !IsWindow(pshidi->hDlg))
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    if (pshidi->dwFlags & SHIDIF_DONEBUTTON)
        SHDoneButton_WCE(pshidi->hDlg, SHDB_SHOW);

    if (pshidi->dwFlags & SHIDIF_EMPTYMENU)
        SetMenu(pshidi->hDlg, NULL);

    return TRUE;
}

BOOL WINAPI SHFullScreen_WCE(HWND hwndRequester, DWORD dwState)
{
    (void)dwState;
    if (!hwndRequester || !IsWindow(hwndRequester))
        return FALSE;
    return TRUE;
}

BOOL WINAPI SHSipInfo_WCE(UINT uiAction, UINT uiParam, PVOID pvParam, UINT fWinIni)
{
    (void)uiParam;
    (void)fWinIni;
    if (uiAction == SPI_GETSIPINFO)
    {
        WCE_SIPINFO* si = reinterpret_cast<WCE_SIPINFO*>(pvParam);
        if (!si || si->cbSize < offsetof(WCE_SIPINFO, dwImDataSize))
            return FALSE;
        si->fdwFlags = 0; // SIP hidden (desktop keyboard)
        if (!SystemParametersInfoW(SPI_GETWORKAREA, 0, &si->rcVisibleDesktop, 0))
            SetRect(&si->rcVisibleDesktop, 0, 0, GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN));
        SetRect(&si->rcSipRect, 0, si->rcVisibleDesktop.bottom, si->rcVisibleDesktop.right, si->rcVisibleDesktop.bottom);
        return TRUE;
    }
    if (uiAction == SPI_SETSIPINFO)
    {
        return pvParam != NULL;
    }
    return SystemParametersInfoW(uiAction, uiParam, pvParam, fWinIni);
}

BOOL WINAPI SHSipPreference_WCE(HWND hwnd, int st)
{
    (void)hwnd;
    (void)st;
    return TRUE;
}

BOOL WINAPI SHHandleWMActivate_WCE(HWND hwnd, WPARAM wParam, LPARAM lParam, WCE_SHACTIVATEINFO* psai, DWORD dwFlags)
{
    (void)lParam;
    (void)dwFlags;
    if (!psai || psai->cbSize < sizeof(WCE_SHACTIVATEINFO))
        return FALSE;

    BOOL active = (LOWORD(wParam) != WA_INACTIVE);
    if (active)
    {
        psai->fActive = 1;
        if (psai->hwndLastFocus && IsWindow(psai->hwndLastFocus))
            SetFocus(psai->hwndLastFocus);
    }
    else
    {
        psai->fActive = 0;
        HWND focused = GetFocus();
        if (focused && (focused == hwnd || IsChild(hwnd, focused)))
            psai->hwndLastFocus = focused;
    }
    return TRUE;
}

BOOL WINAPI SHHandleWMSettingChange_WCE(HWND hwnd, WPARAM wParam, LPARAM lParam, WCE_SHACTIVATEINFO* psai)
{
    (void)hwnd;
    (void)wParam;
    (void)lParam;
    if (!psai || psai->cbSize < sizeof(WCE_SHACTIVATEINFO))
        return FALSE;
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

HWND WINAPI SHGetAppKeyAssoc_WCE(BYTE bVk)
{
    return g_appKeyHwnds[bVk];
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

BOOL WINAPI SHNavigateBack_WCE(void)
{
    return TRUE;
}

BOOL WINAPI SHTrackPopupMenu_WCE(HMENU hmenu, UINT fuFlags, int x, int y, HWND hwnd, LPTPMPARAMS lptpm)
{
    return TrackPopupMenuEx(hmenu, fuFlags, x, y, hwnd, lptpm);
}

int WINAPI SHMessageBox_WCE(HWND hWnd, LPCWSTR lpText, LPCWSTR lpCaption, UINT uType)
{
    return MessageBoxW(hWnd, lpText, lpCaption, uType);
}

HBITMAP WINAPI SHLoadImageFile_WCE(LPCWSTR pszFileName)
{
    if (!pszFileName || !pszFileName[0])
        return NULL;
    WCHAR hostBuf[MAX_PATH * 4] = {};
    LPCWSTR hostPath = ResolveWcePathViaCoredll(pszFileName, hostBuf, MAX_PATH * 4);
    HBITMAP hbm = reinterpret_cast<HBITMAP>(
        ::LoadImageW(NULL, hostPath, IMAGE_BITMAP, 0, 0, LR_LOADFROMFILE | LR_CREATEDIBSECTION));
    if (!hbm)
        hbm = LoadBitmapViaWic(hostPath);
    return hbm;
}

HBITMAP WINAPI SHLoadImageResource_WCE(HINSTANCE hinst, UINT uIdImageFile)
{
    HINSTANCE hExe = GetModuleHandleW(NULL);
    HINSTANCE h = hinst ? hinst : hExe;
    HBITMAP hbm = TryLoadImageRes(h, uIdImageFile);
    if (!hbm && h != hExe)
        hbm = TryLoadImageRes(hExe, uIdImageFile);
    return hbm;
}

BOOL WINAPI SHHdrGrpSepLineDraw_WCE(HWND hwndDlg, HWND hwndCtrl, HDC hdc, DWORD dwFlags)
{
    (void)hwndDlg;
    (void)hwndCtrl;
    (void)hdc;
    (void)dwFlags;
    return TRUE;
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

HWND WINAPI SHCreateWorkerWindow_WCE(WNDPROC pfnWndProc, HWND hwndParent, DWORD dwExStyle, DWORD dwStyle, HMENU hmenu, LONG_PTR lParam)
{
    (void)lParam;
    static const WCHAR kWorkerCls[] = L"WCE_AYG_WORKER";
    WNDCLASSW wc = {};
    HINSTANCE hInst = g_hModule ? g_hModule : GetModuleHandleW(NULL);
    if (!GetClassInfoW(hInst, kWorkerCls, &wc))
    {
        wc.lpfnWndProc = DefWindowProcW;
        wc.hInstance = hInst;
        wc.lpszClassName = kWorkerCls;
        RegisterClassW(&wc);
    }
    HWND h = CreateWindowExW(dwExStyle, kWorkerCls, L"", dwStyle, 0, 0, 0, 0, hwndParent, hmenu, hInst, NULL);
    if (h && pfnWndProc)
        SetWindowLongPtrW(h, GWLP_WNDPROC, reinterpret_cast<LONG_PTR>(pfnWndProc));
    return h;
}

BOOL WINAPI SHCommandBar_EnableCommand_WCE(HWND hwndCB, UINT uCmd, BOOL fEnable)
{
    return static_cast<BOOL>(SendMessageW(hwndCB, TB_ENABLEBUTTON, uCmd, MAKELPARAM(fEnable, 0)));
}

BOOL WINAPI SHCommandBar_GetClientRect_WCE(HWND hwndCB, LPRECT prc)
{
    return hwndCB && prc ? GetClientRect(hwndCB, prc) : FALSE;
}

HWND WINAPI SHCommandBar_GetCommandBarByID_WCE(HWND hwnd, UINT id)
{
    (void)id;
    return SHFindMenuBar_WCE(hwnd);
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
    WCHAR tmp[512] = {};
    int n = LoadStringW(hInst ? hInst : GetModuleHandleW(NULL), uID, tmp, 512);
    if (n <= 0) return NULL;
    return Shell_AllocString_WCE(tmp);
}

// Compatibility no-op stubs for less common aygshell APIs
BOOL WINAPI SHHandleActivate_WCE(HWND h, WPARAM w, LPARAM l, WCE_SHACTIVATEINFO* p, DWORD f) { return SHHandleWMActivate_WCE(h, w, l, p, f); }
BOOL WINAPI SHHandleSipChange_WCE(HWND h, WPARAM w, LPARAM l, WCE_SHACTIVATEINFO* p) { return SHHandleWMSettingChange_WCE(h, w, l, p); }
void WINAPI CancelSIPUp_WCE(void) {}
BOOL WINAPI SHAppNotifyDone_WCE(void) { return TRUE; }
BOOL WINAPI SHChangeNotifyRegister_WCE(HWND h, void* p) { (void)h; (void)p; return TRUE; }
BOOL WINAPI SHChangeNotifyDeregister_WCE(HWND h) { (void)h; return TRUE; }
void WINAPI SHChangeNotifyFree_WCE(void* p) { if (p) LocalFree(p); }

} // extern "C"
