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

#include "wce_window_mode.h"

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

// WinCE sipapi.h SipPreference states.
#define SIP_UP                   0
#define SIP_DOWN                 1
#define SIP_FORCEDOWN            2
#define SHA_INPUTDIALOG          0x0001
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

static const int kMaxMenuBarButtons = 32;

struct WceMenuBarButton {
    UINT  idCommand;
    HMENU hSubMenu;
    BYTE  fsState;
    BYTE  fsStyle;
    BOOL  isSeparator;
    WCHAR text[128];
};

struct WceMenuBarState {
    HWND             hwndParent;
    HINSTANCE        hInstRes;
    HMENU            hMenu;
    DWORD            flags;
    int              buttonCount;
    WceMenuBarButton buttons[kMaxMenuBarButtons];
};

static const WCHAR kPropMenuBarHwnd[]  = L"WCE_AYG_MB_HWND";
static const WCHAR kPropMenuBarState[] = L"WCE_AYG_MB_STATE";
static const WCHAR kPropCaptionOkMenu[] = L"WCECL.CaptionOkMenu";
static const WCHAR kPropFsActive[]      = L"WCECL.AygFsActive";
static const WCHAR kPropFsL[]           = L"WCECL.FsL";
static const WCHAR kPropFsT[]           = L"WCECL.FsT";
static const WCHAR kPropFsR[]           = L"WCECL.FsR";
static const WCHAR kPropFsB[]           = L"WCECL.FsB";
static const WCHAR kPropFsStyle[]       = L"WCECL.FsStyle";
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

static int FindMbButtonIndex(WceMenuBarState* st, WPARAM wParam, BOOL byIndex)
{
    if (!st)
        return -1;
    if (byIndex)
    {
        int idx = static_cast<int>(wParam);
        return (idx >= 0 && idx < st->buttonCount) ? idx : -1;
    }
    for (int i = 0; i < st->buttonCount; ++i)
    {
        if (!st->buttons[i].isSeparator && st->buttons[i].idCommand == static_cast<UINT>(wParam))
            return i;
    }
    return -1;
}

static int GetMbMenuPos(const WceMenuBarState* st, int btnIdx)
{
    if (!st || btnIdx < 0 || btnIdx >= st->buttonCount || st->buttons[btnIdx].isSeparator)
        return -1;
    int menuPos = 0;
    for (int i = 0; i < btnIdx; ++i)
    {
        if (!st->buttons[i].isSeparator)
            ++menuPos;
    }
    return menuPos;
}

static void SyncMbButtonToMenu(WceMenuBarState* st, int btnIdx)
{
    if (!st || !st->hMenu)
        return;
    int menuPos = GetMbMenuPos(st, btnIdx);
    if (menuPos < 0)
        return;
    WceMenuBarButton& btn = st->buttons[btnIdx];
    MENUITEMINFOW mii = {};
    mii.cbSize = sizeof(mii);
    mii.fMask = MIIM_ID | MIIM_STRING | MIIM_STATE;
    mii.wID = btn.idCommand;
    mii.dwTypeData = btn.text[0] ? btn.text : const_cast<LPWSTR>(L" ");
    mii.fState = (btn.fsState & TBSTATE_ENABLED) ? MFS_ENABLED : MFS_DISABLED;
    SetMenuItemInfoW(st->hMenu, static_cast<UINT>(menuPos), TRUE, &mii);
    if (st->hwndParent && GetMenu(st->hwndParent) == st->hMenu)
        DrawMenuBar(st->hwndParent);
}

static void CopyButtonTextFromPtrOrRes(WceMenuBarState* st, DWORD_PTR ptrOrId, WCHAR* dst, size_t dstChars)
{
    dst[0] = L'\0';
    if (!ptrOrId)
        return;
    if (IS_INTRESOURCE(ptrOrId))
    {
        UINT id = static_cast<UINT>(ptrOrId);
        if (st && st->hInstRes)
            LoadStringW(st->hInstRes, id, dst, static_cast<int>(dstChars));
        if (!dst[0])
            LoadStringW(GetModuleHandleW(NULL), id, dst, static_cast<int>(dstChars));
    }
    else
    {
        wcsncpy(dst, reinterpret_cast<LPCWSTR>(ptrOrId), dstChars - 1);
        dst[dstChars - 1] = L'\0';
    }
}

static void PopulateButtonsFromMenu(WceMenuBarState* st)
{
    if (!st || !st->hMenu)
        return;
    int count = GetMenuItemCount(st->hMenu);
    if (count < 0)
        count = 0;
    if (count > kMaxMenuBarButtons)
        count = kMaxMenuBarButtons;
    st->buttonCount = count;
    for (int i = 0; i < count; ++i)
    {
        WceMenuBarButton& btn = st->buttons[i];
        memset(&btn, 0, sizeof(btn));
        MENUITEMINFOW mii = {};
        mii.cbSize = sizeof(mii);
        mii.fMask = MIIM_ID | MIIM_SUBMENU | MIIM_STATE | MIIM_STRING | MIIM_FTYPE;
        mii.dwTypeData = btn.text;
        mii.cch = _countof(btn.text);
        if (GetMenuItemInfoW(st->hMenu, static_cast<UINT>(i), TRUE, &mii))
        {
            btn.idCommand = mii.wID;
            btn.hSubMenu = mii.hSubMenu;
            btn.isSeparator = (mii.fType & MFT_SEPARATOR) != 0;
            btn.fsState = (mii.fState & MFS_DISABLED) ? 0 : TBSTATE_ENABLED;
        }
        else
        {
            btn.fsState = TBSTATE_ENABLED;
        }
    }
}

static BOOL LoadMenuBarFromRcData(HINSTANCE hRes, UINT rcId, WceMenuBarState* st)
{
    HINSTANCE resMod = hRes ? hRes : GetModuleHandleW(NULL);
    HRSRC hrsrc = FindResourceW(resMod, MAKEINTRESOURCEW(rcId), RT_RCDATA);
    if (!hrsrc && resMod != GetModuleHandleW(NULL))
    {
        resMod = GetModuleHandleW(NULL);
        hrsrc = FindResourceW(resMod, MAKEINTRESOURCEW(rcId), RT_RCDATA);
    }
    if (!hrsrc)
        return FALSE;
    DWORD cb = SizeofResource(resMod, hrsrc);
    HGLOBAL hg = LoadResource(resMod, hrsrc);
    const WORD* words = hg ? reinterpret_cast<const WORD*>(LockResource(hg)) : NULL;
    if (!words || cb < 4)
        return FALSE;
    DWORD wordCount = cb / sizeof(WORD);
    WORD wMenuId = words[0];
    WORD cButtons = words[1];
    HMENU hMenu = NULL;
    if (wMenuId != 0)
    {
        hMenu = LoadMenuW(resMod, MAKEINTRESOURCEW(wMenuId));
        if (!hMenu && resMod != GetModuleHandleW(NULL))
            hMenu = LoadMenuW(GetModuleHandleW(NULL), MAKEINTRESOURCEW(wMenuId));
    }
    if (!hMenu)
        hMenu = CreateMenu();
    int count = static_cast<int>(cButtons);
    if (count > kMaxMenuBarButtons)
        count = kMaxMenuBarButtons;
    while (count > 0 && static_cast<DWORD>(2 + count * 7) > wordCount)
        --count;
    st->hInstRes = resMod;
    st->hMenu = hMenu;
    st->buttonCount = count;
    int origMenuCount = hMenu ? GetMenuItemCount(hMenu) : 0;
    if (origMenuCount < 0)
        origMenuCount = 0;
    bool inPlaceMatch = (hMenu != NULL && origMenuCount == count);
    for (int b = 0; b < count; ++b)
    {
        const WORD* bw = words + 2 + b * 7;
        UINT idCommand = bw[1];
        BYTE fsState = static_cast<BYTE>(bw[2]);
        BYTE fsStyle = static_cast<BYTE>(bw[3]);
        WORD idsText = bw[4];
        WORD iSubMenu = bw[6];
        WceMenuBarButton& btn = st->buttons[b];
        memset(&btn, 0, sizeof(btn));
        btn.idCommand = idCommand;
        btn.fsState = fsState ? fsState : TBSTATE_ENABLED;
        btn.fsStyle = fsStyle;
        btn.isSeparator = (fsStyle & TBSTYLE_SEP) != 0;
        btn.hSubMenu = (hMenu && iSubMenu != 0xFFFF) ? GetSubMenu(hMenu, static_cast<int>(iSubMenu)) : NULL;
        if (idsText != 0)
        {
            if (!LoadStringW(resMod, idsText, btn.text, _countof(btn.text)) && resMod != GetModuleHandleW(NULL))
                LoadStringW(GetModuleHandleW(NULL), idsText, btn.text, _countof(btn.text));
        }
        if (!btn.text[0] && hMenu && iSubMenu != 0xFFFF)
            GetMenuStringW(hMenu, static_cast<UINT>(iSubMenu), btn.text, _countof(btn.text), MF_BYPOSITION);
        if (!btn.text[0] && hMenu && b < origMenuCount)
            GetMenuStringW(hMenu, static_cast<UINT>(b), btn.text, _countof(btn.text), MF_BYPOSITION);
        if (!btn.text[0])
            wcscpy(btn.text, L" ");
        if (inPlaceMatch && !btn.isSeparator)
        {
            if ((iSubMenu != 0xFFFF) != (GetSubMenu(hMenu, b) != NULL))
                inPlaceMatch = false;
        }
    }
    if (inPlaceMatch)
    {
        for (int b = 0; b < count; ++b)
        {
            if (!st->buttons[b].isSeparator)
                SyncMbButtonToMenu(st, b);
        }
    }
    else if (hMenu)
    {
        for (int b = 0; b < count; ++b)
        {
            WceMenuBarButton& btn = st->buttons[b];
            if (btn.isSeparator)
                continue;
            WORD iSubMenu = words[2 + b * 7 + 6];
            int menuPos = -1;
            if (b < origMenuCount && ((iSubMenu != 0xFFFF) == (GetSubMenu(hMenu, b) != NULL)))
                menuPos = b;
            else if (iSubMenu != 0xFFFF && GetSubMenu(hMenu, static_cast<int>(iSubMenu)) != NULL)
                menuPos = static_cast<int>(iSubMenu);
            if (menuPos >= 0)
            {
                MENUITEMINFOW mii = {};
                mii.cbSize = sizeof(mii);
                mii.fMask = MIIM_ID | MIIM_STRING | MIIM_STATE;
                mii.wID = btn.idCommand;
                mii.dwTypeData = btn.text;
                mii.fState = (btn.fsState & TBSTATE_ENABLED) ? MFS_ENABLED : MFS_DISABLED;
                SetMenuItemInfoW(hMenu, static_cast<UINT>(menuPos), TRUE, &mii);
            }
            else
            {
                AppendMenuW(hMenu, MF_STRING, btn.idCommand, btn.text);
            }
        }
    }
    return TRUE;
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
        UINT targetId = (lParam != 0) ? static_cast<UINT>(lParam) : static_cast<UINT>(wParam);
        int idx = FindMbButtonIndex(st, targetId, FALSE);
        if (idx >= 0 && st->buttons[idx].hSubMenu)
            return reinterpret_cast<LRESULT>(st->buttons[idx].hSubMenu);
        HMENU hm = (st && st->hMenu) ? st->hMenu : (st && st->hwndParent ? GetMenu(st->hwndParent) : NULL);
        return reinterpret_cast<LRESULT>(FindSubMenuByIdOrIndex(hm, static_cast<UINT>(lParam)));
    }

    case SHCMBM_SETSUBMENU:
        if (st && st->hMenu)
        {
            int idx = FindMbButtonIndex(st, wParam, FALSE);
            if (idx >= 0)
            {
                HMENU oldSub = st->buttons[idx].hSubMenu;
                st->buttons[idx].hSubMenu = reinterpret_cast<HMENU>(lParam);
                MENUITEMINFOW mii = {};
                mii.cbSize = sizeof(mii);
                mii.fMask = MIIM_SUBMENU;
                mii.hSubMenu = st->buttons[idx].hSubMenu;
                SetMenuItemInfoW(st->hMenu, static_cast<UINT>(GetMbMenuPos(st, idx)), TRUE, &mii);
                if (st->hwndParent && GetMenu(st->hwndParent) == st->hMenu)
                    DrawMenuBar(st->hwndParent);
                return reinterpret_cast<LRESULT>(oldSub);
            }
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

    case TB_SETBUTTONINFOW:
    case TB_SETBUTTONINFOA:
    {
        if (!st || !lParam)
            return FALSE;
        const TBBUTTONINFOW* tbbi = reinterpret_cast<const TBBUTTONINFOW*>(lParam);
        if (tbbi->cbSize < offsetof(TBBUTTONINFOW, cchText))
            return FALSE;
        int idx = FindMbButtonIndex(st, wParam, (tbbi->dwMask & TBIF_BYINDEX) != 0);
        if (idx < 0)
            return FALSE;
        WceMenuBarButton& btn = st->buttons[idx];
        if (tbbi->dwMask & TBIF_COMMAND)
            btn.idCommand = static_cast<UINT>(tbbi->idCommand);
        if (tbbi->dwMask & TBIF_STATE)
            btn.fsState = tbbi->fsState;
        if (tbbi->dwMask & TBIF_STYLE)
        {
            btn.fsStyle = tbbi->fsStyle;
            btn.isSeparator = (btn.fsStyle & TBSTYLE_SEP) != 0;
        }
        if (tbbi->dwMask & TBIF_TEXT)
        {
            DWORD_PTR ptrOrId = reinterpret_cast<DWORD_PTR>(tbbi->pszText);
            if (msg == TB_SETBUTTONINFOW || IS_INTRESOURCE(ptrOrId))
                CopyButtonTextFromPtrOrRes(st, ptrOrId, btn.text, _countof(btn.text));
            else
            {
                btn.text[0] = L'\0';
                MultiByteToWideChar(CP_ACP, 0, reinterpret_cast<LPCSTR>(ptrOrId), -1,
                    btn.text, static_cast<int>(_countof(btn.text)));
                btn.text[_countof(btn.text) - 1] = L'\0';
            }
        }
        SyncMbButtonToMenu(st, idx);
        return TRUE;
    }

    case TB_GETBUTTONINFOW:
    case TB_GETBUTTONINFOA:
    {
        if (!st || !lParam)
            return -1;
        TBBUTTONINFOW* tbbi = reinterpret_cast<TBBUTTONINFOW*>(lParam);
        if (tbbi->cbSize < offsetof(TBBUTTONINFOW, cchText))
            return -1;
        int idx = FindMbButtonIndex(st, wParam, (tbbi->dwMask & TBIF_BYINDEX) != 0);
        if (idx < 0)
            return -1;
        const WceMenuBarButton& btn = st->buttons[idx];
        if (tbbi->dwMask & TBIF_COMMAND)
            tbbi->idCommand = static_cast<int>(btn.idCommand);
        if (tbbi->dwMask & TBIF_STATE)
            tbbi->fsState = btn.fsState;
        if (tbbi->dwMask & TBIF_STYLE)
            tbbi->fsStyle = btn.fsStyle;
        if ((tbbi->dwMask & TBIF_TEXT) && tbbi->pszText && tbbi->cchText > 0)
        {
            if (msg == TB_GETBUTTONINFOW)
            {
                wcsncpy(tbbi->pszText, btn.text, static_cast<size_t>(tbbi->cchText - 1));
                tbbi->pszText[tbbi->cchText - 1] = L'\0';
            }
            else
            {
                LPSTR text = reinterpret_cast<LPSTR>(tbbi->pszText);
                text[0] = '\0';
                WideCharToMultiByte(CP_ACP, 0, btn.text, -1, text, tbbi->cchText, NULL, NULL);
                text[tbbi->cchText - 1] = '\0';
            }
        }
        return idx;
    }

    case TB_BUTTONCOUNT:
        return st ? st->buttonCount : 0;

    case TB_COMMANDTOINDEX:
        return FindMbButtonIndex(st, wParam, FALSE);

    case TB_GETBUTTON:
    {
        if (!st || !lParam)
            return FALSE;
        int idx = static_cast<int>(wParam);
        if (idx < 0 || idx >= st->buttonCount)
            return FALSE;
        TBBUTTON* ptb = reinterpret_cast<TBBUTTON*>(lParam);
        memset(ptb, 0, sizeof(*ptb));
        ptb->iBitmap = I_IMAGENONE;
        ptb->idCommand = static_cast<int>(st->buttons[idx].idCommand);
        ptb->fsState = st->buttons[idx].fsState;
        ptb->fsStyle = st->buttons[idx].fsStyle;
        return TRUE;
    }

    case TB_INSERTBUTTONW:
    case TB_INSERTBUTTONA:
    case TB_ADDBUTTONSW:
    case TB_ADDBUTTONSA:
    {
        if (!st || !lParam)
            return FALSE;
        bool append = (msg == TB_ADDBUTTONSW || msg == TB_ADDBUTTONSA);
        bool wide = (msg == TB_INSERTBUTTONW || msg == TB_ADDBUTTONSW);
        int count = append ? static_cast<int>(wParam) : 1;
        const TBBUTTON* buttons = reinterpret_cast<const TBBUTTON*>(lParam);
        for (int k = 0; k < count; ++k)
        {
            if (st->buttonCount >= kMaxMenuBarButtons)
                return FALSE;
            int insertIdx = append ? st->buttonCount :
                ((wParam <= static_cast<WPARAM>(st->buttonCount)) ? static_cast<int>(wParam) : st->buttonCount);
            for (int i = st->buttonCount; i > insertIdx; --i)
                st->buttons[i] = st->buttons[i - 1];
            ++st->buttonCount;
            const TBBUTTON& tb = buttons[k];
            WceMenuBarButton& btn = st->buttons[insertIdx];
            memset(&btn, 0, sizeof(btn));
            btn.idCommand = static_cast<UINT>(tb.idCommand);
            btn.fsState = tb.fsState;
            btn.fsStyle = tb.fsStyle;
            btn.isSeparator = (tb.fsStyle & TBSTYLE_SEP) != 0;
            if (tb.iString != 0)
            {
                DWORD_PTR ptrOrId = static_cast<DWORD_PTR>(tb.iString);
                if (wide || IS_INTRESOURCE(ptrOrId))
                    CopyButtonTextFromPtrOrRes(st, ptrOrId, btn.text, _countof(btn.text));
                else
                {
                    MultiByteToWideChar(CP_ACP, 0, reinterpret_cast<LPCSTR>(ptrOrId), -1,
                        btn.text, static_cast<int>(_countof(btn.text)));
                    btn.text[_countof(btn.text) - 1] = L'\0';
                }
            }
            if (!btn.isSeparator && st->hMenu)
            {
                int menuPos = GetMbMenuPos(st, insertIdx);
                InsertMenuW(st->hMenu, static_cast<UINT>(menuPos), MF_BYPOSITION | MF_STRING |
                    ((btn.fsState & TBSTATE_ENABLED) ? MF_ENABLED : MF_DISABLED),
                    btn.idCommand, btn.text[0] ? btn.text : L" ");
                if (st->hwndParent && GetMenu(st->hwndParent) == st->hMenu)
                    DrawMenuBar(st->hwndParent);
            }
        }
        return TRUE;
    }

    case TB_DELETEBUTTON:
    {
        int idx = static_cast<int>(wParam);
        if (!st || idx < 0 || idx >= st->buttonCount)
            return FALSE;
        if (!st->buttons[idx].isSeparator && st->hMenu)
        {
            int menuPos = GetMbMenuPos(st, idx);
            if (menuPos >= 0)
                DeleteMenu(st->hMenu, static_cast<UINT>(menuPos), MF_BYPOSITION);
            if (st->hwndParent && GetMenu(st->hwndParent) == st->hMenu)
                DrawMenuBar(st->hwndParent);
        }
        for (int i = idx; i < st->buttonCount - 1; ++i)
            st->buttons[i] = st->buttons[i + 1];
        --st->buttonCount;
        return TRUE;
    }

    case TB_ENABLEBUTTON:
    {
        int idx = FindMbButtonIndex(st, wParam, FALSE);
        if (idx >= 0)
        {
            if (LOWORD(lParam))
                st->buttons[idx].fsState |= TBSTATE_ENABLED;
            else
                st->buttons[idx].fsState &= ~TBSTATE_ENABLED;
            SyncMbButtonToMenu(st, idx);
            return TRUE;
        }
        if (st && st->hMenu)
        {
            EnableMenuItem(st->hMenu, static_cast<UINT>(wParam),
                MF_BYCOMMAND | (LOWORD(lParam) ? MF_ENABLED : MF_GRAYED));
            if (st->hwndParent)
                DrawMenuBar(st->hwndParent);
            return TRUE;
        }
        return FALSE;
    }

    case TB_SETSTATE:
    {
        int idx = FindMbButtonIndex(st, wParam, FALSE);
        if (idx < 0)
            return FALSE;
        st->buttons[idx].fsState = static_cast<BYTE>(LOWORD(lParam));
        SyncMbButtonToMenu(st, idx);
        return TRUE;
    }

    case TB_GETSTATE:
    {
        int idx = FindMbButtonIndex(st, wParam, FALSE);
        return (idx >= 0) ? st->buttons[idx].fsState : -1;
    }

    case TB_CHECKBUTTON:
    {
        int idx = FindMbButtonIndex(st, wParam, FALSE);
        if (idx < 0)
            return FALSE;
        if (LOWORD(lParam))
            st->buttons[idx].fsState |= TBSTATE_CHECKED;
        else
            st->buttons[idx].fsState &= ~TBSTATE_CHECKED;
        return TRUE;
    }

    case WM_SHOWWINDOW:
        if (wParam && st && st->hMenu && st->hwndParent && GetMenu(st->hwndParent) == NULL)
        {
            SetMenu(st->hwndParent, st->hMenu);
            DrawMenuBar(st->hwndParent);
        }
        break;

    case WM_NCDESTROY:
        if (st)
        {
            if (st->hwndParent && st->hMenu && GetMenu(st->hwndParent) == st->hMenu)
                SetMenu(st->hwndParent, NULL);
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

// --- Shared aygshell compatibility helpers ----------------------------------

// The WinCE SIP state is owned by COREDLL.dll on this shim. Resolve its
// exports lazily so aygshell still loads when COREDLL is unavailable.
typedef BOOL (WINAPI *PFN_SipShowIM)(DWORD);
typedef BOOL (WINAPI *PFN_SipGetInfo)(WCE_SIPINFO*);
typedef BOOL (WINAPI *PFN_SipSetInfo)(const WCE_SIPINFO*);

struct CoredllSipProcs {
    PFN_SipShowIM  pSipShowIM;
    PFN_SipGetInfo pSipGetInfo;
    PFN_SipSetInfo pSipSetInfo;
};

static void EnsureCoredllSipProcs(CoredllSipProcs* procs)
{
    static SRWLOCK s_lock = SRWLOCK_INIT;
    static BOOL s_resolved = FALSE;
    static CoredllSipProcs s_procs = {};

    CoredllSipProcs local = {};
    AcquireSRWLockShared(&s_lock);
    BOOL resolved = s_resolved;
    if (resolved)
        local = s_procs;
    ReleaseSRWLockShared(&s_lock);

    if (!resolved)
    {
        AcquireSRWLockExclusive(&s_lock);
        if (!s_resolved)
        {
            HMODULE hCore = GetModuleHandleW(L"COREDLL.dll");
            if (hCore)
            {
                s_procs.pSipShowIM = reinterpret_cast<PFN_SipShowIM>(
                    GetProcAddress(hCore, "SipShowIM"));
                s_procs.pSipGetInfo = reinterpret_cast<PFN_SipGetInfo>(
                    GetProcAddress(hCore, "SipGetInfo"));
                s_procs.pSipSetInfo = reinterpret_cast<PFN_SipSetInfo>(
                    GetProcAddress(hCore, "SipSetInfo"));
                s_resolved = TRUE;
            }
        }
        local = s_procs;
        ReleaseSRWLockExclusive(&s_lock);
    }

    if (procs)
        *procs = local;
}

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
    if (GetPropW(hwnd, kPropCaptionOkMenu) != NULL)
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
        if (!SetMenu(hwnd, hMenu))
        {
            DestroyMenu(hMenu);
            return;
        }
        SetPropW(hwnd, kPropCaptionOkMenu, reinterpret_cast<HANDLE>(1));
    }
    else
    {
        if (GetMenuState(hMenu, IDOK, MF_BYCOMMAND) != static_cast<UINT>(-1))
            return;
        if (!AppendMenuW(hMenu, MF_STRING | MF_RIGHTJUSTIFY, IDOK, L"OK"))
            return;
        SetPropW(hwnd, kPropCaptionOkMenu, reinterpret_cast<HANDLE>(2));
    }
    DrawMenuBar(hwnd);
}

// Remove the synthetic caption OK item and, when we created the menu bar,
// destroy that menu so repeated SHDB_SHOW/SHDB_HIDE cycles cannot leak.
static void RemoveSyntheticCaptionOk(HWND hwnd)
{
    HANDLE prop = GetPropW(hwnd, kPropCaptionOkMenu);
    if (!prop)
        return;

    const INT_PTR kind = reinterpret_cast<INT_PTR>(prop);
    HMENU hMenu = GetMenu(hwnd);
    if (kind == 1)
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
    else if (kind == 2 && hMenu)
    {
        DeleteMenu(hMenu, IDOK, MF_BYCOMMAND);
    }
    RemovePropW(hwnd, kPropCaptionOkMenu);
    if (hMenu)
        DrawMenuBar(hwnd);
}

// Host desktop work area used to keep windowed-mode windows on-screen.
static void GetHostWorkArea(RECT* rcWork)
{
    if (!SystemParametersInfoW(SPI_GETWORKAREA, 0, rcWork, 0))
        SetRect(rcWork, 0, 0, GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN));
}

// Keep a dialog on-screen without changing its size. Dialogs larger than the
// work area are aligned to its top-left corner rather than shrunk.
static void ClampDialogToWorkArea(HWND hDlg)
{
    if (GetWindowLongW(hDlg, GWL_STYLE) & WS_CHILD)
        return;

    RECT rcWork = {};
    if (!SystemParametersInfoW(SPI_GETWORKAREA, 0, &rcWork, 0))
        SetRect(&rcWork, 0, 0, GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN));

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
            GetHostWorkArea(&rcWork);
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
            GetHostWorkArea(&rcWork);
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

        if (!SystemParametersInfoW(SPI_GETWORKAREA, 0, &rcTarget, 0))
            SetRect(&rcTarget, 0, 0, GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN));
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

BOOL WINAPI SHCreateMenuBar_WCE(WCE_SHMENUBARINFO* pmbi)
{
    if (!pmbi || pmbi->cbSize < offsetof(WCE_SHMENUBARINFO, clrBk))
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    RegisterPocketPcClasses(g_hModule ? g_hModule : GetModuleHandleW(NULL));

    WceMenuBarState* st = static_cast<WceMenuBarState*>(calloc(1, sizeof(WceMenuBarState)));
    if (!st)
        return FALSE;
    st->hwndParent = pmbi->hwndParent;
    st->flags = pmbi->dwFlags;

    if ((pmbi->dwFlags & SHCMBF_HMENU) != 0)
    {
        st->hMenu = reinterpret_cast<HMENU>(static_cast<UINT_PTR>(pmbi->nToolBarId));
        PopulateButtonsFromMenu(st);
    }
    else if ((pmbi->dwFlags & SHCMBF_EMPTYBAR) == 0 && pmbi->nToolBarId != 0)
    {
        HINSTANCE hRes = pmbi->hInstRes ? pmbi->hInstRes : GetModuleHandleW(NULL);
        st->hInstRes = hRes;
        if (!LoadMenuBarFromRcData(hRes, pmbi->nToolBarId, st))
        {
            HMENU hMenu = LoadMenuW(hRes, MAKEINTRESOURCEW(pmbi->nToolBarId));
            if (!hMenu && hRes != GetModuleHandleW(NULL))
                hMenu = LoadMenuW(GetModuleHandleW(NULL), MAKEINTRESOURCEW(pmbi->nToolBarId));
            st->hMenu = hMenu;
            PopulateButtonsFromMenu(st);
        }
    }

    RECT rcParent = {};
    int mbY = 0;
    int mbW = 0;
    if (pmbi->hwndParent && GetClientRect(pmbi->hwndParent, &rcParent))
    {
        mbY = rcParent.bottom;
        mbW = rcParent.right - rcParent.left;
    }
    HWND hwndMB = CreateWindowExW(
        0,
        kClassMenuBar,
        L"",
        WS_CHILD,
        0, mbY, mbW, 0,
        pmbi->hwndParent,
        NULL,
        g_hModule ? g_hModule : GetModuleHandleW(NULL),
        NULL);
    if (!hwndMB)
    {
        free(st);
        return FALSE;
    }
    SetPropW(hwndMB, kPropMenuBarState, reinterpret_cast<HANDLE>(st));

    if (pmbi->hwndParent)
    {
        SetPropW(pmbi->hwndParent, kPropMenuBarHwnd, reinterpret_cast<HANDLE>(hwndMB));
        if (st->hMenu && (pmbi->dwFlags & SHCMBF_HIDDEN) == 0)
        {
            // Detach/free any synthetic single-item OK menu before attaching the app menu.
            if (reinterpret_cast<INT_PTR>(GetPropW(pmbi->hwndParent, kPropCaptionOkMenu)) == 1)
                RemoveSyntheticCaptionOk(pmbi->hwndParent);
            SetMenu(pmbi->hwndParent, st->hMenu);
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
                    GetHostWorkArea(&rcWork);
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
                MONITORINFO mi = {};
                mi.cbSize = sizeof(mi);
                HMONITOR hMon = MonitorFromWindow(hwndRequester, MONITOR_DEFAULTTONEAREST);
                if (hMon && GetMonitorInfoW(hMon, &mi))
                {
                    target = mi.rcMonitor;
                }
                else
                {
                    SetRect(&target, 0, 0, GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN));
                }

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
        else if (!SystemParametersInfoW(SPI_GETWORKAREA, 0, &si->rcVisibleDesktop, 0))
        {
            SetRect(&si->rcVisibleDesktop, 0, 0, GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN));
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
    if (!hwnd)
        return NULL;

    if (id != 0)
    {
        HWND h = GetDlgItem(hwnd, static_cast<int>(id));
        if (h)
            return h;
    }

    HWND hMenuBar = reinterpret_cast<HWND>(GetPropW(hwnd, kPropMenuBarHwnd));
    if (hMenuBar && IsWindow(hMenuBar) &&
        (id == 0 || static_cast<UINT>(GetDlgCtrlID(hMenuBar)) == id))
        return hMenuBar;
    return NULL;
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

// Compatibility stubs for less common aygshell APIs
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

// WinCE loads a formatted (skinned) image; the desktop shim ignores the
// formatting flags and falls back to the plain image loader.
HBITMAP WINAPI SHLoadFormattedImageFile_WCE(LPCWSTR szFileName, UINT uiFlags)
{
    (void)uiFlags;
    if (!szFileName || !szFileName[0])
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return NULL;
    }
    return SHLoadImageFile_WCE(szFileName);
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
