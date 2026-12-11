// Native ARMNT WinCE commdlg.dll compatibility shim.
// Implements WinCE ChooseColor, ChooseFontW, PageSetupDlgW, PrintDlg,
// CommDlgExtendedError, and delegates GetOpenFileNameW / GetSaveFileNameW
// to COREDLL.dll so VFS path translation and custom error state are shared.

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <commdlg.h>
#include <cderr.h>
#include <cstddef>
#include <cstring>

#include "wce_dynload.h"

namespace {

// Fallback TLS state used only when COREDLL.dll is not loaded in-process.
static thread_local DWORD g_fallbackCommDlgErr = 0;
static thread_local BOOL g_hasFallbackCommDlgErr = FALSE;

static HMODULE GetCoredllModule()
{
    static INIT_ONCE once = INIT_ONCE_STATIC_INIT;
    static HMODULE module = NULL;
    InitOnceExecuteOnce(
        &once,
        [](PINIT_ONCE, PVOID, PVOID*) -> BOOL
        {
            module = GetModuleHandleW(L"COREDLL.dll");
            if (!module)
                module = LoadLibraryW(L"COREDLL.dll");
            return TRUE;
        },
        NULL,
        NULL);
    return module;
}

static void SyncCommDlgError(BOOL hasCustom, DWORD err)
{
    g_hasFallbackCommDlgErr = hasCustom;
    g_fallbackCommDlgErr = hasCustom ? err : 0;

    typedef VOID (WINAPI *PFN_SET_CDERR)(BOOL, DWORD);
    PFN_SET_CDERR fn = reinterpret_cast<PFN_SET_CDERR>(
        WCE_RESOLVE_PROC_CACHED(GetCoredllModule(), "WceclSetCommDlgError"));
    if (fn)
        fn(hasCustom, err);
}

static void ResetCommDlgError()
{
    SyncCommDlgError(FALSE, 0);
}

static void SetCustomCommDlgError(DWORD err)
{
    SyncCommDlgError(TRUE, err);
}

// WinCE 3.0-6.0 PRINTDLG structure (68 bytes = 0x44, naturally aligned on ARM).
// Unlike Desktop PRINTDLGW (66 bytes, 1-byte packed, with hDevMode/hDevNames),
// WinCE PRINTDLG omits hDevMode/hDevNames and carries rcMinMargin/rcMargin.
struct WcePrintDlg
{
    DWORD           cbStruct;                  // 0x00
    HWND            hwndOwner;                 // 0x04
    HDC             hdc;                       // 0x08
    DWORD           dwFlags;                   // 0x0C
    RECT            rcMinMargin;               // 0x10
    RECT            rcMargin;                  // 0x20
    HINSTANCE       hinst;                     // 0x30
    LPARAM          lCustData;                 // 0x34
    LPPRINTHOOKPROC pfnPrintHook;              // 0x38
    LPCWSTR         pszPrintTemplateName;      // 0x3C
    HGLOBAL         hglbPrintTemplateResource; // 0x40
};

static_assert(sizeof(WcePrintDlg) == 68, "WinCE PRINTDLG must be 68 bytes");
static_assert(offsetof(WcePrintDlg, hinst) == 0x30, "WinCE PRINTDLG::hinst offset mismatch");

static DWORD SanitizeDesktopPrintDlgFlags(DWORD flags)
{
    constexpr DWORD kUnsafePrintFlags =
        PD_ENABLEPRINTHOOK |
        PD_ENABLESETUPHOOK |
        PD_ENABLEPRINTTEMPLATE |
        PD_ENABLESETUPTEMPLATE |
        PD_ENABLEPRINTTEMPLATEHANDLE |
        PD_ENABLESETUPTEMPLATEHANDLE;
    return flags & ~kUnsafePrintFlags;
}

} // namespace

extern "C" BOOL WINAPI ChooseColor_WCE(LPCHOOSECOLORW lpcc)
{
    ResetCommDlgError();
    if (!lpcc)
    {
        SetCustomCommDlgError(CDERR_INITIALIZATION);
        return FALSE;
    }
    if (lpcc->lStructSize < sizeof(CHOOSECOLORW))
    {
        SetCustomCommDlgError(CDERR_STRUCTSIZE);
        return FALSE;
    }

    COLORREF fallbackCust[16] = {};
    CHOOSECOLORW hostCc = {};
    hostCc.lStructSize = sizeof(CHOOSECOLORW);
    hostCc.hwndOwner = lpcc->hwndOwner;
    hostCc.rgbResult = lpcc->rgbResult;
    hostCc.lpCustColors = lpcc->lpCustColors ? lpcc->lpCustColors : fallbackCust;
    hostCc.Flags = lpcc->Flags & ~(CC_ENABLEHOOK | CC_ENABLETEMPLATE | CC_ENABLETEMPLATEHANDLE);

    BOOL ok = ::ChooseColorW(&hostCc);
    if (ok)
    {
        lpcc->rgbResult = hostCc.rgbResult;
    }
    return ok;
}

extern "C" BOOL WINAPI ChooseFontW_WCE(LPCHOOSEFONTW lpcf)
{
    ResetCommDlgError();
    if (!lpcf)
    {
        SetCustomCommDlgError(CDERR_INITIALIZATION);
        return FALSE;
    }
    if (lpcf->lStructSize < sizeof(CHOOSEFONTW))
    {
        SetCustomCommDlgError(CDERR_STRUCTSIZE);
        return FALSE;
    }

    CHOOSEFONTW hostCf = *lpcf;
    hostCf.lStructSize = sizeof(CHOOSEFONTW);
    hostCf.Flags &= ~(CF_ENABLEHOOK | CF_ENABLETEMPLATE | CF_ENABLETEMPLATEHANDLE);
    if ((hostCf.Flags & (CF_SCREENFONTS | CF_PRINTERFONTS)) == 0)
        hostCf.Flags |= CF_SCREENFONTS;
    hostCf.lpfnHook = NULL;
    hostCf.lpTemplateName = NULL;
    hostCf.hInstance = NULL;

    BOOL ok = ::ChooseFontW(&hostCf);
    if (ok)
    {
        lpcf->iPointSize = hostCf.iPointSize;
        lpcf->rgbColors = hostCf.rgbColors;
        lpcf->nFontType = hostCf.nFontType;
        constexpr DWORD kOutputFontFlags =
            CF_NOFACESEL | CF_NOSTYLESEL | CF_NOSIZESEL;
        lpcf->Flags = (lpcf->Flags & ~kOutputFontFlags) | (hostCf.Flags & kOutputFontFlags);
    }
    return ok;
}

extern "C" BOOL WINAPI PageSetupDlgW_WCE(LPPAGESETUPDLGW lppsd)
{
    ResetCommDlgError();
    if (!lppsd)
    {
        SetCustomCommDlgError(CDERR_INITIALIZATION);
        return FALSE;
    }
    if (lppsd->lStructSize < offsetof(PAGESETUPDLGW, hInstance))
    {
        SetCustomCommDlgError(CDERR_STRUCTSIZE);
        return FALSE;
    }

    PAGESETUPDLGW hostPsd = {};
    const DWORD copyLen = (lppsd->lStructSize < sizeof(PAGESETUPDLGW))
        ? lppsd->lStructSize
        : static_cast<DWORD>(sizeof(PAGESETUPDLGW));
    std::memcpy(&hostPsd, lppsd, copyLen);
    hostPsd.lStructSize = sizeof(PAGESETUPDLGW);
    hostPsd.Flags &= ~(
        PSD_ENABLEPAGESETUPHOOK |
        PSD_ENABLEPAGEPAINTHOOK |
        PSD_ENABLEPAGESETUPTEMPLATE |
        PSD_ENABLEPAGESETUPTEMPLATEHANDLE);
    hostPsd.hInstance = NULL;
    hostPsd.lpfnPageSetupHook = NULL;
    hostPsd.lpfnPagePaintHook = NULL;
    hostPsd.lpPageSetupTemplateName = NULL;
    hostPsd.hPageSetupTemplate = NULL;

    BOOL ok = ::PageSetupDlgW(&hostPsd);
    // Always propagate hDevMode/hDevNames: comdlg32 may free/reallocate them
    // inside Printer/Properties even if the user later clicks Cancel.
    lppsd->hDevMode = hostPsd.hDevMode;
    lppsd->hDevNames = hostPsd.hDevNames;
    if (ok)
    {
        lppsd->Flags = hostPsd.Flags;
        lppsd->ptPaperSize = hostPsd.ptPaperSize;
        lppsd->rtMinMargin = hostPsd.rtMinMargin;
        lppsd->rtMargin = hostPsd.rtMargin;
    }
    return ok;
}

extern "C" BOOL WINAPI PrintDlg_WCE(void* lppd)
{
    ResetCommDlgError();
    if (!lppd)
    {
        SetCustomCommDlgError(CDERR_INITIALIZATION);
        return FALSE;
    }

    DWORD cb = 0;
    std::memcpy(&cb, lppd, sizeof(cb));

    if (cb == sizeof(WcePrintDlg))
    {
        WcePrintDlg wce = {};
        std::memcpy(&wce, lppd, sizeof(wce));

        // WinCE PRINTDLG::dwFlags defines WinCE-specific bits (PD_SELECTPORTRAIT,
        // PD_MARGINS, PD_SELECTLETTER, etc.) that collide with Desktop flags such as
        // PD_RETURNDEFAULT and PD_PRINTSETUP, and WinCE PrintDlg always outputs an HDC.
        // Construct clean Desktop flags explicitly with PD_RETURNDC enabled.
        PRINTDLGW hostPd = {};
        hostPd.lStructSize = sizeof(PRINTDLGW);
        hostPd.hwndOwner = wce.hwndOwner;
        hostPd.Flags = PD_RETURNDC | PD_NOPAGENUMS;
        if ((wce.dwFlags & 0x00000002u) != 0) // WinCE PD_SELECTSELECTION (0x02)
            hostPd.Flags |= PD_SELECTION;
        else
            hostPd.Flags |= PD_NOSELECTION;
        hostPd.nMinPage = 1;
        hostPd.nMaxPage = 0xFFFF;
        hostPd.nCopies = 1;

        BOOL ok = ::PrintDlgW(&hostPd);
        if (hostPd.hDevMode)
            GlobalFree(hostPd.hDevMode);
        if (hostPd.hDevNames)
            GlobalFree(hostPd.hDevNames);

        if (ok)
        {
            wce.hdc = hostPd.hDC;
            std::memcpy(lppd, &wce, sizeof(wce));
        }
        return ok;
    }

    if (cb == sizeof(PRINTDLGW))
    {
        PRINTDLGW guestPd = {};
        std::memcpy(&guestPd, lppd, sizeof(guestPd));

        PRINTDLGW hostPd = guestPd;
        hostPd.lStructSize = sizeof(PRINTDLGW);
        hostPd.Flags = SanitizeDesktopPrintDlgFlags(guestPd.Flags);
        hostPd.hInstance = NULL;
        hostPd.lpfnPrintHook = NULL;
        hostPd.lpfnSetupHook = NULL;
        hostPd.lpPrintTemplateName = NULL;
        hostPd.lpSetupTemplateName = NULL;
        hostPd.hPrintTemplate = NULL;
        hostPd.hSetupTemplate = NULL;

        BOOL ok = ::PrintDlgW(&hostPd);
        // Always propagate hDevMode/hDevNames to avoid dangling or leaked handles on Cancel.
        guestPd.hDevMode = hostPd.hDevMode;
        guestPd.hDevNames = hostPd.hDevNames;
        if (ok)
        {
            guestPd.hDC = hostPd.hDC;
            guestPd.Flags = hostPd.Flags;
            guestPd.nFromPage = hostPd.nFromPage;
            guestPd.nToPage = hostPd.nToPage;
            guestPd.nCopies = hostPd.nCopies;
        }
        std::memcpy(lppd, &guestPd, sizeof(guestPd));
        return ok;
    }

    SetCustomCommDlgError(CDERR_STRUCTSIZE);
    return FALSE;
}

extern "C" BOOL WINAPI GetOpenFileNameW_WCE(LPOPENFILENAMEW lpofn)
{
    ResetCommDlgError();
    typedef BOOL (WINAPI *PFN_OFN)(LPOPENFILENAMEW);
    PFN_OFN fn = reinterpret_cast<PFN_OFN>(
        WCE_RESOLVE_PROC_CACHED(GetCoredllModule(), "GetOpenFileNameW"));
    if (fn)
        return fn(lpofn);
    SetCustomCommDlgError(CDERR_INITIALIZATION);
    return FALSE;
}

extern "C" BOOL WINAPI GetSaveFileNameW_WCE(LPOPENFILENAMEW lpofn)
{
    ResetCommDlgError();
    typedef BOOL (WINAPI *PFN_OFN)(LPOPENFILENAMEW);
    PFN_OFN fn = reinterpret_cast<PFN_OFN>(
        WCE_RESOLVE_PROC_CACHED(GetCoredllModule(), "GetSaveFileNameW"));
    if (fn)
        return fn(lpofn);
    SetCustomCommDlgError(CDERR_INITIALIZATION);
    return FALSE;
}

extern "C" DWORD WINAPI CommDlgExtendedError_WCE(void)
{
    typedef DWORD (WINAPI *PFN_CDERR)(void);
    PFN_CDERR fn = reinterpret_cast<PFN_CDERR>(
        WCE_RESOLVE_PROC_CACHED(GetCoredllModule(), "WceclGetCommDlgError"));
    if (fn)
        return fn();
    if (g_hasFallbackCommDlgErr)
        return g_fallbackCommDlgErr;
    return ::CommDlgExtendedError();
}

extern "C" BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved)
{
    (void)hinstDLL;
    (void)fdwReason;
    (void)lpvReserved;
    return TRUE;
}
