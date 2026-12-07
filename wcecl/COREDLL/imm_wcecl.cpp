// wce/imm.h
#include "stdafx.h"

// Functions
HIMC WINAPI ImmAssociateContext_WCECL(HWND hWnd, HIMC hImc)
{
    return ImmAssociateContext(hWnd, hImc);
}

int WINAPI ImmGetCompositionStringW_WCECL(
    HIMC hImc,
    DWORD dw,
    LPVOID lpBuf,
    DWORD dwBufLen)
{
    return ImmGetCompositionStringW(hImc, dw, lpBuf, dwBufLen);
}

HIMC WINAPI ImmGetContext_WCECL(HWND hWnd)
{
    return ImmGetContext(hWnd);
}

BOOL WINAPI ImmReleaseContext_WCECL(HWND hWnd, HIMC hImc)
{
    return ImmReleaseContext(hWnd, hImc);
}

// WinCE SIP (Soft Input Panel) commands processed by ImmSIPanelState.
#define SIP_UP_WCECL                0
#define SIP_DOWN_WCECL              1
#define SIP_STATUS_WCECL            2
#define SIP_INPUTDIALOGINIT_WCECL   3

// The host desktop has no WinCE SIP window (IPTip_Main_Window), so the state
// is tracked virtually: SIP_UP/SIP_DOWN update it and SIP_STATUS reports it,
// giving callers a deterministic round-trip.
static LONG g_sipState = SIP_DOWN_WCECL;

BOOL WINAPI ImmSIPanelState(UINT dwCmd, LPVOID pValue)
{
    switch (dwCmd)
    {
    case SIP_UP_WCECL:
        ::InterlockedExchange(&g_sipState, SIP_UP_WCECL);
        return TRUE;

    case SIP_DOWN_WCECL:
        ::InterlockedExchange(&g_sipState, SIP_DOWN_WCECL);
        return TRUE;

    case SIP_STATUS_WCECL:
        if (pValue == NULL)
        {
            SetLastError(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        *static_cast<DWORD*>(pValue) = static_cast<DWORD>(
            ::InterlockedCompareExchange(&g_sipState, 0, 0));
        return TRUE;

    case SIP_INPUTDIALOGINIT_WCECL:
        // Nothing to initialise on the host; report success so callers can
        // continue with their input dialog handling.
        return TRUE;

    default:
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
}

BOOL WINAPI ImmSetHotKey_WCECL(DWORD dwHotKeyID, UINT uModifiers, UINT uVKey, HKL hKL)
{
    // imm32.dll is present on every supported host, but resolve the entry
    // point dynamically rather than via the import table so a host without it
    // reports failure instead of blocking DLL load.
    typedef BOOL (__stdcall *PFN_IMM_SET_HOT_KEY)(DWORD, UINT, UINT, HKL);

    static PVOID volatile s_pfnImmSetHotKey = NULL;
    PFN_IMM_SET_HOT_KEY pfn = reinterpret_cast<PFN_IMM_SET_HOT_KEY>(
        ::InterlockedCompareExchangePointer(&s_pfnImmSetHotKey, NULL, NULL));

    if (pfn == NULL)
    {
        HMODULE hImm = ::GetModuleHandleW(L"imm32.dll");
        if (hImm == NULL)
            hImm = ::LoadLibraryW(L"imm32.dll");

        if (hImm != NULL)
        {
            PVOID resolved = reinterpret_cast<PVOID>(::GetProcAddress(hImm, "ImmSetHotKey"));
            if (resolved != NULL)
                ::InterlockedExchangePointer(&s_pfnImmSetHotKey, resolved);
            pfn = reinterpret_cast<PFN_IMM_SET_HOT_KEY>(resolved);
        }
    }

    if (pfn == NULL)
    {
        SetLastError(ERROR_PROC_NOT_FOUND);
        return FALSE;
    }

    return pfn(dwHotKeyID, uModifiers, uVKey, hKL);
}
