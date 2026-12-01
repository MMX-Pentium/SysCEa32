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


// Stubs
BOOL WINAPI ImmSIPanelState(UINT dwCmd, LPVOID pValue)
{
    (void)dwCmd;
    (void)pValue;
    return FALSE;
}

BOOL WINAPI ImmSetHotKey_WCECL(DWORD dwHotKeyID, UINT uModifiers, UINT uVKey, HKL hKL)
{
    (void)dwHotKeyID;
    (void)uModifiers;
    (void)uVKey;
    (void)hKL;
    return FALSE;
}
