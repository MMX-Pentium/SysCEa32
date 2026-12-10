// phase3_gdi_user_wcecl.cpp : Phase 3 GDI / User / NLS / Crypto / Comm / WNet
// COREDLL exports.
//
// This translation unit provides 40 COREDLL entry points with the WinCE
// calling convention/signature.  Where a host equivalent exists the call is
// forwarded; the WNet group is resolved dynamically from mpr.dll so a missing
// module or proc degrades to ERROR_NOT_SUPPORTED instead of a load failure.
//
// Note: stdafx.h redefines WINAPI to __cdecl, which is what COREDLL uses.

#include "stdafx.h"
#include "wce_dynload.h"

#include <wincrypt.h>

namespace {

// ---------------------------------------------------------------------------
// mpr.dll (WNet) resolution
// ---------------------------------------------------------------------------

typedef DWORD(__stdcall* PFN_WNetConnectionDialog1W)(LPVOID);
typedef DWORD(__stdcall* PFN_WNetDisconnectDialog)(HWND, DWORD);
typedef DWORD(__stdcall* PFN_WNetDisconnectDialog1W)(LPVOID);
typedef DWORD(__stdcall* PFN_WNetGetConnectionW)(LPCWSTR, LPWSTR, LPDWORD);
typedef DWORD(__stdcall* PFN_WNetGetUniversalNameW)(LPCWSTR, DWORD, LPVOID, LPDWORD);
typedef DWORD(__stdcall* PFN_WNetGetUserW)(LPCWSTR, LPWSTR, LPDWORD);

WCE_DEFINE_SYSTEM_DLL_LOADER(GetMprModule, L"mpr.dll")

// Reports the documented "operation unavailable" failure used throughout
// WCECL when the host cannot service a WinCE-only request.
DWORD FailNotSupported()
{
	::SetLastError(ERROR_NOT_SUPPORTED);
	return ERROR_NOT_SUPPORTED;
}

} // namespace

extern "C" {

// ---------------------------------------------------------------------------
// 1. GDI / Printing / EnhMetaFile (12 exports)
// ---------------------------------------------------------------------------

UINT WINAPI SetPaletteEntries_WCECL(
	HPALETTE hpal,
	UINT iStart,
	UINT cEntries,
	const PALETTEENTRY* pPalEntries)
{
	return ::SetPaletteEntries(hpal, iStart, cEntries, pPalEntries);
}

int WINAPI AbortDoc_WCECL(HDC hdc)
{
	return ::AbortDoc(hdc);
}

HENHMETAFILE WINAPI CloseEnhMetaFile_WCECL(HDC hdc)
{
	return ::CloseEnhMetaFile(hdc);
}

HDC WINAPI CreateEnhMetaFileW_WCECL(
	HDC hdcRef,
	LPCWSTR lpFilename,
	const RECT* lpRect,
	LPCWSTR lpDescription)
{
	return ::CreateEnhMetaFileW(hdcRef, lpFilename, lpRect, lpDescription);
}

BOOL WINAPI DeleteEnhMetaFile_WCECL(HENHMETAFILE hmf)
{
	return ::DeleteEnhMetaFile(hmf);
}

BOOL WINAPI InvalidateRgn_WCECL(HWND hWnd, HRGN hRgn, BOOL bErase)
{
	return ::InvalidateRgn(hWnd, hRgn, bErase);
}

BOOL WINAPI ValidateRgn_WCECL(HWND hWnd, HRGN hRgn)
{
	return ::ValidateRgn(hWnd, hRgn);
}

int WINAPI EnumFontFamiliesExW_WCECL(
	HDC hdc,
	LPLOGFONTW lpLogfont,
	FONTENUMPROCW lpProc,
	LPARAM lParam,
	DWORD dwFlags)
{
	return ::EnumFontFamiliesExW(hdc, lpLogfont, lpProc, lParam, dwFlags);
}

int WINAPI SetTextCharacterExtra_WCECL(HDC hdc, int extra)
{
	return ::SetTextCharacterExtra(hdc, extra);
}

BOOL WINAPI SetWindowOrgEx_WCECL(HDC hdc, int x, int y, LPPOINT lppt)
{
	return ::SetWindowOrgEx(hdc, x, y, lppt);
}

BOOL WINAPI OffsetViewportOrgEx_WCECL(HDC hdc, int x, int y, LPPOINT lppt)
{
	return ::OffsetViewportOrgEx(hdc, x, y, lppt);
}

// WinCE identifies a loaded font resource by CEOID rather than by file name.
// The value is opaque to us and the desktop host has no way to map it back to
// a loaded font, so the call fails cleanly.  The CEOID is taken by value and is
// never dereferenced, so a pointer-like value from a guest cannot fault.
BOOL WINAPI CeRemoveFontResource_WCECL(DWORD oid)
{
	(void)oid;
	::SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
	return FALSE;
}

// ---------------------------------------------------------------------------
// 2. User32 / Window / Keyboard / Hooks (13 exports)
// ---------------------------------------------------------------------------

BOOL WINAPI SetCaretBlinkTime_WCECL(UINT uMSeconds)
{
	return ::SetCaretBlinkTime(uMSeconds);
}

DWORD WINAPI GetClassLong_WCECL(HWND hWnd, int nIndex)
{
	return ::GetClassLongW(hWnd, nIndex);
}

DWORD WINAPI SetClassLong_WCECL(HWND hWnd, int nIndex, LONG dwNewLong)
{
	return ::SetClassLongW(hWnd, nIndex, dwNewLong);
}

HHOOK WINAPI SetWindowsHookExW_WCECL(
	int idHook,
	HOOKPROC lpfn,
	HINSTANCE hmod,
	DWORD dwThreadId)
{
	return ::SetWindowsHookExW(idHook, lpfn, hmod, dwThreadId);
}

BOOL WINAPI UnhookWindowsHookEx_WCECL(HHOOK hhk)
{
	return ::UnhookWindowsHookEx(hhk);
}

LRESULT WINAPI CallNextHookEx_WCECL(HHOOK hhk, int nCode, WPARAM wParam, LPARAM lParam)
{
	return ::CallNextHookEx(hhk, nCode, wParam, lParam);
}

int WINAPI EnumPropsEx_WCECL(HWND hWnd, PROPENUMPROCEXW lpEnumFunc, LPARAM lParam)
{
	return ::EnumPropsExW(hWnd, lpEnumFunc, lParam);
}

HKL WINAPI ActivateKeyboardLayout_WCECL(HKL hkl, UINT Flags)
{
	return ::ActivateKeyboardLayout(hkl, Flags);
}

HKL WINAPI LoadKeyboardLayoutW_WCECL(LPCWSTR pwszKLID, UINT Flags)
{
	return ::LoadKeyboardLayoutW(pwszKLID, Flags);
}

// WinCE has no per-window layout association beyond the foreground thread, so
// the foreground window's input thread is the best available target.
HKL WINAPI GetForegroundKeyboardLayoutHandle_WCECL(void)
{
	HWND fg = ::GetForegroundWindow();
	DWORD tid = fg ? ::GetWindowThreadProcessId(fg, NULL) : 0;
	return ::GetKeyboardLayout(tid);
}

// WinCE GetMessageWNoWait polls the queue and never blocks.
BOOL WINAPI GetMessageWNoWait_WCECL(
	LPMSG lpMsg,
	HWND hWnd,
	UINT wMsgFilterMin,
	UINT wMsgFilterMax)
{
	return ::PeekMessageW(lpMsg, hWnd, wMsgFilterMin, wMsgFilterMax, PM_REMOVE);
}

HWND WINAPI SetKeyboardTarget_WCECL(HWND hWnd)
{
	return ::SetFocus(hWnd);
}

HWND WINAPI GetKeyboardTarget_WCECL(void)
{
	return ::GetFocus();
}

// ---------------------------------------------------------------------------
// 3. NLS / Time / Crypto / Comm / WNet (15 exports)
// ---------------------------------------------------------------------------

int WINAPI FoldStringW_WCECL(
	DWORD dwMapFlags,
	LPCWSTR lpSrcStr,
	int cchSrc,
	LPWSTR lpDestStr,
	int cchDest)
{
	return ::FoldStringW(dwMapFlags, lpSrcStr, cchSrc, lpDestStr, cchDest);
}

BOOL WINAPI EnumUILanguagesW_WCECL(
	UILANGUAGE_ENUMPROCW lpProc,
	DWORD dwFlags,
	LONG_PTR lParam)
{
	return ::EnumUILanguagesW(lpProc, dwFlags, lParam);
}

void WINAPI GetSystemTimeAsFileTime_WCECL(LPFILETIME lpSystemTimeAsFileTime)
{
	::GetSystemTimeAsFileTime(lpSystemTimeAsFileTime);
}

BOOL WINAPI GetRealTime_WCECL(LPSYSTEMTIME lpst)
{
	if (!lpst)
	{
		::SetLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	::GetSystemTime(lpst);
	return TRUE;
}

BOOL WINAPI SetRealTime_WCECL(const SYSTEMTIME* lpst)
{
	return lpst ? ::SetSystemTime(lpst) : (::SetLastError(ERROR_INVALID_PARAMETER), FALSE);
}

DWORD WINAPI GetIdleTime_WCECL(void)
{
	LASTINPUTINFO lii;
	lii.cbSize = sizeof(lii);
	if (::GetLastInputInfo(&lii))
		return ::GetTickCount() - lii.dwTime;
	return 0;
}

BOOL WINAPI TransmitCommChar_WCECL(HANDLE hFile, char cChar)
{
	return ::TransmitCommChar(hFile, cChar);
}

BOOL WINAPI CryptDuplicateKey_WCECL(
	HCRYPTKEY hKey,
	DWORD* pdwReserved,
	DWORD dwFlags,
	HCRYPTKEY* phKey)
{
	return ::CryptDuplicateKey(hKey, pdwReserved, dwFlags, phKey);
}

BOOL WINAPI CryptDuplicateHash_WCECL(
	HCRYPTHASH hHash,
	DWORD* pdwReserved,
	DWORD dwFlags,
	HCRYPTHASH* phHash)
{
	return ::CryptDuplicateHash(hHash, pdwReserved, dwFlags, phHash);
}

// --- WNet (resolved dynamically from mpr.dll) ------------------------------

DWORD WINAPI WNetConnectionDialog1W_WCECL(LPVOID lpConnDlgStruct)
{
	PFN_WNetConnectionDialog1W proc =
		reinterpret_cast<PFN_WNetConnectionDialog1W>(
			WCE_RESOLVE_PROC_CACHED(GetMprModule(), "WNetConnectionDialog1W"));
	if (!proc)
		return FailNotSupported();
	return proc(lpConnDlgStruct);
}

DWORD WINAPI WNetDisconnectDialog_WCECL(HWND hwnd, DWORD dwType)
{
	PFN_WNetDisconnectDialog proc =
		reinterpret_cast<PFN_WNetDisconnectDialog>(
			WCE_RESOLVE_PROC_CACHED(GetMprModule(), "WNetDisconnectDialog"));
	if (!proc)
		return FailNotSupported();
	return proc(hwnd, dwType);
}

DWORD WINAPI WNetDisconnectDialog1W_WCECL(LPVOID lpConnDlgStruct)
{
	PFN_WNetDisconnectDialog1W proc =
		reinterpret_cast<PFN_WNetDisconnectDialog1W>(
			WCE_RESOLVE_PROC_CACHED(GetMprModule(), "WNetDisconnectDialog1W"));
	if (!proc)
		return FailNotSupported();
	return proc(lpConnDlgStruct);
}

DWORD WINAPI WNetGetConnectionW_WCECL(
	LPCWSTR lpLocalName,
	LPWSTR lpRemoteName,
	LPDWORD lpnLength)
{
	PFN_WNetGetConnectionW proc =
		reinterpret_cast<PFN_WNetGetConnectionW>(
			WCE_RESOLVE_PROC_CACHED(GetMprModule(), "WNetGetConnectionW"));
	if (!proc)
		return FailNotSupported();
	return proc(lpLocalName, lpRemoteName, lpnLength);
}

DWORD WINAPI WNetGetUniversalNameW_WCECL(
	LPCWSTR lpLocalPath,
	DWORD dwInfoLevel,
	LPVOID lpBuffer,
	LPDWORD lpBufferSize)
{
	PFN_WNetGetUniversalNameW proc =
		reinterpret_cast<PFN_WNetGetUniversalNameW>(
			WCE_RESOLVE_PROC_CACHED(GetMprModule(), "WNetGetUniversalNameW"));
	if (!proc)
		return FailNotSupported();
	return proc(lpLocalPath, dwInfoLevel, lpBuffer, lpBufferSize);
}

DWORD WINAPI WNetGetUserW_WCECL(
	LPCWSTR lpName,
	LPWSTR lpUserName,
	LPDWORD lpnLength)
{
	PFN_WNetGetUserW proc = reinterpret_cast<PFN_WNetGetUserW>(
		WCE_RESOLVE_PROC_CACHED(GetMprModule(), "WNetGetUserW"));
	if (!proc)
		return FailNotSupported();
	return proc(lpName, lpUserName, lpnLength);
}

} // extern "C"
