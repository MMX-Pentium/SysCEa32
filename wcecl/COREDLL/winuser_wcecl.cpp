// winuser_wcecl.cpp : Windows CE/winuser.h

#include "stdafx.h"
#include "wce_gdi_internal.h"
#include "winuser_wcecl.h"
#include "wce_device_config.h"
#include "wce_vfs.h"
#include "wce_ui_helpers.h"
#include <map>
#include <assert.h>

// Functions
UINT EnumClipboardFormats_WCECL(
	UINT format)
{
	auto result = ::EnumClipboardFormats(format);
	return result;
}

BOOL EmptyClipboard_WCECL()
{
	auto result = ::EmptyClipboard();
	return result;
}

UINT RegisterClipboardFormat_WCECL(LPCWSTR lpszFormat)
{
	auto result = ::RegisterClipboardFormat(lpszFormat);
	return result;
}

BOOL IsClipboardFormatAvailable_WCECL(UINT format)
{
	auto result = ::IsClipboardFormatAvailable(format);
	return result;
}

HDC WINAPI GetDC_WCECL(HWND hwnd)
{
	auto result = ::GetDC(hwnd);
	WceInitDefaultStretchBltMode(result);
	return result;
}

extern "C" HDC WINAPI GetWindowDC_WCECL(HWND hWnd)
{
	HDC result = ::GetWindowDC(hWnd);
	WceInitDefaultStretchBltMode(result);
	return result;
}

extern "C" HDC WINAPI GetDCEx_WCECL(HWND hWnd, HRGN hrgnClip, DWORD flags)
{
	HDC result = ::GetDCEx(hWnd, hrgnClip, flags);
	WceInitDefaultStretchBltMode(result);
	return result;
}

UINT WINAPI SetTimer_WCECL(
	HWND hwnd,
	UINT idTimer,
	UINT uTimeOut,
	TIMERPROC pfnTimerProc)
{
	// review me
	auto result = ::SetTimer(hwnd, idTimer, uTimeOut, pfnTimerProc);
	return result;
}

HBITMAP WINAPI LoadBitmapW_WCECL(
	HINSTANCE hInstance,
	LPCWSTR lpBitmapName)
{
	HBITMAP result = ::LoadBitmapW(hInstance, lpBitmapName);
	if (result == NULL && hInstance != NULL)
	{
		// WinCE 2bpp RT_BITMAP resource: translate it through the 2bpp loader.
		BOOL was2bpp = FALSE;
		HBITMAP fallback =
			WceTryLoad2bppBitmapFromResource(hInstance, lpBitmapName, FALSE, &was2bpp);
		if (was2bpp && fallback != NULL)
			return fallback;
	}
	return result;
}

HICON WINAPI LoadIconW_WCECL(
	HINSTANCE hInstance,
	LPCWSTR lpIconName)
{
	auto result = ::LoadIconW(hInstance, lpIconName);
	if (!result && hInstance != NULL)
		result = ::LoadIconW(NULL, lpIconName);
	return result;
}

BOOL WINAPI ReleaseCapture_WCECL()
{
	auto result = ReleaseCapture();
	return result;
}

BOOL WINAPI DestroyWindow_WCECL(HWND hwnd)
{
	auto result = DestroyWindow(hwnd);
	return result;
}

HDC WINAPI BeginPaint_WCECL(
	HWND hwnd,
	LPPAINTSTRUCT pps)
{
	auto result = BeginPaint(hwnd, pps);
	WceInitDefaultStretchBltMode(result);
	return result;
}

BOOL WINAPI EndPaint_WCECL(
	HWND hwnd,
	LPPAINTSTRUCT pps)
{
	auto result = EndPaint(hwnd, pps);
	return result;
}

BOOL WINAPI TranslateMessage_WCECL(CONST MSG   *pMsg)
{
	auto result = TranslateMessage(pMsg);
	return result;
}

BOOL WINAPI IsDialogMessageW_WCECL(
	HWND hDlg,
	LPMSG lpMsg)
{
	auto result = IsDialogMessageW(hDlg, lpMsg);
	return result;
}

/* Checks if the parameter Param is not in memory occupied by the output 
   parameter outParam. */
template<typename T1, typename T2>
static BOOL CheckOutParam(const T1* outParam, const T2& Param)
{
	SIZE_T outParamSize = sizeof(T1);
	ULONG_PTR outParamPtr = (ULONG_PTR)outParam;
	ULONG_PTR paramPtr = (ULONG_PTR)&Param;

	if (paramPtr >= outParamPtr && paramPtr < outParamPtr + outParamSize)
	{
		assert(FALSE);
	}

	paramPtr += sizeof(T2) - 1;
	if (paramPtr >= outParamPtr && paramPtr < outParamPtr + outParamSize)
	{
		assert(FALSE);
	}

	return TRUE;
}


BOOL WINAPI GetMessageW_WCECL(
	LPMSG lpMsg,
	HWND hWnd,
	UINT wMsgFilterMin,
	UINT wMsgFilterMax)
{
	assert(CheckOutParam(lpMsg, lpMsg));
	assert(CheckOutParam(lpMsg, hWnd));
	assert(CheckOutParam(lpMsg, wMsgFilterMin));
	assert(CheckOutParam(lpMsg, wMsgFilterMax));

	auto result = GetMessageW(lpMsg, hWnd, wMsgFilterMin, wMsgFilterMax);
	return result;
}

VOID WINAPI PostQuitMessage_WCECL(int nExitCode)
{
	PostQuitMessage(nExitCode);
}

HWND WINAPI SetCapture_WCECL(HWND hWnd)
{
	auto result = SetCapture(hWnd);
	return result;
}

BOOL WINAPI GetClientRect_WCECL(
	HWND hwnd,
	LPRECT prc)
{
	auto result = GetClientRect(hwnd, prc);
	return result;
}

HDWP WINAPI BeginDeferWindowPos_WCECL(int nNumWindows)
{
	auto result = BeginDeferWindowPos(nNumWindows);
	return result;
}

HDWP WINAPI DeferWindowPos_WCECL(
	HDWP hWinPosInfo,
	HWND hWnd,
	HWND hWndInsertAfter,
	int x,
	int y,
	int cx,
	int cy,
	UINT uFlags)
{
	auto result = DeferWindowPos(
		hWinPosInfo,
		hWnd,
		hWndInsertAfter,
		x,
		y,
		cx,
		cy,
		uFlags);
	return result;
}


BOOL WINAPI EndDeferWindowPos_WCECL(HDWP hWinPosInfo)
{
	auto result = EndDeferWindowPos(hWinPosInfo);
	return result;
}

DWORD CeWsExToWin(DWORD dwExStyle)
{
	DWORD result = dwExStyle;

	result &= ~WINCE_WS_EX_CAPTIONOKBTN;
	result &= ~WINCE_WS_EX_NODRAG;
	result &= ~WINCE_WS_EX_ABOVESTARTUP;
	result &= ~WINCE_WS_EX_INK;
	result &= ~WINCE_WS_EX_NOANIMATION;

	return result;
}

DWORD CeWsToWin(DWORD dwStyle)
{
	DWORD result = dwStyle;
	return result;
}

VOID CreateWindowCaptionOKButton(HINSTANCE hInstance, HWND hwnd)
{
	WcePreserveLastError preserveError;
	(void)hInstance;
	if (!hwnd || !::IsWindow(hwnd) ||
		(::GetWindowLongW(hwnd, GWL_STYLE) & WS_CHILD) != 0 ||
		::GetDlgItem(hwnd, IDOK) != NULL ||
		::GetPropW(hwnd, WCECL_PROP_CAPTION_OK_MENU) != NULL)
		return;

	// A menu command delivers WM_COMMAND/IDOK without covering client controls.
	HMENU hMenu = ::GetMenu(hwnd);
	if (hMenu == NULL)
	{
		RECT clientRect = {}, windowRect = {};
		if (!::GetClientRect(hwnd, &clientRect) || !::GetWindowRect(hwnd, &windowRect))
			return;
		hMenu = ::CreateMenu();
		if (!hMenu)
			return;
		if (!::AppendMenuW(hMenu, MF_STRING, IDOK, L"OK") || !::SetMenu(hwnd, hMenu))
		{
			::DestroyMenu(hMenu);
			return;
		}
		::SetPropW(hwnd, WCECL_PROP_CAPTION_OK_MENU,
			reinterpret_cast<HANDLE>(static_cast<uintptr_t>(WCECL_CAPTION_OK_OWNED_MENU)));
		const int menuH = ::GetSystemMetrics(SM_CYMENU);
		const int winW = windowRect.right - windowRect.left;
		const int winH = windowRect.bottom - windowRect.top;
		::SetWindowPos(hwnd, NULL, 0, 0, winW, winH + menuH,
			SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE);
		::DrawMenuBar(hwnd);
		// Reconcile the actual menu height after non-client layout (e.g. DPI).
		RECT newClientRect = {}, newWindowRect = {};
		if (::GetClientRect(hwnd, &newClientRect) && ::GetWindowRect(hwnd, &newWindowRect))
		{
			const int heightLoss = (clientRect.bottom - clientRect.top) -
				(newClientRect.bottom - newClientRect.top);
			if (heightLoss != 0)
				::SetWindowPos(hwnd, NULL, 0, 0,
					newWindowRect.right - newWindowRect.left,
					newWindowRect.bottom - newWindowRect.top + heightLoss,
					SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE);
		}
	}
	else if (::GetMenuState(hMenu, IDOK, MF_BYCOMMAND) == (UINT)-1)
	{
		if (::AppendMenuW(hMenu, MF_STRING | MF_RIGHTJUSTIFY, IDOK, L"OK"))
		{
			::SetPropW(hwnd, WCECL_PROP_CAPTION_OK_MENU,
				reinterpret_cast<HANDLE>(static_cast<uintptr_t>(WCECL_CAPTION_OK_APPENDED_ITEM)));
			::DrawMenuBar(hwnd);
		}
	}
}

// WinCE-only extended-style bits that CeWsExToWin strips before the value
// reaches a host window. They have no desktop counterpart, so they are kept
// on the window itself as a property (which dies with the window, so no
// stale state can leak into a recycled HWND) and merged back by
// GetWindowLongW_WCECL. This makes GWL_EXSTYLE round-trip like on WinCE
// instead of losing the CE bits on every write (#46).
#define WCE_CE_EXSTYLE_BITS \
	(WINCE_WS_EX_CAPTIONOKBTN | WINCE_WS_EX_NODRAG | WINCE_WS_EX_ABOVESTARTUP | \
	 WINCE_WS_EX_INK | WINCE_WS_EX_NOANIMATION)
static const WCHAR kCeExStyleProp[] = L"WCECL.CeExStyleBits";

static void WceStoreCeExStyleBits(HWND hwnd, DWORD dwExStyle)
{
	DWORD bits = dwExStyle & static_cast<DWORD>(WCE_CE_EXSTYLE_BITS);
	// Store bits | 1: bit 0 never overlaps WCE_CE_EXSTYLE_BITS, so it acts
	// as a "recorded" sentinel. A stored value of 1 therefore means
	// "recorded as zero" and stays distinguishable from "not recorded"
	// (no property at all). Never RemovePropW here: if the app explicitly
	// clears the CE bits to 0 during WM_CREATE, that must not look
	// unrecorded to CheckWsEx afterwards, or the creation-time bits would
	// be resurrected over the app's clear.
	SetPropW(hwnd, kCeExStyleProp, reinterpret_cast<HANDLE>(static_cast<uintptr_t>(bits | 1u)));
}

// While a window is being created on this thread, its CE bits cannot be
// recorded on the window yet (CheckWsEx runs after creation returns), so
// for the duration of the host creation call the bits are kept here and
// GetWindowLongW_WCECL merges them for not-yet-recorded windows. This
// keeps GWL_EXSTYLE reads during WM_NCCREATE/WM_CREATE consistent with
// reads after creation. Saved/restored around nested creations.
static thread_local DWORD g_pendingCeExStyleBits = 0;
static thread_local bool g_hasPendingCeExStyleBits = false;

// The CE bits a read of GWL_EXSTYLE should report for this window: the
// recorded ones when present, otherwise the pending creation-time bits
// while a creation is in progress on this thread, otherwise zero.
static DWORD WceGetVisibleCeExStyleBits(HWND hwnd)
{
	HANDLE raw = GetPropW(hwnd, kCeExStyleProp);
	if (raw != NULL)
	{
		return static_cast<DWORD>(reinterpret_cast<uintptr_t>(raw)) &
			static_cast<DWORD>(WCE_CE_EXSTYLE_BITS);
	}
	return g_hasPendingCeExStyleBits ? g_pendingCeExStyleBits : 0;
}

VOID CheckWsEx(HINSTANCE hInstance, HWND hwnd, DWORD dwExStyle)
{
	WcePreserveLastError preserveError;
	if (!hwnd || !::IsWindow(hwnd))
		return;
	// Record the creation-time CE bits, unless the app already stored newer
	// ones via SetWindowLongW during WM_CREATE/WM_NCCREATE: the app's latest
	// intent wins over the creation-time value. Thanks to the sentinel in
	// WceStoreCeExStyleBits, an explicit clear to 0 also counts as recorded
	// and is not overwritten here.
	if (GetPropW(hwnd, kCeExStyleProp) == NULL)
	{
		WceStoreCeExStyleBits(hwnd, dwExStyle);
	}
	if (WceGetVisibleCeExStyleBits(hwnd) & WINCE_WS_EX_CAPTIONOKBTN)
	{
		CreateWindowCaptionOKButton(hInstance, hwnd);
	}
}

// Register lightweight CS_GLOBALCLASS fallbacks for Pocket PC / WinCE control
// classes that frequently appear in RT_DIALOG templates (SIPPREF, CAPEDIT,
// LABELEDIT, BOXSELECT) when aygshell.dll / commctrl.dll has not registered
// them yet. Preserves LastError and never overrides an existing registration.
static void WceEnsureSinglePocketPcClass(LPCWSTR className, LPCWSTR baseClass)
{
	WNDCLASSW wc = {};
	if (::GetClassInfoW(NULL, className, &wc))
		return;
	HINSTANCE hMod = ::GetModuleHandleW(L"COREDLL.dll");
	if (!hMod)
		hMod = ::GetModuleHandleW(NULL);
	if (baseClass != NULL)
	{
		if (!::GetClassInfoW(NULL, baseClass, &wc))
			return;
		wc.style |= CS_GLOBALCLASS;
		wc.hInstance = hMod;
		wc.lpszClassName = className;
		::RegisterClassW(&wc);
	}
	else
	{
		WNDCLASSW empty = {};
		empty.style = CS_GLOBALCLASS;
		empty.lpfnWndProc = ::DefWindowProcW;
		empty.hInstance = hMod;
		empty.lpszClassName = className;
		::RegisterClassW(&empty);
	}
}

static void WceEnsurePocketPcDialogClasses()
{
	const DWORD savedErr = ::GetLastError();
	WceEnsureSinglePocketPcClass(L"SIPPREF", NULL);
	WceEnsureSinglePocketPcClass(L"CAPEDIT", L"EDIT");
	WceEnsureSinglePocketPcClass(L"LABELEDIT", L"EDIT");
	WceEnsureSinglePocketPcClass(L"BOXSELECT", L"LISTBOX");
	::SetLastError(savedErr);
}

static void WceEnsureSinglePocketPcClassPreserveErr(LPCWSTR className, LPCWSTR baseClass)
{
	const DWORD savedErr = ::GetLastError();
	WceEnsureSinglePocketPcClass(className, baseClass);
	::SetLastError(savedErr);
}

static DWORD WceGetDialogTemplateExStyle(LPCDLGTEMPLATEW lpTemplate)
{
	if (!lpTemplate)
		return 0;
	const WORD* words = reinterpret_cast<const WORD*>(lpTemplate);
	// DLGTEMPLATEEX: WORD dlgVer (1), WORD signature (0xFFFF), DWORD helpID, DWORD exStyle
	if (words[0] == 1u && words[1] == 0xFFFFu)
	{
		DWORD exStyle = 0;
		memcpy(&exStyle, reinterpret_cast<const BYTE*>(lpTemplate) + 8, sizeof(exStyle));
		return exStyle;
	}
	return lpTemplate->dwExtendedStyle;
}

// Record modal-dialog CE bits at creation, but defer the OK menu until
// activation, after child controls and WM_INITDIALOG can provide their own IDOK.
// Do not leak g_hasPendingCeExStyleBits across the modal message loop.
struct WceModalDialogCbtState
{
	HHOOK hook;
	HINSTANCE hInstance;
	DWORD tplExStyle;
	HWND hwndDlg;
	bool applied;
};

static thread_local WceModalDialogCbtState* g_modalDialogCbt = NULL;

static LRESULT CALLBACK WceModalDialogCbtProc(int nCode, WPARAM wParam, LPARAM lParam)
{
	WcePreserveLastError preserveError;
	WceModalDialogCbtState* st = g_modalDialogCbt;
	HHOOK hHook = st ? st->hook : NULL;
	if (nCode == HCBT_CREATEWND && st && !st->hwndDlg && !st->applied)
	{
		st->hwndDlg = reinterpret_cast<HWND>(wParam);
		WceStoreCeExStyleBits(st->hwndDlg, st->tplExStyle);
	}
	else if (nCode == HCBT_ACTIVATE && st && !st->applied &&
		reinterpret_cast<HWND>(wParam) == st->hwndDlg)
	{
		st->applied = true;
		if (st->hook)
		{
			UnhookWindowsHookEx(st->hook);
			st->hook = NULL;
		}
		// Keep the applied state until DialogBox returns: nested CBT hooks may
		// still call this procedure, and must not consume the parent's state.
		CheckWsEx(st->hInstance, st->hwndDlg, st->tplExStyle);
	}
	return CallNextHookEx(hHook, nCode, wParam, lParam);
}

// Always query the host directly here: virtual metrics must not let a forced
// window cover the real taskbar or extend beyond the real desktop.

static void WceGetEffectiveScreenRect(HWND hwnd, RECT* outScreen, RECT* outWork)
{
	int vw = 0, vh = 0;
	if (WceGetVirtualScreenSize(&vw, &vh))
	{
		*outScreen = { 0, 0, vw, vh };
		*outWork = *outScreen;
		return;
	}
	WceGetHostMonitorRect(hwnd, outScreen, outWork);
}

static bool WceIsFullscreenLikeSize(HWND hwnd, int w, int h, int x, int y)
{
	if (w <= 0 || h <= 0)
		return false;
	RECT screen = {}, work = {}, effective = {}, effectiveWork = {};
	WceGetHostMonitorRect(hwnd, &screen, &work);
	WceGetEffectiveScreenRect(hwnd, &effective, &effectiveWork);
	const bool coversMonitor = w >= screen.right - screen.left && h >= screen.bottom - screen.top;
	const bool coversWork = w >= work.right - work.left && h >= work.bottom - work.top;
	const bool coversEffective = w >= effective.right - effective.left && h >= effective.bottom - effective.top;
	return coversMonitor || ((coversWork || coversEffective) &&
		x <= screen.left + 4 && y <= screen.top + 4);
}

static void WceClampWindowSize(HWND hwnd, int* width, int* height)
{
	RECT screen = {}, work = {};
	WceGetHostMonitorRect(hwnd, &screen, &work);
	const int workW = work.right - work.left, workH = work.bottom - work.top;
	if (workW <= 0 || workH <= 0)
		return;
	if ((*width >= screen.right - screen.left && *height >= screen.bottom - screen.top) ||
		*width > workW || *height > workH)
	{
		int vw = 0, vh = 0;
		if (WceGetVirtualScreenSize(&vw, &vh))
		{
			RECT frame = { 0, 0, vw, vh };
			if (::AdjustWindowRectEx(&frame, static_cast<DWORD>(::GetWindowLongW(hwnd, GWL_STYLE)),
				::GetMenu(hwnd) != NULL, static_cast<DWORD>(::GetWindowLongW(hwnd, GWL_EXSTYLE))))
			{
				*width = frame.right - frame.left;
				*height = frame.bottom - frame.top;
			}
		}
		if (*width > workW) *width = workW;
		if (*height > workH) *height = workH;
	}
}

HWND WINAPI CreateWindowExW_WCECL(
	DWORD dwExStyle,
	LPCWSTR lpClassName,
	LPCWSTR lpWindowName,
	DWORD dwStyle,
	int X,
	int Y,
	int nWidth,
	int nHeight,
	HWND hWndParent,
	HMENU hMenu,
	HINSTANCE hInstance,
	LPVOID lpParam)
{
	if (lpClassName != NULL && !IS_INTRESOURCE(lpClassName))
	{
		if (_wcsicmp(lpClassName, L"SIPPREF") == 0)
			WceEnsureSinglePocketPcClassPreserveErr(L"SIPPREF", NULL);
		else if (_wcsicmp(lpClassName, L"CAPEDIT") == 0)
			WceEnsureSinglePocketPcClassPreserveErr(L"CAPEDIT", L"EDIT");
		else if (_wcsicmp(lpClassName, L"LABELEDIT") == 0)
			WceEnsureSinglePocketPcClassPreserveErr(L"LABELEDIT", L"EDIT");
		else if (_wcsicmp(lpClassName, L"BOXSELECT") == 0)
			WceEnsureSinglePocketPcClassPreserveErr(L"BOXSELECT", L"LISTBOX");
	}

	DWORD ex = CeWsExToWin(dwExStyle);
	DWORD style = CeWsToWin(dwStyle);
	const bool forceWindowed = WceIsForceWindowedEnabled() && !(style & WS_CHILD);
	if (forceWindowed)
	{
		WcePreserveLastError preserveError;
		style &= ~WS_MAXIMIZE;
		const bool fullscreenLike = WceIsFullscreenLikeSize(NULL, nWidth, nHeight, X, Y);
		// Keep WS_EX_TOPMOST for tiny hot-corner / overlay toolwindows (e.g.
		// QuickLaunch.exe's 20x20 screen-corner popup), which must stay above
		// other windows instead of being pushed behind them.
		const bool smallToolOverlay =
			((ex & WS_EX_TOOLWINDOW) != 0) &&
			((style & WS_POPUP) != 0) &&
			!fullscreenLike &&
			nWidth > 0 && nWidth <= 128 &&
			nHeight > 0 && nHeight <= 128;
		if ((hWndParent == NULL || fullscreenLike) && !smallToolOverlay)
			ex &= ~WS_EX_TOPMOST;
		if ((style & WS_POPUP) && hWndParent == NULL && !(style & WS_CAPTION) && fullscreenLike)
		{
			style = (style & ~WS_POPUP) | (WS_OVERLAPPEDWINDOW & ~WS_MAXIMIZEBOX);
			ex &= ~WS_EX_CONTEXTHELP;
			RECT frame = { 0, 0, nWidth, nHeight };
			if (::AdjustWindowRectEx(&frame, style, hMenu != NULL, ex))
			{
				nWidth = frame.right - frame.left;
				nHeight = frame.bottom - frame.top;
			}
		}
	}

	// WinCE GWES always clips child and sibling windows out of a window's
	// drawing, so CE apps do not set WS_CLIPCHILDREN/WS_CLIPSIBLINGS. On the
	// desktop, a parent without WS_CLIPCHILDREN erases its background over
	// its children (e.g. ImgVuePT's main window painting over the command
	// bar strip, leaving toolbar icons invisible until hover repaints them).
	// Force both styles to reproduce the CE clipping semantics.
	style |= WS_CLIPCHILDREN | WS_CLIPSIBLINGS;

	// WinCE top-level windows often omit WS_CAPTION/WS_SYSMENU/WS_THICKFRAME (passing e.g. WS_VISIBLE
	// with CW_USEDEFAULT). Give them a standard desktop overlapped frame so they have a title bar,
	// close button, non-zero default size, and can host SetMenu() menu bars.
	if (hWndParent == NULL &&
		(style & (WS_CHILD | WS_POPUP)) == 0 &&
		(style & (WS_CAPTION | WS_SYSMENU | WS_THICKFRAME)) == 0)
	{
		style |= WS_OVERLAPPEDWINDOW;
		ex &= ~WS_EX_CONTEXTHELP;
		// CE's borderless dimensions describe the client area. Compensate for
		// the injected desktop frame, leaving default/unspecified axes alone.
		const bool explicitWidth = nWidth != CW_USEDEFAULT && nWidth > 0;
		const bool explicitHeight = nHeight != CW_USEDEFAULT && nHeight > 0;
		if (explicitWidth || explicitHeight)
		{
			RECT adj = { 0, 0, explicitWidth ? nWidth : 0, explicitHeight ? nHeight : 0 };
			if (::AdjustWindowRectEx(&adj, style, hMenu != NULL, ex))
			{
				if (explicitWidth)
					nWidth = adj.right - adj.left;
				if (explicitHeight)
					nHeight = adj.bottom - adj.top;
			}
		}
	}

	// WinCE GWES has no cascading window manager: a top-level window created with a
	// CW_USEDEFAULT coordinate is placed at the work-area origin. CE apps rely on
	// this when they position child windows from GetWindowRect() screen
	// coordinates (e.g. Microsoft Solitaire's WM_CREATE places its side panel at
	// mainRect.right - panelWidth - 4 via SetWindowPos, which only lands on the
	// parent's right edge when the main window sits at the screen origin).
	// Desktop Windows instead cascades CW_USEDEFAULT windows to an offset that
	// varies from launch to launch, shifting such children right by the window's
	// screen position: the panel (and its topmost button) ends up half clipped
	// by the parent's right edge or pushed entirely outside the client area.
	// Anchor CW_USEDEFAULT coordinates of top-level windows to the work area.
	// Each coordinate is anchored independently: when only one of X/Y is
	// CW_USEDEFAULT, an explicitly specified other coordinate is honored as-is
	// (desktop Windows would ignore it), matching the app's intent under CE.
	if (hWndParent == NULL && (style & WS_CHILD) == 0 &&
		(X == CW_USEDEFAULT || Y == CW_USEDEFAULT))
	{
		RECT workArea = { 0, 0, 0, 0 };
		WceGetHostWorkArea(&workArea);
		if (X == CW_USEDEFAULT)
		{
			X = workArea.left;
		}
		if (Y == CW_USEDEFAULT)
		{
			Y = workArea.top;
		}
	}

	if (forceWindowed)
	{
		WcePreserveLastError preserveError;
		RECT screen = {}, work = {};
		WceGetHostMonitorRect(NULL, &screen, &work);
		const int workW = work.right - work.left, workH = work.bottom - work.top;
		if (workW > 0 && workH > 0)
		{
			if (nWidth > workW) nWidth = workW;
			if (nHeight > workH) nHeight = workH;
			// Leave valid explicit positions alone, but keep an off-screen title
			// bar reachable. CW_USEDEFAULT retains the existing handling above.
			if (X != CW_USEDEFAULT)
			{
				if (X < work.left) X = work.left;
				if (X > work.right - 32) X = work.right - 32;
			}
			if (Y != CW_USEDEFAULT)
			{
				if (Y < work.top) Y = work.top;
				if (Y > work.bottom - 32) Y = work.bottom - 32;
			}
		}
	}

	// Publish the creation-time CE bits as pending while the host creates
	// the window, so GWL_EXSTYLE reads from WM_NCCREATE/WM_CREATE already
	// see them; CheckWsEx records them on the window once creation returns.
	DWORD prevPendingBits = g_pendingCeExStyleBits;
	bool prevHasPending = g_hasPendingCeExStyleBits;
	g_pendingCeExStyleBits = dwExStyle & static_cast<DWORD>(WCE_CE_EXSTYLE_BITS);
	g_hasPendingCeExStyleBits = true;

	auto result = ::CreateWindowExW(
		ex,
		lpClassName,
		lpWindowName,
		style,
		X,
		Y,
		nWidth,
		nHeight,
		hWndParent,
		hMenu,
		hInstance,
		lpParam);

	g_pendingCeExStyleBits = prevPendingBits;
	g_hasPendingCeExStyleBits = prevHasPending;

	if (result != NULL)
	{
		CheckWsEx(hInstance, result, dwExStyle);
	}
	else
	{
		// Failure-only trace (FoxitReader.exe diagnosis): report the first
		// 32 failed creations without disturbing the guest's LastError.
		static volatile LONG s_createWindowFailureLogCount = 0;
		const DWORD createError = ::GetLastError();
		if (::InterlockedIncrement(&s_createWindowFailureLogCount) <= 32)
		{
			WCHAR className[128];
			if (lpClassName == NULL)
			{
				_snwprintf_s(className, _countof(className), _TRUNCATE, L"(null)");
			}
			else if (IS_INTRESOURCE(lpClassName))
			{
				_snwprintf_s(className, _countof(className), _TRUNCATE, L"#%u",
					static_cast<unsigned>(reinterpret_cast<UINT_PTR>(lpClassName)));
			}
			else
			{
				_snwprintf_s(className, _countof(className), _TRUNCATE, L"%s", lpClassName);
			}
			className[_countof(className) - 1] = L'\0';

			WCHAR msg[512];
			_snwprintf_s(msg, _countof(msg), _TRUNCATE,
				L"[WCE-WIN] CreateWindowExW FAILED class='%s' style=0x%08X ex=0x%08X parent=0x%08X hInst=0x%08X err=%lu\n",
				className,
				static_cast<unsigned>(dwStyle),
				static_cast<unsigned>(dwExStyle),
				static_cast<unsigned>(reinterpret_cast<UINT_PTR>(hWndParent)),
				static_cast<unsigned>(reinterpret_cast<UINT_PTR>(hInstance)),
				static_cast<unsigned long>(createError));
			msg[_countof(msg) - 1] = L'\0';
			::OutputDebugStringW(msg);
			::SetLastError(createError);
		}
	}

	return result;
}

HWND WINAPI FindWindowW_WCECL(
	LPCWSTR lpClassName,
	LPCWSTR lpWindowName)
{
	auto result = ::FindWindowW(lpClassName, lpWindowName);
	return result;
}

BOOL WINAPI SetForegroundWindow_WCECL(HWND hWnd)
{
	auto result = ::SetForegroundWindow(hWnd);
	return result;
}

LRESULT WINAPI DefWindowProcW_WCECL(
	HWND hWnd,
	UINT Msg,
	WPARAM wParam,
	LPARAM lParam)
{
	auto result = DefWindowProcW(hWnd, Msg, wParam, lParam);
	return result;
}

static std::map<std::wstring, WNDPROCWCE> WrappedWndProcs;

BOOL GetWstringClassName(HWND hWnd, std::wstring& result)
{
	WCHAR wszBuffer[MAX_PATH];
	if (GetClassNameW(hWnd, wszBuffer, MAX_PATH) != 0)
	{
		result = std::wstring(wszBuffer);
		return TRUE;
	}

	return FALSE;
}

LRESULT __stdcall WndProcWrapper(
	HWND hWnd, 
	UINT uMessage, 
	WPARAM wParam,
	LPARAM lParam)
{
	std::wstring className;

	if (GetWstringClassName(hWnd, className) == FALSE)
	{
		/* Perhaps the program should crash if an invalid classname somehow 
		   gets to here? */
		return DefWindowProcW(hWnd, uMessage, wParam, lParam);
	}

	if (WrappedWndProcs.find(className) != WrappedWndProcs.end())
	{
		WNDPROCWCE lpfnWceWndProc = WrappedWndProcs.at(className);
		return lpfnWceWndProc(hWnd, uMessage, wParam, lParam);
	}
	else
	{
		Assert32(TRUE);
	}

	return DefWindowProcW(hWnd, uMessage, wParam, lParam);
}

LRESULT __cdecl WndProcReverseWrapper(
	HWND hWnd,
	UINT uMessage,
	WPARAM wParam,
	LPARAM lParam)
{
	WNDPROC win32WndProc = (WNDPROC)GetWindowLongPtrW(hWnd, GWLP_WNDPROC);
	return CallWindowProcW(win32WndProc, hWnd, uMessage, wParam, lParam);
}

BOOL WINAPI GetClassInfoW_WCECL(HINSTANCE hInstance, LPCWSTR lpClassName, PWNDCLASSW_WCECL lpWceClass)
{
	WNDCLASSW win32class = { };
	BOOL result = ::GetClassInfoW(hInstance, lpClassName, &win32class);
	if (!result)
		return FALSE;

	if (lpWceClass)
	{
		lpWceClass->style = win32class.style;
#if defined(_M_ARM) || defined(__arm__)
		lpWceClass->lpfnWndProc = reinterpret_cast<WNDPROCWCE>(win32class.lpfnWndProc);
#else
		if (win32class.lpszClassName && !IS_INTRESOURCE(win32class.lpszClassName) &&
			WrappedWndProcs.count(std::wstring(win32class.lpszClassName)) > 0)
		{
			lpWceClass->lpfnWndProc = WrappedWndProcs.at(std::wstring(win32class.lpszClassName));
		}
		else
		{
			lpWceClass->lpfnWndProc = WndProcReverseWrapper;
		}
#endif
		lpWceClass->cbClsExtra = win32class.cbClsExtra;
		lpWceClass->cbWndExtra = win32class.cbWndExtra;
		lpWceClass->hInstance = win32class.hInstance;
		lpWceClass->hIcon = win32class.hIcon;
		lpWceClass->hCursor = win32class.hCursor;
		lpWceClass->hbrBackground = win32class.hbrBackground;
		lpWceClass->lpszMenuName = win32class.lpszMenuName;
		lpWceClass->lpszClassName = win32class.lpszClassName;
	}

	return TRUE;
}

WNDPROC WceclWrapWndProc(LPCWSTR wszClassName, WNDPROCWCE lpfnWceWndProc)
{
	if (WrappedWndProcs.count(std::wstring(wszClassName)) > 0)
	{
		return NULL;
	}

	WrappedWndProcs[wszClassName] = lpfnWceWndProc;
	return WndProcWrapper;
}

// WinCE sets SYS_COLOR_INDEX_FLAG (0x40000000) on COLOR_* constants, so apps pass
// (HBRUSH)(COLOR_BTNFACE + 1) = 0x40000010 or (HBRUSH)(COLOR_STATIC + 1) = 0x4000001A.
// Desktop RegisterClassW / SetClassLongW reject values > COLOR_MENUBAR + 1 as invalid HBRUSH handles.
static HBRUSH NormalizeWceClassBrush(HBRUSH hbr)
{
	return reinterpret_cast<HBRUSH>(WceNormalizeClassBrush(reinterpret_cast<ULONG_PTR>(hbr)));
}

static HMENU LoadMenuFromModule(HINSTANCE hMod, LPCWSTR lpMenuName)
{
	HMENU result = ::LoadMenuW(hMod, lpMenuName);
	if (!result && hMod != NULL)
	{
		// Fallback for manually-mapped guest DLL/EXE resources: FindResourceW + LoadMenuIndirectW
		HRSRC hRes = ::FindResourceW(hMod, lpMenuName, RT_MENU);
		if (hRes)
		{
			HGLOBAL hGlob = ::LoadResource(hMod, hRes);
			if (hGlob)
			{
				LPCVOID pMenu = ::LockResource(hGlob);
				if (pMenu)
					result = ::LoadMenuIndirectW(pMenu);
			}
		}
	}
	return result;
}

extern "C" HMENU WINAPI LoadMenuW_WCECL(HINSTANCE hInstance, LPCWSTR lpMenuName)
{
	HMENU result = ::LoadMenuW(hInstance, lpMenuName);
	if (result)
		return result;

	const DWORD origErr = ::GetLastError();
	if (hInstance != NULL)
	{
		HRSRC hRes = ::FindResourceW(hInstance, lpMenuName, RT_MENU);
		if (hRes)
		{
			HGLOBAL hGlob = ::LoadResource(hInstance, hRes);
			if (hGlob)
			{
				LPCVOID pMenu = ::LockResource(hGlob);
				if (pMenu)
					result = ::LoadMenuIndirectW(pMenu);
			}
		}
	}
	if (!result && hInstance != NULL)
	{
		// Fallback to guest main module (consistent with LoadIconW_WCECL / LoadCursorW_WCECL)
		HMODULE hSelf = ::GetModuleHandleW(NULL);
		if (hInstance != hSelf)
			result = LoadMenuFromModule(hSelf, lpMenuName);
	}
	if (!result)
		::SetLastError(origErr);
	return result;
}

extern "C" DWORD WINAPI GetClassLongW_WCECL(HWND hWnd, int nIndex)
{
	return ::GetClassLongW(hWnd, nIndex);
}

extern "C" DWORD WINAPI SetClassLongW_WCECL(HWND hWnd, int nIndex, LONG dwNewLong)
{
	if (nIndex == GCL_HBRBACKGROUND)
	{
		HBRUSH normalized = NormalizeWceClassBrush(reinterpret_cast<HBRUSH>(static_cast<ULONG_PTR>(static_cast<DWORD>(dwNewLong))));
		dwNewLong = static_cast<LONG>(reinterpret_cast<ULONG_PTR>(normalized));
	}
	return ::SetClassLongW(hWnd, nIndex, dwNewLong);
}

extern "C" BOOL WINAPI SetSysColors_WCECL(int cElements, CONST INT* lpaElements, CONST COLORREF* lpaRgbValues)
{
	if (cElements < 0)
	{
		::SetLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	if (cElements == 0)
		return TRUE;
	if (!lpaElements || !lpaRgbValues)
	{
		::SetLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	// Do not mutate global host OS desktop colors from a WinCE guest app.
	return TRUE;
}

ATOM WINAPI RegisterClassW_WCECL(CONST WNDCLASSW_WCECL *lpWndClass)
{
	WNDCLASSW wndClass = { };

	wndClass.style = lpWndClass->style;
#if defined(_M_ARM) || defined(__arm__)
	// On ARM, WinCE and Desktop Windows share the exact same AAPCS calling convention,
	// so WndProc can be passed directly (avoiding case-sensitive map lookups and supporting subclassing).
	wndClass.lpfnWndProc = reinterpret_cast<WNDPROC>(lpWndClass->lpfnWndProc);
#else
	wndClass.lpfnWndProc = WceclWrapWndProc(lpWndClass->lpszClassName, lpWndClass->lpfnWndProc);
#endif
	wndClass.cbClsExtra = lpWndClass->cbClsExtra;
	wndClass.cbWndExtra = lpWndClass->cbWndExtra;
	wndClass.hInstance = lpWndClass->hInstance;
	wndClass.hIcon = lpWndClass->hIcon;
	wndClass.hCursor = lpWndClass->hCursor;
	wndClass.hbrBackground = NormalizeWceClassBrush(lpWndClass->hbrBackground);
	wndClass.lpszMenuName = lpWndClass->lpszMenuName;
	wndClass.lpszClassName = lpWndClass->lpszClassName;

	auto result = ::RegisterClassW(&wndClass);
	return result;
}

BOOL WINAPI KillTimer_WCECL(
	HWND hwnd,
	UINT idEvent)
{
	auto result = ::KillTimer(hwnd, idEvent);
	return result;
}

int WINAPI ReleaseDC_WCECL(
	HWND hwnd,
	HDC hdc)
{
	auto result = ::ReleaseDC(hwnd, hdc);
	return result;
}

BOOL WINAPI InvalidateRect_WCECL(
	HWND hwnd,
	LPCRECT prc,
	BOOL fErase)
{
	// Source: https://docs.microsoft.com/en-us/previous-versions/windows/embedded/ms909857(v%3Dmsdn.10)
	// if hWnd == NULL function must do nothing and return false;

	if (hwnd == NULL)
		return FALSE;
	else
	{
		auto result = ::InvalidateRect(hwnd, prc, fErase);
		return result;
	}
}

HCURSOR WINAPI LoadCursorW_WCECL(
	HINSTANCE hInstance,
	LPCWSTR lpCursorName)
{
	auto result = ::LoadCursorW(hInstance, lpCursorName);
	if (!result && hInstance != NULL)
		result = ::LoadCursorW(NULL, lpCursorName);
	return result;
}

LRESULT
WINAPI
DefDlgProcW_WCECL(
	HWND hDlg,
	UINT Msg,
	WPARAM wParam,
	LPARAM lParam)
{
	auto result = DefDlgProcW(hDlg, Msg, wParam, lParam);
	return result;
}

BOOL WINAPI GetWindowRect_WCECL(
	HWND hwnd,
	LPRECT prc)
{
	auto result = GetWindowRect(hwnd, prc);
	return result;
}

BOOL WINAPI IsWindowVisible_WCECL(HWND hWnd)
{
	auto result = IsWindowVisible(hWnd);
	return result;
}

LONG WINAPI DispatchMessageW_WCECL(CONST MSG *lpMsg)
{
	auto result = DispatchMessageW(lpMsg);
	return result;
}

// CE toolbar messages that desktop comctl32 mishandles when a guest app
// sends them to a ToolbarWindow32 it created directly (no CommandBar shim
// subclass in between):
// - TB_ADDTOOLTIPS (WM_USER + 81) is TB_INSERTMARKHITTEST on the desktop;
//   swallow it like the CommandBar subclass does.
// - TB_ADDBITMAP (WM_USER + 19) with a guest hInst + resource ID crashes
//   inside comctl32, which walks the manually mapped guest image as if it
//   were a loaded module. Load the bitmap here and pass it by handle.
static bool IsToolbarWindow(HWND hWnd)
{
	WCHAR cls[64] = { };
	int len = GetClassNameW(hWnd, cls, 64);
	if (len <= 0)
		return false;
	static const WCHAR kToolbar[] = L"ToolbarWindow32";
	const int tbLen = static_cast<int>(_countof(kToolbar) - 1);
	// Match both raw ToolbarWindow32 and MFC WinCE's superclassed WCE_ToolbarWindow32.
	return len >= tbLen && _wcsicmp(cls + (len - tbLen), kToolbar) == 0;
}

// Bitmaps added to a toolbar by handle (see TB_ADDBITMAP conversion in
// SendMessageW_WCECL) stay referenced by comctl32, so they are kept alive
// until the toolbar window is destroyed.
struct WceToolbarBitmaps
{
	WNDPROC origProc;
	HBITMAP* bitmaps;
	int count;
	int cap;
};

static const WCHAR kToolbarBitmapsProp[] = L"WCE_TB_BITMAPS";

static LRESULT CALLBACK ToolbarBitmapsSubclassProc(
	HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam)
{
	auto* st = reinterpret_cast<WceToolbarBitmaps*>(
		GetPropW(hWnd, kToolbarBitmapsProp));
	WNDPROC orig = st ? st->origProc : DefWindowProcW;
	if (msg == WM_NCDESTROY && st)
	{
		RemovePropW(hWnd, kToolbarBitmapsProp);
		SetWindowLongPtrW(hWnd, GWLP_WNDPROC, reinterpret_cast<LONG_PTR>(orig));
		LRESULT result = CallWindowProcW(orig, hWnd, msg, wParam, lParam);
		// Delete after comctl32's own destroy handling has run.
		for (int i = 0; i < st->count; ++i)
			DeleteObject(st->bitmaps[i]);
		free(st->bitmaps);
		free(st);
		return result;
	}
	return CallWindowProcW(orig, hWnd, msg, wParam, lParam);
}

static void KeepToolbarBitmap(HWND hWnd, HBITMAP hbm)
{
	auto* st = reinterpret_cast<WceToolbarBitmaps*>(
		GetPropW(hWnd, kToolbarBitmapsProp));
	if (!st)
	{
		st = static_cast<WceToolbarBitmaps*>(calloc(1, sizeof(WceToolbarBitmaps)));
		if (!st)
			return; // leak hbm rather than blank the icons
		st->origProc = reinterpret_cast<WNDPROC>(
			GetWindowLongPtrW(hWnd, GWLP_WNDPROC));
		SetPropW(hWnd, kToolbarBitmapsProp, reinterpret_cast<HANDLE>(st));
		SetWindowLongPtrW(hWnd, GWLP_WNDPROC,
			reinterpret_cast<LONG_PTR>(ToolbarBitmapsSubclassProc));
	}
	if (st->count == st->cap)
	{
		int cap = st->cap ? st->cap * 2 : 4;
		auto* grown = static_cast<HBITMAP*>(
			realloc(st->bitmaps, cap * sizeof(HBITMAP)));
		if (!grown)
			return; // leak hbm rather than blank the icons
		st->bitmaps = grown;
		st->cap = cap;
	}
	st->bitmaps[st->count++] = hbm;
}

// Out-of-line slow path for rare CE toolbar messages so PostMessageW_WCECL
// and SendMessageW_WCECL compile to zero-frame tail-calls on the common path.
static __attribute__((noinline)) BOOL PostMessageW_ToolbarSlow(
	HWND hWnd,
	UINT Msg,
	WPARAM wParam,
	LPARAM lParam)
{
	if (IsToolbarWindow(hWnd))
		return TRUE;
	return PostMessageW(hWnd, Msg, wParam, lParam);
}

BOOL WINAPI PostMessageW_WCECL(
	HWND hWnd,
	UINT Msg,
	WPARAM wParam,
	LPARAM lParam)
{
	if (__builtin_expect(Msg == WM_USER + 81, 0))
		return PostMessageW_ToolbarSlow(hWnd, Msg, wParam, lParam);
	return PostMessageW(hWnd, Msg, wParam, lParam);
}

BOOL WINAPI ValidateRect_WCECL(
	HWND hWnd,
	CONST RECT *lpRect)
{
	auto result = ValidateRect(hWnd, lpRect);
	return result;
}

BOOL WINAPI PeekMessageW_WCECL(
	PMSG pMsg,
	HWND hWnd,
	UINT wMsgFilterMin,
	UINT wMsgFilterMax,
	UINT wRemoveMsg)
{
	auto result = PeekMessageW(pMsg, hWnd, wMsgFilterMin, wMsgFilterMax, wRemoveMsg);
	return result;
}

BOOL WINAPI PtInRect_WCECL(
	CONST RECT *lprc,
	POINT pt)
{
	auto result = PtInRect(lprc, pt);
	return result;
}

SHORT WINAPI GetKeyState_WCECL(int nVirtKey)
{
	auto result = GetKeyState(nVirtKey);
	return result;
}

BOOL WINAPI IntersectRect_WCECL(
	LPRECT lprcDst,
	CONST RECT *lprcSrc1,
	CONST RECT *lprcSrc2)
{
	auto result = IntersectRect(lprcDst, lprcSrc1, lprcSrc2);
	return result;
}

BOOL WINAPI SetRect_WCECL(
	LPRECT lprc,
	int xLeft,
	int yTop,
	int xRight,
	int yBottom)
{
	auto result = SetRect(lprc, xLeft, yTop, xRight, yBottom);
	return result;
}

BOOL WINAPI CopyRect_WCECL(
	LPRECT lprcDst,
	CONST RECT *lprcSrc)
{
	auto result = CopyRect(lprcDst, lprcSrc);
	return result;
}

BOOL WINAPI InflateRect_WCECL(
	LPRECT lprc,
	int dx,
	int dy)
{
	auto result = InflateRect(lprc, dx, dy);
	return result;
}

BOOL WINAPI EnableWindow_WCECL(
	HWND hWnd,
	BOOL bEnable)
{
	auto result = EnableWindow(hWnd, bEnable);
	return result;
}

BOOL WINAPI IsWindowEnabled_WCECL(HWND hWnd)
{
	auto result = IsWindowEnabled(hWnd);
	return result;
}

int WINAPI MessageBoxW_WCECL(
	HWND hWnd,
	LPCWSTR lpText,
	LPCWSTR lpCaption,
	UINT uType)
{
	auto result = MessageBoxW(hWnd, lpText, lpCaption, uType);
	return result;
}

BOOL WINAPI EndDialog_WCECL(
	HWND hDlg,
	int nResult)
{
	auto result = EndDialog(hDlg, nResult);
	return result;
}

BOOL WINAPI CheckRadioButton_WCECL(
	HWND hDlg,
	int nIDFirstButton,
	int nIDLastButton,
	int nIDCheckButton)
{
	auto result = CheckRadioButton(hDlg, nIDFirstButton, nIDLastButton, nIDCheckButton);
	return result;
}

UINT WINAPI GetDoubleClickTime_WCECL()
{
	auto result = GetDoubleClickTime();
	return result;
}

BOOL WINAPI SetDlgItemTextW_WCECL(
	HWND hDlg,
	int nIDDlgItem,
	LPCWSTR lpString)
{
	auto result = SetDlgItemTextW(hDlg, nIDDlgItem, lpString);
	return result;
}

BOOL WINAPI ShowWindow_WCECL(
	HWND hwnd,
	INT nCmdShow)
{
	INT nCmdShowActual = 0;

	switch (nCmdShow)
	{
		case WINCE_SW_SHOWMAXIMIZED:
			nCmdShowActual = SW_SHOWMAXIMIZED;
			break;
		case WINCE_SW_MAXIMIZE:
			nCmdShowActual = SW_MAXIMIZE;
			break;
		case WINCE_SW_RESTORE:
			nCmdShowActual = SW_RESTORE;
			break;
		default:
			nCmdShowActual = nCmdShow;
			break;
	}

	if (nCmdShowActual >= 12)
		nCmdShowActual = SW_SHOWMAXIMIZED;
	if (WceIsForceWindowedEnabled() && !(::GetWindowLongW(hwnd, GWL_STYLE) & WS_CHILD) &&
		nCmdShowActual == SW_SHOWMAXIMIZED)
		nCmdShowActual = SW_SHOWNORMAL;

	auto result = ShowWindow(hwnd, nCmdShowActual);
	return result;
}

BOOL WINAPI UpdateWindow_WCECL(HWND hwnd)
{
	auto result = UpdateWindow(hwnd);
	return result;
}

BOOL WINAPI SetWindowPos_WCECL(
	HWND hwnd,
	HWND hwndInsertAfter,
	int x,
	int y,
	int dx,
	int dy,
	UINT fuFlags)
{
	if (WceIsForceWindowedEnabled() && !(::GetWindowLongW(hwnd, GWL_STYLE) & WS_CHILD))
	{
		WcePreserveLastError preserveError;
		if (!(fuFlags & SWP_NOZORDER) && hwndInsertAfter == HWND_TOPMOST)
			hwndInsertAfter = HWND_NOTOPMOST;
		if (!(fuFlags & SWP_NOSIZE))
			WceClampWindowSize(hwnd, &dx, &dy);
	}
	auto result = SetWindowPos(hwnd, hwndInsertAfter, x, y, dx, dy, fuFlags);
	return result;
}

HWND WINAPI CreateDialogIndirectParamW_WCECL(
	HINSTANCE hInstance,
	LPCDLGTEMPLATEW lpTemplate,
	HWND hWndParent,
	DLGPROC lpDialogFunc,
	LPARAM dwInitParam)
{
	WceEnsurePocketPcDialogClasses();

	// Same pending-bits publication as in CreateWindowExW_WCECL, so
	// GWL_EXSTYLE reads during WM_INITDIALOG already see the template's
	// WinCE-only bits; CheckWsEx records them once creation returns.
	const DWORD tplExStyle = WceGetDialogTemplateExStyle(lpTemplate);
	DWORD prevPendingBits = g_pendingCeExStyleBits;
	bool prevHasPending = g_hasPendingCeExStyleBits;
	g_pendingCeExStyleBits = tplExStyle & static_cast<DWORD>(WCE_CE_EXSTYLE_BITS);
	g_hasPendingCeExStyleBits = true;

	HWND result = ::CreateDialogIndirectParamW(hInstance, lpTemplate, hWndParent, lpDialogFunc, dwInitParam);
	if (!result && hInstance != NULL)
		result = ::CreateDialogIndirectParamW(NULL, lpTemplate, hWndParent, lpDialogFunc, dwInitParam);

	g_pendingCeExStyleBits = prevPendingBits;
	g_hasPendingCeExStyleBits = prevHasPending;

	if (result != NULL && lpTemplate != NULL)
	{
		CheckWsEx(hInstance, result, tplExStyle);
	}

	return result;
}

int WINAPI DialogBoxIndirectParamW_WCECL(
	HINSTANCE hInstance,
	LPCDLGTEMPLATEW hDialogTemplate,
	HWND hWndParent,
	DLGPROC lpDialogFunc,
	LPARAM dwInitParam)
{
	WceEnsurePocketPcDialogClasses();

	const DWORD tplExStyle = WceGetDialogTemplateExStyle(hDialogTemplate);
	auto callWithCbt = [&](HINSTANCE inst) -> INT_PTR {
		WceModalDialogCbtState st = { NULL, inst, tplExStyle, NULL, false };
		WceModalDialogCbtState* prevCbt = g_modalDialogCbt;
		if ((tplExStyle & static_cast<DWORD>(WCE_CE_EXSTYLE_BITS)) != 0)
		{
			g_modalDialogCbt = &st;
			st.hook = ::SetWindowsHookExW(WH_CBT, WceModalDialogCbtProc, NULL, ::GetCurrentThreadId());
			if (!st.hook)
				g_modalDialogCbt = prevCbt;
		}
		INT_PTR res = ::DialogBoxIndirectParamW(
			inst,
			hDialogTemplate,
			hWndParent,
			lpDialogFunc,
			dwInitParam);
		if (st.hook)
			::UnhookWindowsHookEx(st.hook);
		g_modalDialogCbt = prevCbt;
		return res;
	};

	INT_PTR result = callWithCbt(hInstance);
	if (result == -1 && hInstance != NULL)
		result = callWithCbt(NULL);
	return (int)result;
}

HWND WINAPI SetFocus_WCECL(HWND hWnd)
{
	auto result = SetFocus(hWnd);
	return result;
}

static __attribute__((noinline)) LRESULT SendMessageW_ToolbarSlow(
	HWND hWnd,
	UINT Msg,
	WPARAM wParam,
	LPARAM lParam)
{
	if (Msg == WM_USER + 81 && IsToolbarWindow(hWnd))
		return TRUE;
	if (Msg == WM_USER + 19 && lParam != 0 && IsToolbarWindow(hWnd))
	{
		// TBADDBITMAP { HINSTANCE hInst; UINT_PTR nID; }
		struct TbAddBitmap { HINSTANCE hInst; UINT_PTR nID; };
		auto* tbab = reinterpret_cast<TbAddBitmap*>(lParam);
		if (tbab->hInst != NULL &&
			tbab->hInst != reinterpret_cast<HINSTANCE>(static_cast<INT_PTR>(-1)) &&
			tbab->nID <= 0xFFFF)
		{
			// LR_LOADMAP3DCOLORS: map classic toolbar grays to the
			// current system 3D colors, like comctl32 resource loading.
			HBITMAP hbm = static_cast<HBITMAP>(::LoadImageW(
				tbab->hInst, MAKEINTRESOURCEW(static_cast<WORD>(tbab->nID)),
				IMAGE_BITMAP, 0, 0, LR_LOADMAP3DCOLORS));
			if (hbm)
			{
				TbAddBitmap byHandle = { NULL, reinterpret_cast<UINT_PTR>(hbm) };
				auto result = SendMessageW(
					hWnd, Msg, wParam, reinterpret_cast<LPARAM>(&byHandle));
				if (result >= 0)
					KeepToolbarBitmap(hWnd, hbm);
				else
					DeleteObject(hbm);
				return result;
			}
		}
	}
	return SendMessageW(hWnd, Msg, wParam, lParam);
}

LRESULT WINAPI SendMessageW_WCECL(
	HWND hWnd,
	UINT Msg,
	WPARAM wParam,
	LPARAM lParam)
{
	if (__builtin_expect(Msg == WM_USER + 81 || Msg == WM_USER + 19, 0))
		return SendMessageW_ToolbarSlow(hWnd, Msg, wParam, lParam);
	return SendMessageW(hWnd, Msg, wParam, lParam);
}

HWND WINAPI GetDlgItem_WCECL(
	HWND hDlg,
	int  iCtrlID)
{
	auto result = GetDlgItem(hDlg, iCtrlID);
	return result;
}

HANDLE WINAPI LoadImageW_WCECL(
	HINSTANCE hInstance,
	LPCWSTR name,
	UINT type,
	int cx,
	int cy,
	UINT fuLoad)
{
	// With LR_LOADFROMFILE, name is a WinCE file path (e.g. \Windows\foo.bmp),
	// not a resource name: route it through the VFS so it resolves to the host
	// file. Names that do not resolve keep the previous pass-through behavior.
	if ((fuLoad & LR_LOADFROMFILE) != 0)
	{
		if (name == NULL || IS_INTRESOURCE(name))
		{
			// A NULL or resource-ID "name" can never be a file path, and
			// forwarding it to the host LoadImageW makes it dereference the
			// ID as a path string (confirmed on device: MAKEINTRESOURCEW(101)
			// with LR_LOADFROMFILE crashed with 0xC0000005). Fail the call
			// instead of forwarding an invalid pointer.
			SetLastError(ERROR_INVALID_PARAMETER);
			return NULL;
		}
		VfsResult resolved = WceVfsResolve(name, VfsIntent::Lookup);
		const WCHAR* targetPath = name;
		if (resolved.win32Error == ERROR_SUCCESS && !resolved.isSynthetic && !resolved.hostPath.empty())
			targetPath = resolved.hostPath.c_str();
		HANDLE result = LoadImageW(hInstance, targetPath, type, cx, cy, fuLoad);
		if (result == NULL && type == IMAGE_BITMAP)
		{
			// WinCE 2bpp BMP: translate it through the 2bpp loader, keeping
			// the LoadImageW error when the file is not 2bpp.
			const DWORD savedError = GetLastError();
			BOOL was2bpp = FALSE;
			HBITMAP fallback = WceTryLoad2bppBitmapFromFile(
				targetPath, (fuLoad & LR_CREATEDIBSECTION) != 0, &was2bpp);
			if (was2bpp)
				return reinterpret_cast<HANDLE>(fallback);
			SetLastError(savedError);
		}
		return result;
	}
	if (type == IMAGE_BITMAP && hInstance != NULL)
	{
		HANDLE result = LoadImageW(hInstance, name, type, cx, cy, fuLoad);
		if (result == NULL)
		{
			// WinCE 2bpp RT_BITMAP resource: translate it through the 2bpp
			// loader, keeping the LoadImageW error when not 2bpp.
			const DWORD savedError = GetLastError();
			BOOL was2bpp = FALSE;
			HBITMAP fallback = WceTryLoad2bppBitmapFromResource(
				hInstance, name, (fuLoad & LR_CREATEDIBSECTION) != 0, &was2bpp);
			if (was2bpp)
				return reinterpret_cast<HANDLE>(fallback);
			SetLastError(savedError);
		}
		return result;
	}
	auto result = LoadImageW(hInstance, name, type, cx, cy, fuLoad);
	return result;
}

BOOL WINAPI EnableMenuItem_WCECL(HMENU hMenu, UINT uIDEnableItem, UINT uEnable)
{
	return EnableMenuItem(hMenu, uIDEnableItem, uEnable);
}

HACCEL WINAPI LoadAcceleratorsW_WCECL(HINSTANCE hInstance, LPCWSTR lpTableName)
{
	return LoadAcceleratorsW(hInstance, lpTableName);
}

int WINAPI TranslateAcceleratorW_WCECL(HWND hWnd, HACCEL hAccelTable, LPMSG lpMsg)
{
	return TranslateAcceleratorW(hWnd, hAccelTable, lpMsg);
}

LPWSTR WINAPI CharUpperW_WCECL(LPWSTR lpString)
{
	return CharUpperW(lpString);
}

BOOL WINAPI CheckMenuRadioItem_WCECL(
	HMENU hMenu,
	UINT first,
	UINT last,
	UINT check,
	UINT flags)
{
	return CheckMenuRadioItem(hMenu, first, last, check, flags);
}


BOOL WINAPI UnregisterClassW_WCECL(LPCWSTR wszClassName, HINSTANCE hInstance)
{
	return UnregisterClassW(wszClassName, hInstance);
}

BOOL WINAPI AdjustWindowRectEx_WCECL(
	LPRECT lpRect,
	DWORD dwStyle,
	BOOL bMenu,
	DWORD dwExStyle)
{
	return AdjustWindowRectEx(lpRect, dwStyle, bMenu, dwExStyle);
}

BOOL WINAPI AppendMenuW_WCECL(
	HMENU hMenu,
	UINT uFlags,
	ULONG_PTR uIDNewItem,
	LPCWSTR lpNewItem)
{
	return AppendMenuW(hMenu, uFlags, uIDNewItem, lpNewItem);
}

BOOL WINAPI UnionRect_WCECL(LPRECT lprcDst, const RECT* lpSrc1, const RECT* lpSrc2)
{
	return UnionRect(lprcDst, lpSrc1, lpSrc2);
}


BOOL WINAPI TransparentBlt_WCECL(
	HDC hdcDest,
	int xoriginDest,
	int yoriginDest,
	int wDest,
	int hDest,
	HDC hdcSrc,
	int xoriginSrc,
	int yoriginSrc,
	int wSrc,
	int hSrc,
	UINT crTransparent)
{
	WceSync2bppSource(hdcSrc);
	if (hdcDest != hdcSrc)
		WceSync2bppSource(hdcDest);
	// WinCE TransparentImage (@906) accepts either an HDC or an HBITMAP for hSrc.
	if (hdcSrc && ::GetObjectType(hdcSrc) == OBJ_BITMAP)
	{
		HDC hMem = ::CreateCompatibleDC(hdcDest);
		if (!hMem)
			return FALSE;
		HGDIOBJ hOld = ::SelectObject(hMem, reinterpret_cast<HGDIOBJ>(hdcSrc));
		UINT resolvedColor = WceResolveTransparentColor(hdcDest, hMem, crTransparent);
		BOOL ok = ::TransparentBlt(
			hdcDest, xoriginDest, yoriginDest, wDest, hDest,
			hMem, xoriginSrc, yoriginSrc, wSrc, hSrc, resolvedColor);
		::SelectObject(hMem, hOld);
		::DeleteDC(hMem);
		if (ok)
			WcePack2bppDest(hdcDest);
		return ok;
	}
	UINT resolvedColor = WceResolveTransparentColor(hdcDest, hdcSrc, crTransparent);
	BOOL result = ::TransparentBlt(
		hdcDest,
		xoriginDest,
		yoriginDest,
		wDest,
		hDest,
		hdcSrc,
		xoriginSrc,
		yoriginSrc,
		wSrc,
		hSrc,
		resolvedColor);
	if (result)
		WcePack2bppDest(hdcDest);
	return result;
}

static BOOL CopyWceSpiString(PVOID pvParam, UINT uiParam, LPCWSTR str, WceSpiBufferUnit unit)
{
	if (!pvParam)
	{
		SetLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	if (!str)
		str = L"";
	size_t charCap = (unit == WceSpiBufferUnit::Chars)
		? static_cast<size_t>(uiParam)
		: (static_cast<size_t>(uiParam) / sizeof(WCHAR));
	size_t neededChars = wcslen(str) + 1;
	if (charCap < neededChars)
	{
		SetLastError(ERROR_INSUFFICIENT_BUFFER);
		return FALSE;
	}
	memcpy(pvParam, str, neededChars * sizeof(WCHAR));
	return TRUE;
}

BOOL WINAPI SystemParametersInfoW_WCECL(
	UINT uiAction,
	UINT uiParam,
	PVOID pvParam,
	UINT fWinIni)
{
	int vw = 0, vh = 0;
	if (uiAction == SPI_GETWORKAREA && WceGetVirtualScreenSize(&vw, &vh))
	{
		if (!pvParam)
		{
			SetLastError(ERROR_INVALID_PARAMETER);
			return FALSE;
		}
		*reinterpret_cast<RECT*>(pvParam) = { 0, 0, vw, vh };
		return TRUE;
	}
	// WinCE-specific SPI_GET/SET* platform & idle-timeout queries.
	switch (uiAction)
	{
	case 251: // SPI_SETBATTERYIDLETIMEOUT
		WceSetBatteryIdleTimeout(uiParam);
		return TRUE;
	case 252: // SPI_GETBATTERYIDLETIMEOUT
		if (!pvParam)
		{
			SetLastError(ERROR_INVALID_PARAMETER);
			return FALSE;
		}
		*reinterpret_cast<DWORD*>(pvParam) = WceGetBatteryIdleTimeout();
		return TRUE;
	case 253: // SPI_SETEXTERNALIDLETIMEOUT
		WceSetExternalIdleTimeout(uiParam);
		return TRUE;
	case 254: // SPI_GETEXTERNALIDLETIMEOUT
		if (!pvParam)
		{
			SetLastError(ERROR_INVALID_PARAMETER);
			return FALSE;
		}
		*reinterpret_cast<DWORD*>(pvParam) = WceGetExternalIdleTimeout();
		return TRUE;
	case 255: // SPI_SETWAKEUPIDLETIMEOUT
		WceSetWakeupIdleTimeout(uiParam);
		return TRUE;
	case 256: // SPI_GETWAKEUPIDLETIMEOUT
		if (!pvParam)
		{
			SetLastError(ERROR_INVALID_PARAMETER);
			return FALSE;
		}
		*reinterpret_cast<DWORD*>(pvParam) = WceGetWakeupIdleTimeout();
		return TRUE;
	case 257: // SPI_GETPLATFORMTYPE
	{
		const WceDeviceStrings& cfg = WceGetDeviceStrings();
		return CopyWceSpiString(pvParam, uiParam, cfg.platformType, cfg.platformTypeBufferUnit);
	}
	case 258: // SPI_GETOEMINFO
	{
		const WceDeviceStrings& cfg = WceGetDeviceStrings();
		return CopyWceSpiString(pvParam, uiParam, cfg.oemInfo, WceSpiBufferUnit::Bytes);
	}
	case 260: // SPI_GETPLATFORMNAME
	{
		const WceDeviceStrings& cfg = WceGetDeviceStrings();
		return CopyWceSpiString(pvParam, uiParam, cfg.platformName, WceSpiBufferUnit::Bytes);
	}
	case 262: // SPI_GETPLATFORMMANUFACTURER
	{
		const WceDeviceStrings& cfg = WceGetDeviceStrings();
		return CopyWceSpiString(pvParam, uiParam, cfg.platformManufacturer, WceSpiBufferUnit::Bytes);
	}
	default:
		break;
	}
	return SystemParametersInfoW(uiAction, uiParam, pvParam, fWinIni);
}


LONG WINAPI SetWindowLongW_WCECL(HWND hWnd, int nIndex, LONG dwNewLong)
{
	if (WceIsForceWindowedEnabled() && (nIndex == GWL_STYLE || nIndex == GWL_EXSTYLE))
	{
		WcePreserveLastError preserveError;
		const LONG current = ::GetWindowLongW(hWnd, GWL_STYLE);
		if (!(current & WS_CHILD))
		{
			if (nIndex == GWL_EXSTYLE)
				dwNewLong &= ~WS_EX_TOPMOST;
			else
			{
				dwNewLong &= ~WS_MAXIMIZE;
				if ((current & WS_CAPTION) == WS_CAPTION)
				{
					dwNewLong |= WS_CAPTION | WS_SYSMENU | (current & WS_THICKFRAME);
					if (!(current & WS_POPUP)) dwNewLong &= ~WS_POPUP;
				}
			}
		}
	}
	if (nIndex == GWL_STYLE)
	{
		LONG oldStyle = GetWindowLongW(hWnd, GWL_STYLE);
		BOOL becameVisible = !(oldStyle & WS_VISIBLE) && (dwNewLong & WS_VISIBLE);
		BOOL becameHidden  =  (oldStyle & WS_VISIBLE) && !(dwNewLong & WS_VISIBLE);
		// Desktop Windows / DWM does not properly initialize VisRgn or redirection surface
		// when WS_VISIBLE is toggled directly via SetWindowLongW (e.g. during WM_INITDIALOG).
		// Keep WS_VISIBLE unchanged in SetWindowLongW and transition it via ShowWindow().
		LONG appliedStyle = dwNewLong;
		if (becameVisible)
			appliedStyle &= ~WS_VISIBLE;
		else if (becameHidden)
			appliedStyle |= WS_VISIBLE;

		LONG prev = SetWindowLongW(hWnd, nIndex, appliedStyle);

		const LONG kFrameMask = WS_CAPTION | WS_BORDER | WS_THICKFRAME | WS_DLGFRAME | WS_SYSMENU | WS_POPUP | WS_CHILD;
		if (((oldStyle ^ appliedStyle) & kFrameMask) != 0)
		{
			SetWindowPos(hWnd, NULL, 0, 0, 0, 0,
				SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED);
		}
		if (becameVisible)
		{
			ShowWindow(hWnd, SW_SHOW);
			InvalidateRect(hWnd, NULL, TRUE);
		}
		else if (becameHidden)
		{
			ShowWindow(hWnd, SW_HIDE);
		}
		return prev;
	}
	if (nIndex == GWL_EXSTYLE)
	{
		// Capture the previously visible WinCE-only bits first: the return
		// value must be the previous extended style as the app sees it,
		// including pending creation-time bits during WM_CREATE.
		DWORD prevCeBits = WceGetVisibleCeExStyleBits(hWnd);
		SetLastError(ERROR_SUCCESS);
		LONG prev = SetWindowLongW(hWnd, nIndex, static_cast<LONG>(CeWsExToWin(static_cast<DWORD>(dwNewLong))));
		if (prev == 0 && GetLastError() != ERROR_SUCCESS)
		{
			// The host rejected the change; keep the stored bits consistent
			// with the (unchanged) host value.
			return prev;
		}
		// Keep the stripped WinCE-only bits on the window so a later
		// GetWindowLongW(GWL_EXSTYLE) returns the value the app set (#46).
		WceStoreCeExStyleBits(hWnd, static_cast<DWORD>(dwNewLong));
		return prev | static_cast<LONG>(prevCeBits);
	}
	return SetWindowLongW(hWnd, nIndex, dwNewLong);
}

BOOL WINAPI SetWindowTextW_WCECL(HWND hWnd, LPCWSTR lpString)
{
	return SetWindowTextW(hWnd, lpString);
}

BOOL WINAPI ShowCaret_WCECL(HWND hWnd)
{
	return ShowCaret(hWnd);
}

BOOL WINAPI SetScrollRange_WCECL(
	HWND hWnd,
	int nBar,
	int nMinPos,
	int nMaxPos,
	BOOL bRedraw)
{
	return SetScrollRange(hWnd, nBar, nMinPos, nMaxPos, bRedraw);
}

int WINAPI ClientToScreen_WCECL(HWND hWnd, LPPOINT lpPoint)
{
	return ClientToScreen(hWnd, lpPoint);
}

BOOL WINAPI ScreenToClient_WCECL(HWND hWnd, LPPOINT lpPoint)
{
	return ScreenToClient(hWnd, lpPoint);
}

BOOL WINAPI CloseClipboard_WCECL()
{
	return CloseClipboard();
}

BOOL WINAPI OpenClipboard_WCECL(HWND hWndNewOrder)
{
	return OpenClipboard(hWndNewOrder);
}

SHORT WINAPI GetAsyncKeyState_WCECL(int key)
{
	return GetAsyncKeyState(key);
}

HANDLE WINAPI GetClipboardData_WCECL(UINT uFormat)
{
	return GetClipboardData(uFormat);
}

BOOL WINAPI GetClipCursor_WCECL(LPRECT lpRect)
{
	return GetClipCursor(lpRect);
}

int WINAPI GetDlgCtrlID_WCECL(HWND hWnd)
{
	return GetDlgCtrlID(hWnd);
}

HWND WINAPI GetFocus_WCECL()
{
	return GetFocus();
}

HWND WINAPI GetForegroundWindow_WCECL()
{
	return GetForegroundWindow();
}

BOOL WINAPI GetUpdateRect_WCECL(HWND hWnd, LPRECT lpRect, BOOL bErase)
{
	return GetUpdateRect(hWnd, lpRect, bErase);
}

int WINAPI GetUpdateRgn_WCECL(HWND hWnd, HRGN hRgn, BOOL bErase)
{
	return GetUpdateRgn(hWnd, hRgn, bErase);
}

HWND WINAPI GetWindow_WCECL(HWND hWnd, UINT uCmd)
{
	return GetWindow(hWnd, uCmd);
}

LONG WINAPI GetWindowLongW_WCECL(HWND hWnd, int nIndex)
{
	LONG result = GetWindowLongW(hWnd, nIndex);
	if (nIndex == GWL_EXSTYLE)
	{
		// Merge back the WinCE-only bits that were stripped when the style
		// was written, so GWL_EXSTYLE round-trips like on WinCE (#46). For a
		// window still being created on this thread nothing is recorded yet,
		// so the pending creation-time bits are merged instead.
		result |= static_cast<LONG>(WceGetVisibleCeExStyleBits(hWnd));
	}
	return result;
}

int WINAPI GetWindowTextLengthW_WCECL(HWND hWnd)
{
	return GetWindowTextLengthW(hWnd);
}

int WINAPI GetWindowTextW_WCECL(HWND hWnd, LPWSTR lpString, int nMaxCount)
{
	return GetWindowTextW(hWnd, lpString, nMaxCount);
}

BOOL WINAPI HideCaret_WCECL(HWND hWnd)
{
	return HideCaret(hWnd);
}

HANDLE WINAPI GetPropW_WCECL(HWND hWnd, LPCWSTR lpString)
{
	return GetPropW(hWnd, lpString);
}

BOOL WINAPI SetProp_WCECL(HWND hWnd, LPCWSTR lpString, HANDLE hData)
{
	return SetPropW(hWnd, lpString, hData);
}

HANDLE WINAPI RemoveProp_WCECL(HWND hWnd, LPCWSTR lpString)
{
	return RemovePropW(hWnd, lpString);
}

BOOL WINAPI GetScrollInfo_WCECL(HWND hWnd, int nBar, LPSCROLLINFO lpsi)
{
	return GetScrollInfo(hWnd, nBar, lpsi);
}

DWORD WINAPI GetMessagePos_WCECL()
{
	return GetMessagePos();
}

HWND WINAPI GetNextDlgTabItem_WCECL(HWND hDlg, HWND hCtl, BOOL bPrevious)
{
	return GetNextDlgTabItem(hDlg, hCtl, bPrevious);
}

HWND WINAPI GetParent_WCECL(HWND hWnd)
{
	return GetParent(hWnd);
}

BOOL WINAPI MessageBeep_WCECL(UINT uType)
{
	return MessageBeep(uType);
}

HMONITOR WINAPI MonitorFromPoint_WCECL(POINT pt, DWORD dwFlags)
{
	return MonitorFromPoint(pt, dwFlags);
}

int WINAPI MoveWindow_WCECL(
	HWND hWnd,
	int x,
	int y,
	int nWidth,
	int nHeight,
	BOOL bRepaint)
{
	if (WceIsForceWindowedEnabled() && !(::GetWindowLongW(hWnd, GWL_STYLE) & WS_CHILD))
	{
		WcePreserveLastError preserveError;
		WceClampWindowSize(hWnd, &nWidth, &nHeight);
	}
	return MoveWindow(hWnd, x, y, nWidth, nHeight, bRepaint);
}

extern "C" LONG WINAPI ChangeDisplaySettingsExW_WCECL(LPCWSTR lpszDeviceName, DEVMODEW* lpDevMode,
	HWND hwnd, DWORD dwFlags, LPVOID lParam)
{
	if (WceIsForceWindowedEnabled() && lpDevMode != NULL && dwFlags != CDS_TEST)
		return DISP_CHANGE_SUCCESSFUL;
	return ::ChangeDisplaySettingsExW(lpszDeviceName, lpDevMode, hwnd, dwFlags, lParam);
}

DWORD WINAPI MsgWaitForMultipleObjectsEx_WCECL(
	DWORD nCount,
	const HANDLE* pHandles,
	DWORD dwMilliseconds,
	DWORD dwWakeMask,
	DWORD dwFlags)
{
	if (nCount > 0 && pHandles != NULL && nCount <= MAXIMUM_WAIT_OBJECTS)
	{
		HANDLE normalized[MAXIMUM_WAIT_OBJECTS];
		HANDLE toClose[MAXIMUM_WAIT_OBJECTS];
		DWORD closeCount = 0;
		for (DWORD i = 0; i < nCount; ++i)
		{
			HANDLE h = pHandles[i];
			if (h == (HANDLE)0x41 || h == (HANDLE)0x42)
			{
				HANDLE pseudo = (h == (HANDLE)0x41) ? ::GetCurrentThread() : ::GetCurrentProcess();
				HANDLE realH = NULL;
				if (::DuplicateHandle(::GetCurrentProcess(), pseudo, ::GetCurrentProcess(),
						&realH, SYNCHRONIZE, FALSE, 0) && realH)
				{
					normalized[i] = realH;
					toClose[closeCount++] = realH;
				}
				else
				{
					normalized[i] = pseudo;
				}
			}
			else
			{
				normalized[i] = h;
			}
		}
		DWORD res = ::MsgWaitForMultipleObjectsEx(
			nCount,
			normalized,
			dwMilliseconds,
			dwWakeMask,
			dwFlags);
		if (closeCount > 0)
		{
			DWORD savedErr = ::GetLastError();
			for (DWORD i = 0; i < closeCount; ++i)
				::CloseHandle(toClose[i]);
			::SetLastError(savedErr);
		}
		return res;
	}
	return ::MsgWaitForMultipleObjectsEx(
		nCount,
		pHandles,
		dwMilliseconds,
		dwWakeMask,
		dwFlags);
}

BOOL WINAPI OffsetRect_WCECL(LPRECT lpRect, int x, int y)
{
	return OffsetRect(lpRect, x, y);
}

BOOL WINAPI RedrawWindow_WCECL(
	HWND hWnd,
	const RECT* lprcUpdate,
	HRGN hrgnUpdate,
	UINT flags)
{
	return RedrawWindow(hWnd, lprcUpdate, hrgnUpdate, flags);
}

int WINAPI ScrollWindowEx_WCECL(
	HWND hWnd,
	int dx,
	int dy,
	const RECT* prcScroll,
	const RECT* prcClip,
	HRGN hrgnUpdate,
	LPRECT prcUpdate,
	UINT flags)
{
	return ScrollWindowEx(
		hWnd,
		dx,
		dy,
		prcScroll,
		prcClip,
		hrgnUpdate,
		prcUpdate,
		flags);
}

LRESULT WINAPI SendDlgItemMessageW_WCECL(
	HWND hDlg,
	int nIDDlgItem,
	UINT Msg,
	WPARAM wParam,
	LPARAM lParam)
{
	return SendDlgItemMessageW(
		hDlg,
		nIDDlgItem,
		Msg,
		wParam,
		lParam);
}

HCURSOR WINAPI SetCursor_WCECL(HCURSOR hCursor)
{
	return SetCursor(hCursor);
}

BOOL WINAPI SendNotifyMessageW_WCECL(
	HWND hWnd,
	UINT uMessage,
	WPARAM wParam,
	LPARAM lParam)
{
	return SendNotifyMessageW(hWnd, uMessage, wParam, lParam);
}
