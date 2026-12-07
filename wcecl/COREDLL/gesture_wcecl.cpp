// gesture_wcecl.cpp : WinCE gesture / window auto-gesture APIs
#include "stdafx.h"
#include <vector>

// -----------------------------------------------------------------------------
// Gesture info handle APIs
// -----------------------------------------------------------------------------

extern "C" BOOL WINAPI GetGestureInfo_WCECL(HGESTUREINFO hGestureInfo, PGESTUREINFO pGestureInfo)
{
	if (!hGestureInfo || !pGestureInfo)
	{
		::SetLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	if (pGestureInfo->cbSize != sizeof(GESTUREINFO))
	{
		::SetLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	return ::GetGestureInfo(hGestureInfo, pGestureInfo);
}

extern "C" BOOL WINAPI CloseGestureInfoHandle_WCECL(HGESTUREINFO hGestureInfo)
{
	if (!hGestureInfo)
	{
		::SetLastError(ERROR_INVALID_HANDLE);
		return FALSE;
	}
	return ::CloseGestureInfoHandle(hGestureInfo);
}

extern "C" BOOL WINAPI GetGestureExtraArguments_WCECL(HGESTUREINFO hGestureInfo, UINT cbExtraArguments, PBYTE pExtraArguments)
{
	if (!hGestureInfo)
	{
		::SetLastError(ERROR_INVALID_HANDLE);
		return FALSE;
	}
	if (cbExtraArguments > 0 && !pExtraArguments)
	{
		::SetLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	return ::GetGestureExtraArgs(hGestureInfo, cbExtraArguments, pExtraArguments);
}

extern "C" BOOL WINAPI RegisterDefaultGestureHandler_WCECL(HWND hwnd, BOOL fRegister)
{
	if (!hwnd || !::IsWindow(hwnd))
	{
		::SetLastError(ERROR_INVALID_WINDOW_HANDLE);
		return FALSE;
	}

	GESTURECONFIG gc = {};
	gc.dwID = 0;
	gc.dwWant = fRegister ? GC_ALLGESTURES : 0;
	gc.dwBlock = fRegister ? 0 : GC_ALLGESTURES;
	return ::SetGestureConfig(hwnd, 0, 1, &gc, sizeof(GESTURECONFIG));
}

// -----------------------------------------------------------------------------
// WinCE window auto-gesture state
// -----------------------------------------------------------------------------

struct WCE_WAGINFO
{
	UINT   cbSize;
	DWORD  dwFlags;
	UINT   nOwnerAnimateMessage;
	UINT   nAnimateStatusMessage;
	HBRUSH hExtentBrush;
	UINT   nItemHeight;
	UINT   nItemWidth;
	BYTE   bHorizontalExtent;
	BYTE   bVerticalExtent;
};
static_assert(sizeof(WCE_WAGINFO) == 32, "WCE_WAGINFO size mismatch");

#define WCE_WAGIF_OWNERANIMATE  0x0001
#define WCE_WAGIF_VSCROLLABLE   0x0002
#define WCE_WAGIF_HSCROLLABLE   0x0004
#define WCE_WAGIF_LOCKAXES      0x0008
#define WCE_WAGIF_IGNOREPAN     0x0010
#define WCE_WAGIF_IGNORESCROLL  0x0020

namespace
{
	struct WagEntry
	{
		HWND        hwnd;
		WCE_WAGINFO info;
	};

	SRWLOCK g_wagLock = SRWLOCK_INIT;
	std::vector<WagEntry> g_wagEntries;

	WagEntry* FindWagEntry(HWND hwnd)
	{
		for (size_t i = 0; i < g_wagEntries.size(); ++i)
		{
			if (g_wagEntries[i].hwnd == hwnd)
				return &g_wagEntries[i];
		}
		return NULL;
	}

	// Must be called with g_wagLock held exclusively.
	void PruneDeadWagEntries()
	{
		for (size_t i = 0; i < g_wagEntries.size(); )
		{
			if (!::IsWindow(g_wagEntries[i].hwnd))
				g_wagEntries.erase(g_wagEntries.begin() + i);
			else
				++i;
		}
	}
}

extern "C" BOOL WINAPI SetWindowAutoGesture_WCECL(HWND hWnd, const WCE_WAGINFO* lpAutoGestureInfo)
{
	if (!hWnd || !::IsWindow(hWnd))
	{
		::SetLastError(ERROR_INVALID_WINDOW_HANDLE);
		return FALSE;
	}
	if (!lpAutoGestureInfo || lpAutoGestureInfo->cbSize != sizeof(WCE_WAGINFO))
	{
		::SetLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}

	const DWORD dwFlags = lpAutoGestureInfo->dwFlags;

	GESTURECONFIG gc = {};
	gc.dwID = GID_PAN;
	if (dwFlags == 0 || (dwFlags & WCE_WAGIF_IGNOREPAN))
	{
		gc.dwBlock = GC_PAN;
	}
	else
	{
		gc.dwWant = GC_PAN;
		if (dwFlags & WCE_WAGIF_VSCROLLABLE)
			gc.dwWant |= GC_PAN_WITH_SINGLE_FINGER_VERTICALLY;
		if (dwFlags & WCE_WAGIF_HSCROLLABLE)
			gc.dwWant |= GC_PAN_WITH_SINGLE_FINGER_HORIZONTALLY;
		if (!(dwFlags & (WCE_WAGIF_VSCROLLABLE | WCE_WAGIF_HSCROLLABLE)))
			gc.dwWant |= GC_PAN_WITH_SINGLE_FINGER_VERTICALLY | GC_PAN_WITH_SINGLE_FINGER_HORIZONTALLY;
		if (dwFlags & WCE_WAGIF_LOCKAXES)
			gc.dwWant |= GC_PAN_WITH_GUTTER;
		if (!(dwFlags & WCE_WAGIF_IGNORESCROLL))
			gc.dwWant |= GC_PAN_WITH_INERTIA;
	}

	if (!::SetGestureConfig(hWnd, 0, 1, &gc, sizeof(GESTURECONFIG)))
		return FALSE;

	::AcquireSRWLockExclusive(&g_wagLock);
	PruneDeadWagEntries();
	WagEntry* pEntry = FindWagEntry(hWnd);
	if (!pEntry)
	{
		WagEntry entry = {};
		entry.hwnd = hWnd;
		g_wagEntries.push_back(entry);
		pEntry = &g_wagEntries.back();
	}
	pEntry->info = *lpAutoGestureInfo;
	::ReleaseSRWLockExclusive(&g_wagLock);
	return TRUE;
}

extern "C" BOOL WINAPI GetWindowAutoGesture_WCECL(HWND hWnd, WCE_WAGINFO* lpAutoGestureInfo)
{
	if (!hWnd || !::IsWindow(hWnd))
	{
		::SetLastError(ERROR_INVALID_WINDOW_HANDLE);
		return FALSE;
	}
	if (!lpAutoGestureInfo || lpAutoGestureInfo->cbSize != sizeof(WCE_WAGINFO))
	{
		::SetLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}

	BOOL fStored = FALSE;
	::AcquireSRWLockShared(&g_wagLock);
	WagEntry* pEntry = FindWagEntry(hWnd);
	if (pEntry)
	{
		*lpAutoGestureInfo = pEntry->info;
		fStored = TRUE;
	}
	::ReleaseSRWLockShared(&g_wagLock);
	if (fStored)
		return TRUE;

	*lpAutoGestureInfo = {};
	lpAutoGestureInfo->cbSize = sizeof(WCE_WAGINFO);

	UINT cIDs = 1;
	GESTURECONFIG gc = {};
	gc.dwID = GID_PAN;
	if (!::GetGestureConfig(hWnd, 0, 0, &cIDs, &gc, sizeof(GESTURECONFIG)))
		return TRUE;

	DWORD dwFlags = 0;
	if (gc.dwBlock & GC_PAN)
	{
		dwFlags |= WCE_WAGIF_IGNOREPAN;
	}
	else
	{
		if (gc.dwWant & GC_PAN_WITH_SINGLE_FINGER_VERTICALLY)
			dwFlags |= WCE_WAGIF_VSCROLLABLE;
		if (gc.dwWant & GC_PAN_WITH_SINGLE_FINGER_HORIZONTALLY)
			dwFlags |= WCE_WAGIF_HSCROLLABLE;
		if (gc.dwWant & GC_PAN_WITH_GUTTER)
			dwFlags |= WCE_WAGIF_LOCKAXES;
		if (!(gc.dwWant & GC_PAN_WITH_INERTIA))
			dwFlags |= WCE_WAGIF_IGNORESCROLL;
	}
	lpAutoGestureInfo->dwFlags = dwFlags;
	return TRUE;
}

// -----------------------------------------------------------------------------
// Animate message info
// -----------------------------------------------------------------------------

struct WCE_ANIMATEMESSAGEINFO
{
	UINT  cbSize;
	DWORD dwAnimationID;
	int   nVPixelPosition;
	int   nHPixelPosition;
};
static_assert(sizeof(WCE_ANIMATEMESSAGEINFO) == 16, "WCE_ANIMATEMESSAGEINFO size mismatch");

extern "C" BOOL WINAPI GetAnimateMessageInfo_WCECL(HWND hWnd, WPARAM wParam, LPARAM lParam, WCE_ANIMATEMESSAGEINFO* pAnimateMessageInfo)
{
	if (!hWnd || !::IsWindow(hWnd))
	{
		::SetLastError(ERROR_INVALID_WINDOW_HANDLE);
		return FALSE;
	}
	if (!pAnimateMessageInfo || pAnimateMessageInfo->cbSize != sizeof(WCE_ANIMATEMESSAGEINFO))
	{
		::SetLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}

	pAnimateMessageInfo->dwAnimationID = static_cast<DWORD>(wParam);

	UINT nItemHeight = 0;
	UINT nItemWidth = 0;
	::AcquireSRWLockShared(&g_wagLock);
	if (WagEntry* pEntry = FindWagEntry(hWnd))
	{
		nItemHeight = pEntry->info.nItemHeight;
		nItemWidth = pEntry->info.nItemWidth;
	}
	::ReleaseSRWLockShared(&g_wagLock);
	if (nItemHeight == 0)
		nItemHeight = 1;
	if (nItemWidth == 0)
		nItemWidth = 1;

	SCROLLINFO siV = {};
	siV.cbSize = sizeof(siV);
	siV.fMask = SIF_POS;
	const BOOL hasV = ::GetScrollInfo(hWnd, SB_VERT, &siV);

	SCROLLINFO siH = {};
	siH.cbSize = sizeof(siH);
	siH.fMask = SIF_POS;
	const BOOL hasH = ::GetScrollInfo(hWnd, SB_HORZ, &siH);

	if (hasV || hasH)
	{
		pAnimateMessageInfo->nVPixelPosition = hasV ? siV.nPos * static_cast<int>(nItemHeight) : 0;
		pAnimateMessageInfo->nHPixelPosition = hasH ? siH.nPos * static_cast<int>(nItemWidth) : 0;
	}
	else
	{
		pAnimateMessageInfo->nHPixelPosition = static_cast<int>(static_cast<short>(LOWORD(lParam)));
		pAnimateMessageInfo->nVPixelPosition = static_cast<int>(static_cast<short>(HIWORD(lParam)));
	}
	return TRUE;
}
