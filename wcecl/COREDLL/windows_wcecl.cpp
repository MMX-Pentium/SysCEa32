// windows_wcecl.cpp : wce/windows.h functions
#include "stdafx.h"

int EnumFontFamiliesW_WCECL(
	HDC           hdc,
	LPCWSTR       lpLogfont,
	FONTENUMPROCW lpProc,
	LPARAM        lParam)
{
	auto result = ::EnumFontFamilies(hdc, lpLogfont, lpProc, lParam);
	return result;
}

// WinCE GetMouseMovePoints retrieves a history of cursor positions as POINT
// values, whereas the host only exposes GetMouseMovePointsEx with
// MOUSEMOVEPOINT structures. We probe the host with the current cursor
// position, unwrap the 16-bit display coordinates MSDN describes for the
// returned points, and fall back to the live cursor position when the host
// has no history for it (e.g. ERROR_POINT_NOT_FOUND).
BOOL WINAPI GetMouseMovePoints_WCECL(PPOINT pptBuf, UINT nBufPoints, PUINT pnPointsRetrieved)
{
	if (pptBuf == NULL || nBufPoints == 0 || pnPointsRetrieved == NULL)
	{
		SetLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}

	*pnPointsRetrieved = 0;

	POINT cur = {};
	if (!::GetCursorPos(&cur))
		return FALSE;

	// The host expects the seed point in signed 16-bit display coordinates.
	MOUSEMOVEPOINT inPt = {};
	inPt.x = cur.x & 0xFFFF;
	inPt.y = cur.y & 0xFFFF;

	const UINT maxPoints = 64;
	const int count = static_cast<int>(nBufPoints < maxPoints ? nBufPoints : maxPoints);
	MOUSEMOVEPOINT hostPts[maxPoints] = {};

	int n = ::GetMouseMovePointsEx(
		static_cast<UINT>(sizeof(MOUSEMOVEPOINT)),
		&inPt,
		hostPts,
		count,
		GMMP_USE_DISPLAY_POINTS);

	// Never hand back more entries than the caller's buffer can hold.
	if (n > count)
		n = count;

	if (n > 0)
	{
		for (int i = 0; i < n; ++i)
		{
			// MSDN: values above 32767 are negative coordinates wrapped into
			// the unsigned 16-bit display range.
			LONG x = hostPts[i].x;
			LONG y = hostPts[i].y;
			if (x > 32767)
				x -= 65536;
			if (y > 32767)
				y -= 65536;

			pptBuf[i].x = x;
			pptBuf[i].y = y;
		}

		*pnPointsRetrieved = static_cast<UINT>(n);
		return TRUE;
	}

	// No host history (cursor has not moved recently, or the host rejected
	// the query). Report the current cursor position so callers always get a
	// usable point.
	pptBuf[0] = cur;
	*pnPointsRetrieved = 1;
	SetLastError(ERROR_SUCCESS);
	return TRUE;
}
