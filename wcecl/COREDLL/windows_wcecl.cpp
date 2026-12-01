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

BOOL WINAPI GetMouseMovePoints_WCECL(PPOINT pptBuf, UINT nBufPoints, PUINT pnPointsRetrieved)
{
	(void)pptBuf;
	(void)nBufPoints;
	if (pnPointsRetrieved)
		*pnPointsRetrieved = 0;
	SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
	return FALSE;
}
