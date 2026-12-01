// dbgapi_wcecl.cpp : wce/dbgapi.h functions
#include "stdafx.h"

// Functions
void WINAPIV NKDbgPrintfW(LPCWSTR lpszFmt, ...)
{
	if (!lpszFmt)
		return;

	WCHAR buf[1024] = { };
	va_list args;
	va_start(args, lpszFmt);
	_vsnwprintf(buf, _countof(buf) - 1, lpszFmt, args);
	va_end(args);
	buf[_countof(buf) - 1] = L'\0';

	OutputDebugStringW(buf);
}

void WINAPI OutputDebugStringW_WCECL(LPCWSTR str)
{
	OutputDebugStringW(str);
}
