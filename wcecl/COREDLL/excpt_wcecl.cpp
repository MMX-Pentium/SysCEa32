// excpt_wcecl.cpp : wce/excpt.h functions and security cookie helpers
#include "stdafx.h"

// Functions
DWORD WINAPI _except_handler4_common_WCECL(DWORD nBufferLength, LPWSTR lpBuffer)
{
	(void)nBufferLength;
	(void)lpBuffer;
	// ExceptionContinueSearch (1)
	return 1;
}

int __cdecl _XcptFilter_WCECL(unsigned long xcptNum, struct _EXCEPTION_POINTERS* pxcptPtrs)
{
	(void)xcptNum;
	(void)pxcptPtrs;
	return EXCEPTION_CONTINUE_SEARCH;
}

DWORD WINAPI __security_gen_cookie2()
{
	DWORD cookie = GetTickCount() ^ GetCurrentProcessId() ^ (GetCurrentThreadId() << 16) ^ 0xBB40E64Eu;
	return cookie ? cookie : 0xBB40E64Eu;
}

void WINAPI __report_gsfailure_WCECL()
{
	TerminateProcess(GetCurrentProcess(), 0xC0000409u);
}
