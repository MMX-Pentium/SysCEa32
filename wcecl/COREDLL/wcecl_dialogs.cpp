#define WIN32_LEAN_AND_MEAN             // Exclude rarely-used stuff from Windows headers

#include "stdafx.h"

VOID DisplayAssert32ErrorDialog(LPCWSTR ExpressionText, LPCWSTR Comment, BOOL ShowLastError)
{
	WCHAR Buffer[512];
	DWORD Error = ShowLastError ? GetLastError() : 0xD3ADB33F;
	WCHAR ErrorBuffer[256] = { };

	if (Error == 0) wcsncpy_s(ErrorBuffer, _countof(ErrorBuffer), L"Unknown", _TRUNCATE);
	else if (Error == 0xD3ADB33F) wcsncpy_s(ErrorBuffer, _countof(ErrorBuffer), L"Not Win32 Error", _TRUNCATE);
	else FormatMessageW(
		FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
		NULL,
		Error,
		MAKELANGID(LANG_ENGLISH, SUBLANG_DEFAULT),
		ErrorBuffer,
		(sizeof(ErrorBuffer) / sizeof(WCHAR)),
		NULL);

	_snwprintf_s(
		Buffer, _countof(Buffer), _TRUNCATE,
		L"%s%sExpression\n\n%s\n\nis TRUE.\n\n\nError %d - %s\n\nNote: this dialog shows every time when expression is true, however there may be correct cases when it's really expected to be true.",
		Comment,
		wcslen(Comment) >= 1 ? L"\n\n\n" : L"",
		ExpressionText,
		Error,
		ErrorBuffer);
	Buffer[_countof(Buffer) - 1] = L'\0';

	MessageBoxW(NULL, Buffer, L"Windows CE Compatbility Layer", MB_OK);
}

BOOL ProgramErrorDialog(LPCWSTR Text, BOOL YesNo)
{
	int box = MessageBoxExW(
		NULL,
		Text,
		L"Windows CE Compatibility Layer",
		(YesNo ? MB_YESNO : MB_YESNOCANCEL),
		MAKELANGID(LANG_ENGLISH, SUBLANG_ENGLISH_US));

	if (box == IDNO && !YesNo) return TRUE;
	else if ((box == IDCANCEL) || (box == IDNO && YesNo)) exit(1);
	else return FALSE; // yes/close

	return FALSE;
}
