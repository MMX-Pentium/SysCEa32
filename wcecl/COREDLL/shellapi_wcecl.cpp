// shellapi_wcecl.cpp : wince/shellapi.h
#include "stdafx.h"
#include "wce_path.h"

// Functions
BOOL WINAPI SHGetSpecialFolderPath_WCECL(HWND hwndOwner, LPWSTR lpszPath, int nFolder, BOOL fCreate)
{
	return ::SHGetSpecialFolderPathW(hwndOwner, lpszPath, nFolder, fCreate);
}

BOOL WINAPI ShellExecuteEx_WCECL(LPSHELLEXECUTEINFO lpExecInfo)
{
	auto result = ShellExecuteExW(lpExecInfo);
	return result;
}

BOOL WINAPI Shell_NotifyIcon_WCECL(DWORD dwMessage, PNOTIFYICONDATA lpData)
{
	auto result = Shell_NotifyIcon(dwMessage, lpData);
	return result;
}

HBITMAP WINAPI SHLoadDIBitmap_WCECL(LPCTSTR szFileName)
{
	std::wstring path = WceTranslatePath(szFileName);
	auto result = (HBITMAP)LoadImage(NULL, path.empty() ? szFileName : path.c_str(), IMAGE_BITMAP, 0, 0, LR_LOADFROMFILE);
	return result;
}

DWORD WINAPI SHGetFileInfo_WCECL(LPCTSTR pszPath, DWORD dwFileAttributes, SHFILEINFO FAR* psfi, UINT cbFileInfo, UINT uFlags)
{
	// Win doc: https://learn.microsoft.com/ru-ru/windows/win32/api/shellapi/nf-shellapi-shgetfileinfow
	// WinCE doc: https://learn.microsoft.com/en-us/previous-versions/windows/embedded/aa453700(v=msdn.10)
	std::wstring path = (uFlags & SHGFI_PIDL) ? std::wstring() : WceTranslatePath(pszPath);
	auto result = SHGetFileInfo(path.empty() ? pszPath : path.c_str(), dwFileAttributes, psfi, cbFileInfo, uFlags);
	return result;
}

// Stubs
BOOL WINAPI SHCreateShortcut_WCECL(LPWSTR szShortcut, LPWSTR szTarget)
{
	(void)szShortcut;
	(void)szTarget;
	SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
	return FALSE;
}
