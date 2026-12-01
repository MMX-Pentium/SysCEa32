// shellapi_wcecl.cpp : wince/shellapi.h
#include "stdafx.h"
#include "wce_path.h"
#include "wce_vfs.h"

// Functions
BOOL WINAPI SHGetSpecialFolderPath_WCECL(HWND hwndOwner, LPWSTR lpszPath, int nFolder, BOOL fCreate)
{
	(void)hwndOwner;
	if (!lpszPath)
	{
		SetLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	std::wstring outPath;
	if (!WceVfsGetSpecialFolderPath(nFolder, fCreate, outPath))
		return FALSE;
	if (outPath.size() >= MAX_PATH)
	{
		SetLastError(ERROR_INSUFFICIENT_BUFFER);
		return FALSE;
	}
	memcpy(lpszPath, outPath.c_str(), (outPath.size() + 1) * sizeof(WCHAR));
	return TRUE;
}

BOOL WINAPI ShellExecuteEx_WCECL(LPSHELLEXECUTEINFO lpExecInfo)
{
	if (!lpExecInfo)
	{
		SetLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	SHELLEXECUTEINFOW copy = *lpExecInfo;
	std::wstring fileStr, dirStr;
	if (copy.lpFile && copy.lpFile[0])
	{
		VfsResult rf = WceVfsResolve(copy.lpFile, VfsIntent::Read);
		if (rf.win32Error == ERROR_SUCCESS && !rf.hostPath.empty())
		{
			fileStr = rf.hostPath;
			copy.lpFile = fileStr.c_str();
		}
	}
	if (copy.lpDirectory && copy.lpDirectory[0])
	{
		VfsResult rd = WceVfsResolve(copy.lpDirectory, VfsIntent::Lookup);
		if (rd.win32Error == ERROR_SUCCESS && !rd.hostPath.empty())
		{
			dirStr = rd.hostPath;
			copy.lpDirectory = dirStr.c_str();
		}
	}
	BOOL ok = ::ShellExecuteExW(&copy);
	lpExecInfo->hInstApp = copy.hInstApp;
	lpExecInfo->hProcess = copy.hProcess;
	return ok;
}

BOOL WINAPI Shell_NotifyIcon_WCECL(DWORD dwMessage, PNOTIFYICONDATA lpData)
{
	auto result = Shell_NotifyIcon(dwMessage, lpData);
	return result;
}

HBITMAP WINAPI SHLoadDIBitmap_WCECL(LPCTSTR szFileName)
{
	VfsResult r = WceVfsResolve(szFileName, VfsIntent::Read);
	if (r.win32Error != ERROR_SUCCESS)
	{
		SetLastError(r.win32Error);
		return NULL;
	}
	auto result = (HBITMAP)LoadImage(NULL, r.hostPath.empty() ? szFileName : r.hostPath.c_str(), IMAGE_BITMAP, 0, 0, LR_LOADFROMFILE);
	return result;
}

DWORD WINAPI SHGetFileInfo_WCECL(LPCTSTR pszPath, DWORD dwFileAttributes, SHFILEINFO FAR* psfi, UINT cbFileInfo, UINT uFlags)
{
	// Win doc: https://learn.microsoft.com/ru-ru/windows/win32/api/shellapi/nf-shellapi-shgetfileinfow
	// WinCE doc: https://learn.microsoft.com/en-us/previous-versions/windows/embedded/aa453700(v=msdn.10)
	std::wstring path;
	if (!(uFlags & SHGFI_PIDL) && pszPath)
	{
		VfsResult r = WceVfsResolve(pszPath, VfsIntent::Lookup);
		if (r.win32Error == ERROR_SUCCESS && !r.hostPath.empty())
			path = r.hostPath;
	}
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
