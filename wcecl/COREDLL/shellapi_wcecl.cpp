// shellapi_wcecl.cpp : wince/shellapi.h
#include "stdafx.h"
#include "wce_gdi_internal.h"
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
	if (!lpExecInfo || lpExecInfo->cbSize < sizeof(SHELLEXECUTEINFOW))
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
	// Copy back all output fields (hInstApp, hProcess, hkeyClass, ...),
	// but keep the caller's own lpFile/lpDirectory pointers: copy's
	// point at the temporary VFS-resolved strings above.
	LPCTSTR lpFile = lpExecInfo->lpFile;
	LPCTSTR lpDirectory = lpExecInfo->lpDirectory;
	*lpExecInfo = copy;
	lpExecInfo->lpFile = lpFile;
	lpExecInfo->lpDirectory = lpDirectory;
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
	const WCHAR* hostPath = r.hostPath.empty() ? szFileName : r.hostPath.c_str();
	// WinCE SHLoadDIBitmap always returns a DIB section.
	HBITMAP result = static_cast<HBITMAP>(::LoadImageW(
		NULL, hostPath, IMAGE_BITMAP, 0, 0, LR_LOADFROMFILE | LR_CREATEDIBSECTION));
	if (result != NULL)
		return result;
	// WinCE 2bpp BMP: translate it through the 2bpp loader, keeping the
	// LoadImageW error when the file is not 2bpp.
	const DWORD savedError = GetLastError();
	BOOL was2bpp = FALSE;
	HBITMAP fallback = WceTryLoad2bppBitmapFromFile(hostPath, TRUE, &was2bpp);
	if (was2bpp)
		return fallback;
	SetLastError(savedError);
	return NULL;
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

BOOL WINAPI SHCreateShortcut_WCECL(LPWSTR szShortcut, LPWSTR szTarget)
{
	if (!szShortcut || !szShortcut[0] || !szTarget || !szTarget[0])
	{
		SetLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	VfsResult r = WceVfsResolve(szShortcut, VfsIntent::Create);
	if (r.win32Error != ERROR_SUCCESS)
	{
		SetLastError(r.win32Error);
		return FALSE;
	}
	if (r.needMaterializeParents)
		WceVfsMaterializeParents(r.hostPath);
	const WCHAR* hostPath = r.hostPath.empty() ? szShortcut : r.hostPath.c_str();

	// WinCE .lnk format: "<len>#<target>" as plain text, where <len> is
	// the byte length of the target string as written. This matches the
	// format SHGetShortcutTarget_WCECL parses.
	int targetLen = WideCharToMultiByte(
		CP_UTF8, 0, szTarget, -1, NULL, 0, NULL, NULL);
	if (targetLen <= 0)
		return FALSE;
	std::string targetUtf8(static_cast<size_t>(targetLen), '\0');
	WideCharToMultiByte(
		CP_UTF8, 0, szTarget, -1, &targetUtf8[0], targetLen, NULL, NULL);
	targetUtf8.resize(static_cast<size_t>(targetLen) - 1);

	char header[32];
	int headerLen = _snprintf_s(
		header, sizeof(header), _TRUNCATE, "%zu#", targetUtf8.size());
	if (headerLen < 0)
		return FALSE;

	HANDLE hFile = CreateFileW(
		hostPath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
		FILE_ATTRIBUTE_NORMAL, NULL);
	if (hFile == INVALID_HANDLE_VALUE)
		return FALSE;
	DWORD written = 0;
	BOOL ok = WriteFile(hFile, header, static_cast<DWORD>(headerLen), &written, NULL) &&
		written == static_cast<DWORD>(headerLen);
	if (ok)
	{
		ok = WriteFile(
			hFile, targetUtf8.data(),
			static_cast<DWORD>(targetUtf8.size()), &written, NULL) &&
			written == targetUtf8.size();
	}
	CloseHandle(hFile);
	if (!ok)
		DeleteFileW(hostPath);
	return ok;
}

extern "C" UINT WINAPI ExtractIconExW_WCECL(
	LPCWSTR lpszFile,
	int nIconIndex,
	HICON* phiconLarge,
	HICON* phiconSmall,
	UINT nIcons)
{
	std::wstring path;
	if (lpszFile && lpszFile[0])
	{
		VfsResult r = WceVfsResolve(lpszFile, VfsIntent::Read);
		if (r.win32Error == ERROR_SUCCESS && !r.hostPath.empty())
			path = r.hostPath;
	}
	return ::ExtractIconExW(
		path.empty() ? lpszFile : path.c_str(),
		nIconIndex,
		phiconLarge,
		phiconSmall,
		nIcons);
}
