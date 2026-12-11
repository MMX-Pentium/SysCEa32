// Winbase file APIs; structurally extracted from winbase_wcecl.cpp.
#include "winbase_internal.h"

BOOL WINAPI FlushFileBuffers_WCECL(HANDLE hFile)
{
	auto result = ::FlushFileBuffers(hFile);
	return result;
}

BOOL WINAPI WriteFile_WCECL(
	HANDLE hFile,
	LPCVOID lpBuffer,
	DWORD nNumberOfBytesToWrite,
	LPDWORD lpNumberOfBytesWritten,
	LPOVERLAPPED lpOverlapped)
{
	auto result = ::WriteFile(
		hFile,
		lpBuffer,
		nNumberOfBytesToWrite,
		lpNumberOfBytesWritten,
		lpOverlapped);
	return result;
}

BOOL WINAPI ReadFile_WCECL(
	HANDLE hFile,
	LPVOID lpBuffer,
	DWORD nNumberOfBytesToRead,
	LPDWORD lpNumberOfBytesRead,
	LPOVERLAPPED lpOverlapped)
{
	auto result = ::ReadFile(
		hFile,
		lpBuffer,
		nNumberOfBytesToRead,
		lpNumberOfBytesRead,
		lpOverlapped);
	return result;
}

DWORD WINAPI SetFilePointer_WCECL(
	HANDLE hFile,
	LONG lDistanceToMove,
	PLONG lpDistanceToMoveHigh,
	DWORD dwMoveMethod)
{
	auto result = ::SetFilePointer(
		hFile,
		lDistanceToMove,
		lpDistanceToMoveHigh,
		dwMoveMethod);
	return result;
}

HANDLE WINAPI CreateFileW_WCECL(
	LPCWSTR lpFileName,
	DWORD dwDesiredAccess,
	DWORD dwShareMode,
	LPSECURITY_ATTRIBUTES lpSecurityAttributes,
	DWORD dwCreationDisposition,
	DWORD dwFlagsAndAttributes,
	HANDLE hTemplateFile)
{
	VfsOpenOptions opts = { dwDesiredAccess, dwCreationDisposition, dwFlagsAndAttributes };
	VfsResult r = WceVfsResolveOpen(lpFileName, opts);
	if (r.win32Error != ERROR_SUCCESS)
	{
		SetLastError(r.win32Error);
		return INVALID_HANDLE_VALUE;
	}
	if (r.needMaterializeParents && !WceVfsMaterializeParents(r.hostPath))
	{
		return INVALID_HANDLE_VALUE;
	}
	HANDLE h = ::CreateFileW(
		r.hostPath.empty() ? lpFileName : r.hostPath.c_str(),
		dwDesiredAccess,
		dwShareMode,
		lpSecurityAttributes,
		dwCreationDisposition,
		dwFlagsAndAttributes,
		hTemplateFile);
	if (h != INVALID_HANDLE_VALUE && r.setAlreadyExistsOnSuccess)
	{
		SetLastError(ERROR_ALREADY_EXISTS);
	}
	return h;
}


BOOL WINAPI CreateDirectoryW_WCECL(
	LPCWSTR lpPathName,
	LPSECURITY_ATTRIBUTES lpSecurityAttributes)
{
	VfsResult r = WceVfsResolve(lpPathName, VfsIntent::Create);
	if (r.win32Error != ERROR_SUCCESS)
	{
		SetLastError(r.win32Error);
		return FALSE;
	}
	if (r.isMountPoint || r.existsInUpper || r.existsInLower)
	{
		SetLastError(ERROR_ALREADY_EXISTS);
		return FALSE;
	}
	if (r.needMaterializeParents && !WceVfsMaterializeParents(r.hostPath))
		return FALSE;
	return ::CreateDirectoryW(r.hostPath.empty() ? lpPathName : r.hostPath.c_str(), lpSecurityAttributes);
}

BOOL GetDiskFreeSpaceExW_WCECL(LPCWSTR lpDirectoryName, PULARGE_INTEGER lpFreeBytesAvailableToCaller,
	PULARGE_INTEGER lpTotalNumberOfBytes, PULARGE_INTEGER lpTotalNumberOfFreeBytes)
{
	LPCWSTR queryPath = (lpDirectoryName && lpDirectoryName[0]) ? lpDirectoryName : L"\\";
	VfsResult r = WceVfsResolve(queryPath, VfsIntent::Lookup);
	if (r.win32Error != ERROR_SUCCESS)
	{
		SetLastError(r.win32Error);
		return FALSE;
	}
	if (r.isSynthetic && r.hostPath.empty())
	{
		// \Host itself has no backing physical volume.
		SetLastError(ERROR_PATH_NOT_FOUND);
		return FALSE;
	}
	LPCWSTR hostArg = r.hostPath.empty() ? queryPath : r.hostPath.c_str();
	BOOL ok = ::GetDiskFreeSpaceExW(hostArg,
		lpFreeBytesAvailableToCaller, lpTotalNumberOfBytes, lpTotalNumberOfFreeBytes);
	if (!ok && r.isMountPoint && r.hostPath.size() >= 2 && r.hostPath[1] == L':')
	{
		// If virtual mount dir (e.g. WCECL_ROOT or Storage Card) is not yet created on disk,
		// query its backing host volume root (e.g. "C:\").
		WCHAR volRoot[4] = { r.hostPath[0], L':', L'\\', L'\0' };
		ok = ::GetDiskFreeSpaceExW(volRoot,
			lpFreeBytesAvailableToCaller, lpTotalNumberOfBytes, lpTotalNumberOfFreeBytes);
	}
	return ok;
}

BOOL WINAPI SetFileAttributesW_WCECL(
	LPCWSTR lpFileName,
	DWORD dwFileAttributes)
{
	VfsResult r = WceVfsResolve(lpFileName, VfsIntent::Write);
	if (r.win32Error != ERROR_SUCCESS)
	{
		SetLastError(r.win32Error);
		return FALSE;
	}
	return ::SetFileAttributesW(r.hostPath.empty() ? lpFileName : r.hostPath.c_str(), dwFileAttributes);
}

BOOL WINAPI MoveFileW_WCECL(
	LPCWSTR lpExistingFileName,
	LPCWSTR lpNewFileName)
{
	VfsResult src = WceVfsResolve(lpExistingFileName, VfsIntent::Delete);
	if (src.win32Error != ERROR_SUCCESS)
	{
		SetLastError(src.win32Error);
		return FALSE;
	}
	if (src.mountKind == VfsMountKind::Overlay && src.existsInUpper && src.upperIsDir && !src.lowerHostPath.empty())
	{
		// Do not partially move only the Upper half of a merged Upper+Lower directory.
		SetLastError(ERROR_ACCESS_DENIED);
		return FALSE;
	}
	VfsResult dst = WceVfsResolve(lpNewFileName, VfsIntent::Create);
	if (dst.win32Error != ERROR_SUCCESS)
	{
		SetLastError(dst.win32Error);
		return FALSE;
	}
	if (dst.isMountPoint || dst.existsInUpper || dst.existsInLower)
	{
		SetLastError(ERROR_ALREADY_EXISTS);
		return FALSE;
	}
	if (dst.needMaterializeParents && !WceVfsMaterializeParents(dst.hostPath))
		return FALSE;
	return ::MoveFileW(
		src.hostPath.empty() ? lpExistingFileName : src.hostPath.c_str(),
		dst.hostPath.empty() ? lpNewFileName : dst.hostPath.c_str());
}

BOOL WINAPI CopyFileW_WCECL(
	LPCWSTR lpExistingFileName,
	LPCWSTR lpNewFileName,
	BOOL bFailIfExists)
{
	VfsResult src = WceVfsResolve(lpExistingFileName, VfsIntent::Read);
	if (src.win32Error != ERROR_SUCCESS)
	{
		SetLastError(src.win32Error);
		return FALSE;
	}
	VfsResult dst = WceVfsResolve(lpNewFileName, VfsIntent::Create);
	if (dst.win32Error != ERROR_SUCCESS)
	{
		SetLastError(dst.win32Error);
		return FALSE;
	}
	// P0-2: Respect virtual existence across both Upper and Lower when bFailIfExists is TRUE,
	// and never overwrite a mount point or a Lower directory with a file.
	if (dst.isMountPoint || (dst.existsInLower && dst.lowerIsDir && !dst.existsInUpper))
	{
		SetLastError(ERROR_ACCESS_DENIED);
		return FALSE;
	}
	if (bFailIfExists && (dst.existsInUpper || dst.existsInLower))
	{
		SetLastError(ERROR_FILE_EXISTS);
		return FALSE;
	}
	if (dst.needMaterializeParents && !WceVfsMaterializeParents(dst.hostPath))
		return FALSE;
	return ::CopyFileW(
		src.hostPath.empty() ? lpExistingFileName : src.hostPath.c_str(),
		dst.hostPath.empty() ? lpNewFileName : dst.hostPath.c_str(),
		bFailIfExists);
}

BOOL WINAPI GetFileTime_WCECL(HANDLE hFile, LPFILETIME lpCreation, LPFILETIME lpLastAccess, LPFILETIME lpLastWrite)
{
	auto result = GetFileTime(hFile, lpCreation, lpLastAccess, lpLastWrite);
	return result;
}

BOOL WINAPI SetFileTime_WCECL(HANDLE hFile, CONST FILETIME* lpCreation, CONST FILETIME* lpLastAccess, CONST FILETIME* lpLastWrite)
{
	auto result = SetFileTime(hFile, lpCreation, lpLastAccess, lpLastWrite);
	return result;
}

BOOL WINAPI RemoveDirectoryW_WCECL(LPCWSTR lpPathName)
{
	VfsResult r = WceVfsResolve(lpPathName, VfsIntent::Delete);
	if (r.win32Error != ERROR_SUCCESS)
	{
		SetLastError(r.win32Error);
		return FALSE;
	}
	if (r.mountKind == VfsMountKind::Overlay && !WceVfsIsOverlayDirEmpty(r.normalizedVfsPath))
	{
		SetLastError(ERROR_DIR_NOT_EMPTY);
		return FALSE;
	}
	return ::RemoveDirectoryW(r.hostPath.empty() ? lpPathName : r.hostPath.c_str());
}

BOOL WINAPI DeleteFileW_WCECL(LPCWSTR lpFileName)
{
	VfsResult r = WceVfsResolve(lpFileName, VfsIntent::Delete);
	if (r.win32Error != ERROR_SUCCESS)
	{
		SetLastError(r.win32Error);
		return FALSE;
	}
	return ::DeleteFileW(r.hostPath.empty() ? lpFileName : r.hostPath.c_str());
}

HANDLE WINAPI FindFirstFileW_WCECL(
	LPCWSTR lpFileName,
	LPWIN32_FIND_DATA_WCECL lpFindFileData)
{
	return WceVfsFindFirstFileExW(lpFileName, FindExInfoStandard, lpFindFileData,
		FindExSearchNameMatch, NULL, 0);
}

HANDLE WINAPI FindFirstFileExW_WCECL(
	LPCWSTR lpFileName,
	FINDEX_INFO_LEVELS fInfoLevelId,
	LPVOID lpFindFileData,
	FINDEX_SEARCH_OPS fSearchOp,
	LPVOID lpSearchFilter,
	DWORD dwAdditionalFlags)
{
	return WceVfsFindFirstFileExW(
		lpFileName,
		fInfoLevelId,
		reinterpret_cast<LPWIN32_FIND_DATA_WCECL>(lpFindFileData),
		fSearchOp,
		lpSearchFilter,
		dwAdditionalFlags);
}

BOOL WINAPI FindNextFileW_WCECL(
	HANDLE hFindFile,
	LPWIN32_FIND_DATA_WCECL lpFindFileData)
{
	return WceVfsFindNextFileW(hFindFile, lpFindFileData);
}

BOOL WINAPI FindClose_WCECL(HANDLE hFindFile)
{
	return WceVfsFindClose(hFindFile);
}

DWORD WINAPI GetFileAttributesW_WCECL(LPCWSTR lpFileName)
{
	VfsResult r = WceVfsResolve(lpFileName, VfsIntent::Lookup);
	if (r.win32Error != ERROR_SUCCESS)
	{
		SetLastError(r.win32Error);
		return INVALID_FILE_ATTRIBUTES;
	}
	if (r.isSynthetic)
		return r.virtualAttrs ? r.virtualAttrs : FILE_ATTRIBUTE_DIRECTORY;
	DWORD attr = ::GetFileAttributesW(r.hostPath.empty() ? lpFileName : r.hostPath.c_str());
	if (attr == INVALID_FILE_ATTRIBUTES && r.isMountPoint && r.virtualAttrs)
		return r.virtualAttrs;
	if (attr != INVALID_FILE_ATTRIBUTES && r.isMountPoint && r.virtualAttrs)
		return attr | r.virtualAttrs;
	return attr;
}

BOOL WINAPI GetFileAttributesExW_WCECL(
	LPCWSTR lpFileName,
	GET_FILEEX_INFO_LEVELS fInfoLevelId,
	LPVOID lpFileInformation)
{
	if (fInfoLevelId != GetFileExInfoStandard || !lpFileInformation)
	{
		SetLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	VfsResult r = WceVfsResolve(lpFileName, VfsIntent::Lookup);
	if (r.win32Error != ERROR_SUCCESS)
	{
		SetLastError(r.win32Error);
		return FALSE;
	}
	WIN32_FILE_ATTRIBUTE_DATA* fad = reinterpret_cast<WIN32_FILE_ATTRIBUTE_DATA*>(lpFileInformation);
	if (r.isSynthetic)
	{
		memset(fad, 0, sizeof(*fad));
		fad->dwFileAttributes = r.virtualAttrs ? r.virtualAttrs : FILE_ATTRIBUTE_DIRECTORY;
		return TRUE;
	}
	BOOL ok = ::GetFileAttributesExW(r.hostPath.empty() ? lpFileName : r.hostPath.c_str(), fInfoLevelId, lpFileInformation);
	if (!ok && r.isMountPoint && r.virtualAttrs)
	{
		memset(fad, 0, sizeof(*fad));
		fad->dwFileAttributes = r.virtualAttrs;
		return TRUE;
	}
	if (ok && r.isMountPoint && r.virtualAttrs)
		fad->dwFileAttributes |= r.virtualAttrs;
	return ok;
}

DWORD WINAPI GetTempPathW_WCECL(DWORD nBufferLength, LPWSTR lpBuffer)
{
	std::wstring tmp;
	if (WceUseHostPathOutput())
	{
		tmp = WceGetTempDir();
		if (!tmp.empty() && tmp.back() != L'\\')
			tmp.push_back(L'\\');
	}
	else
	{
		tmp = L"\\Temp\\";
	}
	DWORD needed = static_cast<DWORD>(tmp.size());
	if (!lpBuffer || nBufferLength == 0)
		return needed + 1;
	if (nBufferLength <= needed)
		return needed + 1;
	memcpy(lpBuffer, tmp.c_str(), (needed + 1) * sizeof(WCHAR));
	return needed;
}

UINT WINAPI GetTempFileNameW_WCECL(
	LPCWSTR lpPathName,
	LPCWSTR lpPrefixString,
	UINT uUnique,
	LPWSTR lpTempFileName)
{
	if (!lpTempFileName)
	{
		SetLastError(ERROR_INVALID_PARAMETER);
		return 0;
	}
	VfsResult r = WceVfsResolve(lpPathName, VfsIntent::Lookup);
	if (r.win32Error != ERROR_SUCCESS)
	{
		SetLastError(r.win32Error);
		return 0;
	}
	if (r.mountKind == VfsMountKind::Synthetic && r.hostPath.empty())
	{
		SetLastError(ERROR_ACCESS_DENIED);
		return 0;
	}
	std::wstring hostDir = r.hostPath;
	if (r.mountKind == VfsMountKind::Overlay && r.normalizedVfsPath == L"\\")
	{
		hostDir = WceGetVirtualRootDir();
		WceVfsMaterializeParents(hostDir + L"\\_");
	}
	else if (r.mountKind == VfsMountKind::Overlay && !r.existsInUpper && r.existsInLower && r.lowerIsDir)
	{
		// Lower is read-only; materialize corresponding Upper directory for temp file creation.
		hostDir = WceGetVirtualRootDir() + r.normalizedVfsPath;
		WceVfsMaterializeParents(hostDir + L"\\_");
	}
	else if (r.mountKind == VfsMountKind::Direct && r.isMountPoint && !hostDir.empty())
	{
		WceVfsMaterializeParents(hostDir + L"\\_");
	}
	WCHAR hostOut[MAX_PATH] = { };
	UINT ret = ::GetTempFileNameW(
		hostDir.empty() ? lpPathName : hostDir.c_str(),
		lpPrefixString,
		uUnique,
		hostOut);
	if (ret == 0)
		return 0;
	std::wstring vfsOut = WceHostToVfs(hostOut, false);
	if (vfsOut.size() >= MAX_PATH)
	{
		wcsncpy(lpTempFileName, vfsOut.c_str(), MAX_PATH - 1);
		lpTempFileName[MAX_PATH - 1] = L'\0';
	}
	else
	{
		memcpy(lpTempFileName, vfsOut.c_str(), (vfsOut.size() + 1) * sizeof(WCHAR));
	}
	return ret;
}

BOOL WINAPI DeviceIoControl_WCECL(
	HANDLE hDevice,
	DWORD dwIoControlCode,
	LPVOID lpInBuf,
	DWORD nInBufSize,
	LPVOID lpOutBuf,
	DWORD nOutBufSize,
	LPDWORD lpBytesReturned,
	LPOVERLAPPED lpOverlapped)
{
	USHORT type = ((dwIoControlCode & 0xFFFF0000) >> 16);

	if (type == FILE_DEVICE_CONSOLE)
	{
		return WceclConsoleIoControl(
			hDevice, 
			dwIoControlCode,
			lpInBuf,
			nInBufSize,
			lpOutBuf,
			nOutBufSize,
			lpBytesReturned,
			lpOverlapped);
	}

	auto result = DeviceIoControl(
		hDevice,
		dwIoControlCode,
		lpInBuf,
		nInBufSize,
		lpOutBuf,
		nOutBufSize,
		lpBytesReturned,
		lpOverlapped);
	return result;
}

BOOL WINAPI UnmapViewOfFile_WCECL(LPCVOID pAddress)
{
	return UnmapViewOfFile(pAddress);
}

LPVOID WINAPI MapViewOfFile_WCECL(
	HANDLE hFile,
	DWORD dwDesiredAddress,
	DWORD dwFileOffsetHigh,
	DWORD dwFileOffsetLow,
	DWORD dwBytesToMap)
{
	return MapViewOfFile(
		hFile,
		dwDesiredAddress,
		dwFileOffsetHigh,
		dwFileOffsetLow,
		dwBytesToMap);
}

HANDLE WINAPI CreateFileMappingW_WCECL(
	HANDLE hFile,
	LPSECURITY_ATTRIBUTES lpFileMappingAttributes,
	DWORD flProtect,
	DWORD dwMaximumSizeHigh,
	DWORD dwMaximumSizeLow,
	LPCWSTR lpName)
{
	return CreateFileMappingW(
		hFile,
		lpFileMappingAttributes,
		flProtect,
		dwMaximumSizeHigh,
		dwMaximumSizeLow,
		lpName);
}

DWORD WINAPI GetFileSize_WCECL(HANDLE hFile, LPDWORD lpFileSizeHigh)
{
	return GetFileSize(hFile, lpFileSizeHigh);
}

// WinCE BY_HANDLE_FILE_INFORMATION extends Desktop's 52-byte struct with a
// trailing DWORD dwOID (total 56 bytes).
typedef struct tagBY_HANDLE_FILE_INFORMATION_WCECL
{
	DWORD dwFileAttributes;
	FILETIME ftCreationTime;
	FILETIME ftLastAccessTime;
	FILETIME ftLastWriteTime;
	DWORD dwVolumeSerialNumber;
	DWORD nFileSizeHigh;
	DWORD nFileSizeLow;
	DWORD nNumberOfLinks;
	DWORD nFileIndexHigh;
	DWORD nFileIndexLow;
	DWORD dwOID;
} BY_HANDLE_FILE_INFORMATION_WCECL, *LPBY_HANDLE_FILE_INFORMATION_WCECL;

static_assert(sizeof(BY_HANDLE_FILE_INFORMATION) == 52, "Desktop BY_HANDLE_FILE_INFORMATION must be 52 bytes");
static_assert(sizeof(BY_HANDLE_FILE_INFORMATION_WCECL) == 56, "WinCE BY_HANDLE_FILE_INFORMATION must be 56 bytes");

extern "C" BOOL WINAPI GetFileInformationByHandle_WCECL(
	HANDLE hFile,
	LPBY_HANDLE_FILE_INFORMATION_WCECL lpFileInformation)
{
	if (!lpFileInformation)
	{
		::SetLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	BY_HANDLE_FILE_INFORMATION hostInfo = {};
	if (!::GetFileInformationByHandle(hFile, &hostInfo))
		return FALSE;
	memcpy(lpFileInformation, &hostInfo, sizeof(hostInfo));
	lpFileInformation->dwOID = 0; // WinCE ABI: 0 for non-object-store files
	return TRUE;
}

