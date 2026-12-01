// winbase_wcecl.cpp : wce/winbase.h functions
#include "stdafx.h"
#include "a32_veh_wcecl.h"
#include "wce_path.h"
#include <vector>

static inline HANDLE NormalizeWceThreadHandle(HANDLE hThread)
{
	// WinCE GetCurrentThread() is inlined to pseudo-handle 0x41.
	return (hThread == (HANDLE)0x41) ? ::GetCurrentThread() : hThread;
}

static inline HANDLE NormalizeWceProcessHandle(HANDLE hProcess)
{
	// WinCE GetCurrentProcess() is inlined to pseudo-handle 0x42.
	return (hProcess == (HANDLE)0x42) ? ::GetCurrentProcess() : hProcess;
}

// Functions
BOOL SystemTimeToFileTime_WCECL(
	const SYSTEMTIME* lpSystemTime,
	LPFILETIME lpFileTime)
{
	auto result = ::SystemTimeToFileTime(lpSystemTime, lpFileTime);
	return result;
}

BOOL FileTimeToLocalFileTime_WCECL(
	const FILETIME* lpFileTime,
	LPFILETIME	 lpLocalFileTime)
{
	auto result = ::FileTimeToLocalFileTime(lpFileTime, lpLocalFileTime);
	return result;
}

LPVOID VirtualAlloc_WCECL(
	LPVOID lpAddress,
	DWORD dwSize,
	DWORD flAllocationType,
	DWORD flProtect)
{
	auto result = ::VirtualAlloc(lpAddress, dwSize, flAllocationType, flProtect);
	return result;
}

BOOL WINAPI FlushFileBuffers_WCECL(HANDLE hFile)
{
	auto result = ::FlushFileBuffers(hFile);
	return result;
}

BOOL WINAPI CeGenRandom_WCECL(DWORD dwLen, BYTE* pbBuffer)
{
	if (pbBuffer == NULL) {
		return 0; // Fail if the buffer is not allocated
	}

	// Optionally, use the existing data in pbBuffer as a seed
	unsigned int seed = 0;
	for (DWORD i = 0; i < dwLen; i++) {
		seed += pbBuffer[i];
	}
	srand(seed + (unsigned int)time(NULL)); // Seed the random number generator

	// Fill the buffer with random bytes
	for (DWORD i = 0; i < dwLen; i++) {
		pbBuffer[i] = (BYTE)rand(); // Note: rand() returns an int, we need to truncate it to BYTE
	}

	return 1; // Success
}

int WINAPI LoadStringW_WCECL(
	HINSTANCE hInstance,
	UINT uID,
	LPWSTR lpBuffer,
	int nBufferMax)
{
	int result = ::LoadStringW(hInstance, uID, lpBuffer, nBufferMax);
	if (result == 0 && hInstance != NULL)
	{
		HMODULE hSelf = ::GetModuleHandleW(NULL);
		if (hInstance != hSelf)
			result = ::LoadStringW(hSelf, uID, lpBuffer, nBufferMax);
	}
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

BOOL WINAPI CloseHandle_WCECL(
	HANDLE hObject)
{
	auto result = ::CloseHandle(hObject);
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

HRSRC WINAPI FindResourceW_WCECL(
	HMODULE hModule,
	LPCWSTR lpName,
	LPCWSTR lpType)
{
	HRSRC result = ::FindResourceW(hModule, lpName, lpType);
	if (!result && hModule != NULL)
	{
		HMODULE hSelf = ::GetModuleHandleW(NULL);
		if (hModule != hSelf)
			result = ::FindResourceW(hSelf, lpName, lpType);
	}
	return result;
}

DWORD WINAPI GetTickCount_WCECL()
{
	auto result = GetTickCount();
	return result;
}

HGLOBAL WINAPI LoadResource_WCECL(
	HMODULE hModule,
	HRSRC hResInfo)
{
	HGLOBAL result = ::LoadResource(hModule, hResInfo);
	if (!result && hModule != NULL)
	{
		HMODULE hSelf = ::GetModuleHandleW(NULL);
		if (hModule != hSelf)
			result = ::LoadResource(hSelf, hResInfo);
	}
	return result;
}

DWORD WINAPI FormatMessageW_WCECL(
	DWORD dwFlags,
	LPCVOID lpSource,
	DWORD dwMessageId,
	DWORD dwLanguageId,
	LPWSTR lpBuffer,
	DWORD nSize,
	va_list* Arguments)
{
	return ::FormatMessageW(dwFlags, lpSource, dwMessageId, dwLanguageId, lpBuffer, nSize, Arguments);
}

HLOCAL WINAPI LocalFree_WCECL(HLOCAL hMem)
{
	auto result = LocalFree(hMem);
	return result;
}

BOOL WINAPI FreeLibrary_WCECL(HMODULE hLibModule)
{
	auto result = FreeLibrary(hLibModule);
	return result;
}

BOOL WINAPI CreateProcessW_WCECL(
	LPCWSTR pszImageName,
	LPCWSTR pszCmdLine,
	LPSECURITY_ATTRIBUTES psaProcess,
	LPSECURITY_ATTRIBUTES psaThread,
	BOOL fInheritHandles,
	DWORD fdwCreate,
	LPVOID pvEnvironment,
	LPWSTR pszCurDir,
	LPSTARTUPINFO psiStartInfo,
	LPPROCESS_INFORMATION pProcInfo)
{
	std::wstring resolvedImage;
	if (pszImageName && pszImageName[0])
		resolvedImage = WceResolveExistingFile(pszImageName, L".exe");

	std::wstring resolvedCurDir;
	LPWSTR curDirArg = pszCurDir;
	if (pszCurDir && pszCurDir[0])
	{
		resolvedCurDir = WceTranslatePath(pszCurDir);
		curDirArg = const_cast<LPWSTR>(resolvedCurDir.c_str());
	}

	STARTUPINFOW defaultSi = { };
	defaultSi.cb = sizeof(defaultSi);
	LPSTARTUPINFOW si = psiStartInfo ? psiStartInfo : &defaultSi;

	PROCESS_INFORMATION localPi = { };
	LPPROCESS_INFORMATION pi = pProcInfo ? pProcInfo : &localPi;

	// Route child WinCE ARM executables automatically through pelauncher_cli.exe --quiet
	// so WaitForSingleObject / GetExitCodeProcess work seamlessly with no console flash.
	if (!resolvedImage.empty() && WceIsWinCePeFile(resolvedImage.c_str()))
	{
		const std::wstring& launcher = WceGetLauncherExePath();
		if (!launcher.empty())
		{
			std::wstring cmd = L"\"" + launcher + L"\" --quiet \"" + resolvedImage + L"\"";
			if (pszCmdLine && pszCmdLine[0])
			{
				cmd.push_back(L' ');
				cmd.append(pszCmdLine);
			}
			std::vector<WCHAR> mutableCmd(cmd.begin(), cmd.end());
			mutableCmd.push_back(L'\0');

			DWORD flags = fdwCreate | CREATE_NO_WINDOW;
			BOOL ok = ::CreateProcessW(
				launcher.c_str(),
				mutableCmd.data(),
				psaProcess,
				psaThread,
				fInheritHandles,
				flags,
				pvEnvironment,
				curDirArg,
				si,
				pi);
			if (ok && !pProcInfo)
			{
				if (localPi.hThread) CloseHandle(localPi.hThread);
				if (localPi.hProcess) CloseHandle(localPi.hProcess);
			}
			return ok;
		}
	}

	std::wstring cmd;
	LPCWSTR appNameArg = resolvedImage.empty() ? NULL : resolvedImage.c_str();
	if (appNameArg)
	{
		if (wcschr(appNameArg, L' ') != NULL)
		{
			cmd.push_back(L'"');
			cmd.append(appNameArg);
			cmd.push_back(L'"');
		}
		else
		{
			cmd.append(appNameArg);
		}
		if (pszCmdLine && pszCmdLine[0])
		{
			cmd.push_back(L' ');
			cmd.append(pszCmdLine);
		}
	}
	else if (pszCmdLine && pszCmdLine[0])
	{
		cmd.append(pszCmdLine);
	}

	std::vector<WCHAR> mutableCmd;
	LPWSTR lpCmdArg = NULL;
	if (!cmd.empty())
	{
		mutableCmd.assign(cmd.begin(), cmd.end());
		mutableCmd.push_back(L'\0');
		lpCmdArg = mutableCmd.data();
	}

	BOOL result = ::CreateProcessW(
		appNameArg,
		lpCmdArg,
		psaProcess,
		psaThread,
		fInheritHandles,
		fdwCreate,
		pvEnvironment,
		curDirArg,
		si,
		pi);

	if (result && !pProcInfo)
	{
		if (localPi.hThread) CloseHandle(localPi.hThread);
		if (localPi.hProcess) CloseHandle(localPi.hProcess);
	}

	return result;
}

VOID WINAPI Sleep_WCECL(DWORD dwMilliseconds)
{
	Sleep(dwMilliseconds);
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
	std::wstring path = WceTranslatePath(lpFileName);
	return ::CreateFileW(
		path.empty() ? lpFileName : path.c_str(),
		dwDesiredAccess,
		dwShareMode,
		lpSecurityAttributes,
		dwCreationDisposition,
		dwFlagsAndAttributes,
		hTemplateFile);
}


HANDLE WINAPI CreateEventW_WCECL(
	LPSECURITY_ATTRIBUTES lpEventAttributes,
	BOOL bManualReset,
	BOOL bInitialState,
	LPCWSTR lpName)
{
	auto result = ::CreateEventW(
		lpEventAttributes,
		bManualReset,
		bInitialState,
		lpName);
	return result;
}

LPVOID WINAPI TlsGetValue_WCECL(DWORD dwTlsIndex)
{
	return WceTlsGetValue(dwTlsIndex);
}

BOOL WINAPI TlsSetValue_WCECL(
	DWORD dwTlsIndex,
	LPVOID lpvTlsValue)
{
	return WceTlsSetValue(dwTlsIndex, lpvTlsValue);
}

BOOL WINAPI SetThreadPriority_WCECL(
	HANDLE hThread,
	int nPriority)
{
	return ::SetThreadPriority(NormalizeWceThreadHandle(hThread), nPriority);
}

int WINAPI GetThreadPriority_WCECL(HANDLE hThread)
{
	return ::GetThreadPriority(NormalizeWceThreadHandle(hThread));
}

DWORD WINAPI SuspendThread_WCECL(HANDLE hThread)
{
	return ::SuspendThread(NormalizeWceThreadHandle(hThread));
}

DWORD WINAPI ResumeThread_WCECL(HANDLE hThread)
{
	return ::ResumeThread(NormalizeWceThreadHandle(hThread));
}

BOOL WINAPI GetExitCodeThread_WCECL(HANDLE hThread, LPDWORD lpExitCode)
{
	return ::GetExitCodeThread(NormalizeWceThreadHandle(hThread), lpExitCode);
}

BOOL WINAPI GetThreadTimes_WCECL(
	HANDLE hThread,
	LPFILETIME lpCreationTime,
	LPFILETIME lpExitTime,
	LPFILETIME lpKernelTime,
	LPFILETIME lpUserTime)
{
	return ::GetThreadTimes(
		NormalizeWceThreadHandle(hThread),
		lpCreationTime,
		lpExitTime,
		lpKernelTime,
		lpUserTime);
}

BOOL WINAPI GetThreadContext_WCECL(HANDLE hThread, LPCONTEXT lpContext)
{
	return ::GetThreadContext(NormalizeWceThreadHandle(hThread), lpContext);
}

BOOL WINAPI SetThreadContext_WCECL(HANDLE hThread, CONST CONTEXT* lpContext)
{
	return ::SetThreadContext(NormalizeWceThreadHandle(hThread), lpContext);
}

BOOL WINAPI ReadProcessMemory_WCECL(
	HANDLE hProcess,
	LPCVOID lpBaseAddress,
	LPVOID lpBuffer,
	SIZE_T nSize,
	SIZE_T* lpNumberOfBytesRead)
{
	return ::ReadProcessMemory(
		NormalizeWceProcessHandle(hProcess),
		lpBaseAddress,
		lpBuffer,
		nSize,
		lpNumberOfBytesRead);
}

BOOL WINAPI WriteProcessMemory_WCECL(
	HANDLE hProcess,
	LPVOID lpBaseAddress,
	LPCVOID lpBuffer,
	SIZE_T nSize,
	SIZE_T* lpNumberOfBytesWritten)
{
	return ::WriteProcessMemory(
		NormalizeWceProcessHandle(hProcess),
		lpBaseAddress,
		lpBuffer,
		nSize,
		lpNumberOfBytesWritten);
}

BOOL WINAPI FlushInstructionCache_WCECL(
	HANDLE hProcess,
	LPCVOID lpBaseAddress,
	SIZE_T dwSize)
{
	return ::FlushInstructionCache(
		NormalizeWceProcessHandle(hProcess),
		lpBaseAddress,
		dwSize);
}

HANDLE WINAPI OpenProcess_WCECL(
	DWORD fdwAccess,
	BOOL fInherit,
	DWORD IDProcess)
{
	auto result = OpenProcess(fdwAccess, fInherit, IDProcess);
	return result;
}

BOOL WINAPI CreateDirectoryW_WCECL(
	LPCWSTR lpPathName,
	LPSECURITY_ATTRIBUTES lpSecurityAttributes)
{
	std::wstring path = WceTranslatePath(lpPathName);
	return ::CreateDirectoryW(path.empty() ? lpPathName : path.c_str(), lpSecurityAttributes);
}

BOOL WINAPI GetExitCodeProcess_WCECL(
	HANDLE hProcess,
	LPDWORD lpExitCode)
{
	return ::GetExitCodeProcess(NormalizeWceProcessHandle(hProcess), lpExitCode);
}

LONG WINAPI CompareFileTime_WCECL(const FILETIME* lpft1, const FILETIME* lpft2)
{
	auto result = CompareFileTime(lpft1, lpft2);
	return result;
}

BOOL GetDiskFreeSpaceExW_WCECL(LPCWSTR lpDirectoryName, PULARGE_INTEGER lpFreeBytesAvailableToCaller,
	PULARGE_INTEGER lpTotalNumberOfBytes, PULARGE_INTEGER lpTotalNumberOfFreeBytes)
{
	std::wstring path = WceTranslatePath(lpDirectoryName);
	return ::GetDiskFreeSpaceExW(path.empty() ? lpDirectoryName : path.c_str(),
		lpFreeBytesAvailableToCaller, lpTotalNumberOfBytes, lpTotalNumberOfFreeBytes);
}

BOOL WINAPI FileTimeToSystemTime_WCECL(const FILETIME* lpft, LPSYSTEMTIME lpst)
{
	auto result = FileTimeToSystemTime(lpft, lpst);
	return result;
}

BOOL WINAPI SetFileAttributesW_WCECL(
	LPCWSTR lpFileName,
	DWORD dwFileAttributes)
{
	std::wstring path = WceTranslatePath(lpFileName);
	return ::SetFileAttributesW(path.empty() ? lpFileName : path.c_str(), dwFileAttributes);
}

BOOL WINAPI SetLocalTime_WCECL(CONST SYSTEMTIME* lpSystemTime)
{
	auto result = SetLocalTime(lpSystemTime);
	return result;
}

BOOL WINAPI MoveFileW_WCECL(
	LPCWSTR lpExistingFileName,
	LPCWSTR lpNewFileName)
{
	std::wstring src = WceTranslatePath(lpExistingFileName);
	std::wstring dst = WceTranslatePath(lpNewFileName);
	return ::MoveFileW(src.empty() ? lpExistingFileName : src.c_str(),
		dst.empty() ? lpNewFileName : dst.c_str());
}

BOOL WINAPI CopyFileW_WCECL(
	LPCWSTR lpExistingFileName,
	LPCWSTR lpNewFileName,
	BOOL bFailIfExists)
{
	std::wstring src = WceTranslatePath(lpExistingFileName);
	std::wstring dst = WceTranslatePath(lpNewFileName);
	return ::CopyFileW(src.empty() ? lpExistingFileName : src.c_str(),
		dst.empty() ? lpNewFileName : dst.c_str(), bFailIfExists);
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

VOID WINAPI GetLocalTime_WCECL(LPSYSTEMTIME lpSystemTime)
{
	GetLocalTime(lpSystemTime);
}

BOOL WINAPI RemoveDirectoryW_WCECL(LPCWSTR lpPathName)
{
	std::wstring path = WceTranslatePath(lpPathName);
	return ::RemoveDirectoryW(path.empty() ? lpPathName : path.c_str());
}

BOOL WINAPI DeleteFileW_WCECL(LPCWSTR lpFileName)
{
	std::wstring path = WceTranslatePath(lpFileName);
	return ::DeleteFileW(path.empty() ? lpFileName : path.c_str());
}
static void ConvertFindDataToWcecl(
	LPWIN32_FIND_DATA_WCECL lpWceclData,
	LPWIN32_FIND_DATAW lpFindData)
{
	wcscpy_s(lpWceclData->cFileName,
		sizeof(lpWceclData->cFileName) / sizeof(*lpWceclData->cFileName),
		lpFindData->cFileName);
	lpWceclData->dwFileAttributes = lpFindData->dwFileAttributes;
	lpWceclData->dwOID = lpFindData->dwReserved0;
	lpWceclData->ftCreationTime = lpFindData->ftCreationTime;
	lpWceclData->ftLastAccessTime = lpFindData->ftLastAccessTime;
	lpWceclData->ftLastWriteTime = lpFindData->ftLastWriteTime;
	lpWceclData->nFileSizeHigh = lpFindData->nFileSizeHigh;
	lpWceclData->nFileSizeLow = lpFindData->nFileSizeLow;
}

static void ConvertFindDataFromWcecl(
	LPWIN32_FIND_DATAW lpFindData,
	LPWIN32_FIND_DATA_WCECL lpWceclData)
{
	wcscpy_s(lpFindData->cFileName,
		sizeof(lpFindData->cFileName) / sizeof(*lpFindData->cFileName),
		lpWceclData->cFileName);
	lpFindData->dwFileAttributes = lpWceclData->dwFileAttributes;
	lpFindData->dwReserved0 = lpWceclData->dwOID;
	lpFindData->ftCreationTime = lpWceclData->ftCreationTime;
	lpFindData->ftLastAccessTime = lpWceclData->ftLastAccessTime;
	lpFindData->ftLastWriteTime = lpWceclData->ftLastWriteTime;
	lpFindData->nFileSizeHigh = lpWceclData->nFileSizeHigh;
	lpFindData->nFileSizeLow = lpWceclData->nFileSizeLow;
}

HANDLE WINAPI FindFirstFileW_WCECL(
	LPCWSTR lpFileName,
	LPWIN32_FIND_DATA_WCECL lpFindFileData)
{
	WIN32_FIND_DATAW findData = { };
	std::wstring path = WceTranslatePath(lpFileName);

	HANDLE result = ::FindFirstFileW(path.empty() ? lpFileName : path.c_str(), &findData);
	if (result != INVALID_HANDLE_VALUE && lpFindFileData)
		ConvertFindDataToWcecl(lpFindFileData, &findData);
	return result;
}

BOOL WINAPI FindNextFileW_WCECL(
	HANDLE hFindFile,
	LPWIN32_FIND_DATA_WCECL lpFindFileData)
{
	WIN32_FIND_DATAW findData = { };

	BOOL result = ::FindNextFileW(hFindFile, &findData);
	if (result && lpFindFileData)
		ConvertFindDataToWcecl(lpFindFileData, &findData);
	return result;
}

BOOL WINAPI FindClose_WCECL(HANDLE hFindFile)
{
	auto result = FindClose(hFindFile);
	return result;
}

HLOCAL WINAPI LocalReAlloc_WCECL(
	HLOCAL hMem,
	UINT cbBytes,
	UINT fuFlags)
{
	auto result = LocalReAlloc(hMem, cbBytes, fuFlags);
	return result;
}

DWORD WINAPI GetFileAttributesW_WCECL(LPCWSTR lpFileName)
{
	std::wstring path = WceTranslatePath(lpFileName);
	return ::GetFileAttributesW(path.empty() ? lpFileName : path.c_str());
}

BOOL WINAPI GetFileAttributesExW_WCECL(
	LPCWSTR lpFileName,
	GET_FILEEX_INFO_LEVELS fInfoLevelId,
	LPVOID lpFileInformation)
{
	std::wstring path = WceTranslatePath(lpFileName);
	return ::GetFileAttributesExW(path.empty() ? lpFileName : path.c_str(), fInfoLevelId, lpFileInformation);
}

static DWORD CopyModulePathOut(const std::wstring& src, LPWSTR lpFilename, DWORD nSize)
{
	if (!lpFilename || nSize == 0)
		return 0;
	DWORD len = static_cast<DWORD>(src.size());
	if (len >= nSize)
	{
		wcsncpy(lpFilename, src.c_str(), nSize - 1);
		lpFilename[nSize - 1] = L'\0';
		SetLastError(ERROR_INSUFFICIENT_BUFFER);
		return nSize;
	}
	memcpy(lpFilename, src.c_str(), (len + 1) * sizeof(WCHAR));
	SetLastError(ERROR_SUCCESS);
	return len;
}

DWORD WINAPI GetModuleFileNameW_WCECL(
	HMODULE hModule,
	LPWSTR lpFilename,
	DWORD nSize)
{
	if (hModule == NULL || hModule == ::GetModuleHandleW(NULL))
	{
		const std::wstring& targetPath = WceGetTargetExePath();
		if (!targetPath.empty())
			return CopyModulePathOut(targetPath, lpFilename, nSize);
	}
	else
	{
		std::wstring origDll;
		if (WceLookupLoadedWinCeDllPath(hModule, origDll))
			return CopyModulePathOut(origDll, lpFilename, nSize);

		WCHAR hostPath[MAX_PATH] = { };
		DWORD got = ::GetModuleFileNameW(hModule, hostPath, MAX_PATH);
		if (got > 0 && got < MAX_PATH)
		{
			if (WceMapShadowPathToOriginal(std::wstring(hostPath, got), origDll))
				return CopyModulePathOut(origDll, lpFilename, nSize);
		}
	}
	return ::GetModuleFileNameW(hModule, lpFilename, nSize);
}

UINT WINAPI GetTempFileNameW_WCECL(
	LPCWSTR lpPathName,
	LPCWSTR lpPrefixString,
	UINT uUnique,
	LPWSTR lpTempFileName)
{
	std::wstring path = WceTranslatePath(lpPathName);
	return ::GetTempFileNameW(path.empty() ? lpPathName : path.c_str(),
		lpPrefixString, uUnique, lpTempFileName);
}

static std::wstring g_wceCmdLineCache;
static BOOL g_wceCmdLineInit = FALSE;

LPWSTR WINAPI GetCommandLineW_WCECL()
{
	if (!g_wceCmdLineInit)
	{
		const std::wstring& targetPath = WceGetTargetExePath();
		LPCWSTR raw = ::GetCommandLineW();
		if (!targetPath.empty() && raw)
		{
			// Skip argv[0] (pelauncher_stub.exe) and substitute the real WinCE exe path.
			LPCWSTR p = raw;
			if (*p == L'"')
			{
				++p;
				while (*p && *p != L'"') ++p;
				if (*p == L'"') ++p;
			}
			else
			{
				while (*p && *p != L' ' && *p != L'\t') ++p;
			}
			g_wceCmdLineCache = L"\"" + targetPath + L"\"";
			if (*p)
				g_wceCmdLineCache.append(p);
		}
		else if (raw)
		{
			g_wceCmdLineCache = raw;
		}
		g_wceCmdLineInit = TRUE;
	}
	return g_wceCmdLineCache.empty() ? ::GetCommandLineW() : const_cast<LPWSTR>(g_wceCmdLineCache.c_str());
}

HMODULE WINAPI GetModuleHandleW_WCECL(LPCWSTR lpModuleName)
{
	auto result = GetModuleHandleW(lpModuleName);
	return result;
}

FARPROC WINAPI GetProcAddressW_WCECL(
	HMODULE hModule,
	LPCWSTR lpProcName)
{
	if (!lpProcName)
		return NULL;
	// WinCE frequently resolves DLL exports by ordinal via MAKEINTRESOURCEW(ord).
	if (IS_INTRESOURCE(lpProcName))
	{
		return ::GetProcAddress(hModule, reinterpret_cast<LPCSTR>(lpProcName));
	}

	int needed = ::WideCharToMultiByte(CP_ACP, 0, lpProcName, -1, NULL, 0, NULL, NULL);
	if (needed <= 0)
		return NULL;
	std::string narrow(static_cast<size_t>(needed), '\0');
	::WideCharToMultiByte(CP_ACP, 0, lpProcName, -1, &narrow[0], needed, NULL, NULL);
	return ::GetProcAddress(hModule, narrow.c_str());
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

BOOL WINAPI TerminateThread_WCECL(
	HANDLE hThread,
	DWORD dwExitCode)
{
	return ::TerminateThread(NormalizeWceThreadHandle(hThread), dwExitCode);
}

HANDLE WINAPI CreateThread_WCECL(
	LPSECURITY_ATTRIBUTES lpsa,
	DWORD   cbStack,
	LPTHREAD_START_ROUTINE lpStartAddr,
	LPVOID lpvThreadParam,
	DWORD fdwCreate,
	LPDWORD lpIDThread)
{
	auto result = CreateThread(lpsa, cbStack, lpStartAddr, lpvThreadParam, fdwCreate, lpIDThread);
	return result;
}

BOOL WINAPI VirtualFree_WCECL(
	LPVOID lpAddress,
	DWORD dwSize,
	DWORD dwFreeType)
{
	auto result = VirtualFree(lpAddress, dwSize, dwFreeType);
	return result;
}

DWORD WINAPI WaitForSingleObject_WCECL(
	HANDLE hHandle,
	DWORD dwMilliseconds)
{
	auto result = WaitForSingleObject(hHandle, dwMilliseconds);
	return result;
}

DWORD WINAPI WaitForMultipleObjects_WCECL(
	DWORD cObjects,
	CONST HANDLE* lphObjects,
	BOOL fWaitAll,
	DWORD dwTimeout)
{
	auto result = WaitForMultipleObjects(cObjects, lphObjects, fWaitAll, dwTimeout);
	return result;
}

DWORD WINAPI Random()
{
	int result = rand();
	return result;
}

HLOCAL WINAPI LocalAlloc_WCECL(
	UINT fuFlags,
	UINT cbBytes)
{
	auto result = ::LocalAlloc(fuFlags, cbBytes);
	return result;
}

HINSTANCE WINAPI LoadLibraryW_WCECL(LPCWSTR lpLibFileName)
{
	if (!lpLibFileName || !lpLibFileName[0])
		return NULL;

	// If a bundled WinCE ARMv4/ARMv4I DLL exists at the resolved path, patch it into
	// the per-process shadow cache so ARMNT ntdll can load it natively.
	std::wstring resolved = WceResolveExistingFile(lpLibFileName, L".dll");
	if (!resolved.empty() && WceIsWinCePeFile(resolved.c_str()))
	{
		std::wstring shadowPath;
		if (WcePatchWinCeDllToCache(resolved.c_str(), shadowPath))
		{
			HMODULE hMod = ::LoadLibraryExW(shadowPath.c_str(), NULL, LOAD_WITH_ALTERED_SEARCH_PATH);
			if (!hMod)
				hMod = ::LoadLibraryW(shadowPath.c_str());
			if (hMod)
			{
				WceRegisterLoadedWinCeDll(hMod, resolved);
				return hMod;
			}
		}
	}

	std::wstring translated = WceTranslatePath(lpLibFileName);
	HMODULE hMod = ::LoadLibraryW(translated.empty() ? lpLibFileName : translated.c_str());
	if (!hMod && !resolved.empty() && resolved != translated)
		hMod = ::LoadLibraryW(resolved.c_str());
	return hMod;
}

BOOL WINAPI TerminateProcess_WCECL(
	HANDLE hProcess,
	DWORD uExitCode)
{
	return ::TerminateProcess(NormalizeWceProcessHandle(hProcess), uExitCode);
}

int WINAPI MulDiv_WCECL(int nNumber, int nNumerator, int nDenominator)
{
	return ::MulDiv(nNumber, nNumerator, nDenominator);
}

ATOM WINAPI GlobalAddAtomW_WCECL(LPCWSTR lpString)
{
	return GlobalAddAtomW(lpString);
}

void WINAPI DeleteCriticalSection_WCECL(LPCRITICAL_SECTION pCriticalSection)
{
	DeleteCriticalSection(pCriticalSection);
}

void WINAPI EnterCriticalSection_WCECL(LPCRITICAL_SECTION pCriticalSection)
{
	EnterCriticalSection(pCriticalSection);
}

void WINAPI LeaveCriticalSection_WCECL(LPCRITICAL_SECTION pCriticalSection)
{
	LeaveCriticalSection(pCriticalSection);
}

void WINAPI InitializeCriticalSection_WCECL(LPCRITICAL_SECTION pCriticalSection)
{
	InitializeCriticalSection(pCriticalSection);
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

HANDLE WINAPI GetProcessHeap_WCECL()
{
	return GetProcessHeap();
}

int WINAPI HeapFree_WCECL(HANDLE hHeap, DWORD dwFlags, LPVOID lpMem)
{
	return HeapFree(hHeap, dwFlags, lpMem);
}
// Stubs

