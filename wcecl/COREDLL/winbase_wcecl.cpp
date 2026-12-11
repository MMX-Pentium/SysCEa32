// winbase_wcecl.cpp : process, system, memory, time and miscellaneous APIs
#include "winbase_internal.h"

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

BOOL WINAPI CeGenRandom_WCECL(DWORD dwLen, BYTE* pbBuffer)
{
	if (pbBuffer == NULL) {
		return FALSE; // Fail if the buffer is not allocated
	}
	if (dwLen == 0) {
		return TRUE;
	}

	// #16: Fill directly from the host CSPRNG. The previous srand(time)/rand()
	// implementation was predictable and also reseeded the guest's process-wide
	// CRT rand() state on every call.
	NTSTATUS status = ::BCryptGenRandom(NULL, pbBuffer, dwLen,
		BCRYPT_USE_SYSTEM_PREFERRED_RNG);
	if (status != 0) {
		::SetLastError(ERROR_GEN_FAILURE);
		return FALSE;
	}
	return TRUE; // Success
}

extern "C" BOOL WceMsgQueueCloseIfOwned(HANDLE h);

BOOL WINAPI CloseHandle_WCECL(
	HANDLE hObject)
{
	// WinCE GetCurrentThread()=0x41 and GetCurrentProcess()=0x42 pseudo-handles:
	// NT masks low 2 handle bits so passing them to ::CloseHandle would close real handle 0x40.
	if (hObject == (HANDLE)0x41 || hObject == (HANDLE)0x42)
		return TRUE;
	if (WceVfsIsFindHandle(hObject))
	{
		SetLastError(ERROR_INVALID_HANDLE);
		return FALSE;
	}
	if (WceMsgQueueCloseIfOwned(hObject))
		return TRUE;
	auto result = ::CloseHandle(hObject);
	return result;
}

DWORD WINAPI GetTickCount_WCECL()
{
	auto result = GetTickCount();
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
	const HANDLE normalized = NormalizeWceProcessHandle(hProcess);
	const bool targetsCurrentProcess =
		hProcess == NULL ||
		hProcess == ::GetCurrentProcess() ||
		hProcess == reinterpret_cast<HANDLE>(static_cast<ULONG_PTR>(0x42)) ||
		normalized == ::GetCurrentProcess();

	// WinCE process heaps were executable, but Windows on ARM keeps private
	// pages PAGE_READWRITE (DEP). ATL/WTL apps (e.g. MDict.exe) build a
	// CWndProcThunk on the heap and only call FlushInstructionCache before
	// jumping to it, so promote the matching pages to executable here.
	if (targetsCurrentProcess &&
		lpBaseAddress != NULL &&
		dwSize > 0 &&
		dwSize <= 1024u * 1024u)
	{
		const DWORD savedError = ::GetLastError();

		// Never mark stack pages executable: locate the current thread's
		// stack reservation (lowest allocation base through StackBase).
		ULONG_PTR stackAllocationBase = 0;
		ULONG_PTR stackLow = 0;
		ULONG_PTR stackHigh = 0;
		NT_TIB* tib = reinterpret_cast<NT_TIB*>(NtCurrentTeb());
		if (tib != NULL && tib->StackBase != NULL && tib->StackLimit != NULL)
		{
			stackLow = reinterpret_cast<ULONG_PTR>(tib->StackLimit);
			stackHigh = reinterpret_cast<ULONG_PTR>(tib->StackBase);
			MEMORY_BASIC_INFORMATION stackMbi = { };
			if (::VirtualQuery(tib->StackLimit, &stackMbi, sizeof(stackMbi)) != 0 &&
				stackMbi.AllocationBase != NULL)
			{
				stackAllocationBase = reinterpret_cast<ULONG_PTR>(stackMbi.AllocationBase);
				if (stackAllocationBase < stackLow)
					stackLow = stackAllocationBase;
			}
		}

		const ULONG_PTR pageSize = 0x1000u;
		const ULONG_PTR base = reinterpret_cast<ULONG_PTR>(lpBaseAddress);
		const ULONG_PTR size = static_cast<ULONG_PTR>(dwSize);
		const ULONG_PTR maxAddress = ~static_cast<ULONG_PTR>(0);
		const ULONG_PTR end = (base > maxAddress - size) ? maxAddress : base + size;
		ULONG_PTR address = base & ~(pageSize - 1);
		while (address < end)
		{
			MEMORY_BASIC_INFORMATION mbi = { };
			if (::VirtualQuery(reinterpret_cast<LPCVOID>(address), &mbi, sizeof(mbi)) == 0)
			{
				if (address > maxAddress - pageSize)
					break;
				address += pageSize;
				continue;
			}

			const ULONG_PTR regionBase = reinterpret_cast<ULONG_PTR>(mbi.BaseAddress);
			const ULONG_PTR regionEnd =
				(regionBase > maxAddress - mbi.RegionSize) ? maxAddress : regionBase + mbi.RegionSize;
			const ULONG_PTR chunkEnd = (regionEnd < end) ? regionEnd : end;
			if (chunkEnd <= address)
			{
				// Defensive: never spin on a bogus region size.
				if (address > maxAddress - pageSize)
					break;
				address += pageSize;
				continue;
			}

			const bool inStack =
				(stackAllocationBase != 0 &&
				 reinterpret_cast<ULONG_PTR>(mbi.AllocationBase) == stackAllocationBase) ||
				(stackHigh > stackLow && address < stackHigh && chunkEnd > stackLow);
			if (!inStack &&
				mbi.State == MEM_COMMIT &&
				mbi.Type == MEM_PRIVATE &&
				(mbi.Protect & 0xFFu) == PAGE_READWRITE &&
				(mbi.Protect & PAGE_GUARD) == 0)
			{
				DWORD oldProtect = 0;
				::VirtualProtect(
					reinterpret_cast<LPVOID>(address),
					chunkEnd - address,
					PAGE_EXECUTE_READWRITE,
					&oldProtect);
			}

			address = chunkEnd;
		}

		::SetLastError(savedError);
	}

	return ::FlushInstructionCache(normalized, lpBaseAddress, dwSize);
}

HANDLE WINAPI OpenProcess_WCECL(
	DWORD fdwAccess,
	BOOL fInherit,
	DWORD IDProcess)
{
	auto result = OpenProcess(fdwAccess, fInherit, IDProcess);
	return result;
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

typedef struct tagWCE_STORE_INFORMATION {
	DWORD dwStoreSize;
	DWORD dwFreeSize;
} WCE_STORE_INFORMATION, *LPWCE_STORE_INFORMATION;

BOOL WINAPI GetStoreInformation_WCECL(LPWCE_STORE_INFORMATION lpsi)
{
	if (!lpsi)
	{
		SetLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	const std::wstring& rootDir = WceGetVirtualRootDir();
	ULARGE_INTEGER avail = {}, total = {};
	BOOL ok = ::GetDiskFreeSpaceExW(rootDir.empty() ? NULL : rootDir.c_str(), &avail, &total, NULL);
	if (!ok && rootDir.size() >= 2 && rootDir[1] == L':')
	{
		WCHAR volRoot[4] = { rootDir[0], L':', L'\\', L'\0' };
		ok = ::GetDiskFreeSpaceExW(volRoot, &avail, &total, NULL);
	}
	if (!ok)
		return FALSE;
	const ULONGLONG kMax32 = 0x7FFFFFFFull;
	lpsi->dwStoreSize = static_cast<DWORD>(total.QuadPart > kMax32 ? kMax32 : total.QuadPart);
	lpsi->dwFreeSize  = static_cast<DWORD>(avail.QuadPart > kMax32 ? kMax32 : avail.QuadPart);
	return TRUE;
}

BOOL WINAPI FileTimeToSystemTime_WCECL(const FILETIME* lpft, LPSYSTEMTIME lpst)
{
	auto result = FileTimeToSystemTime(lpft, lpst);
	return result;
}

BOOL WINAPI SetLocalTime_WCECL(CONST SYSTEMTIME* lpSystemTime)
{
	auto result = SetLocalTime(lpSystemTime);
	return result;
}

VOID WINAPI GetLocalTime_WCECL(LPSYSTEMTIME lpSystemTime)
{
	GetLocalTime(lpSystemTime);
}

HLOCAL WINAPI LocalReAlloc_WCECL(
	HLOCAL hMem,
	UINT cbBytes,
	UINT fuFlags)
{
	// WinCE LocalAlloc blocks are always fixed pointers; desktop LocalReAlloc needs
	// LMEM_MOVEABLE to relocate a fixed block and ignores unsupported WinCE flags.
	// LMEM_ZEROINIT is forced so grown memory reads as zeros like CE heap pages.
	UINT desktopFlags = (fuFlags & LMEM_MOVEABLE) | LMEM_ZEROINIT;
	return ::LocalReAlloc(hMem, cbBytes, desktopFlags);
}

static INIT_ONCE g_wceCmdLineOnce = INIT_ONCE_STATIC_INIT;
static std::wstring g_wceCmdLineCache;

static BOOL CALLBACK InitWceCmdLineOnce(PINIT_ONCE, PVOID, PVOID*)
{
	const std::wstring& targetPath = WceGetTargetExePath();
	LPCWSTR raw = ::GetCommandLineW();
	if (!targetPath.empty() && raw)
	{
		// Skip argv[0] (pelauncher_stub.exe) and substitute the WinCE exe path only
		// (preserving arguments intact; never treat entire command line as one path).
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
		std::wstring exeDisplay = WceHostToVfs(targetPath, false);
		g_wceCmdLineCache = L"\"" + exeDisplay + L"\"";
		if (*p)
			g_wceCmdLineCache.append(p);
	}
	else if (raw)
	{
		g_wceCmdLineCache = raw;
	}
	return TRUE;
}

LPWSTR WINAPI GetCommandLineW_WCECL()
{
	InitOnceExecuteOnce(&g_wceCmdLineOnce, InitWceCmdLineOnce, NULL, NULL);
	return g_wceCmdLineCache.empty() ? ::GetCommandLineW() : const_cast<LPWSTR>(g_wceCmdLineCache.c_str());
}

BOOL WINAPI VirtualFree_WCECL(
	LPVOID lpAddress,
	DWORD dwSize,
	DWORD dwFreeType)
{
	auto result = VirtualFree(lpAddress, dwSize, dwFreeType);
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
	// WinCE has no moveable heap handles (LocalLock is a no-op macro); passing
	// LMEM_MOVEABLE to desktop LocalAlloc returns a handle-table entry instead of
	// a direct pointer and crashes WinCE code. Always allocate LMEM_FIXED.
	// LMEM_ZEROINIT is forced: CE heap pages start zero-filled and CE apps
	// implicitly rely on zeroed allocations.
	(void)fuFlags;
	return ::LocalAlloc(LMEM_ZEROINIT, cbBytes);
}

// HEAP_ZERO_MEMORY is forced for the same CE zero-filled heap reason as
// LocalAlloc above.
LPVOID WINAPI HeapAlloc_WCECL(
	HANDLE hHeap,
	DWORD dwFlags,
	SIZE_T dwBytes)
{
	return ::HeapAlloc(hHeap, dwFlags | HEAP_ZERO_MEMORY, dwBytes);
}

LPVOID WINAPI HeapReAlloc_WCECL(
	HANDLE hHeap,
	DWORD dwFlags,
	LPVOID lpMem,
	SIZE_T dwBytes)
{
	return ::HeapReAlloc(hHeap, dwFlags | HEAP_ZERO_MEMORY, lpMem, dwBytes);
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

HANDLE WINAPI GetProcessHeap_WCECL()
{
	return GetProcessHeap();
}

int WINAPI HeapFree_WCECL(HANDLE hHeap, DWORD dwFlags, LPVOID lpMem)
{
	return HeapFree(hHeap, dwFlags, lpMem);
}

// Issue #62: Return configurable WinCE OS version (default CE 6.0.0, platformId=3).
extern "C" BOOL WINAPI GetVersionExW_WCECL(LPOSVERSIONINFOW lpVersionInfo)
{
	if (!lpVersionInfo)
	{
		::SetLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	const DWORD structSize = lpVersionInfo->dwOSVersionInfoSize;
	if (structSize != sizeof(OSVERSIONINFOW) && structSize != sizeof(OSVERSIONINFOEXW))
	{
		::SetLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}

	const DWORD savedErr = ::GetLastError();
	const WceOsVersion& ver = WceGetOsVersion();

	lpVersionInfo->dwMajorVersion = ver.majorVersion;
	lpVersionInfo->dwMinorVersion = ver.minorVersion;
	lpVersionInfo->dwBuildNumber = ver.buildNumber;
	lpVersionInfo->dwPlatformId = ver.platformId;

	memset(lpVersionInfo->szCSDVersion, 0, sizeof(lpVersionInfo->szCSDVersion));
	if (ver.csdVersion && ver.csdVersion[0] != L'\0')
	{
		constexpr size_t kMaxChars = _countof(lpVersionInfo->szCSDVersion) - 1;
		size_t copyLen = wcsnlen(ver.csdVersion, kMaxChars);
		if (copyLen > 0)
			memcpy(lpVersionInfo->szCSDVersion, ver.csdVersion, copyLen * sizeof(WCHAR));
		lpVersionInfo->szCSDVersion[copyLen] = L'\0';
	}

	if (structSize == sizeof(OSVERSIONINFOEXW))
	{
		LPOSVERSIONINFOEXW lpEx = reinterpret_cast<LPOSVERSIONINFOEXW>(lpVersionInfo);
		lpEx->wServicePackMajor = 0;
		lpEx->wServicePackMinor = 0;
		lpEx->wSuiteMask = 0;
		lpEx->wProductType = 0;
		lpEx->wReserved = 0;
	}

	::SetLastError(savedErr);
	return TRUE;
}
// Stubs
