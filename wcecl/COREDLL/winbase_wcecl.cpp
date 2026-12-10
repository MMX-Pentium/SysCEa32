// winbase_wcecl.cpp : wce/winbase.h functions
#include "stdafx.h"
#include "a32_veh_wcecl.h"
#include "wce_device_config.h"
#include "wce_path.h"
#include "wce_vfs.h"
#include <bcrypt.h>
#include <cstdint>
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

static inline HANDLE NormalizeWceWaitHandle(HANDLE h)
{
	if (h == (HANDLE)0x41)
		return ::GetCurrentThread();
	if (h == (HANDLE)0x42)
		return ::GetCurrentProcess();
	return h;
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

// Verify that [base + offset, base + offset + size) is committed and
// readable, walking region boundaries. Used before dereferencing any part
// of a caller-supplied image base, so a bogus HINSTANCE yields a clean
// failure instead of a fault.
static bool WceMappedRangeReadable(const BYTE* base, DWORD offset, DWORD size)
{
	// All arithmetic in uintptr_t with overflow checks before each
	// addition: on the 32-bit ARMNT address space, base + offset or
	// start + size wrapping past the top would otherwise produce
	// end < start and skip the validation loop entirely.
	const uintptr_t baseAddr = reinterpret_cast<uintptr_t>(base);
	if (offset > UINTPTR_MAX - baseAddr)
		return false;
	const uintptr_t start = baseAddr + offset;
	if (size > UINTPTR_MAX - start)
		return false;
	const uintptr_t end = start + size;
	uintptr_t cur = start;
	while (cur < end)
	{
		MEMORY_BASIC_INFORMATION mbi = {};
		if (::VirtualQuery(reinterpret_cast<const void*>(cur), &mbi, sizeof(mbi)) == 0 ||
			mbi.State != MEM_COMMIT || (mbi.Protect & PAGE_GUARD) != 0)
			return false;
		const DWORD protect = mbi.Protect & 0xFF;
		if (protect != PAGE_READONLY && protect != PAGE_READWRITE &&
			protect != PAGE_WRITECOPY && protect != PAGE_EXECUTE_READ &&
			protect != PAGE_EXECUTE_READWRITE && protect != PAGE_EXECUTE_WRITECOPY)
			return false;
		if (mbi.RegionSize == 0)
			return false;
		// Bytes this region covers from cur onward. Comparing against the
		// remaining length (instead of computing a region-end pointer)
		// keeps a region that runs to the top of the address space from
		// wrapping; cur only advances within the validated range.
		const uintptr_t regionBase = reinterpret_cast<uintptr_t>(mbi.BaseAddress);
		if (regionBase > cur || cur - regionBase >= mbi.RegionSize)
			return false;
		const uintptr_t covered = mbi.RegionSize - (cur - regionBase);
		if (covered >= end - cur)
			return true;
		cur += covered;
	}
	return true;
}

// Locate a string-table entry inside a PE image mapped in this process.
// The PELauncher maps the WinCE guest EXE manually and rewrites
// PEB->ImageBaseAddress to its base, so the host ::LoadStringW can read
// the guest's resources in buffer modes -- but it neither implements the
// WinCE LoadStringW(..., NULL, 0) pointer-return semantics nor strips
// the rc -n terminator NUL from the counted length. This parser serves
// the modes the host cannot. Every offset is bounds-checked (with
// overflow-safe comparisons) and every range read is verified
// committed/readable first, so a bogus handle simply yields nullptr
// instead of a fault.
static const WCHAR* WceFindStringInMappedImage(const BYTE* base, UINT uID, size_t* outLen)
{
	*outLen = 0;
	if (!WceMappedRangeReadable(base, 0, sizeof(IMAGE_DOS_HEADER)))
		return nullptr;
	const IMAGE_DOS_HEADER* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
	if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0 || dos->e_lfanew > 0x1000)
		return nullptr;
	if (!WceMappedRangeReadable(base, (DWORD)dos->e_lfanew, sizeof(IMAGE_NT_HEADERS32)))
		return nullptr;
	const IMAGE_NT_HEADERS32* nt =
		reinterpret_cast<const IMAGE_NT_HEADERS32*>(base + dos->e_lfanew);
	if (nt->Signature != IMAGE_NT_SIGNATURE ||
		nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR32_MAGIC ||
		nt->FileHeader.SizeOfOptionalHeader < sizeof(IMAGE_OPTIONAL_HEADER32) ||
		nt->OptionalHeader.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_RESOURCE)
		return nullptr;
	const DWORD imageSize = nt->OptionalHeader.SizeOfImage;
	const IMAGE_DATA_DIRECTORY& resDir =
		nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE];
	if (resDir.VirtualAddress == 0 || resDir.Size < sizeof(IMAGE_RESOURCE_DIRECTORY) ||
		resDir.VirtualAddress > imageSize || resDir.Size > imageSize - resDir.VirtualAddress)
		return nullptr;
	if (!WceMappedRangeReadable(base, resDir.VirtualAddress, resDir.Size))
		return nullptr;
	const BYTE* resBase = base + resDir.VirtualAddress;
	const DWORD resSize = resDir.Size;

	// One directory level lookup by numeric ID (string-named entries are
	// skipped). On success, outOffset is the entry offset with the
	// DataIsDirectory bit masked off, and outIsDir reports that bit.
	auto findEntry = [&](DWORD dirOffset, DWORD id, bool* outIsDir, DWORD* outOffset) -> bool
	{
		if (dirOffset > resSize ||
			resSize - dirOffset < sizeof(IMAGE_RESOURCE_DIRECTORY))
			return false;
		const IMAGE_RESOURCE_DIRECTORY* dir =
			reinterpret_cast<const IMAGE_RESOURCE_DIRECTORY*>(resBase + dirOffset);
		const DWORD count = (DWORD)dir->NumberOfNamedEntries + dir->NumberOfIdEntries;
		if (count > 0x1000 ||
			count * sizeof(IMAGE_RESOURCE_DIRECTORY_ENTRY) >
				resSize - dirOffset - sizeof(IMAGE_RESOURCE_DIRECTORY))
			return false;
		const IMAGE_RESOURCE_DIRECTORY_ENTRY* entries =
			reinterpret_cast<const IMAGE_RESOURCE_DIRECTORY_ENTRY*>(dir + 1);
		for (DWORD i = 0; i < count; ++i)
		{
			const DWORD nameDw = entries[i].Name;
			if ((nameDw & IMAGE_RESOURCE_NAME_IS_STRING) == 0 &&
				(nameDw & 0xFFFF) == id)
			{
				const DWORD offDw = entries[i].OffsetToData;
				*outIsDir = (offDw & IMAGE_RESOURCE_DATA_IS_DIRECTORY) != 0;
				*outOffset = offDw & 0x7FFFFFFF;
				return true;
			}
		}
		return false;
	};

	bool isDir = false;
	DWORD blockDir = 0, langDir = 0;
	// RT_STRING blocks hold 16 consecutive string IDs: block (uID / 16) + 1.
	if (!findEntry(0, 6 /*RT_STRING*/, &isDir, &blockDir) || !isDir)
		return nullptr;
	if (!findEntry(blockDir, (uID >> 4) + 1, &isDir, &langDir) || !isDir)
		return nullptr;

	// Language level: the entries here point at data, not directories.
	// Prefer the user default language, then the same primary language,
	// then neutral, then the first entry (CE string tables normally carry
	// a single language).
	if (langDir > resSize ||
		resSize - langDir < sizeof(IMAGE_RESOURCE_DIRECTORY))
		return nullptr;
	const IMAGE_RESOURCE_DIRECTORY* langDirPtr =
		reinterpret_cast<const IMAGE_RESOURCE_DIRECTORY*>(resBase + langDir);
	const DWORD langCount =
		(DWORD)langDirPtr->NumberOfNamedEntries + langDirPtr->NumberOfIdEntries;
	if (langCount == 0 || langCount > 0x1000 ||
		langCount * sizeof(IMAGE_RESOURCE_DIRECTORY_ENTRY) >
			resSize - langDir - sizeof(IMAGE_RESOURCE_DIRECTORY))
		return nullptr;
	const IMAGE_RESOURCE_DIRECTORY_ENTRY* langEntries =
		reinterpret_cast<const IMAGE_RESOURCE_DIRECTORY_ENTRY*>(langDirPtr + 1);
	const DWORD preferred = (DWORD)::GetUserDefaultLangID();
	DWORD chosen = 0;
	int chosenRank = 4;
	for (DWORD i = 0; i < langCount; ++i)
	{
		const DWORD nameDw = langEntries[i].Name;
		const DWORD offDw = langEntries[i].OffsetToData;
		if ((nameDw & IMAGE_RESOURCE_NAME_IS_STRING) != 0 ||
			(offDw & IMAGE_RESOURCE_DATA_IS_DIRECTORY) != 0)
			continue;
		const DWORD lang = nameDw & 0xFFFF;
		int rank = 3;
		if (lang == preferred)
			rank = 0;
		else if (PRIMARYLANGID(lang) == PRIMARYLANGID(preferred))
			rank = 1;
		else if (lang == 0)
			rank = 2;
		if (rank < chosenRank)
		{
			chosenRank = rank;
			chosen = offDw & 0x7FFFFFFF;
			if (rank == 0)
				break;
		}
	}
	if (chosenRank == 4)
		return nullptr;
	if (chosen > resSize ||
		resSize - chosen < sizeof(IMAGE_RESOURCE_DATA_ENTRY))
		return nullptr;
	const IMAGE_RESOURCE_DATA_ENTRY* dataEntry =
		reinterpret_cast<const IMAGE_RESOURCE_DATA_ENTRY*>(resBase + chosen);
	if (dataEntry->OffsetToData > imageSize ||
		dataEntry->Size > imageSize - dataEntry->OffsetToData ||
		!WceMappedRangeReadable(base, dataEntry->OffsetToData, dataEntry->Size))
		return nullptr;
	const BYTE* block = base + dataEntry->OffsetToData;
	const DWORD blockSize = dataEntry->Size;

	// Each string in the block is a WORD character count followed by that
	// many WCHARs (not NUL-terminated). Walk to the requested index.
	const UINT index = uID & 0xF;
	DWORD offset = 0;
	for (UINT i = 0; i <= index; ++i)
	{
		if (offset > blockSize || blockSize - offset < sizeof(WORD))
			return nullptr;
		WORD chars = 0;
		memcpy(&chars, block + offset, sizeof(WORD));
		offset += sizeof(WORD);
		if ((DWORD)chars * sizeof(WCHAR) > blockSize - offset)
			return nullptr;
		if (i == index)
		{
			// rc -n string tables (required by apps that use the
			// LoadStringW(..., NULL, 0) pointer as a NUL-terminated
			// string) count the terminating NUL in the WORD length; the
			// effective length excludes it. A zero effective length is
			// an undefined ID slot in the block: report not-found so
			// the caller sees 0, not an empty string.
			const WCHAR* str = reinterpret_cast<const WCHAR*>(block + offset);
			size_t effective = chars;
			if (effective != 0 && str[effective - 1] == L'\0')
				--effective;
			if (effective == 0)
				return nullptr;
			*outLen = effective;
			return str;
		}
		offset += (DWORD)chars * sizeof(WCHAR);
	}
	return nullptr;
}

int WINAPI LoadStringW_WCECL(
	HINSTANCE hInstance,
	UINT uID,
	LPWSTR lpBuffer,
	int nBufferMax)
{
	const DWORD savedErr = ::GetLastError();

	// Validate arguments and the handle before the host call:
	// LdrFindResource dereferences the image base directly, so a bogus
	// HINSTANCE would fault inside ::LoadStringW. The low 2 bits are
	// masked for datafile-mapping handles.
	if ((lpBuffer == NULL && nBufferMax != 0) || nBufferMax < 0)
	{
		::SetLastError(ERROR_INVALID_PARAMETER);
		return 0;
	}
	if (hInstance != NULL &&
		!WceMappedRangeReadable(
			reinterpret_cast<const BYTE*>((uintptr_t)hInstance & ~(uintptr_t)3),
			0, sizeof(IMAGE_DOS_HEADER)))
	{
		::SetLastError(ERROR_INVALID_HANDLE);
		return 0;
	}

	// The host can read the guest EXE's resources (PEB image base points
	// at the guest), but it does not strip the rc -n terminator NUL from
	// the counted length. Correct a host result to the effective length;
	// a NUL-only empty slot then reports 0, as it must, instead of
	// falling through to another image's string.
	auto correctHostLength = [&](int hostResult) -> int
	{
		if (hostResult <= 0)
			return hostResult;
		// rc -n counts exactly one terminator NUL; strip at most one so
		// this matches the parser's effective-length definition.
		if (nBufferMax > 0)
		{
			if (lpBuffer[hostResult - 1] == L'\0')
				--hostResult;
		}
		else if (lpBuffer != NULL)
		{
			// Pointer-output mode: lpBuffer received the string pointer.
			const WCHAR* p = nullptr;
			memcpy(&p, lpBuffer, sizeof(p));
			if (p[hostResult - 1] == L'\0')
				--hostResult;
		}
		return hostResult;
	};

	int result = ::LoadStringW(hInstance, uID, lpBuffer, nBufferMax);
	if (result > 0)
		return correctHostLength(result);

	// Host failure: parse the mapped image directly (see
	// WceFindStringInMappedImage). This is the path that serves the
	// WinCE LoadStringW(..., NULL, 0) pointer-return semantics. A NULL
	// hInstance means the guest EXE itself.
	HINSTANCE targetInst = hInstance ? hInstance : ::GetModuleHandleW(NULL);
	size_t len = 0;
	const WCHAR* str = WceFindStringInMappedImage(
		reinterpret_cast<const BYTE*>((uintptr_t)targetInst & ~(uintptr_t)3),
		uID, &len);
	if (str)
	{
		// Restore caller's LastError so the failed desktop ::LoadStringW's
		// ERROR_INVALID_PARAMETER (87) does not leak out on direct-pointer
		// or buffered fallback success.
		::SetLastError(savedErr);
		if (lpBuffer == NULL)
		{
			// WinCE semantics CE apps rely on (e.g. ImgVuePT):
			// LoadStringW(..., NULL, 0) returns a pointer to the
			// string inside the resource section, used directly
			// as an LPCWSTR. Return str as-is so that
			// ((const WORD*)str)[-1] length reads keep working.
			return (int)(INT_PTR)str;
		}
		if (nBufferMax == 0)
		{
			// Win32/MFC/ATL pointer-output mode:
			// LoadStringW(h, id, (LPWSTR)&p, 0) writes the string
			// pointer through lpBuffer and returns its length.
			memcpy(lpBuffer, &str, sizeof(str));
			return (int)len;
		}
		size_t copy = len;
		if (copy > (size_t)(nBufferMax - 1))
			copy = (size_t)(nBufferMax - 1);
		memcpy(lpBuffer, str, copy * sizeof(WCHAR));
		lpBuffer[copy] = L'\0';
		return (int)copy;
	}
	HMODULE hSelf = ::GetModuleHandleW(NULL);
	if (hInstance != NULL && hInstance != hSelf)
	{
		result = correctHostLength(::LoadStringW(hSelf, uID, lpBuffer, nBufferMax));
		if (result > 0)
			::SetLastError(savedErr);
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
	auto result = ::FreeLibrary(hLibModule);
	if (result && hLibModule)
	{
		// #12: If this was the last reference and the module actually
		// unloaded, drop the HMODULE -> original WinCE DLL path registration.
		// Otherwise a different DLL later loaded at the same base address
		// would be reported with the stale original path. When references
		// remain, the module is still loaded and the registration must stay.
		std::wstring origPath;
		if (WceLookupLoadedWinCeDllPath(hLibModule, origPath))
		{
			HMODULE hStillLoaded = NULL;
			BOOL stillLoaded = ::GetModuleHandleExW(
				GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
				GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
				reinterpret_cast<LPCWSTR>(hLibModule), &hStillLoaded);
			if (!stillLoaded)
				WceUnregisterLoadedWinCeDll(hLibModule);
		}
	}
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
	// WinCE SetThreadPriority uses the 0..7 THREAD_PRIORITY_* scale (not 0..255 CeSetThreadPriority).
	int win32Prio;
	switch (nPriority)
	{
	case 0: // THREAD_PRIORITY_TIME_CRITICAL
		win32Prio = THREAD_PRIORITY_TIME_CRITICAL;
		break;
	case 1: // THREAD_PRIORITY_HIGHEST
		win32Prio = THREAD_PRIORITY_HIGHEST;
		break;
	case 2: // THREAD_PRIORITY_ABOVE_NORMAL
		win32Prio = THREAD_PRIORITY_ABOVE_NORMAL;
		break;
	case 3: // THREAD_PRIORITY_NORMAL
		win32Prio = THREAD_PRIORITY_NORMAL;
		break;
	case 4: // THREAD_PRIORITY_BELOW_NORMAL
		win32Prio = THREAD_PRIORITY_BELOW_NORMAL;
		break;
	case 5: // THREAD_PRIORITY_LOWEST
	case 6: // THREAD_PRIORITY_ABOVE_IDLE
		win32Prio = THREAD_PRIORITY_LOWEST;
		break;
	case 7: // THREAD_PRIORITY_IDLE
		win32Prio = THREAD_PRIORITY_IDLE;
		break;
	default:
		SetLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	return ::SetThreadPriority(NormalizeWceThreadHandle(hThread), win32Prio);
}

int WINAPI GetThreadPriority_WCECL(HANDLE hThread)
{
	int p = ::GetThreadPriority(NormalizeWceThreadHandle(hThread));
	if (p == THREAD_PRIORITY_ERROR_RETURN)
		return THREAD_PRIORITY_ERROR_RETURN;
	if (p >= THREAD_PRIORITY_TIME_CRITICAL)
		return 0;
	if (p >= THREAD_PRIORITY_HIGHEST)
		return 1;
	if (p >= THREAD_PRIORITY_ABOVE_NORMAL)
		return 2;
	if (p == THREAD_PRIORITY_NORMAL)
		return 3;
	if (p == THREAD_PRIORITY_BELOW_NORMAL)
		return 4;
	if (p == THREAD_PRIORITY_LOWEST)
		return 5;
	if (p <= THREAD_PRIORITY_IDLE)
		return 7;
	return (p > THREAD_PRIORITY_NORMAL) ? 2 : 5;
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

BOOL WINAPI SetLocalTime_WCECL(CONST SYSTEMTIME* lpSystemTime)
{
	auto result = SetLocalTime(lpSystemTime);
	return result;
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

VOID WINAPI GetLocalTime_WCECL(LPSYSTEMTIME lpSystemTime)
{
	GetLocalTime(lpSystemTime);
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
			return CopyModulePathOut(WceHostToVfs(targetPath, false), lpFilename, nSize);
	}
	else
	{
		std::wstring origDll;
		if (WceLookupLoadedWinCeDllPath(hModule, origDll))
			return CopyModulePathOut(WceHostToVfs(origDll, false), lpFilename, nSize);

		WCHAR hostPath[MAX_PATH] = { };
		DWORD got = ::GetModuleFileNameW(hModule, hostPath, MAX_PATH);
		if (got > 0 && got < MAX_PATH)
		{
			std::wstring hp(hostPath, got);
			if (WceMapShadowPathToOriginal(hp, origDll))
				return CopyModulePathOut(WceHostToVfs(origDll, false), lpFilename, nSize);
			return CopyModulePathOut(WceHostToVfs(hp, false), lpFilename, nSize);
		}
	}
	WCHAR fallback[MAX_PATH] = { };
	DWORD got = ::GetModuleFileNameW(hModule, fallback, MAX_PATH);
	if (got > 0 && got < MAX_PATH)
		return CopyModulePathOut(WceHostToVfs(std::wstring(fallback, got), false), lpFilename, nSize);
	return got;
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

static LPCWSTR ExtractModuleBaseName(LPCWSTR path)
{
	LPCWSTR slash1 = wcsrchr(path, L'\\');
	LPCWSTR slash2 = wcsrchr(path, L'/');
	LPCWSTR base = path;
	if (slash1 && slash1 + 1 > base) base = slash1 + 1;
	if (slash2 && slash2 + 1 > base) base = slash2 + 1;
	return base;
}

static HMODULE LoadBuiltInShimDll(LPCWSTR lpLibFileName, HANDLE hFile, DWORD dwFlags, bool useEx)
{
	std::wstring targetShimBase = WceNormalizeBuiltInShimName(lpLibFileName);
	HMODULE hCore = ::GetModuleHandleW(L"COREDLL.dll");
	if (hCore)
	{
		WCHAR corePath[MAX_PATH] = {};
		DWORD n = ::GetModuleFileNameW(hCore, corePath, MAX_PATH);
		if (n > 0 && n < MAX_PATH)
		{
			WCHAR* slash1 = wcsrchr(corePath, L'\\');
			WCHAR* slash2 = wcsrchr(corePath, L'/');
			WCHAR* slash = (slash2 && (!slash1 || slash2 > slash1)) ? slash2 : slash1;
			if (slash)
			{
				*(slash + 1) = L'\0';
				std::wstring shimPath = std::wstring(corePath) + targetShimBase;
				if (::GetFileAttributesW(shimPath.c_str()) != INVALID_FILE_ATTRIBUTES)
				{
					return useEx
						? ::LoadLibraryExW(shimPath.c_str(), hFile, dwFlags)
						: ::LoadLibraryW(shimPath.c_str());
				}
			}
		}
	}
	return useEx
		? ::LoadLibraryExW(targetShimBase.c_str(), hFile, dwFlags)
		: ::LoadLibraryW(targetShimBase.c_str());
}

HMODULE WINAPI GetModuleHandleW_WCECL(LPCWSTR lpModuleName)
{
	if (!lpModuleName || !lpModuleName[0])
		return ::GetModuleHandleW(NULL);

	LPCWSTR base = ExtractModuleBaseName(lpModuleName);

	// 1. Built-in WCECL ARMNT runtime shims always resolve by canonical basename
	//    (redirecting colliding WinCE names to WCECL shim names).
	if (WceIsBuiltInShimDll(lpModuleName))
	{
		std::wstring shimBase = WceNormalizeBuiltInShimName(lpModuleName);
		return ::GetModuleHandleW(shimBase.c_str());
	}

	const bool isBareName = (wcspbrk(lpModuleName, L"\\/:") == NULL);
	const bool baseHasDot = (wcschr(base, L'.') != NULL);

	bool vfsResolved = false;
	VfsResult vfs = {};
	std::wstring hostPath;
	auto ensureVfsResolved = [&]()
	{
		if (vfsResolved)
			return;
		vfsResolved = true;
		vfs = WceVfsResolve(lpModuleName, VfsIntent::Lookup);
		hostPath = vfs.hostPath;
		if (hostPath.empty())
			hostPath = WceTranslatePath(lpModuleName);
	};

	// 2. Match against target WinCE executable (full translated host path or bare filename).
	const std::wstring& targetExe = WceGetTargetExePath();
	if (!targetExe.empty())
	{
		LPCWSTR targetBase = ExtractModuleBaseName(targetExe.c_str());
		if (isBareName)
		{
			if (_wcsicmp(base, targetBase) == 0 ||
				(!baseHasDot && _wcsicmp((std::wstring(base) + L".exe").c_str(), targetBase) == 0))
				return ::GetModuleHandleW(NULL);
		}
		else
		{
			if (_wcsicmp(lpModuleName, targetExe.c_str()) == 0)
				return ::GetModuleHandleW(NULL);
			ensureVfsResolved();
			if ((!hostPath.empty() && _wcsicmp(hostPath.c_str(), targetExe.c_str()) == 0) ||
				(!baseHasDot && !hostPath.empty() &&
					_wcsicmp((hostPath + L".exe").c_str(), targetExe.c_str()) == 0))
				return ::GetModuleHandleW(NULL);
		}
	}

	// 3. Direct desktop lookup (also matches loaded shadow DLLs when queried by bare basename).
	HMODULE hDirect = ::GetModuleHandleW(lpModuleName);
	if (hDirect)
		return hDirect;
	DWORD modErr = ::GetLastError();

	// 4. VFS-resolved host path & WinCE shadow-cache mapping (verifies module is still loaded).
	ensureVfsResolved();
	auto tryHostCandidate = [](const std::wstring& hp) -> HMODULE
	{
		if (hp.empty())
			return NULL;
		std::wstring shadowPath;
		if (WceLookupShadowPathByOriginal(hp, shadowPath) && !shadowPath.empty())
		{
			HMODULE h = ::GetModuleHandleW(shadowPath.c_str());
			if (h)
				return h;
		}
		return ::GetModuleHandleW(hp.c_str());
	};

	if (!hostPath.empty())
	{
		HMODULE h = tryHostCandidate(hostPath);
		if (h)
			return h;
		if (!baseHasDot)
		{
			h = tryHostCandidate(hostPath + L".dll");
			if (h)
				return h;
		}
	}
	if (!vfs.lowerHostPath.empty() && vfs.lowerHostPath != hostPath)
	{
		HMODULE h = tryHostCandidate(vfs.lowerHostPath);
		if (h)
			return h;
		if (!baseHasDot)
		{
			h = tryHostCandidate(vfs.lowerHostPath + L".dll");
			if (h)
				return h;
		}
	}

	// 5. Fallback for explicit "\Windows\<dll>" (no deeper subdirectories).
	if ((_wcsnicmp(lpModuleName, L"\\Windows\\", 9) == 0 ||
		 _wcsnicmp(lpModuleName, L"/Windows/", 9) == 0) &&
		wcspbrk(lpModuleName + 9, L"\\/:") == NULL &&
		lpModuleName[9] != L'\0')
	{
		HMODULE h = ::GetModuleHandleW(base);
		if (h)
			return h;
		modErr = ::GetLastError();
	}

	::SetLastError(modErr ? modErr : ERROR_MOD_NOT_FOUND);
	return NULL;
}

FARPROC WINAPI GetProcAddressW_WCECL(
	HMODULE hModule,
	LPCWSTR lpProcName)
{
	if (!lpProcName)
	{
		::SetLastError(ERROR_INVALID_PARAMETER);
		return NULL;
	}
	// WinCE frequently resolves DLL exports by ordinal via MAKEINTRESOURCEW(ord).
	if (IS_INTRESOURCE(lpProcName))
	{
		FARPROC fp = ::GetProcAddress(hModule, reinterpret_cast<LPCSTR>(lpProcName));
		if (!fp)
		{
			WCHAR modName[MAX_PATH] = {};
			if (hModule) ::GetModuleFileNameW(hModule, modName, MAX_PATH);
			WCHAR msg[384] = {};
			swprintf_s(msg, _countof(msg), L"[WCE-GPA] NULL mod='%s' @%u\n",
				modName, static_cast<unsigned>(reinterpret_cast<ULONG_PTR>(lpProcName) & 0xFFFFu));
			::OutputDebugStringW(msg);
			::SetLastError(ERROR_INVALID_PARAMETER);
			return NULL;
		}
		return fp;
	}

	// Export names are almost always short pure-ASCII identifiers; convert those
	// into a stack buffer instead of allocating, and keep the exact CP_ACP
	// WideCharToMultiByte path (with identical error results) as the fallback.
	char asciiName[256];
	size_t asciiLen = 0;
	bool isAscii = true;
	for (; lpProcName[asciiLen] != L'\0'; ++asciiLen)
	{
		const WCHAR ch = lpProcName[asciiLen];
		if (ch > 0x7F || asciiLen >= sizeof(asciiName) - 1)
		{
			isAscii = false;
			break;
		}
		asciiName[asciiLen] = static_cast<char>(ch);
	}

	std::string narrow;
	const char* procName = NULL;
	if (isAscii)
	{
		asciiName[asciiLen] = '\0';
		procName = asciiName;
	}
	else
	{
		int needed = ::WideCharToMultiByte(CP_ACP, 0, lpProcName, -1, NULL, 0, NULL, NULL);
		if (needed <= 0)
		{
			::SetLastError(ERROR_INVALID_PARAMETER);
			return NULL;
		}
		narrow.assign(static_cast<size_t>(needed), '\0');
		if (::WideCharToMultiByte(CP_ACP, 0, lpProcName, -1, &narrow[0], needed, NULL, NULL) <= 0)
		{
			::SetLastError(ERROR_INVALID_PARAMETER);
			return NULL;
		}
		procName = narrow.c_str();
	}
	FARPROC fp = ::GetProcAddress(hModule, procName);
	if (!fp)
	{
		WCHAR modName[MAX_PATH] = {};
		if (hModule) ::GetModuleFileNameW(hModule, modName, MAX_PATH);
		WCHAR msg[384] = {};
		swprintf_s(msg, _countof(msg), L"[WCE-GPA] NULL mod='%s' proc='%s'\n", modName, lpProcName);
		::OutputDebugStringW(msg);
		::SetLastError(ERROR_INVALID_PARAMETER);
		return NULL;
	}
	return fp;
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
	// On WinCE, GetCurrentProcess() is pseudo-handle 0x42, NOT (HANDLE)-1.
	// Desktop ::WaitForSingleObject(INVALID_HANDLE_VALUE, ...) treats (HANDLE)-1
	// as the current process pseudo-handle (returning WAIT_TIMEOUT or deadlocking
	// on INFINITE) instead of failing with WAIT_FAILED / ERROR_INVALID_HANDLE.
	if (hHandle == INVALID_HANDLE_VALUE)
	{
		::SetLastError(ERROR_INVALID_HANDLE);
		return WAIT_FAILED;
	}
	auto result = ::WaitForSingleObject(NormalizeWceWaitHandle(hHandle), dwMilliseconds);
	return result;
}

DWORD WINAPI WaitForMultipleObjects_WCECL(
	DWORD cObjects,
	CONST HANDLE* lphObjects,
	BOOL fWaitAll,
	DWORD dwTimeout)
{
	if (cObjects > 0 && lphObjects != NULL && cObjects <= MAXIMUM_WAIT_OBJECTS)
	{
		// NtWaitForMultipleObjects rejects pseudo-handles (-1/-2); duplicate WinCE
		// 0x41/0x42 into real SYNCHRONIZE handles for the duration of the wait.
		HANDLE normalized[MAXIMUM_WAIT_OBJECTS];
		HANDLE toClose[MAXIMUM_WAIT_OBJECTS];
		DWORD closeCount = 0;
		for (DWORD i = 0; i < cObjects; ++i)
		{
			HANDLE h = lphObjects[i];
			if (h == (HANDLE)0x41 || h == (HANDLE)0x42)
			{
				HANDLE pseudo = (h == (HANDLE)0x41) ? ::GetCurrentThread() : ::GetCurrentProcess();
				HANDLE realH = NULL;
				if (::DuplicateHandle(::GetCurrentProcess(), pseudo, ::GetCurrentProcess(),
						&realH, SYNCHRONIZE, FALSE, 0) && realH)
				{
					normalized[i] = realH;
					toClose[closeCount++] = realH;
				}
				else
				{
					normalized[i] = pseudo;
				}
			}
			else
			{
				normalized[i] = h;
			}
		}
		DWORD res = ::WaitForMultipleObjects(cObjects, normalized, fWaitAll, dwTimeout);
		if (closeCount > 0)
		{
			DWORD savedErr = ::GetLastError();
			for (DWORD i = 0; i < closeCount; ++i)
				::CloseHandle(toClose[i]);
			::SetLastError(savedErr);
		}
		return res;
	}
	return ::WaitForMultipleObjects(cObjects, lphObjects, fWaitAll, dwTimeout);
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

static HMODULE LoadPatchedShadowDll(const std::wstring& shadowPath, HANDLE hFile, DWORD dwFlags, bool useEx)
{
	DWORD oldMode = 0;
	// Suppress loader error dialogs while probing patched WinCE DLLs.
	BOOL modeSet = ::SetThreadErrorMode(SEM_FAILCRITICALERRORS | SEM_NOOPENFILEERRORBOX, &oldMode);
	HMODULE hMod = ::LoadLibraryExW(shadowPath.c_str(), hFile, dwFlags | LOAD_WITH_ALTERED_SEARCH_PATH);
	DWORD lastErr = hMod ? ERROR_SUCCESS : ::GetLastError();
	if (!hMod && lastErr != ERROR_PROC_NOT_FOUND && lastErr != ERROR_INVALID_ORDINAL)
	{
		hMod = useEx ? ::LoadLibraryExW(shadowPath.c_str(), hFile, dwFlags)
			: ::LoadLibraryW(shadowPath.c_str());
		lastErr = ::GetLastError();
	}
	if (modeSet)
		::SetThreadErrorMode(oldMode, NULL);
	if (!hMod)
		::SetLastError(lastErr);
	return hMod;
}

HINSTANCE WINAPI LoadLibraryW_WCECL(LPCWSTR lpLibFileName)
{
	if (!lpLibFileName || !lpLibFileName[0])
		return NULL;

	// 1. Resolve built-in WCECL ARMNT runtime shims from the shim directory,
	//    protecting them from bundled WinCE copies and colliding Desktop DLLs.
	if (WceIsBuiltInShimDll(lpLibFileName))
		return LoadBuiltInShimDll(lpLibFileName, NULL, 0, false);

	// 2. If a bundled WinCE ARMv4/ARMv4I DLL exists at the resolved path, patch it into
	//    the per-process shadow cache so ARMNT ntdll can load it natively.
	std::wstring resolved = WceResolveExistingFile(lpLibFileName, L".dll");
	if (!resolved.empty() && WceIsWinCePeFile(resolved.c_str()))
	{
		std::wstring shadowPath;
		if (WcePatchWinCeDllToCache(resolved.c_str(), shadowPath))
		{
			HMODULE hMod = LoadPatchedShadowDll(shadowPath, NULL, 0, false);
			if (hMod)
			{
				WceRegisterLoadedWinCeDll(hMod, resolved);
				return hMod;
			}
		}
	}

	// 3. Bare DLL names (no path separator/colon): prefer the standard Windows loader
	//    search path first (already-loaded modules, WCECL shim dir, System32), then fall
	//    back to an existing resolved host path if any.
	const bool isBareName = (wcspbrk(lpLibFileName, L"\\/:") == NULL);
	if (isBareName)
	{
		HMODULE hMod = ::LoadLibraryW(lpLibFileName);
		if (!hMod && !resolved.empty())
			hMod = ::LoadLibraryW(resolved.c_str());
		return hMod;
	}

	// 4. Explicit paths: load via VFS-translated path (falling back to resolved with .dll).
	std::wstring translated = WceTranslatePath(lpLibFileName);
	HMODULE hMod = ::LoadLibraryW(translated.empty() ? lpLibFileName : translated.c_str());
	if (!hMod && !resolved.empty() && resolved != translated)
		hMod = ::LoadLibraryW(resolved.c_str());
	if (!hMod)
	{
		// Fallback for explicit "\Windows\<dll>" referencing system/WCECL DLLs.
		if ((_wcsnicmp(lpLibFileName, L"\\Windows\\", 9) == 0 || _wcsnicmp(lpLibFileName, L"/Windows/", 9) == 0) &&
			wcspbrk(lpLibFileName + 9, L"\\/:") == NULL && lpLibFileName[9] != L'\0')
		{
			hMod = ::LoadLibraryW(lpLibFileName + 9);
		}
	}
	if (!hMod)
	{
		WCHAR msg[384] = {};
		swprintf_s(msg, _countof(msg), L"[WCE-LL] NULL lib='%s' err=%u\n",
			lpLibFileName, static_cast<unsigned>(::GetLastError()));
		::OutputDebugStringW(msg);
	}
	return hMod;
}

extern "C" HMODULE WINAPI LoadLibraryExW_WCECL(LPCWSTR lpLibFileName, HANDLE hFile, DWORD dwFlags)
{
	if (!lpLibFileName || !lpLibFileName[0])
		return NULL;

	const DWORD kDataFlags = LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_AS_DATAFILE_EXCLUSIVE | LOAD_LIBRARY_AS_IMAGE_RESOURCE;
	const bool isDataLoad = (dwFlags & kDataFlags) != 0;
	const bool isBareName = (wcspbrk(lpLibFileName, L"\\/:") == NULL);

	if (isDataLoad)
	{
		std::wstring resolved = WceResolveExistingFile(lpLibFileName, L".dll");
		HMODULE hMod = NULL;
		if (!resolved.empty())
			hMod = ::LoadLibraryExW(resolved.c_str(), hFile, dwFlags);
		if (!hMod && !isBareName)
		{
			std::wstring translated = WceTranslatePath(lpLibFileName);
			if (!translated.empty() && translated != resolved)
				hMod = ::LoadLibraryExW(translated.c_str(), hFile, dwFlags);
		}
		if (!hMod && isBareName)
			hMod = ::LoadLibraryExW(lpLibFileName, hFile, dwFlags);
		// If LOAD_LIBRARY_AS_IMAGE_RESOURCE failed on a raw WinCE PE, retry as pure datafile.
		if (!hMod && (dwFlags & LOAD_LIBRARY_AS_IMAGE_RESOURCE) != 0 && !resolved.empty())
			hMod = ::LoadLibraryExW(resolved.c_str(), hFile, (dwFlags & ~LOAD_LIBRARY_AS_IMAGE_RESOURCE) | LOAD_LIBRARY_AS_DATAFILE);
		return hMod;
	}

	// Executable DLL load: apply the same built-in shim guard and WinCE PE shadow patcher as LoadLibraryW.
	if (WceIsBuiltInShimDll(lpLibFileName))
		return LoadBuiltInShimDll(lpLibFileName, hFile, dwFlags, true);

	std::wstring resolved = WceResolveExistingFile(lpLibFileName, L".dll");
	if (!resolved.empty() && WceIsWinCePeFile(resolved.c_str()))
	{
		std::wstring shadowPath;
		if (WcePatchWinCeDllToCache(resolved.c_str(), shadowPath))
		{
			HMODULE hMod = LoadPatchedShadowDll(shadowPath, hFile, dwFlags, true);
			if (hMod)
			{
				WceRegisterLoadedWinCeDll(hMod, resolved);
				return hMod;
			}
		}
	}

	if (isBareName)
	{
		HMODULE hMod = ::LoadLibraryExW(lpLibFileName, hFile, dwFlags);
		if (!hMod && !resolved.empty())
			hMod = ::LoadLibraryExW(resolved.c_str(), hFile, dwFlags);
		return hMod;
	}

	std::wstring translated = WceTranslatePath(lpLibFileName);
	HMODULE hMod = ::LoadLibraryExW(translated.empty() ? lpLibFileName : translated.c_str(), hFile, dwFlags);
	if (!hMod && !resolved.empty() && resolved != translated)
		hMod = ::LoadLibraryExW(resolved.c_str(), hFile, dwFlags);
	if (!hMod)
	{
		if ((_wcsnicmp(lpLibFileName, L"\\Windows\\", 9) == 0 || _wcsnicmp(lpLibFileName, L"/Windows/", 9) == 0) &&
			wcspbrk(lpLibFileName + 9, L"\\/:") == NULL && lpLibFileName[9] != L'\0')
		{
			hMod = ::LoadLibraryExW(lpLibFileName + 9, hFile, dwFlags);
		}
	}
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

// WinCE ARM sizeof(CRITICAL_SECTION) is 20 bytes (5 DWORDs), whereas desktop ARMNT
// RTL_CRITICAL_SECTION is 24 bytes (6 DWORDs). Forwarding directly to desktop
// InitializeCriticalSection overflows 4 bytes past the end of every WinCE CRITICAL_SECTION,
// corrupting adjacent elements in arrays like mfcce400.dll's _afxCriticalSection[] and
// adjacent heap/struct fields. Implement a self-contained 20-byte recursive critical section
// backed by a 4-byte SRWLOCK (zero heap allocation, full A32/ARMNT thread safety).
//
// WinCE ABI-visible fields are preserved one-for-one:
//   +0x04 OwnerThread   (0 while unlocked; only ever written by its owner thread)
//   +0x08 LockCount     (recursive enter depth, 1 at outermost acquisition)
//   +0x0C magic         (0x57434543 'WCEC' once the section is ready)
// The desktop SRWLOCK lives in the first DWORD, where a zero-filled (statically
// initialized) WinCE critical section already represents a valid unlocked SRW.
struct WceCriticalSection
{
	SRWLOCK       lock;           // +0x00 backing SRW; zero == unlocked
	LONG          ownerTid;       // +0x04 WinCE OwnerThread / OwningThread
	LONG          recursionCount; // +0x08 WinCE LockCount (recursion depth)
	DWORD         magic;          // +0x0C initialization marker
	DWORD         reserved;       // +0x10 initialization claim flag
};
static_assert(sizeof(WceCriticalSection) == 20, "WinCE CRITICAL_SECTION must be 20 bytes");

static constexpr DWORD kWceCsMagic = 0x57434543u;
static constexpr DWORD kWceCsInitializing = 0x494E4954u; // 'INIT'

// Lazily make a WinCE critical section usable. Zero-filled (statically
// allocated) sections are the common case and are already a valid unlocked
// SRW, so the steady-state cost is a single acquire load of the magic. The
// one-time path claims initialization with a compare-exchange so two threads
// entering a never-initialized section cannot both reset its lock word.
static inline WceCriticalSection* WceEnsureCsReady(LPCRITICAL_SECTION pCriticalSection)
{
	auto* wcs = reinterpret_cast<WceCriticalSection*>(pCriticalSection);
	if (__atomic_load_n(&wcs->magic, __ATOMIC_ACQUIRE) == kWceCsMagic)
		return wcs;

	DWORD observed = __atomic_load_n(&wcs->magic, __ATOMIC_RELAXED);
	if (observed != kWceCsInitializing &&
		__atomic_compare_exchange_n(&wcs->magic, &observed, kWceCsInitializing,
			false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
	{
		::InitializeSRWLock(&wcs->lock);
		__atomic_store_n(&wcs->ownerTid, 0L, __ATOMIC_RELAXED);
		__atomic_store_n(&wcs->recursionCount, 0L, __ATOMIC_RELAXED);
		wcs->reserved = 0;
		__atomic_store_n(&wcs->magic, kWceCsMagic, __ATOMIC_RELEASE);
		return wcs;
	}

	// Another thread claimed initialization; wait for it to publish.
	while (__atomic_load_n(&wcs->magic, __ATOMIC_ACQUIRE) != kWceCsMagic)
		YieldProcessor();
	return wcs;
}

// Recursive-ownership probe. Only the owning thread writes its own TID, so a
// relaxed load can never report a false owner and the owner is guaranteed to
// observe its own previous store; no read-modify-write is needed on this path.
static inline bool WceCsOwnedBy(const WceCriticalSection* wcs, LONG tid)
{
	return tid != 0 && __atomic_load_n(&wcs->ownerTid, __ATOMIC_RELAXED) == tid;
}

// Owner-only bookkeeping. Recursion depth is touched exclusively by the owner
// (either while holding the SRW or on its own recursive path), and the owner
// TID is published only while holding the SRW, so relaxed loads/stores replace
// the Interlocked* RMW operations.
static inline void WceCsSetOwner(WceCriticalSection* wcs, LONG tid)
{
	__atomic_store_n(&wcs->ownerTid, tid, __ATOMIC_RELAXED);
}

static inline LONG WceCsGetRecursion(const WceCriticalSection* wcs)
{
	return __atomic_load_n(&wcs->recursionCount, __ATOMIC_RELAXED);
}

static inline void WceCsSetRecursion(WceCriticalSection* wcs, LONG count)
{
	__atomic_store_n(&wcs->recursionCount, count, __ATOMIC_RELAXED);
}

void WINAPI InitializeCriticalSection_WCECL(LPCRITICAL_SECTION pCriticalSection)
{
	if (!pCriticalSection)
		return;
	auto* wcs = reinterpret_cast<WceCriticalSection*>(pCriticalSection);
	::InitializeSRWLock(&wcs->lock);
	WceCsSetOwner(wcs, 0);
	WceCsSetRecursion(wcs, 0);
	wcs->reserved = 0;
	__atomic_store_n(&wcs->magic, kWceCsMagic, __ATOMIC_RELEASE);
}

void WINAPI DeleteCriticalSection_WCECL(LPCRITICAL_SECTION pCriticalSection)
{
	if (!pCriticalSection)
		return;
	auto* wcs = reinterpret_cast<WceCriticalSection*>(pCriticalSection);
	WceCsSetOwner(wcs, 0);
	WceCsSetRecursion(wcs, 0);
	__atomic_store_n(&wcs->magic, 0u, __ATOMIC_RELEASE);
	wcs->reserved = 0;
}

void WINAPI EnterCriticalSection_WCECL(LPCRITICAL_SECTION pCriticalSection)
{
	if (!pCriticalSection)
		return;
	WceCriticalSection* wcs = WceEnsureCsReady(pCriticalSection);
	const LONG tid = static_cast<LONG>(::GetCurrentThreadId());
	if (WceCsOwnedBy(wcs, tid))
	{
		WceCsSetRecursion(wcs, WceCsGetRecursion(wcs) + 1);
		return;
	}
	::AcquireSRWLockExclusive(&wcs->lock);
	WceCsSetOwner(wcs, tid);
	WceCsSetRecursion(wcs, 1);
}

extern "C" BOOL WINAPI TryEnterCriticalSection_WCECL(LPCRITICAL_SECTION pCriticalSection)
{
	if (!pCriticalSection)
		return FALSE;
	WceCriticalSection* wcs = WceEnsureCsReady(pCriticalSection);
	const LONG tid = static_cast<LONG>(::GetCurrentThreadId());
	if (WceCsOwnedBy(wcs, tid))
	{
		WceCsSetRecursion(wcs, WceCsGetRecursion(wcs) + 1);
		return TRUE;
	}
	if (!::TryAcquireSRWLockExclusive(&wcs->lock))
		return FALSE;
	WceCsSetOwner(wcs, tid);
	WceCsSetRecursion(wcs, 1);
	return TRUE;
}

void WINAPI LeaveCriticalSection_WCECL(LPCRITICAL_SECTION pCriticalSection)
{
	if (!pCriticalSection)
		return;
	WceCriticalSection* wcs = WceEnsureCsReady(pCriticalSection);
	const LONG tid = static_cast<LONG>(::GetCurrentThreadId());
	if (!WceCsOwnedBy(wcs, tid))
		return;
	const LONG depth = WceCsGetRecursion(wcs) - 1;
	WceCsSetRecursion(wcs, depth);
	if (depth == 0)
	{
		// Publish the unlocked owner before releasing; ReleaseSRWLockExclusive
		// supplies the release ordering for the relaxed stores above.
		WceCsSetOwner(wcs, 0);
		::ReleaseSRWLockExclusive(&wcs->lock);
	}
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
