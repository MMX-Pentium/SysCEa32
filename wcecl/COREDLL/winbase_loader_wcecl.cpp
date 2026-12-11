// Winbase loader APIs; structurally extracted from winbase_wcecl.cpp.
#include "winbase_internal.h"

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
			_snwprintf_s(msg, _countof(msg), _TRUNCATE, L"[WCE-GPA] NULL mod='%s' @%u\n",
				modName, static_cast<unsigned>(reinterpret_cast<ULONG_PTR>(lpProcName) & 0xFFFFu));
			msg[_countof(msg) - 1] = L'\0';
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
		_snwprintf_s(msg, _countof(msg), _TRUNCATE, L"[WCE-GPA] NULL mod='%s' proc='%s'\n", modName, lpProcName);
		msg[_countof(msg) - 1] = L'\0';
		::OutputDebugStringW(msg);
		::SetLastError(ERROR_INVALID_PARAMETER);
		return NULL;
	}
	return fp;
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
		_snwprintf_s(msg, _countof(msg), _TRUNCATE, L"[WCE-LL] NULL lib='%s' err=%u\n",
			lpLibFileName, static_cast<unsigned>(::GetLastError()));
		msg[_countof(msg) - 1] = L'\0';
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

