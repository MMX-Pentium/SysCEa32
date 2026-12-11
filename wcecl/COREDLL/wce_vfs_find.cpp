// DOS wildcard matching and merged overlay/synthetic directory enumeration.
#include "stdafx.h"
#include "wce_vfs_internal.h"
#include "wce_path.h"

#include <algorithm>
#include <cwctype>
#include <map>
#include <memory>
#include <new>
#include <set>
#include <string>
#include <vector>

using namespace WceVfsInternal;

namespace
{
// ---------------------------------------------------------------------------
// Win32 DOS-compatible wildcard matcher (O(M * N) DP, no backtracking blowup)
// ---------------------------------------------------------------------------

bool WildcardMatchWin32(const std::wstring& patternRaw, const std::wstring& nameRaw)
{
	std::wstring pat = ToLowerStr(patternRaw);
	std::wstring name = ToLowerStr(nameRaw);

	if (pat == L"*" || pat == L"*.*")
		return true;

	const size_t m = pat.size();
	const size_t n = name.size();

	// Precompute last dot index in name for DOS '?' semantics.
	size_t lastDot = name.rfind(L'.');

	// Precompute whether pat[i..] contains only '*' and '?' (for DOS_DOT at end of name).
	std::vector<uint8_t> restWildcardOnly(m + 1, 1);
	for (size_t i = m; i > 0; --i)
	{
		WCHAR c = pat[i - 1];
		restWildcardOnly[i - 1] = (restWildcardOnly[i] && (c == L'*' || c == L'?')) ? 1 : 0;
	}

	// dp[pi * (n + 1) + ni] = whether pat[pi..] matches name[ni..]
	std::vector<uint8_t> dp((m + 1) * (n + 1), 0);
	auto at = [&](size_t pi, size_t ni) -> uint8_t& {
		return dp[pi * (n + 1) + ni];
	};

	at(m, n) = 1;

	for (size_t pi = m; pi > 0; --pi)
	{
		const size_t p = pi - 1;
		const WCHAR pc = pat[p];
		const bool isTrailingStarDot = (pc == L'*' && p + 2 == m && pat[p + 1] == L'.');

		for (size_t ni = n + 1; ni > 0; --ni)
		{
			const size_t k = ni - 1;
			uint8_t match = 0;

			if (isTrailingStarDot)
			{
				// Pattern ends with "*.": matches extensionless names (or trailing dot).
				if (k == n)
					match = 1;
				else if (name[k] == L'.')
					match = at(p + 1, k);
				else
					match = at(p, k + 1);
			}
			else if (pc == L'*')
			{
				match = at(p + 1, k);
				if (!match && k < n)
					match = at(p, k + 1);
			}
			else if (pc == L'?')
			{
				// Win32 DOS_QM:
				// - At end of name or before dot: matches 0 chars
				// - Non-dot char: matches 1 char
				// - Non-final dot: may also match 1 char
				if (k == n)
				{
					match = at(p + 1, k);
				}
				else if (name[k] == L'.')
				{
					match = at(p + 1, k);
					if (!match && lastDot != std::wstring::npos && k < lastDot)
						match = at(p + 1, k + 1);
				}
				else
				{
					match = at(p + 1, k + 1);
				}
			}
			else if (pc == L'.')
			{
				if (k < n && name[k] == L'.')
					match = at(p + 1, k + 1);
				else if (k == n && restWildcardOnly[p + 1])
					match = 1; // DOS_DOT: "foo.*" / "foo." / "foo.?" matches "foo"
			}
			else
			{
				if (k < n && name[k] == pc)
					match = at(p + 1, k + 1);
			}

			at(p, k) = match;
		}
	}

	return at(0, 0) != 0;
}

// ---------------------------------------------------------------------------
// Unified Find Engine structures & handle table (P1-1 / P1-2)
// ---------------------------------------------------------------------------

void ConvertFindDataToWcecl(const WIN32_FIND_DATAW& src, WIN32_FIND_DATA_WCECL& dst)
{
	ZeroMemory(&dst, sizeof(dst));
	dst.dwFileAttributes = src.dwFileAttributes;
	dst.ftCreationTime = src.ftCreationTime;
	dst.ftLastAccessTime = src.ftLastAccessTime;
	dst.ftLastWriteTime = src.ftLastWriteTime;
	dst.nFileSizeHigh = src.nFileSizeHigh;
	dst.nFileSizeLow = src.nFileSizeLow;
	dst.dwOID = 0; // WinCE ABI: never expose desktop dwReserved0
	wcsncpy_s(dst.cFileName, MAX_PATH, src.cFileName, _TRUNCATE);
}

struct WceFindContext
{
	SRWLOCK lock = SRWLOCK_INIT;
	bool isStreaming = false;
	bool limitDirs = false;

	// Streaming mode (Direct FS / HostPassthrough): O(1) memory
	HANDLE nativeFind = INVALID_HANDLE_VALUE;

	// Pre-expanded mode (Overlay / Synthetic)
	std::vector<WIN32_FIND_DATA_WCECL> entries;
	size_t nextIndex = 0;

	~WceFindContext()
	{
		if (nativeFind != INVALID_HANDLE_VALUE)
		{
			::FindClose(nativeFind);
			nativeFind = INVALID_HANDLE_VALUE;
		}
	}
};

SRWLOCK g_findLock = SRWLOCK_INIT;
std::map<HANDLE, std::shared_ptr<WceFindContext>> g_findMap;
DWORD g_findSeq = 0;

HANDLE RegisterFindContext(std::shared_ptr<WceFindContext> ctx)
{
	::AcquireSRWLockExclusive(&g_findLock);
	HANDLE result = INVALID_HANDLE_VALUE;
	for (DWORD attempts = 0; attempts < 0x00800000u; ++attempts)
	{
		HANDLE cand = reinterpret_cast<HANDLE>(
			static_cast<uintptr_t>(0x7F000001u + (g_findSeq * 2u)));
		g_findSeq = (g_findSeq + 1u) & 0x007FFFFFu;
		if (cand != NULL && cand != INVALID_HANDLE_VALUE && g_findMap.find(cand) == g_findMap.end())
		{
			g_findMap.emplace(cand, std::move(ctx));
			result = cand;
			break;
		}
	}
	::ReleaseSRWLockExclusive(&g_findLock);
	if (result == INVALID_HANDLE_VALUE)
		::SetLastError(ERROR_NOT_ENOUGH_MEMORY);
	return result;
}

HANDLE StartStreamingFind(
	const std::wstring& hostPattern,
	bool limitDirs,
	LPWIN32_FIND_DATA_WCECL lpFindFileData)
{
	WIN32_FIND_DATAW fd = {};
	HANDLE hNative = ::FindFirstFileExW(
		hostPattern.c_str(),
		FindExInfoStandard,
		&fd,
		limitDirs ? FindExSearchLimitToDirectories : FindExSearchNameMatch,
		NULL,
		0);
	if (hNative == INVALID_HANDLE_VALUE)
	{
		// WinCE FindFirstFileW/ExW reports ERROR_NO_MORE_FILES (18) when searching an
		// existing directory yields 0 matches, whereas desktop returns ERROR_FILE_NOT_FOUND (2).
		// Preserve ERROR_PATH_NOT_FOUND (3) and all other errors unchanged.
		if (::GetLastError() == ERROR_FILE_NOT_FOUND)
			::SetLastError(ERROR_NO_MORE_FILES);
		return INVALID_HANDLE_VALUE;
	}

	while (true)
	{
		bool skip = IsDotEntry(fd.cFileName);
		if (!skip && limitDirs && (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0)
			skip = true;
		if (!skip)
			break;

		if (!::FindNextFileW(hNative, &fd))
		{
			DWORD err = ::GetLastError();
			::FindClose(hNative);
			::SetLastError(err == ERROR_FILE_NOT_FOUND ? ERROR_NO_MORE_FILES : err);
			return INVALID_HANDLE_VALUE;
		}
	}

	auto ctx = std::make_shared<WceFindContext>();
	ctx->isStreaming = true;
	ctx->limitDirs = limitDirs;
	ctx->nativeFind = hNative;

	HANDLE hTagged = RegisterFindContext(std::move(ctx));
	if (hTagged == INVALID_HANDLE_VALUE)
		return INVALID_HANDLE_VALUE;

	ConvertFindDataToWcecl(fd, *lpFindFileData);
	return hTagged;
}

void EnumHostDirIntoMerged(
	const std::wstring& hostDir,
	std::set<std::wstring>& seenLower,
	std::vector<WIN32_FIND_DATA_WCECL>& outEntries)
{
	if (hostDir.empty())
		return;
	std::wstring pattern = hostDir;
	if (pattern.back() != L'\\')
		pattern.push_back(L'\\');
	pattern.push_back(L'*');

	WIN32_FIND_DATAW fd = {};
	HANDLE h = ::FindFirstFileW(pattern.c_str(), &fd);
	if (h == INVALID_HANDLE_VALUE)
		return;

	do
	{
		if (IsDotEntry(fd.cFileName))
			continue;
		std::wstring key = ToLowerStr(fd.cFileName);
		if (seenLower.insert(key).second)
		{
			WIN32_FIND_DATA_WCECL wce = {};
			ConvertFindDataToWcecl(fd, wce);
			outEntries.push_back(wce);
		}
	} while (::FindNextFileW(h, &fd));

	::FindClose(h);
}

WIN32_FIND_DATA_WCECL MakeMountFindEntry(const WCHAR* mountName, const std::wstring& backingHostDir, bool forceTempAttr)
{
	WIN32_FIND_DATA_WCECL entry = {};
	entry.dwFileAttributes = FILE_ATTRIBUTE_DIRECTORY;
	if (!backingHostDir.empty())
	{
		WIN32_FILE_ATTRIBUTE_DATA fad = {};
		if (::GetFileAttributesExW(backingHostDir.c_str(), GetFileExInfoStandard, &fad))
		{
			entry.dwFileAttributes = (fad.dwFileAttributes & ~FILE_ATTRIBUTE_NORMAL) | FILE_ATTRIBUTE_DIRECTORY;
			entry.ftCreationTime = fad.ftCreationTime;
			entry.ftLastAccessTime = fad.ftLastAccessTime;
			entry.ftLastWriteTime = fad.ftLastWriteTime;
		}
	}
	if (forceTempAttr)
		entry.dwFileAttributes |= FILE_ATTRIBUTE_TEMPORARY;
	entry.nFileSizeHigh = 0;
	entry.nFileSizeLow = 0;
	entry.dwOID = 0;
	wcsncpy_s(entry.cFileName, MAX_PATH, mountName, _TRUNCATE);
	return entry;
}

HANDLE FinalizePreExpandedFind(
	std::vector<WIN32_FIND_DATA_WCECL>& allEntries,
	const std::wstring& pattern,
	bool limitDirs,
	LPWIN32_FIND_DATA_WCECL lpFindFileData)
{
	std::vector<WIN32_FIND_DATA_WCECL> matched;
	matched.reserve(allEntries.size());
	for (const auto& e : allEntries)
	{
		if (limitDirs && (e.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0)
			continue;
		if (!WildcardMatchWin32(pattern, e.cFileName))
			continue;
		matched.push_back(e);
	}

	if (matched.empty())
	{
		::SetLastError(ERROR_NO_MORE_FILES);
		return INVALID_HANDLE_VALUE;
	}

	auto ctx = std::make_shared<WceFindContext>();
	ctx->isStreaming = false;
	ctx->limitDirs = limitDirs;
	ctx->entries = std::move(matched);
	ctx->nextIndex = 1;

	*lpFindFileData = ctx->entries[0];
	return RegisterFindContext(std::move(ctx));
}

} // anonymous namespace

// ===========================================================================
// Unified WinCE Find Engine
// ===========================================================================

HANDLE WceVfsFindFirstFileExW(
	LPCWSTR lpFileName,
	FINDEX_INFO_LEVELS fInfoLevelId,
	LPWIN32_FIND_DATA_WCECL lpFindFileData,
	FINDEX_SEARCH_OPS fSearchOp,
	LPVOID lpSearchFilter,
	DWORD dwAdditionalFlags)
{
	(void)fInfoLevelId;
	(void)lpSearchFilter;
	(void)dwAdditionalFlags;

	if (!lpFindFileData)
	{
		::SetLastError(ERROR_INVALID_PARAMETER);
		return INVALID_HANDLE_VALUE;
	}

	if (fSearchOp != FindExSearchNameMatch && fSearchOp != FindExSearchLimitToDirectories)
	{
		::SetLastError(ERROR_NOT_SUPPORTED);
		return INVALID_HANDLE_VALUE;
	}

	if (!lpFileName || !lpFileName[0])
	{
		::SetLastError(ERROR_PATH_NOT_FOUND);
		return INVALID_HANDLE_VALUE;
	}

	const bool limitDirs = (fSearchOp == FindExSearchLimitToDirectories);

	try
	{
		std::wstring classified;
		DWORD err = ERROR_SUCCESS;
		PathClass pc = ClassifyPath(lpFileName, classified, err);

		if (pc == PathClass::Invalid)
		{
			::SetLastError(err);
			return INVALID_HANDLE_VALUE;
		}

		// HostPassthrough (C:\..., \\server\share\..., relative resolved against targetDir, ...) -> O(1) streaming
		if (pc == PathClass::Passthrough)
		{
			return StartStreamingFind(classified, limitDirs, lpFindFileData);
		}

		// WinCE root-relative path: trailing backslash has an empty filename pattern -> ERROR_FILE_NOT_FOUND
		size_t rawLen = wcslen(lpFileName);
		if (rawLen > 0 && (lpFileName[rawLen - 1] == L'\\' || lpFileName[rawLen - 1] == L'/'))
		{
			::SetLastError(ERROR_FILE_NOT_FOUND);
			return INVALID_HANDLE_VALUE;
		}

		if (classified == L"\\")
		{
			::SetLastError(ERROR_FILE_NOT_FOUND);
			return INVALID_HANDLE_VALUE;
		}

		size_t lastSlash = classified.rfind(L'\\');
		std::wstring parentVfs = (lastSlash == 0) ? L"\\" : classified.substr(0, lastSlash);
		std::wstring pattern = classified.substr(lastSlash + 1);

		if (pattern.empty())
		{
			::SetLastError(ERROR_FILE_NOT_FOUND);
			return INVALID_HANDLE_VALUE;
		}

		// Case 1: Enumerating inside root "\" (Overlay root + reserved mounts)
		if (parentVfs == L"\\")
		{
			std::set<std::wstring> seenLower;
			std::vector<WIN32_FIND_DATA_WCECL> merged;

			// Inject reserved Direct mount points first (suppressing duplicate raw dirs in Upper/Lower)
			const auto& mounts = GetDirectMounts();
			for (const auto& m : mounts)
			{
				seenLower.insert(ToLowerStr(m.name));
				merged.push_back(MakeMountFindEntry(m.name, m.hostRoot, m.isStorageCard));
			}

			// Inject synthetic \Host mount
			seenLower.insert(L"host");
			merged.push_back(MakeMountFindEntry(L"Host", L"", false));

			// Merge Upper root then Lower root
			EnumHostDirIntoMerged(GetUpperRootDir(), seenLower, merged);
			EnumHostDirIntoMerged(GetLowerRootDir(), seenLower, merged);

			return FinalizePreExpandedFind(merged, pattern, limitDirs, lpFindFileData);
		}

		// Resolve parent directory
		std::wstring directMountRoot;
		VfsResult parentRes = ResolveNormalizedVfs(parentVfs, VfsIntent::Enumerate, &directMountRoot);

		// Case 2: Enumerating inside synthetic \Host (active drive letters A..Z)
		if (parentRes.mountKind == VfsMountKind::Synthetic)
		{
			if (EqualsIgnoreCase(parentRes.normalizedVfsPath, L"\\Host"))
			{
				std::vector<WIN32_FIND_DATA_WCECL> drives;
				DWORD oldMode = 0;
				BOOL changedMode = ::SetThreadErrorMode(SEM_FAILCRITICALERRORS, &oldMode);
				DWORD driveMask = ::GetLogicalDrives();
				for (int i = 0; i < 26; ++i)
				{
					if ((driveMask & (1u << i)) == 0)
						continue;
					WCHAR letter = static_cast<WCHAR>(L'A' + i);
					WCHAR rootPath[4] = { letter, L':', L'\\', L'\0' };
					UINT dtype = ::GetDriveTypeW(rootPath);
					if (dtype == DRIVE_UNKNOWN || dtype == DRIVE_NO_ROOT_DIR)
						continue;

					WIN32_FIND_DATA_WCECL entry = {};
					entry.dwFileAttributes = FILE_ATTRIBUTE_DIRECTORY;
					if (dtype == DRIVE_REMOVABLE || dtype == DRIVE_CDROM)
						entry.dwFileAttributes |= FILE_ATTRIBUTE_TEMPORARY;
					entry.cFileName[0] = letter;
					entry.cFileName[1] = L'\0';
					drives.push_back(entry);
				}
				if (changedMode)
					::SetThreadErrorMode(oldMode, NULL);

				return FinalizePreExpandedFind(drives, pattern, limitDirs, lpFindFileData);
			}

			::SetLastError(ERROR_PATH_NOT_FOUND);
			return INVALID_HANDLE_VALUE;
		}

		// Case 3: Direct FS mount (O(1) streaming mode per P1-2)
		if (parentRes.mountKind == VfsMountKind::Direct)
		{
			if (parentRes.win32Error != ERROR_SUCCESS)
			{
				::SetLastError(parentRes.win32Error);
				return INVALID_HANDLE_VALUE;
			}

			// If exact reserved mount (non-\Host\<Drive>) hasn't been materialized on disk yet,
			// treat it as an empty existing directory -> ERROR_NO_MORE_FILES.
			if (parentRes.isMountPoint && !directMountRoot.empty() && !DirExistsW(parentRes.hostPath))
			{
				::SetLastError(ERROR_NO_MORE_FILES);
				return INVALID_HANDLE_VALUE;
			}

			std::wstring hostPattern = parentRes.hostPath;
			if (!hostPattern.empty() && hostPattern.back() != L'\\')
				hostPattern.push_back(L'\\');
			hostPattern.append(pattern);

			return StartStreamingFind(hostPattern, limitDirs, lpFindFileData);
		}

		// Case 4: Overlay subdirectory (pre-expanded hierarchy merge)
		if (parentRes.win32Error != ERROR_SUCCESS)
		{
			::SetLastError(parentRes.win32Error);
			return INVALID_HANDLE_VALUE;
		}

		if (parentRes.existsInUpper && !parentRes.upperIsDir)
		{
			// Upper has a regular file at parentVfs, shadowing any Lower dir
			::SetLastError(ERROR_PATH_NOT_FOUND);
			return INVALID_HANDLE_VALUE;
		}

		if (!parentRes.existsInUpper && (!parentRes.existsInLower || !parentRes.lowerIsDir))
		{
			::SetLastError(ERROR_PATH_NOT_FOUND);
			return INVALID_HANDLE_VALUE;
		}

		std::set<std::wstring> seenLower;
		std::vector<WIN32_FIND_DATA_WCECL> merged;

		if (parentRes.existsInUpper && parentRes.upperIsDir)
			EnumHostDirIntoMerged(parentRes.hostPath, seenLower, merged);
		if (!parentRes.lowerHostPath.empty())
			EnumHostDirIntoMerged(parentRes.lowerHostPath, seenLower, merged);

		return FinalizePreExpandedFind(merged, pattern, limitDirs, lpFindFileData);
	}
	catch (const std::bad_alloc&)
	{
		::SetLastError(ERROR_NOT_ENOUGH_MEMORY);
		return INVALID_HANDLE_VALUE;
	}
}

BOOL WceVfsFindNextFileW(HANDLE hFindFile, LPWIN32_FIND_DATA_WCECL lpFindFileData)
{
	if (!lpFindFileData)
	{
		::SetLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}

	std::shared_ptr<WceFindContext> ctx;
	::AcquireSRWLockShared(&g_findLock);
	auto it = g_findMap.find(hFindFile);
	if (it != g_findMap.end())
		ctx = it->second;
	::ReleaseSRWLockShared(&g_findLock);

	if (!ctx)
	{
		::SetLastError(ERROR_INVALID_HANDLE);
		return FALSE;
	}

	::AcquireSRWLockExclusive(&ctx->lock);
	BOOL ok = FALSE;
	DWORD savedErr = ERROR_SUCCESS;

	if (ctx->isStreaming)
	{
		if (ctx->nativeFind == INVALID_HANDLE_VALUE)
		{
			savedErr = ERROR_INVALID_HANDLE;
		}
		else
		{
			WIN32_FIND_DATAW fd = {};
			while (true)
			{
				if (!::FindNextFileW(ctx->nativeFind, &fd))
				{
					savedErr = ::GetLastError();
					break;
				}
				if (IsDotEntry(fd.cFileName))
					continue;
				if (ctx->limitDirs && (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0)
					continue;
				ConvertFindDataToWcecl(fd, *lpFindFileData);
				ok = TRUE;
				break;
			}
		}
	}
	else
	{
		if (ctx->nextIndex < ctx->entries.size())
		{
			*lpFindFileData = ctx->entries[ctx->nextIndex++];
			ok = TRUE;
		}
		else
		{
			savedErr = ERROR_NO_MORE_FILES;
		}
	}

	::ReleaseSRWLockExclusive(&ctx->lock);
	if (!ok)
		::SetLastError(savedErr);
	return ok;
}

BOOL WceVfsFindClose(HANDLE hFindFile)
{
	std::shared_ptr<WceFindContext> ctx;
	::AcquireSRWLockExclusive(&g_findLock);
	auto it = g_findMap.find(hFindFile);
	if (it != g_findMap.end())
	{
		ctx = std::move(it->second);
		g_findMap.erase(it);
	}
	::ReleaseSRWLockExclusive(&g_findLock);

	if (!ctx)
	{
		::SetLastError(ERROR_INVALID_HANDLE);
		return FALSE;
	}

	::AcquireSRWLockExclusive(&ctx->lock);
	if (ctx->nativeFind != INVALID_HANDLE_VALUE)
	{
		::FindClose(ctx->nativeFind);
		ctx->nativeFind = INVALID_HANDLE_VALUE;
	}
	ctx->entries.clear();
	::ReleaseSRWLockExclusive(&ctx->lock);
	return TRUE;
}

BOOL WceVfsIsFindHandle(HANDLE h)
{
	const uintptr_t v = reinterpret_cast<uintptr_t>(h);
	if (v < 0x7F000001u || v > 0x7FFFFFFFu || (v & 1u) == 0)
		return FALSE;

	::AcquireSRWLockShared(&g_findLock);
	BOOL found = (g_findMap.find(h) != g_findMap.end()) ? TRUE : FALSE;
	::ReleaseSRWLockShared(&g_findLock);
	return found;
}

