// wce_vfs.cpp : Phase E WinCE Virtual File System (VFS) core implementation
//   - Path classification, virtual-namespace normalization, and mount resolution
//   - Hierarchy-aware Overlay FS (Upper = WCECL_ROOT writable, Lower = targetDir read-only)
//   - CreateFileW disposition & DELETE_ON_CLOSE semantics (WceVfsResolveOpen)
//   - Forward-verified reverse path conversion (WceHostToVfs / WceHostToVfsAlways)
//   - Unified SRWLOCK-protected Find engine (O(1) streaming for Direct/Passthrough,
//     deduplicated hierarchy merge for Overlay/Synthetic, Win32 wildcard matching)
//   - WinCE special folder resolution and fopen mode translation

#include "stdafx.h"
#include "wce_vfs.h"
#include "wce_path.h"

#include <algorithm>
#include <cwctype>
#include <map>
#include <memory>
#include <new>
#include <set>
#include <string>
#include <vector>

namespace
{

// ---------------------------------------------------------------------------
// Basic ASCII / string utilities
// ---------------------------------------------------------------------------

inline bool IsAsciiAlpha(WCHAR c)
{
	return (c >= L'A' && c <= L'Z') || (c >= L'a' && c <= L'z');
}

inline bool IsAsciiDigit(WCHAR c)
{
	return c >= L'0' && c <= L'9';
}

inline WCHAR ToUpperAscii(WCHAR c)
{
	return (c >= L'a' && c <= L'z') ? static_cast<WCHAR>(c - L'a' + L'A') : c;
}

std::wstring ToLowerStr(const std::wstring& s)
{
	std::wstring out;
	out.reserve(s.size());
	for (WCHAR c : s)
		out.push_back(static_cast<WCHAR>(towlower(c)));
	return out;
}

bool EqualsIgnoreCase(const std::wstring& a, const std::wstring& b)
{
	return a.size() == b.size() && _wcsicmp(a.c_str(), b.c_str()) == 0;
}

bool DirExistsW(const std::wstring& path)
{
	if (path.empty())
		return false;
	DWORD attr = ::GetFileAttributesW(path.c_str());
	return attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY) != 0;
}

std::wstring DirNameOf(const std::wstring& path)
{
	size_t pos = path.find_last_of(L"\\/");
	if (pos == std::wstring::npos)
		return L"";
	// Preserve drive root "X:\" when stripping direct child "X:\foo"
	if (pos == 2 && IsAsciiAlpha(path[0]) && path[1] == L':')
		return path.substr(0, 3);
	return path.substr(0, pos);
}

bool EnsureDirRecursiveBool(const std::wstring& dir)
{
	if (dir.empty())
		return false;
	DWORD attr = ::GetFileAttributesW(dir.c_str());
	if (attr != INVALID_FILE_ATTRIBUTES)
		return (attr & FILE_ATTRIBUTE_DIRECTORY) != 0;

	size_t pos = dir.find_last_of(L"\\/");
	if (pos != std::wstring::npos && pos > 2)
	{
		std::wstring parent = dir.substr(0, pos);
		// Do not recurse into "\\" or "\\server"
		bool isBareUncServer = (parent.size() >= 2 && parent[0] == L'\\' && parent[1] == L'\\' &&
			parent.find(L'\\', 2) == std::wstring::npos);
		if (!isBareUncServer)
		{
			if (!EnsureDirRecursiveBool(parent))
				return false;
		}
	}

	if (::CreateDirectoryW(dir.c_str(), NULL))
		return true;

	if (::GetLastError() == ERROR_ALREADY_EXISTS)
	{
		attr = ::GetFileAttributesW(dir.c_str());
		return attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY) != 0;
	}
	return false;
}

// ---------------------------------------------------------------------------
// Path classification helpers (P1-3)
// ---------------------------------------------------------------------------

bool IsExtendedOrWin32DevicePath(const std::wstring& s)
{
	return s.size() >= 4 &&
		s[0] == L'\\' && s[1] == L'\\' &&
		(s[2] == L'?' || s[2] == L'.') &&
		s[3] == L'\\';
}

// UNC path: \\server\share...
bool IsUncPath(const std::wstring& s)
{
	if (s.size() < 5)
		return false;
	if (s[0] != L'\\' || s[1] != L'\\')
		return false;
	if (s[2] == L'\\' || s[2] == L'/' || s[2] == L'?' || s[2] == L'.')
		return false;
	size_t shareSlash = s.find(L'\\', 3);
	return shareSlash != std::wstring::npos &&
		shareSlash + 1 < s.size() &&
		s[shareSlash + 1] != L'\\' && s[shareSlash + 1] != L'/';
}

// WinCE stream/legacy device names:
//   - 3 ASCII letters + 1-2 digits + ':' (COM1:, COM10:, LPT1:, DSK1:, ...)
//   - CON:, NUL:, PRN:, AUX: (and bare CON, NUL, PRN, AUX, CONIN$, CONOUT$)
bool IsWinCeDeviceName(const std::wstring& s)
{
	const size_t n = s.size();
	if (n == 5 || n == 6)
	{
		if (IsAsciiAlpha(s[0]) && IsAsciiAlpha(s[1]) && IsAsciiAlpha(s[2]) &&
			IsAsciiDigit(s[3]) &&
			((n == 5 && s[4] == L':') || (n == 6 && IsAsciiDigit(s[4]) && s[5] == L':')))
		{
			return true;
		}
	}
	if (n == 4 && s[3] == L':')
	{
		if (_wcsnicmp(s.c_str(), L"CON:", 4) == 0 ||
			_wcsnicmp(s.c_str(), L"NUL:", 4) == 0 ||
			_wcsnicmp(s.c_str(), L"PRN:", 4) == 0 ||
			_wcsnicmp(s.c_str(), L"AUX:", 4) == 0)
		{
			return true;
		}
	}
	if (_wcsicmp(s.c_str(), L"CON") == 0 ||
		_wcsicmp(s.c_str(), L"NUL") == 0 ||
		_wcsicmp(s.c_str(), L"PRN") == 0 ||
		_wcsicmp(s.c_str(), L"AUX") == 0 ||
		_wcsicmp(s.c_str(), L"CONIN$") == 0 ||
		_wcsicmp(s.c_str(), L"CONOUT$") == 0)
	{
		return true;
	}
	return false;
}

// Normalize a desktop absolute path ("C:\...", "C:/...", "C:") or UNC path:
// converts '/' -> '\', collapses duplicate '\', resolves '.' and '..' cleanly.
std::wstring NormalizeHostAbsolutePath(const std::wstring& input, bool stripTrailingSlash)
{
	if (input.empty())
		return L"";

	std::wstring s = input;
	for (WCHAR& c : s)
	{
		if (c == L'/')
			c = L'\\';
	}

	// "C:" -> "C:\"
	if (s.size() == 2 && IsAsciiAlpha(s[0]) && s[1] == L':')
	{
		s[0] = ToUpperAscii(s[0]);
		s.push_back(L'\\');
		return s;
	}

	std::wstring rootPrefix;
	size_t startIdx = 0;

	if (s.size() >= 3 && IsAsciiAlpha(s[0]) && s[1] == L':' && s[2] == L'\\')
	{
		rootPrefix.push_back(ToUpperAscii(s[0]));
		rootPrefix.append(L":\\");
		startIdx = 3;
	}
	else if (s.size() >= 2 && s[0] == L'\\' && s[1] == L'\\')
	{
		// UNC root "\\server\share\"
		size_t srvEnd = s.find(L'\\', 2);
		if (srvEnd == std::wstring::npos)
			return s;
		size_t shareEnd = s.find(L'\\', srvEnd + 1);
		if (shareEnd == std::wstring::npos)
		{
			rootPrefix = s;
			startIdx = s.size();
		}
		else
		{
			rootPrefix = s.substr(0, shareEnd + 1);
			startIdx = shareEnd + 1;
		}
	}
	else
	{
		return s;
	}

	bool hadTrailingSlash = (s.size() > startIdx && s.back() == L'\\');

	std::vector<std::wstring> parts;
	size_t i = startIdx;
	while (i < s.size())
	{
		while (i < s.size() && s[i] == L'\\')
			++i;
		if (i >= s.size())
			break;
		size_t compStart = i;
		while (i < s.size() && s[i] != L'\\')
			++i;
		std::wstring comp = s.substr(compStart, i - compStart);
		if (comp == L".")
		{
			continue;
		}
		else if (comp == L"..")
		{
			if (!parts.empty())
				parts.pop_back();
		}
		else
		{
			parts.push_back(std::move(comp));
		}
	}

	std::wstring out = rootPrefix;
	for (size_t k = 0; k < parts.size(); ++k)
	{
		if (k > 0)
			out.push_back(L'\\');
		out.append(parts[k]);
	}
	if (!stripTrailingSlash && hadTrailingSlash && !parts.empty())
		out.push_back(L'\\');
	return out;
}

// Normalize a WinCE root-relative path (\... or /...) in virtual namespace
// BEFORE mount resolution.
std::wstring NormalizeVfsPath(const std::wstring& raw)
{
	std::vector<std::wstring> parts;
	size_t i = 0;
	const size_t n = raw.size();
	while (i < n)
	{
		while (i < n && (raw[i] == L'\\' || raw[i] == L'/'))
			++i;
		if (i >= n)
			break;
		size_t start = i;
		while (i < n && raw[i] != L'\\' && raw[i] != L'/')
			++i;
		std::wstring comp = raw.substr(start, i - start);
		if (comp == L".")
		{
			continue;
		}
		else if (comp == L"..")
		{
			if (!parts.empty())
				parts.pop_back();
		}
		else
		{
			parts.push_back(std::move(comp));
		}
	}

	if (parts.empty())
		return L"\\";

	std::wstring out;
	for (const auto& p : parts)
	{
		out.push_back(L'\\');
		out.append(p);
	}
	return out;
}

std::wstring NormalizeHostForCompare(const std::wstring& raw)
{
	if (raw.empty())
		return L"";
	if (IsExtendedOrWin32DevicePath(raw) || IsUncPath(raw) || IsWinCeDeviceName(raw))
		return raw;

	std::wstring tmp = raw;
	for (WCHAR& c : tmp)
	{
		if (c == L'/')
			c = L'\\';
	}
	if (tmp.size() == 2 && IsAsciiAlpha(tmp[0]) && tmp[1] == L':')
	{
		tmp[0] = ToUpperAscii(tmp[0]);
		tmp.push_back(L'\\');
	}

	DWORD need = ::GetFullPathNameW(tmp.c_str(), 0, NULL, NULL);
	if (need > 0)
	{
		std::wstring full(need, L'\0');
		DWORD got = ::GetFullPathNameW(tmp.c_str(), need, &full[0], NULL);
		if (got > 0 && got < need)
		{
			full.resize(got);
			tmp.swap(full);
		}
	}

	// Strip trailing '\' unless drive root "X:\"
	while (tmp.size() > 3 && tmp.back() == L'\\')
		tmp.pop_back();
	if (tmp.size() >= 2 && IsAsciiAlpha(tmp[0]) && tmp[1] == L':')
		tmp[0] = ToUpperAscii(tmp[0]);
	return tmp;
}

// ---------------------------------------------------------------------------
// Mount Table definitions
// ---------------------------------------------------------------------------

struct DirectMountSpec
{
	const WCHAR* name;        // e.g. L"My Documents"
	const WCHAR* vfsPrefix;   // e.g. L"\\My Documents"
	size_t       vfsPrefixLen;
	std::wstring hostRoot;    // backing host directory (no trailing '\')
	bool         isStorageCard;
};

struct VfsMountCache
{
	std::wstring upperRoot;
	std::wstring lowerRoot;
	std::wstring targetExeDir;
	std::vector<DirectMountSpec> directMounts;
};

std::wstring StripTrailingSlashesKeepDriveRoot(std::wstring s)
{
	for (WCHAR& c : s)
	{
		if (c == L'/')
			c = L'\\';
	}
	while (s.size() > 3 && s.back() == L'\\')
		s.pop_back();
	return s;
}

std::wstring ComputeSafeDocumentsDir()
{
	const std::wstring& d = WceGetDocumentsDir();
	if (!d.empty())
		return StripTrailingSlashesKeepDriveRoot(d);
	return StripTrailingSlashesKeepDriveRoot(WceGetVirtualRootDir()) + L"\\My Documents";
}

std::wstring ComputeSafeTempDir()
{
	const std::wstring& t = WceGetTempDir();
	if (!t.empty())
		return StripTrailingSlashesKeepDriveRoot(t);
	return StripTrailingSlashesKeepDriveRoot(WceGetVirtualRootDir()) + L"\\Temp";
}

std::wstring ComputeSafeWindowsDir()
{
	const std::wstring& w = WceGetWindowsDir();
	if (!w.empty())
		return StripTrailingSlashesKeepDriveRoot(w);
	return StripTrailingSlashesKeepDriveRoot(WceGetVirtualRootDir()) + L"\\Windows";
}

std::wstring ComputeSafeProgramFilesDir()
{
	return StripTrailingSlashesKeepDriveRoot(WceGetVirtualRootDir()) + L"\\Program Files";
}

std::wstring ComputeSafeAppDataDir()
{
	return StripTrailingSlashesKeepDriveRoot(WceGetVirtualRootDir()) + L"\\Application Data";
}

std::wstring ComputeSafeStorageCardDir()
{
	const std::wstring& sc = WceGetStorageCardDir();
	if (!sc.empty())
		return StripTrailingSlashesKeepDriveRoot(sc);
	return StripTrailingSlashesKeepDriveRoot(WceGetVirtualRootDir()) + L"\\Storage Card";
}

static INIT_ONCE g_vfsMountCacheOnce = INIT_ONCE_STATIC_INIT;
alignas(VfsMountCache) static unsigned char g_vfsMountCacheStorage[sizeof(VfsMountCache)];

static BOOL CALLBACK InitVfsMountCacheOnce(PINIT_ONCE, PVOID, PVOID* context)
{
	VfsMountCache* cache = new (g_vfsMountCacheStorage) VfsMountCache();

	cache->upperRoot = StripTrailingSlashesKeepDriveRoot(WceGetVirtualRootDir());
	cache->targetExeDir = StripTrailingSlashesKeepDriveRoot(WceGetTargetExeDir());
	if (!cache->targetExeDir.empty() &&
		!EqualsIgnoreCase(NormalizeHostForCompare(cache->targetExeDir), NormalizeHostForCompare(cache->upperRoot)))
	{
		cache->lowerRoot = cache->targetExeDir;
	}

	cache->directMounts = {
		{ L"My Documents",     L"\\My Documents",     sizeof(L"\\My Documents") / sizeof(WCHAR) - 1,     ComputeSafeDocumentsDir(),    false },
		{ L"Temp",             L"\\Temp",             sizeof(L"\\Temp") / sizeof(WCHAR) - 1,             ComputeSafeTempDir(),         false },
		{ L"Windows",          L"\\Windows",          sizeof(L"\\Windows") / sizeof(WCHAR) - 1,          ComputeSafeWindowsDir(),      false },
		{ L"Program Files",    L"\\Program Files",    sizeof(L"\\Program Files") / sizeof(WCHAR) - 1,    ComputeSafeProgramFilesDir(), false },
		{ L"Application Data", L"\\Application Data", sizeof(L"\\Application Data") / sizeof(WCHAR) - 1, ComputeSafeAppDataDir(),      false },
		{ L"Storage Card",     L"\\Storage Card",     sizeof(L"\\Storage Card") / sizeof(WCHAR) - 1,     ComputeSafeStorageCardDir(),  true  },
	};

	if (context)
		*context = cache;
	return TRUE;
}

const VfsMountCache& GetVfsMountCache()
{
	PVOID ptr = NULL;
	::InitOnceExecuteOnce(&g_vfsMountCacheOnce, InitVfsMountCacheOnce, NULL, &ptr);
	return *static_cast<const VfsMountCache*>(ptr);
}

const std::wstring& GetSafeDocumentsDir()    { return GetVfsMountCache().directMounts[0].hostRoot; }
const std::wstring& GetSafeTempDir()         { return GetVfsMountCache().directMounts[1].hostRoot; }
const std::wstring& GetSafeWindowsDir()      { return GetVfsMountCache().directMounts[2].hostRoot; }
const std::wstring& GetSafeProgramFilesDir() { return GetVfsMountCache().directMounts[3].hostRoot; }
const std::wstring& GetSafeAppDataDir()      { return GetVfsMountCache().directMounts[4].hostRoot; }
const std::wstring& GetSafeStorageCardDir()  { return GetVfsMountCache().directMounts[5].hostRoot; }
const std::wstring& GetUpperRootDir()        { return GetVfsMountCache().upperRoot; }
const std::wstring& GetLowerRootDir()        { return GetVfsMountCache().lowerRoot; }
const std::vector<DirectMountSpec>& GetDirectMounts() { return GetVfsMountCache().directMounts; }

// Match component boundary: vfsPath == prefix || vfsPath starts with prefix + '\'
bool MatchVfsMountLen(const std::wstring& normVfs, const WCHAR* prefix, size_t plen, std::wstring& outRemainder)
{
	if (normVfs.size() < plen)
		return false;
	if (_wcsnicmp(normVfs.c_str(), prefix, plen) != 0)
		return false;
	if (normVfs.size() == plen)
	{
		outRemainder.clear();
		return true;
	}
	if (normVfs[plen] == L'\\')
	{
		outRemainder = normVfs.substr(plen); // starts with '\'
		return true;
	}
	return false;
}

bool MatchVfsMount(const std::wstring& normVfs, const WCHAR* prefix, std::wstring& outRemainder)
{
	return MatchVfsMountLen(normVfs, prefix, wcslen(prefix), outRemainder);
}

VfsResult MakeDefaultResult()
{
	VfsResult r;
	r.mountKind = VfsMountKind::HostPassthrough;
	r.isSynthetic = false;
	r.isReadOnly = false;
	r.isMountPoint = false;
	r.existsInUpper = false;
	r.existsInLower = false;
	r.lowerIsDir = false;
	r.upperIsDir = false;
	r.virtualAttrs = 0;
	r.win32Error = ERROR_SUCCESS;
	r.needMaterializeParents = false;
	r.setAlreadyExistsOnSuccess = false;
	return r;
}

enum class PathClass
{
	Invalid,
	Passthrough,
	VfsRootRelative
};

// Classify and normalize raw path per P1-3 ordering.
// - For Passthrough: outPath is the host path (normalized if desktop/hybrid/relative, unchanged if UNC/device/extended).
// - For VfsRootRelative: outPath is the normalized WinCE VFS path (starting with '\').
// - For Invalid: outError holds the Win32 error code (e.g. ERROR_INVALID_NAME).
PathClass ClassifyPath(LPCWSTR path, std::wstring& outPath, DWORD& outError)
{
	outPath.clear();
	outError = ERROR_SUCCESS;

	if (!path || !path[0])
	{
		outError = ERROR_INVALID_NAME;
		return PathClass::Invalid;
	}

	std::wstring raw(path);

	// 1. Extended-length (\\?\...), Win32 device (\\.\...), UNC (\\server\share...), WinCE device names (COM1:, CON:, ...)
	if (IsExtendedOrWin32DevicePath(raw) || IsUncPath(raw) || IsWinCeDeviceName(raw))
	{
		outPath = raw;
		return PathClass::Passthrough;
	}

	// 2. Repair malformed hybrid path \C:\... or /C:/... (and \C:)
	if (raw.size() >= 3 && (raw[0] == L'\\' || raw[0] == L'/') && IsAsciiAlpha(raw[1]) && raw[2] == L':')
	{
		if (raw.size() == 3)
		{
			outPath.push_back(ToUpperAscii(raw[1]));
			outPath.append(L":\\");
			return PathClass::Passthrough;
		}
		if (raw[3] == L'\\' || raw[3] == L'/')
		{
			outPath = NormalizeHostAbsolutePath(raw.substr(1), false);
			return PathClass::Passthrough;
		}
		outError = ERROR_INVALID_NAME;
		return PathClass::Invalid;
	}

	// 3. Drive-letter prefixed paths:
	//    - Reject drive-relative (C:foo.txt) with ERROR_INVALID_NAME
	//    - Desktop absolute (C:\..., C:/..., C:) -> normalize '/' -> '\', HostPassthrough
	if (raw.size() >= 2 && IsAsciiAlpha(raw[0]) && raw[1] == L':')
	{
		if (raw.size() == 2)
		{
			outPath.push_back(ToUpperAscii(raw[0]));
			outPath.append(L":\\");
			return PathClass::Passthrough;
		}
		if (raw[2] == L'\\' || raw[2] == L'/')
		{
			outPath = NormalizeHostAbsolutePath(raw, false);
			return PathClass::Passthrough;
		}
		outError = ERROR_INVALID_NAME;
		return PathClass::Invalid;
	}

	// 4. Relative paths (no leading '\' or '/', not drive/device):
	//    Resolve against WceGetTargetExeDir() (NEVER host CWD!).
	if (raw[0] != L'\\' && raw[0] != L'/')
	{
		const VfsMountCache& cache = GetVfsMountCache();
		const std::wstring& baseDir = !cache.targetExeDir.empty() ? cache.targetExeDir : cache.upperRoot;

		std::wstring combined = baseDir;
		if (!combined.empty() && combined.back() != L'\\')
			combined.push_back(L'\\');
		combined.append(raw);

		outPath = NormalizeHostAbsolutePath(combined, false);
		return PathClass::Passthrough;
	}

	// 5. WinCE root-relative path (\... or /...):
	//    Normalize in virtual namespace BEFORE mount resolution.
	outPath = NormalizeVfsPath(raw);
	return PathClass::VfsRootRelative;
}

// Helper: check overlay ancestry and layer presence for a non-root VFS path.
struct OverlayProbe
{
	std::wstring upperRoot;
	std::wstring lowerRoot;
	std::wstring upperPath;
	std::wstring lowerPath;
	size_t componentCount = 0;
	bool shadowedByUpperAncestorFile = false;
	bool existsInUpper = false;
	bool upperIsDir = false;
	bool existsInLower = false;
	bool lowerIsDir = false;
	bool parentInUpper = false;
	bool parentInLower = false;
};

OverlayProbe ProbeOverlayPath(
	const std::wstring& normVfs,
	bool needParentsOnLowerHit = true,
	bool needParentsOnMiss = true)
{
	OverlayProbe p;
	p.upperRoot = GetUpperRootDir();
	p.lowerRoot = GetLowerRootDir();
	for (size_t pos = 1; pos < normVfs.size(); )
	{
		++p.componentCount;
		const size_t slash = normVfs.find(L'\\', pos);
		if (slash == std::wstring::npos)
			break;
		pos = slash + 1;
	}
	p.upperPath = p.upperRoot + normVfs;
	if (!p.lowerRoot.empty())
		p.lowerPath = p.lowerRoot + normVfs;

	// Walk strict ancestors top-down in Upper to detect regular-file shadowing (P0-3).
	// If an Upper ancestor is absent (FILE/PATH_NOT_FOUND), deeper Upper paths cannot
	// exist either, so skip redundant Upper GetFileAttributesW syscalls.
	bool upperAncestorMissing = false;
	bool lastAncestorWasDir = false;
	std::wstring curUpper;
	curUpper.reserve(p.upperRoot.size() + normVfs.size());
	curUpper.assign(p.upperRoot);
	size_t componentStart = 1;
	for (size_t slash = normVfs.find(L'\\', componentStart);
		slash != std::wstring::npos;
		componentStart = slash + 1, slash = normVfs.find(L'\\', componentStart))
	{
		curUpper.push_back(L'\\');
		curUpper.append(normVfs, componentStart, slash - componentStart);
		DWORD attr = ::GetFileAttributesW(curUpper.c_str());
		if (attr == INVALID_FILE_ATTRIBUTES)
		{
			DWORD err = ::GetLastError();
			if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND)
			{
				upperAncestorMissing = true;
				break;
			}
			lastAncestorWasDir = false;
		}
		else if ((attr & FILE_ATTRIBUTE_DIRECTORY) == 0)
		{
			p.shadowedByUpperAncestorFile = true;
			break;
		}
		else
		{
			lastAncestorWasDir = true;
		}
	}

	if (p.shadowedByUpperAncestorFile)
		return p;

	if (!upperAncestorMissing)
	{
		DWORD upperAttr = ::GetFileAttributesW(p.upperPath.c_str());
		if (upperAttr != INVALID_FILE_ATTRIBUTES)
		{
			p.existsInUpper = true;
			p.upperIsDir = (upperAttr & FILE_ATTRIBUTE_DIRECTORY) != 0;
		}
	}

	if (!p.lowerPath.empty())
	{
		DWORD lowerAttr = ::GetFileAttributesW(p.lowerPath.c_str());
		if (lowerAttr != INVALID_FILE_ATTRIBUTES)
		{
			p.existsInLower = true;
			p.lowerIsDir = (lowerAttr & FILE_ATTRIBUTE_DIRECTORY) != 0;
		}
	}

	// Skip parent directory syscalls completely on Upper hits (and on Lower Lookup/Read hits),
	// while preserving exact parentInUpper/parentInLower for Create/Open and miss paths.
	if (p.existsInUpper)
		return p;

	const bool wantUpperParent = p.existsInLower ? needParentsOnLowerHit : needParentsOnMiss;
	const bool wantLowerParent = !p.existsInLower && needParentsOnMiss;
	if (wantUpperParent || wantLowerParent)
	{
		if (p.componentCount <= 1)
		{
			if (wantUpperParent)
				p.parentInUpper = DirExistsW(p.upperRoot);
			if (wantLowerParent)
				p.parentInLower = !p.lowerRoot.empty() && DirExistsW(p.lowerRoot);
		}
		else
		{
			// We already checked the immediate Upper parent in the ancestor loop above.
			if (wantUpperParent)
				p.parentInUpper = !upperAncestorMissing && lastAncestorWasDir;
			if (wantLowerParent && !p.lowerPath.empty())
			{
				std::wstring lowerParent = DirNameOf(p.lowerPath);
				p.parentInLower = DirExistsW(lowerParent);
			}
		}
	}

	return p;
}

// Resolve a normalized WinCE VFS path against the mount table.
// Also outputs the Direct mount's backing root dir (if Direct and non-\Host\<Drive>).
VfsResult ResolveNormalizedVfs(
	const std::wstring& normVfs,
	VfsIntent intent,
	std::wstring* outDirectMountHostRoot,
	bool mountOnly = false)
{
	VfsResult r = MakeDefaultResult();
	r.normalizedVfsPath = normVfs;
	if (outDirectMountHostRoot)
		outDirectMountHostRoot->clear();

	// 1. Check reserved Direct mounts
	const auto& mounts = GetDirectMounts();
	for (const auto& m : mounts)
	{
		std::wstring rem;
		if (MatchVfsMountLen(normVfs, m.vfsPrefix, m.vfsPrefixLen, rem))
		{
			r.mountKind = VfsMountKind::Direct;
			r.normalizedVfsPath = std::wstring(m.vfsPrefix) + rem;
			r.hostPath = m.hostRoot + rem;
			if (outDirectMountHostRoot)
				*outDirectMountHostRoot = m.hostRoot;

			if (rem.empty())
			{
				r.isMountPoint = true;
				if (m.isStorageCard)
				{
					// Exact \Storage Card always reports DIRECTORY | TEMPORARY (never children!)
					r.virtualAttrs = FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_TEMPORARY;
				}
				else if (!DirExistsW(m.hostRoot))
				{
					r.virtualAttrs = FILE_ATTRIBUTE_DIRECTORY;
				}

				if (intent == VfsIntent::Delete)
				{
					r.isReadOnly = true;
					r.win32Error = ERROR_ACCESS_DENIED;
				}
			}

			if (r.win32Error == ERROR_SUCCESS &&
				(intent == VfsIntent::Create || intent == VfsIntent::Write))
			{
				if (!DirExistsW(m.hostRoot))
					EnsureDirRecursiveBool(m.hostRoot);
			}
			return r;
		}
	}

	// 2. Check \Host and \Host\<Drive>
	std::wstring hostRem;
	if (MatchVfsMount(normVfs, L"\\Host", hostRem))
	{
		if (hostRem.empty())
		{
			// Exact \Host -> Synthetic read-only directory
			r.mountKind = VfsMountKind::Synthetic;
			r.normalizedVfsPath = L"\\Host";
			r.isSynthetic = true;
			r.isReadOnly = true;
			r.isMountPoint = true;
			r.virtualAttrs = FILE_ATTRIBUTE_DIRECTORY;
			if (intent == VfsIntent::Write || intent == VfsIntent::Create || intent == VfsIntent::Delete)
				r.win32Error = ERROR_ACCESS_DENIED;
			return r;
		}

		// hostRem starts with '\': extract first component after \Host\ (must be single ASCII letter)
		size_t nextSlash = hostRem.find(L'\\', 1);
		std::wstring driveComp = (nextSlash == std::wstring::npos)
			? hostRem.substr(1)
			: hostRem.substr(1, nextSlash - 1);

		if (driveComp.size() == 1 && IsAsciiAlpha(driveComp[0]))
		{
			WCHAR drive = ToUpperAscii(driveComp[0]);
			std::wstring afterDrive = (nextSlash == std::wstring::npos) ? L"" : hostRem.substr(nextSlash);

			r.mountKind = VfsMountKind::Direct;
			r.normalizedVfsPath = std::wstring(L"\\Host\\") + drive + afterDrive;
			if (afterDrive.empty())
			{
				// Exact \Host\<Drive> -> ensure trailing '\' (e.g. "C:\") so GetFileAttributesW succeeds
				r.hostPath = std::wstring(1, drive) + L":\\";
				r.isMountPoint = true;
			}
			else
			{
				// afterDrive starts with '\'
				r.hostPath = std::wstring(1, drive) + L":" + afterDrive;
			}
			return r;
		}

		// Invalid child under synthetic \Host (e.g. \Host\foo)
		r.mountKind = VfsMountKind::Synthetic;
		r.normalizedVfsPath = std::wstring(L"\\Host") + hostRem;
		r.isSynthetic = true;
		r.isReadOnly = true;
		if (intent == VfsIntent::Write || intent == VfsIntent::Create || intent == VfsIntent::Delete)
			r.win32Error = ERROR_ACCESS_DENIED;
		else
			r.win32Error = (nextSlash == std::wstring::npos) ? ERROR_FILE_NOT_FOUND : ERROR_PATH_NOT_FOUND;
		return r;
	}

	// 3. Overlay FS: root "\" itself
	if (normVfs == L"\\")
	{
		r.mountKind = VfsMountKind::Overlay;
		r.isSynthetic = true;
		r.isMountPoint = true;
		r.virtualAttrs = FILE_ATTRIBUTE_DIRECTORY;
		r.hostPath = GetUpperRootDir();
		r.lowerHostPath = GetLowerRootDir();
		if (intent == VfsIntent::Write || intent == VfsIntent::Create || intent == VfsIntent::Delete)
		{
			r.isReadOnly = true;
			r.win32Error = ERROR_ACCESS_DENIED;
		}
		return r;
	}

	// 4. Overlay FS: non-root paths
	r.mountKind = VfsMountKind::Overlay;
	// Open resolves its disposition matrix itself; do not probe the overlay
	// here and then probe it a second time in WceVfsResolveOpen.
	if (mountOnly)
		return r;
	OverlayProbe p = ProbeOverlayPath(
		normVfs,
		/*needParentsOnLowerHit=*/intent == VfsIntent::Create,
		/*needParentsOnMiss=*/intent != VfsIntent::Enumerate);

	if (p.shadowedByUpperAncestorFile)
	{
		r.hostPath = p.upperPath;
		r.win32Error = ERROR_PATH_NOT_FOUND;
		return r;
	}

	r.existsInUpper = p.existsInUpper;
	r.upperIsDir = p.upperIsDir;
	r.existsInLower = p.existsInLower;
	r.lowerIsDir = p.lowerIsDir;

	if (p.existsInUpper)
	{
		// Upper wins over Lower.
		r.hostPath = p.upperPath;
		if (p.upperIsDir && p.existsInLower && p.lowerIsDir)
			r.lowerHostPath = p.lowerPath;
		r.isReadOnly = false;
		return r;
	}

	if (p.existsInLower)
	{
		// Exists ONLY in Lower (read-only layer).
		r.lowerHostPath = p.lowerPath;
		switch (intent)
		{
		case VfsIntent::Lookup:
		case VfsIntent::Read:
			r.hostPath = p.lowerPath;
			r.isReadOnly = true;
			break;
		case VfsIntent::Enumerate:
			r.hostPath = p.upperPath;
			r.isReadOnly = true;
			break;
		case VfsIntent::Create:
			// Target resolves to Upper for overwrite/create-into-upper callers;
			// existsInLower/lowerIsDir remain set so CreateDirectory / bFailIfExists can reject.
			r.hostPath = p.upperPath;
			r.isReadOnly = false;
			r.needMaterializeParents = !p.parentInUpper;
			break;
		case VfsIntent::Write:
		case VfsIntent::Delete:
			r.hostPath = p.lowerPath;
			r.isReadOnly = true;
			r.win32Error = ERROR_ACCESS_DENIED;
			break;
		}
		return r;
	}

	// Exists in NEITHER Upper nor Lower.
	switch (intent)
	{
	case VfsIntent::Create:
	case VfsIntent::Write:
		r.hostPath = p.upperPath;
		r.isReadOnly = false;
		if (p.componentCount <= 1)
			r.needMaterializeParents = !p.parentInUpper;
		else
			r.needMaterializeParents = (!p.parentInUpper && p.parentInLower);
		break;
	case VfsIntent::Lookup:
	case VfsIntent::Read:
	case VfsIntent::Delete:
		// If parent exists only in Lower, point at lowerPath so host APIs report
		// ERROR_FILE_NOT_FOUND rather than ERROR_PATH_NOT_FOUND.
		r.hostPath = (!p.parentInUpper && p.parentInLower) ? p.lowerPath : p.upperPath;
		break;
	case VfsIntent::Enumerate:
		r.hostPath = p.upperPath;
		r.lowerHostPath = p.lowerPath;
		break;
	}
	return r;
}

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

bool IsDotEntry(const WCHAR* name)
{
	return (name[0] == L'.' && (name[1] == L'\0' || (name[1] == L'.' && name[2] == L'\0')));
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
// Public VFS API implementations (declared in wce_vfs.h)
// ===========================================================================

VfsResult WceVfsResolve(LPCWSTR path, VfsIntent intent)
{
	std::wstring classified;
	DWORD err = ERROR_SUCCESS;
	PathClass pc = ClassifyPath(path, classified, err);

	if (pc == PathClass::Invalid)
	{
		VfsResult r = MakeDefaultResult();
		r.win32Error = err;
		return r;
	}

	if (pc == PathClass::Passthrough)
	{
		VfsResult r = MakeDefaultResult();
		r.mountKind = VfsMountKind::HostPassthrough;
		r.hostPath = std::move(classified);
		return r;
	}

	return ResolveNormalizedVfs(classified, intent, NULL);
}

VfsResult WceVfsResolveOpen(LPCWSTR path, const VfsOpenOptions& options)
{
	std::wstring classified;
	DWORD err = ERROR_SUCCESS;
	PathClass pc = ClassifyPath(path, classified, err);

	if (pc == PathClass::Invalid)
	{
		VfsResult r = MakeDefaultResult();
		r.win32Error = err;
		return r;
	}

	if (pc == PathClass::Passthrough)
	{
		VfsResult r = MakeDefaultResult();
		r.mountKind = VfsMountKind::HostPassthrough;
		r.hostPath = std::move(classified);
		return r;
	}

	const DWORD writeAccessMask =
		GENERIC_WRITE | GENERIC_ALL |
		FILE_WRITE_DATA | FILE_APPEND_DATA |
		DELETE | WRITE_DAC | WRITE_OWNER |
		FILE_WRITE_ATTRIBUTES | FILE_WRITE_EA;

	const bool wantsWrite =
		((options.desiredAccess & writeAccessMask) != 0) ||
		((options.flagsAndAttributes & FILE_FLAG_DELETE_ON_CLOSE) != 0);

	const DWORD disp = options.creationDisposition;
	const bool isCreatingDisp = (disp == CREATE_NEW || disp == CREATE_ALWAYS || disp == OPEN_ALWAYS);

	std::wstring directMountRoot;
	VfsResult base = ResolveNormalizedVfs(classified, VfsIntent::Lookup, &directMountRoot, true);
	if (base.win32Error != ERROR_SUCCESS)
		return base;

	// Synthetic mounts (\, \Host) cannot be opened with CreateFileW
	if (base.isSynthetic)
	{
		base.isReadOnly = true;
		base.win32Error = ERROR_ACCESS_DENIED;
		return base;
	}

	// Direct FS mounts
	if (base.mountKind == VfsMountKind::Direct)
	{
		if (base.isMountPoint && (options.flagsAndAttributes & FILE_FLAG_DELETE_ON_CLOSE) != 0)
		{
			base.isReadOnly = true;
			base.win32Error = ERROR_ACCESS_DENIED;
			return base;
		}
		if (isCreatingDisp && !directMountRoot.empty() && !DirExistsW(directMountRoot))
			EnsureDirRecursiveBool(directMountRoot);
		return base;
	}

	// Overlay FS (non-root): implement full CreateFileW disposition matrix (P0-2)
	OverlayProbe p = ProbeOverlayPath(base.normalizedVfsPath);
	VfsResult r = MakeDefaultResult();
	r.mountKind = VfsMountKind::Overlay;
	r.normalizedVfsPath = base.normalizedVfsPath;

	if (p.shadowedByUpperAncestorFile)
	{
		r.hostPath = p.upperPath;
		r.win32Error = ERROR_PATH_NOT_FOUND;
		return r;
	}

	r.existsInUpper = p.existsInUpper;
	r.upperIsDir = p.upperIsDir;
	r.existsInLower = p.existsInLower;
	r.lowerIsDir = p.lowerIsDir;

	// Case 1: Exists in Upper -> all dispositions operate directly on Upper
	if (p.existsInUpper)
	{
		r.hostPath = p.upperPath;
		if (p.upperIsDir && p.existsInLower && p.lowerIsDir)
			r.lowerHostPath = p.lowerPath;
		r.isReadOnly = false;
		return r;
	}

	// Case 2: Exists ONLY in Lower (not Upper, not shadowed)
	if (p.existsInLower)
	{
		r.lowerHostPath = p.lowerPath;
		switch (disp)
		{
		case OPEN_EXISTING:
			r.hostPath = p.lowerPath;
			r.isReadOnly = true;
			if (wantsWrite)
				r.win32Error = ERROR_ACCESS_DENIED;
			break;

		case CREATE_NEW:
			r.hostPath = p.upperPath;
			r.win32Error = ERROR_FILE_EXISTS;
			break;

		case CREATE_ALWAYS:
			if (p.lowerIsDir)
			{
				r.hostPath = p.lowerPath;
				r.isReadOnly = true;
				r.win32Error = ERROR_ACCESS_DENIED;
			}
			else
			{
				r.hostPath = p.upperPath;
				r.isReadOnly = false;
				r.needMaterializeParents = true;
				r.setAlreadyExistsOnSuccess = true;
			}
			break;

		case OPEN_ALWAYS:
			r.hostPath = p.lowerPath;
			r.isReadOnly = true;
			if (wantsWrite)
			{
				r.win32Error = ERROR_ACCESS_DENIED;
			}
			else
			{
				r.setAlreadyExistsOnSuccess = true;
			}
			break;

		case TRUNCATE_EXISTING:
			r.hostPath = p.lowerPath;
			r.isReadOnly = true;
			r.win32Error = ERROR_ACCESS_DENIED;
			break;

		default:
			r.win32Error = ERROR_INVALID_PARAMETER;
			break;
		}
		return r;
	}

	// Case 3: Exists in NEITHER Upper nor Lower
	switch (disp)
	{
	case CREATE_NEW:
	case CREATE_ALWAYS:
	case OPEN_ALWAYS:
		r.hostPath = p.upperPath;
		r.isReadOnly = false;
		if (p.componentCount <= 1)
			r.needMaterializeParents = true;
		else
			r.needMaterializeParents = (!p.parentInUpper && p.parentInLower);
		break;

	case OPEN_EXISTING:
	case TRUNCATE_EXISTING:
		r.hostPath = (!p.parentInUpper && p.parentInLower) ? p.lowerPath : p.upperPath;
		break;

	default:
		r.win32Error = ERROR_INVALID_PARAMETER;
		break;
	}
	return r;
}

BOOL WceVfsMaterializeParents(const std::wstring& hostFilePath)
{
	if (hostFilePath.empty())
		return FALSE;
	std::wstring parent = DirNameOf(hostFilePath);
	if (parent.empty())
		return TRUE;
	return EnsureDirRecursiveBool(parent) ? TRUE : FALSE;
}

std::wstring WceHostToVfsAlways(const std::wstring& hostPath, bool forCreate)
{
	if (hostPath.empty())
		return L"";

	// Preserve UNC, extended-length, Win32 device, and WinCE device paths unchanged
	if (IsExtendedOrWin32DevicePath(hostPath) || IsUncPath(hostPath) || IsWinCeDeviceName(hostPath))
		return hostPath;

	std::wstring input = hostPath;
	// Repair hybrid \C:\...
	if (input.size() >= 3 && (input[0] == L'\\' || input[0] == L'/') && IsAsciiAlpha(input[1]) && input[2] == L':')
	{
		if (input.size() == 3)
			input = std::wstring(1, ToUpperAscii(input[1])) + L":\\";
		else if (input[3] == L'\\' || input[3] == L'/')
			input = input.substr(1);
	}
	else if (input[0] == L'\\' || input[0] == L'/')
	{
		// Already a WinCE root-relative VFS path
		return NormalizeVfsPath(input);
	}

	std::wstring normHost = NormalizeHostForCompare(input);
	if (normHost.empty())
		return hostPath;

	struct PrefixMapping
	{
		std::wstring hostPrefix;
		std::wstring vfsPrefix;
	};

	std::vector<PrefixMapping> mappings;
	auto addMapping = [&](const std::wstring& rawHostDir, const WCHAR* vfsPrefix) {
		if (rawHostDir.empty())
			return;
		std::wstring nh = NormalizeHostForCompare(rawHostDir);
		if (!nh.empty())
			mappings.push_back({ std::move(nh), vfsPrefix });
	};

	addMapping(GetSafeDocumentsDir(),    L"\\My Documents");
	addMapping(GetSafeTempDir(),         L"\\Temp");
	addMapping(GetSafeWindowsDir(),      L"\\Windows");
	addMapping(GetSafeProgramFilesDir(), L"\\Program Files");
	addMapping(GetSafeAppDataDir(),      L"\\Application Data");
	addMapping(GetSafeStorageCardDir(),  L"\\Storage Card");
	addMapping(GetUpperRootDir(),        L"\\");
	// Do NOT reverse-map read-only Lower (targetDir) onto "\": apps launched outside
	// WCECL_ROOT should see their own folder as writable Direct FS ("\Host\<Drive>\...").

	struct Candidate
	{
		size_t prefixLen;
		std::wstring vfsPath;
	};
	std::vector<Candidate> candidates;

	for (const auto& m : mappings)
	{
		const std::wstring& hp = m.hostPrefix;
		bool matched = false;
		std::wstring rem;

		if (!hp.empty() && hp.back() == L'\\')
		{
			// Drive root prefix like "C:\"
			if (normHost.size() >= hp.size() &&
				_wcsnicmp(normHost.c_str(), hp.c_str(), hp.size()) == 0)
			{
				matched = true;
				if (normHost.size() > hp.size())
					rem = L"\\" + normHost.substr(hp.size());
			}
		}
		else
		{
			if (normHost.size() >= hp.size() &&
				_wcsnicmp(normHost.c_str(), hp.c_str(), hp.size()) == 0 &&
				(normHost.size() == hp.size() || normHost[hp.size()] == L'\\'))
			{
				matched = true;
				rem = normHost.substr(hp.size()); // empty or starts with '\'
			}
		}

		if (matched)
		{
			std::wstring cand;
			if (m.vfsPrefix == L"\\")
				cand = rem.empty() ? L"\\" : rem;
			else
				cand = m.vfsPrefix + rem;
			candidates.push_back({ hp.size(), std::move(cand) });
		}
	}

	// Longest component-boundary prefix match first
	std::stable_sort(candidates.begin(), candidates.end(),
		[](const Candidate& a, const Candidate& b) { return a.prefixLen > b.prefixLen; });

	// Build \Host\<Drive>\... fallback
	std::wstring hostFallback;
	if (normHost.size() >= 2 && IsAsciiAlpha(normHost[0]) && normHost[1] == L':')
	{
		WCHAR drive = ToUpperAscii(normHost[0]);
		hostFallback = std::wstring(L"\\Host\\") + drive;
		if (normHost.size() > 3 && normHost[2] == L'\\')
		{
			hostFallback.push_back(L'\\');
			hostFallback.append(normHost.substr(3));
		}
		candidates.push_back({ 0, hostFallback });
	}

	// Forward-verify each candidate against WceVfsResolve (P0-4)
	const VfsIntent verifyIntent = forCreate ? VfsIntent::Create : VfsIntent::Lookup;
	std::set<std::wstring> tried;
	for (const auto& c : candidates)
	{
		std::wstring key = ToLowerStr(c.vfsPath);
		if (!tried.insert(key).second)
			continue;

		VfsResult vr = WceVfsResolve(c.vfsPath.c_str(), verifyIntent);
		if (vr.win32Error == ERROR_SUCCESS && !vr.hostPath.empty())
		{
			std::wstring resolvedNorm = NormalizeHostForCompare(vr.hostPath);
			if (EqualsIgnoreCase(resolvedNorm, normHost))
				return c.vfsPath;
		}
	}

	return !hostFallback.empty() ? hostFallback : normHost;
}

std::wstring WceHostToVfs(const std::wstring& hostPath, bool forCreate)
{
	if (WceUseHostPathOutput())
		return hostPath;
	return WceHostToVfsAlways(hostPath, forCreate);
}

BOOL WceVfsIsOverlayDirEmpty(const std::wstring& normalizedVfsDir)
{
	std::wstring norm = normalizedVfsDir;
	if (!norm.empty() && (norm[0] == L'\\' || norm[0] == L'/'))
		norm = NormalizeVfsPath(norm);

	// Root "\" always contains reserved mount points
	if (norm.empty() || norm == L"\\")
		return FALSE;

	OverlayProbe p = ProbeOverlayPath(norm, false, false);
	if (p.shadowedByUpperAncestorFile)
		return TRUE;

	auto hostDirHasEntries = [](const std::wstring& dir) -> bool {
		if (dir.empty() || !DirExistsW(dir))
			return false;
		std::wstring pat = dir;
		if (pat.back() != L'\\')
			pat.push_back(L'\\');
		pat.push_back(L'*');
		WIN32_FIND_DATAW fd = {};
		HANDLE h = ::FindFirstFileW(pat.c_str(), &fd);
		if (h == INVALID_HANDLE_VALUE)
			return false;
		bool foundAny = false;
		do
		{
			if (!IsDotEntry(fd.cFileName))
			{
				foundAny = true;
				break;
			}
		} while (::FindNextFileW(h, &fd));
		::FindClose(h);
		return foundAny;
	};

	if (p.existsInUpper)
	{
		if (!p.upperIsDir)
			return TRUE;
		if (hostDirHasEntries(p.upperPath))
			return FALSE;
	}

	if (p.existsInLower && p.lowerIsDir)
	{
		if (hostDirHasEntries(p.lowerPath))
			return FALSE;
	}

	return TRUE;
}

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

// ===========================================================================
// Special Folders & CRT Mode Translation
// ===========================================================================

BOOL WceVfsGetSpecialFolderPath(int nFolder, BOOL fCreate, std::wstring& outPath)
{
	const bool doCreate = (fCreate != FALSE) || ((nFolder & CSIDL_FLAG_CREATE) != 0);
	const int csidl = nFolder & ~CSIDL_FLAG_MASK;

	const WCHAR* vfsPath = NULL;
	switch (csidl)
	{
	case CSIDL_PERSONAL:
		vfsPath = L"\\My Documents";
		break;
	case CSIDL_WINDOWS:
		vfsPath = L"\\Windows";
		break;
	case CSIDL_PROGRAM_FILES:
		vfsPath = L"\\Program Files";
		break;
	case CSIDL_APPDATA:
	case CSIDL_LOCAL_APPDATA:
		vfsPath = L"\\Application Data";
		break;
	case CSIDL_PROGRAMS:
		vfsPath = L"\\Windows\\Start Menu\\Programs";
		break;
	case CSIDL_STARTUP:
		vfsPath = L"\\Windows\\StartUp";
		break;
	case CSIDL_DESKTOP:
	case CSIDL_DESKTOPDIRECTORY:
		vfsPath = L"\\Windows\\Desktop";
		break;
	case CSIDL_FAVORITES:
		vfsPath = L"\\Windows\\Favorites";
		break;
	case CSIDL_FONTS:
		vfsPath = L"\\Windows\\Fonts";
		break;
	case CSIDL_MYPICTURES:
		vfsPath = L"\\My Documents\\My Pictures";
		break;
	case CSIDL_MYMUSIC:
		vfsPath = L"\\My Documents\\My Music";
		break;
	case CSIDL_MYVIDEO:
		vfsPath = L"\\My Documents\\My Video";
		break;
	default:
		break;
	}

	if (vfsPath != NULL)
	{
		VfsResult r = WceVfsResolve(vfsPath, doCreate ? VfsIntent::Create : VfsIntent::Lookup);
		if (r.win32Error != ERROR_SUCCESS || r.hostPath.empty())
			return FALSE;

		if (doCreate)
		{
			if (!EnsureDirRecursiveBool(r.hostPath))
				return FALSE;
		}

		outPath = WceUseHostPathOutput() ? r.hostPath : std::wstring(vfsPath);
		return TRUE;
	}

	// Fallback for unmapped desktop CSIDLs
	WCHAR hostBuf[MAX_PATH] = {};
	if (!::SHGetSpecialFolderPathW(NULL, hostBuf, csidl, doCreate ? TRUE : FALSE))
		return FALSE;

	outPath = WceHostToVfs(hostBuf, false);
	return TRUE;
}

VfsOpenOptions WceModeToOpenOptions(const wchar_t* mode)
{
	VfsOpenOptions opts = {};
	opts.desiredAccess = GENERIC_READ;
	opts.creationDisposition = OPEN_EXISTING;
	opts.flagsAndAttributes = FILE_ATTRIBUTE_NORMAL;

	if (!mode || !mode[0])
		return opts;

	wchar_t primary = 0;
	bool plus = false;
	bool excl = false;

	for (const wchar_t* p = mode; *p; ++p)
	{
		wchar_t c = *p;
		if (c == L',')
			break;
		if (c == L' ' || c == L'\t')
			continue;

		if (!primary && (c == L'r' || c == L'w' || c == L'a'))
			primary = c;
		else if (c == L'+')
			plus = true;
		else if (c == L'x')
			excl = true;
		else if (c == L'D')
			opts.flagsAndAttributes |= FILE_FLAG_DELETE_ON_CLOSE;
		else if (c == L'T')
			opts.flagsAndAttributes |= FILE_ATTRIBUTE_TEMPORARY;
	}

	switch (primary)
	{
	case L'r':
		opts.desiredAccess = plus ? (GENERIC_READ | GENERIC_WRITE) : GENERIC_READ;
		opts.creationDisposition = OPEN_EXISTING;
		break;
	case L'w':
		opts.desiredAccess = plus ? (GENERIC_READ | GENERIC_WRITE) : GENERIC_WRITE;
		opts.creationDisposition = excl ? CREATE_NEW : CREATE_ALWAYS;
		break;
	case L'a':
		opts.desiredAccess = plus
			? (GENERIC_READ | GENERIC_WRITE | FILE_APPEND_DATA)
			: (GENERIC_WRITE | FILE_APPEND_DATA);
		opts.creationDisposition = OPEN_ALWAYS;
		break;
	default:
		opts.desiredAccess = GENERIC_READ;
		opts.creationDisposition = OPEN_EXISTING;
		break;
	}

	return opts;
}

extern "C" DWORD WINAPI WceclResolveReadPathW(LPCWSTR wcePath, LPWSTR outBuf, DWORD outChars)
{
	if (!wcePath || !wcePath[0])
		return 0;
	VfsResult r = WceVfsResolve(wcePath, VfsIntent::Lookup);
	if (r.win32Error != ERROR_SUCCESS || r.isSynthetic || r.hostPath.empty())
		return 0;
	const size_t len = r.hostPath.size();
	if (!outBuf || outChars <= len)
		return 0;
	memcpy(outBuf, r.hostPath.c_str(), (len + 1) * sizeof(WCHAR));
	return static_cast<DWORD>(len);
}
