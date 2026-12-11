#pragma once
#include "stdafx.h"
#include "wce_vfs.h"
#include <cwctype>
#include <string>
#include <vector>

namespace WceVfsInternal
{
// Cache storage and initialization remain exclusively in wce_vfs.cpp.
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

enum class PathClass
{
	Invalid,
	Passthrough,
	VfsRootRelative
};

const VfsMountCache& GetVfsMountCache();
PathClass ClassifyPath(LPCWSTR path, std::wstring& outPath, DWORD& outError);
VfsResult ResolveNormalizedVfs(const std::wstring& normVfs, VfsIntent intent,
	std::wstring* outDirectMountHostRoot, bool mountOnly = false);

static inline std::wstring ToLowerStr(const std::wstring& s)
{
	std::wstring out;
	out.reserve(s.size());
	for (WCHAR c : s)
		out.push_back(static_cast<WCHAR>(towlower(c)));
	return out;
}

static inline bool EqualsIgnoreCase(const std::wstring& a, const std::wstring& b)
{
	return a.size() == b.size() && _wcsicmp(a.c_str(), b.c_str()) == 0;
}

static inline bool DirExistsW(const std::wstring& path)
{
	if (path.empty())
		return false;
	DWORD attr = ::GetFileAttributesW(path.c_str());
	return attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY) != 0;
}

static inline const std::wstring& GetSafeDocumentsDir()    { return GetVfsMountCache().directMounts[0].hostRoot; }
static inline const std::wstring& GetSafeTempDir()         { return GetVfsMountCache().directMounts[1].hostRoot; }
static inline const std::wstring& GetSafeWindowsDir()      { return GetVfsMountCache().directMounts[2].hostRoot; }
static inline const std::wstring& GetSafeProgramFilesDir() { return GetVfsMountCache().directMounts[3].hostRoot; }
static inline const std::wstring& GetSafeAppDataDir()      { return GetVfsMountCache().directMounts[4].hostRoot; }
static inline const std::wstring& GetSafeStorageCardDir()  { return GetVfsMountCache().directMounts[5].hostRoot; }
static inline const std::wstring& GetUpperRootDir()        { return GetVfsMountCache().upperRoot; }
static inline const std::wstring& GetLowerRootDir()        { return GetVfsMountCache().lowerRoot; }
static inline const std::vector<DirectMountSpec>& GetDirectMounts() { return GetVfsMountCache().directMounts; }

static inline bool IsDotEntry(const WCHAR* name)
{
	return (name[0] == L'.' && (name[1] == L'\0' || (name[1] == L'.' && name[2] == L'\0')));
}

} // namespace WceVfsInternal
