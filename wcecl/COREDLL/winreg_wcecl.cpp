// winreg_wcecl.cpp : wce/winreg.h functions
// Implements SysWOW64 VirtualStore-style HKEY_LOCAL_MACHINE virtualization under
// HKCU\Software\WCECL\VirtualStore\HKLM so non-admin WinCE apps can write/read/
// enumerate/delete HKLM keys and values seamlessly while still reading native HKLM.
#include "stdafx.h"
#include "wce_ui_helpers.h"

#include <cwctype>
#include <new>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace
{

static const WCHAR kVirtualStoreRoot[] = L"Software\\WCECL\\VirtualStore\\HKLM";

// Merged (virtual-first) name list for one key. Enumeration only needs names, so the
// per-entry caches below deliberately do not hold payloads or class strings.
// Each cache owns an SRW lock because the registry table lock may be held *shared*
// while a reader rebuilds the cache, which would otherwise be a data race.
struct MergedName
{
	std::wstring name;
	DWORD sourceIndex;
	bool virtualSource;
};

struct MergedNameCache
{
	SRWLOCK lock;
	std::vector<MergedName> names;
	bool valid;
	ULONGLONG generation;
};

struct VirtualRegEntry
{
	HKEY nativeKey;
	HKEY virtKey;
	std::wstring relPath;
	bool nativeWritable;
	MergedNameCache subKeyNames;
	MergedNameCache valueNames;
};

struct SrwExclusiveGuard
{
	SRWLOCK* lock;
	explicit SrwExclusiveGuard(SRWLOCK* l) : lock(l) { ::AcquireSRWLockExclusive(lock); }
	~SrwExclusiveGuard() { ::ReleaseSRWLockExclusive(lock); }
	SrwExclusiveGuard(const SrwExclusiveGuard&) = delete;
	SrwExclusiveGuard& operator=(const SrwExclusiveGuard&) = delete;
};

struct SrwSharedGuard
{
	SRWLOCK* lock;
	explicit SrwSharedGuard(SRWLOCK* l) : lock(l) { ::AcquireSRWLockShared(lock); }
	~SrwSharedGuard() { ::ReleaseSRWLockShared(lock); }
	SrwSharedGuard(const SrwSharedGuard&) = delete;
	SrwSharedGuard& operator=(const SrwSharedGuard&) = delete;
};

using LastErrorPreserver = WcePreserveLastError;

static SRWLOCK g_regLock = SRWLOCK_INIT;
static std::unordered_map<HKEY, VirtualRegEntry*>* g_regTable = nullptr;
// One epoch invalidates aliases and ancestors. Atomic access also allows native
// predefined-root mutations to invalidate caches without taking g_regLock.
static ULONGLONG g_regGeneration = 0;
static LONG InvalidateRegCaches(LONG result)
{
	__atomic_add_fetch(&g_regGeneration, 1ULL, __ATOMIC_RELEASE);
	return result;
}
static MergedNameCache g_rootSubKeyNames = {};
static MergedNameCache g_rootValueNames = {};
static VirtualRegEntry* LookupEntryLocked(HKEY hKey);
static void TryAttachVirtKeyLocked(VirtualRegEntry* entry);

// Predefined roots other than HKLM are never virtual handles, so the shim can pass
// them straight through to the native API without touching g_regLock at all.
static bool IsPredefinedNonHklmKey(HKEY hKey)
{
	if (hKey == HKEY_CLASSES_ROOT || hKey == HKEY_CURRENT_USER ||
		hKey == HKEY_USERS || hKey == HKEY_CURRENT_CONFIG ||
		hKey == HKEY_PERFORMANCE_DATA)
		return true;
#ifdef HKEY_PERFORMANCE_TEXT
	if (hKey == HKEY_PERFORMANCE_TEXT || hKey == HKEY_PERFORMANCE_NLSTEXT)
		return true;
#endif
#ifdef HKEY_DYN_DATA
	if (hKey == HKEY_DYN_DATA)
		return true;
#endif
	return false;
}

// Reader-side guard for g_regLock. Starts shared so concurrent queries proceed in
// parallel; escalates to exclusive only for the rare case where an existing entry
// still needs its virtual subkey handle lazily opened (a mutation of the entry).
class RegTableReadGuard
{
public:
	RegTableReadGuard() : exclusive_(false) { ::AcquireSRWLockShared(&g_regLock); }
	~RegTableReadGuard()
	{
		if (exclusive_)
			::ReleaseSRWLockExclusive(&g_regLock);
		else
			::ReleaseSRWLockShared(&g_regLock);
	}
	RegTableReadGuard(const RegTableReadGuard&) = delete;
	RegTableReadGuard& operator=(const RegTableReadGuard&) = delete;

	// Must be called at most once per guard. On success the guard keeps the entry
	// alive (and, if it escalated, keeps exclusive ownership until destruction).
	VirtualRegEntry* Lookup(HKEY hKey)
	{
		VirtualRegEntry* entry = LookupEntryLocked(hKey);
		if (!entry || entry->virtKey)
			return entry;

		::ReleaseSRWLockShared(&g_regLock);
		::AcquireSRWLockExclusive(&g_regLock);
		exclusive_ = true;
		entry = LookupEntryLocked(hKey); // may have been closed during the upgrade
		if (entry)
			TryAttachVirtKeyLocked(entry);
		return entry;
	}

private:
	bool exclusive_;
};

static std::unordered_map<HKEY, VirtualRegEntry*>& GetRegTableLocked()
{
	if (!g_regTable)
		g_regTable = new std::unordered_map<HKEY, VirtualRegEntry*>();
	return *g_regTable;
}

static VirtualRegEntry* LookupEntryLocked(HKEY hKey)
{
	if (!hKey || !g_regTable)
		return nullptr;
	auto it = g_regTable->find(hKey);
	return (it != g_regTable->end()) ? it->second : nullptr;
}

static HKEY RegisterEntryLocked(
	HKEY nativeKey,
	HKEY virtKey,
	const std::wstring& relPath,
	bool nativeWritable)
{
	VirtualRegEntry* entry = new (std::nothrow) VirtualRegEntry{
		nativeKey,
		virtKey,
		relPath,
		nativeWritable,
		{}, {}
	};
	if (!entry)
		return nullptr;
	HKEY handle = reinterpret_cast<HKEY>(entry);
	GetRegTableLocked()[handle] = entry;
	return handle;
}

static std::wstring ToLowerW(const std::wstring& s)
{
	std::wstring out;
	out.reserve(s.size());
	for (WCHAR c : s)
		out.push_back(static_cast<WCHAR>(towlower(c)));
	return out;
}

static std::wstring NormalizeRelPath(LPCWSTR lpSubKey)
{
	if (!lpSubKey || !*lpSubKey)
		return std::wstring();
	std::wstring out;
	bool prevSlash = true;
	for (const WCHAR* p = lpSubKey; *p; ++p)
	{
		if (*p == L'\\')
		{
			if (!prevSlash)
			{
				out.push_back(L'\\');
				prevSlash = true;
			}
		}
		else
		{
			out.push_back(*p);
			prevSlash = false;
		}
	}
	while (!out.empty() && out.back() == L'\\')
		out.pop_back();
	return out;
}

static std::wstring JoinRelPath(const std::wstring& base, const std::wstring& sub)
{
	if (base.empty())
		return sub;
	if (sub.empty())
		return base;
	std::wstring out = base;
	out.push_back(L'\\');
	out.append(sub);
	return out;
}

static std::wstring MakeVirtualStorePath(const std::wstring& relPath)
{
	if (relPath.empty())
		return std::wstring(kVirtualStoreRoot);
	std::wstring out(kVirtualStoreRoot);
	out.push_back(L'\\');
	out.append(relPath);
	return out;
}

// Resolve (hKey, lpSubKey) into (isHklmTree, fullRelPath).
// Must be called while holding g_regLock.
static bool ResolveHklmPathLocked(HKEY hKey, LPCWSTR lpSubKey, std::wstring& fullRelPath)
{
	if (hKey == HKEY_LOCAL_MACHINE)
	{
		fullRelPath = NormalizeRelPath(lpSubKey);
		return true;
	}
	VirtualRegEntry* entry = LookupEntryLocked(hKey);
	if (entry)
	{
		fullRelPath = JoinRelPath(entry->relPath, NormalizeRelPath(lpSubKey));
		return true;
	}
	return false;
}

static HKEY OpenVirtualKeyIfExists(const std::wstring& relPath, bool wantWrite)
{
	std::wstring virtPath = MakeVirtualStorePath(relPath);
	HKEY vk = NULL;
	if (wantWrite)
	{
		LONG r = ::RegOpenKeyExW(HKEY_CURRENT_USER, virtPath.c_str(), 0, KEY_READ | KEY_WRITE, &vk);
		if (r == ERROR_SUCCESS)
			return vk;
		if (r != ERROR_ACCESS_DENIED)
			return NULL;
	}
	LONG r = ::RegOpenKeyExW(HKEY_CURRENT_USER, virtPath.c_str(), 0, KEY_READ, &vk);
	return (r == ERROR_SUCCESS) ? vk : NULL;
}

static void TryAttachVirtKeyLocked(VirtualRegEntry* entry)
{
	if (!entry || entry->virtKey)
		return;
	entry->virtKey = OpenVirtualKeyIfExists(entry->relPath, true);
	if (entry->virtKey)
	{
		entry->subKeyNames.valid = false;
		entry->valueNames.valid = false;
	}
}

// ---------------------------------------------------------------------------
// Merged enumeration & info helpers (VirtualStore takes precedence over native)
// ---------------------------------------------------------------------------

struct EnumSubKeyItem
{
	std::wstring name;
	std::wstring cls;
	FILETIME lastWriteTime;
};

struct EnumValueItem
{
	std::wstring name;
	DWORD type;
	std::vector<BYTE> data;
};

static void CollectSubKeys(
	HKEY hSrc,
	std::vector<EnumSubKeyItem>& out,
	std::unordered_set<std::wstring>& seenLower)
{
	if (!hSrc)
		return;

	DWORD maxNameLen = 0, maxClassLen = 0;
	::RegQueryInfoKeyW(
		hSrc, NULL, NULL, NULL,
		NULL, &maxNameLen, &maxClassLen,
		NULL, NULL, NULL, NULL, NULL);

	DWORD nameCap = (maxNameLen + 1 > 260u) ? (maxNameLen + 1) : 260u;
	DWORD classCap = (maxClassLen + 1 > 64u) ? (maxClassLen + 1) : 64u;
	std::vector<WCHAR> nameBuf(nameCap);
	std::vector<WCHAR> classBuf(classCap);

	for (DWORD idx = 0; ; ++idx)
	{
		bool done = false;
		for (int attempt = 0; attempt < 8; ++attempt)
		{
			DWORD nameLen = static_cast<DWORD>(nameBuf.size());
			DWORD classLen = static_cast<DWORD>(classBuf.size());
			FILETIME ft = {};
			LONG r = ::RegEnumKeyExW(
				hSrc, idx,
				nameBuf.data(), &nameLen,
				NULL,
				classBuf.data(), &classLen,
				&ft);
			if (r == ERROR_NO_MORE_ITEMS)
			{
				done = true;
				break;
			}
			if (r == ERROR_MORE_DATA)
			{
				if (nameBuf.size() < 65536u)
					nameBuf.resize(nameBuf.size() * 2u);
				if (classBuf.size() < 65536u)
					classBuf.resize(classBuf.size() * 2u);
				continue;
			}
			if (r != ERROR_SUCCESS)
			{
				done = true;
				break;
			}

			std::wstring name(nameBuf.data(), nameLen);
			std::wstring lower = ToLowerW(name);
			if (seenLower.insert(lower).second)
			{
				std::wstring cls(classBuf.data(), classLen);
				out.push_back(EnumSubKeyItem{ std::move(name), std::move(cls), ft });
			}
			break;
		}
		if (done)
			break;
	}
}

static void CollectValues(
	HKEY hSrc,
	std::vector<EnumValueItem>& out,
	std::unordered_set<std::wstring>& seenLower)
{
	if (!hSrc)
		return;

	DWORD maxValNameLen = 0, maxValDataLen = 0;
	::RegQueryInfoKeyW(
		hSrc, NULL, NULL, NULL,
		NULL, NULL, NULL,
		NULL, &maxValNameLen, &maxValDataLen, NULL, NULL);

	DWORD nameCap = (maxValNameLen + 1 > 260u) ? (maxValNameLen + 1) : 260u;
	DWORD dataCap = (maxValDataLen > 64u) ? maxValDataLen : 64u;
	std::vector<WCHAR> nameBuf(nameCap);
	std::vector<BYTE> dataBuf(dataCap);

	static constexpr size_t kMaxDataCap = 16u * 1024u * 1024u;

	for (DWORD idx = 0; ; ++idx)
	{
		bool done = false;
		for (int attempt = 0; attempt < 8; ++attempt)
		{
			DWORD nameLen = static_cast<DWORD>(nameBuf.size());
			DWORD dataLen = static_cast<DWORD>(dataBuf.size());
			DWORD type = 0;
			LONG r = ::RegEnumValueW(
				hSrc, idx,
				nameBuf.data(), &nameLen,
				NULL, &type,
				dataBuf.data(), &dataLen);
			if (r == ERROR_NO_MORE_ITEMS)
			{
				done = true;
				break;
			}
			if (r == ERROR_MORE_DATA)
			{
				if (dataLen > dataBuf.size() && dataLen <= kMaxDataCap)
				{
					dataBuf.resize(dataLen);
				}
				else if (nameBuf.size() < 65536u)
				{
					nameBuf.resize(nameBuf.size() * 2u);
				}
				else if (dataBuf.size() < kMaxDataCap)
				{
					size_t nextSz = dataBuf.size() * 2u;
					dataBuf.resize(nextSz > kMaxDataCap ? kMaxDataCap : nextSz);
				}
				else
				{
					done = true;
					break;
				}
				continue;
			}
			if (r != ERROR_SUCCESS)
			{
				done = true;
				break;
			}

			std::wstring name(nameBuf.data(), nameLen);
			std::wstring lower = ToLowerW(name);
			if (seenLower.insert(lower).second)
			{
				std::vector<BYTE> payload;
				if (dataLen > 0)
					payload.assign(dataBuf.begin(), dataBuf.begin() + dataLen);
				out.push_back(EnumValueItem{ std::move(name), type, std::move(payload) });
			}
			break;
		}
		if (done)
			break;
	}
}

static bool ReadKeyClass(HKEY hKey, std::wstring& outClass)
{
	if (!hKey)
		return false;
	DWORD classLen = 0;
	LONG r = ::RegQueryInfoKeyW(
		hKey, NULL, &classLen, NULL,
		NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL);
	if (r != ERROR_SUCCESS || classLen == 0)
		return false;
	std::vector<WCHAR> buf(classLen + 1u);
	DWORD cap = static_cast<DWORD>(buf.size());
	r = ::RegQueryInfoKeyW(
		hKey, buf.data(), &cap, NULL,
		NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL);
	if (r != ERROR_SUCCESS)
		return false;
	outClass.assign(buf.data(), cap);
	return !outClass.empty();
}

static LSTATUS QueryValueMerged(
	HKEY virtKey,
	HKEY nativeKey,
	LPCWSTR lpValueName,
	LPDWORD lpReserved,
	LPDWORD lpType,
	LPBYTE lpData,
	LPDWORD lpcbData)
{
	if (virtKey)
	{
		DWORD savedCb = lpcbData ? *lpcbData : 0;
		LSTATUS vr = ::RegQueryValueExW(virtKey, lpValueName, lpReserved, lpType, lpData, lpcbData);
		if (vr != ERROR_FILE_NOT_FOUND || !nativeKey)
			return vr;
		if (lpcbData)
			*lpcbData = savedCb;
	}
	if (nativeKey)
		return ::RegQueryValueExW(nativeKey, lpValueName, lpReserved, lpType, lpData, lpcbData);
	return ERROR_INVALID_HANDLE;
}

// Caller holds g_regLock (shared is sufficient) to pin the entry/handles,
// then the cache's exclusive lock. Never acquire g_regLock in reverse.
// Only names and source locators are cached; no classes or value payloads.
static void RefreshMergedNames(MergedNameCache& cache, HKEY virtKey,
	HKEY nativeKey, bool values, DWORD dwIndex)
{
	const ULONGLONG generation = __atomic_load_n(&g_regGeneration, __ATOMIC_ACQUIRE);
	if (dwIndex != 0 && cache.valid && cache.generation == generation)
		return;
	std::vector<MergedName> names;
	std::unordered_set<std::wstring> seen;
	for (int layer = 0; layer != 2; ++layer)
	{
		HKEY key = layer == 0 ? virtKey : nativeKey;
		if (!key)
			continue;
		DWORD maxName = 0;
		::RegQueryInfoKeyW(key, NULL, NULL, NULL, NULL,
			values ? NULL : &maxName, NULL, NULL,
			values ? &maxName : NULL, NULL, NULL, NULL);
		std::vector<WCHAR> buf(maxName + 1 > 260u ? maxName + 1 : 260u);
		for (DWORD index = 0; ; ++index)
		{
			LONG result = ERROR_MORE_DATA;
			DWORD length = 0;
			for (int attempt = 0; attempt < 8; ++attempt)
			{
				length = static_cast<DWORD>(buf.size());
				result = values
					? ::RegEnumValueW(key, index, buf.data(), &length, NULL, NULL, NULL, NULL)
					: ::RegEnumKeyExW(key, index, buf.data(), &length, NULL, NULL, NULL, NULL);
				if (result != ERROR_MORE_DATA || buf.size() >= 65536u)
					break;
				buf.resize(buf.size() * 2u);
			}
			if (result != ERROR_SUCCESS)
				break;
			std::wstring name(buf.data(), length);
			if (seen.insert(ToLowerW(name)).second)
				names.push_back(MergedName{std::move(name), index, layer == 0});
		}
	}
	cache.names.swap(names);
	// Keep the starting epoch: a native-root mutation during collection must
	// force a rebuild next time, not mark a potentially mixed snapshot current.
	cache.generation = generation;
	cache.valid = true;
}

static LSTATUS EnumKeyMerged(
	HKEY virtKey,
	HKEY nativeKey,
	DWORD dwIndex,
	LPWSTR lpName,
	LPDWORD lpcchName,
	LPDWORD lpReserved,
	LPWSTR lpClass,
	LPDWORD lpcchClass,
	PFILETIME lpftLastWriteTime,
	MergedNameCache& cache)
{
	if (virtKey && !nativeKey)
		return ::RegEnumKeyExW(virtKey, dwIndex, lpName, lpcchName, lpReserved, lpClass, lpcchClass, lpftLastWriteTime);
	if (!virtKey && nativeKey)
		return ::RegEnumKeyExW(nativeKey, dwIndex, lpName, lpcchName, lpReserved, lpClass, lpcchClass, lpftLastWriteTime);
	if (!virtKey && !nativeKey)
		return ERROR_INVALID_HANDLE;

	if (!lpName || !lpcchName || lpReserved != NULL || (lpClass != NULL && lpcchClass == NULL))
		return ERROR_INVALID_PARAMETER;

	SrwExclusiveGuard cacheGuard(&cache.lock);
	RefreshMergedNames(cache, virtKey, nativeKey, false, dwIndex);
	if (dwIndex >= cache.names.size())
		return ERROR_NO_MORE_ITEMS;

	const MergedName& selected = cache.names[dwIndex];
	EnumSubKeyItem item;
	item.name = selected.name;
	HKEY source = selected.virtualSource ? virtKey : nativeKey;
	// Fetch metadata by the saved source index, not by opening the child:
	// enumeration rights need not imply KEY_QUERY_VALUE on that child.
	std::vector<WCHAR> nameBuf(selected.name.size() + 1u);
	std::vector<WCHAR> classBuf(64u);
	LONG metadataResult = ERROR_MORE_DATA;
	for (int attempt = 0; attempt < 8; ++attempt)
	{
		DWORD nameLen = static_cast<DWORD>(nameBuf.size());
		DWORD classLen = static_cast<DWORD>(classBuf.size());
		metadataResult = ::RegEnumKeyExW(source, selected.sourceIndex,
			nameBuf.data(), &nameLen, NULL, classBuf.data(), &classLen, &item.lastWriteTime);
		if (metadataResult == ERROR_SUCCESS)
		{
			item.cls.assign(classBuf.data(), classLen);
			break;
		}
		if (metadataResult != ERROR_MORE_DATA)
			return metadataResult;
		nameBuf.resize(nameBuf.size() * 2u);
		classBuf.resize(classBuf.size() * 2u);
	}
	if (metadataResult != ERROR_SUCCESS)
		return metadataResult;
	DWORD reqNameChars = static_cast<DWORD>(item.name.size());
	DWORD reqClassChars = static_cast<DWORD>(item.cls.size());

	if (*lpcchName <= reqNameChars)
		return ERROR_MORE_DATA;
	if (lpClass != NULL && *lpcchClass <= reqClassChars)
		return ERROR_MORE_DATA;

	memcpy(lpName, item.name.c_str(), (reqNameChars + 1u) * sizeof(WCHAR));
	*lpcchName = reqNameChars;

	if (lpClass != NULL)
	{
		memcpy(lpClass, item.cls.c_str(), (reqClassChars + 1u) * sizeof(WCHAR));
		*lpcchClass = reqClassChars;
	}
	else if (lpcchClass != NULL)
	{
		*lpcchClass = reqClassChars;
	}

	if (lpftLastWriteTime != NULL)
		*lpftLastWriteTime = item.lastWriteTime;

	return ERROR_SUCCESS;
}

static LSTATUS EnumValueMerged(
	HKEY virtKey,
	HKEY nativeKey,
	DWORD dwIndex,
	LPWSTR lpValueName,
	LPDWORD lpcchValueName,
	LPDWORD lpReserved,
	LPDWORD lpType,
	LPBYTE lpData,
	LPDWORD lpcbData,
	MergedNameCache& cache)
{
	if (virtKey && !nativeKey)
		return ::RegEnumValueW(virtKey, dwIndex, lpValueName, lpcchValueName, lpReserved, lpType, lpData, lpcbData);
	if (!virtKey && nativeKey)
		return ::RegEnumValueW(nativeKey, dwIndex, lpValueName, lpcchValueName, lpReserved, lpType, lpData, lpcbData);
	if (!virtKey && !nativeKey)
		return ERROR_INVALID_HANDLE;

	if (!lpValueName || !lpcchValueName || lpReserved != NULL || (lpData != NULL && lpcbData == NULL))
		return ERROR_INVALID_PARAMETER;

	SrwExclusiveGuard cacheGuard(&cache.lock);
	RefreshMergedNames(cache, virtKey, nativeKey, true, dwIndex);
	if (dwIndex >= cache.names.size())
		return ERROR_NO_MORE_ITEMS;

	const std::wstring& name = cache.names[dwIndex].name;
	DWORD reqNameChars = static_cast<DWORD>(name.size());
	DWORD reqDataBytes = 0;
	LONG result = QueryValueMerged(virtKey, nativeKey, name.c_str(), NULL,
		lpType, NULL, &reqDataBytes);
	if (result != ERROR_SUCCESS)
		return result;

	if (*lpcchValueName <= reqNameChars)
	{
		if (lpcbData != NULL)
			*lpcbData = reqDataBytes;
		return ERROR_MORE_DATA;
	}

	memcpy(lpValueName, name.c_str(), (reqNameChars + 1u) * sizeof(WCHAR));
	*lpcchValueName = reqNameChars;

	if (lpData != NULL)
	{
		if (*lpcbData < reqDataBytes)
		{
			*lpcbData = reqDataBytes;
			return ERROR_MORE_DATA;
		}
		// Use a temporary only for this selected value, preserving the merged
		// API's no-partial-copy behavior when the caller's buffer is too small.
		std::vector<BYTE> payload(reqDataBytes ? reqDataBytes : 1u);
		DWORD actual = reqDataBytes;
		result = QueryValueMerged(virtKey, nativeKey, name.c_str(), NULL,
			lpType, payload.data(), &actual);
		*lpcbData = actual;
		if (result != ERROR_SUCCESS)
			return result;
		if (actual)
			memcpy(lpData, payload.data(), actual);
	}
	else if (lpcbData != NULL)
	{
		*lpcbData = reqDataBytes;
	}

	return ERROR_SUCCESS;
}

static LSTATUS QueryInfoMerged(
	HKEY virtKey,
	HKEY nativeKey,
	LPWSTR lpClass,
	LPDWORD lpcchClass,
	LPDWORD lpReserved,
	LPDWORD lpcSubKeys,
	LPDWORD lpcbMaxSubKeyLen,
	LPDWORD lpcbMaxClassLen,
	LPDWORD lpcValues,
	LPDWORD lpcbMaxValueNameLen,
	LPDWORD lpcbMaxValueLen,
	LPDWORD lpcbSecurityDescriptor,
	PFILETIME lpftLastWriteTime)
{
	if (virtKey && !nativeKey)
	{
		return ::RegQueryInfoKeyW(
			virtKey, lpClass, lpcchClass, lpReserved,
			lpcSubKeys, lpcbMaxSubKeyLen, lpcbMaxClassLen,
			lpcValues, lpcbMaxValueNameLen, lpcbMaxValueLen,
			lpcbSecurityDescriptor, lpftLastWriteTime);
	}
	if (!virtKey && nativeKey)
	{
		return ::RegQueryInfoKeyW(
			nativeKey, lpClass, lpcchClass, lpReserved,
			lpcSubKeys, lpcbMaxSubKeyLen, lpcbMaxClassLen,
			lpcValues, lpcbMaxValueNameLen, lpcbMaxValueLen,
			lpcbSecurityDescriptor, lpftLastWriteTime);
	}
	if (!virtKey && !nativeKey)
		return ERROR_INVALID_HANDLE;

	if (lpReserved != NULL || (lpClass != NULL && lpcchClass == NULL))
		return ERROR_INVALID_PARAMETER;

	DWORD virtSecDesc = 0, nativeSecDesc = 0;
	FILETIME virtFt = {}, nativeFt = {};
	LONG rVirt = ::RegQueryInfoKeyW(
		virtKey, NULL, NULL, NULL,
		NULL, NULL, NULL, NULL, NULL, NULL,
		&virtSecDesc, &virtFt);
	LONG rNative = ::RegQueryInfoKeyW(
		nativeKey, NULL, NULL, NULL,
		NULL, NULL, NULL, NULL, NULL, NULL,
		&nativeSecDesc, &nativeFt);
	if (rVirt != ERROR_SUCCESS && rNative != ERROR_SUCCESS)
		return rVirt;

	LSTATUS status = ERROR_SUCCESS;

	if (lpClass != NULL || lpcchClass != NULL)
	{
		std::wstring keyClass;
		if (!ReadKeyClass(virtKey, keyClass))
			ReadKeyClass(nativeKey, keyClass);
		DWORD reqClassChars = static_cast<DWORD>(keyClass.size());
		if (lpClass != NULL)
		{
			if (*lpcchClass <= reqClassChars)
			{
				*lpcchClass = reqClassChars;
				status = ERROR_MORE_DATA;
			}
			else
			{
				memcpy(lpClass, keyClass.c_str(), (reqClassChars + 1u) * sizeof(WCHAR));
				*lpcchClass = reqClassChars;
			}
		}
		else
		{
			*lpcchClass = reqClassChars;
		}
	}

	if (lpcSubKeys || lpcbMaxSubKeyLen || lpcbMaxClassLen)
	{
		std::vector<EnumSubKeyItem> subkeys;
		std::unordered_set<std::wstring> seenSubKeys;
		CollectSubKeys(virtKey, subkeys, seenSubKeys);
		CollectSubKeys(nativeKey, subkeys, seenSubKeys);

		DWORD maxName = 0, maxCls = 0;
		for (const auto& sk : subkeys)
		{
			if (sk.name.size() > maxName)
				maxName = static_cast<DWORD>(sk.name.size());
			if (sk.cls.size() > maxCls)
				maxCls = static_cast<DWORD>(sk.cls.size());
		}
		if (lpcSubKeys)
			*lpcSubKeys = static_cast<DWORD>(subkeys.size());
		if (lpcbMaxSubKeyLen)
			*lpcbMaxSubKeyLen = maxName;
		if (lpcbMaxClassLen)
			*lpcbMaxClassLen = maxCls;
	}

	if (lpcValues || lpcbMaxValueNameLen || lpcbMaxValueLen)
	{
		std::vector<EnumValueItem> values;
		std::unordered_set<std::wstring> seenValues;
		CollectValues(virtKey, values, seenValues);
		CollectValues(nativeKey, values, seenValues);

		DWORD maxValName = 0, maxValLen = 0;
		for (const auto& v : values)
		{
			if (v.name.size() > maxValName)
				maxValName = static_cast<DWORD>(v.name.size());
			if (v.data.size() > maxValLen)
				maxValLen = static_cast<DWORD>(v.data.size());
		}
		if (lpcValues)
			*lpcValues = static_cast<DWORD>(values.size());
		if (lpcbMaxValueNameLen)
			*lpcbMaxValueNameLen = maxValName;
		if (lpcbMaxValueLen)
			*lpcbMaxValueLen = maxValLen;
	}

	if (lpcbSecurityDescriptor)
		*lpcbSecurityDescriptor = (virtSecDesc > nativeSecDesc) ? virtSecDesc : nativeSecDesc;

	if (lpftLastWriteTime)
	{
		if (rVirt == ERROR_SUCCESS && rNative == ERROR_SUCCESS)
			*lpftLastWriteTime = (::CompareFileTime(&virtFt, &nativeFt) >= 0) ? virtFt : nativeFt;
		else if (rVirt == ERROR_SUCCESS)
			*lpftLastWriteTime = virtFt;
		else
			*lpftLastWriteTime = nativeFt;
	}

	return status;
}

} // anonymous namespace

// ---------------------------------------------------------------------------
// Cross-unit helper for RegFlushKey_WCECL in phasef_core_wcecl.cpp
// ---------------------------------------------------------------------------
extern "C" LONG WceRegFlushKey(HKEY hKey)
{
	LastErrorPreserver preserveLastError;
	if (IsPredefinedNonHklmKey(hKey))
		return InvalidateRegCaches(::RegFlushKey(hKey));
	{
		SrwExclusiveGuard guard(&g_regLock);
		InvalidateRegCaches(ERROR_SUCCESS);
		if (VirtualRegEntry* entry = LookupEntryLocked(hKey))
		{
			LONG res = ERROR_SUCCESS;
			bool flushedAny = false;
			if (entry->virtKey)
			{
				LONG r = ::RegFlushKey(entry->virtKey);
				if (r == ERROR_SUCCESS)
					flushedAny = true;
				else
					res = r;
			}
			if (entry->nativeKey)
			{
				LONG r = ::RegFlushKey(entry->nativeKey);
				if (r == ERROR_SUCCESS)
					flushedAny = true;
				else if (res == ERROR_SUCCESS)
					res = r;
			}
			return flushedAny ? ERROR_SUCCESS : res;
		}
		if (hKey == HKEY_LOCAL_MACHINE)
		{
			HKEY tmpVirt = OpenVirtualKeyIfExists(std::wstring(), false);
			if (tmpVirt)
			{
				::RegFlushKey(tmpVirt);
				::RegCloseKey(tmpVirt);
			}
			return ::RegFlushKey(HKEY_LOCAL_MACHINE);
		}
	}
	return InvalidateRegCaches(::RegFlushKey(hKey));
}

// ---------------------------------------------------------------------------
// Exported COREDLL Registry Functions
// ---------------------------------------------------------------------------

LSTATUS RegQueryInfoKeyW_WCECL(
	HKEY      hKey,
	LPWSTR    lpClass,
	LPDWORD   lpcchClass,
	LPDWORD   lpReserved,
	LPDWORD   lpcSubKeys,
	LPDWORD   lpcbMaxSubKeyLen,
	LPDWORD   lpcbMaxClassLen,
	LPDWORD   lpcValues,
	LPDWORD   lpcbMaxValueNameLen,
	LPDWORD   lpcbMaxValueLen,
	LPDWORD   lpcbSecurityDescriptor,
	PFILETIME lpftLastWriteTime)
{
	LastErrorPreserver preserveLastError;
	if (IsPredefinedNonHklmKey(hKey))
		return ::RegQueryInfoKeyW(hKey, lpClass, lpcchClass, lpReserved,
			lpcSubKeys, lpcbMaxSubKeyLen, lpcbMaxClassLen, lpcValues,
			lpcbMaxValueNameLen, lpcbMaxValueLen, lpcbSecurityDescriptor, lpftLastWriteTime);
	{
		RegTableReadGuard guard;
		if (VirtualRegEntry* entry = guard.Lookup(hKey))
		{
			return QueryInfoMerged(
				entry->virtKey, entry->nativeKey,
				lpClass, lpcchClass, lpReserved,
				lpcSubKeys, lpcbMaxSubKeyLen, lpcbMaxClassLen,
				lpcValues, lpcbMaxValueNameLen, lpcbMaxValueLen,
				lpcbSecurityDescriptor, lpftLastWriteTime);
		}
		if (hKey == HKEY_LOCAL_MACHINE)
		{
			HKEY tmpVirt = OpenVirtualKeyIfExists(std::wstring(), false);
			LSTATUS res = QueryInfoMerged(
				tmpVirt, HKEY_LOCAL_MACHINE,
				lpClass, lpcchClass, lpReserved,
				lpcSubKeys, lpcbMaxSubKeyLen, lpcbMaxClassLen,
				lpcValues, lpcbMaxValueNameLen, lpcbMaxValueLen,
				lpcbSecurityDescriptor, lpftLastWriteTime);
			if (tmpVirt)
				::RegCloseKey(tmpVirt);
			return res;
		}
	}
	return ::RegQueryInfoKeyW(
		hKey, lpClass, lpcchClass, lpReserved,
		lpcSubKeys, lpcbMaxSubKeyLen, lpcbMaxClassLen,
		lpcValues, lpcbMaxValueNameLen, lpcbMaxValueLen,
		lpcbSecurityDescriptor, lpftLastWriteTime);
}

LSTATUS RegEnumValueW_WCECL(
	HKEY    hKey,
	DWORD   dwIndex,
	LPWSTR  lpValueName,
	LPDWORD lpcchValueName,
	LPDWORD lpReserved,
	LPDWORD lpType,
	LPBYTE  lpData,
	LPDWORD lpcbData)
{
	LastErrorPreserver preserveLastError;
	if (IsPredefinedNonHklmKey(hKey))
		return ::RegEnumValueW(hKey, dwIndex, lpValueName, lpcchValueName, lpReserved, lpType, lpData, lpcbData);
	{
		RegTableReadGuard guard;
		if (VirtualRegEntry* entry = guard.Lookup(hKey))
		{
			return EnumValueMerged(
				entry->virtKey, entry->nativeKey,
				dwIndex, lpValueName, lpcchValueName,
				lpReserved, lpType, lpData, lpcbData, entry->valueNames);
		}
		if (hKey == HKEY_LOCAL_MACHINE)
		{
			HKEY tmpVirt = OpenVirtualKeyIfExists(std::wstring(), false);
			LSTATUS res = EnumValueMerged(
				tmpVirt, HKEY_LOCAL_MACHINE,
				dwIndex, lpValueName, lpcchValueName,
				lpReserved, lpType, lpData, lpcbData, g_rootValueNames);
			if (tmpVirt)
				::RegCloseKey(tmpVirt);
			return res;
		}
	}
	return ::RegEnumValueW(hKey, dwIndex, lpValueName, lpcchValueName, lpReserved, lpType, lpData, lpcbData);
}

LONG APIENTRY RegEnumKeyExW_WCECL(
	HKEY      hKey,
	DWORD     dwIndex,
	LPWSTR    lpName,
	LPDWORD   lpcchName,
	LPDWORD   lpReserved,
	LPWSTR    lpClass,
	LPDWORD   lpcchClass,
	PFILETIME lpftLastWriteTime)
{
	LastErrorPreserver preserveLastError;
	if (IsPredefinedNonHklmKey(hKey))
		return ::RegEnumKeyExW(hKey, dwIndex, lpName, lpcchName, lpReserved, lpClass, lpcchClass, lpftLastWriteTime);
	{
		RegTableReadGuard guard;
		if (VirtualRegEntry* entry = guard.Lookup(hKey))
		{
			return EnumKeyMerged(
				entry->virtKey, entry->nativeKey,
				dwIndex, lpName, lpcchName,
				lpReserved, lpClass, lpcchClass, lpftLastWriteTime, entry->subKeyNames);
		}
		if (hKey == HKEY_LOCAL_MACHINE)
		{
			HKEY tmpVirt = OpenVirtualKeyIfExists(std::wstring(), false);
			LSTATUS res = EnumKeyMerged(
				tmpVirt, HKEY_LOCAL_MACHINE,
				dwIndex, lpName, lpcchName,
				lpReserved, lpClass, lpcchClass, lpftLastWriteTime, g_rootSubKeyNames);
			if (tmpVirt)
				::RegCloseKey(tmpVirt);
			return res;
		}
	}
	return ::RegEnumKeyExW(hKey, dwIndex, lpName, lpcchName, lpReserved, lpClass, lpcchClass, lpftLastWriteTime);
}

LONG APIENTRY RegOpenKeyExW_WCECL(
	HKEY hKey,
	LPCWSTR lpSubKey,
	DWORD ulOptions,
	REGSAM samDesired,
	PHKEY phkResult)
{
	LastErrorPreserver preserveLastError;
	(void)ulOptions;
	if (!phkResult)
		return ERROR_INVALID_PARAMETER;

	if (IsPredefinedNonHklmKey(hKey))
	{
		LONG result = ::RegOpenKeyExW(hKey, lpSubKey, 0,
			samDesired ? samDesired : (KEY_READ | KEY_WRITE), phkResult);
		if (samDesired == 0 && result == ERROR_ACCESS_DENIED)
			result = ::RegOpenKeyExW(hKey, lpSubKey, 0, KEY_READ, phkResult);
		return result;
	}

	std::wstring fullRelPath;
	{
		SrwExclusiveGuard guard(&g_regLock);
		if (ResolveHklmPathLocked(hKey, lpSubKey, fullRelPath))
		{
			HKEY virtKey = OpenVirtualKeyIfExists(fullRelPath, true);
			HKEY nativeKey = NULL;
			bool nativeWritable = false;
			LONG nativeRes = ERROR_FILE_NOT_FOUND;

			if (samDesired == 0)
			{
				nativeRes = ::RegOpenKeyExW(HKEY_LOCAL_MACHINE, fullRelPath.c_str(), 0, KEY_READ | KEY_WRITE, &nativeKey);
				if (nativeRes == ERROR_SUCCESS)
				{
					nativeWritable = true;
				}
				else if (nativeRes == ERROR_ACCESS_DENIED)
				{
					nativeRes = ::RegOpenKeyExW(HKEY_LOCAL_MACHINE, fullRelPath.c_str(), 0, KEY_READ, &nativeKey);
				}
			}
			else
			{
				nativeRes = ::RegOpenKeyExW(HKEY_LOCAL_MACHINE, fullRelPath.c_str(), 0, samDesired, &nativeKey);
				if (nativeRes == ERROR_SUCCESS)
				{
					nativeWritable = (samDesired & (KEY_WRITE | KEY_SET_VALUE | KEY_CREATE_SUB_KEY | KEY_ALL_ACCESS)) != 0;
				}
				else if (nativeRes == ERROR_ACCESS_DENIED)
				{
					nativeRes = ::RegOpenKeyExW(HKEY_LOCAL_MACHINE, fullRelPath.c_str(), 0, KEY_READ, &nativeKey);
				}
			}
			if (nativeRes != ERROR_SUCCESS)
				nativeKey = NULL;

			if (!virtKey && !nativeKey)
				return (nativeRes != ERROR_SUCCESS) ? nativeRes : ERROR_FILE_NOT_FOUND;

			HKEY wrapped = RegisterEntryLocked(nativeKey, virtKey, fullRelPath, nativeWritable);
			if (!wrapped)
			{
				if (virtKey)
					::RegCloseKey(virtKey);
				if (nativeKey)
					::RegCloseKey(nativeKey);
				return ERROR_NOT_ENOUGH_MEMORY;
			}
			*phkResult = wrapped;
			return ERROR_SUCCESS;
		}
	}

	// Non-HKLM tree: pass straight through to native Win32 (preserving WinCE samDesired == 0).
	if (samDesired == 0)
	{
		LONG result = ::RegOpenKeyExW(hKey, lpSubKey, 0, KEY_READ | KEY_WRITE, phkResult);
		if (result == ERROR_ACCESS_DENIED)
			result = ::RegOpenKeyExW(hKey, lpSubKey, 0, KEY_READ, phkResult);
		return result;
	}
	return ::RegOpenKeyExW(hKey, lpSubKey, 0, samDesired, phkResult);
}

LONG APIENTRY RegSetValueExW_WCECL(
	HKEY hKey,
	LPCWSTR lpValueName,
	DWORD Reserved,
	DWORD dwType,
	CONST BYTE* lpData,
	DWORD cbData)
{
	LastErrorPreserver preserveLastError;
	if (IsPredefinedNonHklmKey(hKey))
		return InvalidateRegCaches(::RegSetValueExW(hKey, lpValueName, Reserved, dwType, lpData, cbData));
	{
		SrwExclusiveGuard guard(&g_regLock);
		InvalidateRegCaches(ERROR_SUCCESS);
		if (VirtualRegEntry* entry = LookupEntryLocked(hKey))
		{
			TryAttachVirtKeyLocked(entry);
			if (entry->nativeKey && entry->nativeWritable && !entry->virtKey)
			{
				LONG nr = ::RegSetValueExW(entry->nativeKey, lpValueName, Reserved, dwType, lpData, cbData);
				if (nr != ERROR_ACCESS_DENIED)
					return nr;
				entry->nativeWritable = false;
			}

			if (!entry->virtKey)
			{
				std::wstring virtPath = MakeVirtualStorePath(entry->relPath);
				HKEY newVirt = NULL;
				LONG cr = ::RegCreateKeyExW(
					HKEY_CURRENT_USER, virtPath.c_str(), 0, NULL, 0,
					KEY_READ | KEY_WRITE, NULL, &newVirt, NULL);
				if (cr != ERROR_SUCCESS)
					return cr;
				entry->virtKey = newVirt;
			}

			LONG vr = ::RegSetValueExW(entry->virtKey, lpValueName, Reserved, dwType, lpData, cbData);
			if (vr == ERROR_ACCESS_DENIED)
			{
				// Reopen virtKey with write access if it had been opened read-only.
				std::wstring virtPath = MakeVirtualStorePath(entry->relPath);
				HKEY rwVirt = NULL;
				if (::RegCreateKeyExW(
						HKEY_CURRENT_USER, virtPath.c_str(), 0, NULL, 0,
						KEY_READ | KEY_WRITE, NULL, &rwVirt, NULL) == ERROR_SUCCESS)
				{
					::RegCloseKey(entry->virtKey);
					entry->virtKey = rwVirt;
					vr = ::RegSetValueExW(entry->virtKey, lpValueName, Reserved, dwType, lpData, cbData);
				}
			}
			return vr;
		}
		if (hKey == HKEY_LOCAL_MACHINE)
		{
			HKEY tmpVirt = OpenVirtualKeyIfExists(std::wstring(), true);
			if (!tmpVirt)
			{
				LONG nr = ::RegSetValueExW(HKEY_LOCAL_MACHINE, lpValueName, Reserved, dwType, lpData, cbData);
				if (nr != ERROR_ACCESS_DENIED)
					return nr;
				LONG cr = ::RegCreateKeyExW(
					HKEY_CURRENT_USER, kVirtualStoreRoot, 0, NULL, 0,
					KEY_READ | KEY_WRITE, NULL, &tmpVirt, NULL);
				if (cr != ERROR_SUCCESS)
					return cr;
			}
			LONG vr = ::RegSetValueExW(tmpVirt, lpValueName, Reserved, dwType, lpData, cbData);
			::RegCloseKey(tmpVirt);
			return vr;
		}
	}
	return InvalidateRegCaches(::RegSetValueExW(hKey, lpValueName, Reserved, dwType, lpData, cbData));
}

LONG APIENTRY RegCreateKeyExW_WCECL(
	HKEY hKey,
	LPCWSTR lpSubKey,
	DWORD Reserved,
	LPWSTR lpClass,
	DWORD dwOptions,
	REGSAM samDesired,
	LPSECURITY_ATTRIBUTES lpSecurityAttributes,
	PHKEY phkResult,
	LPDWORD lpdwDisposition)
{
	LastErrorPreserver preserveLastError;
	if (!phkResult)
		return ERROR_INVALID_PARAMETER;

	REGSAM access = samDesired ? samDesired : (KEY_READ | KEY_WRITE);

	if (IsPredefinedNonHklmKey(hKey))
	{
		LONG result = ::RegCreateKeyExW(hKey, lpSubKey, Reserved, lpClass,
			dwOptions, access, lpSecurityAttributes, phkResult, lpdwDisposition);
		if (samDesired == 0 && result == ERROR_ACCESS_DENIED)
			result = ::RegCreateKeyExW(hKey, lpSubKey, Reserved, lpClass,
				dwOptions, KEY_READ, lpSecurityAttributes, phkResult, lpdwDisposition);
		return InvalidateRegCaches(result);
	}

	std::wstring fullRelPath;
	{
		SrwExclusiveGuard guard(&g_regLock);
		InvalidateRegCaches(ERROR_SUCCESS);
		if (ResolveHklmPathLocked(hKey, lpSubKey, fullRelPath))
		{
			HKEY nativeKey = NULL;
			DWORD nativeDisp = 0;
			LONG nativeRes = ::RegCreateKeyExW(
				HKEY_LOCAL_MACHINE,
				fullRelPath.c_str(),
				Reserved,
				lpClass,
				dwOptions,
				access,
				lpSecurityAttributes,
				&nativeKey,
				&nativeDisp);

			if (nativeRes == ERROR_SUCCESS)
			{
				HKEY virtKey = OpenVirtualKeyIfExists(fullRelPath, true);
				if (lpdwDisposition)
				{
					*lpdwDisposition = (nativeDisp == REG_OPENED_EXISTING_KEY || virtKey != NULL)
						? REG_OPENED_EXISTING_KEY
						: REG_CREATED_NEW_KEY;
				}
				HKEY wrapped = RegisterEntryLocked(nativeKey, virtKey, fullRelPath, true);
				if (!wrapped)
				{
					if (virtKey)
						::RegCloseKey(virtKey);
					::RegCloseKey(nativeKey);
					return ERROR_NOT_ENOUGH_MEMORY;
				}
				*phkResult = wrapped;
				return ERROR_SUCCESS;
			}

			if (nativeRes == ERROR_ACCESS_DENIED)
			{
				std::wstring virtPath = MakeVirtualStorePath(fullRelPath);
				HKEY virtKey = NULL;
				DWORD virtDisp = 0;
				LONG virtRes = ::RegCreateKeyExW(
					HKEY_CURRENT_USER,
					virtPath.c_str(),
					Reserved,
					lpClass,
					dwOptions,
					KEY_READ | KEY_WRITE,
					lpSecurityAttributes,
					&virtKey,
					&virtDisp);
				if (virtRes != ERROR_SUCCESS)
					return virtRes;

				HKEY nativeRoKey = NULL;
				if (::RegOpenKeyExW(HKEY_LOCAL_MACHINE, fullRelPath.c_str(), 0, KEY_READ, &nativeRoKey) != ERROR_SUCCESS)
					nativeRoKey = NULL;

				if (lpdwDisposition)
				{
					*lpdwDisposition = (virtDisp == REG_OPENED_EXISTING_KEY || nativeRoKey != NULL)
						? REG_OPENED_EXISTING_KEY
						: REG_CREATED_NEW_KEY;
				}

				HKEY wrapped = RegisterEntryLocked(nativeRoKey, virtKey, fullRelPath, false);
				if (!wrapped)
				{
					::RegCloseKey(virtKey);
					if (nativeRoKey)
						::RegCloseKey(nativeRoKey);
					return ERROR_NOT_ENOUGH_MEMORY;
				}
				*phkResult = wrapped;
				return ERROR_SUCCESS;
			}

			return nativeRes;
		}
	}

	// Non-HKLM tree: pass straight through to native Win32 (preserving WinCE samDesired == 0).
	LONG result = ::RegCreateKeyExW(
		hKey,
		lpSubKey,
		Reserved,
		lpClass,
		dwOptions,
		access,
		lpSecurityAttributes,
		phkResult,
		lpdwDisposition);
	if (samDesired == 0 && result == ERROR_ACCESS_DENIED)
	{
		result = ::RegCreateKeyExW(
			hKey,
			lpSubKey,
			Reserved,
			lpClass,
			dwOptions,
			KEY_READ,
			lpSecurityAttributes,
			phkResult,
			lpdwDisposition);
	}
	return InvalidateRegCaches(result);
}

LONG
APIENTRY
RegQueryValueExW_WCECL(
	HKEY hKey,
	LPCWSTR lpValueName,
	LPDWORD lpReserved,
	LPDWORD lpType,
	LPBYTE lpData,
	LPDWORD lpcbData)
{
	LastErrorPreserver preserveLastError;
	if (IsPredefinedNonHklmKey(hKey))
		return ::RegQueryValueExW(hKey, lpValueName, lpReserved, lpType, lpData, lpcbData);
	{
		RegTableReadGuard guard;
		if (VirtualRegEntry* entry = guard.Lookup(hKey))
		{
			return QueryValueMerged(
				entry->virtKey, entry->nativeKey,
				lpValueName, lpReserved, lpType, lpData, lpcbData);
		}
		if (hKey == HKEY_LOCAL_MACHINE)
		{
			HKEY tmpVirt = OpenVirtualKeyIfExists(std::wstring(), false);
			LSTATUS res = QueryValueMerged(
				tmpVirt, HKEY_LOCAL_MACHINE,
				lpValueName, lpReserved, lpType, lpData, lpcbData);
			if (tmpVirt)
				::RegCloseKey(tmpVirt);
			return res;
		}
	}
	return ::RegQueryValueExW(
		hKey,
		lpValueName,
		lpReserved,
		lpType,
		lpData,
		lpcbData);
}

LONG APIENTRY RegDeleteValueW_WCECL(
	HKEY hKey,
	LPCWSTR lpValueName)
{
	LastErrorPreserver preserveLastError;
	if (IsPredefinedNonHklmKey(hKey))
		return InvalidateRegCaches(::RegDeleteValueW(hKey, lpValueName));
	{
		SrwExclusiveGuard guard(&g_regLock);
		InvalidateRegCaches(ERROR_SUCCESS);
		if (VirtualRegEntry* entry = LookupEntryLocked(hKey))
		{
			TryAttachVirtKeyLocked(entry);
			LONG virtRes = ERROR_FILE_NOT_FOUND;
			LONG nativeRes = ERROR_FILE_NOT_FOUND;

			if (entry->virtKey)
			{
				virtRes = ::RegDeleteValueW(entry->virtKey, lpValueName);
				if (virtRes == ERROR_ACCESS_DENIED)
				{
					std::wstring virtPath = MakeVirtualStorePath(entry->relPath);
					HKEY rwVirt = NULL;
					if (::RegOpenKeyExW(HKEY_CURRENT_USER, virtPath.c_str(), 0, KEY_SET_VALUE, &rwVirt) == ERROR_SUCCESS)
					{
						virtRes = ::RegDeleteValueW(rwVirt, lpValueName);
						::RegCloseKey(rwVirt);
					}
				}
			}

			if (entry->nativeKey)
			{
				nativeRes = ::RegDeleteValueW(entry->nativeKey, lpValueName);
				if (nativeRes == ERROR_ACCESS_DENIED)
				{
					// If the value does not exist in native HKLM, report ERROR_FILE_NOT_FOUND.
					if (::RegQueryValueExW(entry->nativeKey, lpValueName, NULL, NULL, NULL, NULL) == ERROR_FILE_NOT_FOUND)
						nativeRes = ERROR_FILE_NOT_FOUND;
				}
			}

			if (virtRes == ERROR_SUCCESS || nativeRes == ERROR_SUCCESS)
				return ERROR_SUCCESS;
			return (virtRes != ERROR_FILE_NOT_FOUND) ? virtRes : nativeRes;
		}
		if (hKey == HKEY_LOCAL_MACHINE)
		{
			LONG virtRes = ERROR_FILE_NOT_FOUND;
			HKEY tmpVirt = OpenVirtualKeyIfExists(std::wstring(), true);
			if (tmpVirt)
			{
				virtRes = ::RegDeleteValueW(tmpVirt, lpValueName);
				::RegCloseKey(tmpVirt);
			}
			LONG nativeRes = ::RegDeleteValueW(HKEY_LOCAL_MACHINE, lpValueName);
			if (nativeRes == ERROR_ACCESS_DENIED)
			{
				if (::RegQueryValueExW(HKEY_LOCAL_MACHINE, lpValueName, NULL, NULL, NULL, NULL) == ERROR_FILE_NOT_FOUND)
					nativeRes = ERROR_FILE_NOT_FOUND;
			}
			if (virtRes == ERROR_SUCCESS || nativeRes == ERROR_SUCCESS)
				return ERROR_SUCCESS;
			return (virtRes != ERROR_FILE_NOT_FOUND) ? virtRes : nativeRes;
		}
	}
	return InvalidateRegCaches(::RegDeleteValueW(hKey, lpValueName));
}

LONG APIENTRY RegDeleteKeyW_WCECL(
	HKEY hKey,
	LPCWSTR lpSubKey)
{
	LastErrorPreserver preserveLastError;
	if (IsPredefinedNonHklmKey(hKey))
		return InvalidateRegCaches(::RegDeleteKeyW(hKey, lpSubKey));
	std::wstring fullRelPath;
	{
		SrwExclusiveGuard guard(&g_regLock);
		InvalidateRegCaches(ERROR_SUCCESS);
		if (ResolveHklmPathLocked(hKey, lpSubKey, fullRelPath))
		{
			if (!lpSubKey || !*lpSubKey || NormalizeRelPath(lpSubKey).empty())
				return ERROR_INVALID_PARAMETER;
			if (fullRelPath.empty())
				return ERROR_ACCESS_DENIED;

			std::wstring virtPath = MakeVirtualStorePath(fullRelPath);
			LONG virtRes = ::RegDeleteKeyW(HKEY_CURRENT_USER, virtPath.c_str());
			LONG nativeRes = ::RegDeleteKeyW(HKEY_LOCAL_MACHINE, fullRelPath.c_str());

			if (virtRes == ERROR_SUCCESS || nativeRes == ERROR_SUCCESS)
				return ERROR_SUCCESS;
			if (virtRes == ERROR_FILE_NOT_FOUND && nativeRes == ERROR_ACCESS_DENIED)
			{
				HKEY probe = NULL;
				LONG pr = ::RegOpenKeyExW(HKEY_LOCAL_MACHINE, fullRelPath.c_str(), 0, KEY_READ, &probe);
				if (pr == ERROR_SUCCESS)
					::RegCloseKey(probe);
				else if (pr == ERROR_FILE_NOT_FOUND)
					nativeRes = ERROR_FILE_NOT_FOUND;
			}
			return (virtRes != ERROR_FILE_NOT_FOUND) ? virtRes : nativeRes;
		}
	}
	return InvalidateRegCaches(::RegDeleteKeyW(hKey, lpSubKey));
}

LONG APIENTRY RegCloseKey_WCECL(HKEY hKey)
{
	LastErrorPreserver preserveLastError;
	if (IsPredefinedNonHklmKey(hKey) || hKey == HKEY_LOCAL_MACHINE)
		return ::RegCloseKey(hKey);
	VirtualRegEntry* entry = nullptr;
	{
		SrwExclusiveGuard guard(&g_regLock);
		if (g_regTable && hKey)
		{
			auto it = g_regTable->find(hKey);
			if (it != g_regTable->end())
			{
				entry = it->second;
				g_regTable->erase(it);
			}
		}
	}
	if (entry)
	{
		LONG res = ERROR_SUCCESS;
		if (entry->virtKey)
		{
			LONG r = ::RegCloseKey(entry->virtKey);
			if (r != ERROR_SUCCESS && res == ERROR_SUCCESS)
				res = r;
		}
		if (entry->nativeKey)
		{
			LONG r = ::RegCloseKey(entry->nativeKey);
			if (r != ERROR_SUCCESS && res == ERROR_SUCCESS)
				res = r;
		}
		delete entry;
		return res;
	}
	return ::RegCloseKey(hKey);
}

// Stubs
