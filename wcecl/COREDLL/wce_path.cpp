// wce_path.cpp : Phase C runtime environment helpers
//   - Propagated WinCE target exe path / launcher path / DLL shadow cache dir
//   - WinCE virtual root path translation (\Temp, \My Documents, \Windows, etc.)
//   - WinCE ARMv4/ARMv4I PE detection & shadow-cache DLL patcher for LoadLibraryW

#include "stdafx.h"
#include "wce_path.h"
#include "wce_vfs.h"
#include "wce_pe_patcher.h"
#include "wce_dll_cache.h"
#include <map>
#include <set>
#include <vector>
#include <functional>

static INIT_ONCE g_pathOnce = INIT_ONCE_STATIC_INIT;
static std::wstring g_targetExePath;
static std::wstring g_targetExeDir;
static std::wstring g_launcherExePath;
static std::wstring g_dllCacheDir;
static std::wstring g_dllStoreDir;
static std::wstring g_cacheRootDir;
static std::wstring g_dynOverlayDir;
static std::wstring g_virtualRootDir;
static std::wstring g_windowsDir;
static std::wstring g_storageCardDir;
static std::wstring g_documentsDir;
static std::wstring g_tempDir;
static std::vector<std::wstring> g_extraDllDirs;
static BOOL g_useHostPaths = FALSE;
static BOOL g_noDllCache = FALSE;

static CRITICAL_SECTION g_wceDllMapCs;
static std::map<HMODULE, std::wstring> g_loadedWceDlls;
static std::map<std::wstring, std::wstring> g_prePatchedDllMap; // lower basename -> orig host path
static std::map<std::wstring, std::wstring> g_dynOrigPathByShadow;
static std::map<std::wstring, std::wstring> g_dynShadowByOrig;

static std::wstring DirNameOf(const std::wstring& path)
{
	size_t pos = path.find_last_of(L"\\/");
	if (pos == std::wstring::npos)
		return L"";
	return path.substr(0, pos);
}

static std::wstring BaseNameOf(const std::wstring& path)
{
	size_t pos = path.find_last_of(L"\\/");
	if (pos == std::wstring::npos)
		return path;
	return path.substr(pos + 1);
}

static bool FileExistsW(const std::wstring& path)
{
	if (path.empty())
		return false;
	DWORD attr = ::GetFileAttributesW(path.c_str());
	return attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY) == 0;
}

static bool DirExistsW(const std::wstring& path)
{
	if (path.empty())
		return false;
	DWORD attr = ::GetFileAttributesW(path.c_str());
	return attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY) != 0;
}

static void LoadPrePatchedDllMap(const std::wstring& cacheDir)
{
	if (cacheDir.empty())
		return;
	std::wstring mapPath = cacheDir + L"\\_wce_dllmap.txt";
	HANDLE hf = ::CreateFileW(mapPath.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
		NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
	if (hf == INVALID_HANDLE_VALUE)
		return;
	LARGE_INTEGER sz = {};
	if (::GetFileSizeEx(hf, &sz) && sz.QuadPart > 0 && sz.QuadPart <= 1024 * 1024)
	{
		std::string raw(static_cast<size_t>(sz.QuadPart), '\0');
		DWORD br = 0;
		if (::ReadFile(hf, &raw[0], static_cast<DWORD>(raw.size()), &br, NULL) && br > 0)
		{
			raw.resize(br);
			int wlen = ::MultiByteToWideChar(CP_UTF8, 0, raw.c_str(), static_cast<int>(raw.size()), NULL, 0);
			if (wlen > 0)
			{
				std::wstring text(static_cast<size_t>(wlen), L'\0');
				::MultiByteToWideChar(CP_UTF8, 0, raw.c_str(), static_cast<int>(raw.size()), &text[0], wlen);
				size_t pos = 0;
				while (pos < text.size())
				{
					size_t nl = text.find(L'\n', pos);
					std::wstring line = (nl == std::wstring::npos) ? text.substr(pos) : text.substr(pos, nl - pos);
					pos = (nl == std::wstring::npos) ? text.size() : (nl + 1);
					while (!line.empty() && (line.back() == L'\r' || line.back() == L'\n'))
						line.pop_back();
					size_t tab = line.find(L'\t');
					if (tab != std::wstring::npos && tab > 0 && tab + 1 < line.size())
					{
						std::wstring key = line.substr(0, tab);
						for (WCHAR& c : key) c = towlower(c);
						g_prePatchedDllMap[key] = line.substr(tab + 1);
					}
				}
			}
		}
	}
	::CloseHandle(hf);
}

static void EnsureDirRecursive(const std::wstring& dir)
{
	if (dir.empty())
		return;
	DWORD attr = ::GetFileAttributesW(dir.c_str());
	if (attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY) != 0)
		return;
	size_t pos = dir.find_last_of(L"\\/");
	if (pos != std::wstring::npos && pos > 2)
		EnsureDirRecursive(dir.substr(0, pos));
	::CreateDirectoryW(dir.c_str(), NULL);
}

static bool StartsWithInsensitive(const std::wstring& s, const WCHAR* prefix)
{
	size_t plen = wcslen(prefix);
	if (s.size() < plen)
		return false;
	return _wcsnicmp(s.c_str(), prefix, plen) == 0;
}

static std::wstring GetEnvW(const WCHAR* name)
{
	DWORD n = ::GetEnvironmentVariableW(name, NULL, 0);
	if (n <= 1)
		return L"";
	std::wstring val(n, L'\0');
	DWORD got = ::GetEnvironmentVariableW(name, &val[0], n);
	val.resize(got);
	return val;
}

static BOOL CALLBACK InitWcePathsOnce(PINIT_ONCE, PVOID, PVOID*)
{
	InitializeCriticalSection(&g_wceDllMapCs);

	g_targetExePath = GetEnvW(L"WCECL_TARGET_EXE");
	if (!g_targetExePath.empty())
		g_targetExeDir = DirNameOf(g_targetExePath);

	g_launcherExePath = GetEnvW(L"WCECL_LAUNCHER_EXE");
	if (g_launcherExePath.empty())
	{
		// Fallback: locate pelauncher_cli.exe next to COREDLL.dll.
		HMODULE hCore = ::GetModuleHandleW(L"COREDLL.dll");
		WCHAR corePath[MAX_PATH] = { };
		if (hCore && ::GetModuleFileNameW(hCore, corePath, MAX_PATH) > 0)
		{
			std::wstring dir = DirNameOf(corePath);
			std::wstring cand = dir + L"\\pelauncher_cli.exe";
			if (FileExistsW(cand))
				g_launcherExePath = cand;
		}
	}

	WCHAR tmpBuf[MAX_PATH] = { };
	DWORD tmpLen = ::GetTempPathW(MAX_PATH, tmpBuf);
	if (tmpLen > 0)
	{
		g_tempDir.assign(tmpBuf, tmpLen);
		while (!g_tempDir.empty() && (g_tempDir.back() == L'\\' || g_tempDir.back() == L'/'))
			g_tempDir.pop_back();
	}

	WCHAR docBuf[MAX_PATH] = { };
	if (::SHGetSpecialFolderPathW(NULL, docBuf, CSIDL_PERSONAL, FALSE))
	{
		g_documentsDir = docBuf;
		while (!g_documentsDir.empty() && (g_documentsDir.back() == L'\\' || g_documentsDir.back() == L'/'))
			g_documentsDir.pop_back();
	}

	g_virtualRootDir = GetEnvW(L"WCECL_ROOT");
	if (g_virtualRootDir.empty())
	{
		std::wstring localApp = GetEnvW(L"LOCALAPPDATA");
		if (!localApp.empty())
			g_virtualRootDir = localApp + L"\\WCECL\\root";
		else if (!g_tempDir.empty())
			g_virtualRootDir = g_tempDir + L"\\WCECL_root";
		else
			g_virtualRootDir = L".\\WCECL_root";
	}
	while (!g_virtualRootDir.empty() && (g_virtualRootDir.back() == L'\\' || g_virtualRootDir.back() == L'/'))
		g_virtualRootDir.pop_back();

	g_windowsDir = g_virtualRootDir + L"\\Windows";

	// P1-5: Storage Card backing directory priority:
	//   1) WCECL_STORAGE_CARD env var
	//   2) <launcherDir>\StorageCard (if exists)
	//   3) <WCECL_ROOT>\Storage Card (matches mount name to avoid duplicate root entries)
	std::wstring scEnv = GetEnvW(L"WCECL_STORAGE_CARD");
	if (!scEnv.empty())
	{
		g_storageCardDir = scEnv;
	}
	else if (!g_launcherExePath.empty())
	{
		std::wstring cand = DirNameOf(g_launcherExePath) + L"\\StorageCard";
		if (DirExistsW(cand))
			g_storageCardDir = cand;
	}
	if (g_storageCardDir.empty())
	{
		g_storageCardDir = g_virtualRootDir + L"\\Storage Card";
	}
	while (!g_storageCardDir.empty() && (g_storageCardDir.back() == L'\\' || g_storageCardDir.back() == L'/'))
		g_storageCardDir.pop_back();

	std::wstring hpEnv = GetEnvW(L"WCECL_HOST_PATHS");
	g_useHostPaths = (!hpEnv.empty() && hpEnv != L"0") ? TRUE : FALSE;

	g_dllCacheDir = GetEnvW(L"WCECL_DLL_CACHE_DIR");
	g_dllStoreDir = GetEnvW(L"WCECL_DLL_STORE_DIR");
	g_cacheRootDir = GetEnvW(L"WCECL_DLL_CACHE_ROOT");
	if (g_dllStoreDir.empty() && !g_cacheRootDir.empty())
		g_dllStoreDir = g_cacheRootDir + L"\\store";
	std::wstring noCacheEnv = GetEnvW(L"WCECL_NO_DLL_CACHE");
	g_noDllCache = (noCacheEnv == L"1") ? TRUE : FALSE;
	if (g_dllCacheDir.empty())
	{
		WCHAR pidDir[MAX_PATH] = { };
		swprintf_s(pidDir, MAX_PATH, L"%s\\WCECL_dllcache\\%lu",
			g_tempDir.empty() ? L"." : g_tempDir.c_str(),
			static_cast<unsigned long>(::GetCurrentProcessId()));
		g_dllCacheDir = pidDir;
	}

	LoadPrePatchedDllMap(g_dllCacheDir);

	std::wstring extraDllEnv = GetEnvW(L"WCECL_DLL_PATHS");
	if (!extraDllEnv.empty())
	{
		size_t pos = 0;
		while (pos < extraDllEnv.size())
		{
			size_t semi = extraDllEnv.find(L';', pos);
			std::wstring tok = (semi == std::wstring::npos)
				? extraDllEnv.substr(pos)
				: extraDllEnv.substr(pos, semi - pos);
			pos = (semi == std::wstring::npos) ? extraDllEnv.size() : (semi + 1);

			while (!tok.empty() && (tok.front() == L' ' || tok.front() == L'\t' || tok.front() == L'"'))
				tok.erase(tok.begin());
			while (!tok.empty() && (tok.back() == L' ' || tok.back() == L'\t' || tok.back() == L'"'))
				tok.pop_back();
			while (!tok.empty() && (tok.back() == L'\\' || tok.back() == L'/'))
				tok.pop_back();

			if (!tok.empty())
				g_extraDllDirs.push_back(tok);
		}
	}

	return TRUE;
}

static void EnsureWcePathsInit()
{
	InitOnceExecuteOnce(&g_pathOnce, InitWcePathsOnce, NULL, NULL);
}

const std::wstring& WceGetTargetExePath()
{
	EnsureWcePathsInit();
	return g_targetExePath;
}

const std::wstring& WceGetTargetExeDir()
{
	EnsureWcePathsInit();
	return g_targetExeDir;
}

const std::wstring& WceGetLauncherExePath()
{
	EnsureWcePathsInit();
	return g_launcherExePath;
}

const std::wstring& WceGetDllCacheDir()
{
	EnsureWcePathsInit();
	return g_dllCacheDir;
}

const std::vector<std::wstring>& WceGetExtraDllDirs()
{
	EnsureWcePathsInit();
	return g_extraDllDirs;
}

BOOL WceUseHostPathOutput()
{
	EnsureWcePathsInit();
	return g_useHostPaths;
}

const std::wstring& WceGetVirtualRootDir()
{
	EnsureWcePathsInit();
	return g_virtualRootDir;
}

const std::wstring& WceGetStorageCardDir()
{
	EnsureWcePathsInit();
	return g_storageCardDir;
}

const std::wstring& WceGetWindowsDir()
{
	EnsureWcePathsInit();
	return g_windowsDir;
}

const std::wstring& WceGetDocumentsDir()
{
	EnsureWcePathsInit();
	return g_documentsDir;
}

const std::wstring& WceGetTempDir()
{
	EnsureWcePathsInit();
	return g_tempDir;
}

std::wstring WceTranslatePath(LPCWSTR path)
{
	if (!path || !path[0])
		return L"";
	VfsResult r = WceVfsResolve(path, VfsIntent::Lookup);
	return r.hostPath;
}

BOOL WceIsWinCePeFile(LPCWSTR path, BOOL* outIsDll)
{
	if (outIsDll)
		*outIsDll = FALSE;
	if (!path || !path[0])
		return FALSE;

	HANDLE hf = ::CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
		NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
	if (hf == INVALID_HANDLE_VALUE)
		return FALSE;

	IMAGE_DOS_HEADER dos = { };
	DWORD br = 0;
	BOOL ok = ::ReadFile(hf, &dos, sizeof(dos), &br, NULL) && br == sizeof(dos) &&
		dos.e_magic == IMAGE_DOS_SIGNATURE && dos.e_lfanew >= (LONG)sizeof(dos);
	if (!ok)
	{
		::CloseHandle(hf);
		return FALSE;
	}

	if (::SetFilePointer(hf, dos.e_lfanew, NULL, FILE_BEGIN) == INVALID_SET_FILE_POINTER)
	{
		::CloseHandle(hf);
		return FALSE;
	}

	IMAGE_NT_HEADERS32 nt = { };
	ok = ::ReadFile(hf, &nt, sizeof(nt), &br, NULL) && br == sizeof(nt) &&
		nt.Signature == IMAGE_NT_SIGNATURE &&
		nt.OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC;
	::CloseHandle(hf);
	if (!ok)
		return FALSE;

	const WORD machine = nt.FileHeader.Machine;
	const WORD subsys = nt.OptionalHeader.Subsystem;
	const BOOL isWce = (machine == 0x01C0 || machine == 0x01C2 || subsys == IMAGE_SUBSYSTEM_WINDOWS_CE_GUI);
	if (isWce && outIsDll)
		*outIsDll = (nt.FileHeader.Characteristics & IMAGE_FILE_DLL) != 0;
	return isWce;
}

std::wstring WceResolveExistingFile(LPCWSTR path, LPCWSTR defaultExt)
{
	if (!path || !path[0])
		return L"";

	EnsureWcePathsInit();

	std::wstring raw(path);
	bool isBareName = (raw.find_first_of(L"\\/:") == std::wstring::npos);

	// P0-5: Dedicated DLL / executable search order for bare names:
	//   1) <targetDir>\<name>[.ext]
	//   2) <WCECL_ROOT>\Windows\<name>[.ext]
	if (isBareName)
	{
		auto tryInDir = [&](const std::wstring& dir) -> std::wstring
		{
			if (dir.empty())
				return L"";
			std::wstring cand = dir + L"\\" + raw;
			if (FileExistsW(cand))
				return cand;
			if (defaultExt && raw.find(L'.') == std::wstring::npos)
			{
				cand += defaultExt;
				if (FileExistsW(cand))
					return cand;
			}
			return L"";
		};

		std::wstring hit = tryInDir(g_targetExeDir);
		if (!hit.empty())
			return hit;
		for (const std::wstring& extraDir : g_extraDllDirs)
		{
			hit = tryInDir(extraDir);
			if (!hit.empty())
				return hit;
		}
		hit = tryInDir(g_windowsDir);
		if (!hit.empty())
			return hit;
	}

	VfsResult r = WceVfsResolve(path, VfsIntent::Read);
	std::wstring translated = r.hostPath;
	if (!translated.empty() && FileExistsW(translated))
		return translated;

	if (defaultExt && !translated.empty() && BaseNameOf(translated).find(L'.') == std::wstring::npos)
	{
		std::wstring withExt = translated + defaultExt;
		if (FileExistsW(withExt))
			return withExt;
	}

	return translated;
}

BOOL WceIsBuiltInShimDll(LPCWSTR name)
{
	if (!name || !name[0])
		return FALSE;
	std::wstring base = BaseNameOf(name);
	for (WCHAR& c : base) c = towlower(c);
	return (base == L"coredll.dll"  || base == L"coredll"  ||
	        base == L"commctrl.dll" || base == L"commctrl" ||
	        base == L"aygshell.dll" || base == L"aygshell" ||
	        base == L"gx.dll"       || base == L"gx"       ||
	        base == L"ws2.dll"      || base == L"ws2"      ||
	        base == L"winsock.dll"  || base == L"winsock"  ||
	        base == L"toolhelp.dll" || base == L"toolhelp" ||
	        base == L"wceshc.dll"   || base == L"wceshc") ? TRUE : FALSE;
}

std::wstring WceNormalizeBuiltInShimName(LPCWSTR name)
{
	if (!name || !name[0])
		return L"";
	std::wstring base = BaseNameOf(name);
	std::wstring lower = base;
	for (WCHAR& c : lower) c = towlower(c);

	if (lower == L"shcore.dll" || lower == L"shcore" ||
	    lower == L"wceshc.dll" || lower == L"wceshc")
		return L"wceshc.dll";

	if (lower == L"coredll.dll" || lower == L"coredll")
		return L"COREDLL.dll";

	if (WceIsBuiltInShimDll(base.c_str()) && base.find(L'.') == std::wstring::npos)
		return base + L".dll";

	return base;
}

enum class DynDllState { Visiting, Done, Failed };

struct DynDllItem
{
	std::wstring origPath;
	std::wstring base;
	std::wstring storeFile;
	std::vector<BYTE> bytes;
};

static std::wstring LowerPath(const std::wstring& value)
{
	std::wstring out = value;
	for (WCHAR& c : out) c = towlower(c);
	return out;
}

static std::wstring ResolveDynamicImport(const std::wstring& importName, const std::wstring& srcDir)
{
	std::vector<std::wstring> dirs;
	dirs.push_back(srcDir);
	dirs.push_back(g_targetExeDir);
	for (const auto& d : g_extraDllDirs) dirs.push_back(d);
	dirs.push_back(g_windowsDir);
	for (const auto& dir : dirs)
	{
		if (dir.empty()) continue;
		std::wstring candidate = dir + L"\\" + importName;
		if (FileExistsW(candidate)) return WceCacheFullPathW(candidate);
		if (importName.find(L'.') == std::wstring::npos)
		{
			candidate += L".dll";
			if (FileExistsW(candidate)) return WceCacheFullPathW(candidate);
		}
	}
	return L"";
}

static bool IsStaticPrePatched(const std::wstring& path, std::wstring* shadow = NULL)
{
	std::wstring base = WceCacheBaseNameOf(path);
	std::wstring key = LowerPath(base);
	auto it = g_prePatchedDllMap.find(key);
	if (it == g_prePatchedDllMap.end() || _wcsicmp(WceCacheFullPathW(it->second).c_str(), path.c_str()) != 0)
		return false;
	std::wstring candidate = g_dllCacheDir + L"\\" + base;
	if (!WceCacheFileExistsW(candidate)) return false;
	if (shadow) *shadow = candidate;
	return true;
}

BOOL WcePatchWinCeDllToCache(LPCWSTR srcDllPath, std::wstring& outShadowPath)
{
	if (!srcDllPath || !srcDllPath[0]) return FALSE;
	EnsureWcePathsInit();
	const std::wstring root = WceCacheFullPathW(srcDllPath);
	if (root.empty()) return FALSE;
	if (IsStaticPrePatched(root, &outShadowPath)) return TRUE;

	const std::wstring rootKey = LowerPath(root);
	EnterCriticalSection(&g_wceDllMapCs);
	auto cached = g_dynShadowByOrig.find(rootKey);
	if (cached != g_dynShadowByOrig.end() && WceCacheFileExistsW(cached->second))
	{
		outShadowPath = cached->second;
		LeaveCriticalSection(&g_wceDllMapCs);
		return TRUE;
	}
	LeaveCriticalSection(&g_wceDllMapCs);

	std::map<std::wstring, DynDllState> states;
	std::map<std::wstring, DynDllItem> items;
	std::function<bool(const std::wstring&)> visit = [&](const std::wstring& path) -> bool
	{
		const std::wstring full = WceCacheFullPathW(path);
		const std::wstring base = WceCacheBaseNameOf(full);
		// #10: Identify DLLs by normalized full path, not basename, so two
		// different DLLs that share a basename are not treated as one file.
		const std::wstring key = LowerPath(full);
		const bool isRoot = (key == LowerPath(root));
		if (WceIsBuiltInShimDll(base.c_str())) return true;
		std::wstring staticShadow;
		if (IsStaticPrePatched(full, &staticShadow)) return true;
		auto state = states.find(key);
		if (state != states.end())
		{
			return state->second == DynDllState::Visiting || state->second == DynDllState::Done;
		}
		states[key] = DynDllState::Visiting;
		DynDllItem item;
		item.origPath = full;
		item.base = base;
		WcePeTransformInfo info = { };
		if (!g_noDllCache && !g_dllStoreDir.empty())
		{
			WceStoreEntry entry = { };
			bool hit = false, notWce = false, unsupportedArch = false;
			if (WceEnsureDllInStore(g_dllStoreDir, full, entry, hit, &notWce, &unsupportedArch))
			{
				item.storeFile = entry.storeFile;
				info = entry.info;
			}
			else if (unsupportedArch)
			{
				states[key] = DynDllState::Failed;
				return false;
			}
			else if (notWce)
			{
				if (!isRoot)
				{
					states[key] = DynDllState::Done;
					return true;
				}
				states[key] = DynDllState::Failed;
				return false;
			}
			else if (!WceReadAndTransformDll(full, item.bytes, info, &notWce, &unsupportedArch))
			{
				if (unsupportedArch)
				{
					states[key] = DynDllState::Failed;
					return false;
				}
				if (notWce && !isRoot)
				{
					states[key] = DynDllState::Done;
					return true;
				}
				states[key] = DynDllState::Failed;
				return false;
			}
		}
		else
		{
			bool notWce = false, unsupportedArch = false;
			if (!WceReadAndTransformDll(full, item.bytes, info, &notWce, &unsupportedArch))
			{
				if (unsupportedArch)
				{
					states[key] = DynDllState::Failed;
					return false;
				}
				if (notWce && !isRoot)
				{
					states[key] = DynDllState::Done;
					return true;
				}
				states[key] = DynDllState::Failed;
				return false;
			}
		}
		items[key] = item;
		bool dependenciesOk = true;
		for (const auto& dep : info.directImports)
		{
			if (WceIsBuiltInShimDll(dep.c_str())) continue;
			std::wstring child = ResolveDynamicImport(dep, WceCacheDirNameOf(full));
			if (!child.empty() && !visit(child)) dependenciesOk = false;
		}
		if (!dependenciesOk)
		{
			states[key] = DynDllState::Failed;
			return false;
		}
		states[key] = DynDllState::Done;
		return true;
	};
	if (!visit(root)) return FALSE;
	if (items.empty()) return FALSE;

	EnterCriticalSection(&g_wceDllMapCs);
	if (g_dynOverlayDir.empty())
	{
		g_dynOverlayDir = (g_tempDir.empty() ? L"." : g_tempDir) + L"\\WCECL_dyn_" + WceCacheTempSuffix();
	}
	WceCacheEnsureDirRecursive(g_dynOverlayDir);
	std::wstring destDir = g_dynOverlayDir;
	unsigned subdir = 0;
	for (;;)
	{
		bool collision = false;
		for (const auto& pair : items)
		{
			std::wstring shadowKey = LowerPath(destDir + L"\\" + pair.second.base);
			auto existing = g_dynOrigPathByShadow.find(shadowKey);
			if (existing != g_dynOrigPathByShadow.end() && _wcsicmp(existing->second.c_str(), pair.second.origPath.c_str()) != 0)
				collision = true;
		}
		if (!collision) break;
		wchar_t suffix[32] = { };
		swprintf_s(suffix, 32, L"\\sub_%u", ++subdir);
		destDir = g_dynOverlayDir + suffix;
	}
	WceCacheEnsureDirRecursive(destDir);
	bool ok = true;
	std::map<std::wstring, std::wstring> staged;
	std::vector<std::wstring> createdFiles;
	// Stage the root DLL first so it always gets the plain basename slot in
	// destDir; same-basename dependencies from other directories (#10) are
	// placed in per-item alt subdirectories instead of overwriting it.
	std::vector<const std::pair<const std::wstring, DynDllItem>*> orderedItems;
	auto rootItem = items.find(LowerPath(root));
	if (rootItem != items.end())
		orderedItems.push_back(&*rootItem);
	for (const auto& pair : items)
	{
		if (rootItem == items.end() || &pair != &*rootItem)
			orderedItems.push_back(&pair);
	}
	std::map<std::wstring, std::wstring> usedDest; // lower dest path -> lower orig path
	unsigned altSeq = 0;
	for (const auto* pairPtr : orderedItems)
	{
		const auto& pair = *pairPtr;
		const DynDllItem& item = pair.second;
		const std::wstring origKey = LowerPath(item.origPath);
		std::wstring dest = destDir + L"\\" + item.base;
		auto used = usedDest.find(LowerPath(dest));
		if (used != usedDest.end() && used->second != origKey)
		{
			// Pick an alt_<n> slot that is unused both within this call and
			// in the persistent shadow->orig map: destDir may be reused by a
			// later call with altSeq restarting at 1, and overwriting an
			// earlier call's alt_1\<dll> (mapped to a different original)
			// would hand out the wrong binary (#10 review).
			// NOTE: the Windows loader does not search alt_<n> subdirectories
			// for implicit dependencies, so a DLL staged here is only found
			// via an explicit full-path load (known limitation).
			for (;;)
			{
				wchar_t suffix[32] = { };
				swprintf_s(suffix, 32, L"\\alt_%u", ++altSeq);
				std::wstring altDir = destDir + suffix;
				std::wstring candidate = altDir + L"\\" + item.base;
				const std::wstring candidateKey = LowerPath(candidate);
				auto usedAlt = usedDest.find(candidateKey);
				if (usedAlt != usedDest.end() && usedAlt->second != origKey)
					continue;
				auto mapped = g_dynOrigPathByShadow.find(candidateKey);
				if (mapped != g_dynOrigPathByShadow.end() &&
					_wcsicmp(mapped->second.c_str(), item.origPath.c_str()) != 0)
					continue;
				WceCacheEnsureDirRecursive(altDir);
				dest = candidate;
				break;
			}
		}
		usedDest[LowerPath(dest)] = origKey;
		const std::wstring destKey = LowerPath(dest);
		auto exact = g_dynOrigPathByShadow.find(destKey);
		if (exact != g_dynOrigPathByShadow.end() &&
			_wcsicmp(exact->second.c_str(), item.origPath.c_str()) == 0 && WceCacheFileExistsW(dest))
		{
			staged[pair.first] = dest;
			continue;
		}
		auto known = g_dynShadowByOrig.find(origKey);
		if (known != g_dynShadowByOrig.end() && WceCacheFileExistsW(known->second) &&
			_wcsicmp(WceCacheDirNameOf(known->second).c_str(), WceCacheDirNameOf(dest).c_str()) == 0)
		{
			staged[pair.first] = known->second;
			continue;
		}
		const bool existed = WceCacheFileExistsW(dest);
		bool wrote = !item.storeFile.empty()
			? WceLinkOrCopyImmutableFile(item.storeFile, dest)
			: WceCacheWriteNewFile(dest, item.bytes.data(), item.bytes.size());
		if (!wrote) { if (!existed) ::DeleteFileW(dest.c_str()); ok = false; break; }
		if (!existed) createdFiles.push_back(dest);
		staged[pair.first] = dest;
	}
	if (!ok)
		for (const auto& path : createdFiles) ::DeleteFileW(path.c_str());
	if (ok)
	{
		for (const auto& pair : items)
		{
			const std::wstring& shadow = staged[pair.first];
			const std::wstring shadowKey = LowerPath(shadow);
			const std::wstring origKey = LowerPath(pair.second.origPath);
			g_dynOrigPathByShadow[shadowKey] = pair.second.origPath;
			auto known = g_dynShadowByOrig.find(origKey);
			if (known == g_dynShadowByOrig.end() || !WceCacheFileExistsW(known->second))
				g_dynShadowByOrig[origKey] = shadow;
		}
		auto result = staged.find(LowerPath(root));
		if (result != staged.end()) outShadowPath = result->second;
		else ok = false;
	}
	LeaveCriticalSection(&g_wceDllMapCs);
	return ok ? TRUE : FALSE;
}

void WceCleanupDynOverlayDir()
{
	if (g_dynOverlayDir.empty()) return;
	WceCacheRemoveTree(g_dynOverlayDir);
	g_dynOverlayDir.clear();
}

void WceRegisterLoadedWinCeDll(HMODULE hMod, const std::wstring& origPath)
{
	if (!hMod || origPath.empty()) return;
	EnsureWcePathsInit();
	EnterCriticalSection(&g_wceDllMapCs);
	g_loadedWceDlls[hMod] = origPath;
	LeaveCriticalSection(&g_wceDllMapCs);
}

void WceUnregisterLoadedWinCeDll(HMODULE hMod)
{
	if (!hMod) return;
	EnsureWcePathsInit();
	EnterCriticalSection(&g_wceDllMapCs);
	g_loadedWceDlls.erase(hMod);
	LeaveCriticalSection(&g_wceDllMapCs);
}

BOOL WceLookupLoadedWinCeDllPath(HMODULE hMod, std::wstring& outOrigPath)
{
	if (!hMod) return FALSE;
	EnsureWcePathsInit();
	EnterCriticalSection(&g_wceDllMapCs);
	auto it = g_loadedWceDlls.find(hMod);
	BOOL found = (it != g_loadedWceDlls.end());
	if (found) outOrigPath = it->second;
	LeaveCriticalSection(&g_wceDllMapCs);
	return found;
}

BOOL WceMapShadowPathToOriginal(const std::wstring& loadedPath, std::wstring& outOrigPath)
{
	EnsureWcePathsInit();
	const std::wstring lower = LowerPath(WceCacheFullPathW(loadedPath));
	EnterCriticalSection(&g_wceDllMapCs);
	auto dyn = g_dynOrigPathByShadow.find(lower);
	if (dyn != g_dynOrigPathByShadow.end())
	{
		outOrigPath = dyn->second;
		LeaveCriticalSection(&g_wceDllMapCs);
		return TRUE;
	}
	LeaveCriticalSection(&g_wceDllMapCs);
	if (g_dllCacheDir.empty()) return FALSE;
	std::wstring prefix = LowerPath(g_dllCacheDir + L"\\");
	if (!StartsWithInsensitive(lower, prefix.c_str())) return FALSE;
	std::wstring base = WceCacheBaseNameOf(loadedPath);
	std::wstring key = LowerPath(base);
	auto it = g_prePatchedDllMap.find(key);
	if (it != g_prePatchedDllMap.end() && !it->second.empty())
	{
		outOrigPath = it->second;
		return TRUE;
	}
	return FALSE;
}

BOOL WceLookupShadowPathByOriginal(const std::wstring& hostOrigPath, std::wstring& outShadowPath)
{
	EnsureWcePathsInit();
	if (hostOrigPath.empty()) return FALSE;
	const std::wstring norm = WceCacheFullPathW(hostOrigPath);
	const std::wstring lower = LowerPath(norm);
	EnterCriticalSection(&g_wceDllMapCs);
	auto dyn = g_dynShadowByOrig.find(lower);
	if (dyn != g_dynShadowByOrig.end() && WceCacheFileExistsW(dyn->second))
	{
		outShadowPath = dyn->second;
		LeaveCriticalSection(&g_wceDllMapCs);
		return TRUE;
	}
	LeaveCriticalSection(&g_wceDllMapCs);
	if (g_dllCacheDir.empty()) return FALSE;
	std::wstring base = WceCacheBaseNameOf(norm);
	std::wstring key = LowerPath(base);
	auto it = g_prePatchedDllMap.find(key);
	if (it != g_prePatchedDllMap.end() && _wcsicmp(WceCacheFullPathW(it->second).c_str(), norm.c_str()) == 0)
	{
		std::wstring shadow = g_dllCacheDir + L"\\" + base;
		if (WceCacheFileExistsW(shadow))
		{
			outShadowPath = shadow;
			return TRUE;
		}
	}
	return FALSE;
}
