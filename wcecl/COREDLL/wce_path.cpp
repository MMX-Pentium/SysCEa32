// wce_path.cpp : Phase C runtime environment helpers
//   - Propagated WinCE target exe path / launcher path / DLL shadow cache dir
//   - WinCE virtual root path translation (\Temp, \My Documents, \Windows, etc.)
//   - WinCE ARMv4/ARMv4I PE detection & shadow-cache DLL patcher for LoadLibraryW

#include "stdafx.h"
#include "wce_path.h"
#include "wce_vfs.h"
#include <map>
#include <set>
#include <vector>

static INIT_ONCE g_pathOnce = INIT_ONCE_STATIC_INIT;
static std::wstring g_targetExePath;
static std::wstring g_targetExeDir;
static std::wstring g_launcherExePath;
static std::wstring g_dllCacheDir;
static std::wstring g_virtualRootDir;
static std::wstring g_windowsDir;
static std::wstring g_storageCardDir;
static std::wstring g_documentsDir;
static std::wstring g_tempDir;
static std::vector<std::wstring> g_extraDllDirs;
static BOOL g_useHostPaths = FALSE;

static CRITICAL_SECTION g_wceDllMapCs;
static std::map<HMODULE, std::wstring> g_loadedWceDlls;
static std::map<std::wstring, std::wstring> g_prePatchedDllMap; // lower basename -> orig host path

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

static bool PathExistsW(const std::wstring& path)
{
	if (path.empty())
		return false;
	return ::GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES;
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

// --- PE file-offset helpers for WinCE DLL shadow patching ---

static bool RvaToFileOffset(const IMAGE_SECTION_HEADER* secs, WORD numSecs, DWORD rva, size_t fileLen, size_t* outOff)
{
	for (WORD i = 0; i < numSecs; ++i)
	{
		const DWORD va = secs[i].VirtualAddress;
		const DWORD span = secs[i].Misc.VirtualSize > secs[i].SizeOfRawData
			? secs[i].Misc.VirtualSize : secs[i].SizeOfRawData;
		if (rva >= va && rva < va + span)
		{
			DWORD delta = rva - va;
			if (delta >= secs[i].SizeOfRawData)
				return false;
			size_t off = static_cast<size_t>(secs[i].PointerToRawData) + delta;
			if (off >= fileLen)
				return false;
			*outOff = off;
			return true;
		}
	}
	return false;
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

static bool PatchWinCeDllRecursive(
	const std::wstring& srcPath,
	const std::wstring& cacheDir,
	std::set<std::wstring>& visited,
	std::wstring& outShadowPath)
{
	std::wstring base = BaseNameOf(srcPath);
	std::wstring key = base;
	for (WCHAR& c : key) c = towlower(c);
	if (WceIsBuiltInShimDll(base.c_str()))
	{
		return false;
	}
	if (visited.count(key))
	{
		outShadowPath = cacheDir + L"\\" + base;
		return FileExistsW(outShadowPath);
	}
	visited.insert(key);

	HANDLE hf = ::CreateFileW(srcPath.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
		NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
	if (hf == INVALID_HANDLE_VALUE)
		return false;

	LARGE_INTEGER fsz = { };
	if (!::GetFileSizeEx(hf, &fsz) || fsz.QuadPart <= 0 || fsz.QuadPart > 64LL * 1024 * 1024)
	{
		::CloseHandle(hf);
		return false;
	}

	std::vector<BYTE> buf(static_cast<size_t>(fsz.QuadPart));
	DWORD br = 0;
	BOOL readOk = ::ReadFile(hf, buf.data(), static_cast<DWORD>(buf.size()), &br, NULL) && br == buf.size();
	::CloseHandle(hf);
	if (!readOk || buf.size() < sizeof(IMAGE_DOS_HEADER))
		return false;

	auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(buf.data());
	if (dos->e_magic != IMAGE_DOS_SIGNATURE ||
		dos->e_lfanew < 0 ||
		static_cast<size_t>(dos->e_lfanew) + sizeof(IMAGE_NT_HEADERS32) > buf.size())
		return false;

	auto* nt = reinterpret_cast<IMAGE_NT_HEADERS32*>(buf.data() + dos->e_lfanew);
	if (nt->Signature != IMAGE_NT_SIGNATURE ||
		nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR32_MAGIC)
		return false;

	const WORD origMachine = nt->FileHeader.Machine;
	const WORD origSubsys = nt->OptionalHeader.Subsystem;
	if (origMachine != 0x01C0 && origMachine != 0x01C2 && origSubsys != IMAGE_SUBSYSTEM_WINDOWS_CE_GUI)
		return false;

	const WORD numSecs = nt->FileHeader.NumberOfSections;
	IMAGE_SECTION_HEADER* secs = IMAGE_FIRST_SECTION(nt);
	if (reinterpret_cast<BYTE*>(secs + numSecs) > buf.data() + buf.size())
		return false;

	// Recursively patch any bundled WinCE DLLs imported by this DLL.
	const IMAGE_DATA_DIRECTORY& impDir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
	if (impDir.VirtualAddress && impDir.Size >= sizeof(IMAGE_IMPORT_DESCRIPTOR))
	{
		size_t impOff = 0;
		if (RvaToFileOffset(secs, numSecs, impDir.VirtualAddress, buf.size(), &impOff))
		{
			std::wstring srcDir = DirNameOf(srcPath);
			const std::wstring& exeDir = WceGetTargetExeDir();
			for (size_t off = impOff; off + sizeof(IMAGE_IMPORT_DESCRIPTOR) <= buf.size(); off += sizeof(IMAGE_IMPORT_DESCRIPTOR))
			{
				IMAGE_IMPORT_DESCRIPTOR desc;
				memcpy(&desc, buf.data() + off, sizeof(desc));
				if (!desc.OriginalFirstThunk && !desc.FirstThunk && !desc.Name)
					break;

				// Fix empty IAT (e.g. UPX-packed WinCE DLL).
				size_t oftOff = 0, ftOff = 0;
				if (desc.OriginalFirstThunk && desc.FirstThunk &&
					RvaToFileOffset(secs, numSecs, desc.OriginalFirstThunk, buf.size(), &oftOff) &&
					RvaToFileOffset(secs, numSecs, desc.FirstThunk, buf.size(), &ftOff))
				{
					DWORD firstFt = 0;
					if (ftOff + 4 <= buf.size())
						memcpy(&firstFt, buf.data() + ftOff, 4);
					if (firstFt == 0)
					{
						for (size_t k = 0; oftOff + k + 4 <= buf.size() && ftOff + k + 4 <= buf.size(); k += 4)
						{
							DWORD thunk = 0;
							memcpy(&thunk, buf.data() + oftOff + k, 4);
							if (!thunk)
								break;
							memcpy(buf.data() + ftOff + k, &thunk, 4);
						}
					}
				}

				size_t nameOff = 0;
				if (desc.Name && RvaToFileOffset(secs, numSecs, desc.Name, buf.size(), &nameOff))
				{
					std::string depA;
					for (size_t p = nameOff; p < buf.size() && buf[p] != 0 && depA.size() < 260; ++p)
						depA.push_back(static_cast<char>(buf[p]));
					if (!depA.empty())
					{
						if (_stricmp(depA.c_str(), "shcore.dll") == 0 && nameOff + 10 <= buf.size())
						{
							memcpy(buf.data() + nameOff, "wceshc.dll", 10);
							depA = "wceshc.dll";
						}
						else if (_stricmp(depA.c_str(), "shcore") == 0 && nameOff + 6 <= buf.size())
						{
							memcpy(buf.data() + nameOff, "wceshc", 6);
							depA = "wceshc";
						}

						std::wstring depW(depA.begin(), depA.end());
						if (!WceIsBuiltInShimDll(depW.c_str()))
						{
							auto findDepInDir = [&](const std::wstring& dir) -> std::wstring
							{
								if (dir.empty())
									return L"";
								std::wstring cand = dir + L"\\" + depW;
								if (FileExistsW(cand))
									return cand;
								if (depW.find(L'.') == std::wstring::npos)
								{
									cand += L".dll";
									if (FileExistsW(cand))
										return cand;
								}
								return L"";
							};

							std::wstring cand = findDepInDir(srcDir);
							if (cand.empty())
								cand = findDepInDir(exeDir);
							if (cand.empty())
							{
								for (const std::wstring& extraDir : g_extraDllDirs)
								{
									cand = findDepInDir(extraDir);
									if (!cand.empty())
										break;
								}
							}
							if (cand.empty())
								cand = findDepInDir(g_windowsDir);

							if (!cand.empty() && WceIsWinCePeFile(cand.c_str()))
							{
								std::wstring dummy;
								PatchWinCeDllRecursive(cand, cacheDir, visited, dummy);
							}
						}
					}
				}
			}
		}
	}

	// Patch PE headers for ARMNT (SysArm32) ntdll loader.
	// Windows ARMNT kernel (MiValidateImageHeader) mandates Machine=0x01C4,
	// SubsystemVersion >= 6.0, and DllCharacteristics containing both
	// DYNAMIC_BASE (0x0040) and NX_COMPAT (0x0100) for SEC_IMAGE mappings.
	nt->FileHeader.Machine = IMAGE_FILE_MACHINE_ARMNT;
	if (nt->OptionalHeader.Subsystem == IMAGE_SUBSYSTEM_WINDOWS_CE_GUI)
		nt->OptionalHeader.Subsystem = IMAGE_SUBSYSTEM_WINDOWS_GUI;
	if (nt->OptionalHeader.MajorOperatingSystemVersion < 6)
	{
		nt->OptionalHeader.MajorOperatingSystemVersion = 6;
		nt->OptionalHeader.MinorOperatingSystemVersion = 0;
	}
	if (nt->OptionalHeader.MajorSubsystemVersion < 6)
	{
		nt->OptionalHeader.MajorSubsystemVersion = 6;
		nt->OptionalHeader.MinorSubsystemVersion = 0;
	}

	nt->OptionalHeader.DllCharacteristics &= static_cast<WORD>(~IMAGE_DLLCHARACTERISTICS_GUARD_CF);
	nt->OptionalHeader.DllCharacteristics |= static_cast<WORD>(
		IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE | IMAGE_DLLCHARACTERISTICS_NX_COMPAT);
	nt->OptionalHeader.CheckSum = 0;
	nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].VirtualAddress = 0;
	nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].Size = 0;
	nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT].VirtualAddress = 0;
	nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT].Size = 0;
	nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY].VirtualAddress = 0;
	nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY].Size = 0;

	// Clear stale bound-import timestamps on descriptors that have an ILT.
	if (impDir.VirtualAddress && impDir.Size)
	{
		size_t impOff = 0;
		if (RvaToFileOffset(secs, numSecs, impDir.VirtualAddress, buf.size(), &impOff))
		{
			for (size_t off = impOff;
				 off + sizeof(IMAGE_IMPORT_DESCRIPTOR) <= buf.size();
				 off += sizeof(IMAGE_IMPORT_DESCRIPTOR))
			{
				IMAGE_IMPORT_DESCRIPTOR* desc = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(buf.data() + off);
				if (!desc->OriginalFirstThunk && !desc->TimeDateStamp &&
					!desc->ForwarderChain && !desc->Name && !desc->FirstThunk)
					break;
				if (desc->OriginalFirstThunk != 0)
				{
					desc->TimeDateStamp = 0;
					desc->ForwarderChain = 0;
				}
			}
		}
	}

	// If DllMain is A32 (bit0 == 0), wrap it with a 32-byte PIC Thumb-2 -> A32 trampoline:
	//   1) Slack at end of entry section
	//   2) Slack at end of any other executable section
	//   3) Append new ".wce_tr" executable section (shifting raw data if header slack < 40)
	const DWORD origEntryRva = nt->OptionalHeader.AddressOfEntryPoint;
	if (origEntryRva != 0 && (origEntryRva & 1u) == 0)
	{
		auto writeTramp = [&](BYTE* dst, DWORD trampRva) {
			const DWORD relDelta = origEntryRva - (trampRva + 0x14u);
			const DWORD trampWords[8] = {
				0x46C04778u, // Thumb: bx pc; nop
				0xE92D4010u, // A32:   push {r4, lr}
				0xE59F400Cu, // A32:   ldr  r4, [pc, #12] -> +0x1C
				0xE08F4004u, // A32:   add  r4, pc, r4    -> base + origEntryRva
				0xE12FFF34u, // A32:   blx  r4            (calls A32 DllMain with bit0=0 lr)
				0xE8BD4010u, // A32:   pop  {r4, lr}
				0xE12FFF1Eu, // A32:   bx   lr            (returns to Thumb-2 ntdll)
				relDelta
			};
			memcpy(dst, trampWords, sizeof(trampWords));
		};

		bool placed = false;
		for (WORD i = 0; i < numSecs; ++i)
		{
			const DWORD va = secs[i].VirtualAddress;
			const DWORD vsz = secs[i].Misc.VirtualSize;
			const DWORD rsz = secs[i].SizeOfRawData;
			if (origEntryRva >= va && origEntryRva < va + (vsz > rsz ? vsz : rsz))
			{
				const DWORD alignedEnd = (vsz + 3u) & ~3u;
				if (alignedEnd + 32u <= rsz &&
					static_cast<size_t>(secs[i].PointerToRawData) + alignedEnd + 32u <= buf.size())
				{
					const DWORD trampRva = va + alignedEnd;
					writeTramp(buf.data() + static_cast<size_t>(secs[i].PointerToRawData) + alignedEnd, trampRva);
					secs[i].Misc.VirtualSize = alignedEnd + 32u;
					nt->OptionalHeader.AddressOfEntryPoint = trampRva | 1u;
					placed = true;
				}
				break;
			}
		}

		if (!placed)
		{
			for (WORD i = 0; i < numSecs; ++i)
			{
				if ((secs[i].Characteristics & IMAGE_SCN_MEM_EXECUTE) == 0)
					continue;
				const DWORD va = secs[i].VirtualAddress;
				const DWORD vsz = secs[i].Misc.VirtualSize;
				const DWORD rsz = secs[i].SizeOfRawData;
				const DWORD alignedEnd = (vsz + 3u) & ~3u;
				if (alignedEnd + 32u <= rsz &&
					static_cast<size_t>(secs[i].PointerToRawData) + alignedEnd + 32u <= buf.size())
				{
					const DWORD trampRva = va + alignedEnd;
					writeTramp(buf.data() + static_cast<size_t>(secs[i].PointerToRawData) + alignedEnd, trampRva);
					secs[i].Misc.VirtualSize = alignedEnd + 32u;
					nt->OptionalHeader.AddressOfEntryPoint = trampRva | 1u;
					placed = true;
					break;
				}
			}
		}

		if (!placed)
		{
			auto alignUp = [](DWORD v, DWORD a) -> DWORD {
				return a ? ((v + a - 1u) & ~(a - 1u)) : v;
			};
			const DWORD fileAlign = nt->OptionalHeader.FileAlignment ? nt->OptionalHeader.FileAlignment : 0x200u;
			const DWORD secAlign = nt->OptionalHeader.SectionAlignment ? nt->OptionalHeader.SectionAlignment : 0x1000u;
			const size_t secTableOff = static_cast<size_t>(dos->e_lfanew) + sizeof(DWORD) +
				sizeof(IMAGE_FILE_HEADER) + nt->FileHeader.SizeOfOptionalHeader;
			const size_t newSecEnd = secTableOff + static_cast<size_t>(numSecs + 1) * sizeof(IMAGE_SECTION_HEADER);

			DWORD minRawPtr = 0xFFFFFFFFu;
			DWORD maxVaEnd = nt->OptionalHeader.SizeOfImage;
			for (WORD i = 0; i < numSecs; ++i)
			{
				if (secs[i].PointerToRawData != 0 && secs[i].SizeOfRawData != 0 &&
					secs[i].PointerToRawData < minRawPtr)
				{
					minRawPtr = secs[i].PointerToRawData;
				}
				const DWORD span = secs[i].Misc.VirtualSize > secs[i].SizeOfRawData
					? secs[i].Misc.VirtualSize : secs[i].SizeOfRawData;
				const DWORD endVa = alignUp(secs[i].VirtualAddress + span, secAlign);
				if (endVa > maxVaEnd)
					maxVaEnd = endVa;
			}

			bool headerReady = (newSecEnd <= nt->OptionalHeader.SizeOfHeaders) &&
				(minRawPtr == 0xFFFFFFFFu || newSecEnd <= minRawPtr);
			if (!headerReady && minRawPtr != 0xFFFFFFFFu && minRawPtr <= buf.size())
			{
				const DWORD newHdrSize = alignUp(static_cast<DWORD>(newSecEnd), fileAlign);
				if (newHdrSize <= secAlign && newHdrSize > minRawPtr)
				{
					const DWORD shift = newHdrSize - minRawPtr;
					const IMAGE_DATA_DIRECTORY dbgDir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG];
					if (dbgDir.VirtualAddress && dbgDir.Size)
					{
						size_t dbgRaw = 0;
						if (RvaToFileOffset(secs, numSecs, dbgDir.VirtualAddress, buf.size(), &dbgRaw))
						{
							for (DWORD off = 0; off + sizeof(IMAGE_DEBUG_DIRECTORY) <= dbgDir.Size &&
								 dbgRaw + off + sizeof(IMAGE_DEBUG_DIRECTORY) <= buf.size();
								 off += sizeof(IMAGE_DEBUG_DIRECTORY))
							{
								IMAGE_DEBUG_DIRECTORY* dd = reinterpret_cast<IMAGE_DEBUG_DIRECTORY*>(buf.data() + dbgRaw + off);
								if (dd->PointerToRawData >= minRawPtr)
									dd->PointerToRawData += shift;
							}
						}
					}
					for (WORD i = 0; i < numSecs; ++i)
					{
						if (secs[i].PointerToRawData >= minRawPtr)
							secs[i].PointerToRawData += shift;
					}
					nt->OptionalHeader.SizeOfHeaders = newHdrSize;
					buf.insert(buf.begin() + minRawPtr, shift, 0);
					dos = reinterpret_cast<IMAGE_DOS_HEADER*>(buf.data());
					nt = reinterpret_cast<IMAGE_NT_HEADERS32*>(buf.data() + dos->e_lfanew);
					secs = IMAGE_FIRST_SECTION(nt);
					headerReady = true;
				}
			}

			if (headerReady)
			{
				const DWORD trampRva = alignUp(maxVaEnd, secAlign);
				const DWORD trampRawOff = alignUp(static_cast<DWORD>(buf.size()), fileAlign);
				const DWORD trampRawSz = fileAlign;
				buf.resize(static_cast<size_t>(trampRawOff) + trampRawSz, 0);
				dos = reinterpret_cast<IMAGE_DOS_HEADER*>(buf.data());
				nt = reinterpret_cast<IMAGE_NT_HEADERS32*>(buf.data() + dos->e_lfanew);
				secs = IMAGE_FIRST_SECTION(nt);

				IMAGE_SECTION_HEADER& ns = secs[numSecs];
				memset(&ns, 0, sizeof(ns));
				memcpy(ns.Name, ".wce_tr", 7);
				ns.Misc.VirtualSize = 32u;
				ns.VirtualAddress = trampRva;
				ns.SizeOfRawData = trampRawSz;
				ns.PointerToRawData = trampRawOff;
				ns.Characteristics = IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ;

				nt->FileHeader.NumberOfSections = static_cast<WORD>(numSecs + 1);
				nt->OptionalHeader.SizeOfImage = trampRva + secAlign;
				writeTramp(buf.data() + trampRawOff, trampRva);
				nt->OptionalHeader.AddressOfEntryPoint = trampRva | 1u;
			}
		}
	}

	EnsureDirRecursive(cacheDir);
	outShadowPath = cacheDir + L"\\" + base;

	HANDLE hOut = ::CreateFileW(outShadowPath.c_str(), GENERIC_WRITE, 0, NULL,
		CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
	if (hOut == INVALID_HANDLE_VALUE)
	{
		// Already loaded / locked in this cache dir -> reuse existing patched copy.
		return FileExistsW(outShadowPath);
	}
	DWORD bw = 0;
	BOOL wrOk = ::WriteFile(hOut, buf.data(), static_cast<DWORD>(buf.size()), &bw, NULL) && bw == buf.size();
	::CloseHandle(hOut);
	return wrOk != FALSE;
}

BOOL WcePatchWinCeDllToCache(LPCWSTR srcDllPath, std::wstring& outShadowPath)
{
	if (!srcDllPath || !srcDllPath[0])
		return FALSE;
	EnsureWcePathsInit();
	std::set<std::wstring> visited;
	return PatchWinCeDllRecursive(srcDllPath, g_dllCacheDir, visited, outShadowPath) ? TRUE : FALSE;
}

void WceRegisterLoadedWinCeDll(HMODULE hMod, const std::wstring& origPath)
{
	if (!hMod || origPath.empty())
		return;
	EnsureWcePathsInit();
	EnterCriticalSection(&g_wceDllMapCs);
	g_loadedWceDlls[hMod] = origPath;
	LeaveCriticalSection(&g_wceDllMapCs);
}

BOOL WceLookupLoadedWinCeDllPath(HMODULE hMod, std::wstring& outOrigPath)
{
	if (!hMod)
		return FALSE;
	EnsureWcePathsInit();
	EnterCriticalSection(&g_wceDllMapCs);
	auto it = g_loadedWceDlls.find(hMod);
	BOOL found = (it != g_loadedWceDlls.end());
	if (found)
		outOrigPath = it->second;
	LeaveCriticalSection(&g_wceDllMapCs);
	return found;
}

BOOL WceMapShadowPathToOriginal(const std::wstring& loadedPath, std::wstring& outOrigPath)
{
	EnsureWcePathsInit();
	if (loadedPath.empty() || g_dllCacheDir.empty())
		return FALSE;
	std::wstring prefix = g_dllCacheDir + L"\\";
	if (!StartsWithInsensitive(loadedPath, prefix.c_str()))
		return FALSE;
	std::wstring base = BaseNameOf(loadedPath);
	if (base.empty())
		return FALSE;

	// P0-5: First consult exact pre-patch mapping recorded by pelauncher (_wce_dllmap.txt).
	std::wstring lowerBase = base;
	for (WCHAR& c : lowerBase) c = towlower(c);
	auto it = g_prePatchedDllMap.find(lowerBase);
	if (it != g_prePatchedDllMap.end() && !it->second.empty())
	{
		outOrigPath = it->second;
		return TRUE;
	}

	if (!g_targetExeDir.empty())
	{
		std::wstring cand = g_targetExeDir + L"\\" + base;
		if (FileExistsW(cand))
		{
			outOrigPath = cand;
			return TRUE;
		}
	}
	if (!g_windowsDir.empty())
	{
		std::wstring cand = g_windowsDir + L"\\" + base;
		if (FileExistsW(cand))
		{
			outOrigPath = cand;
			return TRUE;
		}
	}
	return FALSE;
}

BOOL WceLookupShadowPathByOriginal(const std::wstring& hostOrigPath, std::wstring& outShadowPath)
{
	EnsureWcePathsInit();
	if (hostOrigPath.empty() || g_dllCacheDir.empty())
		return FALSE;

	// Normalize hostOrigPath via GetFullPathNameW for reliable comparison.
	WCHAR fullBuf[MAX_PATH] = { };
	DWORD n = ::GetFullPathNameW(hostOrigPath.c_str(), MAX_PATH, fullBuf, NULL);
	std::wstring normOrig = (n > 0 && n < MAX_PATH) ? std::wstring(fullBuf, n) : hostOrigPath;

	// 1. Check dynamically loaded WinCE DLL map.
	EnterCriticalSection(&g_wceDllMapCs);
	for (const auto& kv : g_loadedWceDlls)
	{
		if (_wcsicmp(kv.second.c_str(), normOrig.c_str()) == 0 ||
			_wcsicmp(kv.second.c_str(), hostOrigPath.c_str()) == 0)
		{
			std::wstring base = BaseNameOf(kv.second);
			LeaveCriticalSection(&g_wceDllMapCs);
			if (!base.empty())
			{
				std::wstring shadow = g_dllCacheDir + L"\\" + base;
				if (FileExistsW(shadow))
				{
					outShadowPath = shadow;
					return TRUE;
				}
			}
			return FALSE;
		}
	}
	LeaveCriticalSection(&g_wceDllMapCs);

	// 2. Check pre-patched DLL map (_wce_dllmap.txt).
	std::wstring base = BaseNameOf(normOrig);
	if (!base.empty())
	{
		std::wstring lowerBase = base;
		for (WCHAR& c : lowerBase) c = towlower(c);
		auto it = g_prePatchedDllMap.find(lowerBase);
		if (it != g_prePatchedDllMap.end() &&
			(_wcsicmp(it->second.c_str(), normOrig.c_str()) == 0 ||
			 _wcsicmp(it->second.c_str(), hostOrigPath.c_str()) == 0))
		{
			std::wstring shadow = g_dllCacheDir + L"\\" + base;
			if (FileExistsW(shadow))
			{
				outShadowPath = shadow;
				return TRUE;
			}
		}
	}

	return FALSE;
}
