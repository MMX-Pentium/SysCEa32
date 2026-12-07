#pragma once

#include <windows.h>
#include <string>
#include <vector>

// Target WinCE executable path propagated by pelauncher (WCECL_TARGET_EXE).
const std::wstring& WceGetTargetExePath();
const std::wstring& WceGetTargetExeDir();
const std::wstring& WceGetLauncherExePath();
const std::wstring& WceGetDllCacheDir();
const std::vector<std::wstring>& WceGetExtraDllDirs();

// Translate WinCE root-relative paths (\Temp\..., \My Documents\..., \Windows\...,
// \Program Files\..., \Storage Card\..., \<other>) into safe host desktop paths.
// Desktop absolute paths (C:\...), UNC/device paths (\\...), and relative paths
// are returned unchanged.
std::wstring WceTranslatePath(LPCWSTR path);

// Inspect a PE file on disk and return TRUE if it is a Windows CE ARM executable
// or DLL (Machine == 0x01C0 or 0x01C2, or Subsystem == 9).
BOOL WceIsWinCePeFile(LPCWSTR path, BOOL* outIsDll = NULL);

// Return TRUE if the DLL basename is one of WCECL's built-in ARMNT runtime shims
// (including original shcore, iphlpapi and wininet aliases) that must never be
// shadowed by copies placed in <targetDir> or <WCECL_ROOT>\Windows.
BOOL WceIsBuiltInShimDll(LPCWSTR name);

// Map a built-in shim reference to its canonical ARMNT shim DLL basename
// (shcore -> wceshc.dll, iphlpapi -> wceiphlp.dll, wininet -> wceinet.dll,
// coredll -> COREDLL.dll); accept names with or without .dll.
std::wstring WceNormalizeBuiltInShimName(LPCWSTR name);

// Resolve a bare filename or WinCE path to an existing file (checking translated
// path first, then target exe directory).
std::wstring WceResolveExistingFile(LPCWSTR path, LPCWSTR defaultExt = NULL);

// Patch a WinCE ARMv4/ARMv4I DLL (and any bundled WinCE DLLs it imports) into the
// per-process DLL shadow cache directory with the original basename.
BOOL WcePatchWinCeDllToCache(LPCWSTR srcDllPath, std::wstring& outShadowPath);

// Track loaded WinCE shadow DLL handles so GetModuleFileNameW(hMod) returns the
// original WinCE DLL path instead of the shadow cache path.
void WceRegisterLoadedWinCeDll(HMODULE hMod, const std::wstring& origPath);
void WceUnregisterLoadedWinCeDll(HMODULE hMod);
BOOL WceLookupLoadedWinCeDllPath(HMODULE hMod, std::wstring& outOrigPath);
BOOL WceMapShadowPathToOriginal(const std::wstring& loadedPath, std::wstring& outOrigPath);
BOOL WceLookupShadowPathByOriginal(const std::wstring& hostOrigPath, std::wstring& outShadowPath);
void WceCleanupDynOverlayDir();
