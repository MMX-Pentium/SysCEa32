#pragma once

// WinCE DLL discovery, dependency tree staging, persistent/temp cache
// management, and child environment block construction for PELauncher.
// Callers supply target EXE/stub paths and parsed IMAGE_OPTIONAL_HEADER32;
// PrePatchTargetWceImports returns PrePatchResult (.failed on fatal errors).

#include "stdafx.h"
#include <vector>
#include <string>

struct PrePatchResult
{
    unsigned stagedCount = 0;
    std::wstring cacheDir;
    std::wstring shadowStubPath;
    bool isTempFallback = false;
    unsigned storeHits = 0;
    unsigned storeMisses = 0;
    bool genHit = false;
    bool noDllCache = false;
    bool failed = false;
    DWORD elapsedMs = 0;
};

std::wstring ResolveWceclRootDir(const std::wstring& tmpRoot);
std::vector<std::wstring> GetEffectiveExtraDllDirs();

PrePatchResult PrePatchTargetWceImports(HWND hDlg, const BYTE* localImage, SIZE_T localImageSize,
    const IMAGE_OPTIONAL_HEADER32* oh, const std::wstring& targetFull, const std::wstring& targetDir,
    const std::vector<std::wstring>& extraDirs, const std::wstring& wceWindowsDir,
    const std::wstring& wceclRootDir);

std::vector<WCHAR> BuildWceChildEnvironmentBlock(
    const std::wstring& targetExePath,
    const std::wstring& stubDir,
    const std::wstring& targetDir,
    const std::wstring& launcherCliPath,
    const std::wstring& dllCacheDir,
    const std::wstring& dllCacheRoot,
    const std::wstring& dllStoreDir,
    bool noDllCache,
    int highDpiMode,
    int forceWindowedMode,
    const std::wstring& screenSizeSpec,
    const std::wstring& wceclRootDir,
    const std::vector<std::wstring>& extraDirs);

void CleanupTempDirBestEffort(const std::wstring& dir);
