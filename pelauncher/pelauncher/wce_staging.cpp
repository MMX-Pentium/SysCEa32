#include "stdafx.h"
#include <vector>
#include <algorithm>
#include <string>
#include <set>
#include <map>
#include <utility>

#include "state.h"
#include "logging.h"
#include "pe_image.h"
#include "wce_staging.h"
#include "wce_dll_cache.h"
#include "wce_pe_patcher.h"
#include "wce_window_mode.h"

static std::wstring WceGetEnvW(const WCHAR* name)
{
    DWORD n = GetEnvironmentVariableW(name, NULL, 0);
    if (n <= 1)
        return L"";
    std::wstring val(n, L'\0');
    DWORD got = GetEnvironmentVariableW(name, &val[0], n);
    if (got == 0 || got >= n)
        return L"";
    val.resize(got);
    return val;
}

static std::wstring WceJoinDirFile(const std::wstring& dir, const std::wstring& file)
{
    if (dir.empty())
        return file;
    if (dir.back() == L'\\' || dir.back() == L'/')
        return dir + file;
    return dir + L"\\" + file;
}

static bool WceVerifyGenerationComplete(
    const std::wstring& genDir,
    const std::map<std::wstring, WceStoreEntry>& entries,
    ULONGLONG expectedStubSize,
    ULONGLONG expectedMapSize,
    std::wstring* mismatchReason)
{
    ULONGLONG actualSize = 0;
    if (!WceCacheGetFileSize64(genDir + L"\\_ready", actualSize) || actualSize < 1)
    {
        if (mismatchReason) *mismatchReason = L"missing _ready marker";
        return false;
    }
    if (expectedStubSize == 0 ||
        !WceCacheGetFileSize64(genDir + L"\\pelauncher_stub.exe", actualSize) ||
        actualSize != expectedStubSize)
    {
        if (mismatchReason) *mismatchReason = L"missing or size-mismatched pelauncher_stub.exe";
        return false;
    }
    if (!WceCacheGetFileSize64(genDir + L"\\_wce_dllmap.txt", actualSize) ||
        actualSize != expectedMapSize)
    {
        if (mismatchReason) *mismatchReason = L"missing or size-mismatched _wce_dllmap.txt";
        return false;
    }
    for (const auto& kv : entries)
    {
        const std::wstring dllPath = genDir + L"\\" + kv.second.origBase;
        if (kv.second.outSize == 0 ||
            !WceCacheGetFileSize64(dllPath, actualSize) ||
            actualSize != kv.second.outSize)
        {
            if (mismatchReason)
                *mismatchReason = L"missing or size-mismatched DLL '" + kv.second.origBase + L"'";
            return false;
        }
    }
    return true;
}

static bool WceWriteUtf8New(const std::wstring& path, const std::wstring& text)
{
    std::string utf8 = WceCacheUtf8(text);
    if (!text.empty() && utf8.empty())
        return false;
    return WceCacheWriteNewFile(path, utf8.data(), utf8.size());
}

std::wstring ResolveWceclRootDir(const std::wstring& tmpRoot)
{
    std::wstring root = WceGetEnvW(L"WCECL_ROOT");
    if (root.empty())
    {
        std::wstring localApp = WceGetEnvW(L"LOCALAPPDATA");
        while (!localApp.empty() && (localApp.back() == L'\\' || localApp.back() == L'/'))
            localApp.pop_back();
        if (!localApp.empty())
            root = localApp + L"\\WCECL\\root";
        else if (!tmpRoot.empty())
            root = tmpRoot + L"\\WCECL_root";
        else
            root = L".\\WCECL_root";
    }
    while (!root.empty() && (root.back() == L'\\' || root.back() == L'/'))
        root.pop_back();
    return root;
}

std::vector<std::wstring> GetEffectiveExtraDllDirs()
{
    std::vector<std::wstring> out;
    std::set<std::wstring> seen;
    auto addDir = [&](std::wstring d)
    {
        while (!d.empty() && (d.front() == L' ' || d.front() == L'\t' || d.front() == L'"'))
            d.erase(d.begin());
        while (!d.empty() && (d.back() == L' ' || d.back() == L'\t' || d.back() == L'"' ||
                              d.back() == L'\\' || d.back() == L'/'))
            d.pop_back();
        if (d.empty())
            return;
        std::wstring low = WceCacheToLowerW(d);
        if (seen.insert(low).second)
            out.push_back(std::move(d));
    };

    for (const auto& d : ExtraDllDirs)
        addDir(d);

    std::wstring envDirs = WceGetEnvW(L"WCECL_DLL_PATHS");
    size_t pos = 0;
    while (pos < envDirs.size())
    {
        size_t semi = envDirs.find(L';', pos);
        std::wstring seg = (semi == std::wstring::npos)
            ? envDirs.substr(pos)
            : envDirs.substr(pos, semi - pos);
        addDir(seg);
        if (semi == std::wstring::npos)
            break;
        pos = semi + 1;
    }
    return out;
}

static std::wstring FindBundledWinCeDll(
    const std::wstring& dllName,
    const std::wstring& srcDir,
    const std::wstring& targetDir,
    const std::vector<std::wstring>& extraDirs,
    const std::wstring& wceWindowsDir)
{
    std::wstring base = WceCacheBaseNameOf(dllName);
    bool hasDot = (base.find(L'.') != std::wstring::npos);

    auto tryDir = [&](const std::wstring& dir) -> std::wstring
    {
        if (dir.empty())
            return L"";
        std::wstring cand = WceJoinDirFile(dir, dllName);
        if (WceCacheFileExistsW(cand))
            return cand;
        if (!hasDot)
        {
            std::wstring withExt = cand + L".dll";
            if (WceCacheFileExistsW(withExt))
                return withExt;
        }
        return L"";
    };

    std::wstring hit = tryDir(srcDir);
    if (!hit.empty()) return hit;
    hit = tryDir(targetDir);
    if (!hit.empty()) return hit;
    for (const auto& d : extraDirs)
    {
        hit = tryDir(d);
        if (!hit.empty()) return hit;
    }
    return tryDir(wceWindowsDir);
}

enum class WceVisitState { Visiting, Done, Failed };

static bool WceStageDllTree(HWND hDlg, const std::wstring& srcPath,
    const std::wstring& targetDir, const std::vector<std::wstring>& extraDirs,
    const std::wstring& wceWindowsDir, const std::wstring& storeRoot, bool useStore,
    std::map<std::wstring, WceVisitState>& states, std::map<std::wstring, WceStoreEntry>& entries,
    std::map<std::wstring, std::vector<BYTE>>& directBytes,
    PrePatchResult& result, bool& cacheFailed, bool& treeFailed)
{
    const std::wstring norm = WceCacheFullPathW(srcPath);
    const std::wstring base = WceCacheBaseNameOf(srcPath);
    const std::wstring low = WceCacheToLowerW(base);
    auto known = states.find(low);
    if (known != states.end())
    {
        if (known->second == WceVisitState::Visiting || known->second == WceVisitState::Done)
        {
            auto prior = entries.find(low);
            if (prior != entries.end() && _wcsicmp(prior->second.origFullPath.c_str(), norm.c_str()) != 0)
                Logf(hDlg, L"WinCE DLL basename collision '%s': keeping '%s' ahead of '%s'", base.c_str(), prior->second.origFullPath.c_str(), norm.c_str());
            return true;
        }
        if (known->second == WceVisitState::Failed) return false;
    }
    states[low] = WceVisitState::Visiting;
    WceStoreEntry entry = {};
    bool hit = false;
    bool notPe = false;
    bool unsupportedArch = false;
    if (useStore)
    {
        if (!WceEnsureDllInStore(storeRoot, norm, entry, hit, &notPe, &unsupportedArch))
        {
            if (unsupportedArch)
            {
                Logf(hDlg, L"Unsupported non-ARM WinCE DLL rejected: '%s' (Machine=0x%04X Subsystem=%u)",
                    norm.c_str(), (unsigned)entry.info.origMachine, (unsigned)entry.info.origSubsys);
                treeFailed = true;
                states[low] = WceVisitState::Failed;
                return false;
            }
            if (notPe)
            {
                states[low] = WceVisitState::Done;
                return true;
            }
            cacheFailed = true;
            states[low] = WceVisitState::Failed;
            return false;
        }
        if (hit) ++result.storeHits; else ++result.storeMisses;
    }
    else
    {
        std::vector<BYTE> bytes;
        if (!WceCacheReadFile(norm, bytes))
        {
            states[low] = WceVisitState::Failed;
            treeFailed = true;
            return false;
        }
        if (!WceTransformWinCeDllPe(bytes, entry.info))
        {
            const bool unsupported = (entry.info.status == WcePeTransformStatus::UnsupportedMachine);
            const bool recognizedWce = (entry.info.status != WcePeTransformStatus::NotWcePe);
            if (unsupported)
            {
                Logf(hDlg, L"Unsupported non-ARM WinCE DLL rejected: '%s' (Machine=0x%04X Subsystem=%u)",
                    norm.c_str(), (unsigned)entry.info.origMachine, (unsigned)entry.info.origSubsys);
            }
            states[low] = recognizedWce ? WceVisitState::Failed : WceVisitState::Done;
            if (recognizedWce) treeFailed = true;
            return !recognizedWce;
        }
        entry.origBase = base;
        entry.origFullPath = norm;
        entry.outSize = bytes.size();
        directBytes[low] = std::move(bytes);
    }
    entry.origFullPath = norm;
    entry.origBase = base;
    entries[low] = entry;
    for (const auto& dep : entry.info.directImports)
    {
        if (WcePeIsBuiltInShim(dep)) continue;
        std::wstring found = FindBundledWinCeDll(dep, WceCacheDirNameOf(norm), targetDir, extraDirs, wceWindowsDir);
        if (found.empty()) continue;
        std::wstring depBaseLow = WceCacheToLowerW(WceCacheBaseNameOf(found));
        auto old = entries.find(depBaseLow);
        if (old != entries.end() && _wcsicmp(old->second.origFullPath.c_str(), WceCacheFullPathW(found).c_str()) != 0)
        {
            Logf(hDlg, L"WinCE DLL basename collision '%s': keeping '%s' ahead of '%s'",
                WceCacheBaseNameOf(found).c_str(), old->second.origFullPath.c_str(), found.c_str());
            continue;
        }
        if (!WceStageDllTree(hDlg, found, targetDir, extraDirs,
            wceWindowsDir, storeRoot, useStore, states, entries, directBytes, result, cacheFailed, treeFailed) && treeFailed)
        {
            states[low] = WceVisitState::Failed;
            return false;
        }
    }
    states[low] = WceVisitState::Done;
    return true;
}

PrePatchResult PrePatchTargetWceImports(HWND hDlg, const BYTE* localImage, SIZE_T localImageSize,
    const IMAGE_OPTIONAL_HEADER32* oh, const std::wstring& targetFull, const std::wstring& targetDir,
    const std::vector<std::wstring>& extraDirs, const std::wstring& wceWindowsDir,
    const std::wstring& wceclRootDir)
{
    PrePatchResult result;
    const DWORD start = GetTickCount();
    const std::wstring cacheRoot = WceCacheFullPathW(WceResolvePersistentCacheRoot(wceclRootDir));
    const std::wstring storeRoot = cacheRoot + L"\\store";
    bool noCache = DisableDllCache;
    WCHAR env[8] = {};
    if (GetEnvironmentVariableW(L"WCECL_NO_DLL_CACHE", env, 8) && wcscmp(env, L"1") == 0) noCache = true;
    if (ClearDllCache) WceClearPersistentDllCache();
    std::vector<std::wstring> imports;
    if (!localImage || !oh || !WceCollectImportsFromImage(localImage, localImageSize, oh, imports))
    {
        result.noDllCache = noCache;
        return result;
    }
    std::map<std::wstring, WceVisitState> states;
    std::map<std::wstring, WceStoreEntry> entries;
    std::map<std::wstring, std::vector<BYTE>> directBytes;
    bool cacheFailed = false;
    bool treeFailed = false;
    for (const auto& dep : imports)
    {
        std::wstring found = FindBundledWinCeDll(dep, targetDir, targetDir, extraDirs, wceWindowsDir);
        if (found.empty()) continue;
        WceStageDllTree(hDlg, found, targetDir, extraDirs, wceWindowsDir,
            storeRoot, !noCache, states, entries, directBytes, result, cacheFailed, treeFailed);
        if (treeFailed) break;
    }

    std::wstring stubStoreFile, stubStoreKey;
    bool stubHit = false;
    if (!treeFailed && !noCache && !entries.empty())
        if (!WceEnsureStubInStore(storeRoot, StubPath, stubStoreKey, stubStoreFile, stubHit)) cacheFailed = true;

    if (!treeFailed && !noCache && cacheFailed)
    {
        Logf(hDlg, L"WinCE DLL cache fallback: persistent store error; using temporary directory");
        entries.clear();
        states.clear();
        directBytes.clear();
        result.storeHits = result.storeMisses = 0;
        noCache = true;
        treeFailed = false;
        for (const auto& dep : imports)
        {
            std::wstring found = FindBundledWinCeDll(dep, targetDir, targetDir, extraDirs, wceWindowsDir);
            if (!found.empty()) WceStageDllTree(hDlg, found, targetDir, extraDirs, wceWindowsDir,
                storeRoot, false, states, entries, directBytes, result, cacheFailed, treeFailed);
            if (treeFailed) break;
        }
        stubStoreFile.clear();
    }
    result.noDllCache = noCache;
    if (treeFailed) { result.failed = true; return result; }
    if (entries.empty())
    {
        result.elapsedMs = GetTickCount() - start;
        return result;
    }

    bool persistentOk = !noCache && !stubStoreFile.empty();
    std::wstring appKey, genKey, genDir;
    if (persistentOk)
    {
        std::wstring appData = WceCacheFullPathW(targetFull);
        for (const auto& d : extraDirs) appData += L"\n" + WceCacheFullPathW(d);
        appData += L"\n" + WceCacheFullPathW(wceWindowsDir);
        appKey = WceHashToHex16(WceFnv1a64StringW(appData));
        std::vector<std::wstring> sorted;
        for (const auto& kv : entries) sorted.push_back(kv.first + L"\n" + kv.second.storeKey + L"\n" + kv.second.origFullPath);
        std::sort(sorted.begin(), sorted.end());
        std::wstring genData = WceU64ToWStr(WCE_DLL_CACHE_SCHEMA_VERSION) + L"\n" + stubStoreKey;
        for (const auto& item : sorted) genData += L"\n" + item;
        genKey = WceHashToHex16(WceFnv1a64StringW(genData));
        genDir = cacheRoot + L"\\apps\\" + appKey + L"\\gen\\" + genKey;
        std::wstring map;
        for (const auto& kv : entries) map += kv.second.origBase + L"\t" + kv.second.origFullPath + L"\n";
        const std::string mapUtf8 = WceCacheUtf8(map);
        ULONGLONG expectedStubSize = 0;
        const bool haveExpectedSizes =
            WceCacheGetFileSize64(stubStoreFile, expectedStubSize) &&
            expectedStubSize > 0 &&
            (map.empty() || !mapUtf8.empty());
        const ULONGLONG expectedMapSize = static_cast<ULONGLONG>(mapUtf8.size());

        std::wstring mismatchReason;
        if (haveExpectedSizes &&
            WceVerifyGenerationComplete(genDir, entries, expectedStubSize, expectedMapSize, &mismatchReason))
        {
            result.cacheDir = genDir;
            result.shadowStubPath = genDir + L"\\pelauncher_stub.exe";
            result.genHit = true;
            result.stagedCount = static_cast<unsigned>(entries.size());
            result.elapsedMs = GetTickCount() - start;
            return result;
        }

        // If genDir already exists on disk but failed integrity verification
        // (e.g. a quarantined DLL or missing _wce_dllmap.txt, issue #98), move
        // it aside best-effort so we can atomically publish a clean rebuild;
        // if locked by another process, MoveFileExW below falls back to temp.
        if (GetFileAttributesW(genDir.c_str()) != INVALID_FILE_ATTRIBUTES)
        {
            Logf(hDlg, L"WinCE DLL cache: generation '%s' failed integrity check (%s); rebuilding or falling back to temp",
                genKey.c_str(),
                haveExpectedSizes ? mismatchReason.c_str() : L"expected metadata size unavailable");
            std::wstring brokenDir = genDir + L".broken_" + WceCacheTempSuffix();
            if (MoveFileExW(genDir.c_str(), brokenDir.c_str(), 0))
                WceCacheRemoveTree(brokenDir);
        }

        std::wstring tmpGen = cacheRoot + L"\\apps\\" + appKey + L"\\gen\\.tmp_" + WceCacheTempSuffix();
        const std::wstring genParent = WceCacheDirNameOf(tmpGen);
        bool tmpCreated = haveExpectedSizes &&
            WceCacheEnsureDirRecursive(genParent) && CreateDirectoryW(tmpGen.c_str(), NULL);
        persistentOk = tmpCreated;
        if (persistentOk)
            for (const auto& kv : entries)
                if (!WceLinkOrCopyImmutableFile(kv.second.storeFile, tmpGen + L"\\" + kv.second.origBase)) persistentOk = false;
        if (persistentOk && !WceLinkOrCopyImmutableFile(stubStoreFile, tmpGen + L"\\pelauncher_stub.exe")) persistentOk = false;
        if (persistentOk && !WceCacheWriteNewFile(tmpGen + L"\\_wce_dllmap.txt", mapUtf8.data(), mapUtf8.size())) persistentOk = false;
        if (persistentOk && !WceCacheWriteNewFile(tmpGen + L"\\_ready", reinterpret_cast<const BYTE*>("1"), 1)) persistentOk = false;
        if (persistentOk && !MoveFileExW(tmpGen.c_str(), genDir.c_str(), 0))
            persistentOk = WceVerifyGenerationComplete(genDir, entries, expectedStubSize, expectedMapSize, NULL);
        if (tmpCreated) WceCacheRemoveTree(tmpGen);
        if (persistentOk)
        {
            result.cacheDir = genDir;
            result.shadowStubPath = genDir + L"\\pelauncher_stub.exe";
            result.stagedCount = static_cast<unsigned>(entries.size());
            result.elapsedMs = GetTickCount() - start;
            return result;
        }
        Logf(hDlg, L"WinCE DLL cache: persistent generation staging failed; falling back to temporary directory");
    }

    result.isTempFallback = true;
    WCHAR tempPath[MAX_PATH] = {};
    DWORD tempLen = GetTempPathW(MAX_PATH, tempPath);
    std::wstring tempRoot = (tempLen && tempLen < MAX_PATH) ? std::wstring(tempPath, tempLen) : L".\\";
    while (!tempRoot.empty() && (tempRoot.back() == L'\\' || tempRoot.back() == L'/')) tempRoot.pop_back();
    result.cacheDir = tempRoot + L"\\WCECL_dllcache\\" + WceCacheTempSuffix();
    const std::wstring tempParent = WceCacheDirNameOf(result.cacheDir);
    if (!WceCacheEnsureDirRecursive(tempParent) || !CreateDirectoryW(result.cacheDir.c_str(), NULL))
    {
        result.cacheDir.clear();
        result.shadowStubPath.clear();
        result.failed = true;
        return result;
    }
    bool tempOk = true;
    for (const auto& kv : entries)
    {
        const std::wstring dst = result.cacheDir + L"\\" + kv.second.origBase;
        if (noCache)
        {
            auto bytes = directBytes.find(kv.first);
            if (bytes == directBytes.end() || !WceCacheWriteNewFile(dst, bytes->second.data(), bytes->second.size())) tempOk = false;
        }
        else if (kv.second.storeFile.empty() || !WceLinkOrCopyImmutableFile(kv.second.storeFile, dst)) tempOk = false;
    }
    if (noCache) tempOk = CopyFileW(StubPath, (result.cacheDir + L"\\pelauncher_stub.exe").c_str(), TRUE) != FALSE && tempOk;
    else tempOk = !stubStoreFile.empty() && WceLinkOrCopyImmutableFile(stubStoreFile, result.cacheDir + L"\\pelauncher_stub.exe") && tempOk;
    std::wstring map;
    for (const auto& kv : entries) map += kv.second.origBase + L"\t" + kv.second.origFullPath + L"\n";
    if (!WceWriteUtf8New(result.cacheDir + L"\\_wce_dllmap.txt", map)) tempOk = false;
    if (!tempOk)
    {
        WceCacheRemoveTree(result.cacheDir);
        result.cacheDir.clear();
        result.shadowStubPath.clear();
        result.failed = true;
        return result;
    }
    result.shadowStubPath = result.cacheDir + L"\\pelauncher_stub.exe";
    result.stagedCount = static_cast<unsigned>(entries.size());
    result.elapsedMs = GetTickCount() - start;
    (void)hDlg;
    return result;
}

BOOL WceClearPersistentDllCache()
{
    WCHAR temp[MAX_PATH] = {};
    DWORD n = GetTempPathW(MAX_PATH, temp);
    std::wstring tmp = n && n < MAX_PATH ? std::wstring(temp, n) : L".\\";
    while (!tmp.empty() && (tmp.back() == L'\\' || tmp.back() == L'/')) tmp.pop_back();
    std::wstring root = ResolveWceclRootDir(tmp);
    std::wstring cache = WceCacheFullPathW(WceResolvePersistentCacheRoot(root));
    WceCacheRemoveTree(cache + L"\\store");
    WceCacheRemoveTree(cache + L"\\apps");
    return TRUE;
}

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
    const std::vector<std::wstring>& extraDirs)
{
    std::vector<std::pair<std::wstring, std::wstring>> vars;
    LPWCH envRaw = GetEnvironmentStringsW();
    if (envRaw)
    {
        for (LPCWSTR p = envRaw; *p; p += wcslen(p) + 1)
        {
            // Keep leading '=' entries (like "=C:=C:\dir") intact.
            LPCWSTR eq = wcschr(p[0] == L'=' ? p + 1 : p, L'=');
            if (!eq)
                continue;
            vars.emplace_back(std::wstring(p, static_cast<size_t>(eq - p)), std::wstring(eq + 1));
        }
        FreeEnvironmentStringsW(envRaw);
    }

    auto setVar = [&](const std::wstring& key, const std::wstring& val)
    {
        for (auto& kv : vars)
        {
            if (_wcsicmp(kv.first.c_str(), key.c_str()) == 0)
            {
                kv.second = val;
                return;
            }
        }
        vars.emplace_back(key, val);
    };

    setVar(L"WCECL_TARGET_EXE", targetExePath);
    if (!launcherCliPath.empty())
        setVar(L"WCECL_LAUNCHER_EXE", launcherCliPath);
    if (!dllCacheDir.empty()) setVar(L"WCECL_DLL_CACHE_DIR", dllCacheDir);
    else for (auto it = vars.begin(); it != vars.end(); ++it)
        if (_wcsicmp(it->first.c_str(), L"WCECL_DLL_CACHE_DIR") == 0) { vars.erase(it); break; }
    if (!dllCacheRoot.empty()) setVar(L"WCECL_DLL_CACHE_ROOT", dllCacheRoot);
    if (!dllStoreDir.empty()) setVar(L"WCECL_DLL_STORE_DIR", dllStoreDir);
    else for (auto it = vars.begin(); it != vars.end(); ++it)
        if (_wcsicmp(it->first.c_str(), L"WCECL_DLL_STORE_DIR") == 0) { vars.erase(it); break; }
    if (noDllCache)
        setVar(L"WCECL_NO_DLL_CACHE", L"1");
    else
    {
        for (auto it = vars.begin(); it != vars.end(); ++it)
            if (_wcsicmp(it->first.c_str(), L"WCECL_NO_DLL_CACHE") == 0) { vars.erase(it); break; }
    }
    if (highDpiMode == 1)
        setVar(L"WCECL_HIGH_DPI", L"1");
    else if (highDpiMode == 0)
        setVar(L"WCECL_HIGH_DPI", L"0");
    // Only write the window-mode variables when the launcher was asked to
    // override them; otherwise the inherited block is kept so wcecl.ini (or
    // an externally set WCECL_* value) still applies.
    if (forceWindowedMode == 1)
        setVar(WCECL_ENV_FORCE_WINDOWED, L"1");
    else if (forceWindowedMode == 0)
        setVar(WCECL_ENV_FORCE_WINDOWED, L"0");
    if (!screenSizeSpec.empty())
    {
        setVar(WCECL_ENV_SCREEN_SIZE, screenSizeSpec);
        // The explicit screen size must win over the split form, so remove any
        // inherited WCECL_SCREEN_WIDTH/WCECL_SCREEN_HEIGHT from the child block.
        for (auto it = vars.begin(); it != vars.end();)
        {
            if (_wcsicmp(it->first.c_str(), WCECL_ENV_SCREEN_WIDTH) == 0 ||
                _wcsicmp(it->first.c_str(), WCECL_ENV_SCREEN_HEIGHT) == 0)
                it = vars.erase(it);
            else
                ++it;
        }
    }
    if (!wceclRootDir.empty())
        setVar(L"WCECL_ROOT", wceclRootDir);
    if (!extraDirs.empty())
    {
        std::wstring joined;
        for (size_t i = 0; i < extraDirs.size(); ++i)
        {
            if (i > 0)
                joined.push_back(L';');
            joined += extraDirs[i];
        }
        setVar(L"WCECL_DLL_PATHS", joined);
    }

    // Prepend stubDir (ARMNT COREDLL/commctrl), dllCacheDir (patched WinCE DLLs),
    // targetDir, and any extra DLL search dirs to PATH.
    std::wstring pathPrefix;
    if (!stubDir.empty())
        pathPrefix += stubDir + L";";
    if (!dllCacheDir.empty())
        pathPrefix += dllCacheDir + L";";
    if (!targetDir.empty() && _wcsicmp(targetDir.c_str(), stubDir.c_str()) != 0)
        pathPrefix += targetDir + L";";
    for (const auto& d : extraDirs)
    {
        if (!d.empty())
            pathPrefix += d + L";";
    }

    bool foundPath = false;
    for (auto& kv : vars)
    {
        if (_wcsicmp(kv.first.c_str(), L"PATH") == 0)
        {
            kv.second = pathPrefix + kv.second;
            foundPath = true;
            break;
        }
    }
    if (!foundPath && !pathPrefix.empty())
        vars.emplace_back(L"PATH", pathPrefix);

    std::vector<WCHAR> block;
    for (const auto& kv : vars)
    {
        block.insert(block.end(), kv.first.begin(), kv.first.end());
        block.push_back(L'=');
        block.insert(block.end(), kv.second.begin(), kv.second.end());
        block.push_back(L'\0');
    }
    block.push_back(L'\0');
    return block;
}

void CleanupTempDirBestEffort(const std::wstring& dir)
{
    if (dir.empty())
        return;
    std::wstring pattern = dir + L"\\*";
    WIN32_FIND_DATAW fd = {};
    HANDLE hFind = FindFirstFileW(pattern.c_str(), &fd);
    if (hFind != INVALID_HANDLE_VALUE)
    {
        do
        {
            if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0)
                continue;
            std::wstring full = dir + L"\\" + fd.cFileName;
            DeleteFileW(full.c_str());
        } while (FindNextFileW(hFind, &fd));
        FindClose(hFind);
    }
    RemoveDirectoryW(dir.c_str());
}
