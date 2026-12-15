// wce_vfs_x64.cpp : ARMNT-compatible WinCE Virtual File System (VFS) for SysCEa32 (x64)
// Mirrors wcecl/COREDLL/wce_vfs.cpp, wce_vfs_find.cpp, and wce_path.cpp with
// per-MinimalHle instance scoping and full thread safety.

#include "wce_vfs_x64.h"

#include <shlobj.h>
#include <algorithm>
#include <cstring>
#include <cwchar>
#include <cwctype>
#include <set>

namespace wcecl {
namespace {

inline bool IsAsciiAlpha(wchar_t c) {
    return (c >= L'A' && c <= L'Z') || (c >= L'a' && c <= L'z');
}

inline bool IsAsciiDigit(wchar_t c) {
    return c >= L'0' && c <= L'9';
}

inline wchar_t ToUpperAscii(wchar_t c) {
    return (c >= L'a' && c <= L'z') ? static_cast<wchar_t>(c - L'a' + L'A') : c;
}

std::wstring ToLowerStr(const std::wstring& s) {
    std::wstring out;
    out.reserve(s.size());
    for (wchar_t c : s) out.push_back(static_cast<wchar_t>(towlower(c)));
    return out;
}

bool EqualsIgnoreCase(const std::wstring& a, const std::wstring& b) {
    return a.size() == b.size() && _wcsicmp(a.c_str(), b.c_str()) == 0;
}

bool DirExistsW(const std::wstring& path) {
    if (path.empty()) return false;
    DWORD attr = ::GetFileAttributesW(path.c_str());
    return attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY) != 0;
}

bool IsDotEntry(const wchar_t* name) {
    return name && name[0] == L'.' && (name[1] == L'\0' || (name[1] == L'.' && name[2] == L'\0'));
}

std::wstring GetEnvW(const wchar_t* name) {
    DWORD n = ::GetEnvironmentVariableW(name, nullptr, 0);
    if (n <= 1) return {};
    std::wstring val(n, L'\0');
    DWORD got = ::GetEnvironmentVariableW(name, val.data(), n);
    if (!got || got >= n) return {};
    val.resize(got);
    return val;
}

std::wstring DirNameOf(const std::wstring& path) {
    size_t pos = path.find_last_of(L"\\/");
    if (pos == std::wstring::npos) return {};
    if (pos == 2 && IsAsciiAlpha(path[0]) && path[1] == L':') return path.substr(0, 3);
    return path.substr(0, pos);
}

std::wstring StripTrailingSlashesKeepDriveRoot(std::wstring s) {
    for (wchar_t& c : s) {
        if (c == L'/') c = L'\\';
    }
    while (s.size() > 3 && s.back() == L'\\') s.pop_back();
    if (s.size() == 2 && IsAsciiAlpha(s[0]) && s[1] == L':') {
        s[0] = ToUpperAscii(s[0]);
        s.push_back(L'\\');
    } else if (s.size() > 1 && s.back() == L'\\' && !(s.size() == 3 && IsAsciiAlpha(s[0]) && s[1] == L':')) {
        while (s.size() > 1 && s.back() == L'\\') s.pop_back();
    }
    return s;
}

bool EnsureDirRecursiveBool(const std::wstring& dir) {
    if (dir.empty()) return false;
    DWORD attr = ::GetFileAttributesW(dir.c_str());
    if (attr != INVALID_FILE_ATTRIBUTES) return (attr & FILE_ATTRIBUTE_DIRECTORY) != 0;

    size_t pos = dir.find_last_of(L"\\/");
    if (pos != std::wstring::npos && pos > 2) {
        std::wstring parent = dir.substr(0, pos);
        bool isBareUncServer = (parent.size() >= 2 && parent[0] == L'\\' && parent[1] == L'\\' &&
                                parent.find(L'\\', 2) == std::wstring::npos);
        if (!isBareUncServer && !EnsureDirRecursiveBool(parent)) return false;
    }

    if (::CreateDirectoryW(dir.c_str(), nullptr)) return true;
    if (::GetLastError() == ERROR_ALREADY_EXISTS) {
        attr = ::GetFileAttributesW(dir.c_str());
        return attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY) != 0;
    }
    return false;
}

bool IsExtendedOrWin32DevicePath(const std::wstring& s) {
    return s.size() >= 4 && s[0] == L'\\' && s[1] == L'\\' &&
           (s[2] == L'?' || s[2] == L'.') && s[3] == L'\\';
}

bool IsUncPath(const std::wstring& s) {
    if (s.size() < 5 || s[0] != L'\\' || s[1] != L'\\') return false;
    if (s[2] == L'\\' || s[2] == L'/' || s[2] == L'?' || s[2] == L'.') return false;
    size_t shareSlash = s.find(L'\\', 3);
    return shareSlash != std::wstring::npos && shareSlash + 1 < s.size() &&
           s[shareSlash + 1] != L'\\' && s[shareSlash + 1] != L'/';
}

bool IsWinCeDeviceName(const std::wstring& s) {
    const size_t n = s.size();
    if (n == 5 || n == 6) {
        if (IsAsciiAlpha(s[0]) && IsAsciiAlpha(s[1]) && IsAsciiAlpha(s[2]) &&
            IsAsciiDigit(s[3]) &&
            ((n == 5 && s[4] == L':') || (n == 6 && IsAsciiDigit(s[4]) && s[5] == L':'))) {
            return true;
        }
    }
    if (n == 4 && s[3] == L':') {
        if (_wcsnicmp(s.c_str(), L"CON:", 4) == 0 || _wcsnicmp(s.c_str(), L"NUL:", 4) == 0 ||
            _wcsnicmp(s.c_str(), L"PRN:", 4) == 0 || _wcsnicmp(s.c_str(), L"AUX:", 4) == 0) {
            return true;
        }
    }
    return _wcsicmp(s.c_str(), L"CON") == 0 || _wcsicmp(s.c_str(), L"NUL") == 0 ||
           _wcsicmp(s.c_str(), L"PRN") == 0 || _wcsicmp(s.c_str(), L"AUX") == 0 ||
           _wcsicmp(s.c_str(), L"CONIN$") == 0 || _wcsicmp(s.c_str(), L"CONOUT$") == 0;
}

std::wstring NormalizeHostAbsolutePath(const std::wstring& input, bool stripTrailingSlash) {
    if (input.empty()) return {};
    std::wstring s = input;
    for (wchar_t& c : s) {
        if (c == L'/') c = L'\\';
    }
    if (s.size() == 2 && IsAsciiAlpha(s[0]) && s[1] == L':') {
        s[0] = ToUpperAscii(s[0]);
        s.push_back(L'\\');
        return s;
    }

    std::wstring rootPrefix;
    size_t startIdx = 0;
    if (s.size() >= 3 && IsAsciiAlpha(s[0]) && s[1] == L':' && s[2] == L'\\') {
        rootPrefix.push_back(ToUpperAscii(s[0]));
        rootPrefix.append(L":\\");
        startIdx = 3;
    } else if (s.size() >= 2 && s[0] == L'\\' && s[1] == L'\\') {
        size_t srvEnd = s.find(L'\\', 2);
        if (srvEnd == std::wstring::npos) return s;
        size_t shareEnd = s.find(L'\\', srvEnd + 1);
        if (shareEnd == std::wstring::npos) {
            rootPrefix = s;
            startIdx = s.size();
        } else {
            rootPrefix = s.substr(0, shareEnd + 1);
            startIdx = shareEnd + 1;
        }
    } else {
        return s;
    }

    const bool hadTrailingSlash = (s.size() > startIdx && s.back() == L'\\');
    std::vector<std::wstring> parts;
    size_t i = startIdx;
    while (i < s.size()) {
        while (i < s.size() && s[i] == L'\\') ++i;
        if (i >= s.size()) break;
        size_t compStart = i;
        while (i < s.size() && s[i] != L'\\') ++i;
        std::wstring comp = s.substr(compStart, i - compStart);
        if (comp == L".") {
            continue;
        } else if (comp == L"..") {
            if (!parts.empty()) parts.pop_back();
        } else {
            parts.push_back(std::move(comp));
        }
    }

    std::wstring out = rootPrefix;
    for (size_t k = 0; k < parts.size(); ++k) {
        if (k > 0) out.push_back(L'\\');
        out.append(parts[k]);
    }
    if (!stripTrailingSlash && hadTrailingSlash && !parts.empty()) out.push_back(L'\\');
    return out;
}

std::wstring NormalizeVfsPath(const std::wstring& raw) {
    std::vector<std::wstring> parts;
    size_t i = 0;
    const size_t n = raw.size();
    while (i < n) {
        while (i < n && (raw[i] == L'\\' || raw[i] == L'/')) ++i;
        if (i >= n) break;
        size_t start = i;
        while (i < n && raw[i] != L'\\' && raw[i] != L'/') ++i;
        std::wstring comp = raw.substr(start, i - start);
        if (comp == L".") {
            continue;
        } else if (comp == L"..") {
            if (!parts.empty()) parts.pop_back();
        } else {
            parts.push_back(std::move(comp));
        }
    }
    if (parts.empty()) return L"\\";
    std::wstring out;
    for (const auto& p : parts) {
        out.push_back(L'\\');
        out.append(p);
    }
    return out;
}

std::wstring NormalizeHostForCompare(const std::wstring& raw) {
    if (raw.empty()) return {};
    if (IsExtendedOrWin32DevicePath(raw) || IsUncPath(raw) || IsWinCeDeviceName(raw)) return raw;

    std::wstring tmp = raw;
    for (wchar_t& c : tmp) {
        if (c == L'/') c = L'\\';
    }
    if (tmp.size() == 2 && IsAsciiAlpha(tmp[0]) && tmp[1] == L':') {
        tmp[0] = ToUpperAscii(tmp[0]);
        tmp.push_back(L'\\');
    }

    DWORD need = ::GetFullPathNameW(tmp.c_str(), 0, nullptr, nullptr);
    if (need > 0) {
        std::wstring full(need, L'\0');
        DWORD got = ::GetFullPathNameW(tmp.c_str(), need, full.data(), nullptr);
        if (got > 0 && got < need) {
            full.resize(got);
            tmp.swap(full);
        }
    }
    while (tmp.size() > 3 && tmp.back() == L'\\') tmp.pop_back();
    if (tmp.size() >= 2 && IsAsciiAlpha(tmp[0]) && tmp[1] == L':') tmp[0] = ToUpperAscii(tmp[0]);
    return tmp;
}

bool MatchVfsMountLen(const std::wstring& normVfs, const wchar_t* prefix, size_t plen,
                      std::wstring& outRemainder) {
    if (normVfs.size() < plen) return false;
    if (_wcsnicmp(normVfs.c_str(), prefix, plen) != 0) return false;
    if (normVfs.size() == plen) {
        outRemainder.clear();
        return true;
    }
    if (normVfs[plen] == L'\\') {
        outRemainder = normVfs.substr(plen);
        return true;
    }
    return false;
}

bool MatchVfsMount(const std::wstring& normVfs, const wchar_t* prefix, std::wstring& outRemainder) {
    return MatchVfsMountLen(normVfs, prefix, wcslen(prefix), outRemainder);
}

void ConvertFindData(const WIN32_FIND_DATAW& src, CeFindData32& dst) {
    std::memset(&dst, 0, sizeof(dst));
    dst.data.dwFileAttributes = src.dwFileAttributes;
    dst.data.ftCreationTime = src.ftCreationTime;
    dst.data.ftLastAccessTime = src.ftLastAccessTime;
    dst.data.ftLastWriteTime = src.ftLastWriteTime;
    dst.data.nFileSizeHigh = src.nFileSizeHigh;
    dst.data.nFileSizeLow = src.nFileSizeLow;
    dst.oid = 0; // WinCE ABI: never expose desktop dwReserved0
    wcsncpy_s(dst.name, MAX_PATH, src.cFileName, _TRUNCATE);
}

void EnumHostDirIntoMerged(const std::wstring& hostDir, std::set<std::wstring>& seenLower,
                           std::vector<CeFindData32>& outEntries) {
    if (hostDir.empty()) return;
    std::wstring pattern = hostDir;
    if (pattern.back() != L'\\') pattern.push_back(L'\\');
    pattern.push_back(L'*');

    WIN32_FIND_DATAW fd{};
    HANDLE h = ::FindFirstFileW(pattern.c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        if (IsDotEntry(fd.cFileName)) continue;
        std::wstring key = ToLowerStr(fd.cFileName);
        if (seenLower.insert(key).second) {
            CeFindData32 wce{};
            ConvertFindData(fd, wce);
            outEntries.push_back(wce);
        }
    } while (::FindNextFileW(h, &fd));
    ::FindClose(h);
}

CeFindData32 MakeMountFindEntry(const wchar_t* mountName, const std::wstring& backingHostDir,
                                bool forceTempAttr) {
    CeFindData32 entry{};
    entry.data.dwFileAttributes = FILE_ATTRIBUTE_DIRECTORY;
    if (!backingHostDir.empty()) {
        WIN32_FILE_ATTRIBUTE_DATA fad{};
        if (::GetFileAttributesExW(backingHostDir.c_str(), GetFileExInfoStandard, &fad)) {
            entry.data.dwFileAttributes = (fad.dwFileAttributes & ~FILE_ATTRIBUTE_NORMAL) | FILE_ATTRIBUTE_DIRECTORY;
            entry.data.ftCreationTime = fad.ftCreationTime;
            entry.data.ftLastAccessTime = fad.ftLastAccessTime;
            entry.data.ftLastWriteTime = fad.ftLastWriteTime;
        }
    }
    if (forceTempAttr) entry.data.dwFileAttributes |= FILE_ATTRIBUTE_TEMPORARY;
    entry.oid = 0;
    wcsncpy_s(entry.name, MAX_PATH, mountName, _TRUNCATE);
    return entry;
}

} // namespace

WceVfsX64::WceVfsX64() {
    wchar_t exeBuf[MAX_PATH]{};
    DWORD n = ::GetModuleFileNameW(nullptr, exeBuf, MAX_PATH);
    if (n > 0 && n < MAX_PATH) {
        launcher_dir_ = DirNameOf(std::wstring(exeBuf, n));
    }
}

WceVfsX64::~WceVfsX64() {
    std::lock_guard lock(find_mutex_);
    find_map_.clear();
}

void WceVfsX64::SetTargetExeDir(const std::wstring& dir) {
    std::lock_guard lock(cfg_mutex_);
    target_exe_dir_ = StripTrailingSlashesKeepDriveRoot(dir);
}

void WceVfsX64::SetLauncherDir(const std::wstring& dir) {
    std::lock_guard lock(cfg_mutex_);
    launcher_dir_ = StripTrailingSlashesKeepDriveRoot(dir);
}

bool WceVfsX64::UseHostPathOutput() const {
    std::wstring hp = GetEnvW(L"WCECL_HOST_PATHS");
    return !hp.empty() && hp != L"0";
}

WceVfsX64::MountTable WceVfsX64::BuildMountTable() const {
    MountTable mt{};
    std::wstring targetDir;
    std::wstring launcherDir;
    {
        std::lock_guard lock(cfg_mutex_);
        targetDir = target_exe_dir_;
        launcherDir = launcher_dir_;
    }

    wchar_t tmpBuf[MAX_PATH]{};
    DWORD tmpLen = ::GetTempPathW(MAX_PATH, tmpBuf);
    if (tmpLen > 0 && tmpLen < MAX_PATH) {
        mt.tempDir = StripTrailingSlashesKeepDriveRoot(std::wstring(tmpBuf, tmpLen));
    }

    wchar_t docBuf[MAX_PATH]{};
    if (::SHGetSpecialFolderPathW(nullptr, docBuf, CSIDL_PERSONAL, FALSE) && docBuf[0]) {
        mt.documentsDir = StripTrailingSlashesKeepDriveRoot(docBuf);
    }

    std::wstring root = GetEnvW(L"WCECL_ROOT");
    if (root.empty()) {
        std::wstring localApp = GetEnvW(L"LOCALAPPDATA");
        if (localApp.empty()) {
            wchar_t laBuf[MAX_PATH]{};
            if (SUCCEEDED(::SHGetFolderPathW(nullptr, CSIDL_LOCAL_APPDATA, nullptr, 0, laBuf)) && laBuf[0]) {
                localApp = laBuf;
            }
        }
        if (!localApp.empty()) {
            root = StripTrailingSlashesKeepDriveRoot(localApp) + L"\\WCECL\\root";
        } else if (!mt.tempDir.empty()) {
            root = mt.tempDir + L"\\WCECL_root";
        } else {
            root = L".\\WCECL_root";
        }
    }
    mt.upperRoot = StripTrailingSlashesKeepDriveRoot(root);
    mt.targetExeDir = targetDir;
    if (!mt.targetExeDir.empty() &&
        !EqualsIgnoreCase(NormalizeHostForCompare(mt.targetExeDir),
                          NormalizeHostForCompare(mt.upperRoot))) {
        mt.lowerRoot = mt.targetExeDir;
    }

    if (mt.documentsDir.empty()) mt.documentsDir = mt.upperRoot + L"\\My Documents";
    if (mt.tempDir.empty()) mt.tempDir = mt.upperRoot + L"\\Temp";
    mt.windowsDir = mt.upperRoot + L"\\Windows";
    const std::wstring progFilesDir = mt.upperRoot + L"\\Program Files";
    const std::wstring appDataDir = mt.upperRoot + L"\\Application Data";

    // Storage Card backing priority (matches ARMNT wce_path.cpp):
    //   1) WCECL_STORAGE_CARD env var
    //   2) <launcherDir>\StorageCard (if exists)
    //   3) <WCECL_ROOT>\Storage Card
    std::wstring sc = GetEnvW(L"WCECL_STORAGE_CARD");
    if (!sc.empty()) {
        mt.storageCardDir = StripTrailingSlashesKeepDriveRoot(sc);
    } else if (!launcherDir.empty()) {
        std::wstring cand = launcherDir;
        if (cand.back() != L'\\') cand.push_back(L'\\');
        cand += L"StorageCard";
        if (DirExistsW(cand)) mt.storageCardDir = StripTrailingSlashesKeepDriveRoot(cand);
    }
    if (mt.storageCardDir.empty()) {
        mt.storageCardDir = mt.upperRoot + L"\\Storage Card";
    }

    mt.directMounts = {
        {L"My Documents",     L"\\My Documents",     13, mt.documentsDir,   false},
        {L"Temp",             L"\\Temp",             5,  mt.tempDir,        false},
        {L"Windows",          L"\\Windows",          8,  mt.windowsDir,     false},
        {L"Program Files",    L"\\Program Files",    14, progFilesDir,      false},
        {L"Application Data", L"\\Application Data", 17, appDataDir,        false},
        {L"Storage Card",     L"\\Storage Card",     13, mt.storageCardDir, true},
    };
    return mt;
}

std::wstring WceVfsX64::VirtualRootDir() const { return BuildMountTable().upperRoot; }
std::wstring WceVfsX64::WindowsDir() const { return BuildMountTable().windowsDir; }
std::wstring WceVfsX64::StorageCardDir() const { return BuildMountTable().storageCardDir; }
std::wstring WceVfsX64::DocumentsDir() const { return BuildMountTable().documentsDir; }
std::wstring WceVfsX64::TempDir() const { return BuildMountTable().tempDir; }

WceVfsX64::PathClass WceVfsX64::ClassifyPath(const MountTable& mt, const std::wstring& raw,
                                             std::wstring& outPath, DWORD& outError) const {
    outPath.clear();
    outError = ERROR_SUCCESS;
    if (raw.empty()) {
        outError = ERROR_INVALID_NAME;
        return PathClass::Invalid;
    }

    // 1. Extended-length, Win32 device, UNC, WinCE device names
    if (IsExtendedOrWin32DevicePath(raw) || IsUncPath(raw) || IsWinCeDeviceName(raw)) {
        outPath = raw;
        return PathClass::Passthrough;
    }

    // 2. Repair malformed hybrid \C:\... or /C:/... (and \C:)
    if (raw.size() >= 3 && (raw[0] == L'\\' || raw[0] == L'/') && IsAsciiAlpha(raw[1]) && raw[2] == L':') {
        if (raw.size() == 3) {
            outPath.push_back(ToUpperAscii(raw[1]));
            outPath.append(L":\\");
            return PathClass::Passthrough;
        }
        if (raw[3] == L'\\' || raw[3] == L'/') {
            outPath = NormalizeHostAbsolutePath(raw.substr(1), false);
            return PathClass::Passthrough;
        }
        outError = ERROR_INVALID_NAME;
        return PathClass::Invalid;
    }

    // 3. Drive-letter prefixed paths
    if (raw.size() >= 2 && IsAsciiAlpha(raw[0]) && raw[1] == L':') {
        if (raw.size() == 2) {
            outPath.push_back(ToUpperAscii(raw[0]));
            outPath.append(L":\\");
            return PathClass::Passthrough;
        }
        if (raw[2] == L'\\' || raw[2] == L'/') {
            outPath = NormalizeHostAbsolutePath(raw, false);
            return PathClass::Passthrough;
        }
        outError = ERROR_INVALID_NAME;
        return PathClass::Invalid;
    }

    // 4. Relative paths -> resolve against targetExeDir (fallback upperRoot), NEVER host CWD
    if (raw[0] != L'\\' && raw[0] != L'/') {
        const std::wstring& baseDir = !mt.targetExeDir.empty() ? mt.targetExeDir : mt.upperRoot;
        std::wstring combined = baseDir;
        if (!combined.empty() && combined.back() != L'\\') combined.push_back(L'\\');
        combined.append(raw);
        outPath = NormalizeHostAbsolutePath(combined, false);
        return PathClass::Passthrough;
    }

    // 5. WinCE root-relative path (\... or /...)
    outPath = NormalizeVfsPath(raw);
    return PathClass::VfsRootRelative;
}

WceVfsX64::OverlayProbe WceVfsX64::ProbeOverlayPath(const MountTable& mt, const std::wstring& normVfs,
                                                    bool needParentsOnLowerHit,
                                                    bool needParentsOnMiss) const {
    OverlayProbe p{};
    p.upperRoot = mt.upperRoot;
    p.lowerRoot = mt.lowerRoot;
    for (size_t pos = 1; pos < normVfs.size();) {
        ++p.componentCount;
        const size_t slash = normVfs.find(L'\\', pos);
        if (slash == std::wstring::npos) break;
        pos = slash + 1;
    }
    p.upperPath = p.upperRoot + normVfs;
    if (!p.lowerRoot.empty()) p.lowerPath = p.lowerRoot + normVfs;

    bool upperAncestorMissing = false;
    bool lastAncestorWasDir = false;
    std::wstring curUpper;
    curUpper.reserve(p.upperRoot.size() + normVfs.size());
    curUpper.assign(p.upperRoot);
    size_t componentStart = 1;
    for (size_t slash = normVfs.find(L'\\', componentStart);
         slash != std::wstring::npos;
         componentStart = slash + 1, slash = normVfs.find(L'\\', componentStart)) {
        curUpper.push_back(L'\\');
        curUpper.append(normVfs, componentStart, slash - componentStart);
        DWORD attr = ::GetFileAttributesW(curUpper.c_str());
        if (attr == INVALID_FILE_ATTRIBUTES) {
            DWORD err = ::GetLastError();
            if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) {
                upperAncestorMissing = true;
                break;
            }
            lastAncestorWasDir = false;
        } else if ((attr & FILE_ATTRIBUTE_DIRECTORY) == 0) {
            p.shadowedByUpperAncestorFile = true;
            break;
        } else {
            lastAncestorWasDir = true;
        }
    }

    if (p.shadowedByUpperAncestorFile) return p;

    if (!upperAncestorMissing) {
        DWORD upperAttr = ::GetFileAttributesW(p.upperPath.c_str());
        if (upperAttr != INVALID_FILE_ATTRIBUTES) {
            p.existsInUpper = true;
            p.upperIsDir = (upperAttr & FILE_ATTRIBUTE_DIRECTORY) != 0;
        }
    }
    if (!p.lowerPath.empty()) {
        DWORD lowerAttr = ::GetFileAttributesW(p.lowerPath.c_str());
        if (lowerAttr != INVALID_FILE_ATTRIBUTES) {
            p.existsInLower = true;
            p.lowerIsDir = (lowerAttr & FILE_ATTRIBUTE_DIRECTORY) != 0;
        }
    }
    if (p.existsInUpper) return p;

    const bool wantUpperParent = p.existsInLower ? needParentsOnLowerHit : needParentsOnMiss;
    const bool wantLowerParent = !p.existsInLower && needParentsOnMiss;
    if (wantUpperParent || wantLowerParent) {
        if (p.componentCount <= 1) {
            if (wantUpperParent) p.parentInUpper = DirExistsW(p.upperRoot);
            if (wantLowerParent) p.parentInLower = !p.lowerRoot.empty() && DirExistsW(p.lowerRoot);
        } else {
            if (wantUpperParent) p.parentInUpper = !upperAncestorMissing && lastAncestorWasDir;
            if (wantLowerParent && !p.lowerPath.empty()) {
                p.parentInLower = DirExistsW(DirNameOf(p.lowerPath));
            }
        }
    }
    return p;
}

VfsResult WceVfsX64::ResolveNormalizedVfs(const MountTable& mt, const std::wstring& normVfs,
                                          VfsIntent intent, std::wstring* outDirectMountHostRoot,
                                          bool mountOnly) const {
    VfsResult r{};
    r.normalizedVfsPath = normVfs;
    if (outDirectMountHostRoot) outDirectMountHostRoot->clear();

    // 1. Reserved Direct mounts
    for (const auto& m : mt.directMounts) {
        std::wstring rem;
        if (MatchVfsMountLen(normVfs, m.vfsPrefix, m.vfsPrefixLen, rem)) {
            r.mountKind = VfsMountKind::Direct;
            r.normalizedVfsPath = std::wstring(m.vfsPrefix) + rem;
            r.hostPath = m.hostRoot + rem;
            if (outDirectMountHostRoot) *outDirectMountHostRoot = m.hostRoot;

            if (rem.empty()) {
                r.isMountPoint = true;
                if (m.isStorageCard) {
                    r.virtualAttrs = FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_TEMPORARY;
                } else if (!DirExistsW(m.hostRoot)) {
                    r.virtualAttrs = FILE_ATTRIBUTE_DIRECTORY;
                }
                if (intent == VfsIntent::Delete) {
                    r.isReadOnly = true;
                    r.win32Error = ERROR_ACCESS_DENIED;
                }
            }

            if (r.win32Error == ERROR_SUCCESS &&
                (intent == VfsIntent::Create || intent == VfsIntent::Write)) {
                if (!DirExistsW(m.hostRoot)) EnsureDirRecursiveBool(m.hostRoot);
            }
            return r;
        }
    }

    // 2. \Host and \Host\<Drive>
    std::wstring hostRem;
    if (MatchVfsMount(normVfs, L"\\Host", hostRem)) {
        if (hostRem.empty()) {
            r.mountKind = VfsMountKind::Synthetic;
            r.normalizedVfsPath = L"\\Host";
            r.isSynthetic = true;
            r.isReadOnly = true;
            r.isMountPoint = true;
            r.virtualAttrs = FILE_ATTRIBUTE_DIRECTORY;
            if (intent == VfsIntent::Write || intent == VfsIntent::Create || intent == VfsIntent::Delete) {
                r.win32Error = ERROR_ACCESS_DENIED;
            }
            return r;
        }

        size_t nextSlash = hostRem.find(L'\\', 1);
        std::wstring driveComp = (nextSlash == std::wstring::npos)
                                     ? hostRem.substr(1)
                                     : hostRem.substr(1, nextSlash - 1);
        if (driveComp.size() == 1 && IsAsciiAlpha(driveComp[0])) {
            wchar_t drive = ToUpperAscii(driveComp[0]);
            std::wstring afterDrive = (nextSlash == std::wstring::npos) ? L"" : hostRem.substr(nextSlash);
            r.mountKind = VfsMountKind::Direct;
            r.normalizedVfsPath = std::wstring(L"\\Host\\") + drive + afterDrive;
            if (afterDrive.empty()) {
                r.hostPath = std::wstring(1, drive) + L":\\";
                r.isMountPoint = true;
            } else {
                r.hostPath = std::wstring(1, drive) + L":" + afterDrive;
            }
            return r;
        }

        r.mountKind = VfsMountKind::Synthetic;
        r.normalizedVfsPath = std::wstring(L"\\Host") + hostRem;
        r.isSynthetic = true;
        r.isReadOnly = true;
        if (intent == VfsIntent::Write || intent == VfsIntent::Create || intent == VfsIntent::Delete) {
            r.win32Error = ERROR_ACCESS_DENIED;
        } else {
            r.win32Error = (nextSlash == std::wstring::npos) ? ERROR_FILE_NOT_FOUND : ERROR_PATH_NOT_FOUND;
        }
        return r;
    }

    // 3. Overlay FS: root "\"
    if (normVfs == L"\\") {
        r.mountKind = VfsMountKind::Overlay;
        r.isSynthetic = true;
        r.isMountPoint = true;
        r.virtualAttrs = FILE_ATTRIBUTE_DIRECTORY;
        r.hostPath = mt.upperRoot;
        r.lowerHostPath = mt.lowerRoot;
        if (intent == VfsIntent::Write || intent == VfsIntent::Create || intent == VfsIntent::Delete) {
            r.isReadOnly = true;
            r.win32Error = ERROR_ACCESS_DENIED;
        }
        return r;
    }

    // 4. Overlay FS: non-root paths
    r.mountKind = VfsMountKind::Overlay;
    if (mountOnly) return r;

    OverlayProbe p = ProbeOverlayPath(mt, normVfs,
                                      intent == VfsIntent::Create,
                                      intent != VfsIntent::Enumerate);
    if (p.shadowedByUpperAncestorFile) {
        r.hostPath = p.upperPath;
        r.win32Error = ERROR_PATH_NOT_FOUND;
        return r;
    }

    r.existsInUpper = p.existsInUpper;
    r.upperIsDir = p.upperIsDir;
    r.existsInLower = p.existsInLower;
    r.lowerIsDir = p.lowerIsDir;

    if (p.existsInUpper) {
        r.hostPath = p.upperPath;
        if (p.upperIsDir && p.existsInLower && p.lowerIsDir) r.lowerHostPath = p.lowerPath;
        r.isReadOnly = false;
        return r;
    }

    if (p.existsInLower) {
        r.lowerHostPath = p.lowerPath;
        switch (intent) {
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

    switch (intent) {
    case VfsIntent::Create:
    case VfsIntent::Write:
        r.hostPath = p.upperPath;
        r.isReadOnly = false;
        if (p.componentCount <= 1) r.needMaterializeParents = !p.parentInUpper;
        else r.needMaterializeParents = (!p.parentInUpper && p.parentInLower);
        break;
    case VfsIntent::Lookup:
    case VfsIntent::Read:
    case VfsIntent::Delete:
        r.hostPath = (!p.parentInUpper && p.parentInLower) ? p.lowerPath : p.upperPath;
        break;
    case VfsIntent::Enumerate:
        r.hostPath = p.upperPath;
        r.lowerHostPath = p.lowerPath;
        break;
    }
    return r;
}

VfsResult WceVfsX64::Resolve(const std::wstring& path, VfsIntent intent) const {
    MountTable mt = BuildMountTable();
    std::wstring classified;
    DWORD err = ERROR_SUCCESS;
    PathClass pc = ClassifyPath(mt, path, classified, err);

    if (pc == PathClass::Invalid) {
        VfsResult r{};
        r.win32Error = err;
        return r;
    }
    if (pc == PathClass::Passthrough) {
        VfsResult r{};
        r.mountKind = VfsMountKind::HostPassthrough;
        r.hostPath = std::move(classified);
        return r;
    }
    return ResolveNormalizedVfs(mt, classified, intent, nullptr);
}

VfsResult WceVfsX64::ResolveOpen(const std::wstring& path, const VfsOpenOptions& options) const {
    MountTable mt = BuildMountTable();
    std::wstring classified;
    DWORD err = ERROR_SUCCESS;
    PathClass pc = ClassifyPath(mt, path, classified, err);

    if (pc == PathClass::Invalid) {
        VfsResult r{};
        r.win32Error = err;
        return r;
    }
    if (pc == PathClass::Passthrough) {
        VfsResult r{};
        r.mountKind = VfsMountKind::HostPassthrough;
        r.hostPath = std::move(classified);
        return r;
    }

    constexpr DWORD kWriteAccessMask =
        GENERIC_WRITE | GENERIC_ALL | FILE_WRITE_DATA | FILE_APPEND_DATA |
        DELETE | WRITE_DAC | WRITE_OWNER | FILE_WRITE_ATTRIBUTES | FILE_WRITE_EA;
    const bool wantsWrite = ((options.desiredAccess & kWriteAccessMask) != 0) ||
                            ((options.flagsAndAttributes & FILE_FLAG_DELETE_ON_CLOSE) != 0);
    const DWORD disp = options.creationDisposition;
    const bool isCreatingDisp = (disp == CREATE_NEW || disp == CREATE_ALWAYS || disp == OPEN_ALWAYS);

    std::wstring directMountRoot;
    VfsResult base = ResolveNormalizedVfs(mt, classified, VfsIntent::Lookup, &directMountRoot, true);
    if (base.win32Error != ERROR_SUCCESS) return base;

    if (base.isSynthetic) {
        base.isReadOnly = true;
        base.win32Error = ERROR_ACCESS_DENIED;
        return base;
    }

    if (base.mountKind == VfsMountKind::Direct) {
        if (base.isMountPoint && (options.flagsAndAttributes & FILE_FLAG_DELETE_ON_CLOSE) != 0) {
            base.isReadOnly = true;
            base.win32Error = ERROR_ACCESS_DENIED;
            return base;
        }
        if (isCreatingDisp && !directMountRoot.empty() && !DirExistsW(directMountRoot)) {
            EnsureDirRecursiveBool(directMountRoot);
        }
        return base;
    }

    OverlayProbe p = ProbeOverlayPath(mt, base.normalizedVfsPath);
    VfsResult r{};
    r.mountKind = VfsMountKind::Overlay;
    r.normalizedVfsPath = base.normalizedVfsPath;

    if (p.shadowedByUpperAncestorFile) {
        r.hostPath = p.upperPath;
        r.win32Error = ERROR_PATH_NOT_FOUND;
        return r;
    }

    r.existsInUpper = p.existsInUpper;
    r.upperIsDir = p.upperIsDir;
    r.existsInLower = p.existsInLower;
    r.lowerIsDir = p.lowerIsDir;

    if (p.existsInUpper) {
        r.hostPath = p.upperPath;
        if (p.upperIsDir && p.existsInLower && p.lowerIsDir) r.lowerHostPath = p.lowerPath;
        r.isReadOnly = false;
        return r;
    }

    if (p.existsInLower) {
        r.lowerHostPath = p.lowerPath;
        switch (disp) {
        case OPEN_EXISTING:
            r.hostPath = p.lowerPath;
            r.isReadOnly = true;
            if (wantsWrite) r.win32Error = ERROR_ACCESS_DENIED;
            break;
        case CREATE_NEW:
            r.hostPath = p.upperPath;
            r.win32Error = ERROR_FILE_EXISTS;
            break;
        case CREATE_ALWAYS:
            if (p.lowerIsDir) {
                r.hostPath = p.lowerPath;
                r.isReadOnly = true;
                r.win32Error = ERROR_ACCESS_DENIED;
            } else {
                r.hostPath = p.upperPath;
                r.isReadOnly = false;
                r.needMaterializeParents = true;
                r.setAlreadyExistsOnSuccess = true;
            }
            break;
        case OPEN_ALWAYS:
            r.hostPath = p.lowerPath;
            r.isReadOnly = true;
            if (wantsWrite) r.win32Error = ERROR_ACCESS_DENIED;
            else r.setAlreadyExistsOnSuccess = true;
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

    switch (disp) {
    case CREATE_NEW:
    case CREATE_ALWAYS:
    case OPEN_ALWAYS:
        r.hostPath = p.upperPath;
        r.isReadOnly = false;
        if (p.componentCount <= 1) r.needMaterializeParents = true;
        else r.needMaterializeParents = (!p.parentInUpper && p.parentInLower);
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

bool WceVfsX64::MaterializeParents(const std::wstring& hostFilePath) {
    if (hostFilePath.empty()) return false;
    std::wstring parent = DirNameOf(hostFilePath);
    if (parent.empty()) return true;
    return EnsureDirRecursiveBool(parent);
}

bool WceVfsX64::IsOverlayDirEmpty(const std::wstring& normalizedVfsDir) const {
    std::wstring norm = normalizedVfsDir;
    if (!norm.empty() && (norm[0] == L'\\' || norm[0] == L'/')) norm = NormalizeVfsPath(norm);
    if (norm.empty() || norm == L"\\") return false;

    MountTable mt = BuildMountTable();
    OverlayProbe p = ProbeOverlayPath(mt, norm, false, false);
    if (p.shadowedByUpperAncestorFile) return true;

    auto hostDirHasEntries = [](const std::wstring& dir) -> bool {
        if (dir.empty() || !DirExistsW(dir)) return false;
        std::wstring pat = dir;
        if (pat.back() != L'\\') pat.push_back(L'\\');
        pat.push_back(L'*');
        WIN32_FIND_DATAW fd{};
        HANDLE h = ::FindFirstFileW(pat.c_str(), &fd);
        if (h == INVALID_HANDLE_VALUE) return false;
        bool foundAny = false;
        do {
            if (!IsDotEntry(fd.cFileName)) {
                foundAny = true;
                break;
            }
        } while (::FindNextFileW(h, &fd));
        ::FindClose(h);
        return foundAny;
    };

    if (p.existsInUpper) {
        if (!p.upperIsDir) return true;
        if (hostDirHasEntries(p.upperPath)) return false;
    }
    if (p.existsInLower && p.lowerIsDir && hostDirHasEntries(p.lowerPath)) return false;
    return true;
}

std::wstring WceVfsX64::HostToVfsAlways(const std::wstring& hostPath, bool forCreate) const {
    if (hostPath.empty()) return {};
    if (IsExtendedOrWin32DevicePath(hostPath) || IsUncPath(hostPath) || IsWinCeDeviceName(hostPath)) {
        return hostPath;
    }

    std::wstring input = hostPath;
    if (input.size() >= 3 && (input[0] == L'\\' || input[0] == L'/') &&
        IsAsciiAlpha(input[1]) && input[2] == L':') {
        if (input.size() == 3) input = std::wstring(1, ToUpperAscii(input[1])) + L":\\";
        else if (input[3] == L'\\' || input[3] == L'/') input = input.substr(1);
    } else if (input[0] == L'\\' || input[0] == L'/') {
        return NormalizeVfsPath(input);
    }

    std::wstring normHost = NormalizeHostForCompare(input);
    if (normHost.empty()) return hostPath;

    MountTable mt = BuildMountTable();
    struct PrefixMapping {
        std::wstring hostPrefix;
        std::wstring vfsPrefix;
    };
    std::vector<PrefixMapping> mappings;
    auto addMapping = [&](const std::wstring& rawHostDir, const wchar_t* vfsPrefix) {
        if (rawHostDir.empty()) return;
        std::wstring nh = NormalizeHostForCompare(rawHostDir);
        if (!nh.empty()) mappings.push_back({std::move(nh), vfsPrefix});
    };

    for (const auto& m : mt.directMounts) addMapping(m.hostRoot, m.vfsPrefix);
    addMapping(mt.upperRoot, L"\\");

    struct Candidate {
        size_t prefixLen;
        std::wstring vfsPath;
    };
    std::vector<Candidate> candidates;
    for (const auto& m : mappings) {
        const std::wstring& hp = m.hostPrefix;
        bool matched = false;
        std::wstring rem;
        if (!hp.empty() && hp.back() == L'\\') {
            if (normHost.size() >= hp.size() && _wcsnicmp(normHost.c_str(), hp.c_str(), hp.size()) == 0) {
                matched = true;
                if (normHost.size() > hp.size()) rem = L"\\" + normHost.substr(hp.size());
            }
        } else if (normHost.size() >= hp.size() &&
                   _wcsnicmp(normHost.c_str(), hp.c_str(), hp.size()) == 0 &&
                   (normHost.size() == hp.size() || normHost[hp.size()] == L'\\')) {
            matched = true;
            rem = normHost.substr(hp.size());
        }
        if (matched) {
            std::wstring cand = (m.vfsPrefix == L"\\") ? (rem.empty() ? L"\\" : rem) : (m.vfsPrefix + rem);
            candidates.push_back({hp.size(), std::move(cand)});
        }
    }

    std::stable_sort(candidates.begin(), candidates.end(),
                     [](const Candidate& a, const Candidate& b) { return a.prefixLen > b.prefixLen; });

    std::wstring hostFallback;
    if (normHost.size() >= 2 && IsAsciiAlpha(normHost[0]) && normHost[1] == L':') {
        wchar_t drive = ToUpperAscii(normHost[0]);
        hostFallback = std::wstring(L"\\Host\\") + drive;
        if (normHost.size() > 3 && normHost[2] == L'\\') {
            hostFallback.push_back(L'\\');
            hostFallback.append(normHost.substr(3));
        }
        candidates.push_back({0, hostFallback});
    }

    const VfsIntent verifyIntent = forCreate ? VfsIntent::Create : VfsIntent::Lookup;
    std::set<std::wstring> tried;
    for (const auto& c : candidates) {
        if (!tried.insert(ToLowerStr(c.vfsPath)).second) continue;
        VfsResult vr = ResolveNormalizedVfs(mt, c.vfsPath, verifyIntent, nullptr);
        if (vr.win32Error == ERROR_SUCCESS && !vr.hostPath.empty()) {
            if (EqualsIgnoreCase(NormalizeHostForCompare(vr.hostPath), normHost)) {
                return c.vfsPath;
            }
        }
    }
    return !hostFallback.empty() ? hostFallback : normHost;
}

std::wstring WceVfsX64::HostToVfs(const std::wstring& hostPath, bool forCreate) const {
    if (UseHostPathOutput()) return hostPath;
    return HostToVfsAlways(hostPath, forCreate);
}

bool WceVfsX64::GetSpecialFolderPath(int nFolder, bool fCreate, std::wstring& outPath) const {
    const bool doCreate = fCreate || ((nFolder & CSIDL_FLAG_CREATE) != 0);
    const int csidl = nFolder & ~CSIDL_FLAG_MASK;

    const wchar_t* vfsPath = nullptr;
    switch (csidl) {
    case CSIDL_PERSONAL:         vfsPath = L"\\My Documents"; break;
    case CSIDL_WINDOWS:          vfsPath = L"\\Windows"; break;
    case CSIDL_PROGRAM_FILES:    vfsPath = L"\\Program Files"; break;
    case CSIDL_APPDATA:
    case CSIDL_LOCAL_APPDATA:    vfsPath = L"\\Application Data"; break;
    case CSIDL_PROGRAMS:         vfsPath = L"\\Windows\\Start Menu\\Programs"; break;
    case CSIDL_STARTUP:          vfsPath = L"\\Windows\\StartUp"; break;
    case CSIDL_DESKTOP:
    case CSIDL_DESKTOPDIRECTORY: vfsPath = L"\\Windows\\Desktop"; break;
    case CSIDL_FAVORITES:        vfsPath = L"\\Windows\\Favorites"; break;
    case CSIDL_FONTS:            vfsPath = L"\\Windows\\Fonts"; break;
    case CSIDL_MYPICTURES:       vfsPath = L"\\My Documents\\My Pictures"; break;
    case CSIDL_MYMUSIC:          vfsPath = L"\\My Documents\\My Music"; break;
    case CSIDL_MYVIDEO:          vfsPath = L"\\My Documents\\My Video"; break;
    default:                     break;
    }

    if (vfsPath != nullptr) {
        VfsResult r = Resolve(vfsPath, doCreate ? VfsIntent::Create : VfsIntent::Lookup);
        if (r.win32Error != ERROR_SUCCESS || r.hostPath.empty()) return false;
        if (doCreate && !EnsureDirRecursiveBool(r.hostPath)) return false;
        outPath = UseHostPathOutput() ? r.hostPath : std::wstring(vfsPath);
        return true;
    }

    wchar_t hostBuf[MAX_PATH]{};
    if (!::SHGetSpecialFolderPathW(nullptr, hostBuf, csidl, doCreate ? TRUE : FALSE)) return false;
    outPath = HostToVfs(hostBuf, false);
    return true;
}

VfsOpenOptions WceVfsX64::ModeToOpenOptions(const std::wstring& mode) {
    VfsOpenOptions opts{};
    if (mode.empty()) return opts;

    wchar_t primary = 0;
    bool plus = false;
    bool excl = false;
    for (wchar_t c : mode) {
        if (c == L',') break;
        if (c == L' ' || c == L'\t') continue;
        if (!primary && (c == L'r' || c == L'w' || c == L'a')) primary = c;
        else if (c == L'+') plus = true;
        else if (c == L'x') excl = true;
        else if (c == L'D') opts.flagsAndAttributes |= FILE_FLAG_DELETE_ON_CLOSE;
        else if (c == L'T') opts.flagsAndAttributes |= FILE_ATTRIBUTE_TEMPORARY;
    }

    switch (primary) {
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
        break;
    }
    return opts;
}

bool WceVfsX64::WildcardMatchWin32(const std::wstring& patternRaw, const std::wstring& nameRaw) {
    std::wstring pat = ToLowerStr(patternRaw);
    std::wstring name = ToLowerStr(nameRaw);
    if (pat == L"*" || pat == L"*.*") return true;

    const size_t m = pat.size();
    const size_t n = name.size();
    const size_t lastDot = name.rfind(L'.');

    std::vector<uint8_t> restWildcardOnly(m + 1, 1);
    for (size_t i = m; i > 0; --i) {
        wchar_t c = pat[i - 1];
        restWildcardOnly[i - 1] = (restWildcardOnly[i] && (c == L'*' || c == L'?')) ? 1 : 0;
    }

    std::vector<uint8_t> dp((m + 1) * (n + 1), 0);
    auto at = [&](size_t pi, size_t ni) -> uint8_t& { return dp[pi * (n + 1) + ni]; };
    at(m, n) = 1;

    for (size_t pi = m; pi > 0; --pi) {
        const size_t p = pi - 1;
        const wchar_t pc = pat[p];
        const bool isTrailingStarDot = (pc == L'*' && p + 2 == m && pat[p + 1] == L'.');
        for (size_t ni = n + 1; ni > 0; --ni) {
            const size_t k = ni - 1;
            uint8_t match = 0;
            if (isTrailingStarDot) {
                if (k == n) match = 1;
                else if (name[k] == L'.') match = at(p + 1, k);
                else match = at(p, k + 1);
            } else if (pc == L'*') {
                match = at(p + 1, k);
                if (!match && k < n) match = at(p, k + 1);
            } else if (pc == L'?') {
                if (k == n) {
                    match = at(p + 1, k);
                } else if (name[k] == L'.') {
                    match = at(p + 1, k);
                    if (!match && lastDot != std::wstring::npos && k < lastDot) match = at(p + 1, k + 1);
                } else {
                    match = at(p + 1, k + 1);
                }
            } else if (pc == L'.') {
                if (k < n && name[k] == L'.') match = at(p + 1, k + 1);
                else if (k == n && restWildcardOnly[p + 1]) match = 1;
            } else if (k < n && name[k] == pc) {
                match = at(p + 1, k + 1);
            }
            at(p, k) = match;
        }
    }
    return at(0, 0) != 0;
}

uint32_t WceVfsX64::RegisterFindContext(std::shared_ptr<FindContext> ctx, DWORD& outErr) {
    std::lock_guard lock(find_mutex_);
    for (uint32_t attempts = 0; attempts < 0x00800000u; ++attempts) {
        uint32_t cand = 0x7F000001u + (find_seq_ * 2u);
        find_seq_ = (find_seq_ + 1u) & 0x007FFFFFu;
        if (cand != 0 && cand != UINT32_MAX && find_map_.find(cand) == find_map_.end()) {
            find_map_.emplace(cand, std::move(ctx));
            outErr = ERROR_SUCCESS;
            return cand;
        }
    }
    outErr = ERROR_NOT_ENOUGH_MEMORY;
    return UINT32_MAX;
}

uint32_t WceVfsX64::StartStreamingFind(const std::wstring& hostPattern, bool limitDirs,
                                       CeFindData32& outData, DWORD& outErr) {
    WIN32_FIND_DATAW fd{};
    HANDLE hNative = ::FindFirstFileExW(
        hostPattern.c_str(), FindExInfoStandard, &fd,
        limitDirs ? FindExSearchLimitToDirectories : FindExSearchNameMatch, nullptr, 0);
    if (hNative == INVALID_HANDLE_VALUE) {
        DWORD err = ::GetLastError();
        outErr = (err == ERROR_FILE_NOT_FOUND) ? ERROR_NO_MORE_FILES : err;
        return UINT32_MAX;
    }

    for (;;) {
        bool skip = IsDotEntry(fd.cFileName);
        if (!skip && limitDirs && (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0) skip = true;
        if (!skip) break;
        if (!::FindNextFileW(hNative, &fd)) {
            DWORD err = ::GetLastError();
            ::FindClose(hNative);
            outErr = (err == ERROR_FILE_NOT_FOUND) ? ERROR_NO_MORE_FILES : err;
            return UINT32_MAX;
        }
    }

    auto ctx = std::make_shared<FindContext>();
    ctx->isStreaming = true;
    ctx->limitDirs = limitDirs;
    ctx->nativeFind = hNative;

    uint32_t id = RegisterFindContext(std::move(ctx), outErr);
    if (id == UINT32_MAX) return UINT32_MAX;
    ConvertFindData(fd, outData);
    return id;
}

uint32_t WceVfsX64::FinalizePreExpandedFind(std::vector<CeFindData32>& allEntries,
                                            const std::wstring& pattern, bool limitDirs,
                                            CeFindData32& outData, DWORD& outErr) {
    std::vector<CeFindData32> matched;
    matched.reserve(allEntries.size());
    for (const auto& e : allEntries) {
        if (limitDirs && (e.data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0) continue;
        if (!WildcardMatchWin32(pattern, e.name)) continue;
        matched.push_back(e);
    }
    if (matched.empty()) {
        outErr = ERROR_NO_MORE_FILES;
        return UINT32_MAX;
    }

    auto ctx = std::make_shared<FindContext>();
    ctx->isStreaming = false;
    ctx->limitDirs = limitDirs;
    ctx->entries = std::move(matched);
    ctx->nextIndex = 1;
    outData = ctx->entries[0];
    return RegisterFindContext(std::move(ctx), outErr);
}

uint32_t WceVfsX64::FindFirstFileEx(const std::wstring& lpFileName, uint32_t fInfoLevelId,
                                    CeFindData32& outData, uint32_t fSearchOp, DWORD& outErr) {
    if (fInfoLevelId > 1u ||
        (fSearchOp != static_cast<uint32_t>(FindExSearchNameMatch) &&
         fSearchOp != static_cast<uint32_t>(FindExSearchLimitToDirectories))) {
        outErr = ERROR_NOT_SUPPORTED;
        return UINT32_MAX;
    }
    if (lpFileName.empty()) {
        outErr = ERROR_PATH_NOT_FOUND;
        return UINT32_MAX;
    }
    const bool limitDirs = (fSearchOp == static_cast<uint32_t>(FindExSearchLimitToDirectories));

    MountTable mt = BuildMountTable();
    std::wstring classified;
    DWORD err = ERROR_SUCCESS;
    PathClass pc = ClassifyPath(mt, lpFileName, classified, err);
    if (pc == PathClass::Invalid) {
        outErr = err;
        return UINT32_MAX;
    }
    if (pc == PathClass::Passthrough) {
        return StartStreamingFind(classified, limitDirs, outData, outErr);
    }

    if (lpFileName.back() == L'\\' || lpFileName.back() == L'/' || classified == L"\\") {
        outErr = ERROR_FILE_NOT_FOUND;
        return UINT32_MAX;
    }

    size_t lastSlash = classified.rfind(L'\\');
    std::wstring parentVfs = (lastSlash == 0) ? L"\\" : classified.substr(0, lastSlash);
    std::wstring pattern = classified.substr(lastSlash + 1);
    if (pattern.empty()) {
        outErr = ERROR_FILE_NOT_FOUND;
        return UINT32_MAX;
    }

    // Case 1: Root "\" (6 reserved Direct mounts + synthetic \Host + Upper + Lower)
    if (parentVfs == L"\\") {
        std::set<std::wstring> seenLower;
        std::vector<CeFindData32> merged;
        for (const auto& m : mt.directMounts) {
            seenLower.insert(ToLowerStr(m.name));
            merged.push_back(MakeMountFindEntry(m.name, m.hostRoot, m.isStorageCard));
        }
        seenLower.insert(L"host");
        merged.push_back(MakeMountFindEntry(L"Host", L"", false));
        EnumHostDirIntoMerged(mt.upperRoot, seenLower, merged);
        EnumHostDirIntoMerged(mt.lowerRoot, seenLower, merged);
        return FinalizePreExpandedFind(merged, pattern, limitDirs, outData, outErr);
    }

    std::wstring directMountRoot;
    VfsResult parentRes = ResolveNormalizedVfs(mt, parentVfs, VfsIntent::Enumerate, &directMountRoot);

    // Case 2: Synthetic "\Host" -> active drive letters A..Z
    if (parentRes.mountKind == VfsMountKind::Synthetic) {
        if (EqualsIgnoreCase(parentRes.normalizedVfsPath, L"\\Host")) {
            std::vector<CeFindData32> drives;
            DWORD oldMode = 0;
            BOOL changedMode = ::SetThreadErrorMode(SEM_FAILCRITICALERRORS, &oldMode);
            DWORD driveMask = ::GetLogicalDrives();
            for (int i = 0; i < 26; ++i) {
                if ((driveMask & (1u << i)) == 0) continue;
                wchar_t letter = static_cast<wchar_t>(L'A' + i);
                wchar_t rootPath[4] = {letter, L':', L'\\', L'\0'};
                UINT dtype = ::GetDriveTypeW(rootPath);
                if (dtype == DRIVE_UNKNOWN || dtype == DRIVE_NO_ROOT_DIR) continue;
                CeFindData32 entry{};
                entry.data.dwFileAttributes = FILE_ATTRIBUTE_DIRECTORY;
                if (dtype == DRIVE_REMOVABLE || dtype == DRIVE_CDROM) {
                    entry.data.dwFileAttributes |= FILE_ATTRIBUTE_TEMPORARY;
                }
                entry.name[0] = letter;
                entry.name[1] = L'\0';
                drives.push_back(entry);
            }
            if (changedMode) ::SetThreadErrorMode(oldMode, nullptr);
            return FinalizePreExpandedFind(drives, pattern, limitDirs, outData, outErr);
        }
        outErr = ERROR_PATH_NOT_FOUND;
        return UINT32_MAX;
    }

    // Case 3: Direct FS mount (O(1) streaming)
    if (parentRes.mountKind == VfsMountKind::Direct) {
        if (parentRes.win32Error != ERROR_SUCCESS) {
            outErr = parentRes.win32Error;
            return UINT32_MAX;
        }
        if (parentRes.isMountPoint && !directMountRoot.empty() && !DirExistsW(parentRes.hostPath)) {
            outErr = ERROR_NO_MORE_FILES;
            return UINT32_MAX;
        }
        std::wstring hostPattern = parentRes.hostPath;
        if (!hostPattern.empty() && hostPattern.back() != L'\\') hostPattern.push_back(L'\\');
        hostPattern.append(pattern);
        return StartStreamingFind(hostPattern, limitDirs, outData, outErr);
    }

    // Case 4: Overlay subdirectory (pre-expanded hierarchy merge)
    if (parentRes.win32Error != ERROR_SUCCESS) {
        outErr = parentRes.win32Error;
        return UINT32_MAX;
    }
    if (parentRes.existsInUpper && !parentRes.upperIsDir) {
        outErr = ERROR_PATH_NOT_FOUND;
        return UINT32_MAX;
    }
    if (!parentRes.existsInUpper && (!parentRes.existsInLower || !parentRes.lowerIsDir)) {
        outErr = ERROR_PATH_NOT_FOUND;
        return UINT32_MAX;
    }

    std::set<std::wstring> seenLower;
    std::vector<CeFindData32> merged;
    if (parentRes.existsInUpper && parentRes.upperIsDir) {
        EnumHostDirIntoMerged(parentRes.hostPath, seenLower, merged);
    }
    if (!parentRes.lowerHostPath.empty()) {
        EnumHostDirIntoMerged(parentRes.lowerHostPath, seenLower, merged);
    }
    return FinalizePreExpandedFind(merged, pattern, limitDirs, outData, outErr);
}

bool WceVfsX64::FindNextFile(uint32_t handle, CeFindData32& outData, DWORD& outErr) {
    std::shared_ptr<FindContext> ctx;
    {
        std::lock_guard lock(find_mutex_);
        auto it = find_map_.find(handle);
        if (it != find_map_.end()) ctx = it->second;
    }
    if (!ctx) {
        outErr = ERROR_INVALID_HANDLE;
        return false;
    }

    std::lock_guard lock(ctx->lock);
    if (ctx->isStreaming) {
        if (ctx->nativeFind == INVALID_HANDLE_VALUE) {
            outErr = ERROR_INVALID_HANDLE;
            return false;
        }
        WIN32_FIND_DATAW fd{};
        for (;;) {
            if (!::FindNextFileW(ctx->nativeFind, &fd)) {
                outErr = ::GetLastError();
                return false;
            }
            if (IsDotEntry(fd.cFileName)) continue;
            if (ctx->limitDirs && (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0) continue;
            ConvertFindData(fd, outData);
            outErr = ERROR_SUCCESS;
            return true;
        }
    }

    if (ctx->nextIndex < ctx->entries.size()) {
        outData = ctx->entries[ctx->nextIndex++];
        outErr = ERROR_SUCCESS;
        return true;
    }
    outErr = ERROR_NO_MORE_FILES;
    return false;
}

bool WceVfsX64::FindClose(uint32_t handle, DWORD& outErr) {
    std::shared_ptr<FindContext> ctx;
    {
        std::lock_guard lock(find_mutex_);
        auto it = find_map_.find(handle);
        if (it != find_map_.end()) {
            ctx = std::move(it->second);
            find_map_.erase(it);
        }
    }
    if (!ctx) {
        outErr = ERROR_INVALID_HANDLE;
        return false;
    }
    std::lock_guard lock(ctx->lock);
    if (ctx->nativeFind != INVALID_HANDLE_VALUE) {
        ::FindClose(ctx->nativeFind);
        ctx->nativeFind = INVALID_HANDLE_VALUE;
    }
    ctx->entries.clear();
    outErr = ERROR_SUCCESS;
    return true;
}

} // namespace wcecl
