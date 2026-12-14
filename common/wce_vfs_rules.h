#pragma once

#include <windows.h>
#include <shlobj.h>

#include <algorithm>
#include <cwctype>
#include <string>
#include <string_view>
#include <vector>

namespace wcecl::vfs {

enum class MountKind {
    HostPassthrough,
    DeviceName,
    Direct,
    Overlay,
};

struct VfsRoots {
    std::wstring wcecl_root;
    std::wstring exe_dir;
    std::wstring temp_dir;
    std::wstring documents_dir;
    std::wstring storage_card_dir;

    static std::wstring StripTrailingBackslash(std::wstring s) {
        while (s.size() > 1 && (s.back() == L'\\' || s.back() == L'/')) {
            if (s.size() == 3 && ((s[0] >= L'A' && s[0] <= L'Z') || (s[0] >= L'a' && s[0] <= L'z')) &&
                s[1] == L':') {
                break;
            }
            s.pop_back();
        }
        return s;
    }

    static std::wstring GetEnv(const wchar_t* name) {
        DWORD need = GetEnvironmentVariableW(name, nullptr, 0);
        if (!need) return {};
        std::wstring buf(need, L'\0');
        DWORD got = GetEnvironmentVariableW(name, buf.data(), need);
        if (!got || got >= need) return {};
        buf.resize(got);
        return buf;
    }

    static VfsRoots FromEnvironment(const std::wstring& target_exe_dir) {
        VfsRoots r{};
        r.exe_dir = StripTrailingBackslash(target_exe_dir);

        r.wcecl_root = StripTrailingBackslash(GetEnv(L"WCECL_ROOT"));
        if (r.wcecl_root.empty()) {
            wchar_t local_app[MAX_PATH]{};
            if (SUCCEEDED(SHGetFolderPathW(nullptr, CSIDL_LOCAL_APPDATA, nullptr, 0, local_app)) &&
                local_app[0]) {
                r.wcecl_root = StripTrailingBackslash(local_app) + L"\\WCECL\\root";
            } else if (!r.exe_dir.empty()) {
                r.wcecl_root = r.exe_dir + L"\\wcecl_root";
            }
        }

        wchar_t tmp[MAX_PATH]{};
        DWORD tlen = GetTempPathW(MAX_PATH, tmp);
        if (tlen > 0 && tlen < MAX_PATH) {
            r.temp_dir = StripTrailingBackslash(std::wstring(tmp, tlen));
        } else if (!r.wcecl_root.empty()) {
            r.temp_dir = r.wcecl_root + L"\\Temp";
        }

        wchar_t docs[MAX_PATH]{};
        if (SUCCEEDED(SHGetFolderPathW(nullptr, CSIDL_PERSONAL, nullptr, 0, docs)) && docs[0]) {
            r.documents_dir = StripTrailingBackslash(docs);
        } else if (!r.wcecl_root.empty()) {
            r.documents_dir = r.wcecl_root + L"\\My Documents";
        }

        r.storage_card_dir = StripTrailingBackslash(GetEnv(L"WCECL_STORAGE_CARD"));
        if (r.storage_card_dir.empty() && !r.wcecl_root.empty()) {
            r.storage_card_dir = r.wcecl_root + L"\\Storage Card";
        }
        return r;
    }
};

struct ResolvedPath {
    MountKind kind = MountKind::HostPassthrough;
    std::wstring vfs_path;
    std::wstring primary;
    std::wstring fallback;
};

inline bool IsAsciiAlpha(wchar_t c) {
    return (c >= L'A' && c <= L'Z') || (c >= L'a' && c <= L'z');
}

inline bool IsAsciiDigit(wchar_t c) {
    return c >= L'0' && c <= L'9';
}

inline bool EqualIgnoreCaseAscii(std::wstring_view a, std::wstring_view b) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i) {
        wchar_t ca = a[i];
        wchar_t cb = b[i];
        if (ca >= L'A' && ca <= L'Z') ca = wchar_t(ca - L'A' + L'a');
        if (cb >= L'A' && cb <= L'Z') cb = wchar_t(cb - L'A' + L'a');
        if (ca != cb) return false;
    }
    return true;
}

inline bool IsWinCeDeviceName(std::wstring_view s) {
    const size_t n = s.size();
    if ((n == 5 || n == 6) && IsAsciiAlpha(s[0]) && IsAsciiAlpha(s[1]) && IsAsciiAlpha(s[2]) &&
        IsAsciiDigit(s[3])) {
        if ((n == 5 && s[4] == L':') || (n == 6 && IsAsciiDigit(s[4]) && s[5] == L':')) {
            return true;
        }
    }
    if (n == 4 && s[3] == L':') {
        if (EqualIgnoreCaseAscii(s, L"CON:") || EqualIgnoreCaseAscii(s, L"NUL:") ||
            EqualIgnoreCaseAscii(s, L"PRN:") || EqualIgnoreCaseAscii(s, L"AUX:")) {
            return true;
        }
    }
    return EqualIgnoreCaseAscii(s, L"CON") || EqualIgnoreCaseAscii(s, L"NUL") ||
           EqualIgnoreCaseAscii(s, L"PRN") || EqualIgnoreCaseAscii(s, L"AUX") ||
           EqualIgnoreCaseAscii(s, L"CONIN$") || EqualIgnoreCaseAscii(s, L"CONOUT$");
}

inline bool IsHostAbsolutePath(std::wstring_view s) {
    if (s.size() >= 2 && IsAsciiAlpha(s[0]) && s[1] == L':') {
        return s.size() == 2 || s[2] == L'\\' || s[2] == L'/';
    }
    if (s.size() >= 4 && s[0] == L'\\' && s[1] == L'\\' && (s[2] == L'?' || s[2] == L'.') &&
        s[3] == L'\\') {
        return true;
    }
    if (s.size() >= 5 && s[0] == L'\\' && s[1] == L'\\' && s[2] != L'\\' && s[2] != L'/' &&
        s[2] != L'?' && s[2] != L'.') {
        size_t share = s.find(L'\\', 3);
        return share != std::wstring_view::npos && share + 1 < s.size() &&
               s[share + 1] != L'\\' && s[share + 1] != L'/';
    }
    return false;
}

inline std::wstring NormalizeVfsPath(std::wstring_view raw) {
    std::vector<std::wstring_view> parts;
    size_t i = 0;
    while (i < raw.size()) {
        while (i < raw.size() && (raw[i] == L'\\' || raw[i] == L'/')) ++i;
        size_t start = i;
        while (i < raw.size() && raw[i] != L'\\' && raw[i] != L'/') ++i;
        if (i == start) continue;
        std::wstring_view seg = raw.substr(start, i - start);
        if (seg == L".") continue;
        if (seg == L"..") {
            if (!parts.empty()) parts.pop_back();
            continue;
        }
        parts.push_back(seg);
    }
    if (parts.empty()) return L"\\";
    std::wstring out;
    for (auto seg : parts) {
        out.push_back(L'\\');
        out.append(seg);
    }
    return out;
}

inline std::wstring JoinHost(const std::wstring& base, std::wstring_view rel) {
    if (rel.empty() || rel == L"\\") return base;
    if (rel.front() == L'\\') rel.remove_prefix(1);
    if (base.empty()) return std::wstring(rel);
    if (base.back() == L'\\') return base + std::wstring(rel);
    return base + L"\\" + std::wstring(rel);
}

inline bool MatchMountPrefix(std::wstring_view vfs_path, std::wstring_view prefix,
                             std::wstring_view& remainder) {
    if (vfs_path.size() < prefix.size()) return false;
    if (!EqualIgnoreCaseAscii(vfs_path.substr(0, prefix.size()), prefix)) return false;
    if (vfs_path.size() == prefix.size()) {
        remainder = {};
        return true;
    }
    if (vfs_path[prefix.size()] == L'\\') {
        remainder = vfs_path.substr(prefix.size() + 1);
        return true;
    }
    return false;
}

inline ResolvedPath ResolvePath(const VfsRoots& roots, std::wstring_view raw_path) {
    ResolvedPath res{};
    if (raw_path.empty()) return res;

    if (IsWinCeDeviceName(raw_path)) {
        res.kind = MountKind::DeviceName;
        res.primary = std::wstring(raw_path);
        return res;
    }

    if (IsHostAbsolutePath(raw_path)) {
        res.kind = MountKind::HostPassthrough;
        res.primary = std::wstring(raw_path);
        std::replace(res.primary.begin(), res.primary.end(), L'/', L'\\');
        return res;
    }

    // Relative path (no leading separator): anchor under exe_dir for CLI/app compatibility.
    if (raw_path.front() != L'\\' && raw_path.front() != L'/') {
        std::wstring norm = NormalizeVfsPath(raw_path);
        res.kind = MountKind::HostPassthrough;
        res.vfs_path = norm;
        res.primary = JoinHost(roots.exe_dir, norm);
        return res;
    }

    const std::wstring vfs = NormalizeVfsPath(raw_path);
    res.vfs_path = vfs;
    std::wstring_view rem;

    if (MatchMountPrefix(vfs, L"\\Host", rem) && !rem.empty() && IsAsciiAlpha(rem[0]) &&
        (rem.size() == 1 || rem[1] == L'\\')) {
        wchar_t drive = wchar_t(std::towupper(rem[0]));
        std::wstring host;
        host.push_back(drive);
        host.append(L":\\");
        if (rem.size() > 2) host.append(rem.substr(2));
        res.kind = MountKind::HostPassthrough;
        res.primary = std::move(host);
        return res;
    }
    if (MatchMountPrefix(vfs, L"\\Temp", rem)) {
        res.kind = MountKind::Direct;
        res.primary = JoinHost(roots.temp_dir, rem);
        return res;
    }
    if (MatchMountPrefix(vfs, L"\\My Documents", rem)) {
        res.kind = MountKind::Direct;
        res.primary = JoinHost(roots.documents_dir, rem);
        return res;
    }
    if (MatchMountPrefix(vfs, L"\\Storage Card", rem)) {
        res.kind = MountKind::Direct;
        res.primary = JoinHost(roots.storage_card_dir, rem);
        return res;
    }
    if (MatchMountPrefix(vfs, L"\\Windows", rem) ||
        MatchMountPrefix(vfs, L"\\Program Files", rem) ||
        MatchMountPrefix(vfs, L"\\Application Data", rem)) {
        res.kind = MountKind::Direct;
        res.primary = JoinHost(roots.wcecl_root, vfs);
        return res;
    }

    // Root overlay: upper = WCECL_ROOT (writable), lower = exe_dir (read-only fallback).
    res.kind = MountKind::Overlay;
    res.primary = JoinHost(roots.wcecl_root, vfs);
    res.fallback = JoinHost(roots.exe_dir, vfs);
    return res;
}

inline std::wstring SelectForRead(const ResolvedPath& r) {
    if (r.kind != MountKind::Overlay || r.fallback.empty()) return r.primary;
    const bool has_wild = r.primary.find_first_of(L"*?") != std::wstring::npos;
    if (has_wild) {
        auto dir_of = [](const std::wstring& s) {
            size_t pos = s.find_last_of(L"\\/");
            return pos == std::wstring::npos ? std::wstring{} : s.substr(0, pos);
        };
        auto pdir = dir_of(r.primary);
        if (!pdir.empty() && GetFileAttributesW(pdir.c_str()) != INVALID_FILE_ATTRIBUTES) {
            return r.primary;
        }
        auto fdir = dir_of(r.fallback);
        if (!fdir.empty() && GetFileAttributesW(fdir.c_str()) != INVALID_FILE_ATTRIBUTES) {
            return r.fallback;
        }
        return r.primary;
    }
    if (!r.primary.empty() && GetFileAttributesW(r.primary.c_str()) != INVALID_FILE_ATTRIBUTES) {
        return r.primary;
    }
    if (GetFileAttributesW(r.fallback.c_str()) != INVALID_FILE_ATTRIBUTES) {
        return r.fallback;
    }
    return r.primary;
}

inline bool EnsureDirectoryTree(const std::wstring& dir) {
    if (dir.empty()) return false;
    DWORD attr = GetFileAttributesW(dir.c_str());
    if (attr != INVALID_FILE_ATTRIBUTES) return (attr & FILE_ATTRIBUTE_DIRECTORY) != 0;
    size_t pos = dir.find_last_of(L"\\/");
    if (pos != std::wstring::npos && pos > 2) {
        if (!EnsureDirectoryTree(dir.substr(0, pos))) return false;
    }
    if (CreateDirectoryW(dir.c_str(), nullptr)) return true;
    attr = GetFileAttributesW(dir.c_str());
    return attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY) != 0;
}

inline std::wstring SelectForWrite(const ResolvedPath& r, bool ensure_parent = false) {
    if (ensure_parent && !r.primary.empty() && r.kind != MountKind::DeviceName) {
        size_t pos = r.primary.find_last_of(L"\\/");
        if (pos != std::wstring::npos && pos > 2) {
            EnsureDirectoryTree(r.primary.substr(0, pos));
        }
    }
    return r.primary;
}

}  // namespace wcecl::vfs
