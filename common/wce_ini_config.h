#pragma once

#include <windows.h>

#include "wce_window_mode.h"

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <map>
#include <string>
#include <vector>

// Shared wcecl.ini + WCECL_* environment configuration parser for both ARMNT
// and Windows x64 backends.
//
// Loader-lock safe: uses only kernel32 file/environment/MultiByteToWideChar
// APIs and standard C++ containers (never calls GetModuleFileNameW,
// LoadLibrary*, SHGetSpecialFolderPathW, or Registry APIs).

namespace wce_cfg {

constexpr uint32_t kMaxIniFileBytes = 64u * 1024u;
constexpr uint32_t kPlatformWin32Ce = 3u;

enum class SpiBufferUnit : uint32_t {
    Bytes = 0,
    Chars = 1,
};

struct IniSectionMap {
    // Lowercase section name -> (lowercase key name -> trimmed value).
    std::map<std::wstring, std::map<std::wstring, std::wstring>> sections;
};

struct ResolvedConfig {
    std::wstring platform_type = L"PocketPC";
    std::wstring oem_info = L"WCECL-x64";
    std::wstring platform_name = L"WindowsCE";
    std::wstring platform_manufacturer = L"WCECL";
    SpiBufferUnit platform_type_unit = SpiBufferUnit::Bytes;

    uint32_t os_major = 6;
    uint32_t os_minor = 0;
    uint32_t os_build = 0;
    uint32_t os_platform_id = kPlatformWin32Ce;
    std::wstring os_csd;

    uint32_t battery_idle_timeout = 0;
    uint32_t external_idle_timeout = 0;
    uint32_t wakeup_idle_timeout = 0;

    bool high_dpi = false;
    WceWindowModeConfig window_mode{
        static_cast<uint32_t>(sizeof(WceWindowModeConfig)),
        0,
        0,
        0,
    };
};

struct ResolveOptions {
    std::wstring target_exe_path;
    std::wstring launcher_exe_path;
    std::wstring default_oem_info = L"WCECL-x64";
    bool read_env = true;
};

inline std::wstring TrimAscii(const std::wstring& s) {
    size_t start = 0;
    while (start < s.size()) {
        wchar_t c = s[start];
        if (c == L' ' || c == L'\t' || c == L'\r' || c == L'\n') ++start;
        else break;
    }
    size_t end = s.size();
    while (end > start) {
        wchar_t c = s[end - 1];
        if (c == L' ' || c == L'\t' || c == L'\r' || c == L'\n') --end;
        else break;
    }
    return s.substr(start, end - start);
}

inline std::wstring ToLowerAscii(const std::wstring& s) {
    std::wstring out = s;
    for (wchar_t& c : out) {
        if (c >= L'A' && c <= L'Z') c = static_cast<wchar_t>(c - L'A' + L'a');
    }
    return out;
}

inline std::wstring DirName(const std::wstring& path) {
    size_t pos = path.find_last_of(L"\\/");
    return pos == std::wstring::npos ? std::wstring{} : path.substr(0, pos);
}

inline std::wstring BaseName(const std::wstring& path) {
    size_t pos = path.find_last_of(L"\\/");
    return pos == std::wstring::npos ? path : path.substr(pos + 1);
}

inline std::wstring NormalizePathForDedup(const std::wstring& path) {
    std::wstring out;
    out.reserve(path.size());
    for (size_t i = 0; i < path.size(); ++i) {
        wchar_t c = path[i] == L'/' ? L'\\' : path[i];
        if (c == L'\\' && !out.empty() && out.back() == L'\\' && i > 1) continue;
        if (c >= L'A' && c <= L'Z') c = static_cast<wchar_t>(c - L'A' + L'a');
        out.push_back(c);
    }
    return out;
}

inline bool ParseStrictUInt32(const std::wstring& raw, uint32_t& out) {
    if (raw.empty()) return false;
    uint64_t acc = 0;
    for (wchar_t c : raw) {
        if (c < L'0' || c > L'9') return false;
        acc = acc * 10u + static_cast<uint64_t>(c - L'0');
        if (acc > 0xFFFFFFFFull) return false;
    }
    out = static_cast<uint32_t>(acc);
    return true;
}

inline bool ParseStrictBool(const std::wstring& raw, bool& out) {
    const std::wstring low = ToLowerAscii(raw);
    if (low == L"1" || low == L"true" || low == L"on" || low == L"yes") {
        out = true;
        return true;
    }
    if (low == L"0" || low == L"false" || low == L"off" || low == L"no") {
        out = false;
        return true;
    }
    return false;
}

inline bool ParseBufferUnit(const std::wstring& raw, SpiBufferUnit& out) {
    const std::wstring low = ToLowerAscii(raw);
    if (low == L"bytes") {
        out = SpiBufferUnit::Bytes;
        return true;
    }
    if (low == L"chars") {
        out = SpiBufferUnit::Chars;
        return true;
    }
    return false;
}

inline bool DecodeIniBytes(const uint8_t* data, size_t size, std::wstring& out) {
    out.clear();
    if (!data || size == 0) return true;
    if (size > kMaxIniFileBytes) return false;

    // UTF-16LE with BOM
    if (size >= 2 && data[0] == 0xFF && data[1] == 0xFE) {
        const size_t body = size - 2;
        if (body & 1u) return false;
        out.resize(body / 2);
        if (body) std::memcpy(out.data(), data + 2, body);
        return true;
    }

    // UTF-8 (with optional BOM)
    size_t offset = 0;
    if (size >= 3 && data[0] == 0xEF && data[1] == 0xBB && data[2] == 0xBF) offset = 3;
    const int src_len = static_cast<int>(size - offset);
    if (src_len == 0) return true;
    const char* src = reinterpret_cast<const char*>(data + offset);
    int wlen = ::MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, src, src_len, nullptr, 0);
    UINT cp = CP_UTF8;
    DWORD flags = MB_ERR_INVALID_CHARS;
    if (wlen <= 0) {
        cp = CP_ACP;
        flags = 0;
        wlen = ::MultiByteToWideChar(cp, flags, src, src_len, nullptr, 0);
    }
    if (wlen <= 0) return false;
    out.resize(static_cast<size_t>(wlen));
    return ::MultiByteToWideChar(cp, flags, src, src_len, out.data(), wlen) > 0;
}

inline IniSectionMap ParseIniText(const std::wstring& text) {
    IniSectionMap result;
    std::wstring current_section;
    size_t pos = 0;
    while (pos <= text.size()) {
        size_t nl = text.find(L'\n', pos);
        const size_t end = (nl == std::wstring::npos) ? text.size() : nl;
        std::wstring line = TrimAscii(text.substr(pos, end - pos));
        pos = (nl == std::wstring::npos) ? text.size() + 1 : nl + 1;

        if (line.empty() || line[0] == L';' || line[0] == L'#') continue;
        if (line.front() == L'[' && line.back() == L']') {
            current_section = ToLowerAscii(TrimAscii(line.substr(1, line.size() - 2)));
            continue;
        }
        size_t eq = line.find(L'=');
        if (eq == std::wstring::npos || current_section.empty()) continue;
        std::wstring key = ToLowerAscii(TrimAscii(line.substr(0, eq)));
        if (key.empty()) continue;
        std::wstring val = TrimAscii(line.substr(eq + 1));
        if (val.empty()) {
            // An empty value clears the key so lower-priority sources apply.
            result.sections[current_section].erase(key);
        } else {
            result.sections[current_section][key] = std::move(val);
        }
    }
    return result;
}

inline bool LoadIniFile(const std::wstring& path, IniSectionMap& out) {
    HANDLE h = ::CreateFileW(path.c_str(), GENERIC_READ,
                             FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                             nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER fsz{};
    bool ok = ::GetFileSizeEx(h, &fsz) && fsz.QuadPart >= 0 &&
              static_cast<uint64_t>(fsz.QuadPart) <= kMaxIniFileBytes;
    std::vector<uint8_t> raw;
    if (ok && fsz.QuadPart > 0) {
        raw.resize(static_cast<size_t>(fsz.QuadPart));
        DWORD got = 0;
        ok = ::ReadFile(h, raw.data(), static_cast<DWORD>(raw.size()), &got, nullptr) != FALSE &&
             got == raw.size();
    }
    ::CloseHandle(h);
    if (!ok) return false;
    std::wstring text;
    if (!DecodeIniBytes(raw.data(), raw.size(), text)) return false;
    out = ParseIniText(text);
    return true;
}

inline std::wstring GetEnvTrimmed(const wchar_t* name) {
    DWORD needed = ::GetEnvironmentVariableW(name, nullptr, 0);
    if (!needed) return {};
    std::wstring buf(needed, L'\0');
    DWORD got = ::GetEnvironmentVariableW(name, buf.data(), needed);
    buf.resize(got);
    return TrimAscii(buf);
}

inline bool LookupKeyInIni(const IniSectionMap& ini, const std::wstring& app_section,
                           bool allow_version_section, const std::wstring& key_lower,
                           std::wstring& out_val) {
    const wchar_t* order_a[] = {nullptr, L"version", L"device"};
    auto try_sec = [&](const std::wstring& sec) -> bool {
        if (sec.empty()) return false;
        auto sit = ini.sections.find(sec);
        if (sit == ini.sections.end()) return false;
        auto kit = sit->second.find(key_lower);
        if (kit == sit->second.end() || kit->second.empty()) return false;
        out_val = kit->second;
        return true;
    };
    if (!app_section.empty() && try_sec(app_section)) return true;
    if (allow_version_section && try_sec(order_a[1])) return true;
    if (try_sec(order_a[2])) return true;
    return false;
}

inline void ApplyResolvedLayers(const std::vector<IniSectionMap>& inis,
                                const std::wstring& target_exe_name,
                                const std::map<std::wstring, std::wstring>& env_overrides,
                                ResolvedConfig& cfg) {
    const std::wstring app_section =
        target_exe_name.empty() ? std::wstring{} : (L"app:" + ToLowerAscii(target_exe_name));

    auto find_value = [&](const wchar_t* env_name, const wchar_t* ini_key,
                          bool allow_version_section, std::wstring& out_val) -> bool {
        if (env_name) {
            auto eit = env_overrides.find(env_name);
            if (eit != env_overrides.end() && !eit->second.empty()) {
                out_val = eit->second;
                return true;
            }
        }
        const std::wstring key_lower = ToLowerAscii(ini_key);
        for (const auto& ini : inis) {
            if (LookupKeyInIni(ini, app_section, allow_version_section, key_lower, out_val)) {
                return true;
            }
        }
        return false;
    };

    std::wstring v;
    if (find_value(L"WCECL_PLATFORM_TYPE", L"PlatformType", false, v)) cfg.platform_type = v;
    if (find_value(L"WCECL_OEM_INFO", L"OemInfo", false, v)) cfg.oem_info = v;
    if (find_value(L"WCECL_PLATFORM_NAME", L"PlatformName", false, v)) cfg.platform_name = v;
    if (find_value(L"WCECL_PLATFORM_MANUFACTURER", L"PlatformManufacturer", false, v)) {
        cfg.platform_manufacturer = v;
    }
    if (find_value(L"WCECL_PLATFORM_TYPE_UNIT", L"PlatformTypeBufferUnit", false, v)) {
        SpiBufferUnit unit{};
        if (ParseBufferUnit(v, unit)) cfg.platform_type_unit = unit;
    }

    if (find_value(L"WCECL_OS_MAJOR", L"OsMajorVersion", true, v)) {
        uint32_t n{};
        if (ParseStrictUInt32(v, n)) cfg.os_major = n;
    }
    if (find_value(L"WCECL_OS_MINOR", L"OsMinorVersion", true, v)) {
        uint32_t n{};
        if (ParseStrictUInt32(v, n)) cfg.os_minor = n;
    }
    if (find_value(L"WCECL_OS_BUILD", L"OsBuildNumber", true, v)) {
        uint32_t n{};
        if (ParseStrictUInt32(v, n)) cfg.os_build = n;
    }
    if (find_value(L"WCECL_OS_CSD", L"OsCsdVersion", true, v)) cfg.os_csd = v;

    if (find_value(L"WCECL_BATTERY_IDLE_TIMEOUT", L"BatteryIdleTimeout", false, v)) {
        uint32_t n{};
        if (ParseStrictUInt32(v, n)) cfg.battery_idle_timeout = n;
    }
    if (find_value(L"WCECL_EXTERNAL_IDLE_TIMEOUT", L"ExternalIdleTimeout", false, v)) {
        uint32_t n{};
        if (ParseStrictUInt32(v, n)) cfg.external_idle_timeout = n;
    }
    if (find_value(L"WCECL_WAKEUP_IDLE_TIMEOUT", L"WakeupIdleTimeout", false, v)) {
        uint32_t n{};
        if (ParseStrictUInt32(v, n)) cfg.wakeup_idle_timeout = n;
    }
    if (find_value(L"WCECL_HIGH_DPI", L"HighDpi", false, v)) {
        bool b{};
        if (ParseStrictBool(v, b)) cfg.high_dpi = b;
    }
    if (find_value(WCECL_ENV_FORCE_WINDOWED, L"ForceWindowed", false, v)) {
        bool b{};
        if (ParseStrictBool(v, b)) cfg.window_mode.forceWindowed = b ? 1u : 0u;
    }

    int32_t sw = 0, sh = 0;
    if (find_value(WCECL_ENV_SCREEN_SIZE, L"ScreenSize", false, v)) {
        if (WceParseScreenSizeStringW(v.c_str(), &sw, &sh)) {
            cfg.window_mode.screenWidth = sw;
            cfg.window_mode.screenHeight = sh;
        }
    } else {
        std::wstring vw, vh;
        if (find_value(WCECL_ENV_SCREEN_WIDTH, L"ScreenWidth", false, vw) &&
            find_value(WCECL_ENV_SCREEN_HEIGHT, L"ScreenHeight", false, vh)) {
            uint32_t wv = 0, hv = 0;
            if (ParseStrictUInt32(vw, wv) && ParseStrictUInt32(vh, hv)) {
                cfg.window_mode.screenWidth = static_cast<int32_t>(wv);
                cfg.window_mode.screenHeight = static_cast<int32_t>(hv);
            }
        }
    }
    if (cfg.window_mode.screenWidth < WCECL_MIN_VIRTUAL_SCREEN ||
        cfg.window_mode.screenWidth > WCECL_MAX_VIRTUAL_SCREEN ||
        cfg.window_mode.screenHeight < WCECL_MIN_VIRTUAL_SCREEN ||
        cfg.window_mode.screenHeight > WCECL_MAX_VIRTUAL_SCREEN) {
        cfg.window_mode.screenWidth = 0;
        cfg.window_mode.screenHeight = 0;
    }
    cfg.window_mode.cbSize = static_cast<uint32_t>(sizeof(WceWindowModeConfig));
}

inline ResolvedConfig ResolveConfig(const ResolveOptions& opts) {
    ResolvedConfig cfg;
    cfg.oem_info = opts.default_oem_info.empty() ? L"WCECL-x64" : opts.default_oem_info;

    std::vector<std::wstring> candidate_paths;
    if (opts.read_env) {
        std::wstring explicit_cfg = GetEnvTrimmed(L"WCECL_CONFIG");
        if (!explicit_cfg.empty()) candidate_paths.push_back(explicit_cfg);
    }

    std::wstring target_exe = opts.target_exe_path;
    if (target_exe.empty() && opts.read_env) target_exe = GetEnvTrimmed(L"WCECL_TARGET_EXE");
    if (!target_exe.empty()) {
        std::wstring d = DirName(target_exe);
        if (!d.empty()) candidate_paths.push_back(d + L"\\wcecl.ini");
    }

    std::wstring launcher_exe = opts.launcher_exe_path;
    if (launcher_exe.empty() && opts.read_env) launcher_exe = GetEnvTrimmed(L"WCECL_LAUNCHER_EXE");
    if (!launcher_exe.empty()) {
        std::wstring d = DirName(launcher_exe);
        if (!d.empty()) candidate_paths.push_back(d + L"\\wcecl.ini");
    }

    if (opts.read_env) {
        std::wstring root = GetEnvTrimmed(L"WCECL_ROOT");
        if (root.empty()) {
            std::wstring local_app = GetEnvTrimmed(L"LOCALAPPDATA");
            if (!local_app.empty()) root = local_app + L"\\WCECL\\root";
        }
        if (!root.empty()) candidate_paths.push_back(root + L"\\wcecl.ini");
    }

    std::vector<std::wstring> seen;
    std::vector<IniSectionMap> loaded_inis;
    for (const auto& p : candidate_paths) {
        std::wstring norm = NormalizePathForDedup(p);
        if (std::find(seen.begin(), seen.end(), norm) != seen.end()) continue;
        seen.push_back(std::move(norm));
        IniSectionMap ini;
        if (LoadIniFile(p, ini)) loaded_inis.push_back(std::move(ini));
    }

    std::map<std::wstring, std::wstring> env_overrides;
    if (opts.read_env) {
        const wchar_t* env_keys[] = {
            L"WCECL_PLATFORM_TYPE",
            L"WCECL_OEM_INFO",
            L"WCECL_PLATFORM_NAME",
            L"WCECL_PLATFORM_MANUFACTURER",
            L"WCECL_PLATFORM_TYPE_UNIT",
            L"WCECL_OS_MAJOR",
            L"WCECL_OS_MINOR",
            L"WCECL_OS_BUILD",
            L"WCECL_OS_CSD",
            L"WCECL_BATTERY_IDLE_TIMEOUT",
            L"WCECL_EXTERNAL_IDLE_TIMEOUT",
            L"WCECL_WAKEUP_IDLE_TIMEOUT",
            L"WCECL_HIGH_DPI",
            WCECL_ENV_FORCE_WINDOWED,
            WCECL_ENV_SCREEN_SIZE,
            WCECL_ENV_SCREEN_WIDTH,
            WCECL_ENV_SCREEN_HEIGHT,
        };
        for (const wchar_t* k : env_keys) {
            std::wstring val = GetEnvTrimmed(k);
            if (!val.empty()) env_overrides[k] = std::move(val);
        }
    }

    ApplyResolvedLayers(loaded_inis, BaseName(target_exe), env_overrides, cfg);
    return cfg;
}

} // namespace wce_cfg
