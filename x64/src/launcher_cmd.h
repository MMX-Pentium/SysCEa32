#pragma once

#include "wce_window_mode.h"

#include <windows.h>

#include <algorithm>
#include <map>
#include <string>
#include <string_view>
#include <vector>

namespace syscea32 {

struct LauncherOptions {
    std::wstring target_exe;
    std::wstring guest_args;
    std::wstring working_dir;

    bool force_windowed = false;
    bool disable_windowed = false;
    bool override_screen_size = false;
    std::wstring screen_size;

    bool high_dpi = false;
    bool verbose = false;
    bool trace_unimpl = false;
    bool trace_calls = false;

    bool override_platform_type = false;
    std::wstring platform_type;

    bool keep_open = true;
};

inline std::wstring TrimWide(std::wstring_view s) {
    size_t start = 0;
    while (start < s.size() && (s[start] == L' ' || s[start] == L'\t' || s[start] == L'\r' || s[start] == L'\n')) {
        ++start;
    }
    size_t end = s.size();
    while (end > start && (s[end - 1] == L' ' || s[end - 1] == L'\t' || s[end - 1] == L'\r' || s[end - 1] == L'\n')) {
        --end;
    }
    return std::wstring(s.substr(start, end - start));
}

inline std::wstring QuoteWin32Arg(std::wstring_view arg) {
    if (!arg.empty() && arg.find_first_of(L" \t\n\v\"") == std::wstring_view::npos) {
        return std::wstring(arg);
    }
    std::wstring out;
    out.push_back(L'"');
    size_t slashes = 0;
    for (wchar_t ch : arg) {
        if (ch == L'\\') {
            ++slashes;
            continue;
        }
        if (ch == L'"') {
            out.append(slashes * 2 + 1, L'\\');
            out.push_back(L'"');
            slashes = 0;
        } else {
            out.append(slashes, L'\\');
            out.push_back(ch);
            slashes = 0;
        }
    }
    out.append(slashes * 2, L'\\');
    out.push_back(L'"');
    return out;
}

inline std::wstring ExtractScreenSizeToken(std::wstring_view raw) {
    std::wstring trimmed = TrimWide(raw);
    const size_t paren = trimmed.find(L'(');
    if (paren != std::wstring::npos) {
        trimmed = TrimWide(std::wstring_view(trimmed).substr(0, paren));
    }
    return trimmed;
}

inline bool BuildLauncherCommandLine(const std::wstring& runtime_exe,
                                     const LauncherOptions& opts,
                                     std::wstring& out_cmdline,
                                     std::wstring& out_error) {
    out_cmdline.clear();
    out_error.clear();

    const std::wstring target = TrimWide(opts.target_exe);
    if (target.empty()) {
        out_error = L"Please specify a target WinCE ARM executable (.exe).";
        return false;
    }
    if (opts.force_windowed && opts.disable_windowed) {
        out_error = L"Force Windowed and Disable Windowed cannot both be enabled.";
        return false;
    }

    std::wstring screen_arg;
    if (opts.override_screen_size) {
        const std::wstring token = ExtractScreenSizeToken(opts.screen_size);
        int32_t w = 0, h = 0;
        if (token.empty() || !WceParseScreenSizeStringW(token.c_str(), &w, &h)) {
            out_error = L"Invalid virtual screen size. Use a preset (e.g. 800x480, qvga, wvga) or <W>x<H> in 160..4096.";
            return false;
        }
        screen_arg = (w > 0 && h > 0) ? (std::to_wstring(w) + L"x" + std::to_wstring(h)) : L"auto";
    }

    std::wstring cmd = QuoteWin32Arg(runtime_exe);
    if (opts.verbose) cmd += L" --verbose";
    if (opts.trace_unimpl) cmd += L" --trace-unimpl";
    if (opts.force_windowed) cmd += L" --windowed";
    if (opts.disable_windowed) cmd += L" --no-windowed";
    if (opts.high_dpi) cmd += L" --high-dpi";
    if (!screen_arg.empty()) {
        cmd += L" --screen-size ";
        cmd += QuoteWin32Arg(screen_arg);
    }

    cmd += L" -- ";
    cmd += QuoteWin32Arg(target);

    const std::wstring args = TrimWide(opts.guest_args);
    if (!args.empty()) {
        cmd.push_back(L' ');
        cmd += args;
    }

    out_cmdline = std::move(cmd);
    return true;
}

struct EnvOverride {
    std::wstring key;
    std::wstring value; // empty => unset
};

inline std::vector<EnvOverride> BuildLauncherEnvOverrides(const LauncherOptions& opts) {
    std::vector<EnvOverride> out;
    if (opts.high_dpi) {
        out.push_back({L"WCECL_HIGH_DPI", L"1"});
    }
    out.push_back({L"WCECL_TRACE_CALLS", opts.trace_calls ? L"1" : L""});
    out.push_back({L"WCECL_TRACE_UNIMPL", opts.trace_unimpl ? L"1" : L""});
    if (opts.override_platform_type) {
        const std::wstring plat = TrimWide(opts.platform_type);
        if (!plat.empty()) {
            out.push_back({L"WCECL_PLATFORM_TYPE", plat});
        }
    }
    return out;
}

inline std::vector<wchar_t> BuildMergedEnvironmentBlock(const std::vector<EnvOverride>& overrides) {
    struct CaseInsensitiveLess {
        bool operator()(const std::wstring& a, const std::wstring& b) const {
            return _wcsicmp(a.c_str(), b.c_str()) < 0;
        }
    };
    std::map<std::wstring, std::wstring, CaseInsensitiveLess> env;

    if (LPWCH raw = GetEnvironmentStringsW()) {
        for (const wchar_t* p = raw; *p; p += wcslen(p) + 1) {
            std::wstring_view entry(p);
            // Skip drive-relative hidden vars starting with '=' at position 0 when splitting,
            // but preserve them verbatim if present.
            const size_t eq = entry.find(L'=', entry.starts_with(L'=') ? 1 : 0);
            if (eq != std::wstring_view::npos && eq > 0) {
                env[std::wstring(entry.substr(0, eq))] = std::wstring(entry.substr(eq + 1));
            }
        }
        FreeEnvironmentStringsW(raw);
    }

    for (const auto& ov : overrides) {
        if (ov.value.empty()) {
            env.erase(ov.key);
        } else {
            env[ov.key] = ov.value;
        }
    }

    std::vector<wchar_t> block;
    for (const auto& [k, v] : env) {
        block.insert(block.end(), k.begin(), k.end());
        block.push_back(L'=');
        block.insert(block.end(), v.begin(), v.end());
        block.push_back(L'\0');
    }
    if (block.empty()) {
        block.push_back(L'\0');
    }
    block.push_back(L'\0');
    return block;
}

inline std::wstring DirectoryOfPath(const std::wstring& path) {
    const size_t pos = path.find_last_of(L"\\/");
    if (pos == std::wstring::npos) return {};
    if (pos == 2 && path.size() >= 3 && path[1] == L':') {
        return path.substr(0, 3);
    }
    return path.substr(0, pos);
}

} // namespace syscea32
