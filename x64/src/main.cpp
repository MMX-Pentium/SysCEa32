#include "minimal_hle.h"
#include "wce_window_mode.h"

#include <cstdio>
#include <optional>
#include <string>
#include <string_view>

int wmain(int argc, wchar_t** argv) try {
    bool verbose = false, trace = false;
    std::optional<bool> windowed;
    std::optional<bool> high_dpi;
    std::optional<std::pair<int32_t, int32_t>> screen_size;

    int first = 1;
    while (first < argc) {
        std::wstring_view opt(argv[first]);
        if (opt == L"--") {
            ++first;
            break;
        }
        if (opt == L"--trace-unimpl") {
            trace = true;
            ++first;
            continue;
        }
        if (opt == L"--verbose") {
            verbose = true;
            ++first;
            continue;
        }
        if (opt == L"--windowed") {
            windowed = true;
            ++first;
            continue;
        }
        if (opt == L"--no-windowed") {
            windowed = false;
            ++first;
            continue;
        }
        if (opt == L"--high-dpi") {
            high_dpi = true;
            ++first;
            continue;
        }
        if (opt == L"--no-high-dpi") {
            high_dpi = false;
            ++first;
            continue;
        }
        if (opt == L"--screen-size" && first + 1 < argc) {
            int32_t w = 0, h = 0;
            if (!WceParseScreenSizeStringW(argv[first + 1], &w, &h)) {
                std::fprintf(stderr, "Invalid --screen-size value: %ls\n", argv[first + 1]);
                return 1;
            }
            screen_size = {w, h};
            first += 2;
            continue;
        }
        if (opt.starts_with(L"--screen-size=")) {
            int32_t w = 0, h = 0;
            std::wstring val(opt.substr(14));
            if (!WceParseScreenSizeStringW(val.c_str(), &w, &h)) {
                std::fprintf(stderr, "Invalid --screen-size value: %ls\n", val.c_str());
                return 1;
            }
            screen_size = {w, h};
            ++first;
            continue;
        }
        break;
    }

    if (argc <= first) {
        std::fprintf(
            stderr,
            "SysCEa32 (WCECL x64 Runtime)\n"
            "Usage: wcecl_x64.exe [--verbose] [--trace-unimpl] [--windowed|--no-windowed] [--screen-size WxH] [--high-dpi|--no-high-dpi] <guest.exe> [args...]\n");
        return 1;
    }

    std::wstring line;
    for (int i = first + 1; i < argc; ++i) {
        if (i > first + 1) line += L' ';
        std::wstring_view arg(argv[i]);
        if (!arg.empty() && arg.find_first_of(L" \t\"") == arg.npos) {
            line += arg;
            continue;
        }
        line += L'"';
        size_t slashes = 0;
        for (auto ch : arg) {
            if (ch == L'\\') {
                ++slashes;
                continue;
            }
            line.append(ch == L'"' ? 2 * slashes + 1 : slashes, L'\\');
            line += ch;
            slashes = 0;
        }
        line.append(2 * slashes, L'\\');
        line += L'"';
    }

    wcecl::MinimalHle process(verbose);
    if (trace) process.Loader().EnableTrace();
    if (windowed.has_value() || screen_size.has_value()) {
        std::optional<std::pair<int, int>> sz;
        if (screen_size.has_value()) sz = {int(screen_size->first), int(screen_size->second)};
        process.SetWindowMode(windowed, sz);
    }
    if (high_dpi.has_value()) process.SetHighDpi(high_dpi);

    uint32_t code{};
    if (process.RunExecutable(argv[first], line, code)) return int(code);
    std::fprintf(stderr, "Failed to run %ls\n", argv[first]);
    return 1;
} catch (const std::exception& e) {
    std::fprintf(stderr, "wcecl_x64: %s\n", e.what());
    return 1;
}
