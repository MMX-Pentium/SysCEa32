#include "minimal_hle.h"
#include <cstdio>

int wmain(int argc, wchar_t** argv) try {
    bool verbose = argc > 1 && std::wstring_view(argv[1]) == L"--verbose";
    int first = verbose ? 2 : 1;
    if (argc <= first) {
        std::fprintf(stderr, "Usage: wcecl_x64.exe [--verbose] <guest.exe> [args...]\n");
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
    uint32_t code{};
    if (process.RunExecutable(argv[first], line, code)) return int(code);
    std::fprintf(stderr, "Failed to run %ls\n", argv[first]);
    return 1;
} catch (const std::exception& e) {
    std::fprintf(stderr, "wcecl_x64: %s\n", e.what());
    return 1;
}
