#include "launcher_cmd.h"

#include <cstdio>
#include <cstdlib>

using namespace syscea32;

#define CHECK(expr)                                                                                          \
    do {                                                                                                     \
        if (!(expr)) {                                                                                       \
            std::fprintf(stderr, "line %d: %s\n", __LINE__, #expr);                                          \
            std::abort();                                                                                    \
        }                                                                                                    \
    } while (false)

int main() {
    // 1. Argument quoting
    CHECK(QuoteWin32Arg(L"plain.exe") == L"plain.exe");
    CHECK(QuoteWin32Arg(L"C:\\Program Files\\My App\\foo.exe") == L"\"C:\\Program Files\\My App\\foo.exe\"");
    CHECK(QuoteWin32Arg(L"a\"b\\") == L"\"a\\\"b\\\\\"");

    // 2. Empty target rejected
    {
        LauncherOptions opts;
        std::wstring cmd, err;
        CHECK(!BuildLauncherCommandLine(L"C:\\bin\\wcecl_x64.exe", opts, cmd, err));
        CHECK(!err.empty());
    }

    // 3. Conflicting windowed flags rejected
    {
        LauncherOptions opts;
        opts.target_exe = L"C:\\apps\\test.exe";
        opts.force_windowed = true;
        opts.disable_windowed = true;
        std::wstring cmd, err;
        CHECK(!BuildLauncherCommandLine(L"C:\\bin\\wcecl_x64.exe", opts, cmd, err));
    }

    // 4. Screen size preset extraction and validation
    {
        CHECK(ExtractScreenSizeToken(L"800x480 (WVGA)") == L"800x480");
        CHECK(ExtractScreenSizeToken(L"  qvga  ") == L"qvga");

        LauncherOptions opts;
        opts.target_exe = L"C:\\WinCE Apps\\Calc.exe";
        opts.guest_args = L"/mode 1";
        opts.verbose = true;
        opts.trace_unimpl = true;
        opts.force_windowed = true;
        opts.high_dpi = true;
        opts.override_screen_size = true;
        opts.screen_size = L"800x480 (WVGA)";
        std::wstring cmd, err;
        CHECK(BuildLauncherCommandLine(L"C:\\SysCEa32\\wcecl_x64.exe", opts, cmd, err));
        CHECK(cmd == L"C:\\SysCEa32\\wcecl_x64.exe --verbose --trace-unimpl --windowed --high-dpi --screen-size 800x480 -- \"C:\\WinCE Apps\\Calc.exe\" /mode 1");

        opts.screen_size = L"99x99";
        CHECK(!BuildLauncherCommandLine(L"C:\\SysCEa32\\wcecl_x64.exe", opts, cmd, err));
    }

    // 5. Environment overrides & merged UTF-16 environment block
    {
        LauncherOptions opts;
        opts.target_exe = L"C:\\apps\\reader.exe";
        opts.high_dpi = true;
        opts.trace_calls = true;
        opts.override_platform_type = true;
        opts.platform_type = L"WinCE";

        const auto ov = BuildLauncherEnvOverrides(opts);
        bool saw_dpi = false, saw_calls = false, saw_plat = false;
        for (const auto& e : ov) {
            if (e.key == L"WCECL_HIGH_DPI" && e.value == L"1") saw_dpi = true;
            if (e.key == L"WCECL_TRACE_CALLS" && e.value == L"1") saw_calls = true;
            if (e.key == L"WCECL_PLATFORM_TYPE" && e.value == L"WinCE") saw_plat = true;
        }
        CHECK(saw_dpi && saw_calls && saw_plat);

        const auto block = BuildMergedEnvironmentBlock(ov);
        CHECK(block.size() >= 2 && block[block.size() - 1] == L'\0' && block[block.size() - 2] == L'\0');
        bool found_plat = false;
        for (const wchar_t* p = block.data(); *p; p += wcslen(p) + 1) {
            if (std::wstring_view(p) == L"WCECL_PLATFORM_TYPE=WinCE") found_plat = true;
        }
        CHECK(found_plat);
    }

    return 0;
}
