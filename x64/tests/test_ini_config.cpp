#include "wce_ini_config.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

namespace {

int g_fail = 0;

void Check(bool cond, const char* msg) {
    if (!cond) {
        std::fprintf(stderr, "FAIL: %s\n", msg);
        ++g_fail;
    }
}

void TestUtf8AndUtf16Decoding() {
    // UTF-8 with BOM + comments + empty-value clearing + duplicate key last-wins.
    const std::string utf8 =
        "\xEF\xBB\xBF"
        "; comment\r\n"
        "# hash comment\r\n"
        "[Device]\r\n"
        "PlatformType = Smartphone\r\n"
        "PlatformType = H/PC\r\n"
        "OemInfo = CustomOEM\r\n"
        "PlatformName = \r\n"
        "[Version]\r\n"
        "OsMajorVersion = 5\r\n"
        "OsMinorVersion = 2\r\n"
        "OsBuildNumber = 1234\r\n"
        "OsCsdVersion = SP1\r\n";

    std::wstring decoded;
    Check(wce_cfg::DecodeIniBytes(reinterpret_cast<const uint8_t*>(utf8.data()), utf8.size(), decoded),
          "DecodeIniBytes UTF-8 BOM");
    auto ini = wce_cfg::ParseIniText(decoded);

    wce_cfg::ResolvedConfig cfg;
    wce_cfg::ApplyResolvedLayers({ini}, L"Other.exe", {}, cfg);
    Check(cfg.platform_type == L"H/PC", "duplicate key last-wins");
    Check(cfg.oem_info == L"CustomOEM", "oem_info parsed");
    Check(cfg.platform_name == L"WindowsCE", "empty key falls back to default");
    Check(cfg.os_major == 5 && cfg.os_minor == 2 && cfg.os_build == 1234, "Version section parsed");
    Check(cfg.os_csd == L"SP1", "OsCsdVersion parsed");

    // UTF-16LE with BOM.
    const std::wstring u16text = L"[Device]\r\nForceWindowed=yes\r\nScreenSize=wvga\r\n";
    std::vector<uint8_t> u16bytes(2 + u16text.size() * 2);
    u16bytes[0] = 0xFF;
    u16bytes[1] = 0xFE;
    std::memcpy(u16bytes.data() + 2, u16text.data(), u16text.size() * 2);
    std::wstring decoded16;
    Check(wce_cfg::DecodeIniBytes(u16bytes.data(), u16bytes.size(), decoded16),
          "DecodeIniBytes UTF-16LE BOM");
    auto ini16 = wce_cfg::ParseIniText(decoded16);
    wce_cfg::ResolvedConfig cfg16;
    wce_cfg::ApplyResolvedLayers({ini16}, L"App.exe", {}, cfg16);
    Check(cfg16.window_mode.forceWindowed == 1u, "UTF-16LE ForceWindowed=yes");
    Check(cfg16.window_mode.screenWidth == 800 && cfg16.window_mode.screenHeight == 480,
          "UTF-16LE ScreenSize=wvga -> 800x480");
}

void TestSectionAndEnvPrecedence() {
    auto high_ini = wce_cfg::ParseIniText(
        L"[Device]\n"
        L"PlatformType=DeviceHigh\n"
        L"OsMajorVersion=4\n"
        L"BatteryIdleTimeout=120\n"
        L"[Version]\n"
        L"OsMajorVersion=5\n"
        L"OsMinorVersion=1\n"
        L"[App:MyApp.exe]\n"
        L"PlatformType=AppWin\n"
        L"OsMajorVersion=6\n"
        L"PlatformTypeBufferUnit=Chars\n"
        L"ScreenWidth=320\n"
        L"ScreenHeight=240\n");
    auto low_ini = wce_cfg::ParseIniText(
        L"[Device]\n"
        L"PlatformType=DeviceLow\n"
        L"PlatformManufacturer=LowCorp\n"
        L"ExternalIdleTimeout=300\n");

    std::map<std::wstring, std::wstring> env{
        {L"WCECL_OEM_INFO", L"EnvOEM"},
        {L"WCECL_WAKEUP_IDLE_TIMEOUT", L"600"},
    };

    wce_cfg::ResolvedConfig cfg;
    wce_cfg::ApplyResolvedLayers({high_ini, low_ini}, L"myapp.exe", env, cfg);
    Check(cfg.platform_type == L"AppWin", "[App:*] beats [Device]");
    Check(cfg.os_major == 6, "[App:*] beats [Version] and [Device]");
    Check(cfg.os_minor == 1, "[Version] beats [Device]");
    Check(cfg.platform_manufacturer == L"LowCorp", "falls through to lower-priority INI");
    Check(cfg.oem_info == L"EnvOEM", "env override beats INI");
    Check(cfg.platform_type_unit == wce_cfg::SpiBufferUnit::Chars, "PlatformTypeBufferUnit=Chars");
    Check(cfg.battery_idle_timeout == 120, "BatteryIdleTimeout");
    Check(cfg.external_idle_timeout == 300, "ExternalIdleTimeout");
    Check(cfg.wakeup_idle_timeout == 600, "WakeupIdleTimeout from env");
    Check(cfg.window_mode.screenWidth == 320 && cfg.window_mode.screenHeight == 240,
          "ScreenWidth+ScreenHeight parsed");
}

void TestFileResolutionOrder() {
    namespace fs = std::filesystem;
    fs::path tmp = fs::temp_directory_path() / "wcecl_test_ini_config";
    std::error_code ec;
    fs::remove_all(tmp, ec);
    fs::path app_dir = tmp / "app";
    fs::path launcher_dir = tmp / "launcher";
    fs::create_directories(app_dir, ec);
    fs::create_directories(launcher_dir, ec);

    {
        std::ofstream f(app_dir / "wcecl.ini", std::ios::binary);
        f << "[Device]\nPlatformType=FromAppDir\nHighDpi=1\n";
    }
    {
        std::ofstream f(launcher_dir / "wcecl.ini", std::ios::binary);
        f << "[Device]\nPlatformType=FromLauncher\nPlatformName=LauncherCE\n";
    }

    wce_cfg::ResolveOptions opts;
    opts.target_exe_path = (app_dir / "Demo.exe").wstring();
    opts.launcher_exe_path = (launcher_dir / "wcecl_x64.exe").wstring();
    opts.read_env = false;

    auto cfg = wce_cfg::ResolveConfig(opts);
    Check(cfg.platform_type == L"FromAppDir", "targetExeDir INI beats launcherDir INI");
    Check(cfg.platform_name == L"LauncherCE", "falls back to launcherDir INI");
    Check(cfg.high_dpi == true, "HighDpi=1 parsed from file");

    fs::remove_all(tmp, ec);
}

void TestOversizedIniRejected() {
    std::vector<uint8_t> big(wce_cfg::kMaxIniFileBytes + 1, ' ');
    std::wstring out;
    Check(!wce_cfg::DecodeIniBytes(big.data(), big.size(), out), "oversized INI >64KiB rejected");
}

} // namespace

int main() {
    TestUtf8AndUtf16Decoding();
    TestSectionAndEnvPrecedence();
    TestFileResolutionOrder();
    TestOversizedIniRejected();
    if (g_fail) {
        std::fprintf(stderr, "test_ini_config: %d failure(s)\n", g_fail);
        return 1;
    }
    std::puts("test_ini_config: PASS");
    return 0;
}
