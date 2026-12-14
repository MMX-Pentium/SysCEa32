#include "minimal_hle.h"
#include <windows.h>
#include <mmsystem.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>

using namespace wcecl;
using U = uint32_t;

#define CHECK(expr)                                                                                          \
    do {                                                                                                     \
        if (!(expr)) {                                                                                       \
            std::fprintf(stderr, "line %d: %s\n", __LINE__, #expr);                                          \
            std::abort();                                                                                    \
        }                                                                                                    \
    } while (false)

int main() {
    MinimalHle hle;
    hle.SetWindowMode(true, std::make_pair(320, 240));
    auto& mem = hle.Memory();
    auto& loader = hle.Loader();
    GuestCpu cpu(mem);
    loader.Bind(cpu);
    const U base = mem.Allocate(0x10000, kRead | kWrite | kExec);
    CHECK(base);
    cpu.SetTlsBase(base + 4096);
    cpu.Regs()[13] = base + 0x10000;
    loader.EnableTrace();

    const U gx = loader.FindModule(L"gx.dll");
    const U th = loader.FindModule(L"toolhelp.dll");
    const U ws2 = loader.FindModule(L"ws2.dll");
    CHECK(gx && th && ws2);

    auto run = [&](U entry, std::vector<U> args) {
        CHECK(entry != 0);
        U lo{}, hi{};
        CHECK(cpu.CallGuest(entry, args, &lo, &hi) == StopReason::ReturnSentinel);
        return lo | (uint64_t(hi) << 32);
    };
    auto core = [&](U ord, std::vector<U> args) { return U(run(loader.GetProcAddress(GuestLoader::kCore, ord), args)); };
    auto gx_api = [&](U ord, std::vector<U> args) { return U(run(loader.GetProcAddress(gx, ord), args)); };
    auto th_api = [&](U ord, std::vector<U> args) { return U(run(loader.GetProcAddress(th, ord), args)); };
    auto ws_name = [&](const char* name, std::vector<U> args) {
        const U va = base + 0xF000;
        CHECK(mem.WriteBytes(va, name, std::strlen(name) + 1));
        return U(run(loader.GetProcAddressA(ws2, va), args));
    };
    auto write = [&](U p, const auto& data) { CHECK(mem.WriteBytes(p, &data, sizeof data)); };
    auto read32 = [&](U p) {
        U v{};
        CHECK(mem.ReadBytes(p, &v, 4));
        return v;
    };

    const U buf = base + 0x2000;

    // 1. gx.dll (GAPI)
    HWND wnd = CreateWindowExW(0, L"STATIC", L"GxTest", WS_POPUP, 0, 0, 320, 240,
                               nullptr, nullptr, GetModuleHandleW(nullptr), nullptr);
    CHECK(wnd);
    CHECK(gx_api(8, {U(uintptr_t(wnd)), 1}) == 1); // GXOpenDisplay
    CHECK(gx_api(7, {}) == 1);                     // GXIsDisplayDRAMBuffer
    CHECK(gx_api(6, {buf}) == buf);                // GXGetDisplayProperties (24B sret in r0)
    CHECK(read32(buf) == 320 && read32(buf + 4) == 240 && read32(buf + 16) == 16);
    CHECK(gx_api(5, {buf + 64, 2}) == buf + 64);   // GXGetDefaultKeys (96B sret in r0, iOptions in r1)
    CHECK((read32(buf + 64) & 0xFFFFu) != 0);
    U fb = gx_api(1, {}); // GXBeginDraw
    CHECK(fb != 0);
    uint16_t red565 = 0xF800u;
    CHECK(mem.WriteBytes(fb, &red565, sizeof(red565)));
    CHECK(gx_api(4, {}) == 1);  // GXEndDraw
    CHECK(gx_api(9, {}) == 1);  // GXOpenInput
    CHECK(gx_api(12, {}) == 1); // GXSuspend
    CHECK(gx_api(10, {}) == 1); // GXResume
    CHECK(gx_api(3, {}) == 1);  // GXCloseInput
    CHECK(gx_api(2, {}) == 1);  // GXCloseDisplay
    DestroyWindow(wnd);

    // 2. Audio (sndPlaySoundW stop + waveOutGetNumDevs / waveOutGetErrorText)
    CHECK(core(377, {0, 0}) == 1); // sndPlaySoundW(NULL, 0) stops cleanly
    (void)core(379, {});           // waveOutGetNumDevs (0 on headless CI, >=0 on desktop)
    CHECK(core(383, {0, buf + 200, 64}) == 0); // waveOutGetErrorText(MMSYSERR_NOERROR)

    // 3. toolhelp.dll (snapshot + process + module + thread)
    U snap = th_api(2, {0x0000000Fu, 0}); // CreateToolhelp32Snapshot(TH32CS_SNAPALL, 0)
    CHECK(snap != 0 && snap != UINT32_MAX);
    write(buf + 400, U(564));                   // WinCE PROCESSENTRY32W (564B)
    CHECK(th_api(10, {snap, buf + 400}) == 1);  // Process32First
    CHECK(read32(buf + 400 + 8) != 0);          // th32ProcessID
    write(buf + 1200, U(36));                   // WinCE THREADENTRY32 (36B)
    CHECK(th_api(12, {snap, buf + 1200}) == 1); // Thread32First
    CHECK(read32(buf + 1200 + 8) != 0);         // th32ThreadID
    const U mod_buf = base + 0x5000;
    write(mod_buf, U(1076));                    // WinCE MODULEENTRY32W (1076B)
    CHECK(th_api(8, {snap, mod_buf}) == 1);     // Module32First
    CHECK(th_api(1, {snap}) == 1);              // CloseToolhelp32Snapshot

    // 4. ws2.dll (WSAStartup, byte order, inet_addr, gethostname, WSACleanup)
    CHECK(ws_name("WSAStartup", {0x0202, buf + 1400}) == 0);
    CHECK(ws_name("htons", {0x1234}) == 0x3412);
    CHECK(ws_name("htonl", {0x12345678u}) == 0x78563412u);
    write(buf + 1900, "127.0.0.1");
    CHECK(ws_name("inet_addr", {buf + 1900}) == 0x0100007Fu);
    CHECK(ws_name("gethostname", {buf + 1920, 128}) == 0);
    CHECK(ws_name("WSACleanup", {}) == 0);

    // 5. Real-app COREDLL Wave 3 APIs (CreateDCW, GetLocaleInfoW, GetCPInfo, GetStoreInformation, Power, stdio)
    write(buf + 2100, L"DISPLAY");
    U hDisplayDc = core(909, {buf + 2100, 0, 0, 0}); // CreateDCW
    CHECK(hDisplayDc != 0);
    DeleteDC(reinterpret_cast<HDC>(uintptr_t(hDisplayDc)));

    CHECK(core(200, {LOCALE_USER_DEFAULT, LOCALE_SDECIMAL, buf + 2200, 16}) > 0); // GetLocaleInfoW
    CHECK(core(188, {CP_ACP, buf + 2240}) == 1); // GetCPInfo
    CHECK(core(323, {buf + 2280}) == 1 && read32(buf + 2280) > 0); // GetStoreInformation
    CHECK(core(1581, {buf + 2300, 16, buf + 2340}) == 0); // GetSystemPowerState
    CHECK(core(715, {buf + 2360, 1}) == 1); // GetSystemPowerStatusEx
    CHECK(core(1358, {buf + 2400, 56, 1}) == 56); // GetSystemPowerStatusEx2

    // C stdio FILE* round-trip via _wfopen / fwrite / fclose / fopen / fread
    write(buf + 2500, L"\\Temp\\wave3_stdio_test.bin");
    write(buf + 2600, L"wb");
    U fp = core(1145, {buf + 2500, buf + 2600}); // _wfopen
    CHECK(fp != 0);
    write(buf + 2620, "WCE3");
    CHECK(core(1121, {buf + 2620, 1, 4, fp}) == 4); // fwrite
    CHECK(core(1118, {fp}) == 0);                   // fclose
    write(buf + 2600, L"rb");
    fp = core(1145, {buf + 2500, buf + 2600});
    CHECK(fp != 0);
    write(buf + 2640, 0u);
    CHECK(core(1120, {buf + 2640, 1, 4, fp}) == 4); // fread
    CHECK(read32(buf + 2640) == 0x33454357u);        // "WCE3" little-endian
    CHECK(core(1118, {fp}) == 0);

    CHECK(loader.UnimplSummary().empty());
    std::puts("test_wave3_media_net: PASS");
    return 0;
}
