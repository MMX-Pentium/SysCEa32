#include "minimal_hle.h"
#include <bit>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <wincrypt.h>
#include <windows.h>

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
    auto &mem = hle.Memory();
    auto &loader = hle.Loader();
    loader.EnableTrace();
    GuestCpu cpu(mem);
    loader.Bind(cpu);
    U base = mem.Allocate(0x10000, kRead | kWrite | kExec);
    CHECK(base);
    cpu.SetTlsBase(base + 4096);
    cpu.Regs()[13] = base + 0x10000;
    auto write = [&](U addr, const auto &value) { CHECK(mem.WriteBytes(addr, &value, sizeof value)); };
    auto read = [&](U addr) {
        U v{};
        CHECK(mem.ReadBytes(addr, &v, 4));
        return v;
    };
    auto api = [&](U ordinal, std::vector<U> args, U *high = nullptr) {
        auto va = loader.GetProcAddress(GuestLoader::kCore, ordinal);
        U value{};
        CHECK(va && cpu.CallGuest(va, args, &value, high) == StopReason::ReturnSentinel);
        return value;
    };
    const U p = base + 512, q = p + 128, r = q + 128;
    auto math = [&](U ord, double a, double b = 0.0) {
        auto x = std::bit_cast<uint64_t>(a), y = std::bit_cast<uint64_t>(b);
        U hi{};
        U lo = api(ord, {U(x), U(x >> 32), U(y), U(y >> 32)}, &hi);
        return std::bit_cast<double>(uint64_t(hi) << 32 | lo);
    };
    CHECK(std::abs(math(1058, 0.5) - std::sin(0.5)) < 1e-12);
    CHECK(std::abs(math(1004, 0.5) - std::cos(0.5)) < 1e-12);
    CHECK(math(1060, 81) == 9);
    CHECK(math(1051, 2, 10) == 1024);
    CHECK(std::abs(math(992, 1, -1) - std::atan2(1., -1.)) < 1e-12);
    CHECK(math(1003, 3, -1) == -3);
    write(p, "-12.5xyz");
    U high{};
    auto low = api(1403, {p, q}, &high);
    CHECK(std::bit_cast<double>((uint64_t(high) << 32) | low) == -12.5 && read(q) == p + 5);
    write(p, L"123.25!");
    low = api(1081, {p, q}, &high);
    CHECK(std::bit_cast<double>((uint64_t(high) << 32) | low) == 123.25 && read(q) == p + 12);

    SYSTEMTIME st{2024, 3, 0, 15, 9, 8, 7, 0};
    write(p, st);
    write(q, L"yyyyMMdd");
    CHECK(api(203, {0x409, 0, p, q, r, 32}) == 9);
    wchar_t date[9]{};
    CHECK(mem.ReadBytes(r, date, sizeof date) && !wcscmp(date, L"20240315"));
    write(q, L"HHmmss");
    CHECK(api(202, {0x409, 0, p, q, r, 32}) == 7);
    CHECK(mem.ReadBytes(r, date, 14) && !wcscmp(date, L"090807"));
    write(p, L"abc");
    CHECK(api(199, {0x409, LCMAP_UPPERCASE, p, U(-1), q, 16}) == 4);
    CHECK(read(q) == 0x00420041 && read(q + 4) == 0x43);
    // ARM comparator: load both integers, subtract, return.
    const U compare[] = {0xe5900000, 0xe5911000, 0xe0400001, 0xe12fff1e};
    write(base, compare);
    const U values[] = {7, 3, 5, 1, 3};
    write(p, values);
    api(1052, {p, 5, 4, base});
    CHECK(read(p) == 1 && read(p + 4) == 3 && read(p + 8) == 3 && read(p + 12) == 5 && read(p + 16) == 7);
    write(q, 5u);
    write(r, L"bsearch");
    CHECK(api(r, {q, p, 5, 4, base}) == p + 12);
    write(q, 9u);
    CHECK(!api(r, {q, p, 5, 4, base}));

    HWND hwnd = CreateWindowExW(0, L"STATIC", L"Core extension test", WS_POPUP, 0, 0, 16, 16, nullptr,
                                nullptr, GetModuleHandleW(nullptr), nullptr);
    CHECK(hwnd);
    U h = U(uintptr_t(hwnd));
    U menu = api(852, {});
    CHECK(menu && api(299, {h, menu}) && api(300, {h}) == menu);
    CHECK(api(299, {h, 0}) && !api(300, {h}) && api(844, {menu}));
    U batch = api(1157, {1});
    CHECK(batch);
    batch = api(1158, {batch, h, 0, 20, 30, 64, 48, SWP_NOACTIVATE | SWP_NOZORDER});
    CHECK(batch && api(1159, {batch}));
    CHECK(!api(1159, {batch}));
    RECT rect{};
    CHECK(GetWindowRect(hwnd, &rect) && rect.right - rect.left == 64 && rect.bottom - rect.top == 48);
    CHECK(api(879, {h, U(GCL_STYLE)}) == GetClassLongW(hwnd, GCL_STYLE));
    // Store the enumerated HWND through LPARAM and stop immediately.
    const U windowCb[] = {0xe5810000, 0xe3a00000, 0xe12fff1e};
    write(base + 64, windowCb);
    write(p, 0u);
    CHECK(!api(291, {base + 64, p}) && read(p));
    U monitor = api(1524, {h, MONITOR_DEFAULTTONEAREST});
    CHECK(monitor);
    write(p, U(sizeof(MONITORINFO)));
    CHECK(api(1525, {monitor, p}));
    CHECK(int(read(p + 12)) > int(read(p + 4)));
    // Save the monitor handle through the callback's fourth argument.
    const U monitorCb[] = {0xe5830000, 0xe3a00001, 0xe12fff1e};
    write(base + 96, monitorCb);
    write(p, 0u);
    CHECK(api(1526, {0, 0, base + 96, p}) && read(p));
    hle.SetWindowMode(true, std::pair{320, 240});
    CHECK(api(1611, {0, 0, 0, 0, 0}) == DISP_CHANGE_SUCCESSFUL);
    write(p, L"WCECL.CoreExt.Test");
    U fmt = api(673, {p});
    CHECK(fmt && api(676, {fmt, q, 64}) == 18);
    bool opened = false;
    for (int i = 0; i < 10 && !opened; ++i) {
        opened = api(668, {h}) != 0;
        if (!opened)
            Sleep(10);
    }
    CHECK(opened);
    CHECK(api(680, {}) == h);
    U count = api(674, {});
    CHECK(count == U(CountClipboardFormats()));
    CHECK(api(675, {0}) == EnumClipboardFormats(0));
    if (!count) {
        CHECK(api(677, {}));
        write(p, L"guest");
        CHECK(api(671, {CF_UNICODETEXT, p}) == p);
        CHECK(api(670, {}) == h);
        write(q, U(CF_UNICODETEXT));
        CHECK(api(679, {q, 1}) == CF_UNICODETEXT);
        U copy = api(681, {CF_UNICODETEXT});
        CHECK(copy && read(copy) == read(p) && read(copy + 8) == read(p + 8));
        CHECK(hle.Heap().Free(copy));
        CHECK(api(677, {}));
    }
    CHECK(api(669, {}));
    CHECK(DestroyWindow(hwnd));

    U region = api(980, {0, 0, 10, 20});
    CHECK(region && api(976, {region, 3, 4}) == SIMPLEREGION);
    CHECK(api(974, {region, p}) == SIMPLEREGION);
    CHECK(read(p) == 3 && read(p + 4) == 4 && read(p + 8) == 13 && read(p + 12) == 24);
    CHECK(api(978, {region, p}) && api(977, {region, 4, 5}));
    U dc = api(910, {0});
    CHECK(dc);
    CHECK(api(983, {dc, 7, 9, p}));
    CHECK(api(1988, {dc, q}) && read(q) == 7 && read(q + 4) == 9);
    CHECK(api(983, {dc, 0, 0, p}) && read(p) == 7);
    CHECK(api(1825, {dc, BLACKONWHITE}) && api(1824, {dc}) == BLACKONWHITE);
    auto native = reinterpret_cast<HDC>(intptr_t(int32_t(dc)));
    HBITMAP bitmap = CreateBitmap(32, 32, 1, 1, nullptr);
    CHECK(bitmap);
    auto old = SelectObject(native, bitmap);
    CHECK(old);
    const U clip = api(975, {dc, 0, 0, 20, 20});
    CHECK(clip == SIMPLEREGION || clip == COMPLEXREGION);
    CHECK(api(971, {dc, p}) == SIMPLEREGION && read(p + 8) == 20);
    POINT triangle[] = {{1, 1}, {18, 1}, {1, 18}};
    write(p, triangle);
    CHECK(PatBlt(native, 0, 0, 20, 20, BLACKNESS));
    CHECK(api(939, {dc, p, 3}));
    CHECK(GetPixel(native, 4, 4) == RGB(255, 255, 255));
    CHECK(GetPixel(native, 16, 16) == RGB(0, 0, 0));
    CHECK(api(927, {dc, region, api(919, {BLACK_BRUSH})}));
    CHECK(GetPixel(native, 4, 4) == 0);
    CHECK(SelectObject(native, old) && DeleteObject(bitmap));
    CHECK(api(911, {dc}) && api(912, {region}));

    CHECK(api(126, {p, 0, 0, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT}));
    U provider = read(p);
    CHECK(provider);
    CHECK(api(143, {provider, 32, q}));
    unsigned char random[32]{}, zero[32]{};
    CHECK(mem.ReadBytes(q, random, sizeof random) && memcmp(random, zero, sizeof random));
    const BYTE sha1[] = {0xa9, 0x99, 0x3e, 0x36, 0x47, 0x06, 0x81, 0x6a, 0xba, 0x3e,
                         0x25, 0x71, 0x78, 0x50, 0xc2, 0x6c, 0x9c, 0xd0, 0xd8, 0x9d};
    const BYTE md5[] = {0x90, 0x01, 0x50, 0x98, 0x3c, 0xd2, 0x4f, 0xb0,
                        0xd6, 0x96, 0x3f, 0x7d, 0x28, 0xe1, 0x7f, 0x72};
    auto digest = [&](U alg, const auto &expected) {
        CHECK(api(137, {provider, alg, 0, 0, p}));
        U hash = read(p);
        write(q, "abc");
        CHECK(api(139, {hash, q, 3, 0}));
        CHECK(api(156, {hash, 0, 0, p}));
        U duplicate = read(p);
        CHECK(duplicate != hash && api(140, {hash}));
        write(r, 0u);
        CHECK(api(146, {duplicate, HP_HASHVAL, 0, r, 0}) && read(r) == sizeof expected);
        CHECK(api(146, {duplicate, HP_HASHVAL, q, r, 0}));
        BYTE bytes[20]{};
        CHECK(mem.ReadBytes(q, bytes, sizeof expected) && !memcmp(bytes, expected, sizeof expected));
        CHECK(api(140, {duplicate}) && !api(140, {duplicate}));
    };
    digest(CALG_SHA1, sha1);
    digest(CALG_MD5, md5);
    CHECK(api(128, {provider, CALG_RC4, 0, p}));
    U key = read(p);
    write(q, "data");
    write(r, 4u);
    CHECK(api(135, {key, 0, TRUE, 0, q, r, 32}));
    CHECK(api(136, {key, 0, TRUE, 0, q, r}));
    CHECK(read(r) == 4 && read(q) == 0x61746164);
    CHECK(api(130, {key}));
    CHECK(api(127, {provider, 0}));
    CHECK(!api(143, {provider, 4, q}));
    CHECK(loader.UnimplSummary().empty());
    return 0;
}
