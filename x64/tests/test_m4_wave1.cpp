#include "wce_arm_rt_math.h"
#include "minimal_hle.h"
#include <windows.h>
#include <commctrl.h>
#include <cstdio>
#include <cstdlib>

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
    auto& mem = hle.Memory();
    auto& loader = hle.Loader();
    GuestCpu cpu(mem);
    loader.Bind(cpu);
    const U base = mem.Allocate(0x10000, kRead | kWrite | kExec);
    CHECK(base);
    cpu.SetTlsBase(base + 4096);
    cpu.Regs()[13] = base + 0x10000;
    loader.EnableTrace();
    auto va = [&](U ordinal) {
        U entry = loader.GetProcAddress(GuestLoader::kCore, ordinal);
        CHECK(entry);
        return entry;
    };
    auto run = [&](U entry, std::vector<U> args) {
        U lo{}, hi{};
        CHECK(cpu.CallGuest(entry, args, &lo, &hi) == StopReason::ReturnSentinel);
        return lo | (uint64_t(hi) << 32);
    };
    auto api = [&](U ordinal, std::vector<U> args) { return U(run(va(ordinal), args)); };
    auto write = [&](U p, const auto& data) { CHECK(mem.WriteBytes(p, &data, sizeof data)); };
    auto read = [&](U p) {
        U v{};
        CHECK(mem.ReadBytes(p, &v, 4));
        return v;
    };

    using namespace arm_rt;
    CHECK(run(va(2033), {7}) == DoubleToBits(7));
    auto a = DoubleToBits(1.1), b = DoubleToBits(2.3);
    std::vector<U> pair{U(a), U(a >> 32), U(b), U(b >> 32)};
    CHECK(run(va(2053), pair) == DoubleToBits(1.1 + 2.3));
    CHECK(run(va(2027), pair) == DoubleToBits(1.1 * 2.3));
    CHECK(api(2050, pair) == UINT32_MAX);
    CHECK(api(2046, {U(b), U(b >> 32)}) == 2);
    CHECK(api(2051, {FloatToBits(1), FloatToBits(2)}) == FloatToBits(3));
    CHECK(run(va(2000), {0, 0x80000000, UINT32_MAX, UINT32_MAX}) == (uint64_t{1} << 63));
    CHECK(run(va(2002), {8, 3, 2, 1}) == 3);
    CHECK(run(va(2006), {37}) == (uint64_t(7) << 32 | 3));
    CHECK(run(va(2005), {3, 17}) == (uint64_t(2) << 32 | 5));
    CHECK(run(va(1060), {0, 0x40220000}) == DoubleToBits(3));
    CHECK(std::abs(BitsToDouble(run(va(1058), {0, 0x3ff00000})) - std::sin(1.0)) < 1e-14);

    const U env = base + 512, out = base + 640;
    const U jump[]{
        0xe1a0800e, 0xe1a09000, 0xe1a0a002, // save caller LR, env and longjmp
        0xe3a04004, 0xe3a05005, 0xe3a06006, 0xe3a07007,
        0xe12fff31,             // blx r1 (setjmp)
        0xe3500000, 0x1a000008, // cmp r0,0 / bne resumed
        0xe5830010,             // str r0,[r3,#16]
        0xe3a04000, 0xe3a05000, 0xe3a06000, 0xe3a07000,
        0xe24dd008,                         // sub sp,sp,#8
        0xe1a00009, 0xe3a0102a, 0xe12fff1a, // longjmp(env,42)
        0xe88300f0, 0xe583d014, 0xe12fff18  // resumed: stmia r3,{r4-r7}; str sp,[r3,#20]; bx r8
    };
    write(base, jump);
    write(out + 16, 99u);
    CHECK(U(run(base, {env, va(2054), va(1036), out})) == 42);
    for (U i = 0; i < 4; ++i)
        CHECK(read(out + 4 * i) == 4 + i);
    CHECK(read(out + 16) == 0 && read(out + 20) == cpu.Regs()[13]);

    U cmp = base + 128;
    const U compare[]{0xe5900000, 0xe5911000, 0xe0400001, 0xe12fff1e}; // *a - *b
    write(cmp, compare);
    const U data[]{7, 1, 4, 3, 2};
    write(out, data);
    api(1052, {out, 5, 4, cmp});
    const U sorted[]{1, 2, 3, 4, 7};
    for (U i = 0; i < 5; ++i)
        CHECK(read(out + 4 * i) == sorted[i]);
    write(env, "bsearch");
    U search = loader.GetProcAddressA(GuestLoader::kCore, env);
    write(env, 4u);
    CHECK(search && U(run(search, {env, out, 5, 4, cmp})) == out + 12);
    write(env, 5u);
    CHECK(!U(run(search, {env, out, 5, 4, cmp})));

    U zero = api(1346, {8, 4});
    CHECK(zero && !read(zero) && !read(zero + 28) && !api(1346, {0x80000000, 2}));
    write(env, L"hello");
    U copy = api(74, {env});
    CHECK(copy && copy != env && ReadWide(mem, copy) == L"hello");
    write(env, L"%d %s");
    U args[]{42, copy};
    write(out + 64, args);
    CHECK(api(1132, {out, 32, env, out + 64}) == 8 && ReadWide(mem, out) == L"42 hello");
    CHECK(api(1132, {out, 2, env, out + 64}) == UINT32_MAX);
    write(env, L"%d %u %x %s %ls %c %f %lf");
    write(out + 64, L"-9 17 ff foo bar Z 1.5 2.25");
    CHECK(api(1098,
              {out + 64, env, out, out + 4, out + 8, out + 12, out + 20, out + 28, out + 32, out + 36}) == 8);
    CHECK(read(out) == U(-9) && read(out + 4) == 17 && read(out + 8) == 255);
    CHECK(ReadWide(mem, out + 12) == L"foo" && ReadWide(mem, out + 20) == L"bar");
    CHECK(WORD(read(out + 28)) == 'Z' && read(out + 32) == FloatToBits(1.5f));
    CHECK((read(out + 36) | (uint64_t(read(out + 40)) << 32)) == DoubleToBits(2.25));

    CHECK(api(860, {0}) == U(int(GetKeyState(0))));
    auto dc = CreateCompatibleDC(nullptr);
    CHECK(dc);
    U saved = api(908, {U(uintptr_t(dc))});
    CHECK(saved && api(907, {U(uintptr_t(dc)), saved}));
    DeleteDC(dc);
    CHECK(api(683, {0, 32512}));
    CHECK(api(336, {out, out + 4, out + 8}));
    CHECK(read(out) == 16384 && read(out + 4) == 49152 && read(out + 8) == 4096);
    CHECK(api(337, {0}) == 3 && api(337, {512}) == 0);
    CHECK(api(336, {out, out + 4, out + 8}) && read(out) == 512 && read(out + 4) == 65024);
    api(88, {out});
    CHECK(read(out) == 32 && read(out + 8));
    const U callback[]{0xe5810000, 0xe3a00000, 0xe12fff1e}; // *param = hwnd; return FALSE
    write(base + 192, callback);
    write(out, 0u);
    auto window =
        CreateWindowExW(0, L"STATIC", L"", WS_POPUP, 0, 0, 1, 1, nullptr, nullptr, nullptr, nullptr);
    CHECK(window && !api(291, {base + 192, out}) && read(out));
    auto commctrl = loader.FindModule(L"commctrl.dll");
    auto barApi = [&](U ordinal, std::vector<U> args) {
        auto entry = loader.GetProcAddress(commctrl, ordinal);
        CHECK(entry);
        return U(run(entry, args));
    };
    U bar = barApi(3, {0, U(uintptr_t(window)), 1});
    CHECK(bar);
    const U button[]{0, 42, TBSTATE_ENABLED, 0, UINT32_MAX};
    write(out, button);
    CHECK(api(868, {bar, TB_ADDBUTTONSW, 1, out}));
    CHECK(api(868, {bar, TB_BUTTONCOUNT, 0, 0}) == 1);
    CHECK(api(868, {bar, WM_USER + 81, 1, out})); // CE TB_ADDTOOLTIPS
    auto menu = CreateMenu();
    CHECK(menu && barApi(42, {bar, 0, U(uintptr_t(menu)), 0}));
    CHECK(GetMenu(window) == menu && barApi(9, {bar, 0}) == U(uintptr_t(menu)));
    DestroyWindow(window);

    CHECK(loader.UnimplSummary().empty());
    U rare = loader.RegisterFunction(0, "Rare", {}), frequent = loader.RegisterFunction(0, "Frequent", {});
    run(rare, {});
    run(frequent, {});
    run(frequent, {});
    auto summary = loader.UnimplSummary();
    CHECK(summary.size() == 2 && summary[0].first.ends_with("!Frequent") && summary[0].second == 2);
    CHECK(summary[1].first.ends_with("!Rare") && summary[1].second == 1);
}
