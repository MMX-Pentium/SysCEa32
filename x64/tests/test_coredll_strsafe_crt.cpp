#include "minimal_hle.h"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cwchar>
#include <string>
#include <vector>
#include <windows.h>

using namespace wcecl;
using U = uint32_t;

#define CHECK(expr)                                                                 \
    do {                                                                            \
        if (!(expr)) {                                                              \
            std::fprintf(stderr, "line %d: %s\n", __LINE__, #expr);                 \
            std::abort();                                                           \
        }                                                                           \
    } while (false)

int main() {
    MinimalHle hle;
    auto& mem = hle.Memory();
    auto& loader = hle.Loader();
    loader.EnableTrace();
    GuestCpu cpu(mem);
    loader.Bind(cpu);
    const U base = mem.Allocate(0x10000, kRead | kWrite | kExec);
    CHECK(base != 0);
    cpu.SetTlsBase(base + 4096);
    cpu.Regs()[13] = base + 0x10000;

    auto api = [&](U ordinal, std::vector<U> args) -> U {
        const auto va = loader.GetProcAddress(GuestLoader::kCore, ordinal);
        U value{};
        CHECK(va != 0 && cpu.CallGuest(va, args, &value) == StopReason::ReturnSentinel);
        return value;
    };
    auto putW = [&](U addr, const wchar_t* s) {
        const size_t n = std::wcslen(s);
        CHECK(mem.WriteBytes(addr, s, (n + 1) * sizeof(wchar_t)));
    };
    auto putA = [&](U addr, const char* s) {
        const size_t n = std::strlen(s);
        CHECK(mem.WriteBytes(addr, s, n + 1));
    };
    auto readA = [&](U addr) {
        std::string s;
        char c{};
        for (U off = 0; off < 256u && mem.ReadBytes(addr + off, &c, 1) && c != 0; ++off)
            s += c;
        return s;
    };

    // Every export from the StrSafe/CRT manifest must be registered.
    static constexpr U kExports[] = {
        31, 57, 62, 67, 68, 71, 72, 75, 76, 79,
        653, 721, 729, 735, 867, 988, 1001, 1002, 1006, 1007,
        1020, 1021, 1025, 1027, 1028, 1029, 1030, 1032, 1037, 1038,
        1039, 1040, 1055, 1056, 1062, 1063, 1067, 1070, 1071, 1073,
        1074, 1079, 1080, 1084, 1085, 1086, 1089, 1100, 1101, 1102,
        1103, 1104, 1105, 1106, 1107, 1108, 1110, 1112, 1114, 1115,
        1116, 1117, 1119, 1123, 1124, 1127, 1128, 1129, 1133, 1134,
        1135, 1136, 1137, 1138, 1139, 1141, 1142, 1143, 1144, 1146,
        1147, 1149, 1150, 1201, 1406, 1408, 1410, 1411, 1412, 1413,
        1414, 1415, 1416, 1417, 1456, 1457, 1556, 1608, 1625, 1626,
        1627, 1628, 1629, 1630, 1631, 1632, 1636, 1637, 1638, 1639,
        1658, 1659, 1689, 1690, 1691, 1692, 1693, 1694, 1695, 1696,
        1697, 1698, 1699, 1700, 1701, 1702, 1703, 1704, 1705, 1706,
        1707, 1708, 1709, 1710, 1711, 1712, 1713, 1714, 1715, 1716,
        1717, 1718, 1719, 1720, 1742, 1743, 1744, 1745, 1746, 1747,
        1748, 1749, 1750, 1751, 1752, 1753, 1754, 1755, 1756, 1757,
        1868, 1869, 2055
    };
    for (const U ordinal : kExports)
        CHECK(loader.GetProcAddress(GuestLoader::kCore, ordinal) != 0);

    const U p = base + 0x100;
    const U q = base + 0x200;
    const U r = base + 0x300;
    const U t = base + 0x500;
    const U u = base + 0x600;
    const U v = base + 0x700;

    // StrSafe copy / concat / printf.
    putW(q, L"Hello");
    CHECK(api(1689, {p, 16u, q}) == 0u);
    CHECK(ReadWide(mem, p) == L"Hello");

    putW(q, L"Buffer");
    CHECK(api(1690, {p, 32u, q}) == 0u);
    CHECK(ReadWide(mem, p) == L"Buffer");

    putW(p, L"Hello");
    putW(q, L" World");
    CHECK(api(1693, {p, 32u, q}) == 0u);
    CHECK(ReadWide(mem, p) == L"Hello World");

    putW(q, L"n");
    putW(r, L"%s %d");
    CHECK(api(1699, {p, 64u, r, q, 42u}) == 0u);
    CHECK(ReadWide(mem, p) == L"n 42");

    // memchr returns the exact 32-bit guest VA.
    putA(r, "hello world");
    CHECK(api(31, {r, static_cast<U>('w'), 11u}) == r + 6u);

    // Wide span / break / cspn functions.
    putW(q, L"abcXYZ");
    putW(r, L"XYZ");
    CHECK(api(62, {q, r}) == 3u);
    putW(r, L"abc");
    CHECK(api(72, {q, r}) == 3u);
    putW(r, L"XYZ");
    CHECK(api(68, {q, r}) == q + 6u);

    // Bit intrinsics and rotations.
    CHECK(api(1629, {1u}) == 31u);
    CHECK(api(1629, {0u}) == 32u);
    CHECK(api(1631, {0xF0F0u}) == 8u);
    CHECK(api(1636, {0x10000u, 0x10000u}) == 1u);
    CHECK(api(1055, {0x12345678u, 8u}) == 0x34567812u);

    // Integer math.
    CHECK(api(988, {static_cast<U>(-5)}) == 5u);
    {
        const auto va = loader.GetProcAddress(GuestLoader::kCore, 1007);
        U q_out{}, r_out{};
        CHECK(va != 0 && cpu.CallGuest(va, std::vector<U>{7u, 3u}, &q_out, &r_out) ==
                             StopReason::ReturnSentinel);
        CHECK(q_out == 2u);
        CHECK(r_out == 1u);
    }

    // sscanf reads through the guest argument slots.
    putA(t, "42 hello");
    putA(r, "%d %s");
    CHECK(api(653, {t, r, v, u}) == 2u);
    U parsed{};
    CHECK(mem.ReadBytes(v, &parsed, 4));
    CHECK(static_cast<int32_t>(parsed) == 42);
    CHECK(readA(u) == "hello");

    // Bounded char printf.
    putA(t, "abc");
    putA(r, "%s:%d");
    CHECK(static_cast<int32_t>(api(729, {u, 64u, r, t, 7u})) == 5);
    CHECK(readA(u) == "abc:7");

    // wvsprintfW with a guest va_list word array.
    putW(q, L"k");
    putW(r, L"%s=%d");
    const U arg0 = q, arg1 = 7u;
    CHECK(mem.WriteBytes(u, &arg0, 4));
    CHECK(mem.WriteBytes(u + 4u, &arg1, 4));
    CHECK(static_cast<int32_t>(api(57, {p, r, u})) == 3);
    CHECK(ReadWide(mem, p) == L"k=7");

    CHECK(loader.UnimplSummary().empty());
    std::printf("PASS\n");
    return 0;
}
