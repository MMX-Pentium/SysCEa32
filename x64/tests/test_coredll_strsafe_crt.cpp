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
        const U out_va = base + 0xE40;
        int32_t pair[2]{};
        const auto call_div = [&](U ordinal, U numer, U denom) {
            CHECK(api(ordinal, {out_va, numer, denom}) == out_va);
            CHECK(mem.ReadBytes(out_va, pair, sizeof(pair)));
        };

        call_div(1007, 7u, 3u);
        CHECK(pair[0] == 2 && pair[1] == 1);

        call_div(1007, static_cast<U>(-7), 3u);
        CHECK(pair[0] == -2 && pair[1] == -1);

        call_div(1032, 322u, 19u);
        CHECK(pair[0] == 16 && pair[1] == 18);

        call_div(1007, 0x80000000u, 0xFFFFFFFFu);
        CHECK(pair[0] == static_cast<int32_t>(0x80000000u) && pair[1] == 0);

        call_div(1007, 7u, 0u);
        CHECK(pair[0] == 0 && pair[1] == 0);
    }

    // sscanf reads through the guest argument slots.
    putA(t, "42 hello");
    putA(r, "%d %s");
    CHECK(api(653, {t, r, v, u}) == 2u);
    U parsed{};
    CHECK(mem.ReadBytes(v, &parsed, 4));
    CHECK(static_cast<int32_t>(parsed) == 42);
    CHECK(readA(u) == "hello");

    // sscanf %hi / %hd / %hhd must write exact 2-byte / 1-byte widths without smashing adjacent stack bytes.
    {
        const U canary_slot = base + 0xE00;
        const U init_words[2] = {0xAABBCCDDu, 0x0019DC64u};
        CHECK(mem.WriteBytes(canary_slot, init_words, sizeof(init_words)));
        putA(t, "2");
        putA(r, "%hi");
        CHECK(api(653, {t, r, canary_slot + 2u}) == 1u);
        U after[2]{};
        CHECK(mem.ReadBytes(canary_slot, after, sizeof(after)));
        CHECK((after[0] & 0xFFFFu) == 0xCCDDu);
        CHECK((after[0] >> 16) == 2u);
        CHECK(after[1] == 0x0019DC64u); // adjacent saved LR intact!

        // %hhd writes only 1 byte; %i parses hex (0x10 == 16); %n records consumed count.
        putA(t, "0x10 7");
        putA(r, "%hi %hhd%n");
        const U h_out = base + 0xE20;
        const U hh_out = base + 0xE24;
        const U n_out = base + 0xE28;
        const U guard = 0xDEADBEEFu;
        CHECK(mem.WriteBytes(h_out, &guard, 4));
        CHECK(mem.WriteBytes(hh_out, &guard, 4));
        CHECK(api(653, {t, r, h_out, hh_out, n_out}) == 2u);
        U got_h = 0, got_hh = 0, got_n = 0;
        CHECK(mem.ReadBytes(h_out, &got_h, 4));
        CHECK(mem.ReadBytes(hh_out, &got_hh, 4));
        CHECK(mem.ReadBytes(n_out, &got_n, 4));
        CHECK((got_h & 0xFFFFu) == 16u && (got_h >> 16) == 0xDEADu);
        CHECK((got_hh & 0xFFu) == 7u && (got_hh & 0xFFFFFF00u) == 0xDEADBE00u);
        CHECK(got_n == 6u);
    }

    // swscanf: %hs/%S narrow output, scansets, and %n at end-of-input.
    {
        U sw_n{};
        putW(t, L"hello");
        putW(r, L"%hs%n");
        putA(u, "xxxxxxxxxxxxxxxx");
        CHECK(static_cast<int32_t>(api(1098, {t, r, u, v})) == 1);
        CHECK(readA(u) == "hello");
        CHECK(mem.ReadBytes(v, &sw_n, 4) && sw_n == 5u);

        putW(t, L"world");
        putW(r, L"%S");
        putA(u, "xxxxxxxxxxxxxxxx");
        CHECK(static_cast<int32_t>(api(1098, {t, r, u})) == 1);
        CHECK(readA(u) == "world");

        putW(t, L"abc123");
        putW(r, L"%[a-z]%n");
        putW(u, L"zzzzzz");
        CHECK(static_cast<int32_t>(api(1098, {t, r, u, v})) == 1);
        CHECK(ReadWide(mem, u) == L"abc");
        CHECK(mem.ReadBytes(v, &sw_n, 4) && sw_n == 3u);

        putW(t, L"ab,cd");
        putW(r, L"%[^,]%n");
        putW(u, L"zzzzzz");
        CHECK(static_cast<int32_t>(api(1098, {t, r, u, v})) == 1);
        CHECK(ReadWide(mem, u) == L"ab");
        CHECK(mem.ReadBytes(v, &sw_n, 4) && sw_n == 2u);

        putW(t, L" ab");
        putW(r, L"%[a-z]");
        putW(u, L"zzzzzz");
        CHECK(static_cast<int32_t>(api(1098, {t, r, u})) == 0);
        CHECK(ReadWide(mem, u) == L"zzzzzz");

        putW(t, L"xyz,123");
        putW(r, L"%h[^,]");
        putA(u, "xxxxxxxxxxxxxxxx");
        CHECK(static_cast<int32_t>(api(1098, {t, r, u})) == 1);
        CHECK(readA(u) == "xyz");
    }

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

    // %h / %hh integer modifiers truncate 32-bit guest args with high garbage bits set.
    {
        const U a0 = 0xDEAD8001u, a1 = 0xDEAD8001u, a2 = 0xDEADABCDu;
        const U a3 = 0xDEAD8081u, a4 = 0xDEAD80FFu, a5 = 0xDEADBEEFu;
        putW(r, L"%hd|%hu|%hx|%hhd|%hhu|%hhx");
        CHECK(api(1096, {p, 64u, r, a0, a1, a2, a3, a4, a5}) == 29u);
        CHECK(ReadWide(mem, p) == L"-32767|32769|abcd|-127|255|ef");
        CHECK(api(1699, {q, 64u, r, a0, a1, a2, a3, a4, a5}) == 0u);
        CHECK(ReadWide(mem, q) == L"-32767|32769|abcd|-127|255|ef");
        putA(r, "%hd|%hu|%hx|%hhd|%hhu|%hhx");
        CHECK(api(719, {u, r, a0, a1, a2, a3, a4, a5}) == 29u);
        CHECK(readA(u) == "-32767|32769|abcd|-127|255|ef");
    }

    // CompareStringW accepts explicit zero character counts for non-null pointers.
    putW(p, L"left");
    putW(q, L"right");
    CHECK(static_cast<int32_t>(api(198, {0x409u, 0u, p, 0u, q, 0u})) == CSTR_EQUAL);

    // Unified CRT FILE* table + WinCE _fileno() -> guest HANDLE -> GetFileInformationByHandle / _setmode / _wfdopen.
    {
        const U pathVa = base + 0x900;
        const U modeVa = base + 0xA00;
        const U fmtVa = base + 0xB00;
        const U infoVa = base + 0xC00;
        const U readVa = base + 0xD00;
        putW(pathVa, L"\\Temp\\wcecl_crt_fileno_test.txt");
        putW(modeVa, L"w+b");
        const U fp = api(1145, {pathVa, modeVa}); // _wfopen
        CHECK(fp != 0u);
        putA(fmtVa, "simu=%d");
        CHECK(static_cast<int32_t>(api(1115, {fp, fmtVa, 124u})) == 8); // fprintf
        CHECK(api(1122, {fp}) == 0u); // fflush
        const U hFile = api(1124, {fp}); // _fileno -> guest HANDLE
        CHECK(hFile != 0u && hFile != UINT32_MAX);
        CHECK(api(1124, {fp}) == hFile); // cached same handle
        CHECK(api(174, {hFile, infoVa}) == 1u); // GetFileInformationByHandle
        DWORD fileSizeLow = 0;
        CHECK(mem.ReadBytes(infoVa + 36u, &fileSizeLow, 4)); // nFileSizeLow
        CHECK(fileSizeLow == 8u);
        CHECK(api(1187, {hFile, 0x8000u}) != UINT32_MAX); // _setmode(_O_BINARY)
        CHECK(api(1187, {hFile, 0x20000u}) == UINT32_MAX); // reject _O_U16TEXT on narrow CRT stream
        CHECK(api(1130, {fp, 0u, 0u}) == 0u); // fseek(SEEK_SET)
        CHECK(static_cast<int32_t>(api(1108, {fp})) == 's'); // fgetc
        CHECK(api(1118, {fp}) == 0u); // fclose
        // Handle minted by _fileno is revoked on fclose.
        CHECK(api(174, {hFile, infoVa}) == 0u);

        // Invalid fopen modes and _wfdopen(NULL) must fail cleanly without UCRT aborts.
        putW(modeVa, L"rw");
        CHECK(api(1145, {pathVa, modeVa}) == 0u);
        putW(modeVa, L"rbt");
        CHECK(api(1145, {pathVa, modeVa}) == 0u);
        putW(modeVa, L"rx");
        CHECK(api(1145, {pathVa, modeVa}) == 0u);
        putW(modeVa, L"rb");
        CHECK(api(1117, {0u, modeVa}) == 0u);

        // _wfdopen on a Win32 CreateFileW guest HANDLE (takes WinCE ownership so fclose releases hRaw).
        const U hRaw = api(168, {pathVa, GENERIC_READ, 0u, 0u, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0u});
        CHECK(hRaw != 0u && hRaw != UINT32_MAX);
        putW(modeVa, L"rb");
        const U fp2 = api(1117, {hRaw, modeVa}); // _wfdopen
        CHECK(fp2 != 0u);
        CHECK(api(1124, {fp2}) == hRaw); // _fileno returns linked hRaw
        CHECK(api(1120, {readVa, 1u, 8u, fp2}) == 8u); // fread
        char out[9]{};
        CHECK(mem.ReadBytes(readVa, out, 8));
        CHECK(std::string(out, 8) == "simu=124");
        CHECK(api(1118, {fp2}) == 0u); // fclose releases hRaw too
        CHECK(api(165, {pathVa}) == 1u); // DeleteFileW succeeds without separate CloseHandle(hRaw)

        // sscanf scanset matching failure returns 0 (not EOF) and high-bit range does not loop.
        putA(t, "abc");
        putA(r, "%[0-9]");
        CHECK(static_cast<int32_t>(api(653, {t, r, readVa})) == 0);
        const char hi_fmt[] = {'%', '[', 'a', '-', '\xff', ']', '\0'};
        CHECK(mem.WriteBytes(r, hi_fmt, sizeof(hi_fmt)));
        CHECK(static_cast<int32_t>(api(653, {t, r, readVa})) == 1);
        CHECK(readA(readVa) == "abc");
    }

    // CreateFileMappingW on a zero-byte file reports ERROR_FILE_INVALID.
    {
        putW(p, L"\\Temp\\wcecl_zero_file_map_test.txt");
        const U hZero = api(168, {p, GENERIC_READ | GENERIC_WRITE, 0u, 0u, CREATE_ALWAYS,
                                  FILE_ATTRIBUTE_NORMAL, 0u});
        CHECK(hZero != 0u && hZero != UINT32_MAX);
        CHECK(api(548, {hZero, 0u, PAGE_READWRITE, 0u, 0u, 0u}) == 0u);
        CHECK(cpu.LastError() == ERROR_FILE_INVALID);
        CHECK(api(553, {hZero}) == 1u);
        CHECK(api(165, {p}) == 1u);
    }

    CHECK(loader.UnimplSummary().empty());
    std::printf("PASS\n");
    return 0;
}
