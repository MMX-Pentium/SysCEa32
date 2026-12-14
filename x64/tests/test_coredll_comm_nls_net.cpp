#include "minimal_hle.h"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cwchar>
#include <vector>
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
    auto& mem = hle.Memory();
    auto& loader = hle.Loader();
    loader.EnableTrace();
    GuestCpu cpu(mem);
    loader.Bind(cpu);

    const U base = mem.Allocate(0x20000, kRead | kWrite | kExec);
    CHECK(base);
    cpu.SetTlsBase(base + 8192);
    cpu.Regs()[13] = base + 0x20000;

    auto write = [&](U addr, const auto& value) { CHECK(mem.WriteBytes(addr, &value, sizeof value)); };
    auto read32 = [&](U addr) {
        U value{};
        CHECK(mem.ReadBytes(addr, &value, 4));
        return value;
    };
    auto read16 = [&](U addr) {
        uint16_t value{};
        CHECK(mem.ReadBytes(addr, &value, 2));
        return value;
    };
    auto api = [&](U ordinal, std::vector<U> args) {
        const U va = loader.GetProcAddress(GuestLoader::kCore, ordinal);
        U value{};
        CHECK(va && cpu.CallGuest(va, args, &value) == StopReason::ReturnSentinel);
        return value;
    };

    const U p = base + 512;
    const U q = p + 256;
    const U r = q + 256;
    const U cb = base + 64;
    const U counter = p + 128;

    // -----------------------------------------------------------------------
    // NLS / CodePage
    // -----------------------------------------------------------------------
    CHECK(api(185, {1252}) == TRUE);
    CHECK(api(185, {0}) == FALSE);
    CHECK(api(191, {0x81}) == U(::IsDBCSLeadByte(0x81)));
    CHECK(api(192, {932, 0x81}) == U(::IsDBCSLeadByteEx(932, 0x81)));
    CHECK(api(192, {932, 0x81}) == TRUE);
    CHECK(api(192, {1252, 0x81}) == FALSE);

    write(p, L"a1");
    CHECK(api(216, {CT_CTYPE1, p, 2, q}) == 2);
    CHECK((read16(q) & (C1_ALPHA | C1_LOWER)) == (C1_ALPHA | C1_LOWER));
    CHECK((read16(q + 2) & C1_DIGIT) == C1_DIGIT);
    write(q, 0u);
    CHECK(api(217, {0x409, CT_CTYPE1, p, 2, q}) == 2);
    CHECK((read16(q) & (C1_ALPHA | C1_LOWER)) == (C1_ALPHA | C1_LOWER));

    const wchar_t ligature[] = L"\uFB01";
    write(p, ligature);
    wchar_t reference[32]{};
    const int hostFolded = ::FoldStringW(MAP_EXPAND_LIGATURES, ligature, -1, reference, 32);
    CHECK(hostFolded > 0);
    CHECK(api(218, {U(MAP_EXPAND_LIGATURES), p, U(-1), r, 32}) == U(hostFolded));
    wchar_t folded[32]{};
    CHECK(mem.ReadBytes(r, folded, sizeof folded));
    CHECK(!std::wcsncmp(folded, reference, static_cast<size_t>(hostFolded)));

    CHECK(api(1795, {0x409}) == TRUE);

    // ARM callback: ldr r1,[pc,#16]; ldr r2,[r1]; add r2,#1; str r2,[r1];
    //              mov r0,#1; bx lr; .word counter
    const U callbackCode[6] = {0xe59f1010u, 0xe5912000u, 0xe2822001u,
                               0xe5812000u, 0xe3a00001u, 0xe12fff1eu};
    write(cb, callbackCode);
    write(cb + 24, counter);

    write(counter, 0u);
    CHECK(api(220, {cb, CP_INSTALLED}) == TRUE);
    CHECK(read32(counter) > 0);

    write(counter, 0u);
    CHECK(api(207, {cb, 0x409, 0}) == TRUE);
    CHECK(read32(counter) > 0);
    write(counter, 0u);
    CHECK(api(207, {cb, LOCALE_USER_DEFAULT, 0}) == TRUE);
    CHECK(read32(counter) > 0);

    write(counter, 0u);
    CHECK(api(206, {cb, 0x409, U(CAL_GREGORIAN), U(CAL_SMONTHNAME1)}) == TRUE);
    CHECK(read32(counter) > 0);

    write(counter, 0u);
    CHECK(api(1320, {cb, 0, 0x1234}) == TRUE);
    CHECK(read32(counter) > 0);

    // -----------------------------------------------------------------------
    // Comm error paths (no serial port can be opened offline)
    // -----------------------------------------------------------------------
    const U badHandle = 0x7FFF1234u;
    write(q, 0xDEADBEEFu);
    CHECK(api(108, {badHandle, q, r}) == FALSE);
    CHECK(cpu.LastError() == ERROR_INVALID_HANDLE);
    CHECK(api(113, {badHandle, p}) == FALSE);
    CHECK(cpu.LastError() == ERROR_INVALID_HANDLE);
    CHECK(api(110, {badHandle, q}) == FALSE);
    CHECK(api(117, {badHandle, 0}) == FALSE);
    CHECK(api(120, {badHandle, 256, 256}) == FALSE);

    // -----------------------------------------------------------------------
    // RAS (offline: the dial attempt is refused, no modem stack)
    // -----------------------------------------------------------------------
    write(p, 0x24u);
    write(q, 0u);
    CHECK(api(342, {0, 0, p, 0, 0, q}) != ERROR_SUCCESS);
    CHECK(read32(q) == 0);
    CHECK(api(343, {0}) == ERROR_INVALID_HANDLE);
    CHECK(api(344, {0}) == ERROR_INVALID_HANDLE);

    // -----------------------------------------------------------------------
    // WNet (offline: unmapped drive / invalid enumeration)
    // -----------------------------------------------------------------------
    write(p, L"Z:");
    write(q, 64u);
    const U connected = api(449, {p, r, q});
    CHECK(connected == ERROR_SUCCESS || connected == ERROR_NOT_CONNECTED ||
          connected == ERROR_CONNECTION_UNAVAIL || connected == ERROR_NOT_SUPPORTED);
    const U cancelled = api(445, {p, 0, 0});
    CHECK(cancelled == ERROR_SUCCESS || cancelled == ERROR_NOT_CONNECTED ||
          cancelled == ERROR_CONNECTION_UNAVAIL || cancelled == ERROR_NOT_SUPPORTED);
    CHECK(api(453, {0x12345678u}) == ERROR_INVALID_HANDLE);

    CHECK(loader.UnimplSummary().empty());
    return 0;
}
