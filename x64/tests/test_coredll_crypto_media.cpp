#include "minimal_hle.h"
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <windows.h>
#include <mmsystem.h>
#include <mmreg.h>
#include <msacm.h>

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
    const U base = mem.Allocate(0x10000, kRead | kWrite | kExec);
    CHECK(base);
    cpu.SetTlsBase(base + 4096);
    cpu.Regs()[13] = base + 0x10000;

    auto write = [&](U addr, const auto &value) { CHECK(mem.WriteBytes(addr, &value, sizeof value)); };
    auto read = [&](U addr) {
        U v{};
        CHECK(mem.ReadBytes(addr, &v, 4));
        return v;
    };
    auto api = [&](U ordinal, std::vector<U> args) {
        const auto va = loader.GetProcAddress(GuestLoader::kCore, ordinal);
        U value{};
        CHECK(va && cpu.CallGuest(va, args, &value) == StopReason::ReturnSentinel);
        return value;
    };

    const U p = base + 512, q = p + 256, r = q + 256;

    // Every export from the COREDLL crypto/media manifest must be registered.
    static constexpr U kExports[] = {
        131, 132, 133, 134, 138, 141, 142, 144, 145, 147, 148, 149, 150, 151, 152, 153, 154,
        401, 402, 403, 404, 405, 406, 407, 408, 409, 410, 411, 412, 413,
        414, 415, 416, 417, 418, 419, 420, 421, 422, 423, 424, 425, 426, 427, 428, 429, 430, 431, 432, 433,
        434, 435, 436, 437, 438, 439, 440, 441, 442, 443,
        1589, 1590, 1591, 1592, 1593, 1594, 1595, 1596, 1597, 1598,
        1599, 1600, 1789, 1790, 1791, 1792, 1793, 1794
    };
    for (const U ordinal : kExports)
        CHECK(loader.GetProcAddress(GuestLoader::kCore, ordinal) != 0);

    // WinCE A_SHA* SHA-1 digest of "abc".
    unsigned char shaCtx[92]{};
    write(p, shaCtx);
    const char abc[] = "abc";
    CHECK(mem.WriteBytes(q, abc, 3));
    api(1789, {p});
    api(1790, {p, q, 3});
    api(1791, {p, r});
    static constexpr BYTE kSha1Abc[20] = {
        0xa9, 0x99, 0x3e, 0x36, 0x47, 0x06, 0x81, 0x6a, 0xba, 0x3e,
        0x25, 0x71, 0x78, 0x50, 0xc2, 0x6c, 0x9c, 0xd0, 0xd8, 0x9d
    };
    BYTE shaDigest[20]{};
    CHECK(mem.ReadBytes(r, shaDigest, sizeof shaDigest));
    CHECK(std::memcmp(shaDigest, kSha1Abc, sizeof kSha1Abc) == 0);

    // Same digest when fed in multiple chunks.
    api(1789, {p});
    api(1790, {p, q, 1});
    api(1790, {p, q + 1, 2});
    api(1791, {p, r});
    CHECK(mem.ReadBytes(r, shaDigest, sizeof shaDigest));
    CHECK(std::memcmp(shaDigest, kSha1Abc, sizeof kSha1Abc) == 0);

    // WinCE MD5* digest of "abc" (stored in the trailing digest field).
    unsigned char md5Ctx[104]{};
    write(p, md5Ctx);
    api(1792, {p});
    api(1793, {p, q, 3});
    api(1794, {p});
    static constexpr BYTE kMd5Abc[16] = {
        0x90, 0x01, 0x50, 0x98, 0x3c, 0xd2, 0x4f, 0xb0,
        0xd6, 0x96, 0x3f, 0x7d, 0x28, 0xe1, 0x7f, 0x72
    };
    BYTE md5Digest[16]{};
    CHECK(mem.ReadBytes(p + 88, md5Digest, sizeof md5Digest));
    CHECK(std::memcmp(md5Digest, kMd5Abc, sizeof kMd5Abc) == 0);

    // ACM version and basic global metric.
    const U version = api(442, {});
    CHECK(version != 0 && (version >> 24) >= 4);
    write(q, 0xFFFFFFFFu);
    CHECK(api(443, {0, ACM_METRIC_COUNT_DRIVERS, q}) == MMSYSERR_NOERROR);
    CHECK(read(q) != 0xFFFFFFFFu);
    CHECK(api(443, {0, ACM_METRIC_COUNT_CODECS, q}) == MMSYSERR_NOERROR);

    // Wave input device-independent queries and invalid-handle behavior.
    CHECK(api(400, {}) == waveInGetNumDevs());
    wchar_t error[128]{};
    CHECK(api(402, {WAVERR_BADFORMAT, q, 128}) == MMSYSERR_NOERROR);
    CHECK(mem.ReadBytes(q, error, sizeof error) && error[0] != 0);
    CHECK(api(403, {0x1234}) == MMSYSERR_INVALHANDLE);
    CHECK(api(413, {0, 0, 0, 0, 0, 0}) == MMSYSERR_NODRIVER);
    CHECK(api(1594, {}) == mixerGetNumDevs());

    // Guest-minted CryptoAPI handles are rejected cleanly.
    write(q, U(0x73000001));
    CHECK(!api(131, {read(q), 0, 0, 0}));

    CHECK(loader.UnimplSummary().empty());
    return 0;
}
