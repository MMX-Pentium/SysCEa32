#include "minimal_hle.h"
#include <winsock2.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

namespace wcecl {
bool CeShellNetExtSelfTest();
}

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
    CHECK(wcecl::CeShellNetExtSelfTest());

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

    const U ceshell = loader.FindModule(L"ceshell.dll");
    const U ws2 = loader.FindModule(L"ws2.dll");
    const U winsock = loader.FindModule(L"winsock.dll");
    CHECK(ceshell && ws2 && winsock);

    auto run = [&](U entry, std::vector<U> args) {
        CHECK(entry != 0);
        U lo{}, hi{};
        CHECK(cpu.CallGuest(entry, args, &lo, &hi) == StopReason::ReturnSentinel);
        return lo;
    };
    auto callName = [&](U mod, const char* name, std::vector<U> args) {
        const U nameVa = base + 0xF000;
        CHECK(mem.WriteBytes(nameVa, name, std::strlen(name) + 1));
        return run(loader.GetProcAddressA(mod, nameVa), std::move(args));
    };
    auto putW = [&](U va, const std::wstring& s) {
        CHECK(mem.WriteBytes(va, s.c_str(), (s.size() + 1) * sizeof(wchar_t)));
    };
    auto getW = [&](U va) {
        std::wstring out;
        for (size_t i = 0; i < 260; ++i) {
            wchar_t ch{};
            CHECK(mem.ReadBytes(va + U(i * 2), &ch, 2));
            if (!ch) break;
            out.push_back(ch);
        }
        return out;
    };

    // 1. ceshell.dll guest-CPU checks
    const U p1 = base + 0x2000;
    const U p2 = base + 0x2400;
    putW(p1, L"\\Windows\\\\Sub\\\\note.txt");
    (void)callName(ceshell, "PathCompactSlashes", {p1});
    CHECK(getW(p1) == L"\\Windows\\Sub\\note.txt");

    U extVa = callName(ceshell, "PathFindExtension", {p1});
    CHECK(extVa >= p1 && getW(extVa) == L".txt");

    putW(p2, L"*.txt");
    CHECK(callName(ceshell, "PathMatchSpec", {p1, p2}) == 1);

    CHECK(callName(ceshell, "PathRemoveFileSpec", {p1}) == 1);
    CHECK(getW(p1) == L"\\Windows\\Sub");

    // 2. ws2.dll shared socket table across hle_net_sys_ext + hle_ceshell_net_ext
    const U wsaBuf = base + 0x3000;
    CHECK(callName(ws2, "WSAStartup", {0x0202, wsaBuf}) == 0);

    // socket() (hle_net_sys_ext) -> WSAEventSelect() (hle_ceshell_net_ext) -> closesocket()
    const U s1 = callName(ws2, "socket", {AF_INET, SOCK_DGRAM, IPPROTO_UDP});
    CHECK(s1 != 0 && s1 != UINT32_MAX);
    const U ev = callName(ws2, "WSACreateEvent", {});
    CHECK(ev != 0);
    CHECK(callName(ws2, "WSAEventSelect", {s1, ev, FD_READ}) == 0);
    const U neBuf = base + 0x3400;
    CHECK(callName(ws2, "WSAEnumNetworkEvents", {s1, ev, neBuf}) == 0);
    CHECK(callName(ws2, "WSACloseEvent", {ev}) == 1);
    CHECK(callName(ws2, "closesocket", {s1}) == 0);

    // WSASocketW() (hle_ceshell_net_ext) -> WSAHtonl() + closesocket() (hle_net_sys_ext)
    const U s2 = callName(ws2, "WSASocketW", {AF_INET, SOCK_DGRAM, IPPROTO_UDP, 0, 0, 0});
    CHECK(s2 != 0 && s2 != UINT32_MAX);
    const U outNet = base + 0x3800;
    CHECK(callName(ws2, "WSAHtonl", {s2, 0x12345678u, outNet}) == 0);
    U netVal{};
    CHECK(mem.ReadBytes(outNet, &netVal, 4));
    CHECK(netVal == ::htonl(0x12345678u));
    CHECK(callName(ws2, "closesocket", {s2}) == 0);

    CHECK(callName(ws2, "WSACleanup", {}) == 0);
    CHECK(loader.UnimplSummary().empty());

    std::printf("ceshell, ws2/winsock, toolhelp exports: OK\n");
    return 0;
}
