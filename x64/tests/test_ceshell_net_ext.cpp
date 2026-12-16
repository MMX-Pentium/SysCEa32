#include "minimal_hle.h"
#include <winsock2.h>
#include <windows.h>
#include <shellapi.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <sstream>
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
    auto read32 = [&](U va) {
        U value{};
        CHECK(mem.ReadBytes(va, &value, 4));
        return value;
    };
    auto write32 = [&](U va, U value) { CHECK(mem.WriteBytes(va, &value, 4)); };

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

    // SHFileOperationW: directory copy, FOF_MULTIDESTFILES, recursive delete.
    {
        namespace fs = std::filesystem;
        const fs::path root = fs::temp_directory_path() /
            (L"wcecl_test_ceshell_" + std::to_wstring(GetCurrentProcessId()));
        std::error_code ec;
        fs::remove_all(root, ec);
        ec.clear();
        const fs::path copySrc = root / L"copy_src";
        const fs::path copyDst = root / L"copy_dst";
        fs::create_directories(copySrc, ec);
        CHECK(!ec);
        fs::create_directories(copyDst, ec);
        CHECK(!ec);
        const fs::path sourceFile = copySrc / L"note.txt";
        {
            std::ofstream out(sourceFile, std::ios::binary);
            out << "copy-me";
            CHECK(out.good());
        }

        struct ShFileOp32 {
            U hwnd, wFunc, pFrom, pTo;
            WORD flags, pad;
            int aborted;
            U mappings, title;
        };
        static_assert(sizeof(ShFileOp32) == 32);
        const U opVa = base + 0x7000;
        const U fromVa = base + 0x7200;
        const U toVa = base + 0x8400;
        auto putList = [&](U va, const std::vector<std::wstring>& items) {
            for (const auto& item : items) {
                const U bytes = U((item.size() + 1) * sizeof(wchar_t));
                CHECK(mem.WriteBytes(va, item.c_str(), bytes));
                va += bytes;
            }
            const wchar_t zero = 0;
            CHECK(mem.WriteBytes(va, &zero, sizeof(zero)));
        };
        auto fileOp = [&](U function, const std::vector<std::wstring>& from,
                          const std::vector<std::wstring>& to, WORD flags) {
            ShFileOp32 op{};
            op.wFunc = function;
            op.flags = flags;
            op.pFrom = fromVa;
            op.pTo = to.empty() ? U(0) : toVa;
            putList(fromVa, from);
            if (!to.empty()) putList(toVa, to);
            CHECK(mem.WriteBytes(opVa, &op, sizeof(op)));
            return callName(ceshell, "SHFileOperationW", {opVa});
        };

        CHECK(fileOp(U(FO_COPY), {sourceFile.wstring()}, {copyDst.wstring()}, 0) == 0);
        {
            std::ifstream in(copyDst / L"note.txt", std::ios::binary);
            std::stringstream ss;
            ss << in.rdbuf();
            CHECK(ss.str() == "copy-me");
        }

        const fs::path multiSrc1 = root / L"multi1.txt";
        const fs::path multiSrc2 = root / L"multi2.txt";
        const fs::path multiDst1 = root / L"out1.txt";
        const fs::path multiDst2 = root / L"out2.txt";
        {
            std::ofstream out(multiSrc1, std::ios::binary);
            out << "alpha";
        }
        {
            std::ofstream out(multiSrc2, std::ios::binary);
            out << "beta";
        }
        {
            std::ofstream out(multiDst1, std::ios::binary);
            out << "stale";
        }
        CHECK(fileOp(U(FO_COPY), {multiSrc1.wstring(), multiSrc2.wstring()},
                     {multiDst1.wstring(), multiDst2.wstring()},
                     WORD(FOF_MULTIDESTFILES)) == 0);
        {
            std::ifstream in1(multiDst1, std::ios::binary);
            std::stringstream s1;
            s1 << in1.rdbuf();
            CHECK(s1.str() == "alpha");
            std::ifstream in2(multiDst2, std::ios::binary);
            std::stringstream s2;
            s2 << in2.rdbuf();
            CHECK(s2.str() == "beta");
        }

        const fs::path delRoot = root / L"delete_tree";
        fs::create_directories(delRoot / L"nested" / L"deeper", ec);
        CHECK(!ec);
        {
            std::ofstream out(delRoot / L"top.txt", std::ios::binary);
            out << "top";
        }
        {
            std::ofstream out(delRoot / L"nested" / L"mid.txt", std::ios::binary);
            out << "mid";
        }
        {
            std::ofstream out(delRoot / L"nested" / L"deeper" / L"leaf.txt", std::ios::binary);
            out << "leaf";
        }
        CHECK(fileOp(U(FO_DELETE), {delRoot.wstring()}, {}, WORD(FOF_NOCONFIRMATION)) == 0);
        CHECK(!fs::exists(delRoot));
        fs::remove_all(root, ec);
    }

    // SHRegQuerySZEx: ERROR_MORE_DATA must report the required byte count.
    {
        const std::wstring keySub = std::wstring(L"Software\\WCECLTest_SHRegQuerySZEx_") +
                                    std::to_wstring(GetCurrentProcessId());
        HKEY key = nullptr;
        DWORD disposition = 0;
        CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, keySub.c_str(), 0, nullptr, 0, KEY_ALL_ACCESS,
                              nullptr, &key, &disposition) == ERROR_SUCCESS);
        const wchar_t probe[] = L"Probe";
        CHECK(RegSetValueExW(key, L"ProbeValue", 0, REG_SZ,
                             reinterpret_cast<const BYTE*>(probe),
                             static_cast<DWORD>(sizeof(probe))) == ERROR_SUCCESS);
        RegCloseKey(key);

        constexpr U kHkeyCurrentUser = 0x80000001u;
        const U subVa = base + 0xA000;
        const U valVa = base + 0xA400;
        const U outVa = base + 0xA800;
        const U bytesVa = base + 0xAC00;
        putW(subVa, keySub);
        putW(valVa, L"ProbeValue");
        write32(bytesVa, 1);
        write32(outVa, 0xA5A5A5A5u);
        const U rc = callName(ceshell, "SHRegQuerySZEx",
                              {kHkeyCurrentUser, subVa, valVa, outVa, bytesVa});
        CHECK(rc == U(ERROR_MORE_DATA));
        CHECK(read32(bytesVa) > 1);
        CHECK(read32(outVa) == 0xA5A5A5A5u);

        CHECK(RegOpenKeyExW(HKEY_CURRENT_USER, keySub.c_str(), 0, KEY_ALL_ACCESS, &key) ==
              ERROR_SUCCESS);
        CHECK(RegDeleteValueW(key, L"ProbeValue") == ERROR_SUCCESS);
        RegCloseKey(key);
        CHECK(RegDeleteKeyW(HKEY_CURRENT_USER, keySub.c_str()) == ERROR_SUCCESS);
    }

    // 2. ws2.dll shared socket table across hle_net_sys_ext + hle_ceshell_net_ext
    const U wsaBuf = base + 0x3000;
    CHECK(callName(ws2, "WSAStartup", {0x0202, wsaBuf}) == 0);

    // WSAEnumNameSpaceProvidersW: wide identifier pointers at offset 28 of each 32-byte entry.
    {
        const U lenVa = base + 0x4000;
        write32(lenVa, 0);
        CHECK(int32_t(callName(ws2, "WSAEnumNameSpaceProvidersW", {lenVa, 0})) == SOCKET_ERROR);
        CHECK(cpu.LastError() == U(WSAENOBUFS));
        const U required = read32(lenVa);
        CHECK(required > 0);
        const U nsBuf = hle.Heap().Alloc(required);
        CHECK(nsBuf != 0);
        write32(lenVa, required);
        const U countRaw = callName(ws2, "WSAEnumNameSpaceProvidersW", {lenVa, nsBuf});
        CHECK(int32_t(countRaw) > 0);
        const int count = int32_t(countRaw);
        const U reported = read32(lenVa);
        CHECK(reported >= required);
        for (int i = 0; i < count; ++i) {
            const U idVa = read32(nsBuf + U(i * 32 + 28));
            CHECK(idVa >= nsBuf + U(count * 32));
            CHECK(idVa < nsBuf + reported);
            CHECK(!getW(idVa).empty());
        }
        CHECK(hle.Heap().Free(nsBuf));
    }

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
