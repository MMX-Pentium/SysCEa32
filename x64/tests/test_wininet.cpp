#include "minimal_hle.h"
#include <windows.h>
#include <wininet.h>
#include <cstdio>
#include <cstdlib>
#include <cstdint>
#include <cstring>
#include <string>
#include <utility>
#include <vector>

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

    const U wininet = loader.FindModule(L"wininet.dll");
    CHECK(wininet != 0);
    for (U ord = 112; ord <= 278; ++ord) CHECK(loader.GetProcAddress(wininet, ord) != 0);

    auto run = [&](U entry, std::vector<U> args) {
        CHECK(entry != 0);
        U lo{}, hi{};
        CHECK(cpu.CallGuest(entry, args, &lo, &hi) == StopReason::ReturnSentinel);
        return lo | (uint64_t(hi) << 32);
    };
    const U scratch = base + 0xF000;
    auto wapi = [&](const char* name, std::vector<U> args) -> U {
        CHECK(mem.WriteBytes(scratch, name, std::strlen(name) + 1));
        const U entry = loader.GetProcAddressA(wininet, scratch);
        CHECK(entry != 0);
        return U(run(entry, std::move(args)));
    };
    auto write32 = [&](U addr, U value) { CHECK(mem.WriteBytes(addr, &value, 4)); };
    auto read32 = [&](U addr) {
        U value{};
        CHECK(mem.ReadBytes(addr, &value, 4));
        return value;
    };
    auto writeW = [&](U addr, const std::wstring& text) {
        CHECK(mem.WriteBytes(addr, text.c_str(), (text.size() + 1) * sizeof(wchar_t)));
    };
    auto readW = [&](U addr) {
        std::wstring text;
        for (U i = 0; i < 1024; ++i) {
            wchar_t ch = 0;
            CHECK(mem.ReadBytes(addr + i * 2, &ch, sizeof(ch)));
            if (!ch) break;
            text.push_back(ch);
        }
        return text;
    };

    CHECK(loader.GetProcAddress(wininet, 217) != 0);
    CHECK(loader.GetProcAddress(wininet, 194) != 0);
    CHECK(loader.GetProcAddress(wininet, 196) != 0);
    CHECK(loader.GetProcAddress(wininet, 187) != 0);
    CHECK(loader.GetProcAddress(wininet, 240) != 0);

    const U agent = base + 0x1000;
    writeW(agent, L"WinInetTest");
    const U handle = wapi("InternetOpenW", {agent, 0, 0, 0, 0});
    CHECK(handle != 0);
    CHECK(wapi("InternetCloseHandle", {handle}) == 1);

    const U url = base + 0x2000;
    const U comp = base + 0x3000;
    const U out = base + 0x4000;
    const U lenAddr = base + 0x5000;
    const U timeBuf = base + 0x5100;
    const U stAddr = base + 0x5400;
    const U stOut = base + 0x5480;
    const U flagsAddr = base + 0x5600;
    const U s1 = base + 0x6000;
    const U s2 = base + 0x6200;
    const U s3 = base + 0x6400;
    const U rel = base + 0x6600;

    writeW(url, L"http://example.com:8080/path/file?x=1");
    U zeros[16] = {};
    CHECK(mem.WriteBytes(comp, zeros, sizeof(zeros)));
    write32(comp, 60);
    write32(comp + 8, 0xFFFFFFFFu);
    write32(comp + 20, 0xFFFFFFFFu);
    write32(comp + 32, 0xFFFFFFFFu);
    write32(comp + 40, 0xFFFFFFFFu);
    write32(comp + 48, 0xFFFFFFFFu);
    write32(comp + 56, 0xFFFFFFFFu);
    CHECK(wapi("InternetCrackUrlW", {url, 0, 0, comp}) == 1);
    CHECK(read32(comp + 12) == U(INTERNET_SCHEME_HTTP));
    CHECK(read32(comp + 24) == 8080);
    const U hostPtr = read32(comp + 16);
    CHECK(hostPtr != 0);
    CHECK(read32(comp + 20) == 11);
    CHECK(readW(hostPtr).substr(0, 11) == L"example.com");
    const U schemePtr = read32(comp + 4);
    CHECK(schemePtr != 0 && read32(comp + 8) == 4 && readW(schemePtr).substr(0, 4) == L"http");

    writeW(s1, L"http");
    writeW(s2, L"example.com");
    writeW(s3, L"/dir/test");
    CHECK(mem.WriteBytes(comp, zeros, sizeof(zeros)));
    write32(comp, 60);
    write32(comp + 4, s1);
    write32(comp + 8, 4);
    write32(comp + 12, U(INTERNET_SCHEME_HTTP));
    write32(comp + 16, s2);
    write32(comp + 20, 11);
    write32(comp + 24, 8080);
    write32(comp + 44, s3);
    write32(comp + 48, 9);
    write32(lenAddr, 512);
    CHECK(wapi("InternetCreateUrlW", {comp, 0, out, lenAddr}) == 1);
    const std::wstring created = readW(out);
    CHECK(created.rfind(L"http://", 0) == 0);
    CHECK(created.find(L"example.com") != std::wstring::npos);
    CHECK(created.find(L"/dir/test") != std::wstring::npos);

    writeW(out, L"SENTINEL");
    write32(lenAddr, 0);
    CHECK(wapi("InternetCreateUrlW", {comp, 0, out, lenAddr}) == 0);
    CHECK(cpu.LastError() == ERROR_INSUFFICIENT_BUFFER);
    const U requiredUrlBytes = read32(lenAddr);
    CHECK(requiredUrlBytes > 0);
    CHECK(readW(out) == L"SENTINEL");
    write32(lenAddr, requiredUrlBytes);
    CHECK(wapi("InternetCreateUrlW", {comp, 0, out, lenAddr}) == 1);
    CHECK(readW(out).find(L"/dir/test") != std::wstring::npos);

    writeW(url, L"http://example.com/a b");
    write32(lenAddr, 512);
    CHECK(wapi("InternetCanonicalizeUrlW", {url, out, lenAddr, 0}) == 1);
    const std::wstring canonical = readW(out);
    CHECK(canonical.rfind(L"http://", 0) == 0);
    CHECK(canonical.find(L"example.com") != std::wstring::npos);
    CHECK(canonical.find(L" ") == std::wstring::npos);

    writeW(url, L"http://example.com/dir/page.html");
    writeW(rel, L"other.html");
    write32(lenAddr, 512);
    CHECK(wapi("InternetCombineUrlW", {url, rel, out, lenAddr, 0}) == 1);
    const std::wstring combined = readW(out);
    CHECK(combined.find(L"/dir/other.html") != std::wstring::npos);

    SYSTEMTIME st{};
    st.wYear = 2024;
    st.wMonth = 1;
    st.wDayOfWeek = 1;
    st.wDay = 1;
    st.wHour = 12;
    st.wMinute = 30;
    st.wSecond = 0;
    st.wMilliseconds = 0;
    CHECK(mem.WriteBytes(stAddr, &st, sizeof(st)));
    CHECK(wapi("InternetTimeFromSystemTimeW", {stAddr, 0, timeBuf, 128}) == 1);
    const std::wstring rfc = readW(timeBuf);
    CHECK(rfc.rfind(L"Mon, 01 Jan 2024 12:30:00", 0) == 0);
    CHECK(wapi("InternetTimeToSystemTimeW", {timeBuf, stOut, 0}) == 1);
    SYSTEMTIME back{};
    CHECK(mem.ReadBytes(stOut, &back, sizeof(back)));
    CHECK(back.wYear == 2024 && back.wMonth == 1 && back.wDay == 1);
    CHECK(back.wHour == 12 && back.wMinute == 30 && back.wSecond == 0);

    write32(flagsAddr, 0x12345678u);
    const U connected = wapi("InternetGetConnectedState", {flagsAddr, 0});
    CHECK(connected == 0 || connected == 1);
    if (connected) CHECK(read32(flagsAddr) != 0x12345678u);

    const U server = base + 0x7000;
    const U verb = base + 0x7100;
    const U object = base + 0x7200;
    const U accept1 = base + 0x7300;
    const U accept2 = base + 0x7340;
    const U accept3 = base + 0x7380;
    const U accept4 = base + 0x73C0;
    const U acceptList = base + 0x7400;
    writeW(server, L"127.0.0.1");
    writeW(verb, L"GET");
    writeW(object, L"/index.html");
    writeW(accept1, L"text/html");
    writeW(accept2, L"application/json");
    writeW(accept3, L"text/plain");
    writeW(accept4, L"*/*");
    write32(acceptList + 0, accept1);
    write32(acceptList + 4, accept2);
    write32(acceptList + 8, accept3);
    write32(acceptList + 12, accept4);
    write32(acceptList + 16, 0);

    const U internet = wapi("InternetOpenW", {agent, INTERNET_OPEN_TYPE_DIRECT, 0, 0, 0});
    CHECK(internet != 0);
    const U connect = wapi("InternetConnectW",
                           {internet, server, 80, 0, 0, INTERNET_SERVICE_HTTP, 0, 0});
    CHECK(connect != 0);
    const U request = wapi("HttpOpenRequestW",
                           {connect, verb, object, 0, 0, acceptList, 0, 0});
    CHECK(request != 0);
    CHECK(wapi("InternetCloseHandle", {request}) == 1);
    CHECK(wapi("InternetCloseHandle", {connect}) == 1);
    CHECK(wapi("InternetCloseHandle", {internet}) == 1);

    CHECK(loader.UnimplSummary().empty());
    std::puts("test_wininet: PASS");
    return 0;
}
