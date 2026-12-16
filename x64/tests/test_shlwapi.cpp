#include "minimal_hle.h"
#include "wce_vfs_x64.h"
#include "x64_exports_table.h"
#include <windows.h>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cwchar>
#include <string>
#include <vector>

using namespace wcecl;
using U = uint32_t;
using Words = std::vector<U>;

struct TestParsedUrl {
    U cbSize;
    U pszProtocol;
    U cchProtocol;
    U pszSuffix;
    U cchSuffix;
    U nScheme;
};
static_assert(sizeof(TestParsedUrl) == 24);
static_assert(offsetof(TestParsedUrl, cbSize) == 0);
static_assert(offsetof(TestParsedUrl, pszProtocol) == 4);
static_assert(offsetof(TestParsedUrl, cchProtocol) == 8);
static_assert(offsetof(TestParsedUrl, pszSuffix) == 12);
static_assert(offsetof(TestParsedUrl, cchSuffix) == 16);
static_assert(offsetof(TestParsedUrl, nScheme) == 20);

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
    loader.EnableTrace();
    const U base = mem.Allocate(0x20000, kRead | kWrite | kExec);
    CHECK(base);
    cpu.SetTlsBase(base + 4096);
    cpu.Regs()[13] = base + 0x20000;
    const U shl = loader.FindModule(L"shlwapi.dll");
    CHECK(shl);

    auto write = [&](U p, const auto& v) { CHECK(mem.WriteBytes(p, &v, sizeof v)); };
    auto writeW = [&](U p, const wchar_t* s) {
        CHECK(mem.WriteBytes(p, s, (std::wcslen(s) + 1) * sizeof(wchar_t)));
    };
    auto writeA = [&](U p, const char* s) { CHECK(mem.WriteBytes(p, s, std::strlen(s) + 1)); };
    auto readW = [&](U p) { return ReadWide(mem, p); };
    auto readU = [&](U p) {
        U v{};
        CHECK(mem.ReadBytes(p, &v, 4));
        return v;
    };
    auto readA = [&](U p) {
        std::string s;
        for (U i = 0; i < 255; ++i) {
            char ch{};
            if (!mem.ReadBytes(p + i, &ch, 1) || !ch) break;
            s += ch;
        }
        return s;
    };
    auto call = [&](U entry, const Words& args) {
        CHECK(entry);
        U result{};
        CHECK(cpu.CallGuest(entry, args, &result) == StopReason::ReturnSentinel);
        return result;
    };
    auto api = [&](U ord, const Words& args) { return call(loader.GetProcAddress(shl, ord), args); };

    U checked = 0;
    for (const auto& dll : generated::kVirtualDlls) {
        if (dll.base_va != shl) continue;
        CHECK(dll.export_count == 172);
        for (U i = 0; i < dll.export_count; ++i) {
            const auto& desc = generated::kVirtualExports[dll.export_offset + i];
            writeA(base + 0x1F000, desc.name);
            U entry = loader.GetProcAddressA(shl, base + 0x1F000);
            CHECK(entry && !(entry & 1));
            if (desc.ordinal) CHECK(entry == loader.GetProcAddress(shl, desc.ordinal));
            ++checked;
        }
    }
    CHECK(checked == 172);

    const U w1 = base + 0x2000, w2 = base + 0x2200, w3 = base + 0x2400, w4 = base + 0x2600;
    const U a1 = base + 0x2800, a2 = base + 0x2A00, a3 = base + 0x2C00;
    const U aux = base + 0x3000;

    writeW(w1, L"Hello");
    writeW(w2, L"World");
    CHECK(api(61, {w1, w2}) == w1);                       // StrCatW
    CHECK(readW(w1) == L"HelloWorld");
    CHECK(api(72, {w3, w1}) == w3);                       // StrCpyW
    CHECK(readW(w3) == L"HelloWorld");
    CHECK(api(71, {w4, w1, 6}) == w4);                    // StrCpyNW
    CHECK(readW(w4) == L"Hello");
    U p = api(64, {w3, 'W'});
    CHECK(p == w3 + 5 * 2 && readW(p) == L"World");       // StrChrW
    p = api(63, {w3, 'w'});
    CHECK(p == w3 + 5 * 2 && readW(p) == L"World");       // StrChrIW
    p = api(80, {w3, 0, 'l'});
    CHECK(p == w3 + 8 * 2 && readW(p) == L"ld");          // StrRChrW
    writeW(w2, L"World");
    p = api(85, {w3, w2});
    CHECK(p == w3 + 5 * 2);                               // StrStrW
    writeW(w2, L"world");
    p = api(84, {w3, w2});
    CHECK(p == w3 + 5 * 2);                               // StrStrIW
    writeW(w2, L"or");
    p = api(78, {w3, w2});
    CHECK(p == w3 + 4 * 2);                               // StrPBrkW
    writeW(w1, L"abc");
    writeW(w2, L"ABD");
    CHECK(static_cast<int>(api(70, {w1, w2})) > 0);       // StrCmpW
    CHECK(static_cast<int>(api(65, {w1, w2})) < 0);       // StrCmpIW
    writeW(w2, L"abcxyz");
    CHECK(api(69, {w1, w2, 3}) == 0);                     // StrCmpNW
    writeW(w4, L"  hi  ");
    CHECK(api(88, {w4, 0}) == 1 && readW(w4) == L"hi");   // StrTrimW
    writeW(w4, L"0x20");
    CHECK(api(87, {w4}) == 32);                           // StrToIntW
    writeW(w4, L"dup");
    U dup = api(74, {w4});                                // StrDupW
    CHECK(dup && readW(dup) == L"dup" && hle.Heap().Contains(dup));
    CHECK(hle.Heap().Free(dup));
    CHECK(api(33, {'7'}) == 1 && api(33, {'a'}) == 0);    // IsCharDigitW
    writeW(w1, L"num");
    writeW(w3, L"%s=%d");
    CHECK(api(107, {w4, 64, w3, w1, 42}) == 6);           // wnsprintfW
    CHECK(readW(w4) == L"num=42");
    writeA(a1, "num");
    writeA(a2, "%s=%d");
    CHECK(api(106, {a3, 64, a2, a1, 7}) == 5);            // wnsprintfA
    CHECK(readA(a3) == "num=7");

    writeW(w1, L"C:\\dir\\file.txt");
    p = api(14, {w1});                                    // PathFindFileNameW
    CHECK(p && readW(p) == L"file.txt");
    p = api(12, {w1});                                    // PathFindExtensionW
    CHECK(p && readW(p) == L".txt");
    (void)api(25, {w1});                                  // PathRemoveExtensionW
    CHECK(readW(w1) == L"C:\\dir\\file");
    writeW(w1, L"C:\\dir\\file.txt");
    CHECK(api(27, {w1}) == 1);                            // PathRemoveFileSpecW
    CHECK(readW(w1) == L"C:\\dir");
    writeW(w1, L"C:\\dir");
    CHECK(api(3, {w1}) != 0);                             // PathAddBackslashW
    CHECK(readW(w1) == L"C:\\dir\\");
    CHECK(api(23, {w1}) != 0);                            // PathRemoveBackslashW
    CHECK(readW(w1) == L"C:\\dir");
    writeW(w1, L"C:\\dir");
    writeW(w2, L"file.txt");
    CHECK(api(5, {w4, w1, w2}) == w4);                    // PathCombineW
    CHECK(readW(w4) == L"C:\\dir\\file.txt");
    writeW(w1, L"C:\\dir\\..\\file.txt");
    CHECK(api(4, {w4, w1}) == 1);                         // PathCanonicalizeW
    CHECK(readW(w4) == L"C:\\file.txt");
    writeW(w1, L"C:\\file.txt");
    writeW(w2, L".log");
    CHECK(api(28, {w1, w2}) == 1);                        // PathRenameExtensionW
    CHECK(readW(w1) == L"C:\\file.log");
    writeW(w1, L"my file.txt");
    CHECK(api(20, {w1}) == 1);                            // PathQuoteSpacesW
    CHECK(readW(w1) == L"\"my file.txt\"");
    (void)api(35, {w1});                                  // PathUnquoteSpacesW
    CHECK(readW(w1) == L"my file.txt");
    writeW(w1, L"\"C:\\my file.exe\" -arg");
    p = api(16, {w1});                                    // PathGetArgsW
    CHECK(p && readW(p) == L"-arg");
    writeW(w1, L"\\\\server\\share");
    CHECK(api(18, {w1}) == 1);                            // PathIsUNCW
    writeW(w1, L"C:\\dir");
    CHECK(api(18, {w1}) == 0);
    writeW(w1, L"http://example.com");
    CHECK(api(19, {w1}) == 1);                            // PathIsURLW
    writeW(w1, L"C:\\dir");
    CHECK(api(19, {w1}) == 0);
    writeW(w1, L"C:\\this_path_should_not_exist_wcecl_xyz");
    CHECK(api(10, {w1}) == 0);                            // PathFileExistsW

    writeW(w1, L"http://example.com/path");
    write(aux, U(128));
    CHECK(api(92, {w1, w4, aux, 0}) == 0);                // UrlCanonicalizeW
    CHECK(readW(w4) == L"http://example.com/path");
    writeW(w1, L"http://example.com/a/b");
    writeW(w2, L"c");
    write(aux, U(128));
    CHECK(api(94, {w1, w2, w4, aux, 0}) == 0);            // UrlCombineW
    CHECK(readW(w4) == L"http://example.com/a/c");
    writeW(w1, L"http://example.com/a b");
    write(aux, U(64));
    CHECK(api(97, {w1, w4, aux, 0}) == 0);                // UrlEscapeW
    CHECK(readW(w4) == L"http://example.com/a%20b");
    writeW(w1, L"http://example.com/a%20b");
    write(aux, U(64));
    CHECK(api(105, {w1, w4, aux, 0}) == 0);               // UrlUnescapeW
    CHECK(readW(w4) == L"http://example.com/a b");

    // ParseURLA / ParseURLW PARSEDURL offsets and scheme.
    {
        TestParsedUrl parsed{};
        parsed.cbSize = 28;
        writeA(a1, "http://example.com/path");
        write(aux, parsed);
        CHECK(api(1, {a1, aux}) == 0);                    // ParseURLA
        CHECK(readU(aux + 0) == 28);
        CHECK(readU(aux + 4) == a1);
        CHECK(readU(aux + 8) == 4);
        CHECK(readU(aux + 12) == a1 + 5);
        CHECK(readU(aux + 16) == 18);
        CHECK(readU(aux + 20) == 2);                      // URL_SCHEME_HTTP
        writeW(w1, L"http://example.com/path");
        write(aux, parsed);
        CHECK(api(2, {w1, aux}) == 0);                    // ParseURLW
        CHECK(readU(aux + 0) == 28);
        CHECK(readU(aux + 4) == w1);
        CHECK(readU(aux + 8) == 4);
        CHECK(readU(aux + 12) == w1 + 5 * 2);
        CHECK(readU(aux + 16) == 18);
        CHECK(readU(aux + 20) == 2);
        parsed.cbSize = 8;
        write(aux, parsed);
        CHECK(api(2, {w1, aux}) == U(E_INVALIDARG));
    }

    // %p consumes one 32-bit argument and formats eight uppercase hex digits.
    writeW(w3, L"%p:%d");
    CHECK(api(107, {w4, 64, w3, 0x1234ABCDu, 42}) == 11);
    CHECK(readW(w4) == L"1234ABCD:42");
    writeA(a2, "%p:%d");
    CHECK(api(106, {a3, 64, a2, 0x1234ABCDu, 42}) == 11);
    CHECK(readA(a3) == "1234ABCD:42");

    // PathFileExistsA resolves through the VFS.
    {
        const std::wstring hostFile = hle.Vfs().TempDir() + L"\\wcecl_path_exists_a_9381.dat";
        HANDLE file = ::CreateFileW(hostFile.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                                    FILE_ATTRIBUTE_NORMAL, nullptr);
        CHECK(file != INVALID_HANDLE_VALUE);
        ::CloseHandle(file);
        writeA(a1, "\\Temp\\wcecl_path_exists_a_9381.dat");
        CHECK(api(9, {a1}) == 1);
        ::DeleteFileW(hostFile.c_str());
        CHECK(api(9, {a1}) == 0);
    }

    // StrRetToBufW STRRET_OFFSET and truncation status.
    {
        const U strRet = aux;
        const U pidl = aux + 16;
        write(strRet, U(1));
        write(strRet + 4, U(6));
        write(pidl, uint16_t(17));
        writeA(pidl + 6, "offset.txt");
        CHECK(api(81, {strRet, pidl, w4, 64}) == 0);
        CHECK(readW(w4) == L"offset.txt");
        writeW(w4, L"sentinel");
        CHECK(api(81, {strRet, pidl, w4, 5}) ==
              U(HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER)));
        CHECK(readW(w4) == L"offs");
    }

    writeW(aux, L"Software\\WCECL\\TestShlwapi");
    const U subKey = aux;
    writeW(aux + 128, L"TestValue");
    const U valueName = aux + 128;
    writeW(aux + 256, L"hello");
    const U valueData = aux + 256;
    const U typeAddr = aux + 512;
    const U sizeAddr = aux + 516;
    const U dataOut = aux + 1024;
    write(typeAddr, U(0));
    write(sizeAddr, U(0));
    CHECK(api(56, {0x80000001u, subKey, valueName, REG_SZ, valueData, 12}) == ERROR_SUCCESS);
    write(sizeAddr, U(64));
    CHECK(api(50, {0x80000001u, subKey, valueName, typeAddr, dataOut, sizeAddr}) == ERROR_SUCCESS);
    CHECK(readU(typeAddr) == REG_SZ);
    CHECK(readW(dataOut) == L"hello");
    CHECK(readU(sizeAddr) == 12);
    CHECK(api(47, {0x80000001u, subKey, valueName}) == ERROR_SUCCESS);

    writeA(base + 0x1E000, "RegDeleteKeyW");
    U coreDelete = loader.GetProcAddressA(GuestLoader::kCore, base + 0x1E000);
    if (coreDelete) (void)call(coreDelete, {0x80000001u, subKey});

    // SHRegGetUSValueW: HKCU miss falls back to HKLM.
    writeW(w1, L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment");
    writeW(w2, L"OS");
    write(aux, 0u);
    write(aux + 4, 512u);
    writeW(w3, L"");
    CHECK(api(53, {w1, w2, aux, w3, aux + 4, 0, 0, 0}) == ERROR_SUCCESS);
    CHECK(!readW(w3).empty());

    // SHRegGetUSValueW: default data sizing and copy semantics.
    writeW(w1, L"Software\\WCECL\\NoSuchKey_9381");
    writeW(w2, L"MissingValue_9381");
    writeW(w4, L"default");
    write(aux, 0u);
    write(aux + 4, 0u);
    CHECK(api(53, {w1, w2, aux, 0, aux + 4, 1, w4, 16}) == ERROR_SUCCESS);
    CHECK(readU(aux + 4) == 16);
    write(aux + 4, 4u);
    writeW(w3, L"keep");
    CHECK(api(53, {w1, w2, aux, w3, aux + 4, 1, w4, 16}) == ERROR_MORE_DATA);
    CHECK(readU(aux + 4) == 16);
    CHECK(readW(w3) == L"keep");
    write(aux + 4, 64u);
    CHECK(api(53, {w1, w2, aux, w3, aux + 4, 1, w4, 16}) == ERROR_SUCCESS);
    CHECK(readU(aux + 4) == 16);
    CHECK(readW(w3) == L"default");

    CHECK(loader.UnimplSummary().empty());
    return 0;
}
