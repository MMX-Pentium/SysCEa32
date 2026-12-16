#include "minimal_hle.h"
#include "wce_vfs_x64.h"
#include "hle_gui_state.h"
#include "x64_exports_table.h"
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

using namespace wcecl;
using U = uint32_t;
using Words = std::vector<U>;

#define CHECK(expr)                                                                                          \
    do {                                                                                                     \
        if (!(expr)) {                                                                                       \
            std::fprintf(stderr, "line %d: %s\n", __LINE__, #expr);                                          \
            std::abort();                                                                                    \
        }                                                                                                    \
    } while (false)

int main() {
    MinimalHle hle;
    auto& loader = hle.Loader();
    auto& mem = hle.Memory();
    GuestCpu cpu(mem);
    loader.Bind(cpu);
    loader.EnableTrace();
    const U base = mem.Allocate(65536, kRead | kWrite | kExec);
    CHECK(base);
    cpu.SetTlsBase(base + 4096);
    cpu.Regs()[13] = base + 65536;
    const U ole = loader.FindModule(L"ole32.dll"), aut = loader.FindModule(L"oleaut32.dll");
    CHECK(ole && aut);
    auto write = [&](U p, const auto& value) { CHECK(mem.WriteBytes(p, &value, sizeof value)); };
    auto read = [&](U p) {
        U v{};
        CHECK(mem.ReadBytes(p, &v, 4));
        return v;
    };
    auto named = [&](U module, const char* name) {
        CHECK(mem.WriteBytes(base, name, std::strlen(name) + 1));
        return loader.GetProcAddressA(module, base);
    };
    auto call = [&](U entry, const Words& args) {
        CHECK(entry);
        U result{};
        CHECK(cpu.CallGuest(entry, args, &result) == StopReason::ReturnSentinel);
        return result;
    };
    auto com = [&](U ord, const Words& args) { return call(loader.GetProcAddress(ole, ord), args); };
    auto oa = [&](U ord, const Words& args) { return call(loader.GetProcAddress(aut, ord), args); };
    U checked = 0;
    for (const auto& dll : generated::kVirtualDlls) {
        if (dll.base_va != ole && dll.base_va != aut) continue;
        CHECK(dll.export_count == (dll.base_va == ole ? 41u : 231u));
        for (U i = 0; i < dll.export_count; i++) {
            auto& desc = generated::kVirtualExports[dll.export_offset + i];
            U entry = named(dll.base_va, desc.name);
            CHECK(entry && !(entry & 1));
            if (desc.ordinal) CHECK(entry == loader.GetProcAddress(dll.base_va, desc.ordinal));
            ++checked;
        }
    }
    CHECK(checked == 272);
    const U p = base + 8192, q = p + 256, r = q + 256, out = r + 256;
    U init = com(8, {0, COINIT_APARTMENTTHREADED});
    CHECK(init == S_OK || init == S_FALSE || init == U(RPC_E_CHANGED_MODE));
    U task = com(11, {64});
    CHECK(task && hle.Heap().Contains(task) && com(14, {task}) == 64);
    write(task, 0xdeadbeefu);
    task = com(13, {task, 8192});
    CHECK(task && read(task) == 0xdeadbeefu);
    com(12, {task});
    CHECK(!hle.Heap().Contains(task));
    CHECK(call(named(ole, "CoCreateGuid"), {p}) == S_OK);
    CHECK(com(37, {p, q, 39}) == 39);
    CHECK(com(2, {q, r}) == S_OK);
    for (U i = 0; i < 16; i += 4)
        CHECK(read(p + i) == read(r + i));
    CHECK(com(36, {p, out}) == S_OK);
    CHECK(ReadWide(mem, read(out)) == ReadWide(mem, q));
    com(12, {read(out)});

    write(p, L"A\0B");
    U s = oa(44, {p, 3});
    CHECK(s && read(s - 4) == 6 && read(s + 4) == 66);
    CHECK(oa(48, {s}) == 6 && oa(49, {s}) == 3 && oa(49, {0}) == 0);
    write(out, s);
    CHECK(oa(47, {out, s, 2}));
    CHECK(!hle.Heap().Contains(s - 4));
    s = read(out);
    CHECK(read(s - 4) == 4);
    oa(45, {s});
    CHECK(!hle.Heap().Contains(s - 4));
    s = oa(43, {p, 3});
    CHECK(s && read(s - 4) == 3 && oa(49, {s}) == 1);
    oa(45, {s});

    write(p, L"123");
    s = oa(42, {p});
    CHECK(s && read(s - 4) == 6);
    write(q + 16, 0x12345678u);
    write(r + 16, 0xabcdef01u);
    oa(229, {q});
    oa(229, {r});
    write(q, U(VT_BSTR));
    write(q + 8, s);
    CHECK(oa(227, {r, q}) == S_OK);
    U duplicate = read(r + 8);
    CHECK(duplicate != s && ReadWide(mem, duplicate) == L"123");
    CHECK(oa(226, {q}) == S_OK && !hle.Heap().Contains(s - 4) && read(q) == VT_EMPTY);
    CHECK(oa(224, {r, r, 0, VT_I4}) == S_OK);
    CHECK(read(r) == VT_I4 && read(r + 8) == 123 && !hle.Heap().Contains(duplicate - 4));
    write(q, U(VT_I4 | VT_BYREF));
    write(q + 8, r + 8);
    CHECK(oa(228, {q, q}) == S_OK && read(q) == VT_I4 && read(q + 8) == 123);
    CHECK(call(named(aut, "VarAdd"), {q, r, out}) == S_OK && read(out) == VT_I4 && read(out + 8) == 246);
    CHECK(oa(226, {out}) == S_OK && oa(226, {q}) == S_OK && oa(226, {r}) == S_OK);
    CHECK(read(q + 16) == 0x12345678u && read(r + 16) == 0xabcdef01u);
    CHECK(oa(151, {0, 0x40450000u, out}) == S_OK && read(out) == 42);
    CHECK(oa(73, {0, 0x40450000u, 0x409, 0, out}) == S_OK);
    CHECK(ReadWide(mem, read(out)) == L"42");
    oa(45, {read(out)});
    CHECK(oa(136, {65536, out}) == U(DISP_E_OVERFLOW));
    CHECK(call(named(aut, "VarUI8FromI4"), {UINT32_MAX, out}) == U(DISP_E_OVERFLOW));

    write(p, L"byte vector");
    oa(229, {q});
    write(q, U(VT_BSTR));
    write(q + 8, oa(42, {p}));
    CHECK(oa(225, {q, q, 0x409, 0, VT_ARRAY | VT_UI1}) == S_OK);
    CHECK(read(q) == (VT_ARRAY | VT_UI1) && read(read(q + 8) + 16) == 22);
    CHECK(oa(224, {q, q, 0, VT_BSTR}) == S_OK && ReadWide(mem, read(q + 8)) == L"byte vector");
    CHECK(oa(226, {q}) == S_OK);

    write(p, SAFEARRAYBOUND{4, -2});
    U arr = oa(25, {VT_I4, 1, p});
    CHECK(arr);
    CHECK((read(arr) & 65535) == 1 && read(arr + 4) == 4 && read(arr + 8) == 0 && read(arr + 12));
    CHECK(read(arr + 16) == 4 && read(arr + 20) == U(-2));
    CHECK(oa(33, {arr, 1, out}) == S_OK && read(out) == U(-2));
    CHECK(oa(34, {arr, 1, out}) == S_OK && read(out) == 1);
    write(q, U(-1));
    write(r, 987u);
    CHECK(oa(37, {arr, q, r}) == S_OK);
    CHECK(oa(31, {arr, q, out}) == S_OK && read(out) == 987);
    CHECK(oa(20, {arr, out}) == S_OK && read(out) == read(arr + 12) && read(read(out) + 4) == 987);
    CHECK(oa(27, {arr}) == U(DISP_E_ARRAYISLOCKED));
    CHECK(oa(39, {arr}) == S_OK && read(arr + 8) == 0);
    CHECK(oa(23, {arr, out}) == S_OK);
    U other = read(out);
    CHECK(other != arr && read(other + 12) != read(arr + 12) && read(read(other + 12) + 4) == 987);
    CHECK(oa(27, {other}) == S_OK);
    write(p, SAFEARRAYBOUND{6, 0});
    CHECK(oa(38, {arr, p}) == S_OK && read(read(arr + 12) + 4) == 987);
    write(q, 6u);
    CHECK(oa(31, {arr, q, out}) == U(DISP_E_BADINDEX));
    U data = read(arr + 12);
    CHECK(oa(27, {arr}) == S_OK && !hle.Heap().Contains(data));
    write(p, SAFEARRAYBOUND{2, 1});
    write(p + 8, SAFEARRAYBOUND{3, -1});
    arr = oa(25, {VT_I4, 2, p});
    CHECK(arr && oa(30, {arr}) == 2);
    CHECK(call(named(aut, "SafeArrayGetVartype"), {arr, out}) == S_OK && (read(out) & 65535) == VT_I4);
    write(q, 2u);
    write(q + 4, 0u);
    CHECK(oa(36, {arr, q, out}) == S_OK && read(out) == read(arr + 12) + 12);
    CHECK(oa(27, {arr}) == S_OK);
    arr = oa(26, {VT_BSTR, 0, 1});
    CHECK(arr);
    write(p, L"guest");
    s = oa(42, {p});
    write(q, 0u);
    CHECK(oa(37, {arr, q, s}) == S_OK);
    oa(45, {s});
    CHECK(oa(31, {arr, q, out}) == S_OK);
    CHECK(oa(27, {arr}) == S_OK && ReadWide(mem, read(out)) == L"guest");
    oa(45, {read(out)});

    CHECK(com(18, {0, 1, out}) == S_OK);
    U stream = read(out);
    CHECK(stream);
    auto method = [&](U slot, Words args) {
        U entry = read(read(stream) + slot * 4);
        CHECK(entry && !(entry & 1));
        args.insert(args.begin(), stream);
        return call(entry, args);
    };
    CHECK(method(1, {}) == 2 && method(2, {}) == 1);
    write(p, __uuidof(IStream));
    CHECK(method(0, {p, out}) == S_OK && read(out) == stream);
    CHECK(method(2, {}) == 1);
    write(p, 0x1234abcdU);
    CHECK(method(4, {p, 4, q}) == S_OK && read(q) == 4);
    CHECK(method(5, {0, 0, STREAM_SEEK_SET, out}) == S_OK && read(out) == 0 && read(out + 4) == 0);
    CHECK(method(3, {r, 4, q}) == S_OK && read(q) == 4 && read(r) == read(p));
    CHECK(method(5, {U(-2), UINT32_MAX, STREAM_SEEK_CUR, out}) == S_OK && read(out) == 2);
    CHECK(com(20, {stream, out}) == S_OK);
    U handle = read(out);
    CHECK(handle && read(handle) == read(p));

    // OleCreate with a null storage pointer.
    {
        write(p, GUID{});
        write(q, __uuidof(IUnknown));
        write(out, 0xdeadbeefu);
        const U hr = com(21, {p, q, U(CLSCTX_INPROC_SERVER), 0, 0, 0, out});
        CHECK(hr != U(E_NOINTERFACE));
        CHECK(read(out) == 0);
    }

    // OleDraw accepts a sign-extended guest HDC.
    {
        const HDC dc = CreateCompatibleDC(nullptr);
        CHECK(dc);
        write(r, RECT{0, 0, 10, 10});
        const U hr = com(22, {stream, U(DVASPECT_CONTENT), ToGuestHandle(dc), r});
        CHECK(hr != U(E_POINTER));
        CHECK(hr != U(E_NOINTERFACE));
        DeleteDC(dc);
    }

    // ReleaseStgMedium releases GDI and enhanced-metafile handles.
    {
        const U med = p;
        const HBITMAP bmp = CreateBitmap(2, 2, 1, 1, nullptr);
        CHECK(bmp);
        write(med, U(TYMED_GDI));
        write(med + 4, ToGuestHandle(bmp));
        write(med + 8, 0u);
        CHECK(com(31, {med}) == S_OK);
        CHECK(read(med) == 0 && read(med + 4) == 0 && read(med + 8) == 0);
        BITMAP bm{};
        CHECK(GetObjectW(bmp, int(sizeof(bm)), &bm) == 0);

        const HDC emfDc = CreateEnhMetaFileW(nullptr, nullptr, nullptr, nullptr);
        CHECK(emfDc);
        const HENHMETAFILE emf = CloseEnhMetaFile(emfDc);
        CHECK(emf);
        write(med, U(TYMED_ENHMF));
        write(med + 4, ToGuestHandle(emf));
        write(med + 8, 0u);
        CHECK(com(31, {med}) == S_OK);
        CHECK(read(med) == 0 && read(med + 4) == 0 && read(med + 8) == 0);
        CHECK(GetEnhMetaFileHeader(emf, 0, nullptr) == 0);
    }

    // StgCreateDocfile resolves guest paths through the VFS.
    {
        const std::wstring hostPath =
            hle.Vfs().TempDir() + L"\\wcecl_ole_docfile_9381.stg";
        ::DeleteFileW(hostPath.c_str());
        write(p, L"\\Temp\\wcecl_ole_docfile_9381.stg");
        write(out, 0xdeadbeefu);
        const U hr = com(
            32, {p, U(STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE), 0, out});
        CHECK(hr == S_OK);
        const U storage = read(out);
        CHECK(storage && hle.Heap().Contains(storage));
        CHECK(GetFileAttributesW(hostPath.c_str()) != INVALID_FILE_ATTRIBUTES);
        const U entry = read(read(storage) + 2 * 4);
        CHECK(entry && !(entry & 1));
        CHECK(call(entry, {storage}) == 0);
        CHECK(!hle.Heap().Contains(storage));
        ::DeleteFileW(hostPath.c_str());
    }

    CHECK(method(2, {}) == 0 && !hle.Heap().Contains(stream) && !hle.Heap().Contains(handle));
    if (init != U(RPC_E_CHANGED_MODE)) com(15, {});
    CHECK(loader.UnimplSummary().empty());
    std::puts("test_ole_com: PASS");
    return 0;
}
