#include "minimal_hle.h"
#include <windows.h>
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
    auto call = [&](GuestCpu& c, U ordinal, std::vector<U> args) {
        U result{};
        auto va = loader.GetProcAddress(GuestLoader::kCore, ordinal);
        CHECK(va && c.CallGuest(va, args, &result) == StopReason::ReturnSentinel);
        return result;
    };
    auto api = [&](U ord, std::vector<U> args) { return call(cpu, ord, args); };
    auto read = [&](U addr) {
        U value{};
        CHECK(mem.ReadBytes(addr, &value, 4));
        return value;
    };
    auto write = [&](U addr, const auto& data) { CHECK(mem.WriteBytes(addr, &data, sizeof data)); };
    const U name = base + 64, edit = base + 128, text = base + 192, buf = base + 256, msg = base + 320,
            shared = base + 384;
    write(name, L"WceThreadTest");
    write(edit, L"EDIT");
    write(text, L"Round trip");
    bool create = false, ncCreate = false;
    // SVC stubs are real guest entry points. Each nested API traverses the ARM
    // return sentinel and restores the complete register file of its caller.
    auto proc = loader.RegisterFunction(0, "", [&](GuestCpu& c) {
        CHECK(&c == &cpu);
        auto& r = c.Regs();
        auto h = r[0], m = r[1], w = r[2], l = r[3];
        if (m == WM_CREATE || m == WM_NCCREATE) {
            CHECK(read(l) == 0x12345678 && read(l + 40) == name);
            (m == WM_CREATE ? create : ncCreate) = true;
        }
        if (m == WM_USER + 1 || m == WM_USER + 2) {
            auto outer = r;
            auto result = call(c, 868, {h, m + 1, w + 1, l + 1});
            CHECK(outer == r);
            r[0] = result + 1;
        } else if (m == WM_USER + 3) {
            CHECK(w == 12 && l == 22);
            r[0] = 40;
        } else if (m == WM_USER + 10) {
            write(shared, w);
            r[0] = l + 1;
        } else
            r[0] = call(c, 264, {h, m, w, l});
    });
    U wc[]{0, proc, 0, 8, 1, 0, 0, 0, 0, name};
    write(base, wc);
    CHECK(api(95, {base}));
    auto h = api(246, {0, name, 0, WS_POPUP, 0, 0, 100, 80, 0, 0, 1, 0x12345678});
    CHECK(h && create && ncCreate);
    auto outer = cpu.Regs();
    CHECK(api(868, {h, WM_USER + 1, 10, 20}) == 42);
    CHECK(cpu.Regs() == outer);

    auto worker = loader.RegisterFunction(0, "", [&](GuestCpu& c) {
        CHECK(&c != &cpu);
        auto result = call(c, 868, {h, WM_USER + 10, 0xabcdef, 76});
        CHECK(result == 77 && read(shared) == 0xabcdef);
        CHECK(call(c, 865, {h, WM_USER + 11, result, 0}));
        c.Regs()[0] = result;
    });
    auto thread = hle.CreateGuestThread(worker, 0, 0);
    CHECK(thread);
    do {
        CHECK(api(861, {msg, 0, 0, 0}) == 1);
        api(859, {msg});
    } while (read(msg + 4) != WM_USER + 11);
    CHECK(read(msg + 8) == 77 && api(497, {thread, 5000}) == WAIT_OBJECT_0);

    auto child = api(246, {0, edit, 0, WS_CHILD, 0, 0, 90, 20, h, 7, 1, 0});
    CHECK(child);
    constexpr U wndproc = U(GWLP_WNDPROC);
    auto old = api(259, {child, wndproc});
    CHECK(old);
    bool set = false, get = false;
    auto sub = loader.RegisterFunction(0, "", [&](GuestCpu& c) {
        auto& r = c.Regs();
        if (r[1] == WM_USER + 9) {
            r[0] = 91;
            return;
        }
        if (r[1] == WM_SETTEXT) {
            set = true;
            CHECK(ReadWide(mem, r[3]) == L"Round trip");
        }
        if (r[1] == WM_GETTEXT)
            get = true;
        r[0] = call(c, 285, {old, r[0], r[1], r[2], r[3]});
    });
    CHECK(api(258, {child, wndproc, sub}) == old);
    CHECK(api(259, {child, wndproc}) == sub);
    CHECK(api(868, {child, WM_SETTEXT, 0, text}));
    CHECK(api(868, {child, WM_GETTEXT, 32, buf}) == 10);
    CHECK(set && get && ReadWide(mem, buf) == L"Round trip");
    api(868, {child, EM_SETSEL, 1, 4});
    api(868, {child, EM_GETSEL, buf, buf + 4});
    CHECK(read(buf) == 1 && read(buf + 4) == 4);
    CHECK(api(868, {child, WM_USER + 9, 0, 0}) == 91);
    CHECK(api(258, {child, wndproc, old}) == sub);

    // ARM: ldr r0,=counter; ldr r1,[r0]; add r1,r1,#1; str r1,[r0]; bx lr.
    const U timer = base + 512, counter = base + 560;
    U code[]{0xe59f000c, 0xe5901000, 0xe2811001, 0xe5801000, 0xe12fff1e, counter};
    write(timer, code);
    auto id = api(875, {h, 3, 10, timer});
    CHECK(id && api(861, {msg, h, WM_TIMER, WM_TIMER}) == 1);
    CHECK(read(msg + 12) == timer);
    api(859, {msg});
    CHECK(read(counter) == 1 && api(876, {h, id}));
    CHECK(api(265, {child}) && api(265, {h}) && api(884, {name, 1}));

    BITMAPINFOHEADER hdr{};
    hdr.biSize = sizeof hdr;
    hdr.biWidth = 4;
    hdr.biHeight = -4;
    hdr.biBitCount = 32;
    hdr.biPlanes = 1;
    write(base, hdr);
    auto dc = api(910, {0});
    auto bmp = api(90, {dc, base, 0, buf, 0, 0});
    auto bits = read(buf);
    CHECK(dc && bmp && bits);
    auto prev = api(921, {dc, bmp});
    CHECK(prev);
    write(bits, 0x112233u);
    CHECK(api(936, {dc, 0, 0}) == RGB(0x11, 0x22, 0x33));
    CHECK(api(944, {dc, 1, 0, RGB(1, 2, 3)}) == RGB(1, 2, 3));
    CHECK((read(bits + 4) & 0xffffff) == 0x010203);
    auto brush = api(931, {RGB(9, 8, 7)});
    RECT rect{0, 0, 4, 4};
    write(base, rect);
    CHECK(api(935, {dc, base, brush}));
    CHECK((read(bits + 60) & 0xffffff) == 0x090807);
    for (U n : {24u, 84u})
        CHECK(api(918, {bmp, n, buf}) == n && read(buf + 20) == bits);
    CHECK(api(921, {dc, prev}) == bmp);
    CHECK(api(912, {bmp}));
    U value{};
    CHECK(!mem.ReadBytes(bits, &value, 4));
    CHECK(api(912, {brush}));
    hdr.biBitCount = 2;
    write(base, hdr);
    U palette[]{0, 0xff0000, 0xff00, 0xff};
    write(base + 40, palette);
    bmp = api(90, {dc, base, 0, buf, 0, 0});
    bits = read(buf);
    CHECK(bmp && bits && api(921, {dc, bmp}) == prev);
    write(bits, 0x1bu);
    CHECK(api(936, {dc, 1, 0}) == RGB(255, 0, 0));
    CHECK(api(944, {dc, 0, 0, RGB(0, 255, 0)}) == RGB(0, 255, 0));
    CHECK(read(bits) == 0x9b);
    CHECK(api(918, {bmp, 84, buf}) == 84 && read(buf + 16) == 0x20001);
    CHECK(api(921, {dc, prev}) == bmp && api(912, {bmp}));
    hdr.biBitCount = 8;
    write(base, hdr);
    bmp = api(90, {dc, base, DIB_PAL_COLORS, buf, 0, 0});
    CHECK(bmp && api(912, {bmp}));

    // Verify DIB_PAL_COLORS with explicit biClrUsed > 0 WORD index table.
    hdr.biClrUsed = 2;
    write(base, hdr);
    WORD pal_idx[]{249, 250}; // kSystemPalette[249]=Red, [250]=Green
    write(base + 40, pal_idx);
    bmp = api(90, {dc, base, DIB_PAL_COLORS, buf, 0, 0});
    bits = read(buf);
    CHECK(bmp && bits && api(921, {dc, bmp}) == prev);
    uint8_t pal_pixels[]{0, 1, 0, 0};
    write(bits, pal_pixels);
    CHECK(api(936, {dc, 0, 0}) == RGB(255, 0, 0));
    CHECK(api(936, {dc, 1, 0}) == RGB(0, 255, 0));
    CHECK(api(921, {dc, prev}) == bmp && api(912, {bmp}) && api(911, {dc}));

    // Verify GetDC sets WinCE default COLORONCOLOR stretch mode.
    auto screen_dc = api(262, {0});
    CHECK(screen_dc);
    CHECK(GetStretchBltMode(reinterpret_cast<HDC>(intptr_t(int32_t(screen_dc)))) == COLORONCOLOR);
    CHECK(api(263, {0, screen_dc}));

    // Verify custom guest-class child control inside a dialog template is auto-bound.
    const U ctrl_cls = base + 640;
    write(ctrl_cls, L"WceDlgChildCtrl");
    bool child_nccreate = false, child_create = false;
    auto child_proc = loader.RegisterFunction(0, "", [&](GuestCpu& c) {
        auto& r = c.Regs();
        auto ch = r[0], m = r[1], w = r[2], l = r[3];
        if (m == WM_NCCREATE) {
            U title_va = read(l + 36);
            CHECK(title_va != 0 && ReadWide(mem, title_va) == L"ChildOk");
            child_nccreate = true;
        } else if (m == WM_CREATE) {
            child_create = true;
        } else if (m == WM_USER + 42) {
            r[0] = 0x55AAu;
            return;
        }
        r[0] = call(c, 264, {ch, m, w, l});
    });
    U ctrl_wc[]{0, child_proc, 0, 0, 1, 0, 0, 0, 0, ctrl_cls};
    write(base, ctrl_wc);
    CHECK(api(95, {base}));

    std::vector<BYTE> dlg;
    auto push_bytes = [&](const void* p, size_t n) {
        auto b = static_cast<const BYTE*>(p);
        dlg.insert(dlg.end(), b, b + n);
    };
    auto push_wstr = [&](const wchar_t* s) { push_bytes(s, (wcslen(s) + 1) * 2); };
    DLGTEMPLATE dt{};
    dt.style = WS_POPUP | DS_MODALFRAME;
    dt.cdit = 1;
    dt.cx = 100;
    dt.cy = 60;
    push_bytes(&dt, sizeof dt);
    WORD zero = 0;
    push_bytes(&zero, 2); // menu
    push_bytes(&zero, 2); // class
    push_bytes(&zero, 2); // title
    while (dlg.size() % 4) dlg.push_back(0);
    DLGITEMTEMPLATE dit{};
    dit.style = WS_CHILD | WS_VISIBLE;
    dit.x = 5;
    dit.y = 5;
    dit.cx = 50;
    dit.cy = 20;
    dit.id = 101;
    push_bytes(&dit, sizeof dit);
    push_wstr(L"WceDlgChildCtrl");
    push_wstr(L"ChildOk");
    push_bytes(&zero, 2); // creation data
    const U dlg_va = base + 1024;
    CHECK(mem.WriteBytes(dlg_va, dlg.data(), dlg.size()));

    auto dlg_proc = loader.RegisterFunction(0, "", [&](GuestCpu& c) {
        auto& r = c.Regs();
        if (r[1] == WM_INITDIALOG) {
            auto item = call(c, 692, {r[0], 101});
            CHECK(item != 0);
            CHECK(call(c, 868, {item, WM_USER + 42, 0, 0}) == 0x55AAu);
            CHECK(call(c, 691, {r[0], 123}));
            r[0] = 1;
            return;
        }
        r[0] = 0;
    });
    CHECK(api(690, {1, dlg_va, 0, dlg_proc, 0}) == 123);
    CHECK(child_nccreate && child_create);
    CHECK(api(884, {ctrl_cls, 1}));
}
