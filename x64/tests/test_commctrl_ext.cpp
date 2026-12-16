#include "minimal_hle.h"
#include <windows.h>
#include <commctrl.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>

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

    const U commctrl = loader.FindModule(L"commctrl.dll");
    CHECK(commctrl);

    auto run = [&](U entry, std::vector<U> args) {
        CHECK(entry != 0);
        U lo{}, hi{};
        CHECK(cpu.CallGuest(entry, args, &lo, &hi) == StopReason::ReturnSentinel);
        return lo | (uint64_t(hi) << 32);
    };
    auto cc = [&](U ordinal, std::vector<U> args) {
        return U(run(loader.GetProcAddress(commctrl, ordinal), args));
    };
    auto cc_name = [&](const char* name, std::vector<U> args) {
        const U name_va = base + 0xF000;
        CHECK(mem.WriteBytes(name_va, name, std::strlen(name) + 1));
        return U(run(loader.GetProcAddressA(commctrl, name_va), args));
    };
    auto write = [&](U p, const auto& data) { CHECK(mem.WriteBytes(p, &data, sizeof data)); };
    auto read32 = [&](U p) {
        U v{};
        CHECK(mem.ReadBytes(p, &v, 4));
        return v;
    };

    const U buf = base + 0x2000;

    // 1. Class initializers & alias classes
    cc(34, {}); // Header_Init
    cc(49, {}); // ListView_Init
    CHECK(cc(55, {}) == 1); // IsCapEditAvailable
    cc(63, {}); // TV_Init
    cc(64, {}); // InitCapEdit -> CAPEDIT
    cc(65, {}); // InitDateClasses
    cc(66, {}); // InitProgressClass
    cc(67, {}); // InitReBarClass
    cc(68, {}); // InitSBEdit -> SBEDIT
    cc(69, {}); // InitStatusClass
    cc(70, {}); // InitTTButton -> TTBUTTON
    cc(71, {}); // InitTTStatic -> TTSTATIC
    cc(72, {}); // InitToolTipsClass
    cc(73, {}); // InitToolbarClass
    cc(74, {}); // InitTrackBar
    cc(75, {}); // InitUpDownClass
    cc_name("InitAnimateClass", {});
    cc_name("InitLabelEditClass", {});
    cc_name("Tab_Init", {});
    cc_name("InitBoxSelectClass", {});

    WNDCLASSW wc{};
    CHECK(GetClassInfoW(GetModuleHandleW(nullptr), L"CAPEDIT", &wc) != FALSE);
    CHECK(GetClassInfoW(GetModuleHandleW(nullptr), L"SBEDIT", &wc) != FALSE);

    // 2. Str_SetPtrW (@33) & StrToIntW (named)
    write(buf, 0u);
    write(buf + 16, L"HelloCE");
    CHECK(cc(33, {buf, buf + 16}) == 1);
    U str_va = read32(buf);
    CHECK(str_va != 0 && ReadWide(mem, str_va) == L"HelloCE");
    CHECK(cc(33, {buf, 0}) == 1 && read32(buf) == 0);
    write(buf + 64, L"-42");
    CHECK(int(cc_name("StrToIntW", {buf + 64})) == -42);

    // 3. CreateUpDownControl (@14), CreateToolbarEx (@16), CenterWindow (@35)
    HWND parent = CreateWindowExW(0, L"STATIC", L"CCParent", WS_POPUP, 0, 0, 400, 300,
                                  nullptr, nullptr, GetModuleHandleW(nullptr), nullptr);
    CHECK(parent);
    const U hParent = U(uintptr_t(parent));
    U hUd = cc(14, {WS_CHILD | WS_VISIBLE | UDS_SETBUDDYINT, 0, 0, 20, 20, hParent, 10, 0, 0, 100, 0, 50});
    CHECK(hUd != 0);

    // 32-bit TBBUTTON (20 bytes)
    const U tb_btn[]{0, 200, TBSTATE_ENABLED, 0, UINT32_MAX};
    write(buf + 128, tb_btn);
    U hTb = cc(16, {hParent, WS_CHILD | WS_VISIBLE, 20, 0, 0, 0, buf + 128, 1, 16, 16, 16, 16, 20});
    CHECK(hTb != 0);
    CHECK(SendMessageW(reinterpret_cast<HWND>(uintptr_t(hTb)), TB_BUTTONCOUNT, 0, 0) == 1);
    CHECK(cc(35, {hParent}) == 1); // CenterWindow

    // 4. DrawStatusTextW (@21), InvertRect (@22), SHDrawGradient (@79), SHDrawText (@81)
    HDC screenDc = GetDC(nullptr);
    HDC dc = CreateCompatibleDC(screenDc);
    HBITMAP bmp = CreateCompatibleBitmap(screenDc, 64, 32);
    ReleaseDC(nullptr, screenDc);
    HGDIOBJ oldBmp = SelectObject(dc, bmp);
    const U hDc = U(uintptr_t(dc));
    RECT rc{0, 0, 64, 24};
    write(buf + 200, rc);
    write(buf + 220, L"Status");
    cc(21, {hDc, buf + 200, buf + 220, 0}); // DrawStatusTextW
    CHECK(cc(22, {hDc, buf + 200}) == 1);   // InvertRect
    CHECK(cc(79, {hDc, buf + 200, RGB(0, 0, 255), RGB(0, 255, 0), 0}) == 1); // SHDrawGradient
    CHECK(cc(81, {hDc, buf + 220, 6, buf + 200, DT_LEFT}) > 0);              // SHDrawText
    SelectObject(dc, oldBmp);
    DeleteObject(bmp);
    DeleteDC(dc);

    // 5. DPA_Grow / DPA_Sort / DPA_Search / DPA_DestroyCallback & DSA_Clone / DSA_Sort / DSA_EnumCallback
    U hdpa = cc(50, {4}); // DPA_Create
    CHECK(hdpa != 0);
    CHECK(cc(54, {hdpa, 16}) == 1); // DPA_Grow
    cc(51, {hdpa, 0x7FFFFFFF, 30});
    cc(51, {hdpa, 0x7FFFFFFF, 10});
    cc(51, {hdpa, 0x7FFFFFFF, 20});
    // ARM comparator: r0 - r1; bx lr
    const U dpa_cmp[]{0xe0400001, 0xe12fff1e};
    write(base + 128, dpa_cmp);
    CHECK(cc(52, {hdpa, base + 128, 0}) == 1); // DPA_Sort
    CHECK(cc(32, {hdpa, 0}) == 10 && cc(32, {hdpa, 1}) == 20 && cc(32, {hdpa, 2}) == 30);
    CHECK(int(cc(59, {hdpa, 20, 0, base + 128, 0, 1 /*DPAS_SORTED*/})) == 1); // DPA_Search
    // Destroy callback: (*pData)++; return 1
    const U cb_inc[]{0xe5910000, 0xe2800001, 0xe5810000, 0xe3a00001, 0xe12fff1e};
    write(base + 160, cb_inc);
    write(buf + 300, 0u);
    cc(56, {hdpa, base + 160, buf + 300}); // DPA_DestroyCallback
    CHECK(read32(buf + 300) == 3);

    U hdsa = cc(23, {4, 4}); // DSA_Create
    CHECK(hdsa != 0);
    const U vals[]{9u, 3u, 6u};
    for (U v : vals) {
        write(buf + 320, v);
        CHECK(cc(27, {hdsa, 0x7FFFFFFF, buf + 320}) >= 0);
    }
    U hdsa_clone = cc(46, {hdsa}); // DSA_Clone
    CHECK(hdsa_clone != 0);
    // ARM indirect comparator: *r0 - *r1; bx lr
    const U dsa_cmp[]{0xe5900000, 0xe5911000, 0xe0400001, 0xe12fff1e};
    write(base + 192, dsa_cmp);
    CHECK(cc(57, {hdsa_clone, base + 192, 0}) == 1); // DSA_Sort
    CHECK(cc(25, {hdsa_clone, 0, buf + 320}) == 1 && read32(buf + 320) == 3);
    CHECK(cc(25, {hdsa_clone, 2, buf + 320}) == 1 && read32(buf + 320) == 9);
    write(buf + 304, 0u);
    cc(48, {hdsa_clone, base + 160, buf + 304}); // DSA_EnumCallback
    CHECK(read32(buf + 304) == 3);
    cc(47, {hdsa_clone, base + 160, buf + 304}); // DSA_DestroyCallback
    CHECK(read32(buf + 304) == 6);
    CHECK(cc(24, {hdsa}) == 1);

    // 6. CreatePropertySheetPageW (@19) + DestroyPropertySheetPage (@20)
    // Minimal DLGTEMPLATE in guest memory (18B header + 3 zero WORDs for menu/class/title = 24B)
    const uint8_t dlg_tmpl[24]{
        0x00, 0x00, 0x00, 0x40, // WS_CHILD
        0, 0, 0, 0,             // dwExtendedStyle
        0, 0,                   // cdit = 0
        0, 0, 0, 0,             // x, y
        100, 0, 60, 0,          // cx, cy
        0, 0, 0, 0, 0, 0        // menu, class, title
    };
    const U dlg_va = buf + 400;
    CHECK(mem.WriteBytes(dlg_va, dlg_tmpl, sizeof(dlg_tmpl)));
    // 32-bit PROPSHEETPAGEW (40 bytes: 10 DWORDs)
    U psp[10]{};
    psp[0] = sizeof(psp);
    psp[1] = PSP_DLGINDIRECT;
    psp[3] = dlg_va; // pResource
    write(buf + 440, psp);
    U hPage = cc(19, {buf + 440});
    CHECK(hPage != 0);
    CHECK(cc(20, {hPage}) == 1);

    // 7. MRU List APIs (CreateMRUListW / AddMRUStringW / FindMRUStringW / EnumMRUListW / FreeMRUList)
    // 32-bit MRUINFO (28 bytes: cbSize, uMax, fFlags, hKey, lpszSubKey, lpfnCompare)
    U mru_info[]{28u, 4u, 0u, 0u, 0u, 0u, 0u};
    write(buf + 500, mru_info);
    U hmru = cc_name("CreateMRUListW", {buf + 500});
    CHECK(hmru != 0);
    write(buf + 560, L"first.txt");
    write(buf + 600, L"second.txt");
    CHECK(int(cc_name("AddMRUStringW", {hmru, buf + 560})) >= 0);
    CHECK(int(cc_name("AddMRUStringW", {hmru, buf + 600})) >= 0);
    CHECK(int(cc_name("FindMRUStringW", {hmru, buf + 600, 0})) == 0);
    CHECK(int(cc_name("EnumMRUListW", {hmru, 0, buf + 640, 32})) > 0);
    CHECK(ReadWide(mem, buf + 640) == L"second.txt");
    cc_name("FreeMRUList", {hmru});

    // 8. PropertySheetW PSCB_PRECREATE guest template round-trip
    bool sawPreCreate = false;
    bool styleApplied = false;
    bool initialized = false;
    auto sheetProc = loader.RegisterFunction(0, "", [&](GuestCpu& c) {
        auto& r = c.Regs();
        if (r[1] == PSCB_PRECREATE) {
            sawPreCreate = true;
            CHECK(r[2] != 0);
            WORD signature{};
            CHECK(mem.ReadBytes(r[2] + 2, &signature, sizeof signature));
            const U styleOffset = signature == 0xFFFF ? 12u : 0u;
            U style{};
            CHECK(mem.ReadBytes(r[2] + styleOffset, &style, sizeof style));
            style |= WS_VSCROLL;
            CHECK(mem.WriteBytes(r[2] + styleOffset, &style, sizeof style));
        } else if (r[1] == PSCB_INITIALIZED) {
            CHECK(r[0] != 0);
            const HWND sheet = reinterpret_cast<HWND>(uintptr_t(r[0]));
            styleApplied = (GetWindowLongW(sheet, GWL_STYLE) & WS_VSCROLL) != 0;
            initialized = true;
            CHECK(PostMessageW(sheet, WM_CLOSE, 0, 0) != FALSE);
        }
        r[0] = 0;
    });
    U sheetPage = cc(19, {buf + 440});
    CHECK(sheetPage != 0);
    write(buf + 800, sheetPage);
    U psh[10]{};
    psh[0] = sizeof(psh);
    psh[1] = PSH_USECALLBACK;
    psh[2] = hParent;
    psh[6] = 1;
    psh[8] = buf + 800;
    psh[9] = sheetProc;
    write(buf + 840, psh);
    CHECK(cc(18, {buf + 840}) != UINT32_MAX);
    CHECK(sawPreCreate && initialized && styleApplied);

    DestroyWindow(parent);

    CHECK(loader.UnimplSummary().empty());
    std::puts("test_commctrl_ext: PASS");
    return 0;
}
