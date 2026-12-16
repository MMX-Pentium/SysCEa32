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

    auto va = [&](U dll, U ordinal) {
        U entry = loader.GetProcAddress(dll, ordinal);
        CHECK(entry);
        return entry;
    };
    auto run = [&](U entry, std::vector<U> args) {
        U lo{}, hi{};
        CHECK(cpu.CallGuest(entry, args, &lo, &hi) == StopReason::ReturnSentinel);
        return lo | (uint64_t(hi) << 32);
    };
    auto core = [&](U ordinal, std::vector<U> args) { return U(run(va(GuestLoader::kCore, ordinal), args)); };
    const U commctrl = loader.FindModule(L"commctrl.dll");
    const U aygshell = loader.FindModule(L"aygshell.dll");
    CHECK(commctrl && aygshell);
    auto cc = [&](U ordinal, std::vector<U> args) { return U(run(va(commctrl, ordinal), args)); };
    auto ayg = [&](U ordinal, std::vector<U> args) { return U(run(va(aygshell, ordinal), args)); };

    auto write = [&](U p, const auto& data) { CHECK(mem.WriteBytes(p, &data, sizeof data)); };
    auto read32 = [&](U p) {
        U v{};
        CHECK(mem.ReadBytes(p, &v, 4));
        return v;
    };

    const U buf = base + 0x2000;

    // 1. C++ new/delete + HeapCreate/Destroy + Random + _wcsrev + DisableThreadLibraryCalls + IsProcessorFeaturePresent
    U obj = core(1095, {64});
    CHECK(obj != 0);
    core(1094, {obj});
    U obj_nt = core(1646, {32, 0});
    CHECK(obj_nt != 0);
    core(1662, {obj_nt, 0});
    U hHeap = core(44, {0, 0, 0});
    CHECK(hHeap != 0);
    U hBlk = core(46, {hHeap, 8, 32});
    CHECK(hBlk != 0 && core(49, {hHeap, 0, hBlk}) == 1 && core(45, {hHeap}) == 1);
    CHECK(core(80, {}) != core(80, {})); // Random
    write(buf, L"abcd");
    CHECK(core(70, {buf}) == buf && ReadWide(mem, buf) == L"dcba"); // _wcsrev
    CHECK(core(891, {buf}) != 0); // RegisterWindowMessageW
    CHECK(core(1232, {0x00010000}) == 1);
    CHECK(core(1758, {0x80000001u}) == 1); // PF_ARM_V4
    CHECK(core(1758, {0x80000005u}) == 1); // PF_ARM_THUMB
    CHECK(core(1758, {0x80000099u}) == 0);

    // 2. SystemParametersInfoW idle timeouts + device strings
    CHECK(core(89, {251, 300, 0, 0}) == 1); // SPI_SETBATTERYIDLETIMEOUT
    CHECK(core(89, {252, 0, buf, 0}) == 1 && read32(buf) == 300);
    CHECK(core(89, {253, 450, 0, 0}) == 1); // SPI_SETEXTERNALIDLETIMEOUT
    CHECK(core(89, {254, 0, buf, 0}) == 1 && read32(buf) == 450);
    CHECK(core(89, {255, 600, 0, 0}) == 1); // SPI_SETWAKEUPIDLETIMEOUT
    CHECK(core(89, {256, 0, buf, 0}) == 1 && read32(buf) == 600);
    CHECK(core(89, {260, 256, buf, 0}) == 1 && ReadWide(mem, buf) == L"WindowsCE");
    CHECK(core(89, {262, 256, buf, 0}) == 1 && ReadWide(mem, buf) == L"WCECL");

    // 3. InitCommonControlsEx with WinCE-only ICC bits + WC_SIPPREF class
    const U icc_ce[]{8u, 0xFFFFFFFFu}; // bogus/WinCE-only bits must fall back cleanly
    write(buf, icc_ce);
    CHECK(cc(2, {buf}) == 1);
    CHECK(ayg(9, {}) == 1); // SHInitExtraControls
    CHECK(ayg(2, {0xC1}) == 0); // SHGetAppKeyAssoc
    WNDCLASSW wc{};
    CHECK(GetClassInfoW(GetModuleHandleW(nullptr), L"SIPPREF", &wc) != FALSE);

    // 4. ImageList_* (COREDLL @738..@769)
    U himl = core(742, {16, 16, ILC_COLOR24 | ILC_MASK, 4, 4}); // ImageList_Create
    CHECK(himl != 0);
    CHECK(core(756, {himl}) == 0); // ImageList_GetImageCount
    HBITMAP bmp = CreateBitmap(16, 16, 1, 24, nullptr);
    CHECK(bmp);
    int idx = int(core(738, {himl, U(uintptr_t(bmp)), 0})); // ImageList_Add
    CHECK(idx == 0 && core(756, {himl}) == 1);
    CHECK(core(755, {himl, buf, buf + 4}) == 1 && read32(buf) == 16 && read32(buf + 4) == 16);
    CHECK(core(757, {himl, 0, buf}) == 1); // ImageList_GetImageInfo
    CHECK(read32(buf) != 0);
    CHECK(core(743, {himl}) == 1); // ImageList_Destroy
    DeleteObject(bmp);

    // 5. Common Controls: ListView, TreeView, StatusBar, Toolbar, CommandBands
    HWND parent = CreateWindowExW(0, L"STATIC", L"Wave2Host", WS_POPUP, 0, 0, 400, 300,
                                  nullptr, nullptr, GetModuleHandleW(nullptr), nullptr);
    CHECK(parent);
    const U hParent = U(uintptr_t(parent));

    // StatusBar via CreateStatusWindowW (@17) + SB_SETPARTS / SB_SETTEXTW
    write(buf, L"Ready");
    U hStatus = cc(17, {WS_CHILD | WS_VISIBLE, buf, hParent, 101});
    CHECK(hStatus != 0);
    const int parts[]{120, -1};
    write(buf + 64, parts);
    CHECK(core(868, {hStatus, SB_SETPARTS, 2, buf + 64}) != 0);
    write(buf + 128, L"Pane1");
    CHECK(core(868, {hStatus, SB_SETTEXTW, 1, buf + 128}) != 0);

    // ListView: LVM_INSERTCOLUMNW, LVM_INSERTITEMW, LVM_GETITEMW
    HWND lv = CreateWindowExW(0, WC_LISTVIEWW, L"", WS_CHILD | WS_VISIBLE | LVS_REPORT,
                              0, 0, 300, 150, parent, nullptr, GetModuleHandleW(nullptr), nullptr);
    CHECK(lv);
    const U hLv = U(uintptr_t(lv));
    const U strCol = buf + 256;
    const U strItem = buf + 320;
    const U strOut = buf + 384;
    write(strCol, L"Name");
    write(strItem, L"Alpha.txt");
    const U lvcol[]{LVCF_TEXT | LVCF_WIDTH, LVCFMT_LEFT, 120, strCol, 0, 0, 0, 0};
    write(buf + 512, lvcol);
    CHECK(int(core(868, {hLv, LVM_INSERTCOLUMNW, 0, buf + 512})) == 0);
    const U lvitem_in[]{LVIF_TEXT | LVIF_PARAM, 0, 0, 0, 0, strItem, 0, 0, 0x1234, 0};
    write(buf + 600, lvitem_in);
    CHECK(int(core(868, {hLv, LVM_INSERTITEMW, 0, buf + 600})) == 0);
    const U lvitem_out[]{LVIF_TEXT | LVIF_PARAM, 0, 0, 0, 0, strOut, 32, 0, 0, 0};
    write(buf + 680, lvitem_out);
    CHECK(core(868, {hLv, LVM_GETITEMW, 0, buf + 680}) == 1);
    CHECK(ReadWide(mem, strOut) == L"Alpha.txt");
    CHECK(read32(buf + 680 + 32) == 0x1234);

    // ImageList + LVM_SETIMAGELIST / LVM_GETIMAGELIST round-trip across hle_shell_ctl and hle_window
    U lvIml = core(742, {16, 16, ILC_COLOR24 | ILC_MASK, 2, 2});
    CHECK(lvIml != 0);
    core(868, {hLv, LVM_SETIMAGELIST, LVSIL_SMALL, lvIml});
    CHECK(core(868, {hLv, LVM_GETIMAGELIST, LVSIL_SMALL, 0}) == lvIml);
    core(868, {hLv, LVM_SETIMAGELIST, LVSIL_SMALL, 0});
    CHECK(core(743, {lvIml}) == 1);

    // TreeView: TVM_INSERTITEMW + TVM_GETITEMW
    HWND tv = CreateWindowExW(0, WC_TREEVIEWW, L"", WS_CHILD | WS_VISIBLE,
                              0, 150, 300, 100, parent, nullptr, GetModuleHandleW(nullptr), nullptr);
    CHECK(tv);
    const U hTv = U(uintptr_t(tv));
    const U strNode = buf + 800;
    const U strNodeOut = buf + 864;
    write(strNode, L"RootNode");
    // 32-bit TVINSERTSTRUCTW: hParent, hInsertAfter, TVITEMW (10 DWORDs)
    const U tvins[]{0xFFFF0000u /*TVI_ROOT*/, 0xFFFF0002u /*TVI_LAST*/,
                    TVIF_TEXT | TVIF_PARAM, 0, 0, 0, strNode, 0, 0, 0, 0, 0x5678};
    write(buf + 960, tvins);
    U hNode = core(868, {hTv, TVM_INSERTITEMW, 0, buf + 960});
    CHECK(hNode != 0);
    const U tvitem_out[]{TVIF_TEXT | TVIF_PARAM, hNode, 0, 0, strNodeOut, 32, 0, 0, 0, 0};
    write(buf + 1040, tvitem_out);
    CHECK(core(868, {hTv, TVM_GETITEMW, 0, buf + 1040}) == 1);
    CHECK(ReadWide(mem, strNodeOut) == L"RootNode");
    CHECK(read32(buf + 1040 + 36) == 0x5678);

    // CommandBands_Create (@36) + AddBands (@37) + GetCommandBar (@38)
    U hBands = cc(36, {0, hParent, 200, 0, 0});
    CHECK(hBands != 0);
    // 32-bit REBARBANDINFOW (minimum 56 bytes: cbSize..wID = 14 DWORDs)
    U rbbi[14]{};
    rbbi[0] = sizeof(rbbi);
    rbbi[1] = RBBIM_ID | RBBIM_SIZE;
    rbbi[11] = 200; // cx
    rbbi[13] = 1;   // wID
    write(buf + 1200, rbbi);
    CHECK(cc(37, {hBands, 0, 1, buf + 1200}) == 1);
    U hBandBar = cc(38, {hBands, 0});
    CHECK(hBandBar != 0);
    CHECK(cc(12, {hBandBar}) > 0); // CommandBar_Height

    // 6. Accelerator Table: CreateAcceleratorTableW (@92) + DestroyAcceleratorTable (@93)
    ACCEL acc{};
    acc.fVirt = FVIRTKEY | FCONTROL;
    acc.key = 'A';
    acc.cmd = 1001;
    write(buf + 1400, acc);
    U hAcc = core(92, {buf + 1400, 1});
    CHECK(hAcc != 0);
    CHECK(core(93, {hAcc}) == 1);

    // 7. GDI Wave 2: CreatePatternBrush, Palette, GetTextFaceW, EnumFontFamiliesW, GradientFill, AlphaBlend, DrawEdge/Focus/Frame
    HDC screenDc = GetDC(nullptr);
    HDC dc = CreateCompatibleDC(screenDc);
    HBITMAP dstBmp = CreateCompatibleBitmap(screenDc, 32, 32);
    HDC srcDc = CreateCompatibleDC(screenDc);
    HBITMAP srcBmp = CreateCompatibleBitmap(screenDc, 32, 32);
    ReleaseDC(nullptr, screenDc);
    HGDIOBJ oldBmp = SelectObject(dc, dstBmp);
    HGDIOBJ oldSrcBmp = SelectObject(srcDc, srcBmp);
    const U hDc = U(uintptr_t(dc));
    const U hSrcDc = U(uintptr_t(srcDc));

    HBITMAP patBmp = CreateBitmap(8, 8, 1, 1, nullptr);
    U hPat = core(925, {U(uintptr_t(patBmp))}); // CreatePatternBrush
    CHECK(hPat != 0);
    DeleteObject(reinterpret_cast<HGDIOBJ>(uintptr_t(hPat)));
    DeleteObject(patBmp);

    struct GuestLogPal {
        WORD version;
        WORD count;
        PALETTEENTRY entries[2];
    } lp{0x0300, 2, {{255, 0, 0, 0}, {0, 255, 0, 0}}};
    write(buf + 1500, lp);
    U hPal = core(947, {buf + 1500}); // CreatePalette
    CHECK(hPal != 0);
    U prevPal = core(954, {hDc, hPal, 0}); // SelectPalette
    CHECK(prevPal != 0);
    core(953, {hDc}); // RealizePalette
    core(954, {hDc, prevPal, 0});
    DeleteObject(reinterpret_cast<HGDIOBJ>(uintptr_t(hPal)));

    CHECK(core(967, {hDc, 64, buf + 1600}) > 0); // GetTextFaceW
    CHECK(!ReadWide(mem, buf + 1600).empty());

    // EnumFontFamiliesW callback: increment *lParam and return 0 (stop after first font)
    const U enum_cb[]{
        0xe5930000, // ldr r0, [r3]
        0xe2800001, // add r0, r0, #1
        0xe5830000, // str r0, [r3]
        0xe3a00000, // mov r0, #0
        0xe12fff1e  // bx lr
    };
    write(base + 256, enum_cb);
    write(buf + 1700, 0u);
    core(965, {hDc, 0, base + 256, buf + 1700});
    CHECK(read32(buf + 1700) == 1);

    RECT rc{0, 0, 16, 16};
    write(buf + 1720, rc);
    CHECK(core(932, {hDc, buf + 1720, EDGE_RAISED, BF_RECT}) == 1); // DrawEdge
    CHECK(core(933, {hDc, buf + 1720}) == 1);                        // DrawFocusRect
    CHECK(core(987, {hDc, buf + 1720, DFC_BUTTON, DFCS_BUTTONPUSH}) == 1); // DrawFrameControl

    TRIVERTEX verts[2]{};
    verts[0] = {0, 0, 0xFF00, 0, 0, 0};
    verts[1] = {16, 16, 0, 0, 0xFF00, 0};
    GRADIENT_RECT grect{0, 1};
    write(buf + 1800, verts);
    write(buf + 1864, grect);
    CHECK(core(1763, {hDc, buf + 1800, 2, buf + 1864, 1, GRADIENT_FILL_RECT_H}) == 1);

    BLENDFUNCTION bf{AC_SRC_OVER, 0, 128, 0};
    U bf_u32{};
    std::memcpy(&bf_u32, &bf, 4);
    CHECK(core(1883, {hDc, 0, 0, 8, 8, hSrcDc, 0, 0, 8, 8, bf_u32}) == 1); // AlphaBlend

    SelectObject(srcDc, oldSrcBmp);
    DeleteObject(srcBmp);
    DeleteDC(srcDc);
    SelectObject(dc, oldBmp);
    DeleteObject(dstBmp);
    DeleteDC(dc);
    DestroyWindow(parent);

    // 7. UI & rendering compatibility regressions:
    //    - Top-level WS_BORDER-only / bare windows gain WS_OVERLAPPEDWINDOW (min/max/close buttons)
    //    - Un-childed STATIC with parent != NULL becomes WS_CHILD (FileManCE2 splitter case)
    //    - CommandBar_AddBitmap adds standard/real bitmaps (non-stub) and reports height
    //    - SYS_COLOR_INDEX_FLAG (0x40000000) normalized in GetSysColor / GetSysColorBrush
    //    - GetWindow / GetDlgCtrlID / CopyRect / AdjustWindowRectEx / SetScrollRange
    write(buf + 1900, L"STATIC");
    write(buf + 1920, L"BorderTop");
    U hBorder = core(246, {0, buf + 1900, buf + 1920, WS_BORDER, 0, 0, 200, 120, 0, 0, 0, 0});
    CHECK(hBorder != 0);
    HWND wBorder = reinterpret_cast<HWND>(uintptr_t(hBorder));
    LONG borderStyle = GetWindowLongW(wBorder, GWL_STYLE);
    CHECK((borderStyle & WS_CAPTION) == WS_CAPTION);
    CHECK((borderStyle & WS_SYSMENU) != 0);
    CHECK((borderStyle & WS_MINIMIZEBOX) != 0);
    CHECK((borderStyle & WS_MAXIMIZEBOX) != 0);

    // Un-childed STATIC created with parent != NULL and no WS_POPUP/WS_CAPTION becomes WS_CHILD.
    U hSplit = core(246, {0, buf + 1900, 0, WS_VISIBLE, U(CW_USEDEFAULT), U(CW_USEDEFAULT),
                          U(CW_USEDEFAULT), U(CW_USEDEFAULT), hBorder, 77, 0, 0});
    CHECK(hSplit != 0);
    HWND wSplit = reinterpret_cast<HWND>(uintptr_t(hSplit));
    CHECK((GetWindowLongW(wSplit, GWL_STYLE) & WS_CHILD) != 0);
    CHECK(GetParent(wSplit) == wBorder);
    CHECK(core(693, {hSplit}) == 77); // GetDlgCtrlID
    CHECK(core(251, {hBorder, GW_CHILD}) == hSplit); // GetWindow

    // CommandBar_AddBitmap with HINST_COMMCTRL loads real standard toolbar bitmaps.
    U hCb = cc(3, {0, hBorder, 901}); // CommandBar_Create
    CHECK(hCb != 0);
    CHECK(int(cc(5, {hCb, 0xFFFFFFFFu, IDB_STD_SMALL_COLOR, 15, 16, 16})) >= 0); // CommandBar_AddBitmap
    CHECK(int(cc(12, {hCb})) > 0); // CommandBar_Height

    // SYS_COLOR_INDEX_FLAG normalization.
    CHECK(core(889, {0x40000000u | U(COLOR_WINDOW)}) == GetSysColor(COLOR_WINDOW));
    CHECK(core(937, {0x40000000u | U(COLOR_BTNFACE)}) == U(uintptr_t(GetSysColorBrush(COLOR_BTNFACE))));
    CHECK(cc(77, {0x40000000u | U(COLOR_WINDOW)}) == GetSysColor(COLOR_WINDOW));

    // CopyRect, AdjustWindowRectEx, SetScrollRange.
    RECT srcRc{10, 20, 110, 120};
    write(buf + 1960, srcRc);
    write(buf + 1980, RECT{});
    CHECK(core(96, {buf + 1980, buf + 1960}) == 1); // CopyRect
    RECT dstRc{};
    CHECK(mem.ReadBytes(buf + 1980, &dstRc, sizeof dstRc));
    CHECK(dstRc.left == 10 && dstRc.top == 20 && dstRc.right == 110 && dstRc.bottom == 120);
    CHECK(core(887, {buf + 1980, WS_OVERLAPPEDWINDOW, 0, 0}) == 1); // AdjustWindowRectEx
    CHECK(mem.ReadBytes(buf + 1980, &dstRc, sizeof dstRc));
    CHECK((dstRc.right - dstRc.left) > 100 && (dstRc.bottom - dstRc.top) > 100);
    CHECK(core(281, {hBorder, SB_VERT, 0, 100, 0}) == 1); // SetScrollRange

    CHECK(core(265, {hBorder}) == 1); // DestroyWindow

    // 8. CE WS_EX_* style round-trip, stale child window sweep, and custom clipboard formats.
    constexpr U kCeExStyleMask = 0xF4000000u;
    write(buf + 2048, L"STATIC");
    write(buf + 2080, L"Wave2Ex");
    U hEx = core(246, {kCeExStyleMask | U(WS_EX_TRANSPARENT), buf + 2048, buf + 2080, WS_BORDER,
                       0, 0, 120, 80, 0, 0, 0, 0});
    CHECK(hEx != 0);
    HWND wEx = reinterpret_cast<HWND>(uintptr_t(hEx));
    CHECK((core(259, {hEx, U(GWL_EXSTYLE)}) & kCeExStyleMask) == kCeExStyleMask);
    CHECK((U(GetWindowLongW(wEx, GWL_EXSTYLE)) & kCeExStyleMask) == 0);

    const U newEx = 0x84000000u | U(WS_EX_TRANSPARENT);
    U oldEx = core(258, {hEx, U(GWL_EXSTYLE), newEx});
    CHECK((oldEx & kCeExStyleMask) == kCeExStyleMask);
    CHECK((oldEx & U(WS_EX_TRANSPARENT)) != 0);
    CHECK((core(259, {hEx, U(GWL_EXSTYLE)}) & kCeExStyleMask) == (newEx & kCeExStyleMask));
    CHECK((U(GetWindowLongW(wEx, GWL_EXSTYLE)) & kCeExStyleMask) == 0);

    oldEx = core(258, {hEx, U(GWL_EXSTYLE), kCeExStyleMask | U(WS_EX_TRANSPARENT)});
    CHECK((oldEx & kCeExStyleMask) == (newEx & kCeExStyleMask));
    CHECK((core(259, {hEx, U(GWL_EXSTYLE)}) & kCeExStyleMask) == kCeExStyleMask);
    CHECK((U(GetWindowLongW(wEx, GWL_EXSTYLE)) & kCeExStyleMask) == 0);
    CHECK(core(265, {hEx}) == 1);

    write(buf + 2112, L"Parent");
    U hParent2 = core(246, {0, buf + 2048, buf + 2112, WS_BORDER, 0, 0, 160, 100, 0, 0, 0, 0});
    CHECK(hParent2 != 0);
    U hChild2 = core(246, {kCeExStyleMask | U(WS_EX_TRANSPARENT), buf + 2048, 0,
                           WS_CHILD | WS_VISIBLE, 10, 10, 40, 20, hParent2, 0, 0, 0});
    CHECK(hChild2 != 0);
    CHECK((core(259, {hChild2, U(GWL_EXSTYLE)}) & kCeExStyleMask) == kCeExStyleMask);
    CHECK(core(265, {hParent2}) == 1);
    CHECK(!IsWindow(reinterpret_cast<HWND>(uintptr_t(hChild2))));
    CHECK((core(259, {hChild2, U(GWL_EXSTYLE)}) & kCeExStyleMask) == 0);

    write(buf + 2144, L"WCECL.Wave2.CustomFmt");
    U clipFmt = core(673, {buf + 2144});
    CHECK(clipFmt >= 0xC000u);
    bool clipOpen = false;
    for (int attempt = 0; attempt < 50 && !clipOpen; ++attempt) {
        clipOpen = core(668, {0}) != 0;
        if (!clipOpen) Sleep(10);
    }
    CHECK(clipOpen);
    CHECK(core(677, {}) == 1); // EmptyClipboard
    U clipSrc = hle.Heap().Alloc(64);
    CHECK(clipSrc != 0);
    U clipPattern[16]{};
    for (U i = 0; i < 16u; ++i) clipPattern[i] = 0xC0DE0000u + i;
    write(clipSrc, clipPattern);
    CHECK(core(671, {clipFmt, clipSrc}) == clipSrc); // SetClipboardData
    U clipGot = core(672, {clipFmt});                // GetClipboardData
    CHECK(clipGot != 0);
    CHECK(hle.Heap().Size(clipGot) >= 64u);
    for (U i = 0; i < 16u; ++i)
        CHECK(read32(clipGot + i * 4) == clipPattern[i]);
    CHECK(hle.Heap().Free(clipGot));
    CHECK(hle.Heap().Free(clipSrc));
    CHECK(core(677, {}) == 1); // EmptyClipboard
    CHECK(core(669, {}) == 1); // CloseClipboard

    CHECK(loader.UnimplSummary().empty());
    std::puts("test_m4_wave2: PASS");
    return 0;
}
