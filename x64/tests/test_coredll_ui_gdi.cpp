#include "hle_gui_state.h"
#include <cstdio>
#include <cstdlib>
#include <cstring>

using namespace wcecl;
#define CHECK(expr)                                                                                                    \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!(expr))                                                                                                   \
        {                                                                                                              \
            std::fprintf(stderr, "line %d: %s\n", __LINE__, #expr);                                                    \
            std::abort();                                                                                              \
        }                                                                                                              \
    } while (false)

int main()
{
    MinimalHle hle;
    auto &loader = hle.Loader();
    auto &mem = hle.Memory();
    loader.EnableTrace();
    GuestCpu cpu(mem);
    loader.Bind(cpu);
    U base = mem.Allocate(0x20000, kRead | kWrite | kExec);
    CHECK(base >= 65536);
    cpu.SetTlsBase(base + 4096);
    cpu.Regs()[13] = base + 0x20000;
    const U p = base + 8192, q = p + 512, r = q + 512;
    auto write = [&](U addr, const auto &value) { CHECK(mem.WriteBytes(addr, &value, sizeof value)); };
    auto read = [&](U addr) {
        U value{};
        CHECK(mem.ReadBytes(addr, &value, 4));
        return value;
    };
    struct Export
    {
        U ordinal;
        const char *name;
    };
    constexpr Export exports[] = {{0, "RegisterClipboardFormat"},
                                  {105, "SubtractRect"},
                                  {221, "CharLowerW"},
                                  {222, "CharLowerBuffW"},
                                  {223, "CharUpperBuffW"},
                                  {224, "CharUpperW"},
                                  {290, "PostThreadMessageW"},
                                  {662, "SetCaretPos"},
                                  {664, "SetCaretBlinkTime"},
                                  {710, "SetKeyboardTarget"},
                                  {711, "GetKeyboardTarget"},
                                  {722, "CreateCursor"},
                                  {723, "CreateIconIndirect"},
                                  {724, "DestroyCursor"},
                                  {731, "ClipCursor"},
                                  {732, "GetClipCursor"},
                                  {736, "SetCursorPos"},
                                  {770, "ImmAssociateContext"},
                                  {771, "ImmConfigureIMEW"},
                                  {772, "ImmCreateIMCC"},
                                  {773, "ImmDestroyIMCC"},
                                  {774, "ImmEnumRegisterWordW"},
                                  {775, "ImmEscapeW"},
                                  {776, "ImmGenerateMessage"},
                                  {777, "ImmGetCandidateListW"},
                                  {778, "ImmGetCandidateListCountW"},
                                  {779, "ImmGetCandidateWindow"},
                                  {780, "ImmGetCompositionFontW"},
                                  {782, "ImmGetCompositionWindow"},
                                  {784, "ImmGetConversionListW"},
                                  {786, "ImmGetDefaultIMEWnd"},
                                  {787, "ImmGetDescriptionW"},
                                  {788, "ImmGetGuideLineW"},
                                  {789, "ImmGetIMCCLockCount"},
                                  {790, "ImmGetIMCCSize"},
                                  {791, "ImmGetIMCLockCount"},
                                  {793, "ImmGetProperty"},
                                  {794, "ImmGetRegisterWordStyleW"},
                                  {796, "ImmIsUIMessageW"},
                                  {797, "ImmLockIMC"},
                                  {798, "ImmLockIMCC"},
                                  {800, "ImmNotifyIME"},
                                  {801, "ImmReSizeIMCC"},
                                  {802, "ImmRegisterWordW"},
                                  {804, "ImmSIPanelState"},
                                  {807, "ImmSetCandidateWindow"},
                                  {808, "ImmSetCompositionFontW"},
                                  {809, "ImmSetCompositionStringW"},
                                  {810, "ImmSetCompositionWindow"},
                                  {812, "ImmSetHotKey"},
                                  {813, "ImmGetHotKey"},
                                  {815, "ImmSetStatusWindowPos"},
                                  {816, "ImmSimulateHotKey"},
                                  {817, "ImmUnlockIMC"},
                                  {818, "ImmUnlockIMCC"},
                                  {819, "ImmUnregisterWordW"},
                                  {820, "GetMouseMovePoints"},
                                  {824, "mouse_event"},
                                  {831, "MapVirtualKeyW"},
                                  {832, "PostKeybdMessage"},
                                  {833, "keybd_event"},
                                  {863, "GetMessageWNoWait"},
                                  {869, "SendNotifyMessageW"},
                                  {871, "MsgWaitForMultipleObjectsEx"},
                                  {872, "GetMessageSource"},
                                  {890, "SetSysColors"},
                                  {959, "EndDoc"},
                                  {960, "EndPage"},
                                  {961, "PlayEnhMetaFile"},
                                  {962, "SetAbortProc"},
                                  {963, "StartDocW"},
                                  {964, "StartPage"},
                                  {966, "EnumFontsW"},
                                  {1166, "TranslateCharsetInfo"},
                                  {1182, "ExtEscape"},
                                  {1198, "ImmCreateContext"},
                                  {1199, "ImmDestroyContext"},
                                  {1200, "ImmGetStatusWindowPos"},
                                  {1202, "SetWindowsHookExW"},
                                  {1203, "UnhookWindowsHookEx"},
                                  {1204, "CallNextHookEx"},
                                  {1205, "ImmAssociateContextEx"},
                                  {1206, "ImmDisableIME"},
                                  {1207, "ImmGetIMEFileNameW"},
                                  {1209, "ImmIsIME"},
                                  {1210, "ImmGetVirtualKey"},
                                  {1211, "ImmGetImeMenuItemsW"},
                                  {1225, "GetForegroundKeyboardTarget"},
                                  {1242, "ImmRequestMessageW"},
                                  {1419, "InSendMessage"},
                                  {1420, "GetQueueStatus"},
                                  {1454, "GetWindowTextWDirect"},
                                  {1500, "EnumPropsEx"},
                                  {1617, "ExtCreateRegion"},
                                  {1766, "ActivateKeyboardLayout"},
                                  {1767, "GetKeyboardLayoutList"},
                                  {1768, "LoadKeyboardLayoutW"},
                                  {1770, "InvertRect"},
                                  {1779, "GetCharABCWidths"},
                                  {1802, "GetForegroundKeyboardLayoutHandle"},
                                  {1822, "GetIconInfo"},
                                  {1877, "MulDiv"},
                                  {1885, "EnumFontFamiliesExW"},
                                  {1887, "GetCharABCWidthsI"},
                                  {1888, "GetFontData"},
                                  {1889, "GetOutlineTextMetricsW"},
                                  {2706, "SetWindowPosOnRotate"},
                                  {2715, "GetLayeredWindowAttributes"}};
    static_assert(std::size(exports) == 108);
    std::map<U, U> addresses;
    for (auto [ordinal, name] : exports)
    {
        CHECK(mem.WriteBytes(p, name, strlen(name) + 1));
        U entry = loader.GetProcAddressA(GuestLoader::kCore, p);
        CHECK(entry && (!ordinal || entry == loader.GetProcAddress(GuestLoader::kCore, ordinal)));
        CHECK(addresses.emplace(ordinal, entry).second);
    }
    auto api = [&](U ord, std::vector<U> args) {
        U result{};
        CHECK(cpu.CallGuest(addresses.at(ord), args, &result) == StopReason::ReturnSentinel);
        return result;
    };
    CHECK(api(224, {'a'}) == 'A' && api(221, {'Z'}) == 'z');
    write(p, L"aBc1");
    CHECK(api(224, {p}) == p && ReadWide(mem, p) == L"ABC1");
    CHECK(api(221, {p}) == p && ReadWide(mem, p) == L"abc1");
    CHECK(api(223, {p, 2}) == 2 && ReadWide(mem, p) == L"ABc1");
    CHECK(api(222, {p, 1}) == 1 && ReadWide(mem, p) == L"aBc1");
    write(p, RECT{0, 0, 50, 30});
    write(q, RECT{0, 0, 12, 30});
    CHECK(api(105, {p, p, q}));
    RECT expected{12, 0, 50, 30};
    RECT actual = ReadGui<RECT>(mem, p);
    CHECK(EqualRect(&expected, &actual));
    CHECK(!api(105, {r, p, p}) && !read(r + 8));
    write(p, L"WCECL.UiGdi.Test");
    U format = api(0, {p});
    CHECK(loader.GetProcAddress(GuestLoader::kCore, 673) == addresses.at(0));
    CHECK(format >= 0xc000 && format == RegisterClipboardFormatW(L"WCECL.UiGdi.Test"));

    struct Region
    {
        RGNDATAHEADER header;
        RECT box;
    };
    Region region{{sizeof(RGNDATAHEADER), RDH_RECTANGLES, 1, sizeof(RECT), expected}, expected};
    write(p, region);
    HRGN hrgn = ToHostHandle<HRGN>(api(1617, {0, sizeof region, p}));
    CHECK(hrgn && GetRgnBox(hrgn, &actual) == SIMPLEREGION && EqualRect(&expected, &actual));
    CHECK(DeleteObject(hrgn));
    CHECK(!api(1617, {0, sizeof(RGNDATAHEADER), p}));

    CHECK(api(1166, {1252, p, TCI_SRCCODEPAGE}));
    auto info = ReadGui<CHARSETINFO>(mem, p);
    CHECK(info.ciCharset == ANSI_CHARSET && info.ciACP == 1252);
    HDC dc = CreateCompatibleDC(nullptr);
    HFONT font = CreateFontW(-18, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET, OUT_TT_ONLY_PRECIS,
                             CLIP_DEFAULT_PRECIS, DEFAULT_QUALITY, DEFAULT_PITCH, L"Arial");
    CHECK(dc && font);
    auto old = SelectObject(dc, font);
    CHECK(old && old != HGDI_ERROR);
    U h = ToGuestHandle(dc);
    write(p, RECT{0, 0, 1, 1});
    CHECK(api(1770, {h, p}));
    U size = api(1888, {h, 0, 0, 0, 0});
    CHECK(size >= 16 && size != GDI_ERROR);
    CHECK(api(1888, {h, 0, 0, p, 16}) == 16);
    BYTE native[16]{}, guest[16]{};
    CHECK(GetFontData(dc, 0, 0, native, 16) == 16 && mem.ReadBytes(p, guest, 16) && !memcmp(native, guest, 16));
    constexpr U fixed = 216;
    size = api(1889, {h, 0, 0});
    CHECK(size > fixed && size < 65536);
    CHECK(size == GetOutlineTextMetricsW(dc, 0, nullptr) - sizeof(OUTLINETEXTMETRICW) + fixed);
    write(r + size, 0xfeed1234u);
    CHECK(api(1889, {h, size, r}) == size && read(r) == size && read(r + size) == 0xfeed1234u);
    for (U i = 200; i < fixed; i += 4)
    {
        U offset = read(r + i);
        CHECK(offset >= fixed && offset < size && !(offset & 1));
        auto name = ReadWide(mem, r + offset);
        CHECK(offset + 2 * (name.size() + 1) <= size);
        if (i == 200)
            CHECK(!name.empty());
    }
    CHECK(SelectObject(dc, old) && DeleteObject(font) && DeleteDC(dc));

    CHECK(api(804, {0, 0}) && api(804, {2, p}) && read(p) == 0);
    CHECK(api(804, {1, 0}) && api(804, {2, p}) && read(p) == 1);
    CHECK(!api(804, {2, 0}));
    U block = api(772, {64});
    CHECK(block && api(790, {block}) >= 64);
    U va = api(798, {block});
    CHECK(va && api(789, {block}) == 1);
    write(va, 0x1234abcdu);
    api(818, {block});
    CHECK(!api(789, {block}));
    CHECK(api(801, {block, 128}) == block && api(790, {block}) >= 128);
    va = api(798, {block});
    CHECK(va && read(va) == 0x1234abcdu);
    api(818, {block});
    CHECK(!api(773, {block}));
    U context = api(1198, {});
    if (context)
        CHECK(api(1199, {context}));
    U count = api(1767, {0, 0});
    CHECK(count && count < 1024);
    CHECK(api(1767, {count, r}) && read(r));
    CHECK(api(1802, {}));
    CHECK(api(831, {'A', MAPVK_VK_TO_VSC}) == MapVirtualKeyW('A', MAPVK_VK_TO_VSC));
    MSG msg{};
    PeekMessageW(&msg, nullptr, 0, 0, PM_NOREMOVE);
    constexpr U custom = WM_APP + 43;
    CHECK(api(290, {GetCurrentThreadId(), custom, 12, 34}));
    CHECK(api(871, {0, 0, 0, QS_POSTMESSAGE, MWMO_INPUTAVAILABLE}) == WAIT_OBJECT_0);
    CHECK(api(863, {p, UINT32_MAX, custom, custom}));
    CHECK(read(p + 4) == custom && read(p + 8) == 12 && read(p + 12) == 34);
    CHECK(loader.UnimplSummary().empty());
    return 0;
}