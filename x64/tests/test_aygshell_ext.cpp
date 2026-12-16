#include "minimal_hle.h"
#include "wce_vfs_x64.h"
#include <windows.h>
#include <commctrl.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>

using namespace wcecl;
using U = uint32_t;
#define CHECK(x)                                                                                                   \
    do {                                                                                                           \
        if (!(x)) {                                                                                                \
            std::fprintf(stderr, "line %d: %s\n", __LINE__, #x);                                                   \
            std::abort();                                                                                          \
        }                                                                                                          \
    } while (false)

namespace {
struct GestureNotice {
    NMHDR hdr;
    POINT point;
    DWORD item;
};
GestureNotice notice{};
LRESULT CALLBACK ParentProc(HWND h, UINT msg, WPARAM w, LPARAM l) {
    if (msg == WM_NOTIFY && l && reinterpret_cast<NMHDR*>(l)->code == 1000) {
        memcpy(&notice, reinterpret_cast<void*>(l), sizeof notice);
        CHECK(w == notice.hdr.idFrom);
        return 1;
    }
    return DefWindowProcW(h, msg, w, l);
}

// Minimal PE32 with a bitmap, a nested menu, a string block and a CE bar.
U Resources(GuestMemory& mem) {
    U base = mem.Allocate(8192, kRead | kWrite);
    CHECK(base);
    auto put = [&](U off, const auto& value) { CHECK(mem.WriteBytes(base + off, &value, sizeof value)); };
    IMAGE_DOS_HEADER dos{};
    dos.e_magic = IMAGE_DOS_SIGNATURE;
    dos.e_lfanew = 128;
    put(0, dos);
    IMAGE_NT_HEADERS32 nt{};
    nt.Signature = IMAGE_NT_SIGNATURE;
    nt.FileHeader.Machine = IMAGE_FILE_MACHINE_ARM;
    nt.FileHeader.SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER32);
    nt.FileHeader.NumberOfSections = 1;
    nt.OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR32_MAGIC;
    nt.OptionalHeader.SizeOfImage = 8192;
    nt.OptionalHeader.NumberOfRvaAndSizes = IMAGE_NUMBEROF_DIRECTORY_ENTRIES;
    nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE] = {4096, 4096};
    put(128, nt);
    put(4096 + 14, WORD(4));
    U index{};
    auto resource = [&](U type, U id, const auto& value) {
        U dir = 64 + index * 64, payload = 0x1400 + index * 256;
        put(4096 + 16 + index * 8, type);
        put(4096 + 20 + index * 8, 0x80000000u | dir);
        put(4096 + dir + 14, WORD(1));
        put(4096 + dir + 16, id);
        put(4096 + dir + 20, 0x80000000u | (dir + 24));
        put(4096 + dir + 38, WORD(1));
        put(4096 + dir + 40, 0x409u);
        put(4096 + dir + 44, dir + 48);
        IMAGE_RESOURCE_DATA_ENTRY data{payload, U(sizeof value), 0, 0};
        put(4096 + dir + 48, data);
        put(payload, value);
        ++index;
    };
    struct {
        BITMAPINFOHEADER header;
        DWORD pixel;
    } bmp{{sizeof(BITMAPINFOHEADER), 1, 1, 1, 32, BI_RGB}, 0xff00};
    resource(2, 5, bmp);
    WORD menu[] = {0, 0, MF_POPUP | MF_END, 'F', 'i', 'l', 'e', 0, MF_END, 99, 'G', 'o', 0};
    resource(4, 7, menu);
    WORD strings[20] = {0, 4, 'T', 'e', 's', 't'};
    resource(6, 1, strings);
    WORD bar[] = {7, 2, 0xffff, 41, TBSTATE_ENABLED, 0, 1, 0, 0, 0xffff, 42, TBSTATE_ENABLED, 0, 0, 0, 0xffff};
    resource(10, 8, bar);
    return base;
}
} // namespace

int main() {
    MinimalHle hle;
    auto& mem = hle.Memory();
    auto& loader = hle.Loader();
    GuestCpu cpu(mem);
    loader.Bind(cpu);
    U base = mem.Allocate(0x10000, kRead | kWrite | kExec);
    CHECK(base);
    cpu.SetTlsBase(base + 4096);
    cpu.Regs()[13] = base + 0x10000;
    U dll = loader.FindModule(L"aygshell.dll");
    CHECK(dll);
    auto invoke = [&](U entry, const std::vector<U>& args) {
        CHECK(entry);
        U value{};
        CHECK(cpu.CallGuest(entry, args, &value, nullptr) == StopReason::ReturnSentinel);
        return value;
    };
    auto call = [&](U ordinal, const std::vector<U>& args) {
        return invoke(loader.GetProcAddress(dll, ordinal), args);
    };
    auto core = [&](U ordinal, const std::vector<U>& args) {
        return invoke(loader.GetProcAddress(GuestLoader::kCore, ordinal), args);
    };
    auto named = [&](const char* name) {
        CHECK(mem.WriteBytes(base, name, strlen(name) + 1));
        return loader.GetProcAddressA(dll, base);
    };
    auto put = [&](U p, const auto& value) { CHECK(mem.WriteBytes(p, &value, sizeof value)); };
    auto get = [&](U p) {
        U v{};
        CHECK(mem.ReadBytes(p, &v, 4));
        return v;
    };
    struct Export {
        U ordinal;
        const char* name;
    };
    constexpr Export exports[] = {
        {2, "SHGetAppKeyAssoc"},
        {3, "SHSetAppKeyWndAssoc"},
        {4, "SHSipInfo"},
        {9, "SHInitExtraControls"},
        {10, "SHCloseApps"},
        {15, "Shell_Alloc"},
        {16, "Shell_Free"},
        {17, "Shell_AllocString"},
        {18, "Shell_CatStrAlloc"},
        {19, "Shell_LoadStringAlloc"},
        {21, "SHSipPreference"},
        {22, "SHAppNotifyDone"},
        {23, "PathFindExtension"},
        {24, "PathAddBackslash"},
        {25, "PathRemoveBackslash"},
        {26, "PathCombine"},
        {27, "PathFindFileName"},
        {28, "PathIsRelative"},
        {30, "SHHandleSipChange"},
        {31, "SHHandleActivate"},
        {32, "SHMessageBox"},
        {33, "SHForceBaseState"},
        {34, "SHCreateMenuBar"},
        {35, "SHCreateWorkerWindow"},
        {36, "SHCommandBar_GetCommandBarByID"},
        {37, "SHCommandBar_EnableCommand"},
        {38, "SHCommandBar_GetClientRect"},
        {39, "SHInputDialog"},
        {40, "SHRecognizeGesture"},
        {42, "PathRemoveBlanks"},
        {51, "StrStrI"},
        {52, "CancelSIPUp"},
        {53, "SHCreateSystemFont"},
        {56, "SHInitDialog"},
        {57, "SHTrackPopupMenu"},
        {64, "SHLoadImageResource"},
        {65, "SHFullScreen"},
        {69, "SHDoneButton"},
        {74, "SHCreateMenuBarInternal"},
        {75, "SHLoadImageFile"},
        {76, "SHHdrGrpSepLineDraw"},
        {83, "SHHandleWMSettingChange"},
        {84, "SHHandleWMActivate"},
        {88, "SHSetNavBarText"},
        {90, "SHGetAutoRunPath"},
        {97, "SHSendBackToFocusWindow"},
        {108, "SHCreateNewItem"},
        {113, "SHChangeNotifyRegister"},
        {114, "SHChangeNotifyDeregister"},
        {115, "SHChangeNotifyFree"},
        {155, "SHNotificationAdd"},
        {156, "SHNotificationUpdate"},
        {157, "SHNotificationRemove"},
        {173, "SHNotificationGetData"},
        {183, "SHNavigateBack"},
        {188, "SHFindMenuBar"},
        {231, "SHSetInputContext"},
        {232, "SHGetInputContext"},
        {2011, "ExitWindowsEx"},
        {47, "SubClassThisWindow"},
        {48, "SHCheckForContextMenu"},
        {71, "SHFontMgrCreate"},
        {72, "SHFontMgrManageFonts"},
        {73, "SHFontMgrDestroy"},
        {89, "SHLoadFormattedImageFile"},
        {96, "SHGetDeviceFeatureLevel"},
        {100, "SHLoadContextMenuExtensions"},
        {101, "SHInvokeContextMenuCommand"},
        {102, "SHFreeContextMenuExtensions"},
        {2021, "DMProcessConfigXML"},
        {14, "Shell_HeapCreate"},
        {20, "Shell_RegAllocString"},
        {116, "PathIsPrefix"},
        {54, "SHFillRectClr"},
        {55, "SHColorDisplay"},
        {59, "SHSetWindowBits"},
        {66, "SHMenuBar_GetMenu"},
        {136, "SHDrawUnderlineColor"},
        {58, "SHDrawUnderline"},
        {130, "SHBoldFontAllowed"},
        {129, "SHInvalidateScreen"},
        {131, "SHSetForegroundLastActivePopup"},
        {91, "SHLoadMenuPopup"},
        {94, "SHIsPreRapierApp"},
        {104, "SHBox"},
        {103, "SHBoxEx"},
        {8, "SHImListPopup"},
        {128, "SHGetEmergencyCallList"},
        {2006, "SHIdleTimerReset"},
    };
    for (auto e : exports) {
        U entry = named(e.name);
        CHECK(entry && entry == loader.GetProcAddress(dll, e.ordinal));
    }
    U p = base + 0x2000, out = p + 512;
    CHECK(call(9, {}));
    WNDCLASSW wc{};
    wc.lpfnWndProc = ParentProc;
    wc.hInstance = GetModuleHandleW(nullptr);
    wc.lpszClassName = L"AygExtTest";
    CHECK(RegisterClassW(&wc));
    HWND parent = CreateWindowExW(0, wc.lpszClassName, L"", WS_OVERLAPPEDWINDOW, 10, 10, 320, 240, nullptr, nullptr,
                                  wc.hInstance, nullptr);
    CHECK(parent);
    U h = U(UINT_PTR(parent));
    hle.SetWindowMode(true, std::pair{320, 480});
    CHECK(!call(56, {0}));
    CHECK(!call(34, {0}));
    put(p, 31u);
    CHECK(!call(74, {p}));
    U mbi[] = {36, h, 1 | 4 | 8, 0, 0, 0, 0, 0, RGB(1, 2, 3)};
    put(p, mbi);
    CHECK(call(34, {p}));
    U bar = get(p + 28);
    CHECK(bar && call(188, {h}) == bar && call(36, {h, 0}) == bar);
    CHECK(call(38, {bar, out}));
    CHECK(!GetMenu(parent));
    CHECK(DestroyWindow(HWND(UINT_PTR(bar))));

    CHECK(call(21, {h, 0}));
    U dlg[] = {1, h, 1 | 2 | 8 | 32, 0, 0};
    put(p, dlg);
    CHECK(call(56, {p}));
    CHECK(GetMenu(parent) && GetMenuItemID(GetMenu(parent), 0) == IDOK);
    CHECK(call(69, {h, 1}) && GetMenuItemCount(GetMenu(parent)) == 1);
    CHECK(call(69, {h, 2}) && !GetMenu(parent));
    dlg[2] = 4 | 1;
    put(p, dlg);
    CHECK(call(56, {p}));
    RECT client{};
    CHECK(GetClientRect(parent, &client) && client.right > 0 && client.bottom > 0);
    put(p, 48u);
    CHECK(call(4, {225, 0, p, 0}) && get(p + 4) == 2);
    CHECK(get(p + 16) == 320 && get(p + 20) == 480);
    put(p + 4, 1u);
    RECT panel{0, 300, 320, 480};
    put(p + 24, panel);
    CHECK(call(4, {224, 0, p, 0}));
    put(out, 12u);
    put(out + 8, 0u);
    CHECK(call(83, {h, 224, 0, out}) && get(out + 8) == 1);
    CHECK(call(31, {h, WA_INACTIVE, 0, out, 0}) && get(out + 8) == 3);
    CHECK(invoke(named("SHSipGetInfo"), {p}) && get(p + 4) == 0);
    CHECK(call(84, {h, WA_ACTIVE, 0, out, 0}) && get(out + 8) == 7);
    CHECK(call(4, {225, 0, p, 0}) && get(p + 4) == 1 && get(p + 28) == 300);
    CHECK(call(65, {h, 8}));
    CHECK(call(30, {h, 0, 0, out}) && !(get(out + 8) & 1));
    put(p, 39u);
    CHECK(!call(4, {225, 0, p, 0}));

    U image = Resources(mem);
    mbi[2] = 0;
    mbi[3] = 8;
    mbi[4] = image;
    put(p, mbi);
    CHECK(call(74, {p}));
    bar = get(p + 28);
    HWND toolbar = HWND(UINT_PTR(bar));
    HMENU m = GetMenu(parent);
    CHECK(m && call(66, {bar, 0}) == U(UINT_PTR(m)));
    CHECK(GetMenuItemCount(m) == 2 && GetMenuItemID(m, 1) == 42);
    CHECK(GetMenuItemID(GetSubMenu(m, 0), 0) == 99);
    wchar_t text[32]{};
    CHECK(GetMenuStringW(m, 0, text, 32, MF_BYPOSITION) == 4 && wcscmp(text, L"Test") == 0);
    CHECK(SendMessageW(toolbar, TB_BUTTONCOUNT, 0, 0) == 2);
    CHECK(SendMessageW(toolbar, 0x591, 0, 41) == LPARAM(GetSubMenu(m, 0)));
    CHECK(call(37, {bar, 42, 0}) && (GetMenuState(m, 42, MF_BYCOMMAND) & MF_GRAYED));
    CHECK(call(37, {bar, 42, 1}) && !(GetMenuState(m, 42, MF_BYCOMMAND) & MF_GRAYED));
    CHECK(SetMenu(parent, nullptr));
    CHECK(DestroyWindow(toolbar));
    CHECK(!IsMenu(m));

    m = CreateMenu();
    CHECK(m && AppendMenuW(m, MF_STRING, 123, L"Open"));
    mbi[2] = 16;
    mbi[3] = U(UINT_PTR(m));
    put(p, mbi);
    CHECK(call(34, {p}) && GetMenu(parent) == m && call(188, {h}) == get(p + 28));
    CHECK(call(69, {h, 1}) && GetMenuItemCount(m) == 2);
    CHECK(call(69, {h, 2}) && GetMenuItemCount(m) == 1);
    U bitmap = call(64, {image, 5});
    CHECK(bitmap && DeleteObject(HBITMAP(UINT_PTR(bitmap))));
    U str = call(19, {image, 1});
    CHECK(str && ReadWide(mem, str) == L"Test");
    U joined = call(18, {str, str});
    CHECK(joined && ReadWide(mem, joined) == L"TestTest");
    call(16, {str});
    call(16, {joined});

    const std::wstring hostBmp = hle.Vfs().TempDir() + L"\\wcecl_ayg_dib_test.bmp";
    {
        BITMAPFILEHEADER fh{};
        fh.bfType = 0x4D42;
        fh.bfOffBits = DWORD(sizeof(BITMAPFILEHEADER) + sizeof(BITMAPINFOHEADER));
        fh.bfSize = fh.bfOffBits + 4;
        BITMAPINFOHEADER ih{};
        ih.biSize = LONG(sizeof ih);
        ih.biWidth = 1;
        ih.biHeight = 1;
        ih.biPlanes = 1;
        ih.biBitCount = 32;
        ih.biCompression = BI_RGB;
        ih.biSizeImage = 4;
        std::vector<BYTE> bytes(fh.bfOffBits + 4, 0);
        memcpy(bytes.data(), &fh, sizeof fh);
        memcpy(bytes.data() + sizeof fh, &ih, sizeof ih);
        bytes[fh.bfOffBits] = 1;
        bytes[fh.bfOffBits + 1] = 2;
        bytes[fh.bfOffBits + 2] = 3;
        HANDLE file = ::CreateFileW(hostBmp.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                                    FILE_ATTRIBUTE_NORMAL, nullptr);
        CHECK(file != INVALID_HANDLE_VALUE);
        DWORD written{};
        CHECK(::WriteFile(file, bytes.data(), DWORD(bytes.size()), &written, nullptr) &&
              written == DWORD(bytes.size()));
        ::CloseHandle(file);
    }
    struct GuestBitmap32 {
        LONG type, width, height, stride;
        WORD planes, bpp;
        U bits;
    };
    static_assert(sizeof(GuestBitmap32) == 24);
    auto guestDibBits = [&](U bitmap) {
        CHECK(bitmap);
        put(out + 20, 0u);
        CHECK(core(918, {bitmap, U(sizeof(DIBSECTION)), out}) == 84);
        GuestBitmap32 bits{};
        CHECK(mem.ReadBytes(out, &bits, sizeof bits));
        return bits.bits;
    };
    put(p, L"\\Temp\\wcecl_ayg_dib_test.bmp");
    U imageFile = call(75, {p});
    CHECK(guestDibBits(imageFile) && core(912, {imageFile}));
    U diBitmap = core(487, {p});
    CHECK(guestDibBits(diBitmap) && core(912, {diBitmap}));
    ::DeleteFileW(hostBmp.c_str());

    HWND child = CreateWindowExW(0, L"STATIC", L"", WS_CHILD, 0, 0, 8, 8, parent, HMENU(UINT_PTR(23)), wc.hInstance,
                                 nullptr);
    CHECK(child);
    U gesture[] = {20, U(UINT_PTR(child)), 17, 28, 3};
    put(p, gesture);
    CHECK(call(40, {p}) == 1000);
    CHECK(notice.hdr.hwndFrom == child && notice.hdr.idFrom == 23 && notice.hdr.code == 1000);
    CHECK(notice.point.x == 17 && notice.point.y == 28);
    put(p, 16u);
    CHECK(call(40, {p}) == 0);
    CHECK(call(3, {0xc1, h}));
    put(p, L"sample.exe");
    CHECK(call(2, {p}) == 0 && call(3, {0xc1, 0}));
    CHECK(invoke(named("SHGetDocumentsString"), {p, 64}) && ReadWide(mem, p) == L"My Documents");
    CHECK(!invoke(named("SHGetDocumentsString"), {p, 3}));
    CHECK(call(88, {h, p}) && GetWindowTextW(parent, text, 32) > 0 && wcscmp(text, L"My Documents") == 0);
    CHECK(!call(90, {p}) && ReadWide(mem, p).empty());

    U data[] = {56, 7, 1, 20, 0, 3, 0x12345678, 2, 3, 4, h, 0, 0, 0};
    put(p, data);
    put(out, 56u);
    CHECK(call(155, {p}) == ERROR_SUCCESS);
    CHECK(call(173, {p + 24, 7, out}) == 0 && get(out + 12) == 20);
    CHECK(call(173, {p + 24, 8, out}) == ERROR_FILE_NOT_FOUND);
    put(p + 8, 2u);
    put(p + 12, 45u);
    CHECK(call(156, {2, p}) == 0);
    CHECK(call(173, {p + 24, 7, out}) == 0 && get(out + 12) == 45 && get(out + 8) == 1);
    put(p + 20, 0x600du);
    CHECK(call(156, {0x200u, p}) == 0);
    put(out, 56u);
    CHECK(call(173, {p + 24, 7, out}) == 0 && get(out + 20) == 0x600du && get(out + 12) == 45);
    put(out, 16u);
    CHECK(call(173, {p + 24, 7, out}) == ERROR_INSUFFICIENT_BUFFER && get(out) == 56);
    put(out, 0u);
    put(out + 4, 0xA5A5A5A5u);
    CHECK(call(173, {p + 24, 7, out}) == ERROR_INSUFFICIENT_BUFFER);
    CHECK(get(out) == 0 && get(out + 4) == 0xA5A5A5A5u);
    CHECK(call(157, {p + 24, 7}) == 0);
    CHECK(call(173, {p + 24, 7, out}) == ERROR_FILE_NOT_FOUND);
    CHECK(call(156, {2, p}) == ERROR_FILE_NOT_FOUND);
    CHECK(call(155, {0}) == ERROR_INVALID_PARAMETER);
    CHECK(call(128, {}) == U(E_NOTIMPL));
    CHECK(call(108, {0, 0}) == U(E_NOTIMPL));
    CHECK(call(2011, {0, 0}) == 0);

    put(p, L"\\dir\\file.txt");
    CHECK(call(23, {p}) == p + 18 && call(27, {p}) == p + 10);
    put(out, L"FILE");
    CHECK(call(51, {p, out}) == p + 10);
    CHECK(DestroyWindow(parent));
    CHECK(UnregisterClassW(wc.lpszClassName, wc.hInstance));
    return 0;
}
