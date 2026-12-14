#include "minimal_hle.h"
#include <windows.h>
#include <commctrl.h>
#include <shlobj.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>

using namespace wcecl;
using U = uint32_t;

#define CHECK(expr) do { if (!(expr)) { \
    std::fprintf(stderr, "line %d: %s\n", __LINE__, #expr); \
    std::abort(); \
} } while (false)

int main() {
    MinimalHle hle;
    auto& mem = hle.Memory();
    auto& loader = hle.Loader();
    GuestCpu cpu(mem);
    loader.Bind(cpu);
    loader.EnableTrace();
    const U base = mem.Allocate(0x10000, kRead | kWrite | kExec);
    CHECK(base);
    cpu.SetTlsBase(base + 4096);
    cpu.Regs()[13] = base + 0x10000;
    const U buf = base + 0x2000;
    auto write = [&](U p, const auto& value) { CHECK(mem.WriteBytes(p, &value, sizeof value)); };
    auto read = [&](U p) {
        U value{};
        CHECK(mem.ReadBytes(p, &value, sizeof value));
        return value;
    };
    auto call = [&](U module, U ord, std::vector<U> args) {
        U entry = loader.GetProcAddress(module, ord);
        U result{};
        CHECK(entry && cpu.CallGuest(entry, args, &result) == StopReason::ReturnSentinel);
        return result;
    };
    auto core = [&](U ord, std::vector<U> args) {
        return call(GuestLoader::kCore, ord, std::move(args));
    };
    constexpr struct { U ordinal; const char* name; } exports[]{
        {295, "SHGetSpecialFolderPath"},
        {480, "ShellExecuteEx"},
        {481, "Shell_NotifyIcon"},
        {482, "SHGetFileInfo"},
        {483, "SHAddToRecentDocs"},
        {484, "SHCreateShortcut"},
        {485, "SHGetShortcutTarget"},
        {487, "SHLoadDIBitmap"},
        {488, "GetOpenFileNameW"},
        {489, "GetSaveFileNameW"},
        {573, "ExtractResource"},
        {727, "ExtractIconExW"},
        {738, "ImageList_Add"},
        {739, "ImageList_AddMasked"},
        {740, "ImageList_BeginDrag"},
        {741, "ImageList_CopyDitherImage"},
        {742, "ImageList_Create"},
        {743, "ImageList_Destroy"},
        {744, "ImageList_DragEnter"},
        {745, "ImageList_DragLeave"},
        {746, "ImageList_DragMove"},
        {747, "ImageList_DragShowNolock"},
        {748, "ImageList_Draw"},
        {749, "ImageList_DrawEx"},
        {750, "ImageList_DrawIndirect"},
        {751, "ImageList_EndDrag"},
        {752, "ImageList_GetBkColor"},
        {753, "ImageList_GetDragImage"},
        {754, "ImageList_GetIcon"},
        {755, "ImageList_GetIconSize"},
        {756, "ImageList_GetImageCount"},
        {757, "ImageList_GetImageInfo"},
        {758, "ImageList_LoadImage"},
        {759, "ImageList_Merge"},
        {760, "ImageList_Remove"},
        {761, "ImageList_Replace"},
        {762, "ImageList_ReplaceIcon"},
        {763, "ImageList_SetBkColor"},
        {764, "ImageList_SetDragCursorImage"},
        {765, "ImageList_SetIconSize"},
        {766, "ImageList_SetOverlayImage"},
        {767, "ImageList_Copy"},
        {768, "ImageList_Duplicate"},
        {769, "ImageList_SetImageCount"},
        {1169, "SipStatus"},
        {1170, "SipRegisterNotification"},
        {1171, "SipShowIM"},
        {1172, "SipGetInfo"},
        {1173, "SipSetInfo"},
        {1174, "SipEnumIM"},
        {1175, "SipGetCurrentIM"},
        {1176, "SipSetCurrentIM"},
        {1214, "SipSetDefaultRect"},
        {1488, "SHCreateShortcutEx"},
        {1837, "DPA_Create"},
        {1838, "DPA_CreateEx"},
        {1839, "DPA_Clone"},
        {1840, "DPA_DeleteAllPtrs"},
        {1841, "DPA_DeletePtr"},
        {1842, "DPA_Destroy"},
        {1843, "DPA_DestroyCallback"},
        {1844, "DPA_EnumCallback"},
        {1845, "DPA_GetPtr"},
        {1846, "DPA_GetPtrIndex"},
        {1847, "DPA_Grow"},
        {1848, "DPA_InsertPtr"},
        {1849, "DPA_Search"},
        {1850, "DPA_SetPtr"},
        {1851, "DPA_Sort"},
        {1852, "DSA_Create"},
        {1853, "DSA_Clone"},
        {1854, "DSA_DeleteAllItems"},
        {1855, "DSA_DeleteItem"},
        {1856, "DSA_Destroy"},
        {1857, "DSA_DestroyCallback"},
        {1858, "DSA_EnumCallback"},
        {1859, "DSA_GetItem"},
        {1860, "DSA_GetItemPtr"},
        {1861, "DSA_Grow"},
        {1862, "DSA_InsertItem"},
        {1863, "DSA_Search"},
        {1864, "DSA_SetItem"},
        {1865, "DSA_SetRange"},
        {1866, "DSA_Sort"},
        {1977, "SHLoadIndirectString"},
        {2869, "GetWindowAutoGesture"},
        {2870, "SetWindowAutoGesture"},
        {2871, "GetAnimateMessageInfo"},
        {2924, "CloseGestureInfoHandle"},
        {2925, "GetGestureInfo"},
        {2926, "GetGestureExtraArguments"},
        {2928, "RegisterDefaultGestureHandler"},
    };
    static_assert(std::size(exports) == 92);
    for (const auto& [ordinal, name] : exports) {
        CHECK(mem.WriteBytes(buf, name, std::strlen(name) + 1));
        U entry = loader.GetProcAddress(GuestLoader::kCore, ordinal);
        CHECK(entry && entry == loader.GetProcAddressA(GuestLoader::kCore, buf));
    }

    U list = core(742, {16, 12, ILC_COLOR24, 1, 1});
    CHECK(list && core(756, {list}) == 0);
    CHECK(core(769, {list, 2}) && core(756, {list}) == 2);
    CHECK(core(755, {list, buf, buf + 4}) && read(buf) == 16 && read(buf + 4) == 12);
    U copy = core(768, {list});
    CHECK(copy && copy != list && core(760, {copy, 0}));
    CHECK(core(756, {copy}) == 1 && core(756, {list}) == 2);
    CHECK(core(743, {list}) && core(743, {copy}));

    // ARM: compare two values, and increment *r1 then continue enumeration.
    const U cmp[]{0xe0400001, 0xe12fff1e};
    const U increment[]{0xe5910000, 0xe2800001, 0xe5810000, 0xe3a00001, 0xe12fff1e};
    write(base, cmp);
    write(base + 64, increment);
    write(buf, 0u);
    U dpa = core(1837, {4});
    CHECK(dpa && core(1848, {dpa, 0, 30}) == 0);
    CHECK(core(1848, {dpa, 1, 10}) == 1);
    CHECK(core(1851, {dpa, base, 0}));
    CHECK(read(dpa) == 2 && read(read(dpa + 4)) == 10);
    U clone = core(1839, {dpa, 0});
    CHECK(clone && clone != dpa && read(clone + 4) != read(dpa + 4));
    U cc = loader.FindModule(L"commctrl.dll");
    CHECK(cc && call(cc, 32, {clone, 1}) == 30);
    core(1844, {clone, base + 64, buf});
    CHECK(read(buf) == 2);
    CHECK(core(1842, {clone}) && core(1842, {dpa}));

    U dsa = core(1852, {4, 2});
    CHECK(dsa && core(1861, {dsa, 5}) && read(dsa) == 0 && read(dsa + 8) >= 5);
    const U values[]{42, 17, 9};
    write(buf + 16, values);
    CHECK(core(1865, {dsa, 0, 3, buf + 16}));
    CHECK(read(dsa) == 3 && read(core(1860, {dsa, 1})) == 17);
    core(1857, {dsa, base + 64, buf});
    CHECK(read(buf) == 5);

    CHECK(core(295, {0, buf, CSIDL_WINDOWS, 0}) && !ReadWide(mem, buf).empty());
    wchar_t dir[MAX_PATH]{}, file[MAX_PATH]{};
    DWORD len = GetTempPathW(MAX_PATH, dir);
    CHECK(len && len < MAX_PATH && GetTempFileNameW(dir, L"wce", 0, file));
    write(buf, file);
    constexpr wchar_t target[] = L"\\Windows\\app.exe";
    write(buf + 600, target);
    U created = core(484, {buf, buf + 600});
    U found = core(485, {buf, buf + 1200, MAX_PATH});
    CHECK(DeleteFileW(file));
    CHECK(created && found && ReadWide(mem, buf + 1200) == target);
    write(buf, L"plain text");
    CHECK(core(1977, {buf, buf + 100, 32, 0}) == S_OK && ReadWide(mem, buf + 100) == L"plain text");
    CHECK(!core(480, {0}) && cpu.LastError() == ERROR_INVALID_PARAMETER);

    CHECK(core(1169, {}) == 1 && core(1174, {0}) == 1);
    CHECK(!core(1171, {2}) && cpu.LastError() == ERROR_INVALID_PARAMETER);
    CHECK(core(1171, {1}));
    RECT rect{1, 2, 100, 120};
    write(buf + 80, rect);
    CHECK(core(1214, {buf + 80}));
    write(buf, 48u);
    write(buf + 40, 123u);
    write(buf + 44, 456u);
    CHECK(core(1172, {buf}) && read(buf + 4) == 3);
    CHECK(read(buf + 24) == 1 && read(buf + 36) == 120);
    CHECK(!read(buf + 40) && read(buf + 44) == 456);
    write(buf + 4, 0xfcu);
    CHECK(core(1173, {buf}) && core(1172, {buf}) && read(buf + 4) == 4);
    CHECK(core(1175, {buf}) && read(buf) == 0x42429667);
    write(buf, 123u);
    CHECK(core(1176, {buf}));
    // ARM: copy IMENUMINFO.clsid.Data1 from [r0,#520] to the literal address.
    const U enumIm[]{0xe5901208, 0xe59f2004, 0xe5821000, 0xe12fff1e, buf + 64};
    write(base + 128, enumIm);
    write(buf + 64, 0u);
    CHECK(core(1174, {base + 128}) == 1 && read(buf + 64) == 123);

    CHECK(!core(2924, {0}) && cpu.LastError() == ERROR_INVALID_HANDLE);
    CHECK(!core(2925, {0, buf}) && cpu.LastError() == ERROR_INVALID_PARAMETER);
    CHECK(!core(2926, {0, 0, 0}) && cpu.LastError() == ERROR_INVALID_HANDLE);
    CHECK(!core(2870, {0, buf}) && cpu.LastError() == ERROR_INVALID_WINDOW_HANDLE);
    HWND window = CreateWindowExW(0, L"STATIC", L"", WS_POPUP, 0, 0, 50, 50,
                                  nullptr, nullptr, GetModuleHandleW(nullptr), nullptr);
    CHECK(window);
    U h = U(reinterpret_cast<uintptr_t>(window));
    CHECK(core(1170, {h}));
    CHECK(core(2928, {h, 1}));
    const U wag[]{32, 6, 111, 222, 0, 10, 12, 0x0201};
    write(buf, wag);
    CHECK(core(2870, {h, buf}));
    write(buf + 64, 32u);
    CHECK(core(2869, {h, buf + 64}));
    for (U i = 0; i < 8; ++i) CHECK(read(buf + 64 + i * 4) == wag[i]);
    write(buf, 16u);
    CHECK(core(2871, {h, 42, 0xfffe0003, buf}) && read(buf + 4) == 42);
    CHECK(DestroyWindow(window));
    CHECK(loader.UnimplSummary().empty());
    return 0;
}
