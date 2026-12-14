#include "hle_gui_state.h"
#include "guest_dpa_dsa.h"
#include "guest_rsrc.h"

#include <commctrl.h>
#include <commdlg.h>
#include <shlobj.h>
#include <algorithm>
#include <array>
#include <string>
#include <vector>

namespace wcecl {
namespace {

std::vector<wchar_t> ReadDoubleNullWide(GuestMemory& mem, U va) {
    if (!va) return {};
    std::vector<wchar_t> out;
    bool prev_zero = false;
    for (size_t i = 0; i < 65536; ++i) {
        wchar_t ch{};
        if (!mem.ReadBytes(U(va + i * 2), &ch, 2)) break;
        out.push_back(ch);
        if (ch == 0) {
            if (prev_zero) return out;
            prev_zero = true;
        } else {
            prev_zero = false;
        }
    }
    out.push_back(0);
    out.push_back(0);
    return out;
}

bool WriteWideBuffer(GuestMemory& mem, U va, U max_chars, const wchar_t* src) {
    if (!va || !max_chars || !src) return true;
    size_t len = wcslen(src);
    if (len >= max_chars) len = max_chars - 1;
    std::vector<wchar_t> buf(len + 1, 0);
    if (len) memcpy(buf.data(), src, len * sizeof(wchar_t));
    return mem.WriteBytes(va, buf.data(), buf.size() * sizeof(wchar_t));
}

bool DoFileDialog(GuestMemory& mem, U p, bool save) {
    if (!p) return false;
    std::array<U, 19> a{};
    if (!mem.ReadBytes(p, a.data(), 76) || a[0] < 76) return false;

    auto filter = ReadDoubleNullWide(mem, a[3]);
    auto init_dir = a[11] ? ReadWide(mem, a[11]) : std::wstring{};
    auto title = a[12] ? ReadWide(mem, a[12]) : std::wstring{};
    auto def_ext = a[15] ? ReadWide(mem, a[15]) : std::wstring{};

    U max_file = std::clamp<U>(a[8], 1u, 32768u);
    std::vector<wchar_t> file_buf(max_file, 0);
    if (a[7] && a[8]) {
        auto initial = ReadWide(mem, a[7]);
        size_t copy = std::min<size_t>(initial.size(), max_file - 1);
        if (copy) memcpy(file_buf.data(), initial.data(), copy * sizeof(wchar_t));
    }

    U max_title = std::min<U>(a[10], 32768u);
    std::vector<wchar_t> title_buf(max_title ? max_title : 1, 0);

    OPENFILENAMEW ofn{};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = Win(a[1]);
    ofn.lpstrFilter = filter.empty() ? nullptr : filter.data();
    ofn.nFilterIndex = a[6];
    ofn.lpstrFile = a[7] ? file_buf.data() : nullptr;
    ofn.nMaxFile = a[7] ? max_file : 0;
    ofn.lpstrFileTitle = (a[9] && max_title) ? title_buf.data() : nullptr;
    ofn.nMaxFileTitle = (a[9] && max_title) ? max_title : 0;
    ofn.lpstrInitialDir = a[11] ? init_dir.c_str() : nullptr;
    ofn.lpstrTitle = a[12] ? title.c_str() : nullptr;
    ofn.Flags = a[13] & ~DWORD(OFN_ENABLEHOOK | OFN_ENABLETEMPLATE | OFN_ENABLETEMPLATEHANDLE);
    ofn.lpstrDefExt = a[15] ? def_ext.c_str() : nullptr;

    BOOL ok = save ? ::GetSaveFileNameW(&ofn) : ::GetOpenFileNameW(&ofn);
    if (!ok) return false;

    if (a[7] && a[8]) WriteWideBuffer(mem, a[7], max_file, file_buf.data());
    if (a[9] && max_title) WriteWideBuffer(mem, a[9], max_title, title_buf.data());
    a[6] = ofn.nFilterIndex;
    a[13] = ofn.Flags;
    a[14] = U(ofn.nFileOffset) | (U(ofn.nFileExtension) << 16);
    return mem.WriteBytes(p, a.data(), 76);
}

} // namespace

void MinimalHle::RegisterShellControls() {
    auto& g = *gui_;
    auto reg_dll = [this, &g](uint32_t base, uint16_t ord, const char* name, auto fn) {
        if (!base) return;
        loader_.RegisterFunction(base, ord, name, [&g, handler = BindApi(fn)](GuestCpu& cpu) {
            WithGuiContext(g, cpu, handler);
        });
    };

    const uint32_t core = GuestLoader::kCore;
    const uint32_t commctrl = loader_.FindModule(L"commctrl.dll");
    const uint32_t commdlg = loader_.FindModule(L"commdlg.dll");
    const uint32_t aygshell = loader_.FindModule(L"aygshell.dll");
    const uint32_t ceshell = loader_.FindModule(L"ceshell.dll");

    // 32-bit guest-heap DPA/DSA registered on both COREDLL.dll and commctrl.dll
    // so apps importing from either DLL share the exact same ABI layout.
    auto dpa_create = [this](int32_t grow) { return GuestDpaCreate(mem_, heap_, grow); };
    auto dpa_create_ex = [this](int32_t grow, U hheap) {
        return GuestDpaCreateEx(mem_, heap_, grow, hheap);
    };
    auto dpa_destroy = [this](U hdpa) { return GuestDpaDestroy(mem_, heap_, hdpa) ? 1 : 0; };
    auto dpa_insert = [this](U hdpa, int32_t idx, U ptr) {
        return GuestDpaInsertPtr(mem_, heap_, hdpa, idx, ptr);
    };
    auto dpa_get = [this](U hdpa, int32_t idx) { return GuestDpaGetPtr(mem_, hdpa, idx); };
    auto dpa_set = [this](U hdpa, int32_t idx, U ptr) {
        return GuestDpaSetPtr(mem_, heap_, hdpa, idx, ptr) ? 1 : 0;
    };
    auto dpa_del = [this](U hdpa, int32_t idx) { return GuestDpaDeletePtr(mem_, hdpa, idx); };
    auto dpa_del_all = [this](U hdpa) { return GuestDpaDeleteAllPtrs(mem_, hdpa) ? 1 : 0; };
    auto dpa_find = [this](U hdpa, U ptr) { return GuestDpaGetPtrIndex(mem_, hdpa, ptr); };

    auto dsa_create = [this](int32_t item_size, int32_t grow) {
        return GuestDsaCreate(mem_, heap_, item_size, grow);
    };
    auto dsa_destroy = [this](U hdsa) { return GuestDsaDestroy(mem_, heap_, hdsa) ? 1 : 0; };
    auto dsa_insert = [this](U hdsa, int32_t idx, U item) {
        return GuestDsaInsertItem(mem_, heap_, hdsa, idx, item);
    };
    auto dsa_get_ptr = [this](U hdsa, int32_t idx) { return GuestDsaGetItemPtr(mem_, hdsa, idx); };
    auto dsa_get = [this](U hdsa, int32_t idx, U out) {
        return GuestDsaGetItem(mem_, hdsa, idx, out) ? 1 : 0;
    };
    auto dsa_set = [this](U hdsa, int32_t idx, U item) {
        return GuestDsaSetItem(mem_, heap_, hdsa, idx, item) ? 1 : 0;
    };
    auto dsa_del = [this](U hdsa, int32_t idx) { return GuestDsaDeleteItem(mem_, hdsa, idx) ? 1 : 0; };
    auto dsa_del_all = [this](U hdsa) { return GuestDsaDeleteAllItems(mem_, hdsa) ? 1 : 0; };

    reg_dll(core, 1837, "DPA_Create", dpa_create);
    reg_dll(core, 1838, "DPA_CreateEx", dpa_create_ex);
    reg_dll(core, 1842, "DPA_Destroy", dpa_destroy);
    reg_dll(core, 1848, "DPA_InsertPtr", dpa_insert);
    reg_dll(core, 1845, "DPA_GetPtr", dpa_get);
    reg_dll(core, 1850, "DPA_SetPtr", dpa_set);
    reg_dll(core, 1841, "DPA_DeletePtr", dpa_del);
    reg_dll(core, 1840, "DPA_DeleteAllPtrs", dpa_del_all);
    reg_dll(core, 1846, "DPA_GetPtrIndex", dpa_find);
    reg_dll(core, 1852, "DSA_Create", dsa_create);
    reg_dll(core, 1856, "DSA_Destroy", dsa_destroy);
    reg_dll(core, 1862, "DSA_InsertItem", dsa_insert);
    reg_dll(core, 1860, "DSA_GetItemPtr", dsa_get_ptr);
    reg_dll(core, 1859, "DSA_GetItem", dsa_get);
    reg_dll(core, 1864, "DSA_SetItem", dsa_set);
    reg_dll(core, 1855, "DSA_DeleteItem", dsa_del);
    reg_dll(core, 1854, "DSA_DeleteAllItems", dsa_del_all);

    reg_dll(commctrl, 50, "DPA_Create", dpa_create);
    reg_dll(commctrl, 31, "DPA_Destroy", dpa_destroy);
    reg_dll(commctrl, 51, "DPA_InsertPtr", dpa_insert);
    reg_dll(commctrl, 32, "DPA_GetPtr", dpa_get);
    reg_dll(commctrl, 53, "DPA_SetPtr", dpa_set);
    reg_dll(commctrl, 60, "DPA_DeletePtr", dpa_del);
    reg_dll(commctrl, 61, "DPA_DeleteAllPtrs", dpa_del_all);
    reg_dll(commctrl, 62, "DPA_GetPtrIndex", dpa_find);
    reg_dll(commctrl, 23, "DSA_Create", dsa_create);
    reg_dll(commctrl, 24, "DSA_Destroy", dsa_destroy);
    reg_dll(commctrl, 27, "DSA_InsertItem", dsa_insert);
    reg_dll(commctrl, 26, "DSA_GetItemPtr", dsa_get_ptr);
    reg_dll(commctrl, 25, "DSA_GetItem", dsa_get);
    reg_dll(commctrl, 28, "DSA_SetItem", dsa_set);
    reg_dll(commctrl, 29, "DSA_DeleteItem", dsa_del);
    reg_dll(commctrl, 30, "DSA_DeleteAllItems", dsa_del_all);

    // commctrl.dll initialization & basic helpers
    reg_dll(commctrl, 1, "InitCommonControls", []() { ::InitCommonControls(); });
    reg_dll(commctrl, 2, "InitCommonControlsEx", [this](U p) {
        INITCOMMONCONTROLSEX icc{sizeof(icc), ICC_WIN95_CLASSES};
        if (p) {
            U raw[2]{};
            if (mem_.ReadBytes(p, raw, sizeof(raw)) && raw[0] >= 8) {
                icc.dwICC = raw[1] ? raw[1] : ICC_WIN95_CLASSES;
            }
        }
        return ::InitCommonControlsEx(&icc) != FALSE;
    });
    auto ensure_bar_class = []() {
        static const BOOL ok = [] {
            INITCOMMONCONTROLSEX icc{sizeof(icc), ICC_BAR_CLASSES};
            return ::InitCommonControlsEx(&icc);
        }();
        (void)ok;
    };
    reg_dll(commctrl, 3, "CommandBar_Create", [ensure_bar_class](U, U parent, int id) {
        ensure_bar_class();
        HWND h = CreateWindowExW(0, TOOLBARCLASSNAMEW, nullptr,
                                 WS_CHILD | WS_VISIBLE | CCS_TOP, 0, 0, 0, 0,
                                 Win(parent), reinterpret_cast<HMENU>(intptr_t(id)), Instance(), nullptr);
        if (h) SendMessageW(h, TB_BUTTONSTRUCTSIZE, sizeof(TBBUTTON), 0);
        return ToGuestHandle(h);
    });
    reg_dll(commctrl, 4, "CommandBar_Show", [](U bar, int show) {
        return ShowWindow(Win(bar), show ? SW_SHOW : SW_HIDE) != FALSE;
    });

    struct BarMenus {
        std::mutex mutex;
        std::map<U, HMENU> menus;
    };
    auto bars = std::make_shared<BarMenus>();
    auto insert = [this, bars](U bar, U inst, U name, U) {
        HWND parent = GetParent(Win(bar));
        if (!parent) return false;
        bool borrowed = !inst && IsMenu(Menu(name));
        HMENU menu = borrowed ? Menu(name) : nullptr;
        if (!borrowed) {
            auto res = FindGuestResource(mem_, ModuleBase(inst), name, 4);
            if (!res || !res->size) return false;
            std::vector<BYTE> data(res->size);
            if (!mem_.ReadBytes(res->data_va, data.data(), data.size())) return false;
            menu = LoadMenuIndirectW(data.data());
            if (!menu) return false;
        }
        if (!SetMenu(parent, menu)) {
            if (!borrowed) DestroyMenu(menu);
            return false;
        }
        std::lock_guard lock(bars->mutex);
        bars->menus[bar] = menu;
        return true;
    };
    reg_dll(commctrl, 8, "CommandBar_InsertMenubar", insert);
    reg_dll(commctrl, 42, "CommandBar_InsertMenubarEx", insert);
    reg_dll(commctrl, 9, "CommandBar_GetMenu", [bars](U bar) {
        std::lock_guard lock(bars->mutex);
        auto it = bars->menus.find(bar);
        return it == bars->menus.end() ? 0u : ToGuestHandle(it->second);
    });
    reg_dll(commctrl, 5, "CommandBar_AddBitmap", [] { return 0; });
    reg_dll(commctrl, 43, "CommandBar_DrawMenuBar", [](U bar) {
        auto parent = GetParent(Win(bar));
        return parent && DrawMenuBar(parent);
    });

    reg_dll(commctrl, 10, "CommandBar_AddAdornments", [](U, U, U) { return 1; });
    reg_dll(commctrl, 12, "CommandBar_Height", [](U bar) {
        RECT r{};
        if (bar && GetWindowRect(Win(bar), &r)) return int(r.bottom - r.top);
        return 26;
    });
    reg_dll(commctrl, 77, "SHGetSysColor", [](int idx) { return GetSysColor(idx); });
    reg_dll(commctrl, 78, "SHGetSystemMetrics", [this](int idx) {
        int vw = 0, vh = 0;
        if (gui_->VirtualScreen(vw, vh)) {
            if (idx == SM_CXSCREEN || idx == SM_CXFULLSCREEN) return vw;
            if (idx == SM_CYSCREEN || idx == SM_CYFULLSCREEN) return vh;
        }
        return GetSystemMetrics(idx);
    });

    // commdlg.dll + COREDLL.dll file dialogs
    auto open_dlg = [this](U p) { return DoFileDialog(mem_, p, false) ? 1 : 0; };
    auto save_dlg = [this](U p) { return DoFileDialog(mem_, p, true) ? 1 : 0; };
    reg_dll(core, 488, "GetOpenFileNameW", open_dlg);
    reg_dll(core, 489, "GetSaveFileNameW", save_dlg);
    reg_dll(commdlg, 0, "GetOpenFileNameW", open_dlg);
    reg_dll(commdlg, 0, "GetSaveFileNameW", save_dlg);
    reg_dll(commdlg, 3, "CommDlgExtendedError", []() { return ::CommDlgExtendedError(); });

    // COREDLL.dll / ceshell.dll shell helpers
    auto special_folder = [this](U hwnd, U out, int csidl, int create) {
        if (!out) return 0;
        wchar_t buf[MAX_PATH]{};
        if (!::SHGetSpecialFolderPathW(Win(hwnd), buf, csidl, create != 0)) return 0;
        return WriteWideBuffer(mem_, out, MAX_PATH, buf) ? 1 : 0;
    };
    auto load_di_bitmap = [this](U path_va) -> U {
        auto resolved = Path(path_va);
        if (resolved.empty()) return 0u;
        HANDLE bmp = ::LoadImageW(nullptr, resolved.c_str(), IMAGE_BITMAP, 0, 0,
                                  LR_LOADFROMFILE | LR_CREATEDIBSECTION);
        return ToGuestHandle(bmp);
    };
    reg_dll(core, 295, "SHGetSpecialFolderPath", special_folder);
    reg_dll(ceshell, 76, "DLL_SHGetSpecialFolderPath", special_folder);
    reg_dll(core, 487, "SHLoadDIBitmap", load_di_bitmap);
    reg_dll(ceshell, 16, "SHLoadDIBitmap", load_di_bitmap);

    // aygshell.dll basic Pocket PC / WM UI APIs
    reg_dll(aygshell, 9, "SHInitExtraControls", []() {
        INITCOMMONCONTROLSEX icc{sizeof(icc), ICC_WIN95_CLASSES};
        return ::InitCommonControlsEx(&icc) != FALSE;
    });
    reg_dll(aygshell, 21, "SHSipPreference", [](U, U) { return 1; });
    reg_dll(aygshell, 4, "SHSipInfo", [this](U action, U, U pv, U) {
        constexpr U kSpiGetSipInfo = 225;
        if (action == kSpiGetSipInfo && pv) {
            U cb{};
            if (!mem_.ReadBytes(pv, &cb, 4) || cb < 48) return 0;
            RECT work{};
            int vw = 0, vh = 0;
            if (gui_->VirtualScreen(vw, vh)) {
                work = {0, 0, vw, vh};
            } else if (!::SystemParametersInfoW(SPI_GETWORKAREA, 0, &work, 0)) {
                work = {0, 0, GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN)};
            }
            // SIPINFO: cbSize(4), fdwFlags(4), rcVisibleDesktop(16), rcSipRect(16), dwImDataSize(4), pvImData(4)
            std::array<U, 12> info{};
            info[0] = cb;
            info[1] = 0;
            info[2] = U(work.left);
            info[3] = U(work.top);
            info[4] = U(work.right);
            info[5] = U(work.bottom);
            info[6] = 0;
            info[7] = U(work.bottom);
            info[8] = U(work.right);
            info[9] = U(work.bottom);
            return mem_.WriteBytes(pv, info.data(), 48) ? 1 : 0;
        }
        return 1;
    });
    reg_dll(aygshell, 56, "SHInitDialog", [this](U p) {
        if (!p) return 0;
        U info[3]{};
        if (!mem_.ReadBytes(p, info, sizeof(info))) return 0;
        HWND dlg = Win(info[1]);
        return (dlg && IsWindow(dlg)) ? 1 : 0;
    });
    auto create_menubar = [this, ensure_bar_class](U p) {
        if (!p) return 0;
        std::array<U, 9> mbi{};
        if (!mem_.ReadBytes(p, mbi.data(), 32) || mbi[0] < 32) return 0;
        ensure_bar_class();
        HWND parent = Win(mbi[1]);
        HWND bar = CreateWindowExW(0, TOOLBARCLASSNAMEW, nullptr,
                                   WS_CHILD | WS_VISIBLE | CCS_BOTTOM, 0, 0, 0, 0,
                                   parent, nullptr, Instance(), nullptr);
        if (!bar) return 0;
        U guest_bar = ToGuestHandle(bar);
        mem_.WriteBytes(p + 28, &guest_bar, 4);
        return 1;
    };
    reg_dll(aygshell, 34, "SHCreateMenuBar", create_menubar);
    reg_dll(aygshell, 74, "SHCreateMenuBarInternal", create_menubar);
    reg_dll(aygshell, 65, "SHFullScreen", [](U h, U) { return IsWindow(Win(h)) ? 1 : 0; });
    reg_dll(aygshell, 69, "SHDoneButton", [](U h, U) { return IsWindow(Win(h)) ? 1 : 0; });
    reg_dll(aygshell, 31, "SHHandleActivate", [](U, U, U, U, U) { return 1; });
    reg_dll(aygshell, 84, "SHHandleWMActivate", [](U, U, U, U, U) { return 1; });
    reg_dll(aygshell, 30, "SHHandleSipChange", [](U, U, U, U) { return 1; });
    reg_dll(aygshell, 83, "SHHandleWMSettingChange", [](U, U, U, U) { return 1; });
    reg_dll(aygshell, 88, "SHSetNavBarText", [this](U h, U text) {
        if (!h || !text) return 0;
        return SetWindowTextW(Win(h), ReadWide(mem_, text).c_str()) != FALSE ? 1 : 0;
    });
    reg_dll(aygshell, 188, "SHFindMenuBar", [](U parent) {
        HWND bar = FindWindowExW(Win(parent), nullptr, TOOLBARCLASSNAMEW, nullptr);
        return ToGuestHandle(bar);
    });
}

} // namespace wcecl
