#include "hle_gui_state.h"
#include "guest_dpa_dsa.h"
#include "guest_rsrc.h"
#include "wce_ui_helpers.h"
#include "wce_dib_conv.h"
#include "wce_vfs_x64.h"

#include <commctrl.h>
#include <commdlg.h>
#include <shellapi.h>
#include <shlobj.h>
#include <algorithm>
#include <array>
#include <string>
#include <vector>

namespace wcecl {
namespace {

void EnsureSipPrefClass() {
    WNDCLASSW wc{};
    if (GetClassInfoW(Instance(), L"SIPPREF", &wc)) return;
    wc.hInstance = Instance();
    wc.lpfnWndProc = DefWindowProcW;
    wc.lpszClassName = L"SIPPREF";
    RegisterClassW(&wc);
}

// HIMAGELIST handles live in GuiState (shared with hle_window.cpp).

HIMAGELIST BitmapList(GuestMemory& mem, U base, U name, int cx, int grow, COLORREF mask) {
    auto res = FindGuestResource(mem, base, name, 2);
    if (!res || res->size < sizeof(BITMAPINFOHEADER) || res->size > (128u << 20)) return nullptr;
    std::vector<BYTE> data(res->size);
    if (!mem.ReadBytes(res->data_va, data.data(), data.size())) return nullptr;
    auto info = reinterpret_cast<const BITMAPINFO*>(data.data());
    const auto& b = info->bmiHeader;
    if (b.biSize < sizeof b || b.biSize > data.size() || b.biPlanes != 1 ||
        b.biWidth <= 0 || !b.biHeight || b.biHeight == LONG_MIN ||
        (b.biCompression != BI_RGB && b.biCompression != BI_BITFIELDS)) return nullptr;
    switch (b.biBitCount) {
    case 1: case 4: case 8: case 16: case 24: case 32: break;
    default: return nullptr;
    }
    size_t colors = b.biClrUsed ? b.biClrUsed : (b.biBitCount <= 8 ? 1u << b.biBitCount : 0u);
    size_t offset = b.biSize + colors * sizeof(RGBQUAD);
    if (b.biCompression == BI_BITFIELDS && b.biSize == sizeof b) offset += 12;
    size_t stride = ((size_t(b.biWidth) * b.biBitCount + 31) / 32) * 4;
    int cy = abs(b.biHeight);
    if (offset >= data.size() || size_t(cy) > (data.size() - offset) / stride) return nullptr;
    if (!cx) cx = cy;
    if (cx <= 0 || cx > b.biWidth) return nullptr;
    HDC dc = GetDC(nullptr);
    if (!dc) return nullptr;
    HBITMAP bmp = CreateDIBitmap(dc, &b, CBM_INIT, data.data() + offset, info, DIB_RGB_COLORS);
    ReleaseDC(nullptr, dc);
    if (!bmp) return nullptr;
    auto list = ImageList_Create(cx, cy, ILC_COLOR24 | (mask != CLR_NONE ? ILC_MASK : 0), b.biWidth / cx, grow);
    if (list && (mask == CLR_NONE ? ImageList_Add(list, bmp, nullptr) : ImageList_AddMasked(list, bmp, mask)) < 0) {
        ImageList_Destroy(list);
        list = nullptr;
    }
    DeleteObject(bmp);
    return list;
}

void CopyDither(HIMAGELIST dst, int i, int x, int y, HIMAGELIST src, int j, U style) {
    int w{}, h{};
    if (!src || !dst || !ImageList_GetIconSize(dst, &w, &h)) return;
    HDC dc = CreateCompatibleDC(nullptr);
    if (!dc) return;
    BITMAPINFO info{};
    info.bmiHeader = {sizeof(BITMAPINFOHEADER), w, -h, 1, 32, BI_RGB};
    void* bits{};
    HBITMAP bmp = CreateDIBSection(dc, &info, DIB_RGB_COLORS, &bits, nullptr, 0);
    if (bmp) {
        auto old = SelectObject(dc, bmp);
        if (old && old != HGDI_ERROR) {
            memset(bits, 0, size_t(w) * h * 4);
            ImageList_Draw(dst, i, dc, 0, 0, ILD_NORMAL);
            ImageList_Draw(src, j, dc, x, y, style | ILD_BLEND50);
            GdiFlush();
            auto pixels = static_cast<DWORD*>(bits);
            for (size_t n = 0; n < size_t(w) * h; ++n)
                if (pixels[n] & 0xffffff) pixels[n] |= 0xff000000;
            SelectObject(dc, old);
            ImageList_Replace(dst, i, bmp, nullptr);
        }
        DeleteObject(bmp);
    }
    DeleteDC(dc);
}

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

bool DoFileDialog(GuestMemory& mem, WceVfsX64& vfs, U p, bool save) {
    if (!p) return false;
    std::array<U, 19> a{};
    if (!mem.ReadBytes(p, a.data(), 76) || a[0] < 76) return false;

    auto filter = ReadDoubleNullWide(mem, a[3]);
    std::wstring init_dir;
    if (a[11]) {
        auto raw_dir = ReadWide(mem, a[11]);
        if (!raw_dir.empty()) {
            auto dir_res = vfs.Resolve(raw_dir, VfsIntent::Lookup);
            if (dir_res.win32Error == ERROR_SUCCESS && !dir_res.hostPath.empty()) {
                init_dir = dir_res.hostPath;
            }
        }
    }
    auto title = a[12] ? ReadWide(mem, a[12]) : std::wstring{};
    auto def_ext = a[15] ? ReadWide(mem, a[15]) : std::wstring{};

    const U guest_max_file = std::clamp<U>(a[8], 1u, 32768u);
    DWORD flags =
        (a[13] & ~DWORD(OFN_ENABLEHOOK | OFN_ENABLETEMPLATE | OFN_ENABLETEMPLATEHANDLE)) | OFN_NOCHANGEDIR;
    if (!save && (flags & OFN_ALLOWMULTISELECT) != 0) flags |= OFN_EXPLORER;
    DWORD host_buf_len = std::max<DWORD>(guest_max_file, 1024u);
    if (!save && (flags & OFN_ALLOWMULTISELECT) != 0) {
        host_buf_len = std::max<DWORD>(host_buf_len, 32768u);
    }
    std::vector<wchar_t> file_buf(host_buf_len, 0);
    if (a[7] && a[8]) {
        auto initial = ReadWide(mem, a[7]);
        if (!initial.empty()) {
            std::wstring host_in;
            if (initial.find_first_of(L"\\/:") != std::wstring::npos) {
                auto fr = vfs.Resolve(initial, save ? VfsIntent::Create : VfsIntent::Read);
                if (fr.win32Error == ERROR_SUCCESS && !fr.isSynthetic && !fr.hostPath.empty()) {
                    host_in = fr.hostPath;
                }
            } else {
                host_in = initial;
            }
            if (!host_in.empty()) {
                if (host_in.size() + 1 > file_buf.size()) file_buf.resize(host_in.size() + 1, 0);
                memcpy(file_buf.data(), host_in.data(), host_in.size() * sizeof(wchar_t));
            }
        }
    }

    U max_title = std::min<U>(a[10], 32768u);
    std::vector<wchar_t> title_buf(max_title ? max_title : 1, 0);

    OPENFILENAMEW ofn{};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = Win(a[1]);
    ofn.lpstrFilter = filter.empty() ? nullptr : filter.data();
    ofn.nFilterIndex = a[6];
    ofn.lpstrFile = a[7] ? file_buf.data() : nullptr;
    ofn.nMaxFile = a[7] ? DWORD(file_buf.size()) : 0;
    ofn.lpstrFileTitle = (a[9] && max_title) ? title_buf.data() : nullptr;
    ofn.nMaxFileTitle = (a[9] && max_title) ? max_title : 0;
    ofn.lpstrInitialDir = init_dir.empty() ? nullptr : init_dir.c_str();
    ofn.lpstrTitle = a[12] ? title.c_str() : nullptr;
    ofn.Flags = flags;
    ofn.lpstrDefExt = a[15] ? def_ext.c_str() : nullptr;

    BOOL ok = save ? ::GetSaveFileNameW(&ofn) : ::GetOpenFileNameW(&ofn);
    if (!ok) return false;

    WORD file_offset = ofn.nFileOffset;
    WORD file_ext = ofn.nFileExtension;
    if (a[7] && a[8]) {
        const size_t first_len = wcsnlen(file_buf.data(), file_buf.size());
        if (!save && (flags & OFN_ALLOWMULTISELECT) != 0 &&
            first_len + 1 < file_buf.size() && file_buf[first_len + 1] != L'\0') {
            std::wstring host_dir(file_buf.data(), first_len);
            std::wstring vfs_dir = vfs.HostToVfs(host_dir, false);
            if (vfs_dir.empty()) vfs_dir = host_dir;
            while (vfs_dir.size() > 1 && vfs_dir.back() == L'\\' &&
                   !(vfs_dir.size() == 3 && vfs_dir[1] == L':')) {
                vfs_dir.pop_back();
            }
            std::vector<wchar_t> out(vfs_dir.begin(), vfs_dir.end());
            out.push_back(L'\0');
            size_t pos = first_len + 1;
            while (pos < file_buf.size() && file_buf[pos] != L'\0') {
                size_t nlen = wcsnlen(file_buf.data() + pos, file_buf.size() - pos);
                if (!nlen) break;
                out.insert(out.end(), file_buf.data() + pos, file_buf.data() + pos + nlen);
                out.push_back(L'\0');
                pos += nlen + 1;
            }
            out.push_back(L'\0');
            if (out.size() > guest_max_file) return false;
            if (!mem.WriteBytes(a[7], out.data(), out.size() * sizeof(wchar_t))) return false;
            file_offset = (vfs_dir.size() + 1 <= 0xFFFFu) ? WORD(vfs_dir.size() + 1) : WORD(0);
            file_ext = 0;
        } else {
            std::wstring selected_host(file_buf.data(), first_len);
            std::wstring out_path = vfs.HostToVfs(selected_host, save);
            if (out_path.empty()) out_path = selected_host;
            if (out_path.size() + 1 > guest_max_file) return false;
            if (!WriteWideBuffer(mem, a[7], guest_max_file, out_path.c_str())) return false;
            if (out_path.size() + 2 <= guest_max_file) {
                const wchar_t extra_nul = L'\0';
                if (!mem.WriteBytes(a[7] + U((out_path.size() + 1) * sizeof(wchar_t)), &extra_nul, sizeof(wchar_t)))
                    return false;
            }
            size_t slash = out_path.find_last_of(L"\\/");
            file_offset = (slash != std::wstring::npos && slash + 1 <= 0xFFFFu) ? WORD(slash + 1) : WORD(0);
            size_t dot = out_path.find_last_of(L'.');
            file_ext = (dot != std::wstring::npos &&
                        (slash == std::wstring::npos || dot > slash) &&
                        dot + 1 < out_path.size() && dot + 1 <= 0xFFFFu)
                           ? WORD(dot + 1)
                           : WORD(0);
        }
    }
    if (a[9] && max_title) WriteWideBuffer(mem, a[9], max_title, title_buf.data());
    a[6] = ofn.nFilterIndex;
    a[13] = ofn.Flags;
    a[14] = U(file_offset) | (U(file_ext) << 16);
    return mem.WriteBytes(p, a.data(), 76);
}

bool RegisterGuestDibShadow(GuiState& g, HGDIOBJ bmp) {
    if (!bmp)
        return false;
    DIBSECTION ds{};
    if (GetObjectW(bmp, int(sizeof ds), &ds) != int(sizeof ds) || !ds.dsBm.bmBits)
        return false;
    const BITMAPINFOHEADER& hdr = ds.dsBmih;
    const int height = WceValidDibHeight(hdr);
    const int bpp = hdr.biBitCount;
    if (!height || (bpp != 1 && bpp != 4 && bpp != 8 && bpp != 16 && bpp != 24 && bpp != 32))
        return false;
    const int stride = WceDibStride(hdr.biWidth, bpp);
    const uint64_t size = uint64_t(stride) * uint64_t(height);
    if (!size || size > UINT32_MAX)
        return false;
    GdiFlush();
    U va = g.mem.Allocate(size_t(size), kRead | kWrite);
    if (!va)
        return false;
    if (!g.mem.WriteBytes(va, ds.dsBm.bmBits, size_t(size))) {
        g.mem.Free(va);
        return false;
    }
    DibShadow shadow{ds.dsBm.bmBits, va, U(size), hdr.biWidth, hdr.biHeight, bpp, stride, true};
    std::lock_guard lock(g.gdi_mutex);
    if (g.shadows.insert_or_assign(bmp, shadow).second)
        g.shadow_count_.fetch_add(1, std::memory_order_relaxed);
    return true;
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

    auto il = [&g](U id) { return static_cast<HIMAGELIST>(g.GetImageList(id)); };
    auto save_il = [&g](HIMAGELIST h) { return g.SaveImageList(h); };
    auto forget_il = [&g](HIMAGELIST h) { g.ForgetImageList(h); };
    reg_dll(core, 738, "ImageList_Add", [il](U h, U bmp, U mask) {
        return ImageList_Add(il(h), ToHostHandle<HBITMAP>(bmp), ToHostHandle<HBITMAP>(mask));
    });
    reg_dll(core, 739, "ImageList_AddMasked", [il](U h, U bmp, U mask) {
        return ImageList_AddMasked(il(h), ToHostHandle<HBITMAP>(bmp), mask);
    });
    reg_dll(core, 740, "ImageList_BeginDrag", [il](U h, int i, int x, int y) {
        return ImageList_BeginDrag(il(h), i, x, y);
    });
    reg_dll(core, 741, "ImageList_CopyDitherImage", [il](U h, WORD i, int x, int y, U src, int j, U style) {
        return CopyDither(il(h), i, x, y, il(src), j, style);
    });
    reg_dll(core, 742, "ImageList_Create", [save_il](int x, int y, U flags, int initial, int grow) {
        return save_il(ImageList_Create(x, y, flags, initial, grow));
    });
    reg_dll(core, 743, "ImageList_Destroy", [forget_il, il](U h) {
        auto list = il(h);
        if (!list || !ImageList_Destroy(list)) return false;
        forget_il(list);
        return true;
    });
    reg_dll(core, 744, "ImageList_DragEnter", [](U hwnd, int x, int y) {
        return ImageList_DragEnter(Win(hwnd), x, y);
    });
    reg_dll(core, 745, "ImageList_DragLeave", [](U hwnd) {
        return ImageList_DragLeave(Win(hwnd));
    });
    reg_dll(core, 746, "ImageList_DragMove", [](int x, int y) {
        return ImageList_DragMove(x, y);
    });
    reg_dll(core, 747, "ImageList_DragShowNolock", [](int show) {
        return ImageList_DragShowNolock(show);
    });
    reg_dll(core, 748, "ImageList_Draw", [il, &g](U h, int i, U d, int x, int y, U style) {
        g.SyncDcToHost(Dc(d));
        BOOL ok = ImageList_Draw(il(h), i, Dc(d), x, y, style);
        g.SyncDcToGuest(Dc(d));
        return ok;
    });
    reg_dll(core, 749, "ImageList_DrawEx", [il, &g](U h, int i, U d, int x, int y, int cx, int cy,
                                                     U bk, U fg, U style) {
        g.SyncDcToHost(Dc(d));
        BOOL ok = ImageList_DrawEx(il(h), i, Dc(d), x, y, cx, cy, bk, fg, style);
        g.SyncDcToGuest(Dc(d));
        return ok;
    });
    reg_dll(core, 750, "ImageList_DrawIndirect", [il, &g](U p) {
        struct Draw32 {
            U size, list;
            int index;
            U dc;
            int x, y, cx, cy, bx, by;
            U bk, fg, style, rop, state, frame, effect;
        } a{};
        static_assert(sizeof a == 68);
        U size = ReadGui<U>(g.mem, p);
        if (size != 56 && size != 68 && size != 76) return false;
        if (!g.mem.ReadBytes(p, &a, std::min<size_t>(size, sizeof a))) return false;
        IMAGELISTDRAWPARAMS dp{sizeof(dp), il(a.list), a.index, Dc(a.dc), a.x, a.y, a.cx, a.cy,
                               a.bx, a.by, a.bk, a.fg, a.style, a.rop, a.state, a.frame, a.effect};
        g.SyncDcToHost(dp.hdcDst);
        BOOL ok = ImageList_DrawIndirect(&dp);
        g.SyncDcToGuest(dp.hdcDst);
        return ok != FALSE;
    });
    reg_dll(core, 751, "ImageList_EndDrag", [forget_il]() {
        auto drag = ImageList_GetDragImage(nullptr, nullptr);
        ImageList_EndDrag();
        forget_il(drag);
    });
    reg_dll(core, 752, "ImageList_GetBkColor", [il](U h) {
        return ImageList_GetBkColor(il(h));
    });
    reg_dll(core, 753, "ImageList_GetDragImage", [this, save_il](U p, U hot) {
        POINT pt{}, hotspot{};
        auto list = ImageList_GetDragImage(&pt, &hotspot);
        if (!list || (p && !mem_.WriteBytes(p, &pt, sizeof pt)) ||
            (hot && !mem_.WriteBytes(hot, &hotspot, sizeof hotspot))) return 0u;
        return save_il(list);
    });
    reg_dll(core, 754, "ImageList_GetIcon", [il](U h, int i, U flags) {
        return ToGuestHandle(ImageList_GetIcon(il(h), i, flags));
    });
    reg_dll(core, 755, "ImageList_GetIconSize", [this, il](U h, U x, U y) {
        int cx{}, cy{};
        return ImageList_GetIconSize(il(h), &cx, &cy) &&
               (!x || mem_.WriteBytes(x, &cx, 4)) && (!y || mem_.WriteBytes(y, &cy, 4));
    });
    reg_dll(core, 756, "ImageList_GetImageCount", [il](U h) {
        return ImageList_GetImageCount(il(h));
    });
    reg_dll(core, 757, "ImageList_GetImageInfo", [this, il](U h, int i, U p) {
        IMAGEINFO info{};
        if (!p || !ImageList_GetImageInfo(il(h), i, &info)) return false;
        struct Info32 { U image, mask; int unused1, unused2; RECT rect; };
        Info32 out{ToGuestHandle(info.hbmImage), ToGuestHandle(info.hbmMask),
                   info.Unused1, info.Unused2, info.rcImage};
        static_assert(sizeof out == 32);
        return mem_.WriteBytes(p, &out, sizeof out);
    });
    reg_dll(core, 758, "ImageList_LoadImage", [this, save_il](U hi, U name, int cx, int grow,
                                                             U mask, U type, U flags) {
        if (flags & LR_LOADFROMFILE) {
            auto path = Path(name);
            if (path.empty()) return 0u;
            return save_il(::ImageList_LoadImageW(nullptr, path.c_str(), cx, grow, mask, type, flags));
        }
        return save_il(BitmapList(mem_, ModuleBase(hi), name, cx, grow, mask));
    });
    reg_dll(core, 759, "ImageList_Merge", [il, save_il](U h, int i, U src, int j, int x, int y) {
        return save_il(ImageList_Merge(il(h), i, il(src), j, x, y));
    });
    reg_dll(core, 760, "ImageList_Remove", [il](U h, int i) {
        return ImageList_Remove(il(h), i);
    });
    reg_dll(core, 761, "ImageList_Replace", [il](U h, int i, U bmp, U mask) {
        return ImageList_Replace(il(h), i, ToHostHandle<HBITMAP>(bmp), ToHostHandle<HBITMAP>(mask));
    });
    reg_dll(core, 762, "ImageList_ReplaceIcon", [il](U h, int i, U icon) {
        return ImageList_ReplaceIcon(il(h), i, ToHostHandle<HICON>(icon));
    });
    reg_dll(core, 763, "ImageList_SetBkColor", [il](U h, U color) {
        return ImageList_SetBkColor(il(h), color);
    });
    reg_dll(core, 764, "ImageList_SetDragCursorImage", [il](U h, int i, int x, int y) {
        return ImageList_SetDragCursorImage(il(h), i, x, y);
    });
    reg_dll(core, 765, "ImageList_SetIconSize", [il](U h, int x, int y) {
        return ImageList_SetIconSize(il(h), x, y);
    });
    reg_dll(core, 766, "ImageList_SetOverlayImage", [il](U h, int i, int overlay) {
        return ImageList_SetOverlayImage(il(h), i, overlay);
    });
    reg_dll(core, 767, "ImageList_Copy", [il](U h, int i, U src, int j, U flags) {
        return ImageList_Copy(il(h), i, il(src), j, flags);
    });
    reg_dll(core, 768, "ImageList_Duplicate", [il, save_il](U h) {
        return save_il(ImageList_Duplicate(il(h)));
    });
    reg_dll(core, 769, "ImageList_SetImageCount", [il](U h, U count) {
        return ImageList_SetImageCount(il(h), count);
    });

    // commctrl.dll initialization & basic helpers
    reg_dll(commctrl, 1, "InitCommonControls", []() {
        EnsureSipPrefClass();
        ::InitCommonControls();
    });
    reg_dll(commctrl, 2, "InitCommonControlsEx", [this](U p) {
        EnsureSipPrefClass();
        INITCOMMONCONTROLSEX icc{sizeof(icc), ICC_WIN95_CLASSES};
        if (p) {
            U raw[2]{};
            if (mem_.ReadBytes(p, raw, sizeof(raw)) && raw[0] >= 8) {
                icc.dwICC = raw[1] ? raw[1] : ICC_WIN95_CLASSES;
            }
        }
        if (::InitCommonControlsEx(&icc)) return true;
        icc.dwICC = ICC_WIN95_CLASSES | ICC_BAR_CLASSES | ICC_COOL_CLASSES | ICC_DATE_CLASSES | ICC_UPDOWN_CLASS;
        return ::InitCommonControlsEx(&icc) != FALSE;
    });
    auto ensure_bar_class = []() {
        static const BOOL ok = [] {
            INITCOMMONCONTROLSEX icc{sizeof(icc), ICC_BAR_CLASSES};
            return ::InitCommonControlsEx(&icc);
        }();
        (void)ok;
    };
    reg_dll(commctrl, 3, "CommandBar_Create", [&g, ensure_bar_class](U, U parent, int id) {
        ensure_bar_class();
        HWND h = CreateWindowExW(0, TOOLBARCLASSNAMEW, nullptr,
                                 WceCommandBarToolbarStyle(true), 0, 0, 0, 0,
                                 Win(parent), reinterpret_cast<HMENU>(intptr_t(id)), Instance(), nullptr);
        if (h) {
            SendMessageW(h, TB_BUTTONSTRUCTSIZE, sizeof(TBBUTTON), 0);
            std::lock_guard lock(g.cmdbar_mutex);
            g.cmdbars[h] = {};
        }
        return ToGuestHandle(h);
    });
    reg_dll(commctrl, 4, "CommandBar_Show", [&g](U bar, int show) {
        HWND h = Win(bar);
        if (!h || !IsWindow(h)) return false;
        if (show) {
            bool maybe_menu_only = false;
            {
                std::lock_guard lock(g.cmdbar_mutex);
                auto it = g.cmdbars.find(h);
                if (it != g.cmdbars.end() && !it->second.in_rebar &&
                    it->second.has_menubar && !it->second.has_buttons) {
                    maybe_menu_only = true;
                }
            }
            if (maybe_menu_only && SendMessageW(h, TB_BUTTONCOUNT, 0, 0) <= 0) {
                ShowWindow(h, SW_HIDE);
                return true;
            }
            ShowWindow(h, SW_SHOW);
            SendMessageW(h, TB_AUTOSIZE, 0, 0);
            return true;
        }
        ShowWindow(h, SW_HIDE);
        return true;
    });

    reg_dll(commctrl, 17, "CreateStatusWindowW", [this, ensure_bar_class](int style, U text, U parent, U id) {
        ensure_bar_class();
        auto title = text ? ReadWide(mem_, text) : std::wstring{};
        return ToGuestHandle(::CreateStatusWindowW(style, title.c_str(), Win(parent), id));
    });
    auto add_control = [&g](U bar, int width, LPCWSTR cls, U style, WORD id, WORD button, int height) {
        HWND parent = Win(bar);
        RECT r{};
        SendMessageW(parent, TB_GETITEMRECT, button, reinterpret_cast<LPARAM>(&r));
        HWND child = CreateWindowExW(0, cls, nullptr, WS_CHILD | WS_VISIBLE | style,
                                     r.left, 0, width, height, parent, reinterpret_cast<HMENU>(UINT_PTR(id)),
                                     Instance(), nullptr);
        if (child) {
            SetPropW(parent, (L"WCE.Item." + std::to_wstring(button)).c_str(), child);
            bool re_show = false;
            {
                std::lock_guard lock(g.cmdbar_mutex);
                auto& st = g.cmdbars[parent];
                re_show = !st.in_rebar && !st.has_buttons;
                st.has_buttons = true;
            }
            if (re_show && !(GetWindowLongW(parent, GWL_STYLE) & WS_VISIBLE)) {
                ShowWindow(parent, SW_SHOW);
                SendMessageW(parent, TB_AUTOSIZE, 0, 0);
            }
        }
        return ToGuestHandle(child);
    };
    reg_dll(commctrl, 6, "CommandBar_InsertComboBox", [add_control](U bar, U, int width, U style,
                                                                   WORD id, WORD button) {
        return add_control(bar, width, L"COMBOBOX", style, id, button, 160);
    });
    reg_dll(commctrl, 7, "CommandBar_InsertControl", [&g](U bar, U ctrl, WORD button) {
        HWND parent = Win(bar);
        HWND child = Win(ctrl);
        if (!IsWindow(parent) || !IsWindow(child) || child == parent || IsChild(child, parent)) return false;
        SetParent(child, parent);
        RECT r{};
        SendMessageW(parent, TB_GETITEMRECT, button, reinterpret_cast<LPARAM>(&r));
        SetWindowPos(child, nullptr, r.left, 0, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
        SetPropW(parent, (L"WCE.Item." + std::to_wstring(button)).c_str(), child);
        bool re_show = false;
        {
            std::lock_guard lock(g.cmdbar_mutex);
            auto& st = g.cmdbars[parent];
            re_show = !st.in_rebar && !st.has_buttons;
            st.has_buttons = true;
        }
        if (re_show && !(GetWindowLongW(parent, GWL_STYLE) & WS_VISIBLE)) {
            ShowWindow(parent, SW_SHOW);
            SendMessageW(parent, TB_AUTOSIZE, 0, 0);
        }
        return true;
    });
    reg_dll(commctrl, 11, "CommandBar_GetItemWindow", [](U bar, int button) {
        HWND parent = Win(bar);
        auto key = L"WCE.Item." + std::to_wstring(WORD(button));
        auto child = static_cast<HWND>(GetPropW(parent, key.c_str()));
        return ToGuestHandle(child && IsChild(parent, child) ? child : GetDlgItem(parent, button));
    });
    reg_dll(commctrl, 44, "CommandBar_AlignAdornments", [](U) { return TRUE; });

    reg_dll(commctrl, 36, "CommandBands_Create", [il](U, U parent, U id, U styles, U images) {
        INITCOMMONCONTROLSEX icc{sizeof(icc), ICC_BAR_CLASSES | ICC_COOL_CLASSES};
        if (!InitCommonControlsEx(&icc)) return 0u;
        HWND par = Win(parent);
        RECT rc{};
        int init_w = (par && GetClientRect(par, &rc) && rc.right > rc.left) ? (rc.right - rc.left) : 640;
        HWND rb = CreateWindowExW(WS_EX_TOOLWINDOW, REBARCLASSNAMEW, nullptr,
                                  WS_CHILD | WS_VISIBLE | WS_CLIPCHILDREN | WS_CLIPSIBLINGS | CCS_TOP |
                                      (styles & ~U(WS_POPUP)),
                                  0, 0, init_w, 28, par, Menu(id), Instance(), nullptr);
        if (rb && images) {
            REBARINFO info{sizeof(info), RBIM_IMAGELIST, il(images)};
            SendMessageW(rb, RB_SETBARINFO, 0, reinterpret_cast<LPARAM>(&info));
        }
        return ToGuestHandle(rb);
    });
    reg_dll(commctrl, 37, "CommandBands_AddBands", [this, &g](U bar, U, U count, U p) {
        struct Band32 {
            U size, mask, style, fore, back, text, cch;
            int image;
            U child, min_width, min_height, width, bitmap, id;
            U height, max_height, integral, ideal, param, header;
            RECT chevron;
            U state;
        };
        static_assert(sizeof(Band32) == 100);
        HWND rb = Win(bar);
        U stride = ReadGui<U>(mem_, p);
        if (!IsWindow(rb) || !p || !count || count > 65536 || stride < 56 ||
            stride > sizeof(Band32) || (stride & 3) || (UINT32_MAX - p) / stride < count) return false;
        for (U i = 0; i < count; ++i) {
            Band32 a{};
            if (!mem_.ReadBytes(p + i * stride, &a, stride)) return false;
            REBARBANDINFOW b{};
            b.cbSize = sizeof b;
            b.fMask = a.mask;
            if (a.mask & RBBIM_STYLE) b.fStyle = a.style;
            if (a.mask & RBBIM_COLORS) { b.clrFore = a.fore; b.clrBack = a.back; }
            std::wstring label;
            if ((a.mask & RBBIM_TEXT) && a.text) {
                label = ReadWide(mem_, a.text);
                b.lpText = label.data();
                b.cch = U(label.size());
            }
            if (a.mask & RBBIM_IMAGE) b.iImage = a.image;
            if (a.mask & RBBIM_CHILD) b.hwndChild = Win(a.child);
            if (a.mask & RBBIM_CHILDSIZE) {
                b.cxMinChild = a.min_width;
                b.cyMinChild = a.min_height;
                b.cyChild = a.height;
                b.cyMaxChild = a.max_height;
                b.cyIntegral = a.integral;
            }
            if (a.mask & RBBIM_SIZE) b.cx = a.width;
            if (a.mask & RBBIM_BACKGROUND) b.hbmBack = ToHostHandle<HBITMAP>(a.bitmap);
            if (a.mask & RBBIM_ID) b.wID = a.id;
            if (a.mask & RBBIM_IDEALSIZE) b.cxIdeal = a.ideal;
            if (a.mask & RBBIM_LPARAM) b.lParam = int32_t(a.param);
            if (a.mask & RBBIM_HEADERSIZE) b.cxHeader = a.header;
            bool create = !b.hwndChild;
            if (create) {
                b.hwndChild = CreateWindowExW(0, TOOLBARCLASSNAMEW, nullptr,
                    WS_CHILD | WS_VISIBLE | WS_CLIPCHILDREN | TBSTYLE_FLAT | TBSTYLE_LIST |
                        CCS_NORESIZE | CCS_NOPARENTALIGN | CCS_NODIVIDER,
                    0, 0, 0, 26, rb, Menu(b.wID), Instance(), nullptr);
                if (!b.hwndChild) return false;
                SendMessageW(b.hwndChild, TB_BUTTONSTRUCTSIZE, sizeof(TBBUTTON), 0);
                {
                    std::lock_guard lock(g.cmdbar_mutex);
                    g.cmdbars[b.hwndChild] = {false, false, true, nullptr};
                }
                b.fMask |= RBBIM_CHILD | RBBIM_CHILDSIZE;
                if (!b.cyMinChild) b.cyMinChild = 26;
                if (!b.cyChild) b.cyChild = b.cyMinChild;
            }
            // The rebar stores the ID/child pair, including across band moves.
            b.cbSize = UINT(REBARBANDINFOW_V6_SIZE);
            LRESULT inserted = SendMessageW(rb, RB_INSERTBANDW, WPARAM(-1), reinterpret_cast<LPARAM>(&b));
            if (!inserted) {
                b.cbSize = UINT(REBARBANDINFOW_V3_SIZE);
                inserted = SendMessageW(rb, RB_INSERTBANDW, WPARAM(-1), reinterpret_cast<LPARAM>(&b));
            }
            if (!inserted) {
                if (create) {
                    DestroyWindow(b.hwndChild);
                    g.ReleaseToolbarResources(b.hwndChild);
                }
                return false;
            }
        }
        return true;
    });
    reg_dll(commctrl, 38, "CommandBands_GetCommandBar", [](U bar, U index) {
        REBARBANDINFOW b{};
        b.cbSize = UINT(REBARBANDINFOW_V6_SIZE);
        b.fMask = RBBIM_CHILD;
        if (!SendMessageW(Win(bar), RB_GETBANDINFOW, index, reinterpret_cast<LPARAM>(&b))) {
            b.cbSize = UINT(REBARBANDINFOW_V3_SIZE);
            SendMessageW(Win(bar), RB_GETBANDINFOW, index, reinterpret_cast<LPARAM>(&b));
        }
        return ToGuestHandle(b.hwndChild);
    });
    reg_dll(commctrl, 39, "CommandBands_AddAdornments", [](U, U, U, U) { return TRUE; });
    reg_dll(commctrl, 40, "CommandBands_Show", [](U bar, int show) {
        ShowWindow(Win(bar), show ? SW_SHOW : SW_HIDE);
        return TRUE;
    });
    reg_dll(commctrl, 41, "CommandBands_GetRestoreInformation", [this](U bar, U index, U p) {
        HWND rb = Win(bar);
        REBARBANDINFOW b{};
        b.cbSize = UINT(REBARBANDINFOW_V6_SIZE);
        b.fMask = RBBIM_ID | RBBIM_STYLE | RBBIM_SIZE;
        LRESULT got = p ? SendMessageW(rb, RB_GETBANDINFOW, index, reinterpret_cast<LPARAM>(&b)) : 0;
        if (p && !got) {
            b.cbSize = UINT(REBARBANDINFOW_V3_SIZE);
            got = SendMessageW(rb, RB_GETBANDINFOW, index, reinterpret_cast<LPARAM>(&b));
        }
        if (!p || !got) return false;
        RECT band{}, client{};
        bool maximized = SendMessageW(rb, RB_GETBANDCOUNT, 0, 0) > 1 && GetClientRect(rb, &client) &&
            client.right > 0 && SendMessageW(rb, RB_GETRECT, index, reinterpret_cast<LPARAM>(&band)) &&
            band.right - band.left >= client.right - 8;
        U out[]{20, b.wID, b.fStyle, b.cx, U(maximized)};
        return mem_.WriteBytes(p, out, sizeof out);
    });

    auto insert = [this, &g](U bar, U inst, U name, U) {
        HWND bw = Win(bar);
        HWND parent = GetAncestor(bw, GA_ROOT);
        if (!parent || parent == bw) parent = GetParent(bw);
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
        if (!WceAttachMenuPreservingClientHeight(parent, menu)) {
            if (!borrowed) DestroyMenu(menu);
            return false;
        }
        bool maybe_hide = false;
        {
            std::lock_guard lock(g.cmdbar_mutex);
            auto& st = g.cmdbars[bw];
            st.has_menubar = true;
            st.menu = menu;
            maybe_hide = !st.in_rebar && !st.has_buttons;
        }
        if (maybe_hide && SendMessageW(bw, TB_BUTTONCOUNT, 0, 0) <= 0) ShowWindow(bw, SW_HIDE);
        return true;
    };
    reg_dll(commctrl, 8, "CommandBar_InsertMenubar", insert);
    reg_dll(commctrl, 42, "CommandBar_InsertMenubarEx", insert);
    reg_dll(commctrl, 9, "CommandBar_GetMenu", [&g](U bar) {
        HWND bw = Win(bar);
        std::lock_guard lock(g.cmdbar_mutex);
        auto it = g.cmdbars.find(bw);
        return (it == g.cmdbars.end() || !it->second.menu) ? 0u : ToGuestHandle(it->second.menu);
    });
    reg_dll(commctrl, 5, "CommandBar_AddBitmap", [this, &g](U bar, U inst, U id_bmp, int num_images,
                                                            int img_w, int img_h) -> int {
        HWND bw = Win(bar);
        if (!bw || !IsWindow(bw)) return -1;
        if (img_w > 0 && img_h > 0)
            SendMessageW(bw, TB_SETBITMAPSIZE, 0, MAKELPARAM(img_w, img_h));
        TBADDBITMAP tbab{};
        HBITMAP owned{};
        if (inst == UINT32_MAX) {
            tbab.hInst = HINST_COMMCTRL;
            tbab.nID = id_bmp;
        } else if (!inst || id_bmp > 0xFFFFu) {
            tbab.hInst = nullptr;
            tbab.nID = UINT_PTR(ToHostHandle<HBITMAP>(id_bmp));
        } else {
            owned = LoadGuestDibResource(mem_, ModuleBase(inst), id_bmp, true);
            if (!owned) return -1;
            tbab.hInst = nullptr;
            tbab.nID = UINT_PTR(owned);
        }
        int idx = int(SendMessageW(bw, TB_ADDBITMAP, WPARAM(num_images), reinterpret_cast<LPARAM>(&tbab)));
        if (idx < 0) {
            if (owned) DeleteObject(owned);
            return idx;
        }
        if (owned) g.RetainToolbarBitmap(bw, owned);
        bool re_show = false;
        {
            std::lock_guard lock(g.cmdbar_mutex);
            auto& st = g.cmdbars[bw];
            re_show = !st.in_rebar && !st.has_buttons;
            st.has_buttons = true;
        }
        if (re_show && !(GetWindowLongW(bw, GWL_STYLE) & WS_VISIBLE)) {
            ShowWindow(bw, SW_SHOW);
            SendMessageW(bw, TB_AUTOSIZE, 0, 0);
        }
        return idx;
    });
    reg_dll(commctrl, 43, "CommandBar_DrawMenuBar", [](U bar) {
        auto parent = GetAncestor(Win(bar), GA_ROOT);
        if (!parent || parent == Win(bar)) parent = GetParent(Win(bar));
        return parent && DrawMenuBar(parent);
    });

    reg_dll(commctrl, 10, "CommandBar_AddAdornments", [](U, U, U) { return 1; });
    reg_dll(commctrl, 12, "CommandBar_Height", [&g](U bar) {
        HWND bw = Win(bar);
        if (!bw || !IsWindow(bw)) return 0;
        bool maybe_menu_only = false;
        {
            std::lock_guard lock(g.cmdbar_mutex);
            auto it = g.cmdbars.find(bw);
            if (it != g.cmdbars.end() && !it->second.in_rebar &&
                it->second.has_menubar && !it->second.has_buttons) {
                maybe_menu_only = true;
            }
        }
        if (maybe_menu_only && SendMessageW(bw, TB_BUTTONCOUNT, 0, 0) <= 0) return 0;
        if (!(GetWindowLongW(bw, GWL_STYLE) & WS_VISIBLE)) return 0;
        RECT r{};
        if (GetWindowRect(bw, &r) && r.bottom > r.top) return int(r.bottom - r.top);
        return 26;
    });
    reg_dll(commctrl, 77, "SHGetSysColor", [](int idx) { return GetSysColor(WceNormalizeSysColorIndex(idx)); });
    reg_dll(commctrl, 78, "SHGetSystemMetrics", [this](int idx) {
        int vw = 0, vh = 0;
        if (gui_->VirtualScreen(vw, vh)) {
            if (idx == SM_CXSCREEN || idx == SM_CXFULLSCREEN) return vw;
            if (idx == SM_CYSCREEN || idx == SM_CYFULLSCREEN) return vh;
        }
        return GetSystemMetrics(idx);
    });

    // commdlg.dll + COREDLL.dll file dialogs
    auto open_dlg = [this](U p) { return DoFileDialog(mem_, Vfs(), p, false) ? 1 : 0; };
    auto save_dlg = [this](U p) { return DoFileDialog(mem_, Vfs(), p, true) ? 1 : 0; };
    reg_dll(core, 488, "GetOpenFileNameW", open_dlg);
    reg_dll(core, 489, "GetSaveFileNameW", save_dlg);
    reg_dll(commdlg, 0, "GetOpenFileNameW", open_dlg);
    reg_dll(commdlg, 0, "GetSaveFileNameW", save_dlg);
    reg_dll(commdlg, 3, "CommDlgExtendedError", []() { return ::CommDlgExtendedError(); });

    // COREDLL.dll / ceshell.dll shell helpers
    auto special_folder = [this](GuestCpu& c, U, U out, int csidl, int create) {
        if (!out) {
            c.SetLastError(ERROR_INVALID_PARAMETER);
            return 0;
        }
        std::wstring path;
        if (!Vfs().GetSpecialFolderPath(csidl, create != 0, path)) {
            c.SetLastError(GetLastError());
            return 0;
        }
        if (path.size() >= MAX_PATH) {
            c.SetLastError(ERROR_INSUFFICIENT_BUFFER);
            return 0;
        }
        return WriteWideBuffer(mem_, out, MAX_PATH, path.c_str()) ? 1 : 0;
    };
    auto load_di_bitmap = [this](U path_va) -> U {
        auto resolved = Path(path_va);
        if (resolved.empty()) return 0u;
        HANDLE bmp = ::LoadImageW(nullptr, resolved.c_str(), IMAGE_BITMAP, 0, 0,
                                  LR_LOADFROMFILE | LR_CREATEDIBSECTION);
        if (!bmp) return 0u;
        RegisterGuestDibShadow(*gui_, bmp);
        return ToGuestHandle(bmp);
    };
    reg_dll(core, 295, "SHGetSpecialFolderPath", special_folder);
    reg_dll(ceshell, 76, "DLL_SHGetSpecialFolderPath", special_folder);
    reg_dll(core, 487, "SHLoadDIBitmap", load_di_bitmap);
    reg_dll(ceshell, 16, "SHLoadDIBitmap", load_di_bitmap);

    auto file_info = [this, save_il](U path, U attrs, U p, U cb, U flags) -> U {
        struct FileInfo32 {
            U icon;
            int index;
            DWORD attributes;
            wchar_t display[260], type[80];
        } out{};
        static_assert(sizeof out == 692);
        SHFILEINFOW info{};
        if ((flags & SHGFI_ATTR_SPECIFIED) && p && cb >= 12)
            info.dwAttributes = ReadGui<U>(mem_, p + 8);
        std::wstring resolved;
        std::vector<BYTE> pidl;
        LPCWSTR input{};
        if (flags & SHGFI_PIDL) {
            // Copy the variable-length item list including its terminating zero.
            for (;;) {
                U offset = U(pidl.size());
                WORD len{};
                if (!path || path > UINT32_MAX - offset ||
                    !mem_.ReadBytes(path + offset, &len, sizeof len) || len == 1 ||
                    offset + len > 65536) return 0;
                pidl.resize(offset + (len ? len : 2));
                if (!len) break;
                if (!mem_.ReadBytes(path + offset, pidl.data() + offset, len)) return 0;
                memcpy(pidl.data() + offset, &len, sizeof len);
            }
            input = reinterpret_cast<LPCWSTR>(pidl.data());
        } else {
            resolved = Path(path);
            if (resolved.empty()) return 0;
            input = resolved.c_str();
        }
        auto result = ::SHGetFileInfoW(input, attrs, &info, sizeof info, flags);
        if (!result) return 0;
        out.icon = ToGuestHandle(info.hIcon);
        out.index = info.iIcon;
        out.attributes = info.dwAttributes;
        memcpy(out.display, info.szDisplayName, sizeof out.display);
        memcpy(out.type, info.szTypeName, sizeof out.type);
        bool written = p && cb && mem_.WriteBytes(p, &out, std::min<size_t>(cb, sizeof out));
        if (info.hIcon && (!written || cb < 4)) DestroyIcon(info.hIcon);
        if (p && cb && !written) return 0;
        if (flags & SHGFI_SYSICONINDEX) return save_il(reinterpret_cast<HIMAGELIST>(result));
        return U(result);
    };
    reg_dll(core, 481, "Shell_NotifyIcon", [](U, U) { return TRUE; });
    reg_dll(core, 482, "SHGetFileInfo", file_info);
    reg_dll(ceshell, 0, "SHGetFileInfo", file_info);
    reg_dll(ceshell, 13, "DLL_SHGetFileInfo", file_info);

    reg_dll(aygshell, 2, "SHGetAppKeyAssoc", [] { return 0; });
    reg_dll(aygshell, 40, "SHRecognizeGesture", [] { return 0; });
    reg_dll(aygshell, 75, "SHLoadImageFile", load_di_bitmap);
    reg_dll(aygshell, 36, "SHCommandBar_GetCommandBarByID", [](U parent, U id) {
        if (!parent) return 0u;
        HWND child = id ? GetDlgItem(Win(parent), int(id)) : nullptr;
        if (!child) child = FindWindowExW(Win(parent), nullptr, TOOLBARCLASSNAMEW, nullptr);
        return ToGuestHandle(child);
    });
    reg_dll(aygshell, 37, "SHCommandBar_EnableCommand", [](U bar, U cmd, int enable) {
        return SendMessageW(Win(bar), TB_ENABLEBUTTON, cmd, MAKELPARAM(enable, 0)) != 0;
    });
    reg_dll(aygshell, 38, "SHCommandBar_GetClientRect", [this](U bar, U p) {
        RECT r{};
        return p && GetClientRect(Win(bar), &r) && mem_.WriteBytes(p, &r, sizeof r);
    });

    // aygshell.dll basic Pocket PC / WM UI APIs
    reg_dll(aygshell, 9, "SHInitExtraControls", []() {
        EnsureSipPrefClass();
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
