#include "hle_gui_state.h"
#include "guest_rsrc.h"
#include "wce_dib_conv.h"
#include <algorithm>
#include <cstring>
#include <vector>

namespace wcecl {
namespace {
void MapDib3DColors(RGBQUAD* colors, size_t count) {
    for (size_t i = 0; i < count; ++i) {
        RGBQUAD& c = colors[i];
        int sys = -1;
        if (c.rgbRed == 128 && c.rgbGreen == 128 && c.rgbBlue == 128) sys = COLOR_3DSHADOW;
        else if (c.rgbRed == 192 && c.rgbGreen == 192 && c.rgbBlue == 192) sys = COLOR_3DFACE;
        else if (c.rgbRed == 223 && c.rgbGreen == 223 && c.rgbBlue == 223) sys = COLOR_3DLIGHT;
        if (sys < 0) continue;
        COLORREF m = GetSysColor(sys);
        c.rgbRed = GetRValue(m);
        c.rgbGreen = GetGValue(m);
        c.rgbBlue = GetBValue(m);
        c.rgbReserved = 0;
    }
}
} // namespace

template <class Name>
HBITMAP LoadGuestDibResource(GuestMemory& mem, U base, Name name, bool map_3d_colors) {
    auto resource = FindGuestResource(mem, base, name, 2 /*RT_BITMAP*/);
    if (!resource || resource->size < sizeof(BITMAPCOREHEADER) || resource->size > 64u * 1024 * 1024)
        return nullptr;
    std::vector<BYTE> src(resource->size);
    if (!mem.ReadBytes(resource->data_va, src.data(), src.size()))
        return nullptr;

    DWORD bi_size{};
    std::memcpy(&bi_size, src.data(), sizeof bi_size);
    if (bi_size < sizeof(BITMAPCOREHEADER) || bi_size > src.size())
        return nullptr;

    BITMAPINFOHEADER bih{};
    const bool core = (bi_size == sizeof(BITMAPCOREHEADER));
    size_t src_hdr = 0, src_color = 0, color_count = 0;
    size_t out_hdr = sizeof(BITMAPINFOHEADER), out_color = 0;
    if (core) {
        BITMAPCOREHEADER bch{};
        std::memcpy(&bch, src.data(), sizeof bch);
        if (!bch.bcWidth || !bch.bcHeight || !bch.bcBitCount) return nullptr;
        bih.biSize = sizeof(BITMAPINFOHEADER);
        bih.biWidth = bch.bcWidth;
        bih.biHeight = bch.bcHeight;
        bih.biPlanes = bch.bcPlanes;
        bih.biBitCount = bch.bcBitCount;
        bih.biCompression = BI_RGB;
        src_hdr = sizeof(BITMAPCOREHEADER);
        if (bch.bcBitCount <= 8) {
            color_count = size_t(1) << bch.bcBitCount;
            bih.biClrUsed = DWORD(color_count);
            src_color = color_count * sizeof(RGBTRIPLE);
            out_color = color_count * sizeof(RGBQUAD);
        }
    } else {
        if (bi_size < sizeof(BITMAPINFOHEADER)) return nullptr;
        std::memcpy(&bih, src.data(), sizeof bih);
        if (bih.biWidth <= 0 || !bih.biHeight || bih.biHeight == LONG_MIN || !bih.biBitCount ||
            bih.biPlanes != 1 || (bih.biCompression != BI_RGB && bih.biCompression != BI_BITFIELDS))
            return nullptr;
        switch (bih.biBitCount) {
        case 1: case 2: case 4: case 8: case 16: case 24: case 32: break;
        default: return nullptr;
        }
        src_hdr = bi_size;
        out_hdr = bi_size;
        if (bih.biCompression == BI_BITFIELDS && bi_size < 52) {
            src_color = 12;
            out_color = 12;
        } else if (bih.biBitCount <= 8) {
            DWORD entries = bih.biClrUsed ? bih.biClrUsed : (1u << bih.biBitCount);
            if (entries > 256) return nullptr;
            color_count = entries;
            src_color = color_count * sizeof(RGBQUAD);
            out_color = src_color;
        } else if (bih.biCompression == BI_RGB && bih.biClrUsed) {
            if (bih.biClrUsed > 256) return nullptr;
            color_count = bih.biClrUsed;
            src_color = color_count * sizeof(RGBQUAD);
            out_color = src_color;
        }
    }
    if (src_hdr > src.size() || src_color > src.size() - src_hdr) return nullptr;
    const size_t bits_off = src_hdr + src_color;
    if (bits_off >= src.size()) return nullptr;
    const uint64_t abs_h = uint64_t(bih.biHeight < 0 ? -int64_t(bih.biHeight) : int64_t(bih.biHeight));
    const uint64_t stride = ((uint64_t(uint32_t(bih.biWidth)) * bih.biBitCount + 31u) / 32u) * 4u;
    if (!stride || abs_h > (src.size() - bits_off) / stride) return nullptr;

    std::vector<BYTE> hdr_buf(out_hdr + out_color);
    if (core) std::memcpy(hdr_buf.data(), &bih, sizeof bih);
    else std::memcpy(hdr_buf.data(), src.data(), out_hdr);
    if (core && color_count) {
        auto* triples = reinterpret_cast<const RGBTRIPLE*>(src.data() + src_hdr);
        auto* quads = reinterpret_cast<RGBQUAD*>(hdr_buf.data() + out_hdr);
        for (size_t i = 0; i < color_count; ++i)
            quads[i] = {triples[i].rgbtBlue, triples[i].rgbtGreen, triples[i].rgbtRed, 0};
    } else if (src_color) {
        std::memcpy(hdr_buf.data() + out_hdr, src.data() + src_hdr, src_color);
    }
    if (map_3d_colors && bih.biBitCount <= 8 && color_count)
        MapDib3DColors(reinterpret_cast<RGBQUAD*>(hdr_buf.data() + out_hdr), color_count);

    // Expand WinCE 2bpp DIBs to 32bpp since desktop CreateDIBitmap rejects biBitCount == 2.
    if (bih.biBitCount == 2 && bih.biCompression == BI_RGB) {
        const int h = WceValidDibHeight(bih);
        if (!h) return nullptr;
        RGBQUAD pal[4]{};
        WceRead2bppPalette(pal, hdr_buf.data() + out_hdr, std::min<size_t>(color_count, 4));
        if (map_3d_colors) MapDib3DColors(pal, 4);
        const int src_stride = WceDibStride(bih.biWidth, 2);
        const int dst_stride = bih.biWidth * 4;
        std::vector<BYTE> bgra(size_t(dst_stride) * h);
        for (int y = 0; y < h; ++y) {
            WceExpandIndexedRow<2>(src.data() + bits_off + size_t(y) * src_stride,
                                   bgra.data() + size_t(y) * dst_stride, bih.biWidth, pal);
        }
        BITMAPINFO info32{};
        info32.bmiHeader = WceHost32bppHeader(bih);
        info32.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        HDC dc = GetDC(nullptr);
        HBITMAP bmp = dc ? CreateDIBitmap(dc, &info32.bmiHeader, CBM_INIT, bgra.data(), &info32,
                                          DIB_RGB_COLORS)
                         : nullptr;
        if (dc) ReleaseDC(nullptr, dc);
        return bmp;
    }

    HDC dc = GetDC(nullptr);
    if (!dc) return nullptr;
    HBITMAP bitmap = CreateDIBitmap(dc, reinterpret_cast<const BITMAPINFOHEADER*>(hdr_buf.data()),
                                    CBM_INIT, src.data() + bits_off,
                                    reinterpret_cast<const BITMAPINFO*>(hdr_buf.data()), DIB_RGB_COLORS);
    ReleaseDC(nullptr, dc);
    return bitmap;
}

HBITMAP LoadGuestDibResource(GuestMemory& mem, U base, U name, bool map_3d_colors) {
    return LoadGuestDibResource<U>(mem, base, name, map_3d_colors);
}

template <class Name>
HICON LoadGuestIconResource(GuestMemory& mem, U base, Name name, bool is_icon, int cx, int cy, UINT flags) {
    auto group = FindGuestResource(mem, base, name, is_icon ? 14 : 12);
    if (!group || group->size < 20 || group->size > 6 + 14 * 65535) return nullptr;
    std::vector<BYTE> dir(group->size);
    if (!mem.ReadBytes(group->data_va, dir.data(), dir.size())) return nullptr;
    U count = dir[4] | (U(dir[5]) << 8);
    if (!count || 6 + count * 14 > dir.size()) return nullptr;
    UINT lookup_flags = flags & (LR_DEFAULTSIZE | LR_MONOCHROME);
    int id = LookupIconIdFromDirectoryEx(dir.data(), is_icon, cx, cy, lookup_flags);
    auto image = FindGuestResource(mem, base, U(id), is_icon ? 3 : 1);
    if (!id || !image || image->size < 4 || image->size > 16 * 1024 * 1024) return nullptr;
    std::vector<BYTE> data(image->size);
    if (!mem.ReadBytes(image->data_va, data.data(), data.size())) return nullptr;
    return CreateIconFromResourceEx(data.data(), image->size, is_icon, 0x30000, cx, cy, lookup_flags);
}

HICON LoadGuestIconResource(GuestMemory& mem, U base, U name, bool is_icon, int cx, int cy, UINT flags) {
    return LoadGuestIconResource<U>(mem, base, name, is_icon, cx, cy, flags);
}

namespace {
struct DialogImage {
    U index{}, style{}, id{};
    U ordinal{};
    std::wstring name;
};

// Use the same layout for sizing guest templates and inspecting the validated copy.
template <class Read>
size_t WalkDialog(size_t limit, Read read, std::vector<DialogImage>* images = nullptr) {
    size_t pos = 0;
    bool valid = true;
    auto word = [&]() {
        WORD value{};
        if (!valid || pos > limit || limit - pos < 2 || !read(pos, value)) valid = false;
        pos += 2;
        return value;
    };
    auto dword = [&]() {
        U low = word();
        return low | (U(word()) << 16);
    };
    auto field = [&](std::wstring* text = nullptr) -> U {
        WORD value = word();
        if (value == 0xffff) return word();
        while (valid && value) {
            if (text) text->push_back(wchar_t(value));
            value = word();
        }
        return UINT32_MAX; // String field, including an empty string.
    };
    U style = dword();
    const bool extended = HIWORD(style) == 0xffff;
    pos = extended ? 12 : 8;
    if (extended) style = dword();
    const WORD count = word();
    pos += 8;
    field();
    field();
    field();
    if (style & DS_SETFONT) {
        pos += extended ? 6 : 2;
        field();
    }
    for (U i = 0; valid && i < count; ++i) {
        pos = (pos + 3) & ~size_t(3);
        if (extended) pos += 8;
        DialogImage item{};
        item.index = i;
        item.style = dword();
        pos += extended ? 8 : 12;
        item.id = extended ? dword() : word();
        const U type = item.style & SS_TYPEMASK;
        const bool image = images && (type == SS_ICON || type == SS_BITMAP);
        std::wstring cls;
        U atom = field(image ? &cls : nullptr);
        const bool target = image && (atom == 0x82 || !_wcsicmp(cls.c_str(), L"STATIC"));
        item.ordinal = field(target ? &item.name : nullptr);
        // Only the standard format includes the count word in the byte count.
        const WORD extra = word();
        if (!extended && extra == 1) return 0;
        if (extra) pos += extended ? extra : extra - 2;
        if (target && (item.ordinal != UINT32_MAX || !item.name.empty())) images->push_back(std::move(item));
    }
    return valid && pos <= limit ? pos : 0;
}

template <class Name>
void SetStaticImage(GuiState& g, HWND owner, HWND child, U base, U style, Name name) {
    if ((style & SS_TYPEMASK) == SS_ICON) {
        UINT flags = style & SS_REALSIZEIMAGE ? 0 : LR_DEFAULTSIZE;
        if (auto ico = LoadGuestIconResource(g.mem, base, name, true, 0, 0, flags)) {
            SendMessageW(child, STM_SETICON, WPARAM(ico), 0);
            g.RetainDialogIcon(owner, ico);
        }
    } else if ((style & SS_TYPEMASK) == SS_BITMAP) {
        if (auto bmp = LoadGuestDibResource(g.mem, base, name, false)) {
            SendMessageW(child, STM_SETIMAGE, IMAGE_BITMAP, LPARAM(bmp));
            g.RetainToolbarBitmap(owner, bmp);
        }
    }
}
} // namespace

void SetStaticImage(GuiState& g, HWND owner, HWND child, U base, U style, U name) {
    SetStaticImage<U>(g, owner, child, base, style, name);
}

std::vector<BYTE> DialogBytes(GuestMemory& mem, U va, U limit) {
    if (!va) return {};
    limit = std::min({limit, 16u << 20, U(0 - va)});
    size_t size = WalkDialog(limit, [&](size_t pos, WORD& value) {
        return mem.ReadBytes(va + U(pos), &value, sizeof value);
    });
    std::vector<BYTE> bytes(size);
    if (size && !mem.ReadBytes(va, bytes.data(), size)) return {};
    return bytes;
}

void ApplyDialogTemplateImages(GuiState& g, HWND dlg, U module_base, const std::vector<BYTE>& tmpl_bytes) {
    std::vector<DialogImage> images;
    auto read = [&](size_t pos, WORD& value) {
        std::memcpy(&value, tmpl_bytes.data() + pos, sizeof value);
        return true;
    };
    if (!dlg || !WalkDialog(tmpl_bytes.size(), read, &images) || images.empty()) return;

    std::vector<HWND> children;
    EnumChildWindows(dlg, [](HWND child, LPARAM param) -> BOOL {
        reinterpret_cast<std::vector<HWND>*>(param)->push_back(child);
        return TRUE;
    }, LPARAM(&children));
    std::erase_if(children, [dlg](HWND child) { return GetParent(child) != dlg; });
    for (const auto& item : images) {
        auto matches = [&](HWND child) {
            wchar_t cls[32]{};
            return child && GetClassNameW(child, cls, 32) && !_wcsicmp(cls, L"Static") &&
                   (U(GetWindowLongW(child, GWL_STYLE)) & SS_TYPEMASK) == (item.style & SS_TYPEMASK);
        };
        HWND child = item.index < children.size() ? children[item.index] : nullptr;
        if (!matches(child)) {
            if (item.id == 0xffff || item.id == UINT32_MAX) continue;
            child = GetDlgItem(dlg, int(item.id));
            if (!matches(child)) continue;
        }
        if (item.name.empty())
            SetStaticImage(g, dlg, child, module_base, item.style, item.ordinal);
        else
            SetStaticImage(g, dlg, child, module_base, item.style, std::wstring_view(item.name));
    }
}

} // namespace wcecl
