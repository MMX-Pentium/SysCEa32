#include "hle_gui_state.h"
#include "ce_palette.h"
#include <algorithm>
#include <cstring>

namespace wcecl {
namespace {
struct Paint32 {
    U dc;
    BOOL erase;
    RECT area;
    BOOL restore, update;
    BYTE reserved[32];
};
static_assert(sizeof(Paint32) == 64);
struct Bitmap32 {
    LONG type, width, height, stride;
    WORD planes, bpp;
    U bits;
};
struct Section32 {
    Bitmap32 bitmap;
    BITMAPINFOHEADER header;
    DWORD masks[3];
    U section, offset;
};
static_assert(sizeof(Section32) == 84);
// CE packs four indices per byte, most significant first. Desktop GDI
// draws into an 8-bit surface with the same four palette entries.
void Transfer(GuestMemory& mem, const DibShadow& s, bool toHost) {
    if (s.bpp != 2) {
        if (toHost)
            mem.ReadBytes(s.va, s.bits, s.size);
        else
            mem.WriteBytes(s.va, s.bits, s.size);
        return;
    }
    auto packedStride = s.size / U(std::abs(s.height));
    auto hostStride = (s.width + 3) & ~3;
    std::vector<BYTE> packed(s.size);
    if (!mem.ReadBytes(s.va, packed.data(), s.size))
        return;
    for (int y = 0; y < std::abs(s.height); ++y) {
        auto src = packed.data() + y * packedStride;
        auto dst = static_cast<BYTE*>(s.bits) + y * hostStride;
        for (int x = 0; x < s.width; ++x) {
            int shift = 6 - 2 * (x % 4);
            auto& b = src[x / 4];
            if (toHost)
                dst[x] = BYTE((b >> shift) & 3);
            else
                b = BYTE((b & ~(3 << shift)) | ((dst[x] & 3) << shift));
        }
    }
    if (!toHost)
        mem.WriteBytes(s.va, packed.data(), s.size);
}
struct Drawing {
    GuiState& g;
    HDC dc;
    Drawing(GuiState& state, U dest, U src = 0) : g(state), dc(Dc(dest)) {
        if (src && src != dest)
            g.SyncDcToHost(Dc(src));
        g.SyncDcToHost(dc);
    }
    ~Drawing() { g.SyncDcToGuest(dc); }
};
} // namespace
void GuiState::SyncDcToHost(HDC dc) {
    std::lock_guard lock(gdi_mutex);
    auto it = selected.find(dc);
    if (it == selected.end())
        return;
    auto obj = shadows.find(it->second);
    if (obj == shadows.end())
        return;
    Transfer(mem, obj->second, true);
}
void GuiState::SyncDcToGuest(HDC dc) {
    std::lock_guard lock(gdi_mutex);
    auto it = selected.find(dc);
    if (it == selected.end())
        return;
    auto obj = shadows.find(it->second);
    if (obj == shadows.end())
        return;
    GdiFlush();
    Transfer(mem, obj->second, false);
}
void MinimalHle::RegisterGdi() {
    auto& g = *gui_;
    auto reg = [this](uint16_t ord, const char* name, auto fn) {
        loader_.RegisterFunction(ord, name, BindApi(fn));
    };
    reg(262, "GetDC", [](U h) {
        auto dc = GetDC(Win(h));
        if (dc)
            SetStretchBltMode(dc, COLORONCOLOR);
        return ToGuestHandle(dc);
    });
    reg(263, "ReleaseDC", [](U h, U dc) { return ReleaseDC(Win(h), Dc(dc)); });
    reg(915, "GetCurrentObject", [](U dc, U type) { return ToGuestHandle(GetCurrentObject(Dc(dc), type)); });
    reg(919, "GetStockObject", [](int index) { return ToGuestHandle(GetStockObject(index)); });
    reg(916, "GetDeviceCaps", [&g](U h, int index) {
        HDC dc = Dc(h);
        int result = GetDeviceCaps(dc, index);
        int vw = 0, vh = 0;
        if (g.VirtualScreen(vw, vh) && GetObjectType(dc) == OBJ_DC) {
            if (index == HORZRES || index == DESKTOPHORZRES)
                return vw;
            if (index == VERTRES || index == DESKTOPVERTRES)
                return vh;
        }
        // WinCE displays report at most 24 bpp; keep NULL DC returning 0.
        if (index == BITSPIXEL && result > 24)
            return 24;
        return result;
    });
    reg(937, "GetSysColorBrush", [](int index) { return ToGuestHandle(GetSysColorBrush(index)); });
    reg(931, "CreateSolidBrush", [](U color) { return ToGuestHandle(CreateSolidBrush(color)); });
    reg(909, "CreateCompatibleBitmap", [](U dc, int width, int height) {
        return ToGuestHandle(CreateCompatibleBitmap(Dc(dc), width, height));
    });
    reg(922, "SetBkColor", [](U dc, U color) { return SetBkColor(Dc(dc), color); });
    reg(913, "GetBkColor", [](U dc) { return GetBkColor(Dc(dc)); });
    reg(923, "SetBkMode", [](U dc, int mode) { return SetBkMode(Dc(dc), mode); });
    reg(914, "GetBkMode", [](U dc) { return GetBkMode(Dc(dc)); });
    reg(924, "SetTextColor", [](U dc, U color) { return SetTextColor(Dc(dc), color); });
    reg(920, "GetTextColor", [](U dc) { return GetTextColor(Dc(dc)); });
    reg(980, "CreateRectRgn", [](int left, int top, int right, int bottom) {
        return ToGuestHandle(CreateRectRgn(left, top, right, bottom));
    });
    reg(968, "CombineRgn", [](U dst, U first, U second, int mode) {
        return CombineRgn(ToHostHandle<HRGN>(dst), ToHostHandle<HRGN>(first), ToHostHandle<HRGN>(second),
                          mode);
    });
    reg(979, "SelectClipRgn",
        [](U dc, U region) { return SelectClipRgn(Dc(dc), ToHostHandle<HRGN>(region)); });
    reg(972, "GetClipRgn", [](U dc, U region) { return GetClipRgn(Dc(dc), ToHostHandle<HRGN>(region)); });
    reg(970, "ExcludeClipRect", [](U dc, int left, int top, int right, int bottom) {
        return ExcludeClipRect(Dc(dc), left, top, right, bottom);
    });
    reg(977, "PtInRegion",
        [](U region, int x, int y) { return PtInRegion(ToHostHandle<HRGN>(region), x, y); });
    reg(910, "CreateCompatibleDC", [](U h) {
        auto dc = CreateCompatibleDC(Dc(h));
        if (dc)
            SetStretchBltMode(dc, COLORONCOLOR);
        return ToGuestHandle(dc);
    });
    reg(911, "DeleteDC", [&g](U h) {
        auto ok = DeleteDC(Dc(h));
        if (ok) {
            std::lock_guard lock(g.gdi_mutex);
            g.selected.erase(Dc(h));
        }
        return ok;
    });
    reg(260, "BeginPaint", [this](U h, U p) {
        PAINTSTRUCT ps{};
        auto dc = BeginPaint(Win(h), &ps);
        if (dc)
            SetStretchBltMode(dc, COLORONCOLOR);
        Paint32 out{ToGuestHandle(dc), ps.fErase, ps.rcPaint, ps.fRestore, ps.fIncUpdate, {}};
        memcpy(out.reserved, ps.rgbReserved, 32);
        if (!mem_.WriteBytes(p, &out, sizeof out)) {
            if (dc)
                EndPaint(Win(h), &ps);
            return 0u;
        }
        return out.dc;
    });
    reg(261, "EndPaint", [this](U h, U p) {
        auto a = ReadGui<Paint32>(mem_, p);
        PAINTSTRUCT ps{Dc(a.dc), a.erase, a.area, a.restore, a.update, {}};
        memcpy(ps.rgbReserved, a.reserved, 32);
        return EndPaint(Win(h), &ps);
    });
    reg(90, "CreateDIBSection", [&g](U h, U p, U usage, U out, U section, U offset) {
        auto hdr = ReadGui<BITMAPINFOHEADER>(g.mem, p);
        if (section || hdr.biSize < 40 || hdr.biSize > 124 || hdr.biWidth <= 0 || !hdr.biHeight ||
            hdr.biPlanes != 1 || !hdr.biBitCount || hdr.biBitCount > 32)
            return 0u;
        U colors = hdr.biClrUsed;
        if (!colors && hdr.biBitCount <= 8)
            colors = 1u << hdr.biBitCount;
        if (colors > 65536)
            return 0u;
        size_t n = hdr.biSize + colors * (usage == DIB_PAL_COLORS ? 2u : 4u);
        if (hdr.biCompression == BI_BITFIELDS && hdr.biSize == 40)
            n += 12;
        bool palColors =
            hdr.biSize == 40 && hdr.biBitCount <= 8 && hdr.biCompression == BI_RGB && usage == DIB_PAL_COLORS;
        bool headerOnlyPal8 = palColors && hdr.biBitCount == 8 && hdr.biClrUsed == 0;
        U palEntries = headerOnlyPal8 ? 256u : std::min<U>(colors, 256u);
        std::vector<BYTE> buf(palColors ? 40 + palEntries * sizeof(RGBQUAD) : n);
        if (!g.mem.ReadBytes(p, buf.data(), palColors ? 40 : n))
            return 0u;
        auto& native = *reinterpret_cast<BITMAPINFOHEADER*>(buf.data());
        if (palColors) {
            RGBQUAD base_pal[256];
            memcpy(base_pal, kSystemPalette, sizeof base_pal);
            auto palette = static_cast<HPALETTE>(GetCurrentObject(Dc(h), OBJ_PAL));
            if (palette && palette != GetStockObject(DEFAULT_PALETTE)) {
                PALETTEENTRY entries[256]{};
                auto count = GetPaletteEntries(palette, 0, 256, entries);
                for (U i = 0; i < count; ++i)
                    base_pal[i] = {entries[i].peBlue, entries[i].peGreen, entries[i].peRed, 0};
            }
            auto table = reinterpret_cast<RGBQUAD*>(buf.data() + 40);
            if (headerOnlyPal8) {
                native.biClrUsed = 256;
                memcpy(table, base_pal, sizeof base_pal);
            } else {
                std::vector<WORD> indices(palEntries, 0);
                if (palEntries && !g.mem.ReadBytes(p + 40, indices.data(), palEntries * sizeof(WORD)))
                    return 0u;
                native.biClrUsed = palEntries;
                for (U i = 0; i < palEntries; ++i)
                    table[i] = base_pal[indices[i] & 0xFFu];
            }
            usage = DIB_RGB_COLORS;
        }
        if (hdr.biBitCount == 2) {
            if (hdr.biCompression != BI_RGB || usage != DIB_RGB_COLORS || colors > 4 || hdr.biWidth > 32768 ||
                hdr.biHeight < -32768 || hdr.biHeight > 32768)
                return 0u;
            native.biBitCount = 8;
            native.biClrUsed = colors;
            native.biSizeImage = 0;
            buf.resize(hdr.biSize + 256 * 4);
        }
        auto stride = ((uint64_t(hdr.biWidth) * hdr.biBitCount + 31) / 32) * 4;
        auto height = uint64_t(std::abs(int64_t(hdr.biHeight)));
        if (stride > 0x40000000 / height)
            return 0u;
        auto size = U(stride * height);
        void* bits{};
        auto bmp =
            CreateDIBSection(Dc(h), reinterpret_cast<BITMAPINFO*>(buf.data()), usage, &bits, nullptr, offset);
        if (!bmp)
            return 0u;
        U va = g.mem.Allocate(size, kRead | kWrite);
        bool copy_ok = hdr.biBitCount == 2 ? true : g.mem.WriteBytes(va, bits, size);
        if (!va || !copy_ok || (out && !g.mem.WriteBytes(out, &va, 4))) {
            if (va)
                g.mem.Free(va);
            DeleteObject(bmp);
            return 0u;
        }
        std::lock_guard lock(g.gdi_mutex);
        g.shadows[bmp] = {bits, va, size, hdr.biWidth, hdr.biHeight, hdr.biBitCount};
        return ToGuestHandle(bmp);
    });
    reg(912, "DeleteObject", [&g](GuestCpu& c, U h) {
        auto obj = ToHostHandle<HGDIOBJ>(h);
        std::lock_guard lock(g.gdi_mutex);
        if (!DeleteObject(obj)) {
            c.SetLastError(ERROR_INVALID_HANDLE);
            return false;
        }
        if (auto it = g.shadows.find(obj); it != g.shadows.end()) {
            g.mem.Free(it->second.va);
            g.shadows.erase(it);
        }
        return true;
    });
    reg(921, "SelectObject", [&g](U h, U o) {
        auto dc = Dc(h);
        auto obj = ToHostHandle<HGDIOBJ>(o);
        g.SyncDcToHost(dc);
        auto prev = SelectObject(dc, obj);
        if (prev && GetObjectType(obj) == OBJ_BITMAP) {
            {
                std::lock_guard lock(g.gdi_mutex);
                g.selected[dc] = obj;
            }
            g.SyncDcToHost(dc);
        }
        g.SyncDcToGuest(dc);
        return ToGuestHandle(prev);
    });
    reg(918, "GetObjectW", [&g](U h, int cap, U p) {
        auto obj = ToHostHandle<HGDIOBJ>(h);
        auto write = [&](const void* data, int n) {
            if (!p)
                return n;
            return cap >= n && g.mem.WriteBytes(p, data, n) ? n : 0;
        };
        switch (GetObjectType(obj)) {
        case OBJ_BITMAP: {
            DIBSECTION s{};
            auto n = GetObjectW(obj, sizeof s, &s);
            if (!n)
                return 0;
            auto& b = s.dsBm;
            Section32 out{{b.bmType, b.bmWidth, b.bmHeight, b.bmWidthBytes, b.bmPlanes, b.bmBitsPixel, 0},
                          s.dsBmih,
                          {},
                          0,
                          s.dsOffset};
            memcpy(out.masks, s.dsBitfields, 12);
            {
                std::lock_guard lock(g.gdi_mutex);
                if (auto it = g.shadows.find(obj); it != g.shadows.end()) {
                    auto& shadow = it->second;
                    Transfer(g.mem, shadow, true);
                    if (shadow.bpp == 2) {
                        out.bitmap.stride = LONG(shadow.size / U(std::abs(shadow.height)));
                        out.bitmap.bpp = 2;
                        out.header.biHeight = shadow.height;
                        out.header.biBitCount = 2;
                        out.header.biSizeImage = shadow.size;
                        out.header.biClrUsed = 4;
                    }
                    out.bitmap.bits = shadow.va;
                }
            }
            return write(&out, p && n == sizeof s && cap >= 84 ? 84 : 24);
        }
        case OBJ_BRUSH: {
            LOGBRUSH b{};
            if (!GetObjectW(obj, sizeof b, &b))
                return 0;
            U out[]{b.lbStyle, b.lbColor, U(b.lbHatch)};
            return write(out, 12);
        }
        case OBJ_PEN:
        case OBJ_FONT: {
            LOGFONTW font{};
            int n = GetObjectW(obj, sizeof font, &font);
            return write(&font, n);
        }
        default:
            return 0;
        }
    });
    reg(895, "CreateFontIndirectW", [this](U p) {
        auto f = ReadGui<LOGFONTW>(mem_, p);
        return ToGuestHandle(CreateFontIndirectW(&f));
    });
    reg(908, "CreateBitmap", [this](int w, int h, U planes, U bpp, U p) {
        if (w <= 0 || h <= 0 || !planes || planes > 32 || !bpp || bpp > 32)
            return 0u;
        size_t row = ((size_t(w) * bpp + 15) / 16) * 2 * planes;
        if (row > 0x40000000u / U(h))
            return 0u;
        std::vector<BYTE> bits(p ? row * h : 0);
        if (p && !mem_.ReadBytes(p, bits.data(), bits.size()))
            return 0u;
        return ToGuestHandle(CreateBitmap(w, h, planes, bpp, p ? bits.data() : nullptr));
    });
    reg(903, "BitBlt", [&g](U d, int x, int y, int w, int h, U src, int sx, int sy, U op) {
        Drawing draw(g, d, src);
        return BitBlt(draw.dc, x, y, w, h, Dc(src), sx, sy, op);
    });
    for (bool transparent : {false, true}) {
        reg(transparent ? 967 : 905, transparent ? "TransparentBlt" : "StretchBlt",
            [&g, transparent](U d, int x, int y, int w, int h, U src, int sx, int sy, int sw, int sh, U op) {
                Drawing draw(g, d, src);
                return transparent ? TransparentBlt(draw.dc, x, y, w, h, Dc(src), sx, sy, sw, sh, op)
                                   : StretchBlt(draw.dc, x, y, w, h, Dc(src), sx, sy, sw, sh, op);
            });
    }
    reg(935, "FillRect", [&g](U d, U p, U brush) {
        auto r = ReadGui<RECT>(g.mem, p);
        Drawing draw(g, d);
        return FillRect(draw.dc, &r, ToHostHandle<HBRUSH>(brush));
    });
    reg(944, "SetPixel", [&g](U d, int x, int y, U color) {
        Drawing draw(g, d);
        return SetPixel(draw.dc, x, y, color);
    });
    reg(936, "GetPixel", [&g](U d, int x, int y) {
        g.SyncDcToHost(Dc(d));
        return GetPixel(Dc(d), x, y);
    });
    reg(898, "GetTextMetricsW", [this](U h, U p) {
        TEXTMETRICW tm{};
        return GetTextMetricsW(Dc(h), &tm) && mem_.WriteBytes(p, &tm, sizeof tm);
    });
    reg(945, "DrawTextW", [&g](U d, U p, int n, U rect, U flags) {
        if (n > 0x100000)
            return 0;
        auto s = n < 0 ? ReadWide(g.mem, p) : std::wstring(n, 0);
        if (n > 0 && !g.mem.ReadBytes(p, s.data(), size_t(n) * 2))
            return 0;
        s.resize(s.size() + 5);
        auto r = ReadGui<RECT>(g.mem, rect);
        Drawing draw(g, d);
        int result = DrawTextW(draw.dc, s.data(), n, &r, flags);
        g.mem.WriteBytes(rect, &r, sizeof r);
        if (flags & DT_MODIFYSTRING)
            g.mem.WriteBytes(p, s.data(), (wcslen(s.c_str()) + 1) * 2);
        return result;
    });
    reg(896, "ExtTextOutW", [&g](U d, int x, int y, U options, U rect, U p, U n, U dx) {
        if (n > 0x100000)
            return false;
        std::wstring s(n, 0);
        std::vector<int> widths(dx ? n * ((options & ETO_PDY) ? 2 : 1) : 0);
        if (n && !g.mem.ReadBytes(p, s.data(), size_t(n) * 2))
            return false;
        if (dx && !g.mem.ReadBytes(dx, widths.data(), widths.size() * 4))
            return false;
        auto r = ReadGui<RECT>(g.mem, rect);
        Drawing draw(g, d);
        return ExtTextOutW(draw.dc, x, y, options, rect ? &r : nullptr, s.data(), n,
                           dx ? widths.data() : nullptr) != 0;
    });
    reg(897, "GetTextExtentExPointW", [this](U d, U p, int n, int limit, U fit, U dx, U size) {
        if (n < 0 || n > 0x100000)
            return false;
        std::wstring s(n, 0);
        std::vector<int> widths(n);
        int count{};
        SIZE extent{};
        if (n && !mem_.ReadBytes(p, s.data(), size_t(n) * 2))
            return false;
        if (!GetTextExtentExPointW(Dc(d), s.data(), n, limit, &count, dx ? widths.data() : nullptr, &extent))
            return false;
        return (!fit || mem_.WriteBytes(fit, &count, 4)) &&
               (!dx || mem_.WriteBytes(dx, widths.data(), widths.size() * 4)) &&
               mem_.WriteBytes(size, &extent, sizeof extent);
    });
}
} // namespace wcecl
