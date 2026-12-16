#include "hle_gui_state.h"
#include "wce_dib_conv.h"
#include "wce_palette.h"
#include "wce_ui_helpers.h"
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
bool SupportedDepth(int bpp) {
    return bpp == 1 || bpp == 2 || bpp == 4 || bpp == 8 || bpp == 16 || bpp == 24 || bpp == 32;
}

// Normalize guest headers and palettes before passing buffers to desktop GDI.
struct GuestDib {
    BITMAPINFOHEADER hdr{};
    RGBQUAD palette[4]{};
    std::vector<BYTE> info, pixels;
    U pixelOffset{};
    BITMAPINFO* native() { return reinterpret_cast<BITMAPINFO*>(info.data()); }

    bool Load(GuestMemory& mem, HDC dc, U p, U usage) {
        if (!mem.ReadBytes(p, &hdr, sizeof hdr) || !WceValidDibHeight(hdr) || hdr.biPlanes != 1 ||
            !SupportedDepth(hdr.biBitCount) || usage > DIB_PAL_COLORS ||
            (hdr.biSize != 40 && hdr.biSize != 52 && hdr.biSize != 56 && hdr.biSize != 108 &&
             hdr.biSize != 124))
            return false;
        U header = hdr.biSize;
        if (hdr.biCompression == BI_BITFIELDS && (hdr.biBitCount == 16 || hdr.biBitCount == 32)) {
            if (header == 40)
                header += 12;
        } else if (hdr.biCompression != BI_RGB)
            return false;
        U limit = hdr.biBitCount <= 8 ? 1u << hdr.biBitCount : 0;
        if (hdr.biClrUsed > (limit ? limit : 256u))
            return false;
        U count = limit ? WceDibColorCount(hdr, limit) : hdr.biClrUsed;
        info.resize(header + 4 * count);
        if (uint64_t(p) + info.size() > 0x100000000ULL)
            return false;
        memcpy(info.data(), &hdr, sizeof hdr);
        if (header > sizeof hdr && !mem.ReadBytes(p + 40, info.data() + 40, header - 40))
            return false;
        auto table = reinterpret_cast<RGBQUAD*>(info.data() + header);
        pixelOffset = header;
        if (usage == DIB_PAL_COLORS) {
            RGBQUAD base[256];
            WceFillPalColorsTable(dc, base);
            WORD indices[256]{};
            if (hdr.biClrUsed && !mem.ReadBytes(p + header, indices, count * 2))
                return false;
            for (U i = 0; i < count; ++i)
                table[i] = base[hdr.biClrUsed ? indices[i] & 255 : i];
            pixelOffset += hdr.biClrUsed * 2;
        } else {
            if (count && !mem.ReadBytes(p + header, table, count * 4))
                return false;
            pixelOffset += count * 4;
        }
        native()->bmiHeader.biSizeImage = 0;
        if (hdr.biBitCount == 2) {
            WceRead2bppPalette(palette, table, count);
            info.resize(hdr.biSize);
            native()->bmiHeader = WceHost32bppHeader(hdr);
        }
        return true;
    }

    bool ReadPixels(GuestMemory& mem, U p, U rows) {
        if (!rows || rows > U(std::abs(hdr.biHeight)))
            return false;
        U stride = WceDibStride(hdr.biWidth, hdr.biBitCount);
        pixels.resize(rows * stride);
        if (!mem.ReadBytes(p, pixels.data(), pixels.size()))
            return false;
        if (hdr.biBitCount == 2) {
            std::vector<BYTE> expanded(rows * hdr.biWidth * 4);
            for (U y = 0; y < rows; ++y)
                WceExpandRowTo32(pixels.data() + y * stride, expanded.data() + y * hdr.biWidth * 4,
                                 hdr.biWidth, 2, palette);
            pixels.swap(expanded);
        }
        return true;
    }
};

U RowAddress(const DibShadow& s, int y) { return U(int64_t(s.va) + int64_t(y) * s.stride); }

// Only guest memory copies and pure conversion run under gdi_mutex.
// Skip unchanged host images so selecting a bitmap preserves duplicate indices.
bool Transfer(GuestMemory& mem, DibShadow& s, bool toHost) {
    if (s.owns_va && s.bpp != 2)
        return toHost ? mem.ReadBytes(s.va, s.bits, s.size) : mem.WriteBytes(s.va, s.bits, s.size);
    auto host = static_cast<BYTE*>(s.bits);
    int height = std::abs(s.height);
    size_t bytes = size_t(s.width) * height * 4;
    if (!toHost && WceHashBytes(host, bytes) == s.hostHash)
        return true;
    std::vector<BYTE> row((s.width * s.bpp + 7) / 8);
    for (int y = 0; y < height; ++y) {
        auto dst = host + y * s.width * 4;
        U va = RowAddress(s, y);
        if (!mem.ReadBytes(va, row.data(), row.size()))
            return false;
        if (!toHost) {
            WcePack32RowToBpp(dst, row.data(), s.width, s.bpp, s.palette);
            if (!mem.WriteBytes(va, row.data(), row.size()))
                return false;
        }
        WceExpandRowTo32(row.data(), dst, s.width, s.bpp, s.palette);
    }
    s.hostHash = WceHashBytes(host, bytes);
    return true;
}

UINT ColorTable(GuiState& g, HDC dc, UINT start, UINT count, RGBQUAD* colors, bool set = false) {
    auto bmp = GetCurrentObject(dc, OBJ_BITMAP);
    GdiFlush();
    {
        std::lock_guard lock(g.gdi_mutex);
        auto it = g.shadows.find(bmp);
        if (it != g.shadows.end() && it->second.bpp == 2) {
            auto& s = it->second;
            if (start >= 4)
                return 0;
            count = std::min(count, 4u - start);
            if (set) {
                memcpy(s.palette + start, colors, count * 4);
                Transfer(g.mem, s, true);
            } else
                memcpy(colors, s.palette + start, count * 4);
            return count;
        }
    }
    return set ? ::SetDIBColorTable(dc, start, count, colors) : ::GetDIBColorTable(dc, start, count, colors);
}

HDC CeMode(HDC dc) {
    if (dc && GetStretchBltMode(dc) == BLACKONWHITE)
        SetStretchBltMode(dc, COLORONCOLOR);
    return dc;
}
bool IdentityDcMapping(HDC dc) {
    if (GetMapMode(dc) != MM_TEXT)
        return false;
    POINT vp{}, wo{};
    if (!GetViewportOrgEx(dc, &vp) || vp.x != 0 || vp.y != 0 || !GetWindowOrgEx(dc, &wo) || wo.x != 0 ||
        wo.y != 0)
        return false;
    const int graphics_mode = GetGraphicsMode(dc);
    if (graphics_mode == GM_COMPATIBLE)
        return true;
    if (graphics_mode != GM_ADVANCED)
        return false;
    XFORM xf{};
    return GetWorldTransform(dc, &xf) && xf.eM11 == 1.0f && xf.eM12 == 0.0f && xf.eM21 == 0.0f &&
           xf.eM22 == 1.0f && xf.eDx == 0.0f && xf.eDy == 0.0f;
}
struct FontEnumContext {
    GuestCpu& cpu;
    MinimalHle& hle;
    U proc, param;
};

int CALLBACK EnumGuestFont(const LOGFONTW* font, const TEXTMETRICW* metrics, DWORD type, LPARAM data) {
    static_assert(sizeof(LOGFONTW) == 92 && sizeof(ENUMLOGFONTW) == 284);
    static_assert(sizeof(TEXTMETRICW) == 60 && sizeof(NEWTEXTMETRICW) == 76);
    auto& ctx = *reinterpret_cast<FontEnumContext*>(data);
    auto& mem = ctx.cpu.Memory();
    auto& heap = ctx.hle.Heap();
    constexpr U font_size = sizeof(ENUMLOGFONTW);
    U metric_size = (type & TRUETYPE_FONTTYPE) ? sizeof(NEWTEXTMETRICW) : sizeof(TEXTMETRICW);
    U va = heap.Alloc(font_size + metric_size, false);
    if (!va) return 0;
    U result{};
    if (mem.WriteBytes(va, font, font_size) && mem.WriteBytes(va + font_size, metrics, metric_size) &&
        ctx.cpu.CallGuest(ctx.proc, {va, va + font_size, type, ctx.param}, &result) != StopReason::ReturnSentinel)
        result = 0;
    heap.Free(va);
    return int(result);
}

struct Drawing {
    GuiState& g;
    HDC dc;
    Drawing(GuiState& state, U dest, U src = 0, int sy = 0, int sh = -1) : g(state), dc(Dc(dest)) {
        if (src && src != dest)
            g.SyncDcToHost(Dc(src), sy, sh);
        g.SyncDcToHost(dc);
    }
    ~Drawing() { g.SyncDcToGuest(dc); }
};
} // namespace
void GuiState::SyncDcToHost(HDC dc, int y, int h) {
    if (!dc || shadow_count_.load(std::memory_order_relaxed) == 0)
        return;
    std::lock_guard lock(gdi_mutex);
    auto it = selected.find(dc);
    if (it == selected.end())
        return;
    auto obj = shadows.find(it->second);
    if (obj == shadows.end())
        return;
    GdiFlush();
    auto& s = obj->second;
    if (h >= 0 && s.owns_va && s.bpp != 2 && IdentityDcMapping(dc)) {
        const int abs_h = std::abs(s.height);
        const int y0 = std::clamp(y, 0, abs_h);
        const int y1 = int(std::clamp<int64_t>(int64_t(y) + h, 0, abs_h));
        if (y0 >= y1)
            return;
        const size_t offset = s.height < 0 ? size_t(y0) * size_t(s.stride)
                                           : size_t(abs_h - y1) * size_t(s.stride);
        const size_t count = size_t(y1 - y0) * size_t(s.stride);
        if (offset + count > size_t(s.size))
            return;
        mem.ReadBytes(s.va + U(offset), static_cast<BYTE*>(s.bits) + offset, count);
        return;
    }
    Transfer(mem, s, true);
}
void GuiState::SyncDcToGuest(HDC dc) {
    if (!dc || shadow_count_.load(std::memory_order_relaxed) == 0)
        return;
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
        CeMode(dc);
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
    reg(937, "GetSysColorBrush", [](int index) {
        return ToGuestHandle(GetSysColorBrush(WceNormalizeSysColorIndex(index)));
    });
    reg(931, "CreateSolidBrush", [](U color) { return ToGuestHandle(CreateSolidBrush(color)); });
    reg(902, "CreateCompatibleBitmap", [](U dc, int width, int height) {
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
        CeMode(dc);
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
        CeMode(dc);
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
    reg(270, "GetWindowDC", [](U h) { return ToGuestHandle(CeMode(GetWindowDC(Win(h)))); });
    reg(1185, "GetDCEx", [](U h, U region, U flags) {
        return ToGuestHandle(CeMode(GetDCEx(Win(h), ToHostHandle<HRGN>(region), flags)));
    });
    reg(90, "CreateDIBSection", [&g](U h, U p, U usage, U out, U section, U offset) {
        GuestDib dib;
        if (section || !dib.Load(g.mem, Dc(h), p, usage))
            return 0u;
        auto& hdr = dib.hdr;
        int stride = WceDibStride(hdr.biWidth, hdr.biBitCount);
        U size = stride * std::abs(hdr.biHeight);
        void* bits{};
        auto bmp = CreateDIBSection(Dc(h), dib.native(), DIB_RGB_COLORS, &bits, nullptr, offset);
        if (!bmp)
            return 0u;
        U va = g.mem.Allocate(size, kRead | kWrite);
        DibShadow s{bits, va, size, hdr.biWidth, hdr.biHeight, hdr.biBitCount, stride, true};
        memcpy(s.palette, dib.palette, sizeof s.palette);
        if (!va || !Transfer(g.mem, s, hdr.biBitCount == 2) || (out && !g.mem.WriteBytes(out, &va, 4))) {
            if (va)
                g.mem.Free(va);
            DeleteObject(bmp);
            return 0u;
        }
        std::lock_guard lock(g.gdi_mutex);
        const bool inserted = g.shadows.insert_or_assign(bmp, s).second;
        if (inserted)
            g.shadow_count_.fetch_add(1, std::memory_order_relaxed);
        return ToGuestHandle(bmp);
    });
    reg(946, "CreateBitmapFromPointer", [&g](U p, int stride, U va) {
        auto b = ReadGui<Bitmap32>(g.mem, p);
        BITMAPINFO info{};
        auto& hdr = info.bmiHeader;
        hdr.biSize = sizeof hdr;
        hdr.biWidth = b.width;
        hdr.biHeight = b.height;
        hdr.biPlanes = 1;
        hdr.biBitCount = 32;
        int height = WceValidDibHeight(hdr);
        if (!height || !va || b.planes != 1 || !SupportedDepth(b.bpp))
            return 0u;
        hdr.biHeight = -height;
        if (!stride)
            stride = b.stride ? b.stride : WceDibStride(b.width, b.bpp);
        int row = (b.width * b.bpp + 7) / 8;
        int64_t last = int64_t(va) + int64_t(height - 1) * stride;
        if (stride == INT_MIN || std::abs(stride) < row || last <= 0 ||
            std::max<int64_t>(va, last) + row > 0x100000000LL)
            return 0u;
        DibShadow s{nullptr, va, U(row * height), b.width, -height, b.bpp, stride, false};
        WceRead2bppPalette(s.palette, nullptr, 0);
        auto bmp = CreateDIBSection(nullptr, &info, DIB_RGB_COLORS, &s.bits, nullptr, 0);
        if (!bmp)
            return 0u;
        if (!Transfer(g.mem, s, true)) {
            DeleteObject(bmp);
            return 0u;
        }
        std::lock_guard lock(g.gdi_mutex);
        const bool inserted = g.shadows.insert_or_assign(bmp, s).second;
        if (inserted)
            g.shadow_count_.fetch_add(1, std::memory_order_relaxed);
        return ToGuestHandle(bmp);
    });
    reg(925, "CreatePatternBrush", [&g](U h) {
        auto bitmap = ToHostHandle<HBITMAP>(h);
        GdiFlush();
        {
            std::lock_guard lock(g.gdi_mutex);
            auto it = g.shadows.find(bitmap);
            if (it != g.shadows.end() && !Transfer(g.mem, it->second, true)) return 0u;
        }
        return ToGuestHandle(::CreatePatternBrush(bitmap));
    });
    auto draw_rect = [&g](U d, U p, U a, U b, auto fn) {
        Drawing draw(g, d);
        RECT r{};
        return p && g.mem.ReadBytes(p, &r, sizeof r) && fn(draw.dc, &r, a, b) &&
               g.mem.WriteBytes(p, &r, sizeof r);
    };
    reg(932, "DrawEdge", [draw_rect](U d, U p, U edge, U flags) {
        return draw_rect(d, p, edge, flags, ::DrawEdge);
    });
    reg(933, "DrawFocusRect", [&g](U d, U p) {
        Drawing draw(g, d);
        RECT r{};
        return p && g.mem.ReadBytes(p, &r, sizeof r) && ::DrawFocusRect(draw.dc, &r);
    });
    reg(938, "PatBlt", [&g](U d, int x, int y, int w, int h, U rop) {
        Drawing draw(g, d);
        return ::PatBlt(draw.dc, x, y, w, h, rop);
    });
    reg(1654, "SetTextAlign", [](U d, U mode) { return ::SetTextAlign(Dc(d), mode); });
    reg(987, "DrawFrameControl", [draw_rect](U d, U p, U type, U state) {
        return draw_rect(d, p, type, state, ::DrawFrameControl);
    });
    reg(947, "CreatePalette", [this](U p) {
        WORD header[2]{};
        if (!p || !mem_.ReadBytes(p, header, sizeof header) || !header[1]) return 0u;
        std::vector<DWORD> storage(1u + header[1]);
        auto pal = reinterpret_cast<LOGPALETTE*>(storage.data());
        if (!mem_.ReadBytes(p, pal, storage.size() * sizeof(DWORD))) return 0u;
        pal->palNumEntries = header[1];
        return ToGuestHandle(::CreatePalette(pal));
    });
    reg(953, "RealizePalette", [](U d) { return ::RealizePalette(Dc(d)); });
    reg(954, "SelectPalette", [](U d, U pal, int background) {
        return ToGuestHandle(::SelectPalette(Dc(d), ToHostHandle<HPALETTE>(pal), background));
    });
    reg(965, "EnumFontFamiliesW", [this](GuestCpu& cpu, U d, U family, U proc, U param) {
        if (!proc) return 0;
        auto name = family ? ReadWide(mem_, family) : std::wstring{};
        FontEnumContext ctx{cpu, *this, proc, param};
        return ::EnumFontFamiliesW(Dc(d), family ? name.c_str() : nullptr, EnumGuestFont,
                                   reinterpret_cast<LPARAM>(&ctx));
    });
    reg(967, "GetTextFaceW", [this](U d, int count, U p) {
        if (!p) return ::GetTextFaceW(Dc(d), 0, nullptr);
        if (count <= 0) return 0;
        wchar_t name[LF_FACESIZE]{};
        int capacity = std::min(count, LF_FACESIZE);
        int n = ::GetTextFaceW(Dc(d), capacity, name);
        if (n <= 0) return 0;
        size_t chars = std::min<size_t>(capacity, wcsnlen(name, capacity) + 1);
        return mem_.WriteBytes(p, name, chars * sizeof(wchar_t)) ? n : 0;
    });
    reg(1763, "GradientFill", [&g](U d, U pv, U nv, U pm, U nm, U mode) {
        static_assert(sizeof(TRIVERTEX) == 16 && sizeof(GRADIENT_RECT) == 8 && sizeof(GRADIENT_TRIANGLE) == 12);
        if (!pv || !pm || !nv || !nm || nv > 65536 || nm > 65536 || mode > GRADIENT_FILL_TRIANGLE)
            return false;
        std::vector<TRIVERTEX> vertices(nv);
        std::vector<ULONG> mesh(nm * (mode == GRADIENT_FILL_TRIANGLE ? 3 : 2));
        if (!g.mem.ReadBytes(pv, vertices.data(), nv * sizeof(TRIVERTEX)) ||
            !g.mem.ReadBytes(pm, mesh.data(), mesh.size() * sizeof(ULONG)) ||
            *std::max_element(mesh.begin(), mesh.end()) >= nv) return false;
        Drawing draw(g, d);
        return ::GradientFill(draw.dc, vertices.data(), nv, mesh.data(), nm, mode) != FALSE;
    });
    reg(1883, "AlphaBlend", [&g](U d, int x, int y, int w, int h, U src,
                                int sx, int sy, int sw, int sh, U packed) {
        BLENDFUNCTION blend{};
        static_assert(sizeof blend == sizeof packed);
        memcpy(&blend, &packed, sizeof blend);
        Drawing draw(g, d, src);
        return ::AlphaBlend(draw.dc, x, y, w, h, Dc(src), sx, sy, sw, sh, blend);
    });
    reg(950, "GetSystemPaletteEntries", [&g](U d, U start, U count, U p) {
        auto dc = Dc(d);
        PALETTEENTRY entries[256]{};
        count = std::min(count, 256u);
        U n = GetSystemPaletteEntries(dc, start, count, p ? entries : nullptr);
        if (!n) {
            auto type = GetObjectType(dc);
            if (type != OBJ_DC && type != OBJ_MEMDC)
                return 0u;
            if (!p)
                return 256u;
            if (start >= 256)
                return 0u;
            n = std::min(count, 256 - start);
            for (U i = 0; i < n; ++i) {
                auto& c = kWceSystemPalette[start + i];
                entries[i] = {c.rgbRed, c.rgbGreen, c.rgbBlue, 0};
            }
        }
        return !p || (n <= count && g.mem.WriteBytes(p, entries, n * 4)) ? n : 0u;
    });
    for (bool set : {false, true})
        reg(set ? 1666 : 1665, set ? "SetDIBColorTable" : "GetDIBColorTable",
            [&g, set](U d, U start, U count, U p) {
                if (!p || start >= 256)
                    return 0u;
                count = std::min(count, 256 - start);
                RGBQUAD colors[256]{};
                if (set && !g.mem.ReadBytes(p, colors, count * 4))
                    return 0u;
                U n = ColorTable(g, Dc(d), start, count, colors, set);
                return set || g.mem.WriteBytes(p, colors, n * 4) ? n : 0u;
            });
    reg(1725, "SetBitmapBits", [&g](U h, U cb, U p) -> LONG {
        auto bmp = ToHostHandle<HBITMAP>(h);
        if (!cb || !p)
            return 0;
        GdiFlush();
        {
            std::lock_guard lock(g.gdi_mutex);
            auto it = g.shadows.find(bmp);
            if (it != g.shadows.end()) {
                auto& s = it->second;
                U row = (s.width * s.bpp + 7) / 8, pitch = (row + 1) & ~1u;
                int height = std::abs(s.height);
                cb = std::min(cb, pitch * height);
                std::vector<BYTE> data(cb);
                if (!g.mem.ReadBytes(p, data.data(), cb))
                    return 0;
                for (U off = 0; off < cb; off += pitch) {
                    int y = off / pitch;
                    if (s.height > 0)
                        y = height - 1 - y;
                    if (!g.mem.WriteBytes(RowAddress(s, y), data.data() + off, std::min(row, cb - off)))
                        return 0;
                }
                return Transfer(g.mem, s, true) ? LONG(cb) : 0;
            }
        }
        BITMAP b{};
        if (!GetObjectW(bmp, sizeof b, &b))
            return 0;
        cb = U(std::min<uint64_t>(cb, uint64_t(b.bmWidthBytes) * b.bmHeight));
        std::vector<BYTE> data(cb);
        return g.mem.ReadBytes(p, data.data(), cb) ? ::SetBitmapBits(bmp, cb, data.data()) : 0;
    });
    reg(1667, "StretchDIBits",
        [&g](U d, int x, int y, int w, int h, int sx, int sy, int sw, int sh, U bits, U p, U usage,
             U op) -> int {
            GuestDib dib;
            if (!dib.Load(g.mem, Dc(d), p, usage) || !dib.ReadPixels(g.mem, bits, std::abs(dib.hdr.biHeight)))
                return GDI_ERROR;
            Drawing draw(g, d);
            return ::StretchDIBits(draw.dc, x, y, w, h, sx, sy, sw, sh, dib.pixels.data(), dib.native(),
                                   DIB_RGB_COLORS, op);
        });
    reg(1726, "SetDIBitsToDevice",
        [&g](U d, int x, int y, U w, U h, int sx, int sy, U start, U rows, U bits, U p, U usage) {
            GuestDib dib;
            if (!dib.Load(g.mem, Dc(d), p, usage) || !dib.ReadPixels(g.mem, bits, rows))
                return 0;
            Drawing draw(g, d);
            return ::SetDIBitsToDevice(draw.dc, x, y, w, h, sx, sy, start, rows, dib.pixels.data(),
                                       dib.native(), DIB_RGB_COLORS);
        });
    reg(929, "CreateDIBPatternBrushPt", [&g](U p, U usage) {
        GuestDib dib;
        if (!dib.Load(g.mem, nullptr, p, usage) ||
            !dib.ReadPixels(g.mem, p + dib.pixelOffset, std::abs(dib.hdr.biHeight)))
            return 0u;
        dib.info.insert(dib.info.end(), dib.pixels.begin(), dib.pixels.end());
        return ToGuestHandle(::CreateDIBPatternBrushPt(dib.info.data(), DIB_RGB_COLORS));
    });
    reg(926, "CreatePen",
        [](int style, int width, U color) { return ToGuestHandle(CreatePen(style, width, color)); });
    reg(930, "CreatePenIndirect", [&g](U p) {
        LOGPEN pen{};
        static_assert(sizeof pen == 16);
        return g.mem.ReadBytes(p, &pen, sizeof pen) ? ToGuestHandle(CreatePenIndirect(&pen)) : 0u;
    });
    reg(1651, "MoveToEx", [&g](U d, int x, int y, U p) {
        Drawing draw(g, d);
        POINT old{};
        return MoveToEx(draw.dc, x, y, &old) && (!p || g.mem.WriteBytes(p, &old, sizeof old));
    });
    reg(1652, "LineTo", [&g](U d, int x, int y) {
        Drawing draw(g, d);
        return LineTo(draw.dc, x, y);
    });
    reg(941, "Rectangle", [&g](U d, int l, int t, int r, int b) {
        Drawing draw(g, d);
        return Rectangle(draw.dc, l, t, r, b);
    });
    reg(934, "Ellipse", [&g](U d, int l, int t, int r, int b) {
        Drawing draw(g, d);
        return Ellipse(draw.dc, l, t, r, b);
    });
    reg(942, "RoundRect", [&g](U d, int l, int t, int r, int b, int w, int h) {
        Drawing draw(g, d);
        return RoundRect(draw.dc, l, t, r, b, w, h);
    });
    for (bool closed : {false, true})
        reg(closed ? 939 : 940, closed ? "Polygon" : "Polyline", [&g, closed](U d, U p, int n) -> BOOL {
            if (n < 2 || n > 0x100000)
                return FALSE;
            std::vector<POINT> points(n);
            if (!g.mem.ReadBytes(p, points.data(), points.size() * sizeof(POINT)))
                return FALSE;
            Drawing draw(g, d);
            return closed ? Polygon(draw.dc, points.data(), n) : Polyline(draw.dc, points.data(), n);
        });
    reg(912, "DeleteObject", [&g](GuestCpu& c, U h) {
        auto obj = ToHostHandle<HGDIOBJ>(h);
        if (!DeleteObject(obj)) {
            c.SetLastError(ERROR_INVALID_HANDLE);
            return false;
        }
        U owned = 0;
        {
            std::lock_guard lock(g.gdi_mutex);
            if (auto it = g.shadows.find(obj); it != g.shadows.end()) {
                if (it->second.owns_va)
                    owned = it->second.va;
                g.shadows.erase(it);
                g.shadow_count_.fetch_sub(1, std::memory_order_relaxed);
            }
        }
        if (owned)
            g.mem.Free(owned);
        return true;
    });
    reg(908, "SaveDC", [](U h) { return SaveDC(Dc(h)); });
    reg(907, "RestoreDC", [&g](U h, int level) {
        auto dc = Dc(h);
        g.SyncDcToHost(dc);
        if (!RestoreDC(dc, level)) return false;
        auto bitmap = GetCurrentObject(dc, OBJ_BITMAP);
        {
            std::lock_guard lock(g.gdi_mutex);
            if (bitmap) g.selected[dc] = bitmap;
            else g.selected.erase(dc);
        }
        g.SyncDcToHost(dc);
        return true;
    });
    reg(952, "GetNearestColor", [](U h, U color) { return GetNearestColor(Dc(h), color); });
    reg(969, "CreateRectRgnIndirect", [this](U p) {
        RECT rect{};
        return mem_.ReadBytes(p, &rect, sizeof rect) ? ToGuestHandle(CreateRectRgnIndirect(&rect)) : 0u;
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
                    if (!shadow.owns_va) {
                        out.bitmap.stride = std::abs(shadow.stride);
                        out.bitmap.bpp = WORD(shadow.bpp);
                        n = sizeof(BITMAP);
                    } else if (shadow.bpp == 2) {
                        out.bitmap.stride = shadow.stride;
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
    reg(901, "CreateBitmap", [this](int w, int h, U planes, U bpp, U p) {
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
        Drawing draw(g, d, src, sy, (w > 0 && h > 0) ? h : -1);
        return BitBlt(draw.dc, x, y, w, h, Dc(src), sx, sy, op);
    });
    for (bool transparent : {false, true}) {
        reg(transparent ? 906 : 905, transparent ? "TransparentBlt" : "StretchBlt",
            [&g, transparent](U d, int x, int y, int w, int h, U src, int sx, int sy, int sw, int sh, U op) {
                Drawing draw(g, d, src, sy, sh > 0 ? sh : -1);
                if (transparent)
                    op = WceResolveTransparentColorCommon(
                        draw.dc, Dc(src), op, [&g](HDC dc, UINT start, UINT count, RGBQUAD* colors) {
                            return ColorTable(g, dc, start, count, colors);
                        });
                return transparent ? TransparentBlt(draw.dc, x, y, w, h, Dc(src), sx, sy, sw, sh, op)
                                   : StretchBlt(draw.dc, x, y, w, h, Dc(src), sx, sy, sw, sh, op);
            });
    }
    reg(935, "FillRect", [&g](U d, U p, U brush) {
        auto r = ReadGui<RECT>(g.mem, p);
        Drawing draw(g, d);
        HBRUSH hbr = ((brush & 0x40000000u) != 0 && (brush & ~0x40000000u) <= 0x40u)
                         ? reinterpret_cast<HBRUSH>(WceNormalizeClassBrush(brush))
                         : ToHostHandle<HBRUSH>(brush);
        return FillRect(draw.dc, &r, hbr);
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
