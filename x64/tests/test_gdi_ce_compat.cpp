#include "minimal_hle.h"
#include <cstdio>
#include <cstdlib>
#include <windows.h>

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
    auto call = [&](GuestCpu& c, U ordinal, std::vector<U> args) {
        U result{};
        auto va = loader.GetProcAddress(GuestLoader::kCore, ordinal);
        CHECK(va && c.CallGuest(va, args, &result) == StopReason::ReturnSentinel);
        return result;
    };
    auto api = [&](U ord, std::vector<U> args) { return call(cpu, ord, args); };
    auto read = [&](U addr) {
        U value{};
        CHECK(mem.ReadBytes(addr, &value, 4));
        return value;
    };
    auto write = [&](U addr, const auto& data) { CHECK(mem.WriteBytes(addr, &data, sizeof data)); };
    const U info = base + 128, buf = base + 1024, data = base + 2304;
    auto screen = api(262, {0}), window = api(270, {0}), dc = api(910, {screen}), src = api(910, {dc});
    auto native = [](U h) { return reinterpret_cast<HDC>(intptr_t(int32_t(h))); };
    for (auto h : {screen, window, dc})
        CHECK(h && GetStretchBltMode(native(h)) == COLORONCOLOR);
    WNDCLASSW cls{};
    cls.style = CS_OWNDC;
    cls.lpfnWndProc = DefWindowProcW;
    cls.hInstance = GetModuleHandleW(nullptr);
    cls.lpszClassName = L"GdiOwnDC";
    CHECK(RegisterClassW(&cls));
    HWND owner = CreateWindowW(cls.lpszClassName, L"", WS_POPUP, 0, 0, 16, 16, nullptr, nullptr,
                               cls.hInstance, nullptr);
    CHECK(owner);
    U hwnd = U(uintptr_t(owner));
    U own = api(262, {hwnd});
    CHECK(own && SetStretchBltMode(native(own), HALFTONE));
    CHECK(api(262, {hwnd}) == own && GetStretchBltMode(native(own)) == HALFTONE);
    CHECK(api(1185, {hwnd, 0, 0}) == own && GetStretchBltMode(native(own)) == HALFTONE);
    DestroyWindow(owner);
    UnregisterClassW(cls.lpszClassName, cls.hInstance);
    constexpr U red = RGB(255, 0, 0), green = RGB(0, 255, 0), blue = RGB(0, 0, 255);
    for (auto h : {screen, dc}) {
        CHECK(api(950, {h, 0, 0, 0}) == 256);
        CHECK(api(950, {h, 0, 256, buf}) == 256);
        CHECK(read(buf + 7 * 4) == 0xc0c0c0 && read(buf + 249 * 4) == red && read(buf + 250 * 4) == green);
        CHECK(api(950, {h, 249, 20, buf}) == 7 && read(buf) == red);
    }
    BITMAPINFOHEADER hdr{};
    hdr.biSize = 40;
    hdr.biWidth = 32;
    hdr.biHeight = -32;
    hdr.biPlanes = 1;
    hdr.biBitCount = 32;
    write(info, hdr);
    U target = api(90, {dc, info, 0, buf, 0, 0}), bits = read(buf), old = api(921, {dc, target});
    CHECK(target && bits && old);
    auto pixel = [&](U x, U y) { return read(bits + 4 * (32 * y + x)) & 0xffffff; };
    hdr.biWidth = 4;
    hdr.biHeight = 1;
    U colors[] = {0, 0xff0000, 0xff00, 0xff};
    WORD indices[] = {249, 250, 7, 0};
    RECT rect{0, 0, 4, 1};
    write(buf, rect);
    for (U mode : {0u, 1u, 2u}) {
        U usage = mode ? DIB_PAL_COLORS : DIB_RGB_COLORS;
        hdr.biBitCount = mode ? 8 : 2;
        hdr.biClrUsed = mode == 2 ? 4 : 0;
        write(info, hdr);
        if (!mode)
            write(info + 40, colors);
        if (mode == 2)
            write(info + 40, indices);
        U offset = mode == 0 ? 56 : mode == 1 ? 40 : 48;
        write(info + offset, mode == 0 ? 0x60u : mode == 1 ? 0xfaf9u : 0x100u);
        for (U op : {1667u, 1726u, 929u}) {
            write(bits, 0u);
            write(bits + 4, 0u);
            if (op == 1667)
                CHECK(api(op, {dc, 0, 0, 4, 1, 0, 0, 4, 1, info + offset, info, usage, SRCCOPY}));
            if (op == 1726)
                CHECK(api(op, {dc, 0, 0, 4, 1, 0, 0, 0, 1, info + offset, info, usage}));
            if (op == 929) {
                U brush = api(op, {info, usage});
                CHECK(brush && api(935, {dc, buf, brush}) && api(912, {brush}));
            }
            CHECK(pixel(0, 0) == 0xff0000 && pixel(1, 0) == 0xff00);
        }
    }
    hdr.biBitCount = 2;
    hdr.biClrUsed = 0;
    write(info, hdr);
    write(info + 40, colors);
    U bmp = api(90, {src, info, 0, buf, 0, 0}), packed = read(buf), prev = api(921, {src, bmp});
    CHECK(bmp && prev && packed);
    write(data, 0x60u);
    CHECK(api(1725, {bmp, 4, data}) == 2 && read(packed) == 0x60);
    CHECK(api(936, {src, 0, 0}) == red && api(936, {src, 1, 0}) == green);
    CHECK(api(1665, {src, 1, 8, buf}) == 3 && read(buf) == 0xff0000);
    write(buf, 0xffu);
    CHECK(api(1666, {src, 1, 1, buf}) == 1 && api(936, {src, 0, 0}) == blue);
    CHECK(api(1665, {src, 1, 1, buf}) == 1 && read(buf) == 0xff);
    for (U key : {U(blue), U(PALETTERGB(0, 0, 255)), U(PALETTEINDEX(1))}) {
        write(bits, 0xff0000u);
        write(bits + 4, 0u);
        CHECK(api(906, {dc, 0, 0, 2, 1, src, 0, 0, 2, 1, key}));
        CHECK(pixel(0, 0) == 0xff0000 && pixel(1, 0) == 0xff00);
    }
    CHECK(api(921, {src, prev}) == bmp && api(912, {bmp}));

    for (U bpp : {16u, 8u, 2u}) {
        U va = mem.Allocate(4096, kRead | kWrite);
        CHECK(va);
        U b[] = {0, 2, 2, 4, (bpp << 16) | 1, 0};
        write(info, b);
        write(va + 4, bpp == 16 ? 0xf800u : bpp == 8 ? 249u : 0xc0u);
        write(va, 0u);
        bmp = api(946, {info, U(-4), va + 4});
        CHECK(bmp && api(921, {src, bmp}) == prev);
        CHECK(api(918, {bmp, 24, buf}) == 24 && read(buf + 12) == 4 && read(buf + 16) == b[4] &&
              read(buf + 20) == va + 4);
        CHECK(api(903, {dc, 0, 0, 2, 2, src, 0, 0, SRCCOPY}));
        CHECK(pixel(0, 0) == (bpp == 2 ? 0xffffffu : 0xff0000u) && pixel(0, 1) == 0);
        write(va, bpp == 16 ? 0x7e0u : bpp == 8 ? 250u : 0x40u);
        CHECK(api(936, {src, 0, 1}) == (bpp == 2 ? 0x555555u : green));
        CHECK(api(944, {src, 0, 1, 0}) == 0 && read(va) == 0);
        CHECK(api(921, {src, prev}) == bmp && api(912, {bmp}));
        CHECK(read(va) == 0);
        mem.Free(va);
    }
    // Use the exact allocation base so an accidental Free(pvBits) would succeed.
    // A one-pixel row has no room for the source WORD padding.
    for (U bpp : {1u, 2u, 4u, 8u, 16u, 24u, 32u}) {
        U va = mem.Allocate(4096, kRead | kWrite);
        U stride = (bpp + 7) / 8;
        U b[] = {0, 1, 2, stride, (bpp << 16) | 1, 0};
        write(info, b);
        write(va + 2 * stride, 0x12345678u);
        bmp = api(946, {info, 0, va});
        CHECK(va && bmp && api(921, {src, bmp}) == prev);
        write(data, 0xffffffffu);
        write(data + 4, 0xffffffffu);
        U cb = 2 * ((stride + 1) & ~1u);
        CHECK(api(1725, {bmp, 8, data}) == cb);
        CHECK(api(936, {src, 0, 1}) == 0xffffff);
        CHECK(api(944, {src, 0, 0, 0}) == 0);
        CHECK((read(va) & 255) == 0);
        CHECK(api(921, {src, prev}) == bmp && api(912, {bmp}));
        CHECK(read(va + 2 * stride) == 0x12345678u && mem.Free(va));
    }
    LOGPEN lp{PS_SOLID, {1, 0}, red};
    write(info, lp);
    U pen = api(926, {PS_SOLID, 1, red}), indirect = api(930, {info}), oldPen = api(921, {dc, pen});
    CHECK(pen && indirect && oldPen);
    CHECK(api(1651, {dc, 1, 3, buf}) && read(buf) == 0 && api(1652, {dc, 10, 3}));
    CHECK(pixel(5, 3) == 0xff0000);
    CHECK(api(921, {dc, indirect}) == pen);
    CHECK(api(941, {dc, 1, 5, 9, 12}) && pixel(4, 5) == 0xff0000);
    CHECK(api(934, {dc, 10, 5, 19, 14}) && pixel(14, 5) == 0xff0000);
    CHECK(api(942, {dc, 20, 5, 30, 14, 4, 4}) && pixel(25, 5) == 0xff0000);
    POINT pts[] = {{2, 16}, {10, 16}, {10, 24}};
    write(info, pts);
    CHECK(api(940, {dc, info, 3}) && pixel(6, 16) == 0xff0000);
    CHECK(api(939, {dc, info, 3}) && pixel(6, 20) == 0xff0000);
    CHECK(api(921, {dc, oldPen}) == indirect && api(912, {indirect}) && api(912, {pen}));
    struct OriginCase {
        U ordinal;
        int origin;
        int sy;
    };
    const OriginCase originCases[] = {
        {983u, 1, 0},
        {983u, -1, 2},
        {1984u, 1, 2},
    };
    BITMAPINFOHEADER originHeader{};
    originHeader.biSize = 40;
    originHeader.biWidth = 4;
    originHeader.biPlanes = 1;
    originHeader.biBitCount = 32;
    for (int sign : {-1, 1}) {
        originHeader.biHeight = 4 * sign;
        write(info, originHeader);
        for (const auto& originCase : originCases) {
            CHECK(api(983, {src, 0, 0, 0}) && api(1984, {src, 0, 0, 0}));
            U source = api(90, {src, info, 0, buf, 0, 0}), sourceBits = read(buf);
            CHECK(source && sourceBits);
            const U sourceRow1 = sourceBits + 4u * 4u * (sign < 0 ? 1u : 2u);
            write(sourceRow1, 0u);
            CHECK(api(921, {src, source}) == prev);
            write(sourceRow1, 0x123456u);
            CHECK(api(originCase.ordinal, {src, 0, U(originCase.origin), 0}));
            for (U op : {903u, 905u, 906u}) {
                write(bits, 0u);
                const U sy = U(originCase.sy);
                if (op == 903)
                    CHECK(api(op, {dc, 0, 0, 1, 1, src, 0, sy, SRCCOPY}));
                else if (op == 905)
                    CHECK(api(op, {dc, 0, 0, 1, 1, src, 0, sy, 1, 1, SRCCOPY}));
                else
                    CHECK(api(op, {dc, 0, 0, 1, 1, src, 0, sy, 1, 1, 0xffffffu}));
                CHECK(pixel(0, 0) == 0x123456u);
            }
            CHECK(api(983, {src, 0, 0, 0}) && api(1984, {src, 0, 0, 0}));
            CHECK(api(921, {src, prev}) == source && api(912, {source}));
        }
    }
    CHECK(api(921, {dc, old}) == target && api(912, {target}));
    CHECK(api(911, {dc}) && api(911, {src}));
    api(263, {0, screen});
    api(263, {0, window});
}
