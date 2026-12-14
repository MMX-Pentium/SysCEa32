// wingdi_wcecl.cpp : wce/wingdi.h functions
#include "stdafx.h"
#include "wce_gdi_internal.h"
#include <algorithm>
#include <climits>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <memory>
#include <new>
#include "wce_device_config.h"
#include "wce_vfs.h"


// ---------------------------------------------------------------------------
// WinCE 2bpp DIBs (e.g. grayscale Pocket PC games) have no desktop GDI
// equivalent: host CreateDIBSection rejects biBitCount=2. Translate such
// requests to a 32bpp host DIB and hand the caller a shadow 2bpp buffer as
// ppvBits. Before the bitmap is used as a blt source, reconcile the two:
// shadow writes (via ppvBits) expand through the guest palette to host
// bits; host-side GDI drawing into the bitmap packs back to the nearest
// guest palette index. Change detection is by checksum, so whichever side
// the app touched wins. Known limitations: ROPs into a 2bpp destination
// run on 32bpp colors then quantize, where CE runs them on indices;
// destination drawing through unwrapped APIs (TextOut, LineTo, SetDIBits,
// ...) reaches ppvBits only via the next source-use sync, not immediately;
// GetDIBits(2bpp) is not translated. CreateBitmapFromPointer uses the same
// synchronization with caller-owned rows in the original pixel format.
// (An 8bpp host DIB was tried first: GDI color
// mapping into its palette produced indices outside 0..3, and repeating
// the guest colors across the palette mapped white to index 0.)
namespace {

static const RGBQUAD kSystemPalette[256] = {
	{0,0,0,0}, {0,0,128,0}, {0,128,0,0}, {0,128,128,0}, {128,0,0,0}, {128,0,128,0}, {128,128,0,0}, {192,192,192,0},
	{192,220,192,0}, {240,202,166,0}, {170,63,42,0}, {255,63,42,0}, {0,95,42,0}, {85,95,42,0}, {170,95,42,0}, {255,95,42,0},
	{0,127,42,0}, {85,127,42,0}, {170,127,42,0}, {255,127,42,0}, {0,159,42,0}, {85,159,42,0}, {170,159,42,0}, {255,159,42,0},
	{0,191,42,0}, {85,191,42,0}, {170,191,42,0}, {255,191,42,0}, {0,223,42,0}, {85,223,42,0}, {170,223,42,0}, {255,223,42,0},
	{0,255,42,0}, {85,255,42,0}, {170,255,42,0}, {255,255,42,0}, {0,0,85,0}, {85,0,85,0}, {170,0,85,0}, {255,0,85,0},
	{0,31,85,0}, {85,31,85,0}, {170,31,85,0}, {255,31,85,0}, {0,63,85,0}, {85,63,85,0}, {170,63,85,0}, {255,63,85,0},
	{0,95,85,0}, {85,95,85,0}, {170,95,85,0}, {255,95,85,0}, {0,127,85,0}, {85,127,85,0}, {170,127,85,0}, {255,127,85,0},
	{0,159,85,0}, {85,159,85,0}, {170,159,85,0}, {255,159,85,0}, {0,191,85,0}, {85,191,85,0}, {170,191,85,0}, {255,191,85,0},
	{0,223,85,0}, {85,223,85,0}, {170,223,85,0}, {255,223,85,0}, {0,255,85,0}, {85,255,85,0}, {170,255,85,0}, {255,255,85,0},
	{0,0,127,0}, {85,0,127,0}, {170,0,127,0}, {255,0,127,0}, {0,31,127,0}, {85,31,127,0}, {170,31,127,0}, {255,31,127,0},
	{0,63,127,0}, {85,63,127,0}, {170,63,127,0}, {255,63,127,0}, {0,95,127,0}, {85,95,127,0}, {170,95,127,0}, {255,95,127,0},
	{0,127,127,0}, {85,127,127,0}, {170,127,127,0}, {255,127,127,0}, {0,159,127,0}, {85,159,127,0}, {170,159,127,0}, {255,159,127,0},
	{0,191,127,0}, {85,191,127,0}, {170,191,127,0}, {255,191,127,0}, {0,223,127,0}, {85,223,127,0}, {170,223,127,0}, {255,223,127,0},
	{0,255,127,0}, {85,255,127,0}, {170,255,127,0}, {255,255,127,0}, {0,0,170,0}, {85,0,170,0}, {170,0,170,0}, {255,0,170,0},
	{0,31,170,0}, {85,31,170,0}, {170,31,170,0}, {255,31,170,0}, {0,63,170,0}, {85,63,170,0}, {170,63,170,0}, {255,63,170,0},
	{0,95,170,0}, {85,95,170,0}, {170,95,170,0}, {255,95,170,0}, {0,127,170,0}, {85,127,170,0}, {170,127,170,0}, {255,127,170,0},
	{0,159,170,0}, {85,159,170,0}, {170,159,170,0}, {255,159,170,0}, {0,191,170,0}, {85,191,170,0}, {170,191,170,0}, {255,191,170,0},
	{0,223,170,0}, {85,223,170,0}, {170,223,170,0}, {255,223,170,0}, {0,255,170,0}, {85,255,170,0}, {170,255,170,0}, {255,255,170,0},
	{0,0,212,0}, {85,0,212,0}, {170,0,212,0}, {255,0,212,0}, {0,31,212,0}, {85,31,212,0}, {170,31,212,0}, {255,31,212,0},
	{0,63,212,0}, {85,63,212,0}, {170,63,212,0}, {255,63,212,0}, {0,95,212,0}, {85,95,212,0}, {170,95,212,0}, {255,95,212,0},
	{0,127,212,0}, {85,127,212,0}, {170,127,212,0}, {255,127,212,0}, {0,159,212,0}, {85,159,212,0}, {170,159,212,0}, {255,159,212,0},
	{0,191,212,0}, {85,191,212,0}, {170,191,212,0}, {255,191,212,0}, {0,223,212,0}, {85,223,212,0}, {170,223,212,0}, {255,223,212,0},
	{0,255,212,0}, {85,255,212,0}, {170,255,212,0}, {255,255,212,0}, {85,0,255,0}, {170,0,255,0}, {0,31,255,0}, {85,31,255,0},
	{170,31,255,0}, {255,31,255,0}, {0,63,255,0}, {85,63,255,0}, {170,63,255,0}, {255,63,255,0}, {0,95,255,0}, {85,95,255,0},
	{170,95,255,0}, {255,95,255,0}, {0,127,255,0}, {85,127,255,0}, {170,127,255,0}, {255,127,255,0}, {0,159,255,0}, {85,159,255,0},
	{170,159,255,0}, {255,159,255,0}, {0,191,255,0}, {85,191,255,0}, {170,191,255,0}, {255,191,255,0}, {0,223,255,0}, {85,223,255,0},
	{170,223,255,0}, {255,223,255,0}, {85,255,255,0}, {170,255,255,0}, {255,204,204,0}, {255,204,255,0}, {255,255,51,0}, {255,255,102,0},
	{255,255,153,0}, {255,255,204,0}, {0,127,0,0}, {85,127,0,0}, {170,127,0,0}, {255,127,0,0}, {0,159,0,0}, {85,159,0,0},
	{170,159,0,0}, {255,159,0,0}, {0,191,0,0}, {85,191,0,0}, {170,191,0,0}, {255,191,0,0}, {0,223,0,0}, {85,223,0,0},
	{170,223,0,0}, {255,223,0,0}, {85,255,0,0}, {170,255,0,0}, {0,0,42,0}, {85,0,42,0}, {170,0,42,0}, {255,0,42,0},
	{0,31,42,0}, {85,31,42,0}, {170,31,42,0}, {255,31,42,0}, {0,63,42,0}, {85,63,42,0}, {240,251,255,0}, {164,160,160,0},
	{128,128,128,0}, {0,0,255,0}, {0,255,0,0}, {0,255,255,0}, {255,0,0,0}, {255,0,255,0}, {255,255,0,0}, {255,255,255,0},
};

static const RGBQUAD kMonoPalette[2] = { {0,0,0,0}, {255,255,255,0} };
static const RGBQUAD kVgaPalette[16] = {
	{0,0,0,0}, {0,0,128,0}, {0,128,0,0}, {0,128,128,0},
	{128,0,0,0}, {128,0,128,0}, {128,128,0,0}, {192,192,192,0},
	{128,128,128,0}, {0,0,255,0}, {0,255,0,0}, {0,255,255,0},
	{255,0,0,0}, {255,0,255,0}, {255,255,0,0}, {255,255,255,0},
};

void FillWcePalColorsTable(HDC hdc, RGBQUAD out[256])
{
	::memcpy(out, kSystemPalette, sizeof(kSystemPalette));
	if (hdc == NULL)
		return;
	HPALETTE hPal = static_cast<HPALETTE>(::GetCurrentObject(hdc, OBJ_PAL));
	if (hPal == NULL || hPal == ::GetStockObject(DEFAULT_PALETTE))
		return;
	PALETTEENTRY pe[256];
	const UINT count = ::GetPaletteEntries(hPal, 0, 256, pe);
	for (UINT i = 0; i < count; ++i)
		out[i] = { pe[i].peBlue, pe[i].peGreen, pe[i].peRed, 0 };
}

template<size_t N>
struct PaletteBitmapInfo
{
	BITMAPINFOHEADER hdr;
	RGBQUAD colors[N];
};

bool IsRgbDib(const BITMAPINFOHEADER& hdr, WORD bitCount)
{
	return hdr.biSize == sizeof(BITMAPINFOHEADER) &&
		hdr.biBitCount == bitCount && hdr.biCompression == BI_RGB;
}

// Bound both stride arithmetic on ARM32 and the expanded host allocation.
int ValidDibHeight(const BITMAPINFOHEADER& hdr)
{
	if (hdr.biWidth <= 0 || hdr.biWidth > 32768 ||
		hdr.biHeight < -32768 || hdr.biHeight > 32768 || hdr.biHeight == 0)
		return 0;
	const int height = hdr.biHeight < 0 ? -hdr.biHeight : hdr.biHeight;
	return static_cast<unsigned long long>(hdr.biWidth) * height * 4 <=
		256ull * 1024 * 1024 ? height : 0;
}

DWORD DibColorCount(const BITMAPINFOHEADER& hdr, DWORD limit)
{
	return hdr.biClrUsed && hdr.biClrUsed < limit ? hdr.biClrUsed : limit;
}

void Read2bppPalette(RGBQUAD out[4], const void* colors, size_t count)
{
	static const RGBQUAD gray[4] = {
		{0,0,0,0}, {0x55,0x55,0x55,0}, {0xAA,0xAA,0xAA,0}, {0xFF,0xFF,0xFF,0}
	};
	::memcpy(out, gray, sizeof(gray));
	if (count != 0)
		::memcpy(out, colors, count * sizeof(RGBQUAD));
}

BITMAPINFOHEADER Host32bppHeader(BITMAPINFOHEADER hdr)
{
	hdr.biBitCount = 32;
	hdr.biClrUsed = 0;
	hdr.biClrImportant = 0;
	hdr.biSizeImage = 0;
	return hdr;
}

struct Wce2bppDib
{
	Wce2bppDib* next;
	HBITMAP     host;
	int         width;
	int         height; // absolute value
	int         bpp = 2;
	bool        ownsShadow = true;
	bool        topDown;
	bool        isDibSection;
	int         shadowStride; // signed byte offset to the next storage row
	int         hostStride;
	BYTE*       shadow;   // guest-visible bits, possibly supplied by the caller
	BYTE*       hostBits; // 32bpp DIB bits
	RGBQUAD     palette[4];
	DWORD       shadowHash;
	DWORD       hostHash;
};

SRWLOCK       g_2bppLock = SRWLOCK_INIT;
Wce2bppDib*   g_2bppHead = NULL;
volatile LONG g_2bppCount = 0; // hot-path early-out when no shadow bitmaps

int DibStride(int width, int bpp)
{
	return ((width * bpp + 31) / 32) * 4;
}

BYTE* ShadowRow(const Wce2bppDib* dib, int y)
{
	return dib->shadow + static_cast<ptrdiff_t>(y) * dib->shadowStride;
}

DWORD HashBits(const BYTE* p, size_t n, DWORD h = 2166136261u)
{
	for (size_t i = 0; i < n; ++i)
	{
		h ^= p[i];
		h *= 16777619u;
	}
	return h;
}

DWORD HashShadow(const Wce2bppDib* dib)
{
	const size_t rowBytes = (dib->width * dib->bpp + 7) / 8;
	DWORD hash = 2166136261u;
	for (int y = 0; y < dib->height; ++y)
		hash = HashBits(ShadowRow(dib, y), rowBytes, hash);
	return hash;
}

template<int Bpp>
void ExpandIndexedRow(const BYTE* src, BYTE* dst, int width, const RGBQUAD* palette)
{
	const int perByte = 8 / Bpp;
	for (int x = 0; x < width; ++x, dst += 4)
	{
		const int shift = 8 - Bpp - Bpp * (x % perByte);
		const RGBQUAD& c = palette[(src[x / perByte] >> shift) & ((1 << Bpp) - 1)];
		dst[0] = c.rgbBlue;
		dst[1] = c.rgbGreen;
		dst[2] = c.rgbRed;
		dst[3] = 0xFF;
	}
}

void Expand2bppRows(const BYTE* src, BYTE* dst, int width, UINT rows,
	const RGBQUAD palette[4])
{
	const int srcStride = DibStride(width, 2);
	const int dstStride = DibStride(width, 32);
	for (UINT y = 0; y < rows; ++y, src += srcStride, dst += dstStride)
		ExpandIndexedRow<2>(src, dst, width, palette);
}

// Caller must hold g_2bppLock exclusively for a registered bitmap.
void Expand2bpp(Wce2bppDib* dib)
{
	const int width = dib->width;
	for (int y = 0; y < dib->height; ++y)
	{
		const BYTE* src = ShadowRow(dib, y);
		BYTE* dst = dib->hostBits + y * dib->hostStride;
		switch (dib->bpp)
		{
		case 1: ExpandIndexedRow<1>(src, dst, width, kMonoPalette); break;
		case 2: ExpandIndexedRow<2>(src, dst, width, dib->palette); break;
		case 4: ExpandIndexedRow<4>(src, dst, width, kVgaPalette); break;
		case 8: ExpandIndexedRow<8>(src, dst, width, kSystemPalette); break;
		case 16:
			// CE RGB565, little-endian even for unaligned caller buffers.
			for (int x = 0; x < width; ++x, src += 2, dst += 4)
			{
				const int p = src[0] | (src[1] << 8);
				const int r = p >> 11, g = (p >> 5) & 63, b = p & 31;
				dst[0] = (b << 3) | (b >> 2);
				dst[1] = (g << 2) | (g >> 4);
				dst[2] = (r << 3) | (r >> 2);
				dst[3] = 0xFF;
			}
			break;
		case 24:
			for (int x = 0; x < width; ++x, src += 3, dst += 4)
			{
				::memcpy(dst, src, 3);
				dst[3] = 0xFF;
			}
			break;
		case 32:
			::memcpy(dst, src, width * 4); // retain per-pixel alpha
			break;
		}
	}
	dib->shadowHash = HashShadow(dib);
	// A 32bpp shadow has exactly the host byte sequence after skipping padding.
	dib->hostHash = dib->bpp == 32 ? dib->shadowHash : HashBits(dib->hostBits,
		static_cast<size_t>(dib->hostStride) * dib->height);
}

int NearestPaletteIndex(const BYTE* pixel, const RGBQUAD* palette, int count)
{
	int best = 0;
	int bestDist = INT_MAX;
	for (int i = 0; i < count; ++i)
	{
		const int db = pixel[0] - palette[i].rgbBlue;
		const int dg = pixel[1] - palette[i].rgbGreen;
		const int dr = pixel[2] - palette[i].rgbRed;
		// Luminance-weighted: white must land on green, not
		// tie-break to red, in a black/red/red/green palette.
		const int dist = 114 * db * db + 587 * dg * dg + 299 * dr * dr;
		if (dist < bestDist)
		{
			bestDist = dist;
			best = i;
			if (dist == 0)
				break;
		}
	}
	return best;
}

template<int Bpp>
void PackIndexedRow(const BYTE* src, BYTE* dst, int width, const RGBQUAD* palette)
{
	const int perByte = 8 / Bpp;
	for (int x = 0; x < width; ++x, src += 4)
	{
		// Small GDI updates leave most pixels unchanged. Avoid a 256-entry
		// search when the current index still represents the host color.
		if (Bpp == 8)
		{
			const RGBQUAD& c = palette[dst[x]];
			if (src[0] == c.rgbBlue && src[1] == c.rgbGreen && src[2] == c.rgbRed)
				continue;
		}
		const int index = Bpp == 1
			? (114 * src[0] + 587 * src[1] + 299 * src[2] >= 128000)
			: NearestPaletteIndex(src, palette, 1 << Bpp);
		const int shift = 8 - Bpp - Bpp * (x % perByte);
		if (x % perByte == 0)
			dst[x / perByte] = 0;
		dst[x / perByte] |= static_cast<BYTE>(index << shift);
	}
}

// Caller must hold g_2bppLock exclusively.
void Pack2bpp(Wce2bppDib* dib)
{
	const int width = dib->width;
	for (int y = 0; y < dib->height; ++y)
	{
		const BYTE* src = dib->hostBits + y * dib->hostStride;
		BYTE* dst = ShadowRow(dib, y);
		switch (dib->bpp)
		{
		case 1: PackIndexedRow<1>(src, dst, width, kMonoPalette); break;
		case 2:
			PackIndexedRow<2>(src, dst, width, dib->palette);
			if (dib->ownsShadow)
			{
				const int bytes = (width + 3) / 4;
				::memset(dst + bytes, 0, dib->shadowStride - bytes);
			}
			break;
		case 4: PackIndexedRow<4>(src, dst, width, kVgaPalette); break;
		case 8: PackIndexedRow<8>(src, dst, width, kSystemPalette); break;
		case 16:
			for (int x = 0; x < width; ++x, src += 4, dst += 2)
			{
				const int p = ((src[2] >> 3) << 11) | ((src[1] >> 2) << 5) | (src[0] >> 3);
				dst[0] = static_cast<BYTE>(p);
				dst[1] = static_cast<BYTE>(p >> 8);
			}
			break;
		case 24:
			for (int x = 0; x < width; ++x, src += 4, dst += 3)
				::memcpy(dst, src, 3);
			break;
		case 32:
			::memcpy(dst, src, width * 4);
			break;
		}
	}
	if (dib->bpp == 32)
		dib->hostHash = dib->shadowHash = HashShadow(dib);
	else
		Expand2bpp(dib); // normalize host pixels and refresh both hashes
}

// Caller must hold g_2bppLock exclusively.
Wce2bppDib* Find2bppLocked(HGDIOBJ obj)
{
	for (Wce2bppDib* d = g_2bppHead; d != NULL; d = d->next)
	{
		if (d->host == obj)
			return d;
	}
	return NULL;
}

// Caller must hold g_2bppLock exclusively.
void Sync2bppLocked(Wce2bppDib* dib)
{
	const DWORD sh = HashShadow(dib);
	if (sh != dib->shadowHash)
	{
		Expand2bpp(dib); // guest wrote via ppvBits
		return;
	}
	const DWORD hh = HashBits(dib->hostBits,
		static_cast<size_t>(dib->hostStride) * dib->height);
	if (hh != dib->hostHash)
		Pack2bpp(dib); // GDI drew into the bitmap
}

void Register2bpp(Wce2bppDib* dib)
{
	::AcquireSRWLockExclusive(&g_2bppLock);
	dib->next = g_2bppHead;
	g_2bppHead = dib;
	::InterlockedIncrement(&g_2bppCount);
	::ReleaseSRWLockExclusive(&g_2bppLock);
}

Wce2bppDib* CreateShadowDib(HDC hdc, const BITMAPINFOHEADER& hdr, int height,
	BYTE* externalBits = NULL, int stride = 0)
{
	// Host 32bpp DIB; guest palette kept in the registry entry.
	BITMAPINFO host = {};
	host.bmiHeader = Host32bppHeader(hdr);

	void* hostBits = NULL;
	HBITMAP bmp = ::CreateDIBSection(hdc, &host,
		DIB_RGB_COLORS, &hostBits, NULL, 0);
	if (bmp == NULL || hostBits == NULL)
	{
		if (bmp != NULL)
			::DeleteObject(bmp);
		return NULL;
	}

	Wce2bppDib* dib = new (std::nothrow) Wce2bppDib{};
	if (dib != NULL)
	{
		dib->host = bmp;
		dib->hostBits = static_cast<BYTE*>(hostBits);
		dib->hostStride = DibStride(hdr.biWidth, 32);
		dib->width = hdr.biWidth;
		dib->height = height;
		dib->topDown = hdr.biHeight < 0;
		if (externalBits != NULL)
		{
			dib->bpp = hdr.biBitCount;
			dib->ownsShadow = false;
			dib->isDibSection = false;
			dib->shadowStride = stride;
			dib->shadow = externalBits;
		}
		else
		{
			dib->isDibSection = true;
			dib->shadowStride = DibStride(dib->width, 2);
			dib->shadow = static_cast<BYTE*>(::calloc(height, dib->shadowStride));
		}
		if (dib->shadow != NULL)
			return dib;
		delete dib;
	}
	::DeleteObject(bmp);
	::SetLastError(ERROR_NOT_ENOUGH_MEMORY);
	return NULL;
}

} // namespace

extern "C" void WceSync2bppBitmap(HGDIOBJ bmp)
{
	if (bmp == NULL || g_2bppCount == 0)
		return;
	const DWORD savedError = ::GetLastError();
	::AcquireSRWLockExclusive(&g_2bppLock);
	if (Wce2bppDib* dib = Find2bppLocked(bmp))
		Sync2bppLocked(dib);
	::ReleaseSRWLockExclusive(&g_2bppLock);
	::SetLastError(savedError);
}

// After GDI draws into a shadow bitmap (blt destination, PatBlt, ...),
// pack host bits back into the shadow immediately: apps read ppvBits
// directly (e.g. collision tests) with no intervening source blt.
extern "C" void WcePack2bppDest(HDC hdcDest)
{
	if (hdcDest == NULL || g_2bppCount == 0)
		return;
	const DWORD savedError = ::GetLastError();
	HGDIOBJ bmp = ::GetCurrentObject(hdcDest, OBJ_BITMAP);
	if (bmp != NULL)
	{
		::AcquireSRWLockExclusive(&g_2bppLock);
		if (Wce2bppDib* dib = Find2bppLocked(bmp))
			Pack2bpp(dib);
		::ReleaseSRWLockExclusive(&g_2bppLock);
	}
	::SetLastError(savedError);
}

extern "C" void WceSync2bppSource(HDC hdcSrc)
{
	if (hdcSrc == NULL || g_2bppCount == 0)
		return;
	const DWORD savedError = ::GetLastError();
	if (::GetObjectType(hdcSrc) == OBJ_BITMAP)
	{
		WceSync2bppBitmap(reinterpret_cast<HGDIOBJ>(hdcSrc));
		::SetLastError(savedError);
		return;
	}
	HGDIOBJ bmp = ::GetCurrentObject(hdcSrc, OBJ_BITMAP);
	if (bmp != NULL)
		WceSync2bppBitmap(bmp);
	::SetLastError(savedError);
}

extern "C" UINT WceGetDIBColorTable(HDC hdc, UINT iStart, UINT cEntries, RGBQUAD* prgbq)
{
	if (g_2bppCount != 0 && hdc != NULL)
	{
		HGDIOBJ bmp = ::GetCurrentObject(hdc, OBJ_BITMAP);
		if (bmp != NULL)
		{
			::AcquireSRWLockExclusive(&g_2bppLock);
			Wce2bppDib* dib = Find2bppLocked(bmp);
			if (dib != NULL && dib->bpp == 2 && dib->isDibSection)
			{
				UINT count = 0;
				if (iStart < 4 && cEntries != 0 && prgbq != NULL)
				{
					count = (std::min)(cEntries, 4u - iStart);
					::memcpy(prgbq, dib->palette + iStart, count * sizeof(RGBQUAD));
				}
				::ReleaseSRWLockExclusive(&g_2bppLock);
				return count;
			}
			::ReleaseSRWLockExclusive(&g_2bppLock);
		}
	}
	return ::GetDIBColorTable(hdc, iStart, cEntries, prgbq);
}

extern "C" UINT WINAPI GetDIBColorTable_WCECL(HDC hdc, UINT iStart,
	UINT cEntries, RGBQUAD* prgbq)
{
	return WceGetDIBColorTable(hdc, iStart, cEntries, prgbq);
}

extern "C" UINT WceSetDIBColorTable(HDC hdc, UINT iStart, UINT cEntries, const RGBQUAD* prgbq)
{
	if (g_2bppCount != 0 && hdc != NULL)
	{
		HGDIOBJ bmp = ::GetCurrentObject(hdc, OBJ_BITMAP);
		if (bmp != NULL)
		{
			::AcquireSRWLockExclusive(&g_2bppLock);
			Wce2bppDib* dib = Find2bppLocked(bmp);
			if (dib != NULL && dib->bpp == 2 && dib->isDibSection)
			{
				Sync2bppLocked(dib); // recover pending indices using the old palette
				UINT count = 0;
				if (iStart < 4 && cEntries != 0 && prgbq != NULL)
				{
					count = (std::min)(cEntries, 4u - iStart);
					for (UINT i = 0; i < count; ++i)
					{
						dib->palette[iStart + i] = prgbq[i];
						dib->palette[iStart + i].rgbReserved = 0;
					}
					Expand2bpp(dib);
				}
				::ReleaseSRWLockExclusive(&g_2bppLock);
				return count;
			}
			::ReleaseSRWLockExclusive(&g_2bppLock);
		}
	}
	return ::SetDIBColorTable(hdc, iStart, cEntries, prgbq);
}

extern "C" LONG WceSetBitmapBits(HBITMAP hbm, DWORD cb, const VOID* pvBits)
{
	if (g_2bppCount != 0 && hbm != NULL)
	{
		::AcquireSRWLockExclusive(&g_2bppLock);
		if (Wce2bppDib* dib = Find2bppLocked(hbm))
		{
			if (pvBits == NULL || cb == 0)
			{
				::ReleaseSRWLockExclusive(&g_2bppLock);
				return 0;
			}
			// Source rows are top-down and WORD-aligned even when the
			// destination is a bottom-up DIB or a tightly packed external buffer.
			// Never write beyond validRowBytes so odd-width external buffers
			// (e.g. CreateBitmapFromPointer sub-rects) are never overrun by 1 byte.
			const size_t srcStride = ((size_t(dib->width) * dib->bpp + 15) / 16) * 2;
			const size_t validRowBytes = (size_t(dib->width) * dib->bpp + 7) / 8;
			const size_t rowBytes = (std::min)(validRowBytes, size_t(std::abs(dib->shadowStride)));
			const BYTE* src = static_cast<const BYTE*>(pvBits);
			if (cb < srcStride * dib->height)
				Sync2bppLocked(dib); // preserve GDI writes beyond a partial update
			size_t copied = 0;
			for (int y = 0; y < dib->height; ++y)
			{
				const size_t offset = y * srcStride;
				if (offset >= cb)
					break;
				const int dstY = dib->topDown ? y : dib->height - 1 - y;
				const size_t avail = size_t(cb) - offset;
				const size_t writeBytes = (std::min)(rowBytes, avail);
				::memmove(ShadowRow(dib, dstY), src + offset, writeBytes);
				copied += (std::min)(srcStride, avail);
			}
			Expand2bpp(dib);
			::ReleaseSRWLockExclusive(&g_2bppLock);
			return static_cast<LONG>(copied);
		}
		::ReleaseSRWLockExclusive(&g_2bppLock);
	}
	return ::SetBitmapBits(hbm, cb, pvBits);
}

extern "C" UINT WceResolveTransparentColor(HDC hdcDest, HDC hdcSrc, UINT crTransparent)
{
	const UINT hi = crTransparent & 0xFF000000u;
	if (hi == 0x02000000u) // PALETTERGB
		return crTransparent & 0x00FFFFFFu;
	if (hi != 0x01000000u) // PALETTEINDEX
		return crTransparent;

	const DWORD savedError = ::GetLastError();
	const UINT idx = crTransparent & 0xFFFFu;
	UINT resolved = 0;
	bool found = false;
	for (HDC hdc : { hdcSrc, hdcDest })
	{
		if (hdc == NULL)
			continue;
		HPALETTE hPal = static_cast<HPALETTE>(::GetCurrentObject(hdc, OBJ_PAL));
		if (hPal == NULL || hPal == ::GetStockObject(DEFAULT_PALETTE))
			continue;
		PALETTEENTRY pe;
		if (::GetPaletteEntries(hPal, idx, 1, &pe) == 1)
		{
			resolved = RGB(pe.peRed, pe.peGreen, pe.peBlue);
			found = true;
			break;
		}
	}
	if (!found)
	{
		RGBQUAD q;
		if (hdcSrc != NULL && WceGetDIBColorTable(hdcSrc, idx, 1, &q) == 1)
		{
			resolved = RGB(q.rgbRed, q.rgbGreen, q.rgbBlue);
		}
		else if (idx < 256)
		{
			const RGBQUAD& c = kSystemPalette[idx];
			resolved = RGB(c.rgbRed, c.rgbGreen, c.rgbBlue);
		}
	}
	::SetLastError(savedError);
	return resolved;
}

extern "C" HBITMAP WINAPI CreateDIBSection_WCECL(
	HDC hdc,
	const BITMAPINFO* pbmi,
	UINT usage,
	void** ppvBits,
	HANDLE hSection,
	DWORD offset)
{
	// CE semantics: with DIB_PAL_COLORS (8bpp only) bmiColors is ignored
	// and the destination palette is used when rendering. Desktop GDI
	// instead treats bmiColors as indices into the DC's logical palette,
	// which CE apps do not initialize (WaraNya passes a header-only
	// BITMAPINFO), producing wrong colors. Materialize the system
	// palette as an RGB color table instead.
	if (pbmi != NULL && usage == DIB_PAL_COLORS &&
		IsRgbDib(pbmi->bmiHeader, 8))
	{
		PaletteBitmapInfo<256> host;
		host.hdr = pbmi->bmiHeader;
		host.hdr.biClrUsed = 256;
		FillWcePalColorsTable(hdc, host.colors);
		return ::CreateDIBSection(hdc,
			reinterpret_cast<const BITMAPINFO*>(&host),
			DIB_RGB_COLORS, ppvBits, hSection, offset);
	}
	if (pbmi == NULL || !IsRgbDib(pbmi->bmiHeader, 2) || hSection != NULL ||
		usage != DIB_RGB_COLORS || pbmi->bmiHeader.biPlanes != 1)
	{
		return ::CreateDIBSection(hdc, pbmi, usage, ppvBits, hSection, offset);
	}
	const BITMAPINFOHEADER& hdr = pbmi->bmiHeader;
	const int height = ValidDibHeight(hdr);
	if (height == 0)
		return ::CreateDIBSection(hdc, pbmi, usage, ppvBits, hSection, offset);
	if (ppvBits != NULL)
		*ppvBits = NULL;

	Wce2bppDib* dib = CreateShadowDib(hdc, hdr, height);
	if (dib == NULL)
		return NULL;
	Read2bppPalette(dib->palette, pbmi->bmiColors, DibColorCount(hdr, 4));
	Expand2bpp(dib);
	Register2bpp(dib);
	if (ppvBits != NULL)
		*ppvBits = dib->shadow;
	return dib->host;
}

extern "C" HBITMAP WceCreateBitmapFromPointer(const BITMAP* pbmp, int iStride, PVOID pvBits)
{
	if (pbmp == NULL || pvBits == NULL || pbmp->bmPlanes != 1)
	{
		::SetLastError(ERROR_INVALID_PARAMETER);
		return NULL;
	}

	BITMAPINFOHEADER hdr = {};
	hdr.biSize = sizeof(hdr);
	hdr.biWidth = pbmp->bmWidth;
	hdr.biHeight = pbmp->bmHeight;
	hdr.biPlanes = 1;
	hdr.biBitCount = pbmp->bmBitsPixel;
	hdr.biCompression = BI_RGB;
	const int height = ValidDibHeight(hdr);
	const int bpp = hdr.biBitCount;
	if (height == 0 || (bpp != 1 && bpp != 2 && bpp != 4 && bpp != 8 &&
		bpp != 16 && bpp != 24 && bpp != 32))
	{
		::SetLastError(ERROR_INVALID_PARAMETER);
		return NULL;
	}

	// pvBits always addresses the top row. Only the stride controls the
	// direction in memory, regardless of the sign of bmHeight.
	hdr.biHeight = -height;
	const int minRowBytes = (hdr.biWidth * bpp + 7) / 8;
	int stride = iStride ? iStride : pbmp->bmWidthBytes;
	if (stride == 0)
		stride = (minRowBytes + 3) & ~3;
	// Keep signed row offsets representable even with a large caller pitch.
	if (stride == INT_MIN || std::abs(stride) < minRowBytes ||
		static_cast<uint64_t>(height - 1) * std::abs(stride) + minRowBytes > PTRDIFF_MAX)
	{
		::SetLastError(ERROR_INVALID_PARAMETER);
		return NULL;
	}

	Wce2bppDib* dib = CreateShadowDib(NULL, hdr, height, static_cast<BYTE*>(pvBits), stride);
	if (dib == NULL)
		return NULL;
	if (bpp == 2)
		Read2bppPalette(dib->palette, NULL, 0);
	Expand2bpp(dib);
	Register2bpp(dib);
	return dib->host;
}

extern "C" HBITMAP WINAPI CreateBitmapFromPointer_WCECL(const BITMAP* pbmp,
	int iStride, PVOID pvBits)
{
	return WceCreateBitmapFromPointer(pbmp, iStride, pvBits);
}

namespace {

// data starts just after the DIB header. pixelOffset is relative to data.
HBITMAP Load2bppPixels(const BITMAPINFOHEADER& hdr, const BYTE* data, size_t size,
	size_t pixelOffset, BOOL asDibSection)
{
	const int height = ValidDibHeight(hdr);
	if (height == 0 || pixelOffset > size)
	{
		::SetLastError(ERROR_INVALID_DATA);
		return NULL;
	}
	const size_t pixelBytes = static_cast<size_t>(DibStride(hdr.biWidth, 2)) * height;
	if (pixelBytes > size - pixelOffset)
	{
		::SetLastError(ERROR_INVALID_DATA);
		return NULL;
	}

	PaletteBitmapInfo<4> info;
	info.hdr = hdr;
	info.hdr.biClrUsed = 4;
	const size_t count = (std::min)(size_t(DibColorCount(hdr, 4)),
		pixelOffset / sizeof(RGBQUAD));
	Read2bppPalette(info.colors, data, count);

	void* shadow = NULL;
	HBITMAP bmp = CreateDIBSection_WCECL(NULL, reinterpret_cast<const BITMAPINFO*>(&info),
		DIB_RGB_COLORS, &shadow, NULL, 0);
	if (bmp == NULL)
		return NULL;

	::AcquireSRWLockExclusive(&g_2bppLock);
	Wce2bppDib* dib = Find2bppLocked(bmp);
	if (dib != NULL)
	{
		::memcpy(dib->shadow, data + pixelOffset, pixelBytes);
		dib->isDibSection = (asDibSection != FALSE);
		Expand2bpp(dib);
	}
	::ReleaseSRWLockExclusive(&g_2bppLock);
	if (dib == NULL)
	{
		::DeleteObject(bmp);
		return NULL;
	}
	return bmp;
}

HBITMAP Read2bppBitmapFile(HANDLE file, BOOL asDibSection, BOOL& was2bpp)
{
	BITMAPFILEHEADER fileHdr;
	BITMAPINFOHEADER hdr;
	const DWORD headerBytes = sizeof(fileHdr) + sizeof(hdr);
	LARGE_INTEGER size;
	DWORD bytesRead;
	if (!::GetFileSizeEx(file, &size) || size.QuadPart < headerBytes ||
		size.QuadPart > 32 * 1024 * 1024 ||
		!::ReadFile(file, &fileHdr, sizeof(fileHdr), &bytesRead, NULL) ||
		bytesRead != sizeof(fileHdr) || fileHdr.bfType != 0x4D42 ||
		!::ReadFile(file, &hdr, sizeof(hdr), &bytesRead, NULL) ||
		bytesRead != sizeof(hdr) || !IsRgbDib(hdr, 2) || hdr.biPlanes != 1)
		return NULL;

	was2bpp = TRUE;
	if (fileHdr.bfOffBits < headerBytes || fileHdr.bfOffBits > size.LowPart ||
		ValidDibHeight(hdr) == 0)
	{
		::SetLastError(ERROR_INVALID_DATA);
		return NULL;
	}
	const DWORD dataBytes = size.LowPart - headerBytes;
	std::unique_ptr<BYTE[]> data(new (std::nothrow) BYTE[dataBytes]);
	if (!data)
	{
		::SetLastError(ERROR_NOT_ENOUGH_MEMORY);
		return NULL;
	}
	if (!::ReadFile(file, data.get(), dataBytes, &bytesRead, NULL))
		return NULL;
	if (bytesRead != dataBytes)
	{
		::SetLastError(ERROR_HANDLE_EOF);
		return NULL;
	}
	return Load2bppPixels(hdr, data.get(), dataBytes, fileHdr.bfOffBits - headerBytes,
		asDibSection);
}

} // namespace

extern "C" HBITMAP WceTryLoad2bppBitmapFromResource(HINSTANCE hInstance,
	LPCWSTR lpBitmapName, BOOL asDibSection, BOOL* outWas2bpp)
{
	const DWORD savedError = ::GetLastError();
	if (outWas2bpp)
		*outWas2bpp = FALSE;
	HRSRC res = lpBitmapName ? ::FindResourceW(hInstance, lpBitmapName, RT_BITMAP) : NULL;
	HGLOBAL loaded = res ? ::LoadResource(hInstance, res) : NULL;
	const BYTE* data = loaded ? static_cast<const BYTE*>(::LockResource(loaded)) : NULL;
	const DWORD size = res ? ::SizeofResource(hInstance, res) : 0;
	BITMAPINFOHEADER hdr;
	if (data && size >= sizeof(hdr))
	{
		::memcpy(&hdr, data, sizeof(hdr));
		if (IsRgbDib(hdr, 2) && hdr.biPlanes == 1)
		{
			if (outWas2bpp)
				*outWas2bpp = TRUE;
			const size_t dataBytes = size - sizeof(hdr);
			const size_t count = (std::min)(size_t(DibColorCount(hdr, 4)),
				dataBytes / sizeof(RGBQUAD));
			return Load2bppPixels(hdr, data + sizeof(hdr), dataBytes,
				count * sizeof(RGBQUAD), asDibSection);
		}
	}
	::SetLastError(savedError);
	return NULL;
}

extern "C" HBITMAP WceTryLoad2bppBitmapFromFile(LPCWSTR hostPath,
	BOOL asDibSection, BOOL* outWas2bpp)
{
	const DWORD savedError = ::GetLastError();
	BOOL was2bpp = FALSE;
	if (outWas2bpp)
		*outWas2bpp = FALSE;
	HANDLE file = ::CreateFileW(hostPath, GENERIC_READ,
		FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
		NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
	if (file == INVALID_HANDLE_VALUE)
	{
		::SetLastError(savedError);
		return NULL;
	}
	HBITMAP bmp = Read2bppBitmapFile(file, asDibSection, was2bpp);
	const DWORD error = was2bpp ? ::GetLastError() : savedError;
	::CloseHandle(file);
	if (outWas2bpp)
		*outWas2bpp = was2bpp;
	::SetLastError(error);
	return bmp;
}

// Functions
int EndDoc_WCECL(HDC hdc)
{
	auto result = EndDoc(hdc);
	return result;
}

int EndPage_WCECL(HDC hdc)
{
	auto result = EndPage(hdc);
	return result;
}

BOOL PlayEnhMetaFile_WCECL(
	HDC          hdc,
	HENHMETAFILE hmf,
	const RECT* lprect)
{
	auto result = PlayEnhMetaFile(hdc, hmf, lprect);
	return result;
}

int StartPage_WCECL(
	HDC hDC)
{
	auto result = StartPage(hDC);
	return result;
}

int StartDocW_WCECL(HDC hdc, CONST DOCINFO* lpdi)
{
	auto result = StartDoc(hdc, lpdi);
	return result;
}

int SetAbortProc_WCECL(HDC hdc, ABORTPROC lpAbortProc)
{
	auto result = SetAbortProc(hdc, lpAbortProc);
	return result;
}

int WINAPI GetObjectW_WCECL(
	HGDIOBJ hgdiobj,
	int cbBuffer,
	LPVOID lpvObject)
{
	if (g_2bppCount != 0)
	{
	::AcquireSRWLockExclusive(&g_2bppLock);
	if (Wce2bppDib* dib = Find2bppLocked(hgdiobj))
	{
		Sync2bppLocked(dib);
		int result = 0;
		if (lpvObject == NULL)
		{
			result = cbBuffer == 0 ? sizeof(BITMAP)
				: dib->isDibSection ? sizeof(DIBSECTION) : sizeof(BITMAP);
		}
		else if (cbBuffer >= static_cast<int>(sizeof(BITMAP)))
		{
			BITMAP bm;
			::memset(&bm, 0, sizeof(bm));
			bm.bmType = 0;
			bm.bmWidth = dib->width;
			bm.bmHeight = dib->height;
			bm.bmWidthBytes = std::abs(dib->shadowStride);
			bm.bmPlanes = 1;
			bm.bmBitsPixel = static_cast<WORD>(dib->bpp);
			bm.bmBits = (dib->isDibSection || !dib->ownsShadow) ? dib->shadow : NULL;
			if (dib->isDibSection &&
				cbBuffer >= static_cast<int>(sizeof(DIBSECTION)))
			{
				DIBSECTION ds;
				::memset(&ds, 0, sizeof(ds));
				ds.dsBm = bm;
				ds.dsBmih.biSize = sizeof(BITMAPINFOHEADER);
				ds.dsBmih.biWidth = dib->width;
				ds.dsBmih.biHeight = dib->topDown ? -dib->height : dib->height;
				ds.dsBmih.biPlanes = 1;
				ds.dsBmih.biBitCount = 2;
				ds.dsBmih.biCompression = BI_RGB;
				ds.dsBmih.biSizeImage = dib->shadowStride * dib->height;
				ds.dsBmih.biClrUsed = 4;
				::memcpy(lpvObject, &ds, sizeof(ds));
				result = sizeof(DIBSECTION);
			}
			else
			{
				::memcpy(lpvObject, &bm, sizeof(bm));
				result = sizeof(BITMAP);
			}
		}
		::ReleaseSRWLockExclusive(&g_2bppLock);
		return result;
	}
	::ReleaseSRWLockExclusive(&g_2bppLock);
	}
	// source: https://docs.microsoft.com/en-us/previous-versions/windows/embedded/ee506071(v%3dwinembedded.60)
	auto result = ::GetObjectW(hgdiobj, cbBuffer, lpvObject);
	return result;
}

BOOL WINAPI LineTo_WCECL(HDC hdc, int x, int y)
{
	auto result = LineTo(hdc, x, y);
	return result;
}

HGDIOBJ WINAPI GetStockObject_WCECL(int i)
{
	auto result = ::GetStockObject(i);
	return result;
}

BOOL WINAPI DeleteObject_WCECL(HGDIOBJ hObject)
{
	// Unregister before deleting so a reused handle value can never match
	// this entry; re-register if the host delete fails (still selected).
	Wce2bppDib* dib = NULL;
	if (g_2bppCount != 0)
	{
		::AcquireSRWLockExclusive(&g_2bppLock);
		for (Wce2bppDib** pp = &g_2bppHead; *pp != NULL; pp = &(*pp)->next)
		{
			if ((*pp)->host == hObject)
			{
				dib = *pp;
				*pp = dib->next;
				dib->next = NULL;
				::InterlockedDecrement(&g_2bppCount);
				break;
			}
		}
		::ReleaseSRWLockExclusive(&g_2bppLock);
	}

	auto result = ::DeleteObject(hObject);
	if (dib != NULL)
	{
		if (result)
		{
			if (dib->ownsShadow)
				::free(dib->shadow);
			delete dib;
		}
		else
		{
			Register2bpp(dib);
		}
	}
	return result;
}

HBRUSH WINAPI CreateSolidBrush_WCECL(COLORREF crColor)
{
	auto result = ::CreateSolidBrush(crColor);
	return result;
}

COLORREF WINAPI SetPixel_WCECL(HDC hdc, int x, int y, COLORREF color)
{
	WceSync2bppSource(hdc); // reconcile ppvBits writes before drawing
	auto result = SetPixel(hdc, x, y, color);
	if (result != CLR_INVALID)
		WcePack2bppDest(hdc);
	return result;
}

int WINAPI GetDeviceCaps_WCECL(HDC hdc, int nIndex)
{
	auto result = ::GetDeviceCaps(hdc, nIndex);
	if (nIndex == HORZRES || nIndex == DESKTOPHORZRES ||
		nIndex == VERTRES || nIndex == DESKTOPVERTRES)
	{
		int virtualWidth = 0, virtualHeight = 0;
		// Memory DCs must retain the selected bitmap's actual dimensions.
		if (WceGetVirtualScreenSize(&virtualWidth, &virtualHeight) && ::GetObjectType(hdc) == OBJ_DC)
		{
			if (nIndex == HORZRES || nIndex == DESKTOPHORZRES)
				result = virtualWidth;
			else
				result = virtualHeight;
		}
	}
	// WinCE displays never reported more than 24 bits per pixel, and CE
	// software rejects deeper values outright: imgdcmp2's
	// DecompressImageIndirect accepts only iBitDepth 2/4/8/16/24 and
	// fails with E_INVALIDARG for the host's 32, which ImgVuePT passes
	// straight from GetDeviceCaps(BITSPIXEL). Cap the reported depth
	// for display DCs; memory DCs keep reporting their selected
	// bitmap's true depth.
	if (nIndex == BITSPIXEL && result > 24 && ::GetObjectType(hdc) == OBJ_DC)
		result = 24;
	return result;
}

HDC WINAPI CreateCompatibleDC_WCECL(HDC hdc)
{
	auto result = ::CreateCompatibleDC(hdc);
	WceInitDefaultStretchBltMode(result);
	return result;
}

HBITMAP WINAPI CreateCompatibleBitmap_WCECL(HDC hdc, int width, int height)
{
	auto result = ::CreateCompatibleBitmap(hdc, width, height);
	return result;
}

int WINAPI GetClipBox_WCECL(HDC hdc, LPRECT lprect)
{
	auto result = GetClipBox(hdc, lprect);
	return result;
}

BOOL WINAPI DrawFocusRect_WCECL(HDC hDC, CONST RECT* lprc)
{
	auto result = DrawFocusRect(hDC, lprc);
	return result;
}

BOOL WINAPI DeleteDC_WCECL(HDC hdc)
{
	auto result = DeleteDC(hdc);
	return result;
}

HGDIOBJ WINAPI SelectObject_WCECL(HDC hdc, HGDIOBJ h)
{
	auto result = SelectObject(hdc, h);
	return result;
}

static HBRUSH NormalizeWceBrushHandle(HBRUSH hbr)
{
	// WinCE sets SYS_COLOR_INDEX_FLAG (0x40000000) on COLOR_* constants, so callers
	// may pass (HBRUSH)(COLOR_BTNFACE + 1) = 0x40000010 to FillRect.
	ULONG_PTR val = reinterpret_cast<ULONG_PTR>(hbr);
	if ((val & 0x40000000u) != 0 && (val & ~0x40000000u) <= 0x40u)
	{
		ULONG_PTR idxPlusOne = val & ~0x40000000u;
		if (idxPlusOne == 26u) // WinCE COLOR_STATIC (25) + 1
			idxPlusOne = COLOR_BTNFACE + 1;
		else if (idxPlusOne == 27u) // WinCE COLOR_STATICTEXT (26) + 1
			idxPlusOne = COLOR_WINDOWTEXT + 1;
		else if (idxPlusOne == 0u || idxPlusOne > 31u)
			idxPlusOne = COLOR_WINDOW + 1;
		return reinterpret_cast<HBRUSH>(idxPlusOne);
	}
	return hbr;
}

int WINAPI FillRect_WCECL(HDC hdc, CONST RECT* lprc, HBRUSH hbr)
{
	WceSync2bppSource(hdc);
	auto result = FillRect(hdc, lprc, NormalizeWceBrushHandle(hbr));
	if (result)
		WcePack2bppDest(hdc);
	return result;
}

BOOL WINAPI BitBlt_WCECL(HDC hdc, int x, int y, int cx, int cy, HDC hdcSrc, int x1, int y1, DWORD rop)
{
	WceSync2bppSource(hdcSrc);
	if (hdc != hdcSrc)
		WceSync2bppSource(hdc);
	auto result = BitBlt(hdc, x, y, cx, cy, hdcSrc, x1, y1, rop);
	if (result)
		WcePack2bppDest(hdc);
	return result;
}

BOOL WINAPI StretchBlt_WCECL(HDC hdcDest, int xDest, int yDest, int wDest, int hDest,
	HDC hdcSrc, int xSrc, int ySrc, int wSrc, int hSrc, DWORD rop)
{
	WceSync2bppSource(hdcSrc);
	if (hdcDest != hdcSrc)
		WceSync2bppSource(hdcDest);
	BOOL result = ::StretchBlt(hdcDest, xDest, yDest, wDest, hDest,
		hdcSrc, xSrc, ySrc, wSrc, hSrc, rop);
	if (result)
		WcePack2bppDest(hdcDest);
	return result;
}

BOOL WINAPI MaskBlt_WCECL(HDC hdcDest, int xDest, int yDest, int w, int h,
	HDC hdcSrc, int xSrc, int ySrc, HBITMAP hbmMask, int xMask, int yMask, DWORD rop)
{
	WceSync2bppSource(hdcSrc);
	if (hdcDest != hdcSrc)
		WceSync2bppSource(hdcDest);
	WceSync2bppBitmap(hbmMask);
	BOOL result = ::MaskBlt(hdcDest, xDest, yDest, w, h,
		hdcSrc, xSrc, ySrc, hbmMask, xMask, yMask, rop);
	if (result)
		WcePack2bppDest(hdcDest);
	return result;
}

int WINAPI CombineRgn_WCECL(HRGN hrgnDst, HRGN hrgnSrc1, HRGN hrgnSrc2, int iMode)
{
	return CombineRgn(hrgnDst, hrgnSrc1, hrgnSrc2, iMode);
}

BOOL WINAPI PatBlt_WCECL(HDC hdc, int x, int y, int w, int h, DWORD rop)
{
	WceSync2bppSource(hdc);
	BOOL result = PatBlt(hdc, x, y, w, h, rop);
	if (result)
		WcePack2bppDest(hdc);
	return result;
}

int WINAPI SetBkMode_WCECL(HDC hDc, int mode)
{
	return SetBkMode(hDc, mode);
}

COLORREF WINAPI SetBkColor_WCECL(HDC hDc, COLORREF color)
{
	return SetBkColor(hDc, color);
}

namespace {

// Owns the translated header and any expanded rows for the duration of a blit.
struct BltBitmapInfo
{
	PaletteBitmapInfo<256> host;
	std::unique_ptr<BYTE[]> expanded;

	bool Prepare(HDC hdc, const BITMAPINFO*& info, const void*& bits, UINT& usage,
		UINT startScan, UINT& lines)
	{
		if (!info)
			return true;
		const BITMAPINFOHEADER& hdr = info->bmiHeader;
		if (usage == DIB_PAL_COLORS && IsRgbDib(hdr, 8))
		{
			RGBQUAD pal[256];
			FillWcePalColorsTable(hdc, pal);
			host.hdr = hdr;
			host.hdr.biClrUsed = 256;
			::memcpy(host.colors, pal, sizeof(pal));
			// When biClrUsed > 0, the caller explicitly supplied WORD palette
			// indices in bmiColors; map each entry through the resolved DC /
			// system palette. When biClrUsed == 0, never read bmiColors (WinCE
			// apps may pass a 40-byte header-only BITMAPINFO).
			if (hdr.biClrUsed > 0 && hdr.biClrUsed <= 256)
			{
				const WORD* indices = reinterpret_cast<const WORD*>(info->bmiColors);
				for (DWORD i = 0; i < hdr.biClrUsed; ++i)
					host.colors[i] = pal[indices[i] & 0xFFu];
			}
			usage = DIB_RGB_COLORS;
		}
		else if (bits && usage == DIB_RGB_COLORS && IsRgbDib(hdr, 2))
		{
			const UINT height = ValidDibHeight(hdr);
			if (!height || hdr.biPlanes != 1)
			{
				::SetLastError(ERROR_INVALID_PARAMETER);
				return false;
			}
			if (startScan >= height || lines == 0)
				return false;
			lines = (std::min)(lines, height - startScan);
			const size_t bytes = static_cast<size_t>(DibStride(hdr.biWidth, 32)) * lines;
			expanded.reset(new (std::nothrow) BYTE[bytes]);
			if (!expanded)
			{
				::SetLastError(ERROR_NOT_ENOUGH_MEMORY);
				return false;
			}
			RGBQUAD palette[4];
			Read2bppPalette(palette, info->bmiColors, DibColorCount(hdr, 4));
			// bits already points at the first supplied scanline, even for a band.
			Expand2bppRows(static_cast<const BYTE*>(bits), expanded.get(),
				hdr.biWidth, lines, palette);
			host.hdr = Host32bppHeader(hdr);
			bits = expanded.get();
		}
		else
			return true;
		info = reinterpret_cast<const BITMAPINFO*>(&host);
		return true;
	}
};

} // namespace

int WINAPI StretchDIBits_WCECL(
	HDC hdc,
	int xDest,
	int yDest,
	int DestWidth,
	int DestHeight,
	int xSrc,
	int ySrc,
	int SrcWidth,
	int SrcHeight,
	const void* lpBits,
	const BITMAPINFO* lpbmi,
	UINT iUsage,
	DWORD rop)
{
	BltBitmapInfo translated;
	UINT lines = UINT_MAX;
	if (!translated.Prepare(hdc, lpbmi, lpBits, iUsage, 0, lines))
		return 0;
	WceSync2bppSource(hdc);
	const int result = ::StretchDIBits(hdc, xDest, yDest, DestWidth, DestHeight,
		xSrc, ySrc, SrcWidth, SrcHeight, lpBits, lpbmi, iUsage, rop);
	// A mirrored blit can return a negative scanline count, even -1.
	const bool compressedError = result == static_cast<int>(GDI_ERROR) && lpbmi &&
		lpbmi->bmiHeader.biSize >= sizeof(BITMAPINFOHEADER) &&
		(lpbmi->bmiHeader.biCompression == BI_JPEG || lpbmi->bmiHeader.biCompression == BI_PNG);
	if (result != 0 && !compressedError)
		WcePack2bppDest(hdc);
	return result;
}

extern "C" int WceSetDIBitsToDevice(HDC hdc, int xDest, int yDest, DWORD w, DWORD h,
	int xSrc, int ySrc, UINT StartScan, UINT cLines, const VOID* lpvBits,
	const BITMAPINFO* lpbmi, UINT ColorUse)
{
	BltBitmapInfo translated;
	if (!translated.Prepare(hdc, lpbmi, lpvBits, ColorUse, StartScan, cLines))
		return 0;
	WceSync2bppSource(hdc);
	const int result = ::SetDIBitsToDevice(hdc, xDest, yDest, w, h, xSrc, ySrc,
		StartScan, cLines, lpvBits, lpbmi, ColorUse);
	if (result != 0 && result != static_cast<int>(GDI_ERROR))
		WcePack2bppDest(hdc);
	return result;
}

extern "C" HBRUSH WINAPI CreateDIBPatternBrushPt_WCECL(const void* lpPackedDIB, UINT iUsage)
{
	const BYTE* packed = static_cast<const BYTE*>(lpPackedDIB);
	DWORD headerSize;
	if (packed)
		::memcpy(&headerSize, packed, sizeof(headerSize));
	if (!packed || headerSize != sizeof(BITMAPINFOHEADER))
		return ::CreateDIBPatternBrushPt(lpPackedDIB, iUsage);

	BITMAPINFOHEADER hdr;
	::memcpy(&hdr, packed, sizeof(hdr));
	const bool pal8 = hdr.biBitCount == 8 && iUsage == DIB_PAL_COLORS;
	const bool rgb2 = hdr.biBitCount == 2 && iUsage == DIB_RGB_COLORS;
	const int height = ValidDibHeight(hdr);
	if ((!pal8 && !rgb2) || hdr.biPlanes != 1 || hdr.biCompression != BI_RGB || !height)
		return ::CreateDIBPatternBrushPt(lpPackedDIB, iUsage);

	const BYTE* colors = packed + sizeof(hdr);
	const size_t hostHeaderBytes = pal8 ? sizeof(PaletteBitmapInfo<256>) : sizeof(hdr);
	const size_t pixelBytes = static_cast<size_t>(DibStride(hdr.biWidth, pal8 ? 8 : 32)) * height;
	std::unique_ptr<BYTE[]> host(new (std::nothrow) BYTE[hostHeaderBytes + pixelBytes]);
	if (!host)
	{
		::SetLastError(ERROR_NOT_ENOUGH_MEMORY);
		return NULL;
	}
	BYTE* dst = host.get() + hostHeaderBytes;
	if (pal8)
	{
		// Packed DIB_PAL_COLORS stores WORD indices before the first scanline.
		const DWORD colorCount = DibColorCount(hdr, 256);
		const WORD* indices = reinterpret_cast<const WORD*>(colors);
		const BYTE* bits = colors + colorCount * sizeof(WORD);
		RGBQUAD pal[256];
		FillWcePalColorsTable(NULL, pal);
		RGBQUAD* outColors = reinterpret_cast<RGBQUAD*>(host.get() + sizeof(hdr));
		::memcpy(outColors, pal, sizeof(pal));
		bool anyNonZero = false;
		for (DWORD i = 0; i < colorCount; ++i)
		{
			if (indices[i] != 0)
			{
				anyNonZero = true;
				break;
			}
		}
		if (hdr.biClrUsed > 0 || anyNonZero)
		{
			for (DWORD i = 0; i < colorCount; ++i)
				outColors[i] = pal[indices[i] & 0xFFu];
		}
		hdr.biClrUsed = 256;
		hdr.biClrImportant = 0;
		hdr.biSizeImage = 0;
		::memcpy(dst, bits, pixelBytes);
	}
	else
	{
		const DWORD count = DibColorCount(hdr, 4);
		RGBQUAD palette[4];
		Read2bppPalette(palette, colors, count);
		Expand2bppRows(colors + count * sizeof(RGBQUAD), dst, hdr.biWidth, height, palette);
		hdr = Host32bppHeader(hdr);
	}
	::memcpy(host.get(), &hdr, sizeof(hdr));
	return ::CreateDIBPatternBrushPt(host.get(), DIB_RGB_COLORS);
}

extern "C" UINT WINAPI GetSystemPaletteEntries_WCECL(HDC hdc, UINT iStart,
	UINT cEntries, LPPALETTEENTRY pPalEntries)
{
	const UINT result = ::GetSystemPaletteEntries(hdc, iStart, cEntries, pPalEntries);
	if (result)
		return result;
	const DWORD objType = hdc ? ::GetObjectType(hdc) : 0;
	if (objType != OBJ_DC && objType != OBJ_MEMDC)
		return 0;
	if (!pPalEntries)
		return 256;
	if (iStart >= 256)
		return 0;
	const UINT count = (std::min)(cEntries, 256u - iStart);
	for (UINT i = 0; i < count; ++i)
	{
		const RGBQUAD& c = kSystemPalette[iStart + i];
		pPalEntries[i] = { c.rgbRed, c.rgbGreen, c.rgbBlue, 0 };
	}
	return count;
}

UINT WINAPI SetTextAlign_WCECL(HDC hDc, UINT align)
{
	return SetTextAlign(hDc, align);
}

BOOL WINAPI SetViewportOrgEx_WCECL(HDC hDc, int x, int y, LPPOINT lpPoint)
{
	return SetViewportOrgEx(hDc, x, y, lpPoint);
}

HBITMAP WINAPI CreateBitmap_WCECL(
	int nWidth,
	int nHeight,
	UINT nPlanes,
	UINT nBitcount,
	const void* lpBits)
{
	if (nPlanes == 1 && nBitcount == 2 && nWidth > 0 && nHeight > 0 &&
		nWidth <= 32768 && nHeight <= 32768)
	{
		// Same 2bpp translation as CreateDIBSection, with the initial
		// bits expanded once. The shadow stays registered so GDI
		// drawing into the bitmap packs back like a DIB section.
		// CreateBitmap scan lines are top-down, hence biHeight < 0.
		struct {
			BITMAPINFOHEADER bmiHeader;
			RGBQUAD bmiColors[4];
		} bmi;
		::memset(&bmi, 0, sizeof(bmi));
		bmi.bmiHeader.biSize = sizeof(bmi.bmiHeader);
		bmi.bmiHeader.biWidth = nWidth;
		bmi.bmiHeader.biHeight = -nHeight;
		bmi.bmiHeader.biPlanes = 1;
		bmi.bmiHeader.biBitCount = 2;
		bmi.bmiHeader.biCompression = BI_RGB;
		bmi.bmiHeader.biClrUsed = 4;
		static const BYTE kGray[4] = { 0x00, 0x55, 0xAA, 0xFF };
		for (int i = 0; i < 4; ++i)
			bmi.bmiColors[i].rgbRed = bmi.bmiColors[i].rgbGreen =
				bmi.bmiColors[i].rgbBlue = kGray[i];
		void* shadow = NULL;
		HBITMAP bmp = CreateDIBSection_WCECL(NULL,
			reinterpret_cast<const BITMAPINFO*>(&bmi), DIB_RGB_COLORS,
			&shadow, NULL, 0);
		if (bmp == NULL)
			return NULL;
		::AcquireSRWLockExclusive(&g_2bppLock);
		if (Wce2bppDib* dib = Find2bppLocked(bmp))
		{
			dib->isDibSection = false;
			if (lpBits != NULL)
			{
				// CreateBitmap scan lines are WORD-aligned, unlike DIBs.
				const int srcStride = ((nWidth * 2 + 15) / 16) * 2;
				const BYTE* src = static_cast<const BYTE*>(lpBits);
				for (int y = 0; y < dib->height; ++y)
					::memcpy(ShadowRow(dib, y),
						src + static_cast<size_t>(y) * srcStride, srcStride);
			}
			Expand2bpp(dib);
		}
		::ReleaseSRWLockExclusive(&g_2bppLock);
		return bmp;
	}
	return CreateBitmap(nWidth, nHeight, nPlanes, nBitcount, lpBits);
}

HPEN WINAPI CreatePen_WCECL(int iStyle, int cWidth, COLORREF colorRef)
{
	return CreatePen(iStyle, cWidth, colorRef);
}

HPEN WINAPI CreatePenIndirect_WCECL(const LOGPEN* plPen)
{
	return CreatePenIndirect(plPen);
}

HRGN WINAPI CreateRectRgn_WCECL(int x1, int y1, int x2, int y2)
{
	return CreateRectRgn(x1, y1, x2, y2);
}

HRGN WINAPI CreateRectRgnIndirect_WCECL(const RECT* lpRect)
{
	return CreateRectRgnIndirect(lpRect);
}

UINT WINAPI GetTextAlign_WCECL(HDC hDc)
{
	return GetTextAlign(hDc);
}

BOOL WINAPI GetTextExtentExPointW_WCECL(
	HDC hDc,
	LPCWSTR lpszString,
	int cchString,
	int nMaxExtent,
	LPINT lpnFit,
	LPINT lpnDx,
	LPSIZE lpSize)
{
	return GetTextExtentExPointW(
		hDc,
		lpszString,
		cchString,
		nMaxExtent,
		lpnFit,
		lpnDx,
		lpSize);
}

BOOL WINAPI GetTextMetricsW_WCECL(HDC hDc, LPTEXTMETRICW lpTextMetric)
{
	return GetTextMetricsW(hDc, lpTextMetric);
}

int WINAPI GradientFill_WCECL(
	HDC hdc,
	PTRIVERTEX pVertex,
	ULONG nVertex,
	PVOID pMesh,
	ULONG nMesh,
	ULONG ulMode)
{
	return GradientFill(hdc, pVertex, nVertex, pMesh, nMesh, ulMode);
}

DWORD WINAPI GetLayout_WCECL(HDC hDc)
{
	return GetLayout(hDc);
}

COLORREF WINAPI GetNearestColor_WCECL(HDC hDc, COLORREF color)
{
	return GetNearestColor(hDc, color);
}

COLORREF WINAPI GetPixel_WCECL(HDC hDc, int x, int y)
{
	WceSync2bppSource(hDc);
	return ::GetPixel(hDc, x, y);
}

int WINAPI IntersectClipRect_WCECL(HDC hDc, int a, int b, int c, int d)
{
	return IntersectClipRect(hDc, a, b, c, d);
}

BOOL WINAPI Polygon_WCECL(HDC hDc, const POINT* apt, int cpt)
{
	return Polygon(hDc, apt, cpt);
}

BOOL WINAPI Polyline_WCECL(HDC hDc, const POINT* apt, int cpt)
{
	return Polyline(hDc, apt, cpt);
}

UINT WINAPI RealizePalette_WCECL(HDC hDc)
{
	return RealizePalette(hDc);
}

BOOL WINAPI Rectangle_WCECL(HDC hDc, int left, int top, int right, int bottom)
{
	return Rectangle(hDc, left, top, right, bottom);
}

BOOL WINAPI RestoreDC_WCECL(HDC hDc, int nSavedDc)
{
	return RestoreDC(hDc, nSavedDc);
}

int WINAPI SaveDC_WCECL(HDC hDc)
{
	return SaveDC(hDc);
}

int WINAPI SelectClipRgn_WCECL(HDC hDc, HRGN hRgn)
{
	return SelectClipRgn(hDc, hRgn);
}

HPALETTE WINAPI SelectPalette_WCECL(HDC hDc, HPALETTE hPalette, BOOL bForceBkd)
{
	return SelectPalette(hDc, hPalette, bForceBkd);
}

BOOL WINAPI SetBrushOrgEx_WCECL(HDC hDc, int x, int y, LPPOINT lppt)
{
	return SetBrushOrgEx(hDc, x, y, lppt);
}

DWORD WINAPI SetLayout_WCECL(HDC hDc, DWORD l)
{
	return SetLayout(hDc, l);
}

extern "C" HDC WINAPI CreateDCW_WCECL(
	LPCWSTR pwszDriver,
	LPCWSTR pwszDevice,
	LPCWSTR pszPort,
	const DEVMODEW* pdm)
{
	// WinCE apps may pass NULL/NULL or case-variant "DISPLAY" for a display DC.
	std::wstring portPath;
	if ((!pwszDriver && !pwszDevice) ||
		(pwszDriver && _wcsicmp(pwszDriver, L"DISPLAY") == 0))
	{
		pwszDriver = L"DISPLAY";
		pszPort = NULL;
	}
	else if (pszPort && pszPort[0] && (wcschr(pszPort, L'\\') || wcschr(pszPort, L'/')))
	{
		VfsResult r = WceVfsResolve(pszPort, VfsIntent::Create);
		if (r.win32Error == ERROR_SUCCESS && !r.hostPath.empty())
		{
			if (r.needMaterializeParents)
				WceVfsMaterializeParents(r.hostPath);
			portPath = r.hostPath;
		}
	}
	HDC result = ::CreateDCW(
		pwszDriver,
		pwszDevice,
		portPath.empty() ? pszPort : portPath.c_str(),
		pdm);
	WceInitDefaultStretchBltMode(result);
	return result;
}
// Stubs
