#pragma once
#include "wce_palette.h"
#include <climits>
#include <initializer_list>

inline int WceValidDibHeight(const BITMAPINFOHEADER& hdr)
{
	if (hdr.biWidth <= 0 || hdr.biWidth > 32768 ||
		hdr.biHeight < -32768 || hdr.biHeight > 32768 || hdr.biHeight == 0)
		return 0;
	const int height = hdr.biHeight < 0 ? -hdr.biHeight : hdr.biHeight;
	return static_cast<unsigned long long>(hdr.biWidth) * height * 4 <=
		256ull * 1024 * 1024 ? height : 0;
}

inline DWORD WceDibColorCount(const BITMAPINFOHEADER& hdr, DWORD limit)
{
	return hdr.biClrUsed && hdr.biClrUsed < limit ? hdr.biClrUsed : limit;
}

inline void WceRead2bppPalette(RGBQUAD out[4], const void* colors, size_t count)
{
	::memcpy(out, kWceGray2bppPalette, sizeof(kWceGray2bppPalette));
	if (count != 0)
		::memcpy(out, colors, count * sizeof(RGBQUAD));
}

inline BITMAPINFOHEADER WceHost32bppHeader(BITMAPINFOHEADER hdr)
{
	hdr.biBitCount = 32;
	hdr.biClrUsed = 0;
	hdr.biClrImportant = 0;
	hdr.biSizeImage = 0;
	return hdr;
}

inline int WceDibStride(int width, int bpp)
{
	return ((width * bpp + 31) / 32) * 4;
}

inline DWORD WceHashBytes(const BYTE* p, size_t n, DWORD h = 2166136261u)
{
	for (size_t i = 0; i < n; ++i)
	{
		h ^= p[i];
		h *= 16777619u;
	}
	return h;
}

template<int Bpp>
inline void WceExpandIndexedRow(const BYTE* src, BYTE* dst, int width, const RGBQUAD* palette)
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

inline int WceNearestPaletteIndex(const BYTE* pixel, const RGBQUAD* palette, int count)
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
inline void WcePackIndexedRow(const BYTE* src, BYTE* dst, int width, const RGBQUAD* palette)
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
			: WceNearestPaletteIndex(src, palette, 1 << Bpp);
		const int shift = 8 - Bpp - Bpp * (x % perByte);
		if (x % perByte == 0)
			dst[x / perByte] = 0;
		dst[x / perByte] |= static_cast<BYTE>(index << shift);
	}
}

inline void WceExpandRowTo32(const BYTE* src, BYTE* dst, int width, int bpp, const RGBQUAD* palette)
{
	switch (bpp)
	{
	case 1: WceExpandIndexedRow<1>(src, dst, width, kWceMonoPalette); break;
	case 2: WceExpandIndexedRow<2>(src, dst, width, palette); break;
	case 4: WceExpandIndexedRow<4>(src, dst, width, kWceVgaPalette); break;
	case 8: WceExpandIndexedRow<8>(src, dst, width, kWceSystemPalette); break;
	case 16:
		// CE RGB565, little-endian even for unaligned caller buffers.
		for (int x = 0; x < width; ++x, src += 2, dst += 4)
		{
			const int p = src[0] | (src[1] << 8);
			const int r = p >> 11, g = (p >> 5) & 63, b = p & 31;
			dst[0] = static_cast<BYTE>((b << 3) | (b >> 2));
			dst[1] = static_cast<BYTE>((g << 2) | (g >> 4));
			dst[2] = static_cast<BYTE>((r << 3) | (r >> 2));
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

inline void WcePack32RowToBpp(const BYTE* src, BYTE* dst, int width, int bpp, const RGBQUAD* palette)
{
	switch (bpp)
	{
	case 1: WcePackIndexedRow<1>(src, dst, width, kWceMonoPalette); break;
	case 2:
		WcePackIndexedRow<2>(src, dst, width, palette);
		break;
	case 4: WcePackIndexedRow<4>(src, dst, width, kWceVgaPalette); break;
	case 8: WcePackIndexedRow<8>(src, dst, width, kWceSystemPalette); break;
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

template<class GetColorTableFn>
inline UINT WceResolveTransparentColorCommon(HDC hdcDest, HDC hdcSrc, UINT crTransparent, GetColorTableFn getTable)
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
		if (hdcSrc != NULL && getTable(hdcSrc, idx, 1, &q) == 1)
		{
			resolved = RGB(q.rgbRed, q.rgbGreen, q.rgbBlue);
		}
		else if (idx < 256)
		{
			const RGBQUAD& c = kWceSystemPalette[idx];
			resolved = RGB(c.rgbRed, c.rgbGreen, c.rgbBlue);
		}
	}
	::SetLastError(savedError);
	return resolved;
}
