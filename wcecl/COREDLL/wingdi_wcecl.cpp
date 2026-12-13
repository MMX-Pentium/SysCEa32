// wingdi_wcecl.cpp : wce/wingdi.h functions
#include "stdafx.h"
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
// SetDIBColorTable/GetDIBColorTable/GetDIBits(2bpp) are not translated.
// (An 8bpp host DIB was tried first: GDI color
// mapping into its palette produced indices outside 0..3, and repeating
// the guest colors across the palette mapped white to index 0.)
namespace {

struct Wce2bppDib
{
	Wce2bppDib* next;
	HBITMAP     host;
	int         width;
	int         height; // absolute value
	bool        topDown;
	bool        isDibSection;
	int         shadowStride;
	int         hostStride;
	BYTE*       shadow;   // guest-visible 2bpp bits
	BYTE*       hostBits; // 32bpp DIB bits
	RGBQUAD     palette[4];
	DWORD       shadowHash;
	DWORD       hostHash;
};

SRWLOCK       g_2bppLock = SRWLOCK_INIT;
Wce2bppDib*   g_2bppHead = NULL;
volatile LONG g_2bppCount = 0; // hot-path early-out when no 2bpp bitmaps

int DibStride(int width, int bpp)
{
	return ((width * bpp + 31) / 32) * 4;
}

DWORD HashBits(const BYTE* p, size_t n)
{
	DWORD h = 2166136261u;
	for (size_t i = 0; i < n; ++i)
	{
		h ^= p[i];
		h *= 16777619u;
	}
	return h;
}

// Caller must hold g_2bppLock exclusively.
void Expand2bpp(Wce2bppDib* dib)
{
	for (int y = 0; y < dib->height; ++y)
	{
		const BYTE* src = dib->shadow + static_cast<size_t>(y) * dib->shadowStride;
		BYTE* dst = dib->hostBits + static_cast<size_t>(y) * dib->hostStride;
		for (int x = 0; x < dib->width; ++x)
		{
			const RGBQUAD& c = dib->palette[(src[x / 4] >> (6 - 2 * (x % 4))) & 3];
			dst[x * 4 + 0] = c.rgbBlue;
			dst[x * 4 + 1] = c.rgbGreen;
			dst[x * 4 + 2] = c.rgbRed;
			dst[x * 4 + 3] = 0xFF; // opaque: CE 2bpp has no alpha
		}
	}
	dib->shadowHash = HashBits(dib->shadow,
		static_cast<size_t>(dib->shadowStride) * dib->height);
	dib->hostHash = HashBits(dib->hostBits,
		static_cast<size_t>(dib->hostStride) * dib->height);
}

// Caller must hold g_2bppLock exclusively.
void Pack2bpp(Wce2bppDib* dib)
{
	for (int y = 0; y < dib->height; ++y)
	{
		const BYTE* src = dib->hostBits + static_cast<size_t>(y) * dib->hostStride;
		BYTE* dst = dib->shadow + static_cast<size_t>(y) * dib->shadowStride;
		::memset(dst, 0, dib->shadowStride);
		for (int x = 0; x < dib->width; ++x)
		{
			const int b = src[x * 4 + 0];
			const int g = src[x * 4 + 1];
			const int r = src[x * 4 + 2];
			int best = 0;
			int bestDist = 0x7FFFFFFF;
			for (int i = 0; i < 4; ++i)
			{
				const int db = b - dib->palette[i].rgbBlue;
				const int dg = g - dib->palette[i].rgbGreen;
				const int dr = r - dib->palette[i].rgbRed;
				// Luminance-weighted: white must land on green, not
				// tie-break to red, in a black/red/red/green palette.
				const int dist = 114 * db * db + 587 * dg * dg + 299 * dr * dr;
				if (dist < bestDist)
				{
					bestDist = dist;
					best = i;
				}
			}
			dst[x / 4] |= static_cast<BYTE>(best << (6 - 2 * (x % 4)));
		}
	}
	dib->shadowHash = HashBits(dib->shadow,
		static_cast<size_t>(dib->shadowStride) * dib->height);
	dib->hostHash = HashBits(dib->hostBits,
		static_cast<size_t>(dib->hostStride) * dib->height);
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
	const DWORD sh = HashBits(dib->shadow,
		static_cast<size_t>(dib->shadowStride) * dib->height);
	if (sh != dib->shadowHash)
	{
		Expand2bpp(dib); // guest wrote via ppvBits
		return;
	}
	const DWORD hh = HashBits(dib->hostBits,
		static_cast<size_t>(dib->hostStride) * dib->height);
	if (hh != dib->hostHash)
	{
		Pack2bpp(dib); // GDI drew into the bitmap
		Expand2bpp(dib); // normalize host bits to palette colors
	}
}

void Register2bpp(Wce2bppDib* dib)
{
	::AcquireSRWLockExclusive(&g_2bppLock);
	dib->next = g_2bppHead;
	g_2bppHead = dib;
	::InterlockedIncrement(&g_2bppCount);
	::ReleaseSRWLockExclusive(&g_2bppLock);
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

// After GDI draws into a 2bpp bitmap (blt destination, PatBlt, ...),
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
		{
			Pack2bpp(dib);
			Expand2bpp(dib); // normalize host bits to palette colors
		}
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
		pbmi->bmiHeader.biSize == sizeof(BITMAPINFOHEADER) &&
		pbmi->bmiHeader.biBitCount == 8 &&
		pbmi->bmiHeader.biCompression == BI_RGB)
	{
		struct {
			BITMAPINFOHEADER hdr;
			RGBQUAD colors[256];
		} host;
		host.hdr = pbmi->bmiHeader;
		host.hdr.biClrUsed = 256;
		// GetSystemPaletteEntries returns 0 on true-color displays, so
		// use the standard Windows system palette (the destination
		// palette CE renders DIB_PAL_COLORS bitmaps with).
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
		::memcpy(host.colors, kSystemPalette, sizeof(host.colors));
		// A custom logical palette selected into hdc takes precedence:
		// CE initializes DIB_PAL_COLORS colors from the DC's palette.
		if (hdc != NULL)
		{
			HPALETTE hPal = static_cast<HPALETTE>(
				::GetCurrentObject(hdc, OBJ_PAL));
			if (hPal != NULL && hPal != static_cast<HPALETTE>(
					::GetStockObject(DEFAULT_PALETTE)))
			{
				PALETTEENTRY pe[256];
				const UINT count = ::GetPaletteEntries(hPal, 0, 256, pe);
				for (UINT i = 0; i < count; ++i)
				{
					host.colors[i].rgbRed = pe[i].peRed;
					host.colors[i].rgbGreen = pe[i].peGreen;
					host.colors[i].rgbBlue = pe[i].peBlue;
					host.colors[i].rgbReserved = 0;
				}
			}
		}
		return ::CreateDIBSection(hdc,
			reinterpret_cast<const BITMAPINFO*>(&host),
			DIB_RGB_COLORS, ppvBits, hSection, offset);
	}
	if (pbmi == NULL || pbmi->bmiHeader.biSize != sizeof(BITMAPINFOHEADER) ||
		pbmi->bmiHeader.biBitCount != 2 ||
		pbmi->bmiHeader.biCompression != BI_RGB || hSection != NULL ||
		usage != DIB_RGB_COLORS)
	{
		return ::CreateDIBSection(hdc, pbmi, usage, ppvBits, hSection, offset);
	}
	const BITMAPINFOHEADER& hdr = pbmi->bmiHeader;
	const int width = hdr.biWidth;
	if (width <= 0 || width > 32768 || hdr.biHeight == 0 ||
		hdr.biHeight == INT_MIN || hdr.biPlanes != 1)
	{
		return ::CreateDIBSection(hdc, pbmi, usage, ppvBits, hSection, offset);
	}
	const int height = hdr.biHeight < 0 ? -hdr.biHeight : hdr.biHeight;
	if (height > 32768 ||
		static_cast<unsigned long long>(width) * height * 4 >
			256ull * 1024 * 1024)
	{
		// Cap host bits at 256 MiB: 32768x32768x32bpp would wrap
		// 32-bit size_t on ARM32.
		return ::CreateDIBSection(hdc, pbmi, usage, ppvBits, hSection, offset);
	}
	if (ppvBits != NULL)
		*ppvBits = NULL;

	// Host 32bpp DIB; guest palette kept in the registry entry.
	RGBQUAD guest[4];
	static const BYTE kGray[4] = { 0x00, 0x55, 0xAA, 0xFF };
	for (int i = 0; i < 4; ++i)
	{
		guest[i].rgbRed = guest[i].rgbGreen = guest[i].rgbBlue = kGray[i];
		guest[i].rgbReserved = 0;
	}
	const DWORD guestColors = hdr.biClrUsed != 0 && hdr.biClrUsed < 4
		? hdr.biClrUsed : 4;
	for (DWORD i = 0; i < guestColors; ++i)
		guest[i] = pbmi->bmiColors[i];

	BITMAPINFO host;
	::memset(&host, 0, sizeof(host));
	host.bmiHeader = hdr;
	host.bmiHeader.biBitCount = 32;
	host.bmiHeader.biClrUsed = 0;
	host.bmiHeader.biClrImportant = 0;
	host.bmiHeader.biSizeImage = 0;

	void* hostBits = NULL;
	HBITMAP bmp = ::CreateDIBSection(hdc, &host,
		DIB_RGB_COLORS, &hostBits, NULL, 0);
	if (bmp == NULL || hostBits == NULL)
	{
		if (bmp != NULL)
			::DeleteObject(bmp);
		return NULL;
	}

	Wce2bppDib* dib = static_cast<Wce2bppDib*>(::calloc(1, sizeof(Wce2bppDib)));
	const int shadowStride = DibStride(width, 2);
	BYTE* shadow = static_cast<BYTE*>(::calloc(1, static_cast<size_t>(shadowStride) * height));
	if (dib == NULL || shadow == NULL)
	{
		::free(dib);
		::free(shadow);
		::DeleteObject(bmp);
		::SetLastError(ERROR_NOT_ENOUGH_MEMORY);
		return NULL;
	}
	dib->host = bmp;
	dib->width = width;
	dib->height = height;
	dib->topDown = hdr.biHeight < 0;
	dib->isDibSection = true;
	dib->shadowStride = shadowStride;
	dib->hostStride = DibStride(width, 32);
	dib->shadow = shadow;
	dib->hostBits = static_cast<BYTE*>(hostBits);
	::memcpy(dib->palette, guest, sizeof(guest));
	Expand2bpp(dib); // establishes hashes
	Register2bpp(dib);
	if (ppvBits != NULL)
		*ppvBits = shadow;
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
			bm.bmWidthBytes = dib->shadowStride;
			bm.bmPlanes = 1;
			bm.bmBitsPixel = 2;
			bm.bmBits = dib->isDibSection ? dib->shadow : NULL;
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
			::free(dib->shadow);
			::free(dib);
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
	return StretchDIBits(
		hdc,
		xDest,
		yDest,
		DestWidth,
		DestHeight,
		xSrc,
		ySrc,
		SrcWidth,
		SrcHeight,
		lpBits,
		lpbmi,
		iUsage,
		rop);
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
					::memcpy(dib->shadow + static_cast<size_t>(y) * dib->shadowStride,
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
	return GetPixel(hDc, x, y);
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
	if (!pwszDriver && !pwszDevice)
		return ::CreateDCW(L"DISPLAY", NULL, NULL, pdm);
	if (pwszDriver && _wcsicmp(pwszDriver, L"DISPLAY") == 0)
		return ::CreateDCW(L"DISPLAY", pwszDevice, NULL, pdm);

	std::wstring portPath;
	if (pszPort && pszPort[0] && (wcschr(pszPort, L'\\') || wcschr(pszPort, L'/')))
	{
		VfsResult r = WceVfsResolve(pszPort, VfsIntent::Create);
		if (r.win32Error == ERROR_SUCCESS && !r.hostPath.empty())
		{
			if (r.needMaterializeParents)
				WceVfsMaterializeParents(r.hostPath);
			portPath = r.hostPath;
		}
	}
	return ::CreateDCW(
		pwszDriver,
		pwszDevice,
		portPath.empty() ? pszPort : portPath.c_str(),
		pdm);
}
// Stubs
