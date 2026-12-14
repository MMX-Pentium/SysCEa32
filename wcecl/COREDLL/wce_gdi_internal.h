// Internal GDI compatibility helpers shared across COREDLL translation units
// (wingdi_wcecl.cpp, winuser_wcecl.cpp, shellapi_wcecl.cpp, arm_rt_wcecl.cpp).
// See GitHub Issue #112.

#pragma once

#include <windows.h>

#ifdef __cplusplus
extern "C" {
#endif

// 2bpp DIB shadow synchronization (implemented in wingdi_wcecl.cpp).
void WceSync2bppBitmap(HGDIOBJ bmp);
void WcePack2bppDest(HDC hdcDest);
void WceSync2bppSource(HDC hdcSrc);

// WinCE StretchBlt defaults to COLORONCOLOR-equivalent point sampling, whereas
// desktop NT DCs default to monochrome BLACKONWHITE (AND-combining), which
// blackens downscaled color bitmaps. Switch only from the desktop default so
// CS_OWNDC/CS_CLASSDC callers that already chose another mode keep theirs.
static inline void WceInitDefaultStretchBltMode(HDC hdc)
{
	if (hdc != NULL && ::GetStretchBltMode(hdc) == BLACKONWHITE)
		::SetStretchBltMode(hdc, COLORONCOLOR);
}

// Attempt to load a WinCE 2bpp RT_BITMAP resource as a translated 2bpp bitmap
// (DIB section when asDibSection is TRUE, DDB-like otherwise). Sets *outWas2bpp
// to TRUE when the resource is a 2bpp BI_RGB DIB; preserves caller error state
// when not 2bpp.
HBITMAP WceTryLoad2bppBitmapFromResource(
	HINSTANCE hInstance,
	LPCWSTR lpBitmapName,
	BOOL asDibSection,
	BOOL* outWas2bpp);

// Attempt to load a WinCE 2bpp BMP file (host path) as a translated 2bpp bitmap.
HBITMAP WceTryLoad2bppBitmapFromFile(
	LPCWSTR hostPath,
	BOOL asDibSection,
	BOOL* outWas2bpp);

// SetDIBitsToDevice with WinCE 2bpp input, 8bpp DIB_PAL_COLORS translation, and
// 2bpp destination shadow synchronization.
int WceSetDIBitsToDevice(
	HDC hdc,
	int xDest,
	int yDest,
	DWORD w,
	DWORD h,
	int xSrc,
	int ySrc,
	UINT StartScan,
	UINT cLines,
	const VOID* lpvBits,
	const BITMAPINFO* lpbmi,
	UINT ColorUse);

// Issue #112 Wave 2 (Item 5): 2bpp shadow color-table & SetBitmapBits helpers.
UINT WceGetDIBColorTable(HDC hdc, UINT iStart, UINT cEntries, RGBQUAD* prgbq);
UINT WceSetDIBColorTable(HDC hdc, UINT iStart, UINT cEntries, const RGBQUAD* prgbq);
LONG WceSetBitmapBits(HBITMAP hbm, DWORD cb, const VOID* pvBits);

// Issue #112 Wave 2 (Item 6): resolve PALETTEINDEX(n) / PALETTERGB(r,g,b)
// transparent color keys to plain 0x00BBGGRR COLORREF for msimg32!TransparentBlt.
UINT WceResolveTransparentColor(HDC hdcDest, HDC hdcSrc, UINT crTransparent);

// Issue #112 Wave 2 (Item 7): WinCE CreateBitmapFromPointer (@946).
HBITMAP WceCreateBitmapFromPointer(const BITMAP* pbmp, int iStride, PVOID pvBits);

#ifdef __cplusplus
}
#endif
