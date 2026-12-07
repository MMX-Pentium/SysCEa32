// commctrl_wcecl.cpp : wce/commctrl.h functions
#include "stdafx.h"

// Functions
int WINAPI ImageList_Add_WCECL(HIMAGELIST hImageList, HBITMAP hBitmap, HBITMAP hMask)
{
    return ImageList_Add(hImageList, hBitmap, hMask);
}

int WINAPI ImageList_AddMasked_WCECL(HIMAGELIST hImageList, HBITMAP hBitmap, COLORREF crMask)
{
    return ImageList_AddMasked(hImageList, hBitmap, crMask);
}

int WINAPI ImageList_BeginDrag_WCECL(HIMAGELIST hImageList, int iTrack, int dxHotspot, int dyHotspot)
{
    return ImageList_BeginDrag(hImageList, iTrack, dxHotspot, dyHotspot);
}

HIMAGELIST WINAPI ImageList_Create_WCECL(int cx, int cy, UINT flags, int cInitial, int cGrow)
{
    return ImageList_Create(cx, cy, flags, cInitial, cGrow);
}

BOOL WINAPI ImageList_Destroy_WCECL(HIMAGELIST hImageList)
{
    return ImageList_Destroy(hImageList);
}

BOOL WINAPI ImageList_DragEnter_WCECL(HWND hwndLock, int x, int y)
{
    return ImageList_DragEnter(hwndLock, x, y);
}

BOOL WINAPI ImageList_DragLeave_WCECL(HWND hwndLock)
{
    return ImageList_DragLeave(hwndLock);
}

BOOL WINAPI ImageList_DragMove_WCECL(int x, int y)
{
    return ImageList_DragMove(x, y);
}

BOOL WINAPI ImageList_DragShowNolock_WCECL(BOOL fShow)
{
    return ImageList_DragShowNolock(fShow);
}

BOOL WINAPI ImageList_Draw_WCECL(
    HIMAGELIST hImageList,
    int i,
    HDC hDcDest,
    int x,
    int y,
    UINT fStyle)
{
    return ImageList_Draw(hImageList, i, hDcDest, x, y, fStyle);
}

BOOL WINAPI ImageList_DrawEx_WCECL(
    HIMAGELIST hImageList,
    int i,
    HDC hDcDest,
    int x,
    int y,
    int dx,
    int dy,
    COLORREF rgbBk,
    COLORREF rgbFg,
    UINT fStyle)
{
    return ImageList_DrawEx(
        hImageList,
        i, hDcDest, x, y, dx, dy, rgbBk, rgbFg, fStyle);
}

BOOL WINAPI ImageList_DrawIndirect_WCECL(IMAGELISTDRAWPARAMS* pImlDp)
{
    return ImageList_DrawIndirect(pImlDp);
}

void WINAPI ImageList_EndDrag_WCECL()
{
    ImageList_EndDrag();
}

COLORREF WINAPI ImageList_GetBkColor_WCECL(HIMAGELIST hImageList)
{
    return ImageList_GetBkColor(hImageList);
}

HIMAGELIST WINAPI ImageList_GetDragImage_WCECL(PPOINT pOutPt, PPOINT pPtHotspot)
{
    return ImageList_GetDragImage(pOutPt, pPtHotspot);
}

HICON WINAPI ImageList_GetIcon_WCECL(HIMAGELIST hImageList, int i, UINT uFlags)
{
    return ImageList_GetIcon(hImageList, i, uFlags);
}

BOOL WINAPI ImageList_GetIconSize_WCECL(
    HIMAGELIST hImageList,
    int* pOutCx,
    int* pOutCy)
{
    return ImageList_GetIconSize(hImageList, pOutCx, pOutCy);
}

int WINAPI ImageList_GetImageCount_WCECL(HIMAGELIST hImageList)
{
    return ImageList_GetImageCount(hImageList);
}

BOOL WINAPI ImageList_GetImageInfo_WCECL(
    HIMAGELIST hImageList,
    int i,
    IMAGEINFO* pImageInfo)
{
    return ImageList_GetImageInfo(hImageList, i, pImageInfo);
}

HIMAGELIST WINAPI ImageList_LoadImage_WCECL(
    HINSTANCE hInstance,
    LPCWSTR lpBmp,
    int cx,
    int cGrow,
    COLORREF crMask,
    UINT uType,
    UINT uFlags)
{
    return ImageList_LoadImageW(
        hInstance,
        lpBmp,
        cx,
        cGrow,
        crMask,
        uType,
        uFlags);
}

HIMAGELIST WINAPI ImageList_Merge_WCECL(
    HIMAGELIST hImageList1,
    int i1,
    HIMAGELIST hImageList2,
    int i2,
    int dx,
    int dy)
{
    return ImageList_Merge(
        hImageList1,
        i1,
        hImageList2,
        i2,
        dx,
        dy);
}

BOOL WINAPI ImageList_Remove_WCECL(HIMAGELIST hImageList, int i)
{
    return ImageList_Remove(
        hImageList,
        i);
}

BOOL WINAPI ImageList_Replace_WCECL(
    HIMAGELIST hImageList,
    int i,
    HBITMAP hImage,
    HBITMAP hMask)
{
    return ImageList_Replace(hImageList, i, hImage, hMask);
}

int WINAPI ImageList_ReplaceIcon_WCECL(
    HIMAGELIST hImageList,
    int i,
    HICON hIcon)
{
    return ImageList_ReplaceIcon(hImageList, i, hIcon);
}

COLORREF WINAPI ImageList_SetBkColor_WCECL(HIMAGELIST hImageList, COLORREF clrBk)
{
    return ImageList_SetBkColor(hImageList, clrBk);
}

BOOL WINAPI ImageList_SetDragCursorImage_WCECL(HIMAGELIST hImageList, int iDrag, int dxHotspot, int dyHotspot)
{
    return ImageList_SetDragCursorImage(hImageList, iDrag, dxHotspot, dyHotspot);
}

BOOL WINAPI ImageList_SetIconSize_WCECL(HIMAGELIST hImageList, int cx, int cy)
{
    return ImageList_SetIconSize(hImageList, cx, cy);
}

BOOL WINAPI ImageList_SetOverlayImage_WCECL(HIMAGELIST hImageList, int iImage, int iOverlay)
{
    return ImageList_SetOverlayImage(hImageList, iImage, iOverlay);
}

BOOL WINAPI ImageList_Copy_WCECL(
    HIMAGELIST hImlDst,
    int iDst,
    HIMAGELIST hImlSrc,
    int iSrc,
    UINT uFlags)
{
    return ImageList_Copy(hImlDst, iDst, hImlSrc, iSrc, uFlags);
}

HIMAGELIST WINAPI ImageList_Duplicate_WCECL(HIMAGELIST hImageList)
{
    return ImageList_Duplicate(hImageList);
}

BOOL WINAPI ImageList_SetImageCount_WCECL(HIMAGELIST hImageList, UINT uNewCount)
{
    return ImageList_SetImageCount(hImageList, uNewCount);
}

// WinCE ImageList_CopyDitherImage composites the source image onto the
// existing destination image and stores the result back into the destination
// list. The host only offers plain ImageList_DrawEx/ImageList_Replace, so the
// composite is rendered into an offscreen 32-bit DIB before being replaced.
void WINAPI ImageList_CopyDitherImage(
    HIMAGELIST himlDest,
    WORD iDst,
    int xDst,
    int yDst,
    HIMAGELIST himlSrc,
    int iSrc,
    UINT fStyle)
{
    if (himlDest == NULL || himlSrc == NULL)
        return;

    int dstW = 0;
    int dstH = 0;
    if (!::ImageList_GetIconSize(himlDest, &dstW, &dstH) || dstW <= 0 || dstH <= 0)
        return;

    HDC hdcScreen = ::GetDC(NULL);
    if (hdcScreen == NULL)
        return;

    HDC hdcMem = ::CreateCompatibleDC(hdcScreen);
    if (hdcMem == NULL)
    {
        ::ReleaseDC(NULL, hdcScreen);
        return;
    }

    BITMAPINFO bmi = {};
    bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth = dstW;
    bmi.bmiHeader.biHeight = -dstH; // top-down so (0,0) is the top-left corner
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    bmi.bmiHeader.biCompression = BI_RGB;

    void* bits = NULL;
    HBITMAP hBmp = ::CreateDIBSection(hdcScreen, &bmi, DIB_RGB_COLORS, &bits, NULL, 0);
    if (hBmp == NULL)
    {
        ::DeleteDC(hdcMem);
        ::ReleaseDC(NULL, hdcScreen);
        return;
    }

    HGDIOBJ hOldBmp = ::SelectObject(hdcMem, hBmp);
    if (hOldBmp == NULL || hOldBmp == HGDI_ERROR)
    {
        ::DeleteObject(hBmp);
        ::DeleteDC(hdcMem);
        ::ReleaseDC(NULL, hdcScreen);
        return;
    }

    // Transparent/untouched pixels stay zero-filled (alpha 0), which both
    // ImageList_Replace(hMask == NULL) and the alpha fix-up below understand.
    if (bits != NULL)
        memset(bits, 0, static_cast<size_t>(dstW) * static_cast<size_t>(dstH) * sizeof(DWORD));

    if (static_cast<int>(iDst) < ::ImageList_GetImageCount(himlDest))
    {
        ::ImageList_DrawEx(
            himlDest,
            static_cast<int>(iDst),
            hdcMem,
            0, 0,
            dstW, dstH,
            CLR_NONE, CLR_NONE,
            ILD_NORMAL);
    }

    ::ImageList_DrawEx(
        himlSrc,
        iSrc,
        hdcMem,
        xDst, yDst,
        0, 0,
        CLR_NONE, CLR_NONE,
        fStyle | ILD_BLEND50);

    // GDI leaves the alpha byte of a 32-bit DIB untouched; flush pending GDI
    // batches before touching the DIB section memory and promote every pixel
    // that was actually drawn to fully opaque so the composite is not
    // discarded as transparent by ImageList_Replace.
    ::GdiFlush();
    if (bits != NULL)
    {
        DWORD* pixels = static_cast<DWORD*>(bits);
        const size_t pixelCount = static_cast<size_t>(dstW) * static_cast<size_t>(dstH);
        for (size_t i = 0; i < pixelCount; ++i)
        {
            if ((pixels[i] & 0x00FFFFFFu) != 0)
                pixels[i] |= 0xFF000000u;
        }
    }

    ::SelectObject(hdcMem, hOldBmp);

    ::ImageList_Replace(himlDest, static_cast<int>(iDst), hBmp, NULL);

    ::DeleteObject(hBmp);
    ::DeleteDC(hdcMem);
    ::ReleaseDC(NULL, hdcScreen);
}
