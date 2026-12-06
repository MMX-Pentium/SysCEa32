/*
 * Differential probes: GDI drawing on memory DCs.  Pixel-exact checks are
 * performed only on 24bpp CreateDIBSection surfaces so the results do not
 * depend on the device display depth.
 */

#include "probe_common.h"

#define PROBE_GROUP "gdi_draw"

static const WCHAR kPaintClass[] = L"WceDiffGdiDraw";

/* Shared scratch objects in .bss to keep WinCE 64 KiB stack pressure low. */
static BITMAPINFO g_gdiBi;
static RECT g_gdiRcA;
static RECT g_gdiRcB;
static RECT g_gdiRcC;
static RECT g_gdiRcD;
static RECT g_gdiPaintRc;
static int g_gdiPaintCount;
static int g_gdiPaintDcOk;

static void GdiDrawInitBi(int cx, int cy, WORD bpp)
{
    memset(&g_gdiBi, 0, sizeof(g_gdiBi));
    g_gdiBi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    g_gdiBi.bmiHeader.biWidth = cx;
    g_gdiBi.bmiHeader.biHeight = cy;
    g_gdiBi.bmiHeader.biPlanes = 1;
    g_gdiBi.bmiHeader.biBitCount = bpp;
    g_gdiBi.bmiHeader.biCompression = BI_RGB;
}

/* Create a memory DC with a 24bpp DIB section selected.  The previously
 * selected bitmap is returned so the caller can restore it before cleanup. */
static HDC GdiDrawCreateDibDc(int cx, int cy, HBITMAP* phbmp, HGDIOBJ* pold)
{
    HDC dc;
    HBITMAP hbmp;
    HGDIOBJ old;
    void* bits = NULL;

    *phbmp = NULL;
    *pold = NULL;
    dc = CreateCompatibleDC(NULL);
    if (dc == NULL)
        return NULL;

    GdiDrawInitBi(cx, cy, 24);
    hbmp = CreateDIBSection(dc, &g_gdiBi, DIB_RGB_COLORS, &bits, NULL, 0);
    if (hbmp == NULL || bits == NULL) {
        if (hbmp != NULL)
            DeleteObject(hbmp);
        DeleteDC(dc);
        return NULL;
    }

    old = SelectObject(dc, hbmp);
    if (old == NULL || old == (HGDIOBJ)HGDI_ERROR) {
        DeleteObject(hbmp);
        DeleteDC(dc);
        return NULL;
    }

    *phbmp = hbmp;
    *pold = old;
    return dc;
}

static void GdiDrawReleaseDib(HDC dc, HBITMAP hbmp, HGDIOBJ old)
{
    if (dc != NULL && old != NULL && old != (HGDIOBJ)HGDI_ERROR)
        SelectObject(dc, old);
    if (hbmp != NULL)
        DeleteObject(hbmp);
    if (dc != NULL)
        DeleteDC(dc);
}

static LRESULT CALLBACK GdiDrawWndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam)
{
    if (msg == WM_PAINT) {
        PAINTSTRUCT ps;
        HDC dc;

        memset(&ps, 0, sizeof(ps));
        dc = BeginPaint(hwnd, &ps);
        if (dc != NULL) {
            g_gdiPaintDcOk = 1;
            FillRect(dc, &ps.rcPaint, (HBRUSH)GetStockObject(WHITE_BRUSH));
            g_gdiPaintRc = ps.rcPaint;
            ++g_gdiPaintCount;
        }
        EndPaint(hwnd, &ps);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

void RunGdiDrawTests(HINSTANCE hInst)
{
    DWORD eb, ea;

    /* 1. A DIB section selected into the DC is reported by GetCurrentObject. */
    {
        HDC dc = NULL;
        HBITMAP hbmp = NULL;
        HGDIOBJ old = NULL;
        void* bits = NULL;
        int ok = 0;

        eb = BeginSentinelError();
        dc = CreateCompatibleDC(NULL);
        if (dc != NULL) {
            GdiDrawInitBi(16, 16, 24);
            hbmp = CreateDIBSection(dc, &g_gdiBi, DIB_RGB_COLORS,
                                    &bits, NULL, 0);
            if (hbmp != NULL) {
                old = SelectObject(dc, hbmp);
                if (old != NULL && old != (HGDIOBJ)HGDI_ERROR) {
                    ok = (bits != NULL &&
                          GetCurrentObject(dc, OBJ_BITMAP) == (HGDIOBJ)hbmp);
                }
            }
        }
        ea = GetLastError();
        EmitCase("gdi.dib_select_current_obj", PROBE_GROUP, ok,
                 (long long)ok, eb, ea, NULL, NULL,
                 NULL, "ignore", NULL);
        GdiDrawReleaseDib(dc, hbmp, old);
    }

    /* 2. Solid brush FillRect and SetPixel/GetPixel roundtrip on a 24bpp DIB. */
    {
        HDC dc = NULL;
        HBITMAP hbmp = NULL;
        HGDIOBJ old = NULL;
        HBRUSH hbr = NULL;
        int ok = 0;
        int fillOk = 0;
        COLORREF px1 = CLR_INVALID;
        COLORREF px2 = CLR_INVALID;

        eb = BeginSentinelError();
        dc = GdiDrawCreateDibDc(16, 16, &hbmp, &old);
        if (dc != NULL) {
            hbr = CreateSolidBrush(RGB(0x12, 0x34, 0x56));
            if (hbr != NULL) {
                SetRect(&g_gdiRcA, 0, 0, 16, 16);
                fillOk = (FillRect(dc, &g_gdiRcA, hbr) != 0);
                px1 = GetPixel(dc, 4, 4);
                SetPixel(dc, 2, 2, RGB(0xAB, 0xCD, 0xEF));
                px2 = GetPixel(dc, 2, 2);
                ok = (fillOk &&
                      px1 == RGB(0x12, 0x34, 0x56) &&
                      px2 == RGB(0xAB, 0xCD, 0xEF));
            }
        }
        ea = GetLastError();
        wsprintfW(g_outText, L"fill=%d;px1=%d;px2=%d",
                  fillOk, (int)px1, (int)px2);
        EmitCase("gdi.solid_brush_fillrect_pixel", PROBE_GROUP, ok,
                 (long long)ok, eb, ea, g_outText, NULL,
                 NULL, "ignore", NULL);
        if (hbr != NULL)
            DeleteObject(hbr);
        GdiDrawReleaseDib(dc, hbmp, old);
    }

    /* 3. BitBlt SRCCOPY/BLACKNESS/WHITENESS and StretchBlt between DIB DCs. */
    {
        HDC srcDc = NULL;
        HDC dstDc = NULL;
        HBITMAP srcBmp = NULL;
        HBITMAP dstBmp = NULL;
        HGDIOBJ srcOld = NULL;
        HGDIOBJ dstOld = NULL;
        HBRUSH hbr = NULL;
        int ok = 0;
        int fillOk = 0;
        int bltCopy = 0;
        int bltBlack = 0;
        int bltWhite = 0;
        int stretch = 0;
        COLORREF pxCopy = CLR_INVALID;
        COLORREF pxBlack = CLR_INVALID;
        COLORREF pxWhite = CLR_INVALID;
        COLORREF pxStretch = CLR_INVALID;

        eb = BeginSentinelError();
        srcDc = GdiDrawCreateDibDc(16, 16, &srcBmp, &srcOld);
        dstDc = GdiDrawCreateDibDc(16, 16, &dstBmp, &dstOld);
        if (srcDc != NULL && dstDc != NULL) {
            hbr = CreateSolidBrush(RGB(0x20, 0x40, 0x60));
            if (hbr != NULL) {
                SetRect(&g_gdiRcA, 0, 0, 16, 16);
                fillOk = (FillRect(srcDc, &g_gdiRcA, hbr) != 0);

                bltCopy = (BitBlt(dstDc, 0, 0, 16, 16,
                                  srcDc, 0, 0, SRCCOPY) != 0);
                pxCopy = GetPixel(dstDc, 4, 4);

                bltBlack = (BitBlt(dstDc, 0, 0, 16, 16,
                                   srcDc, 0, 0, BLACKNESS) != 0);
                pxBlack = GetPixel(dstDc, 4, 4);

                bltWhite = (BitBlt(dstDc, 0, 0, 16, 16,
                                   srcDc, 0, 0, WHITENESS) != 0);
                pxWhite = GetPixel(dstDc, 4, 4);

                /* Refill the source so the stretched copy carries the color. */
                fillOk = (fillOk &&
                          (FillRect(srcDc, &g_gdiRcA, hbr) != 0));
                stretch = (StretchBlt(dstDc, 0, 0, 16, 16,
                                      srcDc, 0, 0, 8, 8, SRCCOPY) != 0);
                pxStretch = GetPixel(dstDc, 15, 15);

                ok = (fillOk && bltCopy && bltBlack && bltWhite && stretch &&
                      pxCopy == RGB(0x20, 0x40, 0x60) &&
                      pxBlack == RGB(0, 0, 0) &&
                      pxWhite == RGB(0xFF, 0xFF, 0xFF) &&
                      pxStretch == RGB(0x20, 0x40, 0x60));
            }
        }
        ea = GetLastError();
        wsprintfW(g_outText,
                  L"fill=%d;copy=%d;black=%d;white=%d;stretch=%d;px=%d,%d,%d,%d",
                  fillOk, bltCopy, bltBlack, bltWhite, stretch,
                  (int)pxCopy, (int)pxBlack, (int)pxWhite, (int)pxStretch);
        EmitCase("gdi.bitblt_and_stretchblt", PROBE_GROUP, ok,
                 (long long)ok, eb, ea, g_outText, NULL,
                 NULL, "ignore", NULL);
        if (hbr != NULL)
            DeleteObject(hbr);
        GdiDrawReleaseDib(dstDc, dstBmp, dstOld);
        GdiDrawReleaseDib(srcDc, srcBmp, srcOld);
    }

    /* 4. Text and background color/mode attributes on a memory DC. */
    {
        HDC dc = NULL;
        int ok = 0;
        COLORREF setTc = CLR_INVALID;
        COLORREF setBc = CLR_INVALID;
        COLORREF tc = CLR_INVALID;
        COLORREF bc = CLR_INVALID;
        int modeTransparent = -1;
        int modeOpaque = -1;

        eb = BeginSentinelError();
        dc = CreateCompatibleDC(NULL);
        if (dc != NULL) {
            setTc = SetTextColor(dc, RGB(0x11, 0x22, 0x33));
            tc = GetTextColor(dc);
            setBc = SetBkColor(dc, RGB(0x44, 0x55, 0x66));
            bc = GetBkColor(dc);
            (void)SetBkMode(dc, TRANSPARENT);
            modeTransparent = GetBkMode(dc);
            (void)SetBkMode(dc, OPAQUE);
            modeOpaque = GetBkMode(dc);
            ok = (setTc != CLR_INVALID && setBc != CLR_INVALID &&
                  tc == RGB(0x11, 0x22, 0x33) &&
                  bc == RGB(0x44, 0x55, 0x66) &&
                  modeTransparent == TRANSPARENT &&
                  modeOpaque == OPAQUE);
        }
        ea = GetLastError();
        wsprintfW(g_outText, L"tc=%d;bc=%d;mode=%d,%d",
                  (int)tc, (int)bc, modeTransparent, modeOpaque);
        EmitCase("gdi.text_bk_color_mode", PROBE_GROUP, ok,
                 (long long)ok, eb, ea, g_outText, NULL,
                 NULL, "ignore", NULL);
        if (dc != NULL)
            DeleteDC(dc);
    }

    /* 5. DrawText DT_CALCRECT, GetTextExtentExPoint, and ExtTextOut. */
    {
        HDC dc = NULL;
        HBITMAP hbmp = NULL;
        HGDIOBJ old = NULL;
        int ok = 0;
        int dtRet = 0;
        int nFit = 0;
        int extOk = 0;
        int etoOk = 0;
        SIZE sz;

        memset(&sz, 0, sizeof(sz));
        SetRect(&g_gdiRcA, 0, 0, 1, 1);

        eb = BeginSentinelError();
        dc = GdiDrawCreateDibDc(64, 32, &hbmp, &old);
        if (dc != NULL) {
            dtRet = DrawTextW(dc, L"Hello", -1, &g_gdiRcA,
                              DT_CALCRECT | DT_LEFT | DT_SINGLELINE);
            extOk = (GetTextExtentExPointW(dc, L"Hello", 5, 1000,
                                           &nFit, NULL, &sz) != 0);
            SetRect(&g_gdiRcB, 0, 0, 40, 20);
            etoOk = (ExtTextOutW(dc, 0, 0, ETO_OPAQUE, &g_gdiRcB,
                                 L"Hi", 2, NULL) != 0);
            ok = (dtRet > 0 &&
                  g_gdiRcA.right > 1 && g_gdiRcA.bottom > 1 &&
                  extOk && nFit > 0 && sz.cx > 0 && etoOk);
        }
        ea = GetLastError();
        wsprintfW(g_outText, L"dt=%d;rc=%d,%d;fit=%d;cx=%d;cy=%d",
                  dtRet, (int)g_gdiRcA.right, (int)g_gdiRcA.bottom,
                  nFit, (int)sz.cx, (int)sz.cy);
        EmitCase("gdi.drawtext_calcrect_and_extent", PROBE_GROUP, ok,
                 (long long)ok, eb, ea, g_outText, NULL,
                 NULL, "ignore", "ignore");
        GdiDrawReleaseDib(dc, hbmp, old);
    }

    /* 6. Stock objects, an invalid stock index, and system colors. */
    {
        HGDIOBJ hWhite = NULL;
        HGDIOBJ hBlackPen = NULL;
        HGDIOBJ hSysFont = NULL;
        HGDIOBJ hInvalid = NULL;
        HBRUSH hSysBrush = NULL;
        COLORREF cr = CLR_INVALID;
        int ok = 0;

        eb = BeginSentinelError();
        hWhite = GetStockObject(WHITE_BRUSH);
        hBlackPen = GetStockObject(BLACK_PEN);
        hSysFont = GetStockObject(SYSTEM_FONT);
        hInvalid = GetStockObject(-1);
        hSysBrush = GetSysColorBrush(COLOR_WINDOW);
        cr = GetSysColor(COLOR_WINDOW);
        ea = GetLastError();

        ok = (hWhite != NULL && hBlackPen != NULL && hSysFont != NULL &&
              hInvalid == NULL && hSysBrush != NULL &&
              cr != CLR_INVALID && (cr & 0xFF000000u) == 0);
        EmitCase("gdi.stock_obj_and_syscolor", PROBE_GROUP, ok,
                 (long long)ok, eb, ea, NULL, NULL,
                 NULL, "ignore", NULL);
    }

    /* 7. Clip-region selection, query, exclusion, and boolean combines. */
    {
        HDC dc = NULL;
        HBITMAP hbmp = NULL;
        HGDIOBJ old = NULL;
        HRGN r1 = NULL;
        HRGN r2 = NULL;
        HRGN rGet = NULL;
        HRGN rAnd = NULL;
        HRGN rOr = NULL;
        int ok = 0;
        int selRet = 0;
        int getRet = 0;
        int exclRet = 0;
        int andRet = 0;
        int orRet = 0;

        eb = BeginSentinelError();
        dc = GdiDrawCreateDibDc(32, 32, &hbmp, &old);
        if (dc != NULL) {
            r1 = CreateRectRgn(0, 0, 20, 20);
            r2 = CreateRectRgn(10, 10, 30, 30);
            rGet = CreateRectRgn(0, 0, 0, 0);
            rAnd = CreateRectRgn(0, 0, 0, 0);
            rOr = CreateRectRgn(0, 0, 0, 0);
            if (r1 != NULL && r2 != NULL && rGet != NULL &&
                rAnd != NULL && rOr != NULL) {
                selRet = SelectClipRgn(dc, r1);
                getRet = GetClipRgn(dc, rGet);
                exclRet = ExcludeClipRect(dc, 10, 10, 20, 20);
                andRet = CombineRgn(rAnd, r1, r2, RGN_AND);
                orRet = CombineRgn(rOr, r1, r2, RGN_OR);
                ok = (selRet == SIMPLEREGION &&
                      getRet == 1 &&
                      PtInRegion(rGet, 5, 5) &&
                      !PtInRegion(rGet, 25, 25) &&
                      exclRet != ERROR &&
                      andRet != ERROR &&
                      PtInRegion(rAnd, 15, 15) &&
                      !PtInRegion(rAnd, 5, 5) &&
                      !PtInRegion(rAnd, 23, 23) &&
                      orRet != ERROR &&
                      PtInRegion(rOr, 5, 5) &&
                      PtInRegion(rOr, 25, 25) &&
                      !PtInRegion(rOr, 25, 5));
            }
            /* Deselect the clip region before deleting any region objects. */
            SelectClipRgn(dc, NULL);
        }
        ea = GetLastError();
        wsprintfW(g_outText, L"sel=%d;get=%d;excl=%d;and=%d;or=%d",
                  selRet, getRet, exclRet, andRet, orRet);
        EmitCase("gdi.clip_rgn_ops", PROBE_GROUP, ok,
                 (long long)ok, eb, ea, g_outText, NULL,
                 NULL, "ignore", NULL);
        if (rOr != NULL)
            DeleteObject(rOr);
        if (rAnd != NULL)
            DeleteObject(rAnd);
        if (rGet != NULL)
            DeleteObject(rGet);
        if (r2 != NULL)
            DeleteObject(r2);
        if (r1 != NULL)
            DeleteObject(r1);
        GdiDrawReleaseDib(dc, hbmp, old);
    }

    /* 8. SetRect/SetRectEmpty/IsRectEmpty/EqualRect/PtInRect semantics. */
    {
        int ok = 0;
        int setA = 0;
        int setB = 0;
        int equalSame = 0;
        int emptyA = 0;
        int emptyB = 0;
        int eqDiff = 0;
        int inTopLeft = 0;
        int inBottomRight = 0;
        int inRightExclusive = 0;
        int inBottomExclusive = 0;
        int inLeftOutside = 0;
        POINT pt;

        eb = BeginSentinelError();
        setA = SetRect(&g_gdiRcA, 10, 20, 30, 40);
        setB = SetRect(&g_gdiRcB, 10, 20, 30, 40);
        equalSame = EqualRect(&g_gdiRcA, &g_gdiRcB);
        emptyA = IsRectEmpty(&g_gdiRcA);
        (void)SetRectEmpty(&g_gdiRcB);
        emptyB = IsRectEmpty(&g_gdiRcB);
        eqDiff = EqualRect(&g_gdiRcA, &g_gdiRcB);

        pt.x = 10;
        pt.y = 20;
        inTopLeft = PtInRect(&g_gdiRcA, pt);
        pt.x = 29;
        pt.y = 39;
        inBottomRight = PtInRect(&g_gdiRcA, pt);
        pt.x = 30;
        pt.y = 20;
        inRightExclusive = PtInRect(&g_gdiRcA, pt);
        pt.x = 10;
        pt.y = 40;
        inBottomExclusive = PtInRect(&g_gdiRcA, pt);
        pt.x = 9;
        pt.y = 20;
        inLeftOutside = PtInRect(&g_gdiRcA, pt);

        ok = (setA && setB && equalSame && !emptyA && emptyB && !eqDiff &&
              inTopLeft && inBottomRight &&
              !inRightExclusive && !inBottomExclusive && !inLeftOutside);
        ea = GetLastError();
        EmitCase("gdi.rect_basic_helpers", PROBE_GROUP, ok,
                 (long long)ok, eb, ea, NULL, NULL,
                 NULL, "ignore", NULL);
    }

    /* 9. OffsetRect/InflateRect/IntersectRect/UnionRect semantics. */
    {
        int ok = 0;
        int offsetOk = 0;
        int inflateOk = 0;
        int intersectOverlap = 0;
        int intersectDisjoint = 0;
        int unionOk = 0;

        eb = BeginSentinelError();
        SetRect(&g_gdiRcA, 10, 10, 30, 30);
        offsetOk = OffsetRect(&g_gdiRcA, 5, -3);
        offsetOk = (offsetOk &&
                    g_gdiRcA.left == 15 && g_gdiRcA.top == 7 &&
                    g_gdiRcA.right == 35 && g_gdiRcA.bottom == 27);
        inflateOk = InflateRect(&g_gdiRcA, 2, 4);
        inflateOk = (inflateOk &&
                     g_gdiRcA.left == 13 && g_gdiRcA.top == 3 &&
                     g_gdiRcA.right == 37 && g_gdiRcA.bottom == 31);

        SetRect(&g_gdiRcB, 0, 0, 20, 20);
        SetRect(&g_gdiRcC, 10, 10, 40, 40);
        intersectOverlap = IntersectRect(&g_gdiRcD, &g_gdiRcB, &g_gdiRcC);
        intersectOverlap = (intersectOverlap &&
                            g_gdiRcD.left == 10 && g_gdiRcD.top == 10 &&
                            g_gdiRcD.right == 20 && g_gdiRcD.bottom == 20);

        SetRect(&g_gdiRcC, 100, 100, 140, 140);
        intersectDisjoint = IntersectRect(&g_gdiRcD, &g_gdiRcB, &g_gdiRcC);
        intersectDisjoint = (!intersectDisjoint && IsRectEmpty(&g_gdiRcD));

        unionOk = UnionRect(&g_gdiRcD, &g_gdiRcB, &g_gdiRcC);
        unionOk = (unionOk &&
                   g_gdiRcD.left == 0 && g_gdiRcD.top == 0 &&
                   g_gdiRcD.right == 140 && g_gdiRcD.bottom == 140);

        ok = (offsetOk && inflateOk && intersectOverlap &&
              intersectDisjoint && unionOk);
        ea = GetLastError();
        EmitCase("gdi.rect_transform_helpers", PROBE_GROUP, ok,
                 (long long)ok, eb, ea, NULL, NULL,
                 NULL, "ignore", NULL);
    }

    /* 10. WM_PAINT delivered through BeginPaint/EndPaint on a real window. */
    {
        WNDCLASSW wc;
        ATOM atom = 0;
        HWND hwnd = NULL;
        int invOk = 0;
        int updOk = 0;
        int ok = 0;

        g_gdiPaintCount = 0;
        g_gdiPaintDcOk = 0;
        SetRectEmpty(&g_gdiPaintRc);

        memset(&wc, 0, sizeof(wc));
        wc.lpfnWndProc = GdiDrawWndProc;
        wc.hInstance = hInst;
        wc.lpszClassName = kPaintClass;

        eb = BeginSentinelError();
        atom = RegisterClassW(&wc);
        if (atom != 0) {
            hwnd = CreateWindowExW(WS_EX_TOPMOST, kPaintClass, L"WceDiffGdiDraw",
                                   WS_POPUP | WS_VISIBLE,
                                   10, 10, 64, 48, NULL, NULL, hInst, NULL);
            if (hwnd != NULL) {
                ShowWindow(hwnd, SW_SHOW);
                invOk = (InvalidateRect(hwnd, NULL, TRUE) != FALSE);
                updOk = (UpdateWindow(hwnd) != FALSE);
                if (g_gdiPaintCount == 0)
                    SendMessageW(hwnd, WM_PAINT, 0, 0);
                ok = (invOk && updOk && g_gdiPaintCount > 0 && g_gdiPaintDcOk);
            }
        }
        ea = GetLastError();
        wsprintfW(g_outText, L"paints=%d;rc=%d,%d,%d,%d",
                  g_gdiPaintCount,
                  (int)g_gdiPaintRc.left, (int)g_gdiPaintRc.top,
                  (int)g_gdiPaintRc.right, (int)g_gdiPaintRc.bottom);
        EmitCase("gdi.begin_end_paint", PROBE_GROUP, ok,
                 (long long)ok, eb, ea, g_outText, NULL,
                 NULL, "ignore", "ignore");
        if (hwnd != NULL)
            DestroyWindow(hwnd);
        if (atom != 0)
            UnregisterClassW(kPaintClass, hInst);
    }
}
