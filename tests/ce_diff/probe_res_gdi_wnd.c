/*
 * Differential probes: guest resources, GDI font metrics, and window
 * lifecycle / geometry / dialog / system-metric behavior.
 */

#include "probe_common.h"

#define PROBE_GROUP "res_gdi_wnd"

static const WCHAR kLifeClass[] = L"WceDiffWnd2";
static const WCHAR kRectClass[] = L"WceDiffWndRect";

/*
 * Dialog template: 9-WORD DLGTEMPLATE + the mandatory menu/class/title
 * WORD triple.  The empty title WORD must be present or the dialog manager
 * reads past the end of the template.
 */
typedef struct ProbeDlgTemplate {
    DLGTEMPLATE tmpl;
    WORD menu;
    WORD cls;
    WORD title;
} ProbeDlgTemplate;

static const ProbeDlgTemplate kModalDlg __attribute__((aligned(4))) = {
    { DS_MODALFRAME | WS_POPUP | WS_CAPTION, 0, 0, 0, 0, 100, 60 },
    0, 0, 0
};

static const ProbeDlgTemplate kModelessDlg __attribute__((aligned(4))) = {
    { DS_MODALFRAME | WS_POPUP | WS_CAPTION, 0x80000000u, 0, 0, 0, 100, 60 },
    0, 0, 0
};

static INT_PTR CALLBACK ProbeModalDlgProc(HWND hDlg, UINT msg, WPARAM wParam, LPARAM lParam)
{
    (void)wParam;
    if (msg == WM_INITDIALOG) {
        EndDialog(hDlg, lParam == (LPARAM)0x1234 ? 77 : 0);
        return TRUE;
    }
    return FALSE;
}

static INT_PTR CALLBACK ProbeModelessDlgProc(HWND hDlg, UINT msg, WPARAM wParam, LPARAM lParam)
{
    (void)hDlg;
    (void)msg;
    (void)wParam;
    (void)lParam;
    return FALSE;
}

void RunResGdiWndTests(HINSTANCE hInst)
{
    DWORD eb, ea;

    /* 1. Load the guest RT_MENU resource (File -> Exit). */
    eb = BeginSentinelError();
    HMENU hm = LoadMenuW(hInst, MAKEINTRESOURCEW(301));
    int menuOk = (hm != NULL && GetSubMenu(hm, 0) != NULL);
    ea = GetLastError();
    if (hm)
        DestroyMenu(hm);
    EmitCase("res.loadmenu_guest", PROBE_GROUP, menuOk,
             (long long)(UINT_PTR)hm, eb, ea, NULL, NULL,
             "bool_nonzero", "ignore", NULL);

    /* 2. Load the guest RT_BITMAP resource through LoadImageW. */
    eb = BeginSentinelError();
    HBITMAP hb = (HBITMAP)LoadImageW(hInst, MAKEINTRESOURCEW(201),
                                     IMAGE_BITMAP, 0, 0, 0);
    int bitmapOk = (hb != NULL);
    ea = GetLastError();
    if (hb)
        DeleteObject(hb);
    EmitCase("res.loadimage_bitmap_guest", PROBE_GROUP, bitmapOk,
             (long long)(UINT_PTR)hb, eb, ea, NULL, NULL,
             "bool_nonzero", "ignore", NULL);

    /* 3. Missing bitmap resource. */
    eb = BeginSentinelError();
    HANDLE hMiss = LoadImageW(hInst, MAKEINTRESOURCEW(999),
                              IMAGE_BITMAP, 0, 0, 0);
    ea = GetLastError();
    EmitCase("res.loadimage_missing", PROBE_GROUP, hMiss == NULL,
             (long long)(UINT_PTR)hMiss, eb, ea, NULL, NULL,
             NULL, NULL, NULL);

    /* 4. Runtime menu creation and item lookup via EnableMenuItem. */
    eb = BeginSentinelError();
    HMENU hmNew = CreateMenu();
    int enableOk = 0;
    if (hmNew) {
        AppendMenuW(hmNew, MF_STRING, 1001, L"Item1");
        int enableRes = EnableMenuItem(hmNew, 1001,
                                       MF_BYCOMMAND | MF_GRAYED);
        enableOk = (enableRes != -1);
    }
    ea = GetLastError();
    if (hmNew)
        DestroyMenu(hmNew);
    EmitCase("res.createmenu_append", PROBE_GROUP, enableOk,
             (long long)enableOk, eb, ea, NULL, NULL,
             NULL, "ignore", NULL);

    /* 5. Font creation, LOGFONT readback, and text metrics on a memory DC. */
    LOGFONTW lf;
    memset(&lf, 0, sizeof(lf));
    lf.lfHeight = -14;
    wcscpy(lf.lfFaceName, L"Tahoma");

    eb = BeginSentinelError();
    HFONT hf = CreateFontIndirectW(&lf);
    int fontOk = 0;
    if (hf) {
        LOGFONTW lf2;
        TEXTMETRICW tm;
        BOOL gotTm = FALSE;
        memset(&lf2, 0, sizeof(lf2));
        memset(&tm, 0, sizeof(tm));
        GetObjectW(hf, (int)sizeof(lf2), &lf2);
        HDC dc = CreateCompatibleDC(NULL);
        if (dc) {
            HGDIOBJ old = SelectObject(dc, hf);
            gotTm = GetTextMetricsW(dc, &tm);
            SelectObject(dc, old);
            DeleteDC(dc);
        }
        fontOk = (lf2.lfHeight == -14 && gotTm && tm.tmHeight > 0);
    }
    ea = GetLastError();
    if (hf)
        DeleteObject(hf);
    EmitCase("gdi.createfont_getobject_tm", PROBE_GROUP, fontOk,
             (long long)fontOk, eb, ea, NULL, NULL,
             NULL, "ignore", NULL);

    /* 6. IsWindow lifecycle for a temporary registered window class. */
    WNDCLASSW wcLife;
    memset(&wcLife, 0, sizeof(wcLife));
    wcLife.lpfnWndProc = DefWindowProcW;
    wcLife.hInstance = hInst;
    wcLife.lpszClassName = kLifeClass;

    eb = BeginSentinelError();
    int lifeOk = 0;
    ATOM atomLife = RegisterClassW(&wcLife);
    if (atomLife) {
        lifeOk = (IsWindow(NULL) == 0);
        HWND hwnd = CreateWindowExW(0, kLifeClass, L"WceDiffWnd2",
                                    WS_POPUP, 10, 10, 80, 60,
                                    NULL, NULL, hInst, NULL);
        if (hwnd) {
            lifeOk = lifeOk && (IsWindow(hwnd) == 1);
            DestroyWindow(hwnd);
            lifeOk = lifeOk && (IsWindow(hwnd) == 0);
        } else {
            lifeOk = 0;
        }
        UnregisterClassW(kLifeClass, hInst);
    }
    ea = GetLastError();
    EmitCase("wnd.iswindow_lifecycle", PROBE_GROUP, lifeOk,
             (long long)lifeOk, eb, ea, NULL, NULL,
             NULL, "ignore", NULL);

    /* 7. Window/client rectangles and client<->screen coordinate mapping. */
    WNDCLASSW wcRect;
    memset(&wcRect, 0, sizeof(wcRect));
    wcRect.lpfnWndProc = DefWindowProcW;
    wcRect.hInstance = hInst;
    wcRect.lpszClassName = kRectClass;

    eb = BeginSentinelError();
    int rectOk = 0;
    ATOM atomRect = RegisterClassW(&wcRect);
    if (atomRect) {
        HWND hwnd = CreateWindowExW(0, kRectClass, L"WceDiffWndRect",
                                    WS_POPUP, 20, 30, 120, 100,
                                    NULL, NULL, hInst, NULL);
        if (hwnd) {
            RECT wr, cr;
            memset(&wr, 0, sizeof(wr));
            memset(&cr, 0, sizeof(cr));
            BOOL gotWr = GetWindowRect(hwnd, &wr);
            BOOL gotCr = GetClientRect(hwnd, &cr);

            POINT pt;
            pt.x = 0;
            pt.y = 0;
            BOOL toScreen = ClientToScreen(hwnd, &pt);
            BOOL backClient = ScreenToClient(hwnd, &pt);

            POINT ptMap;
            ptMap.x = 0;
            ptMap.y = 0;
            BOOL mapOk = (MapWindowPoints(hwnd, HWND_DESKTOP, &ptMap, 1) != 0);

            POINT ptExpected;
            ptExpected.x = 0;
            ptExpected.y = 0;
            BOOL expectedOk = ClientToScreen(hwnd, &ptExpected);

            rectOk = (gotWr && gotCr &&
                      (wr.right - wr.left > 0) && (wr.bottom - wr.top > 0) &&
                      (cr.right - cr.left > 0) && (cr.bottom - cr.top > 0) &&
                      toScreen && backClient && pt.x == 0 && pt.y == 0 &&
                      mapOk && expectedOk &&
                      ptMap.x == ptExpected.x && ptMap.y == ptExpected.y);
            DestroyWindow(hwnd);
        }
        UnregisterClassW(kRectClass, hInst);
    }
    ea = GetLastError();
    EmitCase("wnd.rect_and_coord_map", PROBE_GROUP, rectOk,
             (long long)rectOk, eb, ea, NULL, NULL,
             NULL, "ignore", NULL);

    /* 8. Modal dialog created from an in-memory template. */
    eb = BeginSentinelError();
    INT_PTR dlgRet = DialogBoxIndirectParamW(hInst, &kModalDlg.tmpl, NULL,
                                             ProbeModalDlgProc,
                                             (LPARAM)0x1234);
    ea = GetLastError();
    EmitCase("wnd.dialogbox_indirect", PROBE_GROUP, dlgRet == 77,
             (long long)dlgRet, eb, ea, NULL, NULL,
             NULL, "ignore", NULL);

    /* 9. Modeless dialog preserves the WinCE-only extended style bit. */
    eb = BeginSentinelError();
    HWND hDlgModeless = CreateDialogIndirectParamW(hInst, &kModelessDlg.tmpl,
                                                   NULL, ProbeModelessDlgProc, 0);
    LONG exStyle = hDlgModeless ? GetWindowLongW(hDlgModeless, GWL_EXSTYLE) : 0;
    int exOk = (hDlgModeless != NULL &&
                ((DWORD)exStyle & 0x80000000u) == 0x80000000u);
    ea = GetLastError();
    if (hDlgModeless)
        DestroyWindow(hDlgModeless);
    EmitCase("wnd.createdialog_indirect_exstyle", PROBE_GROUP, exOk,
             (long long)exOk, eb, ea, NULL, NULL,
             NULL, "ignore", NULL);

    /* 10. Basic system metrics. */
    eb = BeginSentinelError();
    int cxScreen = GetSystemMetrics(SM_CXSCREEN);
    int cyScreen = GetSystemMetrics(SM_CYSCREEN);
    int cxIcon = GetSystemMetrics(SM_CXICON);
    int cyIcon = GetSystemMetrics(SM_CYICON);
    int cxVScroll = GetSystemMetrics(SM_CXVSCROLL);
    int metricsOk = (cxScreen > 0 && cyScreen > 0 &&
                     cxIcon > 0 && cyIcon > 0 && cxVScroll > 0);
    ea = GetLastError();
    wsprintfW(g_outText, L"screen=%dx%d;icon=%dx%d;vscroll=%d",
              cxScreen, cyScreen, cxIcon, cyIcon, cxVScroll);
    EmitCase("wnd.getsystemmetrics_basic", PROBE_GROUP, metricsOk,
             (long long)metricsOk, eb, ea, g_outText, NULL,
             NULL, "ignore", "ignore");
}
