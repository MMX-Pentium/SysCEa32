// WinCE CommandBar_* / CommandBands_* implementation for the commctrl.dll
// shim, built on Desktop Win32 ToolbarWindow32 / RebarWindow32 + SetMenu.

#include "commctrl_internal.h"

#include <limits.h>
#include <stdint.h>
#include <stdio.h>

// Failure-only diagnostics for CommandBar setup. Preserves GetLastError,
// reports at most the first 32 failures, and emits each entry in a single
// OutputDebugStringW call so lines cannot interleave.
static volatile LONG g_wceCmdBarFailureLogCount = 0;

#define LogCmdBarFailure(...) \
    do { \
        if (::InterlockedIncrement(&g_wceCmdBarFailureLogCount) <= 32) { \
            const DWORD wceCmdBarSavedError_ = ::GetLastError(); \
            WCHAR wceCmdBarMessage_[416]; \
            const WCHAR wceCmdBarPrefix_[] = L"[WCE-CMDBAR] "; \
            const size_t wceCmdBarPrefixLen_ = _countof(wceCmdBarPrefix_) - 1; \
            memcpy(wceCmdBarMessage_, wceCmdBarPrefix_, sizeof(wceCmdBarPrefix_)); \
            _snwprintf_s(wceCmdBarMessage_ + wceCmdBarPrefixLen_, \
                         _countof(wceCmdBarMessage_) - wceCmdBarPrefixLen_ - 1, \
                         _TRUNCATE, __VA_ARGS__); \
            wceCmdBarMessage_[_countof(wceCmdBarMessage_) - 2] = L'\0'; \
            size_t wceCmdBarLen_ = wcslen(wceCmdBarMessage_); \
            wceCmdBarMessage_[wceCmdBarLen_] = L'\n'; \
            wceCmdBarMessage_[wceCmdBarLen_ + 1] = L'\0'; \
            ::OutputDebugStringW(wceCmdBarMessage_); \
            ::SetLastError(wceCmdBarSavedError_); \
        } \
    } while (0)

// A control inserted into the command bar (combo box via
// CommandBar_InsertComboBox, arbitrary control via
// CommandBar_InsertControl). On WinCE such a control occupies an item
// slot in the bar at the requested iButton index; on the desktop
// ToolbarWindow32 backing store we reserve that slot with a separator
// button whose width is the control width and whose dwData carries the
// item token, then keep the child control positioned over the slot.
struct WceCommandBarItem
{
    HWND hwnd;
    DWORD_PTR token;
    int width;
    int height;
    int ctrlId;
    WCHAR className[64];
    BOOL isCombo;
};

struct WceCommandBarState
{
    HWND hwndParent;
    HMENU hMenu;
    WNDPROC origProc;
    BOOL hasButtons;
    BOOL hasMenubar;
    BOOL shown;
    BOOL showCalled;
    int menuIndex;
    // TRUE when the menu was inserted with the WinCE append-to-end
    // sentinel (0xFFFF); CommandBar_GetMenu then accepts both the
    // normalized slot and the caller's TB_BUTTONCOUNT-based guesses.
    BOOL menuAppended;
    DWORD adornmentFlags;
    HWND hwndHelp;
    HWND hwndOk;
    int internalButtonOp;
    WceCommandBarItem* items;
    int itemCount;
    int itemCap;
    DWORD_PTR nextItemToken;
    BOOL inLayout;
    // Bitmaps added by handle via TB_ADDBITMAP: desktop comctl32 keeps
    // referencing the handle, so they must stay alive until the toolbar
    // is destroyed (deleting right after the add blanks the icons).
    HBITMAP* bitmaps;
    int bitmapCount;
    int bitmapCap;
};

static const WCHAR kPropName[] = L"WCE_CMDBAR_STATE";

static WceCommandBarState* GetCmdBarState(HWND hwndCB)
{
    if (!hwndCB)
        return NULL;
    return reinterpret_cast<WceCommandBarState*>(GetPropW(hwndCB, kPropName));
}

static LRESULT CALLBACK CommandBarSubclassProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam);
static void LayoutCommandBarItems(HWND hwndCB);

static BOOL IsToolbarOrCommandBarClass(const WCHAR* className)
{
    if (!className || !className[0])
        return FALSE;
    // MFC for WinCE superclasses system controls without WH_CBT by prepending
    // "WCE_" (e.g. "WCE_ToolbarWindow32" in FoxitReader.exe's CCeCommandBar).
    static const WCHAR kToolbar[] = TOOLBARCLASSNAMEW;
    const size_t tbLen = (sizeof(kToolbar) / sizeof(kToolbar[0])) - 1;
    const size_t len = wcslen(className);
    if (len >= tbLen && _wcsicmp(className + (len - tbLen), kToolbar) == 0)
        return TRUE;
    return _wcsicmp(className, L"CommandBar") == 0 ||
           _wcsicmp(className, L"WCE_CommandBar") == 0;
}

static WceCommandBarState* EnsureCmdBarState(HWND hwndCB)
{
    if (!hwndCB || !IsWindow(hwndCB))
        return NULL;
    WceCommandBarState* st = GetCmdBarState(hwndCB);
    if (st)
        return st;
    WCHAR className[64] = { };
    if (!GetClassNameW(hwndCB, className, 64) ||
        !IsToolbarOrCommandBarClass(className))
        return NULL;
    st = static_cast<WceCommandBarState*>(calloc(1, sizeof(WceCommandBarState)));
    if (!st)
        return NULL;
    st->hwndParent = GetParent(hwndCB);
    st->menuIndex = -1;
    st->nextItemToken = 1;
    if (!SetPropW(hwndCB, kPropName, reinterpret_cast<HANDLE>(st)))
    {
        free(st);
        return NULL;
    }
    st->origProc = reinterpret_cast<WNDPROC>(
        SetWindowLongPtrW(hwndCB, GWLP_WNDPROC, reinterpret_cast<LONG_PTR>(CommandBarSubclassProc)));
    if (!st->origProc)
        st->origProc = DefWindowProcW;
    return st;
}

static int CommandBarButtonCount(HWND hwndCB)
{
    LRESULT count = SendMessageW(hwndCB, TB_BUTTONCOUNT, 0, 0);
    return count > 0 ? static_cast<int>(count) : 0;
}

static int FindPlaceholderIndex(HWND hwndCB, DWORD_PTR token)
{
    int count = CommandBarButtonCount(hwndCB);
    for (int i = 0; i < count; ++i)
    {
        TBBUTTON btn = { };
        if (!SendMessageW(hwndCB, TB_GETBUTTON, static_cast<WPARAM>(i), reinterpret_cast<LPARAM>(&btn)))
            continue;
        if ((btn.fsStyle & BTNS_SEP) && btn.idCommand == -1 && btn.dwData == token)
            return i;
    }
    return -1;
}

// CE item indexes include the menu bar slot, but the menu is rendered
// as the parent's native menu and has no toolbar button. Translate
// between the CE index space and the ToolbarWindow32 index space.
static int CeIndexToToolbarIndex(WceCommandBarState* st, int ceIndex)
{
    if (st && st->hasMenubar && ceIndex > st->menuIndex)
        return ceIndex - 1;
    return ceIndex;
}

static int ToolbarIndexToCeIndex(WceCommandBarState* st, int toolbarIndex)
{
    if (st && st->hasMenubar && toolbarIndex >= st->menuIndex)
        return toolbarIndex + 1;
    return toolbarIndex;
}

static DWORD_PTR NextItemToken(WceCommandBarState* st)
{
    // Pointer-derived token: an app separator with a small dwData value
    // cannot collide with a placeholder slot.
    return (reinterpret_cast<DWORD_PTR>(st) & ~static_cast<DWORD_PTR>(0xFFFF)) |
           (0xC000 + (st->nextItemToken++ & 0x3FFF));
}

static BOOL InsertPlaceholder(HWND hwndCB, WceCommandBarState* st, WORD iButton,
                              int width, DWORD_PTR token)
{
    int count = CommandBarButtonCount(hwndCB);
    int index = CeIndexToToolbarIndex(st, iButton);
    if (index > count)
        index = count; // beyond the last item: append
    if (index < 0)
        index = 0;
    TBBUTTON btn = { };
    btn.iBitmap = width;
    btn.idCommand = -1; // reserved for the command bar's own use
    btn.fsState = TBSTATE_ENABLED;
    btn.fsStyle = BTNS_SEP;
    btn.dwData = token;
    ++st->internalButtonOp;
    LRESULT ok = SendMessageW(hwndCB, TB_INSERTBUTTONW, static_cast<WPARAM>(index),
                              reinterpret_cast<LPARAM>(&btn));
    --st->internalButtonOp;
    if (!ok)
        return FALSE;
    // Inserting at or before the menu slot shifts the menu right by
    // one CE item. Judge by the pre-insert CE index: converting the
    // toolbar index back would report menuIndex + 1 for an insert
    // exactly at the menu slot and the shift would be missed. A menu
    // index beyond the current item count is still pending at the
    // end, so inserts before it do not shift it.
    if (st->hasMenubar && st->menuIndex <= count && iButton <= st->menuIndex)
        ++st->menuIndex;
    return TRUE;
}

static void DeletePlaceholder(HWND hwndCB, WceCommandBarState* st, DWORD_PTR token)
{
    int index = FindPlaceholderIndex(hwndCB, token);
    if (index < 0)
        return;
    int count = CommandBarButtonCount(hwndCB);
    ++st->internalButtonOp;
    SendMessageW(hwndCB, TB_DELETEBUTTON, static_cast<WPARAM>(index), 0);
    --st->internalButtonOp;
    if (st->hasMenubar && st->menuIndex <= count &&
        ToolbarIndexToCeIndex(st, index) < st->menuIndex)
        --st->menuIndex;
}

static BOOL RegisterCommandBarItem(WceCommandBarState* st, HWND hwnd, DWORD_PTR token,
                                   int width, int height, BOOL isCombo)
{
    if (st->itemCount == st->itemCap)
    {
        int cap = st->itemCap ? st->itemCap * 2 : 4;
        WceCommandBarItem* grown = static_cast<WceCommandBarItem*>(
            realloc(st->items, cap * sizeof(WceCommandBarItem)));
        if (!grown)
            return FALSE;
        st->items = grown;
        st->itemCap = cap;
    }
    WceCommandBarItem* item = &st->items[st->itemCount++];
    item->hwnd = hwnd;
    item->token = token;
    item->width = width;
    item->height = height;
    item->ctrlId = GetDlgCtrlID(hwnd);
    item->className[0] = L'\0';
    GetClassNameW(hwnd, item->className, 64);
    item->isCombo = isCombo;
    return TRUE;
}

static BOOL CommandBarItemIsAlive(HWND hwndCB, const WceCommandBarItem* item)
{
    if (!item->hwnd || !IsWindow(item->hwnd) || GetParent(item->hwnd) != hwndCB)
        return FALSE;
    if (GetDlgCtrlID(item->hwnd) != item->ctrlId)
        return FALSE;
    WCHAR className[64] = { };
    return GetClassNameW(item->hwnd, className, 64) &&
           lstrcmpW(className, item->className) == 0;
}

static void RemoveCommandBarItemAt(HWND hwndCB, WceCommandBarState* st, int index,
                                   BOOL deletePlaceholder)
{
    DWORD_PTR token = st->items[index].token;
    for (int j = index + 1; j < st->itemCount; ++j)
        st->items[j - 1] = st->items[j];
    --st->itemCount;
    if (deletePlaceholder)
        DeletePlaceholder(hwndCB, st, token);
}

// Drop items whose control was destroyed, reparented away, or whose
// placeholder slot was deleted externally, so layout never moves an
// unrelated (possibly HWND-reused) window.
static void PruneCommandBarItems(HWND hwndCB, WceCommandBarState* st)
{
    for (int i = st->itemCount - 1; i >= 0; --i)
    {
        WceCommandBarItem item = st->items[i];
        BOOL alive = CommandBarItemIsAlive(hwndCB, &item);
        BOOL hasSlot = FindPlaceholderIndex(hwndCB, item.token) >= 0;
        if (alive && hasSlot)
            continue;
        if (alive && !hasSlot)
            ShowWindow(item.hwnd, SW_HIDE);
        RemoveCommandBarItemAt(hwndCB, st, i, hasSlot);
    }
    if (st->itemCount == 0 && CommandBarButtonCount(hwndCB) == 0)
        st->hasButtons = FALSE;
}

static void LayoutCommandBarItems(HWND hwndCB)
{
    WceCommandBarState* st = GetCmdBarState(hwndCB);
    if (!st || st->inLayout || !IsWindow(hwndCB))
        return;
    if (st->itemCount == 0 && !st->hwndHelp && !st->hwndOk)
        return;
    st->inLayout = TRUE;
    PruneCommandBarItems(hwndCB, st);

    RECT rcClient = { };
    GetClientRect(hwndCB, &rcClient);
    LRESULT buttonSize = SendMessageW(hwndCB, TB_GETBUTTONSIZE, 0, 0);
    int toolbarHeight = rcClient.bottom - rcClient.top;
    int buttonHeight = HIWORD(static_cast<DWORD>(buttonSize));
    if (buttonHeight > toolbarHeight)
        toolbarHeight = buttonHeight;
    int clientWidth = rcClient.right - rcClient.left;

    // Snapshot: MoveWindow delivers messages synchronously, and a
    // control could destroy the command bar (freeing st) while handling
    // them. Never touch st after a MoveWindow without revalidating it.
    int count = st->itemCount;
    WceCommandBarItem stackSnapshot[16];
    WceCommandBarItem* heapSnapshot = NULL;
    WceCommandBarItem* snapshot = NULL;
    if (count > 0)
    {
        if (count <= 16)
        {
            snapshot = stackSnapshot;
        }
        else
        {
            heapSnapshot = static_cast<WceCommandBarItem*>(malloc(count * sizeof(WceCommandBarItem)));
            if (!heapSnapshot)
            {
                st->inLayout = FALSE;
                return;
            }
            snapshot = heapSnapshot;
        }
    }
    for (int i = 0; i < count; ++i)
        snapshot[i] = st->items[i];
    HWND hwndHelp = st->hwndHelp;
    HWND hwndOk = st->hwndOk;

    for (int i = 0; i < count; ++i)
    {
        WceCommandBarItem* item = &snapshot[i];
        if (!CommandBarItemIsAlive(hwndCB, item))
            continue;
        int index = FindPlaceholderIndex(hwndCB, item->token);
        if (index < 0)
            continue;
        RECT rcItem = { };
        if (!SendMessageW(hwndCB, TB_GETITEMRECT, static_cast<WPARAM>(index),
                          reinterpret_cast<LPARAM>(&rcItem)))
            continue;
        int height = item->height;
        int y = rcItem.top;
        if (item->isCombo)
        {
            // The combo window height is its drop-down list height;
            // keep at least the requested height so the list is not
            // truncated to the bar height.
            if (height < toolbarHeight)
                height = toolbarHeight;
            y = 0;
        }
        else if (toolbarHeight > height)
        {
            y = (toolbarHeight - height) / 2;
        }
        MoveWindow(item->hwnd, rcItem.left, y, item->width, height, TRUE);
        if (!IsWindow(hwndCB) || GetCmdBarState(hwndCB) != st)
        {
            free(heapSnapshot);
            return;
        }
    }
    free(heapSnapshot);

    int adornmentHeight = toolbarHeight > 0 ? toolbarHeight : 24;
    int right = clientWidth;
    if (hwndOk && IsWindow(hwndOk) && GetParent(hwndOk) == hwndCB)
    {
        right -= 40;
        MoveWindow(hwndOk, right, 0, 40, adornmentHeight, TRUE);
        if (!IsWindow(hwndCB) || GetCmdBarState(hwndCB) != st)
            return;
    }
    if (hwndHelp && IsWindow(hwndHelp) && GetParent(hwndHelp) == hwndCB)
    {
        right -= 28;
        MoveWindow(hwndHelp, right, 0, 28, adornmentHeight, TRUE);
        if (!IsWindow(hwndCB) || GetCmdBarState(hwndCB) != st)
            return;
    }
    st->inLayout = FALSE;
}

static LRESULT CALLBACK CommandBarSubclassProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam)
{
    WceCommandBarState* st = GetCmdBarState(hwnd);
    WNDPROC orig = st ? st->origProc : DefWindowProcW;

    if (msg == TB_ADDTOOLTIPS_WCE)
    {
        // WinCE CommandBar_AddToolTips (WM_USER + 81). Desktop ToolbarWindow32 treats
        // WM_USER + 81 as TB_INSERTMARKHITTEST and returns 0, which causes WinCE apps
        // such as calc.exe to abort CommandBar initialization.
        return TRUE;
    }

    if (msg == WM_COMMAND && st && lParam && HIWORD(wParam) == BN_CLICKED)
    {
        HWND hwndParent = st->hwndParent ? st->hwndParent : GetParent(hwnd);
        if (reinterpret_cast<HWND>(lParam) == st->hwndOk && hwndParent)
        {
            PostMessageW(hwndParent, WM_COMMAND, IDOK, 0);
            return 0;
        }
        if (reinterpret_cast<HWND>(lParam) == st->hwndHelp && hwndParent)
        {
            // WM_HELP carries an LPHELPINFO; sending NULL would crash
            // apps that dereference it. Send synchronously so the
            // stack HELPINFO stays valid.
            HELPINFO hi = { };
            hi.cbSize = sizeof(HELPINFO);
            hi.iContextType = HELPINFO_WINDOW;
            hi.iCtrlId = GetDlgCtrlID(st->hwndHelp);
            hi.hItemHandle = st->hwndHelp;
            hi.dwContextId = 0;
            GetCursorPos(&hi.MousePos);
            SendMessageW(hwndParent, WM_HELP, 0, reinterpret_cast<LPARAM>(&hi));
            return 0;
        }
    }


    BOOL layoutAfter = (msg == WM_SIZE || msg == WM_WINDOWPOSCHANGED ||
                        msg == TB_ADDBUTTONSW || msg == TB_ADDBUTTONSA ||
                        msg == TB_INSERTBUTTONW || msg == TB_INSERTBUTTONA ||
                        msg == TB_DELETEBUTTON || msg == TB_MOVEBUTTON ||
                        msg == TB_SETBUTTONSIZE || msg == TB_AUTOSIZE ||
                        msg == TB_SETBUTTONINFOW || msg == TB_SETBUTTONINFOA ||
                        msg == TB_SETBUTTONWIDTH || msg == TB_SETPADDING ||
                        msg == TB_SETMETRICS || msg == TB_SETIMAGELIST);
    if (layoutAfter && msg != WM_NCDESTROY)
    {
        const BOOL needOldCount =
            st && st->internalButtonOp == 0 && st->hasMenubar &&
            (msg == TB_INSERTBUTTONW || msg == TB_INSERTBUTTONA ||
             msg == TB_DELETEBUTTON || msg == TB_MOVEBUTTON);
        int oldCount = needOldCount ? CommandBarButtonCount(hwnd) : 0;
        LRESULT result = CallWindowProcW(orig, hwnd, msg, wParam, lParam);
        if (result && st)
        {
            if (msg == TB_ADDBUTTONSW || msg == TB_INSERTBUTTONW ||
                msg == TB_ADDBUTTONSA || msg == TB_INSERTBUTTONA)
                st->hasButtons = TRUE;
            // Keep the recorded menu index in sync with external
            // button changes, but only for operations that actually
            // succeeded and whose indexes are in range (wParam == -1
            // means append for TB_INSERTBUTTON and failure for
            // TB_DELETEBUTTON; neither shifts the menu).
            if (needOldCount && st->menuIndex <= oldCount)
            {
                int idx = static_cast<int>(wParam);
                if ((msg == TB_INSERTBUTTONW || msg == TB_INSERTBUTTONA) &&
                    idx >= 0 && idx <= oldCount && idx < st->menuIndex)
                    ++st->menuIndex;
                else if (msg == TB_DELETEBUTTON &&
                         idx >= 0 && idx < oldCount && idx < st->menuIndex)
                    --st->menuIndex;
                else if (msg == TB_MOVEBUTTON)
                {
                    int from = idx;
                    int to = static_cast<int>(lParam);
                    if (from >= 0 && from < oldCount && to >= 0 && to < oldCount)
                    {
                        if (from < st->menuIndex && to >= st->menuIndex)
                            --st->menuIndex;
                        else if (from >= st->menuIndex && to < st->menuIndex)
                            ++st->menuIndex;
                    }
                }
            }
        }
        LayoutCommandBarItems(hwnd);
        return result;
    }

    if (msg == WM_NCDESTROY)
    {
        if (st)
        {
            RemovePropW(hwnd, kPropName);
            SetWindowLongPtrW(hwnd, GWLP_WNDPROC, reinterpret_cast<LONG_PTR>(orig));
        }
        LRESULT result = CallWindowProcW(orig, hwnd, msg, wParam, lParam);
        if (st)
        {
            // Delete after comctl32's own destroy handling has run.
            for (int i = 0; i < st->bitmapCount; ++i)
                DeleteObject(st->bitmaps[i]);
            free(st->bitmaps);
            free(st->items);
            free(st);
        }
        return result;
    }

    return CallWindowProcW(orig, hwnd, msg, wParam, lParam);
}

// --- CommandBar APIs (@3..@13, @42..@44) ---

extern "C" HWND WINAPI CommandBar_Create_WCE(HINSTANCE hInst, HWND hwndParent, int idCmdBar)
{
    INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_BAR_CLASSES };
    InitCommonControlsEx(&icc);

    HWND hwndCB = CreateWindowExW(
        0,
        TOOLBARCLASSNAMEW,
        NULL,
        // WS_CLIPCHILDREN: inserted controls (e.g. the zoom combo box) are
        // children of the toolbar; without it the toolbar's background
        // erase paints over them, as CE GWES clipping never did.
        WS_CHILD | WS_CLIPCHILDREN | TBSTYLE_FLAT | TBSTYLE_TOOLTIPS | CCS_TOP,
        0, 0, 0, 0,
        hwndParent,
        reinterpret_cast<HMENU>(static_cast<INT_PTR>(idCmdBar)),
        hInst ? hInst : GetModuleHandleW(NULL),
        NULL);
    if (!hwndCB)
        return NULL;

    SendMessageW(hwndCB, TB_BUTTONSTRUCTSIZE, sizeof(TBBUTTON), 0);

    WceCommandBarState* st = EnsureCmdBarState(hwndCB);
    if (st)
        st->hwndParent = hwndParent;

    return hwndCB;
}

extern "C" BOOL WINAPI CommandBar_Show_WCE(HWND hwndCB, BOOL fShow)
{
    if (!hwndCB)
        return FALSE;
    WceCommandBarState* st = GetCmdBarState(hwndCB);
    if (st)
    {
        st->shown = fShow;
        st->showCalled = TRUE;
    }

    if (fShow)
    {
        // Only show the toolbar child window when toolbar buttons were actually added;
        // menu-only command bars (e.g. notepad.exe) use the native desktop menu bar via SetMenu().
        if (!st || st->hasButtons || !st->hasMenubar || st->adornmentFlags != 0)
        {
            ShowWindow(hwndCB, SW_SHOW);
            SendMessageW(hwndCB, TB_AUTOSIZE, 0, 0);
            LayoutCommandBarItems(hwndCB);
        }
        else
        {
            ShowWindow(hwndCB, SW_HIDE);
        }
    }
    else
    {
        ShowWindow(hwndCB, SW_HIDE);
    }
    return TRUE;
}

// Apply the LR_LOADMAP3DCOLORS remapping to a packed-DIB palette.
// RGBQUAD stores red/green/blue in reverse memory order; COLORREF is
// 0x00BBGGRR, so always go through GetRValue/GetGValue/GetBValue.
static void MapCommandBarDib3DColors(RGBQUAD* colors, size_t count)
{
    for (size_t i = 0; i < count; ++i)
    {
        RGBQUAD* c = &colors[i];
        int sysColor = -1;
        if (c->rgbRed == 128 && c->rgbGreen == 128 && c->rgbBlue == 128)
            sysColor = COLOR_3DSHADOW;
        else if (c->rgbRed == 192 && c->rgbGreen == 192 && c->rgbBlue == 192)
            sysColor = COLOR_3DFACE;
        else if (c->rgbRed == 223 && c->rgbGreen == 223 && c->rgbBlue == 223)
            sysColor = COLOR_3DLIGHT;
        if (sysColor < 0)
            continue;
        COLORREF mapped = GetSysColor(sysColor);
        c->rgbRed = GetRValue(mapped);
        c->rgbGreen = GetGValue(mapped);
        c->rgbBlue = GetBValue(mapped);
        c->rgbReserved = 0;
    }
}

// Decode an RT_BITMAP resource payload (packed DIB: header, color
// table, pixel bits; no BITMAPFILEHEADER) into an HBITMAP. Handles both
// BITMAPINFOHEADER and the legacy BITMAPCOREHEADER, including the
// RGBTRIPLE -> RGBQUAD expansion needed by CreateDIBitmap.
static HBITMAP CreateCommandBarBitmapFromDib(const void* pRes, DWORD cbRes)
{
    if (!pRes || cbRes < sizeof(DWORD))
        return NULL;

    DWORD biSize = 0;
    memcpy(&biSize, pRes, sizeof(biSize));
    if (biSize < sizeof(BITMAPCOREHEADER) || biSize > cbRes)
        return NULL;

    const BYTE* pSrc = static_cast<const BYTE*>(pRes);
    const size_t cbSrc = cbRes;
    const BOOL coreHeader = biSize == sizeof(BITMAPCOREHEADER);
    BITMAPINFOHEADER bih = { };
    size_t cbHeader = 0;
    size_t cbColor = 0;
    size_t colorCount = 0;
    size_t cbOutHeader = sizeof(BITMAPINFOHEADER);
    size_t cbOutColor = 0;

    if (coreHeader)
    {
        BITMAPCOREHEADER bch = { };
        memcpy(&bch, pSrc, sizeof(bch));
        if (bch.bcWidth == 0 || bch.bcHeight == 0 || bch.bcBitCount == 0)
            return NULL;
        bih.biSize = sizeof(BITMAPINFOHEADER);
        bih.biWidth = bch.bcWidth;
        bih.biHeight = bch.bcHeight;
        bih.biPlanes = bch.bcPlanes;
        bih.biBitCount = bch.bcBitCount;
        bih.biCompression = BI_RGB;
        cbHeader = sizeof(BITMAPCOREHEADER);
        if (bch.bcBitCount <= 8)
        {
            colorCount = static_cast<size_t>(1) << bch.bcBitCount;
            bih.biClrUsed = static_cast<DWORD>(colorCount);
            cbColor = colorCount * sizeof(RGBTRIPLE);
            cbOutColor = colorCount * sizeof(RGBQUAD);
        }
    }
    else
    {
        if (biSize < sizeof(BITMAPINFOHEADER))
            return NULL;
        memcpy(&bih, pSrc, sizeof(BITMAPINFOHEADER));
        if (bih.biWidth <= 0 || bih.biHeight == 0 || bih.biHeight == INT_MIN ||
            bih.biBitCount == 0)
            return NULL;
        cbHeader = biSize;
        cbOutHeader = biSize;
        if (bih.biCompression == BI_BITFIELDS && biSize < 52)
        {
            // Three DWORD channel masks follow the 40-byte header.
            cbColor = 3 * sizeof(DWORD);
            cbOutColor = cbColor;
        }
        else if (bih.biBitCount <= 8)
        {
            DWORD entries = bih.biClrUsed
                                ? bih.biClrUsed
                                : (1u << bih.biBitCount);
            if (entries > 256)
                return NULL;
            colorCount = entries;
            cbColor = colorCount * sizeof(RGBQUAD);
            cbOutColor = cbColor;
        }
        else if (bih.biCompression == BI_RGB && bih.biClrUsed != 0)
        {
            if (bih.biClrUsed > 256)
                return NULL;
            colorCount = bih.biClrUsed;
            cbColor = colorCount * sizeof(RGBQUAD);
            cbOutColor = cbColor;
        }
    }

    if (cbHeader > cbSrc || cbColor > cbSrc - cbHeader)
        return NULL;
    if (bih.biCompression == BI_RGB || bih.biCompression == BI_BITFIELDS)
    {
        const uint64_t rowBits =
            static_cast<uint64_t>(static_cast<uint32_t>(bih.biWidth)) *
            static_cast<uint64_t>(bih.biBitCount);
        const uint64_t stride = ((rowBits + 31u) / 32u) * 4u;
        const uint64_t absHeight = static_cast<uint64_t>(
            bih.biHeight < 0 ? -bih.biHeight : bih.biHeight);
        if (stride == 0 || absHeight > (cbSrc - cbHeader - cbColor) / stride)
            return NULL;
    }

    BYTE* pCopy = static_cast<BYTE*>(malloc(cbOutHeader + cbOutColor));
    if (!pCopy)
        return NULL;
    if (coreHeader)
        memcpy(pCopy, &bih, sizeof(bih));
    else
        memcpy(pCopy, pSrc, cbOutHeader);

    BYTE* pColorOut = pCopy + cbOutHeader;
    const BYTE* pColorSrc = pSrc + cbHeader;
    if (coreHeader)
    {
        const RGBTRIPLE* srcTriples = reinterpret_cast<const RGBTRIPLE*>(pColorSrc);
        RGBQUAD* dstQuads = reinterpret_cast<RGBQUAD*>(pColorOut);
        for (size_t i = 0; i < colorCount; ++i)
        {
            dstQuads[i].rgbBlue = srcTriples[i].rgbtBlue;
            dstQuads[i].rgbGreen = srcTriples[i].rgbtGreen;
            dstQuads[i].rgbRed = srcTriples[i].rgbtRed;
            dstQuads[i].rgbReserved = 0;
        }
    }
    else if (cbColor != 0)
    {
        memcpy(pColorOut, pColorSrc, cbColor);
    }
    if (bih.biBitCount <= 8 && colorCount != 0)
        MapCommandBarDib3DColors(reinterpret_cast<RGBQUAD*>(pColorOut), colorCount);

    const void* pBits = pSrc + cbHeader + cbColor;
    HDC hdc = GetDC(NULL);
    if (!hdc)
    {
        free(pCopy);
        return NULL;
    }
    HBITMAP hbm = CreateDIBitmap(
        hdc,
        reinterpret_cast<const BITMAPINFOHEADER*>(pCopy),
        CBM_INIT,
        pBits,
        reinterpret_cast<const BITMAPINFO*>(pCopy),
        DIB_RGB_COLORS);
    ReleaseDC(NULL, hdc);
    free(pCopy);
    return hbm;
}

static HBITMAP LoadCommandBarBitmapResource(HMODULE hMod, WORD idBitmap)
{
    if (!hMod)
        return NULL;
    HRSRC hRes = FindResourceW(hMod, MAKEINTRESOURCEW(idBitmap), RT_BITMAP);
    if (!hRes)
        return NULL;
    DWORD cbRes = SizeofResource(hMod, hRes);
    if (cbRes == 0)
        return NULL;
    HGLOBAL hGlob = LoadResource(hMod, hRes);
    if (!hGlob)
        return NULL;
    const void* pRes = LockResource(hGlob);
    if (!pRes)
        return NULL;
    return CreateCommandBarBitmapFromDib(pRes, cbRes);
}

// Manual-map / UPX fallback: LoadImageW cannot see resources in an image
// that the host loader did not map. Try the guest module's resource
// directory directly, then the process main module as a last resort.
static HBITMAP LoadCommandBarBitmapFallback(HINSTANCE hInst, WORD idBitmap)
{
    const DWORD origErr = GetLastError();
    HBITMAP hbm = NULL;
    if (hInst)
        hbm = LoadCommandBarBitmapResource(hInst, idBitmap);
    HMODULE hSelf = GetModuleHandleW(NULL);
    if (!hbm && hSelf && hSelf != hInst)
    {
        hbm = static_cast<HBITMAP>(LoadImageW(
            hSelf, MAKEINTRESOURCEW(idBitmap), IMAGE_BITMAP, 0, 0,
            LR_LOADMAP3DCOLORS));
        if (!hbm)
            hbm = LoadCommandBarBitmapResource(hSelf, idBitmap);
    }
    if (!hbm)
        SetLastError(origErr);
    return hbm;
}

extern "C" int WINAPI CommandBar_AddBitmap_WCE(
    HWND hwndCB,
    HINSTANCE hInst,
    int idBitmap,
    int iNumImages,
    int iImageWidth,
    int iImageHeight)
{
    if (!hwndCB)
        return -1;
    WceCommandBarState* st = GetCmdBarState(hwndCB);
    if (st)
        st->hasButtons = TRUE;

    if (iImageWidth > 0 && iImageHeight > 0)
    {
        SendMessageW(hwndCB, TB_SETBITMAPSIZE, 0, MAKELPARAM(iImageWidth, iImageHeight));
    }

    if (hInst == NULL ||
        hInst == reinterpret_cast<HINSTANCE>(static_cast<INT_PTR>(-1)) ||
        static_cast<UINT_PTR>(static_cast<DWORD>(idBitmap)) > 0xFFFF)
    {
        // hInst == NULL: idBitmap is a caller-owned HBITMAP.
        // hInst == HINST_COMMCTRL: standard toolbar bitmaps.
        // Pass both through as-is; no bitmap lifetime registration.
        TBADDBITMAP tbab = { };
        tbab.hInst = hInst;
        tbab.nID = static_cast<UINT_PTR>(static_cast<DWORD>(idBitmap));
        int idx = static_cast<int>(SendMessageW(hwndCB, TB_ADDBITMAP, static_cast<WPARAM>(iNumImages), reinterpret_cast<LPARAM>(&tbab)));
        if (idx < 0)
        {
            LogCmdBarFailure(
                L"CommandBar_AddBitmap: TB_ADDBITMAP failed hInst=0x%08X idBitmap=%d images=%d err=%lu",
                static_cast<unsigned>(reinterpret_cast<UINT_PTR>(hInst)),
                idBitmap, iNumImages,
                static_cast<unsigned long>(GetLastError()));
        }
        return idx;
    }

    // Load the bitmap ourselves and add it by handle. Passing the guest
    // hInst + resource ID to desktop comctl32 TB_ADDBITMAP crashes inside
    // comctl32 (it walks the manually mapped guest image as if it were a
    // loaded module; PPAINT faulted reading past the image end), while
    // loading on the same guest base works. LR_LOADMAP3DCOLORS maps the
    // classic toolbar grays (192,192,192 etc.) to the current system 3D
    // colors, as comctl32's own resource loading does; without it the
    // background stays literal gray and no longer blends/masks correctly
    // (ImgVuePT icons gained a gray box).
    HBITMAP hbm = static_cast<HBITMAP>(LoadImageW(
        hInst, MAKEINTRESOURCEW(idBitmap), IMAGE_BITMAP, 0, 0,
        LR_LOADMAP3DCOLORS));
    if (!hbm)
    {
        // Manual-map / UPX images: decode RT_BITMAP ourselves.
        hbm = LoadCommandBarBitmapFallback(hInst, static_cast<WORD>(idBitmap));
    }
    if (!hbm)
    {
        LogCmdBarFailure(
            L"CommandBar_AddBitmap: bitmap load failed hInst=0x%08X idBitmap=%d images=%d err=%lu",
            static_cast<unsigned>(reinterpret_cast<UINT_PTR>(hInst)),
            idBitmap, iNumImages,
            static_cast<unsigned long>(GetLastError()));
        return -1;
    }
    TBADDBITMAP tbab = { };
    tbab.hInst = NULL;
    tbab.nID = reinterpret_cast<UINT_PTR>(hbm);
    int idx = static_cast<int>(SendMessageW(hwndCB, TB_ADDBITMAP, static_cast<WPARAM>(iNumImages), reinterpret_cast<LPARAM>(&tbab)));
    if (idx < 0)
    {
        LogCmdBarFailure(
            L"CommandBar_AddBitmap: TB_ADDBITMAP(handle) failed hInst=0x%08X idBitmap=%d images=%d err=%lu",
            static_cast<unsigned>(reinterpret_cast<UINT_PTR>(hInst)),
            idBitmap, iNumImages,
            static_cast<unsigned long>(GetLastError()));
        DeleteObject(hbm);
        return idx;
    }
    if (!st)
        return idx; // leak hbm rather than blank the icons
    // comctl32 keeps referencing the bitmap handle; keep it alive until
    // WM_NCDESTROY (see WceCommandBarState::bitmaps).
    if (st->bitmapCount == st->bitmapCap)
    {
        int cap = st->bitmapCap ? st->bitmapCap * 2 : 4;
        HBITMAP* grown = static_cast<HBITMAP*>(realloc(st->bitmaps, cap * sizeof(HBITMAP)));
        if (!grown)
            return idx; // leak hbm rather than blank the icons
        st->bitmaps = grown;
        st->bitmapCap = cap;
    }
    st->bitmaps[st->bitmapCount++] = hbm;
    return idx;
}

extern "C" HWND WINAPI CommandBar_InsertComboBox_WCE(
    HWND hwndCB,
    HINSTANCE hInst,
    int iWidth,
    UINT dwStyle,
    WORD idComboBox,
    WORD iButton)
{
    if (!hwndCB || !IsWindow(hwndCB))
        return NULL;
    WceCommandBarState* st = EnsureCmdBarState(hwndCB);
    if (!st)
        return NULL;

    int width = iWidth > 0 ? iWidth : 100;
    DWORD_PTR token = NextItemToken(st);
    if (!InsertPlaceholder(hwndCB, st, iButton, width, token))
        return NULL;

    // WS_VISIBLE and WS_CHILD are applied automatically (WinCE docs);
    // a popup style from the caller must not leak into the child combo.
    DWORD style = (dwStyle | WS_CHILD | WS_VISIBLE) & ~static_cast<DWORD>(WS_POPUP);
    HWND hwndCombo = CreateWindowExW(
        0,
        L"COMBOBOX",
        NULL,
        style,
        0, 0, width, 120,
        hwndCB,
        reinterpret_cast<HMENU>(static_cast<UINT_PTR>(idComboBox)),
        hInst ? hInst : GetModuleHandleW(NULL),
        NULL);
    if (!hwndCombo ||
        !RegisterCommandBarItem(st, hwndCombo, token, width, 120, TRUE))
    {
        if (hwndCombo)
            DestroyWindow(hwndCombo);
        DeletePlaceholder(hwndCB, st, token);
        return NULL;
    }

    st->hasButtons = TRUE;
    SendMessageW(hwndCB, TB_AUTOSIZE, 0, 0);
    LayoutCommandBarItems(hwndCB);
    return hwndCombo;
}

extern "C" BOOL WINAPI CommandBar_InsertControl_WCE(HWND hwndCB, HWND hwndCtrl, WORD iButton)
{
    if (!hwndCB || !hwndCtrl || !IsWindow(hwndCB) || !IsWindow(hwndCtrl))
        return FALSE;
    if (hwndCtrl == hwndCB || IsChild(hwndCtrl, hwndCB))
        return FALSE;
    // A descendant of the bar (e.g. a combo's edit child) must not be
    // ripped out of its parent control; direct children already
    // tracked as items may be re-inserted to move them.
    if (IsChild(hwndCB, hwndCtrl) && GetParent(hwndCtrl) != hwndCB)
        return FALSE;
    WceCommandBarState* st = EnsureCmdBarState(hwndCB);
    if (!st)
        return FALSE;

    // If the control currently belongs to another command bar, remove
    // it from that bar's item list first.
    HWND hwndOldParent = GetParent(hwndCtrl);
    if (hwndOldParent && hwndOldParent != hwndCB)
    {
        WceCommandBarState* oldSt = GetCmdBarState(hwndOldParent);
        if (oldSt)
        {
            for (int i = 0; i < oldSt->itemCount; ++i)
            {
                if (oldSt->items[i].hwnd == hwndCtrl)
                {
                    RemoveCommandBarItemAt(hwndOldParent, oldSt, i, TRUE);
                    break;
                }
            }
        }
    }

    // Re-inserting the same control moves it: drop its old slot first.
    // iButton is expressed in the index space that still includes the
    // old slot, so a rightward move shifts the effective index by one.
    int effectiveButton = iButton;
    for (int i = 0; i < st->itemCount; ++i)
    {
        if (st->items[i].hwnd == hwndCtrl)
        {
            int oldCeIndex = ToolbarIndexToCeIndex(
                st, FindPlaceholderIndex(hwndCB, st->items[i].token));
            RemoveCommandBarItemAt(hwndCB, st, i, TRUE);
            if (oldCeIndex >= 0 && oldCeIndex < effectiveButton)
                --effectiveButton;
            break;
        }
    }

    RECT rcCtrl = { };
    GetWindowRect(hwndCtrl, &rcCtrl);
    int width = rcCtrl.right - rcCtrl.left;
    int height = rcCtrl.bottom - rcCtrl.top;
    LRESULT buttonSize = SendMessageW(hwndCB, TB_GETBUTTONSIZE, 0, 0);
    if (width <= 0)
        width = 100;
    if (height <= 0)
        height = HIWORD(static_cast<DWORD>(buttonSize)) > 0
                     ? HIWORD(static_cast<DWORD>(buttonSize)) : 24;

    DWORD_PTR token = NextItemToken(st);
    if (!InsertPlaceholder(hwndCB, st, static_cast<WORD>(effectiveButton), width, token))
        return FALSE;

    LONG_PTR style = GetWindowLongPtrW(hwndCtrl, GWL_STYLE);
    LONG_PTR childStyle = (style | WS_CHILD) & ~static_cast<LONG_PTR>(WS_POPUP);
    if (childStyle != style)
        SetWindowLongPtrW(hwndCtrl, GWL_STYLE, childStyle);
    SetParent(hwndCtrl, hwndCB);
    if (GetParent(hwndCtrl) != hwndCB ||
        !RegisterCommandBarItem(st, hwndCtrl, token, width, height, FALSE))
    {
        DeletePlaceholder(hwndCB, st, token);
        return FALSE;
    }

    st->hasButtons = TRUE;
    SendMessageW(hwndCB, TB_AUTOSIZE, 0, 0);
    LayoutCommandBarItems(hwndCB);
    return TRUE;
}

// Load a menu from an RT_MENU resource payload. Kept local (rather than
// calling the COREDLL LoadMenuW wrapper) because commctrl.dll imports the
// desktop user32 entry point directly.
static HMENU LoadMenuIndirectFromResource(HMODULE hMod, LPCWSTR lpMenuName)
{
    if (!hMod || !lpMenuName)
        return NULL;
    HRSRC hRes = ::FindResourceW(hMod, lpMenuName, RT_MENU);
    if (!hRes)
        return NULL;
    HGLOBAL hGlob = ::LoadResource(hMod, hRes);
    if (!hGlob)
        return NULL;
    LPCVOID pMenu = ::LockResource(hGlob);
    return pMenu ? ::LoadMenuIndirectW(pMenu) : NULL;
}

// Manual-map / UPX fallback mirroring COREDLL's LoadMenuW_WCECL: try the
// requested module, then its resource directory directly, then the
// process main module.
static HMENU LoadMenuWithResourceFallback(HINSTANCE hInst, LPCWSTR lpMenuName)
{
    if (!lpMenuName)
        return NULL;
    const DWORD origErr = GetLastError();
    HMENU hMenu = hInst ? ::LoadMenuW(hInst, lpMenuName) : NULL;
    if (!hMenu && hInst)
        hMenu = LoadMenuIndirectFromResource(hInst, lpMenuName);
    if (!hMenu)
    {
        HMODULE hSelf = ::GetModuleHandleW(NULL);
        if (hSelf && hSelf != hInst)
        {
            hMenu = ::LoadMenuW(hSelf, lpMenuName);
            if (!hMenu)
                hMenu = LoadMenuIndirectFromResource(hSelf, lpMenuName);
        }
    }
    if (!hMenu)
        ::SetLastError(origErr);
    return hMenu;
}

static BOOL AttachMenuToParent(HWND hwndCB, HMENU hMenu, WORD iButton)
{
    if (!hwndCB || !hMenu || !IsWindow(hwndCB))
        return FALSE;
    WceCommandBarState* st = EnsureCmdBarState(hwndCB);
    HWND hwndParent = st ? st->hwndParent : GetParent(hwndCB);
    if (st)
    {
        st->hMenu = hMenu;
        st->hasMenubar = TRUE;
        // The menu bar is rendered as the parent's native menu, so it
        // cannot occupy a toolbar slot; remember the requested index
        // so CommandBar_GetMenu/DrawMenuBar can honor it.
        if (iButton == 0xFFFF)
        {
            // WinCE append-to-end sentinel: normalize to the logical
            // slot after the current buttons, but remember that the
            // caller used the sentinel because MFC then queries with
            // TB_BUTTONCOUNT-1 rather than the normalized index.
            LRESULT buttonCount = SendMessageW(hwndCB, TB_BUTTONCOUNT, 0, 0);
            st->menuIndex = buttonCount >= 0 ? static_cast<int>(buttonCount) : 0;
            st->menuAppended = TRUE;
        }
        else
        {
            st->menuIndex = iButton;
            st->menuAppended = FALSE;
        }
    }
    if (hwndParent)
    {
        SetMenu(hwndParent, hMenu);
        DrawMenuBar(hwndParent);
    }
    return TRUE;
}

extern "C" BOOL WINAPI CommandBar_InsertMenubar_WCE(
    HWND hwndCB,
    HINSTANCE hInst,
    WORD idMenu,
    WORD iButton)
{
    if (!hwndCB || !IsWindow(hwndCB))
        return FALSE;
    HMENU hMenu = LoadMenuWithResourceFallback(hInst, MAKEINTRESOURCEW(idMenu));
    BOOL attached = hMenu ? AttachMenuToParent(hwndCB, hMenu, iButton) : FALSE;
    if (!hMenu || !attached)
    {
        const DWORD savedErr = GetLastError();
        LogCmdBarFailure(
            L"CommandBar_InsertMenubar: %s hInst=0x%08X idMenu=%u iButton=%u err=%lu",
            hMenu ? L"AttachMenuToParent failed" : L"menu load failed",
            static_cast<unsigned>(reinterpret_cast<UINT_PTR>(hInst)),
            static_cast<unsigned>(idMenu), static_cast<unsigned>(iButton),
            static_cast<unsigned long>(savedErr));
        if (hMenu && !attached)
            DestroyMenu(hMenu);
        SetLastError(savedErr);
    }
    return attached;
}

extern "C" BOOL WINAPI CommandBar_InsertMenubarEx_WCE(
    HWND hwndCB,
    HINSTANCE hInst,
    LPWSTR pszMenu,
    WORD iButton)
{
    if (!hwndCB || !IsWindow(hwndCB))
        return FALSE;
    HMENU hMenu = NULL;
    BOOL loadedMenu = FALSE;
    if (hInst == NULL)
    {
        // Per WinCE spec: when hInst is NULL, pszMenu is an HMENU handle.
        HMENU candidate = reinterpret_cast<HMENU>(pszMenu);
        if (candidate && IsMenu(candidate))
            hMenu = candidate;
        else
        {
            hMenu = LoadMenuWithResourceFallback(NULL, pszMenu);
            loadedMenu = (hMenu != NULL);
        }
    }
    else
    {
        hMenu = LoadMenuWithResourceFallback(hInst, pszMenu);
        loadedMenu = (hMenu != NULL);
    }
    BOOL attached = hMenu ? AttachMenuToParent(hwndCB, hMenu, iButton) : FALSE;
    if (!hMenu || !attached)
    {
        const WCHAR* reason = hMenu ? L"AttachMenuToParent failed" : L"menu load failed";
        const unsigned hInstValue = static_cast<unsigned>(reinterpret_cast<UINT_PTR>(hInst));
        const unsigned buttonValue = static_cast<unsigned>(iButton);
        const DWORD savedErr = GetLastError();
        const unsigned long errValue = static_cast<unsigned long>(savedErr);
        if (hInst == NULL)
        {
            // pszMenu is a menu handle in this mode; never dereference it.
            LogCmdBarFailure(
                L"CommandBar_InsertMenubarEx: %s hInst=0x%08X pszMenu=0x%08X iButton=%u err=%lu",
                reason, hInstValue,
                static_cast<unsigned>(reinterpret_cast<UINT_PTR>(pszMenu)),
                buttonValue, errValue);
        }
        else if (IS_INTRESOURCE(pszMenu))
        {
            LogCmdBarFailure(
                L"CommandBar_InsertMenubarEx: %s hInst=0x%08X pszMenu=#%u iButton=%u err=%lu",
                reason, hInstValue,
                static_cast<unsigned>(reinterpret_cast<UINT_PTR>(pszMenu)),
                buttonValue, errValue);
        }
        else
        {
            LogCmdBarFailure(
                L"CommandBar_InsertMenubarEx: %s hInst=0x%08X pszMenu='%s' iButton=%u err=%lu",
                reason, hInstValue, pszMenu, buttonValue, errValue);
        }
        if (loadedMenu && hMenu && !attached)
            DestroyMenu(hMenu);
        SetLastError(savedErr);
    }
    return attached;
}

static BOOL IsMenuButtonSlot(HWND hwndCB, const WceCommandBarState* st, WORD iButton)
{
    if (!st || !st->hasMenubar)
        return FALSE;
    if (iButton == 0xFFFF)
        return TRUE;
    if (st->menuIndex >= 0 && iButton == st->menuIndex)
        return TRUE;
    if (st->menuAppended)
    {
        // An appended menu has no stable CE slot until later button
        // insertions settle; accept the common TB_BUTTONCOUNT-based
        // probes (0, count, count-1) in addition to the sentinel.
        int count = CommandBarButtonCount(hwndCB);
        if (iButton == 0 || iButton == count ||
            (count > 0 && iButton == count - 1))
            return TRUE;
    }
    return FALSE;
}

extern "C" HMENU WINAPI CommandBar_GetMenu_WCE(HWND hwndCB, WORD iButton)
{
    if (!hwndCB || !IsWindow(hwndCB))
        return NULL;
    WceCommandBarState* st = GetCmdBarState(hwndCB);
    if (st && st->hasMenubar)
        return IsMenuButtonSlot(hwndCB, st, iButton) ? st->hMenu : NULL;
    if (iButton != 0)
        return NULL;
    HWND hwndParent = st ? st->hwndParent : GetParent(hwndCB);
    return hwndParent ? GetMenu(hwndParent) : NULL;
}

extern "C" BOOL WINAPI CommandBar_AddAdornments_WCE(HWND hwndCB, DWORD dwFlags, DWORD dwReserved)
{
    (void)dwReserved; // reserved; set to zero per WinCE docs
    if (!hwndCB || !IsWindow(hwndCB))
    {
        LogCmdBarFailure(
            L"CommandBar_AddAdornments: invalid command bar hwndCB=0x%08X dwFlags=0x%08X err=%lu",
            static_cast<unsigned>(reinterpret_cast<UINT_PTR>(hwndCB)),
            static_cast<unsigned>(dwFlags),
            static_cast<unsigned long>(GetLastError()));
        return FALSE;
    }
    WceCommandBarState* st = EnsureCmdBarState(hwndCB);
    if (!st)
    {
        LogCmdBarFailure(
            L"CommandBar_AddAdornments: could not create command bar state hwndCB=0x%08X dwFlags=0x%08X err=%lu",
            static_cast<unsigned>(reinterpret_cast<UINT_PTR>(hwndCB)),
            static_cast<unsigned>(dwFlags),
            static_cast<unsigned long>(GetLastError()));
        return FALSE;
    }

    // The Close adornment is already provided by the desktop parent
    // window's caption. Help/OK get real buttons at the right end of
    // the bar; clicks are forwarded by the subclass proc as WM_HELP /
    // WM_COMMAND(IDOK) to the parent, per the WinCE contract.
    st->adornmentFlags = dwFlags & (CMDBAR_HELP | CMDBAR_OK);
    if ((st->adornmentFlags & CMDBAR_HELP) && !st->hwndHelp)
    {
        st->hwndHelp = CreateWindowExW(
            0, L"BUTTON", L"?",
            WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
            0, 0, 28, 24, hwndCB,
            reinterpret_cast<HMENU>(static_cast<UINT_PTR>(0x7FF1)),
            GetModuleHandleW(NULL), NULL);
    }
    else if (!(st->adornmentFlags & CMDBAR_HELP) && st->hwndHelp)
    {
        DestroyWindow(st->hwndHelp);
        st->hwndHelp = NULL;
    }
    if ((st->adornmentFlags & CMDBAR_OK) && !st->hwndOk)
    {
        st->hwndOk = CreateWindowExW(
            0, L"BUTTON", L"OK",
            WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
            0, 0, 40, 24, hwndCB,
            reinterpret_cast<HMENU>(static_cast<UINT_PTR>(0x7FF2)),
            GetModuleHandleW(NULL), NULL);
    }
    else if (!(st->adornmentFlags & CMDBAR_OK) && st->hwndOk)
    {
        DestroyWindow(st->hwndOk);
        st->hwndOk = NULL;
    }

    if ((st->hasButtons || st->itemCount > 0 || st->adornmentFlags != 0) &&
        (!st->showCalled || st->shown))
    {
        ShowWindow(hwndCB, SW_SHOW);
        SendMessageW(hwndCB, TB_AUTOSIZE, 0, 0);
    }
    LayoutCommandBarItems(hwndCB);
    return TRUE;
}

extern "C" HWND WINAPI CommandBar_GetItemWindow_WCE(HWND hwndCB, WORD iButton)
{
    if (!hwndCB || !IsWindow(hwndCB))
        return NULL;
    WceCommandBarState* st = GetCmdBarState(hwndCB);
    if (!st)
        return NULL;
    PruneCommandBarItems(hwndCB, st);
    if (IsMenuButtonSlot(hwndCB, st, iButton))
        return hwndCB;
    int toolbarIndex = CeIndexToToolbarIndex(st, iButton);
    for (int i = 0; i < st->itemCount; ++i)
    {
        WceCommandBarItem* item = &st->items[i];
        if (FindPlaceholderIndex(hwndCB, item->token) == toolbarIndex)
            return item->hwnd;
    }
    // A plain toolbar button has no window of its own; the command
    // bar window is its item window. Out-of-range indexes fail
    // instead of returning the bar as a dummy.
    if (toolbarIndex >= 0 && toolbarIndex < CommandBarButtonCount(hwndCB))
        return hwndCB;
    return NULL;
}

extern "C" int WINAPI CommandBar_Height_WCE(HWND hwndCB)
{
    if (!hwndCB)
        return 0;
    WceCommandBarState* st = GetCmdBarState(hwndCB);
    if (st && st->hasMenubar && !st->hasButtons && st->adornmentFlags == 0)
        return 0;
    if (!IsWindowVisible(hwndCB))
        return 0;
    RECT rc = { };
    if (!GetWindowRect(hwndCB, &rc))
        return 0;
    return rc.bottom - rc.top;
}

extern "C" BOOL WINAPI IsCommandBarMessage_WCE(HWND hwndCB, LPMSG lpMsg)
{
    if (!hwndCB || !lpMsg || !IsWindow(hwndCB))
        return FALSE;
    WceCommandBarState* st = GetCmdBarState(hwndCB);
    if (!st)
        return FALSE;
    if (lpMsg->message != WM_KEYDOWN && lpMsg->message != WM_KEYUP &&
        lpMsg->message != WM_CHAR && lpMsg->message != WM_DEADCHAR)
        return FALSE;
    // Only messages addressed to the bar or one of its descendants are
    // ours; never retarget keys addressed to the parent window, and
    // leave Alt/function keys to accelerator and menu handling.
    BOOL targetInBar = lpMsg->hwnd &&
                       (lpMsg->hwnd == hwndCB || IsChild(hwndCB, lpMsg->hwnd));
    if (!targetInBar)
        return FALSE;
    if (GetKeyState(VK_MENU) < 0)
        return FALSE;
    // wParam is a virtual-key code only for WM_KEYDOWN/WM_KEYUP; for
    // WM_CHAR/WM_DEADCHAR it is a character code ('p'..'z', '{'..'~'
    // overlap VK_F1..VK_F24), so the function-key exclusion must not
    // apply there.
    if ((lpMsg->message == WM_KEYDOWN || lpMsg->message == WM_KEYUP) &&
        lpMsg->wParam >= VK_F1 && lpMsg->wParam <= VK_F24)
        return FALSE;

    HWND hwndFocus = GetFocus();
    PruneCommandBarItems(hwndCB, st);
    if (lpMsg->message == WM_KEYDOWN && lpMsg->wParam == VK_TAB &&
        st->itemCount > 1)
    {
        // Tab moves between the inserted controls in visual (slot)
        // order, as in a dialog. With a single control, Tab is left
        // to the caller's normal focus handling.
        int currentSlot = -1;
        for (int i = 0; i < st->itemCount; ++i)
        {
            HWND hwndItem = st->items[i].hwnd;
            if (hwndFocus == hwndItem || IsChild(hwndItem, hwndFocus))
            {
                currentSlot = FindPlaceholderIndex(hwndCB, st->items[i].token);
                break;
            }
        }
        BOOL backward = GetKeyState(VK_SHIFT) < 0;
        HWND hwndBest = NULL;
        int bestSlot = backward ? -1 : 0x7FFFFFFF;
        HWND hwndWrap = NULL;
        int wrapSlot = backward ? -1 : 0x7FFFFFFF;
        for (int i = 0; i < st->itemCount; ++i)
        {
            HWND hwndItem = st->items[i].hwnd;
            if (!IsWindowEnabled(hwndItem) || !IsWindowVisible(hwndItem))
                continue;
            int slot = FindPlaceholderIndex(hwndCB, st->items[i].token);
            if (slot < 0)
                continue;
            if (backward)
            {
                if (slot > wrapSlot) { wrapSlot = slot; hwndWrap = hwndItem; }
                if (currentSlot >= 0 && slot < currentSlot && slot > bestSlot)
                { bestSlot = slot; hwndBest = hwndItem; }
            }
            else
            {
                if (slot < wrapSlot) { wrapSlot = slot; hwndWrap = hwndItem; }
                if (currentSlot >= 0 && slot > currentSlot && slot < bestSlot)
                { bestSlot = slot; hwndBest = hwndItem; }
            }
        }
        HWND hwndNext = hwndBest ? hwndBest : hwndWrap;
        if (hwndNext)
        {
            SetFocus(hwndNext);
            return TRUE;
        }
        return FALSE;
    }
    if ((lpMsg->message == WM_KEYUP || lpMsg->message == WM_CHAR) &&
        lpMsg->wParam == VK_TAB && st->itemCount > 1)
        return TRUE;

    // Forward the key to the inserted control (the message may be
    // addressed to the bar itself while a child has focus). Returning
    // TRUE tells the caller's message loop the key was consumed,
    // matching the IsDialogMessage-style contract, so Enter/Esc reach
    // the control instead of being eaten by accelerator translation.
    // Callers must call this before TranslateMessage, as with
    // IsDialogMessage.
    MSG msg = *lpMsg;
    if (msg.hwnd == hwndCB)
    {
        if (!hwndFocus || !IsChild(hwndCB, hwndFocus))
            return FALSE;
        msg.hwnd = hwndFocus;
    }
    TranslateMessage(&msg);
    DispatchMessageW(&msg);
    return TRUE;
}

extern "C" BOOL WINAPI CommandBar_DrawMenuBar_WCE(HWND hwndCB, WORD iButton)
{
    if (!hwndCB || !IsWindow(hwndCB))
        return FALSE;
    WceCommandBarState* st = GetCmdBarState(hwndCB);
    if (st && st->hasMenubar)
    {
        if (!IsMenuButtonSlot(hwndCB, st, iButton))
            return FALSE;
    }
    else if (iButton != 0)
    {
        return FALSE;
    }
    HWND hwndParent = st ? st->hwndParent : GetParent(hwndCB);
    BOOL result = hwndParent ? DrawMenuBar(hwndParent) : TRUE;
    if (IsWindowVisible(hwndCB))
    {
        SendMessageW(hwndCB, TB_AUTOSIZE, 0, 0);
        LayoutCommandBarItems(hwndCB);
    }
    return result;
}

extern "C" BOOL WINAPI CommandBar_AlignAdornments_WCE(HWND hwndCB)
{
    if (!hwndCB || !IsWindow(hwndCB))
        return FALSE;
    if (IsWindowVisible(hwndCB))
    {
        SendMessageW(hwndCB, TB_AUTOSIZE, 0, 0);
        LayoutCommandBarItems(hwndCB);
    }
    return TRUE;
}

// --- CommandBands implementation on top of RebarWindow32 (@36..@41) ---

struct WCE_COMMANDBANDSRESTOREINFO
{
    UINT cbSize;
    UINT wID;
    UINT fStyle;
    UINT cxRestored;
    BOOL fMaximized;
};
static_assert(sizeof(WCE_COMMANDBANDSRESTOREINFO) == 20, "WCE_COMMANDBANDSRESTOREINFO must be 20 bytes");

struct WceCommandBandsState
{
    HWND hwndParent;
    WNDPROC origProc;
    HINSTANCE hInst;
    HWND hwndAdornBandCB;
    DWORD adornmentFlags;
    HWND* ownedBars;
    int ownedCount;
    int ownedCap;
    BOOL adornmentInserted;
    BOOL adornmentHidden;
};

static const WCHAR kCmdBandsPropName[] = L"WCE_CMDBANDS_STATE";

static WceCommandBandsState* GetCmdBandsState(HWND hwndRB)
{
    if (!hwndRB)
        return NULL;
    return reinterpret_cast<WceCommandBandsState*>(GetPropW(hwndRB, kCmdBandsPropName));
}

static LRESULT CALLBACK CommandBandsSubclassProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam)
{
    WceCommandBandsState* st = GetCmdBandsState(hwnd);
    WNDPROC orig = (st && st->origProc) ? st->origProc : DefWindowProcW;
    if (msg == WM_NCDESTROY)
    {
        if (st)
        {
            RemovePropW(hwnd, kCmdBandsPropName);
            SetWindowLongPtrW(hwnd, GWLP_WNDPROC, reinterpret_cast<LONG_PTR>(orig));
        }
        LRESULT result = CallWindowProcW(orig, hwnd, msg, wParam, lParam);
        if (st)
        {
            free(st->ownedBars);
            free(st);
        }
        return result;
    }
    return CallWindowProcW(orig, hwnd, msg, wParam, lParam);
}

static void ConfigureBandCommandBar(HWND hwndCB, WceCommandBandsState* bandsSt)
{
    if (!hwndCB)
        return;
    LONG_PTR style = GetWindowLongPtrW(hwndCB, GWL_STYLE);
    style = (style | CCS_NOPARENTALIGN | CCS_NORESIZE | CCS_NODIVIDER) &
            ~static_cast<LONG_PTR>(CCS_TOP);
    SetWindowLongPtrW(hwndCB, GWL_STYLE, style);
    if (bandsSt && bandsSt->hwndParent)
    {
        WceCommandBarState* cbSt = GetCmdBarState(hwndCB);
        if (cbSt)
            cbSt->hwndParent = bandsSt->hwndParent;
    }
}

static void AddOwnedCommandBar(WceCommandBandsState* st, HWND hwndCB)
{
    if (!st || !hwndCB)
        return;
    if (st->ownedCount == st->ownedCap)
    {
        int newCap = st->ownedCap > 0 ? st->ownedCap * 2 : 8;
        HWND* bars = static_cast<HWND*>(realloc(st->ownedBars, static_cast<size_t>(newCap) * sizeof(HWND)));
        if (!bars)
            return;
        st->ownedBars = bars;
        st->ownedCap = newCap;
    }
    st->ownedBars[st->ownedCount++] = hwndCB;
}

static BOOL QueryBandInfo(HWND hwndRB, UINT uBand, REBARBANDINFOW* outRbi)
{
    outRbi->cbSize = static_cast<UINT>(REBARBANDINFO_V6_SIZE);
    if (!SendMessageW(hwndRB, RB_GETBANDINFOW, static_cast<WPARAM>(uBand), reinterpret_cast<LPARAM>(outRbi)))
    {
        outRbi->cbSize = static_cast<UINT>(REBARBANDINFO_V3_SIZE);
        return SendMessageW(hwndRB, RB_GETBANDINFOW, static_cast<WPARAM>(uBand), reinterpret_cast<LPARAM>(outRbi)) != 0;
    }
    return TRUE;
}

static BOOL InsertBandCompat(HWND hwndRB, REBARBANDINFOW* rbi)
{
    rbi->cbSize = static_cast<UINT>(REBARBANDINFO_V6_SIZE);
    if (!SendMessageW(hwndRB, RB_INSERTBANDW, static_cast<WPARAM>(-1), reinterpret_cast<LPARAM>(rbi)))
    {
        rbi->cbSize = static_cast<UINT>(REBARBANDINFO_V3_SIZE);
        return SendMessageW(hwndRB, RB_INSERTBANDW, static_cast<WPARAM>(-1), reinterpret_cast<LPARAM>(rbi)) != 0;
    }
    return TRUE;
}

extern "C" HWND WINAPI CommandBands_Create_WCE(
    HINSTANCE hInst,
    HWND hwndParent,
    UINT wID,
    DWORD dwStyles,
    HIMAGELIST himl)
{
    INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_BAR_CLASSES | ICC_COOL_CLASSES };
    InitCommonControlsEx(&icc);

    RECT rcParent = { };
    int initWidth = 0;
    if (hwndParent && GetClientRect(hwndParent, &rcParent))
        initWidth = rcParent.right - rcParent.left;
    if (initWidth <= 0)
        initWidth = 640;

    HWND hwndRB = CreateWindowExW(
        WS_EX_TOOLWINDOW,
        REBARCLASSNAMEW,
        NULL,
        // CE CommandBands_Create creates a visible child control;
        // dwStyles carries only RBS_*/CCS_* styles (PWORD passes
        // 0x1600), so WS_CHILD|WS_VISIBLE must be added here or the
        // whole bands control (and its toolbar) stays invisible.
        WS_CHILD | WS_VISIBLE | WS_CLIPCHILDREN | WS_CLIPSIBLINGS | CCS_TOP |
            (dwStyles & ~static_cast<DWORD>(WS_POPUP)),
        0, 0, initWidth, 28,
        hwndParent,
        reinterpret_cast<HMENU>(static_cast<UINT_PTR>(wID)),
        hInst ? hInst : GetModuleHandleW(NULL),
        NULL);
    if (!hwndRB)
        return NULL;

    REBARINFO rbi = { };
    rbi.cbSize = static_cast<UINT>(sizeof(rbi));
    rbi.fMask = himl ? RBIM_IMAGELIST : 0;
    rbi.himl = himl;
    SendMessageW(hwndRB, RB_SETBARINFO, 0, reinterpret_cast<LPARAM>(&rbi));

    WceCommandBandsState* st = static_cast<WceCommandBandsState*>(calloc(1, sizeof(WceCommandBandsState)));
    if (!st)
    {
        DestroyWindow(hwndRB);
        return NULL;
    }
    st->hwndParent = hwndParent;
    st->hInst = hInst ? hInst : GetModuleHandleW(NULL);
    if (!SetPropW(hwndRB, kCmdBandsPropName, reinterpret_cast<HANDLE>(st)))
    {
        free(st);
        DestroyWindow(hwndRB);
        return NULL;
    }
    st->origProc = reinterpret_cast<WNDPROC>(
        SetWindowLongPtrW(hwndRB, GWLP_WNDPROC, reinterpret_cast<LONG_PTR>(CommandBandsSubclassProc)));
    if (!st->origProc)
        st->origProc = DefWindowProcW;

    return hwndRB;
}

extern "C" BOOL WINAPI CommandBands_AddBands_WCE(HWND hwndCmdBands, HINSTANCE hInst, UINT cBands, LPVOID prbbi)
{
    if (!hwndCmdBands || !IsWindow(hwndCmdBands) || cBands == 0 || prbbi == NULL)
        return FALSE;

    const UINT stride = *reinterpret_cast<const UINT*>(prbbi);
    if (stride < static_cast<UINT>(REBARBANDINFO_V3_SIZE) ||
        stride > static_cast<UINT>(sizeof(REBARBANDINFOW)))
        return FALSE;

    WceCommandBandsState* st = GetCmdBandsState(hwndCmdBands);
    for (UINT i = 0; i < cBands; ++i)
    {
        REBARBANDINFOW raw = { };
        UINT copySize = static_cast<UINT>(sizeof(REBARBANDINFOW));
        if (stride < copySize)
            copySize = stride;
        memcpy(&raw,
               static_cast<const BYTE*>(prbbi) + static_cast<size_t>(i) * static_cast<size_t>(stride),
               copySize);

        // WinCE callers (e.g. ImgVuePT) often allocate REBARBANDINFOW on the
        // stack without zero-initializing fields whose RBBIM_* bits are unset.
        // Copy only masked fields into a zeroed struct so adding RBBIM_CHILD |
        // RBBIM_CHILDSIZE never exposes garbage cxMinChild/cyMinChild/cyChild
        // values to ReBarWindow32.
        const UINT origMask = raw.fMask;
        REBARBANDINFOW rbi = { };
        rbi.fMask = origMask;
        if (origMask & RBBIM_STYLE)      rbi.fStyle = raw.fStyle;
        if (origMask & RBBIM_COLORS)     { rbi.clrFore = raw.clrFore; rbi.clrBack = raw.clrBack; }
        if (origMask & RBBIM_TEXT)       { rbi.lpText = raw.lpText; rbi.cch = raw.cch; }
        if (origMask & RBBIM_IMAGE)      rbi.iImage = raw.iImage;
        if (origMask & RBBIM_CHILD)      rbi.hwndChild = raw.hwndChild;
        if (origMask & RBBIM_CHILDSIZE)
        {
            rbi.cxMinChild = raw.cxMinChild;
            rbi.cyMinChild = raw.cyMinChild;
            rbi.cyChild    = raw.cyChild;
            rbi.cyMaxChild = raw.cyMaxChild;
            rbi.cyIntegral = raw.cyIntegral;
        }
        if (origMask & RBBIM_SIZE)       rbi.cx = raw.cx;
        if (origMask & RBBIM_BACKGROUND) rbi.hbmBack = raw.hbmBack;
        if (origMask & RBBIM_ID)         rbi.wID = raw.wID;
        if (origMask & RBBIM_IDEALSIZE)  rbi.cxIdeal = raw.cxIdeal;
        if (origMask & RBBIM_LPARAM)     rbi.lParam = raw.lParam;
        if (origMask & RBBIM_HEADERSIZE) rbi.cxHeader = raw.cxHeader;

        BOOL createdCB = FALSE;
        HWND hwndCB = NULL;
        if (!(origMask & RBBIM_CHILD) || rbi.hwndChild == NULL)
        {
            hwndCB = CommandBar_Create_WCE(
                hInst,
                hwndCmdBands,
                static_cast<int>((origMask & RBBIM_ID) && rbi.wID ? rbi.wID : (0x6000u + i)));
            if (!hwndCB)
                return FALSE;
            ConfigureBandCommandBar(hwndCB, st);
            rbi.hwndChild = hwndCB;
            rbi.fMask |= RBBIM_CHILD | RBBIM_CHILDSIZE;
            if (rbi.cyMinChild == 0)
                rbi.cyMinChild = 26;
            if (rbi.cyChild == 0)
                rbi.cyChild = rbi.cyMinChild;
            createdCB = TRUE;
        }
        else if ((origMask & RBBIM_CHILDSIZE) && rbi.cyMinChild == 0)
        {
            rbi.cyMinChild = 26;
            if (rbi.cyChild == 0)
                rbi.cyChild = rbi.cyMinChild;
        }

        if (!InsertBandCompat(hwndCmdBands, &rbi))
        {
            if (createdCB)
                DestroyWindow(hwndCB);
            return FALSE;
        }
        if (createdCB)
        {
            AddOwnedCommandBar(st, hwndCB);
            // The default command bar of a CE band is visible unless
            // the band itself is hidden; CommandBar_Create leaves it
            // hidden and desktop rebar does not show it for us.
            if (!(rbi.fStyle & RBBS_HIDDEN))
                ShowWindow(hwndCB, SW_SHOW);
        }
    }
    return TRUE;
}

extern "C" HWND WINAPI CommandBands_GetCommandBar_WCE(HWND hwndCmdBands, UINT uBand)
{
    if (!hwndCmdBands || !IsWindow(hwndCmdBands))
        return NULL;
    REBARBANDINFOW rbi = { };
    rbi.fMask = RBBIM_CHILD;
    if (!QueryBandInfo(hwndCmdBands, uBand, &rbi))
        return NULL;
    return rbi.hwndChild;
}

extern "C" BOOL WINAPI CommandBands_AddAdornments_WCE(HWND hwndCmdBands, HINSTANCE hInst, DWORD dwFlags, LPVOID prbbi)
{
    if (!hwndCmdBands || !IsWindow(hwndCmdBands))
        return FALSE;
    WceCommandBandsState* st = GetCmdBandsState(hwndCmdBands);
    if (!st)
        return CommandBar_AddAdornments_WCE(hwndCmdBands, dwFlags, 0);

    DWORD effectiveFlags = dwFlags & (CMDBAR_HELP | CMDBAR_OK);
    st->adornmentFlags = effectiveFlags;
    if (effectiveFlags != 0)
    {
        if (!st->hwndAdornBandCB)
        {
            st->hwndAdornBandCB = CommandBar_Create_WCE(hInst, hwndCmdBands, 0x6FFF);
            if (!st->hwndAdornBandCB)
                return FALSE;
            ConfigureBandCommandBar(st->hwndAdornBandCB, st);
        }
        CommandBar_AddAdornments_WCE(st->hwndAdornBandCB, effectiveFlags, 0);

        if (!st->adornmentInserted)
        {
            REBARBANDINFOW styleSrc = { };
            BOOL haveSrc = FALSE;
            if (prbbi)
            {
                UINT stride = *reinterpret_cast<const UINT*>(prbbi);
                if (stride >= static_cast<UINT>(REBARBANDINFO_V3_SIZE) &&
                    stride <= static_cast<UINT>(sizeof(REBARBANDINFOW)))
                {
                    UINT copySize = static_cast<UINT>(sizeof(REBARBANDINFOW));
                    if (stride < copySize)
                        copySize = stride;
                    memcpy(&styleSrc, prbbi, copySize);
                    haveSrc = TRUE;
                }
            }

            REBARBANDINFOW rbi = { };
            rbi.cbSize = static_cast<UINT>(sizeof(REBARBANDINFOW));
            rbi.fMask = RBBIM_CHILD | RBBIM_CHILDSIZE | RBBIM_STYLE | RBBIM_SIZE | RBBIM_ID;
            rbi.fStyle = RBBS_NOGRIPPER;
            if (haveSrc)
            {
                if (styleSrc.fMask & RBBIM_STYLE)
                    rbi.fStyle |= styleSrc.fStyle;
                if (styleSrc.fMask & RBBIM_COLORS)
                {
                    rbi.fMask |= RBBIM_COLORS;
                    rbi.clrFore = styleSrc.clrFore;
                    rbi.clrBack = styleSrc.clrBack;
                }
            }
            rbi.hwndChild = st->hwndAdornBandCB;
            rbi.cxMinChild = 76;
            rbi.cyMinChild = 26;
            rbi.cx = 76;
            rbi.wID = 0x6FFF;
            if (!InsertBandCompat(hwndCmdBands, &rbi))
                return FALSE;
            st->adornmentHidden = (rbi.fStyle & RBBS_HIDDEN) != 0;
            st->adornmentInserted = TRUE;
        }
        // Re-show on every call: a previous AddAdornments(0) or
        // CommandBands_Show round-trip may have hidden the band bar.
        if (!st->adornmentHidden)
            ShowWindow(st->hwndAdornBandCB, SW_SHOW);
    }
    else if (st->hwndAdornBandCB != NULL)
    {
        CommandBar_AddAdornments_WCE(st->hwndAdornBandCB, 0, 0);
        ShowWindow(st->hwndAdornBandCB, SW_HIDE);
    }
    return TRUE;
}

extern "C" BOOL WINAPI CommandBands_Show_WCE(HWND hwndCmdBands, BOOL fShow)
{
    if (!hwndCmdBands || !IsWindow(hwndCmdBands))
        return FALSE;
    WceCommandBandsState* st = GetCmdBandsState(hwndCmdBands);
    if (!st)
        return CommandBar_Show_WCE(hwndCmdBands, fShow);

    ShowWindow(hwndCmdBands, fShow ? SW_SHOW : SW_HIDE);
    if (fShow)
        SendMessageW(hwndCmdBands, WM_SIZE, 0, 0);
    for (int i = 0; i < st->ownedCount; ++i)
    {
        if (IsWindow(st->ownedBars[i]))
            CommandBar_Show_WCE(st->ownedBars[i], fShow);
    }
    if (st->hwndAdornBandCB && IsWindow(st->hwndAdornBandCB))
        CommandBar_Show_WCE(st->hwndAdornBandCB, fShow && st->adornmentFlags != 0);
    if (fShow)
        SendMessageW(hwndCmdBands, WM_SIZE, 0, 0);
    return TRUE;
}

extern "C" BOOL WINAPI CommandBands_GetRestoreInformation_WCE(HWND hwndCmdBands, UINT uBand, LPVOID pcbri)
{
    if (!hwndCmdBands || !IsWindow(hwndCmdBands) || !pcbri)
        return FALSE;
    WCE_COMMANDBANDSRESTOREINFO* ri = static_cast<WCE_COMMANDBANDSRESTOREINFO*>(pcbri);
    if (ri->cbSize != sizeof(WCE_COMMANDBANDSRESTOREINFO))
        return FALSE;

    REBARBANDINFOW rbi = { };
    rbi.fMask = RBBIM_ID | RBBIM_STYLE | RBBIM_SIZE | RBBIM_IDEALSIZE;
    if (!QueryBandInfo(hwndCmdBands, uBand, &rbi))
        return FALSE;

    ri->wID = rbi.wID;
    ri->fStyle = rbi.fStyle;
    ri->cxRestored = rbi.cx;

    RECT rcBand = { };
    RECT rcBar = { };
    BOOL hasRect = SendMessageW(hwndCmdBands, RB_GETRECT, static_cast<WPARAM>(uBand),
                                reinterpret_cast<LPARAM>(&rcBand)) != 0;
    GetClientRect(hwndCmdBands, &rcBar);
    int bandCount = static_cast<int>(SendMessageW(hwndCmdBands, RB_GETBANDCOUNT, 0, 0));
    ri->fMaximized = (hasRect && bandCount > 1 &&
                      (rcBar.right - rcBar.left) > 0 &&
                      (rcBand.right - rcBand.left) >= (rcBar.right - rcBar.left) - 8) ? TRUE : FALSE;
    return TRUE;
}
