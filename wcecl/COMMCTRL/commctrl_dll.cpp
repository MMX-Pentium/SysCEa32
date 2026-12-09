// Native ARMNT WinCE commctrl.dll compatibility wrapper.
// Implements WinCE CommandBar_* / CommandBands_* on top of Desktop Win32
// ToolbarWindow32 + SetMenu, and forwards standard Common Controls APIs to
// Desktop comctl32.dll.

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <commctrl.h>
#include <prsht.h>
#include <stdlib.h>
#include <new>
#include <string>
#include <vector>

#ifndef TB_ADDTOOLTIPS_WCE
// WinCE commctrl.h defines CommandBar_AddToolTips as SendMessage(hwndCB, WM_USER + 81, ...)
#define TB_ADDTOOLTIPS_WCE (WM_USER + 81)
#endif

#ifndef CMDBAR_HELP
#define CMDBAR_HELP 0x0001
#endif
#ifndef CMDBAR_OK
#define CMDBAR_OK 0x0002
#endif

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

static WceCommandBarState* EnsureCmdBarState(HWND hwndCB)
{
    if (!hwndCB || !IsWindow(hwndCB))
        return NULL;
    WceCommandBarState* st = GetCmdBarState(hwndCB);
    if (st)
        return st;
    WCHAR className[64] = { };
    if (!GetClassNameW(hwndCB, className, 64) ||
        lstrcmpW(className, TOOLBARCLASSNAMEW) != 0)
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

BOOL APIENTRY DllMain(HMODULE hModule, DWORD reason, LPVOID reserved)
{
    (void)hModule;
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH)
    {
        INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_WIN95_CLASSES | ICC_BAR_CLASSES | ICC_COOL_CLASSES };
        InitCommonControlsEx(&icc);
    }
    return TRUE;
}

// --- Common Controls initialization (@1, @2, @34, @49, @63..@79) ---

extern "C" void WINAPI InitCommonControls_WCE(void)
{
    INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_WIN95_CLASSES | ICC_BAR_CLASSES };
    InitCommonControlsEx(&icc);
}

extern "C" BOOL WINAPI InitCommonControlsEx_WCE(const INITCOMMONCONTROLSEX* picce)
{
    if (!picce)
        return FALSE;
    INITCOMMONCONTROLSEX copy = *picce;
    // Mask out WinCE-only bits unknown to desktop comctl32 if needed; keep standard ones.
    if (copy.dwSize != sizeof(INITCOMMONCONTROLSEX))
        copy.dwSize = sizeof(INITCOMMONCONTROLSEX);
    if (!InitCommonControlsEx(&copy))
    {
        INITCOMMONCONTROLSEX fallback = { sizeof(fallback), ICC_WIN95_CLASSES | ICC_BAR_CLASSES };
        return InitCommonControlsEx(&fallback);
    }
    return TRUE;
}

extern "C" void WINAPI InitClassStub_WCE(void)
{
    InitCommonControls_WCE();
}

static BOOL InitIccClass(DWORD dwICC)
{
    INITCOMMONCONTROLSEX icc = { sizeof(icc), dwICC };
    return InitCommonControlsEx(&icc);
}

static BOOL RegisterControlAliasClass(LPCWSTR baseClass, LPCWSTR aliasClass)
{
    WNDCLASSEXW existing = { };
    existing.cbSize = sizeof(existing);
    if (GetClassInfoExW(NULL, aliasClass, &existing))
        return TRUE;

    WNDCLASSEXW wc = { };
    wc.cbSize = sizeof(wc);
    if (!GetClassInfoExW(NULL, baseClass, &wc))
        return FALSE;

    wc.cbSize = sizeof(WNDCLASSEXW);
    wc.lpszClassName = aliasClass;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.style |= CS_GLOBALCLASS;
    if (RegisterClassExW(&wc))
        return TRUE;
    return GetLastError() == ERROR_CLASS_ALREADY_EXISTS ? TRUE : FALSE;
}

extern "C" BOOL WINAPI Header_Init_WCE(void)
{
    return InitIccClass(ICC_LISTVIEW_CLASSES);
}

extern "C" BOOL WINAPI ListView_Init_WCE(void)
{
    return InitIccClass(ICC_LISTVIEW_CLASSES);
}

extern "C" BOOL WINAPI TV_Init_WCE(void)
{
    return InitIccClass(ICC_TREEVIEW_CLASSES);
}

extern "C" BOOL WINAPI Tab_Init_WCE(void)
{
    return InitIccClass(ICC_TAB_CLASSES);
}

extern "C" BOOL WINAPI InitAnimateClass_WCE(void)
{
    return InitIccClass(ICC_ANIMATE_CLASS);
}

extern "C" BOOL WINAPI InitDateClasses_WCE(void)
{
    return InitIccClass(ICC_DATE_CLASSES);
}

extern "C" BOOL WINAPI InitProgressClass_WCE(void)
{
    return InitIccClass(ICC_PROGRESS_CLASS);
}

extern "C" BOOL WINAPI InitReBarClass_WCE(void)
{
    return InitIccClass(ICC_COOL_CLASSES);
}

extern "C" BOOL WINAPI InitStatusClass_WCE(void)
{
    return InitIccClass(ICC_BAR_CLASSES);
}

extern "C" BOOL WINAPI InitToolTipsClass_WCE(void)
{
    return InitIccClass(ICC_BAR_CLASSES | ICC_TAB_CLASSES);
}

extern "C" BOOL WINAPI InitToolbarClass_WCE(void)
{
    return InitIccClass(ICC_BAR_CLASSES);
}

extern "C" BOOL WINAPI InitTrackBar_WCE(void)
{
    return InitIccClass(ICC_BAR_CLASSES);
}

extern "C" BOOL WINAPI InitUpDownClass_WCE(void)
{
    return InitIccClass(ICC_UPDOWN_CLASS);
}

extern "C" BOOL WINAPI InitCapEdit_WCE(void)
{
    return RegisterControlAliasClass(L"EDIT", L"CAPEDIT");
}

extern "C" BOOL WINAPI InitSBEdit_WCE(void)
{
    return RegisterControlAliasClass(L"EDIT", L"SBEDIT");
}

extern "C" BOOL WINAPI InitLabelEditClass_WCE(void)
{
    return RegisterControlAliasClass(L"EDIT", L"LABELEDIT");
}

extern "C" BOOL WINAPI InitTTButton_WCE(void)
{
    return RegisterControlAliasClass(L"BUTTON", L"TTBUTTON");
}

extern "C" BOOL WINAPI InitTTStatic_WCE(void)
{
    return RegisterControlAliasClass(L"STATIC", L"TTSTATIC");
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
        return static_cast<int>(SendMessageW(hwndCB, TB_ADDBITMAP, static_cast<WPARAM>(iNumImages), reinterpret_cast<LPARAM>(&tbab)));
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
        return -1;
    TBADDBITMAP tbab = { };
    tbab.hInst = NULL;
    tbab.nID = reinterpret_cast<UINT_PTR>(hbm);
    int idx = static_cast<int>(SendMessageW(hwndCB, TB_ADDBITMAP, static_cast<WPARAM>(iNumImages), reinterpret_cast<LPARAM>(&tbab)));
    if (idx < 0)
    {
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
        st->menuIndex = iButton;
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
    HMENU hMenu = LoadMenuW(hInst, MAKEINTRESOURCEW(idMenu));
    if (!hMenu && hInst != GetModuleHandleW(NULL))
        hMenu = LoadMenuW(GetModuleHandleW(NULL), MAKEINTRESOURCEW(idMenu));
    return AttachMenuToParent(hwndCB, hMenu, iButton);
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
    if (hInst == NULL)
    {
        // Per WinCE spec: when hInst is NULL, pszMenu is an HMENU handle.
        HMENU candidate = reinterpret_cast<HMENU>(pszMenu);
        if (candidate && IsMenu(candidate))
            hMenu = candidate;
        else
            hMenu = LoadMenuW(GetModuleHandleW(NULL), pszMenu);
    }
    else
    {
        hMenu = LoadMenuW(hInst, pszMenu);
        if (!hMenu && hInst != GetModuleHandleW(NULL))
            hMenu = LoadMenuW(GetModuleHandleW(NULL), pszMenu);
    }
    return AttachMenuToParent(hwndCB, hMenu, iButton);
}

extern "C" HMENU WINAPI CommandBar_GetMenu_WCE(HWND hwndCB, WORD iButton)
{
    if (!hwndCB || !IsWindow(hwndCB))
        return NULL;
    WceCommandBarState* st = GetCmdBarState(hwndCB);
    if (st && st->hasMenubar)
    {
        if (st->menuIndex >= 0 && iButton != st->menuIndex)
            return NULL;
        return st->hMenu;
    }
    if (iButton != 0)
        return NULL;
    HWND hwndParent = st ? st->hwndParent : GetParent(hwndCB);
    return hwndParent ? GetMenu(hwndParent) : NULL;
}

extern "C" BOOL WINAPI CommandBar_AddAdornments_WCE(HWND hwndCB, DWORD dwFlags, DWORD dwReserved)
{
    (void)dwReserved; // reserved; set to zero per WinCE docs
    if (!hwndCB || !IsWindow(hwndCB))
        return FALSE;
    WceCommandBarState* st = EnsureCmdBarState(hwndCB);
    if (!st)
        return FALSE;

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
    if (st->hasMenubar && st->menuIndex == iButton)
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
    if (st && st->hasMenubar && st->menuIndex >= 0 && iButton != st->menuIndex)
        return FALSE;
    if ((!st || !st->hasMenubar) && iButton != 0)
        return FALSE;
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

// --- Misc helpers (@22, @33, @35, @78) ---

extern "C" BOOL WINAPI InvertRect_WCE(HDC hdc, const RECT* lprc)
{
    return InvertRect(hdc, lprc);
}

extern "C" BOOL WINAPI Str_SetPtrW_WCE(LPWSTR* ppsz, LPCWSTR psz)
{
    if (!ppsz)
        return FALSE;
    if (*ppsz)
    {
        LocalFree(*ppsz);
        *ppsz = NULL;
    }
    if (!psz)
        return TRUE;
    size_t len = wcslen(psz) + 1;
    LPWSTR copy = static_cast<LPWSTR>(LocalAlloc(LMEM_FIXED, len * sizeof(WCHAR)));
    if (!copy)
        return FALSE;
    memcpy(copy, psz, len * sizeof(WCHAR));
    *ppsz = copy;
    return TRUE;
}

extern "C" BOOL WINAPI CenterWindow_WCE(HWND hwnd)
{
    if (!hwnd)
        return FALSE;
    RECT rc = { };
    GetWindowRect(hwnd, &rc);
    int w = rc.right - rc.left;
    int h = rc.bottom - rc.top;
    int sw = GetSystemMetrics(SM_CXSCREEN);
    int sh = GetSystemMetrics(SM_CYSCREEN);
    return SetWindowPos(hwnd, NULL, (sw - w) / 2, (sh - h) / 2, 0, 0, SWP_NOSIZE | SWP_NOZORDER);
}

extern "C" DWORD WINAPI ListView_SetItemSpacing_WCE(HWND hwndLV, int cx, int cy)
{
    return static_cast<DWORD>(SendMessageW(hwndLV, LVM_SETICONSPACING, 0, MAKELPARAM(cx, cy)));
}

// --- Self-contained DSA / DPA implementations ---
// Windows comctl32.dll v5.82 (loaded when the process has no v6 activation context)
// does not export DSA_* / DPA_* by name, causing STATUS_ENTRYPOINT_NOT_FOUND (0xC0000139)
// if statically imported by name. Implementing them directly here avoids any v5/v6 dependency.

struct WceDsa
{
    int count;
    int alloc;
    int grow;
    int itemSize;
    unsigned char* data;
};

struct WceDpa
{
    int count;
    int alloc;
    int grow;
    void** items;
};

extern "C" HDSA WINAPI DSA_Create_WCE(int cbItem, int cItemGrow)
{
    if (cbItem <= 0)
        return NULL;
    WceDsa* d = static_cast<WceDsa*>(calloc(1, sizeof(WceDsa)));
    if (!d)
        return NULL;
    d->itemSize = cbItem;
    d->grow = cItemGrow > 0 ? cItemGrow : 4;
    return reinterpret_cast<HDSA>(d);
}

extern "C" BOOL WINAPI DSA_Destroy_WCE(HDSA hdsa)
{
    if (!hdsa)
        return TRUE;
    WceDsa* d = reinterpret_cast<WceDsa*>(hdsa);
    free(d->data);
    free(d);
    return TRUE;
}

extern "C" void WINAPI DSA_DestroyCallback_WCE(HDSA hdsa, PFNDAENUMCALLBACK pfnCB, void* pData)
{
    if (!hdsa)
        return;
    WceDsa* d = reinterpret_cast<WceDsa*>(hdsa);
    if (pfnCB)
    {
        for (int i = 0; i < d->count; ++i)
        {
            if (!pfnCB(d->data + i * d->itemSize, pData))
                break;
        }
    }
    DSA_Destroy_WCE(hdsa);
}

extern "C" void WINAPI DSA_EnumCallback_WCE(HDSA hdsa, PFNDAENUMCALLBACK pfnCB, void* pData)
{
    if (!hdsa || !pfnCB)
        return;
    WceDsa* d = reinterpret_cast<WceDsa*>(hdsa);
    for (int i = 0; i < d->count; ++i)
    {
        if (!pfnCB(d->data + i * d->itemSize, pData))
            break;
    }
}

extern "C" void* WINAPI DSA_GetItemPtr_WCE(HDSA hdsa, int i)
{
    WceDsa* d = reinterpret_cast<WceDsa*>(hdsa);
    if (!d || i < 0 || i >= d->count)
        return NULL;
    return d->data + i * d->itemSize;
}

extern "C" BOOL WINAPI DSA_GetItem_WCE(HDSA hdsa, int i, void* pitem)
{
    void* ptr = DSA_GetItemPtr_WCE(hdsa, i);
    if (!ptr || !pitem)
        return FALSE;
    WceDsa* d = reinterpret_cast<WceDsa*>(hdsa);
    memcpy(pitem, ptr, static_cast<size_t>(d->itemSize));
    return TRUE;
}

extern "C" BOOL WINAPI DSA_SetItem_WCE(HDSA hdsa, int i, const void* pitem)
{
    WceDsa* d = reinterpret_cast<WceDsa*>(hdsa);
    if (!d || !pitem || i < 0)
        return FALSE;
    if (i >= d->count)
    {
        int need = i + 1;
        if (need > d->alloc)
        {
            int nextAlloc = d->alloc + d->grow;
            if (nextAlloc < need)
                nextAlloc = need;
            unsigned char* nd = static_cast<unsigned char*>(realloc(d->data, static_cast<size_t>(nextAlloc) * static_cast<size_t>(d->itemSize)));
            if (!nd)
                return FALSE;
            memset(nd + d->alloc * d->itemSize, 0, static_cast<size_t>(nextAlloc - d->alloc) * static_cast<size_t>(d->itemSize));
            d->data = nd;
            d->alloc = nextAlloc;
        }
        d->count = need;
    }
    memcpy(d->data + i * d->itemSize, pitem, static_cast<size_t>(d->itemSize));
    return TRUE;
}

extern "C" int WINAPI DSA_InsertItem_WCE(HDSA hdsa, int i, const void* pitem)
{
    WceDsa* d = reinterpret_cast<WceDsa*>(hdsa);
    if (!d || !pitem)
        return -1;
    if (i < 0 || i > d->count)
        i = d->count;
    if (d->count + 1 > d->alloc)
    {
        int nextAlloc = d->alloc + d->grow;
        unsigned char* nd = static_cast<unsigned char*>(realloc(d->data, static_cast<size_t>(nextAlloc) * static_cast<size_t>(d->itemSize)));
        if (!nd)
            return -1;
        d->data = nd;
        d->alloc = nextAlloc;
    }
    if (i < d->count)
    {
        memmove(
            d->data + (i + 1) * d->itemSize,
            d->data + i * d->itemSize,
            static_cast<size_t>(d->count - i) * static_cast<size_t>(d->itemSize));
    }
    memcpy(d->data + i * d->itemSize, pitem, static_cast<size_t>(d->itemSize));
    d->count++;
    return i;
}

extern "C" BOOL WINAPI DSA_DeleteItem_WCE(HDSA hdsa, int i)
{
    WceDsa* d = reinterpret_cast<WceDsa*>(hdsa);
    if (!d || i < 0 || i >= d->count)
        return FALSE;
    if (i + 1 < d->count)
    {
        memmove(
            d->data + i * d->itemSize,
            d->data + (i + 1) * d->itemSize,
            static_cast<size_t>(d->count - i - 1) * static_cast<size_t>(d->itemSize));
    }
    d->count--;
    return TRUE;
}

extern "C" BOOL WINAPI DSA_DeleteAllItems_WCE(HDSA hdsa)
{
    WceDsa* d = reinterpret_cast<WceDsa*>(hdsa);
    if (!d)
        return FALSE;
    d->count = 0;
    return TRUE;
}

extern "C" HDSA WINAPI DSA_Clone_WCE(HDSA hdsa)
{
    WceDsa* src = reinterpret_cast<WceDsa*>(hdsa);
    if (!src)
        return NULL;
    HDSA dstH = DSA_Create_WCE(src->itemSize, src->grow);
    if (!dstH)
        return NULL;
    WceDsa* dst = reinterpret_cast<WceDsa*>(dstH);
    if (src->count > 0)
    {
        dst->data = static_cast<unsigned char*>(malloc(static_cast<size_t>(src->count) * static_cast<size_t>(src->itemSize)));
        if (!dst->data)
        {
            free(dst);
            return NULL;
        }
        memcpy(dst->data, src->data, static_cast<size_t>(src->count) * static_cast<size_t>(src->itemSize));
        dst->count = src->count;
        dst->alloc = src->count;
    }
    return dstH;
}

#ifndef DPAS_SORTED
#define DPAS_SORTED       0x0001
#endif
#ifndef DPAS_INSERTBEFORE
#define DPAS_INSERTBEFORE 0x0002
#endif
#ifndef DPAS_INSERTAFTER
#define DPAS_INSERTAFTER  0x0004
#endif

extern "C" int WINAPI DSA_Search_WCE(
    HDSA hdsa,
    const void* pFind,
    int iStart,
    PFNDACOMPARE pfnCompare,
    LPARAM lParam,
    UINT options)
{
    WceDsa* d = reinterpret_cast<WceDsa*>(hdsa);
    if (!d || !pfnCompare)
        return -1;

    if ((options & DPAS_SORTED) != 0)
    {
        int lo = 0;
        int hi = d->count;
        while (lo < hi)
        {
            int mid = lo + (hi - lo) / 2;
            int cmp = pfnCompare(
                const_cast<void*>(pFind),
                d->data + static_cast<size_t>(mid) * static_cast<size_t>(d->itemSize),
                lParam);
            if (cmp < 0)
            {
                hi = mid;
            }
            else if (cmp > 0)
            {
                lo = mid + 1;
            }
            else
            {
                if ((options & DPAS_INSERTBEFORE) != 0)
                {
                    while (mid > 0 && pfnCompare(
                        const_cast<void*>(pFind),
                        d->data + static_cast<size_t>(mid - 1) * static_cast<size_t>(d->itemSize),
                        lParam) == 0)
                    {
                        --mid;
                    }
                    return mid;
                }
                if ((options & DPAS_INSERTAFTER) != 0)
                {
                    while (mid + 1 < d->count && pfnCompare(
                        const_cast<void*>(pFind),
                        d->data + static_cast<size_t>(mid + 1) * static_cast<size_t>(d->itemSize),
                        lParam) == 0)
                    {
                        ++mid;
                    }
                    return mid + 1;
                }
                return mid;
            }
        }
        if ((options & (DPAS_INSERTBEFORE | DPAS_INSERTAFTER)) != 0)
            return lo;
        return -1;
    }

    for (int i = iStart < 0 ? 0 : iStart; i < d->count; ++i)
    {
        if (pfnCompare(
            const_cast<void*>(pFind),
            d->data + static_cast<size_t>(i) * static_cast<size_t>(d->itemSize),
            lParam) == 0)
        {
            return i;
        }
    }
    return -1;
}

extern "C" HDPA WINAPI DPA_Create_WCE(int cpGrow)
{
    WceDpa* d = static_cast<WceDpa*>(calloc(1, sizeof(WceDpa)));
    if (!d)
        return NULL;
    d->grow = cpGrow > 0 ? cpGrow : 8;
    return reinterpret_cast<HDPA>(d);
}

extern "C" BOOL WINAPI DPA_Destroy_WCE(HDPA hdpa)
{
    if (!hdpa)
        return TRUE;
    WceDpa* d = reinterpret_cast<WceDpa*>(hdpa);
    free(d->items);
    free(d);
    return TRUE;
}

extern "C" void WINAPI DPA_DestroyCallback_WCE(HDPA hdpa, PFNDAENUMCALLBACK pfnCB, void* pData)
{
    if (!hdpa)
        return;
    WceDpa* d = reinterpret_cast<WceDpa*>(hdpa);
    if (pfnCB)
    {
        for (int i = 0; i < d->count; ++i)
        {
            if (!pfnCB(d->items[i], pData))
                break;
        }
    }
    DPA_Destroy_WCE(hdpa);
}

extern "C" BOOL WINAPI DPA_Grow_WCE(HDPA hdpa, int cp)
{
    WceDpa* d = reinterpret_cast<WceDpa*>(hdpa);
    if (!d || cp < 0)
        return FALSE;
    if (cp <= d->alloc)
        return TRUE;

    const int grow = d->grow > 0 ? d->grow : 1;
    int nextAlloc = cp;
    // Round up to the next multiple of grow without overflowing int.
    if (cp <= 0x7FFFFFFF - (grow - 1))
    {
        nextAlloc = ((cp + grow - 1) / grow) * grow;
        if (nextAlloc < cp)
            nextAlloc = cp;
    }

    if (static_cast<size_t>(nextAlloc) > static_cast<size_t>(-1) / sizeof(void*))
        return FALSE;

    void** ni = static_cast<void**>(realloc(d->items, static_cast<size_t>(nextAlloc) * sizeof(void*)));
    if (!ni)
        return FALSE;
    memset(ni + d->alloc, 0, static_cast<size_t>(nextAlloc - d->alloc) * sizeof(void*));
    d->items = ni;
    d->alloc = nextAlloc;

    if (d->grow < 256)
    {
        int g2 = d->grow * 2;
        d->grow = g2 < 256 ? g2 : 256;
    }
    return TRUE;
}

extern "C" void* WINAPI DPA_GetPtr_WCE(HDPA hdpa, INT_PTR i)
{
    WceDpa* d = reinterpret_cast<WceDpa*>(hdpa);
    if (!d || i < 0 || i >= d->count)
        return NULL;
    return d->items[i];
}

extern "C" BOOL WINAPI DPA_SetPtr_WCE(HDPA hdpa, int i, void* p)
{
    WceDpa* d = reinterpret_cast<WceDpa*>(hdpa);
    if (!d || i < 0)
        return FALSE;
    if (i >= d->alloc && !DPA_Grow_WCE(hdpa, i + d->grow))
        return FALSE;
    if (i >= d->count)
        d->count = i + 1;
    d->items[i] = p;
    return TRUE;
}

extern "C" int WINAPI DPA_InsertPtr_WCE(HDPA hdpa, int i, void* p)
{
    WceDpa* d = reinterpret_cast<WceDpa*>(hdpa);
    if (!d)
        return -1;
    if (i < 0 || i > d->count)
        i = d->count;
    if (d->count + 1 > d->alloc && !DPA_Grow_WCE(hdpa, d->alloc + d->grow))
        return -1;
    if (i < d->count)
        memmove(d->items + i + 1, d->items + i, static_cast<size_t>(d->count - i) * sizeof(void*));
    d->items[i] = p;
    d->count++;
    return i;
}

extern "C" BOOL WINAPI DPA_Sort_WCE(HDPA hdpa, PFNDACOMPARE pfnCompare, LPARAM lParam)
{
    WceDpa* d = reinterpret_cast<WceDpa*>(hdpa);
    if (!d || !pfnCompare)
        return FALSE;
    for (int i = 1; i < d->count; ++i)
    {
        void* key = d->items[i];
        int j = i - 1;
        while (j >= 0 && pfnCompare(d->items[j], key, lParam) > 0)
        {
            d->items[j + 1] = d->items[j];
            --j;
        }
        d->items[j + 1] = key;
    }
    return TRUE;
}

extern "C" void* WINAPI DPA_DeletePtr_WCE(HDPA hdpa, int i)
{
    WceDpa* d = reinterpret_cast<WceDpa*>(hdpa);
    if (!d || i < 0 || i >= d->count)
        return NULL;
    void* removed = d->items[i];
    if (i + 1 < d->count)
        memmove(d->items + i, d->items + i + 1, static_cast<size_t>(d->count - i - 1) * sizeof(void*));
    d->count--;
    return removed;
}

extern "C" BOOL WINAPI DPA_DeleteAllPtrs_WCE(HDPA hdpa)
{
    WceDpa* d = reinterpret_cast<WceDpa*>(hdpa);
    if (!d)
        return FALSE;
    d->count = 0;
    return TRUE;
}

extern "C" int WINAPI DPA_GetPtrIndex_WCE(HDPA hdpa, const void* p)
{
    WceDpa* d = reinterpret_cast<WceDpa*>(hdpa);
    if (!d)
        return -1;
    for (int i = 0; i < d->count; ++i)
    {
        if (d->items[i] == p)
            return i;
    }
    return -1;
}

extern "C" int WINAPI DPA_Search_WCE(HDPA hdpa, void* pFind, int iStart, PFNDACOMPARE pfnCompare, LPARAM lParam, UINT options)
{
    WceDpa* d = reinterpret_cast<WceDpa*>(hdpa);
    if (!d || !pfnCompare)
        return -1;

    if ((options & DPAS_SORTED) != 0)
    {
        int lo = 0;
        int hi = d->count;
        while (lo < hi)
        {
            int mid = lo + (hi - lo) / 2;
            int cmp = pfnCompare(pFind, d->items[mid], lParam);
            if (cmp < 0)
            {
                hi = mid;
            }
            else if (cmp > 0)
            {
                lo = mid + 1;
            }
            else
            {
                if ((options & DPAS_INSERTBEFORE) != 0)
                {
                    while (mid > 0 && pfnCompare(pFind, d->items[mid - 1], lParam) == 0)
                        --mid;
                    return mid;
                }
                if ((options & DPAS_INSERTAFTER) != 0)
                {
                    while (mid + 1 < d->count && pfnCompare(pFind, d->items[mid + 1], lParam) == 0)
                        ++mid;
                    return mid + 1;
                }
                return mid;
            }
        }
        if ((options & (DPAS_INSERTBEFORE | DPAS_INSERTAFTER)) != 0)
            return lo;
        return -1;
    }

    for (int i = iStart < 0 ? 0 : iStart; i < d->count; ++i)
    {
        if (pfnCompare(pFind, d->items[i], lParam) == 0)
            return i;
    }
    return -1;
}

extern "C" BOOL WINAPI DSA_Sort_WCE(HDSA hdsa, PFNDACOMPARE pfnCompare, LPARAM lParam)
{
    WceDsa* d = reinterpret_cast<WceDsa*>(hdsa);
    if (!d || !pfnCompare)
        return FALSE;
    if (d->count <= 1)
        return TRUE;
    unsigned char* tmp = static_cast<unsigned char*>(malloc(static_cast<size_t>(d->itemSize)));
    if (!tmp)
        return FALSE;
    for (int i = 1; i < d->count; ++i)
    {
        memcpy(tmp, d->data + i * d->itemSize, static_cast<size_t>(d->itemSize));
        int j = i - 1;
        while (j >= 0 && pfnCompare(d->data + j * d->itemSize, tmp, lParam) > 0)
        {
            memcpy(d->data + (j + 1) * d->itemSize, d->data + j * d->itemSize, static_cast<size_t>(d->itemSize));
            --j;
        }
        memcpy(d->data + (j + 1) * d->itemSize, tmp, static_cast<size_t>(d->itemSize));
    }
    free(tmp);
    return TRUE;
}

extern "C" int WINAPI StrToIntW_WCE(LPCWSTR lpSrc)
{
    return lpSrc ? static_cast<int>(wcstol(lpSrc, NULL, 10)) : 0;
}

extern "C" DWORD WINAPI SHGetSysColor_WCE(int nIndex)
{
    return GetSysColor(nIndex & ~0x40000000);
}

extern "C" int WINAPI SHGetSystemMetrics_WCE(int nIndex)
{
    return GetSystemMetrics(nIndex);
}

// Owned bitmap cleanup for toolbars created via CreateToolbarEx_WCE when we
// pre-load a guest bitmap resource via LoadImageW to avoid comctl32 walking a
// manually-mapped WinCE PE image.
static const WCHAR kToolbarOwnedBmpProp[] = L"WCECL_ToolbarOwnedBmp";

struct WceToolbarOwnedBmpState
{
    WNDPROC origProc;
    HBITMAP hbm;
};

static LRESULT CALLBACK WceToolbarOwnedBmpProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam)
{
    WceToolbarOwnedBmpState* st = reinterpret_cast<WceToolbarOwnedBmpState*>(
        GetPropW(hwnd, kToolbarOwnedBmpProp));
    if (!st)
        return DefWindowProcW(hwnd, msg, wParam, lParam);
    WNDPROC orig = st->origProc;
    if (msg == WM_NCDESTROY)
    {
        RemovePropW(hwnd, kToolbarOwnedBmpProp);
        SetWindowLongPtrW(hwnd, GWLP_WNDPROC, reinterpret_cast<LONG_PTR>(orig));
        HBITMAP hbm = st->hbm;
        delete st;
        LRESULT res = CallWindowProcW(orig, hwnd, msg, wParam, lParam);
        if (hbm)
            DeleteObject(hbm);
        return res;
    }
    return CallWindowProcW(orig, hwnd, msg, wParam, lParam);
}

static HICON LoadSmallSharedIcon(HINSTANCE hInst, LPCWSTR pszIcon)
{
    const int cx = GetSystemMetrics(SM_CXSMICON);
    const int cy = GetSystemMetrics(SM_CYSMICON);
    HICON hIcon = static_cast<HICON>(LoadImageW(hInst, pszIcon, IMAGE_ICON, cx, cy, LR_SHARED));
    if (!hIcon)
    {
        HMODULE hSelf = GetModuleHandleW(NULL);
        if (hInst != hSelf)
            hIcon = static_cast<HICON>(LoadImageW(hSelf, pszIcon, IMAGE_ICON, cx, cy, LR_SHARED));
    }
    return hIcon;
}

extern "C" HWND WINAPI CreateToolbarEx_WCE(
    HWND hwnd, DWORD ws, UINT wID, int nBitmaps,
    HINSTANCE hBMInst, UINT_PTR wBMID,
    LPCTBBUTTON lpButtons, int iNumButtons,
    int dxButton, int dyButton, int dxBitmap, int dyBitmap,
    UINT uStructSize)
{
    if (uStructSize == 0)
        uStructSize = sizeof(TBBUTTON);

    HBITMAP ownedBmp = NULL;
    if (hBMInst != NULL && hBMInst != HINST_COMMCTRL && wBMID != 0 && wBMID <= 0xFFFFu)
    {
        if (nBitmaps <= 0)
        {
            // Never let desktop comctl32 walk a manually-mapped guest HINSTANCE.
            hBMInst = NULL;
            wBMID = 0;
        }
        else
        {
            ownedBmp = static_cast<HBITMAP>(LoadImageW(
                hBMInst, MAKEINTRESOURCEW(wBMID), IMAGE_BITMAP, 0, 0, LR_LOADMAP3DCOLORS));
            if (!ownedBmp)
            {
                HMODULE hSelf = GetModuleHandleW(NULL);
                if (hBMInst != hSelf)
                {
                    ownedBmp = static_cast<HBITMAP>(LoadImageW(
                        hSelf, MAKEINTRESOURCEW(wBMID), IMAGE_BITMAP, 0, 0, LR_LOADMAP3DCOLORS));
                }
            }
            if (ownedBmp)
            {
                hBMInst = NULL;
                wBMID = reinterpret_cast<UINT_PTR>(ownedBmp);
            }
            else
            {
                // Avoid letting desktop comctl32 dereference a manually-mapped guest HINSTANCE.
                nBitmaps = 0;
                hBMInst = NULL;
                wBMID = 0;
            }
        }
    }

    HWND hwndTB = ::CreateToolbarEx(
        hwnd, ws, wID, nBitmaps, hBMInst, wBMID, lpButtons, iNumButtons,
        dxButton, dyButton, dxBitmap, dyBitmap, uStructSize);
    if (!hwndTB)
    {
        if (ownedBmp)
        {
            const DWORD err = GetLastError();
            DeleteObject(ownedBmp);
            SetLastError(err);
        }
        return NULL;
    }

    if (ownedBmp)
    {
        WceToolbarOwnedBmpState* st = new (std::nothrow) WceToolbarOwnedBmpState();
        if (st)
        {
            st->hbm = ownedBmp;
            st->origProc = reinterpret_cast<WNDPROC>(GetWindowLongPtrW(hwndTB, GWLP_WNDPROC));
            if (st->origProc && SetPropW(hwndTB, kToolbarOwnedBmpProp, st))
            {
                if (!SetWindowLongPtrW(hwndTB, GWLP_WNDPROC, reinterpret_cast<LONG_PTR>(WceToolbarOwnedBmpProc)))
                {
                    RemovePropW(hwndTB, kToolbarOwnedBmpProp);
                    delete st;
                }
            }
            else
            {
                delete st;
                // Keep ownedBmp alive (small leak) rather than blanking toolbar icons.
            }
        }
    }
    return hwndTB;
}

extern "C" HPROPSHEETPAGE WINAPI CreatePropertySheetPageW_WCE(LPCPROPSHEETPAGEW lppsp)
{
    constexpr DWORD kMaxPropSheetPageSize = 64u * 1024u;
    if (!lppsp || lppsp->dwSize < PROPSHEETPAGEW_V1_SIZE || lppsp->dwSize > kMaxPropSheetPageSize)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return NULL;
    }

    // Preserve full caller dwSize (including custom trailing fields passed to
    // WM_INITDIALOG or Vista+ PROPSHEETPAGEW_V4) instead of truncating to sizeof(PROPSHEETPAGEW).
    std::vector<BYTE> buf(lppsp->dwSize, 0);
    memcpy(buf.data(), lppsp, lppsp->dwSize);
    PROPSHEETPAGEW* copy = reinterpret_cast<PROPSHEETPAGEW*>(buf.data());

    // Resolve guest dialog resource into PSP_DLGINDIRECT so desktop comctl32
    // does not try to walk a manually-mapped WinCE PE image.
    if (!(copy->dwFlags & PSP_DLGINDIRECT) && copy->pszTemplate != NULL)
    {
        HINSTANCE resInst = copy->hInstance;
        HRSRC hr = FindResourceW(resInst, copy->pszTemplate, RT_DIALOG);
        if (!hr && resInst != NULL)
        {
            HMODULE hSelf = GetModuleHandleW(NULL);
            if (resInst != hSelf)
            {
                resInst = hSelf;
                hr = FindResourceW(resInst, copy->pszTemplate, RT_DIALOG);
            }
        }
        if (hr)
        {
            HGLOBAL hg = LoadResource(resInst, hr);
            if (hg)
            {
                LPCVOID pRes = LockResource(hg);
                if (pRes)
                {
                    copy->dwFlags |= PSP_DLGINDIRECT;
                    copy->pResource = reinterpret_cast<LPCDLGTEMPLATEW>(pRes);
                }
            }
        }
    }

    if ((copy->dwFlags & PSP_USEICONID) && !(copy->dwFlags & PSP_USEHICON) &&
        copy->pszIcon != NULL && copy->hInstance != NULL)
    {
        HICON hIcon = LoadSmallSharedIcon(copy->hInstance, copy->pszIcon);
        if (hIcon)
        {
            copy->dwFlags = (copy->dwFlags & ~PSP_USEICONID) | PSP_USEHICON;
            copy->hIcon = hIcon;
        }
    }

    return ::CreatePropertySheetPageW(copy);
}

extern "C" INT_PTR WINAPI PropertySheetW_WCE(LPCPROPSHEETHEADERW lppsh)
{
    if (!lppsh || lppsh->dwSize < PROPSHEETHEADERW_V1_SIZE)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return -1;
    }

    const DWORD copyLen = (lppsh->dwSize < sizeof(PROPSHEETHEADERW))
        ? lppsh->dwSize
        : static_cast<DWORD>(sizeof(PROPSHEETHEADERW));
    PROPSHEETHEADERW copy = {};
    memcpy(&copy, lppsh, copyLen);
    copy.dwSize = copyLen;

    // Strip WinCE-only PSH_MAXIMIZE (0x00002000) which does not exist on desktop.
    constexpr DWORD kWcePshMaximize = 0x00002000u;
    copy.dwFlags &= ~kWcePshMaximize;

    if ((copy.dwFlags & PSH_USEICONID) && !(copy.dwFlags & PSH_USEHICON) &&
        copy.pszIcon != NULL && copy.hInstance != NULL)
    {
        HICON hIcon = LoadSmallSharedIcon(copy.hInstance, copy.pszIcon);
        if (hIcon)
        {
            copy.dwFlags = (copy.dwFlags & ~PSH_USEICONID) | PSH_USEHICON;
            copy.hIcon = hIcon;
        }
    }

    // If caller supplied an inline PROPSHEETPAGEW array, materialize each page
    // through CreatePropertySheetPageW_WCE so guest RT_DIALOG resources are resolved.
    if ((copy.dwFlags & PSH_PROPSHEETPAGE) && copy.ppsp != NULL && copy.nPages > 0)
    {
        std::vector<HPROPSHEETPAGE> pages;
        pages.reserve(copy.nPages);
        const BYTE* cur = reinterpret_cast<const BYTE*>(copy.ppsp);
        for (UINT i = 0; i < copy.nPages; ++i)
        {
            const PROPSHEETPAGEW* page = reinterpret_cast<const PROPSHEETPAGEW*>(cur);
            if (page->dwSize < PROPSHEETPAGEW_V1_SIZE)
            {
                for (HPROPSHEETPAGE hp : pages)
                    ::DestroyPropertySheetPage(hp);
                SetLastError(ERROR_INVALID_PARAMETER);
                return -1;
            }
            HPROPSHEETPAGE hpage = CreatePropertySheetPageW_WCE(page);
            if (!hpage)
            {
                for (HPROPSHEETPAGE hp : pages)
                    ::DestroyPropertySheetPage(hp);
                return -1;
            }
            pages.push_back(hpage);
            cur += page->dwSize;
        }
        copy.dwFlags &= ~PSH_PROPSHEETPAGE;
        copy.phpage = pages.data();
        return ::PropertySheetW(&copy);
    }

    return ::PropertySheetW(&copy);
}

// WinCE legacy toolbar creation helper: on WinCE this was a thin wrapper around
// CreateToolbarEx with the Pocket PC default button/bitmap metrics.
extern "C" HWND WINAPI CreateToolbar_WCE(HWND hwnd, DWORD ws, UINT wID, int nBitmaps,
                                         HINSTANCE hBMInst, UINT wBMID,
                                         LPCTBBUTTON lpButtons, int iNumButtons)
{
    return CreateToolbarEx_WCE(hwnd, ws, wID, nBitmaps, hBMInst, wBMID, lpButtons,
                               iNumButtons, 16, 15, 16, 15, sizeof(TBBUTTON));
}

// --- Remaining WinCE commctrl.dll helper APIs ---

extern "C" BOOL WINAPI IsCapEditAvailable_WCE(void)
{
    return TRUE;
}

// DSA_SetRange: copies nCount consecutive items to the DSA starting at iFirst.
// Uses the local WceDsa layout above (desktop comctl32 v5.82 has no DSA exports).
extern "C" BOOL WINAPI DSA_SetRange_WCE(void* hdsa, int iFirst, int nCount, const void* pItems)
{
    if (!hdsa || iFirst < 0 || nCount < 0 || (!pItems && nCount > 0))
        return FALSE;
    if (nCount == 0)
        return TRUE;
    if (iFirst > 0x7FFFFFFF - nCount)
        return FALSE;

    WceDsa* d = reinterpret_cast<WceDsa*>(hdsa);
    const int need = iFirst + nCount;
    if (need > d->alloc)
    {
        int nextAlloc = d->alloc + d->grow;
        if (nextAlloc < need)
            nextAlloc = need;
        unsigned char* nd = static_cast<unsigned char*>(
            realloc(d->data, static_cast<size_t>(nextAlloc) * static_cast<size_t>(d->itemSize)));
        if (!nd)
            return FALSE;
        memset(nd + d->alloc * d->itemSize, 0,
               static_cast<size_t>(nextAlloc - d->alloc) * static_cast<size_t>(d->itemSize));
        d->data = nd;
        d->alloc = nextAlloc;
    }
    if (need > d->count)
        d->count = need;
    memcpy(d->data + iFirst * d->itemSize, pItems,
           static_cast<size_t>(nCount) * static_cast<size_t>(d->itemSize));
    return TRUE;
}

#ifndef WCE_GRADIENT_HORIZONTAL
#define WCE_GRADIENT_HORIZONTAL 0x00000001u
#endif

// Solid-band gradient using plain GDI (no msimg32 dependency). The requested
// rectangle is split into up to 32 strips whose colour is linearly
// interpolated from crStart to crEnd, which looks smooth enough for the
// WinCE caption gradient usage.
extern "C" BOOL WINAPI SHDrawGradient_WCE(HDC hdc, const RECT* prc, COLORREF crStart,
                                           COLORREF crEnd, DWORD dwFlags)
{
    if (!hdc || !prc)
        return FALSE;

    const RECT rc = *prc;
    if (rc.right <= rc.left || rc.bottom <= rc.top)
        return FALSE;

    const BOOL horizontal = (dwFlags & WCE_GRADIENT_HORIZONTAL) != 0;
    const int strips = 32;
    const int startR = GetRValue(crStart);
    const int startG = GetGValue(crStart);
    const int startB = GetBValue(crStart);
    const int endR = GetRValue(crEnd);
    const int endG = GetGValue(crEnd);
    const int endB = GetBValue(crEnd);

    for (int i = 0; i < strips; ++i)
    {
        RECT band = rc;
        if (horizontal)
        {
            band.left = rc.left + static_cast<int>((static_cast<long long>(rc.right - rc.left) * i) / strips);
            band.right = rc.left + static_cast<int>((static_cast<long long>(rc.right - rc.left) * (i + 1)) / strips);
        }
        else
        {
            band.top = rc.top + static_cast<int>((static_cast<long long>(rc.bottom - rc.top) * i) / strips);
            band.bottom = rc.top + static_cast<int>((static_cast<long long>(rc.bottom - rc.top) * (i + 1)) / strips);
        }
        if (band.right <= band.left || band.bottom <= band.top)
            continue;

        const int num = (i * 255) / (strips - 1);
        const int den = 255 - num;
        const COLORREF cr = RGB(
            (startR * den + endR * num) / 255,
            (startG * den + endG * num) / 255,
            (startB * den + endB * num) / 255);

        HBRUSH brush = CreateSolidBrush(cr);
        if (!brush)
            return FALSE;
        FillRect(hdc, &band, brush);
        DeleteObject(brush);
    }
    return TRUE;
}

extern "C" BOOL WINAPI SHCreateDefaultGradient_WCE(HDC hdc, const RECT* prc, DWORD dwFlags)
{
    return SHDrawGradient_WCE(hdc, prc, GetSysColor(COLOR_ACTIVECAPTION),
                              GetSysColor(COLOR_GRADIENTACTIVECAPTION), dwFlags);
}

extern "C" int WINAPI SHDrawText_WCE(HDC hdc, LPCWSTR pszText, int cchText, LPRECT prc, UINT uFormat)
{
    return ::DrawTextW(hdc, pszText, cchText, prc, uFormat);
}

extern "C" BOOL WINAPI SHSetSysColors_WCE(int cElements, const INT* lpaElements,
                                           const COLORREF* lpaRgbValues)
{
    if (cElements < 0)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (cElements == 0)
        return TRUE;
    if (!lpaElements || !lpaRgbValues)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    // Do not mutate global host OS desktop colors from a WinCE guest app.
    return TRUE;
}

// WinCE allowed per-display-metric overrides through GWES; the desktop has no
// equivalent, so fail explicitly instead of silently ignoring the call.
extern "C" BOOL WINAPI SHSetSystemMetrics_WCE(int nIndex, int nValue)
{
    (void)nIndex;
    (void)nValue;
    SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return FALSE;
}

extern "C" BOOL WINAPI InitBoxSelectClass_WCE(void)
{
    return RegisterControlAliasClass(L"LISTBOX", L"BOXSELECT");
}

// Reader mode is a Pocket PC accessibility feature driven by GWES; a no-op is
// the correct behaviour on the desktop.
extern "C" void WINAPI DoReaderMode_WCE(LPVOID prmi)
{
    (void)prmi;
}

// --- MRU List API (in-memory, SRWLOCK protected) ---
// The desktop comctl32.dll does not provide a usable MRU implementation for
// the WinCE calling convention, so keep the lists entirely in this shim.
// Entries are kept most-recent-first; adding a duplicate moves it to the
// front and the list is trimmed to the caller supplied maximum.

#define WCE_MRU_BINARY 0x00000001u

struct WceMruEntry
{
    BOOL binary;
    std::wstring text;
    std::vector<BYTE> data;
};

struct WceMruList
{
    SRWLOCK lock;
    UINT maxItems;
    UINT flags;
    std::vector<WceMruEntry> entries;

    WceMruList() : maxItems(0), flags(0)
    {
        InitializeSRWLock(&lock);
    }
};

// Mirrors the WinCE MRUINFO layout. The A variant uses LPCSTR for lpszSubKey.
struct WceMruInfoW
{
    DWORD cbSize;
    UINT uMax;
    UINT fFlags;
    HKEY hKey;
    LPCWSTR lpszSubKey;
    void* lpfnCompare;
};

struct WceMruInfoA
{
    DWORD cbSize;
    UINT uMax;
    UINT fFlags;
    HKEY hKey;
    LPCSTR lpszSubKey;
    void* lpfnCompare;
};

static void WceMruTrimLocked(WceMruList* mru)
{
    if (mru->maxItems > 0 && mru->entries.size() > mru->maxItems)
        mru->entries.resize(mru->maxItems);
}

static HANDLE WceMruCreate(DWORD cbSize, UINT uMax, UINT fFlags)
{
    if (cbSize < 16 || uMax == 0)
        return NULL;
    WceMruList* mru = new (std::nothrow) WceMruList();
    if (!mru)
        return NULL;
    mru->maxItems = uMax;
    mru->flags = fFlags;
    return reinterpret_cast<HANDLE>(mru);
}

extern "C" HANDLE WINAPI CreateMRUListW_WCE(LPVOID lpmi)
{
    if (!lpmi)
        return NULL;
    const WceMruInfoW* mi = static_cast<const WceMruInfoW*>(lpmi);
    return WceMruCreate(mi->cbSize, mi->uMax, mi->fFlags);
}

extern "C" HANDLE WINAPI CreateMRUListA_WCE(LPVOID lpmi)
{
    if (!lpmi)
        return NULL;
    const WceMruInfoA* mi = static_cast<const WceMruInfoA*>(lpmi);
    return WceMruCreate(mi->cbSize, mi->uMax, mi->fFlags);
}

extern "C" int WINAPI FreeMRUList_WCE(HANDLE hMRU)
{
    if (!hMRU)
        return 0;
    delete reinterpret_cast<WceMruList*>(hMRU);
    return 1;
}

static int WceMruAddString(WceMruList* mru, const std::wstring& text)
{
    WceMruEntry entry;
    entry.binary = FALSE;
    entry.text = text;

    AcquireSRWLockExclusive(&mru->lock);
    size_t slot = mru->entries.size();
    for (size_t i = 0; i < mru->entries.size(); ++i)
    {
        if (!mru->entries[i].binary && _wcsicmp(mru->entries[i].text.c_str(), text.c_str()) == 0)
        {
            slot = i;
            break;
        }
    }
    if (slot < mru->entries.size())
        mru->entries.erase(mru->entries.begin() + static_cast<std::ptrdiff_t>(slot));
    mru->entries.insert(mru->entries.begin(), entry);
    WceMruTrimLocked(mru);
    // Documented MRU semantics: the new item is at slot 0 and its index is
    // returned; failure is reported as -1.
    ReleaseSRWLockExclusive(&mru->lock);
    return 0;
}

extern "C" int WINAPI AddMRUStringW_WCE(HANDLE hMRU, LPCWSTR szString)
{
    if (!hMRU || !szString)
        return -1;
    return WceMruAddString(reinterpret_cast<WceMruList*>(hMRU), std::wstring(szString));
}

extern "C" int WINAPI AddMRUStringA_WCE(HANDLE hMRU, LPCSTR szString)
{
    if (!hMRU || !szString)
        return -1;
    const int cch = MultiByteToWideChar(CP_ACP, 0, szString, -1, NULL, 0);
    if (cch <= 0)
        return -1;
    std::wstring wide(static_cast<size_t>(cch), L'\0');
    MultiByteToWideChar(CP_ACP, 0, szString, -1, &wide[0], cch);
    wide.resize(static_cast<size_t>(cch - 1));
    return WceMruAddString(reinterpret_cast<WceMruList*>(hMRU), wide);
}

extern "C" int WINAPI AddMRUData_WCE(HANDLE hMRU, LPCVOID lpData, UINT cbData)
{
    if (!hMRU || (!lpData && cbData > 0))
        return -1;
    WceMruList* mru = reinterpret_cast<WceMruList*>(hMRU);

    AcquireSRWLockExclusive(&mru->lock);
    WceMruEntry entry;
    entry.binary = TRUE;
    if (lpData && cbData > 0)
    {
        const BYTE* bytes = static_cast<const BYTE*>(lpData);
        entry.data.assign(bytes, bytes + cbData);
    }
    mru->entries.insert(mru->entries.begin(), entry);
    WceMruTrimLocked(mru);
    ReleaseSRWLockExclusive(&mru->lock);
    return 0;
}

extern "C" BOOL WINAPI DelMRUString_WCE(HANDLE hMRU, int nItem)
{
    if (!hMRU || nItem < 0)
        return FALSE;
    WceMruList* mru = reinterpret_cast<WceMruList*>(hMRU);
    AcquireSRWLockExclusive(&mru->lock);
    BOOL ok = FALSE;
    if (static_cast<size_t>(nItem) < mru->entries.size())
    {
        mru->entries.erase(mru->entries.begin() + nItem);
        ok = TRUE;
    }
    ReleaseSRWLockExclusive(&mru->lock);
    return ok;
}

static int WceMruEnumW(WceMruList* mru, int nItem, LPVOID lpData, UINT uLen)
{
    AcquireSRWLockShared(&mru->lock);
    if (nItem == -1)
    {
        const int count = static_cast<int>(mru->entries.size());
        ReleaseSRWLockShared(&mru->lock);
        return count;
    }
    if (nItem < 0 || static_cast<size_t>(nItem) >= mru->entries.size())
    {
        ReleaseSRWLockShared(&mru->lock);
        return -1;
    }
    const WceMruEntry& entry = mru->entries[static_cast<size_t>(nItem)];
    int result = -1;
    if (entry.binary)
    {
        const UINT cb = static_cast<UINT>(entry.data.size());
        if (lpData && uLen >= cb)
        {
            if (cb > 0)
                memcpy(lpData, entry.data.data(), cb);
            result = static_cast<int>(cb);
        }
    }
    else
    {
        const UINT cch = static_cast<UINT>(entry.text.size() + 1);
        if (lpData && uLen >= cch * sizeof(WCHAR))
        {
            memcpy(lpData, entry.text.c_str(), static_cast<size_t>(cch) * sizeof(WCHAR));
            result = static_cast<int>(cch);
        }
    }
    ReleaseSRWLockShared(&mru->lock);
    return result;
}

extern "C" int WINAPI EnumMRUListW_WCE(HANDLE hMRU, int nItem, LPVOID lpData, UINT uLen)
{
    if (!hMRU)
        return -1;
    return WceMruEnumW(reinterpret_cast<WceMruList*>(hMRU), nItem, lpData, uLen);
}

extern "C" int WINAPI EnumMRUListA_WCE(HANDLE hMRU, int nItem, LPVOID lpData, UINT uLen)
{
    if (!hMRU)
        return -1;
    WceMruList* mru = reinterpret_cast<WceMruList*>(hMRU);

    AcquireSRWLockShared(&mru->lock);
    if (nItem == -1)
    {
        const int count = static_cast<int>(mru->entries.size());
        ReleaseSRWLockShared(&mru->lock);
        return count;
    }
    if (nItem < 0 || static_cast<size_t>(nItem) >= mru->entries.size())
    {
        ReleaseSRWLockShared(&mru->lock);
        return -1;
    }
    const WceMruEntry& entry = mru->entries[static_cast<size_t>(nItem)];
    int result = -1;
    if (entry.binary)
    {
        const UINT cb = static_cast<UINT>(entry.data.size());
        if (lpData && uLen >= cb)
        {
            if (cb > 0)
                memcpy(lpData, entry.data.data(), cb);
            result = static_cast<int>(cb);
        }
    }
    else if (lpData && uLen > 0)
    {
        const int cch = WideCharToMultiByte(CP_ACP, 0, entry.text.c_str(), -1,
                                            static_cast<LPSTR>(lpData),
                                            static_cast<int>(uLen), NULL, NULL);
        if (cch > 0)
            result = cch;
    }
    ReleaseSRWLockShared(&mru->lock);
    return result;
}

static int WceMruFindStringW(WceMruList* mru, const std::wstring& text)
{
    AcquireSRWLockShared(&mru->lock);
    int found = -1;
    for (size_t i = 0; i < mru->entries.size(); ++i)
    {
        if (!mru->entries[i].binary &&
            _wcsicmp(mru->entries[i].text.c_str(), text.c_str()) == 0)
        {
            found = static_cast<int>(i);
            break;
        }
    }
    ReleaseSRWLockShared(&mru->lock);
    return found;
}

extern "C" int WINAPI FindMRUStringW_WCE(HANDLE hMRU, LPCWSTR szString, LPINT lpiSlot)
{
    if (lpiSlot)
        *lpiSlot = -1;
    if (!hMRU || !szString)
        return -1;
    const int found = WceMruFindStringW(reinterpret_cast<WceMruList*>(hMRU),
                                        std::wstring(szString));
    if (found >= 0 && lpiSlot)
        *lpiSlot = found;
    return found;
}

extern "C" int WINAPI FindMRUStringA_WCE(HANDLE hMRU, LPCSTR szString, LPINT lpiSlot)
{
    if (lpiSlot)
        *lpiSlot = -1;
    if (!hMRU || !szString)
        return -1;
    const int cch = MultiByteToWideChar(CP_ACP, 0, szString, -1, NULL, 0);
    if (cch <= 0)
        return -1;
    std::wstring wide(static_cast<size_t>(cch), L'\0');
    MultiByteToWideChar(CP_ACP, 0, szString, -1, &wide[0], cch);
    wide.resize(static_cast<size_t>(cch - 1));

    const int found = WceMruFindStringW(reinterpret_cast<WceMruList*>(hMRU), wide);
    if (found >= 0 && lpiSlot)
        *lpiSlot = found;
    return found;
}

extern "C" int WINAPI FindMRUData_WCE(HANDLE hMRU, LPCVOID lpData, UINT cbData, LPINT lpiSlot)
{
    if (lpiSlot)
        *lpiSlot = -1;
    if (!hMRU || (!lpData && cbData > 0))
        return -1;

    WceMruList* mru = reinterpret_cast<WceMruList*>(hMRU);
    AcquireSRWLockShared(&mru->lock);
    int found = -1;
    for (size_t i = 0; i < mru->entries.size(); ++i)
    {
        const WceMruEntry& entry = mru->entries[i];
        if (!entry.binary || entry.data.size() != cbData)
            continue;
        if (cbData == 0 || memcmp(entry.data.data(), lpData, cbData) == 0)
        {
            found = static_cast<int>(i);
            break;
        }
    }
    ReleaseSRWLockShared(&mru->lock);
    if (found >= 0 && lpiSlot)
        *lpiSlot = found;
    return found;
}

extern "C" int WINAPI PopulateComboWithMRU_WCE(HANDLE hMRU, HWND hwndCombo)
{
    if (!hMRU || !hwndCombo)
        return 0;
    WceMruList* mru = reinterpret_cast<WceMruList*>(hMRU);

    AcquireSRWLockShared(&mru->lock);
    int added = 0;
    for (size_t i = 0; i < mru->entries.size(); ++i)
    {
        if (mru->entries[i].binary)
            continue;
        if (SendMessageW(hwndCombo, CB_ADDSTRING, 0,
                         reinterpret_cast<LPARAM>(mru->entries[i].text.c_str())) >= 0)
            ++added;
    }
    ReleaseSRWLockShared(&mru->lock);
    return added;
}

extern "C" int WINAPI PopulateMenuWithMRU_WCE(HANDLE hMRU, HMENU hMenu, UINT uPos, UINT idFirst)
{
    if (!hMRU || !hMenu)
        return 0;
    WceMruList* mru = reinterpret_cast<WceMruList*>(hMRU);

    AcquireSRWLockShared(&mru->lock);
    int added = 0;
    for (size_t i = 0; i < mru->entries.size(); ++i)
    {
        if (mru->entries[i].binary)
            continue;
        if (InsertMenuW(hMenu, uPos + static_cast<UINT>(added), MF_BYPOSITION | MF_STRING,
                        idFirst + static_cast<UINT>(added),
                        mru->entries[i].text.c_str()))
            ++added;
    }
    ReleaseSRWLockShared(&mru->lock);
    return added;
}
