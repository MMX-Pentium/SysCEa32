// Pocket PC menu-bar window class and SHCreateMenuBar / SHCommandBar helpers
// for the aygshell.dll shim.

#include "aygshell_internal.h"

static const WCHAR kPropMenuBarHwnd[]  = L"WCE_AYG_MB_HWND";
static const WCHAR kPropMenuBarState[] = L"WCE_AYG_MB_STATE";
static const WCHAR kClassSipPref[]     = L"SIPPREF";
static const WCHAR kClassCapEdit[]     = L"CAPEDIT";
static const WCHAR kClassMenuBar[]     = L"WCE_SHMENUBAR";

static const int kMaxMenuBarButtons = 32;

struct WceMenuBarButton {
    UINT  idCommand;
    HMENU hSubMenu;
    BYTE  fsState;
    BYTE  fsStyle;
    BOOL  isSeparator;
    WCHAR text[128];
};

struct WceMenuBarState {
    HWND             hwndParent;
    HINSTANCE        hInstRes;
    HMENU            hMenu;
    DWORD            flags;
    int              buttonCount;
    WceMenuBarButton buttons[kMaxMenuBarButtons];
};

static WceMenuBarState* GetMbState(HWND hwndMB)
{
    return hwndMB ? reinterpret_cast<WceMenuBarState*>(GetPropW(hwndMB, kPropMenuBarState)) : NULL;
}

static HMENU FindSubMenuByIdOrIndex(HMENU hMenu, UINT idOrIndex)
{
    if (!hMenu)
        return NULL;
    int count = GetMenuItemCount(hMenu);
    for (int i = 0; i < count; ++i)
    {
        MENUITEMINFOW mii = {};
        mii.cbSize = sizeof(mii);
        mii.fMask = MIIM_ID | MIIM_SUBMENU;
        if (GetMenuItemInfoW(hMenu, static_cast<UINT>(i), TRUE, &mii))
        {
            if (mii.wID == idOrIndex && mii.hSubMenu)
                return mii.hSubMenu;
        }
    }
    if (static_cast<int>(idOrIndex) < count)
        return GetSubMenu(hMenu, static_cast<int>(idOrIndex));
    return NULL;
}

static int FindMbButtonIndex(WceMenuBarState* st, WPARAM wParam, BOOL byIndex)
{
    if (!st)
        return -1;
    if (byIndex)
    {
        int idx = static_cast<int>(wParam);
        return (idx >= 0 && idx < st->buttonCount) ? idx : -1;
    }
    for (int i = 0; i < st->buttonCount; ++i)
    {
        if (!st->buttons[i].isSeparator && st->buttons[i].idCommand == static_cast<UINT>(wParam))
            return i;
    }
    return -1;
}

static int GetMbMenuPos(const WceMenuBarState* st, int btnIdx)
{
    if (!st || btnIdx < 0 || btnIdx >= st->buttonCount || st->buttons[btnIdx].isSeparator)
        return -1;
    int menuPos = 0;
    for (int i = 0; i < btnIdx; ++i)
    {
        if (!st->buttons[i].isSeparator)
            ++menuPos;
    }
    return menuPos;
}

static void SyncMbButtonToMenu(WceMenuBarState* st, int btnIdx)
{
    if (!st || !st->hMenu)
        return;
    int menuPos = GetMbMenuPos(st, btnIdx);
    if (menuPos < 0)
        return;
    WceMenuBarButton& btn = st->buttons[btnIdx];
    MENUITEMINFOW mii = {};
    mii.cbSize = sizeof(mii);
    mii.fMask = MIIM_ID | MIIM_STRING | MIIM_STATE;
    mii.wID = btn.idCommand;
    mii.dwTypeData = btn.text[0] ? btn.text : const_cast<LPWSTR>(L" ");
    mii.fState = (btn.fsState & TBSTATE_ENABLED) ? MFS_ENABLED : MFS_DISABLED;
    SetMenuItemInfoW(st->hMenu, static_cast<UINT>(menuPos), TRUE, &mii);
    if (st->hwndParent && GetMenu(st->hwndParent) == st->hMenu)
        DrawMenuBar(st->hwndParent);
}

static void CopyButtonTextFromPtrOrRes(WceMenuBarState* st, DWORD_PTR ptrOrId, WCHAR* dst, size_t dstChars)
{
    dst[0] = L'\0';
    if (!ptrOrId)
        return;
    if (IS_INTRESOURCE(ptrOrId))
    {
        UINT id = static_cast<UINT>(ptrOrId);
        if (st && st->hInstRes)
            LoadStringW(st->hInstRes, id, dst, static_cast<int>(dstChars));
        if (!dst[0])
            LoadStringW(GetModuleHandleW(NULL), id, dst, static_cast<int>(dstChars));
    }
    else
    {
        wcsncpy(dst, reinterpret_cast<LPCWSTR>(ptrOrId), dstChars - 1);
        dst[dstChars - 1] = L'\0';
    }
}

static void PopulateButtonsFromMenu(WceMenuBarState* st)
{
    if (!st || !st->hMenu)
        return;
    int count = GetMenuItemCount(st->hMenu);
    if (count < 0)
        count = 0;
    if (count > kMaxMenuBarButtons)
        count = kMaxMenuBarButtons;
    st->buttonCount = count;
    for (int i = 0; i < count; ++i)
    {
        WceMenuBarButton& btn = st->buttons[i];
        memset(&btn, 0, sizeof(btn));
        MENUITEMINFOW mii = {};
        mii.cbSize = sizeof(mii);
        mii.fMask = MIIM_ID | MIIM_SUBMENU | MIIM_STATE | MIIM_STRING | MIIM_FTYPE;
        mii.dwTypeData = btn.text;
        mii.cch = _countof(btn.text);
        if (GetMenuItemInfoW(st->hMenu, static_cast<UINT>(i), TRUE, &mii))
        {
            btn.idCommand = mii.wID;
            btn.hSubMenu = mii.hSubMenu;
            btn.isSeparator = (mii.fType & MFT_SEPARATOR) != 0;
            btn.fsState = (mii.fState & MFS_DISABLED) ? 0 : TBSTATE_ENABLED;
        }
        else
        {
            btn.fsState = TBSTATE_ENABLED;
        }
    }
}

static BOOL LoadMenuBarFromRcData(HINSTANCE hRes, UINT rcId, WceMenuBarState* st)
{
    HINSTANCE resMod = hRes ? hRes : GetModuleHandleW(NULL);
    HRSRC hrsrc = FindResourceW(resMod, MAKEINTRESOURCEW(rcId), RT_RCDATA);
    if (!hrsrc && resMod != GetModuleHandleW(NULL))
    {
        resMod = GetModuleHandleW(NULL);
        hrsrc = FindResourceW(resMod, MAKEINTRESOURCEW(rcId), RT_RCDATA);
    }
    if (!hrsrc)
        return FALSE;
    DWORD cb = SizeofResource(resMod, hrsrc);
    HGLOBAL hg = LoadResource(resMod, hrsrc);
    const WORD* words = hg ? reinterpret_cast<const WORD*>(LockResource(hg)) : NULL;
    if (!words || cb < 4)
        return FALSE;
    DWORD wordCount = cb / sizeof(WORD);
    WORD wMenuId = words[0];
    WORD cButtons = words[1];
    HMENU hMenu = NULL;
    if (wMenuId != 0)
    {
        hMenu = LoadMenuW(resMod, MAKEINTRESOURCEW(wMenuId));
        if (!hMenu && resMod != GetModuleHandleW(NULL))
            hMenu = LoadMenuW(GetModuleHandleW(NULL), MAKEINTRESOURCEW(wMenuId));
    }
    if (!hMenu)
        hMenu = CreateMenu();
    int count = static_cast<int>(cButtons);
    if (count > kMaxMenuBarButtons)
        count = kMaxMenuBarButtons;
    while (count > 0 && static_cast<DWORD>(2 + count * 7) > wordCount)
        --count;
    st->hInstRes = resMod;
    st->hMenu = hMenu;
    st->buttonCount = count;
    int origMenuCount = hMenu ? GetMenuItemCount(hMenu) : 0;
    if (origMenuCount < 0)
        origMenuCount = 0;
    bool inPlaceMatch = (hMenu != NULL && origMenuCount == count);
    for (int b = 0; b < count; ++b)
    {
        const WORD* bw = words + 2 + b * 7;
        UINT idCommand = bw[1];
        BYTE fsState = static_cast<BYTE>(bw[2]);
        BYTE fsStyle = static_cast<BYTE>(bw[3]);
        WORD idsText = bw[4];
        WORD iSubMenu = bw[6];
        WceMenuBarButton& btn = st->buttons[b];
        memset(&btn, 0, sizeof(btn));
        btn.idCommand = idCommand;
        btn.fsState = fsState ? fsState : TBSTATE_ENABLED;
        btn.fsStyle = fsStyle;
        btn.isSeparator = (fsStyle & TBSTYLE_SEP) != 0;
        btn.hSubMenu = (hMenu && iSubMenu != 0xFFFF) ? GetSubMenu(hMenu, static_cast<int>(iSubMenu)) : NULL;
        if (idsText != 0)
        {
            if (!LoadStringW(resMod, idsText, btn.text, _countof(btn.text)) && resMod != GetModuleHandleW(NULL))
                LoadStringW(GetModuleHandleW(NULL), idsText, btn.text, _countof(btn.text));
        }
        if (!btn.text[0] && hMenu && iSubMenu != 0xFFFF)
            GetMenuStringW(hMenu, static_cast<UINT>(iSubMenu), btn.text, _countof(btn.text), MF_BYPOSITION);
        if (!btn.text[0] && hMenu && b < origMenuCount)
            GetMenuStringW(hMenu, static_cast<UINT>(b), btn.text, _countof(btn.text), MF_BYPOSITION);
        if (!btn.text[0])
            wcscpy(btn.text, L" ");
        if (inPlaceMatch && !btn.isSeparator)
        {
            if ((iSubMenu != 0xFFFF) != (GetSubMenu(hMenu, b) != NULL))
                inPlaceMatch = false;
        }
    }
    if (inPlaceMatch)
    {
        for (int b = 0; b < count; ++b)
        {
            if (!st->buttons[b].isSeparator)
                SyncMbButtonToMenu(st, b);
        }
    }
    else if (hMenu)
    {
        for (int b = 0; b < count; ++b)
        {
            WceMenuBarButton& btn = st->buttons[b];
            if (btn.isSeparator)
                continue;
            WORD iSubMenu = words[2 + b * 7 + 6];
            int menuPos = -1;
            if (b < origMenuCount && ((iSubMenu != 0xFFFF) == (GetSubMenu(hMenu, b) != NULL)))
                menuPos = b;
            else if (iSubMenu != 0xFFFF && GetSubMenu(hMenu, static_cast<int>(iSubMenu)) != NULL)
                menuPos = static_cast<int>(iSubMenu);
            if (menuPos >= 0)
            {
                MENUITEMINFOW mii = {};
                mii.cbSize = sizeof(mii);
                mii.fMask = MIIM_ID | MIIM_STRING | MIIM_STATE;
                mii.wID = btn.idCommand;
                mii.dwTypeData = btn.text;
                mii.fState = (btn.fsState & TBSTATE_ENABLED) ? MFS_ENABLED : MFS_DISABLED;
                SetMenuItemInfoW(hMenu, static_cast<UINT>(menuPos), TRUE, &mii);
            }
            else
            {
                AppendMenuW(hMenu, MF_STRING, btn.idCommand, btn.text);
            }
        }
    }
    return TRUE;
}

static LRESULT CALLBACK WceMenuBarWndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam)
{
    WceMenuBarState* st = GetMbState(hwnd);

    switch (msg)
    {
    case SHCMBM_GETMENU:
        if (st && st->hMenu)
            return reinterpret_cast<LRESULT>(st->hMenu);
        if (st && st->hwndParent)
            return reinterpret_cast<LRESULT>(GetMenu(st->hwndParent));
        return 0;

    case SHCMBM_GETSUBMENU:
    {
        UINT targetId = (lParam != 0) ? static_cast<UINT>(lParam) : static_cast<UINT>(wParam);
        int idx = FindMbButtonIndex(st, targetId, FALSE);
        if (idx >= 0 && st->buttons[idx].hSubMenu)
            return reinterpret_cast<LRESULT>(st->buttons[idx].hSubMenu);
        HMENU hm = (st && st->hMenu) ? st->hMenu : (st && st->hwndParent ? GetMenu(st->hwndParent) : NULL);
        return reinterpret_cast<LRESULT>(FindSubMenuByIdOrIndex(hm, static_cast<UINT>(lParam)));
    }

    case SHCMBM_SETSUBMENU:
        if (st && st->hMenu)
        {
            int idx = FindMbButtonIndex(st, wParam, FALSE);
            if (idx >= 0)
            {
                HMENU oldSub = st->buttons[idx].hSubMenu;
                st->buttons[idx].hSubMenu = reinterpret_cast<HMENU>(lParam);
                MENUITEMINFOW mii = {};
                mii.cbSize = sizeof(mii);
                mii.fMask = MIIM_SUBMENU;
                mii.hSubMenu = st->buttons[idx].hSubMenu;
                SetMenuItemInfoW(st->hMenu, static_cast<UINT>(GetMbMenuPos(st, idx)), TRUE, &mii);
                if (st->hwndParent && GetMenu(st->hwndParent) == st->hMenu)
                    DrawMenuBar(st->hwndParent);
                return reinterpret_cast<LRESULT>(oldSub);
            }
            HMENU oldSub = FindSubMenuByIdOrIndex(st->hMenu, static_cast<UINT>(wParam));
            MENUITEMINFOW mii = {};
            mii.cbSize = sizeof(mii);
            mii.fMask = MIIM_SUBMENU;
            mii.hSubMenu = reinterpret_cast<HMENU>(lParam);
            SetMenuItemInfoW(st->hMenu, static_cast<UINT>(wParam), FALSE, &mii);
            if (st->hwndParent)
                DrawMenuBar(st->hwndParent);
            return reinterpret_cast<LRESULT>(oldSub);
        }
        return 0;

    case SHCMBM_OVERRIDEKEY:
        return TRUE;

    case TB_SETBUTTONINFOW:
    case TB_SETBUTTONINFOA:
    {
        if (!st || !lParam)
            return FALSE;
        const TBBUTTONINFOW* tbbi = reinterpret_cast<const TBBUTTONINFOW*>(lParam);
        if (tbbi->cbSize < offsetof(TBBUTTONINFOW, cchText))
            return FALSE;
        int idx = FindMbButtonIndex(st, wParam, (tbbi->dwMask & TBIF_BYINDEX) != 0);
        if (idx < 0)
            return FALSE;
        WceMenuBarButton& btn = st->buttons[idx];
        if (tbbi->dwMask & TBIF_COMMAND)
            btn.idCommand = static_cast<UINT>(tbbi->idCommand);
        if (tbbi->dwMask & TBIF_STATE)
            btn.fsState = tbbi->fsState;
        if (tbbi->dwMask & TBIF_STYLE)
        {
            btn.fsStyle = tbbi->fsStyle;
            btn.isSeparator = (btn.fsStyle & TBSTYLE_SEP) != 0;
        }
        if (tbbi->dwMask & TBIF_TEXT)
        {
            DWORD_PTR ptrOrId = reinterpret_cast<DWORD_PTR>(tbbi->pszText);
            if (msg == TB_SETBUTTONINFOW || IS_INTRESOURCE(ptrOrId))
                CopyButtonTextFromPtrOrRes(st, ptrOrId, btn.text, _countof(btn.text));
            else
            {
                btn.text[0] = L'\0';
                MultiByteToWideChar(CP_ACP, 0, reinterpret_cast<LPCSTR>(ptrOrId), -1,
                    btn.text, static_cast<int>(_countof(btn.text)));
                btn.text[_countof(btn.text) - 1] = L'\0';
            }
        }
        SyncMbButtonToMenu(st, idx);
        return TRUE;
    }

    case TB_GETBUTTONINFOW:
    case TB_GETBUTTONINFOA:
    {
        if (!st || !lParam)
            return -1;
        TBBUTTONINFOW* tbbi = reinterpret_cast<TBBUTTONINFOW*>(lParam);
        if (tbbi->cbSize < offsetof(TBBUTTONINFOW, cchText))
            return -1;
        int idx = FindMbButtonIndex(st, wParam, (tbbi->dwMask & TBIF_BYINDEX) != 0);
        if (idx < 0)
            return -1;
        const WceMenuBarButton& btn = st->buttons[idx];
        if (tbbi->dwMask & TBIF_COMMAND)
            tbbi->idCommand = static_cast<int>(btn.idCommand);
        if (tbbi->dwMask & TBIF_STATE)
            tbbi->fsState = btn.fsState;
        if (tbbi->dwMask & TBIF_STYLE)
            tbbi->fsStyle = btn.fsStyle;
        if ((tbbi->dwMask & TBIF_TEXT) && tbbi->pszText && tbbi->cchText > 0)
        {
            if (msg == TB_GETBUTTONINFOW)
            {
                wcsncpy(tbbi->pszText, btn.text, static_cast<size_t>(tbbi->cchText - 1));
                tbbi->pszText[tbbi->cchText - 1] = L'\0';
            }
            else
            {
                LPSTR text = reinterpret_cast<LPSTR>(tbbi->pszText);
                text[0] = '\0';
                WideCharToMultiByte(CP_ACP, 0, btn.text, -1, text, tbbi->cchText, NULL, NULL);
                text[tbbi->cchText - 1] = '\0';
            }
        }
        return idx;
    }

    case TB_BUTTONCOUNT:
        return st ? st->buttonCount : 0;

    case TB_COMMANDTOINDEX:
        return FindMbButtonIndex(st, wParam, FALSE);

    case TB_GETBUTTON:
    {
        if (!st || !lParam)
            return FALSE;
        int idx = static_cast<int>(wParam);
        if (idx < 0 || idx >= st->buttonCount)
            return FALSE;
        TBBUTTON* ptb = reinterpret_cast<TBBUTTON*>(lParam);
        memset(ptb, 0, sizeof(*ptb));
        ptb->iBitmap = I_IMAGENONE;
        ptb->idCommand = static_cast<int>(st->buttons[idx].idCommand);
        ptb->fsState = st->buttons[idx].fsState;
        ptb->fsStyle = st->buttons[idx].fsStyle;
        return TRUE;
    }

    case TB_INSERTBUTTONW:
    case TB_INSERTBUTTONA:
    case TB_ADDBUTTONSW:
    case TB_ADDBUTTONSA:
    {
        if (!st || !lParam)
            return FALSE;
        bool append = (msg == TB_ADDBUTTONSW || msg == TB_ADDBUTTONSA);
        bool wide = (msg == TB_INSERTBUTTONW || msg == TB_ADDBUTTONSW);
        int count = append ? static_cast<int>(wParam) : 1;
        const TBBUTTON* buttons = reinterpret_cast<const TBBUTTON*>(lParam);
        for (int k = 0; k < count; ++k)
        {
            if (st->buttonCount >= kMaxMenuBarButtons)
                return FALSE;
            int insertIdx = append ? st->buttonCount :
                ((wParam <= static_cast<WPARAM>(st->buttonCount)) ? static_cast<int>(wParam) : st->buttonCount);
            for (int i = st->buttonCount; i > insertIdx; --i)
                st->buttons[i] = st->buttons[i - 1];
            ++st->buttonCount;
            const TBBUTTON& tb = buttons[k];
            WceMenuBarButton& btn = st->buttons[insertIdx];
            memset(&btn, 0, sizeof(btn));
            btn.idCommand = static_cast<UINT>(tb.idCommand);
            btn.fsState = tb.fsState;
            btn.fsStyle = tb.fsStyle;
            btn.isSeparator = (tb.fsStyle & TBSTYLE_SEP) != 0;
            if (tb.iString != 0)
            {
                DWORD_PTR ptrOrId = static_cast<DWORD_PTR>(tb.iString);
                if (wide || IS_INTRESOURCE(ptrOrId))
                    CopyButtonTextFromPtrOrRes(st, ptrOrId, btn.text, _countof(btn.text));
                else
                {
                    MultiByteToWideChar(CP_ACP, 0, reinterpret_cast<LPCSTR>(ptrOrId), -1,
                        btn.text, static_cast<int>(_countof(btn.text)));
                    btn.text[_countof(btn.text) - 1] = L'\0';
                }
            }
            if (!btn.isSeparator && st->hMenu)
            {
                int menuPos = GetMbMenuPos(st, insertIdx);
                InsertMenuW(st->hMenu, static_cast<UINT>(menuPos), MF_BYPOSITION | MF_STRING |
                    ((btn.fsState & TBSTATE_ENABLED) ? MF_ENABLED : MF_DISABLED),
                    btn.idCommand, btn.text[0] ? btn.text : L" ");
                if (st->hwndParent && GetMenu(st->hwndParent) == st->hMenu)
                    DrawMenuBar(st->hwndParent);
            }
        }
        return TRUE;
    }

    case TB_DELETEBUTTON:
    {
        int idx = static_cast<int>(wParam);
        if (!st || idx < 0 || idx >= st->buttonCount)
            return FALSE;
        if (!st->buttons[idx].isSeparator && st->hMenu)
        {
            int menuPos = GetMbMenuPos(st, idx);
            if (menuPos >= 0)
                DeleteMenu(st->hMenu, static_cast<UINT>(menuPos), MF_BYPOSITION);
            if (st->hwndParent && GetMenu(st->hwndParent) == st->hMenu)
                DrawMenuBar(st->hwndParent);
        }
        for (int i = idx; i < st->buttonCount - 1; ++i)
            st->buttons[i] = st->buttons[i + 1];
        --st->buttonCount;
        return TRUE;
    }

    case TB_ENABLEBUTTON:
    {
        int idx = FindMbButtonIndex(st, wParam, FALSE);
        if (idx >= 0)
        {
            if (LOWORD(lParam))
                st->buttons[idx].fsState |= TBSTATE_ENABLED;
            else
                st->buttons[idx].fsState &= ~TBSTATE_ENABLED;
            SyncMbButtonToMenu(st, idx);
            return TRUE;
        }
        if (st && st->hMenu)
        {
            EnableMenuItem(st->hMenu, static_cast<UINT>(wParam),
                MF_BYCOMMAND | (LOWORD(lParam) ? MF_ENABLED : MF_GRAYED));
            if (st->hwndParent)
                DrawMenuBar(st->hwndParent);
            return TRUE;
        }
        return FALSE;
    }

    case TB_SETSTATE:
    {
        int idx = FindMbButtonIndex(st, wParam, FALSE);
        if (idx < 0)
            return FALSE;
        st->buttons[idx].fsState = static_cast<BYTE>(LOWORD(lParam));
        SyncMbButtonToMenu(st, idx);
        return TRUE;
    }

    case TB_GETSTATE:
    {
        int idx = FindMbButtonIndex(st, wParam, FALSE);
        return (idx >= 0) ? st->buttons[idx].fsState : -1;
    }

    case TB_CHECKBUTTON:
    {
        int idx = FindMbButtonIndex(st, wParam, FALSE);
        if (idx < 0)
            return FALSE;
        if (LOWORD(lParam))
            st->buttons[idx].fsState |= TBSTATE_CHECKED;
        else
            st->buttons[idx].fsState &= ~TBSTATE_CHECKED;
        return TRUE;
    }

    case WM_SHOWWINDOW:
        if (wParam && st && st->hMenu && st->hwndParent && GetMenu(st->hwndParent) == NULL)
        {
            SetMenu(st->hwndParent, st->hMenu);
            DrawMenuBar(st->hwndParent);
        }
        break;

    case WM_NCDESTROY:
        if (st)
        {
            if (st->hwndParent && st->hMenu && GetMenu(st->hwndParent) == st->hMenu)
                SetMenu(st->hwndParent, NULL);
            if (st->hwndParent && GetPropW(st->hwndParent, kPropMenuBarHwnd) == hwnd)
                RemovePropW(st->hwndParent, kPropMenuBarHwnd);
            RemovePropW(hwnd, kPropMenuBarState);
            free(st);
        }
        break;
    }

    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

static LRESULT CALLBACK SipPrefWndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam)
{
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

void RegisterPocketPcClasses(HINSTANCE hInst)
{
    WNDCLASSW wc = {};
    if (!GetClassInfoW(hInst, kClassSipPref, &wc))
    {
        wc.style = CS_GLOBALCLASS;
        wc.lpfnWndProc = SipPrefWndProc;
        wc.hInstance = hInst;
        wc.lpszClassName = kClassSipPref;
        RegisterClassW(&wc);
    }

    WNDCLASSW mb = {};
    if (!GetClassInfoW(hInst, kClassMenuBar, &mb))
    {
        mb.style = CS_GLOBALCLASS;
        mb.lpfnWndProc = WceMenuBarWndProc;
        mb.hInstance = hInst;
        mb.lpszClassName = kClassMenuBar;
        RegisterClassW(&mb);
    }

    WNDCLASSW ce = {};
    if (!GetClassInfoW(hInst, kClassCapEdit, &ce))
    {
        WNDCLASSW editCls = {};
        if (GetClassInfoW(NULL, L"EDIT", &editCls))
        {
            editCls.style |= CS_GLOBALCLASS;
            editCls.hInstance = hInst;
            editCls.lpszClassName = kClassCapEdit;
            RegisterClassW(&editCls);
        }
    }
}

extern "C" {

BOOL WINAPI SHCreateMenuBar_WCE(WCE_SHMENUBARINFO* pmbi)
{
    if (!pmbi || pmbi->cbSize < offsetof(WCE_SHMENUBARINFO, clrBk))
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    RegisterPocketPcClasses(g_hModule ? g_hModule : GetModuleHandleW(NULL));

    WceMenuBarState* st = static_cast<WceMenuBarState*>(calloc(1, sizeof(WceMenuBarState)));
    if (!st)
        return FALSE;
    st->hwndParent = pmbi->hwndParent;
    st->flags = pmbi->dwFlags;

    if ((pmbi->dwFlags & SHCMBF_HMENU) != 0)
    {
        st->hMenu = reinterpret_cast<HMENU>(static_cast<UINT_PTR>(pmbi->nToolBarId));
        PopulateButtonsFromMenu(st);
    }
    else if ((pmbi->dwFlags & SHCMBF_EMPTYBAR) == 0 && pmbi->nToolBarId != 0)
    {
        HINSTANCE hRes = pmbi->hInstRes ? pmbi->hInstRes : GetModuleHandleW(NULL);
        st->hInstRes = hRes;
        if (!LoadMenuBarFromRcData(hRes, pmbi->nToolBarId, st))
        {
            HMENU hMenu = LoadMenuW(hRes, MAKEINTRESOURCEW(pmbi->nToolBarId));
            if (!hMenu && hRes != GetModuleHandleW(NULL))
                hMenu = LoadMenuW(GetModuleHandleW(NULL), MAKEINTRESOURCEW(pmbi->nToolBarId));
            st->hMenu = hMenu;
            PopulateButtonsFromMenu(st);
        }
    }

    RECT rcParent = {};
    int mbY = 0;
    int mbW = 0;
    if (pmbi->hwndParent && GetClientRect(pmbi->hwndParent, &rcParent))
    {
        mbY = rcParent.bottom;
        mbW = rcParent.right - rcParent.left;
    }
    HWND hwndMB = CreateWindowExW(
        0,
        kClassMenuBar,
        L"",
        WS_CHILD,
        0, mbY, mbW, 0,
        pmbi->hwndParent,
        NULL,
        g_hModule ? g_hModule : GetModuleHandleW(NULL),
        NULL);
    if (!hwndMB)
    {
        free(st);
        return FALSE;
    }
    SetPropW(hwndMB, kPropMenuBarState, reinterpret_cast<HANDLE>(st));

    if (pmbi->hwndParent)
    {
        SetPropW(pmbi->hwndParent, kPropMenuBarHwnd, reinterpret_cast<HANDLE>(hwndMB));
        if (st->hMenu && (pmbi->dwFlags & SHCMBF_HIDDEN) == 0)
        {
            // Detach/free any synthetic single-item OK menu before attaching the app menu.
            if (reinterpret_cast<INT_PTR>(GetPropW(
                    pmbi->hwndParent, WCECL_PROP_CAPTION_OK_MENU)) ==
                WCECL_CAPTION_OK_OWNED_MENU)
                RemoveSyntheticCaptionOk(pmbi->hwndParent);
            SetMenu(pmbi->hwndParent, st->hMenu);
            DrawMenuBar(pmbi->hwndParent);
        }
    }

    pmbi->hwndMB = hwndMB;
    return TRUE;
}

HWND WINAPI SHFindMenuBar_WCE(HWND hwnd)
{
    if (!hwnd)
        return NULL;
    return reinterpret_cast<HWND>(GetPropW(hwnd, kPropMenuBarHwnd));
}

BOOL WINAPI SHCommandBar_EnableCommand_WCE(HWND hwndCB, UINT uCmd, BOOL fEnable)
{
    return static_cast<BOOL>(SendMessageW(hwndCB, TB_ENABLEBUTTON, uCmd, MAKELPARAM(fEnable, 0)));
}

BOOL WINAPI SHCommandBar_GetClientRect_WCE(HWND hwndCB, LPRECT prc)
{
    return hwndCB && prc ? GetClientRect(hwndCB, prc) : FALSE;
}

HWND WINAPI SHCommandBar_GetCommandBarByID_WCE(HWND hwnd, UINT id)
{
    if (!hwnd)
        return NULL;

    if (id != 0)
    {
        HWND h = GetDlgItem(hwnd, static_cast<int>(id));
        if (h)
            return h;
    }

    HWND hMenuBar = reinterpret_cast<HWND>(GetPropW(hwnd, kPropMenuBarHwnd));
    if (hMenuBar && IsWindow(hMenuBar) &&
        (id == 0 || static_cast<UINT>(GetDlgCtrlID(hMenuBar)) == id))
        return hMenuBar;
    return NULL;
}

} // extern "C"
