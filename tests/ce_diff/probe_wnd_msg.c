/*
 * Differential probes: window class metadata, window text, user data and
 * subclassing, visibility/enable state, parent/child links, window geometry,
 * posted-message dispatch, window properties, timers, and window identity.
 */

#include "probe_common.h"

#define PROBE_GROUP "wnd_msg"

/* Every case registers and unregisters its own class so a failure in one
 * case cannot leak state into the next one. */
static const WCHAR kClsClassInfo[] = L"WceDiffMsgClsInfo";
static const WCHAR kClsClassInfoMissing[] = L"WceDiffMsgClsInfoMissing";
static const WCHAR kClsText[] = L"WceDiffMsgText";
static const WCHAR kClsUserData[] = L"WceDiffMsgUserData";
static const WCHAR kClsShow[] = L"WceDiffMsgShow";
static const WCHAR kClsParent[] = L"WceDiffMsgParent";
static const WCHAR kClsMove[] = L"WceDiffMsgMove";
static const WCHAR kClsPost[] = L"WceDiffMsgPost";
static const WCHAR kClsProp[] = L"WceDiffMsgProp";
static const WCHAR kClsTimer[] = L"WceDiffMsgTimer";
static const WCHAR kClsFind[] = L"WceDiffMsgFind";
static const WCHAR kFindTitle[] = L"WceDiffMsgFindTitle_5A17";
static const WCHAR kFindTitleMissing[] = L"WceDiffMsgFindTitle_NoSuch";
static const WCHAR kTextBody[] = L"WceDiffText";
static const WCHAR kPropName[] = L"WceDiffMsgPropName";
static const WCHAR kPropNameMissing[] = L"WceDiffMsgPropNameMissing";

/* Scratch buffers in .bss to keep WinCE 64 KiB stack pressure minimal. */
static WCHAR g_wndMsgText[MAX_PATH];
static WCHAR g_wndMsgSmall[8];
static DWORD g_wndMsgPropValue;

/* Subclassing state.  The saved procedure is restored before DestroyWindow. */
static WNDPROC g_wndMsgSavedProc;
static int g_wndMsgSubclassHits;
static WPARAM g_wndMsgSubclassWp;
static LPARAM g_wndMsgSubclassLp;

/* Posted-message recording for PeekMessageW/DispatchMessageW. */
static int g_wndMsgPostHits;
static WPARAM g_wndMsgPostWp;
static LPARAM g_wndMsgPostLp;

static LRESULT CALLBACK WndMsgDefProc(HWND hwnd, UINT msg, WPARAM wParam,
                                      LPARAM lParam)
{
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

static LRESULT CALLBACK WndMsgSubclassProc(HWND hwnd, UINT msg, WPARAM wParam,
                                           LPARAM lParam)
{
    if (msg == WM_USER + 7) {
        ++g_wndMsgSubclassHits;
        g_wndMsgSubclassWp = wParam;
        g_wndMsgSubclassLp = lParam;
        return 0x5A5A;
    }
    return CallWindowProcW(g_wndMsgSavedProc, hwnd, msg, wParam, lParam);
}

static LRESULT CALLBACK WndMsgPostProc(HWND hwnd, UINT msg, WPARAM wParam,
                                       LPARAM lParam)
{
    if (msg == WM_USER + 11) {
        ++g_wndMsgPostHits;
        g_wndMsgPostWp = wParam;
        g_wndMsgPostLp = lParam;
        return 0x77;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

static ATOM RegisterWndMsgClass(HINSTANCE hInst, LPCWSTR name, WNDPROC proc)
{
    WNDCLASSW wc;

    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = proc;
    wc.hInstance = hInst;
    wc.lpszClassName = name;
    return RegisterClassW(&wc);
}

static HWND CreateWndMsgWindow(HINSTANCE hInst, LPCWSTR cls, LPCWSTR title,
                               DWORD style, int x, int y, int cx, int cy,
                               HWND parent)
{
    return CreateWindowExW(0, cls, title, style, x, y, cx, cy,
                           parent, NULL, hInst, NULL);
}

void RunWndMsgTests(HINSTANCE hInst)
{
    DWORD eb, ea;

    /* 1. GetClassInfoW for a registered and a missing class, then
     *    GetClassNameW with a full-size and a deliberately short buffer. */
    {
        WNDCLASSW info;
        ATOM atom;
        BOOL gotInfo = FALSE;
        BOOL gotMissing = FALSE;
        int infoOk = 0;
        HWND hwnd = NULL;
        int nameLen = 0;
        int smallLen = 0;
        int smallOk = 0;
        int ok;

        memset(&info, 0, sizeof(info));
        memset(g_wndMsgSmall, 0, sizeof(g_wndMsgSmall));
        g_wndMsgText[0] = 0;

        eb = BeginSentinelError();
        atom = RegisterWndMsgClass(hInst, kClsClassInfo, WndMsgDefProc);
        if (atom != 0) {
            gotInfo = GetClassInfoW(hInst, kClsClassInfo, &info);
            infoOk = (gotInfo != FALSE && info.lpfnWndProc != NULL &&
                      info.lpszClassName != NULL &&
                      wcscmp(info.lpszClassName, kClsClassInfo) == 0);
            gotMissing = GetClassInfoW(hInst, kClsClassInfoMissing, &info);
            hwnd = CreateWndMsgWindow(hInst, kClsClassInfo,
                                      L"WceDiffMsgClsTitle",
                                      WS_POPUP, 10, 10, 80, 60, NULL);
            if (hwnd != NULL) {
                nameLen = GetClassNameW(hwnd, g_wndMsgText, MAX_PATH);
                smallLen = GetClassNameW(hwnd, g_wndMsgSmall, 4);
            }
        }
        ea = GetLastError();

        smallOk = (smallLen == 0) ||
                  (smallLen > 0 && smallLen < 4 &&
                   wcsncmp(g_wndMsgSmall, kClsClassInfo,
                           (size_t)smallLen) == 0);
        ok = (atom != 0 && infoOk && gotMissing == FALSE && hwnd != NULL &&
              nameLen == (int)wcslen(kClsClassInfo) &&
              wcscmp(g_wndMsgText, kClsClassInfo) == 0 && smallOk);

        EmitCase("wnd.class_info_and_name", PROBE_GROUP, ok, (long long)ok,
                 eb, ea, g_wndMsgText, NULL, NULL, "ignore", NULL);

        if (hwnd != NULL)
            DestroyWindow(hwnd);
        if (atom != 0)
            UnregisterClassW(kClsClassInfo, hInst);
    }

    /* 2. SetWindowTextW / GetWindowTextLengthW / GetWindowTextW, including
     *    a truncated read and the empty string. */
    {
        ATOM atom;
        HWND hwnd = NULL;
        BOOL setOk = FALSE;
        BOOL setEmptyOk = FALSE;
        int len = -1;
        int got = -1;
        int truncLen = -1;
        int emptyLen = -1;
        int emptyGot = -1;
        int truncOk = 0;
        int ok;

        memset(g_wndMsgSmall, 0, sizeof(g_wndMsgSmall));
        g_wndMsgText[0] = 0;
        g_wbufA[0] = 0;

        eb = BeginSentinelError();
        atom = RegisterWndMsgClass(hInst, kClsText, WndMsgDefProc);
        if (atom != 0) {
            hwnd = CreateWndMsgWindow(hInst, kClsText, L"WceDiffMsgTextTitle",
                                      WS_POPUP, 10, 10, 80, 60, NULL);
        }
        if (hwnd != NULL) {
            setOk = SetWindowTextW(hwnd, kTextBody);
            len = GetWindowTextLengthW(hwnd);
            got = GetWindowTextW(hwnd, g_wndMsgText, MAX_PATH);
            truncLen = GetWindowTextW(hwnd, g_wndMsgSmall, 5);
            setEmptyOk = SetWindowTextW(hwnd, L"");
            emptyLen = GetWindowTextLengthW(hwnd);
            emptyGot = GetWindowTextW(hwnd, g_wbufA, MAX_PATH);
        }
        ea = GetLastError();

        truncOk = (truncLen == 4 && g_wndMsgSmall[4] == 0 &&
                   wcsncmp(g_wndMsgSmall, kTextBody, 4) == 0);
        ok = (hwnd != NULL && setOk != FALSE &&
              len == (int)wcslen(kTextBody) && got == len &&
              wcscmp(g_wndMsgText, kTextBody) == 0 && truncOk &&
              setEmptyOk != FALSE && emptyLen == 0 && emptyGot == 0 &&
              g_wbufA[0] == 0);

        EmitCase("wnd.text_and_length", PROBE_GROUP, ok, (long long)got,
                 eb, ea, g_wndMsgText, NULL, NULL, "ignore", NULL);

        if (hwnd != NULL)
            DestroyWindow(hwnd);
        if (atom != 0)
            UnregisterClassW(kClsText, hInst);
    }

    /* 3. GWL_USERDATA roundtrip and in-process subclassing through
     *    GWL_WNDPROC.  The subclass returns a fixed value for WM_USER+7 and
     *    forwards every other message through CallWindowProcW. */
    {
        ATOM atom;
        HWND hwnd = NULL;
        LONG gotUd = 0;
        LONG oldProc = 0;
        LONG restored = 0;
        LRESULT userRet = 0;
        LRESULT defRet = 0;
        int udOk = 0;
        int subclassOk = 0;
        int restoreOk = 0;
        int ok;

        g_wndMsgSubclassHits = 0;
        g_wndMsgSubclassWp = 0;
        g_wndMsgSubclassLp = 0;
        g_wndMsgSavedProc = NULL;

        eb = BeginSentinelError();
        atom = RegisterWndMsgClass(hInst, kClsUserData, WndMsgDefProc);
        if (atom != 0) {
            hwnd = CreateWndMsgWindow(hInst, kClsUserData,
                                      L"WceDiffMsgUdTitle",
                                      WS_POPUP, 10, 10, 80, 60, NULL);
        }
        if (hwnd != NULL) {
            SetWindowLongW(hwnd, GWL_USERDATA, (LONG)0x12345678);
            gotUd = GetWindowLongW(hwnd, GWL_USERDATA);
            udOk = (gotUd == (LONG)0x12345678);

            oldProc = SetWindowLongW(hwnd, GWL_WNDPROC,
                                     (LONG)(LONG_PTR)WndMsgSubclassProc);
            if (oldProc != 0) {
                g_wndMsgSavedProc = (WNDPROC)(LONG_PTR)oldProc;
                userRet = SendMessageW(hwnd, WM_USER + 7, 0x11, 0x22);
                defRet = SendMessageW(hwnd, WM_USER + 8, 0, 0);
                restored = SetWindowLongW(hwnd, GWL_WNDPROC, oldProc);
                restoreOk = (restored ==
                             (LONG)(LONG_PTR)WndMsgSubclassProc);
                subclassOk = (userRet == 0x5A5A && defRet == 0 &&
                              g_wndMsgSubclassHits == 1 &&
                              g_wndMsgSubclassWp == 0x11 &&
                              g_wndMsgSubclassLp == 0x22);
            }
        }
        ea = GetLastError();

        ok = (hwnd != NULL && udOk && subclassOk && restoreOk);
        EmitCase("wnd.long_userdata_and_subclass", PROBE_GROUP, ok,
                 (long long)ok, eb, ea, NULL, NULL, NULL, "ignore", NULL);

        if (hwnd != NULL)
            DestroyWindow(hwnd);
        if (atom != 0)
            UnregisterClassW(kClsUserData, hInst);
    }

    /* 4. ShowWindow/IsWindowVisible and EnableWindow/IsWindowEnabled. */
    {
        ATOM atom;
        HWND hwnd = NULL;
        BOOL prevShow = FALSE;
        BOOL prevHide = FALSE;
        BOOL prevDisable = FALSE;
        BOOL prevEnable = FALSE;
        int visInitial = 0;
        int visShown = 0;
        int visHidden = 0;
        int enDisabled = 0;
        int enEnabled = 0;
        int ok;

        eb = BeginSentinelError();
        atom = RegisterWndMsgClass(hInst, kClsShow, WndMsgDefProc);
        if (atom != 0) {
            hwnd = CreateWndMsgWindow(hInst, kClsShow, L"WceDiffMsgShowTitle",
                                      WS_POPUP, 10, 10, 80, 60, NULL);
        }
        if (hwnd != NULL) {
            visInitial = IsWindowVisible(hwnd);
            prevShow = ShowWindow(hwnd, SW_SHOW);
            visShown = IsWindowVisible(hwnd);
            prevHide = ShowWindow(hwnd, SW_HIDE);
            visHidden = IsWindowVisible(hwnd);

            prevDisable = EnableWindow(hwnd, FALSE);
            enDisabled = IsWindowEnabled(hwnd);
            prevEnable = EnableWindow(hwnd, TRUE);
            enEnabled = IsWindowEnabled(hwnd);
        }
        ea = GetLastError();

        ok = (hwnd != NULL && visInitial == 0 && prevShow == FALSE &&
              visShown != 0 && prevHide != FALSE && visHidden == 0 &&
              prevDisable == FALSE && enDisabled == 0 &&
              prevEnable != FALSE && enEnabled != 0);
        EmitCase("wnd.show_enable_visibility", PROBE_GROUP, ok,
                 (long long)ok, eb, ea, NULL, NULL, NULL, "ignore", NULL);

        if (hwnd != NULL)
            DestroyWindow(hwnd);
        if (atom != 0)
            UnregisterClassW(kClsShow, hInst);
    }

    /* 5. Parent/child links and reparenting with SetParent. */
    {
        ATOM atom;
        HWND parent1 = NULL;
        HWND parent2 = NULL;
        HWND child = NULL;
        HWND oldParent = NULL;
        int p1Ok = 0;
        int c1Ok = 0;
        int setOk = 0;
        int p2Ok = 0;
        int c2Ok = 0;
        int notOldOk = 0;
        int ok;

        eb = BeginSentinelError();
        atom = RegisterWndMsgClass(hInst, kClsParent, WndMsgDefProc);
        if (atom != 0) {
            parent1 = CreateWndMsgWindow(hInst, kClsParent, L"WceDiffParent1",
                                         WS_POPUP, 10, 10, 200, 150, NULL);
            parent2 = CreateWndMsgWindow(hInst, kClsParent, L"WceDiffParent2",
                                         WS_POPUP, 20, 20, 200, 150, NULL);
            if (parent1 != NULL) {
                child = CreateWndMsgWindow(hInst, kClsParent,
                                           L"WceDiffChild", WS_CHILD,
                                           5, 5, 50, 40, parent1);
            }
        }
        if (parent1 != NULL && child != NULL) {
            p1Ok = (GetParent(child) == parent1);
            c1Ok = (IsChild(parent1, child) != FALSE);
        }
        if (child != NULL && parent2 != NULL) {
            oldParent = SetParent(child, parent2);
            setOk = (oldParent == parent1);
            p2Ok = (GetParent(child) == parent2);
            c2Ok = (IsChild(parent2, child) != FALSE);
            notOldOk = (IsChild(parent1, child) == FALSE);
        }
        ea = GetLastError();

        ok = (atom != 0 && parent1 != NULL && parent2 != NULL &&
              child != NULL && p1Ok && c1Ok && setOk && p2Ok && c2Ok &&
              notOldOk);
        EmitCase("wnd.parent_child_rel", PROBE_GROUP, ok, (long long)ok,
                 eb, ea, NULL, NULL, NULL, "ignore", NULL);

        if (child != NULL)
            DestroyWindow(child);
        if (parent1 != NULL)
            DestroyWindow(parent1);
        if (parent2 != NULL)
            DestroyWindow(parent2);
        if (atom != 0)
            UnregisterClassW(kClsParent, hInst);
    }

    /* 6. MoveWindow and SetWindowPos must update the window rectangle; for
     *    an unadorned WS_POPUP the client rectangle tracks it as well. */
    {
        ATOM atom;
        HWND hwnd = NULL;
        RECT wr;
        RECT cr;
        BOOL gotInitial = FALSE;
        BOOL moved = FALSE;
        BOOL gotMoved = FALSE;
        BOOL posOk = FALSE;
        BOOL gotPos = FALSE;
        int sizeInitial = 0;
        int sizeMoved = 0;
        int sizePos = 0;
        int ok;

        memset(&wr, 0, sizeof(wr));
        memset(&cr, 0, sizeof(cr));

        eb = BeginSentinelError();
        atom = RegisterWndMsgClass(hInst, kClsMove, WndMsgDefProc);
        if (atom != 0) {
            hwnd = CreateWndMsgWindow(hInst, kClsMove, L"WceDiffMoveTitle",
                                      WS_POPUP, 10, 10, 120, 90, NULL);
        }
        if (hwnd != NULL) {
            gotInitial = GetWindowRect(hwnd, &wr);
            gotInitial = GetClientRect(hwnd, &cr) && gotInitial;
            sizeInitial = (wr.right - wr.left == 120 &&
                           wr.bottom - wr.top == 90 &&
                           cr.right == 120 && cr.bottom == 90);

            moved = MoveWindow(hwnd, 40, 50, 150, 110, TRUE);
            gotMoved = GetWindowRect(hwnd, &wr);
            gotMoved = GetClientRect(hwnd, &cr) && gotMoved;
            sizeMoved = (wr.right - wr.left == 150 &&
                         wr.bottom - wr.top == 110 &&
                         cr.right == 150 && cr.bottom == 110);

            posOk = SetWindowPos(hwnd, NULL, 60, 70, 130, 100,
                                 SWP_NOZORDER | SWP_NOACTIVATE);
            gotPos = GetWindowRect(hwnd, &wr);
            gotPos = GetClientRect(hwnd, &cr) && gotPos;
            sizePos = (wr.right - wr.left == 130 &&
                       wr.bottom - wr.top == 100 &&
                       cr.right == 130 && cr.bottom == 100);
        }
        ea = GetLastError();

        ok = (hwnd != NULL && gotInitial != FALSE && sizeInitial &&
              moved != FALSE && gotMoved != FALSE && sizeMoved &&
              posOk != FALSE && gotPos != FALSE && sizePos);
        EmitCase("wnd.move_and_setwindowpos", PROBE_GROUP, ok,
                 (long long)ok, eb, ea, NULL, NULL, NULL, "ignore", NULL);

        if (hwnd != NULL)
            DestroyWindow(hwnd);
        if (atom != 0)
            UnregisterClassW(kClsMove, hInst);
    }

    /* 7. Post a user message, inspect and dispatch it with PeekMessageW /
     *    TranslateMessage / DispatchMessageW, then post and read WM_QUIT.
     *    Every queue drain is bounded by a fixed iteration count. */
    {
        ATOM atom;
        HWND hwnd = NULL;
        MSG msg;
        MSG drain;
        BOOL posted = FALSE;
        BOOL peekKeep = FALSE;
        BOOL peekGet = FALSE;
        BOOL quitSeen = FALSE;
        LRESULT dispatchRet = 0;
        LONG quitCode = -1;
        int queueOk = 0;
        int dispatchOk = 0;
        int i;
        int ok;

        memset(&msg, 0, sizeof(msg));
        memset(&drain, 0, sizeof(drain));
        g_wndMsgPostHits = 0;
        g_wndMsgPostWp = 0;
        g_wndMsgPostLp = 0;

        eb = BeginSentinelError();
        atom = RegisterWndMsgClass(hInst, kClsPost, WndMsgPostProc);
        if (atom != 0) {
            hwnd = CreateWndMsgWindow(hInst, kClsPost, L"WceDiffPostTitle",
                                      WS_POPUP, 10, 10, 80, 60, NULL);
        }
        if (hwnd != NULL) {
            /* Drain any pre-existing messages so PM_NOREMOVE sees WM_USER+11. */
            for (i = 0; i < 16; ++i) {
                if (!PeekMessageW(&drain, NULL, 0, 0, PM_REMOVE))
                    break;
            }
            posted = PostMessageW(hwnd, WM_USER + 11, 0x12, 0x34);
            if (posted != FALSE) {
                peekKeep = PeekMessageW(&msg, NULL, 0, 0, PM_NOREMOVE);
                queueOk = (peekKeep != FALSE && msg.hwnd == hwnd &&
                           msg.message == WM_USER + 11 &&
                           msg.wParam == 0x12 && msg.lParam == 0x34);
                if (queueOk) {
                    peekGet = PeekMessageW(&msg, NULL, WM_USER + 11,
                                           WM_USER + 11, PM_REMOVE);
                }
            }
            if (queueOk && peekGet != FALSE &&
                msg.message == WM_USER + 11 &&
                msg.wParam == 0x12 && msg.lParam == 0x34) {
                TranslateMessage(&msg);
                dispatchRet = DispatchMessageW(&msg);
                dispatchOk = (dispatchRet == 0x77 &&
                              g_wndMsgPostHits == 1 &&
                              g_wndMsgPostWp == 0x12 &&
                              g_wndMsgPostLp == 0x34);
            }

            /* Drop anything else that was queued before posting WM_QUIT. */
            for (i = 0; i < 16; ++i) {
                if (!PeekMessageW(&drain, NULL, 0, 0, PM_REMOVE))
                    break;
            }

            PostQuitMessage(42);
            quitSeen = PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE);
            if (quitSeen != FALSE && msg.message == WM_QUIT)
                quitCode = (LONG)msg.wParam;

            /* Bounded final drain; normally the WM_QUIT read emptied it. */
            for (i = 0; i < 16; ++i) {
                if (!PeekMessageW(&drain, NULL, 0, 0, PM_REMOVE))
                    break;
            }
        }
        ea = GetLastError();

        ok = (hwnd != NULL && posted != FALSE && queueOk && peekGet != FALSE &&
              dispatchOk && quitSeen != FALSE && quitCode == 42);
        EmitCase("wnd.post_peek_dispatch_quit", PROBE_GROUP, ok,
                 (long long)quitCode, eb, ea, NULL, NULL, NULL, "ignore",
                 NULL);

        if (hwnd != NULL)
            DestroyWindow(hwnd);
        if (atom != 0)
            UnregisterClassW(kClsPost, hInst);
    }

    /* 8. SetPropW / GetPropW / RemovePropW roundtrip, including a missing
     *    property returning NULL. */
    {
        ATOM atom;
        HWND hwnd = NULL;
        HANDLE stored = (HANDLE)(UINT_PTR)&g_wndMsgPropValue;
        HANDLE got = NULL;
        HANDLE miss = NULL;
        HANDLE removed = NULL;
        HANDLE after = NULL;
        BOOL setOk = FALSE;
        int ok;

        eb = BeginSentinelError();
        atom = RegisterWndMsgClass(hInst, kClsProp, WndMsgDefProc);
        if (atom != 0) {
            hwnd = CreateWndMsgWindow(hInst, kClsProp, L"WceDiffPropTitle",
                                      WS_POPUP, 10, 10, 80, 60, NULL);
        }
        if (hwnd != NULL) {
            setOk = SetPropW(hwnd, kPropName, stored);
            got = GetPropW(hwnd, kPropName);
            miss = GetPropW(hwnd, kPropNameMissing);
            removed = RemovePropW(hwnd, kPropName);
            after = GetPropW(hwnd, kPropName);
        }
        ea = GetLastError();

        ok = (hwnd != NULL && setOk != FALSE && got == stored &&
              miss == NULL && removed == stored && after == NULL);
        EmitCase("wnd.prop_roundtrip", PROBE_GROUP, ok, (long long)ok,
                 eb, ea, NULL, NULL, NULL, "ignore", NULL);

        /* Defensive cleanup if the explicit RemovePropW above did not take. */
        if (hwnd != NULL && after != NULL)
            RemovePropW(hwnd, kPropName);
        if (hwnd != NULL)
            DestroyWindow(hwnd);
        if (atom != 0)
            UnregisterClassW(kClsProp, hInst);
    }

    /* 9. SetTimer returns a non-zero id, KillTimer removes it, and killing
     *    an unknown id fails. */
    {
        ATOM atom;
        HWND hwnd = NULL;
        UINT_PTR timerId = 0;
        BOOL killed = FALSE;
        BOOL killMissing = TRUE;
        int ok;

        eb = BeginSentinelError();
        atom = RegisterWndMsgClass(hInst, kClsTimer, WndMsgDefProc);
        if (atom != 0) {
            hwnd = CreateWndMsgWindow(hInst, kClsTimer, L"WceDiffTimerTitle",
                                      WS_POPUP, 10, 10, 80, 60, NULL);
        }
        if (hwnd != NULL) {
            timerId = SetTimer(hwnd, 7, 5000, NULL);
            if (timerId != 0) {
                killed = KillTimer(hwnd, 7);
                killMissing = KillTimer(hwnd, 9999);
            }
        }
        ea = GetLastError();

        ok = (hwnd != NULL && timerId != 0 && killed != FALSE &&
              killMissing == FALSE);
        EmitCase("wnd.timer_set_kill", PROBE_GROUP, ok, (long long)ok,
                 eb, ea, NULL, NULL, NULL, "ignore", NULL);

        if (hwnd != NULL && timerId != 0 && killed == FALSE)
            KillTimer(hwnd, 7);
        if (hwnd != NULL)
            DestroyWindow(hwnd);
        if (atom != 0)
            UnregisterClassW(kClsTimer, hInst);
    }

    /* 10. FindWindowW by unique class/title (hit and miss) and
     *     GetWindowThreadProcessId output values. */
    {
        ATOM atom;
        HWND hwnd = NULL;
        HWND self = NULL;
        HWND missing = NULL;
        DWORD pid = 0;
        DWORD tid = 0;
        int ok;

        eb = BeginSentinelError();
        atom = RegisterWndMsgClass(hInst, kClsFind, WndMsgDefProc);
        if (atom != 0) {
            hwnd = CreateWndMsgWindow(hInst, kClsFind, kFindTitle,
                                      WS_POPUP, 10, 10, 80, 60, NULL);
        }
        if (hwnd != NULL) {
            self = FindWindowW(kClsFind, kFindTitle);
            missing = FindWindowW(kClsFind, kFindTitleMissing);
            tid = GetWindowThreadProcessId(hwnd, &pid);
        }
        ea = GetLastError();

        ok = (hwnd != NULL && self == hwnd && missing == NULL &&
              tid != 0 && pid != 0);
        EmitCase("wnd.findwindow_and_tid", PROBE_GROUP, ok, (long long)ok,
                 eb, ea, NULL, NULL, NULL, "ignore", NULL);

        if (hwnd != NULL)
            DestroyWindow(hwnd);
        if (atom != 0)
            UnregisterClassW(kClsFind, hInst);
    }
}
