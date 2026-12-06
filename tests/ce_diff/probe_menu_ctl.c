/*
 * Differential probes: popup menus, dialog item text/integer conversion,
 * window scroll info, virtual memory, semaphores, and critical sections.
 *
 * GetScrollPos is intentionally not used: it is absent from WinCE COREDLL.
 * GetMenuItemInfoW is used only with MIIM_STATE/MIIM_ID, which are
 * verified-supported on real WinCE devices.
 */

#include "probe_common.h"

#define PROBE_GROUP "menu_ctl"

/*
 * In-memory dialog template: 18-byte DLGTEMPLATE, the mandatory
 * menu/class/title WORD triple, one EDIT child (predefined class ordinal
 * 0x0081), and a zero-length creation-data block.  The DLGITEMTEMPLATE
 * must start on a DWORD boundary; the C_ASSERTs pin the layout for both
 * the desktop and WinCE header definitions.
 */
typedef struct ProbeMenuCtlDlgTemplate {
    DLGTEMPLATE tmpl;
    WORD menu;
    WORD cls;
    WORD title;
    DLGITEMTEMPLATE item;
    WORD itemClass;
    WORD itemClassAtom;
    WCHAR itemTitle[1];
    WORD cdataSize;
    WORD pad;
} ProbeMenuCtlDlgTemplate;

C_ASSERT(sizeof(DLGTEMPLATE) == 18);
C_ASSERT(sizeof(DLGITEMTEMPLATE) == 18);
C_ASSERT(FIELD_OFFSET(ProbeMenuCtlDlgTemplate, item) == 24);
C_ASSERT(FIELD_OFFSET(ProbeMenuCtlDlgTemplate, itemClass) == 42);
C_ASSERT(FIELD_OFFSET(ProbeMenuCtlDlgTemplate, cdataSize) == 48);
C_ASSERT(sizeof(ProbeMenuCtlDlgTemplate) == 52);

/* Keep the template writable and 4-byte aligned in .data. */
static ProbeMenuCtlDlgTemplate s_dlgTemplate __attribute__((aligned(4))) = {
    { WS_POPUP | WS_CAPTION, 0, 1, 0, 0, 100, 50 },
    0,      /* no menu */
    0,      /* default dialog class */
    0,      /* empty title */
    { WS_CHILD | WS_VISIBLE | WS_BORDER | ES_LEFT, 0, 7, 7, 80, 14, 1001 },
    0xFFFF, /* predefined class ordinal follows */
    0x0081, /* EDIT */
    L"",    /* empty control title */
    0,      /* no creation data */
    0       /* padding */
};

static const WCHAR kScrollClass[] = L"WceDiffMenuCtlScroll";

/* .bss scratch, keeping the 64 KiB WinCE stack free of large buffers. */
static WCHAR s_dlgText[64];

/* Critical-section probe state shared with the worker thread. */
static CRITICAL_SECTION s_cs;
static volatile LONG s_tryEnterResult = -1;

static INT_PTR CALLBACK ProbeMenuCtlDlgProc(HWND hDlg, UINT msg,
                                            WPARAM wParam, LPARAM lParam)
{
    (void)hDlg;
    (void)msg;
    (void)wParam;
    (void)lParam;
    return FALSE;
}

static DWORD WINAPI ProbeTryEnterThread(LPVOID param)
{
    CRITICAL_SECTION* pcs = (CRITICAL_SECTION*)param;
    LONG entered = (LONG)TryEnterCriticalSection(pcs);
    s_tryEnterResult = entered;
    if (entered)
        LeaveCriticalSection(pcs);
    return 0;
}

void RunMenuCtlTests(HINSTANCE hInst)
{
    DWORD eb, ea;

    /* 1. Popup menu append/insert/check/enable/remove/delete. */
    {
        HMENU hMenu = NULL;
        MENUITEMINFOW mii;
        UINT state = 0;
        UINT itemId = 0;
        BOOL app1 = FALSE;
        BOOL app2 = FALSE;
        BOOL inserted = FALSE;
        BOOL gotMii = FALSE;
        BOOL removed = FALSE;
        BOOL deleted = FALSE;
        DWORD checkPrev = 0xFFFFFFFFu;
        UINT enablePrev = 0xFFFFFFFFu;
        int ok;

        eb = BeginSentinelError();
        hMenu = CreatePopupMenu();
        if (hMenu != NULL) {
            app1 = AppendMenuW(hMenu, MF_STRING, 101, L"First");
            app2 = AppendMenuW(hMenu, MF_STRING, 102, L"Second");
            inserted = InsertMenuW(hMenu, 1, MF_BYPOSITION | MF_STRING,
                                   103, L"Mid");
            checkPrev = CheckMenuItem(hMenu, 101,
                                      MF_BYCOMMAND | MF_CHECKED);
            enablePrev = EnableMenuItem(hMenu, 102,
                                        MF_BYCOMMAND | MF_GRAYED);

            memset(&mii, 0, sizeof(mii));
            mii.cbSize = sizeof(mii);
            mii.fMask = MIIM_STATE | MIIM_ID;
            gotMii = GetMenuItemInfoW(hMenu, 101, FALSE, &mii);
            if (gotMii) {
                state = mii.fState;
                itemId = mii.wID;
            }

            removed = RemoveMenu(hMenu, 103, MF_BYCOMMAND);
            deleted = DeleteMenu(hMenu, 102, MF_BYCOMMAND);
        }
        ea = GetLastError();
        if (hMenu != NULL)
            DestroyMenu(hMenu);

        ok = (hMenu != NULL && app1 && app2 && inserted &&
              checkPrev != 0xFFFFFFFFu && enablePrev != 0xFFFFFFFFu &&
              gotMii && (state & MFS_CHECKED) != 0 && itemId == 101 &&
              removed && deleted);
        EmitCase("menu.popup_insert_check_delete", PROBE_GROUP, ok,
                 (long long)ok, eb, ea, NULL, NULL, NULL, "ignore", NULL);
    }

    /* 2. Modeless dialog with an in-memory EDIT child. */
    {
        HWND hDlg = NULL;
        HWND hEdit = NULL;
        BOOL setText = FALSE;
        BOOL setInt = FALSE;
        BOOL getInt = FALSE;
        int textLen = 0;
        BOOL translated = FALSE;
        UINT intValue = 0;
        UINT badValue = 0;
        int ok;

        s_dlgText[0] = 0;
        eb = BeginSentinelError();
        hDlg = CreateDialogIndirectParamW(hInst, &s_dlgTemplate.tmpl, NULL,
                                          ProbeMenuCtlDlgProc, 0);
        if (hDlg != NULL) {
            hEdit = GetDlgItem(hDlg, 1001);
            if (hEdit != NULL) {
                setText = SetDlgItemTextW(hDlg, 1001, L"Hello");
                textLen = GetDlgItemTextW(hDlg, 1001, s_dlgText,
                                          (int)ARRAYSIZE(s_dlgText));

                setInt = SetDlgItemInt(hDlg, 1001, (UINT)-42, TRUE);
                translated = FALSE;
                intValue = GetDlgItemInt(hDlg, 1001, &translated, TRUE);
                getInt = (intValue == (UINT)-42 && translated == TRUE);

                SetDlgItemTextW(hDlg, 1001, L"abc");
                translated = TRUE;
                badValue = GetDlgItemInt(hDlg, 1001, &translated, TRUE);
            }
        }
        ea = GetLastError();
        if (hDlg != NULL)
            DestroyWindow(hDlg);

        ok = (hDlg != NULL && hEdit != NULL && setText &&
              textLen == 5 && wcscmp(s_dlgText, L"Hello") == 0 &&
              setInt && getInt &&
              badValue == 0 && translated == FALSE);
        EmitCase("dlg.item_text_and_int", PROBE_GROUP, ok,
                 (long long)ok, eb, ea, NULL, NULL, NULL, "ignore", NULL);
    }

    /* 3. Vertical scroll info and thumb position on a plain window. */
    {
        WNDCLASSW wc;
        ATOM atom = 0;
        HWND hwnd = NULL;
        SCROLLINFO si;
        SCROLLINFO siOut;
        int prevPos = -1;
        BOOL gotInfo1 = FALSE;
        BOOL gotInfo2 = FALSE;
        int rangeOk = 0;
        int posOk = 0;
        int ok;

        memset(&wc, 0, sizeof(wc));
        wc.lpfnWndProc = DefWindowProcW;
        wc.hInstance = hInst;
        wc.lpszClassName = kScrollClass;

        eb = BeginSentinelError();
        atom = RegisterClassW(&wc);
        if (atom != 0) {
            hwnd = CreateWindowExW(0, kScrollClass, L"WceDiffMenuCtlScroll",
                                   WS_POPUP | WS_VSCROLL,
                                   10, 10, 120, 100,
                                   NULL, NULL, hInst, NULL);
        }
        if (hwnd != NULL) {
            memset(&si, 0, sizeof(si));
            si.cbSize = sizeof(si);
            si.fMask = SIF_RANGE | SIF_PAGE | SIF_POS;
            si.nMin = 0;
            si.nMax = 100;
            si.nPage = 20;
            si.nPos = 35;
            SetScrollInfo(hwnd, SB_VERT, &si, FALSE);

            memset(&siOut, 0, sizeof(siOut));
            siOut.cbSize = sizeof(siOut);
            siOut.fMask = SIF_RANGE | SIF_PAGE | SIF_POS;
            gotInfo1 = GetScrollInfo(hwnd, SB_VERT, &siOut);
            if (gotInfo1) {
                rangeOk = (siOut.nMin == 0 && siOut.nMax == 100 &&
                           siOut.nPage == 20 && siOut.nPos == 35);
            }

            prevPos = SetScrollPos(hwnd, SB_VERT, 50, FALSE);

            memset(&siOut, 0, sizeof(siOut));
            siOut.cbSize = sizeof(siOut);
            siOut.fMask = SIF_POS;
            gotInfo2 = GetScrollInfo(hwnd, SB_VERT, &siOut);
            if (gotInfo2)
                posOk = (siOut.nPos == 50);
        }
        ea = GetLastError();
        if (hwnd != NULL)
            DestroyWindow(hwnd);
        if (atom != 0)
            UnregisterClassW(kScrollClass, hInst);

        ok = (hwnd != NULL && gotInfo1 && rangeOk &&
              prevPos == 35 && gotInfo2 && posOk);
        EmitCase("wnd.scroll_info_and_pos", PROBE_GROUP, ok,
                 (long long)ok, eb, ea, NULL, NULL, NULL, "ignore", NULL);
    }

    /* 4. VirtualAlloc reserve/commit/query/protect/decommit/release. */
    {
        LPVOID base = NULL;
        LPVOID committed = NULL;
        MEMORY_BASIC_INFORMATION mbi;
        DWORD oldProt = 0;
        SIZE_T q = 0;
        int reserveOk = 0;
        int writeOk = 0;
        int commitOk = 0;
        int protectOk = 0;
        BOOL decommitOk = FALSE;
        BOOL releaseOk = FALSE;
        int ok;

        eb = BeginSentinelError();
        base = VirtualAlloc(NULL, 65536, MEM_RESERVE, PAGE_NOACCESS);
        if (base != NULL) {
            memset(&mbi, 0, sizeof(mbi));
            q = VirtualQuery(base, &mbi, sizeof(mbi));
            reserveOk = (q == sizeof(mbi) && mbi.State == MEM_RESERVE);

            committed = VirtualAlloc(base, 4096, MEM_COMMIT, PAGE_READWRITE);
            if (committed == base) {
                volatile DWORD* sentinel = (volatile DWORD*)base;
                *sentinel = 0xA5C3E1F0u;
                writeOk = (*sentinel == 0xA5C3E1F0u);

                memset(&mbi, 0, sizeof(mbi));
                q = VirtualQuery(base, &mbi, sizeof(mbi));
                commitOk = (q == sizeof(mbi) &&
                            mbi.State == MEM_COMMIT &&
                            mbi.Protect == PAGE_READWRITE);

                protectOk = VirtualProtect(base, 4096, PAGE_READONLY,
                                           &oldProt);
                if (protectOk)
                    protectOk = (oldProt == PAGE_READWRITE);

                decommitOk = VirtualFree(base, 4096, MEM_DECOMMIT);
            }
            releaseOk = VirtualFree(base, 0, MEM_RELEASE);
        }
        ea = GetLastError();

        ok = (base != NULL && reserveOk && committed == base && writeOk &&
              commitOk && protectOk && decommitOk && releaseOk);
        EmitCase("mem.virtual_reserve_commit_protect", PROBE_GROUP, ok,
                 (long long)ok, eb, ea, NULL, NULL, NULL, "ignore", NULL);
    }

    /* 5. VirtualFree(NULL, 0, MEM_RELEASE) must fail. */
    {
        BOOL freed;

        eb = BeginSentinelError();
        freed = VirtualFree(NULL, 0, MEM_RELEASE);
        ea = GetLastError();

        EmitCase("mem.virtual_free_invalid", PROBE_GROUP, freed == FALSE,
                 (long long)freed, eb, ea, NULL, NULL, NULL, NULL, NULL);
    }

    /* 6. Semaphore count, max, post overflow, and drain. */
    {
        HANDLE hs = NULL;
        DWORD wait1 = WAIT_FAILED;
        DWORD wait2 = WAIT_FAILED;
        BOOL released = FALSE;
        BOOL overflow = FALSE;
        LONG prev = -1;
        LONG prevOverflow = -1;
        int drain1 = 0;
        int drain2 = 0;
        int ok;

        eb = BeginSentinelError();
        hs = CreateSemaphoreW(NULL, 1, 2, NULL);
        if (hs != NULL) {
            wait1 = WaitForSingleObject(hs, 0);
            wait2 = WaitForSingleObject(hs, 0);

            released = ReleaseSemaphore(hs, 2, &prev);

            SetLastError(0);
            overflow = ReleaseSemaphore(hs, 1, &prevOverflow);
            ea = GetLastError();

            drain1 = (WaitForSingleObject(hs, 0) == WAIT_OBJECT_0);
            drain2 = (WaitForSingleObject(hs, 0) == WAIT_OBJECT_0);
        } else {
            ea = GetLastError();
        }
        if (hs != NULL)
            CloseHandle(hs);

        ok = (hs != NULL &&
              wait1 == WAIT_OBJECT_0 && wait2 == WAIT_TIMEOUT &&
              released && prev == 0 &&
              overflow == FALSE &&
              (ea == ERROR_TOO_MANY_POSTS || ea == ERROR_INVALID_PARAMETER) &&
              drain1 && drain2);
        EmitCase("sync.semaphore_count_and_max", PROBE_GROUP, ok,
                 (long long)ok, eb, ea, NULL, NULL, NULL, NULL, NULL);
    }

    /* 7. Named semaphore: the second create reports ERROR_ALREADY_EXISTS. */
    {
        HANDLE hs1 = NULL;
        HANDLE hs2 = NULL;
        DWORD dupErr = 0;
        int ok;

        eb = BeginSentinelError();
        hs1 = CreateSemaphoreW(NULL, 1, 1, L"WceDiffSem_1");
        if (hs1 != NULL) {
            hs2 = CreateSemaphoreW(NULL, 1, 1, L"WceDiffSem_1");
            dupErr = GetLastError();
        } else {
            dupErr = GetLastError();
        }
        ea = dupErr;
        if (hs2 != NULL)
            CloseHandle(hs2);
        if (hs1 != NULL)
            CloseHandle(hs1);

        ok = (hs1 != NULL && hs2 != NULL &&
              dupErr == ERROR_ALREADY_EXISTS);
        EmitCase("sync.semaphore_named_dup", PROBE_GROUP, ok,
                 (long long)ok, eb, ea, NULL, NULL, NULL, NULL, NULL);
    }

    /* 8. TryEnterCriticalSection must fail for a non-owning thread. */
    {
        HANDLE worker = NULL;
        DWORD waitRes = WAIT_FAILED;
        BOOL enter1 = FALSE;
        BOOL enter2 = FALSE;
        int ok;

        s_tryEnterResult = -1;
        eb = BeginSentinelError();
        InitializeCriticalSection(&s_cs);
        enter1 = TryEnterCriticalSection(&s_cs);
        enter2 = TryEnterCriticalSection(&s_cs);

        if (enter1 && enter2) {
            LeaveCriticalSection(&s_cs); /* main still owns one level */

            worker = CreateThread(NULL, 0, ProbeTryEnterThread, &s_cs,
                                  0, NULL);
            if (worker != NULL) {
                waitRes = WaitForSingleObject(worker, 5000);
                CloseHandle(worker);
            }

            LeaveCriticalSection(&s_cs);
            if (worker == NULL || waitRes == WAIT_OBJECT_0) {
                DeleteCriticalSection(&s_cs);
            } else {
                /* Bounded-wait timeout: the worker may still reference the
                 * section, so leak it instead of deleting under the thread. */
            }
        } else {
            if (enter2)
                LeaveCriticalSection(&s_cs);
            if (enter1)
                LeaveCriticalSection(&s_cs);
            DeleteCriticalSection(&s_cs);
        }
        ea = GetLastError();

        ok = (enter1 && enter2 && worker != NULL &&
              waitRes == WAIT_OBJECT_0 && s_tryEnterResult == 0);
        EmitCase("sync.try_enter_critsec", PROBE_GROUP, ok,
                 (long long)ok, eb, ea, NULL, NULL, NULL, "ignore", NULL);
    }
}
