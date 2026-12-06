#include "probe_common.h"

/* ==================== Group 5: sync_thread ==================== */
void RunSyncThreadTests(void)
{
    DWORD eb;
    DWORD ea = 0;

    /* sync.mutex_named_and_dup: a second CreateMutexW with the same name
     * must succeed and report ERROR_ALREADY_EXISTS. */
    {
        HANDLE h1 = NULL;
        HANDLE h2 = NULL;
        int waitOk = 0;
        int releaseOk = 0;
        int ok;

        eb = BeginSentinelError();
        h1 = CreateMutexW(NULL, FALSE, L"WceDiffMutex_1");
        if (h1 != NULL) {
            h2 = CreateMutexW(NULL, FALSE, L"WceDiffMutex_1");
            ea = GetLastError();
            waitOk = (WaitForSingleObject(h1, 0) == WAIT_OBJECT_0);
            if (waitOk)
                releaseOk = (ReleaseMutex(h1) != FALSE);
        } else {
            ea = GetLastError();
        }

        ok = (h1 != NULL && h2 != NULL && ea == ERROR_ALREADY_EXISTS &&
              waitOk && releaseOk);
        EmitCase("sync.mutex_named_and_dup", "sync_thread", ok,
                 (long long)ok, eb, ea, NULL, NULL, NULL, NULL, NULL);

        if (h2 != NULL)
            CloseHandle(h2);
        if (h1 != NULL)
            CloseHandle(h1);
    }

    /* sync.mutex_release_unowned: releasing a mutex the thread does not
     * own must fail with ERROR_NOT_OWNER. */
    {
        HANDLE hm = NULL;
        BOOL rel = FALSE;
        int ok;

        eb = BeginSentinelError();
        hm = CreateMutexW(NULL, FALSE, NULL);
        if (hm != NULL) {
            rel = ReleaseMutex(hm);
            ea = GetLastError();
        } else {
            ea = GetLastError();
        }

        ok = (hm != NULL && rel == FALSE && ea == ERROR_NOT_OWNER);
        EmitCase("sync.mutex_release_unowned", "sync_thread", ok,
                 (long long)rel, eb, ea, NULL, NULL, NULL, NULL, NULL);

        if (hm != NULL)
            CloseHandle(hm);
    }

    /* sync.event_manual_reset: a manual-reset event stays signaled until
     * EventModify(WCE_EVENT_RESET) and is not consumed by waiting. */
    {
        HANDLE hev = NULL;
        int stepInitialTimeout = 0;
        int stepSet = 0;
        int stepWait1 = 0;
        int stepWait2 = 0;
        int stepReset = 0;
        int stepFinalTimeout = 0;
        int ok;

        eb = BeginSentinelError();
        hev = CreateEventW(NULL, TRUE, FALSE, NULL);
        if (hev != NULL) {
            stepInitialTimeout = (WaitForSingleObject(hev, 0) == WAIT_TIMEOUT);
            stepSet = (EventModify(hev, WCE_EVENT_SET) != FALSE);
            stepWait1 = (WaitForSingleObject(hev, 0) == WAIT_OBJECT_0);
            stepWait2 = (WaitForSingleObject(hev, 0) == WAIT_OBJECT_0);
            stepReset = (EventModify(hev, WCE_EVENT_RESET) != FALSE);
            stepFinalTimeout = (WaitForSingleObject(hev, 0) == WAIT_TIMEOUT);
        }
        ea = GetLastError();

        ok = (hev != NULL && stepInitialTimeout && stepSet && stepWait1 &&
              stepWait2 && stepReset && stepFinalTimeout);
        EmitCase("sync.event_manual_reset", "sync_thread", ok,
                 (long long)ok, eb, ea, NULL, NULL, NULL, "ignore", NULL);

        if (hev != NULL)
            CloseHandle(hev);
    }

    /* sync.event_auto_reset: the first wait consumes the initial signal,
     * so the second wait times out. */
    {
        HANDLE hev = NULL;
        int stepWait1 = 0;
        int stepWait2 = 0;
        int ok;

        eb = BeginSentinelError();
        hev = CreateEventW(NULL, FALSE, TRUE, NULL);
        if (hev != NULL) {
            stepWait1 = (WaitForSingleObject(hev, 0) == WAIT_OBJECT_0);
            stepWait2 = (WaitForSingleObject(hev, 0) == WAIT_TIMEOUT);
        }
        ea = GetLastError();

        ok = (hev != NULL && stepWait1 && stepWait2);
        EmitCase("sync.event_auto_reset", "sync_thread", ok,
                 (long long)ok, eb, ea, NULL, NULL, NULL, "ignore", NULL);

        if (hev != NULL)
            CloseHandle(hev);
    }

    /* sync.event_named_dup: a second CreateEventW with the same name must
     * succeed and report ERROR_ALREADY_EXISTS. */
    {
        HANDLE h1 = NULL;
        HANDLE h2 = NULL;
        int ok;

        eb = BeginSentinelError();
        h1 = CreateEventW(NULL, FALSE, FALSE, L"WceDiffEvent_1");
        if (h1 != NULL) {
            h2 = CreateEventW(NULL, FALSE, FALSE, L"WceDiffEvent_1");
            ea = GetLastError();
        } else {
            ea = GetLastError();
        }

        ok = (h1 != NULL && h2 != NULL && ea == ERROR_ALREADY_EXISTS);
        EmitCase("sync.event_named_dup", "sync_thread", ok,
                 (long long)ok, eb, ea, NULL, NULL, NULL, NULL, NULL);

        if (h2 != NULL)
            CloseHandle(h2);
        if (h1 != NULL)
            CloseHandle(h1);
    }

    /* sync.wait_invalid_handle: waiting on INVALID_HANDLE_VALUE must fail. */
    {
        DWORD wr;

        eb = BeginSentinelError();
        wr = WaitForSingleObject(INVALID_HANDLE_VALUE, 0);
        ea = GetLastError();

        EmitCase("sync.wait_invalid_handle", "sync_thread", wr == WAIT_FAILED,
                 (long long)wr, eb, ea, NULL, NULL, NULL, NULL, NULL);
    }

    /* sync.critsec_recursive: the same thread may enter a critical section
     * recursively and must leave it the same number of times. */
    {
        CRITICAL_SECTION cs;

        eb = BeginSentinelError();
        InitializeCriticalSection(&cs);
        EnterCriticalSection(&cs);
        EnterCriticalSection(&cs);
        LeaveCriticalSection(&cs);
        LeaveCriticalSection(&cs);
        DeleteCriticalSection(&cs);
        ea = GetLastError();

        EmitCase("sync.critsec_recursive", "sync_thread", 1, 1, eb, ea,
                 NULL, NULL, NULL, "ignore", NULL);
    }

    /* sync.tls_roundtrip: allocate a TLS slot, observe NULL before storing,
     * then read back the stored value with LastError cleared. */
    {
        DWORD slot;
        LPVOID v0 = NULL;
        LPVOID v1 = NULL;
        BOOL setRes = FALSE;
        DWORD initErr = 0;
        DWORD getErr = 0;
        int slotOk;
        int initOk = 0;
        int setOk = 0;
        int getOk = 0;
        int ok;

        eb = BeginSentinelError();
        slot = TlsCall(WCE_TLS_FUNCALLOC, 0);
        slotOk = (slot != TLS_OUT_OF_INDEXES);
        if (slotOk) {
            SetLastError(0);
            v0 = TlsGetValue(slot);
            initErr = GetLastError();

            setRes = TlsSetValue(slot, (LPVOID)(UINT_PTR)0x12345678u);

            SetLastError(0);
            v1 = TlsGetValue(slot);
            getErr = GetLastError();

            TlsCall(WCE_TLS_FUNCFREE, slot);

            initOk = (v0 == NULL && initErr == 0);
            setOk = (setRes != FALSE);
            getOk = (v1 == (LPVOID)(UINT_PTR)0x12345678u && getErr == 0);
        }

        ok = (slotOk && initOk && setOk && getOk);
        EmitCase("sync.tls_roundtrip", "sync_thread", ok, (long long)ok,
                 eb, getErr, NULL, NULL, NULL, NULL, NULL);
    }

    /* sync.tls_invalid_slot: an out-of-range slot yields NULL; capture the
     * resulting LastError for differential comparison. */
    {
        LPVOID v;

        eb = BeginSentinelError();
        v = TlsGetValue(9999);
        ea = GetLastError();

        EmitCase("sync.tls_invalid_slot", "sync_thread", v == NULL,
                 (long long)(UINT_PTR)v, eb, ea, NULL, NULL, NULL, NULL, NULL);
    }
}
