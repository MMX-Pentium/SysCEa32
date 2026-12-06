/* WinCE COREDLL CRT/ABI differential probes (group "crt_abi").
 *
 * The MinGW <wchar.h> prototype is ISO C99's 3-argument swprintf, while the
 * WinCE COREDLL export is the legacy 2-argument form (buffer, format, ...).
 * Rename the header prototype before it is parsed, then declare the WinCE
 * ABI directly so the calls below import "swprintf" itself, never the
 * __mingw_* / vswprintf / _snwprintf CRT helpers.
 */
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#define sprintf wce_diff_iso_sprintf
#define swprintf wce_diff_iso_swprintf
#include "probe_common.h"
#undef sprintf
#undef swprintf

extern int __cdecl sprintf(char* dst, const char* fmt, ...);
extern int __cdecl swprintf(WCHAR* dst, const WCHAR* fmt, ...);

/* winbase.h maps these to compiler intrinsics on ARM; force genuine imports
 * from COREDLL instead of __sync_* / inline expansions. */
#ifdef InterlockedIncrement
#undef InterlockedIncrement
#endif
#ifdef InterlockedDecrement
#undef InterlockedDecrement
#endif
#ifdef InterlockedExchange
#undef InterlockedExchange
#endif
#ifdef InterlockedCompareExchange
#undef InterlockedCompareExchange
#endif
WINBASEAPI LONG WINAPI InterlockedIncrement(LONG volatile *lpAddend);
WINBASEAPI LONG WINAPI InterlockedDecrement(LONG volatile *lpAddend);
WINBASEAPI LONG WINAPI InterlockedExchange(LONG volatile *Target, LONG Value);
WINBASEAPI LONG WINAPI InterlockedCompareExchange(LONG volatile *Destination, LONG Exchange, LONG Comparand);

/* WinCE-specific SystemParametersInfo actions (not in desktop winuser.h). */
#ifndef SPI_GETPLATFORMTYPE
#define SPI_GETPLATFORMTYPE 257
#endif
#ifndef SPI_GETOEMINFO
#define SPI_GETOEMINFO 258
#endif

static volatile LONG s_threadFlag;

static DWORD WINAPI CrtAbiThreadProc(LPVOID param)
{
    (void)param;
    s_threadFlag = 1;
    return 0x1357u;
}

/* ==================== Group: crt_abi ==================== */
void RunCrtAbiTests(void)
{
    DWORD eb;
    DWORD ea = 0;

    /* Scratch buffers live in .bss to keep WinCE 64 KiB stack pressure minimal. */
    static WCHAR s_crtW[128];
    static char s_crtA[128];
    /* Sized so a character-count interpretation of uiParam cannot overflow. */
    static WCHAR s_plat[128];
    static WCHAR s_oem[256];
    static WCHAR s_spiOut[400];
    static volatile LONG s_ilv;

    /* 1. Wide string search/compare helpers plus CharNextW. */
    {
        WCHAR* catRet;
        WCHAR* pC;
        WCHAR* pX;
        WCHAR* pSub;
        int idxC;
        int idxX;
        int idxSub;
        int ok;

        eb = BeginSentinelError();
        wcscpy(s_crtW, L"AbCdEf");
        catRet = wcscat(s_crtW, L"-xy");
        pC = wcschr(s_crtW, L'C');
        pX = wcsrchr(s_crtW, L'x');
        pSub = wcsstr(s_crtW, L"Ef-x");
        idxC = pC ? (int)(pC - s_crtW) : -1;
        idxX = pX ? (int)(pX - s_crtW) : -1;
        idxSub = pSub ? (int)(pSub - s_crtW) : -1;
        ea = GetLastError();

        ok = (catRet == s_crtW &&
              wcscmp(s_crtW, L"AbCdEf-xy") == 0 &&
              idxC == 2 && idxX == 7 && idxSub == 4 &&
              wcsncmp(L"abc", L"abd", 2) == 0 &&
              wcsncmp(L"abc", L"abd", 3) < 0 &&
              lstrcmpW(L"abc", L"abc") == 0 &&
              lstrcmpW(L"abc", L"abd") < 0 &&
              _wcsicmp(L"AbC", L"aBc") == 0 &&
              _wcsnicmp(L"AbCx", L"aBcy", 3) == 0 &&
              CharNextW(s_crtW) == s_crtW + 1);
        EmitCase("crt.wcs_search_cat_cmp", "crt_abi", ok,
                 (long long)ok, eb, ea, NULL, NULL, NULL, "ignore", NULL);
    }

    /* 2. strlen and memmove with overlapping forward/backward copies. */
    {
        int len;
        int fwdOk;
        int backOk;
        int ok;

        eb = BeginSentinelError();
        strcpy(s_crtA, "WceCrt");
        len = (int)strlen(s_crtA);

        strcpy(s_crtA, "0123456789ABCDEF");
        memmove(s_crtA + 2, s_crtA, 10);
        fwdOk = (memcmp(s_crtA, "010123456789CDEF", 17) == 0);

        strcpy(s_crtA, "0123456789ABCDEF");
        memmove(s_crtA, s_crtA + 2, 10);
        backOk = (memcmp(s_crtA, "23456789ABABCDEF", 17) == 0 &&
                  strlen(s_crtA) == 16);
        ea = GetLastError();

        ok = (len == 6 && fwdOk && backOk);
        EmitCase("crt.strlen_and_memmove_overlap", "crt_abi", ok,
                 (long long)len, eb, ea, NULL, NULL, NULL, "ignore", NULL);
    }

    /* 3. _wtol parsing, _itow radix output, and iswctype classes. */
    {
        long wPos;
        long wNeg;
        long wSpace;
        int ok;

        eb = BeginSentinelError();
        wPos = _wtol(L"12345");
        wNeg = _wtol(L"-678");
        wSpace = _wtol(L"  42tail");

        _itow(-123, s_crtW, 10);
        ok = (wPos == 12345 && wNeg == -678 && wSpace == 42 &&
              wcscmp(s_crtW, L"-123") == 0);

        _itow(255, s_crtW, 16);
        ok = ok && (wcscmp(s_crtW, L"ff") == 0);

        _itow(0, s_crtW, 10);
        ok = ok && (wcscmp(s_crtW, L"0") == 0);

        ok = ok &&
             iswctype(L'7', _DIGIT) != 0 &&
             iswctype(L'7', _ALPHA) == 0 &&
             iswctype(L'Q', _ALPHA) != 0 &&
             iswctype(L' ', _SPACE) != 0;
        ea = GetLastError();

        EmitCase("crt.wtol_itow_iswctype", "crt_abi", ok,
                 (long long)wPos, eb, ea, NULL, NULL, NULL, "ignore", NULL);
    }

    /* 4. ASCII sprintf and the WinCE legacy 2-argument swprintf. */
    {
        int sret;
        int wret;
        int ok;

        eb = BeginSentinelError();
        sret = sprintf(s_crtA, "A=%d|%X", -7, 0x1F);
        wret = swprintf(s_crtW, L"W=%d|%s", 42, L"ok");
        ea = GetLastError();

        ok = (sret == 7 && strcmp(s_crtA, "A=-7|1F") == 0 &&
              wret == 7 && wcscmp(s_crtW, L"W=42|ok") == 0);
        EmitCase("crt.sprintf_and_swprintf", "crt_abi", ok,
                 ((long long)sret << 16) | (long long)(unsigned short)wret,
                 eb, ea, s_crtW, s_crtA, NULL, "ignore", NULL);
    }

    /* 5. Interlocked exports: increment/decrement/exchange/compare-exchange. */
    {
        LONG inc;
        LONG dec;
        LONG oldVal;
        LONG hit;
        LONG miss;
        int ok;

        eb = BeginSentinelError();
        s_ilv = 5;
        inc = InterlockedIncrement(&s_ilv);
        dec = InterlockedDecrement(&s_ilv);
        oldVal = InterlockedExchange(&s_ilv, 42);
        hit = InterlockedCompareExchange(&s_ilv, 99, 42);
        miss = InterlockedCompareExchange(&s_ilv, 7, 42);
        ea = GetLastError();

        ok = (inc == 6 && dec == 5 && oldVal == 5 && hit == 42 &&
              miss == 99 && s_ilv == 99);
        EmitCase("crt.interlocked_ops", "crt_abi", ok,
                 (long long)s_ilv, eb, ea, NULL, NULL, NULL, "ignore", NULL);
    }

    /* 6. CreateThread worker return value and shared flag. */
    {
        HANDLE hThread;
        DWORD wr = 0xFFFFFFFFu;
        DWORD exitCode = 0;
        DWORD tid = 0;
        int ok;

        s_threadFlag = 0;
        eb = BeginSentinelError();
        hThread = CreateThread(NULL, 0, CrtAbiThreadProc, NULL, 0, &tid);
        if (hThread != NULL) {
            wr = WaitForSingleObject(hThread, 5000);
            if (wr == WAIT_OBJECT_0)
                GetExitCodeThread(hThread, &exitCode);
            CloseHandle(hThread);
        }
        ea = GetLastError();

        ok = (hThread != NULL && wr == WAIT_OBJECT_0 && exitCode == 0x1357 &&
              s_threadFlag == 1);
        EmitCase("crt.thread_create_and_exitcode", "crt_abi", ok,
                 (long long)exitCode, eb, ea, NULL, NULL, NULL, "ignore", NULL);
    }

    /* 7. WaitForMultipleObjects wait-any: timeout, then index 1 signaled. */
    {
        HANDLE hs[2];
        DWORD wr0 = 0xFFFFFFFFu;
        DWORD wr1 = 0xFFFFFFFFu;
        int setOk = 0;
        int ok;

        hs[0] = NULL;
        hs[1] = NULL;
        eb = BeginSentinelError();
        hs[0] = CreateEventW(NULL, FALSE, FALSE, NULL);
        hs[1] = CreateEventW(NULL, FALSE, FALSE, NULL);
        if (hs[0] != NULL && hs[1] != NULL) {
            wr0 = WaitForMultipleObjects(2, hs, FALSE, 0);
            setOk = (EventModify(hs[1], WCE_EVENT_SET) != FALSE);
            if (setOk)
                wr1 = WaitForMultipleObjects(2, hs, FALSE, 100);
        }
        ea = GetLastError();

        ok = (hs[0] != NULL && hs[1] != NULL &&
              wr0 == WAIT_TIMEOUT && setOk && wr1 == WAIT_OBJECT_0 + 1);
        EmitCase("crt.wait_multiple_any", "crt_abi", ok,
                 (long long)wr1, eb, ea, NULL, NULL, NULL, "ignore", NULL);

        if (hs[1] != NULL)
            CloseHandle(hs[1]);
        if (hs[0] != NULL)
            CloseHandle(hs[0]);
    }

    /* 8. WaitForMultipleObjects wait-all: record the exact CE behavior. */
    {
        HANDLE hs[2];
        DWORD wr = 0xFFFFFFFFu;
        int ok;

        hs[0] = NULL;
        hs[1] = NULL;
        eb = BeginSentinelError();
        hs[0] = CreateEventW(NULL, TRUE, TRUE, NULL);
        hs[1] = CreateEventW(NULL, TRUE, TRUE, NULL);
        if (hs[0] != NULL && hs[1] != NULL)
            wr = WaitForMultipleObjects(2, hs, TRUE, 0);
        ea = GetLastError();

        ok = (hs[0] != NULL && hs[1] != NULL && wr == WAIT_OBJECT_0);
        EmitCase("crt.wait_multiple_waitall", "crt_abi", ok,
                 (long long)wr, eb, ea, NULL, NULL, NULL, NULL, NULL);

        if (hs[1] != NULL)
            CloseHandle(hs[1]);
        if (hs[0] != NULL)
            CloseHandle(hs[0]);
    }

    /* 9. GetTickCount advances across Sleep(25); keep ret identical across
     * machines by reporting only the boolean outcome. */
    {
        DWORD t0;
        DWORD t1;
        DWORD diff;
        int ok;

        eb = BeginSentinelError();
        t0 = GetTickCount();
        Sleep(25);
        t1 = GetTickCount();
        diff = (DWORD)(t1 - t0);
        ea = GetLastError();

        ok = (diff >= 10u && diff < 5000u);
        EmitCase("crt.tickcount_and_sleep", "crt_abi", ok,
                 (long long)ok, eb, ea, NULL, NULL, NULL, "ignore", NULL);
    }

    /* 10. Local heap and process heap allocation/resize paths. */
    {
        HLOCAL hLocal;
        HLOCAL hRe;
        HANDLE hHeap;
        BYTE* hp;
        BYTE* hp2;
        UINT localSize1 = 0;
        UINT localSize2 = 0;
        SIZE_T heapSize1 = 0;
        SIZE_T heapSize2 = 0;
        int localOk = 0;
        int localReOk = 0;
        int heapOk = 0;
        int heapReOk = 0;
        int zero;
        int i;
        int ok;

        hLocal = NULL;
        hRe = NULL;
        hp = NULL;
        hp2 = NULL;

        eb = BeginSentinelError();
        hLocal = LocalAlloc(LMEM_FIXED | LMEM_ZEROINIT, 16);
        if (hLocal != NULL) {
            const BYTE* p = (const BYTE*)hLocal;
            zero = 1;
            for (i = 0; i < 16; ++i) {
                if (p[i] != 0)
                    zero = 0;
            }
            localSize1 = LocalSize(hLocal);
            localOk = (zero && localSize1 >= 16);

            hRe = LocalReAlloc(hLocal, 64,
                               LMEM_MOVEABLE | LMEM_ZEROINIT);
            if (hRe != NULL) {
                const BYTE* q = (const BYTE*)hRe;
                zero = 1;
                for (i = 16; i < 64; ++i) {
                    if (q[i] != 0)
                        zero = 0;
                }
                localSize2 = LocalSize(hRe);
                localReOk = (zero && localSize2 >= 64);
            }
        }
        if (hRe != NULL)
            LocalFree(hRe);
        else if (hLocal != NULL)
            LocalFree(hLocal);

        hHeap = GetProcessHeap();
        if (hHeap != NULL) {
            hp = (BYTE*)HeapAlloc(hHeap, HEAP_ZERO_MEMORY, 32);
            if (hp != NULL) {
                zero = 1;
                for (i = 0; i < 32; ++i) {
                    if (hp[i] != 0)
                        zero = 0;
                }
                heapSize1 = HeapSize(hHeap, 0, hp);
                heapOk = (zero && heapSize1 >= 32);

                hp2 = (BYTE*)HeapReAlloc(hHeap, HEAP_ZERO_MEMORY, hp, 96);
                if (hp2 != NULL) {
                    zero = 1;
                    for (i = 0; i < 96; ++i) {
                        if (hp2[i] != 0)
                            zero = 0;
                    }
                    heapSize2 = HeapSize(hHeap, 0, hp2);
                    heapReOk = (zero && heapSize2 >= 96);
                    HeapFree(hHeap, 0, hp2);
                } else {
                    HeapFree(hHeap, 0, hp);
                }
            }
        }

        free(NULL);
        ea = GetLastError();

        ok = (localOk && localReOk && heapOk && heapReOk);
        EmitCase("crt.heap_local_size_realloc", "crt_abi", ok,
                 (long long)ok, eb, ea, NULL, NULL, NULL, "ignore", NULL);
    }

    /* 11. SPI work area and WinCE platform/OEM identification strings. */
    {
        RECT rc;
        BOOL wa;
        BOOL pt;
        BOOL oem;
        int waOk = 0;
        int ok;

        s_plat[0] = 0;
        s_plat[127] = 0;
        s_oem[0] = 0;
        s_oem[255] = 0;
        s_spiOut[0] = 0;
        memset(&rc, 0, sizeof(rc));

        eb = BeginSentinelError();
        wa = SystemParametersInfoW(SPI_GETWORKAREA, 0, &rc, 0);
        if (wa != FALSE)
            waOk = (rc.right > rc.left && rc.bottom > rc.top);

        pt = SystemParametersInfoW(SPI_GETPLATFORMTYPE,
                                   (UINT)sizeof(s_plat), s_plat, 0);
        oem = SystemParametersInfoW(SPI_GETOEMINFO,
                                    (UINT)sizeof(s_oem), s_oem, 0);
        ea = GetLastError();

        wcscpy(s_spiOut, s_plat);
        wcscat(s_spiOut, L"|");
        wcscat(s_spiOut, s_oem);

        ok = (waOk && pt != FALSE && oem != FALSE);
        EmitCase("sys.spi_workarea_and_oem", "crt_abi", ok,
                 (long long)ok, eb, ea, s_spiOut, NULL,
                 NULL, "ignore", "ignore");
    }
}
