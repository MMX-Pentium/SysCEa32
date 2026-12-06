#include "probe_common.h"

/* ==================== Group: str_time ==================== */

void RunStrTimeTests(void)
{
    DWORD eb, ea;

    /* Scratch buffers live in .bss to keep WinCE 64 KiB stack pressure minimal. */
    static const char kUtf8Hello[] = "Hello\xE3\x81\x82";
    static const char kUtf8HiA[] = "Hi\xE3\x81\x82";
    static WCHAR acpTiny[3];
    static WCHAR padBuf[8];
    static char utf8Buf[16];
    static char utf8Tiny[2];

    /* 1. UTF-8 -> UTF-16 including the terminating NUL needs 7 WCHARs. */
    eb = BeginSentinelError();
    int mbCount = MultiByteToWideChar(CP_UTF8, 0, kUtf8Hello, -1, NULL, 0);
    memset(g_outText, 0, sizeof(g_outText));
    int mbConv = (mbCount > 0)
        ? MultiByteToWideChar(CP_UTF8, 0, kUtf8Hello, -1, g_outText, mbCount)
        : 0;
    ea = GetLastError();
    EmitCase("str.mbtowc_utf8_and_len", "str_time",
             mbCount == 7 && mbConv == 7 &&
             wcscmp(g_outText, L"Hello\u3042") == 0,
             (long long)mbCount, eb, ea, g_outText, NULL, NULL, "ignore", NULL);

    /* 2. CP_ACP conversion into a 3-WCHAR buffer must fail with err 122. */
    memset(acpTiny, 0, sizeof(acpTiny));
    eb = BeginSentinelError();
    int acpSmall = MultiByteToWideChar(CP_ACP, 0, "ABCDEF", -1, acpTiny, 3);
    ea = GetLastError();
    EmitCase("str.mbtowc_smallbuf", "str_time",
             acpSmall == 0 && ea == ERROR_INSUFFICIENT_BUFFER,
             (long long)acpSmall, eb, ea, NULL, NULL, NULL, NULL, NULL);

    /* 3. UTF-16 -> UTF-8 bytes including NUL, plus small-buffer failure. */
    memset(utf8Buf, 0, sizeof(utf8Buf));
    memset(utf8Tiny, 0, sizeof(utf8Tiny));
    int utf8Len = WideCharToMultiByte(CP_UTF8, 0, L"Hi\u3042", -1,
                                      utf8Buf, 16, NULL, NULL);
    BytesToHex((const BYTE*)utf8Buf, 6, g_hexText, sizeof(g_hexText));

    eb = BeginSentinelError();
    int utf8Small = WideCharToMultiByte(CP_UTF8, 0, L"Hi\u3042", -1,
                                        utf8Tiny, 2, NULL, NULL);
    ea = GetLastError();
    EmitCase("str.wctomb_utf8_and_smallbuf", "str_time",
             utf8Len == 6 && memcmp(utf8Buf, kUtf8HiA, sizeof(kUtf8HiA)) == 0 &&
             utf8Small == 0 && ea == ERROR_INSUFFICIENT_BUFFER,
             (long long)utf8Len, eb, ea, NULL, g_hexText, NULL, NULL, NULL);

    /* 4. Case-insensitive lstrcmpiW: equal strings and ordered strings. */
    eb = BeginSentinelError();
    int ciEqual = lstrcmpiW(L"AbC", L"aBc");
    int ciLess = lstrcmpiW(L"abc", L"abd");
    ea = GetLastError();
    int ciSign = (ciLess < 0) ? -1 : 1; /* normalize unspecified magnitude */
    EmitCase("str.lstrcmpi_case", "str_time",
             ciEqual == 0 && ciLess < 0,
             (long long)ciSign, eb, ea, NULL, NULL, NULL, "ignore", NULL);

    /* 5. CompareStringW NORM_IGNORECASE: CSTR_EQUAL (2) / CSTR_LESS_THAN (1). */
    eb = BeginSentinelError();
    int csEqual = CompareStringW(LOCALE_USER_DEFAULT, NORM_IGNORECASE,
                                 L"WinCE", -1, L"wince", -1);
    int csLess = CompareStringW(LOCALE_USER_DEFAULT, NORM_IGNORECASE,
                                L"aaa", -1, L"bbb", -1);
    ea = GetLastError();
    EmitCase("str.comparestring_ignorecase", "str_time",
             csEqual == CSTR_EQUAL && csLess == CSTR_LESS_THAN,
             (long long)csLess, eb, ea, NULL, NULL, NULL, "ignore", NULL);

    /* 6. wcsncpy pads with NULs up to n and leaves the tail untouched. */
    memset(padBuf, 0xCC, sizeof(padBuf));
    eb = BeginSentinelError();
    WCHAR* padRet = wcsncpy(padBuf, L"AB", 6);
    ea = GetLastError();
    long long padSum = (long long)padBuf[0] + padBuf[1] + padBuf[2] +
                       padBuf[3] + padBuf[4] + padBuf[5];
    int padOk = (padRet == padBuf &&
                 padBuf[0] == L'A' && padBuf[1] == L'B' &&
                 padBuf[2] == 0 && padBuf[3] == 0 &&
                 padBuf[4] == 0 && padBuf[5] == 0 &&
                 padBuf[6] != 0);
    EmitCase("str.wcsncpy_pad", "str_time", padOk,
             padSum, eb, ea, NULL, NULL, NULL, "ignore", NULL);

    /* 7. SYSTEMTIME -> FILETIME -> SYSTEMTIME exact roundtrip (2026-06-15 is a Monday). */
    SYSTEMTIME sysSt;
    SYSTEMTIME sysSt2;
    FILETIME sysFt;
    memset(&sysSt, 0, sizeof(sysSt));
    sysSt.wYear = 2026;
    sysSt.wMonth = 6;
    sysSt.wDayOfWeek = 0;
    sysSt.wDay = 15;
    sysSt.wHour = 12;
    sysSt.wMinute = 34;
    sysSt.wSecond = 56;
    sysSt.wMilliseconds = 789;
    memset(&sysSt2, 0, sizeof(sysSt2));
    memset(&sysFt, 0, sizeof(sysFt));
    eb = BeginSentinelError();
    BOOL toFtOk = SystemTimeToFileTime(&sysSt, &sysFt);
    BOOL toStOk = toFtOk ? FileTimeToSystemTime(&sysFt, &sysSt2) : FALSE;
    ea = GetLastError();
    int rtOk = (toFtOk != FALSE && toStOk != FALSE &&
                sysSt2.wYear == 2026 && sysSt2.wMonth == 6 &&
                sysSt2.wDay == 15 && sysSt2.wHour == 12 &&
                sysSt2.wMinute == 34 && sysSt2.wSecond == 56 &&
                sysSt2.wMilliseconds == 789 && sysSt2.wDayOfWeek == 1);
    EmitCase("time.sys_filetime_roundtrip", "str_time", rtOk,
             (long long)sysSt2.wDayOfWeek, eb, ea, NULL, NULL, NULL, "ignore", NULL);

    /* 8. Invalid month (13) must be rejected. */
    SYSTEMTIME badSt;
    FILETIME badFt;
    memset(&badSt, 0, sizeof(badSt));
    badSt.wYear = 2026;
    badSt.wMonth = 13;
    badSt.wDayOfWeek = 0;
    badSt.wDay = 1;
    badSt.wHour = 0;
    badSt.wMinute = 0;
    badSt.wSecond = 0;
    badSt.wMilliseconds = 0;
    memset(&badFt, 0, sizeof(badFt));
    eb = BeginSentinelError();
    BOOL badRet = SystemTimeToFileTime(&badSt, &badFt);
    ea = GetLastError();
    EmitCase("time.invalid_systime", "str_time", badRet == FALSE,
             (long long)badRet, eb, ea, NULL, NULL, NULL, NULL, NULL);

    /* 9. Local/system time and time zone sanity; values themselves vary. */
    SYSTEMTIME localSt;
    SYSTEMTIME utcSt;
    TIME_ZONE_INFORMATION tzInfo;
    memset(&localSt, 0, sizeof(localSt));
    memset(&utcSt, 0, sizeof(utcSt));
    memset(&tzInfo, 0, sizeof(tzInfo));
    eb = BeginSentinelError();
    GetLocalTime(&localSt);
    GetSystemTime(&utcSt);
    DWORD tzId = GetTimeZoneInformation(&tzInfo);
    DWORD tickCount = GetTickCount();
    ea = GetLastError();
    (void)tickCount;
    int clockOk = (localSt.wYear >= 2000 &&
                   utcSt.wMonth >= 1 && utcSt.wMonth <= 12 &&
                   tzId != TIME_ZONE_ID_INVALID);
    EmitCase("time.get_local_and_tz", "str_time", clockOk,
             (long long)(tzId != TIME_ZONE_ID_INVALID ? 0 : -1),
             eb, ea, NULL, NULL, NULL, "ignore", NULL);

    /* 10. System message text for ERROR_FILE_NOT_FOUND (text differs by locale). */
    memset(g_outText, 0, sizeof(g_outText));
    eb = BeginSentinelError();
    DWORD fmLen = FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
                                 NULL, ERROR_FILE_NOT_FOUND, 0,
                                 g_outText, 512, NULL);
    ea = GetLastError();
    EmitCase("str.formatmessage_system", "str_time", fmLen > 0,
             (long long)fmLen, eb, ea, g_outText, NULL,
             "positive", "ignore", "ignore");
}
