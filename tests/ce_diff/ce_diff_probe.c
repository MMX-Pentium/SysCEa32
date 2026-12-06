#include "probe_common.h"

typedef FARPROC (WINAPI *PFN_GetProcAddressA)(HMODULE, LPCSTR);
typedef int (__cdecl *PFN_WceSwprintf)(WCHAR*, const WCHAR*, ...);
typedef int (WINAPI *PFN_HelperAdd)(int, int);
typedef int (WINAPI *PFN_HelperSub)(int, int);
typedef unsigned long long (WINAPI *PFN_HelperAdd64)(unsigned int, unsigned long long, unsigned long long);
typedef double (WINAPI *PFN_HelperPassDouble)(double, double, unsigned long long*);
typedef int (WINAPI *PFN_HelperSumRect)(RECT);
typedef int (WINAPI *PFN_HelperInvokeCb)(int (WINAPI *)(int, int), int, int);

static HANDLE g_hJsonl = INVALID_HANDLE_VALUE;
static WCHAR g_exePath[MAX_PATH];
WCHAR g_exeDir[MAX_PATH];
static WCHAR g_outPath[MAX_PATH];
static WCHAR g_profile[64] = L"unknown";
static WCHAR g_filterGroup[64] = L"";
static char g_lineBuf[4096];
static int g_linePos = 0;
static int g_totalCases = 0;
static int g_okCases = 0;
static int g_failCases = 0;

/* Scratch buffers in .bss to keep WinCE 64 KiB stack pressure minimal. */
WCHAR g_tmpDir[MAX_PATH];
WCHAR g_wbufA[MAX_PATH];
WCHAR g_wbufB[MAX_PATH];
WCHAR g_outText[512];
char g_hexText[256];

static void AppendAscii(const char* s)
{
    while (*s && g_linePos < (int)sizeof(g_lineBuf) - 1)
        g_lineBuf[g_linePos++] = *s++;
}

static void AppendChar(char c)
{
    if (g_linePos < (int)sizeof(g_lineBuf) - 1)
        g_lineBuf[g_linePos++] = c;
}

static void AppendHexU32(unsigned int v)
{
    static const char kHex[] = "0123456789ABCDEF";
    for (int shift = 28; shift >= 0; shift -= 4)
        AppendChar(kHex[(v >> shift) & 0xFu]);
}

static void AppendHexU16(unsigned int v)
{
    static const char kHex[] = "0123456789ABCDEF";
    AppendChar(kHex[(v >> 12) & 0xFu]);
    AppendChar(kHex[(v >> 8) & 0xFu]);
    AppendChar(kHex[(v >> 4) & 0xFu]);
    AppendChar(kHex[v & 0xFu]);
}

static void AppendI64Dec(long long v)
{
    WCHAR w[32];
    if (v >= -2147483647LL - 1LL && v <= 2147483647LL) {
        wsprintfW(w, L"%ld", (long)v);
    } else if (v >= 0 && (unsigned long long)v <= 0xFFFFFFFFULL) {
        wsprintfW(w, L"%lu", (unsigned long)v);
    } else {
        AppendChar('"');
        AppendAscii("0x");
        AppendHexU32((unsigned int)((unsigned long long)v >> 32));
        AppendHexU32((unsigned int)((unsigned long long)v & 0xFFFFFFFFu));
        AppendChar('"');
        return;
    }
    for (int i = 0; w[i]; ++i)
        AppendChar((char)w[i]);
}

static void AppendJsonWStr(LPCWSTR s)
{
    if (!s) {
        AppendAscii("null");
        return;
    }
    AppendChar('"');
    for (; *s; ++s) {
        WCHAR ch = *s;
        if (ch == L'"') {
            AppendAscii("\\\"");
        } else if (ch == L'\\') {
            AppendAscii("\\\\");
        } else if (ch == L'\r') {
            AppendAscii("\\r");
        } else if (ch == L'\n') {
            AppendAscii("\\n");
        } else if (ch == L'\t') {
            AppendAscii("\\t");
        } else if (ch >= 0x20 && ch <= 0x7E) {
            AppendChar((char)ch);
        } else {
            AppendAscii("\\u");
            AppendHexU16((unsigned int)ch);
        }
    }
    AppendChar('"');
}

static void AppendJsonAStr(const char* s)
{
    if (!s) {
        AppendAscii("null");
        return;
    }
    AppendChar('"');
    for (; *s; ++s) {
        unsigned char ch = (unsigned char)*s;
        if (ch == '"') {
            AppendAscii("\\\"");
        } else if (ch == '\\') {
            AppendAscii("\\\\");
        } else if (ch >= 0x20 && ch <= 0x7E) {
            AppendChar((char)ch);
        } else {
            AppendAscii("\\u00");
            static const char kHex[] = "0123456789ABCDEF";
            AppendChar(kHex[(ch >> 4) & 0xFu]);
            AppendChar(kHex[ch & 0xFu]);
        }
    }
    AppendChar('"');
}

static void FlushJsonLine(void)
{
    AppendAscii("\r\n");
    if (g_hJsonl != INVALID_HANDLE_VALUE && g_linePos > 0) {
        DWORD written = 0;
        WriteFile(g_hJsonl, g_lineBuf, (DWORD)g_linePos, &written, NULL);
        FlushFileBuffers(g_hJsonl);
    }
    g_linePos = 0;
}

void EmitCase(
    const char* id,
    const char* group,
    int ok,
    long long ret,
    DWORD errBefore,
    DWORD errAfter,
    LPCWSTR outStr,
    const char* hexStr,
    const char* normRet,
    const char* normErrAfter,
    const char* normOut)
{
    ++g_totalCases;
    if (ok)
        ++g_okCases;
    else
        ++g_failCases;

    int errChanged = (errAfter != errBefore) ? 1 : 0;
    g_linePos = 0;
    AppendAscii("{\"type\":\"case\",\"id\":");
    AppendJsonAStr(id);
    AppendAscii(",\"group\":");
    AppendJsonAStr(group);
    AppendAscii(",\"ok\":");
    AppendI64Dec(ok ? 1 : 0);
    AppendAscii(",\"ret\":");
    AppendI64Dec(ret);
    AppendAscii(",\"err_before\":");
    AppendI64Dec((long long)errBefore);
    AppendAscii(",\"err_after\":");
    AppendI64Dec((long long)errAfter);
    AppendAscii(",\"err_changed\":");
    AppendI64Dec(errChanged);
    if (outStr) {
        AppendAscii(",\"out\":");
        AppendJsonWStr(outStr);
    }
    if (hexStr) {
        AppendAscii(",\"hex\":");
        AppendJsonAStr(hexStr);
    }
    if (normRet || normErrAfter || normOut) {
        int needComma = 0;
        AppendAscii(",\"norm\":{");
        if (normRet) {
            AppendAscii("\"ret\":");
            AppendJsonAStr(normRet);
            needComma = 1;
        }
        if (normErrAfter) {
            if (needComma) AppendChar(',');
            AppendAscii("\"err_after\":");
            AppendJsonAStr(normErrAfter);
            needComma = 1;
        }
        if (normOut) {
            if (needComma) AppendChar(',');
            AppendAscii("\"out\":");
            AppendJsonAStr(normOut);
        }
        AppendChar('}');
    }
    AppendChar('}');
    FlushJsonLine();
}

void BytesToHex(const BYTE* p, int len, char* dst, int dstCap)
{
    static const char kHex[] = "0123456789ABCDEF";
    int pos = 0;
    for (int i = 0; i < len && pos + 2 < dstCap; ++i) {
        dst[pos++] = kHex[(p[i] >> 4) & 0xFu];
        dst[pos++] = kHex[p[i] & 0xFu];
    }
    dst[pos] = 0;
}

DWORD BeginSentinelError(void)
{
    SetLastError(0x13572468u);
    return 0x13572468u;
}

static int GroupEnabled(LPCWSTR name)
{
    return !g_filterGroup[0] || wcscmp(g_filterGroup, name) == 0;
}

void JoinPath(WCHAR* dst, size_t cap, LPCWSTR dir, LPCWSTR leaf)
{
    size_t dlen = wcslen(dir);
    size_t llen = wcslen(leaf);
    if (dlen + 1 + llen >= cap) {
        dst[0] = 0;
        return;
    }
    memcpy(dst, dir, dlen * sizeof(WCHAR));
    if (dlen > 0 && dir[dlen - 1] != L'\\')
        dst[dlen++] = L'\\';
    memcpy(dst + dlen, leaf, (llen + 1) * sizeof(WCHAR));
}

static int EndsWithICase(LPCWSTR s, LPCWSTR suffix)
{
    size_t slen = wcslen(s);
    size_t xlen = wcslen(suffix);
    if (slen < xlen)
        return 0;
    for (size_t i = 0; i < xlen; ++i) {
        WCHAR a = s[slen - xlen + i];
        WCHAR b = suffix[i];
        if (a >= L'A' && a <= L'Z') a = (WCHAR)(a + (L'a' - L'A'));
        if (b >= L'A' && b <= L'Z') b = (WCHAR)(b + (L'a' - L'A'));
        if (a != b)
            return 0;
    }
    return 1;
}

static void EmitMetaHeader(void)
{
    OSVERSIONINFOW ovi;
    memset(&ovi, 0, sizeof(ovi));
    ovi.dwOSVersionInfoSize = sizeof(ovi);
    BOOL gotVer = GetVersionExW(&ovi);

    SYSTEM_INFO si;
    memset(&si, 0, sizeof(si));
    GetSystemInfo(&si);

    g_linePos = 0;
    AppendAscii("{\"type\":\"meta\",\"schema\":1,\"profile\":");
    AppendJsonWStr(g_profile);
    AppendAscii(",\"platform_id\":");
    AppendI64Dec(gotVer ? (long long)ovi.dwPlatformId : -1);
    AppendAscii(",\"os_major\":");
    AppendI64Dec(gotVer ? (long long)ovi.dwMajorVersion : -1);
    AppendAscii(",\"os_minor\":");
    AppendI64Dec(gotVer ? (long long)ovi.dwMinorVersion : -1);
    AppendAscii(",\"os_build\":");
    AppendI64Dec(gotVer ? (long long)ovi.dwBuildNumber : -1);
    AppendAscii(",\"arch\":");
    AppendI64Dec((long long)si.wProcessorArchitecture);
    AppendAscii(",\"page_size\":");
    AppendI64Dec((long long)si.dwPageSize);
    AppendChar('}');
    FlushJsonLine();
}

static void EmitSummaryFooter(void)
{
    g_linePos = 0;
    AppendAscii("{\"type\":\"summary\",\"total\":");
    AppendI64Dec(g_totalCases);
    AppendAscii(",\"ok\":");
    AppendI64Dec(g_okCases);
    AppendAscii(",\"fail\":");
    AppendI64Dec(g_failCases);
    AppendChar('}');
    FlushJsonLine();
}

/* ==================== Group 1: loader ==================== */
static void RunLoaderTests(HINSTANCE hInst)
{
    DWORD eb, ea;

    /* 1. GetModuleHandleW(NULL) identity matches hInst */
    eb = BeginSentinelError();
    HMODULE hmNull = GetModuleHandleW(NULL);
    ea = GetLastError();
    EmitCase("loader.gmh_null", "loader", hmNull == hInst,
             (long long)(UINT_PTR)hmNull, eb, ea, NULL, NULL, "handle_id", "ignore", NULL);

    eb = BeginSentinelError();
    HMODULE hmSelf = GetModuleHandleW(L"ce_diff_probe.exe");
    ea = GetLastError();
    EmitCase("loader.gmh_self_name", "loader", hmSelf == hmNull || hmSelf != NULL,
             (long long)(UINT_PTR)hmSelf, eb, ea, NULL, NULL, "handle_id", "ignore", NULL);

    /* 2. GetModuleHandleW("coredll.dll") case-insensitive identity */
    eb = BeginSentinelError();
    HMODULE hCoreLower = GetModuleHandleW(L"coredll.dll");
    ea = GetLastError();
    EmitCase("loader.gmh_coredll_lower", "loader", hCoreLower != NULL,
             (long long)(UINT_PTR)hCoreLower, eb, ea, NULL, NULL, "handle_id", "ignore", NULL);

    eb = BeginSentinelError();
    HMODULE hCoreUpper = GetModuleHandleW(L"COREDLL.DLL");
    ea = GetLastError();
    EmitCase("loader.gmh_coredll_upper", "loader", hCoreUpper == hCoreLower,
             (long long)(UINT_PTR)hCoreUpper, eb, ea, NULL, NULL, "handle_id", "ignore", NULL);

    /* 3. GetModuleHandleW missing */
    eb = BeginSentinelError();
    HMODULE hMissing = GetModuleHandleW(L"nonexistent_wce_diff_999.dll");
    ea = GetLastError();
    EmitCase("loader.gmh_missing", "loader", hMissing == NULL,
             (long long)(UINT_PTR)hMissing, eb, ea, NULL, NULL, NULL, NULL, NULL);

    /* 4. GetModuleFileNameW full & truncated buffer */
    eb = BeginSentinelError();
    memset(g_wbufA, 0, sizeof(g_wbufA));
    DWORD gmfLen = GetModuleFileNameW(NULL, g_wbufA, MAX_PATH);
    ea = GetLastError();
    EmitCase("loader.gmf_full", "loader", gmfLen > 0 && EndsWithICase(g_wbufA, L"ce_diff_probe.exe"),
             (long long)gmfLen, eb, ea, L"ok", NULL, "positive", "ignore", NULL);

    eb = BeginSentinelError();
    WCHAR tinyPath[4] = { L'X', L'X', L'X', L'X' };
    DWORD tinyLen = GetModuleFileNameW(NULL, tinyPath, 4);
    ea = GetLastError();
    EmitCase("loader.gmf_trunc4", "loader", tinyLen == 3 || tinyLen == 4,
             (long long)tinyLen, eb, ea, NULL, NULL, NULL, NULL, NULL);

    /* 5. LoadLibraryW on ce_diff_helper.dll */
    JoinPath(g_wbufA, MAX_PATH, g_exeDir, L"ce_diff_helper.dll");
    eb = BeginSentinelError();
    HMODULE hHelper = LoadLibraryW(g_wbufA);
    ea = GetLastError();
    EmitCase("loader.loadlibrary_helper", "loader", hHelper != NULL,
             (long long)(UINT_PTR)hHelper, eb, ea, NULL, NULL, "bool_nonzero", "ignore", NULL);

    if (hHelper) {
        eb = BeginSentinelError();
        PFN_HelperAdd pAdd = (PFN_HelperAdd)(void*)GetProcAddressW(hHelper, L"HelperAdd");
        ea = GetLastError();
        int sum = pAdd ? pAdd(17, 25) : -1;
        EmitCase("loader.gpa_w_name", "loader", pAdd != NULL && sum == 42,
                 (long long)sum, eb, ea, NULL, NULL, NULL, "ignore", NULL);

        eb = BeginSentinelError();
        PFN_HelperSub pSub = (PFN_HelperSub)(void*)GetProcAddressW(hHelper, (LPCWSTR)(UINT_PTR)2);
        ea = GetLastError();
        int diff = pSub ? pSub(50, 8) : -1;
        EmitCase("loader.gpa_w_ordinal", "loader", pSub != NULL && diff == 42,
                 (long long)diff, eb, ea, NULL, NULL, NULL, "ignore", NULL);

        eb = BeginSentinelError();
        FARPROC pBad = GetProcAddressW(hHelper, L"NoSuchSymbol999");
        ea = GetLastError();
        EmitCase("loader.gpa_w_missing", "loader", pBad == NULL,
                 (long long)(UINT_PTR)pBad, eb, ea, NULL, NULL, NULL, NULL, NULL);

        PFN_GetProcAddressA pGpaA = hCoreLower
            ? (PFN_GetProcAddressA)(void*)GetProcAddressW(hCoreLower, L"GetProcAddressA")
            : NULL;
        if (pGpaA) {
            eb = BeginSentinelError();
            PFN_HelperAdd pAddA = (PFN_HelperAdd)(void*)pGpaA(hHelper, "HelperAdd");
            ea = GetLastError();
            int sumA = pAddA ? pAddA(20, 22) : -1;
            EmitCase("loader.gpa_a_name", "loader", pAddA != NULL && sumA == 42,
                     (long long)sumA, eb, ea, NULL, NULL, NULL, "ignore", NULL);

            eb = BeginSentinelError();
            FARPROC pBadA = pGpaA(hHelper, "NoSuchSymbol999");
            ea = GetLastError();
            EmitCase("loader.gpa_a_missing", "loader", pBadA == NULL,
                     (long long)(UINT_PTR)pBadA, eb, ea, NULL, NULL, NULL, NULL, NULL);
        }

        FreeLibrary(hHelper);
    }

    eb = BeginSentinelError();
    HMODULE hBadLib = LoadLibraryW(L"nonexistent_wce_diff_999.dll");
    ea = GetLastError();
    EmitCase("loader.loadlibrary_missing", "loader", hBadLib == NULL,
             (long long)(UINT_PTR)hBadLib, eb, ea, NULL, NULL, NULL, NULL, NULL);

    /* 6. Guest embedded resources (RT_RCDATA, RT_STRING, RT_BITMAP) */
    eb = BeginSentinelError();
    HRSRC hRc = FindResourceW(hInst, MAKEINTRESOURCEW(101), RT_RCDATA);
    DWORD rcSz = hRc ? SizeofResource(hInst, hRc) : 0;
    HGLOBAL hGbl = hRc ? LoadResource(hInst, hRc) : NULL;
    ea = GetLastError();
    const BYTE* rcPtr = hGbl ? WCE_LOCK_RESOURCE(hGbl) : NULL;
    int rcOk = (hRc != NULL && rcSz == 16 && rcPtr != NULL &&
                memcmp(rcPtr, "WCE_DIFF_RCDATA!", 16) == 0);
    if (rcPtr && rcSz >= 16)
        BytesToHex(rcPtr, 16, g_hexText, sizeof(g_hexText));
    else
        g_hexText[0] = 0;
    EmitCase("loader.resource_rcdata", "loader", rcOk,
             (long long)rcSz, eb, ea, NULL, g_hexText, NULL, "ignore", NULL);

    eb = BeginSentinelError();
    HRSRC hMissRc = FindResourceW(hInst, MAKEINTRESOURCEW(999), RT_RCDATA);
    ea = GetLastError();
    EmitCase("loader.resource_missing", "loader", hMissRc == NULL,
             (long long)(UINT_PTR)hMissRc, eb, ea, NULL, NULL, NULL, NULL, NULL);

    eb = BeginSentinelError();
    memset(g_outText, 0, sizeof(g_outText));
    int lsLen = LoadStringW(hInst, 1, g_outText, 64);
    ea = GetLastError();
    EmitCase("loader.loadstring_buf", "loader",
             lsLen == 14 && wcscmp(g_outText, L"CeDiffProbeStr") == 0,
             (long long)lsLen, eb, ea, g_outText, NULL, NULL, "ignore", NULL);

    eb = BeginSentinelError();
    LPCWSTR pDirect = (LPCWSTR)(INT_PTR)LoadStringW(hInst, 1, NULL, 0);
    ea = GetLastError();
    EmitCase("loader.loadstring_direct", "loader",
             pDirect != NULL && wcscmp(pDirect, L"CeDiffProbeStr") == 0,
             (long long)(pDirect != NULL), eb, ea, pDirect, NULL, NULL, "ignore", NULL);

    eb = BeginSentinelError();
    HBITMAP hBmp = LoadBitmapW(hInst, MAKEINTRESOURCEW(201));
    ea = GetLastError();
    EmitCase("loader.loadbitmap", "loader", hBmp != NULL,
             (long long)(UINT_PTR)hBmp, eb, ea, NULL, NULL, "bool_nonzero", "ignore", NULL);
    if (hBmp)
        DeleteObject(hBmp);
}

/* ==================== Group 2: fs ==================== */
static void CleanupFsScratch(void)
{
    JoinPath(g_wbufA, MAX_PATH, g_tmpDir, L"alpha.txt");
    DeleteFileW(g_wbufA);
    JoinPath(g_wbufA, MAX_PATH, g_tmpDir, L"beta.txt");
    DeleteFileW(g_wbufA);
    RemoveDirectoryW(g_tmpDir);
}

static void RunFsTests(void)
{
    DWORD eb, ea;
    JoinPath(g_tmpDir, MAX_PATH, g_exeDir, L"_wce_diff_tmp");
    CleanupFsScratch();

    eb = BeginSentinelError();
    BOOL mk1 = CreateDirectoryW(g_tmpDir, NULL);
    ea = GetLastError();
    EmitCase("fs.mkdir_new", "fs", mk1 != FALSE,
             (long long)mk1, eb, ea, NULL, NULL, "bool_nonzero", "ignore", NULL);

    eb = BeginSentinelError();
    BOOL mk2 = CreateDirectoryW(g_tmpDir, NULL);
    ea = GetLastError();
    EmitCase("fs.mkdir_existing", "fs", mk2 == FALSE && ea == ERROR_ALREADY_EXISTS,
             (long long)mk2, eb, ea, NULL, NULL, NULL, NULL, NULL);

    JoinPath(g_wbufA, MAX_PATH, g_tmpDir, L"alpha.txt");
    eb = BeginSentinelError();
    HANDLE hf = CreateFileW(g_wbufA, GENERIC_READ | GENERIC_WRITE, 0, NULL,
                            CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    ea = GetLastError();
    int rwOk = 0;
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD n = 0;
        static const char kPayload[] = "CE_DIFF_FS_12345";
        char rbuf[32];
        memset(rbuf, 0, sizeof(rbuf));
        WriteFile(hf, kPayload, 16, &n, NULL);
        DWORD sz = GetFileSize(hf, NULL);
        SetFilePointer(hf, 0, NULL, FILE_BEGIN);
        ReadFile(hf, rbuf, 16, &n, NULL);
        CloseHandle(hf);
        rwOk = (sz == 16 && n == 16 && memcmp(rbuf, kPayload, 16) == 0);
    }
    EmitCase("fs.create_new_rw", "fs", rwOk,
             (long long)rwOk, eb, ea, NULL, NULL, NULL, "ignore", NULL);

    eb = BeginSentinelError();
    HANDLE hfDup = CreateFileW(g_wbufA, GENERIC_WRITE, 0, NULL,
                               CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    ea = GetLastError();
    EmitCase("fs.create_new_existing", "fs", hfDup == INVALID_HANDLE_VALUE && ea == ERROR_FILE_EXISTS,
             (long long)(hfDup == INVALID_HANDLE_VALUE ? -1 : 1), eb, ea, NULL, NULL, NULL, NULL, NULL);
    if (hfDup != INVALID_HANDLE_VALUE)
        CloseHandle(hfDup);

    eb = BeginSentinelError();
    HANDLE hfOver = CreateFileW(g_wbufA, GENERIC_WRITE, 0, NULL,
                                CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    ea = GetLastError();
    EmitCase("fs.create_always_existing", "fs", hfOver != INVALID_HANDLE_VALUE,
             (long long)(hfOver != INVALID_HANDLE_VALUE ? 1 : -1), eb, ea, NULL, NULL, NULL, NULL, NULL);
    if (hfOver != INVALID_HANDLE_VALUE)
        CloseHandle(hfOver);

    JoinPath(g_wbufB, MAX_PATH, g_tmpDir, L"missing_file.txt");
    eb = BeginSentinelError();
    HANDLE hfMiss = CreateFileW(g_wbufB, GENERIC_READ, 0, NULL,
                                OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    ea = GetLastError();
    EmitCase("fs.open_missing_file", "fs", hfMiss == INVALID_HANDLE_VALUE,
             (long long)(hfMiss == INVALID_HANDLE_VALUE ? -1 : 1), eb, ea, NULL, NULL, NULL, NULL, NULL);
    if (hfMiss != INVALID_HANDLE_VALUE)
        CloseHandle(hfMiss);

    JoinPath(g_wbufB, MAX_PATH, g_tmpDir, L"no_such_dir\\file.txt");
    eb = BeginSentinelError();
    HANDLE hfMissDir = CreateFileW(g_wbufB, GENERIC_READ, 0, NULL,
                                   OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    ea = GetLastError();
    EmitCase("fs.open_missing_dir", "fs", hfMissDir == INVALID_HANDLE_VALUE,
             (long long)(hfMissDir == INVALID_HANDLE_VALUE ? -1 : 1), eb, ea, NULL, NULL, NULL, NULL, NULL);
    if (hfMissDir != INVALID_HANDLE_VALUE)
        CloseHandle(hfMissDir);

    eb = BeginSentinelError();
    DWORD attrFile = GetFileAttributesW(g_wbufA);
    ea = GetLastError();
    EmitCase("fs.attrs_file", "fs",
             attrFile != INVALID_FILE_ATTRIBUTES && (attrFile & FILE_ATTRIBUTE_DIRECTORY) == 0,
             (long long)(attrFile != INVALID_FILE_ATTRIBUTES ? 1 : 0), eb, ea, NULL, NULL, NULL, "ignore", NULL);

    eb = BeginSentinelError();
    DWORD attrDir = GetFileAttributesW(g_tmpDir);
    ea = GetLastError();
    EmitCase("fs.attrs_dir", "fs",
             attrDir != INVALID_FILE_ATTRIBUTES && (attrDir & FILE_ATTRIBUTE_DIRECTORY) != 0,
             (long long)(attrDir != INVALID_FILE_ATTRIBUTES ? 1 : 0), eb, ea, NULL, NULL, NULL, "ignore", NULL);

    JoinPath(g_wbufB, MAX_PATH, g_tmpDir, L"*");
    WIN32_FIND_DATA_WCE ffd;
    memset(&ffd, 0, sizeof(ffd));
    eb = BeginSentinelError();
    HANDLE hFind = FindFirstFileW(g_wbufB, (LPWIN32_FIND_DATAW)(void*)&ffd);
    ea = GetLastError();
    int seenAlpha = 0, seenDots = 0, seenCount = 0;
    if (hFind != INVALID_HANDLE_VALUE) {
        do {
            ++seenCount;
            if (wcscmp(ffd.cFileName, L"alpha.txt") == 0)
                seenAlpha = 1;
            if (wcscmp(ffd.cFileName, L".") == 0 || wcscmp(ffd.cFileName, L"..") == 0)
                seenDots = 1;
        } while (FindNextFileW(hFind, (LPWIN32_FIND_DATAW)(void*)&ffd));
        FindClose(hFind);
    }
    wsprintfW(g_outText, L"count=%d;alpha=%d;dots=%d", seenCount, seenAlpha, seenDots);
    EmitCase("fs.find_star", "fs", seenAlpha == 1 && !seenDots,
             (long long)seenCount, eb, ea, g_outText, NULL, NULL, "ignore", NULL);

    JoinPath(g_wbufB, MAX_PATH, g_tmpDir, L"*.nomatch_999");
    memset(&ffd, 0, sizeof(ffd));
    eb = BeginSentinelError();
    HANDLE hNoMatch = FindFirstFileW(g_wbufB, (LPWIN32_FIND_DATAW)(void*)&ffd);
    ea = GetLastError();
    EmitCase("fs.find_nomatch", "fs", hNoMatch == INVALID_HANDLE_VALUE,
             (long long)(hNoMatch == INVALID_HANDLE_VALUE ? -1 : 1), eb, ea, NULL, NULL, NULL, NULL, NULL);
    if (hNoMatch != INVALID_HANDLE_VALUE)
        FindClose(hNoMatch);

    JoinPath(g_wbufB, MAX_PATH, g_tmpDir, L"beta.txt");
    eb = BeginSentinelError();
    BOOL mv = MoveFileW(g_wbufA, g_wbufB);
    BOOL delOk = mv ? DeleteFileW(g_wbufB) : FALSE;
    ea = GetLastError();
    EmitCase("fs.move_and_delete", "fs", mv && delOk,
             (long long)(mv && delOk ? 1 : 0), eb, ea, NULL, NULL, NULL, "ignore", NULL);

    eb = BeginSentinelError();
    BOOL delMiss = DeleteFileW(g_wbufB);
    ea = GetLastError();
    EmitCase("fs.delete_missing", "fs", delMiss == FALSE,
             (long long)delMiss, eb, ea, NULL, NULL, NULL, NULL, NULL);

    memset(&ffd, 0, sizeof(ffd));
    eb = BeginSentinelError();
    HANDLE hRoot = FindFirstFileW(L"\\*", (LPWIN32_FIND_DATAW)(void*)&ffd);
    ea = GetLastError();
    int rootDots = 0;
    int rootNonEmpty = (hRoot != INVALID_HANDLE_VALUE);
    if (hRoot != INVALID_HANDLE_VALUE) {
        do {
            if (wcscmp(ffd.cFileName, L".") == 0 || wcscmp(ffd.cFileName, L"..") == 0)
                rootDots = 1;
        } while (FindNextFileW(hRoot, (LPWIN32_FIND_DATAW)(void*)&ffd));
        FindClose(hRoot);
    }
    EmitCase("fs.root_find_star", "fs", rootNonEmpty && !rootDots,
             (long long)rootDots, eb, ea, NULL, NULL, NULL, "ignore", NULL);

    CleanupFsScratch();
}

/* ==================== Group 3: abi_sys ==================== */
static int WINAPI ProbeCallback(int a, int b)
{
    return a * 3 + b;
}

static void RunAbiSysTests(void)
{
    DWORD eb, ea;

    JoinPath(g_wbufA, MAX_PATH, g_exeDir, L"ce_diff_helper.dll");
    HMODULE hHelper = LoadLibraryW(g_wbufA);
    if (hHelper) {
        PFN_HelperAdd64 pAdd64 = (PFN_HelperAdd64)(void*)GetProcAddressW(hHelper, L"HelperAdd64");
        eb = BeginSentinelError();
        unsigned long long r64 = pAdd64
            ? pAdd64(5u, 0x0000000112345678ULL, 0x0000000498877660ULL)
            : 0ULL;
        ea = GetLastError();
        unsigned long long exp64 = 0x00000005AABBCCDDULL;
        wsprintfW(g_outText, L"0x%08lX_%08lX",
                  (unsigned long)(r64 >> 32), (unsigned long)(r64 & 0xFFFFFFFFu));
        EmitCase("abi.helper_add64", "abi_sys", pAdd64 != NULL && r64 == exp64,
                 (long long)(r64 == exp64), eb, ea, g_outText, NULL, NULL, "ignore", NULL);

        PFN_HelperPassDouble pDbl = (PFN_HelperPassDouble)(void*)GetProcAddressW(hHelper, L"HelperPassDouble");
        union { double d; unsigned long long u; } da, db, dr;
        da.u = 0x400921FB54442D18ULL; /* pi */
        db.u = 0xC024800000000000ULL; /* -10.25 */
        unsigned long long bits[2] = { 0ULL, 0ULL };
        eb = BeginSentinelError();
        dr.d = pDbl ? pDbl(da.d, db.d, bits) : 0.0;
        ea = GetLastError();
        int dblOk = (pDbl != NULL && bits[0] == da.u && bits[1] == db.u && dr.u == db.u);
        wsprintfW(g_outText, L"%08lX%08lX:%08lX%08lX",
                  (unsigned long)(bits[0] >> 32), (unsigned long)(bits[0] & 0xFFFFFFFFu),
                  (unsigned long)(dr.u >> 32), (unsigned long)(dr.u & 0xFFFFFFFFu));
        EmitCase("abi.helper_double", "abi_sys", dblOk,
                 (long long)dblOk, eb, ea, g_outText, NULL, NULL, "ignore", NULL);

        PFN_HelperSumRect pRect = (PFN_HelperSumRect)(void*)GetProcAddressW(hHelper, L"HelperSumRect");
        RECT rc = { 1, 2, 3, 4 };
        eb = BeginSentinelError();
        int rsum = pRect ? pRect(rc) : -1;
        ea = GetLastError();
        EmitCase("abi.helper_struct_rect", "abi_sys", rsum == 4321,
                 (long long)rsum, eb, ea, NULL, NULL, NULL, "ignore", NULL);

        PFN_HelperInvokeCb pCb = (PFN_HelperInvokeCb)(void*)GetProcAddressW(hHelper, L"HelperInvokeCb");
        eb = BeginSentinelError();
        int cbres = pCb ? pCb(ProbeCallback, 10, 7) : -1;
        ea = GetLastError();
        EmitCase("abi.helper_callback", "abi_sys", cbres == 38,
                 (long long)cbres, eb, ea, NULL, NULL, NULL, "ignore", NULL);

        FreeLibrary(hHelper);
    }

    /* wsprintfW formatting */
    eb = BeginSentinelError();
    int wlen = wsprintfW(g_outText, L"%s|%d|%04X", L"CE", -42, 0xABu);
    ea = GetLastError();
    EmitCase("abi.wsprintfw", "abi_sys",
             wlen == 11 && wcscmp(g_outText, L"CE|-42|00AB") == 0,
             (long long)wlen, eb, ea, g_outText, NULL, NULL, "ignore", NULL);

    /* Dynamic swprintf formatting */
    HMODULE hCore = GetModuleHandleW(L"coredll.dll");
    PFN_WceSwprintf pSw = hCore ? (PFN_WceSwprintf)(void*)GetProcAddressW(hCore, L"swprintf") : NULL;
    if (pSw) {
        eb = BeginSentinelError();
        int slen = pSw(g_outText, L"%s|%u", L"SW", 77u);
        ea = GetLastError();
        EmitCase("abi.swprintf_dyn", "abi_sys",
                 slen == 5 && wcscmp(g_outText, L"SW|77") == 0,
                 (long long)slen, eb, ea, g_outText, NULL, NULL, "ignore", NULL);
    }

    /* LocalAlloc / LocalReAlloc / HeapAlloc / malloc / realloc zero-fill */
    eb = BeginSentinelError();
    BYTE* la = (BYTE*)LocalAlloc(LMEM_FIXED, 64);
    ea = GetLastError();
    int laZero = 1;
    SIZE_T laSz = la ? LocalSize(la) : 0;
    if (la) {
        for (int i = 0; i < 64; ++i)
            if (la[i] != 0) laZero = 0;
        memcpy(la, "ABCD", 4);
    }
    EmitCase("mem.localalloc_zero", "abi_sys", la != NULL && laZero && laSz >= 64,
             (long long)laZero, eb, ea, NULL, NULL, NULL, "ignore", NULL);

    if (la) {
        eb = BeginSentinelError();
        BYTE* la2 = (BYTE*)LocalReAlloc(la, 128, LMEM_MOVEABLE);
        ea = GetLastError();
        int la2Ok = (la2 != NULL && memcmp(la2, "ABCD", 4) == 0);
        if (la2)
            LocalFree(la2);
        else
            LocalFree(la);
        EmitCase("mem.localrealloc_moveable", "abi_sys", la2Ok,
                 (long long)la2Ok, eb, ea, NULL, NULL, NULL, "ignore", NULL);
    }

    eb = BeginSentinelError();
    BYTE* ha = (BYTE*)HeapAlloc(GetProcessHeap(), 0, 48);
    ea = GetLastError();
    int haZero = (ha != NULL);
    SIZE_T haSz = ha ? HeapSize(GetProcessHeap(), 0, ha) : 0;
    if (ha) {
        for (int i = 0; i < 48; ++i)
            if (ha[i] != 0) haZero = 0;
        HeapFree(GetProcessHeap(), 0, ha);
    }
    EmitCase("mem.heapalloc_zero", "abi_sys", ha != NULL && haZero && haSz >= 48,
             (long long)haZero, eb, ea, NULL, NULL, NULL, "ignore", NULL);

    eb = BeginSentinelError();
    BYTE* ma = (BYTE*)malloc(64);
    ea = GetLastError();
    int maZero = (ma != NULL);
    int mrOk = 0;
    void* mr0 = (void*)1;
    if (ma) {
        for (int i = 0; i < 64; ++i)
            if (ma[i] != 0) maZero = 0;
        memcpy(ma, "MALLOC", 6);
        BYTE* mr = (BYTE*)realloc(ma, 128);
        mrOk = (mr != NULL && memcmp(mr, "MALLOC", 6) == 0);
        mr0 = realloc(mr ? mr : ma, 0);
    }
    EmitCase("mem.malloc_realloc_zero", "abi_sys", ma != NULL && maZero && mrOk && mr0 == NULL,
             (long long)(ma != NULL && maZero && mrOk), eb, ea, NULL, NULL, NULL, "ignore", NULL);

    /* GetVersionExW / GetSystemInfo / SetLastError */
    OSVERSIONINFOW ovi;
    memset(&ovi, 0, sizeof(ovi));
    ovi.dwOSVersionInfoSize = sizeof(ovi);
    eb = BeginSentinelError();
    BOOL gvOk = GetVersionExW(&ovi);
    ea = GetLastError();
    wsprintfW(g_outText, L"pid=%lu;ver=%lu.%lu.%lu",
              (unsigned long)ovi.dwPlatformId,
              (unsigned long)ovi.dwMajorVersion,
              (unsigned long)ovi.dwMinorVersion,
              (unsigned long)ovi.dwBuildNumber);
    EmitCase("sys.getversionexw", "abi_sys",
             gvOk && ovi.dwPlatformId == 3 && ovi.dwMajorVersion >= 4,
             (long long)(gvOk ? (long long)ovi.dwPlatformId : -1), eb, ea,
             g_outText, NULL, NULL, "ignore", "ignore");

    OSVERSIONINFOEXW oviEx;
    memset(&oviEx, 0, sizeof(oviEx));
    oviEx.dwOSVersionInfoSize = sizeof(oviEx);
    eb = BeginSentinelError();
    BOOL gvExOk = GetVersionExW((LPOSVERSIONINFOW)(void*)&oviEx);
    ea = GetLastError();
    wsprintfW(g_outText, L"pid=%lu;ver=%lu.%lu.%lu",
              (unsigned long)oviEx.dwPlatformId,
              (unsigned long)oviEx.dwMajorVersion,
              (unsigned long)oviEx.dwMinorVersion,
              (unsigned long)oviEx.dwBuildNumber);
    EmitCase("sys.getversionexw_ex", "abi_sys",
             gvExOk && oviEx.dwPlatformId == 3 && oviEx.dwMajorVersion >= 4,
             (long long)(gvExOk ? (long long)oviEx.dwPlatformId : -1), eb, ea,
             g_outText, NULL, NULL, "ignore", "ignore");

    SYSTEM_INFO si;
    memset(&si, 0, sizeof(si));
    eb = BeginSentinelError();
    GetSystemInfo(&si);
    ea = GetLastError();
    wsprintfW(g_outText, L"arch=%u;cpus=%lu;page=%lu",
              (unsigned)si.wProcessorArchitecture,
              (unsigned long)si.dwNumberOfProcessors,
              (unsigned long)si.dwPageSize);
    EmitCase("abi.getsysteminfo", "abi_sys",
             si.dwPageSize == 4096 && si.dwNumberOfProcessors >= 1,
             (long long)si.dwPageSize, eb, ea, g_outText, NULL, NULL, "ignore", NULL);

    SetLastError(0x00001234u);
    DWORD sle = GetLastError();
    EmitCase("sys.lasterror_roundtrip", "abi_sys", sle == 0x00001234u,
             (long long)sle, 0x00001234u, sle, NULL, NULL, NULL, NULL, NULL);
}

/* ==================== Group 4: reg_ui ==================== */
static void RunRegUiTests(HINSTANCE hInst)
{
    DWORD eb, ea;
    static const WCHAR kSubKey[] = L"Software\\WceDiffProbe";

    /* 1. HKCU registry roundtrip */
    RegDeleteKeyW(HKEY_CURRENT_USER, kSubKey);
    HKEY hk = NULL;
    DWORD disp = 0;
    eb = BeginSentinelError();
    LONG rcCreate = RegCreateKeyExW(HKEY_CURRENT_USER, kSubKey, 0, NULL, 0, 0, NULL, &hk, &disp);
    ea = GetLastError();
    int regRtOk = 0;
    if (rcCreate == ERROR_SUCCESS && hk) {
        static const WCHAR kValStr[] = L"HelloWCE";
        DWORD valDword = 0x12345678u;
        LONG rcS1 = RegSetValueExW(hk, L"StrVal", 0, REG_SZ,
                                   (const BYTE*)kValStr, sizeof(kValStr));
        LONG rcS2 = RegSetValueExW(hk, L"DwordVal", 0, REG_DWORD,
                                   (const BYTE*)&valDword, sizeof(valDword));
        WCHAR qStr[32];
        DWORD qStrCb = sizeof(qStr);
        DWORD qType = 0;
        memset(qStr, 0, sizeof(qStr));
        LONG rcQ1 = RegQueryValueExW(hk, L"StrVal", NULL, &qType, (BYTE*)qStr, &qStrCb);
        DWORD qDw = 0;
        DWORD qDwCb = sizeof(qDw);
        DWORD qDwType = 0;
        LONG rcQ2 = RegQueryValueExW(hk, L"DwordVal", NULL, &qDwType, (BYTE*)&qDw, &qDwCb);

        /* Small-buffer ERROR_MORE_DATA probe */
        WCHAR tiny[2];
        DWORD tinyCb = sizeof(tiny);
        DWORD ebTiny = BeginSentinelError();
        LONG rcTiny = RegQueryValueExW(hk, L"StrVal", NULL, &qType, (BYTE*)tiny, &tinyCb);
        DWORD eaTiny = GetLastError();
        EmitCase("reg.query_more_data", "reg_ui",
                 rcTiny == ERROR_MORE_DATA && tinyCb == sizeof(kValStr),
                 (long long)rcTiny, ebTiny, eaTiny, NULL, NULL, NULL, "ignore", NULL);

        RegCloseKey(hk);
        RegDeleteKeyW(HKEY_CURRENT_USER, kSubKey);
        regRtOk = (rcS1 == ERROR_SUCCESS && rcS2 == ERROR_SUCCESS &&
                   rcQ1 == ERROR_SUCCESS && qType == REG_SZ && wcscmp(qStr, kValStr) == 0 &&
                   rcQ2 == ERROR_SUCCESS && qDwType == REG_DWORD && qDw == valDword);
    }
    EmitCase("reg.hkcu_roundtrip", "reg_ui", regRtOk,
             (long long)rcCreate, eb, ea, NULL, NULL, NULL, "ignore", NULL);

    /* 2. Missing key error reporting (return value + whether LastError is untouched) */
    HKEY hkMiss = (HKEY)(UINT_PTR)0xDEADu;
    eb = BeginSentinelError();
    LONG rcMiss = RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\NoSuchWceDiffKey_999", 0, 0, &hkMiss);
    ea = GetLastError();
    EmitCase("reg.open_missing", "reg_ui", rcMiss != ERROR_SUCCESS,
             (long long)rcMiss, eb, ea, NULL, NULL, "bool_nonzero", "ignore", NULL);

    /* 3. HKLM create probe (non-destructive: delete immediately if allowed) */
    HKEY hkLm = NULL;
    DWORD dispLm = 0;
    eb = BeginSentinelError();
    LONG rcLm = RegCreateKeyExW(HKEY_LOCAL_MACHINE, kSubKey, 0, NULL, 0, 0, NULL, &hkLm, &dispLm);
    ea = GetLastError();
    if (rcLm == ERROR_SUCCESS && hkLm) {
        RegCloseKey(hkLm);
        RegDeleteKeyW(HKEY_LOCAL_MACHINE, kSubKey);
    }
    EmitCase("reg.hklm_create", "reg_ui", rcLm == ERROR_SUCCESS || rcLm == ERROR_ACCESS_DENIED,
             (long long)(rcLm == ERROR_SUCCESS ? 0 : rcLm), eb, ea, NULL, NULL, NULL, "ignore", NULL);

    /* 3b. HKLM virtual-store merge roundtrip (write, reopen, query, info, enum, delete, native HKLM\Software) */
    RegDeleteKeyW(HKEY_LOCAL_MACHINE, kSubKey);
    HKEY hkVm = NULL;
    DWORD dispVm = 0;
    int vmWriteOk = 0, qOk = 0, infoOk = 0, enumOk = 0, delValOk = 0, delKeyOk = 0, swOk = 0;
    eb = BeginSentinelError();
    LONG rcVmCreate = RegCreateKeyExW(HKEY_LOCAL_MACHINE, kSubKey, 0, NULL, 0, 0, NULL, &hkVm, &dispVm);
    ea = GetLastError();
    if (rcVmCreate == ERROR_SUCCESS && hkVm) {
        static const WCHAR kVirtStr[] = L"VirtVal";
        DWORD virtDw = 0x55AA1234u;
        LONG rcWs = RegSetValueExW(hkVm, L"StrVal", 0, REG_SZ,
                                   (const BYTE*)kVirtStr, sizeof(kVirtStr));
        LONG rcWd = RegSetValueExW(hkVm, L"DwordVal", 0, REG_DWORD,
                                   (const BYTE*)&virtDw, sizeof(virtDw));
        vmWriteOk = (rcWs == ERROR_SUCCESS && rcWd == ERROR_SUCCESS);
        RegCloseKey(hkVm);
        hkVm = NULL;

        LONG rcReopen = RegOpenKeyExW(HKEY_LOCAL_MACHINE, kSubKey, 0, 0, &hkVm);
        if (rcReopen == ERROR_SUCCESS && hkVm) {
            WCHAR qStr[32];
            DWORD qStrCb = sizeof(qStr);
            DWORD qStrType = 0;
            memset(qStr, 0, sizeof(qStr));
            LONG rcQ1 = RegQueryValueExW(hkVm, L"StrVal", NULL, &qStrType, (BYTE*)qStr, &qStrCb);

            DWORD qDw = 0;
            DWORD qDwCb = sizeof(qDw);
            DWORD qDwType = 0;
            LONG rcQ2 = RegQueryValueExW(hkVm, L"DwordVal", NULL, &qDwType, (BYTE*)&qDw, &qDwCb);
            qOk = (rcQ1 == ERROR_SUCCESS && qStrType == REG_SZ && wcscmp(qStr, kVirtStr) == 0 &&
                   rcQ2 == ERROR_SUCCESS && qDwType == REG_DWORD && qDw == virtDw);

            DWORD cSubKeys = 0, cValues = 0;
            LONG rcInfo = RegQueryInfoKeyW(hkVm, NULL, NULL, NULL,
                                           &cSubKeys, NULL, NULL,
                                           &cValues, NULL, NULL, NULL, NULL);
            infoOk = (rcInfo == ERROR_SUCCESS && cValues >= 2u);

            int seenStr = 0, seenDw = 0;
            for (DWORD idx = 0; idx < 16u; ++idx) {
                WCHAR vName[64];
                DWORD vNameLen = 64u;
                DWORD vType = 0;
                vName[0] = 0;
                LONG rcEv = RegEnumValueW(hkVm, idx, vName, &vNameLen, NULL, &vType, NULL, NULL);
                if (rcEv != ERROR_SUCCESS)
                    break;
                if (wcscmp(vName, L"StrVal") == 0 && vType == REG_SZ)
                    seenStr = 1;
                if (wcscmp(vName, L"DwordVal") == 0 && vType == REG_DWORD)
                    seenDw = 1;
            }
            enumOk = (seenStr && seenDw);

            LONG rcDelVal = RegDeleteValueW(hkVm, L"StrVal");
            DWORD chkCb = sizeof(qStr);
            LONG rcGoneVal = RegQueryValueExW(hkVm, L"StrVal", NULL, NULL, (BYTE*)qStr, &chkCb);
            delValOk = (rcDelVal == ERROR_SUCCESS && rcGoneVal != ERROR_SUCCESS);

            RegCloseKey(hkVm);
            hkVm = NULL;
        }

        LONG rcDelKey = RegDeleteKeyW(HKEY_LOCAL_MACHINE, kSubKey);
        HKEY hkAfter = NULL;
        LONG rcGoneKey = RegOpenKeyExW(HKEY_LOCAL_MACHINE, kSubKey, 0, 0, &hkAfter);
        if (hkAfter)
            RegCloseKey(hkAfter);
        delKeyOk = (rcDelKey == ERROR_SUCCESS && rcGoneKey != ERROR_SUCCESS);
    }

    HKEY hkSw = NULL;
    LONG rcSw = RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"Software", 0, 0, &hkSw);
    swOk = (rcSw == ERROR_SUCCESS && hkSw != NULL);
    if (hkSw)
        RegCloseKey(hkSw);

    int vmOk = (vmWriteOk && qOk && infoOk && enumOk && delValOk && delKeyOk && swOk);
    wsprintfW(g_outText, L"q=%d;info=%d;enum=%d;delv=%d;delk=%d;sw=%d",
              qOk, infoOk, enumOk, delValOk, delKeyOk, swOk);
    EmitCase("reg.hklm_virtual_merge", "reg_ui", vmOk,
             (long long)vmOk, eb, ea, g_outText, NULL, NULL, "ignore", NULL);

    /* 4. GetDeviceCaps display / memDC / invalid */
    HDC hdcScreen = GetDC(NULL);
    eb = BeginSentinelError();
    int bpp = hdcScreen ? GetDeviceCaps(hdcScreen, BITSPIXEL) : -1;
    int planes = hdcScreen ? GetDeviceCaps(hdcScreen, PLANES) : -1;
    int tech = hdcScreen ? GetDeviceCaps(hdcScreen, TECHNOLOGY) : -1;
    int w = hdcScreen ? GetDeviceCaps(hdcScreen, HORZRES) : 0;
    int h = hdcScreen ? GetDeviceCaps(hdcScreen, VERTRES) : 0;
    ea = GetLastError();
    wsprintfW(g_outText, L"bpp=%d;planes=%d;res=%dx%d", bpp, planes, w, h);
    EmitCase("ui.getdevicecaps_display", "reg_ui",
             hdcScreen != NULL && bpp > 0 && bpp <= 24 && planes == 1 && tech == DT_RASDISPLAY,
             (long long)(bpp > 0 && bpp <= 24 ? 1 : 0), eb, ea, g_outText, NULL, NULL, "ignore", NULL);

    if (hdcScreen) {
        HDC memDc = CreateCompatibleDC(hdcScreen);
        eb = BeginSentinelError();
        int memBpp = memDc ? GetDeviceCaps(memDc, BITSPIXEL) : -1;
        ea = GetLastError();
        EmitCase("ui.getdevicecaps_memdc", "reg_ui", memDc != NULL && memBpp > 0,
                 (long long)(memBpp > 0 ? 1 : 0), eb, ea, NULL, NULL, NULL, "ignore", NULL);
        if (memDc)
            DeleteDC(memDc);
        ReleaseDC(NULL, hdcScreen);
    }

    eb = BeginSentinelError();
    int nullBpp = GetDeviceCaps(NULL, BITSPIXEL);
    ea = GetLastError();
    EmitCase("ui.getdevicecaps_null", "reg_ui", nullBpp == 0,
             (long long)nullBpp, eb, ea, NULL, NULL, NULL, "ignore", NULL);

    /* 5. Window styles + GWL_EXSTYLE CE bits roundtrip */
    static const WCHAR kCls[] = L"WceDiffProbeWnd";
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = hInst;
    wc.lpszClassName = kCls;
    ATOM atom = RegisterClassW(&wc);
    if (atom) {
        eb = BeginSentinelError();
        HWND hwnd = CreateWindowExW(0x80000000u, kCls, L"DiffWnd", WS_VISIBLE,
                                    0, 0, 64, 64, NULL, NULL, hInst, NULL);
        ea = GetLastError();
        LONG st = hwnd ? GetWindowLongW(hwnd, GWL_STYLE) : 0;
        LONG ex = hwnd ? GetWindowLongW(hwnd, GWL_EXSTYLE) : 0;
        int clipOk = (hwnd != NULL && (st & (WS_CLIPCHILDREN | WS_CLIPSIBLINGS)) != 0);
        int exOk = (hwnd != NULL && ((DWORD)ex & 0x80000000u) == 0x80000000u);
        EmitCase("ui.createwindow_clipping", "reg_ui", clipOk,
                 (long long)clipOk, eb, ea, NULL, NULL, NULL, "ignore", NULL);
        EmitCase("ui.gwl_exstyle_ce_bits", "reg_ui", exOk,
                 (long long)exOk, eb, ea, NULL, NULL, NULL, "ignore", NULL);
        if (hwnd)
            DestroyWindow(hwnd);
        UnregisterClassW(kCls, hInst);
    }

    eb = BeginSentinelError();
    LRESULT smNull = SendMessageW(NULL, WM_NULL, 0, 0);
    ea = GetLastError();
    EmitCase("ui.sendmessage_null_hwnd", "reg_ui", smNull == 0,
             (long long)smNull, eb, ea, NULL, NULL, NULL, "ignore", NULL);
}

static int NextArgToken(LPCWSTR *cursor, WCHAR *out, size_t cap)
{
    LPCWSTR p = *cursor;
    while (*p == L' ' || *p == L'\t') ++p;
    if (!*p) {
        *cursor = p;
        return 0;
    }
    size_t n = 0;
    int inQuotes = 0;
    while (*p) {
        WCHAR c = *p;
        if (!inQuotes && (c == L' ' || c == L'\t'))
            break;
        if (c == L'"') {
            inQuotes = !inQuotes;
            ++p;
            continue;
        }
        if (n + 1 < cap)
            out[n++] = c;
        ++p;
    }
    out[n] = 0;
    *cursor = p;
    return 1;
}

int WINAPI WceWinMain(HINSTANCE inst, HINSTANCE prev, LPWSTR cmd, int show)
{
    (void)prev; (void)show;
    int noUi = 0;

    DWORD modLen = GetModuleFileNameW(NULL, g_exePath, MAX_PATH);
    if (modLen > 0) {
        int lastSlash = -1;
        for (DWORD i = 0; i < modLen && g_exePath[i]; ++i) {
            if (g_exePath[i] == L'\\')
                lastSlash = (int)i;
        }
        if (lastSlash >= 0) {
            memcpy(g_exeDir, g_exePath, (size_t)lastSlash * sizeof(WCHAR));
            g_exeDir[lastSlash] = 0;
        }
    }
    if (!g_exeDir[0])
        wcscpy(g_exeDir, L"\\");

    JoinPath(g_outPath, MAX_PATH, g_exeDir, L"ce_diff_out.jsonl");

    LPCWSTR cur = cmd ? cmd : L"";
    WCHAR tok[MAX_PATH];
    while (NextArgToken(&cur, tok, MAX_PATH)) {
        if (!wcscmp(tok, L"--no-ui") || !wcscmp(tok, L"-q")) {
            noUi = 1;
        } else if (!wcscmp(tok, L"--out")) {
            NextArgToken(&cur, g_outPath, MAX_PATH);
        } else if (!wcscmp(tok, L"--group")) {
            NextArgToken(&cur, g_filterGroup, 64);
        } else if (!wcscmp(tok, L"--profile")) {
            NextArgToken(&cur, g_profile, 64);
        }
    }

    g_hJsonl = CreateFileW(g_outPath, GENERIC_WRITE, FILE_SHARE_READ, NULL,
                           CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (g_hJsonl == INVALID_HANDLE_VALUE) {
        if (!noUi) {
            MessageBoxW(NULL, g_outPath, L"ce_diff_probe: failed to create output JSONL", MB_OK | MB_ICONERROR);
        }
        return 2;
    }

    EmitMetaHeader();
    if (GroupEnabled(L"loader"))      RunLoaderTests(inst);
    if (GroupEnabled(L"fs"))          RunFsTests();
    if (GroupEnabled(L"abi_sys"))     RunAbiSysTests();
    if (GroupEnabled(L"reg_ui"))      RunRegUiTests(inst);
    if (GroupEnabled(L"sync_thread")) RunSyncThreadTests();
    if (GroupEnabled(L"str_time"))    RunStrTimeTests();
    if (GroupEnabled(L"res_gdi_wnd")) RunResGdiWndTests(inst);
    if (GroupEnabled(L"file_io_ext")) RunFileExtTests();
    if (GroupEnabled(L"wnd_msg"))     RunWndMsgTests(inst);
    if (GroupEnabled(L"gdi_draw"))    RunGdiDrawTests(inst);
    if (GroupEnabled(L"crt_abi"))     RunCrtAbiTests();
    if (GroupEnabled(L"menu_ctl"))    RunMenuCtlTests(inst);
    EmitSummaryFooter();

    CloseHandle(g_hJsonl);
    g_hJsonl = INVALID_HANDLE_VALUE;

    if (!noUi) {
        WCHAR msg[384];
        wsprintfW(msg, L"Completed %d cases (ok=%d, fail=%d)\r\nOutput:\r\n%s",
                  g_totalCases, g_okCases, g_failCases, g_outPath);
        MessageBoxW(NULL, msg, L"WCECL Differential Probe",
                    MB_OK | (g_failCases ? MB_ICONWARNING : MB_ICONINFORMATION));
    }
    return g_failCases ? 1 : 0;
}
