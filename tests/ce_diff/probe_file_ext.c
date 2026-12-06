#include "probe_common.h"

typedef UINT (WINAPI *PFN_GetTempFileNameW)(LPCWSTR, LPCWSTR, UINT, LPWSTR);
typedef BOOL (WINAPI *PFN_GetFileAttributesExW)(LPCWSTR, GET_FILEEX_INFO_LEVELS, LPVOID);

/* 16-byte payload shared by the file and mapping cases. */
static const char kExtPayload16[] = "0123456789ABCDEF";
/* "MAP_TEST_OK" plus terminating NUL = 12 bytes. */
static const char kExtMapText[] = "MAP_TEST_OK";
static WIN32_FILE_ATTRIBUTE_DATA g_extFad;

static void CleanupFileExtScratch(void)
{
    JoinPath(g_wbufA, MAX_PATH, g_tmpDir, L"src.bin");
    DeleteFileW(g_wbufA);
    JoinPath(g_wbufA, MAX_PATH, g_tmpDir, L"dst.bin");
    DeleteFileW(g_wbufA);
    JoinPath(g_wbufA, MAX_PATH, g_tmpDir, L"missing_attrs.bin");
    DeleteFileW(g_wbufA);
    RemoveDirectoryW(g_tmpDir);
}

static void ExtPath(WCHAR* dst, LPCWSTR leaf)
{
    JoinPath(dst, MAX_PATH, g_tmpDir, leaf);
}

void RunFileExtTests(void)
{
    DWORD eb, ea;

    JoinPath(g_tmpDir, MAX_PATH, g_exeDir, L"_wce_diff_ext");
    CleanupFileExtScratch();
    CreateDirectoryW(g_tmpDir, NULL);

    /* 1. SetFilePointer(FILE_BEGIN) + SetEndOfFile grow/shrink. */
    ExtPath(g_wbufA, L"src.bin");
    eb = BeginSentinelError();
    HANDLE hSfp = CreateFileW(g_wbufA, GENERIC_READ | GENERIC_WRITE, 0, NULL,
                              CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    ea = GetLastError();
    DWORD sfpSize = 0;
    int sfpOk = 0;
    if (hSfp != INVALID_HANDLE_VALUE) {
        DWORD posGrow = SetFilePointer(hSfp, 100, NULL, FILE_BEGIN);
        BOOL endGrow = SetEndOfFile(hSfp);
        DWORD szGrow = endGrow ? GetFileSize(hSfp, NULL) : 0;
        DWORD posShrink = SetFilePointer(hSfp, 16, NULL, FILE_BEGIN);
        BOOL endShrink = SetEndOfFile(hSfp);
        DWORD szShrink = endShrink ? GetFileSize(hSfp, NULL) : 0;
        /* Rewind: SetEndOfFile leaves the pointer at 16, but the payload
         * must start at offset 0 for the attribute and mapping cases. */
        DWORD posPayload = SetFilePointer(hSfp, 0, NULL, FILE_BEGIN);
        DWORD wrote = 0;
        BOOL wr = (endShrink && posPayload == 0)
            ? WriteFile(hSfp, kExtPayload16, 16, &wrote, NULL)
            : FALSE;
        CloseHandle(hSfp);
        sfpSize = szShrink;
        sfpOk = (posGrow == 100 && endGrow && szGrow == 100 &&
                 posShrink == 16 && endShrink && szShrink == 16 &&
                 posPayload == 0 && wr && wrote == 16);
    }
    EmitCase("file.setfilepointer_and_eof", "file_io_ext", sfpOk,
             (long long)(sfpOk ? sfpSize : 0), eb, ea, NULL, NULL,
             NULL, "ignore", NULL);

    /* 2. CopyFileW fail-if-exists then overwrite. */
    ExtPath(g_wbufA, L"src.bin");
    ExtPath(g_wbufB, L"dst.bin");
    eb = BeginSentinelError();
    BOOL cpFirst = CopyFileW(g_wbufA, g_wbufB, TRUE);
    BOOL cpAgain = CopyFileW(g_wbufA, g_wbufB, TRUE);
    ea = GetLastError();
    BOOL cpOver = CopyFileW(g_wbufA, g_wbufB, FALSE);
    int cpOk = (cpFirst && !cpAgain && ea == ERROR_FILE_EXISTS && cpOver);
    EmitCase("file.copyfile_and_failifexists", "file_io_ext", cpOk,
             (long long)(cpOk ? 1 : 0), eb, ea, NULL, NULL, NULL, NULL, NULL);

    /* 3. GetTempPathW returns a directory path ending in a backslash. */
    memset(g_wbufA, 0, sizeof(g_wbufA));
    eb = BeginSentinelError();
    DWORD tpLen = GetTempPathW(MAX_PATH, g_wbufA);
    ea = GetLastError();
    int tpOk = (tpLen > 0 && tpLen < MAX_PATH &&
                g_wbufA[tpLen - 1] == L'\\');
    EmitCase("file.gettemppath", "file_io_ext", tpOk,
             (long long)tpLen, eb, ea, g_wbufA, NULL,
             "positive", "ignore", "ignore");

    /* 4. GetTempFileNameW is not a universal CE 3.0 import: resolve it. */
    HMODULE hCoreTemp = GetModuleHandleW(L"coredll.dll");
    PFN_GetTempFileNameW pGetTempName = hCoreTemp
        ? (PFN_GetTempFileNameW)(void*)GetProcAddressW(hCoreTemp, L"GetTempFileNameW")
        : NULL;
    eb = BeginSentinelError();
    UINT tempUnique = 0;
    int gtnOk = 1;
    if (pGetTempName) {
        g_wbufB[0] = 0;
        tempUnique = pGetTempName(g_tmpDir, L"WCE", 0, g_wbufB);
        ea = GetLastError();
        gtnOk = (tempUnique != 0);
        if (tempUnique != 0 && g_wbufB[0])
            DeleteFileW(g_wbufB);
    } else {
        ea = eb;
    }
    EmitCase("file.gettempfilename_dyn", "file_io_ext", gtnOk,
             (long long)tempUnique, eb, ea, NULL, NULL,
             "bool_nonzero", "ignore", NULL);

    /* 5. GetFileAttributesExW is resolved dynamically as well. */
    HMODULE hCoreAttr = GetModuleHandleW(L"coredll.dll");
    PFN_GetFileAttributesExW pGetAttrs = hCoreAttr
        ? (PFN_GetFileAttributesExW)(void*)GetProcAddressW(hCoreAttr, L"GetFileAttributesExW")
        : NULL;
    DWORD exSize = 0;
    int gaeOk = 1;
    if (pGetAttrs) {
        ExtPath(g_wbufA, L"src.bin");
        memset(&g_extFad, 0, sizeof(g_extFad));
        eb = BeginSentinelError();
        BOOL srcGot = pGetAttrs(g_wbufA, GetFileExInfoStandard, &g_extFad);
        BOOL srcSizeOk = (srcGot && g_extFad.nFileSizeLow == 16 &&
                          g_extFad.nFileSizeHigh == 0);
        exSize = srcGot ? g_extFad.nFileSizeLow : 0;

        ExtPath(g_wbufB, L"missing_attrs.bin");
        memset(&g_extFad, 0, sizeof(g_extFad));
        BOOL missGot = pGetAttrs(g_wbufB, GetFileExInfoStandard, &g_extFad);
        ea = GetLastError();
        gaeOk = (srcSizeOk && !missGot && ea == ERROR_FILE_NOT_FOUND);
    } else {
        eb = BeginSentinelError();
        ea = eb;
    }
    EmitCase("file.getfileattrsex_dyn", "file_io_ext", gaeOk,
             (long long)exSize, eb, ea, NULL, NULL, NULL, NULL, NULL);

    /* 6. Named pagefile-backed mapping shared between two handles. */
    eb = BeginSentinelError();
    HANDLE hMapA = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE,
                                      0, 4096, L"WceDiffMap_1");
    ea = 0;
    LPVOID viewA = NULL;
    HANDLE hMapB = NULL;
    LPVOID viewB = NULL;
    DWORD alreadyErr = 0;
    int mapMemOk = 0;
    if (hMapA) {
        viewA = MapViewOfFile(hMapA, FILE_MAP_ALL_ACCESS, 0, 0, 4096);
        if (viewA)
            memcpy(viewA, kExtMapText, 12);

        hMapB = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE,
                                   0, 4096, L"WceDiffMap_1");
        alreadyErr = GetLastError();
        if (hMapB) {
            viewB = MapViewOfFile(hMapB, FILE_MAP_ALL_ACCESS, 0, 0, 4096);
            if (viewA && viewB)
                mapMemOk = (memcmp(viewB, kExtMapText, 12) == 0);
        }
        ea = alreadyErr;
    } else {
        ea = GetLastError();
    }
    if (viewB)
        UnmapViewOfFile(viewB);
    if (hMapB)
        CloseHandle(hMapB);
    if (viewA)
        UnmapViewOfFile(viewA);
    if (hMapA)
        CloseHandle(hMapA);
    int mapOk = (hMapA != NULL && viewA != NULL && hMapB != NULL &&
                 viewB != NULL && alreadyErr == ERROR_ALREADY_EXISTS && mapMemOk);
    EmitCase("file.mapping_named_rw", "file_io_ext", mapOk,
             (long long)(mapOk ? 1 : 0), eb, ea, NULL, NULL, NULL, NULL, NULL);

    /* 7. File-backed mapping: read payload, write through, verify on disk. */
    ExtPath(g_wbufA, L"src.bin");
    eb = BeginSentinelError();
    HANDLE hBack = CreateFileW(g_wbufA, GENERIC_READ | GENERIC_WRITE, 0, NULL,
                               OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    int backOpened = (hBack != INVALID_HANDLE_VALUE);
    int backContentOk = 0;
    int backReopenOk = 0;
    if (backOpened) {
        HANDLE hBackMap = CreateFileMappingW(hBack, NULL, PAGE_READWRITE, 0, 16, NULL);
        if (hBackMap) {
            BYTE* backView = (BYTE*)MapViewOfFile(hBackMap, FILE_MAP_ALL_ACCESS, 0, 0, 16);
            if (backView) {
                backContentOk = (memcmp(backView, kExtPayload16, 16) == 0);
                backView[0] = 'Z';
                UnmapViewOfFile(backView);
            }
            CloseHandle(hBackMap);
        }
        CloseHandle(hBack);

        HANDLE hBackRead = CreateFileW(g_wbufA, GENERIC_READ, 0, NULL,
                                       OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hBackRead != INVALID_HANDLE_VALUE) {
            BYTE backByte = 0;
            DWORD backRead = 0;
            BOOL rdOk = ReadFile(hBackRead, &backByte, 1, &backRead, NULL);
            CloseHandle(hBackRead);
            backReopenOk = (rdOk && backRead == 1 && backByte == 'Z');
        }
    }
    ea = GetLastError();
    int backOk = (backOpened && backContentOk && backReopenOk);
    EmitCase("file.mapping_backed_file", "file_io_ext", backOk,
             (long long)(backOk ? 1 : 0), eb, ea, NULL, NULL,
             NULL, "ignore", NULL);

    CleanupFileExtScratch();
}
