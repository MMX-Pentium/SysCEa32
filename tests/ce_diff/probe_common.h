#ifndef WCE_DIFF_PROBE_COMMON_H
#define WCE_DIFF_PROBE_COMMON_H

#define WIN32_LEAN_AND_MEAN
#define __USE_MINGW_ANSI_STDIO 0
#include <windows.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

/* WinCE SDK defines LockResource(h) as an identity macro; COREDLL does not export it. */
#define WCE_LOCK_RESOURCE(h) ((const BYTE*)(h))

WINBASEAPI FARPROC WINAPI GetProcAddressW(HMODULE hModule, LPCWSTR lpProcName);
WINBASEAPI BOOL WINAPI EventModify(HANDLE hEvent, DWORD func);
WINBASEAPI DWORD WINAPI TlsCall(DWORD func, DWORD slot);

#define WCE_EVENT_PULSE 1
#define WCE_EVENT_RESET 2
#define WCE_EVENT_SET   3

#define WCE_TLS_FUNCALLOC 0
#define WCE_TLS_FUNCFREE  1

#ifndef INVALID_FILE_ATTRIBUTES
#define INVALID_FILE_ATTRIBUTES ((DWORD)-1)
#endif

/* Genuine WinCE WIN32_FIND_DATAW layout: dwOID replaces Desktop Win32's
 * dwReserved0 + dwReserved1, placing cFileName at offset +40 (not +44). */
typedef struct _WIN32_FIND_DATA_WCE {
    DWORD dwFileAttributes;
    FILETIME ftCreationTime;
    FILETIME ftLastAccessTime;
    FILETIME ftLastWriteTime;
    DWORD nFileSizeHigh;
    DWORD nFileSizeLow;
    DWORD dwOID;
    WCHAR cFileName[MAX_PATH];
} WIN32_FIND_DATA_WCE;
C_ASSERT(FIELD_OFFSET(WIN32_FIND_DATA_WCE, cFileName) == 40);

/* Shared scratch buffers in .bss to keep WinCE 64 KiB stack pressure minimal. */
extern WCHAR g_exeDir[MAX_PATH];
extern WCHAR g_tmpDir[MAX_PATH];
extern WCHAR g_wbufA[MAX_PATH];
extern WCHAR g_wbufB[MAX_PATH];
extern WCHAR g_outText[512];
extern char g_hexText[256];

DWORD BeginSentinelError(void);
void JoinPath(WCHAR* dst, size_t cap, LPCWSTR dir, LPCWSTR leaf);
void BytesToHex(const BYTE* p, int len, char* dst, int dstCap);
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
    const char* normOut);

/* Wave 2 probe groups */
void RunSyncThreadTests(void);
void RunStrTimeTests(void);
void RunResGdiWndTests(HINSTANCE hInst);
void RunFileExtTests(void);

/* Wave 3 probe groups */
void RunWndMsgTests(HINSTANCE hInst);
void RunGdiDrawTests(HINSTANCE hInst);
void RunCrtAbiTests(void);
void RunMenuCtlTests(HINSTANCE hInst);

#endif
