// phase2_subsys_wcecl.cpp : Phase 2 subsystem failure stubs
//
// WinCE-only subsystems (TAPI line/phone, RAS, CEDB replication / notifications,
// password, registry-file, SIP, shell, hardware UI and audio properties) that
// have no meaningful desktop equivalent and must not be emulated by returning
// a made-up success value.  Returning a success status or a synthetic handle
// would let a guest app proceed with an object the host never created, so every
// entry point below reports the documented WinCE "operation unavailable" /
// ERROR_NOT_SUPPORTED failure instead.  The guest therefore takes its own error
// path and never touches a bogus handle.
//
// NOTE: WinCE names its exports without the A/W suffix and passes ANSI or wide
// strings depending on the ROM; the frozen signatures in this file mirror the
// ones already recorded for WCECL and are intentionally not A/W-parameterised.

#include "stdafx.h"
#include "wce_device_config.h"

// TAPI error codes (from the WinCE tapi.h error list).  <tapi.h> is not part
// of the desktop SDK we build against, so provide the two values we return.
#ifndef LINEERR_OPERATIONUNAVAIL
#define LINEERR_OPERATIONUNAVAIL ((LONG)0x80000049L)
#endif
#ifndef PHONEERR_OPERATIONUNAVAIL
#define PHONEERR_OPERATIONUNAVAIL ((LONG)0x90000027L)
#endif

extern "C" {

// ---------------------------------------------------------------------------
// TAPI line* API (20 exports)
//
// No line device is ever opened, so every call fails with
// LINEERR_OPERATIONUNAVAIL.  lineInitialize still reports zero devices so a
// caller enumerating before opening sees an empty, consistent device set.
// ---------------------------------------------------------------------------

LONG WINAPI lineClose_WCECL(DWORD hLine)
{
    (void)hLine;
    return LINEERR_OPERATIONUNAVAIL;
}

LONG WINAPI lineDeallocateCall_WCECL(DWORD hCall)
{
    (void)hCall;
    return LINEERR_OPERATIONUNAVAIL;
}

LONG WINAPI lineDrop_WCECL(DWORD hCall, LPCSTR lpsUserUserInfo, DWORD dwSize)
{
    (void)hCall;
    (void)lpsUserUserInfo;
    (void)dwSize;
    return LINEERR_OPERATIONUNAVAIL;
}

LONG WINAPI lineGetDevCaps_WCECL(DWORD hLineApp, DWORD dwDeviceID, DWORD dwAPIVersion, DWORD dwExtVersion, LPVOID lpLineDevCaps)
{
    (void)hLineApp;
    (void)dwDeviceID;
    (void)dwAPIVersion;
    (void)dwExtVersion;
    (void)lpLineDevCaps;
    return LINEERR_OPERATIONUNAVAIL;
}

LONG WINAPI lineGetDevConfig_WCECL(DWORD dwDeviceID, LPVOID lpDeviceConfig, LPCWSTR lpszDeviceClass)
{
    (void)dwDeviceID;
    (void)lpDeviceConfig;
    (void)lpszDeviceClass;
    return LINEERR_OPERATIONUNAVAIL;
}

LONG WINAPI lineGetTranslateCaps_WCECL(DWORD hLineApp, DWORD dwAPIVersion, LPVOID lpTranslateCaps)
{
    (void)hLineApp;
    (void)dwAPIVersion;
    (void)lpTranslateCaps;
    return LINEERR_OPERATIONUNAVAIL;
}

LONG WINAPI lineInitialize_WCECL(LPDWORD lphLineApp, HINSTANCE hInstance, LPVOID lpfnCallback, LPCWSTR lpszAppName, LPDWORD lpdwNumDevs)
{
    (void)lphLineApp;
    (void)hInstance;
    (void)lpfnCallback;
    (void)lpszAppName;
    if (lpdwNumDevs)
        *lpdwNumDevs = 0;
    return LINEERR_OPERATIONUNAVAIL;
}

LONG WINAPI lineMakeCall_WCECL(DWORD hLine, LPDWORD lphCall, LPCWSTR lpszDestAddress, DWORD dwCountryCode, LPVOID lpCallParams)
{
    (void)hLine;
    (void)lphCall;
    (void)lpszDestAddress;
    (void)dwCountryCode;
    (void)lpCallParams;
    return LINEERR_OPERATIONUNAVAIL;
}

LONG WINAPI lineNegotiateAPIVersion_WCECL(DWORD hLineApp, DWORD dwDeviceID, DWORD dwAPILowVersion, DWORD dwAPIHighVersion, LPDWORD lpdwAPIVersion, LPVOID lpExtensionID)
{
    (void)hLineApp;
    (void)dwDeviceID;
    (void)dwAPILowVersion;
    (void)dwAPIHighVersion;
    (void)lpdwAPIVersion;
    (void)lpExtensionID;
    return LINEERR_OPERATIONUNAVAIL;
}

LONG WINAPI lineOpen_WCECL(DWORD hLineApp, DWORD dwDeviceID, LPDWORD lphLine, DWORD dwAPIVersion, DWORD dwExtVersion, DWORD dwCallbackInstance, DWORD dwPrivileges, DWORD dwMediaModes, LPVOID lpCallParams)
{
    (void)hLineApp;
    (void)dwDeviceID;
    (void)lphLine;
    (void)dwAPIVersion;
    (void)dwExtVersion;
    (void)dwCallbackInstance;
    (void)dwPrivileges;
    (void)dwMediaModes;
    (void)lpCallParams;
    return LINEERR_OPERATIONUNAVAIL;
}

LONG WINAPI lineSetDevConfig_WCECL(DWORD dwDeviceID, LPVOID lpDeviceConfig, DWORD dwSize, LPCWSTR lpszDeviceClass)
{
    (void)dwDeviceID;
    (void)lpDeviceConfig;
    (void)dwSize;
    (void)lpszDeviceClass;
    return LINEERR_OPERATIONUNAVAIL;
}

LONG WINAPI lineSetStatusMessages_WCECL(DWORD hLine, DWORD dwLineStates, DWORD dwAddressStates)
{
    (void)hLine;
    (void)dwLineStates;
    (void)dwAddressStates;
    return LINEERR_OPERATIONUNAVAIL;
}

LONG WINAPI lineShutdown_WCECL(DWORD hLineApp)
{
    (void)hLineApp;
    return LINEERR_OPERATIONUNAVAIL;
}

LONG WINAPI lineTranslateAddress_WCECL(DWORD hLineApp, DWORD dwDeviceID, DWORD dwAPIVersion, LPCWSTR lpszAddressIn, DWORD dwCard, DWORD dwTranslateOptions, LPVOID lpTranslateOutput)
{
    (void)hLineApp;
    (void)dwDeviceID;
    (void)dwAPIVersion;
    (void)lpszAddressIn;
    (void)dwCard;
    (void)dwTranslateOptions;
    (void)lpTranslateOutput;
    return LINEERR_OPERATIONUNAVAIL;
}

LONG WINAPI lineGetID_WCECL(DWORD hLine, DWORD dwAddressID, DWORD hCall, DWORD dwSelect, LPVOID lpDeviceID, LPCWSTR lpszDeviceClass)
{
    (void)hLine;
    (void)dwAddressID;
    (void)hCall;
    (void)dwSelect;
    (void)lpDeviceID;
    (void)lpszDeviceClass;
    return LINEERR_OPERATIONUNAVAIL;
}

LONG WINAPI lineConfigDialogEdit_WCECL(DWORD dwDeviceID, HWND hwndOwner, LPCWSTR lpszDeviceClass, LPVOID lpDeviceConfigIn, DWORD dwSize, LPVOID lpDeviceConfigOut)
{
    (void)dwDeviceID;
    (void)hwndOwner;
    (void)lpszDeviceClass;
    (void)lpDeviceConfigIn;
    (void)dwSize;
    (void)lpDeviceConfigOut;
    return LINEERR_OPERATIONUNAVAIL;
}

LONG WINAPI lineAnswer_WCECL(DWORD hCall, LPCSTR lpsUserUserInfo, DWORD dwSize)
{
    (void)hCall;
    (void)lpsUserUserInfo;
    (void)dwSize;
    return LINEERR_OPERATIONUNAVAIL;
}

LONG WINAPI lineGetCallInfo_WCECL(DWORD hCall, LPVOID lpCallInfo)
{
    (void)hCall;
    (void)lpCallInfo;
    return LINEERR_OPERATIONUNAVAIL;
}

LONG WINAPI lineSetCallParams_WCECL(DWORD hCall, DWORD dwBearerMode, DWORD dwMinRate, DWORD dwMaxRate, LPVOID lpDialParams)
{
    (void)hCall;
    (void)dwBearerMode;
    (void)dwMinRate;
    (void)dwMaxRate;
    (void)lpDialParams;
    return LINEERR_OPERATIONUNAVAIL;
}

LONG WINAPI lineSetMediaMode_WCECL(DWORD hCall, DWORD dwMediaModes)
{
    (void)hCall;
    (void)dwMediaModes;
    return LINEERR_OPERATIONUNAVAIL;
}

// ---------------------------------------------------------------------------
// TAPI phone* API (10 exports)
//
// Same policy as line*: no phone device is opened, so phoneInitializeEx
// reports zero devices and everything else fails with
// PHONEERR_OPERATIONUNAVAIL.
// ---------------------------------------------------------------------------

LONG WINAPI phoneClose_WCECL(DWORD hPhone)
{
    (void)hPhone;
    return PHONEERR_OPERATIONUNAVAIL;
}

LONG WINAPI phoneGetDevCaps_WCECL(DWORD hPhoneApp, DWORD dwDeviceID, DWORD dwAPIVersion, DWORD dwExtVersion, LPVOID lpPhoneCaps)
{
    (void)hPhoneApp;
    (void)dwDeviceID;
    (void)dwAPIVersion;
    (void)dwExtVersion;
    (void)lpPhoneCaps;
    return PHONEERR_OPERATIONUNAVAIL;
}

LONG WINAPI phoneGetMessage_WCECL(DWORD hPhoneApp, LPVOID lpMessage, DWORD dwTimeout)
{
    (void)hPhoneApp;
    (void)lpMessage;
    (void)dwTimeout;
    return PHONEERR_OPERATIONUNAVAIL;
}

LONG WINAPI phoneGetVolume_WCECL(DWORD hPhone, DWORD dwHookSwitchDev, LPDWORD lpdwVolume)
{
    (void)hPhone;
    (void)dwHookSwitchDev;
    (void)lpdwVolume;
    return PHONEERR_OPERATIONUNAVAIL;
}

LONG WINAPI phoneInitializeEx_WCECL(LPDWORD lphPhoneApp, HINSTANCE hInstance, LPVOID lpfnCallback, LPCWSTR lpszFriendlyAppName, LPDWORD lpdwNumDevs, LPDWORD lpdwAPIVersion, LPVOID lpPhoneInitializeExParams)
{
    (void)lphPhoneApp;
    (void)hInstance;
    (void)lpfnCallback;
    (void)lpszFriendlyAppName;
    (void)lpdwAPIVersion;
    (void)lpPhoneInitializeExParams;
    if (lpdwNumDevs)
        *lpdwNumDevs = 0;
    return PHONEERR_OPERATIONUNAVAIL;
}

LONG WINAPI phoneNegotiateAPIVersion_WCECL(DWORD hPhoneApp, DWORD dwDeviceID, DWORD dwAPILowVersion, DWORD dwAPIHighVersion, LPDWORD lpdwAPIVersion, LPVOID lpExtensionID)
{
    (void)hPhoneApp;
    (void)dwDeviceID;
    (void)dwAPILowVersion;
    (void)dwAPIHighVersion;
    (void)lpdwAPIVersion;
    (void)lpExtensionID;
    return PHONEERR_OPERATIONUNAVAIL;
}

LONG WINAPI phoneNegotiateExtVersion_WCECL(DWORD hPhoneApp, DWORD dwDeviceID, DWORD dwAPIVersion, DWORD dwExtLowVersion, DWORD dwExtHighVersion, LPDWORD lpdwExtVersion)
{
    (void)hPhoneApp;
    (void)dwDeviceID;
    (void)dwAPIVersion;
    (void)dwExtLowVersion;
    (void)dwExtHighVersion;
    (void)lpdwExtVersion;
    return PHONEERR_OPERATIONUNAVAIL;
}

LONG WINAPI phoneOpen_WCECL(DWORD hPhoneApp, DWORD dwDeviceID, LPDWORD lphPhone, DWORD dwAPIVersion, DWORD dwExtVersion, DWORD dwCallbackInstance, DWORD dwPrivilege)
{
    (void)hPhoneApp;
    (void)dwDeviceID;
    (void)lphPhone;
    (void)dwAPIVersion;
    (void)dwExtVersion;
    (void)dwCallbackInstance;
    (void)dwPrivilege;
    return PHONEERR_OPERATIONUNAVAIL;
}

LONG WINAPI phoneSetVolume_WCECL(DWORD hPhone, DWORD dwHookSwitchDev, DWORD dwVolume)
{
    (void)hPhone;
    (void)dwHookSwitchDev;
    (void)dwVolume;
    return PHONEERR_OPERATIONUNAVAIL;
}

LONG WINAPI phoneShutdown_WCECL(DWORD hPhoneApp)
{
    (void)hPhoneApp;
    return PHONEERR_OPERATIONUNAVAIL;
}

// ---------------------------------------------------------------------------
// RAS API (11 exports)
//
// There is no WinCE phone book / device table on the host, so every call
// returns ERROR_NOT_SUPPORTED.  Enumeration helpers also publish an empty
// result (0 entries / 0 bytes) so a caller that ignores the return code still
// does not overrun a buffer with phantom data.
// ---------------------------------------------------------------------------

DWORD WINAPI RasEnumEntries_WCECL(LPWSTR reserved, LPWSTR lpszPhoneBookPath, LPVOID lprasentryname, LPDWORD lpcb, LPDWORD lpcEntries)
{
    (void)reserved;
    (void)lpszPhoneBookPath;
    (void)lprasentryname;
    (void)lpcb;
    if (lpcEntries)
        *lpcEntries = 0;
    return ERROR_NOT_SUPPORTED;
}

DWORD WINAPI RasGetEntryProperties_WCECL(LPWSTR lpszPhoneBook, LPWSTR szEntry, LPVOID lpbEntry, LPDWORD lpdwEntrySize, LPBYTE lpb, LPDWORD lpdwSize)
{
    (void)lpszPhoneBook;
    (void)szEntry;
    (void)lpbEntry;
    (void)lpb;
    if (lpdwEntrySize)
        *lpdwEntrySize = 0;
    if (lpdwSize)
        *lpdwSize = 0;
    return ERROR_NOT_SUPPORTED;
}

DWORD WINAPI RasSetEntryProperties_WCECL(LPWSTR lpszPhoneBook, LPWSTR szEntry, LPVOID lpbEntry, DWORD dwEntrySize, LPBYTE lpb, DWORD dwSize)
{
    (void)lpszPhoneBook;
    (void)szEntry;
    (void)lpbEntry;
    (void)dwEntrySize;
    (void)lpb;
    (void)dwSize;
    return ERROR_NOT_SUPPORTED;
}

DWORD WINAPI RasValidateEntryName_WCECL(LPCWSTR lpszPhonebook, LPCWSTR lpszEntry)
{
    (void)lpszPhonebook;
    (void)lpszEntry;
    return ERROR_NOT_SUPPORTED;
}

DWORD WINAPI RasDeleteEntry_WCECL(LPWSTR lpszPhonebook, LPWSTR lpszEntry)
{
    (void)lpszPhonebook;
    (void)lpszEntry;
    return ERROR_NOT_SUPPORTED;
}

DWORD WINAPI RasRenameEntry_WCECL(LPWSTR lpszPhonebook, LPWSTR lpszOldEntry, LPWSTR lpszNewEntry)
{
    (void)lpszPhonebook;
    (void)lpszOldEntry;
    (void)lpszNewEntry;
    return ERROR_NOT_SUPPORTED;
}

DWORD WINAPI RasGetConnectStatus_WCECL(HANDLE hrasconn, LPVOID lprasconnstatus)
{
    (void)hrasconn;
    (void)lprasconnstatus;
    return ERROR_NOT_SUPPORTED;
}

DWORD WINAPI RasEnumDevicesW_WCECL(LPVOID lpRasDevInfo, LPDWORD lpcb, LPDWORD lpcDevices)
{
    (void)lpRasDevInfo;
    (void)lpcb;
    if (lpcDevices)
        *lpcDevices = 0;
    return ERROR_NOT_SUPPORTED;
}

DWORD WINAPI RasDevConfigDialogEditW_WCECL(LPCWSTR szDeviceName, LPCWSTR szDeviceType, HWND hWndOwner, LPVOID lpDeviceConfigIn, DWORD dwSize, LPVOID lpDeviceConfigOut)
{
    (void)szDeviceName;
    (void)szDeviceType;
    (void)hWndOwner;
    (void)lpDeviceConfigIn;
    (void)dwSize;
    (void)lpDeviceConfigOut;
    return ERROR_NOT_SUPPORTED;
}

DWORD WINAPI RasGetEapConnectionData_WCECL(LPCWSTR pszPhonebook, LPCWSTR pszPhoneEntry, PBYTE pbEapData, LPDWORD pdwSizeofEapData)
{
    (void)pszPhonebook;
    (void)pszPhoneEntry;
    (void)pbEapData;
    if (pdwSizeofEapData)
        *pdwSizeofEapData = 0;
    return ERROR_NOT_SUPPORTED;
}

DWORD WINAPI RasSetEapConnectionData_WCECL(LPCWSTR pszPhonebook, LPCWSTR pszPhoneEntry, PBYTE pbEapData, DWORD dwSizeofEapData)
{
    (void)pszPhonebook;
    (void)pszPhoneEntry;
    (void)pbEapData;
    (void)dwSizeofEapData;
    return ERROR_NOT_SUPPORTED;
}

// ---------------------------------------------------------------------------
// CEDB / Replication / CE Notifications (12 exports)
//
// The host has no object store and no CE notification queue, so these report
// ERROR_CALL_NOT_IMPLEMENTED and the CE failure value (FALSE, 0 or NULL).
// CeCreateDatabaseWithProps returns 0 (CEOID 0 = "no database created").
// ---------------------------------------------------------------------------

BOOL WINAPI CeSetReplChangeMask_WCECL(DWORD mask)
{
    (void)mask;
    SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return FALSE;
}

BOOL WINAPI CeGetReplChangeBitsEx_WCECL(LPVOID pguid, DWORD oid, LPDWORD lpbits, DWORD dwFlags)
{
    (void)pguid;
    (void)oid;
    (void)lpbits;
    (void)dwFlags;
    SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return FALSE;
}

BOOL WINAPI CeClearReplChangeBitsEx_WCECL(LPVOID pguid, DWORD oid, DWORD mask)
{
    (void)pguid;
    (void)oid;
    (void)mask;
    SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return FALSE;
}

BOOL WINAPI CeRegisterReplNotification_WCECL(LPVOID pRequest)
{
    (void)pRequest;
    SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return FALSE;
}

BOOL WINAPI CeEnumDBVolumes_WCECL(LPVOID pguid, LPWSTR lpBuf, DWORD dwNumChars)
{
    (void)pguid;
    (void)lpBuf;
    (void)dwNumChars;
    SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return FALSE;
}

BOOL WINAPI CeGetDBInformationByHandle_WCECL(HANDLE hDbase, LPVOID lpDBInfo)
{
    (void)hDbase;
    (void)lpDBInfo;
    SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return FALSE;
}

DWORD WINAPI CeCreateDatabaseWithProps_WCECL(LPVOID pguid, LPVOID pInfo, DWORD cProps, LPVOID prgProps)
{
    (void)pguid;
    (void)pInfo;
    (void)cProps;
    (void)prgProps;
    SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return 0;
}

BOOL WINAPI CeRunAppAtEvent_WCECL(LPWSTR pwszAppName, LONG lWhichEvent)
{
    (void)pwszAppName;
    (void)lWhichEvent;
    SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return FALSE;
}

BOOL WINAPI CeFreeNotification_WCECL(LPVOID pRequest, LPVOID pNotify)
{
    (void)pRequest;
    (void)pNotify;
    SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return FALSE;
}

HANDLE WINAPI CeSetUserNotificationEx_WCECL(HANDLE hNotification, LPVOID lpTrigger, LPVOID lpUserNotification)
{
    (void)hNotification;
    (void)lpTrigger;
    (void)lpUserNotification;
    SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return NULL;
}

BOOL WINAPI CeGetUserNotificationHandles_WCECL(HANDLE* rghNotifications, DWORD cHandles, LPDWORD pcHandlesNeeded)
{
    (void)rghNotifications;
    (void)cHandles;
    if (pcHandlesNeeded)
        *pcHandlesNeeded = 0;
    SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return FALSE;
}

BOOL WINAPI CeGetUserNotification_WCECL(HANDLE hNotification, DWORD cBufferSize, LPDWORD pcBytesNeeded, LPBYTE pBuffer)
{
    (void)hNotification;
    (void)cBufferSize;
    (void)pcBytesNeeded;
    (void)pBuffer;
    SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return FALSE;
}

// ---------------------------------------------------------------------------
// Password / Registry File / SIP / Shell / Hardware UI / Audio Property
// (16 exports)
//
// These are policy or device features of a WinCE device image.  None of them
// can be truthfully emulated on the host, so they fail (FALSE) or, for the
// audio property call, return MMSYSERR_NOTSUPPORTED (8).  Credential checks
// deliberately fail closed rather than grant access.
// ---------------------------------------------------------------------------

BOOL WINAPI CheckPassword_WCECL(LPWSTR lpszPassword)
{
    (void)lpszPassword;
    SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return FALSE;
}

BOOL WINAPI SetPassword_WCECL(LPWSTR lpszOldPassword, LPWSTR lpszNewPassword)
{
    (void)lpszOldPassword;
    (void)lpszNewPassword;
    SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return FALSE;
}

BOOL WINAPI GetPasswordActive_WCECL(void)
{
    SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return FALSE;
}

BOOL WINAPI SetPasswordActive_WCECL(BOOL bActive, LPWSTR lpszPassword)
{
    (void)bActive;
    (void)lpszPassword;
    SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return FALSE;
}

BOOL WINAPI VerifyUser_WCECL(LPCWSTR pszName, LPCWSTR pszPassword, DWORD dwFlags)
{
    (void)pszName;
    (void)pszPassword;
    (void)dwFlags;
    SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return FALSE;
}

BOOL WINAPI RegCopyFile_WCECL(LPCWSTR lpszFile)
{
    (void)lpszFile;
    SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return FALSE;
}

BOOL WINAPI RegRestoreFile_WCECL(LPCWSTR lpszFile)
{
    (void)lpszFile;
    SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return FALSE;
}

BOOL WINAPI RegisterSIPanel_WCECL(HWND hwndSIPanel)
{
    (void)hwndSIPanel;
    SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return FALSE;
}

} // extern "C"

// ---------------------------------------------------------------------------
// Software Input Panel (SIP) APIs (WinCE sipapi.h)
// ---------------------------------------------------------------------------
namespace {

constexpr DWORD kWceSipfOff    = 0x00000000u;
constexpr DWORD kWceSipfOn     = 0x00000001u;
constexpr DWORD kWceSipfDocked = 0x00000002u;
constexpr DWORD kWceSipfLocked = 0x00000004u;
constexpr DWORD kWceSipfMask   = kWceSipfOn | kWceSipfDocked | kWceSipfLocked;
constexpr DWORD kWceSipStatusAvailable = 1u;

struct WceSipInfo
{
    DWORD cbSize;
    DWORD fdwFlags;
    RECT  rcVisibleDesktop;
    RECT  rcSipRect;
    DWORD dwImDataSize;
    void* pvImData;
};

static_assert(sizeof(WceSipInfo) == 48, "WinCE SIPINFO must be 48 bytes");

struct WceImEnumInfo
{
    WCHAR szName[MAX_PATH];
    CLSID clsid;
};

static_assert(sizeof(WceImEnumInfo) == 536, "WinCE IMENUMINFO must be 536 bytes");

typedef int (CALLBACK *WceImEnumProc)(WceImEnumInfo* pIMInfo);

// Standard Windows CE Keyboard IM CLSID: {42429667-AE04-11D0-A4F8-00AA00A749B9}
static const CLSID kWceDefaultKeyboardClsid = {
    0x42429667u, 0xAE04u, 0x11D0u, { 0xA4, 0xF8, 0x00, 0xAA, 0x00, 0xA7, 0x49, 0xB9 }
};

static SRWLOCK g_sipLock = SRWLOCK_INIT;
static DWORD g_sipFlags = kWceSipfDocked;
static RECT g_sipRect = { 0, 0, 0, 0 };
static bool g_sipHasCustomRect = false;
static CLSID g_sipCurrentIm = kWceDefaultKeyboardClsid;
[[maybe_unused]] static HWND g_sipNotifyHwnd = NULL;

} // namespace

extern "C" {

DWORD WINAPI SipStatus_WCECL(void)
{
    return kWceSipStatusAvailable;
}

BOOL WINAPI SipRegisterNotification_WCECL(HWND hWnd)
{
    if (!hWnd || !IsWindow(hWnd))
    {
        SetLastError(ERROR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    AcquireSRWLockExclusive(&g_sipLock);
    g_sipNotifyHwnd = hWnd;
    ReleaseSRWLockExclusive(&g_sipLock);
    return TRUE;
}

BOOL WINAPI SipShowIM_WCECL(DWORD dwFlag)
{
    if (dwFlag != kWceSipfOff && dwFlag != kWceSipfOn)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    AcquireSRWLockExclusive(&g_sipLock);
    if (dwFlag == kWceSipfOn)
        g_sipFlags |= kWceSipfOn;
    else
        g_sipFlags &= ~kWceSipfOn;
    ReleaseSRWLockExclusive(&g_sipLock);
    return TRUE;
}

BOOL WINAPI SipGetInfo_WCECL(WceSipInfo* pSipInfo)
{
    if (!pSipInfo || pSipInfo->cbSize < offsetof(WceSipInfo, dwImDataSize))
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    RECT workArea = {};
    int virtualWidth = 0;
    int virtualHeight = 0;
    if (WceGetVirtualScreenSize(&virtualWidth, &virtualHeight))
    {
        // An explicitly emulated WinCE display has no host taskbar area:
        // the whole virtual screen is available to the guest.
        SetRect(&workArea, 0, 0, virtualWidth, virtualHeight);
    }
    else if (!SystemParametersInfoW(SPI_GETWORKAREA, 0, &workArea, 0))
    {
        SetRect(&workArea, 0, 0, GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN));
    }

    AcquireSRWLockShared(&g_sipLock);
    const DWORD flags = g_sipFlags;
    const bool hasCustomRect = g_sipHasCustomRect;
    const RECT customRect = g_sipRect;
    ReleaseSRWLockShared(&g_sipLock);

    pSipInfo->fdwFlags = flags;
    pSipInfo->rcVisibleDesktop = workArea;
    if (hasCustomRect)
        pSipInfo->rcSipRect = customRect;
    else
        SetRect(&pSipInfo->rcSipRect, 0, workArea.bottom, workArea.right, workArea.bottom);

    if (pSipInfo->cbSize >= sizeof(WceSipInfo))
        pSipInfo->dwImDataSize = 0;

    return TRUE;
}

BOOL WINAPI SipSetInfo_WCECL(const WceSipInfo* pSipInfo)
{
    if (!pSipInfo || pSipInfo->cbSize < offsetof(WceSipInfo, dwImDataSize))
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    AcquireSRWLockExclusive(&g_sipLock);
    g_sipFlags = pSipInfo->fdwFlags & kWceSipfMask;
    g_sipRect = pSipInfo->rcSipRect;
    g_sipHasCustomRect = true;
    ReleaseSRWLockExclusive(&g_sipLock);
    return TRUE;
}

BOOL WINAPI SipSetDefaultRect_WCECL(const RECT* pRect)
{
    if (!pRect)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    AcquireSRWLockExclusive(&g_sipLock);
    g_sipRect = *pRect;
    g_sipHasCustomRect = true;
    ReleaseSRWLockExclusive(&g_sipLock);
    return TRUE;
}

BOOL WINAPI SipGetCurrentIM_WCECL(CLSID* pClsid)
{
    if (!pClsid)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    AcquireSRWLockShared(&g_sipLock);
    *pClsid = g_sipCurrentIm;
    ReleaseSRWLockShared(&g_sipLock);
    return TRUE;
}

BOOL WINAPI SipSetCurrentIM_WCECL(const CLSID* pClsid)
{
    if (!pClsid)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    AcquireSRWLockExclusive(&g_sipLock);
    g_sipCurrentIm = *pClsid;
    ReleaseSRWLockExclusive(&g_sipLock);
    return TRUE;
}

int WINAPI SipEnumIM_WCECL(WceImEnumProc pEnumIMProc)
{
    // WinCE SipEnumIM(NULL) queries the count of installed IMs without invoking a callback.
    if (!pEnumIMProc)
        return 1;

    WceImEnumInfo info = {};
    wcscpy(info.szName, L"Keyboard");
    AcquireSRWLockShared(&g_sipLock);
    info.clsid = g_sipCurrentIm;
    ReleaseSRWLockShared(&g_sipLock);

    (void)pEnumIMProc(&info);
    return 1;
}

BOOL WINAPI NLedGetDeviceInfo_WCECL(UINT nInfoId, PVOID pOutput)
{
    (void)nInfoId;
    (void)pOutput;
    SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return FALSE;
}

BOOL WINAPI NLedSetDevice_WCECL(UINT nDeviceId, PVOID pInput)
{
    (void)nDeviceId;
    (void)pInput;
    SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return FALSE;
}

BOOL WINAPI TouchCalibrate_WCECL(void)
{
    SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return FALSE;
}

BOOL WINAPI RegisterTaskBar_WCECL(HWND hwndTaskbar)
{
    (void)hwndTaskbar;
    SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return FALSE;
}

BOOL WINAPI RegisterDesktop_WCECL(HWND hwndDesktop)
{
    (void)hwndDesktop;
    SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return FALSE;
}

BOOL WINAPI AccessibilitySoundSentryEvent_WCECL(void)
{
    SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return FALSE;
}

MMRESULT WINAPI waveOutSetProperty_WCECL(HWAVEOUT hwo, LPCGUID pGuidPropertySet, ULONG ulId, LPCVOID pvPropData, ULONG cbPropData)
{
    (void)hwo;
    (void)pGuidPropertySet;
    (void)ulId;
    (void)pvPropData;
    (void)cbPropData;
    // WinCE returns MMSYSERR_NOTSUPPORTED (8) when the driver has no such
    // property; no host waveOut device is opened here at all.
    return 8;
}

} // extern "C"
