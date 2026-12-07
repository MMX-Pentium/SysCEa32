// Native ARMNT WinCE cellcore.dll compatibility shim.
//
// cellcore.dll is the Windows CE cellular stack: RIL / SIM / TAPI line
// extensions, Connection Manager, and mobile configuration helpers. The
// cellular parts depend on CE-only hardware services (RIL driver, SIM
// toolkit) that do not exist on Windows 11 and remain failure stubs.
//
// Connection Manager is different: CE applications gate all networking on
// it (ConnMgrApiReadyEvent / ConnMgrEstablishConnectionSync), while the
// host network is always available. Reporting E_NOTIMPL there makes every
// such application conclude it is offline, so the ConnMgr entry points
// report an always-connected Internet destination instead.

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stddef.h>

#ifndef LINEERR_OPERATIONUNAVAIL
#define LINEERR_OPERATIONUNAVAIL ((LONG)0x80000049L)
#endif
#ifndef E_NOTIMPL
#define E_NOTIMPL ((HRESULT)0x80004001L)
#endif
#ifndef ERROR_CALL_NOT_IMPLEMENTED
#define ERROR_CALL_NOT_IMPLEMENTED 120L
#endif

// TAPI line / SIM stack: report "operation unavailable" to the caller.
#define WCE_CC_LINEERR(sym) \
    extern "C" LONG WINAPI sym(void) { return (LONG)LINEERR_OPERATIONUNAVAIL; }

// Connection Manager / mobile configuration / XML helpers: not implemented.
#define WCE_CC_NOTIMPL(sym) \
    extern "C" HRESULT WINAPI sym(void) { return E_NOTIMPL; }

// Boolean probes: report failure through both the return value and last error.
#define WCE_CC_FALSE(sym) \
    extern "C" BOOL WINAPI sym(void) { ::SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }

// ---------------------------------------------------------------------------
// SIM / RIL API (ordinals 1..21)
// ---------------------------------------------------------------------------

WCE_CC_NOTIMPL(SimInitialize)
WCE_CC_NOTIMPL(SimDeinitialize)
WCE_CC_NOTIMPL(SimGetDevCaps)
WCE_CC_NOTIMPL(SimReadPhonebookEntry)
WCE_CC_NOTIMPL(SimGetPhonebookStatus)
WCE_CC_NOTIMPL(SimWritePhonebookEntry)
WCE_CC_NOTIMPL(SimDeletePhonebookEntry)
WCE_CC_NOTIMPL(SimGetPhoneLockedState)
WCE_CC_NOTIMPL(SimUnlockPhone)
WCE_CC_NOTIMPL(SimGetLockingStatus)
WCE_CC_NOTIMPL(SimSetLockingStatus)
WCE_CC_NOTIMPL(SimChangeLockingPassword)
WCE_CC_NOTIMPL(SimGetSmsStorageStatus)
WCE_CC_NOTIMPL(SimReadMessage)
WCE_CC_NOTIMPL(SimWriteMessage)
WCE_CC_NOTIMPL(SimDeleteMessage)
WCE_CC_NOTIMPL(SimReadRecord)
WCE_CC_NOTIMPL(SimWriteRecord)
WCE_CC_NOTIMPL(SimGetRecordInfo)
WCE_CC_NOTIMPL(SimReadRILMessage)
WCE_CC_NOTIMPL(SimGetIMSI)

// ---------------------------------------------------------------------------
// TAPI line extension API (ordinals 40..100) and helper (ordinal 110)
// ---------------------------------------------------------------------------

WCE_CC_LINEERR(lineGetCallBarringCaps)
WCE_CC_LINEERR(lineGetCallBarringState)
WCE_CC_LINEERR(lineGetCallWaitingCaps)
WCE_CC_LINEERR(lineGetCallWaitingState)
WCE_CC_LINEERR(lineGetCurrentHSCSDStatus)
WCE_CC_LINEERR(lineGetCurrentOperator)
WCE_CC_LINEERR(lineGetEquipmentState)
WCE_CC_LINEERR(lineGetGeneralInfo)
WCE_CC_LINEERR(lineGetGPRSClass)
WCE_CC_LINEERR(lineGetHSCSDCaps)
WCE_CC_LINEERR(lineGetHSCSDState)
WCE_CC_LINEERR(lineGetMuteState)
WCE_CC_LINEERR(lineGetNumberCalls)
WCE_CC_LINEERR(lineGetOperatorStatus)
WCE_CC_LINEERR(lineGetRadioPresence)
WCE_CC_LINEERR(lineGetRegisterStatus)
WCE_CC_LINEERR(lineGetSendCallerIDState)
WCE_CC_LINEERR(lineGetUSSD)
WCE_CC_LINEERR(lineRegister)
WCE_CC_LINEERR(lineSendUSSD)
WCE_CC_LINEERR(lineSetCallBarringPassword)
WCE_CC_LINEERR(lineSetCallBarringState)
WCE_CC_LINEERR(lineSetCallWaitingState)
WCE_CC_LINEERR(lineSetEquipmentState)
WCE_CC_LINEERR(lineSetGPRSClass)
WCE_CC_LINEERR(lineSetHSCSDState)
WCE_CC_LINEERR(lineSetMuteState)
WCE_CC_LINEERR(lineSetPreferredOperator)
WCE_CC_LINEERR(lineSetSendCallerIDState)
WCE_CC_LINEERR(lineUnregister)
WCE_CC_LINEERR(lineGetCurrentAddressID)
WCE_CC_LINEERR(lineSetCurrentAddressID)
WCE_CC_LINEERR(lineGetCurrentSystemType)
WCE_CC_LINEERR(lineManageCalls)
WCE_CC_LINEERR(tapiRequestMakeCallW)

// ---------------------------------------------------------------------------
// Connection Manager API (ordinals 120..133)
// ---------------------------------------------------------------------------

WCE_CC_NOTIMPL(ConnMgrProviderMessage)
WCE_CC_NOTIMPL(ConnMgrRegisterScheduledConnection)
WCE_CC_NOTIMPL(ConnMgrUnregisterScheduledConnection)
WCE_CC_NOTIMPL(ConnMgrQueryDetailedStatus)
WCE_CC_NOTIMPL(ConnMgrRegisterForStatusChangeNotification)

extern "C" HRESULT WINAPI ConnMgrReleaseConnection(HANDLE hConnection, BOOL bCache);

namespace {

// CONNMGR_STATUS_CONNECTED: the one status the host can honestly report.
const DWORD kConnMgrStatusConnected = 0x10;

// IID_DestNetInternet, the destination every URL maps to on the host.
const GUID kDestNetInternet =
    { 0x436EF144, 0xB4FB, 0x4863, { 0xA0, 0x41, 0x8F, 0x90, 0x5A, 0x62, 0xC5, 0x72 } };

// Leading fields of CONNMGR_CONNECTIONINFO (connmgr.h). Only the fields
// read here are named; cbSize tells how much of the tail is present.
struct ConnMgrConnectionInfo
{
    DWORD cbSize;
    DWORD dwParams;
    DWORD dwFlags;
    DWORD dwPriority;
    BOOL  bExclusive;
    BOOL  bDisabled;
    GUID  guidDestNet;
    HWND  hWnd;
    UINT  uMsg;
    LPARAM lParam;
    ULONG ulMaxCost;
    ULONG ulMinRcvBw;
    ULONG ulMaxConnLatency;
};

// CONNMGR_DESTINATION_INFO (connmgr.h).
struct ConnMgrDestinationInfo
{
    GUID  guid;
    WCHAR szDescription[128];
    BOOL  fSecure;
};

// Connection handles handed out by Establish*: real signaled events, so a
// caller waiting on one wakes immediately. Tracked so ReleaseConnection
// only closes handles this shim created.
const int kMaxConnections = 256;
HANDLE  g_connections[kMaxConnections];
SRWLOCK g_connectionsLock = SRWLOCK_INIT;

HANDLE CreateConnectionHandle(void)
{
    HANDLE h = ::CreateEventW(NULL, TRUE, TRUE, NULL);
    if (h == NULL)
        return NULL;
    ::AcquireSRWLockExclusive(&g_connectionsLock);
    for (int i = 0; i < kMaxConnections; ++i)
    {
        if (g_connections[i] == NULL)
        {
            g_connections[i] = h;
            ::ReleaseSRWLockExclusive(&g_connectionsLock);
            return h;
        }
    }
    ::ReleaseSRWLockExclusive(&g_connectionsLock);
    ::CloseHandle(h);
    return NULL;
}

bool IsConnectionHandle(HANDLE h)
{
    bool found = false;
    ::AcquireSRWLockShared(&g_connectionsLock);
    for (int i = 0; i < kMaxConnections; ++i)
    {
        if (g_connections[i] == h)
        {
            found = true;
            break;
        }
    }
    ::ReleaseSRWLockShared(&g_connectionsLock);
    return found;
}

bool TakeConnectionHandle(HANDLE h)
{
    bool found = false;
    ::AcquireSRWLockExclusive(&g_connectionsLock);
    for (int i = 0; i < kMaxConnections; ++i)
    {
        if (g_connections[i] == h)
        {
            g_connections[i] = NULL;
            found = true;
            break;
        }
    }
    ::ReleaseSRWLockExclusive(&g_connectionsLock);
    return found;
}

HRESULT EstablishConnection(const ConnMgrConnectionInfo* info, HANDLE* phConnection)
{
    if (phConnection == NULL)
        return E_INVALIDARG;
    *phConnection = NULL;
    if (info == NULL)
        return E_INVALIDARG;
    if (info->cbSize < sizeof(DWORD) * 6 + sizeof(GUID))
        return E_INVALIDARG;
    HANDLE h = CreateConnectionHandle();
    if (h == NULL)
        return E_OUTOFMEMORY;
    *phConnection = h;
    return S_OK;
}

} // namespace

extern "C" HANDLE WINAPI ConnMgrApiReadyEvent(void)
{
    // Caller closes the returned handle (CE contract). Already signaled:
    // the host network stack needs no bring-up.
    return ::CreateEventW(NULL, TRUE, TRUE, NULL);
}

extern "C" HRESULT WINAPI ConnMgrEstablishConnectionSync(
    const ConnMgrConnectionInfo* pConnInfo, HANDLE* phConnection,
    DWORD dwTimeout, DWORD* pdwStatus)
{
    (void)dwTimeout;
    HRESULT hr = EstablishConnection(pConnInfo, phConnection);
    if (pdwStatus != NULL)
        *pdwStatus = SUCCEEDED(hr) ? kConnMgrStatusConnected : 0x20 /*DISCONNECTED*/;
    return hr;
}

extern "C" HRESULT WINAPI ConnMgrEstablishConnection(
    const ConnMgrConnectionInfo* pConnInfo, HANDLE* phConnection)
{
    HRESULT hr = EstablishConnection(pConnInfo, phConnection);
    if (SUCCEEDED(hr) &&
        pConnInfo->cbSize >= offsetof(ConnMgrConnectionInfo, uMsg) + sizeof(UINT) &&
        pConnInfo->hWnd != NULL && pConnInfo->uMsg != 0)
    {
        // CE notification contract: wParam is the connection status,
        // lParam is the caller's own CONNMGR_CONNECTIONINFO.lParam.
        const LPARAM notifyLParam =
            pConnInfo->cbSize >= offsetof(ConnMgrConnectionInfo, lParam) + sizeof(LPARAM)
                ? pConnInfo->lParam : 0;
        if (!::PostMessageW(pConnInfo->hWnd, pConnInfo->uMsg,
                            static_cast<WPARAM>(kConnMgrStatusConnected),
                            notifyLParam))
        {
            // The caller may wait only for this message; fail instead of
            // leaving it waiting on a notification that will never come.
            ConnMgrReleaseConnection(*phConnection, FALSE);
            *phConnection = NULL;
            return HRESULT_FROM_WIN32(::GetLastError());
        }
    }
    return hr;
}

extern "C" HRESULT WINAPI ConnMgrConnectionStatus(HANDLE hConnection, DWORD* pdwStatus)
{
    if (pdwStatus == NULL || !IsConnectionHandle(hConnection))
        return E_INVALIDARG;
    *pdwStatus = kConnMgrStatusConnected;
    return S_OK;
}

extern "C" HRESULT WINAPI ConnMgrReleaseConnection(HANDLE hConnection, BOOL bCache)
{
    (void)bCache;
    if (hConnection == NULL)
        return E_INVALIDARG;
    if (TakeConnectionHandle(hConnection))
        ::CloseHandle(hConnection);
    return S_OK;
}

extern "C" HRESULT WINAPI ConnMgrSetConnectionPriority(HANDLE hConnection, DWORD dwPriority)
{
    (void)dwPriority;
    return IsConnectionHandle(hConnection) ? S_OK : E_INVALIDARG;
}

extern "C" HRESULT WINAPI ConnMgrEnumDestinations(
    int nIndex, ConnMgrDestinationInfo* pDestinationInfo)
{
    if (pDestinationInfo == NULL)
        return E_INVALIDARG;
    if (nIndex < 0)
        return E_INVALIDARG;
    if (nIndex != 0)
        return HRESULT_FROM_WIN32(ERROR_NO_MORE_ITEMS);
    pDestinationInfo->guid = kDestNetInternet;
    ::lstrcpynW(pDestinationInfo->szDescription, L"Internet",
                static_cast<int>(sizeof(pDestinationInfo->szDescription) / sizeof(WCHAR)));
    // fSecure is a WM5.0+ tail field; older callers allocate 4 bytes less,
    // and this API carries no buffer size, so leave it untouched rather
    // than write past a PPC2002/2003 caller's allocation.
    return S_OK;
}

extern "C" HRESULT WINAPI ConnMgrMapURL(LPCWSTR pwszURL, GUID* pguid, DWORD* pdwIndex)
{
    if (pwszURL == NULL || pguid == NULL)
        return E_INVALIDARG;
    *pguid = kDestNetInternet;
    if (pdwIndex != NULL)
        *pdwIndex = 0;
    return S_OK;
}

extern "C" HRESULT WINAPI ConnMgrMapConRef(
    DWORD dwType, LPCWSTR szConRef, GUID* pguid, DWORD* pdwIndex)
{
    (void)dwType;
    if (szConRef == NULL || pguid == NULL)
        return E_INVALIDARG;
    *pguid = kDestNetInternet;
    if (pdwIndex != NULL)
        *pdwIndex = 0;
    return S_OK;
}

// ---------------------------------------------------------------------------
// Radio / dialing helpers (ordinals 150, 160)
// ---------------------------------------------------------------------------

WCE_CC_NOTIMPL(SetRadioState)
WCE_CC_NOTIMPL(ExecuteDialString)

// ---------------------------------------------------------------------------
// Permission / connection probes (ordinals 161, 190, 191)
// ---------------------------------------------------------------------------

WCE_CC_FALSE(ValidateAPIPermission)
extern "C" BOOL WINAPI IsAlwaysOnConnection(void) { return TRUE; }
WCE_CC_FALSE(IsSuspendResumeConnection)

// ---------------------------------------------------------------------------
// Mobile configuration / XML helper API (ordinals 162..189)
// ---------------------------------------------------------------------------

WCE_CC_NOTIMPL(CfgUtilCreateCharacteristic)
WCE_CC_NOTIMPL(CfgUtilCreateParm)
WCE_CC_NOTIMPL(XMLHGetBstrVarFromAttr)
WCE_CC_NOTIMPL(XMLHGetStringAttributeVal)
WCE_CC_NOTIMPL(XMLHGetIntAttributeVal)
WCE_CC_NOTIMPL(XMLHGetBooleanAttributeVal)
WCE_CC_NOTIMPL(XMLHGetTranslatedAttributeVal)
WCE_CC_NOTIMPL(XMLHGetCommaSeperatedIntAttributeVal)
WCE_CC_NOTIMPL(XMLHGetRectAttributeVal)
WCE_CC_NOTIMPL(XMLHGetCOLORREFAttributeVal)
WCE_CC_NOTIMPL(XMLHGetElementText)
WCE_CC_NOTIMPL(XMLHGetSearchElementText)
WCE_CC_NOTIMPL(XMLHSkipXMLProlog)
WCE_CC_NOTIMPL(XMLHGetCLSIDAttributeVal)
WCE_CC_NOTIMPL(XMLHGetIDValueList)
WCE_CC_NOTIMPL(XMLHChangeTagName)
WCE_CC_NOTIMPL(XMLHDeleteNodeListFromDoc)
WCE_CC_NOTIMPL(XMLHDeleteNodeFromDoc)
WCE_CC_NOTIMPL(XMLHDeleteAttributesWithExclusions)
WCE_CC_NOTIMPL(XMLHGetOwnerDoc)
WCE_CC_NOTIMPL(XMLHCreateChildElement)
WCE_CC_NOTIMPL(XMLHSetTextAttribute)
WCE_CC_NOTIMPL(XMLHInsertChildNodeByPosition)
WCE_CC_NOTIMPL(XMLHGetParentPosition)
WCE_CC_NOTIMPL(XMLHPrintNode)
WCE_CC_NOTIMPL(XMLHChangeTagNameEx)

// ---------------------------------------------------------------------------
// DLL entry point
// ---------------------------------------------------------------------------

extern "C" BOOL WINAPI DllMain(HINSTANCE, DWORD, LPVOID)
{
    return TRUE;
}
