// Native ARMNT WinCE cellcore.dll compatibility shim.
//
// cellcore.dll is the Windows CE cellular stack: RIL / SIM / TAPI line
// extensions, Connection Manager, and mobile configuration helpers. It depends
// on CE-only hardware services (RIL driver, CM scheduler, SIM toolkit) that do
// not exist on Windows 11, so every export is classified STUB_FAILURE +
// disposition=DEFERRED (#51) in compatibility/api_status.json.
//
// All exports are safe failure stubs: they never return a bogus success handle
// or TRUE, so static IAT imports fail cleanly instead of dereferencing NULL.

#define WIN32_LEAN_AND_MEAN
#include <windows.h>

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

WCE_CC_NOTIMPL(ConnMgrEstablishConnection)
WCE_CC_NOTIMPL(ConnMgrConnectionStatus)
WCE_CC_NOTIMPL(ConnMgrReleaseConnection)
WCE_CC_NOTIMPL(ConnMgrSetConnectionPriority)
WCE_CC_NOTIMPL(ConnMgrProviderMessage)
WCE_CC_NOTIMPL(ConnMgrEnumDestinations)
WCE_CC_NOTIMPL(ConnMgrRegisterScheduledConnection)
WCE_CC_NOTIMPL(ConnMgrUnregisterScheduledConnection)
WCE_CC_NOTIMPL(ConnMgrMapURL)

extern "C" HANDLE WINAPI ConnMgrApiReadyEvent(void)
{
    ::SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return NULL;
}

WCE_CC_NOTIMPL(ConnMgrEstablishConnectionSync)
WCE_CC_NOTIMPL(ConnMgrQueryDetailedStatus)
WCE_CC_NOTIMPL(ConnMgrRegisterForStatusChangeNotification)
WCE_CC_NOTIMPL(ConnMgrMapConRef)

// ---------------------------------------------------------------------------
// Radio / dialing helpers (ordinals 150, 160)
// ---------------------------------------------------------------------------

WCE_CC_NOTIMPL(SetRadioState)
WCE_CC_NOTIMPL(ExecuteDialString)

// ---------------------------------------------------------------------------
// Permission / connection probes (ordinals 161, 190, 191)
// ---------------------------------------------------------------------------

WCE_CC_FALSE(ValidateAPIPermission)
WCE_CC_FALSE(IsAlwaysOnConnection)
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
