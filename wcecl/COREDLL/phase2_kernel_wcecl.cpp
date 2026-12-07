// phase2_kernel_wcecl.cpp : Phase 2 COREDLL kernel / device / power / AFS exports
//
// Section A - Windows CE 6 flat-address-space compatibility shims.
//   Windows CE 6.0 runs every process in a single flat 4 GB address space, so
//   the "remote" pointer-mapping helpers are identity operations.  On the
//   Win32 host there is no per-process pointer translation to perform, and
//   LocalAlloc/LocalFree already work on the calling process, so these map
//   straight through to the host heap API.  The process arguments are accepted
//   for ABI compatibility and ignored.  Every function mirrors the CE 6.0
//   behaviour of a trusted (fully-permissioned) process: the permission query
//   helpers therefore report all bits set and CeGetCallerTrust reports
//   OEM_CERTIFY_TRUST.
//
// Section B - Services.exe (#91 Opera Mini) and device / driver / interrupt /
//   memory / kernel / AFS / power / debug safe-failure stubs.
//   These facilities require real kernel-mode or OEM driver support that a
//   user-mode host process cannot provide.  None of them fakes success: every
//   entry point reports ERROR_CALL_NOT_IMPLEMENTED through SetLastError (or
//   ERROR_DEV_NOT_EXIST where WinCE semantics demand it) and returns the
//   documented "failure" value (NULL / INVALID_HANDLE_VALUE / FALSE / -1).
//   Returning a bogus but "valid looking" handle would make callers take
//   success paths against objects that do not exist and crash later.

#include "stdafx.h"

#include <cstdint>

// WinCE HPROCESS: an opaque process handle.  The flat-address-space shims in
// Section A never dereference it, so a plain HANDLE typedef is sufficient.
typedef HANDLE HPROCESS;

// WinCE trust level returned by CeGetCallerTrust for a certified/OEM caller.
static const DWORD kOemCertifyTrust = 2u; // OEM_CERTIFY_TRUST

extern "C" {

// ===========================================================================
// Section A - CE6 flat-address-space compatibility shims (12 functions)
// ===========================================================================

HLOCAL WINAPI RemoteLocalAlloc_WCECL(UINT uFlags, UINT uBytes)
{
    return ::LocalAlloc(uFlags, uBytes);
}

HLOCAL WINAPI RemoteLocalFree_WCECL(HLOCAL hMem)
{
    return ::LocalFree(hMem);
}

HLOCAL WINAPI LocalAllocInProcess_WCECL(UINT uFlags, UINT uBytes, HPROCESS hProc)
{
    (void)hProc; // flat address space: no cross-process heap to target
    return ::LocalAlloc(uFlags, uBytes);
}

HLOCAL WINAPI LocalFreeInProcess_WCECL(HLOCAL hMem, HPROCESS hProc)
{
    (void)hProc; // flat address space: no cross-process heap to target
    return ::LocalFree(hMem);
}

LPVOID WINAPI MapPtrToProcess_WCECL(LPVOID lpv, HANDLE hProc)
{
    (void)hProc; // identity mapping
    return lpv;
}

LPVOID WINAPI MapPtrUnsecure_WCECL(LPVOID lpv, HANDLE hProc)
{
    (void)hProc; // identity mapping
    return lpv;
}

LPVOID WINAPI MapCallerPtr_WCECL(LPVOID ptr, DWORD dwLen)
{
    (void)dwLen; // identity mapping
    return ptr;
}

LPVOID WINAPI MapPtrToProcWithSize_WCECL(LPVOID lpv, DWORD dwSize, HANDLE hProc)
{
    (void)dwSize;
    (void)hProc; // identity mapping
    return lpv;
}

DWORD WINAPI SetProcPermissions_WCECL(DWORD newperms)
{
    (void)newperms; // permissions are not enforceable from user mode
    return 0xFFFFFFFFu;
}

DWORD WINAPI GetCurrentPermissions_WCECL(void)
{
    return 0xFFFFFFFFu; // trusted process: all permission bits
}

HANDLE WINAPI GetCallerProcess_WCECL(void)
{
    // CE returns a process handle; the host has no such object, so expose the
    // current process ID as an opaque handle value (never dereferenced).
    return (HANDLE)(uintptr_t)::GetCurrentProcessId();
}

DWORD WINAPI CeGetCallerTrust_WCECL(void)
{
    return kOemCertifyTrust; // OEM_CERTIFY_TRUST
}

// ===========================================================================
// Section B - Services.exe (#91) safe-failure stubs
// ===========================================================================

// GetServiceHandle must report a missing service, not "unimplemented".
HANDLE WINAPI GetServiceHandle_WCECL(LPWSTR szPrefix, LPWSTR szDllName, DWORD* pdwDllBuf)
{
    (void)szPrefix;
    (void)szDllName;
    (void)pdwDllBuf;
    ::SetLastError(ERROR_DEV_NOT_EXIST);
    return INVALID_HANDLE_VALUE;
}

BOOL WINAPI ServiceIoControl_WCECL(HANDLE hService, DWORD dwIoControlCode,
                                   LPVOID lpInBuf, DWORD nInBufSize,
                                   LPVOID lpOutBuf, DWORD nOutBufSize,
                                   LPDWORD lpBytesReturned, LPOVERLAPPED lpOverlapped)
{
    (void)hService;
    (void)dwIoControlCode;
    (void)lpInBuf;
    (void)nInBufSize;
    (void)lpOutBuf;
    (void)nOutBufSize;
    (void)lpBytesReturned;
    (void)lpOverlapped;
    ::SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return FALSE;
}

// ===========================================================================
// Section B - Device / driver stubs
// ===========================================================================

HANDLE WINAPI RegisterDevice_WCECL(LPCWSTR lpszType, DWORD dwIndex, LPCWSTR lpszLib, DWORD dwInfo)
{
    (void)lpszType;
    (void)dwIndex;
    (void)lpszLib;
    (void)dwInfo;
    ::SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return NULL;
}

BOOL WINAPI DeregisterDevice_WCECL(HANDLE hDevice)
{
    (void)hDevice;
    ::SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return FALSE;
}

BOOL WINAPI LoadFSD_WCECL(HANDLE hDevice, LPCWSTR lpFSDName)
{
    (void)hDevice;
    (void)lpFSDName;
    ::SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return FALSE;
}

HANDLE WINAPI LoadDriver_WCECL(LPCWSTR lpszFileName)
{
    (void)lpszFileName;
    ::SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return NULL;
}

HANDLE WINAPI ActivateDevice_WCECL(LPCWSTR lpszDevKey, DWORD dwClientInfo)
{
    (void)lpszDevKey;
    (void)dwClientInfo;
    ::SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return NULL;
}

BOOL WINAPI DeactivateDevice_WCECL(HANDLE hDevice)
{
    (void)hDevice;
    ::SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return FALSE;
}

HANDLE WINAPI ActivateDeviceEx_WCECL(LPCWSTR lpszDevKey, LPCVOID lpRegEnts,
                                     DWORD cRegEnts, LPVOID lpvParam)
{
    (void)lpszDevKey;
    (void)lpRegEnts;
    (void)cRegEnts;
    (void)lpvParam;
    ::SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return NULL;
}

HKEY WINAPI OpenDeviceKey_WCECL(LPCWSTR ActiveKey)
{
    (void)ActiveKey;
    ::SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return NULL;
}

BOOL WINAPI GetDeviceInformationByDeviceHandle_WCECL(HANDLE hDevice, LPVOID pdi)
{
    (void)hDevice;
    (void)pdi;
    ::SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return FALSE;
}

HANDLE WINAPI GetDeviceHandleFromContext_WCECL(LPCWSTR pContext)
{
    (void)pContext;
    ::SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return INVALID_HANDLE_VALUE;
}

HANDLE WINAPI RequestDeviceNotifications_WCECL(const GUID* devclass, HANDLE hMsgQ, BOOL fAll)
{
    (void)devclass;
    (void)hMsgQ;
    (void)fAll;
    ::SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return NULL;
}

BOOL WINAPI StopDeviceNotifications_WCECL(HANDLE h)
{
    (void)h;
    ::SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return FALSE;
}

DWORD WINAPI AdvertiseInterface_WCECL(const GUID* devclass, LPCWSTR name, BOOL fAdd)
{
    (void)devclass;
    (void)name;
    (void)fAdd;
    ::SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return ERROR_CALL_NOT_IMPLEMENTED;
}

// ===========================================================================
// Section B - Interrupt stubs
// ===========================================================================

BOOL WINAPI SetInterruptEvent_WCECL(DWORD idInt)
{
    (void)idInt;
    ::SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return FALSE;
}

BOOL WINAPI InterruptInitialize_WCECL(DWORD idInt, HANDLE hEvent, LPVOID pvData, DWORD cbData)
{
    (void)idInt;
    (void)hEvent;
    (void)pvData;
    (void)cbData;
    ::SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return FALSE;
}

void WINAPI InterruptDone_WCECL(DWORD idInt)
{
    (void)idInt;
    ::SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
}

void WINAPI InterruptDisable_WCECL(DWORD idInt)
{
    (void)idInt;
    ::SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
}

void WINAPI InterruptMask_WCECL(DWORD idInt, BOOL fDisable)
{
    (void)idInt;
    (void)fDisable;
    ::SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
}

HANDLE WINAPI LoadIntChainHandler_WCECL(LPCWSTR lpFilename, LPCWSTR lpszFunctionName, BYTE bIRQ)
{
    (void)lpFilename;
    (void)lpszFunctionName;
    (void)bIRQ;
    ::SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return NULL;
}

BOOL WINAPI FreeIntChainHandler_WCECL(HANDLE hInstance)
{
    (void)hInstance;
    ::SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return FALSE;
}

// ===========================================================================
// Section B - Physical memory / paging stubs
// ===========================================================================

BOOL WINAPI LockPages_WCECL(LPVOID lpvAddress, DWORD cbSize, PDWORD pPFNs, int fOptions)
{
    (void)lpvAddress;
    (void)cbSize;
    (void)pPFNs;
    (void)fOptions;
    ::SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return FALSE;
}

BOOL WINAPI UnlockPages_WCECL(LPVOID lpvAddress, DWORD cbSize)
{
    (void)lpvAddress;
    (void)cbSize;
    ::SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return FALSE;
}

LPVOID WINAPI AllocPhysMem_WCECL(DWORD cbSize, DWORD fdwProtect, DWORD dwAlignmentMask,
                                 DWORD dwFlags, PULONG pPhysicalAddress)
{
    (void)cbSize;
    (void)fdwProtect;
    (void)dwAlignmentMask;
    (void)dwFlags;
    (void)pPhysicalAddress;
    ::SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return NULL;
}

BOOL WINAPI FreePhysMem_WCECL(LPVOID lpvAddress)
{
    (void)lpvAddress;
    ::SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return FALSE;
}

LPVOID WINAPI CreateStaticMapping_WCECL(DWORD dwPhysBase, DWORD dwSize)
{
    (void)dwPhysBase;
    (void)dwSize;
    ::SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return NULL;
}

void WINAPI ForcePageout_WCECL(void)
{
    ::SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
}

void WINAPI SetOOMEvent_WCECL(HANDLE hEvent, DWORD cpLow, DWORD cpCritical,
                              DWORD cpLowBlockSize, DWORD cpCriticalBlockSize)
{
    (void)hEvent;
    (void)cpLow;
    (void)cpCritical;
    (void)cpLowBlockSize;
    (void)cpCriticalBlockSize;
    ::SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
}

// ===========================================================================
// Section B - Kernel API sets / processes / scheduling stubs
// ===========================================================================

HANDLE WINAPI CreateAPISet_WCECL(char acName[4], USHORT cFunctions,
                                 const void* ppfnMethods, const DWORD* pdwSig)
{
    (void)acName;
    (void)cFunctions;
    (void)ppfnMethods;
    (void)pdwSig;
    ::SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return NULL;
}

BOOL WINAPI RegisterAPISet_WCECL(HANDLE hASet, DWORD dwSetID)
{
    (void)hASet;
    (void)dwSetID;
    ::SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return FALSE;
}

HANDLE WINAPI CreateAPIHandle_WCECL(HANDLE hASet, LPVOID pvData)
{
    (void)hASet;
    (void)pvData;
    ::SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return NULL;
}

int WINAPI QueryAPISetID_WCECL(char* pName)
{
    (void)pName;
    ::SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return -1;
}

BOOL WINAPI SetHandleOwner_WCECL(HANDLE h, HANDLE hProc)
{
    (void)h;
    (void)hProc;
    ::SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return FALSE;
}

DWORD WINAPI PerformCallBack4_WCECL(LPVOID pcbi, LPVOID p1, LPVOID p2, LPVOID p3)
{
    (void)pcbi;
    (void)p1;
    (void)p2;
    (void)p3;
    ::SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return 0;
}

BOOL WINAPI KernelLibIoControl_WCECL(HANDLE hModule, DWORD dwIoControlCode,
                                     LPVOID lpInBuf, DWORD nInBufSize,
                                     LPVOID lpOutBuf, DWORD nOutBufSize,
                                     LPDWORD lpBytesReturned)
{
    (void)hModule;
    (void)dwIoControlCode;
    (void)lpInBuf;
    (void)nInBufSize;
    (void)lpOutBuf;
    (void)nOutBufSize;
    (void)lpBytesReturned;
    ::SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return FALSE;
}

void WINAPI SignalStarted_WCECL(DWORD dw)
{
    (void)dw; // pure no-op on the host; there is no kernel start signal
}

BOOL WINAPI CeSetThreadQuantum_WCECL(HANDLE hThread, DWORD dwTime)
{
    (void)hThread;
    (void)dwTime;
    ::SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return FALSE;
}

// ===========================================================================
// Section B - AFS / storage file system stubs
// ===========================================================================

BOOL WINAPI DeregisterAFS_WCECL(int index)
{
    (void)index;
    ::SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return FALSE;
}

int WINAPI RegisterAFSName_WCECL(LPCWSTR pName)
{
    (void)pName;
    ::SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return -1;
}

BOOL WINAPI DeregisterAFSName_WCECL(int index)
{
    (void)index;
    ::SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return FALSE;
}

BOOL WINAPI RegisterAFSEx_WCECL(int index, HANDLE h, DWORD dw, DWORD version, DWORD flags)
{
    (void)index;
    (void)h;
    (void)dw;
    (void)version;
    (void)flags;
    ::SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return FALSE;
}

BOOL WINAPI CeFsIoControlW_WCECL(LPCWSTR pszRootPath, DWORD dwIoctl,
                                 LPVOID lpInBuf, DWORD nInBufSize,
                                 LPVOID lpOutBuf, DWORD nOutBufSize,
                                 LPDWORD lpBytesReturned, LPOVERLAPPED lpOverlapped)
{
    (void)pszRootPath;
    (void)dwIoctl;
    (void)lpInBuf;
    (void)nInBufSize;
    (void)lpOutBuf;
    (void)nOutBufSize;
    (void)lpBytesReturned;
    (void)lpOverlapped;
    ::SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return FALSE;
}

// ===========================================================================
// Section B - DDK / bus resource stubs
// ===========================================================================

BOOL WINAPI ResourceRequest_WCECL(DWORD dwResId, DWORD dwId, DWORD dwLen)
{
    (void)dwResId;
    (void)dwId;
    (void)dwLen;
    ::SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return FALSE;
}

BOOL WINAPI ResourceRelease_WCECL(DWORD dwResId, DWORD dwId, DWORD dwLen)
{
    (void)dwResId;
    (void)dwId;
    (void)dwLen;
    ::SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return FALSE;
}

BOOL WINAPI ResourceRequestEx_WCECL(DWORD dwResId, DWORD dwId, DWORD dwLen, DWORD dwFlags)
{
    (void)dwResId;
    (void)dwId;
    (void)dwLen;
    (void)dwFlags;
    ::SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return FALSE;
}

DWORD WINAPI DDKReg_GetWindowInfo_WCECL(HKEY hk, LPVOID pwi)
{
    (void)hk;
    (void)pwi;
    ::SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return ERROR_CALL_NOT_IMPLEMENTED;
}

DWORD WINAPI DDKReg_GetIsrInfo_WCECL(HKEY hk, LPVOID pii)
{
    (void)hk;
    (void)pii;
    ::SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return ERROR_CALL_NOT_IMPLEMENTED;
}

DWORD WINAPI DDKReg_GetPciInfo_WCECL(HKEY hk, LPVOID ppi)
{
    (void)hk;
    (void)ppi;
    ::SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return ERROR_CALL_NOT_IMPLEMENTED;
}

// ===========================================================================
// Section B - Power management stubs
// ===========================================================================
// These deliberately do NOT power off the host machine: a WinCE guest asking
// to power down must not shut down the desktop.

void WINAPI GwesPowerOffSystem_WCECL(void)
{
    ::SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
}

void WINAPI PowerOffSystem_WCECL(void)
{
    ::SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
}

BOOL WINAPI SetPowerOffHandler_WCECL(void* pfn)
{
    (void)pfn;
    ::SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return FALSE;
}

HANDLE WINAPI SetPowerRequirement_WCECL(PVOID pvDevice, DWORD DeviceState,
                                        ULONG DeviceFlags, PVOID pvSystemState,
                                        ULONG StateFlags)
{
    (void)pvDevice;
    (void)DeviceState;
    (void)DeviceFlags;
    (void)pvSystemState;
    (void)StateFlags;
    ::SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return NULL;
}

DWORD WINAPI ReleasePowerRequirement_WCECL(HANDLE hPowerReq)
{
    (void)hPowerReq;
    ::SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return ERROR_CALL_NOT_IMPLEMENTED;
}

HANDLE WINAPI RequestPowerNotifications_WCECL(HANDLE hMsgQ, DWORD Flags)
{
    (void)hMsgQ;
    (void)Flags;
    ::SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return NULL;
}

DWORD WINAPI StopPowerNotifications_WCECL(HANDLE h)
{
    (void)h;
    ::SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return ERROR_CALL_NOT_IMPLEMENTED;
}

DWORD WINAPI SetDevicePower_WCECL(PVOID pvDevice, DWORD dwDeviceFlags, DWORD DeviceState)
{
    (void)pvDevice;
    (void)dwDeviceFlags;
    (void)DeviceState;
    ::SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return ERROR_CALL_NOT_IMPLEMENTED;
}

DWORD WINAPI GetDevicePower_WCECL(PVOID pvDevice, DWORD dwDeviceFlags, PDWORD pdwState)
{
    (void)pvDevice;
    (void)dwDeviceFlags;
    (void)pdwState;
    ::SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return ERROR_CALL_NOT_IMPLEMENTED;
}

BOOL WINAPI CeSetPowerOnEvent_WCECL(HANDLE hEvt)
{
    (void)hEvt;
    ::SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return FALSE;
}

// ===========================================================================
// Section B - Profiling / debug / PPSH / remote file system stubs
// ===========================================================================

void WINAPI ProfileStart_WCECL(DWORD dwUSecInterval, DWORD dwOptions)
{
    (void)dwUSecInterval;
    (void)dwOptions;
    ::SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
}

void WINAPI ProfileStop_WCECL(void)
{
    ::SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
}

BOOL WINAPI PrintTrackedItem_WCECL(DWORD dwFlags, DWORD dwType, DWORD dwProcID, HANDLE hItem)
{
    (void)dwFlags;
    (void)dwType;
    (void)dwProcID;
    (void)hItem;
    ::SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return FALSE;
}

DWORD WINAPI RegisterTrackedItem_WCECL(LPWSTR szName)
{
    (void)szName;
    ::SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return (DWORD)-1;
}

BOOL WINAPI FilterTrackedItem_WCECL(DWORD dwFlags, DWORD dwType, DWORD dwProcID)
{
    (void)dwFlags;
    (void)dwType;
    (void)dwProcID;
    ::SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return FALSE;
}

BOOL WINAPI SetKernelAlarm_WCECL(HANDLE hEvent, LPSYSTEMTIME lpst)
{
    (void)hEvent;
    (void)lpst;
    ::SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return FALSE;
}

BOOL WINAPI SetDbgZone_WCECL(DWORD dwProcid, LPVOID lpvMod, LPVOID baseptr,
                            DWORD zone, LPVOID lpdbgTgt)
{
    (void)dwProcid;
    (void)lpvMod;
    (void)baseptr;
    (void)zone;
    (void)lpdbgTgt;
    ::SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return FALSE;
}

void WINAPI PPSHRestart_WCECL(void)
{
    ::SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
}

BOOL WINAPI CeLogGetZones_WCECL(LPDWORD lpdwZoneUser, LPDWORD lpdwZoneCE,
                               LPDWORD lpdwZoneProcess, LPDWORD lpdwAvailableZones)
{
    (void)lpdwZoneUser;
    (void)lpdwZoneCE;
    (void)lpdwZoneProcess;
    (void)lpdwAvailableZones;
    ::SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return FALSE;
}

DWORD WINAPI ReportFault_WCECL(LPEXCEPTION_POINTERS pep, DWORD dwMode)
{
    (void)pep;
    (void)dwMode;
    ::SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return 0; // eehandle: no watchdog/error-reporting service exists
}

int WINAPI U_ropen_WCECL(const WCHAR* name, UINT mode)
{
    (void)name;
    (void)mode;
    ::SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return -1;
}

int WINAPI U_rwrite_WCECL(int fh, BYTE* buf, int cnt)
{
    (void)fh;
    (void)buf;
    (void)cnt;
    ::SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return -1;
}

int WINAPI U_rlseek_WCECL(int fh, int pos, int type)
{
    (void)fh;
    (void)pos;
    (void)type;
    ::SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return -1;
}

int WINAPI U_rclose_WCECL(int fh)
{
    (void)fh;
    ::SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return -1;
}

} // extern "C"
