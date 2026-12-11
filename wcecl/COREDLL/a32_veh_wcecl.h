#pragma once

#include <windows.h>

// Vectored exception handler used by COREDLL.dll to keep Windows CE A32
// (ARM, CPSR.T == 0) code running on ARMNT/Thumb-2 hosts.
//
// The callback uses CALLBACK (__stdcall) because that is the ABI expected by
// AddVectoredExceptionHandler. On ARM, __stdcall and the AAPCS calling
// convention are identical, and the WINAPI macro in stdafx.h is deliberately
// not used here (it is redefined to __cdecl for WinCE API compatibility).
LONG CALLBACK WceA32VehHandler(PEXCEPTION_POINTERS ExceptionInfo);

// Shared WinCE scope-handler bridges. Targets use the guest's r11 frame;
// termination handlers receive abnormal_termination == 1 in r0.
// Range probes are snapshots, not mapping pins or fault-catching guards.
// Callers must not cache their result across VirtualFree/VirtualProtect.
bool WceSehIsReadableRange(ULONG_PTR addr, SIZE_T size);
int WceSehInvokeA32Filter(DWORD targetAddr, PEXCEPTION_POINTERS excPtrs, DWORD frameR11);
void WceSehInvokeA32Finally(DWORD targetAddr, DWORD frameR11);

// Unified WinCE 64-slot per-thread TLS helpers shared between KDataStruct
// (0xFFFFC800 offset 0x00 lpvTls) and COREDLL TlsCall/TlsGetValue/TlsSetValue.
DWORD* WceGetThreadTlsArray();
DWORD WceTlsAlloc();
BOOL WceTlsFree(DWORD dwTlsIndex);
LPVOID WceTlsGetValue(DWORD dwTlsIndex);
BOOL WceTlsSetValue(DWORD dwTlsIndex, LPVOID lpvTlsValue);
void WceA32VehThreadDetach();
