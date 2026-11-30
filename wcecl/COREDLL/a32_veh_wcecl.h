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
