#pragma once

// Diagnostic formatting, symbol/module address resolution, exception code
// naming, and instruction dump helpers for PELauncher's child debug-event
// tracer. debug_trace.cpp keeps the WaitForDebugEvent loop; everything that
// only formats or resolves addresses for the log lives here.

#include "stdafx.h"
#include <map>
#include <set>
#include <string>

// EXCEPTION_RECORD code -> stable diagnostic name ("?" when unknown).
LPCWSTR ExceptionName(DWORD Code);

// EXCEPTION_ACCESS_VIOLATION ExceptionInformation[0] -> operation name.
LPCWSTR AccessOperationName(ULONG_PTR Operation);

// Resolve addr to the best matching loaded module (main image or loaded DLL)
// and log "label 0x... -> name + 0x... (base=0x...)".
VOID LogAddressModuleOwner(
    HWND hDlg,
    LPCWSTR label,
    ULONG_PTR addr,
    const std::map<LPVOID, std::wstring>& loadedDlls,
    ULONG_PTR mainImageBase,
    const std::wstring& mainImagePath);

// Read the faulting thread's context while the debug event is still pending,
// then dump the instruction bytes at the reported PC.
VOID LogDebugThreadContext(
    HWND hDlg,
    HANDLE hProcess,
    DWORD ThreadId,
    const std::map<LPVOID, std::wstring>& loadedDlls,
    ULONG_PTR mainImageBase,
    const std::wstring& mainImagePath);

// Log the final DOS path of a just-loaded debug image; also returns it in outPath.
VOID LogDebugImagePath(HWND hDlg, HANDLE hFile, std::wstring* outPath = NULL);

// Static-import availability diagnostics for the currently loaded modules.
void DiagnoseMissingImports(
    HWND hDlg,
    LPCWSTR targetFilePath,
    const std::map<LPVOID, std::wstring>& loadedDlls,
    std::set<std::wstring>& reportedKeys);

// Trace an ARM IAT thunk at the caller of a null-target call and report the
// IAT slot / static import it maps to.
void DiagnoseNullCallTarget(
    HWND hDlg,
    HANDLE hProcess,
    ULONG_PTR lrAddr,
    const std::map<LPVOID, std::wstring>& loadedDlls);

// Format an OUTPUT_DEBUG_STRING_EVENT payload (UTF-16 and ANSI forms).
VOID LogDebugStringEvent(HWND hDlg, HANDLE hProcess, DWORD threadId,
    const OUTPUT_DEBUG_STRING_INFO* info);
