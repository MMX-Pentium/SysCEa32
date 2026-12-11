#pragma once

// Child debug-event tracing and crash/import diagnostics for PELauncher (--debug).
// Precondition: hProcess is a valid handle to the resumed debuggee with targetPid.
// Logs exception context, missing static imports, and null-IAT call targets via Logf().

#include "stdafx.h"

VOID TraceChildDebugEvents(HWND hDlg, HANDLE hProcess, DWORD targetPid, LPCWSTR targetFilePath, PVOID targetRemoteBase = NULL);
