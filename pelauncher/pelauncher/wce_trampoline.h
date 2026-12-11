#pragma once

// WinCE A32 entry trampoline construction for PELauncher's RunPE launcher.
//
// The WinCE entry point follows the Windows CE signature
//     int WINAPI WinMain(HINSTANCE, HINSTANCE, LPWSTR, int)
// while the ARMNT thread start thunk enters ENTRY_REG directly. The trampoline
// built here lives in one PAGE_EXECUTE_READWRITE page inside the child, supplies
// the four arguments, calls the real entry with BLX (so both A32 with bit0=0
// and Thumb with bit0=1 work), and returns the entry's exit code to the caller
// through r0. It optionally runs the child-side audio session reset
// (issue #54) first.
//
// PrepareWceEntryTrampoline allocates the page, writes the instruction words
// and literal pool, copies FilePathArgs into the command-line slot, flushes the
// instruction cache, and returns the remote trampoline base. On failure the
// reason is logged with Logf and NULL is returned (any remote allocation is
// released).

#include "stdafx.h"

PVOID PrepareWceEntryTrampoline(HWND hDlg, HANDLE hProcess,
    PVOID remoteBase, DWORD entryRVA);
