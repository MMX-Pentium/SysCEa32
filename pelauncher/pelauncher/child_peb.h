#pragma once

// Child process inspection helpers for PELauncher's RunPE launcher:
//   - PEB / PEB64 ImageBase probing and patching
//   - child memory-map dumping (VirtualQueryEx walk, State/Protect/Type names)
//   - stub-unmap and base-probe helpers used before allocating the remote image
//
// All addresses are expressed in the 32-bit child address space. Diagnostics
// are emitted through Logf and are only called while the child is suspended.

#include "stdafx.h"
#include "platform.h"
#include "wce_host_platform.h"

// VirtualQueryEx State/Protect/Type formatters shared by the memory-map dump
// and the preferred-base collision check.
LPCWSTR MemStateName(DWORD State);
LPCWSTR MemProtectName(DWORD Protect);
LPCWSTR MemTypeName(DWORD Type);

// [start, start+size) and [otherStart, otherEnd) intersect?
BOOL RangesOverlap(ULONGLONG start, SIZE_T size, ULONGLONG otherStart, ULONGLONG otherEnd);

// Sum the contiguous regions that belong to one mapped image. Sections with
// different protections are reported as separate regions by VirtualQueryEx.
BOOL QueryMappedImageSpan(HANDLE hProcess, ULONG_PTR base, ULONGLONG* spanStart, SIZE_T* spanSize);

// One VirtualQueryEx result, including allocation base and protection modifiers.
BOOL LogMemoryRegion(HWND hDlg, HANDLE hProcess, ULONG_PTR Address, LPCWSTR Label);

// Walk the child address space region by region, printing Base/Size/State/Protect/Type.
VOID LogMemoryMap(HWND hDlg, HANDLE hProcess, ULONG_PTR Start, ULONG_PTR End);

// TRUE when [base, base+size) is entirely MEM_FREE in the child.
bool CheckRemoteRangeFree(HANDLE hProcess, ULONG_PTR base, SIZE_T size);

// NtUnmapViewOfSection the mapped child stub image and log the status.
void UnmapChildStubImage(HWND hDlg, HANDLE hProcess, ULONG_PTR stubImageBase);

struct WceChildPebInfo
{
    ULONG_PTR pebBase = 0;
    void*     pebImageBaseField = NULL;
    ULONG_PTR stubImageBase = 0;
#if !defined(Env64)
    WceProcessArchFacts childArch;
    ULONGLONG peb64ImageBase = 0;
    ULONG_PTR peb64ImageBaseField = 0;
    BOOL      peb64Detected = FALSE;
#endif
};

// Locate the child PEB (kernel answer preferred, initial CONTEXT as fallback),
// read PEB->ImageBaseAddress, and probe the WOW64 PEB64 ImageBaseAddress.
bool InspectChildPeb(
    HWND hDlg,
    HANDLE hProcess,
    const CONTEXT* ctx,
    int attempt,
    WceChildPebInfo& out,
    DWORD& outErr);

// Patch the child's PEB ImageBaseAddress (and PEB64 when detected) to remoteBase.
bool UpdateChildPebImageBase(
    HWND hDlg,
    HANDLE hProcess,
    const WceChildPebInfo& peb,
    void* remoteBase,
    BOOL skipPeb64,
    DWORD& outErr);
