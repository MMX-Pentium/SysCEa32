// phase3_kernel_heap_wcecl.cpp : Phase 3 COREDLL kernel / heap / file /
// registry / debug / PSAPI / audio-mixer exports.
//
// This translation unit provides 47 COREDLL entry points with the WinCE
// calling convention/signature, forwarding to the host Win32 / winmm APIs.
// It is self-contained and intentionally does not touch Exports.def, the
// Makefile or api_status.json.
//
// Section A - Core kernel / sync / version / resource (6 functions).
// Section B - Heap / RemoteHeap / trace allocators (16 functions).  Windows
//   CE 6 runs every process in a single flat 4 GB address space, so the
//   "remote" heap/local helpers are identity operations on the host and map
//   straight through to the host Heap*/Local* APIs.  The process arguments
//   are accepted for ABI compatibility and ignored.
// Section C - File I/O / registry / debug / PSAPI (15 functions).
// Section D - Audio mixer / waveIn error text (10 functions).
//
// Note: stdafx.h redefines WINAPI to __cdecl, which is what COREDLL uses.

#include "stdafx.h"

#include <mmsystem.h>
#include <psapi.h>

// Provided by winbase_wcecl.cpp.  Declared here so GetVersionEx_WCECL can
// forward to the WinCE-compatible version implementation.
extern "C" BOOL WINAPI GetVersionExW_WCECL(LPOSVERSIONINFOW lpVersionInfo);

extern "C" {

// ===========================================================================
// Section A - Core kernel / sync / version / resource (6 functions)
// ===========================================================================

// WinCE argument order is (Target, OldValue, NewValue): the compare value
// precedes the exchange value, unlike the Win32 InterlockedCompareExchange.
LONG WINAPI InterlockedTestExchange_WCECL(LPLONG Target, LONG OldValue, LONG NewValue)
{
    return ::InterlockedCompareExchange(Target, NewValue, OldValue);
}

BOOL WINAPI GetVersionEx_WCECL(LPOSVERSIONINFOW lpVersionInfo)
{
    return GetVersionExW_WCECL(lpVersionInfo);
}

HRSRC WINAPI FindResource_WCECL(HMODULE hModule, LPCWSTR lpName, LPCWSTR lpType)
{
    return ::FindResourceW(hModule, lpName, lpType);
}

HANDLE WINAPI Int_CreateEventW_WCECL(LPSECURITY_ATTRIBUTES lpEA, BOOL bManualReset,
                                     BOOL bInitialState, LPCWSTR lpName)
{
    return ::CreateEventW(lpEA, bManualReset, bInitialState, lpName);
}

BOOL WINAPI Int_CloseHandle_WCECL(HANDLE hObject)
{
    return ::CloseHandle(hObject);
}

// Probes an existing named event without creating it: opens with SYNCHRONIZE
// only, polls the current state and reports whether it is signaled.
BOOL WINAPI IsNamedEventSignaled_WCECL(LPCWSTR pszName, DWORD dwFlags)
{
    (void)dwFlags;

    if (!pszName || !pszName[0])
    {
        ::SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    HANDLE h = ::OpenEventW(SYNCHRONIZE, FALSE, pszName);
    if (!h)
        return FALSE;

    DWORD w = ::WaitForSingleObject(h, 0);
    ::CloseHandle(h);
    return (w == WAIT_OBJECT_0);
}

// ===========================================================================
// Section B - Heap / RemoteHeap / trace allocators (16 functions)
// ===========================================================================

HLOCAL WINAPI RemoteLocalReAlloc_WCECL(HLOCAL hMem, UINT uBytes, UINT uFlags)
{
    return ::LocalReAlloc(hMem, uBytes, uFlags);
}

UINT WINAPI RemoteLocalSize_WCECL(HLOCAL hMem)
{
    return ::LocalSize(hMem);
}

UINT WINAPI LocalSizeInProcess_WCECL(HLOCAL hMem, HANDLE hProc)
{
    (void)hProc; // flat address space: no cross-process heap to target
    return ::LocalSize(hMem);
}

LPVOID WINAPI RemoteHeapAlloc_WCECL(HANDLE hHeap, DWORD dwFlags, DWORD dwBytes)
{
    return ::HeapAlloc(hHeap, dwFlags, dwBytes);
}

LPVOID WINAPI RemoteHeapReAlloc_WCECL(HANDLE hHeap, DWORD dwFlags, LPVOID lpMem, DWORD dwBytes)
{
    return ::HeapReAlloc(hHeap, dwFlags, lpMem, dwBytes);
}

BOOL WINAPI RemoteHeapFree_WCECL(HANDLE hHeap, DWORD dwFlags, LPVOID lpMem)
{
    return ::HeapFree(hHeap, dwFlags, lpMem);
}

DWORD WINAPI RemoteHeapSize_WCECL(HANDLE hHeap, DWORD dwFlags, LPCVOID lpMem)
{
    return (DWORD)::HeapSize(hHeap, dwFlags, lpMem);
}

SIZE_T WINAPI HeapCompact_WCECL(HANDLE hHeap, DWORD dwFlags)
{
    return ::HeapCompact(hHeap, dwFlags);
}

HANDLE WINAPI Int_HeapCreate_WCECL(DWORD flOptions, SIZE_T dwInit, SIZE_T dwMax)
{
    return ::HeapCreate(flOptions, dwInit, dwMax);
}

BOOL WINAPI Int_HeapDestroy_WCECL(HANDLE hHeap)
{
    return ::HeapDestroy(hHeap);
}

// Trace variants accept source location information for leak tracking; the
// host CRTs do not record it, so it is accepted for ABI compatibility.
LPVOID WINAPI HeapAllocTrace_WCECL(HANDLE hHeap, DWORD dwFlags, SIZE_T dwBytes,
                                   DWORD dwLineNum, LPCSTR szFilename)
{
    (void)dwLineNum;
    (void)szFilename;
    return ::HeapAlloc(hHeap, dwFlags, dwBytes);
}

LPVOID WINAPI Int_HeapAlloc_WCECL(HANDLE hHeap, DWORD dwFlags, SIZE_T dwBytes)
{
    return ::HeapAlloc(hHeap, dwFlags, dwBytes);
}

LPVOID WINAPI Int_HeapReAlloc_WCECL(HANDLE hHeap, DWORD dwFlags, LPVOID lpMem, SIZE_T dwBytes)
{
    return ::HeapReAlloc(hHeap, dwFlags, lpMem, dwBytes);
}

SIZE_T WINAPI Int_HeapSize_WCECL(HANDLE hHeap, DWORD dwFlags, LPCVOID lpMem)
{
    return ::HeapSize(hHeap, dwFlags, lpMem);
}

BOOL WINAPI Int_HeapFree_WCECL(HANDLE hHeap, DWORD dwFlags, LPVOID lpMem)
{
    return ::HeapFree(hHeap, dwFlags, lpMem);
}

HLOCAL WINAPI LocalAllocTrace_WCECL(UINT uFlags, SIZE_T uBytes, DWORD dwLineNum, LPCSTR szFilename)
{
    (void)dwLineNum;
    (void)szFilename;
    return ::LocalAlloc(uFlags, uBytes);
}

// ===========================================================================
// Section C - File I/O / registry / debug / PSAPI (15 functions)
// ===========================================================================

// WinCE's *WithSeek helpers read/write at an explicit 64-bit offset.  Win32
// ReadFile/WriteFile perform exactly that when given an OVERLAPPED structure,
// including on handles opened without FILE_FLAG_OVERLAPPED (the I/O is then
// synchronous and the file pointer is left untouched).  A caller-supplied
// OVERLAPPED is reused so its hEvent is preserved; otherwise a zeroed local
// one is used.
BOOL WINAPI ReadFileWithSeek_WCECL(HANDLE hFile, LPVOID lpBuffer,
                                   DWORD nNumberOfBytesToRead,
                                   LPDWORD lpNumberOfBytesRead,
                                   LPOVERLAPPED lpOverlapped,
                                   DWORD dwLowOffset, DWORD dwHighOffset)
{
    OVERLAPPED ovLocal;
    LPOVERLAPPED lpOv = lpOverlapped;

    if (lpOv == NULL)
    {
        ZeroMemory(&ovLocal, sizeof(ovLocal));
        lpOv = &ovLocal;
    }

    lpOv->Offset = dwLowOffset;
    lpOv->OffsetHigh = dwHighOffset;

    return ::ReadFile(hFile, lpBuffer, nNumberOfBytesToRead, lpNumberOfBytesRead, lpOv);
}

BOOL WINAPI WriteFileWithSeek_WCECL(HANDLE hFile, LPCVOID lpBuffer,
                                    DWORD nNumberOfBytesToWrite,
                                    LPDWORD lpNumberOfBytesWritten,
                                    LPOVERLAPPED lpOverlapped,
                                    DWORD dwLowOffset, DWORD dwHighOffset)
{
    OVERLAPPED ovLocal;
    LPOVERLAPPED lpOv = lpOverlapped;

    if (lpOv == NULL)
    {
        ZeroMemory(&ovLocal, sizeof(ovLocal));
        lpOv = &ovLocal;
    }

    lpOv->Offset = dwLowOffset;
    lpOv->OffsetHigh = dwHighOffset;

    return ::WriteFile(hFile, lpBuffer, nNumberOfBytesToWrite, lpNumberOfBytesWritten, lpOv);
}

BOOL WINAPI LockFileEx_WCECL(HANDLE hFile, DWORD dwFlags, DWORD dwReserved,
                             DWORD nLow, DWORD nHigh, LPOVERLAPPED lpOv)
{
    return ::LockFileEx(hFile, dwFlags, dwReserved, nLow, nHigh, lpOv);
}

BOOL WINAPI UnlockFileEx_WCECL(HANDLE hFile, DWORD dwReserved,
                               DWORD nLow, DWORD nHigh, LPOVERLAPPED lpOv)
{
    return ::UnlockFileEx(hFile, dwReserved, nLow, nHigh, lpOv);
}

BOOL WINAPI ReadFileScatter_WCECL(HANDLE hFile, FILE_SEGMENT_ELEMENT aSeg[],
                                  DWORD nBytes, LPDWORD lpRes, LPOVERLAPPED lpOv)
{
    return ::ReadFileScatter(hFile, aSeg, nBytes, lpRes, lpOv);
}

BOOL WINAPI WriteFileGather_WCECL(HANDLE hFile, FILE_SEGMENT_ELEMENT aSeg[],
                                  DWORD nBytes, LPDWORD lpRes, LPOVERLAPPED lpOv)
{
    return ::WriteFileGather(hFile, aSeg, nBytes, lpRes, lpOv);
}

BOOL WINAPI FlushViewOfFileMaybe_WCECL(LPCVOID lpBase, SIZE_T dwBytes)
{
    return ::FlushViewOfFile(lpBase, dwBytes);
}

LONG WINAPI RegSaveKey_WCECL(HKEY hKey, LPCWSTR lpFile, LPSECURITY_ATTRIBUTES lpSA)
{
    return ::RegSaveKeyW(hKey, lpFile, lpSA);
}

BOOL WINAPI WaitForDebugEvent_WCECL(LPDEBUG_EVENT lpDebugEvent, DWORD dwMilliseconds)
{
    return ::WaitForDebugEvent(lpDebugEvent, dwMilliseconds);
}

BOOL WINAPI ContinueDebugEvent_WCECL(DWORD dwProcessId, DWORD dwThreadId,
                                     DWORD dwContinueStatus)
{
    return ::ContinueDebugEvent(dwProcessId, dwThreadId, dwContinueStatus);
}

BOOL WINAPI DebugActiveProcess_WCECL(DWORD dwProcessId)
{
    return ::DebugActiveProcess(dwProcessId);
}

BOOL WINAPI DebugActiveProcessStop_WCECL(DWORD dwProcessId)
{
    return ::DebugActiveProcessStop(dwProcessId);
}

BOOL WINAPI DebugSetProcessKillOnExit_WCECL(BOOL KillOnExit)
{
    return ::DebugSetProcessKillOnExit(KillOnExit);
}

BOOL WINAPI CheckRemoteDebuggerPresent_WCECL(HANDLE hProcess, PBOOL pbDebuggerPresent)
{
    return ::CheckRemoteDebuggerPresent(hProcess, pbDebuggerPresent);
}

BOOL WINAPI GetModuleInformation_WCECL(HANDLE hProcess, HMODULE hModule,
                                       LPMODULEINFO lpmodinfo, DWORD cb)
{
    return ::GetModuleInformation(hProcess, hModule, lpmodinfo, cb);
}

// ===========================================================================
// Section D - Audio mixer / waveIn error text (10 functions)
// ===========================================================================

MMRESULT WINAPI waveInGetErrorText_WCECL(MMRESULT mmrError, LPWSTR pszText, UINT cchText)
{
    return ::waveInGetErrorTextW(mmrError, pszText, cchText);
}

MMRESULT WINAPI mixerGetControlDetails_WCECL(HMIXEROBJ hmxobj,
                                             LPMIXERCONTROLDETAILS pmxcd,
                                             DWORD fdwDetails)
{
    return ::mixerGetControlDetailsW(hmxobj, pmxcd, fdwDetails);
}

MMRESULT WINAPI mixerGetID_WCECL(HMIXEROBJ hmxobj, UINT* puMxId, DWORD fdwId)
{
    return ::mixerGetID(hmxobj, puMxId, fdwId);
}

MMRESULT WINAPI mixerGetDevCaps_WCECL(UINT_PTR uMxId, LPMIXERCAPSW pmxcaps, UINT cbmxcaps)
{
    return ::mixerGetDevCapsW(uMxId, pmxcaps, cbmxcaps);
}

MMRESULT WINAPI mixerGetLineControls_WCECL(HMIXEROBJ hmxobj,
                                           LPMIXERLINECONTROLSW pmxlc,
                                           DWORD fdwControls)
{
    return ::mixerGetLineControlsW(hmxobj, pmxlc, fdwControls);
}

MMRESULT WINAPI mixerGetLineInfo_WCECL(HMIXEROBJ hmxobj, LPMIXERLINEW pmxl, DWORD fdwInfo)
{
    return ::mixerGetLineInfoW(hmxobj, pmxl, fdwInfo);
}

UINT WINAPI mixerGetNumDevs_WCECL(void)
{
    return ::mixerGetNumDevs();
}

DWORD WINAPI mixerMessage_WCECL(HMIXER hmx, UINT uMsg, DWORD_PTR dwParam1, DWORD_PTR dwParam2)
{
    return ::mixerMessage(hmx, uMsg, dwParam1, dwParam2);
}

MMRESULT WINAPI mixerSetControlDetails_WCECL(HMIXEROBJ hmxobj,
                                             LPMIXERCONTROLDETAILS pmxcd,
                                             DWORD fdwDetails)
{
    return ::mixerSetControlDetails(hmxobj, pmxcd, fdwDetails);
}

MMRESULT WINAPI mixerClose_WCECL(HMIXER hmx)
{
    return ::mixerClose(hmx);
}

} // extern "C"
