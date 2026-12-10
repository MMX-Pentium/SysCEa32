#include "stdafx.h"
#include <vector>
#include <string>
#include <limits>
#include <stdio.h>

#include "resource.h"
#include "platform.h"
#include "state.h"
#include "logging.h"
#include "pe_logging.h"
#include "pe_image.h"
#include "debug_trace.h"
#include "wce_staging.h"
#include "util.h"
#include "wce_dll_cache.h"
#include "wce_pe_patcher.h"
#include "wce_host_platform.h"

// Not declared by the MinGW headers, exported by ntdll.
extern "C" NTSTATUS NTAPI NtUnmapViewOfSection(HANDLE ProcessHandle, PVOID BaseAddress);

// Console --quiet runs have no log sink, so skip expensive diagnostics that
// only exist to be printed (e.g. the 32MB VirtualQueryEx address-space scan).
static bool IsLoggingActive(HWND hDlg)
{
    return hDlg != NULL || !QuietMode;
}

static LPCWSTR MemStateName(DWORD State)
{
    switch (State)
    {
    case MEM_COMMIT:  return L"COMMIT";
    case MEM_RESERVE: return L"RESERVE";
    case MEM_FREE:    return L"FREE";
    default:          return L"?";
    }
}

static LPCWSTR MemProtectName(DWORD Protect)
{
    switch (Protect & 0xFF)
    {
    case PAGE_NOACCESS:          return L"NOACCESS";
    case PAGE_READONLY:          return L"READONLY";
    case PAGE_READWRITE:         return L"READWRITE";
    case PAGE_WRITECOPY:         return L"WRITECOPY";
    case PAGE_EXECUTE:           return L"EXECUTE";
    case PAGE_EXECUTE_READ:      return L"EXECUTE_READ";
    case PAGE_EXECUTE_READWRITE: return L"EXECUTE_READWRITE";
    case PAGE_EXECUTE_WRITECOPY: return L"EXECUTE_WRITECOPY";
    default:                     return L"?";
    }
}

static LPCWSTR MemTypeName(DWORD Type)
{
    switch (Type)
    {
    case MEM_IMAGE:   return L"IMAGE";
    case MEM_MAPPED:  return L"MAPPED";
    case MEM_PRIVATE: return L"PRIVATE";
    case 0:           return L"NONE";
    default:          return L"?";
    }
}

// [start, start+size) and [otherStart, otherEnd) intersect?
static BOOL RangesOverlap(ULONGLONG start, SIZE_T size, ULONGLONG otherStart, ULONGLONG otherEnd)
{
    const ULONGLONG end = start + size;
    return start < otherEnd && otherStart < end;
}

// Sum the contiguous regions that belong to one mapped image. Sections with
// different protections are reported as separate regions by VirtualQueryEx.
static BOOL QueryMappedImageSpan(HANDLE hProcess, ULONG_PTR base, ULONGLONG* spanStart, SIZE_T* spanSize)
{
    *spanStart = base;
    *spanSize = 0;

    if (!base)
        return FALSE;

    ULONGLONG end = base;
    ULONG_PTR address = base;

    for (unsigned i = 0; i < 1024; ++i)
    {
        MEMORY_BASIC_INFORMATION mbi;
        SecureZeroMemory(&mbi, sizeof(mbi));

        if (VirtualQueryEx(hProcess, (LPCVOID)address, &mbi, sizeof(mbi)) != sizeof(mbi))
            break;
        if ((ULONG_PTR)mbi.AllocationBase != base)
            break;
        if (mbi.State == MEM_FREE)
            break;

        const ULONGLONG regionEnd = (ULONGLONG)(ULONG_PTR)mbi.BaseAddress + mbi.RegionSize;
        if (regionEnd <= end)
            break;

        end = regionEnd;

        const ULONG_PTR next = (ULONG_PTR)end;
        if ((ULONGLONG)next != end)
            break;
        address = next;
    }

    *spanSize = (SIZE_T)(end - base);
    return end > base;
}

// One VirtualQueryEx result, including allocation base and protection modifiers.
static BOOL LogMemoryRegion(HWND hDlg, HANDLE hProcess, ULONG_PTR Address, LPCWSTR Label)
{
    MEMORY_BASIC_INFORMATION mbi;
    SecureZeroMemory(&mbi, sizeof(mbi));

    if (VirtualQueryEx(hProcess, (LPCVOID)Address, &mbi, sizeof(mbi)) != sizeof(mbi))
    {
        Logf(hDlg, L"  %s 0x%08X: VirtualQueryEx failed: %u", Label, (unsigned)Address, GetLastError());
        return FALSE;
    }

    Logf(hDlg, L"  %s 0x%08X: Base=0x%08X Size=0x%08X State=0x%04X(%-7s) Protect=0x%02X(%-16s) Type=0x%08X(%s) AllocBase=0x%08X",
        Label, (unsigned)Address,
        (unsigned)(ULONG_PTR)mbi.BaseAddress, (unsigned)mbi.RegionSize,
        (unsigned)mbi.State, MemStateName(mbi.State),
        (unsigned)(mbi.Protect & 0xFF), MemProtectName(mbi.Protect),
        (unsigned)mbi.Type, MemTypeName(mbi.Type),
        (unsigned)(ULONG_PTR)mbi.AllocationBase);
    return TRUE;
}

// Walk the child address space region by region, printing Base/Size/State/Protect/Type.
static VOID LogMemoryMap(HWND hDlg, HANDLE hProcess, ULONG_PTR Start, ULONG_PTR End)
{
    Logf(hDlg, L"Child memory map 0x%08X-0x%08X:", (unsigned)Start, (unsigned)End);

    ULONG_PTR Address = Start;
    while (Address < End)
    {
        MEMORY_BASIC_INFORMATION mbi;
        SecureZeroMemory(&mbi, sizeof(mbi));

        if (VirtualQueryEx(hProcess, (LPCVOID)Address, &mbi, sizeof(mbi)) != sizeof(mbi))
        {
            Logf(hDlg, L"  VirtualQueryEx(0x%08X) failed: %u", (unsigned)Address, GetLastError());
            return;
        }

        Logf(hDlg, L"  Base=0x%08X Size=0x%08X State=0x%04X(%-7s) Protect=0x%02X(%-16s) Type=0x%08X(%s)",
            (unsigned)(ULONG_PTR)mbi.BaseAddress, (unsigned)mbi.RegionSize,
            (unsigned)mbi.State, MemStateName(mbi.State),
            (unsigned)(mbi.Protect & 0xFF), MemProtectName(mbi.Protect),
            (unsigned)mbi.Type, MemTypeName(mbi.Type));

        ULONG_PTR Next = (ULONG_PTR)mbi.BaseAddress + mbi.RegionSize;
        if (Next <= Address)
            break;
        Address = Next;
    }
}

#define WCE_TRAMPOLINE_PAGE_SIZE  4096
#define WCE_TRAMPOLINE_ARG_OFFSET 0x100
// String slots inside the extended trampoline page, before the argument area.
#define WCE_TRAMPOLINE_DLL_NAME_OFFSET  0x88  // UTF-16 "COREDLL.dll" (24 bytes)
#define WCE_TRAMPOLINE_PROC_NAME_OFFSET 0xA0  // ANSI "WceclInitAudioSession" (22 bytes)

// Build the WinCE entry trampoline in the child. The WinCE entry point follows
// the Windows CE signature
//     int WINAPI WinMain(HINSTANCE, HINSTANCE, LPWSTR, int)
// while the ARMNT thread start thunk enters ENTRY_REG directly. The trampoline
// supplies the four arguments, calls the real entry with BLX (so both A32 with
// bit0=0 and Thumb with bit0=1 work), and returns the entry's exit code to the
// caller through r0.
//
// Before the entry runs, the extended trampoline also resets the process audio
// session (issue #54): inside the child it calls
// kernel32!LoadLibraryW(L"COREDLL.dll"), resolves the COREDLL-internal export
// "WceclInitAudioSession" with kernel32!GetProcAddress, and calls it with no
// arguments. The kernel32 addresses are taken from the parent's kernel32,
// which is mapped at the same base in the child, and GetProcAddress returns
// the target address with the correct ARM/Thumb interworking bit, so a plain
// BLX reaches it. Going through LoadLibraryW (rather than calling into the
// stub image or a pre-resolved COREDLL address) means COREDLL is loaded and
// initialized by the host loader in the child before the init function runs.
// If LoadLibraryW/GetProcAddress cannot be resolved in the parent, the legacy
// trampoline without the audio-init prologue is emitted instead; if the DLL
// or the export is missing in the child, the prologue branches skip the call
// and fall through to the normal entry sequence.
//
// The instruction words below were verified with:
//   clang -target armv7-none-eabi -c trampoline.s
//   llvm-objdump -d trampoline.o
// Legacy trampoline: 12 words; the literal words at +0x30 hold:
//   +0x30 hInstance   = remoteBase
//   +0x34 lpCmdLine   = trampBase + 0x100
//   +0x38 realEntry   = remoteBase + entryRVA (bit0 preserved)
//   +0x3C ExitProcess = parent kernel32 address
// Extended trampoline: 26 words; the literal words at +0x68 hold:
//   +0x68 LoadLibraryW  = parent kernel32 address
//   +0x6C GetProcAddress = parent kernel32 address
//   +0x70 lpDllName     = trampBase + WCE_TRAMPOLINE_DLL_NAME_OFFSET
//   +0x74 lpProcName    = trampBase + WCE_TRAMPOLINE_PROC_NAME_OFFSET
//   +0x78 hInstance     = remoteBase
//   +0x7C lpCmdLine     = trampBase + 0x100
//   +0x80 realEntry     = remoteBase + entryRVA (bit0 preserved)
//   +0x84 ExitProcess   = parent kernel32 address
static PVOID PrepareWceEntryTrampoline(HWND hDlg, HANDLE hProcess,
    PVOID remoteBase, DWORD entryRVA)
{
    PVOID const trampBase = VirtualAllocEx(hProcess, NULL, WCE_TRAMPOLINE_PAGE_SIZE,
        MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!trampBase)
    {
        Logf(hDlg, L"WinCE PE trampoline: VirtualAllocEx(0x%X) failed: %u",
            WCE_TRAMPOLINE_PAGE_SIZE, GetLastError());
        return NULL;
    }

    const DWORD_PTR tramp = (DWORD_PTR)trampBase;
    const DWORD_PTR realEntry = (DWORD_PTR)remoteBase + entryRVA;
    HMODULE hKernel32 = GetModuleHandleW(L"kernel32.dll");
    FARPROC pExitProcess = GetProcAddress(hKernel32, "ExitProcess");
    FARPROC pLoadLibraryW = GetProcAddress(hKernel32, "LoadLibraryW");
    FARPROC pGetProcAddress = GetProcAddress(hKernel32, "GetProcAddress");
    const bool audioInit = pLoadLibraryW != NULL && pGetProcAddress != NULL;
    if (!audioInit)
    {
        Logf(hDlg, L"WinCE PE trampoline: LoadLibraryW=0x%p GetProcAddress=0x%p; audio session init unavailable, using legacy trampoline",
            (void*)pLoadLibraryW, (void*)pGetProcAddress);
    }

    // Legacy sequence: supply the WinMain arguments and call the real entry.
    static const DWORD trampolineCodeLegacy[] =
    {
        0xE92D4010u, // push  {r4, lr}         (SP stays 8-byte aligned)
        0xE59F0024u, // ldr   r0, [pc, #0x24]  -> +0x30 (hInstance)
        0xE3A01000u, // mov   r1, #0           (hPrevInstance = NULL)
        0xE59F2020u, // ldr   r2, [pc, #0x20]  -> +0x34 (lpCmdLine)
        0xE3A03001u, // mov   r3, #1           (nCmdShow = SW_SHOWNORMAL)
        0xE59F401Cu, // ldr   r4, [pc, #0x1C]  -> +0x38 (real entry)
        0xE12FFF34u, // blx   r4               (A32 or Thumb, bit0 decides)
        0xE59F4018u, // ldr   r4, [pc, #0x18]  -> +0x3C (kernel32!ExitProcess)
        0xE3540000u, // cmp   r4, #0
        0x112FFF34u, // blxne r4               (ExitProcess(r0) terminates background threads)
        0xE8BD4010u, // pop   {r4, lr}
        0xE12FFF1Eu, // bx    lr               (fallback return to BaseThreadInitThunk)
    };

    // Extended sequence: resolve and call COREDLL!WceclInitAudioSession inside
    // the child first (each failure branches forward to +0x3C), then run the
    // same argument setup and entry call as the legacy sequence. Only r4 is
    // kept across the calls; it is callee-saved, and push {r4, lr} preserves
    // the 8-byte stack alignment the legacy sequence relies on.
    static const DWORD trampolineCode[] =
    {
        0xE92D4010u, // push  {r4, lr}         (SP stays 8-byte aligned)
        0xE59F405Cu, // ldr   r4, [pc, #0x5C]  -> +0x68 (kernel32!LoadLibraryW)
        0xE3540000u, // cmp   r4, #0
        0x0A00000Au, // beq   +0x3C            (no LoadLibraryW: skip audio init)
        0xE59F0058u, // ldr   r0, [pc, #0x58]  -> +0x70 (address of L"COREDLL.dll")
        0xE12FFF34u, // blx   r4               (LoadLibraryW -> r0 = HMODULE)
        0xE3500000u, // cmp   r0, #0
        0x0A000006u, // beq   +0x3C            (DLL not loaded: skip audio init)
        0xE59F104Cu, // ldr   r1, [pc, #0x4C]  -> +0x74 (address of "WceclInitAudioSession")
        0xE59F4040u, // ldr   r4, [pc, #0x40]  -> +0x6C (kernel32!GetProcAddress)
        0xE12FFF34u, // blx   r4               (GetProcAddress(HMODULE, name) -> r0)
        0xE3500000u, // cmp   r0, #0
        0x0A000001u, // beq   +0x3C            (export missing: skip audio init)
        0xE1A04000u, // mov   r4, r0
        0xE12FFF34u, // blx   r4               (WceclInitAudioSession())
        0xE59F0034u, // ldr   r0, [pc, #0x34]  -> +0x78 (hInstance)
        0xE3A01000u, // mov   r1, #0           (hPrevInstance = NULL)
        0xE59F2030u, // ldr   r2, [pc, #0x30]  -> +0x7C (lpCmdLine)
        0xE3A03001u, // mov   r3, #1           (nCmdShow = SW_SHOWNORMAL)
        0xE59F402Cu, // ldr   r4, [pc, #0x2C]  -> +0x80 (real entry)
        0xE12FFF34u, // blx   r4               (A32 or Thumb, bit0 decides)
        0xE59F4028u, // ldr   r4, [pc, #0x28]  -> +0x84 (kernel32!ExitProcess)
        0xE3540000u, // cmp   r4, #0
        0x112FFF34u, // blxne r4               (ExitProcess(r0) terminates background threads)
        0xE8BD4010u, // pop   {r4, lr}
        0xE12FFF1Eu, // bx    lr               (fallback return to BaseThreadInitThunk)
    };

    BYTE page[WCE_TRAMPOLINE_PAGE_SIZE];
    SecureZeroMemory(page, sizeof(page));
    if (audioInit)
    {
        memcpy(page, trampolineCode, sizeof(trampolineCode));

        WriteU32LE(page + 0x68, (DWORD)(ULONG_PTR)pLoadLibraryW);
        WriteU32LE(page + 0x6C, (DWORD)(ULONG_PTR)pGetProcAddress);
        WriteU32LE(page + 0x70, (DWORD)(tramp + WCE_TRAMPOLINE_DLL_NAME_OFFSET));
        WriteU32LE(page + 0x74, (DWORD)(tramp + WCE_TRAMPOLINE_PROC_NAME_OFFSET));
        WriteU32LE(page + 0x78, (DWORD)(DWORD_PTR)remoteBase);
        WriteU32LE(page + 0x7C, (DWORD)(tramp + WCE_TRAMPOLINE_ARG_OFFSET));
        WriteU32LE(page + 0x80, (DWORD)realEntry);
        WriteU32LE(page + 0x84, (DWORD)(ULONG_PTR)pExitProcess);

        static const WCHAR coredllName[] = L"COREDLL.dll";
        memcpy(page + WCE_TRAMPOLINE_DLL_NAME_OFFSET, coredllName, sizeof(coredllName));
        static const char audioInitProcName[] = "WceclInitAudioSession";
        memcpy(page + WCE_TRAMPOLINE_PROC_NAME_OFFSET, audioInitProcName, sizeof(audioInitProcName));
    }
    else
    {
        memcpy(page, trampolineCodeLegacy, sizeof(trampolineCodeLegacy));

        WriteU32LE(page + 0x30, (DWORD)(DWORD_PTR)remoteBase);
        WriteU32LE(page + 0x34, (DWORD)(tramp + WCE_TRAMPOLINE_ARG_OFFSET));
        WriteU32LE(page + 0x38, (DWORD)realEntry);
        WriteU32LE(page + 0x3C, (DWORD)(ULONG_PTR)pExitProcess);
    }

    WCHAR args[1024] = { 0 };
    if (FilePathArgs[0])
    {
        wcsncpy(args, FilePathArgs, _countof(args) - 1);
        args[_countof(args) - 1] = 0;
    }
    memcpy(page + WCE_TRAMPOLINE_ARG_OFFSET, args, sizeof(args));

    SIZE_T written = 0;
    if (!WriteProcessMemory(hProcess, trampBase, page, sizeof(page), &written) ||
        written != sizeof(page))
    {
        Logf(hDlg, L"WinCE PE trampoline: WriteProcessMemory(0x%p) failed: %u (written=%llu)",
            trampBase, GetLastError(), (unsigned long long)written);
        VirtualFreeEx(hProcess, trampBase, 0, MEM_RELEASE);
        return NULL;
    }

    if (!FlushInstructionCache(hProcess, trampBase, WCE_TRAMPOLINE_PAGE_SIZE))
    {
        Logf(hDlg, L"WinCE PE trampoline: FlushInstructionCache(0x%p) failed: %u",
            trampBase, GetLastError());
        VirtualFreeEx(hProcess, trampBase, 0, MEM_RELEASE);
        return NULL;
    }

    Logf(hDlg, L"WinCE PE trampoline: base=0x%p size=0x%X PAGE_EXECUTE_READWRITE",
        trampBase, WCE_TRAMPOLINE_PAGE_SIZE);
    Logf(hDlg, L"WinCE PE trampoline: hInstance=0x%p lpCmdLine=0x%p (base+0x%X) nCmdShow=1 realEntry=0x%p (bit0=%u, RVA=0x%X)",
        remoteBase, (void*)(tramp + WCE_TRAMPOLINE_ARG_OFFSET), WCE_TRAMPOLINE_ARG_OFFSET,
        (void*)realEntry, (unsigned)(realEntry & 1u), (unsigned)entryRVA);
    if (audioInit)
    {
        Logf(hDlg, L"WinCE PE trampoline: audio session init in child via LoadLibraryW=0x%p GetProcAddress=0x%p (%hs!%hs)",
            (void*)pLoadLibraryW, (void*)pGetProcAddress, "COREDLL.dll", "WceclInitAudioSession");
    }
    Logf(hDlg, L"WinCE PE trampoline: code=%s; FlushInstructionCache OK",
        audioInit
            ? L"push {r4,lr}; ldr r4,LoadLibraryW; cmp r4,#0; beq entry; ldr r0,COREDLL.dll; blx r4 (LoadLibraryW); cmp r0,#0; beq entry; ldr r1,WceclInitAudioSession; ldr r4,GetProcAddress; blx r4 (GetProcAddress); cmp r0,#0; beq entry; mov r4,r0; blx r4 (WceclInitAudioSession); ldr r0,lit; mov r1,#0; ldr r2,lit; mov r3,#1; ldr r4,lit; blx r4; ldr r4,ExitProcess; cmp r4,#0; blxne r4; pop {r4,lr}; bx lr"
            : L"push {r4,lr}; ldr r0,lit; mov r1,#0; ldr r2,lit; mov r3,#1; ldr r4,lit; blx r4; pop {r4,lr}; bx lr");

    return trampBase;
}

static bool CheckRemoteRangeFree(HANDLE hProcess, ULONG_PTR base, SIZE_T size)
{
    if (!hProcess || !size)
        return false;
    ULONG_PTR addr = base;
    const ULONGLONG end = (ULONGLONG)base + size;
    for (unsigned step = 0; step < 512 && (ULONGLONG)addr < end; ++step)
    {
        MEMORY_BASIC_INFORMATION mbi = {};
        if (VirtualQueryEx(hProcess, (LPCVOID)addr, &mbi, sizeof(mbi)) != sizeof(mbi))
            return false;
        if (mbi.State != MEM_FREE)
            return false;
        const ULONGLONG regionEnd = (ULONGLONG)(ULONG_PTR)mbi.BaseAddress + mbi.RegionSize;
        if (regionEnd <= (ULONGLONG)addr)
            return false;
        if (regionEnd >= end)
            return true;
        addr = (ULONG_PTR)regionEnd;
    }
    return false;
}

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

static bool InspectChildPeb(
    HWND hDlg,
    HANDLE hProcess,
    const CONTEXT* ctx,
    int attempt,
    WceChildPebInfo& out,
    DWORD& outErr)
{
    out = WceChildPebInfo{};
    outErr = ERROR_SUCCESS;

    // The register pointing at the PEB is not guaranteed to be valid on every
    // platform (SysArm32 in particular), so ask the kernel and prefer its answer.
    PROCESS_BASIC_INFORMATION pbi;
    ULONG pbiLength = 0;
    SecureZeroMemory(&pbi, sizeof(pbi));

    NTSTATUS pbiStatus = NtQueryInformationProcess(
        hProcess,
        ProcessBasicInformation,
        &pbi,
        sizeof(pbi),
        &pbiLength);

    out.pebBase = (ULONG_PTR)pbi.PebBaseAddress;
    ULONG_PTR ctxPeb = (ULONG_PTR)ctx->PEB_PTR_REG;

    if (attempt == 1)
    {
        if (pbiStatus >= 0)
            Logf(hDlg, L"NtQueryInformationProcess(ProcessBasicInformation): status=0x%08X PEB=0x%08X len=%u",
                (unsigned)pbiStatus, (unsigned)out.pebBase, (unsigned)pbiLength);
        else
            Logf(hDlg, L"NtQueryInformationProcess(ProcessBasicInformation) failed: status=0x%08X",
                (unsigned)pbiStatus);

        Logf(hDlg, L"PEB check: ctx->PEB_PTR_REG=0x%08X PebBaseAddress=0x%08X %s",
            (unsigned)ctxPeb, (unsigned)out.pebBase,
            (pbiStatus >= 0 && out.pebBase == ctxPeb) ? L"(match)" : L"(mismatch)");
    }

    if (pbiStatus < 0 || out.pebBase == 0)
        out.pebBase = ctxPeb;

    if (!out.pebBase)
    {
        Logf(hDlg, L"PEB address is null; cannot continue");
        outErr = ERROR_BAD_ENVIRONMENT;
        return false;
    }

    out.pebImageBaseField = (void*)(out.pebBase + PEB_IMAGEBASE_OFF);
    SIZE_T pebRead = 0;
    if (!ReadProcessMemory(hProcess, out.pebImageBaseField, &out.stubImageBase, sizeof(out.stubImageBase), &pebRead) ||
        pebRead != sizeof(out.stubImageBase))
    {
        outErr = GetLastError();
        if (!outErr) outErr = ERROR_PARTIAL_COPY;
        Logf(hDlg, L"ReadProcessMemory(PEB ImageBaseAddress 0x%p) failed: err=%u read=%llu/%llu",
            out.pebImageBaseField, (unsigned)outErr,
            (unsigned long long)pebRead, (unsigned long long)sizeof(out.stubImageBase));
        return false;
    }
    if (attempt == 1)
        Logf(hDlg, L"Stub ImageBaseAddress (PEB+0x%X)=0x%p", PEB_IMAGEBASE_OFF, (void*)out.stubImageBase);

#if !defined(Env64)
#if defined(EnvARM)
    constexpr bool kStubIsArmnt = true;
#else
    constexpr bool kStubIsArmnt = false;
#endif
    // Physical PEB64 eligibility depends strictly on the child's real architecture
    // (IsWow64Process2 -> GetNativeSystemInfo + IsWow64Process), never on host
    // profile/quirk overrides.
    out.childArch = WceProbeProcessArch(hProcess, kStubIsArmnt);
    const int childWow64Log = out.childArch.isWow64Known ? (out.childArch.isWow64 ? 1 : 0) : -1;
    if (!out.childArch.ShouldProbePeb64())
    {
        // Confirmed native non-WOW64 process (e.g. Windows RT 8.x, Win10 Mobile/IoT): no PEB64 exists.
        if (attempt == 1)
            Logf(hDlg, L"PEB64 check: child arch=%hs (pm=0x%04X nm=0x%04X wow64=%d) has no WOW64 PEB64; PEB64 update not required",
                WceProcessArchStateName(out.childArch.state),
                (unsigned)out.childArch.processMachine,
                (unsigned)out.childArch.nativeMachine,
                childWow64Log);
    }
    else if (out.pebBase >= 0x1000)
    {
        out.peb64ImageBaseField = out.pebBase - 0x1000 + 0x10;
        SIZE_T peb64Read = 0;
        if (ReadProcessMemory(hProcess, (LPCVOID)out.peb64ImageBaseField,
                &out.peb64ImageBase, sizeof(out.peb64ImageBase), &peb64Read) &&
            peb64Read == sizeof(out.peb64ImageBase))
        {
            if (attempt == 1)
            {
                Logf(hDlg, L"PEB64 ImageBaseAddress (0x%08X = PEB32-0x1000+0x10)=0x%llX (stub=0x%llX, arch=%hs pm=0x%04X nm=0x%04X wow64=%d)",
                    (unsigned)out.peb64ImageBaseField,
                    (unsigned long long)out.peb64ImageBase,
                    (unsigned long long)out.stubImageBase,
                    WceProcessArchStateName(out.childArch.state),
                    (unsigned)out.childArch.processMachine,
                    (unsigned)out.childArch.nativeMachine,
                    childWow64Log);
            }
            if (out.stubImageBase && out.peb64ImageBase == (ULONGLONG)out.stubImageBase)
            {
                out.peb64Detected = TRUE;
                if (attempt == 1)
                    Logf(hDlg, L"PEB64 detected: ImageBaseAddress matches the stub image");
            }
        }
        else if (attempt == 1)
        {
            Logf(hDlg, L"PEB64 probe (0x%08X) unreadable: err=%u read=%llu (arch=%hs pm=0x%04X nm=0x%04X wow64=%d)",
                (unsigned)out.peb64ImageBaseField, (unsigned)GetLastError(),
                (unsigned long long)peb64Read,
                WceProcessArchStateName(out.childArch.state),
                (unsigned)out.childArch.processMachine,
                (unsigned)out.childArch.nativeMachine,
                childWow64Log);
        }
    }
#endif
    return true;
}

static bool UpdateChildPebImageBase(
    HWND hDlg,
    HANDLE hProcess,
    const WceChildPebInfo& peb,
    void* remoteBase,
    BOOL skipPeb64,
    DWORD& outErr)
{
    outErr = ERROR_SUCCESS;
    PVOID newBase = remoteBase;
    SIZE_T written = 0;
    if (!WriteProcessMemory(hProcess, peb.pebImageBaseField, &newBase, sizeof(newBase), &written) ||
        written != sizeof(newBase))
    {
        outErr = GetLastError();
        if (!outErr) outErr = ERROR_PARTIAL_COPY;
        Logf(hDlg, L"Write PEB ImageBase failed: err=%u written=%llu/%llu",
            (unsigned)outErr, (unsigned long long)written, (unsigned long long)sizeof(newBase));
        return false;
    }
    Logf(hDlg, L"PEB ImageBaseAddress updated: 0x%p -> 0x%p",
        (void*)peb.stubImageBase, remoteBase);

#if !defined(Env64)
    switch (WceDecidePeb64Action(peb.childArch, peb.peb64Detected != FALSE, skipPeb64 != FALSE))
    {
    case WcePeb64Action::NotApplicable:
        Logf(hDlg, L"PEB64 not applicable for child arch=%hs (pm=0x%04X nm=0x%04X); only PEB32 ImageBaseAddress was updated",
            WceProcessArchStateName(peb.childArch.state),
            (unsigned)peb.childArch.processMachine,
            (unsigned)peb.childArch.nativeMachine);
        return true;

    case WcePeb64Action::SkipRequested:
        Logf(hDlg, L"PEB64 ImageBaseAddress update skipped by --skip-peb64 (still 0x%llX)",
            (unsigned long long)peb.peb64ImageBase);
        return true;

    case WcePeb64Action::Update:
    {
        ULONGLONG newPeb64Base = (ULONGLONG)(ULONG_PTR)remoteBase;
        SIZE_T peb64Written = 0;
        if (!WriteProcessMemory(hProcess, (LPVOID)peb.peb64ImageBaseField,
                &newPeb64Base, sizeof(newPeb64Base), &peb64Written) ||
            peb64Written != sizeof(newPeb64Base))
        {
            outErr = GetLastError();
            if (!outErr) outErr = ERROR_PARTIAL_COPY;
            Logf(hDlg, L"WriteProcessMemory(PEB64 ImageBaseAddress 0x%08X) failed: err=%u written=%llu/%llu",
                (unsigned)peb.peb64ImageBaseField, (unsigned)outErr,
                (unsigned long long)peb64Written, (unsigned long long)sizeof(newPeb64Base));
            return false;
        }
        Logf(hDlg, L"PEB64 ImageBaseAddress updated: 0x%llX -> 0x%llX",
            (unsigned long long)peb.peb64ImageBase, (unsigned long long)newPeb64Base);
        return true;
    }

    case WcePeb64Action::WarnMissing:
        Logf(hDlg, L"WARNING: WOW64 child process detected (arch=%hs pm=0x%04X nm=0x%04X), but PEB64 ImageBaseAddress was not found at PEB32-0x1000+0x10; continuing with PEB32 only",
            WceProcessArchStateName(peb.childArch.state),
            (unsigned)peb.childArch.processMachine,
            (unsigned)peb.childArch.nativeMachine);
        return true;

    case WcePeb64Action::NotDetected:
    default:
        Logf(hDlg, L"PEB64 not detected; only PEB32 ImageBaseAddress was updated");
        return true;
    }
#else
    (void)skipPeb64;
#endif
    return true;
}

// RAII guard for suspended child process, debug attachment, CONTEXT buffer,
// and temporary fallback DLL cache cleanup on abort or exit.
struct ScopedChildLaunch
{
    PROCESS_INFORMATION pi = {};
    bool debugAttached = false;
    CONTEXT* ctx = nullptr;
    std::wstring tempCacheDir;

    void AttachProcess(const PROCESS_INFORMATION& info, bool dbgAttached)
    {
        pi = info;
        debugAttached = dbgAttached;
    }

    void CloseHandlesAndCtx()
    {
        if (ctx)
        {
            VirtualFree(ctx, 0, MEM_RELEASE);
            ctx = nullptr;
        }
        if (pi.hThread && pi.hThread != INVALID_HANDLE_VALUE)
        {
            CloseHandle(pi.hThread);
            pi.hThread = nullptr;
        }
        if (pi.hProcess && pi.hProcess != INVALID_HANDLE_VALUE)
        {
            CloseHandle(pi.hProcess);
            pi.hProcess = nullptr;
        }
        pi.dwProcessId = 0;
        pi.dwThreadId = 0;
        debugAttached = false;
    }

    void ResetForRetry()
    {
        if (debugAttached && pi.dwProcessId != 0)
            DebugActiveProcessStop(pi.dwProcessId);
        if (pi.hThread && pi.hThread != INVALID_HANDLE_VALUE)
        {
            CloseHandle(pi.hThread);
            pi.hThread = nullptr;
        }
        if (pi.hProcess && pi.hProcess != INVALID_HANDLE_VALUE)
        {
            TerminateProcess(pi.hProcess, 1);
            WaitForSingleObject(pi.hProcess, 2000);
            CloseHandle(pi.hProcess);
            pi.hProcess = nullptr;
        }
        pi.dwProcessId = 0;
        pi.dwThreadId = 0;
        debugAttached = false;
    }

    int Abort(DWORD err = 0)
    {
        DWORD result = err ? err : GetLastError();
        if (IsDebuggerPresent()) DebugBreak();
        ResetForRetry();
        if (ctx)
        {
            VirtualFree(ctx, 0, MEM_RELEASE);
            ctx = nullptr;
        }
        if (!tempCacheDir.empty())
        {
            CleanupTempDirBestEffort(tempCacheDir);
            tempCacheDir.clear();
        }
        return result ? (int)result : -1;
    }

    void CompleteSuccess(bool cleanupTempDir)
    {
        CloseHandlesAndCtx();
        if (cleanupTempDir && !tempCacheDir.empty())
            CleanupTempDirBestEffort(tempCacheDir);
        tempCacheDir.clear();
    }

    ~ScopedChildLaunch()
    {
        if (pi.hProcess || pi.hThread || ctx)
        {
            ResetForRetry();
            if (ctx)
            {
                VirtualFree(ctx, 0, MEM_RELEASE);
                ctx = nullptr;
            }
            if (!tempCacheDir.empty())
                CleanupTempDirBestEffort(tempCacheDir);
        }
    }
};

int RunPortableExecutable(HWND hDlg)
{
#ifndef IgnoreMainCode
    LastChildExitCode = 0;
    WCHAR LogBuf[512] = { };
    WCHAR SizeBuf[128] = { };
    TCHAR FilePath[MAX_PATH] = { };

    if (!GetFullPathName(FilePathSafe, MAX_PATH, FilePath, NULL))
    {
        DWORD err = GetLastError();
        Logf(hDlg, L"GetFullPathName failed: %u", err);
        return err;
    }

    Logf(hDlg, L"Target: %s", FilePath);

    // Load file
    HANDLE hFile = CreateFile(
        FilePath,
        GENERIC_READ,
        FILE_SHARE_READ,
        NULL,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        NULL);

    if (hFile == INVALID_HANDLE_VALUE)
    {
        DWORD err = GetLastError();
        Logf(hDlg, L"CreateFile failed: %u", err);
        return err;
    }

    LARGE_INTEGER fileSizeLi = {};
    if (!GetFileSizeEx(hFile, &fileSizeLi))
    {
        DWORD err = GetLastError();
        CloseHandle(hFile);
        Logf(hDlg, L"GetFileSizeEx failed: %u", err);
        return err;
    }

    if (fileSizeLi.QuadPart <= 0 || (unsigned long long)fileSizeLi.QuadPart > (std::numeric_limits<SIZE_T>::max)())
    {
        CloseHandle(hFile);
        Logf(hDlg, L"File size invalid or too large");
        return ERROR_FILE_INVALID;
    }

    const SIZE_T fLen = (SIZE_T)fileSizeLi.QuadPart;
    DWORD fRead = 0;
    std::vector<char> binary;
    try { binary.resize(fLen); }
    catch (...) { CloseHandle(hFile); return ERROR_NOT_ENOUGH_MEMORY; }

    StrFormatByteSizeW(hDlg, fLen, SizeBuf, 128);
    swprintf_s(LogBuf, 512, L"Reading %s...", SizeBuf);
    SetStatus(hDlg, LogBuf);

    if (!ReadFile(hFile, binary.data(), (DWORD)fLen, &fRead, NULL) || fRead != (DWORD)fLen)
    {
        DWORD err = GetLastError();
        CloseHandle(hFile);
        Logf(hDlg, L"ReadFile failed or short read: %u (read=%u expected=%u)", err, fRead, (DWORD)fLen);
        return err ? err : ERROR_READ_FAULT;
    }

    CloseHandle(hFile);

    SetStatus(hDlg, L"Working with headers...");
    if (fLen >= sizeof(IMAGE_DOS_HEADER))
    {
        const IMAGE_DOS_HEADER* const dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(binary.data());
        if (dos->e_magic == IMAGE_DOS_SIGNATURE)
            LogDosHeader(hDlg, dos);
    }

    PeLogFn peLog = [hDlg](const wchar_t* msg) { SetStatus(hDlg, msg); };
    LoadedPeImage peImg;
    int parseErr = 0;
#if defined(EnvARM)
    const bool enforceArmOnly = true;
#else
    const bool enforceArmOnly = false;
#endif
    if (!ParseAndFlattenPeImage(reinterpret_cast<const BYTE*>(binary.data()), fLen,
            enforceArmOnly, peImg, peLog, parseErr))
    {
        return parseErr;
    }

    const BYTE* const origNtBase = reinterpret_cast<const BYTE*>(binary.data()) + peImg.e_lfanew;
    const IMAGE_SECTION_HEADER* origFirstSection = nullptr;
    if (peImg.is64)
    {
        const auto* nt64 = reinterpret_cast<const IMAGE_NT_HEADERS64*>(origNtBase);
        LogFileHeader(hDlg, &nt64->FileHeader);
        LogOptionalHeader64(hDlg, &nt64->OptionalHeader);
        origFirstSection = IMAGE_FIRST_SECTION(nt64);
    }
    else
    {
        const auto* nt32 = reinterpret_cast<const IMAGE_NT_HEADERS32*>(origNtBase);
        LogFileHeader(hDlg, &nt32->FileHeader);
        LogOptionalHeader32(hDlg, &nt32->OptionalHeader);
        origFirstSection = IMAGE_FIRST_SECTION(nt32);
    }
    LogSections(hDlg, const_cast<PIMAGE_SECTION_HEADER>(origFirstSection), peImg.numberOfSections);

    const bool is64 = peImg.is64;
    const DWORD entryRVA = peImg.entryRVA;
    const SIZE_T sizeOfImage = peImg.sizeOfImage;
    const SIZE_T sizeOfHeaders = peImg.sizeOfHeaders;
    const PVOID preferredBase = reinterpret_cast<PVOID>(static_cast<ULONG_PTR>(peImg.preferredBase));
    const WORD numberOfSections = peImg.numberOfSections;
    const BOOL relocsStripped = peImg.relocsStripped;
    const BOOL canRelocate = peImg.canRelocate;
    const DWORD baseRelocRva = peImg.baseRelocRva;
    const DWORD baseRelocSize = peImg.baseRelocSize;
    std::vector<BYTE>& image = peImg.image;
    const PIMAGE_SECTION_HEADER firstSection = const_cast<PIMAGE_SECTION_HEADER>(origFirstSection);

    // Detect Windows CE ARM/THUMB PE32 from the original headers and patch the
    // local image copy only (localImage == image). The child receives these
    // bytes through WriteProcessMemory; the file on disk is never modified.
    BOOL wcePeImage = FALSE;
    std::wstring wceDllCacheDir;
    std::wstring wceDllCacheRoot;
    bool wceCacheIsTempFallback = false;
    std::wstring launchStubPath(StubPath);
    std::vector<WCHAR> childEnvBlock;
    if (!is64)
    {
        auto localNt = reinterpret_cast<IMAGE_NT_HEADERS32*>(image.data() + peImg.e_lfanew);
        wcePeImage = PatchWcePe32Image(localNt, image.data(), sizeOfImage, peLog);

        if (wcePeImage)
        {
            std::wstring targetFull(FilePath);
            std::wstring targetDir = WceCacheDirNameOf(targetFull);
            std::wstring stubDir = WceCacheDirNameOf(std::wstring(StubPath));

            // Locate sibling pelauncher_cli.exe so child CreateProcessW calls can
            // seamlessly launch nested WinCE ARM executables.
            std::wstring launcherCliPath;
            WCHAR selfPath[MAX_PATH] = { };
            if (GetModuleFileNameW(NULL, selfPath, MAX_PATH) > 0)
            {
                std::wstring selfDir = WceCacheDirNameOf(selfPath);
                if (!selfDir.empty())
                {
                    std::wstring cand = (selfDir.back() == L'\\' ? selfDir : selfDir + L"\\") + L"pelauncher_cli.exe";
                    if (WceCacheFileExistsW(cand))
                        launcherCliPath = cand;
                }
            }
            if (launcherCliPath.empty() && !stubDir.empty())
            {
                std::wstring cand = (stubDir.back() == L'\\' ? stubDir : stubDir + L"\\") + L"pelauncher_cli.exe";
                if (WceCacheFileExistsW(cand))
                    launcherCliPath = cand;
            }

            WCHAR tmpBuf[MAX_PATH] = { };
            DWORD tmpLen = GetTempPathW(MAX_PATH, tmpBuf);
            std::wstring tmpRoot = tmpLen > 0 ? std::wstring(tmpBuf, tmpLen) : L".\\";
            while (!tmpRoot.empty() && (tmpRoot.back() == L'\\' || tmpRoot.back() == L'/'))
                tmpRoot.pop_back();

            std::wstring wceclRootDir = ResolveWceclRootDir(tmpRoot);
            std::wstring wceWindowsDir = wceclRootDir + L"\\Windows";

            std::vector<std::wstring> extraDirs = GetEffectiveExtraDllDirs();
            wceDllCacheRoot = WceCacheFullPathW(WceResolvePersistentCacheRoot(wceclRootDir));
            PrePatchResult staging = PrePatchTargetWceImports(
                hDlg, image.data(), sizeOfImage, &localNt->OptionalHeader, targetFull,
                targetDir, extraDirs, wceWindowsDir, wceclRootDir);
            wceDllCacheDir = staging.cacheDir;
            wceCacheIsTempFallback = staging.isTempFallback;
            if (staging.failed)
            {
                Logf(hDlg, L"WinCE DLL staging failed; refusing to launch with an incomplete dependency set");
                return ERROR_WRITE_FAULT;
            }
            if (!staging.shadowStubPath.empty())
            {
                launchStubPath = staging.shadowStubPath;
            }

            WCHAR noCacheEnv[8] = {};
            bool noDllCache = staging.noDllCache || DisableDllCache ||
                (GetEnvironmentVariableW(L"WCECL_NO_DLL_CACHE", noCacheEnv, 8) && wcscmp(noCacheEnv, L"1") == 0);
            std::wstring dllStoreDir = noDllCache ? L"" : wceDllCacheRoot + L"\\store";
            childEnvBlock = BuildWceChildEnvironmentBlock(
                targetFull, stubDir, targetDir, launcherCliPath, wceDllCacheDir,
                wceDllCacheRoot, dllStoreDir, noDllCache, HighDpiMode,
                ForceWindowedMode, ScreenSizeSpec, wceclRootDir, extraDirs);
            const wchar_t* cacheMode = staging.noDllCache ? (staging.isTempFallback ? L"disabled/temp" : L"disabled") : (staging.isTempFallback ? L"fallback/temp" : L"persistent");
            Logf(hDlg, L"WinCE DLL staging: %u DLL(s) (cache=%s, store hit=%u miss=%u, gen=%s) in %lu ms -> '%s'",
                staging.stagedCount, cacheMode, staging.storeHits, staging.storeMisses,
                staging.genHit ? L"hit" : L"miss", (unsigned long)staging.elapsedMs, staging.cacheDir.c_str());
            Logf(hDlg, L"WinCE env: WCECL_TARGET_EXE='%s' root='%s' cache='%s'",
                targetFull.c_str(), wceclRootDir.c_str(), wceDllCacheDir.c_str());
            Logf(hDlg, L"WinCE window mode: force-windowed=%s screen-size='%s' (inherit = WCECL env or wcecl.ini)",
                ForceWindowedMode < 0 ? L"inherit" : (ForceWindowedMode ? L"on" : L"off"),
                ScreenSizeSpec.empty() ? L"inherit" : ScreenSizeSpec.c_str());
        }
    }

    SetStatus(hDlg, L"Launching new instance...");

    ScopedChildLaunch launch;
    if (wceCacheIsTempFallback)
        launch.tempCacheDir = wceDllCacheDir;

    launch.ctx = (CONTEXT*)VirtualAlloc(NULL, sizeof(CONTEXT), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!launch.ctx)
    {
        DWORD err = GetLastError();
        Logf(hDlg, L"VirtualAlloc for CONTEXT failed: %u", err);
        return launch.Abort(err ? err : ERROR_NOT_ENOUGH_MEMORY);
    }

    WCHAR Args[ARGS_LEN] = { };
    swprintf_s(Args, ARGS_LEN, L"\"%s\" %s", launchStubPath.c_str(), FilePathArgs);
    DWORD creationFlags = CREATE_SUSPENDED | (DebugTraceChild ? DEBUG_ONLY_THIS_PROCESS : 0);
    LPVOID envPtr = NULL;
    if (!childEnvBlock.empty())
    {
        creationFlags |= CREATE_UNICODE_ENVIRONMENT;
        envPtr = childEnvBlock.data();
    }

    const WceHostProfile& host = WceGetCurrentHostProfile();
    Logf(hDlg, L"Host platform: %hs (OS %u.%u.%u, sku=0x%X, arch=%hs pm=0x%04X nm=0x%04X wow64=%d, quirks=0x%08X%hs%hs)",
        host.name,
        (unsigned)host.osMajor, (unsigned)host.osMinor, (unsigned)host.osBuild,
        (unsigned)host.productInfo,
        WceProcessArchStateName(host.arch.state),
        (unsigned)host.arch.processMachine,
        (unsigned)host.arch.nativeMachine,
        host.arch.isWow64Known ? (host.arch.isWow64 ? 1 : 0) : -1,
        (unsigned)host.quirks,
        host.overridden ? ", override from " : "",
        host.overridden ? WceHostPlatformName(host.detectedId) : "");
    if (wcePeImage && host.HasQuirk(WCE_HOST_QUIRK_NEEDS_EXTERNAL_A32_ENABLER))
    {
        Logf(hDlg, L"Host platform note: '%hs' requires an external A32 enabler driver for ARM (CPSR.T=0) execution",
            host.name);
    }

    WceChildPebInfo pebInfo;
    void* remoteBase = NULL;
    BOOL usedRelocationFallback = FALSE;
    const ULONGLONG preferredBase64 = peImg.preferredBase;
    const int maxLaunchAttempts = (!canRelocate) ? host.fixedBaseMaxLaunchAttempts : 1;

    for (int attempt = 1; attempt <= maxLaunchAttempts; ++attempt)
    {
        STARTUPINFOW startup_info;
        PROCESS_INFORMATION process_info;
        SecureZeroMemory(&startup_info, sizeof(startup_info));
        SecureZeroMemory(&process_info, sizeof(process_info));
        startup_info.cb = sizeof(startup_info);
        pebInfo = WceChildPebInfo{};
        remoteBase = NULL;
        usedRelocationFallback = FALSE;

        Logf(hDlg, L"CreateProcess: '%s' args='%s' flags=0x%X (attempt %d/%d)",
            launchStubPath.c_str(), Args, (unsigned)creationFlags, attempt, maxLaunchAttempts);
        BOOL created = CreateProcessW(launchStubPath.c_str(), Args, NULL, NULL, FALSE, creationFlags, envPtr, NULL, &startup_info, &process_info);

        if (!created)
        {
            DWORD err = GetLastError();
            Logf(hDlg, L"CreateProcess failed: %u", err);
            return launch.Abort(err);
        }

        launch.AttachProcess(process_info, DebugTraceChild != FALSE);

        Logf(hDlg, L"Child created suspended: PID=%u TID=%u",
            (unsigned)launch.pi.dwProcessId, (unsigned)launch.pi.dwThreadId);

        if (attempt == 1 && IsLoggingActive(hDlg))
        {
            // Dump the child address space on the initial attempt while suspended.
            LogMemoryMap(hDlg, launch.pi.hProcess, 0x00000000, 0x02000000);
            LogMemoryRegion(hDlg, launch.pi.hProcess, 0x00010000, L"Probe");
        }

        SetStatus(hDlg, L"Getting context...");
#if defined(Env64)
        launch.ctx->ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
#else
        launch.ctx->ContextFlags = CONTEXT_FULL;
#endif
        if (!GetThreadContext(launch.pi.hThread, launch.ctx))
        {
            DWORD err = GetLastError();
            Logf(hDlg, L"GetThreadContext failed: %u", err);
            return launch.Abort(err);
        }

        if (attempt == 1)
        {
#if defined(EnvARM)
            Logf(hDlg, L"Initial CONTEXT: R0=0x%08X R1=0x%08X R2=0x%08X R3=0x%08X R11=0x%08X Sp=0x%08X Lr=0x%08X Pc=0x%08X Cpsr=0x%08X",
                (unsigned)launch.ctx->R0, (unsigned)launch.ctx->R1, (unsigned)launch.ctx->R2, (unsigned)launch.ctx->R3,
                (unsigned)launch.ctx->R11, (unsigned)launch.ctx->Sp, (unsigned)launch.ctx->Lr, (unsigned)launch.ctx->Pc,
                (unsigned)launch.ctx->Cpsr);
#else
            Logf(hDlg, L"Initial CONTEXT: PEB reg=0x%p Entry reg=0x%p",
                (void*)launch.ctx->PEB_PTR_REG, (void*)launch.ctx->ENTRY_REG);
#endif
        }

        DWORD pebErr = ERROR_SUCCESS;
        if (!InspectChildPeb(hDlg, launch.pi.hProcess, launch.ctx, attempt, pebInfo, pebErr))
            return launch.Abort(pebErr);

        const ULONG_PTR stubImageBase = pebInfo.stubImageBase;

        BOOL unmapStub = ForceUnmapStub;
        MEMORY_BASIC_INFORMATION preferredInfo;
        SecureZeroMemory(&preferredInfo, sizeof(preferredInfo));

        const BOOL preferredQueried =
            VirtualQueryEx(launch.pi.hProcess, preferredBase, &preferredInfo, sizeof(preferredInfo)) == sizeof(preferredInfo);

        ULONGLONG stubSpanStart = 0;
        SIZE_T stubSpanSize = 0;
        if (stubImageBase && QueryMappedImageSpan(launch.pi.hProcess, stubImageBase, &stubSpanStart, &stubSpanSize))
        {
            if (attempt == 1)
                Logf(hDlg, L"Stub image span: 0x%llX-0x%llX (0x%llX bytes)",
                    stubSpanStart, stubSpanStart + stubSpanSize,
                    (unsigned long long)stubSpanSize);
        }

        if (!unmapStub && preferredQueried)
        {
            if (attempt == 1)
            {
                Logf(hDlg, L"Preferred base check: 0x%p State=0x%04X(%-7s) Base=0x%p Size=0x%08X Type=0x%08X(%s) AllocBase=0x%p",
                    preferredBase, (unsigned)preferredInfo.State, MemStateName(preferredInfo.State),
                    (void*)(ULONG_PTR)preferredInfo.BaseAddress, (unsigned)preferredInfo.RegionSize,
                    (unsigned)preferredInfo.Type, MemTypeName(preferredInfo.Type),
                    (void*)(ULONG_PTR)preferredInfo.AllocationBase);
            }

            const BOOL stubAllocation = preferredInfo.State != MEM_FREE &&
                (ULONG_PTR)preferredInfo.AllocationBase == stubImageBase;
            const BOOL stubOverlap = stubSpanSize != 0 &&
                RangesOverlap((ULONGLONG)(ULONG_PTR)preferredBase, sizeOfImage,
                    stubSpanStart, stubSpanStart + stubSpanSize);

            if ((preferredInfo.State != MEM_FREE || preferredInfo.RegionSize < sizeOfImage) &&
                (stubAllocation || stubOverlap))
            {
                Logf(hDlg, L"Preferred base 0x%p collides with the stub image; unmapping the stub",
                    preferredBase);
                unmapStub = TRUE;
            }
        }

        if (unmapStub && stubImageBase)
        {
            NTSTATUS unmapStatus = NtUnmapViewOfSection(launch.pi.hProcess, (PVOID)stubImageBase);
            Logf(hDlg, L"NtUnmapViewOfSection(0x%p) status=0x%08X (%s)",
                (void*)stubImageBase, (unsigned)unmapStatus,
                unmapStatus >= 0 ? L"success" : L"failure");
        }

        if (!canRelocate)
        {
            if (!CheckRemoteRangeFree(launch.pi.hProcess, (ULONG_PTR)preferredBase, sizeOfImage))
            {
                if (attempt < maxLaunchAttempts)
                {
                    Logf(hDlg,
                        L"Fixed base 0x%p..0x%p blocked by non-stub ASLR allocation (attempt %d/%d); terminating child and retrying",
                        preferredBase, (void*)((ULONG_PTR)preferredBase + sizeOfImage),
                        attempt, maxLaunchAttempts);
                    launch.ResetForRetry();
                    continue;
                }
                Logf(hDlg, L"Fixed base 0x%p unavailable after %d attempts", preferredBase, maxLaunchAttempts);
                return launch.Abort(ERROR_INVALID_ADDRESS);
            }
        }

        Logf(hDlg, L"Allocating remote image: preferred=0x%p size=0x%llX",
            preferredBase, (unsigned long long)sizeOfImage);
        remoteBase = VirtualAllocEx(launch.pi.hProcess, preferredBase, sizeOfImage,
            MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);

        if (!remoteBase)
        {
            const DWORD preferredAllocError = GetLastError();
            Logf(hDlg, L"VirtualAllocEx(preferred=0x%p) failed: %u",
                preferredBase, (unsigned)preferredAllocError);

            if (!canRelocate)
            {
                if (attempt < maxLaunchAttempts)
                {
                    Logf(hDlg, L"Fixed-base VirtualAllocEx failed (attempt %d/%d); retrying child process",
                        attempt, maxLaunchAttempts);
                    launch.ResetForRetry();
                    continue;
                }
                Logf(hDlg, L"Preferred base is unavailable and the image cannot be relocated (RELOCS_STRIPPED=%d dirRVA=0x%X dirSize=0x%X)",
                    relocsStripped ? 1 : 0, (unsigned)baseRelocRva, (unsigned)baseRelocSize);
                return launch.Abort(preferredAllocError);
            }

            Logf(hDlg, L"Falling back to an arbitrary base; base relocations will be applied");
            remoteBase = VirtualAllocEx(launch.pi.hProcess, NULL, sizeOfImage,
                MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
            if (!remoteBase)
            {
                DWORD err = GetLastError();
                Logf(hDlg, L"VirtualAllocEx(fallback) failed: %u", err);
                return launch.Abort(err);
            }
            usedRelocationFallback = TRUE;
        }

        if (attempt > 1)
        {
            Logf(hDlg, L"Fixed base 0x%p acquired on retry attempt %d/%d (PID=%u)",
                preferredBase, attempt, maxLaunchAttempts, (unsigned)launch.pi.dwProcessId);
            if (IsLoggingActive(hDlg))
                LogMemoryMap(hDlg, launch.pi.hProcess, 0x00000000, 0x02000000);
        }
        break;
    }

    Logf(hDlg, L"Remote image allocation: MEM_COMMIT|MEM_RESERVE PAGE_EXECUTE_READWRITE (IAT in read-only sections stays writable for the ntdll loader%s)",
        wcePeImage ? L", WinCE PE" : L"");

    const ULONGLONG remoteBase64 = (ULONGLONG)(ULONG_PTR)remoteBase;
    Logf(hDlg, L"Remote base: 0x%p (preferred=0x%p, relocationFallback=%d)",
        remoteBase, preferredBase, usedRelocationFallback ? 1 : 0);

    if (remoteBase64 != preferredBase64)
    {
        if (!canRelocate)
        {
            Logf(hDlg, L"Remote base differs from the preferred base but the image has no usable base relocations");
            return launch.Abort(ERROR_INVALID_ADDRESS);
        }

        BaseRelocCounts relocCounts;
        if (!ApplyBaseRelocations(image.data(), sizeOfImage,
                baseRelocRva, baseRelocSize, preferredBase64, remoteBase64, &relocCounts, peLog))
        {
            Logf(hDlg, L"Base relocation failed; aborting");
            return launch.Abort(ERROR_BAD_EXE_FORMAT);
        }
    }
    else
    {
        Logf(hDlg, L"Base relocations: not required (remote base matches the preferred base)");
    }

    // The child loader reads the image base from the PE headers too, so patch
    // the local copy to the address actually allocated in the child.
    if (is64)
    {
        auto nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(image.data() + peImg.e_lfanew);
        const ULONGLONG oldBase = nt->OptionalHeader.ImageBase;
        nt->OptionalHeader.ImageBase = remoteBase64;
        Logf(hDlg, L"OptionalHeader.ImageBase (PE32+): 0x%llX -> 0x%llX",
            oldBase, (unsigned long long)remoteBase64);
    }
    else
    {
        auto nt = reinterpret_cast<IMAGE_NT_HEADERS32*>(image.data() + peImg.e_lfanew);
        const DWORD oldBase = nt->OptionalHeader.ImageBase;
        nt->OptionalHeader.ImageBase = (DWORD)remoteBase64;
        Logf(hDlg, L"OptionalHeader.ImageBase (PE32): 0x%X -> 0x%X",
            (unsigned)oldBase, (unsigned)(DWORD)remoteBase64);
    }

    if (!WriteProcessMemory(launch.pi.hProcess, remoteBase, image.data(), sizeOfHeaders, NULL))
    {
        DWORD err = GetLastError();
        Logf(hDlg, L"Write headers failed: %u", err);
        return launch.Abort(err);
    }

    for (WORD i = 0; i < numberOfSections; ++i)
    {
        const PIMAGE_SECTION_HEADER sh = &firstSection[i];
        if (!sh->SizeOfRawData) continue;

        void* const dst = (BYTE*)remoteBase + sh->VirtualAddress;
        void* const src = image.data() + sh->VirtualAddress;

        if (!WriteProcessMemory(launch.pi.hProcess, dst, src, sh->SizeOfRawData, NULL))
        {
            DWORD err = GetLastError();
            Logf(hDlg, L"Section write failed idx=%u: %u", i, err);
            return launch.Abort(err);
        }
    }

    // The flattened image is now in the child and the original file buffer is
    // no longer referenced (firstSection pointed into it). Release both before
    // waiting so the launcher does not hold the whole PE while the WinCE app
    // runs.
    std::vector<char>().swap(binary);
    std::vector<BYTE>().swap(image);

    if (wcePeImage)
    {
        // The remote image was allocated with MEM_COMMIT|MEM_RESERVE and
        // PAGE_EXECUTE_READWRITE above and its protection has not changed since
        // (sections are copied with WriteProcessMemory, which preserves the
        // allocation protection). The previous explicit
        // VirtualProtectEx(PAGE_EXECUTE_READWRITE) was therefore a no-op; skip
        // the extra cross-process call but keep the intent visible in the log.
        Logf(hDlg, L"WinCE PE IAT support: remote image remains PAGE_EXECUTE_READWRITE (IAT writable for ntdll loader)");
    }

    // ARM cores cache instructions separately from data; the copy above is only
    // guaranteed to be visible to the target after an explicit cache flush.
    if (FlushInstructionCache(launch.pi.hProcess, remoteBase, sizeOfImage))
        Logf(hDlg, L"FlushInstructionCache(0x%p, 0x%X): OK", remoteBase, (unsigned)sizeOfImage);
    else
        Logf(hDlg, L"FlushInstructionCache failed: %u", GetLastError());

    DWORD pebWriteErr = ERROR_SUCCESS;
    if (!UpdateChildPebImageBase(hDlg, launch.pi.hProcess, pebInfo, remoteBase, SkipPeb64Update, pebWriteErr))
        return launch.Abort(pebWriteErr);

    SetStatus(hDlg, L"Setting thread context...");

    // WinCE images receive the four WinMain arguments through a trampoline.
    // Ordinary ARMNT PEs keep the direct entry behaviour.
    PVOID wceTrampoline = NULL;
    if (wcePeImage)
    {
        wceTrampoline = PrepareWceEntryTrampoline(hDlg, launch.pi.hProcess,
            remoteBase, entryRVA);
        if (!wceTrampoline)
            return launch.Abort(ERROR_NOT_ENOUGH_MEMORY);
    }

    DWORD_PTR previousEntry = (DWORD_PTR)launch.ctx->ENTRY_REG;
    launch.ctx->ENTRY_REG = wceTrampoline
        ? (DWORD_PTR)wceTrampoline
        : (DWORD_PTR)remoteBase + entryRVA;
    Logf(hDlg, L"Entry: ENTRY_REG (R0 on ARMNT) 0x%p -> 0x%p (bit0=%u, RVA=0x%X%s)",
        (void*)previousEntry, (void*)launch.ctx->ENTRY_REG,
        (unsigned)(launch.ctx->ENTRY_REG & 1), (unsigned)entryRVA,
        wceTrampoline ? L", WinCE trampoline" : L", direct");

    if (!SetThreadContext(launch.pi.hThread, launch.ctx))
    {
        DWORD err = GetLastError();
        Logf(hDlg, L"SetThreadContext failed: %u", err);
        return launch.Abort(err);
    }

    SetStatus(hDlg, L"Finalizing...");
    DWORD suspendCount = ResumeThread(launch.pi.hThread);
    if (suspendCount == (DWORD)-1)
    {
        DWORD err = GetLastError();
        Logf(hDlg, L"ResumeThread failed: %u", err);
        return launch.Abort(err);
    }
    Logf(hDlg, L"ResumeThread: previous suspend count=%u", (unsigned)suspendCount);

    if (DebugTraceChild)
        TraceChildDebugEvents(hDlg, launch.pi.hProcess, launch.pi.dwProcessId, FilePath, remoteBase);

    // In console mode there is no checkbox, so always wait for the child.
    BOOL waitForExit = hDlg
        ? (SendMessage(GetDlgItem(hDlg, IDC_WAIT_FOR_EXIT), BM_GETCHECK, 0, 0) == BST_CHECKED)
        : TRUE;

    if (waitForExit)
    {
        SetStatus(hDlg, L"Waiting for target exit...");
        DWORD waitResult = WaitForSingleObject(launch.pi.hProcess, INFINITE);
        if (waitResult == WAIT_OBJECT_0)
        {
            DWORD exitCode = 0;
            if (GetExitCodeProcess(launch.pi.hProcess, &exitCode))
            {
                LastChildExitCode = exitCode;
                Logf(hDlg, L"Target exited with code: %u (0x%08X)", exitCode, exitCode);
            }
            else
                Logf(hDlg, L"GetExitCodeProcess failed: %u", GetLastError());
        }
        else
        {
            Logf(hDlg, L"WaitForSingleObject returned 0x%08X: %u", waitResult, GetLastError());
        }
    }

    launch.CompleteSuccess(waitForExit && wceCacheIsTempFallback);
    return 0;
#else
    MessageBox(0, L"Platform unsupported: returning -1", L"PELauncher", 0);
    return -1;
#endif
}

