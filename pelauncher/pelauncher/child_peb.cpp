// Child process PEB / PEB64 ImageBase probing and patching, memory-map
// dumping, and stub-unmap / base-probe helpers for PELauncher.
// See child_peb.h for the calling contract.

#include "stdafx.h"

#include "logging.h"
#include "child_peb.h"

// Not declared by the MinGW headers, exported by ntdll.
extern "C" NTSTATUS NTAPI NtUnmapViewOfSection(HANDLE ProcessHandle, PVOID BaseAddress);

LPCWSTR MemStateName(DWORD State)
{
    switch (State)
    {
    case MEM_COMMIT:  return L"COMMIT";
    case MEM_RESERVE: return L"RESERVE";
    case MEM_FREE:    return L"FREE";
    default:          return L"?";
    }
}

LPCWSTR MemProtectName(DWORD Protect)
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

LPCWSTR MemTypeName(DWORD Type)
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
BOOL RangesOverlap(ULONGLONG start, SIZE_T size, ULONGLONG otherStart, ULONGLONG otherEnd)
{
    const ULONGLONG end = start + size;
    return start < otherEnd && otherStart < end;
}

// Sum the contiguous regions that belong to one mapped image. Sections with
// different protections are reported as separate regions by VirtualQueryEx.
BOOL QueryMappedImageSpan(HANDLE hProcess, ULONG_PTR base, ULONGLONG* spanStart, SIZE_T* spanSize)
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
BOOL LogMemoryRegion(HWND hDlg, HANDLE hProcess, ULONG_PTR Address, LPCWSTR Label)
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
VOID LogMemoryMap(HWND hDlg, HANDLE hProcess, ULONG_PTR Start, ULONG_PTR End)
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

bool CheckRemoteRangeFree(HANDLE hProcess, ULONG_PTR base, SIZE_T size)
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

void UnmapChildStubImage(HWND hDlg, HANDLE hProcess, ULONG_PTR stubImageBase)
{
    NTSTATUS unmapStatus = NtUnmapViewOfSection(hProcess, (PVOID)stubImageBase);
    Logf(hDlg, L"NtUnmapViewOfSection(0x%p) status=0x%08X (%s)",
        (void*)stubImageBase, (unsigned)unmapStatus,
        unmapStatus >= 0 ? L"success" : L"failure");
}

bool InspectChildPeb(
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

bool UpdateChildPebImageBase(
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
