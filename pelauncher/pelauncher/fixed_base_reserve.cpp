// Process-local IAT hook around CreateProcessW -> ntdll!NtCreateUserProcess
// to inject PS_ATTRIBUTE_MEMORY_RESERVE (0x20007) for non-relocatable guest
// images, plus child MEM_RESERVE verification and release.

#include "stdafx.h"

#include <atomic>

#include "fixed_base_reserve.h"
#include "child_peb.h"
#include "logging.h"

namespace {

typedef NTSTATUS (NTAPI *PFN_NtCreateUserProcess)(
    PHANDLE ProcessHandle,
    PHANDLE ThreadHandle,
    ACCESS_MASK ProcessDesiredAccess,
    ACCESS_MASK ThreadDesiredAccess,
    PVOID ProcessObjectAttributes,
    PVOID ThreadObjectAttributes,
    ULONG ProcessFlags,
    ULONG ThreadFlags,
    PVOID ProcessParameters,
    PVOID CreateInfo,
    PVOID AttributeList);

struct ActiveReserveState
{
    std::atomic<DWORD>        ownerTid     { 0 };
    std::atomic<bool>         armed        { false };
    ULONG_PTR                 reserveBase  = 0;
    SIZE_T                    reserveSize  = 0;
    WceFixedBaseReserveResult result       = {};
};

INIT_ONCE g_reserveLockOnce = INIT_ONCE_STATIC_INIT;
CRITICAL_SECTION g_reserveLock;
// Cached permanently once resolved (ntdll.dll never unloads), so any unrelated
// thread racing with IAT teardown still forwards cleanly to the real syscall.
std::atomic<PFN_NtCreateUserProcess> g_realNtCreateUserProcess{ nullptr };
ActiveReserveState g_reserveState;

BOOL CALLBACK InitReserveLockOnce(PINIT_ONCE, PVOID, PVOID*)
{
    InitializeCriticalSection(&g_reserveLock);
    return TRUE;
}

CRITICAL_SECTION* GetReserveLock()
{
    InitOnceExecuteOnce(&g_reserveLockOnce, InitReserveLockOnce, nullptr, nullptr);
    return &g_reserveLock;
}

PFN_NtCreateUserProcess ResolveRealNtCreateUserProcess()
{
    PFN_NtCreateUserProcess fn = g_realNtCreateUserProcess.load(std::memory_order_acquire);
    if (fn)
        return fn;

    HMODULE hNtdll = GetModuleHandleW(L"ntdll.dll");
    if (!hNtdll)
        return nullptr;

    fn = reinterpret_cast<PFN_NtCreateUserProcess>(
        GetProcAddress(hNtdll, "NtCreateUserProcess"));
    if (fn)
        g_realNtCreateUserProcess.store(fn, std::memory_order_release);
    return fn;
}

NTSTATUS NTAPI HookedNtCreateUserProcess(
    PHANDLE ProcessHandle,
    PHANDLE ThreadHandle,
    ACCESS_MASK ProcessDesiredAccess,
    ACCESS_MASK ThreadDesiredAccess,
    PVOID ProcessObjectAttributes,
    PVOID ThreadObjectAttributes,
    ULONG ProcessFlags,
    ULONG ThreadFlags,
    PVOID ProcessParameters,
    PVOID CreateInfo,
    PVOID AttributeList)
{
    PFN_NtCreateUserProcess realFn = g_realNtCreateUserProcess.load(std::memory_order_acquire);
    if (!realFn)
        return (NTSTATUS)0xC0000001L; // STATUS_UNSUCCESSFUL

    if (!g_reserveState.armed.load(std::memory_order_acquire) ||
        GetCurrentThreadId() != g_reserveState.ownerTid.load(std::memory_order_acquire))
    {
        return realFn(
            ProcessHandle, ThreadHandle,
            ProcessDesiredAccess, ThreadDesiredAccess,
            ProcessObjectAttributes, ThreadObjectAttributes,
            ProcessFlags, ThreadFlags,
            ProcessParameters, CreateInfo, AttributeList);
    }

    // One-shot per CreateProcessW call (only the owner thread can reach here).
    g_reserveState.armed.store(false, std::memory_order_release);
    g_reserveState.result.intercepted = TRUE;

    // Save CreateInfo (PS_CREATE_INFO starts with SIZE_T Size, followed by
    // ULONG State) so if we fall back we can restore it cleanly. If CreateInfo
    // is present but larger than our buffer, bypass injection rather than
    // risking a retry with a mutated CreateInfo.
    BYTE savedCreateInfo[256] = {};
    SIZE_T savedCreateInfoSize = 0;
    if (CreateInfo)
    {
        SIZE_T ciSize = 0;
        memcpy(&ciSize, CreateInfo, sizeof(ciSize));
        if (ciSize < sizeof(SIZE_T) + sizeof(ULONG) || ciSize > sizeof(savedCreateInfo))
        {
            return realFn(
                ProcessHandle, ThreadHandle,
                ProcessDesiredAccess, ThreadDesiredAccess,
                ProcessObjectAttributes, ThreadObjectAttributes,
                ProcessFlags, ThreadFlags,
                ProcessParameters, CreateInfo, AttributeList);
        }
        memcpy(savedCreateInfo, CreateInfo, ciSize);
        savedCreateInfoSize = ciSize;
    }

    using PsAttr = WcePsAttributeT<ULONG_PTR>;
    using PsMemReserve = WcePsMemoryReserveT<ULONG_PTR>;

    PsMemReserve memReserve = {};
    memReserve.ReserveAddress = g_reserveState.reserveBase;
    memReserve.ReserveSize    = g_reserveState.reserveSize;

    alignas(16) BYTE newAttrBuf[4096 + sizeof(PsAttr)] = {};
    size_t newAttrTotalLen = 0;

    if (!AttributeList ||
        !AppendMemoryReserveAttribute<ULONG_PTR>(
            AttributeList,
            newAttrBuf,
            sizeof(newAttrBuf),
            reinterpret_cast<ULONG_PTR>(&memReserve),
            &newAttrTotalLen))
    {
        return realFn(
            ProcessHandle, ThreadHandle,
            ProcessDesiredAccess, ThreadDesiredAccess,
            ProcessObjectAttributes, ThreadObjectAttributes,
            ProcessFlags, ThreadFlags,
            ProcessParameters, CreateInfo, AttributeList);
    }

    SIZE_T origAttrTotalLen = 0;
    memcpy(&origAttrTotalLen, AttributeList, sizeof(origAttrTotalLen));

    NTSTATUS st = realFn(
        ProcessHandle, ThreadHandle,
        ProcessDesiredAccess, ThreadDesiredAccess,
        ProcessObjectAttributes, ThreadObjectAttributes,
        ProcessFlags, ThreadFlags,
        ProcessParameters, CreateInfo, newAttrBuf);

    g_reserveState.result.reserveStatus = st;
    if (st >= 0)
    {
        // Copy back original attribute entries in case the kernel wrote any
        // in-place output fields, while keeping the caller's TotalLength.
        if (origAttrTotalLen > sizeof(SIZE_T))
        {
            memcpy(
                static_cast<BYTE*>(AttributeList) + sizeof(SIZE_T),
                newAttrBuf + sizeof(SIZE_T),
                origAttrTotalLen - sizeof(SIZE_T));
        }
        g_reserveState.result.applied = TRUE;
        return st;
    }

    // If the kernel transitioned CreateInfo->State away from
    // PsCreateInitialState (0) (e.g. PsCreateFailOnSectionCreate /
    // PsCreateFailExeName), it may have placed an open handle in CreateInfo
    // for CreateProcessInternalW to consume/close. Do not overwrite CreateInfo
    // or retry in that case.
    if (CreateInfo && savedCreateInfoSize >= sizeof(SIZE_T) + sizeof(ULONG))
    {
        ULONG ciState = 0;
        memcpy(&ciState, static_cast<const BYTE*>(CreateInfo) + sizeof(SIZE_T), sizeof(ciState));
        if (ciState != 0)
            return st;

        memcpy(CreateInfo, savedCreateInfo, savedCreateInfoSize);
    }

    g_reserveState.result.fallbackUsed = TRUE;
    return realFn(
        ProcessHandle, ThreadHandle,
        ProcessDesiredAccess, ThreadDesiredAccess,
        ProcessObjectAttributes, ThreadObjectAttributes,
        ProcessFlags, ThreadFlags,
        ProcessParameters, CreateInfo, AttributeList);
}

} // namespace

void ScopedFixedBaseReserve::PatchModuleIat(HMODULE hMod, PVOID realFn, PVOID hookFn)
{
    if (!hMod || !realFn || !hookFn || hookedCount_ >= kMaxPatchedSlots)
        return;

    BYTE* const base = reinterpret_cast<BYTE*>(hMod);
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0 || dos->e_lfanew > 0x100000)
        return;

    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE ||
        nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR_MAGIC ||
        nt->OptionalHeader.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_IMPORT)
        return;

    const DWORD imageSize = nt->OptionalHeader.SizeOfImage;
    const IMAGE_DATA_DIRECTORY& impDir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (!impDir.VirtualAddress || !impDir.Size || impDir.VirtualAddress >= imageSize)
        return;

    const BYTE* const imageEnd = base + imageSize;
    const DWORD impRemaining = imageSize - impDir.VirtualAddress;
    const DWORD impSpan = impDir.Size < impRemaining ? impDir.Size : impRemaining;
    const BYTE* const impEnd = base + impDir.VirtualAddress + impSpan;
    const auto* desc = reinterpret_cast<const IMAGE_IMPORT_DESCRIPTOR*>(base + impDir.VirtualAddress);

    for (; reinterpret_cast<const BYTE*>(desc + 1) <= impEnd &&
           (desc->Name != 0 || desc->FirstThunk != 0);
         ++desc)
    {
        if (!desc->FirstThunk || desc->FirstThunk >= imageSize)
            continue;

        auto* iat = reinterpret_cast<ULONG_PTR*>(base + desc->FirstThunk);
        for (; reinterpret_cast<const BYTE*>(iat + 1) <= imageEnd && *iat != 0; ++iat)
        {
            if (*iat != reinterpret_cast<ULONG_PTR>(realFn))
                continue;

            PVOID* const slotPtr = reinterpret_cast<PVOID*>(iat);

            // Avoid patching the same IAT slot twice.
            bool alreadyPatched = false;
            for (int k = 0; k < hookedCount_; ++k)
            {
                if (slots_[k].slotPtr == slotPtr)
                {
                    alreadyPatched = true;
                    break;
                }
            }
            if (alreadyPatched)
                continue;

            if (hookedCount_ >= kMaxPatchedSlots)
                return;

            DWORD oldProt = 0;
            if (!VirtualProtect(slotPtr, sizeof(PVOID), PAGE_READWRITE, &oldProt))
                continue;

            PVOID origVal = InterlockedExchangePointer(
                reinterpret_cast<PVOID volatile*>(slotPtr), hookFn);

            PatchedSlot& rec = slots_[hookedCount_++];
            rec.slotPtr = slotPtr;
            rec.origVal = origVal;
            rec.oldProt = oldProt;
        }
    }
}

void ScopedFixedBaseReserve::RestoreAll()
{
    g_reserveState.armed.store(false, std::memory_order_release);
    for (int i = hookedCount_ - 1; i >= 0; --i)
    {
        PatchedSlot& rec = slots_[i];
        if (rec.slotPtr)
        {
            InterlockedExchangePointer(
                reinterpret_cast<PVOID volatile*>(rec.slotPtr), rec.origVal);
            DWORD dummy = 0;
            VirtualProtect(rec.slotPtr, sizeof(PVOID), rec.oldProt, &dummy);
            rec.slotPtr = nullptr;
        }
    }
    hookedCount_ = 0;
}

bool ScopedFixedBaseReserve::Arm(ULONG_PTR reserveBase, SIZE_T reserveSize)
{
    if (lockHeld_ || reserveBase < WCE_RESERVE_MIN_ADDRESS || reserveSize == 0)
        return false;

    PFN_NtCreateUserProcess realFn = ResolveRealNtCreateUserProcess();
    if (!realFn)
        return false;

    EnterCriticalSection(GetReserveLock());
    lockHeld_ = true;

    g_reserveState.armed.store(false, std::memory_order_relaxed);
    g_reserveState.ownerTid.store(GetCurrentThreadId(), std::memory_order_relaxed);
    g_reserveState.reserveBase = reserveBase;
    g_reserveState.reserveSize = reserveSize;
    g_reserveState.result      = WceFixedBaseReserveResult{};

    HMODULE hKernelBase = GetModuleHandleW(L"KernelBase.dll");
    HMODULE hKernel32   = GetModuleHandleW(L"kernel32.dll");

    PatchModuleIat(hKernelBase, reinterpret_cast<PVOID>(realFn), reinterpret_cast<PVOID>(&HookedNtCreateUserProcess));
    if (hKernel32 && hKernel32 != hKernelBase)
        PatchModuleIat(hKernel32, reinterpret_cast<PVOID>(realFn), reinterpret_cast<PVOID>(&HookedNtCreateUserProcess));

    g_reserveState.result.hookedSlots = hookedCount_;
    if (hookedCount_ > 0)
    {
        g_reserveState.armed.store(true, std::memory_order_release);
        return true;
    }

    return false;
}

WceFixedBaseReserveResult ScopedFixedBaseReserve::TakeResult() const
{
    if (!lockHeld_)
        return WceFixedBaseReserveResult{};
    return g_reserveState.result;
}

ScopedFixedBaseReserve::~ScopedFixedBaseReserve()
{
    if (lockHeld_)
    {
        RestoreAll();
        g_reserveState.ownerTid.store(0, std::memory_order_release);
        LeaveCriticalSection(GetReserveLock());
        lockHeld_ = false;
    }
}

bool ReleasePreReservedRange(
    HWND hDlg,
    HANDLE hProcess,
    ULONG_PTR reserveBase,
    SIZE_T reserveSize)
{
    if (!hProcess || !reserveBase || !reserveSize)
        return false;

    MEMORY_BASIC_INFORMATION mbi = {};
    if (VirtualQueryEx(hProcess, reinterpret_cast<LPCVOID>(reserveBase), &mbi, sizeof(mbi)) != sizeof(mbi))
    {
        Logf(hDlg, L"Fixed-base pre-reserve: VirtualQueryEx(0x%p) failed: %u",
            (void*)reserveBase, (unsigned)GetLastError());
        return false;
    }

    if (mbi.State != MEM_RESERVE ||
        mbi.Type != MEM_PRIVATE ||
        reinterpret_cast<ULONG_PTR>(mbi.AllocationBase) != reserveBase ||
        reinterpret_cast<ULONG_PTR>(mbi.BaseAddress) != reserveBase ||
        mbi.RegionSize < reserveSize)
    {
        Logf(hDlg,
            L"Fixed-base pre-reserve: unexpected region at 0x%p (State=0x%04X(%s) Type=0x%08X(%s) Base=0x%p AllocBase=0x%p Size=0x%llX expected>=0x%llX); not releasing",
            (void*)reserveBase,
            (unsigned)mbi.State, MemStateName(mbi.State),
            (unsigned)mbi.Type, MemTypeName(mbi.Type),
            mbi.BaseAddress, mbi.AllocationBase,
            (unsigned long long)mbi.RegionSize, (unsigned long long)reserveSize);
        return false;
    }

    if (!VirtualFreeEx(hProcess, reinterpret_cast<PVOID>(reserveBase), 0, MEM_RELEASE))
    {
        Logf(hDlg, L"Fixed-base pre-reserve: VirtualFreeEx(0x%p, MEM_RELEASE) failed: %u",
            (void*)reserveBase, (unsigned)GetLastError());
        return false;
    }

    Logf(hDlg, L"Fixed-base pre-reserve: released child MEM_RESERVE 0x%p (size=0x%llX) for image allocation",
        (void*)reserveBase, (unsigned long long)mbi.RegionSize);
    return true;
}
