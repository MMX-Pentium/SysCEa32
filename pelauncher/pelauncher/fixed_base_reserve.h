// Pre-reserves a non-relocatable guest image's fixed virtual address range
// during child process creation via NT's PS_ATTRIBUTE_MEMORY_RESERVE
// (0x20007). This causes PspSetupUserProcessAddressSpace to reserve the
// guest range before allocating ProcessParameters, NLS, PEB/PEB64, TEB, and
// the initial thread stack, preventing bottom-up ASLR collisions for large
// (16 MiB+) non-relocatable WinCE executables.

#pragma once

#include <stddef.h>
#include <stdint.h>
#include <string.h>

// PS_ATTRIBUTE_MEMORY_RESERVE = PsAttributeValue(PsAttributeMemoryReserve=7,
//   Thread=FALSE, Input=TRUE (0x20000), Additive=FALSE)
static constexpr uint32_t WCE_PS_ATTRIBUTE_MEMORY_RESERVE = 0x00020007u;
static constexpr uint64_t WCE_RESERVE_MIN_ADDRESS         = 0x00010000ULL;
static constexpr uint64_t WCE_RESERVE_ALLOC_GRANULARITY   = 0x00010000ULL;
static constexpr uint64_t WCE_RESERVE_PAGE_SIZE           = 0x00001000ULL;
static constexpr uint32_t WCE_STATUS_CONFLICTING_ADDRESSES = 0xC0000018u;

template <typename PtrT>
struct WcePsAttributeT
{
    PtrT Attribute;
    PtrT Size;
    PtrT Value;
    PtrT ReturnLength;
};

template <typename PtrT>
struct WcePsMemoryReserveT
{
    PtrT ReserveAddress;
    PtrT ReserveSize;
};

static_assert(sizeof(WcePsAttributeT<uint32_t>) == 16, "32-bit PS_ATTRIBUTE must be 16 bytes");
static_assert(sizeof(WcePsMemoryReserveT<uint32_t>) == 8, "32-bit PS_MEMORY_RESERVE must be 8 bytes");
static_assert(sizeof(WcePsAttributeT<uint64_t>) == 32, "64-bit PS_ATTRIBUTE must be 32 bytes");
static_assert(sizeof(WcePsMemoryReserveT<uint64_t>) == 16, "64-bit PS_MEMORY_RESERVE must be 16 bytes");

// Computes a 64 KiB-aligned base and page-aligned size covering
// [preferredBase, preferredBase + sizeOfImage). Rejects addresses below
// 0x10000 (NULL-page guard region), zero sizes, overflow, or ranges exceeding
// maxUserAddress.
inline bool ComputeFixedBaseReserveRange(
    uint64_t preferredBase,
    uint64_t sizeOfImage,
    uint64_t maxUserAddress,
    uint64_t* outBase,
    uint64_t* outSize)
{
    if (!outBase || !outSize || sizeOfImage == 0)
        return false;
    if (preferredBase < WCE_RESERVE_MIN_ADDRESS)
        return false;
    if (preferredBase > UINT64_MAX - sizeOfImage)
        return false;

    const uint64_t rawEnd = preferredBase + sizeOfImage;
    if (rawEnd > UINT64_MAX - (WCE_RESERVE_PAGE_SIZE - 1))
        return false;

    const uint64_t reserveBase = preferredBase & ~(WCE_RESERVE_ALLOC_GRANULARITY - 1);
    const uint64_t alignedEnd  = (rawEnd + (WCE_RESERVE_PAGE_SIZE - 1)) & ~(WCE_RESERVE_PAGE_SIZE - 1);

    if (reserveBase < WCE_RESERVE_MIN_ADDRESS)
        return false;
    if (alignedEnd <= reserveBase || alignedEnd > maxUserAddress)
        return false;

    *outBase = reserveBase;
    *outSize = alignedEnd - reserveBase;
    return true;
}

// Copies an existing PS_ATTRIBUTE_LIST into outBuf and appends one
// PS_ATTRIBUTE_MEMORY_RESERVE entry pointing at memReserveAddr.
// Returns false if origListBuf is malformed, already contains
// PS_ATTRIBUTE_MEMORY_RESERVE, or does not fit in outBufCapacity.
template <typename PtrT>
inline bool AppendMemoryReserveAttribute(
    const void* origListBuf,
    void* outBuf,
    size_t outBufCapacity,
    PtrT memReserveAddr,
    size_t* outTotalLength)
{
    if (!origListBuf || !outBuf || !outTotalLength)
        return false;

    PtrT origTotalLen = 0;
    memcpy(&origTotalLen, origListBuf, sizeof(PtrT));

    if (origTotalLen < sizeof(PtrT))
        return false;

    const uint64_t bodyBytes = static_cast<uint64_t>(origTotalLen) - sizeof(PtrT);
    if ((bodyBytes % sizeof(WcePsAttributeT<PtrT>)) != 0)
        return false;

    if (outBufCapacity < sizeof(WcePsAttributeT<PtrT>) ||
        static_cast<uint64_t>(origTotalLen) > outBufCapacity - sizeof(WcePsAttributeT<PtrT>))
        return false;

    const uint64_t origCount = bodyBytes / sizeof(WcePsAttributeT<PtrT>);
    const uint64_t newTotalLen = static_cast<uint64_t>(origTotalLen) + sizeof(WcePsAttributeT<PtrT>);
    const uint64_t maxPtrVal = static_cast<uint64_t>(static_cast<PtrT>(~static_cast<PtrT>(0)));
    if (newTotalLen > maxPtrVal)
        return false;

    // Avoid duplicating PS_ATTRIBUTE_MEMORY_RESERVE if already present.
    const uint8_t* srcBytes = static_cast<const uint8_t*>(origListBuf);
    for (uint64_t i = 0; i < origCount; ++i)
    {
        WcePsAttributeT<PtrT> existing = {};
        memcpy(&existing, srcBytes + sizeof(PtrT) + i * sizeof(WcePsAttributeT<PtrT>), sizeof(existing));
        if (static_cast<uint64_t>(existing.Attribute) == WCE_PS_ATTRIBUTE_MEMORY_RESERVE)
            return false;
    }

    uint8_t* dstBytes = static_cast<uint8_t*>(outBuf);
    memcpy(dstBytes, srcBytes, static_cast<size_t>(origTotalLen));

    const PtrT newTotalLenField = static_cast<PtrT>(newTotalLen);
    memcpy(dstBytes, &newTotalLenField, sizeof(PtrT));

    WcePsAttributeT<PtrT> reserveAttr = {};
    reserveAttr.Attribute    = static_cast<PtrT>(WCE_PS_ATTRIBUTE_MEMORY_RESERVE);
    reserveAttr.Size         = static_cast<PtrT>(sizeof(WcePsMemoryReserveT<PtrT>));
    reserveAttr.Value        = memReserveAddr;
    reserveAttr.ReturnLength = 0;

    memcpy(dstBytes + static_cast<size_t>(origTotalLen), &reserveAttr, sizeof(reserveAttr));

    *outTotalLength = static_cast<size_t>(newTotalLen);
    return true;
}

#ifdef _WIN32

#include <windows.h>
#include <winternl.h>

struct WceFixedBaseReserveResult
{
    int      hookedSlots   = 0;
    BOOL     intercepted   = FALSE;
    BOOL     applied       = FALSE;
    BOOL     fallbackUsed  = FALSE;
    NTSTATUS reserveStatus = 0;
};

// RAII scope that temporarily patches the NtCreateUserProcess IAT slot(s) in
// KernelBase.dll / kernel32.dll inside the current process for a single
// CreateProcessW call, injecting PS_ATTRIBUTE_MEMORY_RESERVE for the calling
// thread only. Destructor always restores every patched IAT slot and page
// protection.
class ScopedFixedBaseReserve
{
public:
    ScopedFixedBaseReserve() = default;
    ~ScopedFixedBaseReserve();

    ScopedFixedBaseReserve(const ScopedFixedBaseReserve&) = delete;
    ScopedFixedBaseReserve& operator=(const ScopedFixedBaseReserve&) = delete;

    // Arms pre-reservation for [reserveBase, reserveBase + reserveSize).
    // Safe to call unconditionally; if IAT patching fails, CreateProcessW
    // continues normally without pre-reservation.
    bool Arm(ULONG_PTR reserveBase, SIZE_T reserveSize);

    int HookedSlotCount() const { return hookedCount_; }
    WceFixedBaseReserveResult TakeResult() const;

private:
    struct PatchedSlot
    {
        PVOID* slotPtr  = nullptr;
        PVOID  origVal  = nullptr;
        DWORD  oldProt  = 0;
    };

    static constexpr int kMaxPatchedSlots = 4;

    bool        lockHeld_    = false;
    int         hookedCount_ = 0;
    PatchedSlot slots_[kMaxPatchedSlots];

    void PatchModuleIat(HMODULE hMod, PVOID realFn, PVOID hookFn);
    void RestoreAll();
};

// Verifies that [reserveBase, reserveBase + reserveSize) in hProcess is a
// private MEM_RESERVE region rooted at reserveBase (created by
// PS_ATTRIBUTE_MEMORY_RESERVE) and releases it with MEM_RELEASE so the
// subsequent VirtualAllocEx(MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE)
// can allocate the guest image cleanly.
bool ReleasePreReservedRange(
    HWND hDlg,
    HANDLE hProcess,
    ULONG_PTR reserveBase,
    SIZE_T reserveSize);

#endif // _WIN32
