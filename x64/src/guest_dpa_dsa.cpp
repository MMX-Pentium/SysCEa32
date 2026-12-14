#include "guest_dpa_dsa.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <mutex>

namespace wcecl {
namespace {

constexpr int32_t kDpaLast = 0x7FFFFFFF;
constexpr uint32_t kDpaItemSize = uint32_t(sizeof(uint32_t));
constexpr uint32_t kCopyChunk = 256;

// GuestHeap and GuestMemory are individually thread-safe, but DPA/DSA
// operations are read-modify-write sequences across the header and the
// backing array, so serialize them with a single process-wide lock.
std::mutex& Mutex() {
    static std::mutex mutex;
    return mutex;
}

bool ReadDpaHeader(GuestMemory& mem, uint32_t hdpa, GuestDpaHeader& header) {
    return hdpa != 0 && mem.ReadBytes(hdpa, &header, sizeof header);
}

bool WriteDpaHeader(GuestMemory& mem, uint32_t hdpa, const GuestDpaHeader& header) {
    return mem.WriteBytes(hdpa, &header, sizeof header);
}

bool ReadDsaHeader(GuestMemory& mem, uint32_t hdsa, GuestDsaHeader& header) {
    return hdsa != 0 && mem.ReadBytes(hdsa, &header, sizeof header);
}

bool WriteDsaHeader(GuestMemory& mem, uint32_t hdsa, const GuestDsaHeader& header) {
    return mem.WriteBytes(hdsa, &header, sizeof header);
}

uint32_t RoundUpAlloc(uint32_t need, uint32_t grow, uint64_t max_alloc) {
    uint64_t next = need;
    if (next <= uint64_t(UINT32_MAX) - (uint64_t(grow) - 1))
        next = ((next + uint64_t(grow) - 1) / uint64_t(grow)) * uint64_t(grow);
    next = std::min(next, uint64_t(0x7FFFFFFF));
    next = std::min(next, max_alloc);
    if (next < uint64_t(need))
        return 0;
    return uint32_t(next);
}

bool DpaReserve(GuestMemory& mem, GuestHeap& heap, uint32_t hdpa, GuestDpaHeader& header,
                uint32_t need) {
    if (header.alloc >= 0 && need <= uint32_t(header.alloc))
        return true;
    const uint32_t grow = header.grow > 0 ? uint32_t(header.grow) : 8u;
    const uint32_t next = RoundUpAlloc(need, grow, uint64_t(UINT32_MAX) / kDpaItemSize);
    if (next == 0)
        return false;
    const uint32_t bytes = next * kDpaItemSize;
    const uint32_t items = header.items_va ? heap.ReAlloc(header.items_va, bytes, true)
                                           : heap.Alloc(bytes, true);
    if (items == 0)
        return false;
    header.items_va = items;
    header.alloc = int32_t(next);
    if (header.grow < 256) {
        const int32_t doubled = header.grow > 0 ? header.grow * 2 : 16;
        header.grow = doubled < 256 ? doubled : 256;
    }
    return WriteDpaHeader(mem, hdpa, header);
}

bool DsaReserve(GuestMemory& mem, GuestHeap& heap, uint32_t hdsa, GuestDsaHeader& header,
                uint32_t need) {
    if (header.alloc >= 0 && need <= uint32_t(header.alloc))
        return true;
    if (header.item_size <= 0)
        return false;
    const uint32_t item_size = uint32_t(header.item_size);
    const uint32_t grow = header.grow > 0 ? uint32_t(header.grow) : 4u;
    const uint32_t next = RoundUpAlloc(need, grow, uint64_t(UINT32_MAX) / item_size);
    if (next == 0)
        return false;
    const uint32_t bytes = next * item_size;
    const uint32_t data = header.data_va ? heap.ReAlloc(header.data_va, bytes, true)
                                         : heap.Alloc(bytes, true);
    if (data == 0)
        return false;
    header.data_va = data;
    header.alloc = int32_t(next);
    return WriteDsaHeader(mem, hdsa, header);
}

bool ZeroGuest(GuestMemory& mem, uint32_t va, uint32_t size) {
    static constexpr std::array<uint8_t, kCopyChunk> zeros{};
    while (size != 0) {
        const uint32_t chunk = std::min<uint32_t>(size, kCopyChunk);
        if (!mem.WriteBytes(va, zeros.data(), chunk))
            return false;
        va += chunk;
        size -= chunk;
    }
    return true;
}

// Copies bytes through GuestMemory. Direction-aware chunking keeps overlapping
// shifts (insert/delete) correct without staging the whole range.
bool CopyGuest(GuestMemory& mem, uint32_t dst, uint32_t src, uint32_t size) {
    std::array<uint8_t, kCopyChunk> buffer{};
    if (dst > src) {
        while (size != 0) {
            const uint32_t chunk = std::min<uint32_t>(size, kCopyChunk);
            size -= chunk;
            if (!mem.ReadBytes(src + size, buffer.data(), chunk))
                return false;
            if (!mem.WriteBytes(dst + size, buffer.data(), chunk))
                return false;
        }
        return true;
    }
    uint32_t offset = 0;
    while (offset != size) {
        const uint32_t chunk = std::min<uint32_t>(size - offset, kCopyChunk);
        if (!mem.ReadBytes(src + offset, buffer.data(), chunk))
            return false;
        if (!mem.WriteBytes(dst + offset, buffer.data(), chunk))
            return false;
        offset += chunk;
    }
    return true;
}

}  // namespace

uint32_t GuestDpaCreate(GuestMemory& mem, GuestHeap& heap, int32_t grow) {
    return GuestDpaCreateEx(mem, heap, grow, 0);
}

uint32_t GuestDpaCreateEx(GuestMemory& mem, GuestHeap& heap, int32_t grow, uint32_t hheap) {
    std::lock_guard lock(Mutex());
    GuestDpaHeader header{};
    header.grow = grow > 0 ? grow : 8;
    header.hheap = hheap;
    const uint32_t hdpa = heap.Alloc(uint32_t(sizeof header), true);
    if (hdpa == 0)
        return 0;
    if (!WriteDpaHeader(mem, hdpa, header)) {
        heap.Free(hdpa);
        return 0;
    }
    return hdpa;
}

bool GuestDpaDestroy(GuestMemory& mem, GuestHeap& heap, uint32_t hdpa) {
    std::lock_guard lock(Mutex());
    if (hdpa == 0)
        return true;
    GuestDpaHeader header{};
    if (!ReadDpaHeader(mem, hdpa, header))
        return false;
    bool ok = true;
    if (header.items_va != 0 && !heap.Free(header.items_va))
        ok = false;
    if (!heap.Free(hdpa))
        ok = false;
    return ok;
}

int32_t GuestDpaInsertPtr(GuestMemory& mem, GuestHeap& heap, uint32_t hdpa, int32_t index,
                          uint32_t ptr_va) {
    std::lock_guard lock(Mutex());
    GuestDpaHeader header{};
    if (!ReadDpaHeader(mem, hdpa, header) || header.count < 0)
        return -1;
    if (header.count == kDpaLast)
        return -1;
    if (index < 0 || index > header.count)
        index = header.count;
    if (!DpaReserve(mem, heap, hdpa, header, uint32_t(header.count) + 1u))
        return -1;
    const uint32_t base = header.items_va;
    const uint32_t slot = base + uint32_t(index) * kDpaItemSize;
    if (index < header.count) {
        const uint32_t shift = (uint32_t(header.count) - uint32_t(index)) * kDpaItemSize;
        if (!CopyGuest(mem, slot + kDpaItemSize, slot, shift))
            return -1;
    }
    if (!mem.WriteBytes(slot, &ptr_va, kDpaItemSize))
        return -1;
    header.count += 1;
    if (!WriteDpaHeader(mem, hdpa, header))
        return -1;
    return index;
}

uint32_t GuestDpaGetPtr(GuestMemory& mem, uint32_t hdpa, int32_t index) {
    std::lock_guard lock(Mutex());
    GuestDpaHeader header{};
    if (!ReadDpaHeader(mem, hdpa, header) || index < 0 || index >= header.count)
        return 0;
    uint32_t value = 0;
    if (!mem.ReadBytes(header.items_va + uint32_t(index) * kDpaItemSize, &value, kDpaItemSize))
        return 0;
    return value;
}

bool GuestDpaSetPtr(GuestMemory& mem, GuestHeap& heap, uint32_t hdpa, int32_t index,
                    uint32_t ptr_va) {
    std::lock_guard lock(Mutex());
    GuestDpaHeader header{};
    if (!ReadDpaHeader(mem, hdpa, header) || header.count < 0)
        return false;
    if (index < 0 || index == kDpaLast)
        return false;
    if (!DpaReserve(mem, heap, hdpa, header, uint32_t(index) + 1u))
        return false;
    const uint32_t base = header.items_va;
    if (index > header.count) {
        const uint32_t gap_va = base + uint32_t(header.count) * kDpaItemSize;
        const uint32_t gap = (uint32_t(index) - uint32_t(header.count)) * kDpaItemSize;
        if (!ZeroGuest(mem, gap_va, gap))
            return false;
    }
    if (!mem.WriteBytes(base + uint32_t(index) * kDpaItemSize, &ptr_va, kDpaItemSize))
        return false;
    if (index >= header.count) {
        header.count = index + 1;
        if (!WriteDpaHeader(mem, hdpa, header))
            return false;
    }
    return true;
}

uint32_t GuestDpaDeletePtr(GuestMemory& mem, uint32_t hdpa, int32_t index) {
    std::lock_guard lock(Mutex());
    GuestDpaHeader header{};
    if (!ReadDpaHeader(mem, hdpa, header) || index < 0 || index >= header.count)
        return 0;
    const uint32_t base = header.items_va;
    const uint32_t slot = base + uint32_t(index) * kDpaItemSize;
    uint32_t value = 0;
    if (!mem.ReadBytes(slot, &value, kDpaItemSize))
        return 0;
    if (index + 1 < header.count) {
        const uint32_t shift = (uint32_t(header.count) - uint32_t(index) - 1u) * kDpaItemSize;
        if (!CopyGuest(mem, slot, slot + kDpaItemSize, shift))
            return 0;
    }
    header.count -= 1;
    if (!WriteDpaHeader(mem, hdpa, header))
        return 0;
    return value;
}

bool GuestDpaDeleteAllPtrs(GuestMemory& mem, uint32_t hdpa) {
    std::lock_guard lock(Mutex());
    GuestDpaHeader header{};
    if (!ReadDpaHeader(mem, hdpa, header))
        return false;
    header.count = 0;
    return WriteDpaHeader(mem, hdpa, header);
}

int32_t GuestDpaGetPtrIndex(GuestMemory& mem, uint32_t hdpa, uint32_t ptr_va) {
    std::lock_guard lock(Mutex());
    GuestDpaHeader header{};
    if (!ReadDpaHeader(mem, hdpa, header) || header.count < 0)
        return -1;
    const uint32_t base = header.items_va;
    for (int32_t i = 0; i < header.count; ++i) {
        uint32_t value = 0;
        if (!mem.ReadBytes(base + uint32_t(i) * kDpaItemSize, &value, kDpaItemSize))
            return -1;
        if (value == ptr_va)
            return i;
    }
    return -1;
}

uint32_t GuestDsaCreate(GuestMemory& mem, GuestHeap& heap, int32_t item_size, int32_t grow) {
    if (item_size <= 0)
        return 0;
    std::lock_guard lock(Mutex());
    GuestDsaHeader header{};
    header.item_size = item_size;
    header.grow = grow > 0 ? grow : 4;
    const uint32_t hdsa = heap.Alloc(uint32_t(sizeof header), true);
    if (hdsa == 0)
        return 0;
    if (!WriteDsaHeader(mem, hdsa, header)) {
        heap.Free(hdsa);
        return 0;
    }
    return hdsa;
}

bool GuestDsaDestroy(GuestMemory& mem, GuestHeap& heap, uint32_t hdsa) {
    std::lock_guard lock(Mutex());
    if (hdsa == 0)
        return true;
    GuestDsaHeader header{};
    if (!ReadDsaHeader(mem, hdsa, header))
        return false;
    bool ok = true;
    if (header.data_va != 0 && !heap.Free(header.data_va))
        ok = false;
    if (!heap.Free(hdsa))
        ok = false;
    return ok;
}

int32_t GuestDsaInsertItem(GuestMemory& mem, GuestHeap& heap, uint32_t hdsa, int32_t index,
                           uint32_t item_va) {
    if (item_va == 0)
        return -1;
    std::lock_guard lock(Mutex());
    GuestDsaHeader header{};
    if (!ReadDsaHeader(mem, hdsa, header) || header.item_size <= 0)
        return -1;
    if (header.count < 0 || header.count == kDpaLast)
        return -1;
    if (index < 0 || index > header.count)
        index = header.count;
    if (!DsaReserve(mem, heap, hdsa, header, uint32_t(header.count) + 1u))
        return -1;
    const uint32_t item_size = uint32_t(header.item_size);
    const uint32_t base = header.data_va;
    const uint32_t slot = base + uint32_t(index) * item_size;
    if (index < header.count) {
        const uint32_t shift = (uint32_t(header.count) - uint32_t(index)) * item_size;
        if (!CopyGuest(mem, slot + item_size, slot, shift))
            return -1;
    }
    if (!CopyGuest(mem, slot, item_va, item_size))
        return -1;
    header.count += 1;
    if (!WriteDsaHeader(mem, hdsa, header))
        return -1;
    return index;
}

uint32_t GuestDsaGetItemPtr(GuestMemory& mem, uint32_t hdsa, int32_t index) {
    std::lock_guard lock(Mutex());
    GuestDsaHeader header{};
    if (!ReadDsaHeader(mem, hdsa, header) || header.item_size <= 0)
        return 0;
    if (index < 0 || index >= header.count)
        return 0;
    return header.data_va + uint32_t(index) * uint32_t(header.item_size);
}

bool GuestDsaGetItem(GuestMemory& mem, uint32_t hdsa, int32_t index, uint32_t out_va) {
    std::lock_guard lock(Mutex());
    GuestDsaHeader header{};
    if (!ReadDsaHeader(mem, hdsa, header) || header.item_size <= 0)
        return false;
    if (index < 0 || index >= header.count || out_va == 0)
        return false;
    const uint32_t item_size = uint32_t(header.item_size);
    const uint32_t src = header.data_va + uint32_t(index) * item_size;
    return CopyGuest(mem, out_va, src, item_size);
}

bool GuestDsaSetItem(GuestMemory& mem, GuestHeap& heap, uint32_t hdsa, int32_t index,
                     uint32_t item_va) {
    if (item_va == 0)
        return false;
    std::lock_guard lock(Mutex());
    GuestDsaHeader header{};
    if (!ReadDsaHeader(mem, hdsa, header) || header.item_size <= 0)
        return false;
    if (header.count < 0 || index < 0 || index == kDpaLast)
        return false;
    if (!DsaReserve(mem, heap, hdsa, header, uint32_t(index) + 1u))
        return false;
    const uint32_t item_size = uint32_t(header.item_size);
    const uint32_t base = header.data_va;
    if (index > header.count) {
        const uint32_t gap_va = base + uint32_t(header.count) * item_size;
        const uint32_t gap = (uint32_t(index) - uint32_t(header.count)) * item_size;
        if (!ZeroGuest(mem, gap_va, gap))
            return false;
    }
    if (!CopyGuest(mem, base + uint32_t(index) * item_size, item_va, item_size))
        return false;
    if (index >= header.count) {
        header.count = index + 1;
        if (!WriteDsaHeader(mem, hdsa, header))
            return false;
    }
    return true;
}

bool GuestDsaDeleteItem(GuestMemory& mem, uint32_t hdsa, int32_t index) {
    std::lock_guard lock(Mutex());
    GuestDsaHeader header{};
    if (!ReadDsaHeader(mem, hdsa, header) || header.item_size <= 0)
        return false;
    if (index < 0 || index >= header.count)
        return false;
    const uint32_t item_size = uint32_t(header.item_size);
    const uint32_t base = header.data_va;
    const uint32_t slot = base + uint32_t(index) * item_size;
    if (index + 1 < header.count) {
        const uint32_t shift =
            (uint32_t(header.count) - uint32_t(index) - 1u) * item_size;
        if (!CopyGuest(mem, slot, slot + item_size, shift))
            return false;
    }
    header.count -= 1;
    return WriteDsaHeader(mem, hdsa, header);
}

bool GuestDsaDeleteAllItems(GuestMemory& mem, uint32_t hdsa) {
    std::lock_guard lock(Mutex());
    GuestDsaHeader header{};
    if (!ReadDsaHeader(mem, hdsa, header))
        return false;
    header.count = 0;
    return WriteDsaHeader(mem, hdsa, header);
}

}  // namespace wcecl
