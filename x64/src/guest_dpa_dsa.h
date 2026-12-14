#pragma once

#include "guest_heap.h"

#include <cstddef>
#include <cstdint>

namespace wcecl {

// 32-bit guest-side _DPA layout. WinCE binaries compiled with the inline
// <commctrl.h> macros (DPA_GetPtrCount, DPA_GetPtrPtr, DPA_FastGetPtr) read
// these fields directly at fixed offsets from the returned HDPA guest VA.
struct GuestDpaHeader {
    int32_t count;
    uint32_t items_va;
    uint32_t hheap;
    int32_t alloc;
    int32_t grow;
};

static_assert(sizeof(GuestDpaHeader) == 20, "GuestDpaHeader ABI size");
static_assert(offsetof(GuestDpaHeader, count) == 0, "DPA_GetPtrCount ABI offset");
static_assert(offsetof(GuestDpaHeader, items_va) == 4, "DPA_GetPtrPtr ABI offset");
static_assert(offsetof(GuestDpaHeader, hheap) == 8, "DPA hheap ABI offset");
static_assert(offsetof(GuestDpaHeader, alloc) == 12, "DPA alloc ABI offset");
static_assert(offsetof(GuestDpaHeader, grow) == 16, "DPA grow ABI offset");

// 32-bit guest-side _DSA layout. WinCE binaries compiled with the inline
// <commctrl.h> macros (DSA_GetItemCount) read count/data directly.
struct GuestDsaHeader {
    int32_t count;
    uint32_t data_va;
    int32_t alloc;
    int32_t item_size;
    int32_t grow;
};

static_assert(sizeof(GuestDsaHeader) == 20, "GuestDsaHeader ABI size");
static_assert(offsetof(GuestDsaHeader, count) == 0, "DSA_GetItemCount ABI offset");
static_assert(offsetof(GuestDsaHeader, data_va) == 4, "DSA data ABI offset");
static_assert(offsetof(GuestDsaHeader, alloc) == 8, "DSA alloc ABI offset");
static_assert(offsetof(GuestDsaHeader, item_size) == 12, "DSA itemSize ABI offset");
static_assert(offsetof(GuestDsaHeader, grow) == 16, "DSA grow ABI offset");

inline constexpr int32_t kGuestDpaLast = 0x7FFFFFFF;

// DPA (HDPA is the 32-bit guest VA of a GuestDpaHeader).
uint32_t GuestDpaCreate(GuestMemory& mem, GuestHeap& heap, int32_t grow);
uint32_t GuestDpaCreateEx(GuestMemory& mem, GuestHeap& heap, int32_t grow, uint32_t hheap);
bool GuestDpaDestroy(GuestMemory& mem, GuestHeap& heap, uint32_t hdpa);
int32_t GuestDpaInsertPtr(GuestMemory& mem, GuestHeap& heap, uint32_t hdpa, int32_t index,
                          uint32_t ptr_va);
uint32_t GuestDpaGetPtr(GuestMemory& mem, uint32_t hdpa, int32_t index);
bool GuestDpaSetPtr(GuestMemory& mem, GuestHeap& heap, uint32_t hdpa, int32_t index,
                    uint32_t ptr_va);
uint32_t GuestDpaDeletePtr(GuestMemory& mem, uint32_t hdpa, int32_t index);
bool GuestDpaDeleteAllPtrs(GuestMemory& mem, uint32_t hdpa);
int32_t GuestDpaGetPtrIndex(GuestMemory& mem, uint32_t hdpa, uint32_t ptr_va);

// DSA (HDSA is the 32-bit guest VA of a GuestDsaHeader).
uint32_t GuestDsaCreate(GuestMemory& mem, GuestHeap& heap, int32_t item_size, int32_t grow);
bool GuestDsaDestroy(GuestMemory& mem, GuestHeap& heap, uint32_t hdsa);
int32_t GuestDsaInsertItem(GuestMemory& mem, GuestHeap& heap, uint32_t hdsa, int32_t index,
                           uint32_t item_va);
uint32_t GuestDsaGetItemPtr(GuestMemory& mem, uint32_t hdsa, int32_t index);
bool GuestDsaGetItem(GuestMemory& mem, uint32_t hdsa, int32_t index, uint32_t out_va);
bool GuestDsaSetItem(GuestMemory& mem, GuestHeap& heap, uint32_t hdsa, int32_t index,
                     uint32_t item_va);
bool GuestDsaDeleteItem(GuestMemory& mem, uint32_t hdsa, int32_t index);
bool GuestDsaDeleteAllItems(GuestMemory& mem, uint32_t hdsa);

}  // namespace wcecl
