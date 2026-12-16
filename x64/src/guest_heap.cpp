#include "guest_heap.h"

#include <algorithm>
#include <bit>

namespace wcecl {
namespace {

constexpr uint32_t kAlign = 8;
constexpr uint8_t kRw = kRead | kWrite;

uint64_t AlignUp(uint64_t value, uint64_t alignment) {
    return (value + alignment - 1) & ~(alignment - 1);
}

}  // namespace

struct GuestHeap::Block {
    Slab* slab{};
    uint32_t offset{};
    uint32_t size{};
    uint32_t requested{};
    bool free{};
    Block* prev{};
    Block* next{};
    Block* free_prev{};
    Block* free_next{};
};

struct GuestHeap::Slab {
    uint32_t base{};
    uint32_t size{};
    Block* head{};

    Slab(uint32_t base_addr, uint32_t slab_size) : base(base_addr), size(slab_size) {
        head = new Block{this, 0, slab_size, 0, true, nullptr, nullptr};
    }
    ~Slab() {
        while (head) {
            Block* next = head->next;
            delete head;
            head = next;
        }
    }
    Slab(const Slab&) = delete;
    Slab& operator=(const Slab&) = delete;
};

GuestHeap::GuestHeap(GuestMemory& mem, uint32_t min_addr, uint32_t max_addr)
    : mem_(mem), min_addr_(min_addr), max_addr_(max_addr) {}

GuestHeap::~GuestHeap() {
    for (const auto& slab : slabs_) mem_.Free(slab->base);
    for (const auto& entry : larges_) mem_.Free(entry.first);
    slabs_.clear();
    blocks_.clear();
    larges_.clear();
}

GuestHeap::Slab* GuestHeap::NewSlabLocked() {
    const uint32_t base = mem_.Allocate(kSlabSize, kRw, min_addr_, max_addr_);
    if (!base) return nullptr;
    // Fresh CE small blocks can contain stale bytes. Use a deterministic
    // fill for new slabs, then honor explicit zero-init requests at allocation.
    if (!mem_.FillBytes(base, 0xCD, kSlabSize)) {
        mem_.Free(base);
        return nullptr;
    }
    slabs_.push_back(std::make_unique<Slab>(base, kSlabSize));
    InsertFree(slabs_.back()->head);
    return slabs_.back().get();
}

uint32_t GuestHeap::BinIndex(uint32_t size) {
    // Larger spans can satisfy every small request, so share the final bin.
    static_assert(kMaxSmall / kAlign == 64 * 64);
    return std::min(size, kMaxSmall) / kAlign - 1;
}

void GuestHeap::InsertFree(Block* block) {
    const auto bin = BinIndex(block->size);
    Block*& head = free_bins_[bin];
    block->free_prev = nullptr;
    block->free_next = head;
    if (head) head->free_prev = block;
    head = block;
    free_masks_[bin / 64] |= 1ULL << (bin % 64);
    free_groups_ |= 1ULL << (bin / 64);
}

void GuestHeap::UnlinkFree(Block* block) {
    const auto bin = BinIndex(block->size);
    if (block->free_prev) block->free_prev->free_next = block->free_next;
    else free_bins_[bin] = block->free_next;
    if (block->free_next) block->free_next->free_prev = block->free_prev;
    block->free_prev = block->free_next = nullptr;
    if (!free_bins_[bin]) {
        auto& mask = free_masks_[bin / 64];
        mask &= ~(1ULL << (bin % 64));
        if (!mask) free_groups_ &= ~(1ULL << (bin / 64));
    }
}

GuestHeap::Block* GuestHeap::FindFree(uint32_t need) const {
    const auto bin = BinIndex(need);
    auto group = bin / 64;
    auto candidates = free_masks_[group] & (~0ULL << (bin % 64));
    if (!candidates) {
        const auto higher = free_groups_ & ((~1ULL) << group);
        if (!higher) return nullptr;
        group = std::countr_zero(higher);
        candidates = free_masks_[group];
    }
    return free_bins_[group * 64 + std::countr_zero(candidates)];
}

void GuestHeap::SplitTail(Block* block, uint32_t need) {
    if (block->size == need) return;
    Block* tail = new Block{block->slab, block->offset + need, block->size - need, 0,
                            true, block, block->next};
    if (block->next) block->next->prev = tail;
    block->next = tail;
    block->size = need;
    InsertFree(tail);
}

uint32_t GuestHeap::CarveLocked(Slab* slab, Block* block, uint32_t requested, uint32_t need) {
    UnlinkFree(block);
    SplitTail(block, need);
    block->free = false;
    block->requested = requested;
    const uint32_t va = slab->base + block->offset;
    blocks_.emplace(va, block);
    return va;
}

uint32_t GuestHeap::AllocLargeLocked(uint32_t size, bool zero_init) {
    const uint32_t va = mem_.Allocate(size, kRw, min_addr_, max_addr_);
    if (!va) return 0;
    const uint64_t capacity = AlignUp(size, kPageSize);
    larges_.emplace(va, Large{size, uint32_t(capacity)});
    if (zero_init) ZeroRangeLocked(va, size);
    return va;
}

uint32_t GuestHeap::AllocLocked(uint32_t size, bool zero_init) {
    if (size > kMaxSmall) return AllocLargeLocked(size, zero_init);
    const auto need = uint32_t(AlignUp(std::max(size, kAlign), kAlign));
    Block* block = FindFree(need);
    if (!block) {
        Slab* slab = NewSlabLocked();
        if (!slab) return 0;
        block = slab->head;
    }
    const uint32_t va = CarveLocked(block->slab, block, size, need);
    if (zero_init) ZeroRangeLocked(va, size);
    return va;
}

uint32_t GuestHeap::Alloc(uint32_t size, bool zero_init) {
    std::lock_guard lock(mutex_);
    return AllocLocked(size, zero_init);
}

void GuestHeap::MergeNext(Block* block) {
    Block* next = block->next;
    if (!next || !next->free) return;
    UnlinkFree(next);
    block->size += next->size;
    block->next = next->next;
    if (block->next) block->next->prev = block;
    delete next;
}

bool GuestHeap::Extend(Block* block, uint32_t need) {
    // Free neighbors are always coalesced.
    Block* next = block->next;
    if (!next || !next->free || block->size + next->size < need) return false;
    MergeNext(block);
    SplitTail(block, need);
    return true;
}

bool GuestHeap::FreeLocked(uint32_t va) {
    auto it = blocks_.find(va);
    if (it != blocks_.end()) {
        Block* block = it->second;
        blocks_.erase(it);
        block->free = true;
        block->requested = 0;
        MergeNext(block);
        InsertFree(block);
        if (block->prev && block->prev->free) {
            block = block->prev;
            UnlinkFree(block);
            MergeNext(block);
            InsertFree(block);
        }
        return true;
    }
    auto large = larges_.find(va);
    if (large == larges_.end()) return false;
    larges_.erase(large);
    return mem_.Free(va);
}

bool GuestHeap::Free(uint32_t va) {
    if (!va) return true;
    std::lock_guard lock(mutex_);
    return FreeLocked(va);
}

uint32_t GuestHeap::ReAlloc(uint32_t va, uint32_t new_size, bool zero_init, bool in_place_only) {
    if (!va) return 0;
    std::lock_guard lock(mutex_);
    auto it = blocks_.find(va);
    if (it != blocks_.end()) {
        Block* block = it->second;
        const uint32_t old_size = block->requested;
        uint64_t need = AlignUp(new_size, kAlign);
        if (need == 0) need = kAlign;
        if (need > UINT32_MAX) return 0;
        const bool grows = new_size > old_size;
        if (need <= block->size ||
            (new_size <= kMaxSmall && Extend(block, uint32_t(need)))) {
            block->requested = new_size;
            if (zero_init && grows) ZeroRangeLocked(va + old_size, new_size - old_size);
            return va;
        }
        if (in_place_only) return 0;
        const uint32_t moved = AllocLocked(new_size, false);
        if (!moved) return 0;
        CopyRangeLocked(moved, va, std::min(old_size, new_size));
        if (zero_init && grows) ZeroRangeLocked(moved + old_size, new_size - old_size);
        FreeLocked(va);
        return moved;
    }
    auto large = larges_.find(va);
    if (large == larges_.end()) return 0;
    const uint32_t old_size = large->second.size;
    const bool grows = new_size > old_size;
    if (new_size <= large->second.capacity) {
        large->second.size = new_size;
        if (zero_init && grows) ZeroRangeLocked(va + old_size, new_size - old_size);
        return va;
    }
    if (in_place_only) return 0;
    const uint32_t moved = AllocLocked(new_size, false);
    if (!moved) return 0;
    CopyRangeLocked(moved, va, std::min(old_size, new_size));
    if (zero_init && grows) ZeroRangeLocked(moved + old_size, new_size - old_size);
    FreeLocked(va);
    return moved;
}

uint32_t GuestHeap::SizeLocked(uint32_t va) const {
    auto block = blocks_.find(va);
    if (block != blocks_.end()) return block->second->requested;
    auto large = larges_.find(va);
    if (large != larges_.end()) return large->second.size;
    return UINT32_MAX;
}

uint32_t GuestHeap::Size(uint32_t va) {
    std::lock_guard lock(mutex_);
    return SizeLocked(va);
}

bool GuestHeap::Contains(uint32_t va) {
    std::lock_guard lock(mutex_);
    return blocks_.contains(va) || larges_.contains(va);
}

void GuestHeap::ZeroRangeLocked(uint32_t va, uint32_t size) {
    mem_.FillBytes(va, 0, size);
}

void GuestHeap::CopyRangeLocked(uint32_t dst, uint32_t src, uint32_t size) {
    mem_.MoveBytes(dst, src, size);
}

}  // namespace wcecl
