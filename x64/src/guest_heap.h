#pragma once

#include "guest_memory.h"

#include <array>
#include <cstdint>
#include <memory>
#include <mutex>
#include <unordered_map>
#include <vector>

namespace wcecl {

class GuestHeap {
public:
    explicit GuestHeap(GuestMemory& mem, uint32_t min_addr = 0x20000000u,
                       uint32_t max_addr = 0x3FFFFFFFu);
    ~GuestHeap();

    GuestHeap(const GuestHeap&) = delete;
    GuestHeap& operator=(const GuestHeap&) = delete;

    uint32_t Alloc(uint32_t size, bool zero_init = false);
    uint32_t ReAlloc(uint32_t va, uint32_t new_size, bool zero_init = false,
                     bool in_place_only = false);
    bool Free(uint32_t va);
    uint32_t Size(uint32_t va);
    bool Contains(uint32_t va);

private:
    struct Block;
    struct Slab;
    struct Large {
        uint32_t size{};
        uint32_t capacity{};
    };

    static constexpr uint32_t kSlabSize = 256u * 1024u;
    static constexpr uint32_t kMaxSmall = 32u * 1024u;
    static constexpr uint32_t kPageSize = 4096u;

    uint32_t AllocLocked(uint32_t size, bool zero_init);
    uint32_t AllocLargeLocked(uint32_t size, bool zero_init);
    uint32_t CarveLocked(Slab* slab, Block* block, uint32_t requested, uint32_t need);
    uint32_t SizeLocked(uint32_t va) const;
    bool FreeLocked(uint32_t va);
    bool Extend(Block* block, uint32_t need);
    static uint32_t BinIndex(uint32_t size);
    void InsertFree(Block* block);
    void UnlinkFree(Block* block);
    Block* FindFree(uint32_t need) const;
    void SplitTail(Block* block, uint32_t need);
    void MergeNext(Block* block);
    void ZeroRangeLocked(uint32_t va, uint32_t size);
    void CopyRangeLocked(uint32_t dst, uint32_t src, uint32_t size);
    Slab* NewSlabLocked();

    GuestMemory& mem_;
    uint32_t min_addr_;
    uint32_t max_addr_;
    std::mutex mutex_;
    // One bit per aligned request size, one summary bit per group of 64.
    std::array<Block*, 4096> free_bins_{};
    std::array<uint64_t, 64> free_masks_{};
    uint64_t free_groups_{};
    std::vector<std::unique_ptr<Slab>> slabs_;
    std::unordered_map<uint32_t, Block*> blocks_;
    std::unordered_map<uint32_t, Large> larges_;
};

}  // namespace wcecl
