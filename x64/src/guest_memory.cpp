#include "guest_memory.h"

#include <algorithm>
#include <bit>
#include <cstring>
#include <windows.h>
#include <intrin.h>
#include <dynarmic/interface/A32/a32.h>

namespace wcecl {
namespace {
constexpr size_t kSpace = 0x100000000ULL;
constexpr size_t kPage = 4096;
constexpr uint8_t kRW = kRead | kWrite;

size_t RoundUp(size_t n) {
    return (n + kPage - 1) & ~(kPage - 1);
}

bool Special(size_t addr) {
    return addr == kKDataPageBase || addr == kReturnSentinel / kPage * kPage ||
           (addr >= 0xF0000000u && addr < 0xF1000000u);
}
}  // namespace

GuestMemory::GuestMemory() {
    base_ = static_cast<uint8_t*>(VirtualAlloc(nullptr, kSpace, MEM_RESERVE, PAGE_NOACCESS));
    if (!base_) throw std::bad_alloc();
}

GuestMemory::~GuestMemory() {
    VirtualFree(base_, 0, MEM_RELEASE);
}

void GuestMemory::Refresh(size_t i) {
    const auto& p = pages_[i];
    const size_t addr = i * kPage;
    const bool fast = p.committed && (p.prot & kRW) == kRW && !p.executed && !Special(addr);
    (*table_)[i] = fast ? base_ + addr : nullptr;
}

bool GuestMemory::Check(size_t addr, size_t size, uint8_t prot, bool* executed) {
    if (!size || size > kSpace - addr) return false;
    for (size_t i = addr / kPage; i < RoundUp(addr + size) / kPage; ++i) {
        const auto& p = pages_[i];
        if (!p.committed || (p.prot & prot) != prot) return false;
        if (executed && p.executed) *executed = true;
    }
    return true;
}

bool GuestMemory::Contains(uint32_t addr, size_t size) {
    auto it = regions_.upper_bound(addr);
    if (it == regions_.begin()) return false;
    --it;
    return addr + size <= it->first + it->second;
}

// The caller holds mutex_ and supplies a page-aligned range.
bool GuestMemory::Map(uint32_t addr, size_t size, uint8_t prot, bool reserve, bool commit) {
    if (reserve) {
        auto next = regions_.lower_bound(addr);
        if (next != regions_.end() && next->first < addr + size) return false;
        if (next != regions_.begin()) {
            auto prev = std::prev(next);
            if (prev->first + prev->second > addr) return false;
        }
        regions_.emplace(addr, size);
        original_[addr] = prot;
    } else if (!Contains(addr, size)) return false;
    if (!commit) return true;
    if (!VirtualAlloc(base_ + addr, size, MEM_COMMIT, PAGE_READWRITE)) {
        if (reserve) { regions_.erase(addr); original_.erase(addr); }
        return false;
    }
    for (size_t a = addr; a < addr + size; a += kPage) {
        auto& p = pages_[a / kPage];
        if (!p.committed) p = {prot, true, false};
        Refresh(a / kPage);
    }
    return true;
}

uint32_t GuestMemory::AllocateVirtual(uint32_t addr, size_t size, uint8_t prot, bool reserve, bool commit) {
    if ((!reserve && !commit) || !size || size > kSpace - addr) return 0;
    if (!addr) return AllocateRange(size, prot, 0x10000000, 0x6FFFFFFF, commit);
    auto start = addr & ~0xFFFu;
    size = RoundUp(addr + size) - start;
    std::unique_lock lock(mutex_);
    if (!start || !Map(start, size, prot, reserve, commit)) return 0;
    lock.unlock();
    if (commit && (prot & kExec)) InvalidateCodeRange(start, size);
    return start;
}

bool GuestMemory::AllocateAt(uint32_t addr, size_t size, uint8_t prot) {
    if (addr % kPage || !size || size > kSpace - addr) return false;
    std::unique_lock lock(mutex_);
    if (!Map(addr, RoundUp(size), prot, true, true)) return false;
    lock.unlock();
    // Dynarmic can cache a NoExecuteFault for a previously unmapped address.
    if (prot & kExec) InvalidateCodeRange(addr, RoundUp(size));
    return true;
}

uint32_t GuestMemory::Allocate(size_t size, uint8_t prot, uint32_t min_addr, uint32_t max_addr) {
    return AllocateRange(size, prot, min_addr, max_addr, true);
}

uint32_t GuestMemory::AllocateRange(size_t size, uint8_t prot, uint32_t min_addr,
                                    uint32_t max_addr, bool commit) {
    if (!size || size > kSpace) return 0;
    std::unique_lock lock(mutex_);
    size = RoundUp(size);
    size_t addr = std::max(kPage, RoundUp(min_addr));
    for (auto [start, length] : regions_) {
        if (addr + size <= start) break;
        addr = std::max(addr, start + length);
    }
    if (addr + size > size_t(max_addr) + 1 || !Map(uint32_t(addr), size, prot, true, commit)) return 0;
    lock.unlock();
    if (prot & kExec) InvalidateCodeRange(static_cast<uint32_t>(addr), size);
    return static_cast<uint32_t>(addr);
}

bool GuestMemory::Free(uint32_t addr) {
    return Unmap(addr, 0, true);
}

bool GuestMemory::Decommit(uint32_t addr, size_t size) {
    if (size > kSpace - addr) return false;
    return Unmap(addr, size, false);
}

bool GuestMemory::Unmap(uint32_t addr, size_t size, bool release) {
    std::unique_lock lock(mutex_);
    if (!size) {
        auto it = regions_.find(addr);
        if (it == regions_.end()) return false;
        size = it->second;
    } else {
        size = RoundUp(addr + size) - (addr & ~0xFFFu);
        addr &= ~0xFFFu;
        if (!Contains(addr, size)) return false;
    }
    if (!VirtualFree(base_ + addr, size, MEM_DECOMMIT)) return false;
    if (release) { regions_.erase(addr); original_.erase(addr); }
    bool executed = false;
    for (size_t a = addr; a < addr + size; a += kPage) {
        auto& page = pages_[a / kPage];
        executed |= page.executed;
        page = {};
        Refresh(a / kPage);
    }
    lock.unlock();
    if (executed) InvalidateCodeRange(addr, size);
    return true;
}

GuestMemory::Region GuestMemory::Query(uint32_t addr) {
    std::lock_guard lock(mutex_);
    const auto base = addr & ~4095u;
    auto next = regions_.upper_bound(addr);
    if (!Contains(addr, 1)) {
        const auto end = next == regions_.end() ? kSpace : next->first;
        return {base, 0, uint32_t(std::min<size_t>(end - base, 0xfffff000u)), 0, 0, false};
    }
    auto [start, length] = *std::prev(next);
    const auto& page = pages_[base / kPage];
    size_t end = size_t(base) + kPage;
    while (end < start + length) {
        const auto& p = pages_[end / kPage];
        if (p.committed != page.committed || p.prot != page.prot) break;
        end += kPage;
    }
    return {base, start, uint32_t(end - base), original_.at(start), page.prot, page.committed};
}

bool GuestMemory::Protect(uint32_t addr, size_t size, uint8_t prot) {
    std::unique_lock lock(mutex_);
    if (!Check(addr, size, 0)) return false;
    const size_t first = addr / kPage;
    const size_t end = RoundUp(addr + size) / kPage;
    bool changed = false;
    for (size_t i = first; i < end; ++i) {
        changed |= ((pages_[i].prot ^ prot) & (kRead | kExec)) != 0;
        pages_[i].prot = prot;
        Refresh(i);
    }
    lock.unlock();
    if (changed) InvalidateCodeRange(static_cast<uint32_t>(first * kPage), (end - first) * kPage);
    return true;
}

void GuestMemory::RegisterJit(Dynarmic::A32::Jit* jit) {
    std::lock_guard lock(jit_mutex_);
    jits_.insert(jit);
}

void GuestMemory::UnregisterJit(Dynarmic::A32::Jit* jit) {
    std::lock_guard lock(jit_mutex_);
    jits_.erase(jit);
}

void GuestMemory::InvalidateCodeRange(uint32_t addr, size_t size) {
    if (!size || size > kSpace - addr) return;
    std::lock_guard lock(jit_mutex_);
    for (auto* jit : jits_) jit->InvalidateCacheRange(addr, size);
}

void GuestMemory::MarkExecuted(size_t i) {
    if (pages_[i].committed && !pages_[i].executed) {
        pages_[i].executed = true;
        Refresh(i);
    }
}

void GuestMemory::MarkExecutedPage(uint32_t addr) {
    std::lock_guard lock(mutex_);
    MarkExecuted(addr / kPage);
}

bool GuestMemory::ReadBytes(uint32_t addr, void* dst, size_t size) {
    std::lock_guard lock(mutex_);
    if (!Check(addr, size, kRead)) return false;
    std::memcpy(dst, base_ + addr, size);
    return true;
}

bool GuestMemory::TryReadCode32(uint32_t addr, uint32_t& out) {
    std::lock_guard lock(mutex_);
    if (!Check(addr, sizeof(out), kRead | kExec)) return false;
    MarkExecuted(addr / kPage);
    MarkExecuted((size_t(addr) + 3) / kPage);
    std::memcpy(&out, base_ + addr, sizeof(out));
    return true;
}

bool GuestMemory::TryReadWinCeCode32(uint32_t addr, uint32_t& out) {
    std::lock_guard lock(mutex_);
    // WinCE ARMv4/ARMv5 has no hardware NX bit: ATL/WTL CWndProcThunk executes
    // ARM trampolines from committed readable heap/.data pages. Keep virtual
    // data exports (0x6F000000..0x6FFFFFFF) non-executable.
    const uint8_t req = (addr >= 0x6F000000u && addr <= 0x6FFFFFFFu) ? (kRead | kExec) : kRead;
    if (!Check(addr, sizeof(out), req)) return false;
    MarkExecuted(addr / kPage);
    MarkExecuted((size_t(addr) + 3) / kPage);
    std::memcpy(&out, base_ + addr, sizeof(out));
    return true;
}

template<class F>
bool GuestMemory::Modify(uint32_t addr, size_t size, uint8_t prot, F modify) {
    bool executed = false;
    {
        std::lock_guard lock(mutex_);
        if (!Check(addr, size, prot, &executed)) return false;
        modify(base_ + addr);
    }
    if (executed) InvalidateCodeRange(addr, size);
    return true;
}

bool GuestMemory::WriteBytes(uint32_t addr, const void* src, size_t size) {
    return Modify(addr, size, kWrite, [&](auto* p) { std::memcpy(p, src, size); });
}

bool GuestMemory::Atomic32(uint32_t addr, AtomicOp op, uint32_t value, uint32_t compare,
                           uint32_t& result) {
    return !(addr & 3) && Modify(addr, 4, kWrite, [&](auto* p) {
        auto word = reinterpret_cast<LONG*>(p);
        switch (op) {
        case AtomicOp::Increment: result = InterlockedIncrement(word); break;
        case AtomicOp::Decrement: result = InterlockedDecrement(word); break;
        case AtomicOp::Exchange: result = InterlockedExchange(word, value); break;
        case AtomicOp::CompareExchange: result = InterlockedCompareExchange(word, value, compare); break;
        }
    });
}

bool GuestMemory::AtomicSwap32(uint32_t addr, uint32_t value, uint32_t& old) {
    return Modify(addr & ~3u, 4, kRW, [&](auto* p) {
        uint32_t word = InterlockedExchange(reinterpret_cast<LONG*>(p), value);
        old = std::rotr(word, (addr & 3) * 8);
    });
}

bool GuestMemory::AtomicSwap8(uint32_t addr, uint8_t value, uint8_t& old) {
    return Modify(addr, 1, kRW, [&](auto* p) {
        old = _InterlockedExchange8(reinterpret_cast<char*>(p), value);
    });
}

}  // namespace wcecl
