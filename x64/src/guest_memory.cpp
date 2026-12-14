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

bool GuestMemory::Commit(size_t addr, size_t size, uint8_t prot) {
    for (size_t a = addr; a < addr + size; a += kPage)
        if (pages_[a / kPage].committed) return false;

    regions_.emplace(static_cast<uint32_t>(addr), size);
    if (!VirtualAlloc(base_ + addr, size, MEM_COMMIT, PAGE_READWRITE)) {
        regions_.erase(static_cast<uint32_t>(addr));
        return false;
    }
    for (size_t a = addr; a < addr + size; a += kPage) {
        pages_[a / kPage] = {prot, true, false};
        Refresh(a / kPage);
    }
    return true;
}

bool GuestMemory::AllocateAt(uint32_t addr, size_t size, uint8_t prot) {
    if (addr % kPage || !size || size > kSpace - addr) return false;
    std::unique_lock lock(mutex_);
    if (!Commit(addr, RoundUp(size), prot)) return false;
    lock.unlock();
    // Dynarmic can cache a NoExecuteFault for a previously unmapped address.
    if (prot & kExec) InvalidateCodeRange(addr, RoundUp(size));
    return true;
}

uint32_t GuestMemory::Allocate(size_t size, uint8_t prot, uint32_t min_addr, uint32_t max_addr) {
    if (!size || size > kSpace) return 0;
    std::unique_lock lock(mutex_);
    size = RoundUp(size);
    size_t addr = std::max(kPage, RoundUp(min_addr));
    for (auto [start, length] : regions_) {
        if (addr + size <= start) break;
        addr = std::max(addr, start + length);
    }
    if (addr + size > size_t(max_addr) + 1 || !Commit(addr, size, prot)) return 0;
    lock.unlock();
    if (prot & kExec) InvalidateCodeRange(static_cast<uint32_t>(addr), size);
    return static_cast<uint32_t>(addr);
}

bool GuestMemory::Free(uint32_t addr) {
    std::unique_lock lock(mutex_);
    auto it = regions_.find(addr);
    if (it == regions_.end()) return false;
    const size_t size = it->second;
    if (!VirtualFree(base_ + addr, size, MEM_DECOMMIT)) return false;
    regions_.erase(it);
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
