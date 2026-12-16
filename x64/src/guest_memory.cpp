#include "guest_memory.h"

#include <algorithm>
#include <bit>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <exception>
#include <type_traits>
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

bool IsWinCeCodeReadable(size_t page_addr, uint8_t prot) {
    return (prot & kExec) ||
           ((prot & kRead) && !(page_addr >= 0x6F000000u && page_addr <= 0x6FFFFFFFu));
}
}  // namespace

GuestMemory::GuestMemory() {
    // Leave the trailing page reserved to catch unaligned fastmem accesses past 4 GiB.
    base_ = static_cast<uint8_t*>(VirtualAlloc(nullptr, kSpace + kPage, MEM_RESERVE, PAGE_NOACCESS));
    if (!base_) throw std::bad_alloc();
}

GuestMemory::~GuestMemory() {
    VirtualFree(base_, 0, MEM_RELEASE);
}

DWORD GuestMemory::HostProt(const Page& p, size_t addr) {
    if (!p.committed || Special(addr) || !(p.prot & kRead)) return PAGE_NOACCESS;
    return (p.prot & kWrite) && !p.executed ? PAGE_READWRITE : PAGE_READONLY;
}

void GuestMemory::SyncProtection(size_t first, size_t end, bool was_writable) {
    while (first < end) {
        const DWORD prot = HostProt(pages_[first], first * kPage);
        size_t next = first + 1;
        while (next < end && HostProt(pages_[next], next * kPage) == prot) ++next;
        DWORD old;
        // Continuing with stale permissions could bypass guest access checks.
        if ((!was_writable || prot != PAGE_READWRITE) &&
            !VirtualProtect(base_ + first * kPage, (next - first) * kPage, prot, &old)) {
            std::fprintf(stderr,
                         "[wcecl_x64] GuestMemory::SyncProtection VirtualProtect failed: "
                         "addr=0x%08zX size=0x%zX prot=0x%lX gle=%lu\n",
                         first * kPage, (next - first) * kPage,
                         static_cast<unsigned long>(prot),
                         static_cast<unsigned long>(GetLastError()));
            std::fflush(stderr);
            std::terminate();
        }
        first = next;
    }
}

void GuestMemory::Refresh(size_t i) {
    const size_t addr = i * kPage;
    const bool fast = HostProt(pages_[i], addr) == PAGE_READWRITE;
    (*table_)[i] = fast ? base_ + addr : nullptr;
}

bool GuestMemory::Check(size_t addr, size_t size, uint8_t prot, bool* executed,
                        bool* needs_write_access) {
    if (!size || size > kSpace - addr) return false;
    for (size_t i = addr / kPage; i < RoundUp(addr + size) / kPage; ++i) {
        const auto& p = pages_[i];
        if (!p.committed || (p.prot & prot) != prot) return false;
        if (needs_write_access) {
            if (HostProt(p, i * kPage) != PAGE_READWRITE) *needs_write_access = true;
        } else if ((prot & kRead) && Special(i * kPage)) {
            // Special reads require CPU-specific handling (e.g. per-thread KData).
            return false;
        }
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
bool GuestMemory::Map(uint32_t addr, size_t size, uint8_t prot, bool reserve, bool commit,
                      bool* need_invalidate) {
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
        const bool was_faulted = p.exec_faulted;
        if (!p.committed) p = {prot, true, false, was_faulted};
        if (was_faulted && IsWinCeCodeReadable(a, prot)) {
            p.exec_faulted = false;
            if (need_invalidate) *need_invalidate = true;
        }
        if ((prot & kExec) && need_invalidate) *need_invalidate = true;
        Refresh(a / kPage);
    }
    SyncProtection(addr / kPage, (addr + size) / kPage, true);
    return true;
}

uint32_t GuestMemory::AllocateVirtual(uint32_t addr, size_t size, uint8_t prot, bool reserve, bool commit) {
    if ((!reserve && !commit) || !size || size > kSpace - addr) return 0;
    if (!addr) return AllocateRange(size, prot, 0x10000000, 0x6FFFFFFF, commit);
    auto start = addr & ~0xFFFu;
    size = RoundUp(addr + size) - start;
    bool need_invalidate = false;
    std::unique_lock lock(mutex_);
    if (!start || !Map(start, size, prot, reserve, commit, &need_invalidate)) return 0;
    lock.unlock();
    if (need_invalidate) InvalidateCodeRange(start, size);
    return start;
}

bool GuestMemory::AllocateAt(uint32_t addr, size_t size, uint8_t prot) {
    if (addr % kPage || !size || size > kSpace - addr) return false;
    const size_t rounded = RoundUp(size);
    bool need_invalidate = false;
    std::unique_lock lock(mutex_);
    if (!Map(addr, rounded, prot, true, true, &need_invalidate)) return false;
    lock.unlock();
    // Dynarmic can cache a NoExecuteFault for a previously unmapped address.
    if (need_invalidate) InvalidateCodeRange(addr, rounded);
    return true;
}

uint32_t GuestMemory::Allocate(size_t size, uint8_t prot, uint32_t min_addr, uint32_t max_addr) {
    return AllocateRange(size, prot, min_addr, max_addr, true);
}

uint32_t GuestMemory::AllocateRange(size_t size, uint8_t prot, uint32_t min_addr,
                                    uint32_t max_addr, bool commit) {
    if (!size || size > kSpace) return 0;
    bool need_invalidate = false;
    std::unique_lock lock(mutex_);
    size = RoundUp(size);
    size_t addr = std::max(kPage, RoundUp(min_addr));
    for (auto [start, length] : regions_) {
        if (addr + size <= start) break;
        addr = std::max(addr, start + length);
    }
    if (addr + size > size_t(max_addr) + 1 ||
        !Map(uint32_t(addr), size, prot, true, commit, &need_invalidate)) return 0;
    lock.unlock();
    if (need_invalidate) InvalidateCodeRange(static_cast<uint32_t>(addr), size);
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
    std::shared_lock lock(mutex_);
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
        if (pages_[i].exec_faulted && IsWinCeCodeReadable(i * kPage, prot)) {
            pages_[i].exec_faulted = false;
            changed = true;
        }
        pages_[i].prot = prot;
        Refresh(i);
    }
    SyncProtection(first, end);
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
        SyncProtection(i, i + 1);
    }
}

void GuestMemory::MarkExecutedPage(uint32_t addr) {
    std::unique_lock lock(mutex_);
    MarkExecuted(addr / kPage);
}

void GuestMemory::MarkExecFaulted(uint32_t vaddr) {
    std::unique_lock lock(mutex_);
    pages_[vaddr / kPage].exec_faulted = true;
}

bool GuestMemory::ReadBytes(uint32_t addr, void* dst, size_t size) {
    std::shared_lock lock(mutex_);
    if (!Check(addr, size, kRead)) return false;
    std::memcpy(dst, base_ + addr, size);
    return true;
}

bool GuestMemory::TryReadCode32(uint32_t addr, uint32_t& out) {
    return ReadCode(addr, out, kRead | kExec);
}

bool GuestMemory::TryReadWinCeCode32(uint32_t addr, uint32_t& out) {
    // WinCE ARMv4/ARMv5 has no hardware NX bit: ATL/WTL CWndProcThunk executes
    // ARM trampolines from committed readable heap/.data pages. Keep virtual
    // data exports (0x6F000000..0x6FFFFFFF) non-executable.
    const uint8_t req = (addr >= 0x6F000000u && addr <= 0x6FFFFFFFu) ? (kRead | kExec) : kRead;
    return ReadCode(addr, out, req);
}

bool GuestMemory::ReadCode(uint32_t addr, uint32_t& out, uint8_t req) {
    {
        std::shared_lock lock(mutex_);
        if (!Check(addr, sizeof(out), req)) return false;
        if (pages_[addr / kPage].executed && pages_[(size_t(addr) + 3) / kPage].executed) {
            std::memcpy(&out, base_ + addr, sizeof(out));
            return true;
        }
    }
    // Mappings may have changed while switching locks.
    std::unique_lock lock(mutex_);
    if (!Check(addr, sizeof(out), req)) return false;
    MarkExecuted(addr / kPage);
    MarkExecuted((size_t(addr) + 3) / kPage);
    std::memcpy(&out, base_ + addr, sizeof(out));
    return true;
}

template<class F>
bool GuestMemory::Modify(uint32_t addr, size_t size, uint8_t prot, F modify, const uint32_t* src) {
    bool executed, needs_write_access;
    auto validate = [&] {
        executed = needs_write_access = false;
        return (!src || Check(*src, size, kRead)) &&
               Check(addr, size, prot, &executed, &needs_write_access);
    };
    {
        std::shared_lock lock(mutex_);
        if (!validate()) return false;
        if (!needs_write_access) {
            modify(base_ + addr);
            return true;
        }
    }
    std::unique_lock lock(mutex_);
    if (!validate()) return false;
    DWORD old;
    if (needs_write_access && !VirtualProtect(base_ + addr, size, PAGE_READWRITE, &old)) return false;
    modify(base_ + addr);
    if (needs_write_access) SyncProtection(addr / kPage, RoundUp(addr + size) / kPage, true);
    lock.unlock();
    if (executed) InvalidateCodeRange(addr, size);
    return true;
}

bool GuestMemory::WriteBytes(uint32_t addr, const void* src, size_t size) {
    return Modify(addr, size, kWrite, [&](auto* p) { std::memcpy(p, src, size); });
}

bool GuestMemory::FillBytes(uint32_t addr, uint8_t value, size_t size) {
    return !size || Modify(addr, size, kWrite, [&](auto* p) { std::memset(p, value, size); });
}

bool GuestMemory::MoveBytes(uint32_t dst, uint32_t src, size_t size) {
    return !size || Modify(dst, size, kWrite, [&](auto* p) {
        std::memmove(p, base_ + src, size);
    }, &src);
}

bool GuestMemory::CompareBytes(uint32_t a, uint32_t b, size_t size, int& out) {
    if (!size) {
        out = 0;
        return true;
    }
    std::shared_lock lock(mutex_);
    if (!Check(a, size, kRead) || !Check(b, size, kRead)) return false;
    out = std::memcmp(base_ + a, base_ + b, size);
    return true;
}

namespace {
template<class C>
const C* FindUnit(const C* data, C ch, size_t count) {
    if constexpr (sizeof(C) == 1)
        return static_cast<const C*>(std::memchr(data, ch, count));
    else
        return std::wmemchr(data, ch, count);
}
}  // namespace

// Caller holds a shared mapping lock. Keep the address wide to stop at 4 GiB.
template<class C>
struct GuestMemory::StringCursor {
    GuestMemory& mem;
    size_t addr;
    size_t checked_end = 0;
    C scratch[sizeof(C) == 1 ? 1 : kPage / sizeof(C)];

    StringCursor(GuestMemory& memory, uint32_t start) : mem(memory), addr(start) {}

    bool Readable(size_t pos) {
        if (pos < checked_end) return true;
        if (pos >= kSpace) return false;
        const auto& page = mem.pages_[pos / kPage];
        if (HostProt(page, pos / kPage * kPage) == PAGE_NOACCESS) return false;
        checked_end = (pos / kPage + 1) * kPage;
        return true;
    }

    const C* Chunk(size_t& count) {
        if (!Readable(addr)) return nullptr;
        auto* bytes = mem.base_ + addr;
        const size_t whole = (checked_end - addr) / sizeof(C);
        if constexpr (sizeof(C) > 1) {
            if (addr % alignof(C)) {
                // Only touch the next page when the split character is needed.
                if (!whole && !Readable(checked_end)) return nullptr;
                count = std::min(count, whole ? whole : size_t{1});
                std::memcpy(scratch, bytes, count * sizeof(C));
                return scratch;
            }
        }
        count = std::min(count, whole);
        return reinterpret_cast<const C*>(bytes);
    }
};

template<class C>
bool GuestMemory::ScanString(uint32_t addr, size_t limit, size_t& length,
                             std::basic_string<C>* out) {
    std::shared_lock lock(mutex_);
    if (out) out->clear();
    length = 0;
    StringCursor<C> cursor(*this, addr);
    while (length < limit) {
        size_t count = limit - length;
        const C* data = cursor.Chunk(count);
        if (!data) return false;
        const C* end = FindUnit(data, C{}, count);
        if (end) count = end - data;
        if (out) out->append(data, count);
        length += count;
        if (end) return true;
        cursor.addr += count * sizeof(C);
    }
    return sizeof(C) == 1;
}

bool GuestMemory::ReadStringA(uint32_t addr, std::string& out, size_t limit) {
    size_t length;
    return ScanString(addr, limit, length, &out);
}

bool GuestMemory::ReadStringW(uint32_t addr, std::wstring& out, size_t limit) {
    size_t length;
    return ScanString(addr, limit, length, &out);
}

size_t GuestMemory::StrLenA(uint32_t addr, size_t limit) {
    size_t length;
    ScanString<char>(addr, limit, length);
    return length;
}

size_t GuestMemory::StrLenW(uint32_t addr, size_t limit) {
    size_t length;
    return ScanString<wchar_t>(addr, limit, length) ? length : 0;
}

template<class C>
int GuestMemory::CompareStrings(uint32_t a, uint32_t b, size_t limit) {
    std::shared_lock lock(mutex_);
    StringCursor<C> left(*this, a), right(*this, b);
    using Unit = std::make_unsigned_t<C>;
    while (limit) {
        size_t count = limit;
        const C* x = left.Chunk(count);
        const C* y = right.Chunk(count);
        // A fault ends the readable prefix.
        if (!x || !y) return int(x && *x) - int(y && *y);
        for (size_t i = 0; i < count; ++i) {
            const int diff = int(Unit(x[i])) - int(Unit(y[i]));
            if (diff || !x[i]) return diff;
        }
        left.addr += count * sizeof(C);
        right.addr += count * sizeof(C);
        limit -= count;
    }
    return 0;
}

int GuestMemory::StrCmpA(uint32_t a, uint32_t b, size_t limit) {
    return CompareStrings<char>(a, b, limit);
}

int GuestMemory::StrCmpW(uint32_t a, uint32_t b, size_t limit) {
    return CompareStrings<wchar_t>(a, b, limit);
}

template<class C>
uint32_t GuestMemory::FindChar(uint32_t addr, C ch, bool last, size_t limit) {
    std::shared_lock lock(mutex_);
    StringCursor<C> cursor(*this, addr);
    uint32_t result = 0;
    while (limit) {
        size_t count = limit;
        const C* data = cursor.Chunk(count);
        if (!data) break;
        const C* end = FindUnit(data, C{}, count);
        if (end) count = end - data + 1;
        if (const C* hit = FindUnit(data, ch, count)) {
            if (last && ch) {
                const C* back = data + count;
                while (*--back != ch) {}
                hit = back;
            }
            result = uint32_t(cursor.addr + (hit - data) * sizeof(C));
            if (!last) return result;
        }
        if (end) break;
        cursor.addr += count * sizeof(C);
        limit -= count;
    }
    return result;
}

uint32_t GuestMemory::StrChrA(uint32_t addr, char ch, bool last, size_t limit) {
    return FindChar(addr, ch, last, limit);
}

uint32_t GuestMemory::StrChrW(uint32_t addr, wchar_t ch, bool last, size_t limit) {
    return FindChar(addr, ch, last, limit);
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
