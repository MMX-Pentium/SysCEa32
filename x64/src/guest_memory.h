#pragma once

#include <array>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <set>

namespace Dynarmic::A32 { class Jit; }

namespace wcecl {

enum PageProt : uint8_t { kRead = 1, kWrite = 2, kExec = 4 };
inline constexpr uint32_t kReturnSentinel = 0xFEFFFFFCu;
inline constexpr uint32_t kKDataPageBase = 0xFFFFC000u;
inline constexpr uint32_t kKDataBase = 0xFFFFC800u;

class GuestMemory {
public:
    GuestMemory();
    ~GuestMemory();
    auto& PageTable() { return *table_; }

    bool AllocateAt(uint32_t addr, size_t size, uint8_t prot);
    uint32_t Allocate(size_t size, uint8_t prot, uint32_t min_addr = 0x10000000u,
                      uint32_t max_addr = 0x6FFFFFFFu);
    uint32_t AllocateVirtual(uint32_t addr, size_t size, uint8_t prot, bool reserve, bool commit);
    bool Decommit(uint32_t addr, size_t size);
    enum class AtomicOp { Increment, Decrement, Exchange, CompareExchange };
    bool Atomic32(uint32_t addr, AtomicOp op, uint32_t value, uint32_t compare, uint32_t& result);
    bool Free(uint32_t addr);
    struct Region { uint32_t base, allocation, size; uint8_t original, prot; bool committed; };
    Region Query(uint32_t addr);
    bool Protect(uint32_t addr, size_t size, uint8_t prot);

    void RegisterJit(Dynarmic::A32::Jit* jit);
    void UnregisterJit(Dynarmic::A32::Jit* jit);
    void MarkExecutedPage(uint32_t vaddr);
    void InvalidateCodeRange(uint32_t vaddr, size_t size);

    bool ReadBytes(uint32_t vaddr, void* dst, size_t size);
    bool WriteBytes(uint32_t vaddr, const void* src, size_t size);
    bool TryReadCode32(uint32_t vaddr, uint32_t& out);
    bool TryReadWinCeCode32(uint32_t vaddr, uint32_t& out);
    bool AtomicSwap32(uint32_t vaddr, uint32_t new_val, uint32_t& old_val);
    bool AtomicSwap8(uint32_t vaddr, uint8_t new_val, uint8_t& old_val);

private:
    struct Page {
        uint8_t prot{};
        bool committed{};
        bool executed{};
    };
    using Table = std::array<std::uint8_t*, 1 << 20>;
    std::unique_ptr<Table> table_ = std::make_unique<Table>();
    std::unique_ptr<Page[]> pages_ = std::make_unique<Page[]>(1 << 20);
    uint8_t* base_;
    std::mutex mutex_;
    std::map<uint32_t, size_t> regions_;
    std::map<uint32_t, uint8_t> original_;
    std::mutex jit_mutex_;
    std::set<Dynarmic::A32::Jit*> jits_;

    bool Map(uint32_t addr, size_t size, uint8_t prot, bool reserve, bool commit);
    bool Contains(uint32_t addr, size_t size);
    bool Unmap(uint32_t addr, size_t size, bool release);
    uint32_t AllocateRange(size_t size, uint8_t prot, uint32_t low, uint32_t high, bool commit);
    void Refresh(size_t page);
    bool Check(size_t addr, size_t size, uint8_t prot, bool* executed = nullptr);
    void MarkExecuted(size_t page);
    template<class F> bool Modify(uint32_t addr, size_t size, uint8_t prot, F modify);
};

}  // namespace wcecl
