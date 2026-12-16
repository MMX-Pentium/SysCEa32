#pragma once

#include <array>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <shared_mutex>
#include <string>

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
    uint8_t* Base() const { return base_; }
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
    void MarkExecFaulted(uint32_t vaddr);
    void InvalidateCodeRange(uint32_t vaddr, size_t size);

    bool ReadBytes(uint32_t vaddr, void* dst, size_t size);
    bool WriteBytes(uint32_t vaddr, const void* src, size_t size);
    // Empty bulk operations succeed without inspecting either address.
    bool FillBytes(uint32_t vaddr, uint8_t value, size_t size);
    bool MoveBytes(uint32_t dst, uint32_t src, size_t size);
    bool CompareBytes(uint32_t a, uint32_t b, size_t size, int& out);

    bool ReadStringA(uint32_t vaddr, std::string& out, size_t max_chars = 16u << 20);
    bool ReadStringW(uint32_t vaddr, std::wstring& out, size_t max_chars = 32768);
    size_t StrLenA(uint32_t vaddr, size_t max_chars = 16u << 20);
    size_t StrLenW(uint32_t vaddr, size_t max_chars = 32768);
    int StrCmpA(uint32_t a, uint32_t b, size_t max_chars = 16u << 20);
    int StrCmpW(uint32_t a, uint32_t b, size_t max_chars = 32768);
    uint32_t StrChrA(uint32_t vaddr, char ch, bool last, size_t max_chars = 16u << 20);
    uint32_t StrChrW(uint32_t vaddr, wchar_t ch, bool last, size_t max_chars = 32768);

    bool TryReadCode32(uint32_t vaddr, uint32_t& out);
    bool TryReadWinCeCode32(uint32_t vaddr, uint32_t& out);
    bool AtomicSwap32(uint32_t vaddr, uint32_t new_val, uint32_t& old_val);
    bool AtomicSwap8(uint32_t vaddr, uint8_t new_val, uint8_t& old_val);

private:
    template<class C> struct StringCursor;
    template<class C> bool ScanString(uint32_t addr, size_t limit, size_t& length,
                                      std::basic_string<C>* out = nullptr);
    template<class C> int CompareStrings(uint32_t a, uint32_t b, size_t limit);
    template<class C> uint32_t FindChar(uint32_t addr, C ch, bool last, size_t limit);
    bool ReadCode(uint32_t addr, uint32_t& out, uint8_t prot);
    struct Page {
        uint8_t prot{};
        bool committed{};
        bool executed{};
        bool exec_faulted{};
    };
    using Table = std::array<std::uint8_t*, 1 << 20>;
    std::unique_ptr<Table> table_ = std::make_unique<Table>();
    std::unique_ptr<Page[]> pages_ = std::make_unique<Page[]>(1 << 20);
    uint8_t* base_;
    std::shared_mutex mutex_;
    std::map<uint32_t, size_t> regions_;
    std::map<uint32_t, uint8_t> original_;
    std::mutex jit_mutex_;
    std::set<Dynarmic::A32::Jit*> jits_;

    bool Map(uint32_t addr, size_t size, uint8_t prot, bool reserve, bool commit,
             bool* need_invalidate = nullptr);
    bool Contains(uint32_t addr, size_t size);
    bool Unmap(uint32_t addr, size_t size, bool release);
    uint32_t AllocateRange(size_t size, uint8_t prot, uint32_t low, uint32_t high, bool commit);
    void Refresh(size_t page);
    static unsigned long HostProt(const Page& page, size_t addr);
    void SyncProtection(size_t first, size_t end, bool was_writable = false);
    bool Check(size_t addr, size_t size, uint8_t prot, bool* executed = nullptr,
               bool* needs_write_access = nullptr);
    void MarkExecuted(size_t page);
    template<class F> bool Modify(uint32_t addr, size_t size, uint8_t prot, F modify,
                                  const uint32_t* src = nullptr);
};

}  // namespace wcecl
