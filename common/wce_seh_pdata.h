#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>

// Pure Windows CE ARM (.pdata) SEH table parser & binary search helper.
//
// In WinCE ARM PE32 images (IMAGE_DIRECTORY_ENTRY_EXCEPTION = dir[3]),
// each RUNTIME_FUNCTION entry is 8 bytes:
//   uint32_t BeginAddress;   // VA (not RVA!) of function start (bit 0 = Thumb)
//   uint32_t PackedFlags;    // bits [0..7]:   PrologLength (in instructions)
//                            // bits [8..29]:  FunctionLength (in instructions)
//                            // bit  [30]:     ThirtyTwoBit (1 = ARM 4B/insn, 0 = Thumb 2B/insn)
//                            // bit  [31]:     ExceptionFlag (1 = handler VA + handler data precede BeginAddress)
//
// When ExceptionFlag == 1, the two 32-bit words immediately preceding
// (BeginAddress & ~1u) in guest memory are:
//   [BeginAddress - 8]: HandlerVA (PEXCEPTION_ROUTINE)
//   [BeginAddress - 4]: HandlerDataVA (scope table / C++ EH data)

namespace wce_seh {

struct PdataEntryRaw {
    uint32_t begin_va;
    uint32_t packed;
};
static_assert(sizeof(PdataEntryRaw) == 8);

struct DecodedRuntimeFunction {
    uint32_t begin_va{};
    uint32_t end_va{};
    uint32_t prolog_end_va{};
    uint32_t prolog_insns{};
    uint32_t func_insns{};
    bool is_arm32{};
    bool has_exception_handler{};

    uint32_t HandlerSlotVa() const { return has_exception_handler ? (begin_va - 8u) : 0u; }
    uint32_t HandlerDataSlotVa() const { return has_exception_handler ? (begin_va - 4u) : 0u; }
};

inline DecodedRuntimeFunction DecodeEntry(const PdataEntryRaw& raw) {
    DecodedRuntimeFunction out;
    out.begin_va = raw.begin_va & ~1u;
    out.prolog_insns = raw.packed & 0xFFu;
    out.func_insns = (raw.packed >> 8) & 0x3FFFFFu;
    out.is_arm32 = ((raw.packed >> 30) & 1u) != 0;
    out.has_exception_handler = ((raw.packed >> 31) & 1u) != 0;
    const uint32_t insn_bytes = out.is_arm32 ? 4u : 2u;
    out.prolog_end_va = out.begin_va + out.prolog_insns * insn_bytes;
    out.end_va = out.begin_va + out.func_insns * insn_bytes;
    return out;
}

// Binary search over a sorted WinCE ARM .pdata table (sorted by BeginAddress).
// If the image was relocated by `delta = loaded_base - preferred_base`, pass
// `reloc_delta` (or 0 if already relocated / un-relocated).
inline std::optional<DecodedRuntimeFunction> FindRuntimeFunction(
    const PdataEntryRaw* entries, size_t count, uint32_t target_pc, uint32_t reloc_delta = 0) {
    if (!entries || count == 0) return std::nullopt;
    const uint32_t pc = target_pc & ~1u;

    size_t lo = 0;
    size_t hi = count;
    while (lo < hi) {
        const size_t mid = lo + (hi - lo) / 2;
        const uint32_t mid_begin = (entries[mid].begin_va + reloc_delta) & ~1u;
        if (mid_begin <= pc) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    if (lo == 0) return std::nullopt;

    PdataEntryRaw candidate = entries[lo - 1];
    candidate.begin_va += reloc_delta;
    const DecodedRuntimeFunction fn = DecodeEntry(candidate);
    if (pc >= fn.begin_va && pc < fn.end_va) {
        return fn;
    }
    return std::nullopt;
}

} // namespace wce_seh
