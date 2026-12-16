#include "wce_seh_dispatch.h"
#include "guest_heap.h"
#include "guest_loader.h"

#include <algorithm>
#include <bit>

namespace wcecl {
namespace {
using Registers = std::array<uint32_t, 16>;
struct Scope { uint32_t begin, end, filter, target; };
struct Cleanup { Registers regs; uint32_t routine; };

struct ExceptionData {
    uint32_t record[20]{};
    uint32_t flags = 0x43; // CE ARM control and integer registers
    Registers regs{};
    uint32_t psr{};
    uint32_t pointers[2]{};
};
static_assert(offsetof(ExceptionData, flags) == 80 && offsetof(ExceptionData, pointers) == 152);

struct Scratch {
    GuestHeap& heap;
    uint32_t va{};
    ~Scratch() { if (va) heap.Free(va); }
};

uint32_t Immediate(uint32_t op) {
    return std::rotr(op & 255u, int((op >> 8) & 15) * 2);
}

bool StackAmount(GuestMemory& mem, uint32_t start, uint32_t pc, uint32_t reg, uint32_t& amount) {
    while (pc > start) {
        pc -= 4;
        uint32_t op;
        if (!mem.ReadBytes(pc, &op, 4)) return false;
        if (((op >> 12) & 15) != reg) continue;
        if ((op & 0x0FFF0000) == 0x03A00000) {
            amount = Immediate(op);
            return true;
        }
        if ((op & 0x0F7F0000) == 0x051F0000) {
            const auto offset = op & 4095u;
            return mem.ReadBytes(pc + 8 + ((op & 0x800000) ? offset : 0u - offset), &amount, 4);
        }
    }
    return false;
}

bool Unwind(GuestMemory& mem, const wce_seh::DecodedRuntimeFunction& fn,
            uint32_t pc, Registers& r) {
    auto& sp = r[13];
    const auto initial = sp;
    auto advance = [&](uint32_t bytes) {
        if (bytes > UINT32_MAX - sp) return false;
        sp += bytes;
        return true;
    };
    const uint32_t width = fn.is_arm32 ? 4u : 2u;
    bool saved_ip = false;
    for (auto addr = std::min(pc, fn.prolog_end_va); addr > fn.begin_va;) {
        if (addr - fn.begin_va < width) return false;
        addr -= width;
        uint32_t op{};
        if (!mem.ReadBytes(addr, &op, width)) return false;
        uint32_t mask = 0;
        if (!fn.is_arm32) {
            if ((op & 0xFE00) == 0xB400)
                mask = (op & 255) | ((op & 256) << 6);
            else if ((op & 0xFF80) == 0xB080 && !advance((op & 127) * 4)) return false;
        } else if ((op & 0x0FFF0000) == 0x092D0000) {
            mask = op & 0xFFFF;
            saved_ip |= (mask & 0x1000) != 0;
        } else if (op == 0xE1A0C00D && saved_ip) {
            sp = r[12]; // mov ip, sp before saving the frame
        } else if ((op & 0x0FFFF000) == 0x024DD000) {
            if (!advance(Immediate(op))) return false;
        } else if ((op & 0x0FFFF000) == 0x028DD000) {
            if (Immediate(op) > sp) return false;
            sp -= Immediate(op);
        } else if ((op & 0x0FFFFFF0) == 0x004DD000) {
            uint32_t amount;
            if (!StackAmount(mem, fn.begin_va, addr, op & 15, amount) || !advance(amount)) return false;
        } else if ((op & 0x0FFF0000) == 0x052D0000 || (op & 0x0FFF0000) == 0x058D0000) {
            const bool push = (op & 0x200000) != 0;
            const auto offset = op & 4095u;
            const auto slot = push ? sp : sp + offset;
            if (slot < sp || !mem.ReadBytes(slot, &r[(op >> 12) & 15], 4)) return false;
            if (push && !advance(offset)) return false;
        }
        for (unsigned i = 0; mask; ++i, mask >>= 1) {
            if (!(mask & 1)) continue;
            if (i == 13 || !mem.ReadBytes(sp, &r[i], 4) || !advance(4)) return false;
        }
    }
    uint32_t probe;
    return sp >= initial && sp >= 4 && mem.ReadBytes(sp - 4, &probe, 4);
}

bool CallFunclet(GuestCpu& cpu, const Registers& frame, uint32_t entry, uint32_t arg, uint32_t& result) {
    auto& r = cpu.Regs();
    const auto saved = r;
    const auto top = std::min(r[13], frame[13]);
    uint32_t probe;
    if (top < 72 || !cpu.Memory().ReadBytes(top - 72, &probe, 4)) return false;
    std::copy_n(frame.begin() + 4, 9, r.begin() + 4);
    r[13] = (top - 64) & ~7u;
    const auto stop = cpu.CallGuest(entry, {arg, frame[11] ? frame[11] : frame[13]}, &result);
    r = saved;
    return stop == StopReason::ReturnSentinel;
}

thread_local bool dispatching = false;
struct DispatchGuard {
    DispatchGuard() { dispatching = true; }
    ~DispatchGuard() { dispatching = false; }
};
} // namespace

bool DispatchGuestException(GuestCpu& cpu, GuestLoader& loader, GuestHeap& heap,
                            uint32_t code, uint32_t fault_pc, uint32_t fault_va, bool is_write,
                            uint32_t exception_flags, uint32_t num_args, const uint32_t* args) {
    if (dispatching) return false;
    DispatchGuard guard;
    auto& mem = cpu.Memory();
    Registers frame = cpu.Regs();
    uint32_t pc = fault_pc & ~1u;
    bool is_thumb = (fault_pc & 1u) != 0;
    Scratch scratch{heap};
    std::vector<Cleanup> cleanups;
    for (unsigned depth = 0; depth < 64 && pc && pc != kReturnSentinel; ++depth) {
        const uint32_t lookup = depth ? (pc - (is_thumb ? 2u : 4u)) : pc;
        const auto match = loader.LookupRuntimeFunction(lookup);
        if (!match && depth) return false;
        if (match && match->fn.has_exception_handler && lookup >= match->fn.prolog_end_va) {
            const auto table = match->handler_data_va;
            uint32_t count{};
            if (table && mem.ReadBytes(table, &count, 4) && count && count <= 256 &&
                uint64_t(table) + 4 + count * sizeof(Scope) <= (1ull << 32)) {
                auto relocate = [&](uint32_t va) {
                    if (match->reloc_delta && va > 1 && va - match->preferred_base < match->module_size)
                        va += match->reloc_delta;
                    return va;
                };
                // CE scope records are ordered innermost first. Defer termination
                // handlers until a filter accepts, preserving that unwind order.
                for (uint32_t i = 0; i < count; ++i) {
                    Scope rec;
                    if (!mem.ReadBytes(table + 4 + i * uint32_t(sizeof(rec)), &rec, sizeof(rec))) return false;
                    if (lookup < relocate(rec.begin) || lookup >= relocate(rec.end) || !rec.filter) continue;
                    const auto routine = relocate(rec.filter);
                    if (!rec.target) {
                        if (routine > 1) cleanups.push_back({frame, routine});
                        continue;
                    }
                    if (routine > 1) {
                        ExceptionData data;
                        if (!scratch.va) scratch.va = heap.Alloc(sizeof(data));
                        if (!scratch.va) return false;
                        const uint32_t arg_count = std::min<uint32_t>(num_args, 15u);
                        data.record[0] = code;
                        data.record[1] = exception_flags;
                        data.record[3] = fault_pc;
                        if (code == 0xC0000005u && arg_count == 0) {
                            data.record[4] = 2;
                            data.record[5] = is_write;
                            data.record[6] = fault_va;
                        } else {
                            data.record[4] = arg_count;
                            for (uint32_t j = 0; j < arg_count; ++j)
                                data.record[5 + j] = args ? args[j] : 0u;
                        }
                        data.regs = cpu.Regs();
                        data.regs[15] = fault_pc;
                        data.psr = cpu.Cpsr();
                        data.pointers[0] = scratch.va;
                        data.pointers[1] = scratch.va + offsetof(ExceptionData, flags);
                        uint32_t result{};
                        if (!mem.WriteBytes(scratch.va, &data, sizeof(data)) ||
                            !CallFunclet(cpu, frame, routine, scratch.va + offsetof(ExceptionData, pointers),
                                         result)) return false;
                        if (!result) continue;
                        if (int32_t(result) < 0) {
                            if (!mem.ReadBytes(scratch.va, &data, sizeof(data))) return false;
                            cpu.Regs() = data.regs;
                            cpu.SetCpsr(data.psr);
                            return true;
                        }
                    }
                    for (const auto& cleanup : cleanups) {
                        uint32_t ignored;
                        if (!CallFunclet(cpu, cleanup.regs, cleanup.routine, 1, ignored)) return false;
                    }
                    cpu.Regs() = frame;
                    cpu.Regs()[0] = code;
                    cpu.Branch(relocate(rec.target) | (match->fn.is_arm32 ? 0u : 1u));
                    return true;
                }
            }
        }
        const auto sp = frame[13];
        if (match && !Unwind(mem, match->fn, lookup, frame)) return false;
        const auto raw_lr = frame[14];
        const auto caller = raw_lr & ~1u;
        if (frame[13] == sp && (depth || caller == pc)) return false;
        pc = caller;
        is_thumb = (raw_lr & 1u) != 0;
    }
    return false;
}
} // namespace wcecl
