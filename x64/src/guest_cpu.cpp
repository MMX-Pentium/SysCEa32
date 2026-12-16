#include "guest_cpu.h"

#include <dynarmic/interface/A32/coprocessor.h>

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <memory>
#include <utility>

namespace wcecl {
namespace {
constexpr uint32_t kThumb = 1u << 5;
constexpr uint32_t kSetKMode = 0xF000FE50u;
constexpr uint32_t kSetPermissions = 0xF000FEE0u;
constexpr uint32_t kPsl90 = 0xF000FE98u;
constexpr uint32_t kTerminateProcess = 0xF000F7F8u; // SH_CURPROC #2: WinCE CRT exit()

bool IsTrap(uint32_t pc) {
    return pc == kSetKMode || pc == kSetPermissions || pc == kPsl90 || pc == kTerminateProcess;
}

bool ConditionPassed(uint32_t cond, uint32_t cpsr) {
    const bool n = cpsr & (1u << 31);
    const bool z = cpsr & (1u << 30);
    const bool c = cpsr & (1u << 29);
    const bool v = cpsr & (1u << 28);
    // Even conditions EQ, CS, MI, VS, HI, GE, GT, AL and their inverses.
    const bool tests[] = {z, c, n, v, c && !z, n == v, !z && n == v, true};
    return tests[cond >> 1] != bool(cond & 1);
}

// Dynarmic's x64 backend aborts on EmitCoprocessorException() when a coprocessor
// slot is null or returns std::monostate/std::nullopt. Provide a safe fallback
// coprocessor for all slots: CP15 Main ID reports baseline ARMv4T (ARM920T),
// and any other coprocessor instruction raises UndefinedInstruction cleanly.
class FallbackCoprocessor final : public Dynarmic::A32::Coprocessor {
public:
    FallbackCoprocessor(GuestCpu& cpu, unsigned cp) : cpu_(cpu), cp_(cp) {}

    std::optional<Callback> CompileInternalOperation(bool, unsigned, Dynarmic::A32::CoprocReg,
                                                     Dynarmic::A32::CoprocReg,
                                                     Dynarmic::A32::CoprocReg, unsigned) override {
        return UndefinedCb();
    }
    CallbackOrAccessOneWord CompileSendOneWord(bool, unsigned, Dynarmic::A32::CoprocReg,
                                               Dynarmic::A32::CoprocReg, unsigned) override {
        return UndefinedCb();
    }
    CallbackOrAccessTwoWords CompileSendTwoWords(bool, unsigned, Dynarmic::A32::CoprocReg) override {
        return UndefinedCb();
    }
    CallbackOrAccessOneWord CompileGetOneWord(bool two, unsigned opc1, Dynarmic::A32::CoprocReg crn,
                                              Dynarmic::A32::CoprocReg crm, unsigned opc2) override {
        if (cp_ == 15 && !two && opc1 == 0 && crn == Dynarmic::A32::CoprocReg::C0 &&
            crm == Dynarmic::A32::CoprocReg::C0 && opc2 == 0) {
            return Callback{&ReadArmv4tMidr, nullptr};
        }
        return UndefinedCb();
    }
    CallbackOrAccessTwoWords CompileGetTwoWords(bool, unsigned, Dynarmic::A32::CoprocReg) override {
        return UndefinedCb();
    }
    std::optional<Callback> CompileLoadWords(bool, bool, Dynarmic::A32::CoprocReg,
                                             std::optional<std::uint8_t>) override {
        return UndefinedCb();
    }
    std::optional<Callback> CompileStoreWords(bool, bool, Dynarmic::A32::CoprocReg,
                                              std::optional<std::uint8_t>) override {
        return UndefinedCb();
    }

private:
    static std::uint64_t ReadArmv4tMidr(void*, std::uint32_t, std::uint32_t) {
        return 0x41129200u; // ARM920T (ARMv4T, no WMMX/VFP)
    }
    static std::uint64_t RaiseUndefined(void* user_arg, std::uint32_t, std::uint32_t) {
        auto* cpu = static_cast<GuestCpu*>(user_arg);
        cpu->ExceptionRaised(cpu->Regs()[15], Dynarmic::A32::Exception::UndefinedInstruction);
        return 0;
    }
    Callback UndefinedCb() const { return Callback{&RaiseUndefined, &cpu_}; }

    GuestCpu& cpu_;
    unsigned cp_;
};
}  // namespace

GuestCpu::GuestCpu(GuestMemory& mem) : mem_(mem) {
    static std::atomic<size_t> next_id{};
    Dynarmic::A32::UserConfig cfg{};
    cfg.callbacks = this;
    cfg.arch_version = Dynarmic::A32::ArchVersion::v4T;
    cfg.code_cache_size = 32 * 1024 * 1024;
    cfg.fastmem_pointer = reinterpret_cast<uintptr_t>(mem_.Base());
    cfg.recompile_on_fastmem_failure = true;
    cfg.processor_id = next_id++;
    cfg.page_table = &mem_.PageTable();
    cfg.detect_misaligned_access_via_page_table = 16 | 32 | 64;
    cfg.only_detect_misalignment_via_page_table_on_page_boundary = true;
    cfg.check_halt_on_memory_access = true;
    cfg.always_little_endian = true;
    cfg.enable_cycle_counting = false;
    for (unsigned cp = 0; cp < 16; ++cp) {
        cfg.coprocessors[cp] = std::make_shared<FallbackCoprocessor>(*this, cp);
    }
    jit_ = std::make_unique<Dynarmic::A32::Jit>(cfg);
    SetCpsr(0x10);
    mem_.RegisterJit(jit_.get());
}

GuestCpu::~GuestCpu() {
    mem_.UnregisterJit(jit_.get());
}

void GuestCpu::DataFault(uint32_t addr, size_t size, bool write) {
    fault_ = {Regs()[15], addr, write, size, false};
    pending_stop_ = StopReason::MemoryFault;
    jit_->HaltExecution(Dynarmic::HaltReason::MemoryAbort);
}

template<class T>
T GuestCpu::Read(uint32_t addr) {
    T value{};
    if (addr >= kKDataPageBase && size_t(addr) + sizeof(T) <= kKDataPageBase + 4096) {
        for (size_t i = 0; i < sizeof(T); ++i) {
            const size_t a = addr + i;
            if (a >= kKDataBase && a < kKDataBase + 4)
                value |= T((tls_base_va_ >> ((a - kKDataBase) * 8)) & 0xff) << (8 * i);
        }
    } else if (!mem_.ReadBytes(addr, &value, sizeof(T))) {
        DataFault(addr, sizeof(T), false);
    }
    return value;
}

template<class T>
void GuestCpu::Write(uint32_t addr, T value) {
    if (!mem_.WriteBytes(addr, &value, sizeof(T))) DataFault(addr, sizeof(T), true);
}

std::optional<uint32_t> GuestCpu::MemoryReadCode(uint32_t addr) {
    uint32_t insn;
    if ((addr & ~3u) == kReturnSentinel || IsTrap(addr) || !mem_.TryReadWinCeCode32(addr, insn))
        return std::nullopt;
    // Legacy ARM returns request an SPSR restore even in User mode. Translate
    // them as ordinary writes to PC, preserving the predicate and guest bytes.
    if (!translating_thumb_ && (insn >> 28) != 0xFu) {
        if ((insn & 0x0C10F000u) == 0x0010F000u && // data processing, S, Rd = PC
            (insn & 0x01800000u) != 0x01000000u && // exclude tests and compares
            ((insn & (1u << 25)) || (insn & 0x90u) != 0x90u)) { // immediate or valid shift
            insn &= ~(1u << 20);
        } else if ((insn & 0x0E508000u) == 0x08508000u) { // LDM with S and PC
            insn &= ~(1u << 22);
        }
    }
    // A coprocessor callback only halts at a block boundary. Instructions
    // after a WMMX probe (even BX LR) could otherwise overwrite the fault.
    // Translate unconditional ARM CP0/CP1 probes as UDF so
    // Dynarmic stops precisely at the probe. Never reinterpret Thumb pairs.
    if (!translating_thumb_ && (insn >> 28) >= 14 && (insn & 0xE00u) == 0 &&
        ((insn & 0x0E000000u) == 0x0C000000u || (insn & 0x0F000000u) == 0x0E000000u)) {
        return 0xE7F000F0u;
    }
    return insn;
}

void GuestCpu::ExceptionRaised(uint32_t pc, Dynarmic::A32::Exception ex) {
    if (ex == Dynarmic::A32::Exception::NoExecuteFault) {
        if ((pc & ~3u) == kReturnSentinel) {
            pending_stop_ = StopReason::ReturnSentinel;
        } else if (IsTrap(pc)) {
            pending_stop_ = StopReason::PslTrap;
            pending_psl_addr_ = pc;
        } else {
            fault_ = {pc, pc, false, 4, true};
            pending_stop_ = StopReason::MemoryFault;
            mem_.MarkExecFaulted(pc);
        }
    } else {
        fault_ = {pc};
        pending_stop_ = StopReason::UndefinedInstruction;
    }
    jit_->HaltExecution();
}

void GuestCpu::CallSVC(uint32_t swi) {
    pending_stop_ = StopReason::Svc;
    pending_svc_ = swi;
    jit_->HaltExecution();
}

void GuestCpu::InterpreterFallback(uint32_t pc, size_t count) {
    const uint32_t cpsr = Cpsr();
    uint32_t insn{};
    if (!mem_.TryReadWinCeCode32(pc, insn) || count != 1 || (cpsr & kThumb) ||
        (insn & 0x0FB00FF0u) != 0x01000090u || (insn >> 28) == 15) {
        std::fprintf(stderr, "Unsupported fallback PC=%08X insn=%08X CPSR=%08X\n", pc, insn, cpsr);
        ExceptionRaised(pc, Dynarmic::A32::Exception::UndefinedInstruction);
        return;
    }
    auto& r = Regs();
    if (ConditionPassed(insn >> 28, cpsr)) {
        const bool byte = insn & (1u << 22);
        const uint32_t addr = r[(insn >> 16) & 15];
        const uint32_t value = r[insn & 15];
        uint8_t old_byte{};
        uint32_t old_word{};
        if (!(byte ? mem_.AtomicSwap8(addr, static_cast<uint8_t>(value), old_byte)
                   : mem_.AtomicSwap32(addr, value, old_word))) {
            DataFault(addr, byte ? 1 : 4, true);
            return;
        }
        r[(insn >> 12) & 15] = byte ? old_byte : old_word;
    }
    r[15] = pc + 4;
}

void GuestCpu::Branch(uint32_t target) {
    Regs()[15] = target & ~1u;
    SetCpsr((Cpsr() & ~kThumb) | ((target & 1) ? kThumb : 0));
}

StopReason GuestCpu::RunUntilStop() {
    for (;;) {
        pending_stop_ = StopReason::None;
        if (exiting_) return StopReason::ThreadExit;
        jit_->Run();
        switch (pending_stop_) {
        case StopReason::None: // Cache invalidation or interpreter dispatch.
            break;
        case StopReason::Svc:
            if (!svc_handler_) return pending_stop_;
            pending_stop_ = StopReason::None;
            svc_handler_(*this, pending_svc_);
            if (pending_stop_ != StopReason::None) return pending_stop_;
            break;
        case StopReason::PslTrap: {
            if (pending_psl_addr_ == kTerminateProcess) {
                if (Regs()[0] == 0x42u || Regs()[0] == UINT32_MAX || Regs()[0] == 0u) {
                    Regs()[0] = Regs()[1];
                    return StopReason::ThreadExit;
                }
                Regs()[0] = 0;
                Branch(Regs()[14]);
                break;
            }
            auto& result = Regs()[0];
            if (pending_psl_addr_ == kSetKMode) result = std::exchange(kmode_, result);
            else if (pending_psl_addr_ == kSetPermissions) result = std::exchange(proc_permissions_, result);
            else result = 0;
            Branch(Regs()[14]);
            break;
        }
        case StopReason::MemoryFault:
            // MemoryAbort restores the exact instruction PC on return from Run.
            if (!fault_.is_exec) fault_.fault_pc = Regs()[15];
            [[fallthrough]];
        case StopReason::UndefinedInstruction: {
            // ARMv4 checks the predicate even for undefined A32 encodings.
            uint32_t insn;
            if (pending_stop_ == StopReason::UndefinedInstruction && !(Cpsr() & kThumb) &&
                mem_.TryReadWinCeCode32(fault_.fault_pc, insn)) {
                const uint32_t cond = insn >> 28;
                if (cond < 0xEu && !ConditionPassed(cond, Cpsr())) {
                    Regs()[15] = fault_.fault_pc + 4;
                    pending_stop_ = StopReason::None;
                    break;
                }
            }
            // A guest filter can run a nested CallGuest and change the stop state.
            const auto reason = pending_stop_;
            const auto original = fault_;
            if (fault_handler_ && fault_handler_(*this, reason)) {
                pending_stop_ = StopReason::None;
                break;
            }
            fault_ = original;
            return pending_stop_ = reason;
        }
        default:
            return pending_stop_;
        }
    }
}

StopReason GuestCpu::CallGuest(uint32_t entry, const std::vector<uint32_t>& args,
                               uint32_t* out_r0, uint32_t* out_r1) {
    auto& r = Regs();
    const auto saved = r;
    const auto cpsr = Cpsr();
    const size_t bytes = args.size() > 4 ? (args.size() - 4) * sizeof(uint32_t) : 0;
    const uint32_t sp = bytes > r[13] ? 0 : static_cast<uint32_t>((r[13] - bytes) & ~size_t{7});
    if (bytes > r[13] || (bytes && !mem_.WriteBytes(sp, args.data() + 4, bytes))) {
        fault_ = {entry & ~1u, sp, true, bytes, false};
        return pending_stop_ = StopReason::MemoryFault;
    }
    std::copy_n(args.begin(), std::min<size_t>(4, args.size()), r.begin());
    r[13] = sp;
    r[14] = kReturnSentinel;
    Branch(entry);
    const auto reason = RunUntilStop();
    if (out_r0) *out_r0 = r[0];
    if (out_r1) *out_r1 = r[1];
    r = saved;
    SetCpsr(cpsr);
    if (reason == StopReason::ReturnSentinel) pending_stop_ = StopReason::None;
    return reason;
}

}  // namespace wcecl
