#pragma once

#include "guest_memory.h"

#include <atomic>
#include <functional>
#include <optional>
#include <vector>
#include <dynarmic/interface/A32/a32.h>
#include <dynarmic/interface/A32/config.h>

namespace wcecl {

enum class StopReason {
    None, Svc, ReturnSentinel, MemoryFault, UndefinedInstruction, PslTrap, ThreadExit
};

struct MemoryFaultInfo {
    uint32_t fault_pc;
    uint32_t fault_va;
    bool is_write;
    size_t access_size;
    bool is_exec;
};

class GuestCpu final : public Dynarmic::A32::UserCallbacks {
public:
    void Branch(uint32_t target);
    using FaultHandler = std::function<bool(GuestCpu&, StopReason)>;
    void SetFaultHandler(FaultHandler h) { fault_handler_ = std::move(h); }
    using SvcHandler = std::function<void(GuestCpu&, uint32_t)>;
    explicit GuestCpu(GuestMemory& mem);
    ~GuestCpu();

    uint32_t wcstok_next{};
    uint32_t strtok_next{};
    auto& Regs() { return jit_->Regs(); }
    uint32_t Cpsr() const { return jit_->Cpsr(); }
    void SetCpsr(uint32_t value) { jit_->SetCpsr(value); }
    void SetSvcHandler(SvcHandler handler) { svc_handler_ = std::move(handler); }
    GuestMemory& Memory() { return mem_; }
    uint32_t TlsBase() const { return tls_base_va_; }
    // HLE dispatch runs after the JIT has already stopped.
    void StopWith(StopReason reason, uint32_t fault_pc = 0) {
        fault_ = {fault_pc};
        pending_stop_ = reason;
    }
    void SetTlsBase(uint32_t addr) { tls_base_va_ = addr; }
    void SetLastError(uint32_t value) { guest_last_error_ = value; }
    uint32_t LastError() const { return guest_last_error_; }
    const MemoryFaultInfo& Fault() const { return fault_; }
    void RequestExit() { exiting_ = true; jit_->HaltExecution(); }
    void ExitThread() { pending_stop_ = StopReason::ThreadExit; }

    StopReason RunUntilStop();
    StopReason CallGuest(uint32_t entry_addr, const std::vector<uint32_t>& args,
                         uint32_t* out_r0 = nullptr, uint32_t* out_r1 = nullptr);

    bool PreCodeReadHook(bool thumb, uint32_t, Dynarmic::A32::IREmitter&) override {
        translating_thumb_ = thumb;
        return true;
    }
    std::optional<uint32_t> MemoryReadCode(uint32_t addr) override;
    uint8_t MemoryRead8(uint32_t addr) override { return Read<uint8_t>(addr); }
    uint16_t MemoryRead16(uint32_t addr) override { return Read<uint16_t>(addr); }
    uint32_t MemoryRead32(uint32_t addr) override { return Read<uint32_t>(addr); }
    uint64_t MemoryRead64(uint32_t addr) override { return Read<uint64_t>(addr); }
    void MemoryWrite8(uint32_t addr, uint8_t v) override { Write(addr, v); }
    void MemoryWrite16(uint32_t addr, uint16_t v) override { Write(addr, v); }
    void MemoryWrite32(uint32_t addr, uint32_t v) override { Write(addr, v); }
    void MemoryWrite64(uint32_t addr, uint64_t v) override { Write(addr, v); }
    void CallSVC(uint32_t swi) override;
    void ExceptionRaised(uint32_t pc, Dynarmic::A32::Exception ex) override;
    void InterpreterFallback(uint32_t pc, size_t count) override;
    void AddTicks(uint64_t) override {}
    uint64_t GetTicksRemaining() override { return UINT64_MAX; }

private:
    template<class T> T Read(uint32_t addr);
    template<class T> void Write(uint32_t addr, T value);
    void DataFault(uint32_t addr, size_t size, bool write);

    std::atomic_bool exiting_{};
    bool translating_thumb_{};
    GuestMemory& mem_;
    std::unique_ptr<Dynarmic::A32::Jit> jit_;
    SvcHandler svc_handler_;
    FaultHandler fault_handler_;
    StopReason pending_stop_ = StopReason::None;
    MemoryFaultInfo fault_{};
    uint32_t pending_svc_{};
    uint32_t pending_psl_addr_{};
    uint32_t tls_base_va_{};
    uint32_t guest_last_error_{};
    uint32_t kmode_{};
    uint32_t proc_permissions_ = 0xFFFFFFFFu;
};

}  // namespace wcecl
