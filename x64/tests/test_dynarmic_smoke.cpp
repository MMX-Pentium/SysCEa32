#include <array>
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <optional>
#include <vector>

#include <dynarmic/interface/A32/a32.h>
#include <dynarmic/interface/A32/config.h>

namespace {

class SmokeEnv final : public Dynarmic::A32::UserCallbacks {
public:
    static constexpr std::uint32_t kMemSize = 0x10000;
    std::vector<std::uint8_t> mem = std::vector<std::uint8_t>(kMemSize, 0);
    Dynarmic::A32::Jit* jit = nullptr;
    std::uint32_t last_svc = 0;
    bool svc_called = false;
    bool faulted = false;

    std::uint8_t MemoryRead8(Dynarmic::A32::VAddr vaddr) override {
        if (vaddr >= kMemSize) { faulted = true; jit->HaltExecution(); return 0; }
        return mem[vaddr];
    }
    std::uint16_t MemoryRead16(Dynarmic::A32::VAddr vaddr) override {
        if (vaddr + 2 > kMemSize) { faulted = true; jit->HaltExecution(); return 0; }
        std::uint16_t v = 0;
        std::memcpy(&v, mem.data() + vaddr, sizeof(v));
        return v;
    }
    std::uint32_t MemoryRead32(Dynarmic::A32::VAddr vaddr) override {
        if (vaddr + 4 > kMemSize) { faulted = true; jit->HaltExecution(); return 0; }
        std::uint32_t v = 0;
        std::memcpy(&v, mem.data() + vaddr, sizeof(v));
        return v;
    }
    std::uint64_t MemoryRead64(Dynarmic::A32::VAddr vaddr) override {
        if (vaddr + 8 > kMemSize) { faulted = true; jit->HaltExecution(); return 0; }
        std::uint64_t v = 0;
        std::memcpy(&v, mem.data() + vaddr, sizeof(v));
        return v;
    }

    void MemoryWrite8(Dynarmic::A32::VAddr vaddr, std::uint8_t value) override {
        if (vaddr >= kMemSize) { faulted = true; jit->HaltExecution(); return; }
        mem[vaddr] = value;
    }
    void MemoryWrite16(Dynarmic::A32::VAddr vaddr, std::uint16_t value) override {
        if (vaddr + 2 > kMemSize) { faulted = true; jit->HaltExecution(); return; }
        std::memcpy(mem.data() + vaddr, &value, sizeof(value));
    }
    void MemoryWrite32(Dynarmic::A32::VAddr vaddr, std::uint32_t value) override {
        if (vaddr + 4 > kMemSize) { faulted = true; jit->HaltExecution(); return; }
        std::memcpy(mem.data() + vaddr, &value, sizeof(value));
    }
    void MemoryWrite64(Dynarmic::A32::VAddr vaddr, std::uint64_t value) override {
        if (vaddr + 8 > kMemSize) { faulted = true; jit->HaltExecution(); return; }
        std::memcpy(mem.data() + vaddr, &value, sizeof(value));
    }

    void InterpreterFallback(Dynarmic::A32::VAddr pc, std::size_t) override {
        std::fprintf(stderr, "Unexpected InterpreterFallback at 0x%08X\n", pc);
        faulted = true;
        jit->HaltExecution();
    }

    void CallSVC(std::uint32_t swi) override {
        svc_called = true;
        last_svc = swi;
        jit->HaltExecution();
    }

    void ExceptionRaised(Dynarmic::A32::VAddr pc, Dynarmic::A32::Exception ex) override {
        std::fprintf(stderr, "Unexpected Exception %d at 0x%08X\n", static_cast<int>(ex), pc);
        faulted = true;
        jit->HaltExecution();
    }

    void AddTicks(std::uint64_t) override {}
    std::uint64_t GetTicksRemaining() override { return 10000; }
};

void WriteU32(std::vector<std::uint8_t>& mem, std::uint32_t addr, std::uint32_t val) {
    std::memcpy(mem.data() + addr, &val, sizeof(val));
}

void WriteU16(std::vector<std::uint8_t>& mem, std::uint32_t addr, std::uint16_t val) {
    std::memcpy(mem.data() + addr, &val, sizeof(val));
}

}  // namespace

int main() {
    SmokeEnv env;
    Dynarmic::A32::UserConfig cfg{};
    cfg.callbacks = &env;
    cfg.arch_version = Dynarmic::A32::ArchVersion::v4T;
    cfg.enable_cycle_counting = false;
    cfg.code_cache_size = 16 * 1024 * 1024;
    cfg.always_little_endian = true;

    Dynarmic::A32::Jit jit(cfg);
    env.jit = &jit;

    // Test 1: ARMv4T basic arithmetic + BX to Thumb + Thumb add + BX back to ARM + SVC #0x42
    // ARM @ 0x1000:
    //   MOV R0, #10          (0xE3A0000A)
    //   MOV R1, #32          (0xE3A01020)
    //   LDR R2, =0x2001      (0xE59F2008)  ; PC=0x1008+8=0x1010 -> pool at 0x1018
    //   MOV LR, PC           (0xE1A0E00F)  ; LR = 0x1014
    //   BX  R2               (0xE12FFF12)
    //   SVC #0x42            (0xEF000042)  ; @ 0x1014
    //   .word 0x2001         ; @ 0x1018
    WriteU32(env.mem, 0x1000, 0xE3A0000Au);
    WriteU32(env.mem, 0x1004, 0xE3A01020u);
    WriteU32(env.mem, 0x1008, 0xE59F2008u);
    WriteU32(env.mem, 0x100C, 0xE1A0E00Fu);
    WriteU32(env.mem, 0x1010, 0xE12FFF12u);
    WriteU32(env.mem, 0x1014, 0xEF000042u);
    WriteU32(env.mem, 0x1018, 0x00002001u);

    // Thumb @ 0x2000:
    //   ADD R0, R0, R1       (0x1840)
    //   ADD R0, #5           (0x3005)
    //   BX  LR               (0x4770)
    WriteU16(env.mem, 0x2000, 0x1840u);
    WriteU16(env.mem, 0x2002, 0x3005u);
    WriteU16(env.mem, 0x2004, 0x4770u);

    jit.SetCpsr(0x00000010u);  // User mode, ARM state
    jit.Regs()[13] = 0x8000u;
    jit.Regs()[15] = 0x1000u;

    jit.Run();

    const std::uint32_t r0 = jit.Regs()[0];
    if (env.faulted || !env.svc_called || env.last_svc != 0x42u || r0 != 47u) {
        std::fprintf(stderr, "FAIL: faulted=%d svc_called=%d last_svc=0x%X r0=%u (expected 47)\n",
                     env.faulted ? 1 : 0, env.svc_called ? 1 : 0, env.last_svc, r0);
        return 1;
    }

    std::printf("PASS: Dynarmic A32 v4T ARM<->Thumb BX + SVC smoke (R0=%u, SVC=0x%X)\n",
                r0, env.last_svc);
    return 0;
}
