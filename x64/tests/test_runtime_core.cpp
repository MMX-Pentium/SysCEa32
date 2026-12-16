#include "guest_cpu.h"

#include <barrier>
#include <cstdio>
#include <cstdlib>
#include <thread>
#include <windows.h>

namespace {
using namespace wcecl;

#define CHECK(expr) do { if (!(expr)) { \
    std::fprintf(stderr, "Line %d failed: %s\n", __LINE__, #expr); \
    std::abort(); \
} } while (false)

constexpr uint32_t bx_lr = 0xE12FFF1E;
constexpr uint8_t rw = kRead | kWrite;

void Code(GuestMemory& mem, uint32_t addr, std::initializer_list<uint32_t> words) {
    CHECK(mem.WriteBytes(addr, words.begin(), words.size() * 4));
}

uint32_t Call(GuestCpu& cpu, uint32_t entry, const std::vector<uint32_t>& args = {},
              uint32_t* r1 = nullptr) {
    uint32_t result{};
    const auto stop = cpu.CallGuest(entry, args, &result, r1);
    if (stop != StopReason::ReturnSentinel) {
        std::fprintf(stderr, "Entry %08X stop %d PC %08X VA %08X\n", entry, int(stop),
                     cpu.Fault().fault_pc, cpu.Fault().fault_va);
        CHECK(false);
    }
    return result;
}

void Nested(GuestMemory& mem) {
    GuestCpu cpu(mem);
    cpu.Regs()[13] = 0x9000;
    Code(mem, 0x1000, {0xEF000001, 0xE2800001, bx_lr}); // svc 1, add #1
    Code(mem, 0x1100, {0x3002DF02, 0x47704770});       // Thumb svc 2, add #2, bx lr
    Code(mem, 0x1200, {0xE59D0000, bx_lr});            // ldr r0,[sp]
    uint32_t depth = 0;
    cpu.SetSvcHandler([&](GuestCpu& c, uint32_t swi) {
        CHECK(swi == ++depth);
        const auto saved = c.Regs();
        const auto psr = c.Cpsr();
        CHECK(bool(psr & 32) == (swi == 2));
        const auto result = swi == 1 ? Call(c, 0x1101, {7}) : Call(c, 0x1200, {1,2,3,4,39});
        CHECK(c.Regs() == saved && c.Cpsr() == psr);
        c.Regs()[0] = result;
    });
    auto before = cpu.Regs();
    CHECK(Call(cpu, 0x1000, {5}) == 42);
    CHECK(depth == 2 && cpu.Regs() == before && cpu.Cpsr() == 0x10);
    cpu.SetSvcHandler([](GuestCpu& c, uint32_t) { c.ExitThread(); });
    CHECK(cpu.CallGuest(0x1000, {}) == StopReason::ThreadExit);
    cpu.SetSvcHandler([](GuestCpu& c, uint32_t) {
        CHECK(c.CallGuest(0x9000, {}) == StopReason::MemoryFault);
    });
    CHECK(cpu.CallGuest(0x1000, {}) == StopReason::MemoryFault);
    CHECK(cpu.Fault().fault_pc == 0x9000 && cpu.Regs() == before);
    CHECK(mem.AllocateAt(0x9000, 4096, rw | kExec));
    Code(mem, 0x9000, {0xE3A00007, bx_lr});
    CHECK(Call(cpu, 0x9000) == 7);
    CHECK(mem.Free(0x9000));
    CHECK(cpu.CallGuest(0x9000, {}) == StopReason::MemoryFault);
}

void ArmV4ReturnsAndFaults(GuestMemory& mem) {
    GuestCpu cpu(mem);
    cpu.Regs()[13] = 0x9000;
    Code(mem, 0x2300, {0x07F000F0, 0xE2800001, bx_lr}); // udfeq, add #1
    Code(mem, 0x2310, {0x17F000F0, 0xE2800001, bx_lr}); // udfne, add #1
    Code(mem, 0x2320, {0xE3A00000, 0xE7F000F0, bx_lr});
    CHECK(Call(cpu, 0x2300, {41}) == 42);
    cpu.SetCpsr(0x40000010u); // Z set
    CHECK(Call(cpu, 0x2310, {41}) == 42);
    CHECK(cpu.CallGuest(0x2300, {}) == StopReason::UndefinedInstruction);
    CHECK(cpu.Fault().fault_pc == 0x2300);
    CHECK(cpu.CallGuest(0x2320, {}) == StopReason::UndefinedInstruction);
    CHECK(cpu.Fault().fault_pc == 0x2324);

    Code(mem, 0x2330, {0xE1B0F00E, 0xE7F000F0});       // movs pc,lr
    Code(mem, 0x2340, {0x31B0F00E, 0xE2800001, bx_lr}); // movlos pc,lr
    CHECK(Call(cpu, 0x2330, {42}) == 42);
    CHECK(Call(cpu, 0x2340, {41}) == 41); // C clear
    cpu.SetCpsr(0x20000010u); // C set
    CHECK(Call(cpu, 0x2340, {41}) == 42);

    Code(mem, 0x2350, {0xE8FD8010, 0xE7F000F0}); // ldmia sp!,{r4,pc}^
    Code(mem, 0x2360, {0xE1A00004, bx_lr});     // mov r0,r4
    CHECK(Call(cpu, 0x2350, {0, 0, 0, 0, 42, 0x2360}) == 42);
}

void Contention(GuestMemory& mem, bool byte) {
    Code(mem, 0x4000, {0, 0});
    Code(mem, 0x1300, {
        byte ? 0xE1403092u : 0xE1003092u, // swp[b] r3,r2,[r0]
        0xE3530000, 0x1AFFFFFC,           // cmp r3,#0; bne retry
        0xE5904004, 0xE2844001, 0xE5804004, // ++counter
        byte ? 0xE5C03000u : 0xE5803000u, // release with r3 == 0
        0xE2511001, 0x1AFFFFF6, bx_lr});   // subs r1,#1; bne retry
    std::barrier start(2);
    auto worker = [&] {
        GuestCpu cpu(mem);
        start.arrive_and_wait();
        Call(cpu, 0x1300, {0x4000, 50000, 1});
    };
    std::thread a(worker), b(worker);
    a.join();
    b.join();
    uint32_t counter{};
    CHECK(mem.ReadBytes(0x4004, &counter, 4) && counter == 100000);
}

void Access(GuestMemory& mem) {
    GuestCpu cpu(mem);
    Code(mem, 0x1400, {0xE3A02000, 0xE5900000, bx_lr}); // mov r2,#0; ldr r0,[r0]
    Code(mem, 0x1500, {0xE5801000, bx_lr}); // str r1,[r0]
    for (auto addr : {0x4101u, 0x4FFEu}) {
        Code(mem, addr, {0x87654321});
        CHECK(Call(cpu, 0x1400, {addr}) == 0x87654321);
    }
    CHECK(cpu.CallGuest(0x1400, {0x9000}) == StopReason::MemoryFault);
    const auto& f = cpu.Fault();
    CHECK(f.fault_pc == 0x1404 && f.fault_va == 0x9000 && !f.is_write && !f.is_exec);
    CHECK(mem.Protect(0x5000, 4096, kRead));
    CHECK(cpu.CallGuest(0x1500, {0x5010, 42}) == StopReason::MemoryFault);
    CHECK(f.fault_pc == 0x1500 && f.fault_va == 0x5010 && f.is_write && f.access_size == 4);

    // A misaligned SWP rotates the aligned word, unlike an ordinary unaligned load.
    Code(mem, 0x1A00, {0xE1020091, bx_lr}); // swp r0,r1,[r2]
    Code(mem, 0x4100, {0x11223344});
    CHECK(Call(cpu, 0x1A00, {0, 7, 0x4101}) == 0x44112233);
    CHECK(Call(cpu, 0x1400, {0x4100}) == 7);
    CHECK(cpu.CallGuest(0x1A00, {0, 7, 0x5010}) == StopReason::MemoryFault);
    CHECK(f.fault_pc == 0x1A00 && f.fault_va == 0x5010 && f.is_write);
}

void FastmemSafety(GuestMemory& mem) {
    GuestCpu cpu(mem);
    auto protection = [&](size_t addr) {
        MEMORY_BASIC_INFORMATION info{};
        CHECK(VirtualQuery(mem.Base() + addr, &info, sizeof(info)) == sizeof(info));
        return info.Protect;
    };
    Code(mem, 0x1000, {0xE59F0000, bx_lr, 0x12345678}); // ldr r0,[pc]
    // Separate sites so a prior fault cannot force the next test onto the page table.
    for (auto pc : {0x1010u, 0x1020u, 0x1030u, 0x1040u})
        Code(mem, pc, {0xE5900000, bx_lr}); // ldr r0,[r0]
    Code(mem, 0x1050, {0xE5801000, bx_lr}); // str r1,[r0]
    Code(mem, 0x1060, {0xE5801000, bx_lr});
    Code(mem, 0x2000, {0xE3A00007, bx_lr});
    Code(mem, 0x4FFE, {0x11223344});
    Code(mem, 0x5010, {0x87654321});
    CHECK(mem.Protect(0x1000, 4096, kRead | kExec));
    CHECK(mem.Protect(0x5000, 4096, kRead));
    CHECK(protection(0x1000) == PAGE_READONLY && protection(0x5000) == PAGE_READONLY);
    CHECK(Call(cpu, 0x1000) == 0x12345678);
    CHECK(Call(cpu, 0x1010, {0x5010}) == 0x87654321);
    CHECK(Call(cpu, 0x1020, {0x4FFE}) == 0x11223344);
    const auto& fault = cpu.Fault();
    CHECK(cpu.CallGuest(0x1020, {0x8FFE}) == StopReason::MemoryFault);
    CHECK(fault.fault_pc == 0x1020 && fault.fault_va == 0x8FFE && !fault.is_write);
    CHECK(mem.AllocateAt(0xFFFFF000, 4096, rw));
    CHECK(cpu.CallGuest(0x1030, {0xFFFFFFFD}) == StopReason::MemoryFault);
    CHECK(fault.fault_pc == 0x1030 && fault.fault_va == 0xFFFFFFFD && !fault.is_write);
    CHECK(mem.Free(0xFFFFF000));
    CHECK(cpu.CallGuest(0x1050, {0x5010, 0}) == StopReason::MemoryFault);
    CHECK(fault.fault_pc == 0x1050 && fault.fault_va == 0x5010 && fault.is_write);
    CHECK(Call(cpu, 0x1010, {0x5010}) == 0x87654321);

    CHECK(protection(0x2000) == PAGE_READWRITE);
    CHECK(Call(cpu, 0x2000) == 7 && protection(0x2000) == PAGE_READONLY);
    Call(cpu, 0x1060, {0x2000, 0xE3A0002A});
    CHECK(Call(cpu, 0x2000) == 42 && protection(0x2000) == PAGE_READONLY);
    Code(mem, 0x4000, {0xE3A00009});
    CHECK(mem.MoveBytes(0x2000, 0x4000, 4));
    CHECK(Call(cpu, 0x2000) == 9 && protection(0x2000) == PAGE_READONLY);

    CHECK(mem.AllocateAt(kKDataPageBase, 4096, rw));
    Code(mem, kKDataBase, {0xDEADBEEF});
    CHECK(protection(kKDataBase) == PAGE_NOACCESS);
    for (auto tls : {0x11223344u, 0x88776655u, 0x12345678u}) {
        cpu.SetTlsBase(tls);
        CHECK(Call(cpu, 0x1040, {kKDataBase}) == tls);
    }
    CHECK(mem.Free(kKDataPageBase));
    CHECK(mem.Protect(0x1000, 4096, rw | kExec));
    CHECK(mem.Protect(0x5000, 4096, rw));
}

void SelfModify(GuestMemory& mem) {
    GuestCpu a(mem), b(mem);
    Code(mem, 0x1600, {0xE5801000, bx_lr});
    Code(mem, 0x2000, {0xE3A0000B, bx_lr});
    auto verify = [&](uint32_t value) {
        CHECK(Call(a, 0x2000) == value);
        CHECK(Call(b, 0x2000) == value);
    };
    verify(11);
    Call(a, 0x1600, {0x2000, 0xE3A00063});
    verify(99);
    Code(mem, 0x2000, {0xE3A0000B});
    verify(11);
    Code(mem, 0x2000, {0xE3A00063});
    verify(99);
}

void KData(GuestMemory& mem) {
    Code(mem, 0x1700, {0xE5920000, bx_lr, 0xE1D200B0, bx_lr, // ldr, ldrh
                       0xE5D20000, bx_lr, 0xE1C200D0, bx_lr}); // ldrb, ldrd
    std::barrier start(2);
    auto worker = [&](uint32_t tls) {
        GuestCpu cpu(mem);
        cpu.SetTlsBase(tls);
        start.arrive_and_wait();
        const std::vector<uint32_t> args{0, ~0u, kKDataBase};
        for (int i = 0; i < 4; ++i) CHECK(Call(cpu, 0x1700, args) == tls);
        CHECK(Call(cpu, 0x1708, args) == (tls & 0xffff));
        CHECK(Call(cpu, 0x1710, args) == (tls & 0xff));
        uint32_t high{};
        CHECK(Call(cpu, 0x1718, args, &high) == tls && high == 0);
        CHECK(cpu.MemoryRead64(kKDataBase) == tls);
        CHECK(cpu.MemoryRead64(kKDataBase - 2) == uint64_t(tls) << 16);
    };
    std::thread a(worker, 0x11223344u), b(worker, 0x88776655u);
    a.join();
    b.join();
}

void Traps(GuestMemory& mem) {
    // Preserve sentinel in r3, set LR to the return site and branch via r1.
    Code(mem, 0x1800, {0xE1A0300E, 0xE1A0E00F, 0xE12FFF11, 0xE12FFF13});
    // Thumb: mov r3,lr; adr r2,return; adds r2,#1; mov lr,r2; bx r1; nop; bx r3
    Code(mem, 0x1900, {0xA2024673, 0x46963201, 0x46C04708, 0x47704718});
    GuestCpu cpu(mem);
    for (auto entry : {0x1800u, 0x1901u}) {
        CHECK(Call(cpu, entry, {1, 0xF000FE50}) == 0);
        CHECK(Call(cpu, entry, {0, 0xF000FE50}) == 1);
        CHECK(Call(cpu, entry, {42, 0xF000FEE0}) == ~0u);
        CHECK(Call(cpu, entry, {~0u, 0xF000FEE0}) == 42);
        CHECK(Call(cpu, entry, {42, 0xF000FE98}) == 0);
    }
    uint32_t exit_code{};
    CHECK(cpu.CallGuest(0xF000F7F8, {0x42, 77}, &exit_code) == StopReason::ThreadExit && exit_code == 77);
    CHECK(cpu.CallGuest(0xF0001234, {}) == StopReason::MemoryFault);
    CHECK(cpu.Fault().is_exec && cpu.Fault().fault_pc == 0xF0001234);
}

void Allocation(GuestMemory& mem) {
    CHECK(!mem.AllocateAt(0xFFFFF000, 4097, rw));
    CHECK(mem.Allocate(1, rw, 0xFFFFF000, ~0u) == 0xFFFFF000);
    CHECK(mem.PageTable().back());
    CHECK(!mem.AllocateAt(0xFFFFF000, 1, rw));
    Code(mem, 0xFFFFFFFC, {0x11223344});
    uint32_t word{};
    CHECK(!mem.ReadBytes(0xFFFFFFFD, &word, 4));
    CHECK(mem.AtomicSwap32(0xFFFFFFFD, 0, word) && word == 0x44112233);
    CHECK(mem.Free(0xFFFFF000) && !mem.PageTable().back());
    for (auto addr : {kKDataPageBase, 0xF0000000u, 0xF0FFF000u, 0xFEFFF000u}) {
        CHECK(mem.AllocateAt(addr, 4096, rw));
        CHECK(!mem.PageTable()[addr / 4096]);
        CHECK(mem.Free(addr));
    }
}
void WinCeMsvcAbi(GuestMemory& mem) {
    GuestCpu cpu(mem);
    cpu.Regs()[13] = 0x8000;

    // Verified against real eVC3/eVC4 (L=6.20/6.24), VS2005 (L=8.00), VS2008 (L=9.00)
    // binaries (AlReader2.exe, mscoree3_5.dll, iPhoneToday.exe, GAPIDiag.exe, DetailDlg.dll):
    // 1) 64-bit args use 4-byte flat slot packing: F(u32 a, u64 b, u32 c) -> r0=a, (r1,r2)=b, r3=c
    //    Compute (r0, r1) = (b_lo + c, b_hi + a + carry)
    Code(mem, 0x2200, {
        0xE0911003u, // adds r1, r1, r3   (lo = b_lo + c, sets C)
        0xE0A22000u, // adc  r2, r2, r0   (hi = b_hi + a + C)
        0xE1A00001u, // mov  r0, r1
        0xE1A01002u, // mov  r1, r2
        bx_lr,
    });
    uint32_t hi{};
    uint32_t lo = Call(cpu, 0x2200, {0x00000003u, 0xFFFFFFFFu, 0x00000002u, 0x00000005u}, &hi);
    CHECK(lo == 0x00000004u && hi == 0x00000006u);

    // 2) Register+stack straddling 64-bit arg: F(a, b, c, u64 d, u32 e) -> r3=d_lo, [sp]=d_hi, [sp+4]=e
    //    Return (r0=d_lo+a+b+c, r1=d_hi+e)
    Code(mem, 0x2240, {
        0xE0800001u, // add r0, r0, r1
        0xE0800002u, // add r0, r0, r2
        0xE0800003u, // add r0, r0, r3    ; r0 = a + b + c + d_lo
        0xE59D1000u, // ldr r1, [sp, #0]  ; d_hi
        0xE59D2004u, // ldr r2, [sp, #4]  ; e
        0xE0811002u, // add r1, r1, r2    ; r1 = d_hi + e
        bx_lr,
    });
    lo = Call(cpu, 0x2240, {1u, 2u, 3u, 0x1000u, 0x2000u, 0x0040u}, &hi);
    CHECK(lo == 0x1006u && hi == 0x2040u);

    // 3) Hidden sret pointer in r0 (e.g. GXGetDisplayProperties / FindStartEndTime):
    //    Writes {r1+1, r2+2, r1^r2} to [r0] and returns r0.
    Code(mem, 0x2280, {
        0xE2813001u, // add r3, r1, #1
        0xE5803000u, // str r3, [r0, #0]
        0xE2823002u, // add r3, r2, #2
        0xE5803004u, // str r3, [r0, #4]
        0xE0213002u, // eor r3, r1, r2
        0xE5803008u, // str r3, [r0, #8]
        bx_lr,
    });
    const uint32_t sret_va = 0x4200u;
    CHECK(Call(cpu, 0x2280, {sret_va, 10u, 20u}) == sret_va);
    uint32_t sret_out[3]{};
    CHECK(mem.ReadBytes(sret_va, sret_out, sizeof(sret_out)));
    CHECK(sret_out[0] == 11u && sret_out[1] == 22u && sret_out[2] == (10u ^ 20u));

    // 4) Struct-by-value packed across r1..r3 + [sp+0], followed by scalar at [sp+4] (DetailDlg::DefaultWeek):
    Code(mem, 0x22C0, {
        0xE0800001u, // add r0, r0, r1    ; this + st.w0
        0xE0800002u, // add r0, r0, r2    ; + st.w1
        0xE0800003u, // add r0, r0, r3    ; + st.w2
        0xE59D1000u, // ldr r1, [sp, #0]  ; st.w3
        0xE59D2004u, // ldr r2, [sp, #4]  ; trailing scalar (HWND)
        0xE0800001u, // add r0, r0, r1
        0xE0800002u, // add r0, r0, r2
        bx_lr,
    });
    CHECK(Call(cpu, 0x22C0, {0x100u, 1u, 2u, 3u, 4u, 0x200u}) == 0x30Au);
}

void ExecFaultAllocation(GuestMemory& mem) {
    GuestCpu cpu(mem);
    constexpr uint32_t p = 0x0C100000u;
    CHECK(cpu.CallGuest(p, {}) == StopReason::MemoryFault);
    CHECK(cpu.Fault().is_exec && cpu.Fault().fault_pc == p);
    CHECK(mem.AllocateAt(p, 4096, rw)); // Without kExec, as WinCE non-NX allows.
    Code(mem, p, {0xE3A0002Au, bx_lr}); // mov r0, #42; bx lr
    uint32_t result{};
    CHECK(cpu.CallGuest(p, {}, &result) == StopReason::ReturnSentinel && result == 42);
    CHECK(mem.Free(p));

    constexpr uint32_t data = 0x6F000000u;
    CHECK(cpu.CallGuest(data, {}) == StopReason::MemoryFault);
    CHECK(cpu.Fault().is_exec && cpu.Fault().fault_pc == data);
    CHECK(mem.AllocateAt(data, 4096, rw));
    CHECK(cpu.CallGuest(data, {}) == StopReason::MemoryFault);
    CHECK(mem.Free(data));
}
}  // namespace

int main() {
    GuestMemory mem;
    Allocation(mem);
    CHECK(mem.AllocateAt(0x1000, 0x2000, rw | kExec));
    CHECK(mem.AllocateAt(0x4000, 0x5000, rw));
    FastmemSafety(mem);
    Nested(mem);
    ArmV4ReturnsAndFaults(mem);
    Contention(mem, false);
    Contention(mem, true);
    Access(mem);
    SelfModify(mem);
    KData(mem);
    Traps(mem);
    WinCeMsvcAbi(mem);
    ExecFaultAllocation(mem);
    std::puts("Runtime core passed");
}
