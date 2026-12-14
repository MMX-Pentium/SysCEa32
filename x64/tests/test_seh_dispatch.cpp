#include "minimal_hle.h"
#include <cstdio>
#include <cstdlib>

using namespace wcecl;
#define CHECK(expr) do { if (!(expr)) { std::fprintf(stderr, "line %d failed: %s\n", __LINE__, #expr); std::abort(); } } while (false)

namespace {
constexpr uint32_t base = 0x400000, parent = base + 0x100, middle = base + 0x200;
constexpr uint32_t leaf = base + 0x300, filter = base + 0x400, table = base + 0x500;
constexpr uint32_t target = parent + 0x40, stack = 0x800000, top = stack + 0x10000;
constexpr uint32_t illegal = 0xEC410000, bx_lr = 0xE12FFF1E;

void Run(unsigned test) {
    MinimalHle hle;
    auto& mem = hle.Memory();
    GuestCpu cpu(mem);
    auto& loader = hle.Loader();
    loader.Bind(cpu);
    CHECK(mem.AllocateAt(base, 4096, kRead | kWrite | kExec));
    CHECK(mem.AllocateAt(stack, 0x10000, kRead | kWrite));
    auto put = [&](uint32_t va, std::initializer_list<uint32_t> words) {
        CHECK(mem.WriteBytes(va, words.begin(), words.size() * 4));
    };
    const bool access = test == 2 || test == 6;
    put(base, {parent, 0xC0002001, middle, 0x40001002});
    CHECK(loader.RegisterSyntheticPdata(base, 4096, base, 16));
    put(parent - 8, {filter, table});
    put(table, {1, parent + 4, parent + 8, access || test == 7 || test == 9 ? filter : 1u, target});
    // push {lr}; blx r2; pop {pc}
    put(parent, {0xE92D4000, 0xE12FFF32, 0xE8BD8000});
    put(target, {0xE3A0005A, 0xE8BD8000});
    put(leaf, {access ? 0xE5910000u : illegal, bx_lr});
    // Dereference EXCEPTION_POINTERS and compare ExceptionCode.
    put(filter, {0xE5900000, 0xE5900000, 0xE59F100C, 0xE1500001,
                 0x03A00001, 0x13A00000, bx_lr, 0xC0000005});
    auto& r = cpu.Regs();
    r[13] = top;
    r[14] = kReturnSentinel;
    r[1] = 0xFFFFF800;
    r[2] = leaf;
    for (unsigned i = 4; i <= 11; ++i) r[i] = 100 + i;
    if (test == 3) {
        r[2] = middle;
        put(middle, {0xE92D4FF0, 0xE24DD020, 0xE3A04000, 0xE3A05000, 0xE3A06000, 0xE3A07000,
                     0xE3A08000, 0xE3A09000, 0xE3A0A000, 0xE3A0B000, 0xE12FFF33, bx_lr});
        r[3] = leaf;
    } else if (test == 4) {
        r[0] = 0xE0001234;
        r[2] = loader.GetProcAddress(GuestLoader::kCore, 543);
        CHECK(r[2]);
    } else if (test == 7) {
        // Advance Context.Pc by one instruction and continue execution.
        put(filter, {0xE5901004, 0xE5912040, 0xE2822004, 0xE5812040, 0xE3E00000, bx_lr});
        put(leaf, {illegal, 0xE3A0005A, bx_lr});
    } else if (test == 8) {
        put(table, {2, parent + 4, parent + 8, filter, 0, parent + 4, parent + 8, 1, target});
        put(filter, {0xE5840000, bx_lr}); // store abnormal termination flag
        r[4] = base + 0x800;
    }
    const bool unhandled = test == 5 || test == 6;
    cpu.Branch(unhandled ? leaf : parent);
    const auto stop = cpu.RunUntilStop();
    if (unhandled || test == 9) {
        CHECK(stop == (access ? StopReason::MemoryFault : StopReason::UndefinedInstruction));
        CHECK(cpu.Fault().fault_pc == leaf);
        if (access) CHECK(cpu.Fault().fault_va == 0xFFFFF800);
        return;
    }
    CHECK(stop == StopReason::ReturnSentinel);
    CHECK(r[0] == 0x5A);
    CHECK(r[13] == top);
    if (test == 3)
        for (unsigned i = 4; i <= 11; ++i) CHECK(r[i] == 100 + i);
    if (test == 8) {
        uint32_t abnormal{};
        CHECK(mem.ReadBytes(base + 0x800, &abnormal, 4) && abnormal == 1);
    }
}
} // namespace

int main() {
    for (unsigned test = 1; test <= 9; ++test) {
        std::fprintf(stderr, "SEH case %u\n", test);
        Run(test);
    }
}
