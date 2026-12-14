#include "wce_seh_pdata.h"

#include <cstdio>
#include <cstdlib>

namespace {

int g_fail = 0;

void Check(bool cond, const char* msg) {
    if (!cond) {
        std::fprintf(stderr, "FAIL: %s\n", msg);
        ++g_fail;
    }
}

uint32_t PackFlags(uint32_t prolog_insns, uint32_t func_insns, bool arm32, bool has_eh) {
    return (prolog_insns & 0xFFu) | ((func_insns & 0x3FFFFFu) << 8) |
           (arm32 ? (1u << 30) : 0u) | (has_eh ? (1u << 31) : 0u);
}

} // namespace

int main() {
    const wce_seh::PdataEntryRaw table[] = {
        // ARM32 function [0x00011000, 0x00011040), prolog 3 insns (12B), with EH
        {0x00011000u, PackFlags(3, 16, true, true)},
        // Thumb function [0x00012000, 0x00012020), prolog 4 insns (8B), no EH (bit0=1 in BeginAddress)
        {0x00012001u, PackFlags(4, 16, false, false)},
        // ARM32 function [0x00015000, 0x00015100), prolog 2 insns (8B), with EH
        {0x00015000u, PackFlags(2, 64, true, true)},
    };

    // Before table
    Check(!wce_seh::FindRuntimeFunction(table, 3, 0x00010FFCu).has_value(), "PC before first entry");

    // Inside first ARM32 entry
    auto f1 = wce_seh::FindRuntimeFunction(table, 3, 0x00011010u);
    Check(f1.has_value(), "found first ARM32 entry");
    if (f1) {
        Check(f1->begin_va == 0x00011000u, "f1 begin_va");
        Check(f1->prolog_end_va == 0x0001100Cu, "f1 prolog_end_va");
        Check(f1->end_va == 0x00011040u, "f1 end_va");
        Check(f1->is_arm32 && f1->has_exception_handler, "f1 flags");
        Check(f1->HandlerSlotVa() == 0x00010FF8u && f1->HandlerDataSlotVa() == 0x00010FFCu,
              "f1 handler slot VAs");
    }

    // Exact end boundary (exclusive)
    Check(!wce_seh::FindRuntimeFunction(table, 3, 0x00011040u).has_value(), "end_va is exclusive");

    // Inside Thumb entry (with bit 0 set on target_pc)
    auto f2 = wce_seh::FindRuntimeFunction(table, 3, 0x0001200Du);
    Check(f2.has_value(), "found Thumb entry");
    if (f2) {
        Check(f2->begin_va == 0x00012000u, "f2 begin_va masked");
        Check(f2->prolog_end_va == 0x00012008u, "f2 thumb prolog_end_va");
        Check(f2->end_va == 0x00012020u, "f2 thumb end_va");
        Check(!f2->is_arm32 && !f2->has_exception_handler, "f2 flags");
        Check(f2->HandlerSlotVa() == 0u && f2->HandlerDataSlotVa() == 0u, "f2 no handler");
    }

    // Gap between entries
    Check(!wce_seh::FindRuntimeFunction(table, 3, 0x00013000u).has_value(), "gap between entries");

    // Relocated lookup (+0x10000000)
    auto f3 = wce_seh::FindRuntimeFunction(table, 3, 0x10015020u, 0x10000000u);
    Check(f3.has_value() && f3->begin_va == 0x10015000u && f3->end_va == 0x10015100u,
          "relocated lookup");

    if (g_fail) {
        std::fprintf(stderr, "test_seh_pdata: %d failure(s)\n", g_fail);
        return 1;
    }
    std::puts("test_seh_pdata: PASS");
    return 0;
}
