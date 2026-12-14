#include "minimal_hle.h"

#include <windows.h>
#include <commctrl.h>
#include <cstdio>
#include <cstdlib>

using namespace wcecl;
using U = uint32_t;

#define CHECK(expr)                                                                                          \
    do {                                                                                                     \
        if (!(expr)) {                                                                                       \
            std::fprintf(stderr, "line %d: %s\n", __LINE__, #expr);                                          \
            std::abort();                                                                                    \
        }                                                                                                    \
    } while (false)

int main() {
    MinimalHle hle;
    auto& mem = hle.Memory();
    auto& loader = hle.Loader();
    GuestCpu cpu(mem);
    loader.Bind(cpu);

    // Reserve a Slot-0 code/data page so we can also test WinCE Slot-1 (0x02000000) normalization.
    const U slot0_base = 0x00020000u;
    CHECK(mem.AllocateAt(slot0_base, 0x10000u, kRead | kWrite | kExec));
    const U stack_base = mem.Allocate(0x10000u, kRead | kWrite);
    CHECK(stack_base);
    cpu.SetTlsBase(stack_base + 0x1000u);
    cpu.Regs()[13] = stack_base + 0x10000u;

    auto api = [&](U ord, std::vector<U> args) {
        U result{};
        auto va = loader.GetProcAddress(GuestLoader::kCore, ord);
        CHECK(va && cpu.CallGuest(va, args, &result) == StopReason::ReturnSentinel);
        return result;
    };
    auto write = [&](U addr, const auto& data) { CHECK(mem.WriteBytes(addr, &data, sizeof data)); };
    auto read32 = [&](U addr) {
        U v{};
        CHECK(mem.ReadBytes(addr, &v, 4));
        return v;
    };

    // 1. FallbackCoprocessor: CP15 MIDR returns ARM920T (0x41129200); unsupported coproc raises UndefinedInstruction.
    {
        const U code_midr = slot0_base + 0x100u;
        const U insns_midr[] = {
            0xEE100F10u, // mrc p15, 0, r0, c0, c0, 0
            0xE12FFF1Eu, // bx lr
        };
        write(code_midr, insns_midr);
        U out{};
        CHECK(cpu.CallGuest(code_midr, {}, &out) == StopReason::ReturnSentinel);
        CHECK(out == 0x41129200u);

        const U code_undef = slot0_base + 0x120u;
        const U insns_undef[] = {
            0xEC410000u, // WMMX tmcrr wr0, r0, r1 (CP0)
            0xE12FFF1Eu, // bx lr
        };
        write(code_undef, insns_undef);
        CHECK(cpu.CallGuest(code_undef, {}, &out) == StopReason::UndefinedInstruction);
    }

    // 2. WinCE non-NX heap thunk execution (TryReadWinCeCode32) vs strict TryReadCode32.
    {
        const U heap_va = hle.Heap().Alloc(64, true);
        CHECK(heap_va);
        const U thunk[] = {
            0xE3A0005Au, // mov r0, #0x5a
            0xE12FFF1Eu, // bx lr
        };
        write(heap_va, thunk);
        U word{};
        CHECK(!mem.TryReadCode32(heap_va, word));
        CHECK(mem.TryReadWinCeCode32(heap_va, word) && word == thunk[0]);
        U out{};
        CHECK(cpu.CallGuest(heap_va, {}, &out) == StopReason::ReturnSentinel);
        CHECK(out == 0x5Au);
        hle.Heap().Free(heap_va);
    }

    // 3. GetProcessIndexFromID (ordinal 640) + WinCE Slot-1 code VA normalization in CallWindowProcW.
    {
        CHECK(api(640, {0u}) == 0u && cpu.LastError() == 0u);
        CHECK(api(640, {0x42u}) == 0u && cpu.LastError() == 0u);
        CHECK(api(640, {GetCurrentProcessId()}) == 0u && cpu.LastError() == 0u);
        CHECK(api(640, {0x12345678u}) == UINT32_MAX && cpu.LastError() == ERROR_INVALID_PARAMETER);

        const U wndproc_va = slot0_base + 0x200u;
        const U proc_code[] = {
            0xE2820007u, // add r0, r2, #7 (return wParam + 7)
            0xE12FFF1Eu, // bx lr
        };
        write(wndproc_va, proc_code);
        const U slot1_va = wndproc_va | 0x02000000u;
        CHECK(api(285, {slot1_va, 0u, WM_USER + 1, 35u, 0u}) == 42u);
    }

    // 4. High WinCE WS_EX_* filtering, DefWindowProcW(WM_NCCREATE) invalid-HWND recovery,
    //    and EM_GETRECT marshaling across a custom guest WndProc.
    {
        const U cls_va = slot0_base + 0x400u;
        const U wc_va = slot0_base + 0x500u;
        const U rc_va = slot0_base + 0x600u;
        write(cls_va, L"WceAppCompatTestClass");
        bool saw_nccreate = false;
        bool saw_em_getrect = false;
        auto wndproc = loader.RegisterFunction(0, "", [&](GuestCpu& c) {
            auto& r = c.Regs();
            const U h = r[0], m = r[1], w = r[2], l = r[3];
            if (m == WM_NCCREATE) {
                saw_nccreate = true;
                // Pass an uninitialized HWND (0xCDCDCDCD) like Nitrogen does during WM_NCCREATE.
                U res{};
                auto def_va = loader.GetProcAddress(GuestLoader::kCore, 264);
                CHECK(c.CallGuest(def_va, {0xCDCDCDCDu, m, w, l}, &res) == StopReason::ReturnSentinel);
                r[0] = res;
                return;
            }
            if (m == EM_GETRECT) {
                saw_em_getrect = true;
                // l must be a valid 32-bit guest pointer, never a truncated 64-bit host pointer.
                RECT out{11, 22, 333, 444};
                CHECK(mem.WriteBytes(l, &out, sizeof out));
                r[0] = 1;
                return;
            }
            U res{};
            auto def_va = loader.GetProcAddress(GuestLoader::kCore, 264);
            CHECK(c.CallGuest(def_va, {h, m, w, l}, &res) == StopReason::ReturnSentinel);
            r[0] = res;
        });
        U wc[]{0, wndproc, 0, 0, 1, 0, 0, 0, 0, cls_va};
        write(wc_va, wc);
        CHECK(api(95, {wc_va}));

        // WinCE-only high WS_EX_* bits (WS_EX_NODRAG | WS_EX_NOANIMATION) must be stripped.
        const U hwnd = api(246, {0x44000000u, cls_va, 0, WS_POPUP, 0, 0, 120, 80, 0, 0, 1, 0});
        CHECK(hwnd && saw_nccreate);

        RECT zero{};
        write(rc_va, zero);
        CHECK(api(868, {hwnd, EM_GETRECT, 0, rc_va}) == 1u);
        CHECK(saw_em_getrect);
        CHECK(read32(rc_va) == 11u && read32(rc_va + 4) == 22u &&
              read32(rc_va + 8) == 333u && read32(rc_va + 12) == 444u);

        // 5. Subclassed ToolbarWindow32 forwarding WinCE TB_ADDBUTTONS (0x0414) via CallWindowProcW.
        const U tb_cls = slot0_base + 0x700u;
        const U tb_btn = slot0_base + 0x800u;
        const U tb_txt = slot0_base + 0x880u;
        write(tb_cls, TOOLBARCLASSNAMEW);
        write(tb_txt, L"Open");
        const U tb = api(246, {0, tb_cls, 0, WS_CHILD | WS_VISIBLE, 0, 0, 120, 28, hwnd, 101, 1, 0});
        CHECK(tb);
        U orig_tb_proc = 0;
        auto sub_proc = loader.RegisterFunction(0, "", [&](GuestCpu& c) {
            auto& r = c.Regs();
            U res{};
            auto call_va = loader.GetProcAddress(GuestLoader::kCore, 285);
            CHECK(c.CallGuest(call_va, {orig_tb_proc, r[0], r[1], r[2], r[3]}, &res) ==
                  StopReason::ReturnSentinel);
            r[0] = res;
        });
        orig_tb_proc = api(258, {tb, U(GWLP_WNDPROC), sub_proc});
        CHECK(orig_tb_proc);
        CHECK(api(868, {tb, TB_BUTTONSTRUCTSIZE, 20u, 0u}) == 0u);
        struct CeTbButton {
            int iBitmap;
            int idCommand;
            BYTE fsState;
            BYTE fsStyle;
            BYTE pad[2];
            U dwData;
            U iString;
        };
        static_assert(sizeof(CeTbButton) == 20);
        CeTbButton btn{0, 1001, TBSTATE_ENABLED, BTNS_BUTTON, {0, 0}, 0, tb_txt};
        write(tb_btn, btn);
        // Send WinCE TB_ADDBUTTONS (0x0414 = desktop TB_ADDBUTTONSA) with a UTF-16 guest iString.
        CHECK(api(868, {tb, TB_ADDBUTTONSA, 1u, tb_btn}) != 0u);
        CHECK(api(868, {tb, TB_BUTTONCOUNT, 0u, 0u}) == 1u);

        CHECK(api(265, {hwnd}));
    }

    return 0;
}
