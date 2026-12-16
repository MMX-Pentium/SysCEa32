#include "minimal_hle.h"
#include "wce_ui_helpers.h"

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

        // 6. GuiState HTREEITEM unique token table (TVM_INSERTITEMW / TVM_GETNEXTITEM / TVM_DELETEITEM).
        const U tv_cls = slot0_base + 0x900u;
        const U tv_ins = slot0_base + 0x980u;
        const U tv_txt1 = slot0_base + 0xA00u;
        const U tv_txt2 = slot0_base + 0xA40u;
        write(tv_cls, WC_TREEVIEWW);
        write(tv_txt1, L"RootItem");
        write(tv_txt2, L"SecondItem");
        const U tv = api(246, {0, tv_cls, 0, WS_CHILD | WS_VISIBLE, 0, 32, 120, 48, hwnd, 102, 1, 0});
        CHECK(tv);
        struct CeTvInsert {
            U parent, after;
            U mask, handle, state, stateMask, text, count, image, selected, children, param;
        };
        static_assert(sizeof(CeTvInsert) == 48);
        CeTvInsert ins1{0xFFFF0000u /*TVI_ROOT*/, 0xFFFF0002u /*TVI_LAST*/,
                        TVIF_TEXT, 0, 0, 0, tv_txt1, 0, 0, 0, 0, 11};
        write(tv_ins, ins1);
        const U h1 = api(868, {tv, TVM_INSERTITEMW, 0, tv_ins});
        CHECK(h1 >= 0x72000001u && h1 < 0xFFFF0000u);
        CeTvInsert ins2{0xFFFF0000u, 0xFFFF0002u, TVIF_TEXT, 0, 0, 0, tv_txt2, 0, 0, 0, 0, 22};
        write(tv_ins, ins2);
        const U h2 = api(868, {tv, TVM_INSERTITEMW, 0, tv_ins});
        CHECK(h2 >= 0x72000001u && h2 < 0xFFFF0000u && h2 != h1);
        CHECK(api(868, {tv, TVM_GETNEXTITEM, TVGN_ROOT, 0}) == h1);
        CHECK(api(868, {tv, TVM_GETNEXTITEM, TVGN_NEXT, h1}) == h2);
        CHECK(api(868, {tv, TVM_DELETEITEM, 0, h2}) != 0u);
        CHECK(api(868, {tv, TVM_GETNEXTITEM, TVGN_NEXT, h1}) == 0u);

        CHECK(api(265, {hwnd}));
    }

    // 7. Direct alias VA (no CallGuest SP-alignment corruption on 4-byte-aligned SP).
    {
        const U va_cf = loader.GetProcAddress(GuestLoader::kCore, 168);
        const U va_cfm = loader.GetProcAddress(GuestLoader::kCore, 1167);
        CHECK(va_cf && va_cf == va_cfm);

        // Call CreateFileForMappingW via raw ARM code with SP % 8 == 4 (4-byte aligned).
        const U path_va = slot0_base + 0xB00u;
        wchar_t tmp_dir[MAX_PATH]{};
        CHECK(GetTempPathW(MAX_PATH, tmp_dir) > 0);
        std::wstring test_file = std::wstring(tmp_dir) + L"syscea32_alias_sp4_test.tmp";
        DeleteFileW(test_file.c_str());
        CHECK(mem.WriteBytes(path_va, test_file.c_str(), (test_file.size() + 1) * 2));

        // Put args 4..6 (CREATE_ALWAYS=2, FILE_ATTRIBUTE_NORMAL=0x80, hTemplate=0) at sp0..sp8 where sp % 8 == 4.
        const U sp_misaligned = (stack_base + 0xE000u) - 12u; // ...FF4 -> sp % 8 == 4!
        CHECK((sp_misaligned & 7u) == 4u);
        const U stack_args[3] = {CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0u};
        write(sp_misaligned, stack_args);

        auto saved = cpu.Regs();
        auto& r = cpu.Regs();
        r[0] = path_va;
        r[1] = GENERIC_READ | GENERIC_WRITE;
        r[2] = FILE_SHARE_READ | FILE_SHARE_WRITE;
        r[3] = 0u;
        r[13] = sp_misaligned;
        r[14] = kReturnSentinel;
        cpu.Branch(va_cfm);
        CHECK(cpu.RunUntilStop() == StopReason::ReturnSentinel);
        const U fh = r[0];
        r = saved;
        CHECK(fh && fh != UINT32_MAX);
        CHECK(api(553, {fh}) != 0u);
        DeleteFileW(test_file.c_str());
    }

    // 8. Thread-isolated strtok (per-GuestCpu strtok_next).
    {
        GuestCpu cpu2(mem);
        loader.Bind(cpu2);
        cpu2.SetTlsBase(stack_base + 0x2000u);
        cpu2.Regs()[13] = stack_base + 0x8000u;

        const U s1 = slot0_base + 0xD00u;
        const U s2 = slot0_base + 0xD40u;
        const U del = slot0_base + 0xD80u;
        write(s1, "aa,bb");
        write(s2, "xx,yy");
        write(del, ",");

        const U strtok_va = loader.GetProcAddress(GuestLoader::kCore, 1073);
        CHECK(strtok_va);
        U t1a{}, t2a{}, t1b{}, t2b{};
        CHECK(cpu.CallGuest(strtok_va, {s1, del}, &t1a) == StopReason::ReturnSentinel && t1a == s1);
        CHECK(cpu2.CallGuest(strtok_va, {s2, del}, &t2a) == StopReason::ReturnSentinel && t2a == s2);
        CHECK(cpu.CallGuest(strtok_va, {0u, del}, &t1b) == StopReason::ReturnSentinel && t1b == s1 + 3);
        CHECK(cpu2.CallGuest(strtok_va, {0u, del}, &t2b) == StopReason::ReturnSentinel && t2b == s2 + 3);
    }

    // 9. Opera Mini network fix: WSACreateEvent and CreateEventW share MinimalHle handle table
    //    so WSAWaitForMultipleEvents accepts mixed CreateEventW + WSACreateEvent handles.
    {
        const U ws2 = loader.FindModule(L"ws2.dll");
        CHECK(ws2);
        auto wsApi = [&](uint16_t ord, std::initializer_list<U> args) {
            const U va = loader.GetProcAddress(ws2, ord);
            CHECK(va);
            U out{};
            CHECK(cpu.CallGuest(va, args, &out) == StopReason::ReturnSentinel);
            return out;
        };
        const U wsa_buf = slot0_base + 0xE00u;
        CHECK(wsApi(38, {0x0101u, wsa_buf}) == 0u); // WSAStartup

        const U ce_ev = api(495, {0u, 1u, 0u, 0u}); // CreateEventW(manual=TRUE, initial=FALSE)
        const U wsa_ev = wsApi(12, {});             // WSACreateEvent()
        CHECK(ce_ev && wsa_ev && ce_ev != wsa_ev);

        const U ev_arr = slot0_base + 0xFC0u;
        const U pair[2] = {ce_ev, wsa_ev};
        write(ev_arr, pair);
        // Neither signaled -> WSA_WAIT_TIMEOUT (258), NOT WSA_WAIT_FAILED!
        CHECK(wsApi(40, {2u, ev_arr, 0u, 0u, 0u}) == 258u);

        // Signal CreateEventW handle (EventModify func=3 EVENT_SET) -> index 0
        CHECK(api(494, {ce_ev, 3u}) != 0u);
        CHECK(wsApi(40, {2u, ev_arr, 0u, 1000u, 0u}) == 0u);

        // Reset CreateEventW handle (func=2 EVENT_RESET), signal WSACreateEvent -> index 1
        CHECK(api(494, {ce_ev, 2u}) != 0u);
        CHECK(wsApi(34, {wsa_ev}) != 0u); // WSASetEvent
        CHECK(wsApi(40, {2u, ev_arr, 0u, 1000u, 0u}) == 1u);

        // WSACreateEvent handle is also valid for coredll WaitForSingleObject
        CHECK(api(497, {wsa_ev, 0u}) == 0u); // WAIT_OBJECT_0

        CHECK(wsApi(9, {wsa_ev}) != 0u);     // WSACloseEvent succeeds once
        CHECK(wsApi(9, {wsa_ev}) == 0u);     // double-close fails cleanly
        CHECK(api(553, {ce_ev}) != 0u);      // CloseHandle
        CHECK(wsApi(8, {}) == 0u);           // WSACleanup
    }

    // 10. NetSurf file:// fix: leading '\' or '/' before Windows drive letter (e.g. \C:\... or /C:/...).
    {
        wchar_t tmp_dir[MAX_PATH]{};
        CHECK(GetTempPathW(MAX_PATH, tmp_dir) > 0);
        std::wstring host_file = std::wstring(tmp_dir) + L"syscea32_netsurf_path_test.css";
        HANDLE hf = CreateFileW(host_file.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                                FILE_ATTRIBUTE_NORMAL, nullptr);
        CHECK(hf != INVALID_HANDLE_VALUE);
        const char body[] = "body { color: black; }";
        DWORD wrote = 0;
        CHECK(WriteFile(hf, body, DWORD(sizeof(body) - 1), &wrote, nullptr));
        CloseHandle(hf);

        std::wstring lead_bs = L"\\" + host_file;
        std::wstring lead_fs = L"/" + host_file;
        for (auto& ch : lead_fs) if (ch == L'\\') ch = L'/';

        const U path_va = slot0_base + 0x1000u;
        const U attr_va = slot0_base + 0x1400u;
        for (const auto& candidate : {lead_bs, lead_fs}) {
            CHECK(mem.WriteBytes(path_va, candidate.c_str(), (candidate.size() + 1) * 2));
            WIN32_FILE_ATTRIBUTE_DATA data{};
            write(attr_va, data);
            CHECK(api(1237, {path_va, 0u, attr_va}) != 0u); // GetFileAttributesExW
            CHECK(mem.ReadBytes(attr_va, &data, sizeof(data)));
            CHECK(data.nFileSizeLow == DWORD(sizeof(body) - 1));
        }
        DeleteFileW(host_file.c_str());
    }

    // About dialogs resolve static images against the guest PE before WM_INITDIALOG.
    {
        const U base = mem.Allocate(0x3000, kRead | kWrite);
        CHECK(base);
        IMAGE_DOS_HEADER dos{};
        dos.e_magic = IMAGE_DOS_SIGNATURE;
        dos.e_lfanew = 0x80;
        write(base, dos);
        IMAGE_NT_HEADERS32 nt{};
        nt.Signature = IMAGE_NT_SIGNATURE;
        nt.OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR32_MAGIC;
        nt.OptionalHeader.SizeOfImage = 0x3000;
        nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE] = {0x1000, 0x1000};
        write(base + 0x80, nt);

        const U root = base + 0x1000;
        IMAGE_RESOURCE_DIRECTORY dir{};
        dir.NumberOfIdEntries = 3;
        write(root, dir);
        dir.NumberOfIdEntries = 1;
        auto resource = [&](U index, U type, U id, U offset, U size) {
            const U node = 0x40 + 0x40 * index;
            const U entry[] = {type, 0x80000000u | node};
            const U name[] = {id, 0x80000000u | (node + 24)};
            const U lang[] = {0, node + 48};
            write(root + 16 + index * 8, entry);
            write(root + node, dir);
            write(root + node + 16, name);
            write(root + node + 24, dir);
            write(root + node + 40, lang);
            write(root + node + 48, IMAGE_RESOURCE_DATA_ENTRY{0x1000 + offset, size, 0, 0});
        };
        constexpr WORD icon_size = 40 + 16 * 16 * 4 + 16 * 4;
        const WORD group[] = {0, 1, 1, 0x1010, 0, 1, 32, icon_size, 0, 7};
        resource(0, 2, 102, 0x800, 40 + 16 * 16 * 4);
        resource(1, 3, 7, 0x200, icon_size);
        resource(2, 14, 101, 0x100, sizeof group);
        write(root + 0x100, group);
        BITMAPINFOHEADER dib{sizeof dib, 16, 32, 1, 32};
        write(root + 0x200, dib);
        U pixels[16 * 16];
        for (auto& pixel : pixels) pixel = 0xff336699;
        write(root + 0x200 + sizeof dib, pixels);
        dib.biHeight = 16;
        write(root + 0x800, dib);
        write(root + 0x800 + sizeof dib, pixels);

        const WORD standard[] = {
            0, 0x8000, 0, 0, 2, 0, 0, 80, 40, 0, 0, 0,
            SS_LEFT, 0x5000, 0, 0, 0, 0, 16, 16, 0xffff, 0xffff, 0x82, 0, 0, 0,
            SS_ICON, 0x5000, 0, 0, 20, 0, 16, 16, 0xffff, 0xffff, 0x82, 0xffff, 101, 0};
        const WORD extended[] = {
            1, 0xffff, 0, 0, 0, 0, 0, 0x8000, 1, 0, 0, 80, 40, 0, 0, 0,
            0, 0, 0, 0, SS_ICON | SS_REALSIZEIMAGE, 0x5000, 0, 0, 16, 16, 0xffff, 0xffff,
            'S', 't', 'a', 't', 'i', 'c', 0, '#', '1', '0', '1', 0, 0};
        HICON icon{};
        HWND child{};
        auto proc = loader.RegisterFunction(0, "", [&](GuestCpu& c) {
            auto& r = c.Regs();
            if (r[1] == WM_INITDIALOG) {
                child = GetWindow(reinterpret_cast<HWND>(intptr_t(int32_t(r[0]))), GW_CHILD);
                child = GetWindow(child, GW_HWNDLAST);
                icon = reinterpret_cast<HICON>(SendMessageW(child, STM_GETICON, 0, 0));
                CHECK(icon && icon != LoadIcon(nullptr, IDI_APPLICATION));
            }
            r[0] = 0;
        });
        for (bool ex : {false, true}) {
            icon = nullptr;
            if (ex) write(base + 0x400, extended);
            else write(base + 0x400, standard);
            U dlg = api(688, {base, base + 0x400, 0, proc, 0});
            CHECK(dlg && icon);
            CHECK(api(868, {U(uintptr_t(child)), STM_GETICON, 0, 0}) == U(uintptr_t(icon)));
            ICONINFO info{};
            CHECK(GetIconInfo(icon, &info));
            BITMAP bm{};
            CHECK(GetObjectW(info.hbmColor, sizeof bm, &bm));
            if (ex) CHECK(bm.bmWidth == 16 && bm.bmHeight == 16);
            DeleteObject(info.hbmColor);
            DeleteObject(info.hbmMask);

            write(base + 0x600, L"STATIC");
            write(base + 0x620, L"#102");
            U ctrl = api(246, {0, base + 0x600, base + 0x620, WS_CHILD | SS_BITMAP,
                               0, 0, 16, 16, dlg, 42, base, 0});
            CHECK(ctrl && api(868, {ctrl, STM_GETIMAGE, IMAGE_BITMAP, 0}));
            CHECK(api(265, {dlg}) && !IsWindow(child));
            CHECK(!GetIconInfo(icon, &info));
        }
    }

    // 12. WinCE non-client frame & emulated-menu size compensation (calc.exe / 1-Calc / ResInfo).
    {
        const U cls_va = slot0_base + 0x1500u;
        const U title_va = slot0_base + 0x1540u;
        const U rc_va = slot0_base + 0x1580u;
        write(cls_va, L"STATIC");
        write(title_va, L"CalcLayoutTest");

        // Fixed-size WinCE captioned window (calc.exe: 480x240, WS_CAPTION|WS_SYSMENU).
        U hwnd_g = api(246, {0u, cls_va, title_va, WS_CAPTION | WS_SYSMENU,
                             100u, 100u, 480u, 240u, 0u, 0u, 0u, 0u});
        CHECK(hwnd_g);
        HWND hwnd = reinterpret_cast<HWND>(intptr_t(int32_t(hwnd_g)));
        RECT cli0{}, guest_wr0{};
        CHECK(GetClientRect(hwnd, &cli0));
        CHECK(cli0.right >= 478 && cli0.bottom >= 214);
        CHECK(api(248, {hwnd_g, rc_va}) != 0u);
        CHECK(mem.ReadBytes(rc_va, &guest_wr0, sizeof(guest_wr0)));
        CHECK(guest_wr0.right - guest_wr0.left == 480);
        CHECK(guest_wr0.bottom - guest_wr0.top == 240);

        // Attaching an emulated menu bar preserves client height and never double-grows.
        HMENU m1 = CreateMenu();
        CHECK(m1 && AppendMenuW(m1, MF_STRING, 1, L"File"));
        CHECK(WceAttachMenuPreservingClientHeight(hwnd, m1));
        RECT cli1{}, win1{};
        CHECK(GetClientRect(hwnd, &cli1) && GetWindowRect(hwnd, &win1));
        CHECK(cli1.bottom == cli0.bottom);
        CHECK(SetMenu(hwnd, nullptr));
        DestroyMenu(m1);
        HMENU m2 = CreateMenu();
        CHECK(m2 && AppendMenuW(m2, MF_STRING, 1, L"File"));
        CHECK(WceAttachMenuPreservingClientHeight(hwnd, m2));
        RECT win2{};
        CHECK(GetWindowRect(hwnd, &win2));
        CHECK((win2.bottom - win2.top) == (win1.bottom - win1.top));

        // GetWindowRect -> MoveWindow round-trip must preserve exact host outer dimensions.
        RECT guest_wr1{};
        CHECK(api(248, {hwnd_g, rc_va}) != 0u);
        CHECK(mem.ReadBytes(rc_va, &guest_wr1, sizeof(guest_wr1)));
        CHECK(api(272, {hwnd_g, U(guest_wr1.left), U(guest_wr1.top),
                        U(guest_wr1.right - guest_wr1.left),
                        U(guest_wr1.bottom - guest_wr1.top), 1u}) != 0u);
        RECT win3{};
        CHECK(GetWindowRect(hwnd, &win3));
        CHECK((win3.right - win3.left) == (win2.right - win2.left));
        CHECK((win3.bottom - win3.top) == (win2.bottom - win2.top));

        CHECK(api(265, {hwnd_g}) != 0u); // DestroyWindow (also destroys m2)

        // Apps that already called AdjustWindowRectEx must not be double-expanded.
        RECT adj{0, 0, 320, 240};
        write(rc_va, adj);
        CHECK(api(887, {rc_va, WS_OVERLAPPEDWINDOW, 0u, 0u}) != 0u);
        CHECK(mem.ReadBytes(rc_va, &adj, sizeof(adj)));
        U adj_hwnd_g = api(246, {0u, cls_va, title_va, WS_OVERLAPPEDWINDOW,
                                 50u, 50u, U(adj.right - adj.left), U(adj.bottom - adj.top),
                                 0u, 0u, 0u, 0u});
        CHECK(adj_hwnd_g);
        RECT adj_cli{};
        CHECK(GetClientRect(reinterpret_cast<HWND>(intptr_t(int32_t(adj_hwnd_g))), &adj_cli));
        CHECK(adj_cli.right == 320 && adj_cli.bottom == 240);
        CHECK(api(265, {adj_hwnd_g}) != 0u);

        CHECK((WceCommandBarToolbarStyle(false) & WCECL_TBSTYLE_LIST) != 0u);
    }

    return 0;
}
