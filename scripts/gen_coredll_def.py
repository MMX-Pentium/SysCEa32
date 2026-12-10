#!/usr/bin/env python3
"""Generate a MinGW/LLD-compatible .def file and A32 entry veneers from a WinCE .def.

Why A32 entry veneers (--a32-veneers)?
Windows CE ARMv4 (Machine=0x01C0) binaries perform indirect calls through the IAT
using `mov lr, pc; mov pc, rN` (ALUWritePC). On ARMv7-A, `MOV PC, rN` does NOT
interwork to Thumb: it clears bit0 and branches in A32 state. If a DLL exports
Thumb-2 entry points (bit0=1), every `mov pc, rN` call into that DLL crashes.

By exporting an A32 veneer (bit0=0, via `DATA` in the .def so LLD does not OR 1
into the EAT RVA), ALL callers work seamlessly:
  - Normal function exports emit a 20-byte aligning A32 veneer:
      ldr  r12, [pc, #8]          ; 0xE59FC008  (loads Thumb-2 target, bit0=1)
      tst  sp, #4                 ; 0xE31D0004  (check 8-byte AAPCS SP alignment)
      bxeq r12                    ; 0x012FFF1C  (fast path when SP % 8 == 0)
      b    __wce_a32_align_call*  ; 0xEAxxxxxx  (realigns SP via call0 or burst copy)
      .long <thumb_target>        ; relocated via IMAGE_REL_BASED_HIGHLOW
    Hot 0..4-DWORD-arg Win32/CRT/CommCtrl APIs branch to the 4-instruction helper
    `__wce_a32_align_call0` (`push {lr}; blx r12; pop {lr}; bx lr`, zero TEB read /
    zero stack copy). All other exports branch to `__wce_a32_align_call`, which uses
    an unrolled 4-word `ldmia`/`stmia` burst copy (16 instructions, 0 loop branches)
    on the >=128B TEB stack fast path and falls back to a clamped loop near StackBase
    or on custom non-TEB stacks.
  - Special exports that inspect/restore caller SP/LR directly (setjmp, longjmp,
    _alloca_probe, __chkstk, EH/unwind helpers, __rt_*) emit a 12-byte direct veneer:
      ldr  r12, [pc, #0]          ; 0xE59FC000
      bx   r12                    ; 0xE12FFF1C
      .long <thumb_target>        ; relocated via IMAGE_REL_BASED_HIGHLOW

Known bounds of __wce_a32_align_call:
  - Copies at most 128 bytes (32 DWORD stack args) clamped to TEB->StackBase
    (or remaining bytes in the current 4KB page for custom non-TEB stacks).
  - Emits no ARMNT .pdata/.xdata unwind record, so RtlVirtualUnwind stops at
    misaligned veneer frames (WinCE guest frames themselves lack ARMNT .pdata;
    VEH still runs before SEH).
  - RaiseException / _CxxThrowException stay direct-only so caller LR/context
    is not masked by a veneer frame.

Caller compatibility:
  - ARMv4 `mov pc, rN` (enters A32 -> bx to Thumb-2 -> returns to A32)
  - ARMv4 `ldr pc, [r12]` (bit0=0 -> enters A32 -> bx to Thumb-2)
  - ARMv4I `bx`/`blx rN` (bit0=0 -> enters A32 -> bx to Thumb-2)
  - ARMNT Thumb-2 `blx rN` (bit0=0 -> switches to A32 -> bx to Thumb-2 -> returns to Thumb-2)
"""

import argparse
import subprocess
import sys

try:  # imported as part of a package, e.g. ``from scripts import gen_coredll_def``
    from . import pe_utils
except ImportError:  # direct script execution or scripts/ on sys.path
    import pe_utils  # type: ignore[no-redef]


def needs_cxxfilt(symbol: str) -> bool:
    """Return True when llvm-cxxfilt can change ``symbol``.

    llvm-cxxfilt echoes ordinary C symbols unchanged, so only names carrying a
    known mangling prefix need to be sent to the subprocess. The prefixes below
    cover everything llvm-cxxfilt demangles: Itanium C++ (``_Z``, and ``__Z``
    after its optional leading-underscore strip), Rust v0 (``_R``), D (``_D``),
    Swift (``$s`` / ``_T``), Microsoft C++ (``?``), plus COFF import thunks
    (``__imp_...``) wrapping any of them.
    """
    return symbol.startswith(
        ("_Z", "__Z", "_R", "_D", "_T", "$s", "_$s", "?", "_?", "__imp_")
    )


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--a32-veneers", help="Optional output .S file for A32 entry veneers")
    ap.add_argument("nm_bin")
    ap.add_argument("cxxfilt_bin")
    ap.add_argument("in_def")
    ap.add_argument("out_def")
    ap.add_argument("obj_files", nargs="+")
    args = ap.parse_args()

    nm_out = subprocess.check_output(
        [args.nm_bin, "-g", "--defined-only"] + args.obj_files, text=True
    )

    exact_syms = set()
    raw_syms = []
    for line in nm_out.splitlines():
        parts = line.split()
        if len(parts) == 3 and parts[1] in ("T", "D", "R", "B", "W"):
            raw_syms.append(parts[2])
            exact_syms.add(parts[2])

    # Only feed names llvm-cxxfilt can actually transform. Pure extern "C"
    # shims have no mangled symbols, so the subprocess is skipped entirely;
    # every non-candidate demangles to itself, preserving identical output.
    demangle_indices = [i for i, sym in enumerate(raw_syms) if needs_cxxfilt(sym)]
    demangled = raw_syms
    if demangle_indices:
        filtered = subprocess.check_output(
            [args.cxxfilt_bin],
            input="\n".join(raw_syms[i] for i in demangle_indices),
            text=True,
        ).splitlines()
        demangled = list(raw_syms)
        for index, dem in zip(demangle_indices, filtered):
            demangled[index] = dem

    mangled_map = {}
    for raw, dem in zip(raw_syms, demangled):
        base = dem.split("(")[0].strip()
        mangled_map.setdefault(base, []).append(raw)

    with open(args.in_def, "r", encoding="utf-8") as f:
        lines = f.readlines()

    out_lines = []
    # Exports that inspect/restore caller SP/LR directly or are hot runtime helpers
    # must keep the direct 12-byte tail-jump veneer without a stack-realignment frame.
    # The canonical set is shared with scripts/wce_compat.py and scripts/api_audit.py.
    # Curated set of ultra-hot Win32 / CRT / GDI / User / CommCtrl APIs whose
    # ABI strictly takes 0..4 32-bit scalar/pointer arguments (0 stack args,
    # no 64-bit params, no struct-by-value >4B params, no varargs). When entered
    # with SP % 8 == 4, they realign SP via the 4-instruction __wce_a32_align_call0
    # without any TEB read or 128-byte stack copy.
    reg_only_align_exports = {
        # Message loop & Windowing (0..4 32-bit args)
        "GetMessageW", "TranslateMessage", "DispatchMessageW",
        "SendMessageW", "PostMessageW", "DefWindowProcW", "DefDlgProcW",
        "IsDialogMessageW", "GetWindowLongW", "SetWindowLongW",
        "GetDlgItem", "GetParent", "IsWindow", "IsWindowVisible", "IsWindowEnabled",
        "GetClientRect", "GetWindowRect", "InvalidateRect", "ValidateRect",
        "UpdateWindow", "BeginPaint", "EndPaint", "GetDC", "ReleaseDC",
        "SetFocus", "GetFocus", "GetKeyState", "GetAsyncKeyState",
        "GetPropW", "SetPropW", "RemovePropW", "ScreenToClient", "ClientToScreen",
        "CopyRect", "IsRectEmpty", "EqualRect", "IntersectRect", "UnionRect",
        "OffsetRect", "InflateRect", "EnableWindow", "ShowWindow",
        "SetWindowTextW", "GetWindowTextW", "GetWindowTextLengthW",
        "GetDlgCtrlID", "GetWindow", "SetCursor", "GetMessagePos",
        "PostQuitMessage", "SetCapture", "ReleaseCapture", "DestroyWindow",
        "KillTimer", "SetTimer", "EndDialog", "CheckRadioButton",
        "SetDlgItemTextW", "SendNotifyMessageW", "EnableMenuItem",
        "LoadIconW", "LoadCursorW", "LoadBitmapW", "LoadAcceleratorsW",
        "TranslateAcceleratorW", "AdjustWindowRectEx", "AppendMenuW",
        "OpenClipboard", "CloseClipboard", "EmptyClipboard",
        "GetClipboardData", "IsClipboardFormatAvailable", "EnumClipboardFormats",
        "RegisterClipboardFormatW", "GetClipCursor", "GetUpdateRect", "GetUpdateRgn",
        "HideCaret", "ShowCaret", "GetScrollInfo", "GetNextDlgTabItem",
        "MessageBeep", "RedrawWindow", "MessageBoxW", "FindWindowW",
        "SetForegroundWindow", "GetForegroundWindow", "GetDoubleClickTime",
        # GDI (0..4 32-bit args)
        "SelectObject", "DeleteObject", "GetStockObject", "GetObjectW",
        "SetTextColor", "SetBkColor", "SetBkMode", "SetTextAlign", "GetTextAlign",
        "MoveToEx", "LineTo", "FillRect", "GetPixel", "SetPixel",
        "CreateSolidBrush", "CreateCompatibleDC", "CreateCompatibleBitmap", "DeleteDC",
        "SaveDC", "RestoreDC", "GetTextMetricsW", "GetDeviceCaps",
        "GetSysColor", "GetSystemMetrics", "GetClipBox", "DrawFocusRect",
        "CombineRgn", "CreatePen", "CreatePenIndirect", "CreateRectRgn",
        "CreateRectRgnIndirect", "GetLayout", "SetLayout", "GetNearestColor",
        "Polygon", "Polyline", "RealizePalette", "SelectClipRgn", "SelectPalette",
        "SetBrushOrgEx", "SetViewportOrgEx", "EndDoc", "EndPage", "StartPage",
        "StartDocW", "SetAbortProc", "PlayEnhMetaFile",
        # Kernel / Memory / Sync / File / CRT (0..4 32-bit args)
        "GetLastError", "SetLastError", "GetTickCount",
        "GetCurrentThreadId", "GetCurrentProcessId",
        "EnterCriticalSection", "LeaveCriticalSection",
        "InitializeCriticalSection", "DeleteCriticalSection",
        "InterlockedIncrement", "InterlockedDecrement",
        "InterlockedExchange", "InterlockedCompareExchange",
        "TlsGetValue", "TlsSetValue", "TlsAlloc", "TlsFree",
        "HeapAlloc", "HeapFree", "HeapReAlloc", "HeapSize", "GetProcessHeap",
        "LocalAlloc", "LocalFree", "LocalReAlloc", "LocalLock", "LocalUnlock", "LocalSize",
        "CloseHandle", "GetFileAttributesW", "GetFileSize",
        "FindFirstFileW", "FindNextFileW", "FindClose",
        "WaitForSingleObject", "SetEvent", "ResetEvent", "Sleep",
        "GetOpenFileNameW", "GetSaveFileNameW", "CommDlgExtendedError",
        "lstrlenW", "lstrcpyW", "lstrcmpW", "lstrcmpiW", "lstrcatW",
        "wcslen", "wcscpy", "wcsncpy", "wcscmp", "wcsncmp", "wcschr", "wcsrchr", "wcscat",
        "strlen", "strcpy", "strncpy", "strcmp", "strncmp", "strchr", "strrchr", "strcat",
        "memcpy", "memmove", "memset", "memcmp", "malloc", "free", "calloc", "realloc",
        # CommCtrl (0..4 32-bit args)
        "DPA_Create", "DPA_Destroy", "DPA_GetPtr", "DPA_SetPtr", "DPA_InsertPtr",
        "DPA_DeletePtr", "DPA_DeleteAllPtrs", "DPA_GetPtrIndex", "DPA_Grow",
        "DSA_Create", "DSA_Destroy", "DSA_GetItem", "DSA_GetItemPtr",
        "DSA_InsertItem", "DSA_SetItem", "DSA_DeleteItem", "DSA_DeleteAllItems",
        "CommandBar_Create", "CommandBar_Show", "CommandBar_Height",
        "CommandBar_GetMenu", "CommandBar_GetItemWindow", "IsCommandBarMessage",
        "CommandBar_AddAdornments", "CommandBar_InsertMenubar",
        "CommandBar_DrawMenuBar", "CommandBar_AlignAdornments",
        "InvertRect", "Str_SetPtrW", "CenterWindow",
    }
    veneer_header = [
        "/* Auto-generated A32 interworking entry veneers for ARMv4/ARMv4I/ARMNT callers */\n",
        ".text\n",
        ".p2align 2\n",
    ]
    # Exact A32 machine code verified with `clang --target=armv7-none-eabi -c` + `llvm-objdump -d`,
    # emitted as raw .long words because thumbv7-w64-mingw32 is Thumb-only.
    # WinCE ARMv4 (eVC4) only guarantees 4-byte SP alignment, whereas ARMNT AAPCS
    # and native 32-bit ntoskrnl (Windows RT 8.1 / Win10 Mobile) enforce 8-byte SP
    # alignment (e.g. NtQueryInformationFile ProbeForWrite alignment=8).
    #
    # Layout when aligning veneers are emitted:
    #   offset 0x00 (16 bytes):  __wce_a32_align_call0 (4 insns, 0..4 register args)
    #   offset 0x10 (196 bytes): __wce_a32_align_call  (unrolled 16B burst copy fast path)
    align_call0_words = [
        (0xE52DE004, "push  {lr}                       ; (orig_sp - 4) % 8 == 0"),
        (0xE12FFF3C, "blx   r12                        ; call Thumb-2 target (SP % 8 == 0)"),
        (0xE49DE004, "pop   {lr}"),
        (0xE12FFF1E, "bx    lr"),
    ]
    align_helper_words = [
        (0xE92D43F0, "push  {r4-r9, lr}                ; 28B -> (orig_sp - 28) % 8 == 0"),
        (0xE28D401C, "add   r4, sp, #28                ; r4 = orig_sp"),
        (0xEE1D5F50, "mrc   p15, #0, r5, c13, c0, #2   ; TEB"),
        (0xE5956008, "ldr   r6, [r5, #8]               ; StackLimit"),
        (0xE5955004, "ldr   r5, [r5, #4]               ; StackBase"),
        (0xE1540006, "cmp   r4, r6"),
        (0x3A00001A, "blo   .Lslow_custom"),
        (0xE1540005, "cmp   r4, r5"),
        (0x2A000018, "bhs   .Lslow_custom"),
        (0xE0455004, "sub   r5, r5, r4"),
        (0xE3550080, "cmp   r5, #128"),
        (0x3A00001A, "blo   .Lslow_copy"),
        (0xE24DD080, "sub   sp, sp, #128               ; fast path: >=128B available"),
        (0xE1A0500D, "mov   r5, sp"),
        (0xE8B403C0, "ldmia r4!, {r6-r9}               ; burst copy 0..15"),
        (0xE8A503C0, "stmia r5!, {r6-r9}"),
        (0xE8B403C0, "ldmia r4!, {r6-r9}               ; burst copy 16..31"),
        (0xE8A503C0, "stmia r5!, {r6-r9}"),
        (0xE8B403C0, "ldmia r4!, {r6-r9}               ; burst copy 32..47"),
        (0xE8A503C0, "stmia r5!, {r6-r9}"),
        (0xE8B403C0, "ldmia r4!, {r6-r9}               ; burst copy 48..63"),
        (0xE8A503C0, "stmia r5!, {r6-r9}"),
        (0xE8B403C0, "ldmia r4!, {r6-r9}               ; burst copy 64..79"),
        (0xE8A503C0, "stmia r5!, {r6-r9}"),
        (0xE8B403C0, "ldmia r4!, {r6-r9}               ; burst copy 80..95"),
        (0xE8A503C0, "stmia r5!, {r6-r9}"),
        (0xE8B403C0, "ldmia r4!, {r6-r9}               ; burst copy 96..111"),
        (0xE8A503C0, "stmia r5!, {r6-r9}"),
        (0xE8B403C0, "ldmia r4!, {r6-r9}               ; burst copy 112..127"),
        (0xE8A503C0, "stmia r5!, {r6-r9}"),
        (0xE12FFF3C, "blx   r12                        ; .Lcall (Thumb-2, SP % 8 == 0)"),
        (0xE28DD080, "add   sp, sp, #128"),
        (0xE8BD43F0, "pop   {r4-r9, lr}"),
        (0xE12FFF1E, "bx    lr"),
        (0xE1A06624, "lsr   r6, r4, #12                ; .Lslow_custom"),
        (0xE2866001, "add   r6, r6, #1"),
        (0xE0645606, "rsb   r5, r4, r6, lsl #12"),
        (0xE3550080, "cmp   r5, #128"),
        (0x83A05080, "movhi r5, #128"),
        (0xE3C55003, "bic   r5, r5, #3                 ; .Lslow_copy"),
        (0xE24DD080, "sub   sp, sp, #128"),
        (0xE1A0600D, "mov   r6, sp"),
        (0xE3550000, "cmp   r5, #0"),
        (0x0AFFFFF1, "beq   .Lcall"),
        (0xE2555004, "subs  r5, r5, #4                 ; .Lloop"),
        (0xE794E005, "ldr   lr, [r4, r5]"),
        (0xE786E005, "str   lr, [r6, r5]"),
        (0x1AFFFFFB, "bne   .Lloop"),
        (0xEAFFFFEC, "b     .Lcall"),
    ]
    align_call0_off = 0
    align_call_off = len(align_call0_words) * 4
    align_helpers_size = (len(align_call0_words) + len(align_helper_words)) * 4
    align_helper = (
        ["__wce_a32_align_call0:\n"]
        + [f"    .long 0x{word:08X}  /* {comment} */\n" for word, comment in align_call0_words]
        + ["__wce_a32_align_call:\n"]
        + [f"    .long 0x{word:08X}  /* {comment} */\n" for word, comment in align_helper_words]
    )
    veneer_entries = []
    cur_off = align_helpers_size
    used_align_helper = False
    v_idx = 0
    errors = []

    def is_direct_only(name: str) -> bool:
        return pe_utils.is_direct_only_export(name)

    def is_reg_only_align(name: str) -> bool:
        return name in reg_only_align_exports

    def is_shim_target(name: str) -> bool:
        # Targets that must be implemented by the shim objects themselves.
        # Bare names without such a marker are intentional host forwards
        # resolved from import libraries at link time.
        return (
            name.endswith(("_WCECL", "_WCE", "_wcecl"))
            or name.startswith(("Wcecl", "wcecl_"))
        )

    for line in lines:
        stripped = pe_utils.strip_def_comment(line)
        if not stripped or stripped.startswith("LIBRARY") or stripped.startswith("EXPORTS"):
            out_lines.append(line)
            continue

        parsed = pe_utils.parse_def_line(stripped)
        if parsed is None:
            out_lines.append(line)
            continue

        exp_name = parsed.name
        lookup = parsed.target if parsed.target else parsed.name
        ord_str = f" {parsed.ordinal_token}" if parsed.ordinal_token else ""
        rest_str = f" {parsed.rest.strip()}" if parsed.rest and parsed.rest.strip() else ""

        if lookup == "_alloca_probe":
            resolved = "__chkstk"
        elif lookup in exact_syms:
            resolved = lookup
        elif lookup in mangled_map:
            candidates = sorted(set(mangled_map[lookup]))
            if len(candidates) > 1:
                errors.append(
                    f"{exp_name}: ambiguous mangled candidates for "
                    f"{lookup!r}: {', '.join(candidates)}"
                )
            resolved = candidates[0]
        else:
            resolved = lookup
            if is_shim_target(lookup):
                errors.append(
                    f"{exp_name}: shim target {lookup!r} not found in objects"
                )

        if args.a32_veneers and "DATA" not in rest_str.split():
            v_sym = f"__a32v_{v_idx}"
            v_idx += 1
            veneer_entries.append(f".globl {v_sym}\n")
            veneer_entries.append(f"{v_sym}:\n")
            if is_direct_only(exp_name) or is_direct_only(lookup):
                veneer_entries.append("    .long 0xE59FC000  /* ldr r12, [pc, #0] */\n")
                veneer_entries.append("    .long 0xE12FFF1C  /* bx  r12 */\n")
                veneer_entries.append(f"    .long {resolved}\n")
                cur_off += 12
            else:
                used_align_helper = True
                use_call0 = is_reg_only_align(exp_name)
                helper_off = align_call0_off if use_call0 else align_call_off
                helper_sym = "__wce_a32_align_call0" if use_call0 else "__wce_a32_align_call"
                b_off = cur_off + 12
                delta_words = (helper_off - (b_off + 8)) >> 2
                if delta_words < -(1 << 23) or delta_words >= (1 << 23):
                    errors.append(
                        f"{exp_name}: A32 align branch offset out of +/-32MB range ({delta_words})"
                    )
                b_imm24 = delta_words & 0xFFFFFF
                b_word = 0xEA000000 | b_imm24
                veneer_entries.append("    .long 0xE59FC008  /* ldr  r12, [pc, #8] */\n")
                veneer_entries.append("    .long 0xE31D0004  /* tst  sp, #4 */\n")
                veneer_entries.append("    .long 0x012FFF1C  /* bxeq r12 */\n")
                veneer_entries.append(f"    .long 0x{b_word:08X}  /* b {helper_sym} */\n")
                veneer_entries.append(f"    .long {resolved}\n")
                cur_off += 20
            out_lines.append(f"    {exp_name} = {v_sym}{ord_str}{rest_str} DATA\n")
        else:
            if resolved != lookup or parsed.target:
                out_lines.append(f"    {exp_name} = {resolved}{ord_str}{rest_str}\n")
            else:
                out_lines.append(line)

    if errors:
        for err in errors:
            print(f"gen_coredll_def: error: {err}", file=sys.stderr)
        return 1

    with open(args.out_def, "w", encoding="utf-8") as f:
        f.writelines(out_lines)

    if args.a32_veneers:
        with open(args.a32_veneers, "w", encoding="utf-8") as f:
            f.writelines(veneer_header)
            if used_align_helper:
                f.writelines(align_helper)
            f.writelines(veneer_entries)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
