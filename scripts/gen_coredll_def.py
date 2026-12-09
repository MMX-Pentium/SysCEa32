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
      b    __wce_a32_align_call   ; 0xEAxxxxxx  (realigns SP & copies <=128B stack args)
      .long <thumb_target>        ; relocated via IMAGE_REL_BASED_HIGHLOW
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
import re
import subprocess
import sys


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

    demangled = subprocess.check_output(
        [args.cxxfilt_bin], input="\n".join(raw_syms), text=True
    ).splitlines()

    mangled_map = {}
    for raw, dem in zip(raw_syms, demangled):
        base = dem.split("(")[0].strip()
        mangled_map.setdefault(base, []).append(raw)

    with open(args.in_def, "r", encoding="utf-8") as f:
        lines = f.readlines()

    out_lines = []
    # Exports that inspect/restore caller SP/LR directly or are hot runtime helpers
    # must keep the direct 12-byte tail-jump veneer without a stack-realignment frame.
    direct_only_exports = {
        "setjmp",
        "longjmp",
        "_alloca_probe",
        "__chkstk",
        "_except_handler4_common",
        "__CxxFrameHandler",
        "_CxxThrowException",
        "RaiseException",
        "RtlUnwind",
        "RtlCaptureContext",
    }
    veneer_header = [
        "/* Auto-generated A32 interworking entry veneers for ARMv4/ARMv4I/ARMNT callers */\n",
        ".text\n",
        ".p2align 2\n",
    ]
    # Exact A32 machine code for __wce_a32_align_call (29 words = 116 bytes),
    # emitted as raw .long words because thumbv7-w64-mingw32 is Thumb-only.
    # WinCE ARMv4 (eVC4) only guarantees 4-byte SP alignment, whereas ARMNT AAPCS
    # and native 32-bit ntoskrnl (Windows RT 8.1 / Win10 Mobile) enforce 8-byte SP
    # alignment (e.g. NtQueryInformationFile ProbeForWrite alignment=8).
    align_helper_words = [
        (0xE92D4070, "push  {r4, r5, r6, lr}"),
        (0xE28D4010, "add   r4, sp, #16"),
        (0xEE1D5F50, "mrc   p15, #0, r5, c13, c0, #2   ; TEB"),
        (0xE5956008, "ldr   r6, [r5, #8]               ; StackLimit"),
        (0xE5955004, "ldr   r5, [r5, #4]               ; StackBase"),
        (0xE1540006, "cmp   r4, r6"),
        (0x3A000003, "blo   .Lcustom"),
        (0xE1540005, "cmp   r4, r5"),
        (0x2A000001, "bhs   .Lcustom"),
        (0xE0455004, "sub   r5, r5, r4"),
        (0xEA000002, "b     .Lclamp"),
        (0xE1A06624, "lsr   r6, r4, #12                ; .Lcustom"),
        (0xE2866001, "add   r6, r6, #1"),
        (0xE0645606, "rsb   r5, r4, r6, lsl #12"),
        (0xE3550080, "cmp   r5, #128                   ; .Lclamp"),
        (0x83A05080, "movhi r5, #128"),
        (0xE3C55003, "bic   r5, r5, #3"),
        (0xE24DD084, "sub   sp, sp, #132               ; (orig_sp - 148) % 8 == 0"),
        (0xE1A0600D, "mov   r6, sp"),
        (0xE3550000, "cmp   r5, #0"),
        (0x0A000003, "beq   .Lcall"),
        (0xE2555004, "subs  r5, r5, #4                 ; .Lcopy"),
        (0xE794E005, "ldr   lr, [r4, r5]"),
        (0xE786E005, "str   lr, [r6, r5]"),
        (0x1AFFFFFB, "bne   .Lcopy"),
        (0xE12FFF3C, "blx   r12                        ; .Lcall (Thumb-2, SP % 8 == 0)"),
        (0xE28DD084, "add   sp, sp, #132"),
        (0xE8BD4070, "pop   {r4, r5, r6, lr}"),
        (0xE12FFF1E, "bx    lr"),
    ]
    align_helper_size = len(align_helper_words) * 4
    align_helper = ["__wce_a32_align_call:\n"] + [
        f"    .long 0x{word:08X}  /* {comment} */\n"
        for word, comment in align_helper_words
    ]
    veneer_entries = []
    cur_off = align_helper_size
    used_align_helper = False
    v_idx = 0
    errors = []

    def is_direct_only(name: str) -> bool:
        return name in direct_only_exports or name.startswith("__rt_")

    def is_shim_target(name: str) -> bool:
        # Targets that must be implemented by the shim objects themselves.
        # Bare names without such a marker are intentional host forwards
        # resolved from import libraries at link time.
        return (
            name.endswith(("_WCECL", "_WCE", "_wcecl"))
            or name.startswith(("Wcecl", "wcecl_"))
        )

    for line in lines:
        stripped = line.split(";")[0].strip()
        if not stripped or stripped.startswith("LIBRARY") or stripped.startswith("EXPORTS"):
            out_lines.append(line)
            continue

        m = re.match(r"^(\S+)\s*(?:=\s*(\S+))?\s*(@\d+)?(.*)$", stripped)
        if not m:
            out_lines.append(line)
            continue

        exp_name, target, ordinal, rest = m.groups()
        lookup = target if target else exp_name
        ord_str = f" {ordinal}" if ordinal else ""
        rest_str = f" {rest.strip()}" if rest and rest.strip() else ""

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
                b_off = cur_off + 12
                delta_words = (0 - (b_off + 8)) >> 2
                if delta_words < -(1 << 23) or delta_words >= (1 << 23):
                    errors.append(
                        f"{exp_name}: A32 align branch offset out of +/-32MB range ({delta_words})"
                    )
                b_imm24 = delta_words & 0xFFFFFF
                b_word = 0xEA000000 | b_imm24
                veneer_entries.append("    .long 0xE59FC008  /* ldr  r12, [pc, #8] */\n")
                veneer_entries.append("    .long 0xE31D0004  /* tst  sp, #4 */\n")
                veneer_entries.append("    .long 0x012FFF1C  /* bxeq r12 */\n")
                veneer_entries.append(f"    .long 0x{b_word:08X}  /* b __wce_a32_align_call */\n")
                veneer_entries.append(f"    .long {resolved}\n")
                cur_off += 20
            out_lines.append(f"    {exp_name} = {v_sym}{ord_str}{rest_str} DATA\n")
        else:
            if resolved != lookup or target:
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
