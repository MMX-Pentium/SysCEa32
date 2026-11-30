#!/usr/bin/env python3
"""Generate a MinGW/LLD-compatible .def file and A32 entry veneers from a WinCE .def.

Why A32 entry veneers (--a32-veneers)?
Windows CE ARMv4 (Machine=0x01C0) binaries perform indirect calls through the IAT
using `mov lr, pc; mov pc, rN` (ALUWritePC). On ARMv7-A, `MOV PC, rN` does NOT
interwork to Thumb: it clears bit0 and branches in A32 state. If a DLL exports
Thumb-2 entry points (bit0=1), every `mov pc, rN` call into that DLL crashes.

By exporting a 12-byte A32 veneer (bit0=0, via `DATA` in the .def so LLD does not
OR 1 into the EAT RVA):
    ldr r12, [pc, #0]     ; 0xE59FC000  (loads Thumb-2 target address, bit0=1)
    bx  r12               ; 0xE12FFF1C  (switches cleanly to Thumb-2)
    .long <thumb_target>  ; relocated via IMAGE_REL_BASED_HIGHLOW
ALL callers work seamlessly:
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
    veneer_lines = [
        "/* Auto-generated A32 interworking entry veneers for ARMv4/ARMv4I/ARMNT callers */\n",
        ".text\n",
        ".p2align 2\n",
    ]
    v_idx = 0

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
        elif lookup not in exact_syms and lookup in mangled_map:
            resolved = mangled_map[lookup][0]
        else:
            resolved = lookup

        if args.a32_veneers:
            v_sym = f"__a32v_{v_idx}"
            v_idx += 1
            veneer_lines.append(f".globl {v_sym}\n")
            veneer_lines.append(f"{v_sym}:\n")
            veneer_lines.append("    .long 0xE59FC000\n")  # ldr r12, [pc, #0]
            veneer_lines.append("    .long 0xE12FFF1C\n")  # bx  r12
            veneer_lines.append(f"    .long {resolved}\n")
            data_str = "" if "DATA" in rest_str.split() else " DATA"
            out_lines.append(f"    {exp_name} = {v_sym}{ord_str}{rest_str}{data_str}\n")
        else:
            if resolved != lookup or target:
                out_lines.append(f"    {exp_name} = {resolved}{ord_str}{rest_str}\n")
            else:
                out_lines.append(line)

    with open(args.out_def, "w", encoding="utf-8") as f:
        f.writelines(out_lines)

    if args.a32_veneers:
        with open(args.a32_veneers, "w", encoding="utf-8") as f:
            f.writelines(veneer_lines)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
