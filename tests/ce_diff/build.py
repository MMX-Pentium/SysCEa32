#!/usr/bin/env python3
"""Build WinCE ARMv4 (0x01C0) differential probe EXE + helper DLL and ARMNT runners."""

import argparse
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
BUILD = HERE / "build"
DIST = HERE / "dist"
REPO = HERE.parent.parent
LLVM_ROOT = Path(os.environ.get("LLVM_MINGW") or "/opt/llvm-mingw")
LLVM = LLVM_ROOT / "bin"
CC = str(LLVM / "armv7-w64-mingw32-clang")
LD = str(LLVM / "ld.lld")

sys.path.insert(0, str(REPO / "scripts"))
sys.path.insert(0, str(HERE))
from wce_compat import load_catalog  # noqa: E402
from ce_pe import Elf, write_pe  # noqa: E402

CFLAGS = [
    "--target=armv4t-none-eabi",
    "-marm", "-march=armv4t", "-mfloat-abi=soft", "-fshort-wchar", "-fms-extensions",
    "-D_WIN32", "-D__MINGW32__", "-D_ARM_", "-DUNICODE", "-D_UNICODE", "-D__USE_MINGW_ANSI_STDIO=0",
    "-isystem", str(LLVM_ROOT / "armv7-w64-mingw32" / "include"),
    "-O2", "-fno-builtin", "-fno-stack-protector", "-fno-unwind-tables",
    "-fno-asynchronous-unwind-tables", "-fno-common", "-Wall", "-Wextra", "-Werror",
    "-Wno-ignored-attributes", "-Wno-cast-function-type-mismatch",
]


def run(cmd: list[str]) -> None:
    print("+", " ".join(cmd))
    subprocess.check_call(cmd)


def write_ld_script(path: Path, base: int) -> None:
    path.write_text(
        f"SECTIONS {{\n"
        f"  . = {base:#x} + 0x1000;\n"
        f"  .text : {{ *(.text*) }}\n"
        f"  . = ALIGN(0x1000);\n"
        f"  .rdata : {{ *(.rdata*) *(.rodata*) }}\n"
        f"  . = ALIGN(0x1000);\n"
        f"  .data : {{ *(.data*) }}\n"
        f"  . = ALIGN(0x1000);\n"
        f"  .bss : {{ *(.bss*) *(COMMON) }}\n"
        f"  . = ALIGN(0x1000);\n"
        f"  .idata : {{ *(.idata*) }}\n"
        f"  /DISCARD/ : {{ *(.ARM.exidx*) *(.ARM.extab*) *(.ARM.attributes*) *(.comment*) }}\n"
        f"}}\n",
        encoding="utf-8",
    )


def link_exe(objs: list[str], elf_out: Path, base: int, exports: dict) -> list[str]:
    defined = {s[0] for obj in objs for s in Elf(obj).symbols() if s[5] != 0 and s[0]}
    names = sorted({sym for obj in objs for sym in Elf(obj).undefined()} - defined)
    bad = [nm for nm in names if nm not in exports]
    if bad:
        raise ValueError(f"Undefined non-COREDLL symbols: {bad}")

    imp_s = BUILD / "probe_imports.S"
    lines = [".syntax unified\n.arm\n"]
    idata_sz = 40 + 8 * (len(names) + 1) + len(b"COREDLL.dll\0")
    lines.append('.section .idata,"aw",%progbits\n.p2align 2\n__idata_start:\n')
    lines.append(f".space {idata_sz}\n.text\n.p2align 2\n")
    iat_base = 40 + 4 * (len(names) + 1)
    for i, nm in enumerate(names):
        lines.append(
            f".globl {nm}\n.type {nm},%function\n{nm}:\n"
            f"    ldr r12, 1f\n"
            f"    ldr r12, [r12]\n"
            f"    bx r12\n"
            f"1:  .long __idata_start + {iat_base + 4 * i}\n"
        )
    imp_s.write_text("".join(lines), encoding="utf-8")
    imp_o = str(imp_s.with_suffix(".o"))
    run([CC, *CFLAGS, "-c", str(imp_s), "-o", imp_o])

    lds = BUILD / "probe_exe.ld"
    write_ld_script(lds, base)
    run([LD, "-m", "armelf", "-e", "WinMainA32Entry", "-T", str(lds), "--emit-relocs", *objs, imp_o, "-o", str(elf_out)])
    return names


def link_zero_import_dll(objs: list[str], elf_out: Path, base: int) -> None:
    defined = {s[0] for obj in objs for s in Elf(obj).symbols() if s[5] != 0 and s[0]}
    undef = sorted({sym for obj in objs for sym in Elf(obj).undefined()} - defined)
    if undef:
        raise ValueError(f"Helper DLL expected zero imports, found undefined symbols: {undef}")
    lds = BUILD / "helper_dll.ld"
    write_ld_script(lds, base)
    run([LD, "-m", "armelf", "-e", "DllEntryA32", "-T", str(lds), "--emit-relocs", *objs, "-o", str(elf_out)])


def make_1x1_24bpp_dib() -> bytes:
    header = struct.pack("<IiiHHIIiiII", 40, 1, 1, 1, 24, 0, 4, 0, 0, 0, 0)
    pixels = b"\x11\x22\x33\x00"
    return header + pixels


def make_simple_menu_rsrc() -> bytes:
    # Standard RT_MENU: MENUHEADER(0,0) + POPUP("File", MF_POPUP|MF_END) + ITEM("Exit", MF_END, 40001)
    out = bytearray(struct.pack("<HH", 0, 0))
    out += struct.pack("<H", 0x0090) + "File\0".encode("utf-16-le")
    out += struct.pack("<HH", 0x0080, 40001) + "Exit\0".encode("utf-16-le")
    return bytes(out)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        "--deploy-dir",
        default=os.environ.get("WCECL_TESTAPPS_DIR", ""),
        help="Optional directory to copy built probes and runners into (or set WCECL_TESTAPPS_DIR)",
    )
    args = ap.parse_args()

    BUILD.mkdir(parents=True, exist_ok=True)
    DIST.mkdir(parents=True, exist_ok=True)
    cat, errs = load_catalog(str(REPO))
    assert not errs, errs
    coredll_entries = [e for e in cat["COREDLL.dll"] if e.name and e.status != "MISSING"]
    coredll_by_name = {e.name: e for e in coredll_entries}
    # Name-only compatibility aliases (e.g. GetPropW/SetPropW/RemovePropW for
    # WinCE's GetProp @1498 / SetProp @1497 / RemoveProp @1499) share the same
    # implementation symbol as their fixed-ordinal CE export. Resolve them to
    # the fixed-ordinal entry so ce_diff_probe.exe imports the real CE ordinal.
    fixed_by_symbol = {}
    for e in coredll_entries:
        if e.ordinal is not None and e.symbol:
            fixed_by_symbol.setdefault(e.symbol, e)
    for name, entry in list(coredll_by_name.items()):
        if entry.ordinal is None and entry.symbol in fixed_by_symbol:
            coredll_by_name[name] = fixed_by_symbol[entry.symbol]

    entry_obj = str(BUILD / "a32_entry.o")
    dll_entry_obj = str(BUILD / "dll_entry.o")
    helper_obj = str(BUILD / "ce_diff_helper.o")
    probe_srcs = [
        "ce_diff_probe.c",
        "probe_sync_thread.c",
        "probe_str_time.c",
        "probe_res_gdi_wnd.c",
        "probe_file_ext.c",
        "probe_wnd_msg.c",
        "probe_gdi_draw.c",
        "probe_crt_abi.c",
        "probe_menu_ctl.c",
    ]
    probe_objs = [str(BUILD / (Path(s).stem + ".o")) for s in probe_srcs]
    run([CC, *CFLAGS, "-c", str(HERE / "a32_entry.S"), "-o", entry_obj])
    run([CC, *CFLAGS, "-c", str(HERE / "dll_entry.S"), "-o", dll_entry_obj])
    run([CC, *CFLAGS, "-c", str(HERE / "ce_diff_helper.c"), "-o", helper_obj])
    for src, obj in zip(probe_srcs, probe_objs):
        run([CC, *CFLAGS, "-c", str(HERE / src), "-o", obj])

    helper_elf = BUILD / "ce_diff_helper.elf"
    link_zero_import_dll([helper_obj, dll_entry_obj], helper_elf, 0x10000000)
    helper_dll = DIST / "ce_diff_helper.dll"
    helper_exports = [
        (1, "HelperAdd"),
        (2, "HelperSub"),
        (3, "HelperAdd64"),
        (4, "HelperPassDouble"),
        (5, "HelperSumRect"),
        (6, "HelperInvokeCb"),
    ]
    dll_fixups = write_pe(
        helper_elf,
        helper_dll,
        [],
        coredll_by_name,
        "DllEntryA32",
        0x10000000,
        is_dll=True,
        export_specs=helper_exports,
    )

    probe_elf = BUILD / "ce_diff_probe.elf"
    names = link_exe([*probe_objs, entry_obj], probe_elf, 0x00010000, coredll_by_name)
    probe_exe = DIST / "ce_diff_probe.exe"
    string_blocks = {
        1: {
            0x0409: {
                1: ("CeDiffProbeStr", True),
            }
        }
    }
    raw_resources = {
        2: {201: {0x0409: make_1x1_24bpp_dib()}},
        4: {301: {0x0409: make_simple_menu_rsrc()}},
        10: {101: {0x0409: b"WCE_DIFF_RCDATA!"}},
    }
    exe_fixups = write_pe(
        probe_elf,
        probe_exe,
        names,
        coredll_by_name,
        "WinMainA32Entry",
        0x00010000,
        string_blocks=string_blocks,
        raw_resources=raw_resources,
    )

    deploy_dir = Path(args.deploy_dir) if args.deploy_dir else None
    if deploy_dir:
        if deploy_dir.is_dir():
            shutil.copy2(probe_exe, deploy_dir / "ce_diff_probe.exe")
            shutil.copy2(helper_dll, deploy_dir / "ce_diff_helper.dll")
            shutil.copy2(HERE / "run_ce_diff_armnt.cmd", deploy_dir / "run_ce_diff_armnt.cmd")
            shutil.copy2(HERE / "run_ce_diff_armnt.ps1", deploy_dir / "run_ce_diff_armnt.ps1")
        else:
            print(f"warning: --deploy-dir does not exist, skipping copy: {deploy_dir}", file=sys.stderr)

    run([
        sys.executable,
        str(REPO / "scripts" / "check_wce_imports.py"),
        "--shim-dir", str(REPO / "dist"),
        "--status", str(REPO / "compatibility" / "api_status.json"),
        str(probe_exe),
        str(helper_dll),
    ])
    print(f"\nBuilt {probe_exe} ({probe_exe.stat().st_size}B, {exe_fixups} relocs)")
    print(f"Built {helper_dll} ({helper_dll.stat().st_size}B, {dll_fixups} relocs)")


if __name__ == "__main__":
    main()
