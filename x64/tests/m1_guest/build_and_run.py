#!/usr/bin/env python3
"""Build and optionally run the M1 real WinCE ARMv4T (0x01C0) guest test EXE + helper DLL."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from pathlib import Path
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent.parent
sys.path.insert(0, str(REPO / "tests" / "ce_diff"))
from ce_pe import Elf, write_pe  # noqa: E402


@dataclass(frozen=True)
class ExportOrdinal:
    ordinal: int


COREDLL_ORDINALS: dict[str, ExportOrdinal] = {
    "TlsGetValue": ExportOrdinal(15),
    "TlsSetValue": ExportOrdinal(16),
    "LocalAlloc": ExportOrdinal(33),
    "LocalFree": ExportOrdinal(36),
    "wcslen": ExportOrdinal(63),
    "CreateFileW": ExportOrdinal(168),
    "ReadFile": ExportOrdinal(170),
    "WriteFile": ExportOrdinal(171),
    "CreateThread": ExportOrdinal(492),
    "WaitForSingleObject": ExportOrdinal(497),
    "FlushInstructionCache": ExportOrdinal(508),
    "GetLastError": ExportOrdinal(516),
    "SetLastError": ExportOrdinal(517),
    "TlsCall": ExportOrdinal(520),
    "VirtualAlloc": ExportOrdinal(524),
    "VirtualFree": ExportOrdinal(525),
    "LoadLibraryW": ExportOrdinal(528),
    "FreeLibrary": ExportOrdinal(529),
    "GetProcAddressW": ExportOrdinal(530),
    "OutputDebugStringW": ExportOrdinal(541),
    "CloseHandle": ExportOrdinal(553),
    "memcpy": ExportOrdinal(1044),
    "memset": ExportOrdinal(1047),
    "GetCommandLineW": ExportOrdinal(1231),
    "__rt_sdiv": ExportOrdinal(2005),
    "__rt_udiv": ExportOrdinal(2008),
}

CFLAGS = [
    "--target=armv4t-none-eabi",
    "-marm",
    "-march=armv4t",
    "-mfloat-abi=soft",
    "-fshort-wchar",
    "-O2",
    "-fno-builtin",
    "-fno-stack-protector",
    "-fno-unwind-tables",
    "-fno-asynchronous-unwind-tables",
    "-fno-common",
    "-Wall",
    "-Wextra",
    "-Werror",
]


def resolve_tool(name: str) -> str:
    found = shutil.which(name)
    if not found:
        raise FileNotFoundError(f"Required tool not found on PATH: {name}")
    return found


def run_cmd(cmd: list[str]) -> None:
    cmd = [resolve_tool(cmd[0]), *cmd[1:]]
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


def build_helper_dll(out_dir: Path) -> Path:
    base = 0x10000000
    entry_o = out_dir / "m1_dll_entry.o"
    helper_o = out_dir / "m1_guest_helper.o"
    run_cmd(["clang", *CFLAGS, "-c", str(HERE / "m1_dll_entry.S"), "-o", str(entry_o)])
    run_cmd(["clang", *CFLAGS, "-c", str(HERE / "m1_guest_helper.c"), "-o", str(helper_o)])

    objs = [str(entry_o), str(helper_o)]
    defined = {s[0] for obj in objs for s in Elf(obj).symbols() if s[5] != 0 and s[0]}
    undef = sorted({sym for obj in objs for sym in Elf(obj).undefined()} - defined)
    if undef:
        raise RuntimeError(f"m1_guest_helper.dll unexpected undefined symbols: {undef}")

    lds = out_dir / "m1_helper.ld"
    elf = out_dir / "m1_guest_helper.elf"
    write_ld_script(lds, base)
    run_cmd(["ld.lld", "-m", "armelf", "-e", "DllEntryA32", "-T", str(lds), "--emit-relocs", *objs, "-o", str(elf)])

    dll_path = out_dir / "m1_guest_helper.dll"
    write_pe(
        elf,
        dll_path,
        [],
        COREDLL_ORDINALS,
        "DllEntryA32",
        base,
        is_dll=True,
        export_specs=[
            (10, "HelperThumbAdd"),
            (11, "HelperInvokeCallback"),
            (12, "HelperAbi64"),
            (13, "HelperStructReturn"),
        ],
    )
    return dll_path


def build_guest_exe(out_dir: Path) -> Path:
    base = 0x00010000
    entry_o = out_dir / "m1_exe_entry.o"
    main_o = out_dir / "m1_guest_test.o"
    run_cmd(["clang", *CFLAGS, "-c", str(HERE / "m1_exe_entry.S"), "-o", str(entry_o)])
    run_cmd(["clang", *CFLAGS, "-c", str(HERE / "m1_guest_test.c"), "-o", str(main_o)])

    objs = [str(entry_o), str(main_o)]
    defined = {s[0] for obj in objs for s in Elf(obj).symbols() if s[5] != 0 and s[0]}
    names = sorted({sym for obj in objs for sym in Elf(obj).undefined()} - defined)
    bad = [nm for nm in names if nm not in COREDLL_ORDINALS]
    if bad:
        raise RuntimeError(f"m1_guest_test.exe unexpected undefined symbols: {bad}")

    imp_s = out_dir / "m1_imports.S"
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
    imp_o = out_dir / "m1_imports.o"
    run_cmd(["clang", *CFLAGS, "-c", str(imp_s), "-o", str(imp_o)])

    lds = out_dir / "m1_exe.ld"
    elf = out_dir / "m1_guest_test.elf"
    write_ld_script(lds, base)
    run_cmd(["ld.lld", "-m", "armelf", "-e", "WinMainA32Entry", "-T", str(lds), "--emit-relocs", *objs, str(imp_o), "-o", str(elf)])

    exe_path = out_dir / "m1_guest_test.exe"
    write_pe(
        elf,
        exe_path,
        names,
        COREDLL_ORDINALS,
        "WinMainA32Entry",
        base,
        is_dll=False,
    )
    return exe_path


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out-dir", type=Path, default=REPO / "x64" / "build" / "m1_guest")
    ap.add_argument("--run", type=Path, default=None, help="Path to wcecl_x64.exe")
    args = ap.parse_args()

    out_dir: Path = args.out_dir
    out_dir.mkdir(parents=True, exist_ok=True)
    dll_path = build_helper_dll(out_dir)
    exe_path = build_guest_exe(out_dir)
    print(f"Built {dll_path} and {exe_path}", flush=True)

    if args.run is not None:
        io_tmp = out_dir / "m1_io_test.tmp"
        if io_tmp.exists():
            io_tmp.unlink()
        try:
            proc = subprocess.run(
                [str(args.run), "--verbose", str(exe_path), "M1ARG"],
                capture_output=True,
                text=True,
                timeout=45,
            )
        except subprocess.TimeoutExpired as exc:
            out = (exc.stdout or b"" if isinstance(exc.stdout, bytes) else (exc.stdout or ""))
            err = (exc.stderr or b"" if isinstance(exc.stderr, bytes) else (exc.stderr or ""))
            sys.stderr.write(f"FAIL: wcecl_x64 timed out after 45s\nstdout={out!r}\nstderr={err!r}\n")
            return 1
        if io_tmp.exists():
            io_tmp.unlink()
        output = (proc.stdout or "") + (proc.stderr or "")
        if proc.returncode != 0 or "M1_GUEST_PASS" not in output:
            sys.stderr.write(f"FAIL: rc={proc.returncode}\n{output}\n")
            return 1
        print(f"PASS: real WinCE ARMv4T guest E2E ({exe_path.name} + {dll_path.name}) -> M1_GUEST_PASS", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
