#!/usr/bin/env python3
"""Static WinCE/ARM PE import diagnostics.

Usage:
    python3 scripts/check_wce_imports.py [--coredll COREDLL.dll] <target.exe/dll ...>

For each target the script prints the PE identity (Machine, Subsystem, ImageBase,
EntryRVA with bit0), ExceptionTable/.pdata and BaseReloc directories, whether any
IAT is empty, the dependency DLLs, and any COREDLL imports that the supplied
COREDLL.dll does not export (ordinal or name).
"""

from __future__ import annotations

import argparse
import os
import struct
import sys
from dataclasses import dataclass, field

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

from wce_compat import (  # noqa: E402
    SHIM_BY_WINCE_LOWER,
    SHIM_SPECS,
    ReferenceManifest,
    ResolvedApi,
    build_lookup_index,
    load_catalog,
    load_reference_manifests,
    read_pe_exports_and_veneers,
)


IMAGE_DIRECTORY_ENTRY_EXPORT = 0
IMAGE_DIRECTORY_ENTRY_IMPORT = 1
IMAGE_DIRECTORY_ENTRY_EXCEPTION = 3
IMAGE_DIRECTORY_ENTRY_BASERELOC = 5
IMAGE_DIRECTORY_ENTRY_IAT = 12

IMAGE_FILE_RELOCS_STRIPPED = 0x0001

MACHINE_NAMES = {
    0x014C: "IMAGE_FILE_MACHINE_I386",
    0x01C0: "IMAGE_FILE_MACHINE_ARM",
    0x01C2: "IMAGE_FILE_MACHINE_THUMB",
    0x01C4: "IMAGE_FILE_MACHINE_ARMNT",
    0x8664: "IMAGE_FILE_MACHINE_AMD64",
    0xAA64: "IMAGE_FILE_MACHINE_ARM64",
}

SUBSYSTEM_NAMES = {
    2: "IMAGE_SUBSYSTEM_WINDOWS_GUI",
    3: "IMAGE_SUBSYSTEM_WINDOWS_CUI",
    9: "IMAGE_SUBSYSTEM_WINDOWS_CE_GUI",
}


class PEError(Exception):
    pass


@dataclass
class Section:
    name: str
    virtual_address: int
    virtual_size: int
    raw_pointer: int
    raw_size: int


@dataclass
class ImportSymbol:
    dll: str
    ordinal: int | None = None
    name: str | None = None


@dataclass
class ImportDescriptor:
    dll: str
    lookup_rva: int
    iat_rva: int
    symbols: list[ImportSymbol] = field(default_factory=list)
    first_iat_value: int | None = None
    first_iat_source: str = "file"


class PEImage:
    def __init__(self, path: str):
        self.path = path
        with open(path, "rb") as f:
            self.data = f.read()

        if len(self.data) < 0x40 or self.data[:2] != b"MZ":
            raise PEError("not an MZ/PE file")

        self.e_lfanew = self.u32(0x3C)
        if self.e_lfanew + 24 > len(self.data):
            raise PEError("e_lfanew out of range")
        if self.u32(self.e_lfanew) != 0x00004550:
            raise PEError("missing PE signature")

        self.machine = self.u16(self.e_lfanew + 4)
        self.number_of_sections = self.u16(self.e_lfanew + 6)
        self.size_of_optional_header = self.u16(self.e_lfanew + 20)
        self.characteristics = self.u16(self.e_lfanew + 22)
        self.optional = self.e_lfanew + 24
        if self.optional + 2 > len(self.data):
            raise PEError("optional header truncated")

        self.magic = self.u16(self.optional)
        if self.magic == 0x10B:
            self.is_64 = False
            self.image_base = self.u32(self.optional + 28)
            self.subsystem = self.u16(self.optional + 68)
            self.number_of_rva_and_sizes = self.u32(self.optional + 92)
            self.data_directories = self.optional + 96
        elif self.magic == 0x20B:
            self.is_64 = True
            self.image_base = self.u64(self.optional + 24)
            self.subsystem = self.u16(self.optional + 68)
            self.number_of_rva_and_sizes = self.u32(self.optional + 108)
            self.data_directories = self.optional + 112
        else:
            raise PEError(f"unsupported optional header magic 0x{self.magic:04X}")

        self.entry_rva = self.u32(self.optional + 16)
        self.size_of_image = self.u32(self.optional + 56)
        self.size_of_headers = self.u32(self.optional + 60)

        self.sections: list[Section] = []
        section_table = self.optional + self.size_of_optional_header
        if section_table + self.number_of_sections * 40 > len(self.data):
            raise PEError("section table out of range")
        for i in range(self.number_of_sections):
            off = section_table + i * 40
            name = self.data[off:off + 8].split(b"\0", 1)[0].decode("latin-1")
            virtual_size, virtual_address, raw_size, raw_pointer = struct.unpack_from(
                "<IIII", self.data, off + 8
            )
            self.sections.append(
                Section(name, virtual_address, virtual_size, raw_pointer, raw_size)
            )

    def u16(self, offset: int) -> int:
        if offset + 2 > len(self.data):
            raise PEError(f"read16 out of range at 0x{offset:X}")
        return struct.unpack_from("<H", self.data, offset)[0]

    def u32(self, offset: int) -> int:
        if offset + 4 > len(self.data):
            raise PEError(f"read32 out of range at 0x{offset:X}")
        return struct.unpack_from("<I", self.data, offset)[0]

    def u64(self, offset: int) -> int:
        if offset + 8 > len(self.data):
            raise PEError(f"read64 out of range at 0x{offset:X}")
        return struct.unpack_from("<Q", self.data, offset)[0]

    def directory(self, index: int) -> tuple[int, int]:
        if index >= self.number_of_rva_and_sizes:
            return 0, 0
        off = self.data_directories + index * 8
        if off + 8 > len(self.data):
            return 0, 0
        return self.u32(off), self.u32(off + 4)

    def rva_to_offset(self, rva: int) -> int | None:
        for section in self.sections:
            span = max(section.virtual_size, section.raw_size)
            if section.virtual_address <= rva < section.virtual_address + span:
                delta = rva - section.virtual_address
                if delta >= section.raw_size:
                    return None
                offset = section.raw_pointer + delta
                if offset >= len(self.data):
                    return None
                return offset
        return None

    def read_cstring_rva(self, rva: int, limit: int = 4096) -> str | None:
        offset = self.rva_to_offset(rva)
        if offset is None:
            return None
        end = self.data.find(b"\0", offset, min(len(self.data), offset + limit))
        if end < 0:
            return None
        return self.data[offset:end].decode("latin-1", errors="replace")

    def read_u32_rva(self, rva: int) -> tuple[int | None, str]:
        offset = self.rva_to_offset(rva)
        if offset is None:
            return None, "bss/out-of-file"
        if offset + 4 > len(self.data):
            return None, "truncated"
        return struct.unpack_from("<I", self.data, offset)[0], "file"

    def imports(self) -> list[ImportDescriptor]:
        import_rva, import_size = self.directory(IMAGE_DIRECTORY_ENTRY_IMPORT)
        descriptors: list[ImportDescriptor] = []
        if not import_rva or not import_size:
            return descriptors

        import_offset = self.rva_to_offset(import_rva)
        if import_offset is None:
            return descriptors

        max_desc = min(import_size // 20, 4096)
        for i in range(max_desc):
            off = import_offset + i * 20
            if off + 20 > len(self.data):
                break
            oft, timestamp, forwarder, name_rva, ft = struct.unpack_from(
                "<IIIII", self.data, off
            )
            if not any((oft, timestamp, forwarder, name_rva, ft)):
                break

            dll = self.read_cstring_rva(name_rva) or f"<bad-name@0x{name_rva:X}>"
            desc = ImportDescriptor(dll=dll, lookup_rva=oft, iat_rva=ft)
            first, source = self.read_u32_rva(ft) if ft else (None, "none")
            desc.first_iat_value = first
            desc.first_iat_source = source

            thunk_rva = oft if oft else ft
            if thunk_rva:
                for n in range(65536):
                    value, _ = self.read_u32_rva(thunk_rva + n * 4)
                    if not value:
                        break
                    if value & 0x80000000:
                        desc.symbols.append(
                            ImportSymbol(dll=dll, ordinal=value & 0xFFFF)
                        )
                    else:
                        symbol_name = self.read_cstring_rva((value & 0x7FFFFFFF) + 2)
                        desc.symbols.append(
                            ImportSymbol(dll=dll, name=symbol_name or f"<bad-rva@0x{value:X}>")
                        )
            descriptors.append(desc)

        return descriptors


def parse_exports(path: str) -> tuple[set[str], dict[int, str]]:
    pe = PEImage(path)
    export_rva, export_size = pe.directory(IMAGE_DIRECTORY_ENTRY_EXPORT)
    if not export_rva or export_size < 40:
        raise PEError("no export directory")

    off = pe.rva_to_offset(export_rva)
    if off is None or off + 40 > len(pe.data):
        raise PEError("export directory out of range")

    (
        _characteristics,
        _timestamp,
        _major,
        _minor,
        _name_rva,
        ordinal_base,
        number_of_functions,
        number_of_names,
        address_of_functions,
        address_of_names,
        address_of_name_ordinals,
    ) = struct.unpack_from("<IIHHIIIIIII", pe.data, off)

    function_rvas: list[int] = []
    for i in range(number_of_functions):
        value, _ = pe.read_u32_rva(address_of_functions + i * 4)
        function_rvas.append(value or 0)

    names: set[str] = set()
    by_ordinal: dict[int, str] = {}

    for i in range(number_of_functions):
        if function_rvas[i]:
            by_ordinal[ordinal_base + i] = ""

    for i in range(number_of_names):
        name_rva, _ = pe.read_u32_rva(address_of_names + i * 4)
        # Ordinal indices are 16-bit; read them directly to avoid a 32-bit read
        # that would consume the next entry.
        name_ord_offset = pe.rva_to_offset(address_of_name_ordinals + i * 2)
        if name_ord_offset is None or name_ord_offset + 2 > len(pe.data):
            continue
        ordinal_index = struct.unpack_from("<H", pe.data, name_ord_offset)[0]
        if name_rva is None:
            continue
        name = pe.read_cstring_rva(name_rva)
        if not name:
            continue
        ordinal = ordinal_base + ordinal_index
        if ordinal_index < len(function_rvas) and function_rvas[ordinal_index]:
            names.add(name)
            by_ordinal[ordinal] = name

    return names, by_ordinal


def describe_machine(machine: int) -> str:
    name = MACHINE_NAMES.get(machine)
    return f"0x{machine:04X} ({name})" if name else f"0x{machine:04X} (unknown)"


def describe_subsystem(subsystem: int) -> str:
    name = SUBSYSTEM_NAMES.get(subsystem)
    return f"{subsystem} ({name})" if name else str(subsystem)


def format_directory(pe: PEImage, index: int) -> str:
    rva, size = pe.directory(index)
    if not rva and not size:
        return "none"
    return f"RVA=0x{rva:08X} Size=0x{size:08X}"


def load_shim_exports(shim_dir: str) -> dict[str, tuple[set[str], dict[int, str], str]]:
    """Load EAT names/ordinals for every WCECL shim DLL found in shim_dir via wce_compat."""
    out: dict[str, tuple[set[str], dict[int, str], str]] = {}
    for spec in SHIM_SPECS:
        dll_path = os.path.join(shim_dir, spec.shim_dll)
        if os.path.isfile(dll_path):
            by_name, by_ord = read_pe_exports_and_veneers(dll_path)
            names = set(by_name.keys())
            ords = {ord_num: (pe_exp.name or "") for ord_num, pe_exp in by_ord.items()}
            out[spec.wince_dll] = (names, ords, spec.shim_dll)
    return out


def _format_status_flag(entry: ResolvedApi) -> str:
    parts = [entry.status]
    if entry.disposition == "DEFERRED":
        parts.append("DEFERRED")
    if entry.issue is not None:
        parts.append(f"#{entry.issue}")
    return f"{entry.key} ({', '.join(parts)})"


def _detect_upx_sections(pe: PEImage) -> bool:
    for sec in pe.sections:
        nm = sec.name.strip().upper()
        if nm in ("UPX0", "UPX1", "UPX2", ".UPX0", ".UPX1", ".UPX2"):
            return True
    return False


def _ref_ordinal_label(
    ref_manifests: dict[str, ReferenceManifest] | None,
    wince_dll: str,
    ordinal: int,
) -> str:
    if not ref_manifests:
        return ""
    manifest = ref_manifests.get(wince_dll)
    if manifest is None:
        return ""
    rexp = manifest.by_ordinal.get(ordinal)
    if rexp is None or not rexp.name:
        return ""
    return f" ({rexp.name})"


def check_target(
    pe: PEImage,
    coredll_names: set[str],
    coredll_ordinals: dict[int, str],
    stats: dict | None = None,
    quiet: bool = False,
    shim_exports: dict[str, tuple[set[str], dict[int, str], str]] | None = None,
    status_index: dict[str, tuple[dict[str, ResolvedApi], dict[int, ResolvedApi]]] | None = None,
    ref_manifests: dict[str, ReferenceManifest] | None = None,
) -> bool:
    is_upx = _detect_upx_sections(pe)
    if stats is not None and is_upx:
        stats["upx_packed"] = stats.get("upx_packed", 0) + 1

    if not quiet:
        print(f"== {pe.path} ==")
        print(f"Machine: {describe_machine(pe.machine)}")
        print(f"Subsystem: {describe_subsystem(pe.subsystem)}")
        print(f"ImageBase: 0x{pe.image_base:08X}")
        if is_upx:
            print("Packed: UPX detected (static IAT reflects unpacker stub; unpack before full import audit)")

        bit0 = pe.entry_rva & 1
        mode = "Thumb" if bit0 else "A32"
        print(f"EntryRVA: 0x{pe.entry_rva:08X} (bit0={bit0}, {mode})")

        exception_rva, exception_size = pe.directory(IMAGE_DIRECTORY_ENTRY_EXCEPTION)
        if exception_rva or exception_size:
            extra = ""
            if (exception_size and exception_size % 8 == 0 and
                    pe.machine in (0x01C0, 0x01C2)):
                extra = f" ({exception_size // 8} x 8-byte WinCE-style entries)"
            print(f"ExceptionTable(.pdata): {format_directory(pe, IMAGE_DIRECTORY_ENTRY_EXCEPTION)}{extra}")
        else:
            print("ExceptionTable(.pdata): none")

        reloc_rva, reloc_size = pe.directory(IMAGE_DIRECTORY_ENTRY_BASERELOC)
        stripped = bool(pe.characteristics & IMAGE_FILE_RELOCS_STRIPPED)
        if reloc_rva or reloc_size:
            print(f"BaseReloc: {format_directory(pe, IMAGE_DIRECTORY_ENTRY_BASERELOC)} stripped={int(stripped)}")
        else:
            print(f"BaseReloc: none stripped={int(stripped)}")

    descriptors = pe.imports()
    empty = []
    for desc in descriptors:
        if desc.symbols and desc.iat_rva and (
            desc.first_iat_value is None or desc.first_iat_value == 0
        ):
            empty.append(desc)

    if not quiet:
        if empty:
            detail = ", ".join(
                f"{d.dll} IAT=0x{d.iat_rva:08X} ({d.first_iat_source})" for d in empty
            )
            print(f"Empty IAT: YES: {detail}")
        else:
            print(f"Empty IAT: no ({len(descriptors)} descriptor(s) checked)")

        if descriptors:
            deps = ", ".join(
                f"{d.dll} ({len(d.symbols)} imports)" for d in descriptors
            )
            print(f"Dependencies: {deps}")
        else:
            print("Dependencies: none")

    if stats is not None:
        stats["total"] += 1
        for desc in descriptors:
            key = desc.dll.lower()
            if key != "coredll.dll":
                stats["ext_dlls"][key] = stats["ext_dlls"].get(key, 0) + 1
                stats["ext_syms"][key] = stats["ext_syms"].get(key, 0) + len(desc.symbols)

    coredll_imports = [
        symbol
        for desc in descriptors
        if desc.dll.lower() == "coredll.dll"
        for symbol in desc.symbols
    ]

    missing_ordinals: list[int] = []
    missing_names: list[str] = []
    for symbol in coredll_imports:
        if symbol.ordinal is not None:
            if symbol.ordinal not in coredll_ordinals:
                missing_ordinals.append(symbol.ordinal)
        elif symbol.name is not None:
            if symbol.name not in coredll_names:
                missing_names.append(symbol.name)

    if stats is not None:
        for ordinal in set(missing_ordinals):
            stats["missing_ord"][ordinal] = stats["missing_ord"].get(ordinal, 0) + 1
        for name in set(missing_names):
            stats["missing_name"][name] = stats["missing_name"].get(name, 0) + 1
        if not missing_ordinals and not missing_names:
            stats["ok"] += 1

    if not quiet:
        if not coredll_imports:
            print("COREDLL check: no COREDLL.dll imports")
        else:
            print(
                f"COREDLL check: {len(coredll_imports)} import(s), "
                f"missing ordinals={len(missing_ordinals)}, "
                f"missing names={len(missing_names)}"
            )
            for ordinal in sorted(set(missing_ordinals)):
                ref_note = _ref_ordinal_label(ref_manifests, "COREDLL.dll", ordinal)
                print(f"  missing ordinal: {ordinal}{ref_note}")
            for name in sorted(set(missing_names)):
                print(f"  missing name: {name}")
            if not missing_ordinals and not missing_names:
                print("  result: OK (all COREDLL imports resolved)")
        print()

    shim_missing: list[str] = []
    shim_risks: list[str] = []
    if shim_exports or status_index:
        for desc in descriptors:
            spec = SHIM_BY_WINCE_LOWER.get(desc.dll.lower())
            if spec is None:
                continue
            names, ords, shim_dll_name = (set(), {}, spec.shim_dll)
            has_eat = False
            if shim_exports and spec.wince_dll in shim_exports:
                names, ords, shim_dll_name = shim_exports[spec.wince_dll]
                has_eat = True
            man_names, man_ords = (status_index or {}).get(spec.wince_dll, ({}, {}))
            for sym in desc.symbols:
                label = f"@{sym.ordinal}" if sym.ordinal is not None else (sym.name or "?")
                resolved = True
                if has_eat:
                    if sym.ordinal is not None:
                        resolved = sym.ordinal in ords
                    elif sym.name is not None:
                        resolved = sym.name in names
                if not resolved:
                    ref_note = (
                        _ref_ordinal_label(ref_manifests, spec.wince_dll, sym.ordinal)
                        if sym.ordinal is not None
                        else ""
                    )
                    msg = f"{desc.dll} -> {shim_dll_name}: missing {label}{ref_note}"
                    shim_missing.append(msg)
                    if stats is not None:
                        key = f"{spec.wince_dll}!{label}{ref_note}"
                        stats["shim_missing"][key] = stats["shim_missing"].get(key, 0) + 1
                    continue

                entry = None
                if sym.ordinal is not None:
                    entry = man_ords.get(sym.ordinal)
                elif sym.name is not None:
                    entry = man_names.get(sym.name)
                if entry and stats is not None:
                    stats["shim_usage"][entry.key] = stats["shim_usage"].get(entry.key, 0) + 1
                    stats["shim_usage_entries"][entry.key] = entry
                if entry and (
                    entry.status in ("STUB_FAILURE", "STUB_SUCCESS", "PARTIAL")
                    or entry.disposition == "DEFERRED"
                ):
                    flag = _format_status_flag(entry)
                    shim_risks.append(flag)
                    if stats is not None:
                        stats["shim_risks"][flag] = stats["shim_risks"].get(flag, 0) + 1

        if not quiet and (shim_missing or shim_risks):
            for msg in sorted(set(shim_missing)):
                print(f"  shim missing: {msg}")
            for flag in sorted(set(shim_risks)):
                print(f"  api status: {flag}")
            print()

    return not missing_ordinals and not missing_names and not shim_missing


def expand_targets(raw_targets: list[str]) -> list[str]:
    files: list[str] = []
    for target in raw_targets:
        if os.path.isdir(target):
            for root, _, names in os.walk(target):
                for name in sorted(names):
                    if name.lower().endswith((".exe", ".dll")):
                        files.append(os.path.join(root, name))
        else:
            files.append(target)
    return files


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Check WinCE ARM PE headers, IATs and COREDLL imports."
    )
    parser.add_argument(
        "--coredll",
        default="COREDLL.dll",
        help="COREDLL.dll used for the export cross-check (default: COREDLL.dll)",
    )
    parser.add_argument(
        "--shim-dir",
        help="Directory containing all 8 built WCECL shim DLLs (enables multi-shim EAT & shcore->wceshc checks)",
    )
    parser.add_argument(
        "--status",
        help="Path to compatibility/api_status.json to flag imported stubs/partial/deferred APIs",
    )
    parser.add_argument(
        "--reference-dir",
        help="Optional directory of WinCE reference export JSONs (default: compatibility/reference_exports if present)",
    )
    parser.add_argument(
        "--summary",
        action="store_true",
        help="Print aggregated missing COREDLL ordinals and external DLL counts across all targets",
    )
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="Only print the aggregated summary (implies --summary)",
    )
    parser.add_argument(
        "--top-apis",
        type=int,
        default=0,
        metavar="N",
        help="Print top N most-used WCECL APIs and top N FORWARDED (direct NT forward) targets",
    )
    parser.add_argument("targets", nargs="+", help="target .exe/.dll files or directories")
    args = parser.parse_args()
    if args.quiet:
        args.summary = True

    repo_root = os.path.normpath(os.path.join(SCRIPT_DIR, ".."))
    shim_exports = load_shim_exports(args.shim_dir) if args.shim_dir else None
    status_index = None
    if args.status or args.top_apis > 0:
        catalog, status_errors = load_catalog(repo_root, args.status)
        if status_errors:
            for err in status_errors:
                print(f"error: {err}", file=sys.stderr)
            return 2
        status_index = build_lookup_index(catalog)
    ref_manifests, _ref_errors = load_reference_manifests(repo_root, args.reference_dir)

    coredll_path = args.coredll
    if args.shim_dir and args.coredll == "COREDLL.dll":
        cand_coredll = os.path.join(args.shim_dir, "COREDLL.dll")
        if os.path.exists(cand_coredll):
            coredll_path = cand_coredll
    if not os.path.exists(coredll_path):
        sibling = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", coredll_path)
        if os.path.exists(sibling):
            coredll_path = os.path.normpath(sibling)
        else:
            print(f"error: COREDLL not found: {args.coredll}", file=sys.stderr)
            return 2

    try:
        coredll_names, coredll_ordinals = parse_exports(coredll_path)
    except (OSError, PEError) as exc:
        print(f"error: cannot parse {coredll_path}: {exc}", file=sys.stderr)
        return 2

    print(f"COREDLL: {coredll_path} (names={len(coredll_names)}, ordinals={len(coredll_ordinals)})")
    print()

    stats: dict = {
        "total": 0,
        "ok": 0,
        "upx_packed": 0,
        "missing_ord": {},
        "missing_name": {},
        "ext_dlls": {},
        "ext_syms": {},
        "shim_missing": {},
        "shim_risks": {},
        "shim_usage": {},
        "shim_usage_entries": {},
    }

    all_ok = True
    for target in expand_targets(args.targets):
        try:
            pe = PEImage(target)
        except (OSError, PEError) as exc:
            if not args.quiet:
                print(f"error: {target}: {exc}", file=sys.stderr)
            all_ok = False
            continue
        try:
            if not check_target(
                pe,
                coredll_names,
                coredll_ordinals,
                stats=stats,
                quiet=args.quiet,
                shim_exports=shim_exports,
                status_index=status_index,
                ref_manifests=ref_manifests or None,
            ):
                all_ok = False
        except (PEError, struct.error) as exc:
            if not args.quiet:
                print(f"error: {target}: {exc}", file=sys.stderr)
            all_ok = False

    if args.summary:
        upx_note = f" ({stats['upx_packed']} UPX-packed)" if stats.get("upx_packed") else ""
        print(f"=== Summary: {stats['ok']}/{stats['total']} PE(s) resolved all COREDLL imports{upx_note} ===")
        if stats["missing_ord"]:
            print("Missing COREDLL ordinals (count of PEs):")
            for ordinal, cnt in sorted(stats["missing_ord"].items(), key=lambda kv: (-kv[1], kv[0])):
                ref_note = _ref_ordinal_label(ref_manifests or None, "COREDLL.dll", ordinal)
                print(f"  @{ordinal}{ref_note}: {cnt} PE(s)")
        else:
            print("Missing COREDLL ordinals: none")
        if stats["missing_name"]:
            print("Missing COREDLL names (count of PEs):")
            for name, cnt in sorted(stats["missing_name"].items(), key=lambda kv: (-kv[1], kv[0])):
                print(f"  {name}: {cnt} PE(s)")
        if stats["shim_missing"]:
            print("Missing WCECL shim imports across all shims (count of PEs):")
            for sym, cnt in sorted(stats["shim_missing"].items(), key=lambda kv: (-kv[1], kv[0])):
                print(f"  {sym}: {cnt} PE(s)")
        if stats["shim_risks"]:
            print("Imported WCECL APIs marked STUB / PARTIAL / DEFERRED (count of PEs):")
            for flag, cnt in sorted(stats["shim_risks"].items(), key=lambda kv: (-kv[1], kv[0])):
                print(f"  {flag}: {cnt} PE(s)")
        if stats["ext_dlls"]:
            print("External (non-COREDLL) DLL dependencies:")
            for dll, cnt in sorted(stats["ext_dlls"].items(), key=lambda kv: (-kv[1], kv[0])):
                print(f"  {dll}: {cnt} PE(s), {stats['ext_syms'][dll]} total import(s)")
        else:
            print("External (non-COREDLL) DLL dependencies: none")

    if args.top_apis > 0 and stats["shim_usage"]:
        n = args.top_apis
        ranked = sorted(stats["shim_usage"].items(), key=lambda kv: (-kv[1], kv[0]))
        print(f"\nTop {n} most-used WCECL shim APIs across {stats['total']} PE(s):")
        for key, cnt in ranked[:n]:
            e = stats["shim_usage_entries"][key]
            print(f"  {cnt:3d} PE(s)  {key}  [{e.impl_kind}, {e.status}, {e.diff_status}]")
        fwd = [(k, c) for k, c in ranked if stats["shim_usage_entries"][k].impl_kind == "FORWARDED"]
        if fwd:
            print(f"\nTop {n} most-used FORWARDED (direct NT forward) APIs:")
            for key, cnt in fwd[:n]:
                e = stats["shim_usage_entries"][key]
                print(f"  {cnt:3d} PE(s)  {key}  [{e.impl_kind}, {e.status}, {e.diff_status}]")

    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
