#!/usr/bin/env python3
"""Generate virtual guest DLL/export metadata for the x64 WCECL backend.

The x64 backend does not load WinCE ARM DLLs directly. Instead it exposes a
virtual export table for every guest DLL implemented by WCECL. This script scans
all 18 ``.def`` files under ``wcecl/`` and emits a self-contained C++20 header
declaring that metadata in ``namespace wcecl::generated``.

The generated table is intentionally deterministic: COREDLL is always virtual
DLL index 0 at ``0x7E000000``, the remaining DLLs are sorted by canonical guest
name, and every export is sorted by ordinal/name. The output file is only
rewritten when its contents change so Ninja does not rebuild unnecessarily.
"""

from __future__ import annotations

import argparse
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

REPO_ROOT = Path(__file__).resolve().parents[1]
WCE_ROOT_REL = Path("wcecl")
SHIM_HEADER_REL = Path("common") / "wce_pe_patcher.h"

EXPECTED_DLL_COUNT = 18
CORE_DLL_NAME = "coredll.dll"
BASE_VA = 0x7E000000
VA_STRIDE = 0x00010000

POLICY_NAMES: Tuple[str, ...] = ("Zero", "InvalidHandle", "ErrorCode", "HResult")
POLICY_VALUES: Dict[str, int] = {name: value for value, name in enumerate(POLICY_NAMES)}

_OLE_HRESULT_DLLS = frozenset({"ole32.dll", "oleaut32.dll", "urlmon.dll"})
_HRESULT_PREFIXES: Tuple[str, ...] = (
    "CoCreate",
    "CoInitialize",
    "CoUninitialize",
    "CoGet",
    "CoRegister",
    "CoRevoke",
    "Ole",
    "Stg",
    "CLSIDFrom",
    "StringFrom",
    "CreateStreamOnHGlobal",
)
_OLE_HRESULT_EXCEPTIONS: Tuple[str, ...] = (
    "SysAllocString",
    "SysString",
    "SysFreeString",
    "VariantInit",
)
_INVALID_HANDLE_NAMES = frozenset(
    {
        "CreateFileW",
        "CreateFileA",
        "CreateFileForMappingW",
        "CreateToolhelp32Snapshot",
    }
)
_INVALID_HANDLE_PREFIXES: Tuple[str, ...] = (
    "FindFirstFile",
    "FindFirstChangeNotification",
)

_TAIL_FLAG_RE = re.compile(r"^(?:DATA|NONAME|PRIVATE)$", re.IGNORECASE)
_ORDINAL_TOKEN_RE = re.compile(r"^@(\d+)$")
_SHIM_ARRAY_RE = re.compile(
    r"WCE_PE_SHIM_REDIRECTS\s*\[\s*\]\s*=\s*\{(?P<body>.*?)\}\s*;",
    re.DOTALL,
)
_SHIM_ENTRY_RE = re.compile(r'\{\s*"([^"]+)"\s*,\s*"([^"]+)"')


class GenError(Exception):
    """Raised when the .def corpus or shim header cannot be understood."""


@dataclass(frozen=True)
class VirtualExport:
    name: str
    target: str
    ordinal: int
    is_data: bool
    policy: str


@dataclass(frozen=True)
class VirtualDll:
    name: str
    alias: Optional[str]
    base_va: int
    export_offset: int
    export_count: int
    exports: Tuple[VirtualExport, ...]


@dataclass(frozen=True)
class Catalog:
    dlls: Tuple[VirtualDll, ...]
    exports: Tuple[VirtualExport, ...]

    @property
    def dll_count(self) -> int:
        return len(self.dlls)

    @property
    def export_count(self) -> int:
        return len(self.exports)


def discover_def_files(repo_root: Path) -> List[Path]:
    """Return the 18 input .def files in a stable order."""

    wcecl = Path(repo_root) / WCE_ROOT_REL
    files = sorted(wcecl.glob("*/Exports.def"))
    files.extend(
        [
            wcecl / "WS2" / "ws2_Exports.def",
            wcecl / "WS2" / "winsock_Exports.def",
        ]
    )
    return sorted(set(files))


def parse_shim_redirects(repo_root: Path) -> Tuple[Tuple[str, str], ...]:
    """Parse WCE_PE_SHIM_REDIRECTS from common/wce_pe_patcher.h.

    Returns ``(canonical_guest_name, shim_alias)`` pairs, both lowercased.
    """

    header_path = Path(repo_root) / SHIM_HEADER_REL
    try:
        text = header_path.read_text(encoding="utf-8-sig", errors="replace")
    except OSError as exc:
        raise GenError(f"cannot read shim header {header_path}: {exc}") from exc

    match = _SHIM_ARRAY_RE.search(text)
    if match is None:
        raise GenError(f"{header_path}: WCE_PE_SHIM_REDIRECTS array not found")

    redirects: List[Tuple[str, str]] = []
    for line in match.group("body").splitlines():
        entry = _SHIM_ENTRY_RE.match(line.strip())
        if entry is None:
            continue
        canonical = _normalize_dll_name(entry.group(1))
        alias = _normalize_dll_name(entry.group(2))
        if not canonical or not alias:
            continue
        redirects.append((canonical, alias))

    if not redirects:
        raise GenError(f"{header_path}: WCE_PE_SHIM_REDIRECTS is empty")

    return tuple(redirects)


def _normalize_dll_name(name: str) -> str:
    name = name.strip().strip('"').strip("'")
    name = name.replace("\\", "/").rsplit("/", 1)[-1].lower()
    if name and not name.endswith(".dll"):
        name += ".dll"
    return name


def canonical_dll_name(
    library_name: str, canonical_by_alias: Dict[str, str]
) -> str:
    name = _normalize_dll_name(library_name)
    if not name:
        raise GenError("empty LIBRARY name in .def file")
    return canonical_by_alias.get(name, name)


def default_policy(dll_name: str, export_name: str) -> str:
    """Return the UnimplPolicy enum name for an unimplemented export."""

    if export_name.startswith("Reg") and not export_name.startswith("Register"):
        return "ErrorCode"

    if dll_name in _OLE_HRESULT_DLLS:
        if not export_name.startswith(_OLE_HRESULT_EXCEPTIONS):
            return "HResult"

    if export_name.startswith(_HRESULT_PREFIXES):
        return "HResult"

    if (
        export_name in _INVALID_HANDLE_NAMES
        or export_name.startswith(_INVALID_HANDLE_PREFIXES)
    ):
        return "InvalidHandle"

    return "Zero"


def _parse_export_line(path: Path, lineno: int, line: str) -> Tuple[str, str, int, bool]:
    # Normalize the optional alias separator so whitespace variations all work.
    normalized = re.sub(r"\s*=\s*", " = ", line, count=1)
    tokens = normalized.split()

    is_data = False
    while tokens and _TAIL_FLAG_RE.match(tokens[-1]):
        if tokens.pop().upper() == "DATA":
            is_data = True

    ordinal = 0
    if tokens and _ORDINAL_TOKEN_RE.match(tokens[-1]):
        ordinal = int(tokens.pop()[1:])
        if ordinal > 0xFFFF:
            raise GenError(f"{path}:{lineno}: ordinal {ordinal} does not fit uint16_t")

    if len(tokens) == 1:
        name = tokens[0]
        target = name
    elif len(tokens) == 3 and tokens[1] == "=":
        name = tokens[0]
        target = tokens[2]
    else:
        raise GenError(f"{path}:{lineno}: unsupported export syntax: {line!r}")

    if not name:
        raise GenError(f"{path}:{lineno}: empty export name")

    return name, target, ordinal, is_data


def parse_def_file(
    path: Path, canonical_by_alias: Dict[str, str]
) -> Tuple[str, Tuple[VirtualExport, ...]]:
    """Parse one .def file into a canonical DLL name and export records."""

    try:
        text = path.read_text(encoding="utf-8-sig", errors="replace")
    except OSError as exc:
        raise GenError(f"cannot read {path}: {exc}") from exc

    library: Optional[str] = None
    export_lines: List[Tuple[int, str]] = []

    for lineno, raw_line in enumerate(text.splitlines(), 1):
        line = raw_line.split(";", 1)[0].strip()
        if not line:
            continue

        keyword = line.split(None, 1)[0].upper()
        if keyword == "LIBRARY":
            if library is not None:
                raise GenError(f"{path}:{lineno}: duplicate LIBRARY directive")
            rest = line[len("LIBRARY") :].strip()
            if not rest:
                raise GenError(f"{path}:{lineno}: LIBRARY without a name")
            library = rest.split()[0]
        elif keyword == "EXPORTS":
            continue
        else:
            export_lines.append((lineno, line))

    if library is None:
        raise GenError(f"{path}: no LIBRARY directive found")

    dll_name = canonical_dll_name(library, canonical_by_alias)

    exports: List[VirtualExport] = []
    seen_names = set()
    for lineno, line in export_lines:
        name, target, ordinal, is_data = _parse_export_line(path, lineno, line)
        if name in seen_names:
            raise GenError(f"{path}:{lineno}: duplicate export {name!r}")
        seen_names.add(name)
        exports.append(
            VirtualExport(
                name=name,
                target=target,
                ordinal=ordinal,
                is_data=is_data,
                policy=default_policy(dll_name, name),
            )
        )

    return dll_name, tuple(exports)


def _dll_sort_key(name: str) -> Tuple[int, str]:
    return (0 if name == CORE_DLL_NAME else 1, name)


def _export_sort_key(export: VirtualExport) -> Tuple[int, int, str, str]:
    return (export.ordinal == 0, export.ordinal, export.name, export.target)


def build_catalog(repo_root: Path = REPO_ROOT) -> Catalog:
    """Scan the WCECL .def corpus and build the virtual export catalog."""

    repo_root = Path(repo_root)
    redirects = parse_shim_redirects(repo_root)
    canonical_by_alias = {alias: canonical for canonical, alias in redirects}
    alias_by_canonical = {canonical: alias for canonical, alias in redirects}

    def_files = discover_def_files(repo_root)
    if len(def_files) != EXPECTED_DLL_COUNT:
        raise GenError(
            f"expected {EXPECTED_DLL_COUNT} .def files under "
            f"{repo_root / WCE_ROOT_REL}, found {len(def_files)}"
        )

    parsed: List[Tuple[str, Tuple[VirtualExport, ...]]] = []
    seen_dll_names = set()
    for path in def_files:
        dll_name, exports = parse_def_file(path, canonical_by_alias)
        if dll_name in seen_dll_names:
            raise GenError(f"duplicate canonical guest DLL name: {dll_name}")
        seen_dll_names.add(dll_name)
        parsed.append((dll_name, exports))

    if CORE_DLL_NAME not in seen_dll_names:
        raise GenError(f"required guest DLL {CORE_DLL_NAME} was not discovered")

    parsed.sort(key=lambda item: _dll_sort_key(item[0]))

    flat_exports: List[VirtualExport] = []
    dlls: List[VirtualDll] = []
    for index, (dll_name, exports) in enumerate(parsed):
        sorted_exports = tuple(sorted(exports, key=_export_sort_key))
        export_offset = len(flat_exports)
        flat_exports.extend(sorted_exports)
        dlls.append(
            VirtualDll(
                name=dll_name,
                alias=alias_by_canonical.get(dll_name),
                base_va=BASE_VA + index * VA_STRIDE,
                export_offset=export_offset,
                export_count=len(sorted_exports),
                exports=sorted_exports,
            )
        )

    return Catalog(dlls=tuple(dlls), exports=tuple(flat_exports))


def _c_string(value: str) -> str:
    """Render *value* as a properly escaped C/C++ string literal."""

    parts = ['"']
    for char in value:
        code = ord(char)
        if char == "\\":
            parts.append("\\\\")
        elif char == '"':
            parts.append('\\"')
        elif char == "\n":
            parts.append("\\n")
        elif char == "\r":
            parts.append("\\r")
        elif char == "\t":
            parts.append("\\t")
        elif 0x20 <= code <= 0x7E:
            parts.append(char)
        elif code <= 0xFF:
            parts.append(f"\\{code:03o}")
        elif code <= 0xFFFF:
            parts.append(f"\\u{code:04X}")
        else:
            parts.append(f"\\U{code:08X}")
    parts.append('"')
    return "".join(parts)


def _c_string_or_null(value: Optional[str]) -> str:
    return "nullptr" if value is None else _c_string(value)


def render_header(catalog: Catalog) -> str:
    """Render the deterministic C++20 header for *catalog*."""

    lines: List[str] = [
        "// Generated by scripts/gen_x64_exports.py. Do not edit.",
        "//",
        "// Virtual guest DLL and export metadata for the x64 WCECL backend.",
        "#pragma once",
        "",
        "#include <cstdint>",
        "",
        "namespace wcecl::generated {",
        "",
        "struct VirtualDllDesc {",
        '    const char* name;       // canonical lowercase guest name, e.g. "coredll.dll"',
        '    const char* alias;      // optional shim alias, e.g. "wce32.dll", or nullptr',
        "    uint32_t base_va;       // deterministic virtual base address",
        "    uint32_t export_offset; // index into kVirtualExports",
        "    uint32_t export_count;  // number of exports for this DLL",
        "};",
        "",
        "struct VirtualExportDesc {",
        "    uint16_t ordinal;       // 0 for named-only exports",
        "    uint8_t is_data;        // 1 for DATA exports",
        "    uint8_t policy;         // 0=Zero, 1=InvalidHandle, 2=ErrorCode, 3=HResult",
        "    const char* name;       // exact export name",
        "    const char* target;     // alias target (name when not aliased)",
        "};",
        "",
        "inline constexpr VirtualExportDesc kVirtualExports[] = {",
    ]

    for export in catalog.exports:
        lines.append(
            "    {{ {ordinal}u, {is_data}u, {policy}u, {name}, {target} }},".format(
                ordinal=export.ordinal,
                is_data=1 if export.is_data else 0,
                policy=POLICY_VALUES[export.policy],
                name=_c_string(export.name),
                target=_c_string(export.target),
            )
        )

    lines.extend(
        [
            "};",
            "",
            "inline constexpr VirtualDllDesc kVirtualDlls[] = {",
        ]
    )

    for dll in catalog.dlls:
        lines.append(
            "    {{ {name}, {alias}, 0x{base_va:08X}u, {offset}u, {count}u }},".format(
                name=_c_string(dll.name),
                alias=_c_string_or_null(dll.alias),
                base_va=dll.base_va,
                offset=dll.export_offset,
                count=dll.export_count,
            )
        )

    lines.extend(
        [
            "};",
            "",
            f"inline constexpr uint32_t kVirtualDllCount = {catalog.dll_count}u;",
            f"inline constexpr uint32_t kVirtualExportCount = {catalog.export_count}u;",
            "",
            "static_assert(kVirtualDllCount == {0}u, \"unexpected guest DLL count\");".format(
                EXPECTED_DLL_COUNT
            ),
            "",
            "}  // namespace wcecl::generated",
            "",
        ]
    )

    return "\n".join(lines)


def write_if_changed(path: Path, content: str) -> bool:
    """Write *content* to *path* only when the bytes differ."""

    path = Path(path)
    data = content.encode("utf-8")
    try:
        if path.read_bytes() == data:
            return False
    except FileNotFoundError:
        pass

    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return True


def generate(repo_root: Path = REPO_ROOT, out_path: Path = Path("virtual_exports.generated.h")) -> bool:
    """Build the catalog and write the generated header. Returns True if changed."""

    catalog = build_catalog(repo_root)
    return write_if_changed(out_path, render_header(catalog))


def format_summary(catalog: Catalog) -> str:
    """Return a human-readable summary of the generated catalog."""

    policy_counts = {name: 0 for name in POLICY_NAMES}
    for export in catalog.exports:
        policy_counts[export.policy] += 1

    lines = [
        f"{catalog.dll_count} virtual DLLs, {catalog.export_count} exports",
        "policies: "
        + ", ".join(f"{name}={policy_counts[name]}" for name in POLICY_NAMES),
    ]
    for dll in catalog.dlls:
        alias = f" (shim {dll.alias})" if dll.alias else ""
        lines.append(
            f"  {dll.name}{alias}: base=0x{dll.base_va:08X} "
            f"exports={dll.export_count} offset={dll.export_offset}"
        )
    return "\n".join(lines)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Generate virtual WCECL guest DLL/export metadata for x64."
    )
    parser.add_argument("--out", required=True, type=Path, help="output header path")
    parser.add_argument(
        "--check",
        action="store_true",
        help="fail if --out is missing or out of date (does not write)",
    )
    parser.add_argument(
        "--summary", action="store_true", help="print catalog diagnostics"
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=REPO_ROOT,
        help="repository root containing wcecl/ and common/",
    )
    args = parser.parse_args(argv)

    try:
        catalog = build_catalog(args.repo_root)
    except GenError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.summary:
        print(format_summary(catalog))

    content = render_header(catalog)
    if args.check:
        try:
            current = args.out.read_bytes()
        except FileNotFoundError:
            current = None
        if current != content.encode("utf-8"):
            print(
                f"error: {args.out} is out of date; run "
                f"{Path(__file__).name} --out {args.out}",
                file=sys.stderr,
            )
            return 1
        return 0

    write_if_changed(args.out, content)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
