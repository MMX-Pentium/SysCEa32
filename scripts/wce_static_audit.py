#!/usr/bin/env python3
"""Stdlib-only, non-executing WinCE PE corpus audit.

Import availability is checked against local DLL export tables, not inferred from
API implementation status. Strings indicate possible dynamic lookups, not calls.
Aligned A32 words (including Thumb code/data) and literal pools are heuristic
candidates, not disassembly or proof of execution. Counts rank distinct PEs, not
products: a corpus containing several versions will count each version.
"""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile

SCRIPT_DIR = Path(__file__).resolve().parent

try:  # imported as part of a package, e.g. ``from scripts import wce_static_audit``
    from . import check_wce_imports, pe_utils, wce_compat
except ImportError:  # direct script execution or scripts/ on sys.path
    import check_wce_imports  # type: ignore[no-redef]
    import pe_utils  # type: ignore[no-redef]
    import wce_compat  # type: ignore[no-redef]

PEError = check_wce_imports.PEError
PEImage = check_wce_imports.PEImage
expand_targets = check_wce_imports.expand_targets
SHIM_BY_WINCE_LOWER = wce_compat.SHIM_BY_WINCE_LOWER
load_catalog = wce_compat.load_catalog
load_reference_manifests = wce_compat.load_reference_manifests
read_pe_exports_and_veneers_from_pe = wce_compat.read_pe_exports_and_veneers_from_pe

CE_STYLES = {
    0x80000000: "WS_EX_CAPTIONOKBTN",
    0x40000000: "WS_EX_NODRAG",
    0x20000000: "WS_EX_ABOVESTARTUP",
}
BUILTIN_CLASSES = {0x80: "Button", 0x81: "Edit", 0x82: "Static",
                   0x83: "ListBox", 0x84: "ScrollBar", 0x85: "ComboBox"}
PARSE_ERRORS = (OSError, PEError, ValueError, struct.error, UnicodeError)
LIMITATIONS = [
    "Missing imports are checked against available local DLLs; absence is not proof that a target device lacks a DLL.",
    "String API/DLL/path/registry hits are heuristic candidates, not proof of dynamic lookup or access.",
    "A32 instruction and literal-pool hits are heuristic candidates; Thumb code and non-string data can resemble instructions.",
    "Literal-pool KData/PSL values do not prove a load or call. SWP/SWPB, MIDR, KData +0x000/+0x008/+0x00C, and PSL 0xF000F7F8 are reported separately as emulated candidates because WCECL's A32 VEH handles them; other KData offsets remain non-emulated candidates for review.",
    "Packed files not successfully unpacked have incomplete static coverage. No analyzed binary is executed.",
    "Rankings count distinct PE paths, not unique applications or runtime call frequency.",
]
# KDataStruct offsets the WCECL A32 VEH gives per-thread semantics to:
# 0x000 lpvTls, 0x008 current thread ID, 0x00C current process ID. Other offsets
# inside the emulated page are handled generically, so they stay non-emulated
# candidates to keep unusual accesses visible.
KDATA_EMULATED_OFFSETS = frozenset({0x000, 0x008, 0x00C})


class _AuditPE(PEImage):
    """Keep the shared parser while bounding reads of untrusted corpus data."""
    def __init__(self, path):
        super().__init__(path)
        minimum = 112 if self.is_64 else 96
        if self.size_of_optional_header < minimum:
            raise PEError("truncated declared optional header")
        if self.number_of_rva_and_sizes * 8 > self.size_of_optional_header - minimum:
            raise PEError("data directories exceed optional header")
        self._import_reads = 0

    def read_u32_rva(self, rva):
        self._import_reads += 1
        if self._import_reads > 262144:
            raise PEError("import scan read budget exceeded")
        try:
            return struct.unpack("<I", _rva_bytes(self, rva, 4))[0], "file"
        except ValueError:
            return None, "unbacked"

    def read_cstring_rva(self, rva, limit=4096):
        for sec in self.sections:
            delta = rva - sec.virtual_address
            if 0 <= delta < sec.raw_size:
                try:
                    raw = _rva_bytes(self, rva, min(limit, sec.raw_size - delta))
                except ValueError:
                    return None
                end = raw.find(b"\0")
                return raw[:end].decode("latin-1") if end >= 0 else None
        return None


class _DialogReader:
    def __init__(self, data: bytes):
        self.data = data
        self.pos = 0

    def take(self, fmt: str):
        size = struct.calcsize(fmt)
        if self.pos + size > len(self.data):
            raise ValueError("truncated dialog template")
        result = struct.unpack_from(fmt, self.data, self.pos)
        self.pos += size
        return result

    def align(self):
        self.pos = (self.pos + 3) & ~3

    def field(self):
        first, = self.take("<H")
        if first == 0:
            return None
        if first == 0xFFFF:
            return self.take("<H")[0]
        start = self.pos - 2
        while self.take("<H")[0]:
            pass
        return self.data[start:self.pos - 2].decode("utf-16le")


def parse_dialog_template(data: bytes) -> dict:
    """Parse standard/extended dialog bytes, raising ValueError on truncation.

    Both dialog and item extended styles are retained. Predefined class ordinals
    are separated from named/custom classes; titles and menu IDs are not classes.
    """
    r = _DialogReader(data)
    extended = data[:4] == b"\x01\x00\xff\xff"
    if extended:
        _, _, _, ex_style, style, count, *_ = r.take("<HHIIIHhhhh")
    else:
        style, ex_style, count, *_ = r.take("<IIHhhhh")
    if count > 4096:
        raise ValueError("dialog control count limit exceeded")
    r.field()  # menu
    dialog_class = r.field()
    r.field()  # title
    if style & 0x40:  # DS_SETFONT (also DS_SHELLFONT)
        r.take("<HHBB" if extended else "<H")
        r.field()  # typeface
    classes = []
    if dialog_class is not None:
        classes.append(dialog_class)
    styles = [{"target": "dialog", "value": ex_style,
               "flags": [name for mask, name in CE_STYLES.items() if ex_style & mask]}]
    controls = []
    for _ in range(count):
        r.align()
        if extended:
            _, item_ex, item_style, x, y, cx, cy, item_id = r.take("<IIIhhhhI")
        else:
            item_style, item_ex, x, y, cx, cy, item_id = r.take("<IIhhhhH")
        window_class = r.field()
        r.field()  # title (string or ordinal)
        extra, = r.take("<H")
        if extra:
            # Standard creation-data size includes the size WORD itself;
            # DLGITEMTEMPLATEEX extraCount counts only following data bytes.
            if not extended and extra < 2:
                raise ValueError("invalid dialog creation-data size")
            r.take(f"<{extra if extended else extra - 2}s")
        if window_class is not None:
            classes.append(window_class)
        controls.append({"id": item_id, "class": window_class, "style": item_style,
                         "ex_style": item_ex, "rect": [x, y, cx, cy]})
        styles.append({"target": f"control:{item_id}", "value": item_ex,
                       "flags": [name for mask, name in CE_STYLES.items() if item_ex & mask]})
    ordinals = sorted({c for c in classes if isinstance(c, int)})
    return {"extended": extended, "classes": sorted({c for c in classes if isinstance(c, str)}),
            "ordinal_classes": ordinals,
            "builtin_classes": [BUILTIN_CLASSES.get(c, f"@{c}") for c in ordinals],
            "controls": controls, "styles": styles}


def _rva_bytes(pe: PEImage, rva: int, size: int) -> bytes:
    """Read only file-backed bytes within one section (never spill into another)."""
    return pe_utils.read_section_bytes(pe, rva, size)


def scan_dialog_resources(pe: PEImage) -> tuple[list[dict], list[str]]:
    """Walk bounded RT_DIALOG/name/language resource directories, including MUI IDs."""
    rva, size = pe.directory(2)
    if not rva or not size:
        return [], []
    results, errors = [], []
    try:
        blob = _rva_bytes(pe, rva, size)
        def entries(offset):
            if offset + 16 > len(blob):
                raise ValueError("resource directory outside resource data")
            named, ids = struct.unpack_from("<HH", blob, offset + 12)
            count = named + ids
            if offset + 16 + count * 8 > len(blob):
                raise ValueError("truncated resource entries")
            return [struct.unpack_from("<II", blob, offset + 16 + i * 8)
                    for i in range(count)]

        budget = 65536
        def walk(offset, depth, labels, ancestors):
            nonlocal budget
            try:
                if depth > 2 or offset in ancestors:
                    raise ValueError("cyclic or over-deep dialog resource tree")
                children = entries(offset)
            except (ValueError, struct.error) as exc:
                errors.append(f"dialog directory {labels}: {exc}")
                return
            for name, target in children:
                budget -= 1
                if budget < 0:
                    if budget == -1:
                        errors.append("dialog resource traversal limit exceeded")
                    return
                if depth == 0 and name != 5:
                    continue
                label = name
                try:
                    if name & 0x80000000:
                        loc = name & 0x7FFFFFFF
                        if loc + 2 > len(blob):
                            raise ValueError("resource name out of range")
                        length, = struct.unpack_from("<H", blob, loc)
                        if loc + 2 + length * 2 > len(blob):
                            raise ValueError("truncated resource name")
                        label = blob[loc + 2:loc + 2 + length * 2].decode("utf-16le")
                    if target & 0x80000000:
                        walk(target & 0x7FFFFFFF, depth + 1, labels + [label], ancestors | {offset})
                    else:
                        if depth != 2 or target + 16 > len(blob):
                            raise ValueError("invalid dialog resource data entry")
                        data_rva, data_size = struct.unpack_from("<II", blob, target)
                        dialog = parse_dialog_template(_rva_bytes(pe, data_rva, data_size))
                        dialog.update(resource=labels + [label], rva=data_rva)
                        results.append(dialog)
                except (ValueError, struct.error, UnicodeError) as exc:
                    errors.append(f"dialog {labels + [label]}: {exc}")
        walk(0, 0, [], set())
    except (ValueError, struct.error, UnicodeError) as exc:
        errors.append(f"resources: {exc}")
    return results, errors


def extract_strings(data: bytes) -> list[dict]:
    """Find ASCII and UTF-16LE printable strings at either byte alignment.

    Wide strings are anchored on four ASCII code units, then extended through
    printable Unicode (e.g. localized path components). Locations are byte offsets.
    """
    result = []
    for match in re.finditer(rb"[\x20-\x7e]{4,}", data):
        result.append({"offset": match.start(), "end": match.end(),
                       "encoding": "ascii", "value": match.group().decode("ascii")})
    ascii_ends = {item["end"] for item in result}
    last_wide_end = -1
    for match in re.finditer(rb"(?:[\x20-\x7e]\x00){4,}", data):
        start, end = match.span()
        if start < last_wide_end:
            continue
        # Adjacent ASCII-NUL + wide text can look like one wide string:
        # b"App\0" + wide("odd.dll") must not become "podd.dll".
        if start + 1 in ascii_ends:
            start += 2
        if end - start < 8:
            continue
        while end + 2 <= len(data):
            unit = int.from_bytes(data[end:end + 2], "little")
            if 0xD800 <= unit <= 0xDBFF and end + 4 <= len(data):
                low = int.from_bytes(data[end + 2:end + 4], "little")
                if 0xDC00 <= low <= 0xDFFF:
                    end += 4
                    continue
            if not chr(unit).isprintable() or 0xD800 <= unit <= 0xDFFF:
                break
            end += 2
        last_wide_end = end
        result.append({"offset": start, "end": end, "encoding": "utf-16le",
                       "value": data[start:end].decode("utf-16le")})
    return sorted(result, key=lambda item: (item["offset"], item["encoding"]))


def scan_strings(data: bytes, api_names: dict[str, list[dict]] | None = None, *,
                 strings: list[dict] | None = None) -> dict:
    """Cross-reference exact API tokens; DLL attribution is a candidate, not proven."""
    result = {"dlls": [], "paths": [], "registry_keys": [], "dynamic_apis": []}
    seen = set()
    for string in (extract_strings(data) if strings is None else strings):
        text = string["value"]
        base = {"offset": string["offset"], "encoding": string["encoding"],
                "evidence": "heuristic_string"}
        paths = list(re.finditer(r"(?i)\\(?:Windows|Storage Card|My Documents|Program Files)\\[^\x00\r\n\"<>|]*", text))
        registry = []
        for match in re.finditer(r"(?i)(?<!\w)(?:Software|ControlPanel|Drivers|System|Comm)\\[^\x00\r\n\"<>|]*", text):
            if not any(path.start() <= match.start() < path.end() for path in paths):
                registry.append(match.group())
        candidates = {
            "dlls": re.findall(r"(?i)(?<![\w.])[\w.+-]+\.dll\b", text),
            "paths": [match.group() for match in paths],
            "registry_keys": registry,
        }
        for kind, values in candidates.items():
            for value in values:
                key = kind, value, string["offset"]
                if key not in seen:
                    seen.add(key)
                    result[kind].append(dict(base, value=value))
        for name in sorted(set(re.findall(r"[A-Za-z_][A-Za-z_0-9@$?]*", text))):
            for api in (api_names or {}).get(name, []):
                result["dynamic_apis"].append(dict(base, name=name, **api))
    return result


def _merge_spans(spans) -> list[tuple[int, int]]:
    """Merge overlapping/adjacent (start, end) string spans for linear skipping."""
    merged: list[tuple[int, int]] = []
    for start, end in sorted(spans):
        if merged and start <= merged[-1][1]:
            if end > merged[-1][1]:
                merged[-1] = (merged[-1][0], end)
        else:
            merged.append((start, end))
    return merged


def scan_a32(data: bytes, base_rva: int = 0, *, strings: list[dict] | None = None) -> list[dict]:
    """Scan aligned words, excluding recognizable ASCII/UTF-16 string spans."""
    spans = _merge_spans(
        (item["offset"], item["end"])
        for item in (extract_strings(data) if strings is None else strings)
    )
    hits = []
    start = (-base_rva) % 4
    count = (len(data) - start) // 4 if len(data) > start else 0
    if count <= 0:
        return hits
    view = memoryview(data)
    span_index = 0
    off = start
    for (word,) in struct.iter_unpack("<I", view[start:start + count * 4]):
        # Skip any word touched by a detected string; spans are merged and
        # consumed in order, so no per-word slice or coverage bitmap is needed.
        while span_index < len(spans) and spans[span_index][1] <= off:
            span_index += 1
        if span_index < len(spans) and spans[span_index][0] < off + 4:
            off += 4
            continue
        hit = {"offset": off, "rva": base_rva + off, "word": f"0x{word:08X}",
               "evidence": "heuristic_aligned_word", "emulated": False}
        if 0xFFFFC800 <= word <= 0xFFFFCFFF:
            offset = word - 0xFFFFC800
            hit.update(kind="KDATA", kdata_offset=offset,
                       address=f"0x{word:08X}",
                       emulated=offset in KDATA_EMULATED_OFFSETS)
        elif 0xF0000000 <= word <= 0xF001FFFF:
            hit.update(kind="PSL", address=f"0x{word:08X}", emulated=word == 0xF000F7F8)
        elif word >> 28 == 0xF:
            # cond=1111 is not an ARMv4 conditional A32 instruction.
            off += 4
            continue
        elif word & 0x0FB00FF0 == 0x01000090:
            # Removed on ARMv8; the WCECL VEH emulates both forms.
            hit.update(kind="SWPB" if word & 0x00400000 else "SWP", emulated=True)
        elif word & 0x0F000010 == 0x0E000010:
            cp = (word >> 8) & 15
            midr = word & 0x0FFF0FFF == 0x0E100F10
            hit.update(kind="MIDR" if midr else ("MRC" if word & 0x00100000 else "MCR"),
                       coprocessor=cp, emulated=midr)
        elif word & 0x0F000000 == 0x0F000000:
            hit.update(kind="SVC", immediate=word & 0xFFFFFF)
        else:
            off += 4
            continue
        hits.append(hit)
        off += 4
    return hits


def _api_record(entry) -> dict:
    flags = []
    if entry.status in ("STUB_FAILURE", "STUB_SUCCESS", "PARTIAL", "MISSING", "UNKNOWN"):
        flags.append(entry.status)
    if entry.disposition == "DEFERRED":
        flags.append("DEFERRED")
    if entry.impl_kind == "FORWARDED" and entry.diff_status != "CE_MATCH":
        flags.append("UNVERIFIED_FORWARDED")
    return {"key": entry.key, "status": entry.status, "disposition": entry.disposition,
            "impl_kind": entry.impl_kind, "diff_status": entry.diff_status, "flags": flags}


class _Context:
    def __init__(self, shim_dir, status, reference_dir):
        self.shim_dir = Path(shim_dir)
        self.warnings = []
        catalog, errors = load_catalog(str(SCRIPT_DIR.parent), str(status))
        self.config_errors = list(errors)
        self.warnings.extend(errors)
        self.refs, errors = load_reference_manifests(str(SCRIPT_DIR.parent), str(reference_dir))
        if not Path(reference_dir).is_dir():
            errors.append(f"reference directory not found: {reference_dir}")
        self.config_errors.extend(errors)
        self.warnings.extend(errors)
        if not self.shim_dir.is_dir():
            self.warnings.append(f"shim directory not found: {shim_dir}; import availability is incomplete")
        self.by_name, self.by_ord = {}, {}
        self.api_names = defaultdict(list)
        for dll, entries in catalog.items():
            names = {e.name: e for e in entries if e.name}
            ords = {e.ordinal: e for e in entries if e.ordinal is not None}
            self.by_name[dll], self.by_ord[dll] = names, ords
            for name, entry in names.items():
                self.api_names[name].append(_api_record(entry))
            ref = self.refs.get(dll)
            if ref:
                for name, exp in ref.by_name.items():
                    entry = names.get(exp.name) or names.get(exp.raw_name) or ords.get(exp.ordinal)
                    record = (_api_record(entry) if entry else
                              {"key": f"{dll}!{name}", "status": "MISSING", "flags": ["MISSING"]})
                    if record not in self.api_names[name]:
                        self.api_names[name].append(record)
        self.exports = {}
        self.directories = {}

    def local_file(self, directory: Path, name: str):
        directory = directory.resolve()
        if directory not in self.directories:
            try:
                self.directories[directory] = {p.name.lower(): p for p in sorted(directory.iterdir()) if p.is_file()}
            except OSError as exc:
                self.warnings.append(f"cannot inspect DLL directory {directory}: {exc}")
                self.directories[directory] = {}
        # Imported path names must not escape the searched local directory.
        return self.directories[directory].get(name.lower())

    def export_table(self, path):
        if path not in self.exports:
            try:
                pe = _AuditPE(str(path))
                # The shared reader caps counts, validates section-backed table
                # extents, and reuses these already-read image bytes.
                self.exports[path] = read_pe_exports_and_veneers_from_pe(
                    pe, max_entries=pe_utils.MAX_EXPORT_TABLE_ENTRIES)
            except PARSE_ERRORS as exc:
                self.warnings.append(f"cannot inspect exports {path}: {exc}")
                self.exports[path] = None
        return self.exports[path]

    def imports(self, pe, original):
        rows, missing_dlls = [], set()
        for desc in pe.imports():
            spec = SHIM_BY_WINCE_LOWER.get(desc.dll.lower())
            dll = spec.wince_dll if spec else desc.dll.lower()
            wanted = spec.shim_dll if spec else desc.dll
            # Built-in WinCE DLLs must be checked against WCECL shims, not a
            # real CE DLL accidentally bundled alongside a corpus sample.
            local = self.local_file(self.shim_dir, wanted) if spec else (
                         self.local_file(original.parent, wanted) or self.local_file(self.shim_dir, wanted))
            if local is None:
                missing_dlls.add(wanted.lower())
            exports = self.export_table(local) if local else None
            for sym in desc.symbols:
                symbol = f"@{sym.ordinal}" if sym.ordinal is not None else sym.name
                entry = (self.by_ord.get(dll, {}).get(sym.ordinal) if sym.ordinal is not None
                         else self.by_name.get(dll, {}).get(sym.name))
                ref_name = None
                ref = self.refs.get(dll)
                if ref:
                    exp = (ref.by_ordinal.get(sym.ordinal) if sym.ordinal is not None
                           else ref.by_name.get(sym.name))
                    if exp:
                        ref_name = exp.name or exp.raw_name
                        names = self.by_name.get(dll, {})
                        entry = entry or names.get(exp.name) or names.get(exp.raw_name)
                        entry = entry or self.by_ord.get(dll, {}).get(exp.ordinal)
                        if not entry and exports:
                            built = exports[1].get(exp.ordinal)
                            if built:
                                entry = names.get(built.name)
                # Auto-assigned EAT ordinals may not be fixed in the .def file.
                if not entry and exports and sym.ordinal is not None:
                    exp = exports[1].get(sym.ordinal)
                    if exp:
                        entry = self.by_name.get(dll, {}).get(exp.name)
                available = None if exports is None else (
                    sym.ordinal in exports[1] if sym.ordinal is not None else sym.name in exports[0])
                row = {"dll": dll, "symbol": symbol, "key": f"{dll}!{symbol}",
                       "reference_name": ref_name, "available": available,
                       "availability": "missing_dll" if local is None else (
                           "unknown_exports" if exports is None else "present" if available else "missing_export")}
                if entry:
                    row["api"] = _api_record(entry)
                rows.append(row)
        return rows, sorted(missing_dlls)


def _scan_pe(pe, original, context):
    imports, missing_dlls = context.imports(pe, original)
    dialogs, warnings = scan_dialog_resources(pe)
    strings = {"dlls": [], "paths": [], "registry_keys": [], "dynamic_apis": []}
    instructions = []
    for i, sec in enumerate(pe.sections):
        try:
            raw = _rva_bytes(pe, sec.virtual_address, sec.raw_size)
        except ValueError as exc:
            warnings.append(f"section {sec.name}: skipped unreadable bytes: {exc}")
            continue
        extracted = None
        if sec.name.lower().split("$", 1)[0] in {".rdata", ".data", ".text"}:
            extracted = extract_strings(raw)
            for kind, items in scan_strings(raw, context.api_names, strings=extracted).items():
                strings[kind].extend(dict(item, section=sec.name,
                                          rva=sec.virtual_address + item["offset"]) for item in items)
        header = pe.optional + pe.size_of_optional_header + i * 40
        if pe.u32(header + 36) & 0x20000000:  # IMAGE_SCN_MEM_EXECUTE
            if extracted is None:
                extracted = extract_strings(raw)
            instructions.extend(dict(item, section=sec.name)
                                for item in scan_a32(raw, sec.virtual_address, strings=extracted))
    return {"path": str(original), "machine": pe.machine, "subsystem": pe.subsystem,
            "imports": imports, "missing_dlls": missing_dlls, "strings": strings,
            "dialogs": dialogs, "a32": instructions, "warnings": warnings}


def _rank(files):
    counts = defaultdict(Counter)
    for item in files:
        groups = defaultdict(set)
        groups["missing_dlls"].update(item["missing_dlls"])
        for row in item["imports"]:
            if row["availability"] in {"missing_dll", "missing_export"}:
                groups["missing_imports"].add(row["key"])
            elif row["availability"] == "unknown_exports":
                groups["unknown_exports"].add(row["key"])
            api = row.get("api")
            if api:
                for flag in api["flags"]:
                    groups["api_" + flag.lower()].add(api["key"])
        for api in item["strings"]["dynamic_apis"]:
            if any(flag in api["flags"] for flag in ("STUB_FAILURE", "STUB_SUCCESS", "MISSING")):
                groups["dynamic_stub_missing_apis"].add(api["key"])
        for dialog in item["dialogs"]:
            groups["dialog_classes"].update(dialog["classes"])
            groups["dialog_builtin_classes"].update(dialog["builtin_classes"])
            for style in dialog["styles"]:
                groups["dialog_ce_styles"].update(style["flags"])
        for hit in item["a32"]:
            key = hit["kind"]
            if key == "KDATA":
                key += f"+0x{hit['kdata_offset']:03X}"
            elif key == "PSL":
                key += ":" + hit["address"]
            elif "coprocessor" in hit:
                key += f" p{hit['coprocessor']}"
            groups["a32_emulated_candidates" if hit["emulated"] else "a32_non_emulated_candidates"].add(key)
        for group, keys in groups.items():
            counts[group].update(keys)
    standard = ["missing_dlls", "missing_imports", "unknown_exports", "api_stub_failure", "api_stub_success",
                "api_partial", "api_deferred", "api_unverified_forwarded", "dialog_classes",
                "dialog_ce_styles", "dialog_builtin_classes", "a32_non_emulated_candidates", "a32_emulated_candidates",
                "dynamic_stub_missing_apis"]
    return {group: [{"key": key, "pe_count": count} for key, count in
                    sorted(counts[group].items(), key=lambda pair: (-pair[1], pair[0]))]
            for group in sorted(set(standard) | set(counts))}


def audit_paths(paths, *, shim_dir=None, status=None,
                reference_dir=None, no_unpack_upx=False) -> dict:
    """Audit files/directories. Errors are recorded per file; continue the corpus.

    Temporary UPX copies live in the working directory and are always removed.
    Local dependency resolution uses the original file's directory, not the copy.
    Omitted configuration paths resolve relative to the repository; explicit
    relative paths resolve against the caller's working directory.
    """
    shim_dir = shim_dir if shim_dir is not None else SCRIPT_DIR.parent / "dist"
    status = status if status is not None else SCRIPT_DIR.parent / "compatibility/api_status.json"
    reference_dir = reference_dir if reference_dir is not None else SCRIPT_DIR.parent / "compatibility/reference_exports"
    context = _Context(shim_dir, status, reference_dir)
    report = {"schema_version": 1, "files": [], "skipped": [], "errors": [],
              "config_errors": context.config_errors,
              "warnings": context.warnings, "limitations": LIMITATIONS.copy(),
              "summary": {"scanned": 0, "upx_raw": 0, "upx_unpacked": 0}}
    upx = None if no_unpack_upx else shutil.which("upx")
    targets = sorted({str(Path(p).resolve()) for p in expand_targets([str(p) for p in paths])})
    for target in targets:
        original = Path(target)
        try:
            pe = _AuditPE(target)
            if pe.is_64 or not (pe.machine in {0x01C0, 0x01C2} or pe.subsystem == 9):
                report["skipped"].append({"path": target, "reason": "not a WinCE ARM/CE PE32"})
                continue
            packed = pe_utils.is_upx_packed(pe.data, pe.sections)
            report["summary"]["upx_raw"] += int(packed)
            unpacked = False
            unpack_warning = None
            if packed and upx:
                try:
                    with tempfile.TemporaryDirectory(prefix="wce_audit_", dir=Path.cwd()) as tmp:
                        copy = Path(tmp) / original.name
                        copy.write_bytes(pe.data)
                        result = subprocess.run([upx, "-d", "-q", str(copy)],
                                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                                timeout=60, check=False)
                        if result.returncode:
                            raise ValueError(f"upx exited {result.returncode}: " +
                                             result.stderr[:1024].decode("utf-8", "replace"))
                        candidate = _AuditPE(str(copy))
                        if candidate.is_64 or (candidate.machine, candidate.subsystem) != (pe.machine, pe.subsystem):
                            raise ValueError("unpacked PE identity changed")
                        pe = candidate  # PEImage owns its bytes; safe after temp cleanup.
                        unpacked = True
                except (*PARSE_ERRORS, subprocess.SubprocessError) as exc:
                    unpack_warning = f"UPX unpack failed; scanning packed bytes: {exc}"
            elif packed:
                unpack_warning = "UPX not unpacked (disabled or upx unavailable); static coverage incomplete"
            report["summary"]["upx_unpacked"] += int(unpacked)
            item = _scan_pe(pe, original, context)
            item.update(upx_raw=packed, upx_unpacked=unpacked)
            if unpack_warning:
                item["warnings"].append(unpack_warning)
            report["files"].append(item)
        except PARSE_ERRORS as exc:
            report["errors"].append({"path": target, "error": str(exc)})
    report["summary"].update(scanned=len(report["files"]), skipped=len(report["skipped"]),
                             errors=len(report["errors"]), config_errors=len(context.config_errors),
                             unverified_imports=sum(row["availability"] == "unknown_exports"
                                                    for item in report["files"] for row in item["imports"]))
    report["rankings"] = _rank(report["files"])
    return report


def render_markdown(report: dict, top: int = 25) -> str:
    def escape(value):
        return str(value).replace("&", "&amp;").replace("<", "&lt;").replace(
            "|", "&#124;").replace("\r", " ").replace("\n", " ")
    summary = report["summary"]
    lines = ["# WinCE static corpus audit", "",
             f"Scanned: {summary['scanned']}; skipped: {summary['skipped']}; errors: {summary['errors']}.",
             f"UPX raw: {summary['upx_raw']}; successfully unpacked: {summary['upx_unpacked']}.", "",
             f"Unverified imports: {summary['unverified_imports']}; configuration errors: {summary['config_errors']}.", "",
             "## Evidence and limitations", ""]
    lines.extend("- " + note for note in report["limitations"])
    for group, rows in report["rankings"].items():
        if rows:
            lines.extend(["", "## " + group.replace("_", " "), "",
                          "| Candidate / blocker | PEs |", "| --- | ---: |"])
            lines.extend(f"| {escape(row['key'])} | {row['pe_count']} |" for row in rows[:top])
    diagnostics = list(report["warnings"])
    diagnostics.extend(f"{e['path']}: {e['error']}" for e in report["errors"])
    diagnostics.extend(f"{f['path']}: {w}" for f in report["files"] for w in f["warnings"])
    if diagnostics:
        lines.extend(["", "## Diagnostics", ""])
        lines.extend("- " + escape(message) for message in diagnostics)
    return "\n".join(lines) + "\n"


def write_reports(report, *, json_path=None, md_path=None, top=25):
    """Write complete JSON and top-N Markdown reports; propagate I/O errors."""
    destinations = [Path(p).resolve() for p in (json_path, md_path) if p]
    sources = [Path(item["path"]) for kind in ("files", "skipped", "errors") for item in report[kind]]
    if len(set(destinations)) != len(destinations):
        raise ValueError("report destinations must be distinct")
    for dest in destinations:
        for source in sources:
            if dest == source.resolve() or (dest.exists() and source.exists() and dest.samefile(source)):
                raise ValueError("report must not overwrite an input binary")
    if json_path:
        Path(json_path).write_text(json.dumps(report, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")
    if md_path:
        Path(md_path).write_text(render_markdown(report, top), encoding="utf-8")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Exit codes: 0 complete audit (blockers may exist); 1 file errors or unverified imports; "
               "2 configuration/report errors. Explicit relative configuration paths use the current directory.")
    parser.add_argument("paths", nargs="+", help="PE files or directories searched recursively for .exe/.dll")
    parser.add_argument("--shim-dir", help="built shim DLL directory (default: repository dist)")
    parser.add_argument("--status", help="API status JSON (default: repository compatibility/api_status.json)")
    parser.add_argument("--reference-dir", help="reference manifests (default: repository compatibility/reference_exports)")
    parser.add_argument("--no-unpack-upx", action="store_true", help="do not unpack temporary UPX copies")
    parser.add_argument("--json", dest="json_path", metavar="PATH", help="complete structured JSON report")
    parser.add_argument("--md", dest="md_path", metavar="PATH", help="top-N Markdown report")
    parser.add_argument("--top", type=int, default=25, metavar="N", help="ranking table limit (default: 25)")
    args = parser.parse_args(argv)
    if args.top < 1:
        parser.error("--top must be positive")
    inputs = {str(Path(p).resolve()) for p in expand_targets(args.paths)}
    outputs = [Path(p).resolve() for p in (args.json_path, args.md_path) if p]
    if len(set(outputs)) != len(outputs) or any(str(p) in inputs for p in outputs):
        parser.error("report destinations must be distinct and must not overwrite input binaries")
    report = audit_paths(args.paths, shim_dir=args.shim_dir, status=args.status,
                         reference_dir=args.reference_dir, no_unpack_upx=args.no_unpack_upx)
    try:
        write_reports(report, json_path=args.json_path, md_path=args.md_path, top=args.top)
    except (OSError, ValueError) as exc:
        print(f"error writing report: {exc}", file=sys.stderr)
        return 2
    s = report["summary"]
    print(f"WinCE PEs: {s['scanned']}; skipped: {s['skipped']}; errors: {s['errors']}; "
          f"UPX raw: {s['upx_raw']}; unpacked: {s['upx_unpacked']}")
    print(f"Unverified imports: {s['unverified_imports']}; configuration errors: {s['config_errors']}")
    for group, rows in report["rankings"].items():
        if rows:
            print(group.replace("_", " ") + " (distinct PEs):")
            for row in rows[:args.top]:
                print(f"  {row['pe_count']:5d}  {row['key']}")
    warnings = len(report["warnings"]) + sum(len(f["warnings"]) for f in report["files"])
    print(f"Diagnostics: {warnings} warning(s). Strings and A32/literal hits are heuristic candidates.")
    for error in report["errors"]:
        print(f"error: {error['path']}: {error['error']}", file=sys.stderr)
    for error in report["config_errors"]:
        print(f"configuration error: {error}", file=sys.stderr)
    config_errors = set(report["config_errors"])
    for warning in report["warnings"]:
        if warning not in config_errors:
            print(f"warning: {warning}", file=sys.stderr)
    return 2 if report["config_errors"] else 1 if report["errors"] or s["unverified_imports"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
