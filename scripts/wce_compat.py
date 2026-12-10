#!/usr/bin/env python3
"""Shared stdlib-only module for WCECL .def parsing, api_status.json validation, and PE EAT/veneer inspection."""

from __future__ import annotations

from dataclasses import dataclass
import json
import os
import re
import struct
from typing import Any


@dataclass(frozen=True)
class ShimSpec:
    wince_dll: str
    shim_dll: str
    def_file: str
    src_dir: str


SHIM_SPECS: tuple[ShimSpec, ...] = (
    ShimSpec("COREDLL.dll", "COREDLL.dll", "wcecl/COREDLL/Exports.def", "wcecl/COREDLL"),
    ShimSpec("aygshell.dll", "aygshell.dll", "wcecl/AYGSHELL/Exports.def", "wcecl/AYGSHELL"),
    ShimSpec("commctrl.dll", "commctrl.dll", "wcecl/COMMCTRL/Exports.def", "wcecl/COMMCTRL"),
    ShimSpec("commdlg.dll", "commdlg.dll", "wcecl/COMMDLG/Exports.def", "wcecl/COMMDLG"),
    ShimSpec("doclist.dll", "doclist.dll", "wcecl/DOCLIST/Exports.def", "wcecl/DOCLIST"),
    ShimSpec("gx.dll", "gx.dll", "wcecl/GX/Exports.def", "wcecl/GX"),
    ShimSpec("shcore.dll", "wceshc.dll", "wcecl/SHCORE/Exports.def", "wcecl/SHCORE"),
    ShimSpec("ws2.dll", "ws2.dll", "wcecl/WS2/ws2_Exports.def", "wcecl/WS2"),
    ShimSpec("winsock.dll", "winsock.dll", "wcecl/WS2/winsock_Exports.def", "wcecl/WS2"),
    ShimSpec("toolhelp.dll", "toolhelp.dll", "wcecl/TOOLHELP/Exports.def", "wcecl/TOOLHELP"),
    ShimSpec("iphlpapi.dll", "wceiphlp.dll", "wcecl/IPHLPAPI/Exports.def", "wcecl/IPHLPAPI"),
    ShimSpec("wininet.dll", "wceinet.dll", "wcecl/WININET/Exports.def", "wcecl/WININET"),
    ShimSpec("ceshell.dll", "ceshell.dll", "wcecl/CESHELL/Exports.def", "wcecl/CESHELL"),
    ShimSpec("cellcore.dll", "cellcore.dll", "wcecl/CELLCORE/Exports.def", "wcecl/CELLCORE"),
    ShimSpec("shlwapi.dll", "wceshlw.dll", "wcecl/SHLWAPI/Exports.def", "wcecl/SHLWAPI"),
    ShimSpec("ole32.dll", "wce32.dll", "wcecl/OLE32/Exports.def", "wcecl/OLE32"),
    ShimSpec("oleaut32.dll", "wceoleau.dll", "wcecl/OLEAUT32/Exports.def", "wcecl/OLEAUT32"),
    ShimSpec("urlmon.dll", "wceurl.dll", "wcecl/URLMON/Exports.def", "wcecl/URLMON"),
)

SHIM_BY_WINCE_DLL: dict[str, ShimSpec] = {spec.wince_dll: spec for spec in SHIM_SPECS}
SHIM_BY_WINCE_LOWER: dict[str, ShimSpec] = {spec.wince_dll.lower(): spec for spec in SHIM_SPECS}
for _spec in SHIM_SPECS:
    SHIM_BY_WINCE_LOWER[os.path.splitext(_spec.wince_dll)[0].lower()] = _spec
    SHIM_BY_WINCE_LOWER[_spec.shim_dll.lower()] = _spec
    SHIM_BY_WINCE_LOWER[os.path.splitext(_spec.shim_dll)[0].lower()] = _spec

VALID_STATUSES = ("IMPLEMENTED", "PARTIAL", "STUB_SUCCESS", "STUB_FAILURE", "MISSING", "UNKNOWN")
VALID_DISPOSITIONS = ("ACTIVE", "DEFERRED", "OUT_OF_SCOPE", "INTERNAL")
VALID_DIFF_STATUSES = ("UNTESTED", "CE_MATCH", "CE_MISMATCH", "INTENTIONAL_DIFF")
ALLOWED_ENTRY_KEYS = frozenset({"status", "disposition", "issue", "note", "diff_status", "ce_version"})

# Armv7 A32 veneers emitted by scripts/gen_coredll_def.py:
# Direct 12-byte veneer (setjmp/longjmp/__rt_*):
#   ldr r12, [pc, #0]  -> 0xE59FC000
#   bx  r12            -> 0xE12FFF1C
#   .long target
# Aligning 20-byte veneer (enforces 8-byte SP alignment for ARMNT AAPCS):
#   ldr  r12, [pc, #8] -> 0xE59FC008
#   tst  sp, #4        -> 0xE31D0004
#   bxeq r12           -> 0x012FFF1C
#   b    __wce_a32_align_call (0xEAxxxxxx)
#   .long target
A32_VENEER_WORDS = (0xE59FC000, 0xE12FFF1C)
A32_ALIGN_VENEER_PREFIX = (0xE59FC008, 0xE31D0004, 0x012FFF1C)
A32_ALIGN_HELPER_PROLOGUES = (
    (0xE52DE004, 0xE12FFF3C),  # __wce_a32_align_call0: push {lr}; blx r12
    (0xE92D43F0, 0xE28D401C),  # __wce_a32_align_call:  push {r4-r9, lr}; add r4, sp, #28
)
A32_DIRECT_ONLY_REQUIRED = frozenset({"setjmp", "longjmp"})


def is_direct_a32_veneer(words: tuple[int, ...] | None) -> bool:
    return bool(words and len(words) >= 3 and words[:2] == A32_VENEER_WORDS and words[2] != 0)


def is_align_a32_veneer(words: tuple[int, ...] | None) -> bool:
    return bool(
        words
        and len(words) >= 5
        and words[:3] == A32_ALIGN_VENEER_PREFIX
        and (words[3] & 0xFF000000) == 0xEA000000
        and words[4] != 0
    )


def decode_a32_branch_target(branch_rva: int, word: int) -> int | None:
    if (word & 0xFF000000) != 0xEA000000:
        return None
    imm24 = word & 0x00FFFFFF
    if imm24 & 0x00800000:
        imm24 -= 0x01000000
    return (branch_rva + 8 + (imm24 << 2)) & 0xFFFFFFFF


def is_valid_a32_veneer(words: tuple[int, ...] | None) -> bool:
    return is_direct_a32_veneer(words) or is_align_a32_veneer(words)

DEF_LINE_RE = re.compile(r"^(\S+)\s*(?:=\s*(\S+))?\s*(@\d+)?(.*)$")


@dataclass(frozen=True)
class DefExport:
    name: str
    symbol: str
    ordinal: int | None
    ordinal_mode: str
    kind: str
    noname: bool
    line_no: int


@dataclass(frozen=True)
class ResolvedApi:
    key: str
    spec: ShimSpec
    name: str | None
    symbol: str | None
    ordinal: int | None
    ordinal_mode: str
    kind: str
    status: str
    disposition: str
    issue: int | None
    note: str | None
    impl_kind: str = "ADAPTED"
    diff_status: str = "UNTESTED"
    ce_version: str | None = None


@dataclass(frozen=True)
class PeExportEntry:
    ordinal: int
    name: str | None
    rva: int
    is_forwarder: bool
    first_words: tuple[int, ...] | None
    align_target_valid: bool | None = None


def make_api_key(wince_dll: str, name: str | None, ordinal: int | None) -> str:
    if name:
        return f"{wince_dll}!{name}"
    if ordinal is not None:
        return f"{wince_dll}!@{ordinal}"
    raise ValueError("API entry requires at least name or ordinal")


def parse_api_key(key: str) -> tuple[str, str] | None:
    if not isinstance(key, str) or "!" not in key:
        return None
    dll, sym = key.split("!", 1)
    if dll not in SHIM_BY_WINCE_DLL:
        return None
    if not sym or any(ch.isspace() for ch in sym):
        return None
    return dll, sym


def parse_def_file(path: str) -> list[DefExport]:
    """Parse a .def file using the same line grammar as scripts/gen_coredll_def.py."""
    exports: list[DefExport] = []
    with open(path, "r", encoding="utf-8") as f:
        for line_no, raw_line in enumerate(f, start=1):
            before_comment = raw_line.split(";", 1)[0]
            stripped = before_comment.strip()
            if not stripped or stripped.startswith(("LIBRARY", "EXPORTS")):
                continue
            m = DEF_LINE_RE.match(stripped)
            if not m:
                raise ValueError(f"{path}:{line_no}: unparseable EXPORTS line: {stripped!r}")
            exp_name, target, ord_tok, rest = m.groups()
            rest_tokens = rest.split() if rest and rest.strip() else []
            kind = "DATA" if "DATA" in rest_tokens else "FUNCTION"
            noname = "NONAME" in rest_tokens
            ordinal = int(ord_tok[1:]) if ord_tok else None
            ordinal_mode = "FIXED" if ordinal is not None else "AUTO"
            symbol = target if target else exp_name
            exports.append(
                DefExport(
                    name=exp_name,
                    symbol=symbol,
                    ordinal=ordinal,
                    ordinal_mode=ordinal_mode,
                    kind=kind,
                    noname=noname,
                    line_no=line_no,
                )
            )
    return exports


def _make_no_dup_pairs_hook(dup_errors: list[str]):
    def _hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        obj: dict[str, Any] = {}
        for k, v in pairs:
            if k in obj:
                dup_errors.append(f"duplicate JSON key: {k!r}")
            obj[k] = v
        return obj

    return _hook


def load_status_file(path: str) -> tuple[dict[str, dict[str, Any]], list[str]]:
    """Load and validate compatibility/api_status.json without external schema packages."""
    errors: list[str] = []
    if not os.path.isfile(path):
        return {}, [f"status file not found: {path}"]

    dup_errors: list[str] = []
    try:
        with open(path, "r", encoding="utf-8") as f:
            raw_text = f.read()
        root = json.loads(raw_text, object_pairs_hook=_make_no_dup_pairs_hook(dup_errors))
    except (OSError, json.JSONDecodeError) as exc:
        return {}, [f"failed parsing {path}: {exc}"]

    errors.extend(dup_errors)
    if not isinstance(root, dict):
        return {}, errors + [f"{path}: root JSON value must be an object"]

    expected_top = {"schema_version", "apis"}
    if set(root.keys()) != expected_top:
        missing = sorted(expected_top - set(root.keys()))
        extra = sorted(set(root.keys()) - expected_top)
        if missing:
            errors.append(f"{path}: missing top-level keys {missing}")
        if extra:
            errors.append(f"{path}: unexpected top-level keys {extra}")
        return {}, errors

    if root["schema_version"] != 1 or isinstance(root["schema_version"], bool):
        errors.append(f"{path}: schema_version must be integer 1")

    apis = root["apis"]
    if not isinstance(apis, dict):
        return {}, errors + [f"{path}: 'apis' must be an object"]

    validated: dict[str, dict[str, Any]] = {}
    for key, entry in apis.items():
        if parse_api_key(key) is None:
            errors.append(f"{path}: invalid API key {key!r} (expected canonical '<WinCE.dll>!<Export>')")
            continue
        if not isinstance(entry, dict):
            errors.append(f"{path} ({key}): entry must be an object")
            continue

        extra_keys = sorted(set(entry.keys()) - ALLOWED_ENTRY_KEYS)
        if extra_keys:
            errors.append(f"{path} ({key}): disallowed keys {extra_keys}")
        if "status" not in entry:
            errors.append(f"{path} ({key}): missing required 'status'")
            continue

        status = entry["status"]
        if status not in VALID_STATUSES:
            errors.append(f"{path} ({key}): invalid status {status!r}")

        disp = entry.get("disposition", "ACTIVE")
        if disp not in VALID_DISPOSITIONS:
            errors.append(f"{path} ({key}): invalid disposition {disp!r}")

        issue = entry.get("issue")
        if issue is not None and (not isinstance(issue, int) or isinstance(issue, bool) or issue < 1):
            errors.append(f"{path} ({key}): 'issue' must be a positive integer")

        note = entry.get("note")
        if note is not None and (not isinstance(note, str) or not note.strip()):
            errors.append(f"{path} ({key}): 'note' must be a non-empty string")

        diff_status = entry.get("diff_status")
        if diff_status is not None and diff_status not in VALID_DIFF_STATUSES:
            errors.append(f"{path} ({key}): invalid diff_status {diff_status!r}")

        ce_version = entry.get("ce_version")
        if ce_version is not None and (not isinstance(ce_version, str) or not ce_version.strip()):
            errors.append(f"{path} ({key}): 'ce_version' must be a non-empty string")

        if status in ("STUB_SUCCESS", "STUB_FAILURE") and not (isinstance(note, str) and note.strip()):
            errors.append(f"{path} ({key}): {status} requires a non-empty 'note'")
        if disp == "DEFERRED" and not (isinstance(issue, int) and not isinstance(issue, bool) and issue >= 1):
            errors.append(f"{path} ({key}): disposition=DEFERRED requires 'issue'")
        if disp == "INTERNAL" and status == "MISSING":
            errors.append(f"{path} ({key}): disposition=INTERNAL cannot have status=MISSING")

        validated[key] = dict(entry)

    return validated, errors


def load_catalog(
    repo_root: str,
    status_path: str | None = None,
) -> tuple[dict[str, list[ResolvedApi]], list[str]]:
    """Combine all 8 .def files with compatibility/api_status.json overrides."""
    resolved_status_path = status_path or os.path.join(repo_root, "compatibility", "api_status.json")
    overrides, errors = load_status_file(resolved_status_path)
    matched_keys: set[str] = set()
    catalog: dict[str, list[ResolvedApi]] = {spec.wince_dll: [] for spec in SHIM_SPECS}

    for spec in SHIM_SPECS:
        def_path = os.path.join(repo_root, spec.def_file)
        if not os.path.isfile(def_path):
            errors.append(f"missing .def file: {spec.def_file}")
            continue
        def_exports = parse_def_file(def_path)
        seen_names: set[str] = set()
        seen_ords: set[int] = set()

        for de in def_exports:
            if de.name in seen_names:
                errors.append(f"{spec.def_file}:{de.line_no}: duplicate export name {de.name!r}")
            seen_names.add(de.name)
            if de.ordinal is not None:
                if de.ordinal in seen_ords:
                    errors.append(f"{spec.def_file}:{de.line_no}: duplicate fixed ordinal @{de.ordinal}")
                seen_ords.add(de.ordinal)

            key = make_api_key(spec.wince_dll, de.name, de.ordinal)
            ov = overrides.get(key)
            if ov is not None:
                matched_keys.add(key)
                status = ov.get("status", "UNKNOWN")
                if status == "MISSING":
                    errors.append(f"{key}: exported by {spec.def_file} but marked status=MISSING")
                disposition = ov.get("disposition", "ACTIVE")
                issue = ov.get("issue")
                note = ov.get("note")
                diff_status = ov.get("diff_status", "UNTESTED")
                ce_version = ov.get("ce_version")
            else:
                status = "UNKNOWN"
                disposition = "ACTIVE"
                issue = None
                note = None
                diff_status = "UNTESTED"
                ce_version = None

            impl_kind = "FORWARDED" if de.symbol == de.name else "ADAPTED"
            catalog[spec.wince_dll].append(
                ResolvedApi(
                    key=key,
                    spec=spec,
                    name=de.name,
                    symbol=de.symbol,
                    ordinal=de.ordinal,
                    ordinal_mode=de.ordinal_mode,
                    kind=de.kind,
                    status=status,
                    disposition=disposition,
                    issue=issue,
                    note=note,
                    impl_kind=impl_kind,
                    diff_status=diff_status,
                    ce_version=ce_version,
                )
            )

    for key, ov in overrides.items():
        if key in matched_keys:
            continue
        parsed = parse_api_key(key)
        if parsed is None:
            continue
        dll, sym = parsed
        spec = SHIM_BY_WINCE_DLL[dll]
        if ov.get("status") != "MISSING":
            errors.append(f"{key}: status entry not found in {spec.def_file} (expected status=MISSING if absent)")
            continue
        ordinal = int(sym[1:]) if sym.startswith("@") and sym[1:].isdigit() else None
        name = None if ordinal is not None else sym
        catalog[dll].append(
            ResolvedApi(
                key=key,
                spec=spec,
                name=name,
                symbol=None,
                ordinal=ordinal,
                ordinal_mode="FIXED" if ordinal is not None else "AUTO",
                kind="FUNCTION",
                status="MISSING",
                disposition=ov.get("disposition", "ACTIVE"),
                issue=ov.get("issue"),
                note=ov.get("note"),
                impl_kind="MISSING",
                diff_status=ov.get("diff_status", "UNTESTED"),
                ce_version=ov.get("ce_version"),
            )
        )

    return catalog, errors


def build_lookup_index(
    catalog: dict[str, list[ResolvedApi]],
) -> dict[str, tuple[dict[str, ResolvedApi], dict[int, ResolvedApi]]]:
    """Index resolved APIs by wince_dll -> (by_name, by_fixed_ordinal)."""
    index: dict[str, tuple[dict[str, ResolvedApi], dict[int, ResolvedApi]]] = {}
    for wince_dll, entries in catalog.items():
        by_name: dict[str, ResolvedApi] = {}
        by_ord: dict[int, ResolvedApi] = {}
        for entry in entries:
            if entry.disposition == "INTERNAL" or entry.status == "MISSING":
                continue
            if entry.name:
                by_name[entry.name] = entry
            if entry.ordinal_mode == "FIXED" and entry.ordinal is not None:
                by_ord[entry.ordinal] = entry
        index[wince_dll] = (by_name, by_ord)
    return index


def read_pe_exports_and_veneers(dll_path: str) -> tuple[dict[str, PeExportEntry], dict[int, PeExportEntry]]:
    """Read EAT entries and inspect 12-byte A32 veneer words from a built ARMNT DLL."""
    with open(dll_path, "rb") as f:
        data = f.read()

    if len(data) < 0x40 or data[:2] != b"MZ":
        raise ValueError(f"{dll_path}: not a valid PE file")
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if e_lfanew + 24 > len(data) or data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        raise ValueError(f"{dll_path}: invalid PE signature")

    num_secs = struct.unpack_from("<H", data, e_lfanew + 6)[0]
    opt_sz = struct.unpack_from("<H", data, e_lfanew + 20)[0]
    opt = e_lfanew + 24
    magic = struct.unpack_from("<H", data, opt)[0]
    if magic != 0x10B:
        raise ValueError(f"{dll_path}: expected PE32 optional header, got 0x{magic:x}")

    exp_rva, exp_sz = struct.unpack_from("<II", data, opt + 96)
    sec_off = opt + opt_sz
    sections: list[tuple[int, int, int, int]] = []
    for i in range(num_secs):
        vs, va, rs, rp = struct.unpack_from("<IIII", data, sec_off + i * 40 + 8)
        sections.append((va, vs, rp, rs))

    def rva_to_off(rva: int) -> int | None:
        for va, vs, rp, rs in sections:
            span = vs if vs > rs else rs
            if va <= rva < va + span:
                delta = rva - va
                return (rp + delta) if delta < rs else None
        return None

    def read_cstr(rva: int) -> str:
        off = rva_to_off(rva)
        if off is None:
            return ""
        end = data.find(b"\x00", off)
        return "" if end < 0 else data[off:end].decode("ascii", errors="replace")

    if not exp_rva or not exp_sz:
        return {}, {}

    exp_off = rva_to_off(exp_rva)
    if exp_off is None:
        raise ValueError(f"{dll_path}: export directory RVA out of range")

    (
        _chars,
        _td,
        _maj,
        _min,
        _name_rva,
        base_ord,
        num_funcs,
        num_names,
        addr_funcs_rva,
        addr_names_rva,
        addr_ords_rva,
    ) = struct.unpack_from("<IIHHIIIIIII", data, exp_off)

    funcs_off = rva_to_off(addr_funcs_rva)
    names_off = rva_to_off(addr_names_rva) if num_names else None
    ords_off = rva_to_off(addr_ords_rva) if num_names else None
    if funcs_off is None:
        raise ValueError(f"{dll_path}: AddressOfFunctions RVA out of range")

    index_to_name: dict[int, str] = {}
    if names_off is not None and ords_off is not None:
        for i in range(num_names):
            nrva = struct.unpack_from("<I", data, names_off + i * 4)[0]
            oidx = struct.unpack_from("<H", data, ords_off + i * 2)[0]
            index_to_name[oidx] = read_cstr(nrva)

    by_name: dict[str, PeExportEntry] = {}
    by_ordinal: dict[int, PeExportEntry] = {}
    for idx in range(num_funcs):
        rva = struct.unpack_from("<I", data, funcs_off + idx * 4)[0]
        if rva == 0:
            continue
        ordinal = base_ord + idx
        is_fwd = exp_rva <= rva < exp_rva + exp_sz
        words: tuple[int, ...] | None = None
        align_target_valid: bool | None = None
        if not is_fwd:
            code_off = rva_to_off(rva & ~1)
            if code_off is not None:
                if code_off + 20 <= len(data):
                    words = struct.unpack_from("<IIIII", data, code_off)
                elif code_off + 12 <= len(data):
                    words = struct.unpack_from("<III", data, code_off)
            if words is not None and is_align_a32_veneer(words):
                target_rva = decode_a32_branch_target((rva & ~1) + 12, words[3])
                target_off = rva_to_off(target_rva) if target_rva is not None else None
                if target_off is not None and target_off + 8 <= len(data):
                    helper_head = struct.unpack_from("<II", data, target_off)
                    align_target_valid = (helper_head in A32_ALIGN_HELPER_PROLOGUES)
                else:
                    align_target_valid = False
        name = index_to_name.get(idx)
        entry = PeExportEntry(
            ordinal=ordinal,
            name=name,
            rva=rva,
            is_forwarder=is_fwd,
            first_words=words,
            align_target_valid=align_target_valid,
        )
        by_ordinal[ordinal] = entry
        if name is not None:
            by_name[name] = entry

    return by_name, by_ordinal


@dataclass(frozen=True)
class ReferenceExport:
    name: str | None
    raw_name: str | None
    ordinal: int | None
    ordinal_kind: str  # "FIXED", "ROM", "NONE"
    noname: bool
    sources: tuple[str, ...]
    alt_ordinals: dict[str, int]


@dataclass(frozen=True)
class ReferenceManifest:
    wince_dll: str
    sources: tuple[dict[str, Any], ...]
    exports: tuple[ReferenceExport, ...]
    by_ordinal: dict[int, ReferenceExport]
    by_name: dict[str, ReferenceExport]


@dataclass
class ReferenceAuditResult:
    wince_dll: str
    ref_total: int
    matched: int
    missing_exports: list[ReferenceExport]
    missing_ordinals: list[tuple[ReferenceExport, ResolvedApi]]
    ordinal_mismatches: list[tuple[ReferenceExport, ResolvedApi]]
    alias_matches: list[tuple[ReferenceExport, ResolvedApi]]


def load_reference_manifests(
    repo_root: str,
    ref_dir: str | None = None,
) -> tuple[dict[str, ReferenceManifest], list[str]]:
    """Load WinCE reference export manifests from compatibility/reference_exports/*.json."""
    resolved_dir = ref_dir or os.path.join(repo_root, "compatibility", "reference_exports")
    if not os.path.isdir(resolved_dir):
        return {}, []

    manifests: dict[str, ReferenceManifest] = {}
    errors: list[str] = []
    for spec in SHIM_SPECS:
        path = os.path.join(resolved_dir, f"{spec.wince_dll}.json")
        if not os.path.isfile(path):
            continue
        try:
            with open(path, "r", encoding="utf-8") as f:
                doc = json.load(f)
        except (OSError, json.JSONDecodeError) as exc:
            errors.append(f"failed loading reference manifest {path}: {exc}")
            continue

        if not isinstance(doc, dict) or doc.get("schema_version") != 1:
            errors.append(f"{path}: invalid or unsupported schema_version")
            continue
        if doc.get("wince_dll") != spec.wince_dll:
            errors.append(f"{path}: wince_dll={doc.get('wince_dll')!r}, expected {spec.wince_dll!r}")
            continue

        raw_exports = doc.get("exports")
        if not isinstance(raw_exports, list):
            errors.append(f"{path}: 'exports' must be a list")
            continue

        exports: list[ReferenceExport] = []
        by_ord: dict[int, ReferenceExport] = {}
        by_name: dict[str, ReferenceExport] = {}
        for item in raw_exports:
            if not isinstance(item, dict):
                errors.append(f"{path}: export item must be an object")
                continue
            name = item.get("name")
            raw_name = item.get("raw_name") or name
            ordinal = item.get("ordinal")
            ord_kind = item.get("ordinal_kind", "NONE")
            noname = bool(item.get("noname", False))
            sources = tuple(item.get("sources") or ())
            alt_ords = dict(item.get("alt_ordinals") or {})
            rexp = ReferenceExport(
                name=name,
                raw_name=raw_name,
                ordinal=ordinal,
                ordinal_kind=ord_kind,
                noname=noname,
                sources=sources,
                alt_ordinals=alt_ords,
            )
            exports.append(rexp)
            if ordinal is not None:
                if ordinal in by_ord:
                    errors.append(f"{path}: duplicate reference ordinal @{ordinal}")
                by_ord[ordinal] = rexp
            if name:
                by_name[name] = rexp
            if raw_name and raw_name != name:
                by_name[raw_name] = rexp

        manifests[spec.wince_dll] = ReferenceManifest(
            wince_dll=spec.wince_dll,
            sources=tuple(doc.get("sources") or ()),
            exports=tuple(exports),
            by_ordinal=by_ord,
            by_name=by_name,
        )

    return manifests, errors


def audit_catalog_against_reference(
    entries: list[ResolvedApi],
    manifest: ReferenceManifest,
) -> ReferenceAuditResult:
    """Compare one shim's WCECL catalog against its WinCE reference export manifest."""
    by_name: dict[str, ResolvedApi] = {}
    by_ord: dict[int, ResolvedApi] = {}
    for entry in entries:
        if entry.disposition == "INTERNAL" or entry.status == "MISSING":
            continue
        if entry.name:
            by_name[entry.name] = entry
        if entry.ordinal_mode == "FIXED" and entry.ordinal is not None:
            by_ord[entry.ordinal] = entry

    matched = 0
    missing_exports: list[ReferenceExport] = []
    missing_ordinals: list[tuple[ReferenceExport, ResolvedApi]] = []
    ordinal_mismatches: list[tuple[ReferenceExport, ResolvedApi]] = []
    alias_matches: list[tuple[ReferenceExport, ResolvedApi]] = []

    for rexp in manifest.exports:
        found = None
        if rexp.name and rexp.name in by_name:
            found = by_name[rexp.name]
        elif rexp.raw_name and rexp.raw_name in by_name:
            found = by_name[rexp.raw_name]

        if found is not None:
            if rexp.ordinal is not None:
                if found.ordinal_mode != "FIXED" or found.ordinal is None:
                    missing_ordinals.append((rexp, found))
                elif found.ordinal == rexp.ordinal or found.ordinal in rexp.alt_ordinals.values():
                    matched += 1
                else:
                    ordinal_mismatches.append((rexp, found))
            else:
                matched += 1
            continue

        if rexp.ordinal is not None and rexp.ordinal in by_ord:
            matched += 1
            alias_matches.append((rexp, by_ord[rexp.ordinal]))
            continue

        missing_exports.append(rexp)

    return ReferenceAuditResult(
        wince_dll=manifest.wince_dll,
        ref_total=len(manifest.exports),
        matched=matched,
        missing_exports=missing_exports,
        missing_ordinals=missing_ordinals,
        ordinal_mismatches=ordinal_mismatches,
        alias_matches=alias_matches,
    )
