#!/usr/bin/env python3
"""Extract WinCE reference export metadata from PE DLLs, .def files, and CeGCC .a import libs.

Generates canonical JSON reference manifests under compatibility/reference_exports/
without storing any copyrighted WinCE binaries in the repository.

Usage:
    python3 scripts/extract_ce_exports.py \
        --dll COREDLL.dll \
        --source mingw-w64-v5.x-libce=def:/path/to/coredll.def \
        --source cegcc-ce5=ar:/opt/cegcc/arm-mingw32ce/lib/libcoredll.a \
        --source cegcc-ce6=ar:/opt/cegcc/arm-mingw32ce/lib/libcoredll6.a \
        --out compatibility/reference_exports/COREDLL.dll.json
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass, field
import hashlib
import json
import os
import re
import struct
import sys
from typing import Any


DEF_LINE_RE = re.compile(r"^(\S+)\s*(?:=\s*(\S+))?\s*(@\d+)?(.*)$")


@dataclass
class RawExport:
    raw_name: str | None
    canonical_name: str | None
    ordinal: int | None
    noname: bool
    is_data: bool
    ordinal_kind: str  # "FIXED", "ROM", "NONE"
    source_id: str


@dataclass
class MergedExport:
    name: str | None
    raw_name: str | None
    ordinal: int | None
    ordinal_kind: str  # "FIXED", "ROM", "NONE"
    noname: bool
    is_data: bool
    sources: list[str] = field(default_factory=list)
    alt_ordinals: dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "name": self.name,
            "ordinal": self.ordinal,
            "ordinal_kind": self.ordinal_kind,
            "noname": self.noname,
            "sources": self.sources,
        }
        if self.raw_name and self.raw_name != self.name:
            d["raw_name"] = self.raw_name
        if self.is_data:
            d["kind"] = "DATA"
        if self.alt_ordinals:
            d["alt_ordinals"] = self.alt_ordinals
        return d


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def simple_demangle_cpp(sym: str) -> str:
    """Demangle simple MSVC C++ function exports (?FuncName@@...) to FuncName.

    Leaves operators/ctors/dtors/vtables (??...) and scoped methods (?A@B@@...) intact.
    """
    if sym.startswith("?") and not sym.startswith("??") and "@@" in sym:
        core = sym[1 : sym.index("@@")]
        if core and "@" not in core and not core.startswith("?"):
            return core
    return sym


def parse_def_source(path: str, source_id: str, preserve_mangled: bool = False) -> list[RawExport]:
    out: list[RawExport] = []
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        in_exports = False
        for raw_line in f:
            line = raw_line.split(";", 1)[0].strip()
            if not line:
                continue
            upper = line.upper()
            if upper.startswith("EXPORTS"):
                in_exports = True
                continue
            if upper.startswith(("LIBRARY", "NAME", "SECTIONS", "VERSION", "HEAPSIZE", "STACKSIZE")):
                continue
            if not in_exports:
                continue
            m = DEF_LINE_RE.match(line)
            if not m:
                continue
            exp_name, _target, ord_tok, rest = m.groups()
            rest_tokens = {t.upper() for t in (rest.split() if rest else [])}
            ordinal = int(ord_tok[1:]) if ord_tok else None
            noname = "NONAME" in rest_tokens
            is_data = "DATA" in rest_tokens
            if preserve_mangled:
                canonical = exp_name
            else:
                canonical = simple_demangle_cpp(exp_name)
            out.append(
                RawExport(
                    raw_name=exp_name,
                    canonical_name=canonical,
                    ordinal=ordinal,
                    noname=noname,
                    is_data=is_data,
                    ordinal_kind="FIXED" if ordinal is not None else "NONE",
                    source_id=source_id,
                )
            )
    return out


def parse_pe_source(path: str, source_id: str) -> list[RawExport]:
    with open(path, "rb") as f:
        data = f.read()

    if len(data) < 0x40 or data[:2] != b"MZ":
        raise ValueError(f"{path}: not a valid PE file")
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    if pe + 24 > len(data) or data[pe : pe + 4] != b"PE\x00\x00":
        raise ValueError(f"{path}: invalid PE signature")

    _mach, nsec = struct.unpack_from("<HH", data, pe + 4)
    opt_sz = struct.unpack_from("<H", data, pe + 20)[0]
    opt = pe + 24
    magic = struct.unpack_from("<H", data, opt)[0]
    if magic not in (0x10B, 0x20B):
        raise ValueError(f"{path}: unsupported PE magic 0x{magic:X}")

    dd_off = opt + (96 if magic == 0x10B else 112)
    exp_rva, exp_sz = struct.unpack_from("<II", data, dd_off)
    if exp_rva == 0 or exp_sz < 40:
        return []

    secs: list[tuple[int, int, int, int]] = []
    sec_off = opt + opt_sz
    for i in range(nsec):
        so = sec_off + i * 40
        vsz, va, rsz, rptr = struct.unpack_from("<IIII", data, so + 8)
        secs.append((va, max(vsz, rsz), rptr, rsz))

    def rva_to_off(rva: int) -> int | None:
        for va, span, rptr, rsz in secs:
            if va <= rva < va + span:
                delta = rva - va
                return (rptr + delta) if delta < rsz else None
        return None

    eo = rva_to_off(exp_rva)
    if eo is None or eo + 40 > len(data):
        raise ValueError(f"{path}: export directory out of range")

    base, nfuncs, nnames, a_funcs, a_names, a_ords = struct.unpack_from("<IIIIII", data, eo + 16)
    fo = rva_to_off(a_funcs)
    no = rva_to_off(a_names)
    oo = rva_to_off(a_ords)
    if fo is None:
        return []

    ord_to_name: dict[int, str] = {}
    if no is not None and oo is not None:
        for i in range(nnames):
            nrva = struct.unpack_from("<I", data, no + i * 4)[0]
            oidx = struct.unpack_from("<H", data, oo + i * 2)[0]
            noff = rva_to_off(nrva)
            if noff is None:
                continue
            end = data.find(b"\x00", noff)
            if end < 0:
                continue
            nm = data[noff:end].decode("latin-1", errors="replace")
            ord_to_name[base + oidx] = nm

    out: list[RawExport] = []
    for i in range(nfuncs):
        frva = struct.unpack_from("<I", data, fo + i * 4)[0]
        if frva == 0:
            continue
        ord_num = base + i
        nm = ord_to_name.get(ord_num)
        out.append(
            RawExport(
                raw_name=nm,
                canonical_name=nm,
                ordinal=ord_num,
                noname=(nm is None),
                is_data=False,
                ordinal_kind="ROM",
                source_id=source_id,
            )
        )
    return out


def parse_ar_source(path: str, source_id: str, preserve_mangled: bool = False) -> list[RawExport]:
    """Parse GNU dlltool COFF import library (.a) or short-import .lib archive."""
    out: list[RawExport] = []
    seen: set[tuple[str | None, int | None]] = set()
    with open(path, "rb") as f:
        if f.read(8) != b"!<arch>\n":
            raise ValueError(f"{path}: not an ar archive")
        while True:
            hdr = f.read(60)
            if len(hdr) < 60:
                break
            mname = hdr[:16].decode("latin-1", errors="replace").strip()
            size = int(hdr[48:58].strip())
            data = f.read(size)
            if size % 2 == 1:
                f.read(1)
            if mname in ("/", "//") or len(data) < 20:
                continue

            # MSVC / llvm-dlltool short import header
            sig1, sig2 = struct.unpack_from("<HH", data, 0)
            if sig1 == 0 and sig2 == 0xFFFF:
                _ver, _mach, _ts, _sz, hint_ord, typ = struct.unpack_from("<HHIIHH", data, 4)
                name_type = (typ >> 2) & 0x7
                rest = data[20:]
                sym = rest.split(b"\x00", 1)[0].decode("latin-1", errors="replace")
                ord_val = hint_ord if name_type == 0 else None
                canonical = sym if preserve_mangled else simple_demangle_cpp(sym)
                key = (canonical, ord_val)
                if key not in seen:
                    seen.add(key)
                    out.append(
                        RawExport(
                            raw_name=sym,
                            canonical_name=canonical,
                            ordinal=ord_val,
                            noname=(ord_val is not None),
                            is_data=((typ & 0x3) == 1),
                            ordinal_kind="FIXED" if ord_val is not None else "NONE",
                            source_id=source_id,
                        )
                    )
                continue

            # GNU dlltool COFF object member
            mach, nsec, _ts, ptr_sym, nsym, opt_sz, _chars = struct.unpack_from("<HHIIIHH", data, 0)
            if mach not in (0x01C0, 0x01C2, 0x01C4, 0x014C):
                continue
            sec_off = 20 + opt_sz
            secs: dict[str, bytes] = {}
            for i in range(nsec):
                so = sec_off + i * 40
                if so + 40 > len(data):
                    break
                sname = data[so : so + 8].rstrip(b"\x00").decode("latin-1", errors="replace")
                _vsz, _va, rsz, rptr = struct.unpack_from("<IIII", data, so + 8)
                secs[sname] = data[rptr : rptr + rsz]

            if ".idata$5" not in secs:
                continue

            str_off = ptr_sym + nsym * 18

            def get_sym_name(raw8: bytes) -> str:
                if raw8[:4] == b"\x00\x00\x00\x00":
                    off = struct.unpack_from("<I", raw8, 4)[0]
                    end = data.find(b"\x00", str_off + off)
                    if end < 0:
                        return ""
                    return data[str_off + off : end].decode("latin-1", errors="replace")
                return raw8.rstrip(b"\x00").decode("latin-1", errors="replace")

            imp_sym = None
            idx = 0
            while idx < nsym:
                so = ptr_sym + idx * 18
                if so + 18 > len(data):
                    break
                nm = get_sym_name(data[so : so + 8])
                secnum, _typ, _sc, naux = struct.unpack_from("<hHBB", data, so + 12)
                if nm.startswith("__imp_") and secnum > 0:
                    imp_sym = nm[6:]
                idx += 1 + naux

            if not imp_sym:
                continue

            ord_val = None
            if len(secs[".idata$5"]) >= 4:
                val = struct.unpack_from("<I", secs[".idata$5"], 0)[0]
                if val & 0x80000000:
                    ord_val = val & 0xFFFF

            exp_name = imp_sym
            if ".idata$6" in secs and len(secs[".idata$6"]) > 2:
                raw_nm = secs[".idata$6"][2:].split(b"\x00", 1)[0].decode("latin-1", errors="replace")
                if raw_nm:
                    exp_name = raw_nm

            canonical = exp_name if preserve_mangled else simple_demangle_cpp(exp_name)
            key = (canonical, ord_val)
            if key not in seen:
                seen.add(key)
                out.append(
                    RawExport(
                        raw_name=exp_name,
                        canonical_name=canonical,
                        ordinal=ord_val,
                        noname=(ord_val is not None),
                        is_data=False,
                        ordinal_kind="FIXED" if ord_val is not None else "NONE",
                        source_id=source_id,
                    )
                )
    return out


def merge_exports(raw_batches: list[list[RawExport]]) -> list[MergedExport]:
    """Merge multiple reference export sources without ordinal collisions."""
    merged: list[MergedExport] = []
    by_ordinal: dict[int, MergedExport] = {}
    by_name: dict[str, MergedExport] = {}
    by_raw_name: dict[str, MergedExport] = {}

    def register(entry: MergedExport) -> None:
        merged.append(entry)
        if entry.ordinal is not None:
            by_ordinal[entry.ordinal] = entry
        if entry.name:
            by_name[entry.name] = entry
        if entry.raw_name:
            by_raw_name[entry.raw_name] = entry

    def add_source(entry: MergedExport, src_id: str) -> None:
        if src_id not in entry.sources:
            entry.sources.append(src_id)

    for batch in raw_batches:
        for item in batch:
            existing: MergedExport | None = None
            # 1. Prefer matching by canonical name / raw_name first when present
            if item.canonical_name and item.canonical_name in by_name:
                existing = by_name[item.canonical_name]
            elif item.raw_name and item.raw_name in by_raw_name:
                existing = by_raw_name[item.raw_name]
            elif item.raw_name and item.raw_name in by_name:
                existing = by_name[item.raw_name]
            elif item.ordinal is not None and item.ordinal in by_ordinal:
                # Match ordinal-only PE exports (NONAME) to existing FIXED ordinal entries
                cand = by_ordinal[item.ordinal]
                if item.canonical_name is None or cand.name is None or cand.name == item.canonical_name:
                    existing = cand

            if existing is not None:
                add_source(existing, item.source_id)
                if existing.name is None and item.canonical_name:
                    existing.name = item.canonical_name
                    by_name[item.canonical_name] = existing
                if existing.raw_name is None and item.raw_name:
                    existing.raw_name = item.raw_name
                    by_raw_name[item.raw_name] = existing
                if item.is_data:
                    existing.is_data = True
                if not item.noname:
                    existing.noname = False
                if item.ordinal is not None:
                    if existing.ordinal is None:
                        if item.ordinal not in by_ordinal:
                            existing.ordinal = item.ordinal
                            existing.ordinal_kind = item.ordinal_kind
                            by_ordinal[item.ordinal] = existing
                        else:
                            # Ordinal slot already claimed (e.g. CE6 ROM auto-ordinal vs WM fixed ordinal)
                            existing.alt_ordinals[item.source_id] = item.ordinal
                    elif existing.ordinal != item.ordinal:
                        if item.ordinal_kind == "FIXED" and existing.ordinal_kind != "FIXED" and item.ordinal not in by_ordinal:
                            old_ord = existing.ordinal
                            del by_ordinal[old_ord]
                            existing.alt_ordinals["previous"] = old_ord
                            existing.ordinal = item.ordinal
                            existing.ordinal_kind = "FIXED"
                            by_ordinal[item.ordinal] = existing
                        else:
                            existing.alt_ordinals[item.source_id] = item.ordinal
                continue

            # New export entry
            assigned_ord = item.ordinal
            assigned_kind = item.ordinal_kind
            alt_ords: dict[str, int] = {}
            if assigned_ord is not None and assigned_ord in by_ordinal:
                # Do not collide with an already claimed ordinal
                alt_ords[item.source_id] = assigned_ord
                assigned_ord = None
                assigned_kind = "NONE"

            entry = MergedExport(
                name=item.canonical_name,
                raw_name=item.raw_name,
                ordinal=assigned_ord,
                ordinal_kind=assigned_kind,
                noname=item.noname,
                is_data=item.is_data,
                sources=[item.source_id],
                alt_ordinals=alt_ords,
            )
            register(entry)

    merged.sort(key=lambda e: (0 if e.ordinal is not None else 1, e.ordinal or 0, (e.name or "").lower()))
    return merged


def parse_source_arg(spec: str) -> tuple[str, str, str]:
    # Format: <id>=<kind>:<path>
    if "=" not in spec:
        raise ValueError(f"invalid --source {spec!r}, expected <id>=<def|pe|ar>:<path>")
    src_id, rest = spec.split("=", 1)
    if ":" not in rest:
        raise ValueError(f"invalid --source {spec!r}, expected <id>=<def|pe|ar>:<path>")
    kind, path = rest.split(":", 1)
    kind = kind.lower()
    if kind not in ("def", "pe", "ar"):
        raise ValueError(f"unsupported source kind {kind!r} (expected def, pe, or ar)")
    return src_id.strip(), kind, path.strip()


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Extract WinCE reference export metadata from PE DLLs, .def files, and .a libs."
    )
    parser.add_argument("--dll", required=True, help="Canonical WinCE DLL name (e.g. COREDLL.dll)")
    parser.add_argument(
        "--source",
        action="append",
        required=True,
        help="Input source in <id>=<def|pe|ar>:<path> format (repeatable; earlier sources take ordinal priority)",
    )
    parser.add_argument(
        "--origin",
        action="append",
        default=[],
        help="Optional provenance string <id>=<description/URL> (repeatable)",
    )
    parser.add_argument(
        "--preserve-mangled",
        action="store_true",
        help="Keep C++ mangled names as canonical names (e.g. for gx.dll)",
    )
    parser.add_argument("--out", required=True, help="Output JSON manifest path")
    args = parser.parse_args()

    origins: dict[str, str] = {}
    for item in args.origin:
        if "=" in item:
            k, v = item.split("=", 1)
            origins[k.strip()] = v.strip()

    source_metas: list[dict[str, Any]] = []
    batches: list[list[RawExport]] = []
    for raw_spec in args.source:
        src_id, kind, path = parse_source_arg(raw_spec)
        if not os.path.isfile(path):
            print(f"error: source file not found: {path}", file=sys.stderr)
            return 2
        if kind == "def":
            batch = parse_def_source(path, src_id, preserve_mangled=args.preserve_mangled)
        elif kind == "pe":
            batch = parse_pe_source(path, src_id)
        else:
            batch = parse_ar_source(path, src_id, preserve_mangled=args.preserve_mangled)
        batches.append(batch)
        meta: dict[str, Any] = {
            "id": src_id,
            "kind": kind,
            "filename": os.path.basename(path),
            "sha256": sha256_file(path),
            "entry_count": len(batch),
        }
        if src_id in origins:
            meta["origin"] = origins[src_id]
        source_metas.append(meta)

    merged = merge_exports(batches)
    doc = {
        "schema_version": 1,
        "wince_dll": args.dll,
        "sources": source_metas,
        "exports": [e.to_dict() for e in merged],
    }

    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(doc, f, indent=2, ensure_ascii=False)
        f.write("\n")

    fixed_cnt = sum(1 for e in merged if e.ordinal_kind == "FIXED")
    rom_cnt = sum(1 for e in merged if e.ordinal_kind == "ROM")
    print(
        f"Wrote {args.out}: dll={args.dll} total={len(merged)} "
        f"fixed_ord={fixed_cnt} rom_ord={rom_cnt} sources={len(source_metas)}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
