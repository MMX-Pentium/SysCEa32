#!/usr/bin/env python3
"""Unit tests for Phase 0 WinCE reference export extraction, audit, and import lookup."""

from __future__ import annotations

import json
import os
import struct
import sys
import tempfile
import unittest

REPO_ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
SCRIPTS_DIR = os.path.join(REPO_ROOT, "scripts")
if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)

import check_wce_imports  # noqa: E402
import extract_ce_exports  # noqa: E402
import wce_compat  # noqa: E402


def _build_synthetic_pe_with_eat(exports: list[tuple[int, str | None]]) -> bytes:
    """Build a minimal valid PE32 binary containing an Export Address Table."""
    # Layout:
    # 0x0000..0x0200: DOS + PE headers + 1 section header (.rdata @ RVA 0x1000, raw 0x200)
    # 0x0200..0x0600: .rdata containing IMAGE_EXPORT_DIRECTORY + tables + strings
    base_ord = min(o for o, _ in exports)
    max_ord = max(o for o, _ in exports)
    num_funcs = max_ord - base_ord + 1
    named = sorted((nm, o) for o, nm in exports if nm is not None)

    rva_base = 0x1000
    rdata = bytearray(0x400)
    # IMAGE_EXPORT_DIRECTORY at rdata[0:40]
    funcs_off = 0x40
    names_off = funcs_off + num_funcs * 4
    ords_off = names_off + len(named) * 4
    str_off = ords_off + len(named) * 2

    struct.pack_into(
        "<IIHHIIIIIII",
        rdata,
        0,
        0,  # Characteristics
        0,  # TimeDateStamp
        0,  # MajorVersion
        0,  # MinorVersion
        0,  # Name RVA
        base_ord,
        num_funcs,
        len(named),
        rva_base + funcs_off,
        rva_base + names_off,
        rva_base + ords_off,
    )

    for ord_num, _nm in exports:
        idx = ord_num - base_ord
        struct.pack_into("<I", rdata, funcs_off + idx * 4, 0x2000 + idx * 4)

    cur_str = str_off
    for i, (nm, ord_num) in enumerate(named):
        encoded = nm.encode("ascii") + b"\x00"
        rdata[cur_str : cur_str + len(encoded)] = encoded
        struct.pack_into("<I", rdata, names_off + i * 4, rva_base + cur_str)
        struct.pack_into("<H", rdata, ords_off + i * 2, ord_num - base_ord)
        cur_str += len(encoded)

    hdr = bytearray(0x200)
    hdr[0:2] = b"MZ"
    e_lfanew = 0x80
    struct.pack_into("<I", hdr, 0x3C, e_lfanew)
    hdr[e_lfanew : e_lfanew + 4] = b"PE\x00\x00"
    # Machine=ARM (0x01C0), NumberOfSections=1, SizeOfOptionalHeader=0xE0
    struct.pack_into("<HHIIIHH", hdr, e_lfanew + 4, 0x01C0, 1, 0, 0, 0, 0xE0, 0x2102)
    opt = e_lfanew + 24
    struct.pack_into("<H", hdr, opt, 0x10B)  # PE32
    struct.pack_into("<I", hdr, opt + 92, 16)  # NumberOfRvaAndSizes
    struct.pack_into("<II", hdr, opt + 96, rva_base, 0x200)  # Export Directory
    sec = opt + 0xE0
    hdr[sec : sec + 8] = b".rdata\x00\x00"
    struct.pack_into("<IIII", hdr, sec + 8, 0x400, rva_base, 0x400, 0x200)
    return bytes(hdr) + bytes(rdata)


class TestExtractCeExports(unittest.TestCase):
    def test_simple_demangle_cpp(self) -> None:
        self.assertEqual(
            extract_ce_exports.simple_demangle_cpp("?DPA_Search@@YAHPAU_DPA@@PAXHP6AH11J@ZJI@Z"),
            "DPA_Search",
        )
        # Operators / ctors / vtables must stay mangled
        self.assertEqual(extract_ce_exports.simple_demangle_cpp("??2@YAPAXI@Z"), "??2@YAPAXI@Z")
        self.assertEqual(extract_ce_exports.simple_demangle_cpp("?terminate@std@@YAXXZ"), "?terminate@std@@YAXXZ")
        self.assertEqual(extract_ce_exports.simple_demangle_cpp("GetServiceHandle"), "GetServiceHandle")

    def test_parse_def_and_pe_merge_without_ordinal_collision(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            def_path = os.path.join(td, "sample.def")
            with open(def_path, "w", encoding="utf-8") as f:
                f.write(
                    "LIBRARY SAMPLE.DLL\n"
                    "EXPORTS\n"
                    "?DPA_Search@@YAHPAU_DPA@@@Z @59 NONAME\n"
                    "SHGetSysColor @77 NONAME\n"
                    "Tab_Init\n"
                )
            pe_path = os.path.join(td, "sample.dll")
            with open(pe_path, "wb") as f:
                # ROM has NONAME @59 (matches DPA_Search) and auto-ordinal Tab_Init @77 (collides with FIXED @77)
                f.write(_build_synthetic_pe_with_eat([(59, None), (77, "Tab_Init"), (78, "ExtraRomFn")]))

            def_batch = extract_ce_exports.parse_def_source(def_path, "mingw-def")
            pe_batch = extract_ce_exports.parse_pe_source(pe_path, "ce6-rom")
            merged = extract_ce_exports.merge_exports([def_batch, pe_batch])

            by_name = {e.name: e for e in merged}
            self.assertEqual(by_name["DPA_Search"].ordinal, 59)
            self.assertEqual(by_name["DPA_Search"].ordinal_kind, "FIXED")
            self.assertEqual(by_name["DPA_Search"].sources, ["mingw-def", "ce6-rom"])
            self.assertEqual(by_name["SHGetSysColor"].ordinal, 77)
            self.assertEqual(by_name["SHGetSysColor"].ordinal_kind, "FIXED")
            # Tab_Init must NOT steal fixed ordinal 77; it records rom ordinal in alt_ordinals
            self.assertIsNone(by_name["Tab_Init"].ordinal)
            self.assertEqual(by_name["Tab_Init"].alt_ordinals, {"ce6-rom": 77})
            self.assertEqual(by_name["ExtraRomFn"].ordinal, 78)
            self.assertEqual(by_name["ExtraRomFn"].ordinal_kind, "ROM")


class TestReferenceAudit(unittest.TestCase):
    def test_repo_reference_manifests_load_cleanly(self) -> None:
        manifests, errors = wce_compat.load_reference_manifests(REPO_ROOT)
        self.assertEqual(errors, [])
        self.assertEqual(len(manifests), len(wce_compat.SHIM_SPECS))
        core = manifests["COREDLL.dll"]
        self.assertIn(1518, core.by_ordinal)
        self.assertEqual(core.by_ordinal[1518].name, "GetServiceHandle")
        self.assertEqual(core.by_ordinal[1514].name, "ServiceIoControl")
        self.assertEqual(core.by_ordinal[1779].name, "GetCharABCWidths")
        cc = manifests["commctrl.dll"]
        self.assertEqual(cc.by_ordinal[59].name, "DPA_Search")

    def test_audit_detects_missing_export_ordinal_mismatch_and_alias(self) -> None:
        spec = wce_compat.SHIM_BY_WINCE_DLL["COREDLL.dll"]
        ref_exports = (
            wce_compat.ReferenceExport("ExactFn", "ExactFn", 10, "FIXED", True, ("ref",), {}),
            wce_compat.ReferenceExport("??2@YAPAXI@Z", "??2@YAPAXI@Z", 1095, "FIXED", True, ("ref",), {}),
            wce_compat.ReferenceExport("NoOrdFn", "NoOrdFn", 20, "FIXED", True, ("ref",), {}),
            wce_compat.ReferenceExport("WrongOrdFn", "WrongOrdFn", 30, "FIXED", True, ("ref",), {}),
            wce_compat.ReferenceExport("MissingFn", "MissingFn", 40, "FIXED", True, ("ref",), {}),
        )
        manifest = wce_compat.ReferenceManifest(
            wince_dll="COREDLL.dll",
            sources=(),
            exports=ref_exports,
            by_ordinal={e.ordinal: e for e in ref_exports if e.ordinal is not None},
            by_name={e.name: e for e in ref_exports if e.name},
        )
        catalog_entries = [
            wce_compat.ResolvedApi("COREDLL.dll!ExactFn", spec, "ExactFn", "ExactFn_W", 10, "FIXED", "FUNCTION", "IMPLEMENTED", "ACTIVE", None, None),
            wce_compat.ResolvedApi("COREDLL.dll!new", spec, "new", "new_W", 1095, "FIXED", "FUNCTION", "IMPLEMENTED", "ACTIVE", None, None),
            wce_compat.ResolvedApi("COREDLL.dll!NoOrdFn", spec, "NoOrdFn", "NoOrdFn_W", None, "AUTO", "FUNCTION", "IMPLEMENTED", "ACTIVE", None, None),
            wce_compat.ResolvedApi("COREDLL.dll!WrongOrdFn", spec, "WrongOrdFn", "WrongOrdFn_W", 99, "FIXED", "FUNCTION", "IMPLEMENTED", "ACTIVE", None, None),
        ]
        res = wce_compat.audit_catalog_against_reference(catalog_entries, manifest)
        self.assertEqual(res.ref_total, 5)
        self.assertEqual(res.matched, 2)  # ExactFn + new(@1095 alias)
        self.assertEqual([e.name for e in res.missing_exports], ["MissingFn"])
        self.assertEqual([e.name for e, _ in res.missing_ordinals], ["NoOrdFn"])
        self.assertEqual([(e.name, c.ordinal) for e, c in res.ordinal_mismatches], [("WrongOrdFn", 99)])
        self.assertEqual([(e.name, c.name) for e, c in res.alias_matches], [("??2@YAPAXI@Z", "new")])

    def test_check_wce_imports_reference_label_and_upx_detection(self) -> None:
        manifests, errors = wce_compat.load_reference_manifests(REPO_ROOT)
        self.assertEqual(errors, [])
        self.assertEqual(
            check_wce_imports._ref_ordinal_label(manifests, "COREDLL.dll", 1518),
            " (GetServiceHandle)",
        )
        self.assertEqual(
            check_wce_imports._ref_ordinal_label(manifests, "COREDLL.dll", 99999),
            "",
        )

        class _FakePE:
            def __init__(self, names: list[str]) -> None:
                self.sections = [check_wce_imports.Section(n, 0, 0, 0, 0) for n in names]

        self.assertTrue(check_wce_imports._detect_upx_sections(_FakePE(["UPX0", "UPX1", ".rsrc"])))
        self.assertFalse(check_wce_imports._detect_upx_sections(_FakePE([".text", ".rdata", ".data"])))


if __name__ == "__main__":
    unittest.main()
