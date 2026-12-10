"""Synthetic, host-independent tests; never execute a target Windows binary."""

from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import wce_static_audit as audit
from wce_compat import ReferenceExport, ReferenceManifest, load_catalog


def wide(text):
    return text.encode("utf-16le") + b"\0\0"


def dialog(extended=False, custom="SIPPREF", font=True, extra=False):
    style = 0x40 if font else 0
    if extended:
        data = struct.pack("<HHIIIHhhhh", 1, 0xFFFF, 0, 0x80000000, style, 2, 0, 0, 80, 60)
    else:
        data = struct.pack("<IIHhhhh", style, 0x80000000, 2, 0, 0, 80, 60)
    data += b"\0\0" + wide("MyDialog") + wide("Title")
    if font:
        data += struct.pack("<H", 9)
        if extended:
            data += struct.pack("<HBB", 400, 0, 1)
        data += wide("Tahoma")
    for index in range(2):
        data += b"\0" * (-len(data) % 4)
        if extended:
            data += struct.pack("<IIIhhhhI", 0, 0x60000000, 0, 1, 2, 30, 10, 100 + index)
        else:
            data += struct.pack("<IIhhhhH", 0, 0x60000000, 1, 2, 30, 10, 100 + index)
        data += wide(custom) if not index else struct.pack("<HH", 0xFFFF, 0x80)
        data += wide("Control")
        data += struct.pack("<H", 4 if extended else 6) + b"abcd" if extra else b"\0\0"
    return data


def pe_bytes(text=b"", resource=None, machine=0x1C0, subsystem=9, packed=False, imports=False):
    data = bytearray(0xA00)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", data, 0x84, machine, 2, 0, 0, 0, 224, 0x102)
    opt = 0x98
    struct.pack_into("<H", data, opt, 0x10B)
    struct.pack_into("<I", data, opt + 16, 0x1000)
    struct.pack_into("<I", data, opt + 28, 0x10000)
    struct.pack_into("<II", data, opt + 32, 0x1000, 0x200)
    struct.pack_into("<II", data, opt + 56, 0x3000, 0x200)
    struct.pack_into("<H", data, opt + 68, subsystem)
    struct.pack_into("<I", data, opt + 92, 16)
    table = opt + 224
    for index, (name, va, raw, flags) in enumerate([
        (b"UPX1" if packed else b".text", 0x1000, 0x200, 0x60000020),
        (b".rsrc", 0x2000, 0x600, 0x40000040),
    ]):
        off = table + 40 * index
        data[off:off + 8] = name.ljust(8, b"\0")
        struct.pack_into("<IIII", data, off + 8, 0x400, va, 0x400, raw)
        struct.pack_into("<I", data, off + 36, flags)
    if len(text) > 0x400:
        raise ValueError("fixture text too long")
    data[0x200:0x200 + len(text)] = text
    if resource is not None:
        struct.pack_into("<II", data, opt + 96 + 16, 0x2000, 0x400)
        for offset, name, target in ((0, 5, 0x80000020), (0x20, 1, 0x80000040), (0x40, 1033, 0x60)):
            struct.pack_into("<IIHHHHII", data, 0x600 + offset, 0, 0, 0, 0, 0, 1, name, target)
        struct.pack_into("<IIII", data, 0x660, 0x2100, len(resource), 0, 0)
        data[0x700:0x700 + len(resource)] = resource
    if imports:
        struct.pack_into("<II", data, opt + 104, 0x2200, 60)
        struct.pack_into("<IIIII", data, 0x800, 0x2290, 0, 0, 0x2280, 0x2290)
        struct.pack_into("<IIIII", data, 0x814, 0x22C0, 0, 0, 0x22B0, 0x22C0)
        data[0x880:0x88C] = b"COREDLL.dll\0"
        struct.pack_into("<III", data, 0x890, 0x80000001, 0x22D0, 0)
        data[0x8B0:0x8BC] = b"vendorx.dll\0"
        struct.pack_into("<II", data, 0x8C0, 0x80000007, 0)
        data[0x8D0:0x8DD] = b"\0\0NoSuchApi\0\0"
    return bytes(data)


def exported_pe_bytes(name, ordinal):
    data = bytearray(pe_bytes(machine=0x1C4, subsystem=2))
    struct.pack_into("<II", data, 0x98 + 96, 0x2000, 0x100)
    struct.pack_into("<IIHHIIIIIII", data, 0x600, 0, 0, 0, 0, 0, ordinal, 1, 1,
                     0x2040, 0x2044, 0x2048)
    struct.pack_into("<IIH", data, 0x640, 0x1000, 0x2050, 0)
    encoded = name.encode("ascii") + b"\0"
    data[0x650:0x650 + len(encoded)] = encoded
    return bytes(data)


class StaticAuditTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.catalog, errors = load_catalog(str(ROOT))
        if errors:
            raise AssertionError(errors)
        entry = next(e for entries in cls.catalog.values() for e in entries
                     if e.name and e.name.startswith("Get") and e.name.isidentifier())
        cls.stub = replace(entry, status="STUB_FAILURE", disposition="DEFERRED")
        ref = ReferenceExport("ReferenceOnlyApi", "ReferenceOnlyApi", 9000, "ROM", False, (), {})
        manifest = ReferenceManifest(entry.spec.wince_dll, (), (ref,), {9000: ref}, {ref.name: ref})
        cls.test_catalog = {entry.spec.wince_dll: [cls.stub]}
        cls.test_refs = {entry.spec.wince_dll: manifest}

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="wce_test_", dir=ROOT)
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)

    def image(self, **kwargs):
        path = self.directory / "sample.exe"
        path.write_bytes(pe_bytes(**kwargs))
        return audit.PEImage(str(path))

    def context(self):
        with patch.object(audit, "load_catalog", return_value=(self.test_catalog, [])), patch.object(
                audit, "load_reference_manifests", return_value=(self.test_refs, [])):
            return audit._Context(self.directory, "unused", self.directory)

    def test_standard_and_extended_dialogs(self):
        for extended in (False, True):
            for extra in (False, True):
                with self.subTest(extended=extended, extra=extra):
                    parsed = audit.parse_dialog_template(dialog(extended, extra=extra))
                    self.assertEqual(parsed["extended"], extended)
                    self.assertIn("MyDialog", parsed["classes"])
                    self.assertEqual(parsed["controls"][0]["class"], "SIPPREF")
                    self.assertEqual(parsed["controls"][1]["class"], 0x80)
                    self.assertEqual(parsed["builtin_classes"], ["Button"])
                    self.assertIn("WS_EX_CAPTIONOKBTN", parsed["styles"][0]["flags"])
                    self.assertEqual(parsed["styles"][2]["flags"], ["WS_EX_NODRAG", "WS_EX_ABOVESTARTUP"])

    def test_resource_tree_and_truncation(self):
        for extended in (False, True):
            dialogs, errors = audit.scan_dialog_resources(self.image(resource=dialog(extended)))
            self.assertFalse(errors)
            self.assertEqual(dialogs[0]["resource"], [5, 1, 1033])
            self.assertEqual(dialogs[0]["classes"], ["MyDialog", "SIPPREF"])
        dialogs, errors = audit.scan_dialog_resources(self.image(resource=b"\0"))
        self.assertTrue(errors)
        self.assertFalse(dialogs)
        for length in (0, 3, 17, len(dialog()) - 1):
            with self.assertRaises(ValueError):
                audit.parse_dialog_template(dialog()[:length])

    def test_resource_cycle_is_bounded(self):
        pe = self.image(resource=dialog())
        data = bytearray(pe.data)
        struct.pack_into("<I", data, 0x614, 0x80000000)
        pe.data = bytes(data)
        self.assertIn("cyclic", str(audit.scan_dialog_resources(pe)[1]))

    def test_resource_bad_sibling_preserves_valid_dialog(self):
        pe = self.image(resource=dialog())
        data = bytearray(pe.data)
        struct.pack_into("<H", data, 0x620 + 14, 2)
        struct.pack_into("<II", data, 0x630, 0x8000FFFF, 0x80000040)
        struct.pack_into("<II", data, 0x638, 1, 0x80000040)
        pe.data = bytes(data)
        dialogs, errors = audit.scan_dialog_resources(pe)
        self.assertEqual(len(dialogs), 1)
        self.assertIn("name out of range", str(errors))

    def test_a32_instructions_and_literals(self):
        words = [0xE1001092, 0xE1401092, 0xEE100F10, 0xEE110F10,
                 0xEE010F10, 0xEF000042, 0xFFFFC834, 0xF000FFFC,
                 0xF000F7F8, 0xF000F3FC]
        hits = audit.scan_a32(struct.pack("<10I", *words), 0x1000)
        self.assertEqual([h["kind"] for h in hits],
                          ["SWP", "SWPB", "MIDR", "MRC", "MCR", "SVC", "KDATA", "PSL", "PSL", "PSL"])
        self.assertTrue(hits[0]["emulated"])  # SWP: emulated by the WCECL VEH.
        self.assertTrue(hits[1]["emulated"])  # SWPB: emulated by the WCECL VEH.
        self.assertTrue(hits[2]["emulated"])
        self.assertFalse(hits[3]["emulated"])
        self.assertEqual(hits[3]["coprocessor"], 15)
        self.assertEqual(hits[6]["kdata_offset"], 0x34)
        self.assertFalse(hits[6]["emulated"])  # Unusual offset stays a candidate.
        self.assertEqual(hits[6]["offset"], 0x18)
        self.assertEqual(hits[6]["rva"], 0x1018)
        self.assertEqual(hits[7]["address"], "0xF000FFFC")
        self.assertTrue(hits[8]["emulated"])
        self.assertFalse(hits[9]["emulated"])
        pe = self.image(text=struct.pack("<10I", *words))
        self.assertEqual(audit._scan_pe(pe, Path(pe.path), self.context())["a32"],
                         [{**h, "section": ".text"} for h in hits])

    def test_a32_kdata_special_offsets_are_emulated_candidates(self):
        words = [0xFFFFC800, 0xFFFFC804, 0xFFFFC808, 0xFFFFC80C,
                 0xFFFFC810, 0xFFFFCFFC]
        hits = audit.scan_a32(struct.pack("<6I", *words))
        self.assertEqual([h["kdata_offset"] for h in hits],
                          [0x000, 0x004, 0x008, 0x00C, 0x010, 0x7FC])
        self.assertEqual([h["emulated"] for h in hits],
                          [True, False, True, True, False, False])
        self.assertEqual(audit.KDATA_EMULATED_OFFSETS, {0x000, 0x008, 0x00C})
        pe = self.image(text=struct.pack("<6I", *words))
        ranked = audit._rank([audit._scan_pe(pe, Path(pe.path), self.context())])
        self.assertEqual(sorted(row["key"] for row in ranked["a32_emulated_candidates"]),
                         ["KDATA+0x000", "KDATA+0x008", "KDATA+0x00C"])
        self.assertEqual(sorted(row["key"] for row in ranked["a32_non_emulated_candidates"]),
                         ["KDATA+0x004", "KDATA+0x010", "KDATA+0x7FC"])

    def test_limitations_list_emulated_veh_candidates(self):
        text = " ".join(audit.LIMITATIONS)
        for fragment in ("SWP/SWPB", "MIDR", "+0x000/+0x008/+0x00C", "0xF000F7F8"):
            self.assertIn(fragment, text)

    def test_a32_alignment_strings_and_invalid_operands(self):
        self.assertFalse(audit.scan_a32(b"Hello World!\0" + wide("SIPPREF")))
        # Printable OOOO would otherwise match the conditional SVC mask.
        self.assertFalse(audit.scan_a32(b"OOOO\0\0\0\0"))
        self.assertFalse(audit.scan_a32(wide("OO" * 4)))
        hit = audit.scan_a32(b"x" + struct.pack("<I", 0xEE100F10), base_rva=3)[0]
        self.assertEqual(hit["rva"], 4)
        self.assertFalse(audit.scan_a32(struct.pack("<I", 0xFE100F10)))
        # Rd=PC is rejected by the VEH at runtime, but the heuristic word scan does
        # not validate operands: SWP still counts as an emulated candidate.
        invalid_swp = audit.scan_a32(struct.pack("<I", 0xE10F1092))[0]
        self.assertEqual(invalid_swp["kind"], "SWP")
        self.assertTrue(invalid_swp["emulated"])

    def test_dialog_control_classes_without_font(self):
        for extended in (False, True):
            for name in ("CAPEDIT", "WC_SIPPREF", "SHMENUBAR", "HTMLControl",
                         "ToolbarWindow32", "SysListView32"):
                parsed = audit.parse_dialog_template(dialog(extended, custom=name, font=False))
                self.assertIn(name, parsed["classes"])

    def test_ascii_utf16_strings_and_cross_reference(self):
        text = (b"vendor.dll\0\\Windows\\thing.dll\0HKLM\\Software\\App\0" +
                wide("odd.dll") + wide("\\Storage Card\\App") + wide("HKEY_CURRENT_USER\\Software\\App") +
                self.stub.name.encode("ascii") + b"\0" + wide("ReferenceOnlyApi"))
        result = audit.scan_strings(text, self.context().api_names)
        self.assertIn("vendor.dll", [h["value"] for h in result["dlls"]])
        self.assertIn("odd.dll", [h["value"] for h in result["dlls"]])
        self.assertEqual({h["encoding"] for h in result["dlls"]}, {"ascii", "utf-16le"})
        self.assertTrue(any(h["value"].startswith("\\Windows") for h in result["paths"]))
        self.assertTrue(any(h["value"].startswith("\\Storage Card") for h in result["paths"]))
        self.assertEqual(len(result["registry_keys"]), 2)
        apis = {h["name"]: h for h in result["dynamic_apis"]}
        self.assertEqual(apis[self.stub.name]["status"], "STUB_FAILURE")
        self.assertEqual(apis["ReferenceOnlyApi"]["status"], "MISSING")
        strings = audit.extract_strings(b"!" + wide("hello.dll"))
        self.assertTrue(any(s["offset"] == 1 and s["value"] == "hello.dll" for s in strings))

    def test_windows_subdirectories_are_not_registry_roots(self):
        result = audit.scan_strings(b"\\Windows\\System\\gx.dll\0\\Windows\\Drivers\\foo.dll\0"
                                    b"HKLM\\System\\App\0Software\\Vendor\0")
        self.assertEqual(len(result["paths"]), 2)
        self.assertEqual([item["value"] for item in result["registry_keys"]],
                         ["System\\App", "Software\\Vendor"])

    def test_imports_missing_and_local_dll_case(self):
        pe = self.image(imports=True)
        rows, missing = self.context().imports(pe, Path(pe.path))
        self.assertEqual(missing, ["coredll.dll", "vendorx.dll"])
        self.assertEqual(len(rows), 3)
        self.assertTrue(all(r["availability"] == "missing_dll" for r in rows))
        (self.directory / "VENDORX.DLL").write_bytes(pe_bytes())
        rows, missing = self.context().imports(pe, Path(pe.path))
        self.assertEqual(missing, ["coredll.dll"])
        self.assertEqual(rows[-1]["availability"], "missing_export")

    def test_identity_filter(self):
        for machine, subsystem, accepted in ((0x1C0, 2, True), (0x1C2, 9, True),
                                               (0x1C4, 2, False), (0x14C, 9, True), (0xAA64, 2, False)):
            pe = self.image(machine=machine, subsystem=subsystem)
            report = audit.audit_paths([pe.path], no_unpack_upx=True)
            self.assertEqual(report["summary"]["scanned"], int(accepted))

    def test_built_shim_eat_resolves_auto_ordinal_status(self):
        pe = self.image(imports=True)
        (self.directory / "CoReDlL.DlL").write_bytes(exported_pe_bytes(self.stub.name, 1))
        rows, missing = self.context().imports(pe, Path(pe.path))
        self.assertEqual(missing, ["vendorx.dll"])
        self.assertEqual(rows[0]["availability"], "present")
        self.assertEqual(rows[0]["api"]["key"], self.stub.key)
        self.assertEqual(rows[0]["api"]["status"], "STUB_FAILURE")
        self.assertEqual(rows[1]["availability"], "missing_export")

    def test_reference_name_alias_gets_status_but_still_requires_exact_export(self):
        pe = self.image(imports=True)
        (self.directory / "coredll.dll").write_bytes(exported_pe_bytes(self.stub.name, 1))
        context = self.context()
        alias = ReferenceExport("NoSuchApi", "NoSuchApi", 1, "FIXED", False, (), {})
        context.refs["COREDLL.dll"] = ReferenceManifest("COREDLL.dll", (), (alias,),
                                                       {1: alias}, {"NoSuchApi": alias})
        rows, _ = context.imports(pe, Path(pe.path))
        self.assertEqual(rows[1]["api"]["key"], self.stub.key)
        self.assertEqual(rows[1]["reference_name"], "NoSuchApi")
        self.assertEqual(rows[1]["availability"], "missing_export")

    def test_corpus_coredll_does_not_substitute_for_configured_shim(self):
        pe = self.image(imports=True)
        (self.directory / "coredll.dll").write_bytes(exported_pe_bytes(self.stub.name, 1))
        context = self.context()
        context.shim_dir = self.directory / "absent_shims"
        rows, missing = context.imports(pe, Path(pe.path))
        self.assertIn("coredll.dll", missing)
        self.assertEqual(rows[0]["availability"], "missing_dll")

    def test_malformed_local_export_table_does_not_abort(self):
        pe = self.image(imports=True)
        data = bytearray(exported_pe_bytes(self.stub.name, 1))
        struct.pack_into("<I", data, 0x600 + 20, 0xFFFFFFFF)
        (self.directory / "coredll.dll").write_bytes(data)
        context = self.context()
        rows, missing = context.imports(pe, Path(pe.path))
        self.assertEqual(rows[0]["availability"], "unknown_exports")
        self.assertEqual(missing, ["vendorx.dll"])
        self.assertTrue(context.warnings)

    def test_upx_copy_success_failure_and_disabled(self):
        pe = self.image(packed=True)
        original = Path(pe.path).read_bytes()

        def unpack(command, **kwargs):
            self.assertEqual(command[:3], ["/fake/upx", "-d", "-q"])
            copy = Path(command[3])
            self.assertNotEqual(copy, Path(pe.path))
            self.assertEqual(copy.read_bytes(), original)
            copy.write_bytes(pe_bytes(text=struct.pack("<I", 0xEE100F10)))
            return subprocess.CompletedProcess(command, 0)

        with patch.object(audit.shutil, "which", return_value="/fake/upx"), patch.object(audit.subprocess, "run", side_effect=unpack):
            report = audit.audit_paths([pe.path])
        result = report["files"][0]
        self.assertTrue(result["upx_unpacked"])
        self.assertEqual(report["summary"]["upx_raw"], 1)
        self.assertEqual(report["summary"]["upx_unpacked"], 1)
        self.assertEqual(result["a32"][0]["kind"], "MIDR")
        with patch.object(audit.shutil, "which", return_value="/fake/upx"), patch.object(audit.subprocess, "run", side_effect=subprocess.TimeoutExpired("upx", 60)):
            result = audit.audit_paths([pe.path])["files"][0]
        self.assertFalse(result["upx_unpacked"])
        self.assertIn("failed", result["warnings"][0])
        with patch.object(audit.subprocess, "run") as run:
            self.assertFalse(audit.audit_paths([pe.path], no_unpack_upx=True)["files"][0]["upx_unpacked"])
            run.assert_not_called()
        self.assertEqual(hashlib.sha256(Path(pe.path).read_bytes()).digest(), hashlib.sha256(original).digest())

    def test_cli_json_markdown_recursive_and_deduplication(self):
        pe = self.image(text=struct.pack("<I", 0xEF000001), resource=dialog(), imports=True)
        (self.directory / "desktop.DLL").write_bytes(pe_bytes(machine=0x1C4, subsystem=2))
        output = self.directory / "report.json"
        md = self.directory / "report.md"
        completed = subprocess.run([sys.executable, "-B", str(ROOT / "scripts/wce_static_audit.py"),
                                    str(self.directory), pe.path, "--no-unpack-upx", "--json", str(output),
                                     "--md", str(md), "--top", "2"], capture_output=True, text=True)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        report = json.loads(output.read_text())
        self.assertEqual(report["summary"]["scanned"], 1)
        self.assertEqual(report["summary"]["skipped"], 1)
        self.assertIn("vendorx.dll", [r["key"] for r in report["rankings"]["missing_dlls"]])
        self.assertIn("# WinCE static corpus audit", md.read_text())
        self.assertIn("WS_EX_CAPTIONOKBTN", report["files"][0]["dialogs"][0]["styles"][0]["flags"])
        self.assertIn("UPX raw: 0; unpacked: 0", completed.stdout)

    def test_rankings_count_distinct_pes_and_dynamic_risks(self):
        pe = self.image(text=wide(self.stub.name) * 2, resource=dialog())
        result = audit._scan_pe(pe, Path(pe.path), self.context())
        rows = audit._rank([result, result])
        self.assertEqual(rows["dynamic_stub_missing_apis"][0]["pe_count"], 2)
        self.assertEqual(rows["dialog_classes"][0]["pe_count"], 2)
        self.assertEqual(len(result["strings"]["dynamic_apis"]), 2)

    def test_audit_paths_and_report_writers(self):
        pe = self.image(text=wide("\\Windows\\日本語.dll"), resource=dialog(True))
        report = audit.audit_paths([pe.path, self.directory], shim_dir=self.directory / "shims",
                                   status=ROOT / "compatibility/api_status.json",
                                   reference_dir=ROOT / "compatibility/reference_exports",
                                   no_unpack_upx=True)
        self.assertEqual(report["summary"]["scanned"], 1)
        self.assertEqual(report["files"][0]["strings"]["paths"][0]["value"], "\\Windows\\日本語.dll")
        output, markdown = self.directory / "audit.json", self.directory / "audit.md"
        audit.write_reports(report, json_path=output, md_path=markdown, top=1)
        self.assertEqual(json.loads(output.read_text()), report)
        self.assertIn("WS_EX_ABOVESTARTUP", markdown.read_text())
        self.assertNotIn("| WS_EX_CAPTIONOKBTN |", markdown.read_text())
        self.assertIn("heuristic", markdown.read_text())

    def test_exact_api_tokens_and_status_rankings(self):
        context = self.context()
        pe = self.image(text=(b"Not" + self.stub.name.encode() + b"Suffix\0" + wide(self.stub.name)))
        result = audit._scan_pe(pe, Path(pe.path), context)
        self.assertEqual(len(result["strings"]["dynamic_apis"]), 1)
        result["imports"] = [
            {"key": self.stub.key, "availability": "present", "api": audit._api_record(self.stub)},
            {"key": self.stub.key, "availability": "present", "api": audit._api_record(self.stub)},
        ]
        ranked = audit._rank([result])
        self.assertEqual(ranked["api_stub_failure"], [{"key": self.stub.key, "pe_count": 1}])
        self.assertEqual(ranked["api_deferred"], [{"key": self.stub.key, "pe_count": 1}])
        forwarded = replace(self.stub, status="IMPLEMENTED", disposition="ACTIVE",
                            impl_kind="FORWARDED", diff_status="UNTESTED")
        self.assertIn("UNVERIFIED_FORWARDED", audit._api_record(forwarded)["flags"])
        self.assertNotIn("UNVERIFIED_FORWARDED", audit._api_record(
            replace(forwarded, diff_status="CE_MATCH"))["flags"])

    def test_resource_bounds_and_executable_section_flag(self):
        pe = self.image(resource=dialog())
        data = bytearray(pe.data)
        struct.pack_into("<I", data, 0x664, 0x10000000)
        pe.data = bytes(data)
        dialogs, errors = audit.scan_dialog_resources(pe)
        self.assertFalse(dialogs)
        self.assertTrue(errors)
        pe = self.image(text=struct.pack("<I", 0xEE100F10))
        data = bytearray(pe.data)
        struct.pack_into("<I", data, pe.optional + pe.size_of_optional_header + 36, 0x40000040)
        pe.data = bytes(data)
        self.assertFalse(audit._scan_pe(pe, Path(pe.path), self.context())["a32"])

    def test_truncated_section_preserves_other_passes(self):
        pe = self.image(text=struct.pack("<I", 0xEE100F10), imports=True)
        data = bytearray(pe.data)
        struct.pack_into("<I", data, pe.optional + pe.size_of_optional_header + 40 + 16, 0xFFFFFFFF)
        Path(pe.path).write_bytes(data)
        result = audit.audit_paths([pe.path], no_unpack_upx=True)
        self.assertEqual(result["summary"]["scanned"], 1)
        self.assertEqual(result["files"][0]["a32"][0]["kind"], "MIDR")
        self.assertTrue(result["files"][0]["imports"])
        self.assertIn("skipped unreadable", str(result["files"][0]["warnings"]))

    def test_unknown_exports_are_visible_and_nonzero_exit(self):
        pe = self.image(imports=True)
        (self.directory / "vendorx.dll").write_bytes(b"broken PE")
        report = audit.audit_paths([pe.path], no_unpack_upx=True)
        self.assertEqual(report["summary"]["unverified_imports"], 1)
        self.assertEqual(report["rankings"]["unknown_exports"],
                         [{"key": "vendorx.dll!@7", "pe_count": 1}])
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.assertEqual(audit.main([pe.path, "--no-unpack-upx"]), 1)

    def test_defaults_work_outside_repo_and_invalid_config_fails(self):
        pe = self.image()
        completed = subprocess.run([sys.executable, "-B", str(ROOT / "scripts/wce_static_audit.py"),
                                    pe.path, "--no-unpack-upx"], cwd=self.directory,
                                   capture_output=True, text=True)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        output = self.directory / "invalid_config.json"
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            code = audit.main([pe.path, "--no-unpack-upx", "--status", str(self.directory / "absent.json"),
                               "--json", str(output)])
        self.assertEqual(code, 2)
        report = json.loads(output.read_text())
        self.assertGreater(report["summary"]["config_errors"], 0)

    def test_upx_nonzero_and_missing_tool(self):
        pe = self.image(packed=True)
        with patch.object(audit.shutil, "which", return_value="/fake/upx"), patch.object(
                audit.subprocess, "run", return_value=subprocess.CompletedProcess([], 1, b"", b"bad pack")):
            report = audit.audit_paths([pe.path])
        self.assertEqual(report["summary"]["upx_raw"], 1)
        self.assertEqual(report["summary"]["upx_unpacked"], 0)
        self.assertIn("bad pack", report["files"][0]["warnings"][0])
        with patch.object(audit.shutil, "which", return_value=None), patch.object(audit.subprocess, "run") as run:
            report = audit.audit_paths([pe.path])
            run.assert_not_called()
        self.assertEqual(report["summary"]["scanned"], 1)
        self.assertFalse(list(ROOT.glob("wce_audit_*")))

    def test_malformed_file_and_resource_errors_do_not_abort_corpus(self):
        pe = self.image(resource=b"\0")
        bad = self.directory / "broken.dll"
        bad.write_bytes(b"MZ")
        result = audit.audit_paths([str(self.directory)], no_unpack_upx=True)
        self.assertEqual(result["summary"]["scanned"], 1)
        self.assertEqual(result["summary"]["errors"], 1)
        self.assertTrue(result["files"][0]["warnings"])
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.assertEqual(audit.main([str(self.directory), "--no-unpack-upx"]), 1)

    def test_cli_refuses_overwriting_input(self):
        pe = self.image()
        original = Path(pe.path).read_bytes()
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as cm:
            audit.main([pe.path, "--json", pe.path])
        self.assertEqual(cm.exception.code, 2)
        self.assertEqual(Path(pe.path).read_bytes(), original)

    def test_report_writer_refuses_input_aliases(self):
        pe = self.image()
        original = Path(pe.path).read_bytes()
        report = audit.audit_paths([pe.path], no_unpack_upx=True)
        alias = self.directory / "report.json"
        alias.hardlink_to(pe.path)
        with self.assertRaises(ValueError):
            audit.write_reports(report, json_path=alias)
        with self.assertRaises(ValueError):
            audit.write_reports(report, json_path=alias, md_path=alias)
        self.assertEqual(Path(pe.path).read_bytes(), original)


if __name__ == "__main__":
    unittest.main()
