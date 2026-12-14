#!/usr/bin/env python3
"""Tests for scripts/gen_x64_exports.py against the real WCECL .def corpus."""

from __future__ import annotations

import importlib.util
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import ModuleType

REPO_ROOT = Path(__file__).resolve().parents[2]
GENERATOR_PATH = REPO_ROOT / "scripts" / "gen_x64_exports.py"
OUTPUT_NAME = "virtual_exports.generated.h"

EXPECTED_SHIM_ALIASES = {
    "shcore.dll": "wceshc.dll",
    "iphlpapi.dll": "wceiphlp.dll",
    "wininet.dll": "wceinet.dll",
    "shlwapi.dll": "wceshlw.dll",
    "ole32.dll": "wce32.dll",
    "oleaut32.dll": "wceoleau.dll",
    "urlmon.dll": "wceurl.dll",
}


def _load_generator() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "test_gen_x64_exports_subject", GENERATOR_PATH
    )
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {GENERATOR_PATH}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _validate_cpp_syntax(testcase: unittest.TestCase, text: str) -> None:
    """Validate string literals and brace balance outside comments/strings."""

    index = 0
    length = len(text)
    brace_depth = 0

    while index < length:
        if text.startswith("//", index):
            newline = text.find("\n", index)
            if newline < 0:
                break
            index = newline + 1
            continue
        if text.startswith("/*", index):
            end = text.find("*/", index + 2)
            testcase.assertGreaterEqual(end, 0, "unterminated block comment")
            index = end + 2
            continue

        char = text[index]
        if char == '"':
            index += 1
            while index < length:
                inner = text[index]
                if inner == "\\":
                    testcase.assertLess(
                        index + 1, length, "dangling escape in string literal"
                    )
                    index += 2
                    continue
                if inner == '"':
                    break
                testcase.assertNotEqual(
                    inner, "\n", "unterminated string literal"
                )
                index += 1
            else:
                testcase.fail("unterminated string literal")
        elif char == "{":
            brace_depth += 1
        elif char == "}":
            brace_depth -= 1
            testcase.assertGreaterEqual(brace_depth, 0, "unbalanced closing brace")

        index += 1

    testcase.assertEqual(brace_depth, 0, "unbalanced opening brace")


class GenX64ExportsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.generator = _load_generator()
        cls.catalog = cls.generator.build_catalog(REPO_ROOT)
        cls.temp_dir = tempfile.TemporaryDirectory()
        cls.output_path = Path(cls.temp_dir.name) / OUTPUT_NAME
        cls.first_run_changed = cls.generator.generate(REPO_ROOT, cls.output_path)
        cls.header = cls.output_path.read_text(encoding="utf-8")
        cls.dlls = {dll.name: dll for dll in cls.catalog.dlls}
        cls.exports = {
            dll.name: {export.name: export for export in dll.exports}
            for dll in cls.catalog.dlls
        }

    @classmethod
    def tearDownClass(cls) -> None:
        cls.temp_dir.cleanup()

    def test_generation_writes_nonempty_header(self) -> None:
        self.assertTrue(self.first_run_changed)
        self.assertTrue(self.output_path.is_file())
        self.assertGreater(self.catalog.export_count, 0)
        self.assertTrue(self.header.endswith("\n"))

    def test_discovers_eighteen_dlls_with_coredll_at_index_zero(self) -> None:
        self.assertEqual(self.catalog.dll_count, 18)
        self.assertEqual(len(self.catalog.dlls), 18)
        self.assertEqual(
            self.catalog.export_count,
            sum(dll.export_count for dll in self.catalog.dlls),
        )

        core = self.catalog.dlls[0]
        self.assertEqual(core.name, "coredll.dll")
        self.assertIsNone(core.alias)
        self.assertEqual(core.base_va, 0x7E000000)
        self.assertEqual(core.export_offset, 0)

        for index, dll in enumerate(self.catalog.dlls):
            with self.subTest(dll=dll.name):
                self.assertEqual(dll.base_va, 0x7E000000 + index * 0x00010000)
                self.assertEqual(
                    dll.export_count, len(self.catalog.dlls[index].exports)
                )

        remaining = [dll.name for dll in self.catalog.dlls[1:]]
        self.assertEqual(remaining, sorted(remaining))

    def test_ws2_and_winsock_are_both_present(self) -> None:
        self.assertIn("ws2.dll", self.dlls)
        self.assertIn("winsock.dll", self.dlls)
        self.assertNotEqual(
            self.dlls["ws2.dll"].base_va, self.dlls["winsock.dll"].base_va
        )

    def test_shim_aliases_match_wce_pe_patcher_redirects(self) -> None:
        for canonical, alias in EXPECTED_SHIM_ALIASES.items():
            with self.subTest(canonical=canonical):
                self.assertEqual(self.dlls[canonical].alias, alias)

        discovered = {dll.name: dll.alias for dll in self.catalog.dlls if dll.alias}
        self.assertEqual(discovered, EXPECTED_SHIM_ALIASES)

    def test_gx_decorated_and_plain_alias_share_target(self) -> None:
        gx_exports = self.exports["gx.dll"]

        decorated = gx_exports["?GXBeginDraw@@YAPAXXZ"]
        self.assertEqual(decorated.ordinal, 1)
        self.assertEqual(decorated.target, "GXBeginDraw_WCE")
        self.assertFalse(decorated.is_data)

        plain = gx_exports["GXBeginDraw"]
        self.assertEqual(plain.ordinal, 0)
        self.assertEqual(plain.target, "GXBeginDraw_WCE")
        self.assertFalse(plain.is_data)

    def test_coredll_data_exports_are_flagged(self) -> None:
        core_exports = self.exports["coredll.dll"]
        expected = {
            "_HUGE": 1181,
            "_fltused": 1093,
            "?nothrow@std@@3Unothrow_t@1@B": 1647,
            "??_7exception@std@@6B@": 1579,
        }

        for name, ordinal in expected.items():
            with self.subTest(export=name):
                export = core_exports[name]
                self.assertTrue(export.is_data)
                self.assertEqual(export.ordinal, ordinal)

    def test_default_policies(self) -> None:
        checks = (
            ("coredll.dll", "RegOpenKeyExW", "ErrorCode"),
            ("coredll.dll", "CreateFileW", "InvalidHandle"),
            ("coredll.dll", "CreateFileMappingW", "Zero"),
            ("coredll.dll", "CreateEventW", "Zero"),
            ("coredll.dll", "FindFirstFileW", "InvalidHandle"),
            ("ole32.dll", "CoInitializeEx", "HResult"),
            ("coredll.dll", "SHGetSpecialFolderPath", "Zero"),
            ("oleaut32.dll", "SysAllocString", "Zero"),
            ("oleaut32.dll", "VariantInit", "Zero"),
        )

        for dll_name, export_name, policy in checks:
            with self.subTest(dll=dll_name, export=export_name):
                self.assertEqual(self.exports[dll_name][export_name].policy, policy)

    def test_c_string_escaping(self) -> None:
        self.assertEqual(
            self.generator._c_string('a"b\\c'),
            '"a\\"b\\\\c"',
        )
        self.assertEqual(self.generator._c_string_or_null(None), "nullptr")

    def test_generated_header_is_valid_cpp(self) -> None:
        self.assertNotIn("\r", self.header)
        self.assertIn("#pragma once", self.header)
        self.assertIn("namespace wcecl::generated {", self.header)
        self.assertIn("struct VirtualDllDesc {", self.header)
        self.assertIn("struct VirtualExportDesc {", self.header)
        self.assertIn(
            f"inline constexpr uint32_t kVirtualDllCount = "
            f"{self.catalog.dll_count}u;",
            self.header,
        )
        self.assertIn(
            f"inline constexpr uint32_t kVirtualExportCount = "
            f"{self.catalog.export_count}u;",
            self.header,
        )
        _validate_cpp_syntax(self, self.header)

        cl_compiler = (
            shutil.which("cl")
            if os.name == "nt" and os.environ.get("INCLUDE")
            else None
        )
        compiler = cl_compiler or shutil.which("clang++") or shutil.which("g++")
        if compiler is None:
            return

        with tempfile.TemporaryDirectory() as temp_dir:
            include_dir = Path(temp_dir)
            shutil.copyfile(self.output_path, include_dir / OUTPUT_NAME)
            source = include_dir / "check.cpp"
            source.write_text(
                f'#include "{OUTPUT_NAME}"\nint main() {{ return 0; }}\n',
                encoding="utf-8",
            )
            if cl_compiler is not None:
                cmd = [
                    cl_compiler,
                    "/nologo",
                    "/std:c++20",
                    "/Zs",
                    f"/I{include_dir}",
                    str(source),
                ]
            else:
                cmd = [
                    compiler,
                    "-std=c++20",
                    "-fsyntax-only",
                ]
                if os.name == "nt" and "clang" in Path(compiler).name.lower():
                    cmd.append("-D_ALLOW_COMPILER_AND_STL_VERSION_MISMATCH")
                cmd.extend(["-I", str(include_dir), str(source)])
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                result.returncode,
                0,
                msg=result.stderr or result.stdout,
            )

    def test_generation_is_idempotent(self) -> None:
        before_bytes = self.output_path.read_bytes()
        before_mtime = self.output_path.stat().st_mtime_ns

        changed = self.generator.generate(REPO_ROOT, self.output_path)

        self.assertFalse(changed)
        self.assertEqual(self.output_path.read_bytes(), before_bytes)
        self.assertEqual(self.output_path.stat().st_mtime_ns, before_mtime)
        self.assertEqual(
            self.generator.render_header(self.catalog), self.header
        )


if __name__ == "__main__":
    unittest.main()
