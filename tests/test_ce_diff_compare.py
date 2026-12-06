#!/usr/bin/env python3
"""Unit tests for scripts/ce_diff_compare.py."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest

REPO_ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
SCRIPTS_DIR = os.path.join(REPO_ROOT, "scripts")
if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)

import ce_diff_compare as cmp_mod  # noqa: E402


def _write_jsonl(path: str, records: list[dict]) -> None:
    with open(path, "w", encoding="utf-8") as f:
        for rec in records:
            f.write(json.dumps(rec) + "\n")


class DiffCompareTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _p(self, name: str) -> str:
        return os.path.join(self.tmp.name, name)

    def test_exact_match_and_handle_identity(self) -> None:
        ref_path = self._p("ref.jsonl")
        tgt_path = self._p("tgt.jsonl")
        _write_jsonl(
            ref_path,
            [
                {"type": "meta", "schema": 1, "profile": "ce6_emul"},
                {
                    "type": "case",
                    "id": "loader.gmh_self",
                    "group": "loader",
                    "ok": 1,
                    "ret": 0x00010000,
                    "err_after": 0,
                    "err_changed": 0,
                    "norm": {"ret": "handle_id", "err_after": "ignore"},
                },
                {
                    "type": "case",
                    "id": "loader.gmh_same",
                    "group": "loader",
                    "ok": 1,
                    "ret": 0x00010000,
                    "err_after": 0,
                    "err_changed": 0,
                    "norm": {"ret": "handle_id"},
                },
                {"type": "summary", "total": 2},
            ],
        )
        _write_jsonl(
            tgt_path,
            [
                {"type": "meta", "schema": 1, "profile": "armnt_wcecl"},
                {
                    "type": "case",
                    "id": "loader.gmh_self",
                    "group": "loader",
                    "ok": 1,
                    "ret": 0x00090000,
                    "err_after": 999,
                    "err_changed": 0,
                    "norm": {"ret": "handle_id", "err_after": "ignore"},
                },
                {
                    "type": "case",
                    "id": "loader.gmh_same",
                    "group": "loader",
                    "ok": 1,
                    "ret": 0x00090000,
                    "err_after": 0,
                    "err_changed": 0,
                    "norm": {"ret": "handle_id"},
                },
                {"type": "summary", "total": 2},
            ],
        )

        report = cmp_mod.compare_runs(cmp_mod.parse_jsonl(ref_path), cmp_mod.parse_jsonl(tgt_path))
        self.assertTrue(report["passed"])
        self.assertEqual(report["counts"]["MATCH"], 2)

    def test_handle_aliasing_mismatch_detected(self) -> None:
        ref_path = self._p("ref.jsonl")
        tgt_path = self._p("tgt.jsonl")
        _write_jsonl(
            ref_path,
            [
                {"type": "meta", "schema": 1, "profile": "ce6"},
                {"type": "case", "id": "h1", "group": "loader", "ret": 0x10000, "norm": {"ret": "handle_id"}},
                {"type": "case", "id": "h2", "group": "loader", "ret": 0x10000, "norm": {"ret": "handle_id"}},
                {"type": "summary", "total": 2},
            ],
        )
        _write_jsonl(
            tgt_path,
            [
                {"type": "meta", "schema": 1, "profile": "armnt"},
                {"type": "case", "id": "h1", "group": "loader", "ret": 0x10000, "norm": {"ret": "handle_id"}},
                {"type": "case", "id": "h2", "group": "loader", "ret": 0x20000, "norm": {"ret": "handle_id"}},
                {"type": "summary", "total": 2},
            ],
        )
        report = cmp_mod.compare_runs(cmp_mod.parse_jsonl(ref_path), cmp_mod.parse_jsonl(tgt_path))
        self.assertFalse(report["passed"])
        self.assertEqual(report["counts"]["MISMATCH"], 1)
        self.assertEqual(report["results"][1].diffs[0].ref_norm, "H1")
        self.assertEqual(report["results"][1].diffs[0].target_norm, "H2")

    def test_allowlist_partial_field_vs_full_cover(self) -> None:
        ref_path = self._p("ref.jsonl")
        tgt_path = self._p("tgt.jsonl")
        allow_path = self._p("allow.json")
        with open(allow_path, "w", encoding="utf-8") as f:
            json.dump(
                {
                    "schema_version": 1,
                    "rules": [
                        {"id": "sys.info", "fields": ["out"], "reason": "CPU count differs"}
                    ],
                },
                f,
            )
        _write_jsonl(
            ref_path,
            [
                {"type": "meta", "schema": 1, "profile": "ce"},
                {"type": "case", "id": "sys.info", "group": "sys", "ok": 1, "out": "ARM;1"},
                {"type": "case", "id": "sys.other", "group": "sys", "ok": 1, "out": "A"},
                {"type": "summary", "total": 2},
            ],
        )
        _write_jsonl(
            tgt_path,
            [
                {"type": "meta", "schema": 1, "profile": "armnt"},
                {"type": "case", "id": "sys.info", "group": "sys", "ok": 1, "out": "ARM;4"},
                {"type": "case", "id": "sys.other", "group": "sys", "ok": 1, "out": "B"},
                {"type": "summary", "total": 2},
            ],
        )
        rules, errs = cmp_mod.load_allowlist(allow_path)
        self.assertEqual(errs, [])
        report = cmp_mod.compare_runs(cmp_mod.parse_jsonl(ref_path), cmp_mod.parse_jsonl(tgt_path), rules)
        self.assertFalse(report["passed"])
        self.assertEqual(report["counts"]["ALLOWED_DIFF"], 1)
        self.assertEqual(report["counts"]["MISMATCH"], 1)

    def test_incomplete_target_run_fails_and_reports_written(self) -> None:
        ref_path = self._p("ref.jsonl")
        tgt_path = self._p("tgt.jsonl")
        md_out = self._p("out.md")
        json_out = self._p("out.json")
        _write_jsonl(
            ref_path,
            [
                {"type": "meta", "schema": 1, "profile": "ce"},
                {"type": "case", "id": "fs.find_nomatch", "group": "fs", "ok": 1, "err_after": 18},
                {"type": "summary", "total": 1},
            ],
        )
        _write_jsonl(
            tgt_path,
            [
                {"type": "meta", "schema": 1, "profile": "armnt"},
                {"type": "case", "id": "fs.find_nomatch", "group": "fs", "ok": 1, "err_after": 18},
                # missing summary (simulates crash before completion)
            ],
        )
        rc = cmp_mod.main(["--ref", ref_path, "--target", tgt_path, "--md-out", md_out, "--json-out", json_out])
        self.assertEqual(rc, 1)
        self.assertTrue(os.path.isfile(md_out))
        self.assertTrue(os.path.isfile(json_out))
        with open(json_out, "r", encoding="utf-8") as f:
            parsed = json.load(f)
        self.assertFalse(parsed["passed"])
        self.assertFalse(parsed["target_completed"])

    def test_err_after_ignore_implies_err_changed_ignore_unless_overridden(self) -> None:
        ref_path = self._p("ref.jsonl")
        tgt_path = self._p("tgt.jsonl")
        _write_jsonl(
            ref_path,
            [
                {"type": "meta", "schema": 1, "profile": "ce6"},
                {
                    "type": "case",
                    "id": "fs.mkdir_new",
                    "group": "fs",
                    "ok": 1,
                    "ret": 1,
                    "err_after": 0,
                    "err_changed": 1,
                    "norm": {"err_after": "ignore"},
                },
                {
                    "type": "case",
                    "id": "sys.strict_err_changed",
                    "group": "sys",
                    "ok": 1,
                    "ret": 1,
                    "err_after": 0,
                    "err_changed": 1,
                    "norm": {"err_after": "ignore", "err_changed": "exact"},
                },
                {"type": "summary", "total": 2},
            ],
        )
        _write_jsonl(
            tgt_path,
            [
                {"type": "meta", "schema": 1, "profile": "armnt_wcecl"},
                {
                    "type": "case",
                    "id": "fs.mkdir_new",
                    "group": "fs",
                    "ok": 1,
                    "ret": 1,
                    "err_after": 324478056,
                    "err_changed": 0,
                    "norm": {"err_after": "ignore"},
                },
                {
                    "type": "case",
                    "id": "sys.strict_err_changed",
                    "group": "sys",
                    "ok": 1,
                    "ret": 1,
                    "err_after": 324478056,
                    "err_changed": 0,
                    "norm": {"err_after": "ignore", "err_changed": "exact"},
                },
                {"type": "summary", "total": 2},
            ],
        )

        report = cmp_mod.compare_runs(cmp_mod.parse_jsonl(ref_path), cmp_mod.parse_jsonl(tgt_path))
        self.assertFalse(report["passed"])
        self.assertEqual(report["counts"]["MATCH"], 1)
        self.assertEqual(report["counts"]["MISMATCH"], 1)
        self.assertEqual(report["results"][0].status, "MATCH")
        self.assertEqual(report["results"][1].status, "MISMATCH")
        self.assertEqual(len(report["results"][1].diffs), 1)
        self.assertEqual(report["results"][1].diffs[0].field, "err_changed")
        self.assertEqual(report["results"][1].diffs[0].norm_mode, "exact")
        self.assertEqual(report["results"][1].diffs[0].ref_norm, 1)
        self.assertEqual(report["results"][1].diffs[0].target_norm, 0)


if __name__ == "__main__":
    unittest.main()
