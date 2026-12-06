#!/usr/bin/env python3
"""Compare native Windows CE reference JSONL logs against WCECL/ARMNT JSONL logs.

Usage:
    python3 scripts/ce_diff_compare.py --ref ce_ref.jsonl --target wcecl.jsonl \
        [--allowlist compatibility/diff_allowlist.json] [--md-out report.md] [--json-out report.json]
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass, field
import fnmatch
import json
import os
import sys
from typing import Any

COMPARED_FIELDS = ("ok", "ret", "err_after", "err_changed", "out", "hex")
VALID_NORM_MODES = frozenset({"exact", "bool_nonzero", "positive", "handle_id", "ignore"})
INVALID_HANDLE_VALS = frozenset({-1, 0xFFFFFFFF})


@dataclass
class JsonlRun:
    path: str
    meta: dict[str, Any] = field(default_factory=dict)
    cases: dict[str, dict[str, Any]] = field(default_factory=dict)
    case_order: list[str] = field(default_factory=list)
    summary: dict[str, Any] | None = None
    completed: bool = False
    errors: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class AllowRule:
    pattern: str
    fields: tuple[str, ...] | None
    reason: str


@dataclass(frozen=True)
class FieldDiff:
    field: str
    norm_mode: str
    ref_raw: Any
    target_raw: Any
    ref_norm: Any
    target_norm: Any


@dataclass(frozen=True)
class CaseResult:
    case_id: str
    group: str
    status: str  # MATCH, ALLOWED_DIFF, MISMATCH, MISSING_IN_TARGET, EXTRA_IN_TARGET
    diffs: tuple[FieldDiff, ...] = ()
    reasons: tuple[str, ...] = ()


def parse_jsonl(path: str) -> JsonlRun:
    """Parse a differential probe JSONL stream and check structural completeness."""
    run = JsonlRun(path=path)
    if not os.path.isfile(path):
        run.errors.append(f"file not found: {path}")
        return run

    with open(path, "r", encoding="utf-8") as f:
        for line_no, raw_line in enumerate(f, start=1):
            text = raw_line.strip()
            if not text:
                continue
            try:
                obj = json.loads(text)
            except json.JSONDecodeError as exc:
                run.errors.append(f"{path}:{line_no}: invalid JSON: {exc}")
                continue
            if not isinstance(obj, dict):
                run.errors.append(f"{path}:{line_no}: line must be a JSON object")
                continue

            rec_type = obj.get("type")
            if rec_type == "meta":
                run.meta = obj
            elif rec_type == "case":
                case_id = obj.get("id")
                if not isinstance(case_id, str) or not case_id:
                    run.errors.append(f"{path}:{line_no}: case missing non-empty string 'id'")
                    continue
                if case_id in run.cases:
                    run.errors.append(f"{path}:{line_no}: duplicate case id {case_id!r}")
                    continue
                run.cases[case_id] = obj
                run.case_order.append(case_id)
            elif rec_type == "summary":
                run.summary = obj
                run.completed = True
            else:
                run.errors.append(f"{path}:{line_no}: unknown record type {rec_type!r}")
    return run


def load_allowlist(path: str | None) -> tuple[list[AllowRule], list[str]]:
    """Load compatibility/diff_allowlist.json rules."""
    if not path:
        return [], []
    if not os.path.isfile(path):
        return [], [f"allowlist file not found: {path}"]
    try:
        with open(path, "r", encoding="utf-8") as f:
            root = json.load(f)
    except (OSError, json.JSONDecodeError) as exc:
        return [], [f"failed parsing allowlist {path}: {exc}"]

    if not isinstance(root, dict) or root.get("schema_version") != 1:
        return [], [f"{path}: expected object with schema_version=1"]
    raw_rules = root.get("rules")
    if not isinstance(raw_rules, list):
        return [], [f"{path}: 'rules' must be a list"]

    rules: list[AllowRule] = []
    errors: list[str] = []
    for idx, item in enumerate(raw_rules):
        if not isinstance(item, dict):
            errors.append(f"{path}: rule[{idx}] must be an object")
            continue
        pattern = item.get("id")
        reason = item.get("reason")
        fields = item.get("fields")
        if not isinstance(pattern, str) or not pattern:
            errors.append(f"{path}: rule[{idx}] requires non-empty string 'id'")
            continue
        if not isinstance(reason, str) or not reason.strip():
            errors.append(f"{path}: rule[{idx}] ({pattern}) requires non-empty 'reason'")
            continue
        if fields is not None:
            if not isinstance(fields, list) or not all(isinstance(x, str) and x for x in fields):
                errors.append(f"{path}: rule[{idx}] ({pattern}) 'fields' must be a list of strings")
                continue
            field_tuple = tuple(fields) if fields else None
        else:
            field_tuple = None
        rules.append(AllowRule(pattern=pattern, fields=field_tuple, reason=reason.strip()))
    return rules, errors


def _normalize_handle(val: Any, group_map: dict[int, str]) -> Any:
    if val is None or isinstance(val, bool) or not isinstance(val, int):
        return val
    if val == 0:
        return "NULL"
    if val in INVALID_HANDLE_VALS:
        return "INVALID"
    sym = group_map.get(val)
    if sym is None:
        sym = f"H{len(group_map) + 1}"
        group_map[val] = sym
    return sym


def normalize_value(val: Any, mode: str, group_map: dict[int, str]) -> Any:
    """Normalize a single field value according to the configured mode."""
    if mode == "exact":
        return val
    if mode == "ignore":
        return "<ignored>"
    if mode == "bool_nonzero":
        return None if val is None else bool(val)
    if mode == "positive":
        if val is None or isinstance(val, bool) or not isinstance(val, (int, float)):
            return False
        return val > 0
    if mode == "handle_id":
        return _normalize_handle(val, group_map)
    return val


def _resolve_norm_mode(ref_case: dict[str, Any], target_case: dict[str, Any], field_name: str) -> str:
    for case in (ref_case, target_case):
        norm = case.get("norm")
        if isinstance(norm, dict) and field_name in norm:
            mode = norm[field_name]
            if mode in VALID_NORM_MODES:
                return mode
    if field_name == "err_changed":
        if _resolve_norm_mode(ref_case, target_case, "err_after") == "ignore":
            return "ignore"
    return "exact"


def _match_allowlist(case_id: str, diff_fields: list[str], rules: list[AllowRule]) -> tuple[bool, tuple[str, ...]]:
    matched_rules = [r for r in rules if fnmatch.fnmatch(case_id, r.pattern)]
    if not matched_rules:
        return False, ()

    covered: set[str] = set()
    reasons: list[str] = []
    for rule in matched_rules:
        if rule.fields is None:
            covered.update(diff_fields)
            reasons.append(rule.reason)
        else:
            overlap = set(rule.fields) & set(diff_fields)
            if overlap:
                covered.update(overlap)
                reasons.append(rule.reason)
    return set(diff_fields).issubset(covered), tuple(dict.fromkeys(reasons))


def compare_runs(
    ref: JsonlRun,
    target: JsonlRun,
    allow_rules: list[AllowRule] | None = None,
) -> dict[str, Any]:
    """Compare normalized reference and target differential probe logs."""
    rules = allow_rules or []
    ref_handles: dict[str, dict[int, str]] = {}
    tgt_handles: dict[str, dict[int, str]] = {}
    results: list[CaseResult] = []
    counts = {
        "MATCH": 0,
        "ALLOWED_DIFF": 0,
        "MISMATCH": 0,
        "MISSING_IN_TARGET": 0,
        "EXTRA_IN_TARGET": 0,
    }

    for case_id in ref.case_order:
        rc = ref.cases[case_id]
        group = str(rc.get("group") or "default")
        if case_id not in target.cases:
            results.append(CaseResult(case_id=case_id, group=group, status="MISSING_IN_TARGET"))
            counts["MISSING_IN_TARGET"] += 1
            continue

        tc = target.cases[case_id]
        r_map = ref_handles.setdefault(group, {})
        t_map = tgt_handles.setdefault(group, {})
        diffs: list[FieldDiff] = []

        for fld in COMPARED_FIELDS:
            mode = _resolve_norm_mode(rc, tc, fld)
            r_raw = rc.get(fld)
            t_raw = tc.get(fld)
            r_norm = normalize_value(r_raw, mode, r_map)
            t_norm = normalize_value(t_raw, mode, t_map)
            if r_norm != t_norm:
                diffs.append(
                    FieldDiff(
                        field=fld,
                        norm_mode=mode,
                        ref_raw=r_raw,
                        target_raw=t_raw,
                        ref_norm=r_norm,
                        target_norm=t_norm,
                    )
                )

        if not diffs:
            results.append(CaseResult(case_id=case_id, group=group, status="MATCH"))
            counts["MATCH"] += 1
            continue

        allowed, reasons = _match_allowlist(case_id, [d.field for d in diffs], rules)
        status = "ALLOWED_DIFF" if allowed else "MISMATCH"
        results.append(
            CaseResult(
                case_id=case_id,
                group=group,
                status=status,
                diffs=tuple(diffs),
                reasons=reasons,
            )
        )
        counts[status] += 1

    for case_id in target.case_order:
        if case_id not in ref.cases:
            tc = target.cases[case_id]
            group = str(tc.get("group") or "default")
            results.append(CaseResult(case_id=case_id, group=group, status="EXTRA_IN_TARGET"))
            counts["EXTRA_IN_TARGET"] += 1

    passed = (
        not ref.errors
        and not target.errors
        and target.completed
        and counts["MISMATCH"] == 0
        and counts["MISSING_IN_TARGET"] == 0
    )

    return {
        "passed": passed,
        "ref_meta": ref.meta,
        "target_meta": target.meta,
        "ref_completed": ref.completed,
        "target_completed": target.completed,
        "ref_errors": ref.errors,
        "target_errors": target.errors,
        "counts": counts,
        "results": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    """Render comparison results as a concise Markdown summary."""
    c = report["counts"]
    lines = [
        "# Windows CE vs WCECL Differential Comparison Report",
        "",
        f"- **Verdict**: {'PASS' if report['passed'] else 'FAIL'}",
        f"- **Ref profile**: `{report['ref_meta'].get('profile', 'unknown')}` "
        f"(completed={report['ref_completed']}, errors={len(report['ref_errors'])})",
        f"- **Target profile**: `{report['target_meta'].get('profile', 'unknown')}` "
        f"(completed={report['target_completed']}, errors={len(report['target_errors'])})",
        f"- **Summary**: MATCH={c['MATCH']}, ALLOWED_DIFF={c['ALLOWED_DIFF']}, "
        f"MISMATCH={c['MISMATCH']}, MISSING_IN_TARGET={c['MISSING_IN_TARGET']}, EXTRA_IN_TARGET={c['EXTRA_IN_TARGET']}",
        "",
    ]

    for label, errs in (("Reference parse errors", report["ref_errors"]), ("Target parse errors", report["target_errors"])):
        if errs:
            lines.append(f"## {label}")
            for err in errs:
                lines.append(f"- `{err}`")
            lines.append("")

    mismatches = [r for r in report["results"] if r.status in ("MISMATCH", "MISSING_IN_TARGET")]
    if mismatches:
        lines.append("## Behavioral Mismatches")
        lines.append("")
        lines.append("| Case | Group | Status | Field | Ref | Target |")
        lines.append("| --- | --- | --- | --- | --- | --- |")
        for res in mismatches:
            if not res.diffs:
                lines.append(f"| `{res.case_id}` | `{res.group}` | `{res.status}` | - | present | missing |")
            for d in res.diffs:
                lines.append(
                    f"| `{res.case_id}` | `{res.group}` | `{res.status}` | `{d.field}` ({d.norm_mode}) "
                    f"| `{d.ref_norm!r}` | `{d.target_norm!r}` |"
                )
        lines.append("")

    allowed = [r for r in report["results"] if r.status == "ALLOWED_DIFF"]
    if allowed:
        lines.append("## Allowed Differences")
        lines.append("")
        for res in allowed:
            fields = ", ".join(d.field for d in res.diffs)
            reasons = "; ".join(res.reasons)
            lines.append(f"- `{res.case_id}` ({fields}): {reasons}")
        lines.append("")

    return "\n".join(lines)


def build_json_report(report: dict[str, Any]) -> dict[str, Any]:
    """Convert internal report structure to JSON-serializable dictionary."""
    return {
        "passed": report["passed"],
        "ref_meta": report["ref_meta"],
        "target_meta": report["target_meta"],
        "ref_completed": report["ref_completed"],
        "target_completed": report["target_completed"],
        "ref_errors": report["ref_errors"],
        "target_errors": report["target_errors"],
        "counts": report["counts"],
        "results": [
            {
                "id": r.case_id,
                "group": r.group,
                "status": r.status,
                "reasons": list(r.reasons),
                "diffs": [
                    {
                        "field": d.field,
                        "norm_mode": d.norm_mode,
                        "ref_raw": d.ref_raw,
                        "target_raw": d.target_raw,
                        "ref_norm": d.ref_norm,
                        "target_norm": d.target_norm,
                    }
                    for d in r.diffs
                ],
            }
            for r in report["results"]
        ],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Compare native Windows CE JSONL probe output against WCECL/ARMNT JSONL output."
    )
    parser.add_argument("--ref", required=True, help="Reference Windows CE JSONL file")
    parser.add_argument("--target", required=True, help="Target WCECL/ARMNT JSONL file")
    parser.add_argument(
        "--allowlist",
        default=None,
        help="Optional diff allowlist JSON (defaults to compatibility/diff_allowlist.json if present)",
    )
    parser.add_argument("--md-out", help="Optional path to write Markdown report")
    parser.add_argument("--json-out", help="Optional path to write JSON report")
    args = parser.parse_args(argv)

    allow_path = args.allowlist
    if allow_path is None:
        default_allow = os.path.normpath(
            os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "compatibility", "diff_allowlist.json")
        )
        if os.path.isfile(default_allow):
            allow_path = default_allow

    rules, allow_errors = load_allowlist(allow_path)
    if allow_errors:
        for err in allow_errors:
            print(f"error: {err}", file=sys.stderr)
        return 2

    ref_run = parse_jsonl(args.ref)
    target_run = parse_jsonl(args.target)
    report = compare_runs(ref_run, target_run, rules)

    md_text = render_markdown(report)
    print(md_text)

    if args.md_out:
        with open(args.md_out, "w", encoding="utf-8") as f:
            f.write(md_text)
    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as f:
            json.dump(build_json_report(report), f, indent=2, ensure_ascii=False)
            f.write("\n")

    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
