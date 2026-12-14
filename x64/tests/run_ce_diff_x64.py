#!/usr/bin/env python3
"""Run WinCE ARMv4 ce_diff_probe.exe on wcecl_x64.exe and compare against CE 6.0 baseline."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
DEFAULT_GROUPS = (
    "loader,fs,abi_sys,reg_ui,sync_thread,str_time,"
    "res_gdi_wnd,file_io_ext,wnd_msg,gdi_draw,crt_abi,menu_ctl"
)


def parse_jsonl_records(path: Path) -> tuple[dict | None, list[dict], dict | None]:
    meta: dict | None = None
    cases: list[dict] = []
    summary: dict | None = None
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line:
            continue
        obj = json.loads(line)
        rec_type = obj.get("type")
        if rec_type == "meta":
            meta = obj
        elif rec_type == "case":
            cases.append(obj)
        elif rec_type == "summary":
            summary = obj
    return meta, cases, summary


def write_jsonl(path: Path, meta: dict, cases: list[dict]) -> None:
    ok_count = sum(1 for c in cases if c.get("ok"))
    fail_count = len(cases) - ok_count
    summary = {"type": "summary", "total": len(cases), "ok": ok_count, "fail": fail_count}
    lines = [json.dumps(meta, ensure_ascii=False)]
    lines.extend(json.dumps(c, ensure_ascii=False) for c in cases)
    lines.append(json.dumps(summary, ensure_ascii=False))
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--wcecl", type=Path, default=REPO / "x64" / "build" / "wcecl_x64.exe")
    ap.add_argument("--probe", type=Path, default=REPO / "tests" / "ce_diff" / "dist" / "ce_diff_probe.exe")
    ap.add_argument("--ref", type=Path, default=REPO / "tests" / "ce_diff" / "baselines" / "navi_ce6.jsonl")
    ap.add_argument("--allowlist", type=Path, default=REPO / "compatibility" / "diff_allowlist.json")
    ap.add_argument("--groups", default=DEFAULT_GROUPS)
    ap.add_argument("--out-dir", type=Path, default=REPO / "x64" / "build" / "ce_diff_x64")
    ap.add_argument("--timeout", type=int, default=30)
    ap.add_argument("--verbose", action="store_true")
    args = ap.parse_args()
    args.wcecl = args.wcecl.resolve()
    args.probe = args.probe.resolve()
    args.ref = args.ref.resolve()
    args.allowlist = args.allowlist.resolve()
    args.out_dir = args.out_dir.resolve()

    groups = [g.strip() for g in args.groups.split(",") if g.strip()]
    if not groups:
        sys.stderr.write("error: no groups specified\n")
        return 2

    args.out_dir.mkdir(parents=True, exist_ok=True)
    merged_meta: dict | None = None
    merged_cases: list[dict] = []

    for group in groups:
        out_jsonl = args.out_dir / f"group_{group}.jsonl"
        if out_jsonl.exists():
            out_jsonl.unlink()
        cmd = [str(args.wcecl)]
        if args.verbose:
            cmd.append("--verbose")
        cmd.extend([
            str(args.probe),
            "--no-ui",
            "--group", group,
            "--profile", "wcecl_x64",
            "--out", str(out_jsonl),
        ])
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=args.timeout)
        if proc.returncode not in (0, 1):
            sys.stderr.write(f"FAIL: group={group} crashed with rc={proc.returncode}\n{proc.stdout}\n{proc.stderr}\n")
            return 1
        if not out_jsonl.is_file():
            sys.stderr.write(f"FAIL: group={group} did not produce {out_jsonl}\n{proc.stdout}\n{proc.stderr}\n")
            return 1
        meta, cases, summary = parse_jsonl_records(out_jsonl)
        if meta is None or summary is None:
            sys.stderr.write(f"FAIL: group={group} produced incomplete JSONL (meta={meta is not None}, summary={summary is not None})\n")
            return 1
        if merged_meta is None:
            merged_meta = meta
        merged_cases.extend(cases)
        print(f"[x64 ce_diff] group={group}: {len(cases)} cases (rc={proc.returncode})")

    assert merged_meta is not None
    target_jsonl = args.out_dir / "x64_merged.jsonl"
    write_jsonl(target_jsonl, merged_meta, merged_cases)

    ref_meta, ref_cases, _ = parse_jsonl_records(args.ref)
    if ref_meta is None:
        sys.stderr.write(f"error: invalid reference baseline {args.ref}\n")
        return 2
    selected = set(groups)
    filtered_ref_cases = [c for c in ref_cases if c.get("group") in selected]
    ref_filtered = args.out_dir / "ref_filtered.jsonl"
    write_jsonl(ref_filtered, ref_meta, filtered_ref_cases)

    cmp_cmd = [
        sys.executable,
        str(REPO / "scripts" / "ce_diff_compare.py"),
        "--ref", str(ref_filtered),
        "--target", str(target_jsonl),
        "--allowlist", str(args.allowlist),
        "--md-out", str(args.out_dir / "diff_report.md"),
        "--json-out", str(args.out_dir / "diff_report.json"),
    ]
    cmp_proc = subprocess.run(cmp_cmd)
    return cmp_proc.returncode


if __name__ == "__main__":
    raise SystemExit(main())
