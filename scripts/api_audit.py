#!/usr/bin/env python3
"""Audit WCECL API status catalog, built DLL EAT/A32 veneers, stub candidates, and docs/API_COMPATIBILITY.md.

Usage:
    python3 scripts/api_audit.py [--dist dist] [--stub-candidates] [--write-report | --check-report]
"""

from __future__ import annotations

import argparse
import glob
import os
import re
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

from wce_compat import (  # noqa: E402
    A32_DIRECT_ONLY_REQUIRED,
    SHIM_SPECS,
    VALID_STATUSES,
    ReferenceAuditResult,
    ResolvedApi,
    ShimSpec,
    audit_catalog_against_reference,
    is_align_a32_veneer,
    is_direct_a32_veneer,
    is_valid_a32_veneer,
    load_catalog,
    load_reference_manifests,
    read_pe_exports_and_veneers,
)


def audit_built_dll(entries: list[ResolvedApi], dll_path: str, spec: ShimSpec) -> list[str]:
    errors: list[str] = []
    if not os.path.isfile(dll_path):
        return [f"{spec.wince_dll}: built DLL not found: {dll_path}"]

    try:
        by_name, _ = read_pe_exports_and_veneers(dll_path)
    except (OSError, ValueError) as exc:
        return [f"{spec.wince_dll}: failed parsing {dll_path}: {exc}"]

    expected_names: set[str] = set()
    for entry in entries:
        if entry.status == "MISSING" or not entry.name:
            continue
        expected_names.add(entry.name)
        pe_exp = by_name.get(entry.name)
        if pe_exp is None:
            errors.append(f"{entry.key}: missing from built EAT of {spec.shim_dll}")
            continue
        if entry.ordinal_mode == "FIXED" and pe_exp.ordinal != entry.ordinal:
            errors.append(f"{entry.key}: EAT ordinal={pe_exp.ordinal}, expected @{entry.ordinal}")
        if entry.kind == "FUNCTION":
            if pe_exp.rva & 1:
                errors.append(f"{entry.key}: code export RVA=0x{pe_exp.rva:X} has odd bit0 (missing A32 veneer)")
            elif not pe_exp.is_forwarder:
                if entry.name in A32_DIRECT_ONLY_REQUIRED:
                    if not is_direct_a32_veneer(pe_exp.first_words):
                        errors.append(f"{entry.key}: RVA=0x{pe_exp.rva:X} must use a direct 12-byte A32 veneer")
                elif not is_valid_a32_veneer(pe_exp.first_words):
                    errors.append(f"{entry.key}: RVA=0x{pe_exp.rva:X} does not start with valid A32 veneer")
                elif is_align_a32_veneer(pe_exp.first_words) and pe_exp.align_target_valid is False:
                    errors.append(f"{entry.key}: RVA=0x{pe_exp.rva:X} aligning veneer branches to invalid helper")

    extra_names = sorted(set(by_name.keys()) - expected_names)
    if extra_names:
        errors.append(f"{spec.wince_dll}: built {spec.shim_dll} has extra exports not in {spec.def_file}: {extra_names[:10]}")
    return errors


def find_stub_candidates(entries: list[ResolvedApi], repo_root: str, spec: ShimSpec) -> list[str]:
    warnings: list[str] = []
    abs_dir = os.path.join(repo_root, spec.src_dir)
    stub_syms: set[str] = set()
    for cpp_path in sorted(glob.glob(os.path.join(abs_dir, "*.cpp"))):
        with open(cpp_path, "r", encoding="utf-8", errors="replace") as f:
            raw = f.read()
        text = re.sub(r"//[^\n]*|/\*.*?\*/", "", raw, flags=re.DOTALL)
        for m in re.finditer(
            r"^\s*(?:StubSilent|Stub)(?:Ex)?\s*\([^,)]*,\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)"
            r"|^\s*(?:StubSilent|Stub)\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)",
            text,
            re.MULTILINE,
        ):
            sym = m.group(1) or m.group(2)
            if sym:
                stub_syms.add(sym)
        for m in re.finditer(
            r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\([^;{}()]*\)\s*(?:const\s+|noexcept\s*)*\{([^{}]{0,320})\}",
            text,
        ):
            fn, body = m.group(1), m.group(2)
            if any(
                token in body
                for token in (
                    "ResolveProc(",
                    "GetProcAddress(",
                    "WCE_RESOLVE_PROC_CACHED(",
                    "WCE_RESOLVE_CORE_PROC_CACHED(",
                    "WceResolveProcCached(",
                    "WceResolveCoreProcCached(",
                )
            ):
                continue
            if any(
                marker in body
                for marker in (
                    "ERROR_CALL_NOT_IMPLEMENTED",
                    "E_NOTIMPL",
                    "WSAEOPNOTSUPP",
                    "return FALSE; /* stub",
                    "no-op",
                )
            ):
                stub_syms.add(fn)

    for entry in entries:
        if entry.symbol in stub_syms and entry.status in ("UNKNOWN", "IMPLEMENTED"):
            warnings.append(
                f"WARN {entry.key} (symbol={entry.symbol}) looks like a stub in {spec.src_dir} but status={entry.status}"
            )
    return warnings


def render_report(
    catalog: dict[str, list[ResolvedApi]],
    ref_results: dict[str, ReferenceAuditResult] | None = None,
) -> str:
    summary_keys = (
        *VALID_STATUSES,
        "wince_total",
        "internal",
        "deferred",
        "out_of_scope",
        "ADAPTED",
        "FORWARDED",
        "CE_MATCH",
        "INTENTIONAL_DIFF",
        "CE_MISMATCH",
        "UNTESTED",
    )
    totals: dict[str, int] = {k: 0 for k in summary_keys}
    notable: dict[str, list[ResolvedApi]] = {
        "STUB_SUCCESS": [],
        "STUB_FAILURE": [],
        "PARTIAL": [],
        "DEFERRED": [],
    }
    rows: list[tuple[ShimSpec, dict[str, int]]] = []

    for spec in SHIM_SPECS:
        row: dict[str, int] = {k: 0 for k in summary_keys}
        for entry in catalog[spec.wince_dll]:
            if entry.disposition == "INTERNAL":
                row["internal"] += 1
                totals["internal"] += 1
                continue
            row["wince_total"] += 1
            totals["wince_total"] += 1
            row[entry.status] += 1
            totals[entry.status] += 1
            if entry.impl_kind in row:
                row[entry.impl_kind] += 1
                totals[entry.impl_kind] += 1
            if entry.diff_status in row:
                row[entry.diff_status] += 1
                totals[entry.diff_status] += 1
            if entry.disposition == "DEFERRED":
                row["deferred"] += 1
                totals["deferred"] += 1
                notable["DEFERRED"].append(entry)
            elif entry.disposition == "OUT_OF_SCOPE":
                row["out_of_scope"] += 1
                totals["out_of_scope"] += 1
            if entry.disposition != "DEFERRED" and entry.status in ("STUB_SUCCESS", "STUB_FAILURE", "PARTIAL"):
                notable[entry.status].append(entry)
        rows.append((spec, row))

    def fmt_pct(impl_cnt: int, wince_cnt: int, oos_cnt: int) -> str:
        denom = wince_cnt - oos_cnt
        return f"{(100.0 * impl_cnt / denom):.1f}%" if denom > 0 else "N/A"

    lines = [
        "<!-- Auto-generated by scripts/api_audit.py from wcecl/*/*.def and compatibility/api_status.json. Do not edit manually. -->",
        "",
        "# WCECL API Compatibility Report",
        "",
        "## Coverage Model & Caveats",
        "",
        "- **Source of truth**: Full export definitions come from `wcecl/*/*.def`; only reviewed/non-default classifications live in [`compatibility/api_status.json`](../compatibility/api_status.json) (unlisted exports default to `UNKNOWN`).",
        "- **Denominator (`WinCE Exports`)**: All `.def` exports excluding `disposition = INTERNAL` helpers (`WceclResolveReadPathW`, `WceclInitAudioSession`).",
        "- **Implementation coverage (`Impl %`)**: Only exports explicitly marked `IMPLEMENTED` count toward `Impl %`; `UNKNOWN`, `PARTIAL`, `STUB_SUCCESS`, and `STUB_FAILURE` never inflate coverage.",
        "- **Out-of-band runtime subsystems**: A32 VEH (`KDataStruct` / `.pdata` SEH / `MRC p15`), RunPE, VFS, and the persistent DLL cache are documented in [`docs/architecture.md`](architecture.md).",
        "",
        "## Summary by Shim DLL",
        "",
        "| WinCE DLL | Shim DLL | WinCE Exports | Internal | IMPLEMENTED | PARTIAL | STUB_SUCCESS | STUB_FAILURE | MISSING | UNKNOWN | DEFERRED | Impl % |",
        "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for spec, r in rows:
        pct = fmt_pct(r["IMPLEMENTED"], r["wince_total"], r["out_of_scope"])
        lines.append(
            f"| `{spec.wince_dll}` | `{spec.shim_dll}` | {r['wince_total']} | {r['internal']} | "
            f"{r['IMPLEMENTED']} | {r['PARTIAL']} | {r['STUB_SUCCESS']} | {r['STUB_FAILURE']} | "
            f"{r['MISSING']} | {r['UNKNOWN']} | {r['deferred']} | {pct} |"
        )
    tot_pct = fmt_pct(totals["IMPLEMENTED"], totals["wince_total"], totals["out_of_scope"])
    lines.append(
        f"| **Total** | **{len(rows)} shims** | **{totals['wince_total']}** | **{totals['internal']}** | "
        f"**{totals['IMPLEMENTED']}** | **{totals['PARTIAL']}** | **{totals['STUB_SUCCESS']}** | "
        f"**{totals['STUB_FAILURE']}** | **{totals['MISSING']}** | **{totals['UNKNOWN']}** | **{totals['deferred']}** | **{tot_pct}** |"
    )

    if ref_results:
        lines.extend([
            "",
            "## Reference Export Coverage (vs WinCE Reference Manifests)",
            "",
            "Compares `wcecl/*/*.def` against [`compatibility/reference_exports/`](../compatibility/reference_exports/README.md) (mingw-w64 `libce` + CE 6.0 ARM ROM EAT + CeGCC). Run `python3 scripts/api_audit.py --check-reference` for details.",
            "",
            "| WinCE DLL | Ref Exports | Matched | Missing Exports | Missing Ordinals | Ordinal Mismatches | Surface % |",
            "|---|---:|---:|---:|---:|---:|---:|",
        ])
        ref_tot = ref_match = ref_miss = ref_mord = ref_mmis = 0
        for spec in SHIM_SPECS:
            rr = ref_results.get(spec.wince_dll)
            if rr is None:
                continue
            ref_tot += rr.ref_total
            ref_match += rr.matched
            ref_miss += len(rr.missing_exports)
            ref_mord += len(rr.missing_ordinals)
            ref_mmis += len(rr.ordinal_mismatches)
            present = rr.ref_total - len(rr.missing_exports)
            pct = f"{(100.0 * present / rr.ref_total):.1f}%" if rr.ref_total else "N/A"
            lines.append(
                f"| `{spec.wince_dll}` | {rr.ref_total} | {rr.matched} | {len(rr.missing_exports)} | "
                f"{len(rr.missing_ordinals)} | {len(rr.ordinal_mismatches)} | {pct} |"
            )
        tot_present = ref_tot - ref_miss
        tot_ref_pct = f"{(100.0 * tot_present / ref_tot):.1f}%" if ref_tot else "N/A"
        lines.append(
            f"| **Total** | **{ref_tot}** | **{ref_match}** | **{ref_miss}** | "
            f"**{ref_mord}** | **{ref_mmis}** | **{tot_ref_pct}** |"
        )

    lines.extend([
        "",
        "## Implementation Kind & Differential Verification Summary",
        "",
        "| WinCE DLL | WinCE Exports | ADAPTED | FORWARDED | CE_MATCH | INTENTIONAL_DIFF | CE_MISMATCH | UNTESTED |",
        "|---|---:|---:|---:|---:|---:|---:|---:|",
    ])
    for spec, r in rows:
        lines.append(
            f"| `{spec.wince_dll}` | {r['wince_total']} | {r['ADAPTED']} | {r['FORWARDED']} | "
            f"{r['CE_MATCH']} | {r['INTENTIONAL_DIFF']} | {r['CE_MISMATCH']} | {r['UNTESTED']} |"
        )
    lines.append(
        f"| **Total** | **{totals['wince_total']}** | **{totals['ADAPTED']}** | **{totals['FORWARDED']}** | "
        f"**{totals['CE_MATCH']}** | **{totals['INTENTIONAL_DIFF']}** | **{totals['CE_MISMATCH']}** | **{totals['UNTESTED']}** |"
    )

    sections = (
        ("Active Silent-Success Stubs (`STUB_SUCCESS`)", "STUB_SUCCESS"),
        ("Active Failure Stubs (`STUB_FAILURE`)", "STUB_FAILURE"),
        ("Partial / Issue-Tracked APIs (`PARTIAL`)", "PARTIAL"),
        ("Deferred Roadmap APIs (`DEFERRED`)", "DEFERRED"),
    )
    for title, sec_key in sections:
        items = sorted(notable[sec_key], key=lambda e: e.key.lower())
        lines.extend(["", f"## {title} ({len(items)})", ""])
        if not items:
            lines.append("_None currently recorded._")
            continue
        lines.append("| API | Ordinal | Status | Issue | Note |")
        lines.append("|---|---|---|---|---|")
        for e in items:
            ord_str = f"@{e.ordinal}" if e.ordinal is not None else "AUTO"
            iss_str = f"#{e.issue}" if e.issue is not None else "-"
            note_str = e.note or "-"
            lines.append(f"| `{e.key}` | `{ord_str}` | `{e.status}` | {iss_str} | {note_str} |")

    lines.append("")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="Audit WCECL API catalog, built DLL EAT/veneers, stubs, and report.")
    parser.add_argument("--repo-root", default=os.path.normpath(os.path.join(SCRIPT_DIR, "..")))
    parser.add_argument("--status", help="Path to api_status.json (default: compatibility/api_status.json)")
    parser.add_argument("--dist", help="Optional dist directory containing built ARMNT DLLs")
    parser.add_argument("--stub-candidates", action="store_true", help="Warn on obvious source stubs still marked UNKNOWN or IMPLEMENTED")
    parser.add_argument("--report-out", default="docs/API_COMPATIBILITY.md", help="Report path (default: docs/API_COMPATIBILITY.md)")
    parser.add_argument("--write-report", action="store_true", help="Regenerate Markdown compatibility report")
    parser.add_argument("--check-report", action="store_true", help="Fail if Markdown compatibility report is missing or stale")
    parser.add_argument("--reference-dir", help="Path to WinCE reference export manifests (default: compatibility/reference_exports)")
    parser.add_argument("--check-reference", action="store_true", help="Report missing exports and ordinal discrepancies vs reference manifests")
    parser.add_argument("--strict-reference", action="store_true", help="Fail (exit 1) if any missing exports or ordinal discrepancies exist vs reference manifests")
    parser.add_argument("--list-missing", type=int, default=0, metavar="N", help="With --check-reference, print up to N missing exports and ordinal issues per DLL")
    args = parser.parse_args()

    catalog, errors = load_catalog(args.repo_root, args.status)
    dist_dir = os.path.join(args.repo_root, args.dist) if args.dist and not os.path.isabs(args.dist) else args.dist
    report_path = os.path.join(args.repo_root, args.report_out) if not os.path.isabs(args.report_out) else args.report_out
    ref_dir = (
        os.path.join(args.repo_root, args.reference_dir)
        if args.reference_dir and not os.path.isabs(args.reference_dir)
        else args.reference_dir
    )

    warnings: list[str] = []
    if dist_dir:
        for spec in SHIM_SPECS:
            errors.extend(audit_built_dll(catalog[spec.wince_dll], os.path.join(dist_dir, spec.shim_dll), spec))

    if args.stub_candidates:
        for spec in SHIM_SPECS:
            warnings.extend(find_stub_candidates(catalog[spec.wince_dll], args.repo_root, spec))

    ref_results: dict[str, ReferenceAuditResult] = {}
    need_ref = args.check_reference or args.strict_reference or args.write_report or args.check_report or bool(args.reference_dir)
    if need_ref:
        manifests, ref_errors = load_reference_manifests(args.repo_root, ref_dir)
        errors.extend(ref_errors)
        for spec in SHIM_SPECS:
            manifest = manifests.get(spec.wince_dll)
            if manifest is not None:
                ref_results[spec.wince_dll] = audit_catalog_against_reference(catalog[spec.wince_dll], manifest)

    if args.check_reference or args.strict_reference:
        if not ref_results:
            errors.append("no reference export manifests found")
        else:
            print("Reference export audit:")
            print(f"  {'DLL':<14} {'Ref':>5} {'Match':>6} {'MissExp':>8} {'MissOrd':>8} {'OrdMis':>7}")
            tot_ref = tot_match = tot_miss = tot_mord = tot_mmis = 0
            for spec in SHIM_SPECS:
                rr = ref_results.get(spec.wince_dll)
                if rr is None:
                    continue
                tot_ref += rr.ref_total
                tot_match += rr.matched
                tot_miss += len(rr.missing_exports)
                tot_mord += len(rr.missing_ordinals)
                tot_mmis += len(rr.ordinal_mismatches)
                print(
                    f"  {spec.wince_dll:<14} {rr.ref_total:>5} {rr.matched:>6} "
                    f"{len(rr.missing_exports):>8} {len(rr.missing_ordinals):>8} {len(rr.ordinal_mismatches):>7}"
                )
                if args.list_missing > 0:
                    for rexp in rr.missing_exports[: args.list_missing]:
                        ord_s = f"@{rexp.ordinal}" if rexp.ordinal is not None else "-"
                        print(f"    MISSING_EXPORT   {spec.wince_dll}!{rexp.name or ord_s} ({ord_s})")
                    for rexp, entry in rr.missing_ordinals[: args.list_missing]:
                        print(f"    ORDINAL_MISSING  {entry.key} (ref @{rexp.ordinal} [{rexp.ordinal_kind}])")
                    for rexp, entry in rr.ordinal_mismatches[: args.list_missing]:
                        print(f"    ORDINAL_MISMATCH {entry.key} (wcecl @{entry.ordinal}, ref @{rexp.ordinal} [{rexp.ordinal_kind}])")
                if args.strict_reference:
                    if rr.missing_exports:
                        errors.append(f"{spec.wince_dll}: {len(rr.missing_exports)} missing reference export(s)")
                    if rr.missing_ordinals:
                        errors.append(f"{spec.wince_dll}: {len(rr.missing_ordinals)} missing reference ordinal(s)")
                    if rr.ordinal_mismatches:
                        errors.append(f"{spec.wince_dll}: {len(rr.ordinal_mismatches)} ordinal mismatch(es) vs reference")
            print(f"  {'TOTAL':<14} {tot_ref:>5} {tot_match:>6} {tot_miss:>8} {tot_mord:>8} {tot_mmis:>7}")

    if args.write_report or args.check_report:
        rendered = render_report(catalog, ref_results=ref_results or None)
        if args.write_report and not errors:
            with open(report_path, "w", encoding="utf-8") as f:
                f.write(rendered)
            print(f"Generated {os.path.relpath(report_path, args.repo_root)}")
        if args.check_report:
            if not os.path.isfile(report_path):
                errors.append(f"missing generated report: {args.report_out}")
            else:
                with open(report_path, "r", encoding="utf-8") as f:
                    if f.read() != rendered:
                        errors.append(f"{args.report_out} is out of date; run: python3 scripts/api_audit.py --write-report")

    total = sum(len(v) for v in catalog.values())
    annotated = sum(1 for entries in catalog.values() for e in entries if e.status != "UNKNOWN" or e.disposition != "ACTIVE")

    for w in warnings:
        print(w)
    for err in errors:
        print(f"ERROR {err}", file=sys.stderr)

    print(
        f"API audit summary: shims={len(SHIM_SPECS)} total={total} annotated={annotated} "
        f"warnings={len(warnings)} errors={len(errors)}"
        + (f" dist={dist_dir}" if dist_dir else "")
    )
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
