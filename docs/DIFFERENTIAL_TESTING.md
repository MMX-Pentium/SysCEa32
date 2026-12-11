# Windows CE vs WCECL Differential Testing (Issue #72)

`ce_diff_probe.exe` is a single WinCE ARMv4 (`0x01C0`) binary (paired with `ce_diff_helper.dll`) that runs identically on native Windows CE / Windows Mobile / Device Emulator and on PELauncher + WCECL for ARMNT. Each run writes a machine-readable UTF-8 JSONL log recording return values, `GetLastError()` transitions, output buffers, and handle/pointer identity relationships.

## 1. Build the probe binaries

```bash
python3 tests/ce_diff/build.py
```

Outputs are generated in `tests/ce_diff/dist/` (pass `--deploy-dir <dir>` or set `WCECL_TESTAPPS_DIR` to copy them to a staging folder):
- `ce_diff_probe.exe`
- `ce_diff_helper.dll`
- `run_ce_diff_armnt.cmd` / `run_ce_diff_armnt.ps1`

## 2. Collect reference JSONL on native Windows CE / Device Emulator

1. Copy `ce_diff_probe.exe` and `ce_diff_helper.dll` into the same folder on the CE device or Device Emulator shared folder.
2. Double-tap `ce_diff_probe.exe` (no arguments required), or run from CE console/launcher:
   ```text
   ce_diff_probe.exe --profile wince6_pna --out \Storage Card\ce_diff_out.jsonl
   ```
   When launched with no arguments, output is written next to `ce_diff_probe.exe` as `ce_diff_out.jsonl`, and a completion dialog reports the case counts.
3. Optional flags:
   - `--no-ui` / `-q`: suppress the completion `MessageBoxW`
   - `--profile <name>`: tag the `meta` record (e.g. `ce5_emul`, `wm65_emul`, `ce6_pna`)
   - `--group <loader|fs|abi_sys|reg_ui|sync_thread|str_time|res_gdi_wnd|file_io_ext|wnd_msg|gdi_draw|crt_abi|menu_ctl>`: run only one probe group
   - `--out <path>`: override output JSONL path

## 3. Collect WCECL/ARMNT JSONL

Run on Windows 11 ARMNT in the staged folder containing `pelauncher_cli.exe`:

```cmd
run_ce_diff_armnt.cmd
```

This runs `ce_diff_probe.exe --no-ui --profile armnt_wcecl --out wcecl_diff_out.jsonl` via `pelauncher_cli.exe`.

## 4. Compare JSONL logs and inspect mismatches

```bash
python3 scripts/ce_diff_compare.py \
    --ref ce_diff_out.jsonl \
    --target wcecl_diff_out.jsonl \
    --md-out diff_report.md \
    --json-out diff_report.json
```

Known hardware/device variations (such as CPU count or display DPI/dimensions) are explicitly tracked in `compatibility/diff_allowlist.json` so behavioral regressions (`MISMATCH`) remain separated from environment differences (`ALLOWED_DIFF`).

Committed CE 6.0 reference logs live under `tests/ce_diff/baselines/` (`navi_ce6.jsonl` and `demu_ce6.jsonl`).

## 5. Prioritize targets from real CE apps

Use `scripts/check_wce_imports.py --top-apis` across real CE executables/DLLs to rank high-frequency WCECL exports and direct NT forwarders (`FORWARDED`):

```bash
python3 scripts/check_wce_imports.py \
    --shim-dir dist \
    --status compatibility/api_status.json \
    --summary --top-apis 25 <path/to/ce_apps>
```
