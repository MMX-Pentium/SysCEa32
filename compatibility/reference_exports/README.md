# WinCE Reference Export Manifests

This directory stores machine-readable Windows CE / Windows Mobile export metadata for the 8 WCECL shim DLLs, used by [`scripts/api_audit.py`](../../scripts/api_audit.py) (`--check-reference`) and [`scripts/check_wce_imports.py`](../../scripts/check_wce_imports.py) to track missing exports (`MISSING_EXPORT`) and ordinal discrepancies (`ORDINAL_MISSING` / `ORDINAL_MISMATCH`).

> **Provenance & Licensing**: No copyrighted Windows CE / Windows Mobile binaries are committed here. Each JSON manifest records only public export symbol names, ordinals, source identifiers, and SHA-256 digests of the inputs used during extraction.

## Sources Combined

| Source ID | Type | Description |
|---|---|---|
| `mingw-w64-v5.x-libce` | `.def` | Open-source [`mingw-w64`](https://github.com/mingw-w64/mingw-w64) `v5.x` `mingw-w64-crt/libce/*.def` (ZPL-2.1) — authoritative CE/WM fixed `@ordinal` tables for `COREDLL.dll`, `aygshell.dll`, `commctrl.dll`, `gx.dll`, `ws2.dll`, `winsock.dll`, `toolhelp.dll` |
| `wince6-arm-rom` | PE EAT | Windows CE 6.0 ARM ROM Export Address Table metadata extracted via `scripts/extract_ce_exports.py --pe` (`commctrl.dll`, `shcore.dll`, `ws2.dll`, `winsock.dll`, `toolhelp.dll`) |
| `cegcc-ce5` / `cegcc-ce6` / `cegcc-ce` / `cegcc-wm` | `.a` | `arm-mingw32ce` import libraries (`libcoredll.a`, `libcoredll6.a`, `libcommctrl.a`, `libaygshell.a`, `libws2.a`, `libwinsock.a`, `libtoolhelp.a`) |

## Schema (`schema_version = 1`)

Each `<WinCE.dll>.json` file contains:
- `wince_dll`: Canonical WinCE DLL name matching `SHIM_SPECS` in `scripts/wce_compat.py`.
- `sources`: List of provenance records (`id`, `kind`, `filename`, `sha256`, `entry_count`, optional `origin`).
- `exports`: Sorted array of reference export entries:
  - `name`: Canonical export name (or `null` for undocumented `NONAME`-only ROM ordinals).
  - `raw_name`: Present when the source used a C++ decorated name (e.g. `?DPA_Search@@...`) demangled into `name`.
  - `ordinal`: Primary WinCE ordinal (`int` or `null`).
  - `ordinal_kind`: `"FIXED"` (explicit `@N` from SDK `.def`), `"ROM"` (EAT ordinal from a real WinCE ROM DLL), or `"NONE"`.
  - `noname`: Whether the source marked the export `NONAME` (ordinal-only).
  - `sources`: List of source IDs containing this export.
  - `alt_ordinals`: Optional map of secondary source ordinals when a ROM auto-ordinal collides with a fixed WM/CE ordinal (e.g. `commctrl.dll!Tab_Init`).

## Updating or Adding a New WinCE Version / ROM Dump

Use [`scripts/extract_ce_exports.py`](../../scripts/extract_ce_exports.py):

```bash
python3 scripts/extract_ce_exports.py \
  --dll COREDLL.dll \
  --source mingw-w64-v5.x-libce=def:/path/to/coredll.def \
  --source wince6-device-rom=pe:/path/to/coredll.dll \
  --out compatibility/reference_exports/COREDLL.dll.json
```

Then run:

```bash
python3 scripts/api_audit.py --check-reference --write-report
```
