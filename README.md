# WCECL-and-PELauncher-for-ARMNT

Windows CE ARM (A32 / Thumb) compatibility layer and PE loader for **Windows on ARM with SysArm32 (ARMNT)**.

Runs unmodified Windows CE ARMv4 (`Machine=0x01C0`) and ARMv4I (`Machine=0x01C2`) applications natively on ARM64 Windows builds that support SysArm32, without binary translation or CPU emulation.

## Components

| Output (`dist/`) | Description |
|---|---|
| `COREDLL.dll` | ARMNT port of [WCECL](https://github.com/gweslab/wcecl) (`COREDLL.dll`, 801 exports): A32 VEH emulation (`KDataStruct` / `SWP` / exit PSL trap `0xF000F7F8`), WinCE ARM `@2000..@2053` soft-float runtime & math ABI bridge, WinCE `SYS_COLOR_INDEX_FLAG` / dialog / window compatibility, `waveOut*` WASAPI shared-mode PCM backend + timer-paced Null fallback, and 12-byte A32 interworking entry veneers (`bit0=0`) on all exports. |
| `commctrl.dll` | Native ARMNT compatibility wrapper for WinCE `commctrl.dll` (71 exports, A32 entry veneers): implements `CommandBar_*` on Desktop `ToolbarWindow32` + `SetMenu` (including WinCE `TB_ADDTOOLTIPS`), self-contained `DSA_*` / `DPA_*` (compatible with `comctl32.dll` v5.82), and standard Common Controls forwarding. |
| `pelauncher.exe` | GUI PE loader (ARMNT port of [PELauncher](https://github.com/dz333n/pelauncher)). |
| `pelauncher_cli.exe` | Console PE loader with `--debug` event/exception tracer. |
| `pelauncher_stub.exe` | Host stub executable (`ImageBase=0x10000000`, `DYNAMIC_BASE` preserved) keeping WinCE's fixed `0x00010000` range free. |

## Prerequisites (Build)

- **llvm-mingw** with the `armv7-w64-mingw32` (ARMNT) toolchain (tested with Clang/LLD 23.1.6; e.g. from [mstorsjo/llvm-mingw](https://github.com/mstorsjo/llvm-mingw/releases))
- **Python 3** (used by `scripts/gen_coredll_def.py`)
- **GNU Make**

All outputs are linked with `-static` and depend only on standard Windows / UCRT system DLLs.

## Build

If `llvm-mingw` is installed at `/opt/llvm-mingw` (default) or on your `PATH`:

```sh
make -j4
```

Or specify a custom `llvm-mingw` installation path:

```sh
LLVM_MINGW=/path/to/llvm-mingw make -j4
```

Artifacts are written to `dist/`:

```text
dist/
├── COREDLL.dll
├── commctrl.dll
├── pelauncher.exe
├── pelauncher_cli.exe
└── pelauncher_stub.exe
```

Clean build artifacts:

```sh
make clean
```

## Usage (Windows on ARM with SysArm32)

> **Note:** Requires a Windows 10/11 on ARM build that includes the **SysArm32** (32-bit ARM / ARMNT) subsystem.

Copy all files in `dist/` into a single folder on the target Windows on ARM machine, then launch a WinCE ARM executable:

```bat
pelauncher_cli.exe "C:\path\to\WinCEApp.exe"
```

With loader and debug-event diagnostics:

```bat
pelauncher_cli.exe --debug "C:\path\to\WinCEApp.exe"
```

Or use the GUI launcher `pelauncher.exe`.

### Checking WinCE PE Imports

Use `scripts/check_wce_imports.py` on the build host to inspect a WinCE PE's headers, `.pdata`, UPX empty IAT, and missing `COREDLL.dll` exports:

```sh
python3 scripts/check_wce_imports.py --coredll dist/COREDLL.dll /path/to/app.exe
```

## Verified WinCE Applications

Confirmed running natively on Windows 11 on ARM (SysArm32):

- `QRCodeMaker.exe` (ARMv4I `0x01C2`, modal dialogs, 16bpp `BI_BITFIELDS` DIB / `StretchBlt`, `__rt_sdiv`)
- `calc.exe` (ARMv4 `0x01C0`, `CommandBar_*`, soft-float arithmetic & math)
- `notepad.exe` (UPX-packed ARMv4 `0x01C0`, empty-IAT recovery, `CacheSync`, `CommandBar_*` menu bar, text editing)
- `tetris-wce-armv4-jp.exe` ([OUCC/tetris](https://github.com/OUCC/tetris) v1.3, ARMv4 `0x01C0`, `CommandBar_InsertMenubarEx`, `QueryPerformanceCounter`/`Frequency`, `__rt_sdiv64by64`, `MM_WOM_DONE`-driven 15 FPS game loop & PCM audio playback via WASAPI)

## License & Credits

Licensed under the **MIT License** — see [LICENSE](LICENSE) and [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).

Based on:
- [gweslab/wcecl](https://github.com/gweslab/wcecl) (MIT License, Copyright (c) 2019 Yaroslav Kibysh)
- [dz333n/pelauncher](https://github.com/dz333n/pelauncher) (MIT License, Copyright (c) 2019 Yaroslav Kibysh)
