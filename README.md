# WCECL-and-PELauncher-for-ARMNT

A Windows CE ARM (`ARMv4` `0x01C0` / `ARMv4I` `0x01C2`) compatibility layer and launcher suite for modern Windows, providing **two backends** in a single repository:

1. **ARMNT Native Backend** (`pelauncher/` + `wcecl/`) — Runs unmodified WinCE ARM binaries **natively without CPU emulation** on Windows 10/11 on ARM64 (**SysArm32**) and **Native ARM32 Windows** (e.g. Windows RT 8.1 with an A32 kernel enabler such as Canchan).
2. **Windows x64 Backend — `SysCEa32` / `wcecl_x64`** (`x64/`) — Runs unmodified WinCE ARM binaries on standard **Windows 10/11 x64** PCs using user-mode ARMv4T dynamic recompilation (`azahar-emu/dynarmic` + `fastmem` + `.pdata` SEH) and a 32-bit↔64-bit Win32 HLE bridge covering all 18 WinCE system DLLs.

---

## Backend Comparison

| Aspect | ARMNT Backend (`pelauncher/` + `wcecl/`) | Windows x64 Backend — `SysCEa32` (`x64/`) |
|---|---|---|
| **Target Host OS** | Windows 10/11 on ARM64 (SysArm32), Native ARM32 Windows (RT 8.1 / IoT / Mobile) | Standard **Windows 10/11 x64 (AMD64)** |
| **Execution Model** | Native hardware execution (RunPE + PE patching + A32 veneers + VEH) | User-mode ARMv4T JIT (`azahar-emu/dynarmic` + `fastmem`) + `.pdata` SEH unwind |
| **Shipped Binaries** | `pelauncher.exe`, `pelauncher_cli.exe`, `pelauncher_stub.exe` + **18 native ARMNT DLLs** (`COREDLL.dll` + 17 shims) | **`SysCEa32.exe`** (classic Win32 GUI launcher) + **`wcecl_x64.exe`** (single CLI runtime with 18 built-in virtual DLLs) |
| **Build Toolchain** | `llvm-mingw` (`armv7-w64-mingw32`) + GNU Make + Python 3 | Visual Studio 2022/2026 (MSVC x64 C++20) + CMake 3.24+ + Ninja + Python 3 + Git |
| **Detailed Docs** | [ARMNT Documentation Index (`docs/README.md`)](docs/README.md) | [x64 / SysCEa32 Documentation Index (`x64/docs_x64/README.md`)](x64/docs_x64/README.md) |

Both backends share core WinCE compatibility logic under [`common/`](common/) (256-color CE system palette & 2bpp/palette DIB converters, VFS rules, `wcecl.ini` & window-mode config, ARM soft-float math, `.pdata` SEH parsing, and portable PE parsing) and are continuously verified against real Windows CE 6.0 differential baselines (`ce_diff_probe.exe`, 12 groups / 133 cases) in CI.

---

## Quick Start

### Option A: Windows x64 (`SysCEa32` / `wcecl_x64`)

**Build & test** (on Windows 10/11 x64 with MSVC x64, CMake, Ninja, Python 3, Git — Boost 1.87.0 headers and pinned Dynarmic are fetched automatically):

```powershell
.\x64\build.ps1 -Test
```

**Run**:
- Launch the GUI frontend **`x64\build\SysCEa32.exe`**, or
- Run from the command line:

```powershell
.\x64\build\wcecl_x64.exe --windowed --screen-size 800x480 "C:\path\to\WinCEApp.exe"
```

See [`x64/docs_x64/README.md`](x64/docs_x64/README.md) for x64 execution principles, architecture, and CLI options (`--high-dpi`, `--trace-unimpl`, etc.).

### Option B: Windows on ARM — SysArm32 / Native ARM32 (`pelauncher` + WCECL)

**Build** (with `llvm-mingw` at `/opt/llvm-mingw` or `LLVM_MINGW=/path/to/llvm-mingw`):

```sh
make -j4
make test
```

All outputs are linked with `-static` into `dist/` (18 ARMNT DLLs + 3 loader EXEs). Copy `dist/` into a single folder on the target Windows on ARM device, then run:

```bat
pelauncher.exe
```
or from the console:
```bat
pelauncher_cli.exe "C:\path\to\WinCEApp.exe"
```

See [`docs/README.md`](docs/README.md) for ARMNT PE loading principles, persistent DLL cache, host platform profiles (`WCECL_HOST_PROFILE`), BYOD real WinCE DLLs, and detailed ARMNT architecture.

---

## Shared Runtime Features (`wcecl.ini` / Environment Variables)

Both ARMNT and x64 backends support a unified configuration model via [`wcecl.ini.example`](wcecl.ini.example), CLI flags, and `WCECL_*` environment variables:

- **Virtual File System (VFS) & `HKLM` VirtualStore**:
  - Maps WinCE root paths (`\Windows`, `\Program Files`, `\My Documents`, `\Temp`, `\Storage Card`, `\Host\<Drive>`) cleanly to `%LOCALAPPDATA%\WCECL\root` (override with `WCECL_ROOT`).
  - Redirects denied `HKEY_LOCAL_MACHINE` writes to `HKCU\Software\WCECL\VirtualStore\HKLM` and merges reads/enumerations transparently.
- **Device & OS Version Emulation**:
  - Defaults to **Windows CE 6.0.0** (`dwPlatformId = 3`), configurable per-app via `[App:<ExeName>]`, `[Version]`, `[Device]` in `wcecl.ini` or `WCECL_OS_*` / `WCECL_PLATFORM_*` env vars.
- **High-DPI Awareness (Default: OFF)**:
  - WinCE apps assume fixed pixel layouts, so DPI awareness is off by default (`--high-dpi` / `--no-high-dpi`, GUI checkbox, `WCECL_HIGH_DPI=1/0`, or `HighDpi=1/0`).
- **Forced Windowed Mode & Virtual Screen Size (Default: OFF)**:
  - Keeps desktop window chrome and prevents fullscreen/topmost takeovers (`--windowed` / `--no-windowed`, `--screen-size 800x480` / presets like `qvga`/`vga`/`wvga`, `WCECL_FORCE_WINDOWED`, `WCECL_SCREEN_SIZE`).

---

## Verified WinCE Applications

Representative unmodified WinCE ARMv4 / ARMv4I applications confirmed running:

- **Utilities & Editors**: `notepad.exe` (UPX-packed), `calc.exe`, `QRCodeMaker.exe`, `PWORD` (Pocket Word), `Clock.exe`, `Life.exe`, `Mem.exe`, `PRuler.exe`, `PLamp.exe`, `ce_sysinfo.exe`
- **Games & Graphics**: `tetris-wce-armv4-jp.exe` ([OUCC/tetris](https://github.com/OUCC/tetris) v1.3, PCM audio), `Bubblets.exe`, GAPI / 2bpp / palette-indexed GDI apps
- **Web & Media**: `Opera Mini 5` (UPX-packed ARMv4I, live DNS/TCP browsing), `NetSurf CE`, `TCPMP` (multi-DLL WinCE media player, ARMNT)

---

## Repository Structure

```text
.
├── pelauncher/     # ARMNT PE loader (pelauncher.exe, pelauncher_cli.exe, pelauncher_stub.exe)
├── wcecl/          # ARMNT 18 native WinCE shim DLLs (COREDLL + 17 subsystem DLLs)
├── x64/            # Windows x64 backend (SysCEa32.exe GUI + wcecl_x64.exe Dynarmic HLE + tests)
├── common/         # Shared portable C++ headers (palette/DIB, ARM soft-float, VFS rules, INI, SEH pdata, host platform)
├── compatibility/  # Machine-readable API status manifest (api_status.json) & diff allowlist
├── scripts/        # Static import/corpus audit, API audit, DEF/export table generators, CE diff comparator
├── tests/          # Host unit tests & real WinCE ARMv4 differential probe (tests/ce_diff/)
├── docs/           # Detailed ARMNT documentation & auto-generated API compatibility report
└── wcecl.ini.example
```

---

## Detailed Documentation

### ARMNT Native Backend (`docs/`)
- [ARMNT Documentation Index (Japanese)](docs/README.md)
- [Windows CE ARM PE Loading & Native Execution Principles](docs/pe_loading_principles.md)
- [ARMNT Design & Architecture](docs/architecture.md)
- [API Compatibility Report (Auto-Generated)](docs/API_COMPATIBILITY.md)
- [Windows CE Differential Testing Guide](docs/DIFFERENTIAL_TESTING.md)
- [Bring-Your-Own Real WinCE DLLs Guide (Japanese)](docs/BYOD_WINCE_DLLS.md)

### Windows x64 Backend — `SysCEa32` (`x64/docs_x64/`)
- [x64 / SysCEa32 Documentation Index (Japanese)](x64/docs_x64/README.md)
- [x64 Execution Principles (Japanese)](x64/docs_x64/execution_principles.md)
- [x64 Backend Architecture (Japanese)](x64/docs_x64/architecture_x64.md)

### Shared Configuration & Auditing Tools
- [Configuration Template (`wcecl.ini.example`)](wcecl.ini.example)
- [Static PE Import Checker (`scripts/check_wce_imports.py`)](scripts/check_wce_imports.py)
- [Corpus Static Compatibility Auditor (`scripts/wce_static_audit.py`)](scripts/wce_static_audit.py)
- [API Catalog Auditor (`scripts/api_audit.py`)](scripts/api_audit.py)

---

## Known Limitations & Scope

- **Windows 11 24H2+ on ARM64**: Microsoft removed the `SysArm32` subsystem in Windows 11 24H2, so the ARMNT native backend requires 23H2 or earlier (or Native ARM32 Windows). On x64 PCs use the `SysCEa32` (`x64/`) backend; native ARM64 JIT support is tracked in [Issue #60](https://github.com/MMX-Pentium/WCECL-and-PELauncher-for-ARMNT/issues/60).
- **Japanese IME on SysArm32 (ARMNT)**: Third-party IMEs without 32-bit ARM support (e.g. Google Japanese Input / Google 日本語入力) cannot attach to SysArm32 processes. Use **Microsoft IME**.
- **Antivirus / SmartScreen**: Unsigned RunPE (`pelauncher`) or JIT binaries may trigger heuristic warnings in Windows Defender / SmartScreen; build from source or inspect via CI artifacts if needed.
- **Out of Scope**: Managed **`.NET Compact Framework`** (`.NET CF` / `ILONLY`) assemblies, single-app proprietary missing assets, WinCE kernel drivers / physical memory mapping ([Issue #51](https://github.com/MMX-Pentium/WCECL-and-PELauncher-for-ARMNT/issues/51)), and deep CE-proprietary COM stacks such as CEDB / DirectShow / PIM ([Issue #52](https://github.com/MMX-Pentium/WCECL-and-PELauncher-for-ARMNT/issues/52)).

---

## License & Credits

Licensed under the **MIT License** — see [LICENSE](LICENSE) and [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).

Based on / powered by:
- [gweslab/wcecl](https://github.com/gweslab/wcecl) (MIT License, Copyright (c) 2019 Yaroslav Kibysh)
- [dz333n/pelauncher](https://github.com/dz333n/pelauncher) (MIT License, Copyright (c) 2019 Yaroslav Kibysh)
- [azahar-emu/dynarmic](https://github.com/azahar-emu/dynarmic) (0BSD License, x64 backend JIT)
