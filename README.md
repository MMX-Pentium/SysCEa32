# WCECL-and-PELauncher-for-ARMNT

Windows CE ARM (A32 / Thumb) compatibility layer and PE loader for **Windows on ARM (ARM64 SysArm32 / ARMNT)** and **native ARM32 Windows**.

Runs unmodified Windows CE ARMv4 (`Machine=0x01C0`) and ARMv4I (`Machine=0x01C2`) applications natively on Windows 10/11 on ARM (SysArm32 WOW64) and on native ARM32 Windows kernels, without binary translation or CPU emulation.

## Components

| Output (`dist/`) | Description |
|---|---|
| `COREDLL.dll` | ARMNT port of [WCECL](https://github.com/gweslab/wcecl) (`COREDLL.dll`): A32 VEH emulation (`KDataStruct` / `SWP` / `MRC p15,0,Rd,c0,c0,0` / exit PSL trap `0xF000F7F8`), WinCE ARM `@2000..@2053` soft-float runtime & math ABI bridge, VFS overlay (`WCECL_ROOT`), WinCE `SYS_COLOR_INDEX_FLAG` / dialog / window compatibility, configurable device info / idle timeout SPIs (`wcecl.ini` / `WCECL_*`), `waveOut*` WASAPI shared-mode PCM backend + timer-paced Null fallback, and A32 interworking entry veneers (`bit0=0`) on all exports: 20-byte SP-aligning veneers for normal functions, plus 12-byte direct veneers for EH / `setjmp` / `__rt_*` helpers that must preserve the caller frame. |
| `commctrl.dll` | Native ARMNT compatibility wrapper for WinCE `commctrl.dll` (`CommandBar_*` / `CommandBands_*` on Desktop `ToolbarWindow32` + `ReBarWindow32` + `SetMenu`, self-contained `DSA_*` / `DPA_*`, `Init*` helpers, and standard Common Controls forwarding with A32 veneers). |
| `commdlg.dll` | Native ARMNT WinCE common-dialog shim (`@1..@5`: `ChooseColor`, `ChooseFontW`, `CommDlgExtendedError`, `PageSetupDlgW`, `PrintDlg`, plus named `GetOpenFileNameW` / `GetSaveFileNameW` aliases that delegate to `COREDLL.dll` for VFS-aware file dialogs). |
| `doclist.dll` | Native ARMNT Pocket PC Document List shim (`@1 DocList_Create` backed by `SysListView32` and VFS folder enumeration), unblocking `mfcce300.dll` Pocket PC applications. |
| `aygshell.dll` | Native ARMNT Pocket PC / Windows Mobile shell UI shim (`@2..@232` WinCE ordinal table, `SHCreateMenuBar`, `SHInitDialog`, `SHLoadImageFile`/`SHLoadImageResource` via WIC for BMP/PNG/JPG/GIF). |
| `gx.dll` | Native ARMNT Game API (GAPI) 16bpp RGB565 DIBSection framebuffer + keyboard mapping shim (including WinCE ARM `R0` struct-return ABI for `GXGetDisplayProperties` / `GXGetDefaultKeys` and `@1..@12` ordinals). |
| `wceshc.dll` | Native ARMNT replacement shim for WinCE `shcore.dll` (`@1..@31` WinCE `Path*` APIs with VFS support), rewriting `shcore.dll` imports in-place to avoid collisions with Desktop `SysArm32\SHCore.dll`. |
| `wceiphlp.dll` | Native ARMNT replacement shim for WinCE `iphlpapi.dll` (63 exports), rewriting `iphlpapi.dll` imports in-place and dynamically forwarding to Desktop `SysArm32\iphlpapi.dll` with A32 veneers. |
| `wceinet.dll` | Native ARMNT replacement shim for WinCE `wininet.dll` (167 exports), rewriting `wininet.dll` imports in-place and dynamically forwarding to Desktop `SysArm32\wininet.dll` with A32 veneers. |
| `ceshell.dll` | Native ARMNT WinCE shell shim (86 exports: A32-interworking `IMalloc`, PIDL / `IL*` helpers, `wceshc.dll` + `COREDLL.dll` + VFS bridges). |
| `cellcore.dll` | Native ARMNT shim for WinCE `cellcore.dll` (101 fixed-ordinal exports: working Connection Manager emulation reporting an active always-on Internet NIC + safe-failure stubs for cellular RIL APIs). |
| `wceshlw.dll` | Native ARMNT replacement shim for WinCE `shlwapi.dll` (172 exports: string/URL/path/registry/IE-ordinal helpers), rewriting `shlwapi.dll` imports in-place with VFS/advapi32/varargs bridges. |
| `wce32.dll` | Native ARMNT replacement shim for WinCE `ole32.dll` (41 exports: COM/GUID/CoTaskMem/Storage forwarding + `CoTaskMemSize` + VFS/WinCE PE `CoLoadLibrary`), rewriting `ole32.dll` imports in-place. |
| `wceoleau.dll` | Native ARMNT replacement shim for WinCE `oleaut32.dll` (231 exports: `BSTR`/`VARIANT`/`SAFEARRAY`/`PropVariant` + 38 soft-float↔VFP ABI bridges), rewriting `oleaut32.dll` imports in-place. |
| `wceurl.dll` | Native ARMNT replacement shim for WinCE `urlmon.dll` (54 exports: URL monikers / `CoInternet*` / `URLDownloadToFile*` with VFS path translation), rewriting `urlmon.dll` imports in-place. |
| `ws2.dll` / `winsock.dll` | Native ARMNT Winsock / Winsock2 shims forwarding to `ws2_32.dll` with A32 entry veneers, WinCE `IPPROTO_IP` option translation, zero-wire `dnsapi` ALPC warmup on `WSAStartup`, and `getaddrinfo`-backed `gethostbyname` / `gethostbyaddr` / `WSAAsyncGetHostByName`. |
| `toolhelp.dll` | Native ARMNT WinCE ToolHelp process/thread/heap snapshot shim. |
| `pelauncher.exe` | GUI PE loader (ARMNT port of [PELauncher](https://github.com/dz333n/pelauncher)) with `Use DLL cache` / `Clear DLL Cache` controls and CLI flag support. |
| `pelauncher_cli.exe` | Console PE loader with `--debug` event/exception tracer, `--dll-dir` search-path support, and `--no-dll-cache` / `--clear-dll-cache` controls for the persistent WinCE DLL cache. |
| `pelauncher_stub.exe` | Host stub executable (`ImageBase=0x10000000`, `DYNAMIC_BASE` preserved) keeping WinCE's fixed `0x00010000` range free (with retry on fixed-base collisions). |

The build produces **18 native ARMNT DLLs** (`COREDLL.dll` plus 17 shim DLLs, including `commdlg.dll` and `doclist.dll`) and 3 loader executables.

## Supported Host Environments

| Host | Support | Notes |
|---|---|---|
| Windows 10/11 on ARM64 with **SysArm32** (ARMNT WOW64) | Primary | Requires the optional SysArm32 subsystem; classified as `SysArm32OnArm64`. |
| **Native ARM32 Windows** (A32 kernel) | Supported | e.g. Windows RT 8.1 with an external A32 kernel enabler such as **Canchan**; classified as `NativeArm32`. |
| Windows 10 Mobile / IoT Core ARM32 | Supported, minimal shell | Desktop-only DLLs and APIs may be absent and degrade gracefully. |
| Windows RT 8.0 | Best effort | Legacy NT 6.2 API surface. |

Host detection lives in [`common/wce_host_platform.h`](common/wce_host_platform.h). It separates physical facts (process / native machine, WOW64, PEB64 probing) from compatibility policy, and applies quirk flags per OS family. Two environment variables can override the policy for bring-up or testing:

- `WCECL_HOST_PROFILE` = `auto` (default), `sysarm32`, `winrt81`, `winrt80`, `win10mobile`, `win10iot`, `win10arm32`
- `WCECL_HOST_QUIRKS_ADD` / `WCECL_HOST_QUIRKS_CLEAR` = hex masks, e.g. `0x8` adds `NEEDS_EXTERNAL_A32_ENABLER` and `0x20` adds `MINIMAL_ONECORE_SHELL`

An override changes policy only; architecture facts and PEB64 decisions still come from the real process. Unknown or non-ARM hosts are never misclassified as SysArm32 or native ARM32.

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
├── aygshell.dll
├── cellcore.dll
├── ceshell.dll
├── commctrl.dll
├── commdlg.dll
├── doclist.dll
├── gx.dll
├── pelauncher.exe
├── pelauncher_cli.exe
├── pelauncher_stub.exe
├── toolhelp.dll
├── wce32.dll
├── wceinet.dll
├── wceiphlp.dll
├── wceoleau.dll
├── wceshc.dll
├── wceshlw.dll
├── wceurl.dll
├── winsock.dll
└── ws2.dll
```

Clean build artifacts:

```sh
make clean
```

## Usage (Windows on ARM: SysArm32 or native ARM32)

> **Note:** On ARM64 Windows, requires a Windows 10/11 build that includes the **SysArm32** (32-bit ARM / ARMNT) subsystem. On native ARM32 Windows (e.g. Windows RT 8.1), an A32-capable kernel / external enabler (such as Canchan) is required.
>
> **IME Note (Japanese Input):** Third-party IMEs without 32-bit ARM (`SysArm32`) support — such as **Google Japanese Input (Google 日本語入力)** — cannot attach to SysArm32 processes (input remains locked to half-width alphanumeric). Please switch to the built-in **Microsoft IME** when typing Japanese in WinCE / SysArm32 apps.

Copy all files in `dist/` into a single folder on the target Windows on ARM machine, then launch a WinCE ARM executable:

```bat
pelauncher_cli.exe "C:\path\to\WinCEApp.exe"
```

With loader and debug-event diagnostics (and optional shared WinCE DLL directories via `--dll-dir` or `;`-delimited `WCECL_DLL_PATHS`):

```bat
pelauncher_cli.exe --debug --dll-dir "C:\path\to\SharedCE" "C:\path\to\WinCEApp.exe"
```

Or use the GUI launcher `pelauncher.exe`.

### Persistent WinCE DLL Cache

Bundled WinCE DLLs are patched once and reused across launches via a two-layer immutable cache (`%LOCALAPPDATA%\WCECL\dllcache` by default, or `WCECL_DLL_CACHE_ROOT`):
- `store\` caches each patched WinCE DLL and `pelauncher_stub.exe`, validated by source path, size, mtime, volume serial, and file index.
- `apps\<appKey>\gen\<genKey>\` stages hardlinked per-application DLL sets when static WinCE DLL dependencies exist; runtime `LoadLibraryW` calls stage into a process-private `%TEMP%\WCECL_dyn_*` overlay.
- Disable persistent caching with `--no-dll-cache` (or `WCECL_NO_DLL_CACHE=1`, or unchecking `Use DLL cache` in `pelauncher.exe`), or wipe cached entries via `Clear DLL Cache` / `--clear-dll-cache`.

### High-DPI Awareness (Default: OFF)

WinCE applications assume a fixed pixel layout, so WCECL leaves DPI awareness **off by default**. Windows then scales the window like any other DPI-unaware program, preserving the original layout. Enabling High-DPI makes the target process Per-Monitor V2 aware before the guest entry point runs, falling back to Per-Monitor, System, and finally legacy `SetProcessDPIAware()` as host APIs allow.

| Interface | Enable | Disable / force off |
|---|---|---|
| `pelauncher.exe` GUI | check **High DPI** | uncheck **High DPI** |
| `pelauncher.exe` / `pelauncher_cli.exe` CLI | `--high-dpi` | `--no-high-dpi` |
| Environment variable | `WCECL_HIGH_DPI=1` | `WCECL_HIGH_DPI=0` |
| `wcecl.ini` | `[Device] HighDpi=1` | `[Device] HighDpi=0` |

An explicit launcher option wins over the environment variable, which wins over `wcecl.ini`. When no option is given, the launcher leaves the decision to the environment / INI, and the built-in default remains `0`. `--no-high-dpi` is therefore the reliable way to override a global `WCECL_HIGH_DPI=1`. See [`wcecl.ini.example`](wcecl.ini.example).

### Forced Windowed Mode & Optional Virtual Screen Size (Default: OFF)

Many WinCE / Pocket PC applications force fullscreen via `SHFullScreen`, `SHInitDialog`, `GXOpenDisplay(GX_FULLSCREEN)`, fullscreen `WS_POPUP` windows, `SW_SHOWMAXIMIZED`, `HWND_TOPMOST`, or `ChangeDisplaySettingsEx`. Enabling **Force Windowed** keeps desktop window chrome (`WS_CAPTION | WS_SYSMENU`) and prevents fullscreen/topmost takeovers without changing reported screen dimensions unless a virtual screen size is also configured.

| Interface | Force windowed | Virtual screen size (optional) |
|---|---|---|
| `pelauncher.exe` GUI | check **Force windowed** | **Screen:** dropdown (`Auto`, `240x320`, `320x480`, `480x640`, `800x480`, or custom `<W>x<H>`) |
| `pelauncher.exe` / `pelauncher_cli.exe` CLI | `--windowed` / `--no-windowed` | `--screen-size <WxH\|preset\|auto>` (presets: `qvga`, `hvga`, `vga`, `wvga`, `svga`, etc.) |
| Environment variable | `WCECL_FORCE_WINDOWED=1` / `0` | `WCECL_SCREEN_SIZE=480x640` (or `WCECL_SCREEN_WIDTH` + `WCECL_SCREEN_HEIGHT`) |
| `wcecl.ini` | `[Device]` / `[App:*]` `ForceWindowed=1` | `ScreenSize=480x640` (or `ScreenWidth` / `ScreenHeight`, range `160..4096`, `0`/`auto` disables) |

When a virtual screen size is set, `GetSystemMetrics`, `SPI_GETWORKAREA`, display `GetDeviceCaps`, `SipGetInfo`, `ExtEscape(GETRAWFRAMEBUFFER)`, `SHFullScreen`, `SHInitDialog`, and `gx.dll` report and target that emulated resolution while preserving real desktop mouse/window coordinates. See [`wcecl.ini.example`](wcecl.ini.example).

### Device Information Configuration (`wcecl.ini` / Environment Variables)

`SystemParametersInfoW` exposes configurable WinCE device strings (`SPI_GETPLATFORMTYPE` `257`, `SPI_GETOEMINFO` `258`, `SPI_GETPLATFORMNAME` `260`, `SPI_GETPLATFORMMANUFACTURER` `262`) and per-process idle timeout values (`SPI_GET/SETBATTERYIDLETIMEOUT` `252`/`251`, `SPI_GET/SETEXTERNALIDLETIMEOUT` `254`/`253`, `SPI_GET/SETWAKEUPIDLETIMEOUT` `256`/`255`) without using the Windows Registry. `GetVersionExW` also defaults to **Windows CE 6.0.0** (`dwPlatformId = 3`) and can be overridden via `WCECL_OS_MAJOR` / `WCECL_OS_MINOR` / `WCECL_OS_BUILD` / `WCECL_OS_CSD` or the corresponding `wcecl.ini` keys.

Resolution precedence (key-by-key):
1. Runtime `SPI_SET*IDLETIMEOUT` (`uiParam > 0`, process-local; `0` is ignored per WinCE spec)
2. `WCECL_*` environment variables (`WCECL_PLATFORM_TYPE`, `WCECL_OEM_INFO`, `WCECL_PLATFORM_NAME`, `WCECL_PLATFORM_MANUFACTURER`, `WCECL_PLATFORM_TYPE_BUFFER_UNIT`, `WCECL_BATTERY_IDLE_TIMEOUT`, `WCECL_EXTERNAL_IDLE_TIMEOUT`, `WCECL_WAKEUP_IDLE_TIMEOUT`, `WCECL_HIGH_DPI`, `WCECL_FORCE_WINDOWED`, `WCECL_SCREEN_SIZE` / `WCECL_SCREEN_WIDTH` / `WCECL_SCREEN_HEIGHT`, `WCECL_OS_MAJOR` / `WCECL_OS_MINOR` / `WCECL_OS_BUILD` / `WCECL_OS_CSD`)
3. INI search order; within each file `[App:<ExeName>]` > `[Version]` (`Os*` keys only) > `[Device]`: `WCECL_CONFIG` > `<targetExeDir>\wcecl.ini` > `<launcherDir>\wcecl.ini` > `<WCECL_ROOT>\wcecl.ini`
4. Built-in defaults (`PocketPC`, `WCECL-ARMNT`, `WindowsCE`, `WCECL`, `PlatformTypeBufferUnit=Bytes`, idle timeouts `0`, OS `6.0.0`, `HighDpi=0`, `ForceWindowed=0`, `ScreenSize=auto`)

[`wcecl.ini.example`](wcecl.ini.example) is a fully commented template covering every supported section and key (`[Device]`, `[Version]`, `[App:<ExeName>]`). Minimal example:

```ini
[Device]
PlatformType=PocketPC
OemInfo=WCECL-ARMNT
PlatformName=WindowsCE
PlatformManufacturer=WCECL
PlatformTypeBufferUnit=Bytes
BatteryIdleTimeout=0
ExternalIdleTimeout=0
WakeupIdleTimeout=0
HighDpi=0

[App:MyLegacyApp.exe]
PlatformType=H/PC
PlatformTypeBufferUnit=Chars
BatteryIdleTimeout=300
```

> `PlatformTypeBufferUnit=Chars` switches `SPI_GETPLATFORMTYPE` (`257`) `uiParam` interpretation from byte count (default) to character count for apps that pass `_countof(buf)`. Files may be UTF-8 (with or without BOM) or UTF-16LE with BOM, up to 64 KiB.

### Static App Compatibility Auditing

Use `scripts/check_wce_imports.py` on the build host to inspect a WinCE PE's headers, `.pdata`, UPX empty IAT, dependency DLLs, and missing `COREDLL.dll` exports:

```sh
python3 scripts/check_wce_imports.py --coredll dist/COREDLL.dll /path/to/app.exe
```

For a corpus-wide compatibility audit, `scripts/wce_static_audit.py` scans a directory tree of WinCE `.exe` / `.dll` files without executing them, resolves imports against the built shim export tables, and ranks missing imports, ordinal gaps, A32/Thumb candidates, and dynamic-lookup strings:

```sh
python3 scripts/wce_static_audit.py --shim-dir dist --md audit.md --json audit.json /path/to/wince/corpus
```

`scripts/api_audit.py` complements it by cross-checking the WinCE API catalog in `scripts/wce_compat.py` against the shipped shim `.def` files and reporting missing, stubbed, or deferred exports. Running these tools before reporting an app issue makes the compatibility gap reproducible.

## Windows x64 Backend (`x64/`, Experimental)

An experimental standalone **Windows x64** backend (`wcecl_x64.exe`) runs unmodified Windows CE ARMv4/ARMv4I (`0x01C0` / `0x01C2`) binaries on standard x64 Windows hosts using `azahar-emu/dynarmic` (`ArchVersion::v4T`) for user-mode ARM JIT execution and a 32-bit↔64-bit Win32 HLE bridge (18 virtual WinCE DLLs, lock-free `WndProc` re-entry, `CreateDIBSection` guest shadow sync, `HKLM` VirtualStore, and `--windowed` / `--screen-size`).

- **Prerequisites**: Windows 10/11 x64, Visual Studio 2022/2026 (MSVC x64 C++20), CMake 3.24+, Ninja, Python 3.10+, Git (Boost 1.87.0 headers and Dynarmic are fetched automatically on first configure).
- **Build & test**:
  ```powershell
  .\x64\build.ps1 -Test
  ```
- **Run**:
  ```powershell
  .\x64\build\wcecl_x64.exe --windowed --screen-size 800x480 "C:\path\to\WinCEApp.exe"
  ```
- **Documentation**: See [`x64/docs_x64/README.md`](x64/docs_x64/README.md) (execution principles & x64 architecture).

## Verified WinCE Applications

Confirmed running natively on Windows 11 on ARM (SysArm32):

- `QRCodeMaker.exe` (ARMv4I `0x01C2`, modal dialogs, 16bpp `BI_BITFIELDS` DIB / `StretchBlt`, `__rt_sdiv`)
- `calc.exe` (ARMv4 `0x01C0`, `CommandBar_*`, soft-float arithmetic & math)
- `notepad.exe` (UPX-packed ARMv4 `0x01C0`, empty-IAT recovery, `CacheSync`, `CommandBar_*` menu bar, text editing)
- `tetris-wce-armv4-jp.exe` ([OUCC/tetris](https://github.com/OUCC/tetris) v1.3, ARMv4 `0x01C0`, `CommandBar_InsertMenubarEx`, `QueryPerformanceCounter`/`Frequency`, `__rt_sdiv64by64`, `MM_WOM_DONE`-driven 15 FPS game loop & PCM audio playback via WASAPI)
- `TCPMP` (multi-DLL WinCE media player, plugin DLL pre-patching/caching, menus & audio playback)
- `PWORD` (Pocket Word — `CommandBands_*` rebar/toolbar rendering and document UI)
- `Opera Mini 5` (UPX-packed ARMv4I, `ws2.dll` + `cellcore.dll` ConnMgr + `urlmon.dll` -> `wceurl.dll`, live web browsing over DNS/TCP)
- `NetSurf CE` (`winsock.dll` `gethostbyname` resolution and live web page rendering)

## Documentation

- [Documentation Index (Japanese)](docs/README.md)
- [Windows CE ARM PE Loading & Native Execution Principles](docs/pe_loading_principles.md)
- [Overall Design & Architecture](docs/architecture.md)
- [API Compatibility Report (Auto-Generated)](docs/API_COMPATIBILITY.md)
- [Windows CE Differential Testing Guide](docs/DIFFERENTIAL_TESTING.md)
- [Bring-Your-Own Real WinCE DLLs Guide (Japanese)](docs/BYOD_WINCE_DLLS.md)
- [Open Issue Priorities & Difficulty Guide (Japanese)](docs/ISSUE_PRIORITIES.md)
- [Configuration Template (`wcecl.ini.example`)](wcecl.ini.example)
- [Static Import Checker (`scripts/check_wce_imports.py`)](scripts/check_wce_imports.py)
- [x64 Backend Documentation Index (Japanese)](x64/docs_x64/README.md)
- [x64 Execution Principles (Japanese)](x64/docs_x64/execution_principles.md)
- [x64 Backend Architecture (Japanese)](x64/docs_x64/architecture_x64.md)

## Scope & Non-Goals

- **Out of Scope**:
  - **Managed `.NET Compact Framework` (`.NET CF` / `ILONLY` CLR) applications**: This project executes native WinCE ARM binaries directly on ARM32 (SysArm32 or native ARM32) without a CLR runtime. `pelauncher` detects `IMAGE_COR20_HEADER` assemblies prior to mapping and exits cleanly with `ERROR_NOT_SUPPORTED`.
  - **Single-app-specific quirks / proprietary missing assets**: Development prioritizes common cross-application compatibility gaps rather than workarounds isolated to a single proprietary binary or missing app-private asset.
- **Deferred Roadmap & Planned Enhancements**:
  - WinCE kernel driver & physical memory emulation (`VirtualCopy` physical mappings, hardware driver DLLs): tracked in [Issue #51](https://github.com/MMX-Pentium/WCECL-and-PELauncher-for-ARMNT/issues/51).
  - Unported WinCE proprietary subsystems & deep CE COM stacks (CEDB, WinCE DirectShow filter graphs, PIM/HTMLView COM servers): tracked in [Issue #52](https://github.com/MMX-Pentium/WCECL-and-PELauncher-for-ARMNT/issues/52).

## License & Credits

Licensed under the **MIT License** — see [LICENSE](LICENSE) and [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).

Based on:
- [gweslab/wcecl](https://github.com/gweslab/wcecl) (MIT License, Copyright (c) 2019 Yaroslav Kibysh)
- [dz333n/pelauncher](https://github.com/dz333n/pelauncher) (MIT License, Copyright (c) 2019 Yaroslav Kibysh)
