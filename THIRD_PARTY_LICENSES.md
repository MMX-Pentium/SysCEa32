# Third-Party Licenses & Upstream Attribution

This repository incorporates or builds upon the following
open-source projects and dependencies, each distributed
under its respective license.

## 1. WCECL (Windows CE Compatibility Layer)

- **Upstream**: https://github.com/gweslab/wcecl
- **Base commit**: `0eae575`
- **Author**: Yaroslav Kibysh
- **License**: MIT License (full text preserved in [wcecl/LICENSE](wcecl/LICENSE))
- **Location**: `wcecl/COREDLL/` (ported to ARMNT with A32 VEH emulation, ARM soft-float runtime helpers, A32 entry veneers, and WinCE UI/color compatibility fixes; `wcecl/COMMCTRL/` added for WinCE `commctrl.dll` compatibility)

## 2. PELauncher

- **Upstream**: https://github.com/dz333n/pelauncher
- **Base commit**: `f54eafc`
- **Author**: Yaroslav Kibysh
- **License**: MIT License (full text preserved in [pelauncher/LICENSE](pelauncher/LICENSE))
- **Location**: `pelauncher/` (ported to ARMNT / SysArm32 WOW64 dual-PEB, WinCE PE in-memory header patching, `.pdata` clearing, UPX empty-IAT recovery, WinCE entry trampoline, and CLI debugger front-end)

## 3. Dynarmic (`azahar-emu/dynarmic`) — x64 Backend JIT Dependency

- **Upstream**: https://github.com/azahar-emu/dynarmic
- **Pinned commit**: `a46601580d5512d324104f985b5f0209dc980ddc`
- **License**: 0BSD (Zero-Clause BSD License)
- **Usage**: Fetched at build time by `x64/CMakeLists.txt` (A32 frontend only, `ArchVersion::v4T`, with local atomic `SWP`/`SWPB` fallback patch `x64/patches/dynarmic_swp_atomic.patch`) to execute WinCE ARMv4/ARMv4I instructions on Windows x64 hosts.
- **Bundled Dynarmic externals**:
  - `fmt` — MIT License
  - `mcl` — 0BSD License
  - `robin-map` (`tsl::robin_map`) — MIT License
  - `xbyak` — BSD-3-Clause License
  - `zycore` / `zydis` — MIT License

## 4. Boost C++ Libraries (Headers Only) — x64 Backend Build Dependency

- **Upstream**: https://www.boost.org/
- **Version**: 1.87.0 (header-only subset fetched by `x64/cmake/FetchBoost.cmake`)
- **License**: Boost Software License 1.0 (BSL-1.0)
- **Usage**: Build-time header dependency required by Dynarmic (`x64/` backend only).
