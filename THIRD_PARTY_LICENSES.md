# Third-Party Licenses & Upstream Attribution

This repository builds upon the following open-source projects, both released under the MIT License:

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
