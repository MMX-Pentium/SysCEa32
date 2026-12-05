#pragma once

#include <windows.h>

// Issue #57: Configurable emulated WinCE device identification strings and
// process-local idle timeout SPI values.
//
// Loader-lock constraint:
//   Initialization via InitOnceExecuteOnce MUST use ONLY kernel32 environment,
//   file, and MultiByteToWideChar APIs (driven by WCECL_CONFIG / WCECL_TARGET_EXE /
//   WCECL_LAUNCHER_EXE / WCECL_ROOT / LOCALAPPDATA set by pelauncher).
//   It MUST NOT call InitWcePathsOnce(), GetModuleFileNameW(), GetModuleHandleW(),
//   LoadLibrary*(), SHGetSpecialFolderPathW(), or any Registry API so that calling
//   SystemParametersInfoW from inside a guest DLL's DllMain never triggers an
//   AB-BA loader-lock inversion.

enum class WceSpiBufferUnit : unsigned int
{
	Bytes = 0,
	Chars = 1,
};

struct WceDeviceStrings
{
	const WCHAR* platformType;
	const WCHAR* oemInfo;
	const WCHAR* platformName;
	const WCHAR* platformManufacturer;
	WceSpiBufferUnit platformTypeBufferUnit;
};

const WceDeviceStrings& WceGetDeviceStrings();

DWORD WceGetBatteryIdleTimeout();
DWORD WceGetExternalIdleTimeout();
DWORD WceGetWakeupIdleTimeout();

// Process-local runtime updates for SPI_SET*IDLETIMEOUT.
// Per WinCE specification, seconds == 0 is ignored (preserves current value).
void WceSetBatteryIdleTimeout(DWORD seconds);
void WceSetExternalIdleTimeout(DWORD seconds);
void WceSetWakeupIdleTimeout(DWORD seconds);
