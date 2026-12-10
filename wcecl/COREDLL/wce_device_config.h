#pragma once

#include <windows.h>

#include "wce_window_mode.h"

// Issue #57 / #62: Configurable emulated WinCE device identification strings,
// process-local idle timeout SPI values, and WinCE OS version info.
//
// Loader-lock constraint:
//   Initialization via InitOnceExecuteOnce MUST use ONLY kernel32 environment,
//   file, and MultiByteToWideChar APIs (driven by WCECL_CONFIG / WCECL_TARGET_EXE /
//   WCECL_LAUNCHER_EXE / WCECL_ROOT / LOCALAPPDATA set by pelauncher).
//   It MUST NOT call InitWcePathsOnce(), GetModuleFileNameW(), GetModuleHandleW(),
//   LoadLibrary*(), SHGetSpecialFolderPathW(), or any Registry API so that calling
//   SystemParametersInfoW or GetVersionExW from inside a guest DLL's DllMain never
//   triggers an AB-BA loader-lock inversion.

#ifndef VER_PLATFORM_WIN32_CE
#define VER_PLATFORM_WIN32_CE 3
#endif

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

struct WceOsVersion
{
	DWORD majorVersion;
	DWORD minorVersion;
	DWORD buildNumber;
	DWORD platformId;
	const WCHAR* csdVersion;
};

const WceDeviceStrings& WceGetDeviceStrings();
const WceOsVersion& WceGetOsVersion();

// Runtime High-DPI opt-in (WCECL_HIGH_DPI env var or wcecl.ini HighDpi=1|0, default false).
bool WceIsHighDpiEnabled();

// One-shot host process DPI awareness application (call outside Loader Lock
// before guest WinMain, e.g. from WceclInitAudioSession).
void WceApplyProcessDpiAwareness();

// Runtime window mode configuration resolved from WCECL_FORCE_WINDOWED,
// WCECL_SCREEN_SIZE / WCECL_SCREEN_WIDTH + WCECL_SCREEN_HEIGHT, and
// wcecl.ini ([App:<ExeName>] > [Device]).
const WceWindowModeConfig& WceGetWindowModeConfig();
bool WceIsForceWindowedEnabled();

// Returns the configured virtual screen size. Both dimensions are zero when
// no valid explicit size is configured. Returns true only when both
// dimensions are non-zero (a virtual screen override is active).
bool WceGetVirtualScreenSize(int* outWidth, int* outHeight);

#ifdef __cplusplus
extern "C" {
#endif

// C ABI for consumer DLLs (aygshell.dll, gx.dll). cbSize may be 0 or at least
// sizeof(WceWindowModeConfig). Returns FALSE for a NULL or undersized buffer.
BOOL WINAPI WceclGetWindowModeConfig(WceWindowModeConfig* outCfg);

#ifdef __cplusplus
} // extern "C"
#endif

DWORD WceGetBatteryIdleTimeout();
DWORD WceGetExternalIdleTimeout();
DWORD WceGetWakeupIdleTimeout();

// Process-local runtime updates for SPI_SET*IDLETIMEOUT.
// Per WinCE specification, seconds == 0 is ignored (preserves current value).
void WceSetBatteryIdleTimeout(DWORD seconds);
void WceSetExternalIdleTimeout(DWORD seconds);
void WceSetWakeupIdleTimeout(DWORD seconds);
