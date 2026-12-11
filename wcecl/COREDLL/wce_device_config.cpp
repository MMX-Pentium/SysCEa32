#include "stdafx.h"
#include "wce_device_config.h"

#include <atomic>
#include <map>
#include <stdarg.h>
#include <string>
#include <vector>

namespace
{

constexpr DWORD kMaxIniFileBytes = 64u * 1024u;

INIT_ONCE g_deviceConfigOnce = INIT_ONCE_STATIC_INIT;

std::wstring g_platformType;
std::wstring g_oemInfo;
std::wstring g_platformName;
std::wstring g_platformManufacturer;
WceDeviceStrings g_deviceStrings = {
	L"PocketPC",
	L"WCECL-ARMNT",
	L"WindowsCE",
	L"WCECL",
	WceSpiBufferUnit::Bytes,
};

std::wstring g_osCsdVersion;
WceOsVersion g_osVersion = {
	6,
	0,
	0,
	VER_PLATFORM_WIN32_CE,
	L"",
};

std::atomic<DWORD> g_batteryIdleTimeout{0};
std::atomic<DWORD> g_externalIdleTimeout{0};
std::atomic<DWORD> g_wakeupIdleTimeout{0};
bool g_highDpiEnabled = false;
WceWindowModeConfig g_windowModeConfig = {
	static_cast<uint32_t>(sizeof(WceWindowModeConfig)),
	0,
	0,
	0,
};

void LogDeviceConfigMsg(const WCHAR* msg)
{
	if (msg)
		::OutputDebugStringW(msg);
}

void LogHighDpiTrace(const WCHAR* format, ...)
{
	WCHAR msg[512] = {};
	if (!format)
		return;
	va_list ap;
	va_start(ap, format);
	_vsnwprintf_s(msg, _countof(msg), _TRUNCATE, format, ap);
	va_end(ap);
	msg[_countof(msg) - 1] = L'\0';
	::OutputDebugStringW(msg);
}

INIT_ONCE g_highDpiOnce = INIT_ONCE_STATIC_INIT;

BOOL CALLBACK ApplyProcessDpiAwarenessCallback(PINIT_ONCE, PVOID, PVOID*)
{
	const DWORD savedErr = ::GetLastError();

	if (!g_highDpiEnabled)
	{
		LogHighDpiTrace(L"[WCE-DPI] HighDpi=0 (DPI unaware / OS scaled)\n");
		::SetLastError(savedErr);
		return TRUE;
	}

	// 1. Windows 10 1703+ / Windows 11: user32!SetProcessDpiAwarenessContext
	HMODULE hUser32 = ::GetModuleHandleW(L"user32.dll");
	if (hUser32)
	{
		typedef BOOL(WINAPI* SetProcessDpiAwarenessContextFn)(HANDLE);
		auto pSetCtx = reinterpret_cast<SetProcessDpiAwarenessContextFn>(
			::GetProcAddress(hUser32, "SetProcessDpiAwarenessContext"));
		if (pSetCtx)
		{
			// DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 = -4, PER_MONITOR_AWARE = -3, SYSTEM_AWARE = -2
			if (pSetCtx(reinterpret_cast<HANDLE>(static_cast<INT_PTR>(-4))))
			{
				LogHighDpiTrace(L"[WCE-DPI] HighDpi=1 applied via SetProcessDpiAwarenessContext(PerMonitorV2)\n");
				::SetLastError(savedErr);
				return TRUE;
			}
			DWORD err = ::GetLastError();
			if (err != ERROR_ACCESS_DENIED)
			{
				if (pSetCtx(reinterpret_cast<HANDLE>(static_cast<INT_PTR>(-3))))
				{
					LogHighDpiTrace(L"[WCE-DPI] HighDpi=1 applied via SetProcessDpiAwarenessContext(PerMonitor)\n");
					::SetLastError(savedErr);
					return TRUE;
				}
				err = ::GetLastError();
				if (err != ERROR_ACCESS_DENIED &&
					pSetCtx(reinterpret_cast<HANDLE>(static_cast<INT_PTR>(-2))))
				{
					LogHighDpiTrace(L"[WCE-DPI] HighDpi=1 applied via SetProcessDpiAwarenessContext(System)\n");
					::SetLastError(savedErr);
					return TRUE;
				}
				err = ::GetLastError();
			}
			// Do not mask ERROR_ACCESS_DENIED by falling through to legacy SetProcessDPIAware().
			LogHighDpiTrace(L"[WCE-DPI] HighDpi=1 SetProcessDpiAwarenessContext failed (gle=%u)\n",
				static_cast<unsigned>(err));
			::SetLastError(savedErr);
			return TRUE;
		}
	}

	// 2. Windows 8.1 / Windows RT 8.1: System32 shcore.dll!SetProcessDpiAwareness
	// Safe here because WceclInitAudioSession runs outside Loader Lock before guest WinMain.
	HMODULE hShcore = ::LoadLibraryExW(L"shcore.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
	if (hShcore)
	{
		typedef HRESULT(WINAPI* SetProcessDpiAwarenessFn)(int);
		auto pSetAwareness = reinterpret_cast<SetProcessDpiAwarenessFn>(
			::GetProcAddress(hShcore, "SetProcessDpiAwareness"));
		if (pSetAwareness)
		{
			// PROCESS_PER_MONITOR_DPI_AWARE = 2, PROCESS_SYSTEM_DPI_AWARE = 1
			HRESULT hrDpi = pSetAwareness(2);
			const WCHAR* modeName = L"PerMonitor";
			if (FAILED(hrDpi) && hrDpi != E_ACCESSDENIED)
			{
				hrDpi = pSetAwareness(1);
				modeName = L"System";
			}
			::FreeLibrary(hShcore);
			if (SUCCEEDED(hrDpi))
			{
				LogHighDpiTrace(L"[WCE-DPI] HighDpi=1 applied via shcore!SetProcessDpiAwareness(%s)\n", modeName);
			}
			else
			{
				LogHighDpiTrace(L"[WCE-DPI] HighDpi=1 shcore!SetProcessDpiAwareness failed (hr=0x%08X)\n",
					static_cast<unsigned>(hrDpi));
			}
			::SetLastError(savedErr);
			return TRUE;
		}
		::FreeLibrary(hShcore);
	}

	// 3. Legacy fallback (only when neither SetProcessDpiAwarenessContext nor shcore exists)
	if (hUser32)
	{
		typedef BOOL(WINAPI* SetProcessDPIAwareFn)(void);
		auto pSetAware = reinterpret_cast<SetProcessDPIAwareFn>(
			::GetProcAddress(hUser32, "SetProcessDPIAware"));
		if (pSetAware && pSetAware())
		{
			LogHighDpiTrace(L"[WCE-DPI] HighDpi=1 applied via user32!SetProcessDPIAware()\n");
			::SetLastError(savedErr);
			return TRUE;
		}
	}

	LogHighDpiTrace(L"[WCE-DPI] HighDpi=1 requested but no host DPI API succeeded (gle=%u)\n",
		static_cast<unsigned>(::GetLastError()));
	::SetLastError(savedErr);
	return TRUE;
}

std::wstring TrimAscii(const std::wstring& s)
{
	size_t start = 0;
	while (start < s.size())
	{
		WCHAR c = s[start];
		if (c == L' ' || c == L'\t' || c == L'\r' || c == L'\n')
			++start;
		else
			break;
	}
	size_t end = s.size();
	while (end > start)
	{
		WCHAR c = s[end - 1];
		if (c == L' ' || c == L'\t' || c == L'\r' || c == L'\n')
			--end;
		else
			break;
	}
	return s.substr(start, end - start);
}

std::wstring ToLowerAscii(const std::wstring& s)
{
	std::wstring out = s;
	for (size_t i = 0; i < out.size(); ++i)
	{
		if (out[i] >= L'A' && out[i] <= L'Z')
			out[i] = static_cast<WCHAR>(out[i] - L'A' + L'a');
	}
	return out;
}

std::wstring GetEnvRawW(const WCHAR* name)
{
	DWORD needed = ::GetEnvironmentVariableW(name, NULL, 0);
	if (needed == 0)
		return L"";
	std::wstring buf(needed, L'\0');
	DWORD got = ::GetEnvironmentVariableW(name, &buf[0], needed);
	buf.resize(got);
	return buf;
}

std::wstring GetEnvTrimmedW(const WCHAR* name)
{
	return TrimAscii(GetEnvRawW(name));
}

std::wstring DirNameW(const std::wstring& path)
{
	size_t pos = path.find_last_of(L"\\/");
	if (pos == std::wstring::npos)
		return L"";
	return path.substr(0, pos);
}

std::wstring BaseNameW(const std::wstring& path)
{
	size_t pos = path.find_last_of(L"\\/");
	if (pos == std::wstring::npos)
		return path;
	return path.substr(pos + 1);
}

std::wstring NormalizeSlashesForDedup(const std::wstring& path)
{
	std::wstring out;
	out.reserve(path.size());
	for (size_t i = 0; i < path.size(); ++i)
	{
		WCHAR c = path[i];
		if (c == L'/')
			c = L'\\';
		if (c == L'\\' && !out.empty() && out.back() == L'\\' && i > 1)
			continue;
		if (c >= L'A' && c <= L'Z')
			c = static_cast<WCHAR>(c - L'A' + L'a');
		out.push_back(c);
	}
	return out;
}

bool ParseStrictUInt32(const std::wstring& raw, DWORD* outVal, const WCHAR* srcLabel, const WCHAR* keyName)
{
	if (raw.empty())
		return false;
	unsigned long long acc = 0;
	for (size_t i = 0; i < raw.size(); ++i)
	{
		WCHAR c = raw[i];
		if (c < L'0' || c > L'9')
		{
			WCHAR msg[256] = {};
			_snwprintf_s(msg, _countof(msg), _TRUNCATE, L"[WCE-CFG] WARN invalid uint32 in %s key=%s value='%s'\n", srcLabel, keyName, raw.c_str());
			LogDeviceConfigMsg(msg);
			return false;
		}
		acc = acc * 10ull + static_cast<unsigned long long>(c - L'0');
		if (acc > 0xFFFFFFFFull)
		{
			WCHAR msg[256] = {};
			_snwprintf_s(msg, _countof(msg), _TRUNCATE, L"[WCE-CFG] WARN uint32 overflow in %s key=%s value='%s'\n", srcLabel, keyName, raw.c_str());
			LogDeviceConfigMsg(msg);
			return false;
		}
	}
	*outVal = static_cast<DWORD>(acc);
	return true;
}

bool ParseStrictBool(const std::wstring& raw, bool* outVal, const WCHAR* srcLabel, const WCHAR* keyName)
{
	std::wstring low = ToLowerAscii(raw);
	if (low == L"1" || low == L"true" || low == L"on" || low == L"yes")
	{
		*outVal = true;
		return true;
	}
	if (low == L"0" || low == L"false" || low == L"off" || low == L"no")
	{
		*outVal = false;
		return true;
	}
	WCHAR msg[256] = {};
	_snwprintf_s(msg, _countof(msg), _TRUNCATE, L"[WCE-CFG] WARN invalid bool in %s key=%s value='%s'\n", srcLabel, keyName, raw.c_str());
	LogDeviceConfigMsg(msg);
	return false;
}

bool ParseScreenSizeValue(const std::wstring& raw, const WCHAR* srcLabel, int32_t* outWidth, int32_t* outHeight)
{
	if (WceParseScreenSizeStringW(raw.c_str(), outWidth, outHeight))
		return true;

	WCHAR msg[384] = {};
	_snwprintf_s(msg, _countof(msg), _TRUNCATE, L"[WCE-CFG] WARN invalid ScreenSize in %s value='%s'\n", srcLabel, raw.c_str());
	LogDeviceConfigMsg(msg);
	return false;
}

bool ApplyScreenSizePair(
	const std::wstring* rawWidth,
	const std::wstring* rawHeight,
	const WCHAR* srcLabel,
	int32_t* outWidth,
	int32_t* outHeight)
{
	if (!rawWidth && !rawHeight)
		return false;

	if (!rawWidth || !rawHeight)
	{
		WCHAR msg[384] = {};
		_snwprintf_s(msg, _countof(msg), _TRUNCATE, L"[WCE-CFG] WARN partial ScreenWidth/ScreenHeight in %s (both keys required, ignored)\n", srcLabel);
		LogDeviceConfigMsg(msg);
		return false;
	}

	DWORD width = 0;
	DWORD height = 0;
	const bool widthOk = ParseStrictUInt32(*rawWidth, &width, srcLabel, L"ScreenWidth");
	const bool heightOk = ParseStrictUInt32(*rawHeight, &height, srcLabel, L"ScreenHeight");
	if (!widthOk || !heightOk)
		return false;

	const bool widthZero = (width == 0);
	const bool heightZero = (height == 0);
	if (widthZero != heightZero)
	{
		WCHAR msg[384] = {};
		_snwprintf_s(msg, _countof(msg), _TRUNCATE, L"[WCE-CFG] WARN partial ScreenWidth/ScreenHeight in %s (w='%s' h='%s', ignored)\n",
			srcLabel, rawWidth->c_str(), rawHeight->c_str());
		LogDeviceConfigMsg(msg);
		return false;
	}

	if (!widthZero
		&& (width < WCECL_MIN_VIRTUAL_SCREEN || width > WCECL_MAX_VIRTUAL_SCREEN
			|| height < WCECL_MIN_VIRTUAL_SCREEN || height > WCECL_MAX_VIRTUAL_SCREEN))
	{
		WCHAR msg[384] = {};
		_snwprintf_s(msg, _countof(msg), _TRUNCATE, L"[WCE-CFG] WARN invalid ScreenWidth/ScreenHeight in %s (w='%s' h='%s', expected 0 or %d..%d, ignored)\n",
			srcLabel, rawWidth->c_str(), rawHeight->c_str(),
			WCECL_MIN_VIRTUAL_SCREEN, WCECL_MAX_VIRTUAL_SCREEN);
		LogDeviceConfigMsg(msg);
		return false;
	}

	*outWidth = static_cast<int32_t>(width);
	*outHeight = static_cast<int32_t>(height);
	return true;
}

bool TryResolveScreenSizeFromScope(
	const std::map<std::wstring, std::wstring>& section,
	const WCHAR* srcLabel,
	int32_t* outWidth,
	int32_t* outHeight)
{
	auto itSize = section.find(L"screensize");
	if (itSize != section.end() && ParseScreenSizeValue(itSize->second, srcLabel, outWidth, outHeight))
		return true;

	auto itWidth = section.find(L"screenwidth");
	auto itHeight = section.find(L"screenheight");
	const std::wstring* rawWidth = (itWidth != section.end()) ? &itWidth->second : NULL;
	const std::wstring* rawHeight = (itHeight != section.end()) ? &itHeight->second : NULL;
	return ApplyScreenSizePair(rawWidth, rawHeight, srcLabel, outWidth, outHeight);
}

bool ResolveEnvScreenSize(int32_t* outWidth, int32_t* outHeight)
{
	const std::wstring screenSize = GetEnvTrimmedW(WCECL_ENV_SCREEN_SIZE);
	if (!screenSize.empty() && ParseScreenSizeValue(screenSize, WCECL_ENV_SCREEN_SIZE, outWidth, outHeight))
		return true;

	const std::wstring screenWidth = GetEnvTrimmedW(WCECL_ENV_SCREEN_WIDTH);
	const std::wstring screenHeight = GetEnvTrimmedW(WCECL_ENV_SCREEN_HEIGHT);
	const std::wstring* rawWidth = screenWidth.empty() ? NULL : &screenWidth;
	const std::wstring* rawHeight = screenHeight.empty() ? NULL : &screenHeight;
	return ApplyScreenSizePair(rawWidth, rawHeight, L"environment", outWidth, outHeight);
}

bool ParseBufferUnit(const std::wstring& raw, WceSpiBufferUnit* outUnit, const WCHAR* srcLabel)
{
	if (raw.empty())
		return false;
	std::wstring low = ToLowerAscii(raw);
	if (low == L"bytes")
	{
		*outUnit = WceSpiBufferUnit::Bytes;
		return true;
	}
	if (low == L"chars")
	{
		*outUnit = WceSpiBufferUnit::Chars;
		return true;
	}
	WCHAR msg[256] = {};
	_snwprintf_s(msg, _countof(msg), _TRUNCATE, L"[WCE-CFG] WARN invalid PlatformTypeBufferUnit in %s: '%s'\n", srcLabel, raw.c_str());
	LogDeviceConfigMsg(msg);
	return false;
}

struct ParsedIniSections
{
	std::map<std::wstring, std::wstring> appSection;
	std::map<std::wstring, std::wstring> versionSection;
	std::map<std::wstring, std::wstring> deviceSection;
};

bool ParseIniFile(const std::wstring& path, const std::wstring& appSectionNameLower, bool warnMissing, ParsedIniSections* out)
{
	HANDLE hFile = ::CreateFileW(
		path.c_str(),
		GENERIC_READ,
		FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
		NULL,
		OPEN_EXISTING,
		FILE_ATTRIBUTE_NORMAL,
		NULL);
	if (hFile == INVALID_HANDLE_VALUE)
	{
		if (warnMissing)
		{
			WCHAR msg[384] = {};
			_snwprintf_s(msg, _countof(msg), _TRUNCATE, L"[WCE-CFG] WARN WCECL_CONFIG not found/readable: '%s' (err=%lu)\n",
				path.c_str(), static_cast<unsigned long>(::GetLastError()));
			LogDeviceConfigMsg(msg);
		}
		return false;
	}

	LARGE_INTEGER fileSize = {};
	if (!::GetFileSizeEx(hFile, &fileSize) || fileSize.QuadPart < 0 || fileSize.QuadPart > kMaxIniFileBytes)
	{
		::CloseHandle(hFile);
		WCHAR msg[384] = {};
		_snwprintf_s(msg, _countof(msg), _TRUNCATE, L"[WCE-CFG] WARN INI skipped (size exceeds 64 KiB limit): '%s'\n", path.c_str());
		LogDeviceConfigMsg(msg);
		return false;
	}

	std::vector<BYTE> bytes(static_cast<size_t>(fileSize.QuadPart));
	DWORD totalRead = 0;
	while (totalRead < bytes.size())
	{
		DWORD chunk = 0;
		if (!::ReadFile(hFile, bytes.data() + totalRead, static_cast<DWORD>(bytes.size() - totalRead), &chunk, NULL))
		{
			::CloseHandle(hFile);
			WCHAR msg[384] = {};
			_snwprintf_s(msg, _countof(msg), _TRUNCATE, L"[WCE-CFG] WARN failed reading INI '%s'\n", path.c_str());
			LogDeviceConfigMsg(msg);
			return false;
		}
		if (chunk == 0)
			break;
		totalRead += chunk;
	}
	::CloseHandle(hFile);
	bytes.resize(totalRead);

	std::wstring text;
	if (bytes.size() >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE)
	{
		size_t payloadBytes = bytes.size() - 2;
		if ((payloadBytes & 1u) != 0)
		{
			WCHAR msg[384] = {};
			_snwprintf_s(msg, _countof(msg), _TRUNCATE, L"[WCE-CFG] WARN odd UTF-16LE byte length in INI '%s'\n", path.c_str());
			LogDeviceConfigMsg(msg);
			return false;
		}
		size_t wcharCount = payloadBytes / sizeof(WCHAR);
		text.resize(wcharCount);
		if (wcharCount > 0)
			memcpy(&text[0], bytes.data() + 2, payloadBytes);
	}
	else
	{
		size_t offset = 0;
		if (bytes.size() >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF)
			offset = 3;
		if (offset < bytes.size())
		{
			int wlen = ::MultiByteToWideChar(
				CP_UTF8,
				MB_ERR_INVALID_CHARS,
				reinterpret_cast<const char*>(bytes.data() + offset),
				static_cast<int>(bytes.size() - offset),
				NULL,
				0);
			if (wlen <= 0)
			{
				WCHAR msg[384] = {};
				_snwprintf_s(msg, _countof(msg), _TRUNCATE, L"[WCE-CFG] WARN invalid UTF-8 in INI '%s'\n", path.c_str());
				LogDeviceConfigMsg(msg);
				return false;
			}
			text.resize(static_cast<size_t>(wlen));
			::MultiByteToWideChar(
				CP_UTF8,
				MB_ERR_INVALID_CHARS,
				reinterpret_cast<const char*>(bytes.data() + offset),
				static_cast<int>(bytes.size() - offset),
				&text[0],
				wlen);
		}
	}

	enum class ActiveSection { None, Device, Version, App };
	ActiveSection active = ActiveSection::None;

	size_t pos = 0;
	while (pos < text.size())
	{
		size_t eol = text.find_first_of(L"\r\n", pos);
		std::wstring line = (eol == std::wstring::npos) ? text.substr(pos) : text.substr(pos, eol - pos);
		if (eol == std::wstring::npos)
		{
			pos = text.size();
		}
		else
		{
			pos = eol + 1;
			if (text[eol] == L'\r' && pos < text.size() && text[pos] == L'\n')
				++pos;
		}

		std::wstring trimmed = TrimAscii(line);
		if (trimmed.empty() || trimmed[0] == L';' || trimmed[0] == L'#')
			continue;

		if (trimmed.front() == L'[' && trimmed.back() == L']')
		{
			std::wstring sec = ToLowerAscii(TrimAscii(trimmed.substr(1, trimmed.size() - 2)));
			if (sec == L"device")
				active = ActiveSection::Device;
			else if (sec == L"version")
				active = ActiveSection::Version;
			else if (!appSectionNameLower.empty() && sec == appSectionNameLower)
				active = ActiveSection::App;
			else
				active = ActiveSection::None;
			continue;
		}

		if (active == ActiveSection::None)
			continue;

		size_t eq = trimmed.find(L'=');
		if (eq == std::wstring::npos)
			continue;

		std::wstring key = ToLowerAscii(TrimAscii(trimmed.substr(0, eq)));
		std::wstring val = TrimAscii(trimmed.substr(eq + 1));
		if (key.empty())
			continue;

		std::map<std::wstring, std::wstring>& targetMap =
			(active == ActiveSection::App)
				? out->appSection
				: (active == ActiveSection::Version ? out->versionSection : out->deviceSection);
		auto it = targetMap.find(key);
		if (it != targetMap.end())
		{
			WCHAR msg[384] = {};
			_snwprintf_s(msg, _countof(msg), _TRUNCATE, L"[WCE-CFG] WARN duplicate INI key '%s' in '%s' (using last value)\n",
				key.c_str(), path.c_str());
			LogDeviceConfigMsg(msg);
		}
		if (val.empty())
		{
			// Empty value clears any prior duplicate in the same section and falls back to lower priority.
			targetMap.erase(key);
		}
		else
		{
			targetMap[key] = val;
		}
	}

	return true;
}

template <typename Fn>
void ResolveKeyWithFallback(
	const WCHAR* envName,
	const WCHAR* iniKeyLower,
	const std::vector<ParsedIniSections>& inis,
	Fn&& tryApply,
	bool includeVersionSection = false)
{
	std::wstring envVal = GetEnvTrimmedW(envName);
	if (!envVal.empty() && tryApply(envVal, envName))
		return;

	for (size_t i = 0; i < inis.size(); ++i)
	{
		auto itApp = inis[i].appSection.find(iniKeyLower);
		if (itApp != inis[i].appSection.end() && tryApply(itApp->second, L"INI[App]"))
			return;
		if (includeVersionSection)
		{
			auto itVer = inis[i].versionSection.find(iniKeyLower);
			if (itVer != inis[i].versionSection.end() && tryApply(itVer->second, L"INI[Version]"))
				return;
		}
		auto itDev = inis[i].deviceSection.find(iniKeyLower);
		if (itDev != inis[i].deviceSection.end() && tryApply(itDev->second, L"INI[Device]"))
			return;
	}
}

void ResolveWindowModeConfig(
	const std::vector<ParsedIniSections>& inis,
	bool* outForceWindowed,
	int32_t* outWidth,
	int32_t* outHeight)
{
	bool forceWindowed = false;
	int32_t width = 0;
	int32_t height = 0;

	ResolveKeyWithFallback(WCECL_ENV_FORCE_WINDOWED, L"forcewindowed", inis,
		[&forceWindowed](const std::wstring& v, const WCHAR* src) -> bool
		{
			return ParseStrictBool(v, &forceWindowed, src, L"ForceWindowed");
		});

	if (!ResolveEnvScreenSize(&width, &height))
	{
		bool resolved = false;
		for (size_t i = 0; i < inis.size() && !resolved; ++i)
		{
			resolved = TryResolveScreenSizeFromScope(inis[i].appSection, L"INI[App]", &width, &height);
			if (!resolved)
				resolved = TryResolveScreenSizeFromScope(inis[i].deviceSection, L"INI[Device]", &width, &height);
		}
	}

	*outForceWindowed = forceWindowed;
	*outWidth = width;
	*outHeight = height;
}

BOOL CALLBACK InitDeviceConfigOnce(PINIT_ONCE, PVOID, PVOID*)
{
	const DWORD savedErr = ::GetLastError();

	g_platformType = L"PocketPC";
	g_oemInfo = L"WCECL-ARMNT";
	g_platformName = L"WindowsCE";
	g_platformManufacturer = L"WCECL";
	WceSpiBufferUnit bufUnit = WceSpiBufferUnit::Bytes;
	DWORD batTimeout = 0;
	DWORD extTimeout = 0;
	DWORD wakeTimeout = 0;
	DWORD osMajor = 6;
	DWORD osMinor = 0;
	DWORD osBuild = 0;
	bool highDpi = false;
	bool forceWindowed = false;
	int32_t screenWidth = 0;
	int32_t screenHeight = 0;
	g_osCsdVersion.clear();

	std::wstring targetExe = GetEnvTrimmedW(L"WCECL_TARGET_EXE");
	std::wstring launcherExe = GetEnvTrimmedW(L"WCECL_LAUNCHER_EXE");
	std::wstring explicitIni = GetEnvTrimmedW(L"WCECL_CONFIG");
	std::wstring wceRoot = GetEnvTrimmedW(L"WCECL_ROOT");
	if (wceRoot.empty())
	{
		std::wstring localApp = GetEnvTrimmedW(L"LOCALAPPDATA");
		if (!localApp.empty())
			wceRoot = localApp + L"\\WCECL\\root";
	}
	while (!wceRoot.empty() && (wceRoot.back() == L'\\' || wceRoot.back() == L'/'))
		wceRoot.pop_back();

	std::wstring appSecLower;
	std::wstring exeBase = BaseNameW(targetExe);
	if (!exeBase.empty())
		appSecLower = L"app:" + ToLowerAscii(exeBase);

	struct CandidateIni { std::wstring path; bool warnMissing; };
	std::vector<CandidateIni> candidates;
	if (!explicitIni.empty())
		candidates.push_back({explicitIni, true});
	if (!targetExe.empty())
	{
		std::wstring d = DirNameW(targetExe);
		if (!d.empty())
			candidates.push_back({d + L"\\wcecl.ini", false});
	}
	if (!launcherExe.empty())
	{
		std::wstring d = DirNameW(launcherExe);
		if (!d.empty())
			candidates.push_back({d + L"\\wcecl.ini", false});
	}
	if (!wceRoot.empty())
		candidates.push_back({wceRoot + L"\\wcecl.ini", false});

	std::vector<std::wstring> seenPaths;
	std::vector<ParsedIniSections> loadedInis;
	for (size_t i = 0; i < candidates.size(); ++i)
	{
		std::wstring norm = NormalizeSlashesForDedup(candidates[i].path);
		bool dup = false;
		for (size_t j = 0; j < seenPaths.size(); ++j)
		{
			if (seenPaths[j] == norm)
			{
				dup = true;
				break;
			}
		}
		if (dup)
			continue;
		seenPaths.push_back(norm);

		ParsedIniSections parsed;
		if (ParseIniFile(candidates[i].path, appSecLower, candidates[i].warnMissing, &parsed))
			loadedInis.push_back(parsed);
	}

	auto assignStr = [](std::wstring& dst)
	{
		return [&dst](const std::wstring& v, const WCHAR*) -> bool
		{
			if (v.empty())
				return false;
			dst = v;
			return true;
		};
	};

	ResolveKeyWithFallback(L"WCECL_PLATFORM_TYPE", L"platformtype", loadedInis, assignStr(g_platformType));
	ResolveKeyWithFallback(L"WCECL_OEM_INFO", L"oeminfo", loadedInis, assignStr(g_oemInfo));
	ResolveKeyWithFallback(L"WCECL_PLATFORM_NAME", L"platformname", loadedInis, assignStr(g_platformName));
	ResolveKeyWithFallback(L"WCECL_PLATFORM_MANUFACTURER", L"platformmanufacturer", loadedInis, assignStr(g_platformManufacturer));

	ResolveKeyWithFallback(L"WCECL_PLATFORM_TYPE_BUFFER_UNIT", L"platformtypebufferunit", loadedInis,
		[&bufUnit](const std::wstring& v, const WCHAR* src) -> bool
		{
			return ParseBufferUnit(v, &bufUnit, src);
		});

	ResolveKeyWithFallback(L"WCECL_BATTERY_IDLE_TIMEOUT", L"batteryidletimeout", loadedInis,
		[&batTimeout](const std::wstring& v, const WCHAR* src) -> bool
		{
			return ParseStrictUInt32(v, &batTimeout, src, L"BatteryIdleTimeout");
		});
	ResolveKeyWithFallback(L"WCECL_EXTERNAL_IDLE_TIMEOUT", L"externalidletimeout", loadedInis,
		[&extTimeout](const std::wstring& v, const WCHAR* src) -> bool
		{
			return ParseStrictUInt32(v, &extTimeout, src, L"ExternalIdleTimeout");
		});
	ResolveKeyWithFallback(L"WCECL_WAKEUP_IDLE_TIMEOUT", L"wakeupidletimeout", loadedInis,
		[&wakeTimeout](const std::wstring& v, const WCHAR* src) -> bool
		{
			return ParseStrictUInt32(v, &wakeTimeout, src, L"WakeupIdleTimeout");
		});

	ResolveKeyWithFallback(L"WCECL_OS_MAJOR", L"osmajorversion", loadedInis,
		[&osMajor](const std::wstring& v, const WCHAR* src) -> bool
		{
			return ParseStrictUInt32(v, &osMajor, src, L"OsMajorVersion");
		},
		true);
	ResolveKeyWithFallback(L"WCECL_OS_MINOR", L"osminorversion", loadedInis,
		[&osMinor](const std::wstring& v, const WCHAR* src) -> bool
		{
			return ParseStrictUInt32(v, &osMinor, src, L"OsMinorVersion");
		},
		true);
	ResolveKeyWithFallback(L"WCECL_OS_BUILD", L"osbuildnumber", loadedInis,
		[&osBuild](const std::wstring& v, const WCHAR* src) -> bool
		{
			return ParseStrictUInt32(v, &osBuild, src, L"OsBuildNumber");
		},
		true);
	ResolveKeyWithFallback(L"WCECL_OS_CSD", L"oscsdversion", loadedInis, assignStr(g_osCsdVersion), true);
	ResolveKeyWithFallback(L"WCECL_HIGH_DPI", L"highdpi", loadedInis,
		[&highDpi](const std::wstring& v, const WCHAR* src) -> bool
		{
			return ParseStrictBool(v, &highDpi, src, L"HighDpi");
		});

	ResolveWindowModeConfig(loadedInis, &forceWindowed, &screenWidth, &screenHeight);

	g_deviceStrings.platformType = g_platformType.c_str();
	g_deviceStrings.oemInfo = g_oemInfo.c_str();
	g_deviceStrings.platformName = g_platformName.c_str();
	g_deviceStrings.platformManufacturer = g_platformManufacturer.c_str();
	g_deviceStrings.platformTypeBufferUnit = bufUnit;

	g_osVersion.majorVersion = osMajor;
	g_osVersion.minorVersion = osMinor;
	g_osVersion.buildNumber = osBuild;
	g_osVersion.platformId = VER_PLATFORM_WIN32_CE;
	g_osVersion.csdVersion = g_osCsdVersion.c_str();

	g_batteryIdleTimeout.store(batTimeout, std::memory_order_relaxed);
	g_externalIdleTimeout.store(extTimeout, std::memory_order_relaxed);
	g_wakeupIdleTimeout.store(wakeTimeout, std::memory_order_relaxed);
	g_highDpiEnabled = highDpi;
	g_windowModeConfig.cbSize = static_cast<uint32_t>(sizeof(WceWindowModeConfig));
	g_windowModeConfig.forceWindowed = forceWindowed ? 1u : 0u;
	g_windowModeConfig.screenWidth = screenWidth;
	g_windowModeConfig.screenHeight = screenHeight;

	WCHAR msg[640] = {};
	_snwprintf_s(
		msg,
		_countof(msg),
		_TRUNCATE,
		L"[WCE-CFG] type='%s' (%s) oem='%s' name='%s' mfr='%s' idle=(%lu,%lu,%lu) os=%lu.%lu.%lu (pid=%lu, csd='%s') highdpi=%d\n",
		g_deviceStrings.platformType,
		bufUnit == WceSpiBufferUnit::Chars ? L"Chars" : L"Bytes",
		g_deviceStrings.oemInfo,
		g_deviceStrings.platformName,
		g_deviceStrings.platformManufacturer,
		static_cast<unsigned long>(batTimeout),
		static_cast<unsigned long>(extTimeout),
		static_cast<unsigned long>(wakeTimeout),
		static_cast<unsigned long>(g_osVersion.majorVersion),
		static_cast<unsigned long>(g_osVersion.minorVersion),
		static_cast<unsigned long>(g_osVersion.buildNumber),
		static_cast<unsigned long>(g_osVersion.platformId),
		g_osVersion.csdVersion,
		g_highDpiEnabled ? 1 : 0);
	LogDeviceConfigMsg(msg);

	WCHAR modeMsg[256] = {};
	_snwprintf_s(
		modeMsg,
		_countof(modeMsg),
		_TRUNCATE,
		L"[WCE-CFG] windowed=%d screen=%ldx%ld (pid=%lu)\n",
		g_windowModeConfig.forceWindowed ? 1 : 0,
		static_cast<long>(g_windowModeConfig.screenWidth),
		static_cast<long>(g_windowModeConfig.screenHeight),
		static_cast<unsigned long>(::GetCurrentProcessId()));
	LogDeviceConfigMsg(modeMsg);

	::SetLastError(savedErr);
	return TRUE;
}

void EnsureDeviceConfigInit()
{
	::InitOnceExecuteOnce(&g_deviceConfigOnce, InitDeviceConfigOnce, NULL, NULL);
}

} // namespace

const WceDeviceStrings& WceGetDeviceStrings()
{
	EnsureDeviceConfigInit();
	return g_deviceStrings;
}

const WceOsVersion& WceGetOsVersion()
{
	EnsureDeviceConfigInit();
	return g_osVersion;
}

bool WceIsHighDpiEnabled()
{
	EnsureDeviceConfigInit();
	return g_highDpiEnabled;
}

void WceApplyProcessDpiAwareness()
{
	const DWORD savedErr = ::GetLastError();
	EnsureDeviceConfigInit();
	::InitOnceExecuteOnce(&g_highDpiOnce, ApplyProcessDpiAwarenessCallback, NULL, NULL);
	::SetLastError(savedErr);
}

const WceWindowModeConfig& WceGetWindowModeConfig()
{
	EnsureDeviceConfigInit();
	return g_windowModeConfig;
}

bool WceIsForceWindowedEnabled()
{
	EnsureDeviceConfigInit();
	return g_windowModeConfig.forceWindowed != 0;
}

bool WceGetVirtualScreenSize(int* outWidth, int* outHeight)
{
	EnsureDeviceConfigInit();
	if (outWidth)
		*outWidth = g_windowModeConfig.screenWidth;
	if (outHeight)
		*outHeight = g_windowModeConfig.screenHeight;
	return g_windowModeConfig.screenWidth > 0 && g_windowModeConfig.screenHeight > 0;
}

extern "C" BOOL WINAPI WceclGetWindowModeConfig(WceWindowModeConfig* outCfg)
{
	if (!outCfg)
	{
		::SetLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}

	const uint32_t cbSize = outCfg->cbSize;
	if (cbSize != 0 && cbSize < sizeof(WceWindowModeConfig))
	{
		::SetLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}

	const WceWindowModeConfig& cfg = WceGetWindowModeConfig();
	outCfg->cbSize = static_cast<uint32_t>(sizeof(WceWindowModeConfig));
	outCfg->forceWindowed = cfg.forceWindowed;
	outCfg->screenWidth = cfg.screenWidth;
	outCfg->screenHeight = cfg.screenHeight;
	return TRUE;
}

DWORD WceGetBatteryIdleTimeout()
{
	EnsureDeviceConfigInit();
	return g_batteryIdleTimeout.load(std::memory_order_relaxed);
}

DWORD WceGetExternalIdleTimeout()
{
	EnsureDeviceConfigInit();
	return g_externalIdleTimeout.load(std::memory_order_relaxed);
}

DWORD WceGetWakeupIdleTimeout()
{
	EnsureDeviceConfigInit();
	return g_wakeupIdleTimeout.load(std::memory_order_relaxed);
}

void WceSetBatteryIdleTimeout(DWORD seconds)
{
	EnsureDeviceConfigInit();
	if (seconds > 0)
		g_batteryIdleTimeout.store(seconds, std::memory_order_relaxed);
}

void WceSetExternalIdleTimeout(DWORD seconds)
{
	EnsureDeviceConfigInit();
	if (seconds > 0)
		g_externalIdleTimeout.store(seconds, std::memory_order_relaxed);
}

void WceSetWakeupIdleTimeout(DWORD seconds)
{
	EnsureDeviceConfigInit();
	if (seconds > 0)
		g_wakeupIdleTimeout.store(seconds, std::memory_order_relaxed);
}
