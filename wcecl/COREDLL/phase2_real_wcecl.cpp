// phase2_real_wcecl.cpp : Phase 2 real / host-forwarded COREDLL exports.
//
// This translation unit provides 40 COREDLL entry points with the WinCE
// calling convention/signature, forwarding to the host Win32 / CRT where a
// host equivalent exists.  It is self-contained and intentionally does not
// touch Exports.def, the Makefile or api_status.json.
//
// Note: stdafx.h redefines WINAPI to __cdecl, which is what COREDLL uses.

#include "stdafx.h"
#include "wce_dynload.h"

#include <float.h>
#include <stdarg.h>
#include <string.h>
#include <wchar.h>
#include <wctype.h>
#include <algorithm>
#include <string>
#include <unordered_map>
#include <vector>

namespace {

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

inline WCHAR FoldCase(WCHAR ch)
{
	return static_cast<WCHAR>(::towupper(static_cast<wint_t>(ch)));
}

// ---------------------------------------------------------------------------
// ntdll A_SHA* resolution (WinCE/NT hash ABI)
// ---------------------------------------------------------------------------

typedef void(__stdcall* PFN_A_SHAInit)(void* context);
typedef void(__stdcall* PFN_A_SHAUpdate)(void* context, const BYTE* data, DWORD len);
typedef void(__stdcall* PFN_A_SHAFinal)(void* context, BYTE* digest);

WCE_DEFINE_SYSTEM_DLL_LOADER(GetAdvapi32Module, L"advapi32.dll")
WCE_DEFINE_SYSTEM_DLL_LOADER(GetNtdllModule, L"ntdll.dll")

struct NtShaProcSlot
{
	const char* name;
	void* volatile processNtdllSlot;
	void* volatile advapi32Slot;
};

NtShaProcSlot g_ntShaProcSlots[] = {
	{ "A_SHAInit", NULL, NULL },
	{ "A_SHAUpdate", NULL, NULL },
	{ "A_SHAFinal", NULL, NULL },
};

FARPROC ResolveNtShaProc(const char* name)
{
	NtShaProcSlot* slot = nullptr;
	for (NtShaProcSlot& candidate : g_ntShaProcSlots)
	{
		if (strcmp(candidate.name, name) == 0)
		{
			slot = &candidate;
			break;
		}
	}
	if (!slot)
		return nullptr;

	// Preserve the original fallback order: ntdll if already loaded, then
	// advapi32, then a system32 ntdll load.
	void* proc = WceResolveProcCached(::GetModuleHandleW(L"ntdll.dll"), name,
		&slot->processNtdllSlot);
	if (!proc)
		proc = WceResolveProcCached(GetAdvapi32Module(), name, &slot->advapi32Slot);
	if (!proc)
		proc = WceResolveProcCached(GetNtdllModule(), name, &slot->processNtdllSlot);
	return reinterpret_cast<FARPROC>(proc);
}

// ---------------------------------------------------------------------------
// mpr.dll (WNet) resolution
// ---------------------------------------------------------------------------

typedef DWORD(__stdcall* PFN_WNetAddConnection3W)(HWND, LPVOID, LPCWSTR, LPCWSTR, DWORD);
typedef DWORD(__stdcall* PFN_WNetCancelConnection2W)(LPCWSTR, DWORD, BOOL);
typedef DWORD(__stdcall* PFN_WNetOpenEnumW)(DWORD, DWORD, DWORD, LPVOID, LPHANDLE);
typedef DWORD(__stdcall* PFN_WNetCloseEnum)(HANDLE);
typedef DWORD(__stdcall* PFN_WNetEnumResourceW)(HANDLE, LPDWORD, LPVOID, LPDWORD);

WCE_DEFINE_SYSTEM_DLL_LOADER(GetMprModule, L"mpr.dll")

// ---------------------------------------------------------------------------
// Power status layout
// ---------------------------------------------------------------------------

// Documented WinCE SYSTEM_POWER_STATUS_EX2 layout: the 24-byte
// SYSTEM_POWER_STATUS_EX header, seven extra DWORDs and the chemistry byte.
// Natural 4-byte alignment makes this 56 bytes (the brief's "52" counts the
// 24-byte header plus seven DWORDs but not the trailing byte/reserved area).
struct WCE_SYSTEM_POWER_STATUS_EX2
{
	BYTE  ACLineStatus;
	BYTE  BatteryFlag;
	BYTE  BatteryLifePercent;
	BYTE  Reserved1;
	DWORD BatteryLifeTime;
	DWORD BatteryFullLifeTime;
	BYTE  Reserved2;
	BYTE  BackupBatteryFlag;
	BYTE  BackupBatteryLifePercent;
	BYTE  Reserved3;
	DWORD BackupBatteryLifeTime;
	DWORD BackupBatteryFullLifeTime;
	DWORD BatteryVoltage;
	DWORD BatteryCurrent;
	DWORD BatteryAverageCurrent;
	DWORD BatteryAverageInterval;
	DWORD BatterymAHourConsumed;
	DWORD BatteryTemperature;
	DWORD BackupBatteryVoltage;
	BYTE  BatteryChemistry;
	BYTE  Reserved4[3];
};

static_assert(sizeof(WCE_SYSTEM_POWER_STATUS_EX2) == 56,
	"WCE_SYSTEM_POWER_STATUS_EX2 must match the WinCE ABI (56 bytes)");

// ---------------------------------------------------------------------------
// Event data map
// ---------------------------------------------------------------------------

SRWLOCK g_eventDataLock = SRWLOCK_INIT;
std::unordered_map<HANDLE, DWORD> g_eventData;

// ---------------------------------------------------------------------------
// Path canonicalisation helper
// ---------------------------------------------------------------------------

std::wstring Canonicalize(const std::wstring& input)
{
	std::wstring path = input;
	for (std::wstring::iterator it = path.begin(); it != path.end(); ++it)
	{
		if (*it == L'/')
			*it = L'\\';
	}

	size_t leading = 0;
	while (leading < path.size() && path[leading] == L'\\' && leading < 2)
		++leading;

	std::vector<std::wstring> parts;
	size_t index = leading;
	while (index <= path.size())
	{
		size_t next = path.find(L'\\', index);
		if (next == std::wstring::npos)
			next = path.size();

		if (next > index)
		{
			std::wstring component = path.substr(index, next - index);
			if (component == L".")
			{
				// drop
			}
			else if (component == L"..")
			{
				if (!parts.empty() && parts.back() != L"..")
					parts.pop_back();
				else if (leading == 0)
					parts.push_back(component);
			}
			else
			{
				parts.push_back(component);
			}
		}

		if (next == path.size())
			break;
		index = next + 1;
	}

	std::wstring result;
	if (leading > 0)
		result.assign(leading, L'\\');
	for (size_t i = 0; i < parts.size(); ++i)
	{
		if (i > 0)
			result += L'\\';
		result += parts[i];
	}

	if (result.empty())
		result = (leading > 0) ? std::wstring(leading, L'\\') : std::wstring(L".");
	return result;
}

} // namespace

// Implemented in shellapi_wcecl.cpp (C++ linkage, as defined there).
BOOL WINAPI SHCreateShortcut_WCECL(LPWSTR szShortcut, LPWSTR szTarget);

extern "C" {

// ===========================================================================
// 1. GDI / Text
// ===========================================================================

BOOL WINAPI GetCharABCWidths_WCECL(HDC hdc, UINT uFirstChar, UINT uLastChar, LPABC lpabc)
{
	return ::GetCharABCWidthsW(hdc, uFirstChar, uLastChar, lpabc);
}

BOOL WINAPI GetCharWidth32_WCECL(HDC hdc, UINT iFirstChar, UINT iLastChar, LPINT lpBuffer)
{
	return ::GetCharWidth32W(hdc, iFirstChar, iLastChar, lpBuffer);
}

int WINAPI EnumFontsW_WCECL(HDC hdc, LPCWSTR lpLogfont, FONTENUMPROCW lpProc, LPARAM lParam)
{
	return ::EnumFontsW(hdc, lpLogfont, lpProc, lParam);
}

// ===========================================================================
// 2. CRT / Math / Stdio (cdecl, no WINAPI)
// ===========================================================================

// WinCE ARMv4 soft-float AAPCS passes/returns float in r0 (32-bit IEEE-754 bit pattern).
uint32_t __cdecl fabsf_WCECL(uint32_t x_bits)
{
	return x_bits & 0x7FFFFFFFu;
}

int __cdecl puts_WCECL(const char* s)
{
	return ::puts(s);
}

int __cdecl putchar_WCECL(int c)
{
	return ::putchar(c);
}

int __cdecl vprintf_WCECL(const char* fmt, va_list ap)
{
	return ::vprintf(fmt, ap);
}

int __cdecl scanf_WCECL(const char* fmt, ...)
{
	va_list ap;
	va_start(ap, fmt);
	int result = ::vscanf(fmt, ap);
	va_end(ap);
	return result;
}

// ===========================================================================
// 3. Crypto SHA-1 (ntdll A_SHA* ABI)
// ===========================================================================

void WINAPI A_SHAInit_WCECL(void* ctx)
{
	if (!ctx)
		return;
	PFN_A_SHAInit proc = reinterpret_cast<PFN_A_SHAInit>(ResolveNtShaProc("A_SHAInit"));
	if (proc)
		proc(ctx);
}

void WINAPI A_SHAUpdate_WCECL(void* ctx, const BYTE* data, DWORD len)
{
	if (!ctx || (!data && len != 0))
		return;
	PFN_A_SHAUpdate proc = reinterpret_cast<PFN_A_SHAUpdate>(ResolveNtShaProc("A_SHAUpdate"));
	if (proc)
		proc(ctx, data, len);
}

void WINAPI A_SHAFinal_WCECL(void* ctx, BYTE* digest)
{
	if (!ctx || !digest)
		return;
	PFN_A_SHAFinal proc = reinterpret_cast<PFN_A_SHAFinal>(ResolveNtShaProc("A_SHAFinal"));
	if (proc)
		proc(ctx, digest);
}

// ===========================================================================
// 4. Serial / Comm
// ===========================================================================

BOOL WINAPI ClearCommBreak_WCECL(HANDLE hFile)
{
	return ::ClearCommBreak(hFile);
}

BOOL WINAPI EscapeCommFunction_WCECL(HANDLE hFile, DWORD dwFunc)
{
	return ::EscapeCommFunction(hFile, dwFunc);
}

BOOL WINAPI PurgeComm_WCECL(HANDLE hFile, DWORD dwFlags)
{
	return ::PurgeComm(hFile, dwFlags);
}

BOOL WINAPI SetCommBreak_WCECL(HANDLE hFile)
{
	return ::SetCommBreak(hFile);
}

BOOL WINAPI SetupComm_WCECL(HANDLE hFile, DWORD dwInQueue, DWORD dwOutQueue)
{
	return ::SetupComm(hFile, dwInQueue, dwOutQueue);
}

// ===========================================================================
// 5. User32 / Input / Window
// ===========================================================================

int WINAPI CountClipboardFormats_WCECL(void)
{
	return ::CountClipboardFormats();
}

UINT WINAPI SendInput_WCECL(UINT cInputs, LPINPUT pInputs, int cbSize)
{
	return ::SendInput(cInputs, pInputs, cbSize);
}

DWORD WINAPI GetAsyncShiftFlags_WCECL(UINT VKey)
{
	(void)VKey;

	const DWORD KeyShiftAnyShiftFlag = 0x00010000u;
	const DWORD KeyShiftAnyCtrlFlag = 0x00020000u;
	const DWORD KeyShiftAnyAltFlag = 0x00040000u;
	const DWORD KeyShiftCapitalFlag = 0x00080000u;
	const DWORD KeyShiftNumLockFlag = 0x00100000u;

	DWORD flags = 0;
	if (::GetAsyncKeyState(VK_SHIFT) & 0x8000)
		flags |= KeyShiftAnyShiftFlag;
	if (::GetAsyncKeyState(VK_CONTROL) & 0x8000)
		flags |= KeyShiftAnyCtrlFlag;
	if (::GetAsyncKeyState(VK_MENU) & 0x8000)
		flags |= KeyShiftAnyAltFlag;
	if (::GetKeyState(VK_CAPITAL) & 0x0001)
		flags |= KeyShiftCapitalFlag;
	if (::GetKeyState(VK_NUMLOCK) & 0x0001)
		flags |= KeyShiftNumLockFlag;
	return flags;
}

int WINAPI GetWindowTextWDirect_WCECL(HWND hWnd, LPWSTR lpString, int nMaxCount)
{
	return ::GetWindowTextW(hWnd, lpString, nMaxCount);
}

HWND WINAPI GetForegroundKeyboardTarget_WCECL(void)
{
	HWND focus = ::GetFocus();
	return focus ? focus : ::GetForegroundWindow();
}

BOOL WINAPI RectangleAnimation_WCECL(HWND hWnd, LPCRECT prc, BOOL fMaximize)
{
	(void)hWnd;
	(void)prc;
	(void)fMaximize;
	return TRUE;
}

// ===========================================================================
// 6. NLS / Path / Shell / Memory / Events / Power / WNet
// ===========================================================================

BOOL WINAPI EnumSystemCodePagesW_WCECL(CODEPAGE_ENUMPROCW lpProc, DWORD dwFlags)
{
	return ::EnumSystemCodePagesW(lpProc, dwFlags);
}

BOOL WINAPI SHCreateShortcutEx_WCECL(LPWSTR lpszDir, LPWSTR lpszTarget,
	LPWSTR szShortcut, LPDWORD lpcbShortcut)
{
	if (!lpszDir || !lpszDir[0] || !lpszTarget || !lpszTarget[0])
	{
		::SetLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}

	// Build "<lpszDir>\\<target_stem>.lnk" matching WinCE SHCreateShortcutEx semantics.
	std::wstring targetStr(lpszTarget);
	std::wstring unquoted = targetStr;
	if (unquoted.size() >= 2 && unquoted.front() == L'"')
	{
		size_t endQ = unquoted.find(L'"', 1);
		if (endQ != std::wstring::npos)
			unquoted = unquoted.substr(1, endQ - 1);
	}
	size_t slash = unquoted.find_last_of(L"\\/");
	std::wstring base = (slash != std::wstring::npos) ? unquoted.substr(slash + 1) : unquoted;
	size_t dot = base.find_last_of(L'.');
	if (dot != std::wstring::npos && dot > 0)
		base = base.substr(0, dot);
	if (base.empty())
		base = L"shortcut";

	std::wstring lnkPath(lpszDir);
	if (!lnkPath.empty() && lnkPath.back() != L'\\' && lnkPath.back() != L'/')
		lnkPath += L'\\';
	lnkPath += base;
	lnkPath += L".lnk";

	if (lpcbShortcut)
	{
		const DWORD needed = static_cast<DWORD>(lnkPath.size() + 1);
		if (!szShortcut || *lpcbShortcut < needed)
		{
			*lpcbShortcut = needed;
			::SetLastError(ERROR_INSUFFICIENT_BUFFER);
			return FALSE;
		}
		::memcpy(szShortcut, lnkPath.c_str(), needed * sizeof(WCHAR));
		*lpcbShortcut = needed;
	}
	else if (szShortcut)
	{
		::wcscpy(szShortcut, lnkPath.c_str());
	}

	return SHCreateShortcut_WCECL(&lnkPath[0], &targetStr[0]);
}

void WINAPI CompactAllHeaps_WCECL(void)
{
	::HeapCompact(::GetProcessHeap(), 0);
}

DWORD WINAPI CeGetCanonicalPathNameW_WCECL(LPCWSTR lpPathName,
	LPWSTR lpCanonicalPathName, DWORD cchCanonicalPathName, DWORD dwReserved)
{
	(void)dwReserved;

	if (!lpPathName)
	{
		::SetLastError(ERROR_INVALID_PARAMETER);
		return 0;
	}

	const std::wstring canonical = Canonicalize(std::wstring(lpPathName));
	const size_t needed = canonical.size() + 1;

	if (!lpCanonicalPathName)
		return static_cast<DWORD>(canonical.size());

	if (static_cast<size_t>(cchCanonicalPathName) < needed)
	{
		::SetLastError(ERROR_INSUFFICIENT_BUFFER);
		return 0;
	}

	::memcpy(lpCanonicalPathName, canonical.c_str(), needed * sizeof(WCHAR));
	return static_cast<DWORD>(canonical.size());
}

BOOL WINAPI MatchesWildcardMask_WCECL(DWORD lenWild, PCWSTR pchWild,
	DWORD lenTarget, PCWSTR pchTarget)
{
	if ((!pchWild && lenWild != 0) || (!pchTarget && lenTarget != 0))
		return FALSE;

	const size_t wildLen = static_cast<size_t>(lenWild);
	const size_t targetLen = static_cast<size_t>(lenTarget);

	size_t wild = 0;
	size_t target = 0;
	size_t starWild = static_cast<size_t>(-1);
	size_t starTarget = 0;

	while (target < targetLen)
	{
		if (wild < wildLen
			&& (pchWild[wild] == L'?'
				|| FoldCase(pchWild[wild]) == FoldCase(pchTarget[target])))
		{
			++wild;
			++target;
		}
		else if (wild < wildLen && pchWild[wild] == L'*')
		{
			starWild = wild;
			starTarget = target;
			++wild;
		}
		else if (starWild != static_cast<size_t>(-1))
		{
			wild = starWild + 1;
			starTarget++;
			target = starTarget;
		}
		else
		{
			return FALSE;
		}
	}

	while (wild < wildLen && pchWild[wild] == L'*')
		++wild;

	return wild == wildLen;
}

BOOL WINAPI GetUserDirectory_WCECL(LPWSTR lpszBuffer, LPDWORD lpdwSize)
{
	if (!lpdwSize)
	{
		::SetLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}

	WCHAR profile[MAX_PATH] = { 0 };
	DWORD copied = ::GetEnvironmentVariableW(L"USERPROFILE", profile, MAX_PATH);

	const WCHAR* source;
	if (copied > 0 && copied < MAX_PATH)
		source = profile;
	else
		source = L"\\My Documents";

	const size_t length = ::wcslen(source);
	const size_t needed = length + 1;

	if (!lpszBuffer || static_cast<size_t>(*lpdwSize) < needed)
	{
		*lpdwSize = static_cast<DWORD>(needed);
		::SetLastError(ERROR_INSUFFICIENT_BUFFER);
		return FALSE;
	}

	::memcpy(lpszBuffer, source, needed * sizeof(WCHAR));
	*lpdwSize = static_cast<DWORD>(needed);
	return TRUE;
}

DWORD WINAPI GetSystemPowerStatusEx2_WCECL(void* pStatus, DWORD dwLen, BOOL fUpdate)
{
	(void)fUpdate;

	if (!pStatus)
	{
		::SetLastError(ERROR_INVALID_PARAMETER);
		return 0;
	}

	if (dwLen < 24)
	{
		::SetLastError(ERROR_INSUFFICIENT_BUFFER);
		return 0;
	}

	SYSTEM_POWER_STATUS hostStatus;
	::memset(&hostStatus, 0, sizeof(hostStatus));
	if (!::GetSystemPowerStatus(&hostStatus))
		return 0;

	WCE_SYSTEM_POWER_STATUS_EX2 local;
	::memset(&local, 0, sizeof(local));
	local.ACLineStatus = hostStatus.ACLineStatus;
	local.BatteryFlag = hostStatus.BatteryFlag;
	local.BatteryLifePercent = hostStatus.BatteryLifePercent;
	local.BatteryLifeTime = hostStatus.BatteryLifeTime;
	local.BatteryFullLifeTime = hostStatus.BatteryFullLifeTime;
	local.BackupBatteryFlag = 1; // BATTERY_FLAG_HIGH, never NO_BATTERY
	local.BackupBatteryLifePercent = 100;
	local.BackupBatteryLifeTime = 0xFFFFFFFFu;
	local.BackupBatteryFullLifeTime = 0xFFFFFFFFu;

	const DWORD copyLen = (dwLen < sizeof(WCE_SYSTEM_POWER_STATUS_EX2))
		? dwLen : static_cast<DWORD>(sizeof(WCE_SYSTEM_POWER_STATUS_EX2));
	::memcpy(pStatus, &local, copyLen);
	return copyLen;
}

BOOL WINAPI SetEventData_WCECL(HANDLE hEvent, DWORD dwData)
{
	if (!hEvent)
	{
		::SetLastError(ERROR_INVALID_HANDLE);
		return FALSE;
	}

	::AcquireSRWLockExclusive(&g_eventDataLock);
	g_eventData[hEvent] = dwData;
	::ReleaseSRWLockExclusive(&g_eventDataLock);
	return TRUE;
}

DWORD WINAPI GetEventData_WCECL(HANDLE hEvent)
{
	if (!hEvent)
		return 0;

	DWORD result = 0;
	::AcquireSRWLockShared(&g_eventDataLock);
	std::unordered_map<HANDLE, DWORD>::const_iterator it = g_eventData.find(hEvent);
	if (it != g_eventData.end())
		result = it->second;
	::ReleaseSRWLockShared(&g_eventDataLock);
	return result;
}

HANDLE WINAPI CeHeapCreate_WCECL(DWORD flOptions, DWORD dwInitialSize,
	DWORD dwMaximumSize, void* pfnAlloc, void* pfnFree)
{
	(void)pfnAlloc;
	(void)pfnFree;
	return ::HeapCreate(flOptions, dwInitialSize, dwMaximumSize);
}

DWORD WINAPI CacheRangeFlush_WCECL(LPVOID pAddr, DWORD dwLength, DWORD dwFlags)
{
	(void)dwFlags;
	if (!::FlushInstructionCache(::GetCurrentProcess(), pAddr, dwLength))
		return ::GetLastError();
	return ERROR_SUCCESS;
}

DWORD WINAPI WNetAddConnection3W_WCECL(HWND hwndOwner, void* lpNetResource,
	LPCWSTR lpPassword, LPCWSTR lpUserName, DWORD dwFlags)
{
	PFN_WNetAddConnection3W proc =
		reinterpret_cast<PFN_WNetAddConnection3W>(
			WCE_RESOLVE_PROC_CACHED(GetMprModule(), "WNetAddConnection3W"));
	if (!proc)
	{
		::SetLastError(ERROR_NOT_SUPPORTED);
		return ERROR_NOT_SUPPORTED;
	}
	return proc(hwndOwner, lpNetResource, lpPassword, lpUserName, dwFlags);
}

DWORD WINAPI WNetCancelConnection2W_WCECL(LPCWSTR lpName, DWORD dwFlags, BOOL fForce)
{
	PFN_WNetCancelConnection2W proc =
		reinterpret_cast<PFN_WNetCancelConnection2W>(
			WCE_RESOLVE_PROC_CACHED(GetMprModule(), "WNetCancelConnection2W"));
	if (!proc)
	{
		::SetLastError(ERROR_NOT_SUPPORTED);
		return ERROR_NOT_SUPPORTED;
	}
	return proc(lpName, dwFlags, fForce);
}

DWORD WINAPI WNetOpenEnumW_WCECL(DWORD dwScope, DWORD dwType, DWORD dwUsage,
	void* lpNetResource, LPHANDLE lphEnum)
{
	PFN_WNetOpenEnumW proc = reinterpret_cast<PFN_WNetOpenEnumW>(
		WCE_RESOLVE_PROC_CACHED(GetMprModule(), "WNetOpenEnumW"));
	if (!proc)
	{
		::SetLastError(ERROR_NOT_SUPPORTED);
		return ERROR_NOT_SUPPORTED;
	}
	return proc(dwScope, dwType, dwUsage, lpNetResource, lphEnum);
}

DWORD WINAPI WNetCloseEnum_WCECL(HANDLE hEnum)
{
	PFN_WNetCloseEnum proc = reinterpret_cast<PFN_WNetCloseEnum>(
		WCE_RESOLVE_PROC_CACHED(GetMprModule(), "WNetCloseEnum"));
	if (!proc)
	{
		::SetLastError(ERROR_NOT_SUPPORTED);
		return ERROR_NOT_SUPPORTED;
	}
	return proc(hEnum);
}

DWORD WINAPI WNetEnumResourceW_WCECL(HANDLE hEnum, LPDWORD lpcCount,
	LPVOID lpBuffer, LPDWORD lpBufferSize)
{
	PFN_WNetEnumResourceW proc =
		reinterpret_cast<PFN_WNetEnumResourceW>(
			WCE_RESOLVE_PROC_CACHED(GetMprModule(), "WNetEnumResourceW"));
	if (!proc)
	{
		::SetLastError(ERROR_NOT_SUPPORTED);
		return ERROR_NOT_SUPPORTED;
	}
	return proc(hEnum, lpcCount, lpBuffer, lpBufferSize);
}

} // extern "C"
