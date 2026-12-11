// other.cpp : WinCE-specific kernel/CRT/UI helpers and silent compatibility stubs
#include "stdafx.h"
#include "a32_veh_wcecl.h"
#include "stdio_wcecl.h"
#include "wce_device_config.h"
#include "wce_path.h"
#include "wce_vfs.h"
#include "wce_ui_helpers.h"
#include <io.h>
#include <tlhelp32.h>

// Functions
HANDLE GetOwnerProcess_WCECL()
{
	auto result = ::GetCurrentProcess();
	return result;
}

BOOL WINAPI DeleteAndRenameFile_WCECL(LPCWSTR lpszDestFile, LPCWSTR lpszSourceFile)
{
	// WinCE DeleteAndRenameFile(dest, src) atomically replaces dest with src.
	if (!lpszDestFile || !lpszSourceFile)
	{
		SetLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	VfsResult src = WceVfsResolve(lpszSourceFile, VfsIntent::Delete);
	if (src.win32Error != ERROR_SUCCESS)
	{
		SetLastError(src.win32Error);
		return FALSE;
	}
	VfsResult dst = WceVfsResolve(lpszDestFile, VfsIntent::Create);
	if (dst.win32Error != ERROR_SUCCESS)
	{
		SetLastError(dst.win32Error);
		return FALSE;
	}
	if (dst.needMaterializeParents && !WceVfsMaterializeParents(dst.hostPath))
		return FALSE;
	return ::MoveFileExW(
		src.hostPath.empty() ? lpszSourceFile : src.hostPath.c_str(),
		dst.hostPath.empty() ? lpszDestFile : dst.hostPath.c_str(),
		MOVEFILE_REPLACE_EXISTING);
}

// Freshly committed WinCE heap pages are zero-filled, so early allocations
// in a CE process read as zeros even without explicit initialization. CE
// apps implicitly rely on this (e.g. PPAINT reads an uninitialized tool-ID
// field during WM_SIZE inside CreateWindowExW, before its constructor sets
// it; on CE the field read as 0 and the wild array read stayed harmless,
// while desktop malloc garbage crashes). Zero-fill guest allocations to
// reproduce that behavior; this is stronger than CE (reused blocks are not
// zeroed there), but no app can rely on garbage contents.
void* malloc_WCECL(size_t size)
{
	return ::calloc(1, size ? size : 1);
}

void* realloc_WCECL(void* ptr, size_t size)
{
	if (!ptr)
		return malloc_WCECL(size);
	if (size == 0)
	{
		::free(ptr);
		return NULL;
	}
	size_t oldSize = ::_msize(ptr);
	void* p = ::realloc(ptr, size);
	if (p && size > oldSize)
		memset(static_cast<char*>(p) + oldSize, 0, size - oldSize);
	return p;
}

void* new_WCECL(size_t size)
{
	return malloc_WCECL(size);
}

void delete_WCECL(void* p) noexcept {
	::free(p);
}

int WINAPI GetLocaleInfoW_WCECL(
	IN LCID     Locale,
	IN LCTYPE   LCType,
	OUT LPWSTR  lpLCData,
	IN int      cchData)
{
	auto result = GetLocaleInfoW(Locale, LCType, lpLCData, cchData);
	return result;
}

int WINAPI GetTimeFormatW_WCECL(
	LCID             Locale,
	DWORD            dwFlags,
	CONST SYSTEMTIME *lpTime,
	LPCWSTR          lpFormat,
	LPWSTR          lpTimeStr,
	int              cchTime)
{
	auto result = GetTimeFormatW(Locale, dwFlags, lpTime, lpFormat, lpTimeStr, cchTime);
	return result;
}

int WINAPI GetDateFormatW_WCECL(
	LCID             Locale,
	DWORD            dwFlags,
	CONST SYSTEMTIME *lpDate,
	LPCWSTR          lpFormat,
	LPWSTR          lpDateStr,
	int              cchDate)
{
	auto result = GetDateFormatW(Locale, dwFlags, lpDate, lpFormat, lpDateStr, cchDate);
	return result;
}

int __cdecl vfwprintf_WCECL(FILE * stream, const wchar_t * fmt, va_list args)
{
	auto result = vfwprintf(stream, fmt, args);
	return result;
}

int __cdecl fwprintf_WCECL(FILE * file, const wchar_t * fmt, ...)
{
	va_list args;
	va_start(args, fmt);
	
	auto result = _vfwprintf_s_l(file, fmt, NULL, args);

	va_end(args);
	return result;
}

LCID WINAPI ConvertDefaultLocale_WCECL(LCID Locale)
{
	auto result = ConvertDefaultLocale(Locale);
	return result;
}

int _snwprintf_WCECL(wchar_t * buf, size_t bufCount, const wchar_t * fmt, ...)
{
#if defined(_MSC_VER)
#pragma warning( push )
#pragma warning( disable: 4995 4996)
#endif
	va_list args;
	va_start(args, fmt);

	auto result = _vsnwprintf(buf, bufCount, fmt, args);

	va_end(args);

#if defined(_MSC_VER)
#pragma warning( pop )
#endif

	return result;
}

int __cdecl swscanf_WCECL(const wchar_t * buf, const wchar_t * fmt, ...)
{
#if defined(_MSC_VER)
#pragma warning( push )
#pragma warning( disable: 4995 4996 )
#endif
	va_list args;
	va_start(args, fmt);

	auto result = vswscanf(buf, fmt, args);

	va_end(args);
#if defined(_MSC_VER)
#pragma warning( pop )
#endif

	return result;
}

int swprintf_WCECL(wchar_t * buf, const wchar_t * _format, ...)
{
#if defined(_MSC_VER)
#pragma warning( push )
#pragma warning( disable: 4995 4996 )
#endif
	va_list args;
	va_start(args, _format);

	auto result = vswprintf(buf, _format, args);

	va_end(args);
#if defined(_MSC_VER)
#pragma warning( pop )
#endif

	return result;
}


int sprintf_WCECL(char* buffer, const char* format, ...)
{
#if defined(_MSC_VER)
#pragma warning( push )
#pragma warning( disable: 4995 4996 )
#endif
	va_list args;
	va_start(args, format);

	auto result = vsprintf(buffer, format, args);

	va_end(args);
#if defined(_MSC_VER)
#pragma warning( pop )
#endif

	return result;
}

int _wcsicmp_WCECL(
	const wchar_t *string1,
	const wchar_t *string2)
{
	auto result = _wcsicmp(string1, string2);
	return result;
}

DWORD WINAPI RasDial_WCECL(LPRASDIALEXTENSIONS Arg1, LPCWSTR Arg2, LPRASDIALPARAMSW Arg3, DWORD Arg4, LPVOID Arg5, LPHRASCONN Arg6)
{
	// review me
	auto result = ::RasDialW(Arg1, Arg2, Arg3, Arg4, Arg5, Arg6);
	return result;
}


DWORD WINAPI RasHangup_WCECL(HRASCONN Arg1) // @344
{
	auto result = ::RasHangUpW(Arg1);
	return result;
}

DWORD WINAPI RasHangUp_WCECL(HRASCONN Arg1) // @343
{
	auto result = ::RasHangUpW(Arg1);
	return result;
}

/*int fwprintf(FILE* const _Stream, wchar_t const* const _Format, ...)
{
	va_list args;
	va_start(args, _Format);

	int result = ::fwprintf(_Stream, _Format, args);

	va_end(args);
	return result;
}*/

void terminate_WCECL()
{
	// std::terminate semantics: abnormal termination, not exit(0).
	OutputDebugStringW(L"[WCE-CRT] terminate_WCECL() invoked -> abort()\n");
	abort();
}

void CeLogSetZones(DWORD dwZoneUser,        // User-defined zones
	DWORD dwZoneCE,          // Predefined zones
	DWORD dwZoneProcess)
{
	(void)dwZoneUser;
	(void)dwZoneCE;
	(void)dwZoneProcess;
}

void* _fileno_WCECL(FILE* file)
{
	void* result = WceclTryGetOrAllocStdHandle(file);
	if (result != NULL)
	{
		return result;
	}

	/* https://stackoverflow.com/a/3989842 */
	WceclTrackStdioFile(file);
	return (void*)_get_osfhandle(_fileno(file));
}

int WINAPI GetSystemMetrics_WCECL(int i)
{
	// Report the emulated WinCE display size only when the launcher/INI
	// requested an explicit ScreenSize.  Otherwise keep the host values
	// (including multi-monitor virtual-screen metrics).
	int virtualWidth = 0;
	int virtualHeight = 0;
	if (WceGetVirtualScreenSize(&virtualWidth, &virtualHeight))
	{
		switch (i)
		{
		case SM_CXSCREEN:
		case SM_CXFULLSCREEN:
		case SM_CXVIRTUALSCREEN:
			return virtualWidth;
		case SM_CYSCREEN:
		case SM_CYFULLSCREEN:
		case SM_CYVIRTUALSCREEN:
			return virtualHeight;
		default:
			break;
		}
	}
	return GetSystemMetrics(i);
}

int WINAPI DrawTextW_WCECL(
	HDC hDc, 
	LPCWSTR lpchText, 
	int cchText, 
	LPRECT lprc, 
	UINT format)
{
	return DrawTextW(hDc, lpchText, cchText, lprc, format);
}

COLORREF WINAPI SetTextColor_WCECL(HDC hDc, COLORREF color) 
{
	return SetTextColor(hDc, color);
}

DWORD WINAPI GetLastError_WCECL() 
{
	return GetLastError();
}

void WINAPI SetLastError_WCECL(DWORD dwErrorCode)
{
	SetLastError(dwErrorCode);
}

DWORD WINAPI GetSysColor_WCECL(int index) 
{
	return GetSysColor(WceNormalizeSysColorIndex(index));
}

HBRUSH WINAPI GetSysColorBrush_WCECL(int nIndex)
{
	return GetSysColorBrush(WceNormalizeSysColorIndex(nIndex));
}

DWORD GetProcessVersion_WCECL(DWORD ProcessId)
{
	return GetProcessVersion(ProcessId);
}

// WinCE inlined kernel APIs (formerly popup stubs)

BOOL WINAPI EventModify_WCECL(HANDLE hEvent, DWORD func)
{
	// WinCE winbase.h: EVENT_PULSE=1, EVENT_RESET=2, EVENT_SET=3
	switch (func)
	{
	case 1:
		return ::PulseEvent(hEvent);
	case 2:
		return ::ResetEvent(hEvent);
	case 3:
		return ::SetEvent(hEvent);
	default:
		SetLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
}

DWORD WINAPI TlsCall_WCECL(DWORD p1, DWORD p2)
{
	// WinCE winbase.h: TLS_FUNCALLOC=0, TLS_FUNCFREE=1
	if (p1 == 0)
		return WceTlsAlloc();
	if (p1 == 1)
		return WceTlsFree(p2) ? 1u : 0u;
	SetLastError(ERROR_INVALID_PARAMETER);
	return 0;
}

DWORD WINAPI __security_gen_cookie_WCECL()
{
	DWORD cookie = GetTickCount() ^ GetCurrentProcessId() ^ (GetCurrentThreadId() << 16) ^ 0xBB40E64Eu;
	return cookie ? cookie : 0xBB40E64Eu;
}

DWORD WINAPI WaitForAPIReady(DWORD dwAPISet, DWORD dwTimeout)
{
	(void)dwAPISet;
	(void)dwTimeout;
	return WAIT_OBJECT_0;
}

static const WCHAR kWceAssocMenuProp[] = L"WCE_ASSOC_MENU";

BOOL WINAPI SetAssociatedMenu(HWND hwnd, HMENU hmenu)
{
	if (!hwnd)
		return FALSE;
	return ::SetPropW(hwnd, kWceAssocMenuProp, reinterpret_cast<HANDLE>(hmenu));
}

HMENU WINAPI GetAssociatedMenu(HWND hwnd)
{
	if (!hwnd)
		return NULL;
	HMENU hmenu = reinterpret_cast<HMENU>(::GetPropW(hwnd, kWceAssocMenuProp));
	return hmenu ? hmenu : ::GetMenu(hwnd);
}

BOOL WINAPI SetDialogAutoScrollBar(HWND hDlg)
{
	(void)hDlg;
	return TRUE;
}

BOOL WINAPI SetWindowPosOnRotate(HWND hWnd, int x, int y, int cx, int cy, BOOL fNoMove)
{
	if (!hWnd || !::IsWindow(hWnd))
	{
		SetLastError(ERROR_INVALID_WINDOW_HANDLE);
		return FALSE;
	}

	// WinCE repositions/resizes the window for a screen rotation. On the
	// desktop this is a plain SetWindowPos; the caller keeps responsibility
	// for the z-order, so it is left untouched.
	UINT uFlags = SWP_NOZORDER | SWP_NOACTIVATE;
	if (fNoMove)
		uFlags |= SWP_NOMOVE;
	return ::SetWindowPos(hWnd, NULL, x, y, cx, cy, uFlags);
}

DWORD WINAPI GetMessageSource()
{
	// MI_WP_SIGNATURE marks input injected by the pen/touch hardware layer.
	// WinCE reports such messages as coming from the touch panel.
	LPARAM extra = ::GetMessageExtraInfo();
	if ((static_cast<ULONG_PTR>(extra) & 0xFFFFFF00u) == 0xFF515700u)
		return 1u; // hardware pen/touch (MI_WP_SIGNATURE)
	return 0u;
}

BOOL WINAPI CeLogReSync()
{
	return TRUE;
}

DWORD WINAPI GetProcessIndexFromID(HANDLE hProc)
{
	(void)hProc;
	return 0;
}

HANDLE WINAPI THCreateSnapshot_WCECL(DWORD dwFlags, DWORD th32ProcessID)
{
	// Premise: real WinCE THCreateSnapshot returns a THSNAP* structure
	// buffer, but this implementation deliberately returns a host kernel
	// HANDLE from CreateToolhelp32Snapshot instead, because WCECL's
	// toolhelp.dll shim enumeration functions (Process32First etc.) are
	// built to consume host Toolhelp32 handles. The two are only ever used
	// together inside the guest, so the representation difference is not
	// observable to it (other than the CE failure convention, NULL, which
	// is preserved below).
	// Same flag semantics as toolhelp.dll's CreateToolhelp32Snapshot: strip
	// the WinCE-only TH32CS_GETALLMODS bit (and any other non-desktop bits)
	// and take a host snapshot.
	DWORD hostFlags = dwFlags & (TH32CS_SNAPHEAPLIST | TH32CS_SNAPPROCESS | TH32CS_SNAPTHREAD | TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32);
	HANDLE hSnapshot = ::CreateToolhelp32Snapshot(hostFlags, th32ProcessID);
	// WinCE returns NULL on failure; the desktop API returns
	// INVALID_HANDLE_VALUE, so translate it to the WinCE convention.
	return (hSnapshot == INVALID_HANDLE_VALUE) ? NULL : hSnapshot;
}

// Silent compatibility stubs for WinCE-only gesture/internal APIs (no popup dialogs)
StubSilent(Gesture);
StubSilent(GetHeapSnapshot);
StubSilent(__GetUserKData);
StubSilent(GetAPIAddress);
StubSilent(GetGweApiSetTables);
StubSilent(lineAddProvider);
StubSilent(type_info);
