// dllmain.cpp : Defines the entry point for the DLL application.
#include "stdafx.h"
#include "winuser_wcecl.h"
#include "a32_veh_wcecl.h"
#include "wce_path.h"
#include "wce_host_platform.h"

#include <stdint.h>
#include <stdlib.h>
#include <exception>
#include <signal.h>

static PVOID g_wceA32VehHandle = NULL;

/* ---------------------------------------------------------------------
   UCRT "invalid parameter" defense.

   Desktop UCRT terminates the process with __fastfail(7)
   (FAST_FAIL_FATAL_APP_EXIT) when a CRT function receives a parameter it
   considers invalid (NULL format string, NULL destination with a non-zero
   count, truncating secure-CRT buffer, ...). fastfail bypasses both SEH and
   VEH, so a WinCE guest that passes such values dies instantly with
   0xC0000409 (as seen with MsReader.exe).

   Installing a process-wide handler makes the UCRT take the documented
   recovery path instead: errno = EINVAL (or the function's documented
   error return) while the guest keeps running. The handler preserves
   GetLastError() and must never call a CRT formatter -- a formatter that
   itself failed validation would re-enter _invalid_parameter -- so the
   diagnostic is assembled by hand into a fixed stack buffer.
   --------------------------------------------------------------------- */
static volatile LONG g_wceCrtInvalidParamCount = 0;
static volatile LONG g_wceCrtPurecallActive = 0;
static _invalid_parameter_handler g_prevInvalidParamHandler = NULL;
static _purecall_handler g_prevPurecallHandler = NULL;
static std::terminate_handler g_prevTerminateHandler = NULL;
static void (__cdecl* g_prevAbortHandler)(int) = SIG_DFL;
static bool g_wceCrtHandlersInstalled = false;

static void WceCrtDiagAppend(wchar_t* buf, size_t cap, size_t* pos, const wchar_t* text)
{
	if (!buf || !pos || cap == 0)
		return;
	if (*pos >= cap)
	{
		buf[cap - 1] = L'\0';
		return;
	}
	if (!text)
		text = L"(null)";
	while (*text && *pos + 1 < cap)
		buf[(*pos)++] = *text++;
	buf[*pos] = L'\0';
}

static void WceCrtDiagAppendUInt(wchar_t* buf, size_t cap, size_t* pos, unsigned int value)
{
	wchar_t digits[10];
	size_t count = 0;
	do
	{
		digits[count++] = static_cast<wchar_t>(L'0' + (value % 10u));
		value /= 10u;
	} while (value != 0 && count < _countof(digits));
	if (!buf || !pos || cap == 0)
		return;
	if (*pos >= cap)
	{
		buf[cap - 1] = L'\0';
		return;
	}
	while (count > 0 && *pos + 1 < cap)
		buf[(*pos)++] = digits[--count];
	buf[*pos] = L'\0';
}

static void WceCrtDiagAppendNarrow(wchar_t* buf, size_t cap, size_t* pos, const char* text)
{
	if (!buf || !pos || cap == 0)
		return;
	if (*pos >= cap)
	{
		buf[cap - 1] = L'\0';
		return;
	}
	if (!text)
		text = "(null)";
	while (*text && *pos + 1 < cap)
		buf[(*pos)++] = static_cast<wchar_t>(static_cast<unsigned char>(*text++));
	buf[*pos] = L'\0';
}

/* std::terminate diagnostics for MsReader.exe (0xC0000409 in ucrtbase).
   The handler must not throw or allocate: std::current_exception() and
   rethrow_exception() only inspect the in-flight exception, and the
   message is assembled by hand in a fixed stack buffer. abort() keeps
   the original std::terminate semantics. */
static void __cdecl WceCrtTerminateHandler()
{
	const DWORD savedLastError = ::GetLastError();
	wchar_t msg[512];
	size_t pos = 0;
	msg[0] = L'\0';
	WceCrtDiagAppend(msg, _countof(msg), &pos, L"[WCE-CRT] std::terminate() ");
	const std::exception_ptr active = std::current_exception();
	if (active)
	{
		try
		{
			std::rethrow_exception(active);
		}
		catch (const std::exception& e)
		{
			WceCrtDiagAppend(msg, _countof(msg), &pos, L"active exception: ");
			WceCrtDiagAppendNarrow(msg, _countof(msg), &pos, e.what());
		}
		catch (...)
		{
			WceCrtDiagAppend(msg, _countof(msg), &pos, L"active exception: (non-std exception)");
		}
	}
	else
	{
		WceCrtDiagAppend(msg, _countof(msg), &pos, L"no active exception");
	}
	WceCrtDiagAppend(msg, _countof(msg), &pos, L"\n");
	::OutputDebugStringW(msg);
	::SetLastError(savedLastError);
	abort();
}

static void WceCrtDiagAppendHex(wchar_t* buf, size_t cap, size_t* pos, uintptr_t value)
{
	static const wchar_t kHex[] = L"0123456789ABCDEF";
	WceCrtDiagAppend(buf, cap, pos, L"0x");
	wchar_t digits[8];
	for (int i = 0; i < 8; ++i)
		digits[7 - i] = kHex[(value >> (i * 4)) & 0xFu];
	for (int i = 0; i < 8 && *pos + 1 < cap; ++i)
		buf[(*pos)++] = digits[i];
	if (*pos < cap)
		buf[*pos] = L'\0';
}

static void WceCrtLogAddress(const wchar_t* tag, unsigned int idx, uintptr_t addr)
{
	wchar_t line[256];
	size_t pos = 0;
	line[0] = L'\0';
	WceCrtDiagAppend(line, _countof(line), &pos, tag);
	WceCrtDiagAppendUInt(line, _countof(line), &pos, idx);
	WceCrtDiagAppend(line, _countof(line), &pos, L" ");
	HMODULE mod = NULL;
	const uintptr_t mainBase = reinterpret_cast<uintptr_t>(::GetModuleHandleW(NULL));
	if (::GetModuleHandleExW(
			GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
			reinterpret_cast<LPCWSTR>(addr), &mod) && mod != NULL)
	{
		wchar_t modPath[MAX_PATH] = { };
		if (::GetModuleFileNameW(mod, modPath, MAX_PATH) > 0)
		{
			const wchar_t* base = modPath;
			for (const wchar_t* p = modPath; *p; ++p)
			{
				if (*p == L'\\' || *p == L'/')
					base = p + 1;
			}
			WceCrtDiagAppend(line, _countof(line), &pos, base);
			WceCrtDiagAppend(line, _countof(line), &pos, L"+");
			WceCrtDiagAppendHex(line, _countof(line), &pos,
				addr - reinterpret_cast<uintptr_t>(mod));
		}
		else
		{
			WceCrtDiagAppendHex(line, _countof(line), &pos, addr);
		}
	}
	else
	{
		MEMORY_BASIC_INFORMATION mbi = { };
		if (::VirtualQuery(reinterpret_cast<LPCVOID>(addr), &mbi, sizeof(mbi)) &&
			mbi.AllocationBase != NULL &&
			reinterpret_cast<uintptr_t>(mbi.AllocationBase) == mainBase)
		{
			WceCrtDiagAppend(line, _countof(line), &pos, L"GUEST_EXE+");
			WceCrtDiagAppendHex(line, _countof(line), &pos, addr - mainBase);
		}
		else
		{
			WceCrtDiagAppendHex(line, _countof(line), &pos, addr);
		}
	}
	WceCrtDiagAppend(line, _countof(line), &pos, L"\n");
	::OutputDebugStringW(line);
}

static void WceCrtDumpStackCandidates(const void* stackStart)
{
	const NT_TIB* tib = reinterpret_cast<const NT_TIB*>(NtCurrentTeb());
	const uintptr_t low = reinterpret_cast<uintptr_t>(stackStart);
	const uintptr_t high = tib ? reinterpret_cast<uintptr_t>(tib->StackBase) : (low + 512u);
	const uintptr_t scanEnd = (low + 512u < high) ? (low + 512u) : high;
	const uintptr_t mainBase = reinterpret_cast<uintptr_t>(::GetModuleHandleW(NULL));
	unsigned int emitted = 0;
	for (uintptr_t sp = (low + 3u) & ~uintptr_t(3u); sp + 4u <= scanEnd && emitted < 24u; sp += 4u)
	{
		const uintptr_t val = *reinterpret_cast<const uintptr_t*>(sp);
		if (val < 0x00010000u || val >= 0x80000000u)
			continue;
		MEMORY_BASIC_INFORMATION mbi = { };
		if (!::VirtualQuery(reinterpret_cast<LPCVOID>(val), &mbi, sizeof(mbi)) ||
			mbi.State != MEM_COMMIT || (mbi.Protect & PAGE_GUARD) != 0)
			continue;
		const DWORD prot = mbi.Protect & 0xFFu;
		const bool exec = (prot == PAGE_EXECUTE || prot == PAGE_EXECUTE_READ ||
			prot == PAGE_EXECUTE_READWRITE || prot == PAGE_EXECUTE_WRITECOPY);
		if (!exec)
			continue;
		// Filter out raw data inside the main RWX hollowed image if not 4-byte aligned A32 code.
		if (reinterpret_cast<uintptr_t>(mbi.AllocationBase) == mainBase && (val & 3u) != 0)
			continue;
		WceCrtLogAddress(L"[WCE-CRT]   sp#", static_cast<unsigned int>(sp - low), val);
		++emitted;
	}
}

static void __cdecl WceCrtPurecallHandler()
{
	volatile uintptr_t anchor = 0;
	const DWORD savedLastError = ::GetLastError();
	::InterlockedExchange(&g_wceCrtPurecallActive, 1);
	::OutputDebugStringW(L"[WCE-CRT] _purecall() invoked!\n");
	WceCrtDumpStackCandidates(const_cast<const void*>(reinterpret_cast<const volatile void*>(&anchor)));
	::SetLastError(savedLastError);
}

/* Log the SIGABRT that abort()/std::terminate() raises, along with a compact
   backtrace so we can pinpoint which DLL/function called abort().
   Returning lets the UCRT continue into its default abort path. */
static void __cdecl WceCrtAbortSignalHandler(int signalNumber)
{
	(void)signalNumber;
	volatile uintptr_t anchor = 0;
	const DWORD savedLastError = ::GetLastError();
	::OutputDebugStringW(L"[WCE-CRT] SIGABRT raised\n");

	if (::InterlockedExchange(&g_wceCrtPurecallActive, 0) == 0)
	{
		PVOID frames[16] = { };
		USHORT count = ::CaptureStackBackTrace(0, 16, frames, NULL);
		for (USHORT i = 0; i < count; ++i)
			WceCrtLogAddress(L"[WCE-CRT]   #", static_cast<unsigned int>(i),
				reinterpret_cast<uintptr_t>(frames[i]));
		WceCrtDumpStackCandidates(const_cast<const void*>(reinterpret_cast<const volatile void*>(&anchor)));
	}
	::SetLastError(savedLastError);
}

static void __cdecl WceCrtInvalidParameterHandler(
	const wchar_t* expression,
	const wchar_t* functionName,
	const wchar_t* fileName,
	unsigned int lineNumber,
	uintptr_t reserved)
{
	(void)reserved;
	const DWORD savedLastError = ::GetLastError();
	const LONG occurrence = ::InterlockedIncrement(&g_wceCrtInvalidParamCount);

	if (occurrence <= 32)
	{
		wchar_t msg[512];
		size_t pos = 0;
		msg[0] = L'\0';
		WceCrtDiagAppend(msg, _countof(msg), &pos, L"[WCE-CRT] invalid_parameter expr='");
		WceCrtDiagAppend(msg, _countof(msg), &pos, expression);
		WceCrtDiagAppend(msg, _countof(msg), &pos, L"' func='");
		WceCrtDiagAppend(msg, _countof(msg), &pos, functionName);
		WceCrtDiagAppend(msg, _countof(msg), &pos, L"' file='");
		WceCrtDiagAppend(msg, _countof(msg), &pos, fileName);
		WceCrtDiagAppend(msg, _countof(msg), &pos, L"' line=");
		WceCrtDiagAppendUInt(msg, _countof(msg), &pos, lineNumber);
		WceCrtDiagAppend(msg, _countof(msg), &pos, L" - continuing with EINVAL\n");
		::OutputDebugStringW(msg);
	}
	else if (occurrence == 33)
	{
		::OutputDebugStringW(L"[WCE-CRT] invalid_parameter reports suppressed after 32 occurrences\n");
	}

	::SetLastError(savedLastError);
}

/* Set as soon as DllMain receives DLL_PROCESS_DETACH. Guest code may still
   call into COREDLL from static destructors after that point, so
   IsProcessDying needs a way to observe the teardown state. */
volatile LONG g_wceProcessDetaching = 0;

extern "C" BOOL WceclIsProcessDetaching(void)
{
	return ::InterlockedCompareExchange(&g_wceProcessDetaching, 0, 0) != 0 ? TRUE : FALSE;
}

#ifdef _M_IX86
typedef UINT(__cdecl* CE_ENTRYPOINT)(HINSTANCE, HINSTANCE, LPCWSTR, int);
static void WceclEntrypointWrapper();

#pragma pack(push, 1)

static struct
{
	BYTE Push;
	void* Address;
	BYTE Ret;
}
EntrypointHijackCode[] = { {0x68, (void*)WceclEntrypointWrapper, 0xC3} };
#pragma pack(pop)

static BYTE EntrypointRepairCode[sizeof(EntrypointHijackCode)];
CE_ENTRYPOINT Entrypoint;

static void WceclEntrypointWrapper()
{
	STARTUPINFOW startupInfo;
	LPCWSTR commandLine;
	BOOL bQuoted;
	UINT result;
	int nCmdShow;

	GetStartupInfoW(&startupInfo);
	commandLine = GetCommandLineW();

	/* FIXME: It seems WinCE programs do not want the image path to be included
	   in the commandLine passed to them. 
	   
	   For now, find the first argument and skip its length worth of bytes
	   from the command line. */
	bQuoted = FALSE;

	while (*commandLine)
	{
		if (*commandLine == '"')
		{
			bQuoted = !bQuoted;
		}
		if (bQuoted == FALSE)
		{
			if (iswspace(*commandLine))
			{
				while (iswspace(*commandLine)) commandLine++;
				break;
			}
		}
		commandLine++;
	}

	nCmdShow = 1;
	if (startupInfo.dwFlags & STARTF_USESHOWWINDOW)
	{
		switch (startupInfo.wShowWindow)
		{
		case SW_RESTORE:
			nCmdShow = WINCE_SW_RESTORE;
			break;
		case SW_MAXIMIZE:
			nCmdShow = WINCE_SW_MAXIMIZE;
			break;
		}
	}

	memcpy(Entrypoint, EntrypointRepairCode, sizeof(EntrypointRepairCode));
	FlushInstructionCache(GetCurrentProcess(), Entrypoint, sizeof(EntrypointRepairCode));
	result = Entrypoint(GetModuleHandleW(NULL), NULL, commandLine, nCmdShow);
	ExitProcess(result);
}

static BOOL WceclPatchEntrypoint()
{
	MODULEINFO moduleInfo;
	HMODULE hModule;
	PIMAGE_DOS_HEADER dosHeader;
	DWORD dwOld;
	MEMORY_BASIC_INFORMATION mbi;
	CE_ENTRYPOINT entrypoint;

	hModule = GetModuleHandleW(NULL);
	dosHeader = (PIMAGE_DOS_HEADER)hModule;

	if (GetModuleInformation(
		GetCurrentProcess(),
		hModule,
		&moduleInfo,
		sizeof(moduleInfo)) == FALSE)
	{
		return FALSE;
	}
	entrypoint = (CE_ENTRYPOINT)moduleInfo.EntryPoint;

	/* Unprotect the entrypoint, so it is possible to hijack it, and
	   to later repair it. */

	VirtualQuery(entrypoint, &mbi, sizeof(mbi));
	mbi.Protect &= ~(PAGE_READONLY | PAGE_EXECUTE_READ);
	mbi.Protect |= PAGE_EXECUTE_READWRITE;
	
	if (VirtualProtect(
			mbi.BaseAddress, 
			mbi.RegionSize,
			mbi.Protect,
			&dwOld) == FALSE)
	{
		return FALSE;
	}

	memcpy(EntrypointRepairCode, entrypoint, sizeof(EntrypointRepairCode));
	memcpy(entrypoint, EntrypointHijackCode, sizeof(EntrypointHijackCode));
	FlushInstructionCache(GetCurrentProcess(), entrypoint, sizeof(EntrypointHijackCode));

	Entrypoint = entrypoint;
	
	return TRUE;
}
#endif

BOOL __stdcall DllMain(HMODULE hModule,
	DWORD  ul_reason_for_call,
	LPVOID lpReserved
)
{
	(void)hModule;
	(void)lpReserved;
	switch (ul_reason_for_call)
	{
	case DLL_PROCESS_ATTACH:
	{
		/* Register before any other initialization so guest-triggered CRT
		   parameter errors return EINVAL instead of __fastfail(7). This is
		   a single UCRT global update: no LoadLibrary, no COM, no locks,
		   so it remains safe under the loader lock. */
		g_prevInvalidParamHandler = _set_invalid_parameter_handler(WceCrtInvalidParameterHandler);
		g_prevPurecallHandler = _set_purecall_handler(WceCrtPurecallHandler);
		g_prevTerminateHandler = std::set_terminate(WceCrtTerminateHandler);
		g_prevAbortHandler = signal(SIGABRT, WceCrtAbortSignalHandler);
		g_wceCrtHandlersInstalled = true;
#ifdef WCECL_ATTACH_DEBUGGER_PROMPT
		if (MessageBoxExW(
			NULL,
			L"Attach a debugger now?",
			L"Windows CE Compatibility Layer",
			MB_YESNO,
			MAKELANGID(LANG_ENGLISH, SUBLANG_ENGLISH_US)) == IDYES)
		{
			WCHAR VSJitDebugger[MAX_PATH], CmdLineBuf[256], SystemDirectory[MAX_PATH];
			PROCESS_INFORMATION Info = { };
			STARTUPINFO StartupInfo = { };

			GetSystemDirectoryW(SystemDirectory, MAX_PATH);
			_snwprintf_s(VSJitDebugger, _countof(VSJitDebugger), _TRUNCATE, L"%s\\vsjitdebugger.exe", SystemDirectory);
			_snwprintf_s(CmdLineBuf, _countof(CmdLineBuf), _TRUNCATE, L"%s -p %d", VSJitDebugger, GetCurrentProcessId());
			VSJitDebugger[_countof(VSJitDebugger) - 1] = L'\0';
			CmdLineBuf[_countof(CmdLineBuf) - 1] = L'\0';

			StartupInfo.wShowWindow = TRUE;

			// MessageBoxW(NULL, CmdLineBuf, VSJitDebugger, 0);

			Assert32(CreateProcess(
				VSJitDebugger,
				CmdLineBuf,
				NULL, NULL,
				FALSE, NORMAL_PRIORITY_CLASS,
				NULL, NULL, &StartupInfo, &Info) == FALSE);

			WaitForSingleObject(Info.hProcess, -1);

			CloseHandle(Info.hProcess);
			CloseHandle(Info.hThread);
		}
#endif
#ifdef _M_IX86
		WceclPatchEntrypoint();
#else
		/* FIXME: No patching code for architectures other than x86. */
#endif

		{
			const WceHostProfile& host = WceGetCurrentHostProfile();
			char hostMsg[256] = {};
			_snprintf_s(hostMsg, sizeof(hostMsg), _TRUNCATE,
				"[WCE-HOST] profile=%s os=%u.%u.%u sku=0x%X arch=%s pm=0x%04X nm=0x%04X wow64=%d quirks=0x%08X%s%s\n",
				host.name,
				(unsigned)host.osMajor, (unsigned)host.osMinor, (unsigned)host.osBuild,
				(unsigned)host.productInfo,
				WceProcessArchStateName(host.arch.state),
				(unsigned)host.arch.processMachine,
				(unsigned)host.arch.nativeMachine,
				host.arch.isWow64Known ? (host.arch.isWow64 ? 1 : 0) : -1,
				(unsigned)host.quirks,
				host.overridden ? " override_from=" : "",
				host.overridden ? WceHostPlatformName(host.detectedId) : "");
			OutputDebugStringA(hostMsg);
		}

		/* Keep Windows CE A32 (ARM) code running on ARMNT/Thumb-2 hosts.
		   The handler is first in the chain so SWP and KDataStruct faults
		   are emulated before any other VEH/SEH sees them. */
		g_wceA32VehHandle = AddVectoredExceptionHandler(1, WceA32VehHandler);
		if (g_wceA32VehHandle)
		{
			OutputDebugStringW(L"[WCE-VEH] Registered A32 VEH in COREDLL.dll\n");
		}
		else
		{
			OutputDebugStringW(L"[WCE-VEH] Failed to register A32 VEH in COREDLL.dll\n");
		}
		break;
	};
	case DLL_THREAD_ATTACH:
		break;
	case DLL_THREAD_DETACH:
		WceA32VehThreadDetach();
		break;
	case DLL_PROCESS_DETACH:
		::InterlockedExchange(&g_wceProcessDetaching, 1);
		WceCleanupDynOverlayDir();
		WceA32VehThreadDetach();
		if (g_wceA32VehHandle)
		{
			RemoveVectoredExceptionHandler(g_wceA32VehHandle);
			g_wceA32VehHandle = NULL;
			OutputDebugStringW(L"[WCE-VEH] Removed A32 VEH from COREDLL.dll\n");
		}
		if (g_wceCrtHandlersInstalled)
		{
			_set_invalid_parameter_handler(g_prevInvalidParamHandler);
			_set_purecall_handler(g_prevPurecallHandler);
			std::set_terminate(g_prevTerminateHandler);
			if (g_prevAbortHandler != SIG_ERR)
				signal(SIGABRT, g_prevAbortHandler);
			g_wceCrtHandlersInstalled = false;
		}
		break;
	}
	return TRUE;
}

