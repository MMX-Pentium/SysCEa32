// dllmain.cpp : Defines the entry point for the DLL application.
#include "stdafx.h"
#include "winuser_wcecl.h"
#include "a32_veh_wcecl.h"
#include "wce_path.h"
#include "wce_host_platform.h"

static PVOID g_wceA32VehHandle = NULL;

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
	switch (ul_reason_for_call)
	{
	case DLL_PROCESS_ATTACH:
	{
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
			swprintf_s(VSJitDebugger, MAX_PATH, L"%s\\vsjitdebugger.exe", SystemDirectory);
			swprintf_s(CmdLineBuf, 256, L"%s -p %d", VSJitDebugger, GetCurrentProcessId());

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
		break;
	}
	return TRUE;
}

