// excpt_wcecl.cpp : wce/excpt.h functions and security cookie helpers
#include "stdafx.h"
#include "a32_veh_wcecl.h"
#include <float.h>
#include <signal.h>

namespace {

// WinCE ARM dispatcher data, NOT the desktop ARMNT DISPATCHER_CONTEXT.
struct WceArmRuntimeFunction {
	DWORD BeginAddress;
	DWORD Flags;
};

struct WceArmDispatcherContext {
	DWORD ControlPc;
	const WceArmRuntimeFunction* FunctionEntry;
	DWORD EstablisherFrame;
	PCONTEXT ContextRecord;
};

struct WceScopeRecord {
	DWORD BeginAddress;
	DWORD EndAddress;
	DWORD HandlerAddress;
	DWORD JumpTarget;
};

static bool WceSehIsWritableRange(ULONG_PTR addr, SIZE_T size)
{
	// Writable protections below also imply readability; validate each region
	// once rather than walking the same range through the readable probe first.
	if (addr == 0 || size == 0 || size > ~ULONG_PTR(0) - addr)
		return false;
	const ULONG_PTR end = addr + size;
	while (addr < end)
	{
		MEMORY_BASIC_INFORMATION mbi;
		if (!VirtualQuery(reinterpret_cast<LPCVOID>(addr), &mbi, sizeof(mbi)))
			return false;
		const DWORD protection = mbi.Protect & 0xFFu;
		if (mbi.State != MEM_COMMIT || (mbi.Protect & PAGE_GUARD) != 0 ||
			(protection != PAGE_READWRITE && protection != PAGE_WRITECOPY &&
			 protection != PAGE_EXECUTE_READWRITE && protection != PAGE_EXECUTE_WRITECOPY))
			return false;
		const ULONG_PTR base = reinterpret_cast<ULONG_PTR>(mbi.BaseAddress);
		if (mbi.RegionSize > ~ULONG_PTR(0) - base || base + mbi.RegionSize <= addr)
			return false;
		addr = base + mbi.RegionSize;
	}
	return true;
}

static bool WceSehScopeActive(const WceScopeRecord& scope, DWORD pc)
{
	return pc >= scope.BeginAddress && pc < scope.EndAddress;
}

static bool WceSehReadableHandler(DWORD target)
{
	return WceSehIsReadableRange(target & ~1u, (target & 1u) ? 2u : 4u);
}

// Immutable _XcptActTab mapping. Actions come from the linked CRT's signal()
// table, rather than an unreachable private table: COREDLL currently exports
// neither signal nor raise. No desktop CRT DLL is discovered/loaded here.
struct WceXcptAction {
	DWORD code;
	int signalNumber;
	int fpeCode;
};

static const WceXcptAction g_wceXcptActTab[] = {
	{ 0xC0000005u, SIGSEGV, 0 },
	{ 0xC000001Du, SIGILL,  0 },
	{ 0xC0000096u, SIGILL,  0 },
	{ 0xC000008Du, SIGFPE,  0x82 }, // FPE_DENORMAL
	{ 0xC000008Eu, SIGFPE,  0x83 }, // FPE_ZERODIVIDE
	{ 0xC000008Fu, SIGFPE,  0x86 }, // FPE_INEXACT
	{ 0xC0000090u, SIGFPE,  0x81 }, // FPE_INVALID
	{ 0xC0000091u, SIGFPE,  0x84 }, // FPE_OVERFLOW
	{ 0xC0000092u, SIGFPE,  0x8A }, // FPE_STACKOVERFLOW
	{ 0xC0000093u, SIGFPE,  0x85 }, // FPE_UNDERFLOW
	{ 0xC0000094u, SIGFPE,  0x8B }, // FPE_INTDIV0 (WinCE)
	{ 0xC0000095u, SIGFPE,  0x8C }  // FPE_INTOVFLOW (WinCE)
};

} // namespace

// COREDLL @87 is __C_specific_handler on WinCE ARM. The direct A32 export
// veneer preserves the four arguments and the guest's establisher frame.
extern "C" EXCEPTION_DISPOSITION __cdecl _except_handler4_common_WCECL(
	PEXCEPTION_RECORD ExceptionRecord, PVOID EstablisherFrame,
	PCONTEXT ContextRecord, PVOID DispatcherContextRaw)
{
	if (!WceSehIsReadableRange(reinterpret_cast<ULONG_PTR>(ExceptionRecord), sizeof(*ExceptionRecord)) ||
		!WceSehIsReadableRange(reinterpret_cast<ULONG_PTR>(ContextRecord), sizeof(*ContextRecord)) ||
		!WceSehIsReadableRange(reinterpret_cast<ULONG_PTR>(DispatcherContextRaw), sizeof(WceArmDispatcherContext)))
		return ExceptionContinueSearch;
	WceArmDispatcherContext dc;
	memcpy(&dc, DispatcherContextRaw, sizeof(dc));
	if (!WceSehIsReadableRange(reinterpret_cast<ULONG_PTR>(dc.FunctionEntry), sizeof(WceArmRuntimeFunction)) ||
		!WceSehIsReadableRange(reinterpret_cast<ULONG_PTR>(dc.ContextRecord), sizeof(*dc.ContextRecord)))
		return ExceptionContinueSearch;
	WceArmRuntimeFunction function;
	memcpy(&function, dc.FunctionEntry, sizeof(function));
	const DWORD begin = function.BeginAddress & ~1u;
	if ((function.Flags & 0x80000000u) == 0 || begin < sizeof(DWORD) ||
		!WceSehIsReadableRange(begin - sizeof(DWORD), sizeof(DWORD)))
		return ExceptionContinueSearch;
	DWORD table;
	memcpy(&table, reinterpret_cast<const void*>(ULONG_PTR(begin - sizeof(DWORD))), sizeof(table));
	if (!WceSehIsReadableRange(table, sizeof(DWORD)))
		return ExceptionContinueSearch;
	DWORD count;
	memcpy(&count, reinterpret_cast<const void*>(ULONG_PTR(table)), sizeof(count));
	if (count == 0 || count > 64 ||
		!WceSehIsReadableRange(table, sizeof(DWORD) + count * sizeof(WceScopeRecord)))
		return ExceptionContinueSearch;
	// Snapshot metadata before calling guest filters, which may raise nested
	// exceptions or alter their module's scope records.
	WceScopeRecord scopes[64];
	memcpy(scopes, reinterpret_cast<const void*>(ULONG_PTR(table) + sizeof(DWORD)), count * sizeof(scopes[0]));
	const DWORD controlPc = dc.ControlPc & ~1u;
	const DWORD frameR11 = EstablisherFrame ? static_cast<DWORD>(reinterpret_cast<ULONG_PTR>(EstablisherFrame))
		: ContextRecord->R11;
	const bool unwinding = (ExceptionRecord->ExceptionFlags & (EXCEPTION_UNWINDING | EXCEPTION_EXIT_UNWIND)) != 0;
	for (DWORD i = 0; i < count; ++i)
	{
		const WceScopeRecord& s = scopes[i];
		if (!WceSehScopeActive(s, controlPc))
			continue;
		if (unwinding)
		{
			if (s.JumpTarget == 0 && WceSehReadableHandler(s.HandlerAddress))
				WceSehInvokeA32Finally(s.HandlerAddress, frameR11);
			continue;
		}
		if (s.JumpTarget == 0)
			continue;
		EXCEPTION_POINTERS ep = { ExceptionRecord, ContextRecord };
		int filterRes;
		if (s.HandlerAddress == 1u)
			filterRes = EXCEPTION_EXECUTE_HANDLER;
		else if (WceSehReadableHandler(s.HandlerAddress))
			filterRes = WceSehInvokeA32Filter(s.HandlerAddress, &ep, frameR11);
		else
			continue;
		if (filterRes < 0)
			return ExceptionContinueExecution;
		if (filterRes > 0)
		{
			if (!WceSehIsWritableRange(reinterpret_cast<ULONG_PTR>(ContextRecord), sizeof(*ContextRecord)))
				return ExceptionContinueSearch;
			for (DWORD j = 0; j < i; ++j)
			{
				const WceScopeRecord& fj = scopes[j];
				if (fj.JumpTarget == 0 && WceSehScopeActive(fj, controlPc) && WceSehReadableHandler(fj.HandlerAddress))
					WceSehInvokeA32Finally(fj.HandlerAddress, frameR11);
			}
			ContextRecord->Pc = s.JumpTarget & ~1u;
			ContextRecord->ContextFlags &= ~CONTEXT_UNWOUND_TO_CALL;
			ContextRecord->Cpsr = (ContextRecord->Cpsr & ~0x20u) | ((s.JumpTarget & 1u) ? 0x20u : 0u);
			return ExceptionContinueExecution;
		}
	}
	return ExceptionContinueSearch;
}

extern "C" int __cdecl _XcptFilter_WCECL(unsigned long xcptNum, PEXCEPTION_POINTERS pxcptPtrs)
{
	if (!WceSehIsReadableRange(reinterpret_cast<ULONG_PTR>(pxcptPtrs), sizeof(*pxcptPtrs)))
		return EXCEPTION_CONTINUE_SEARCH;
	EXCEPTION_POINTERS ep;
	memcpy(&ep, pxcptPtrs, sizeof(ep));
	if (!WceSehIsReadableRange(reinterpret_cast<ULONG_PTR>(ep.ExceptionRecord), sizeof(*ep.ExceptionRecord)) ||
		!WceSehIsReadableRange(reinterpret_cast<ULONG_PTR>(ep.ContextRecord), sizeof(*ep.ContextRecord)))
		return EXCEPTION_CONTINUE_SEARCH;
	const WceXcptAction* entry = NULL;
	for (unsigned i = 0; i < _countof(g_wceXcptActTab); ++i)
	{
		if (g_wceXcptActTab[i].code == xcptNum)
		{
			entry = &g_wceXcptActTab[i];
			break;
		}
	}
	if (!entry)
		return EXCEPTION_CONTINUE_SEARCH;
	// signal() atomically obtains and resets the active action using the CRT's
	// own synchronization/TLS (hardware signal actions are per-thread in MSVC).
	// One SIGFPE reset covers the entire FP group. Do not use SIG_GET: that
	// MinGW extension is not supported consistently by Microsoft CRTs.
	__p_sig_fn_t action = signal(entry->signalNumber, SIG_DFL);
	if (action == SIG_ERR || action == SIG_DFL)
		return EXCEPTION_CONTINUE_SEARCH;
	if (action == SIG_IGN)
	{
		signal(entry->signalNumber, SIG_IGN);
		if (entry->signalNumber == SIGFPE)
			_clearfp();
		return EXCEPTION_CONTINUE_EXECUTION;
	}
	if (reinterpret_cast<ULONG_PTR>(action) == 5u) // internal MSVC SIG_DIE
		return EXCEPTION_EXECUTE_HANDLER;
	if (!WceSehReadableHandler(static_cast<DWORD>(reinterpret_cast<ULONG_PTR>(action))))
		return EXCEPTION_CONTINUE_SEARCH;
	void** infoSlot = __pxcptinfoptrs();
	int* fpeSlot = entry->signalNumber == SIGFPE ? __fpecode() : NULL;
	if (!infoSlot || (entry->signalNumber == SIGFPE && !fpeSlot))
		return EXCEPTION_CONTINUE_SEARCH;
	struct WceCrtExceptionGuard {
		void** slot;
		void* previousInfo;
		int* fpeSlot;
		int previousFpeCode;
		~WceCrtExceptionGuard() {
			*slot = previousInfo;
			if (fpeSlot) *fpeSlot = previousFpeCode;
		}
	} guard = { infoSlot, *infoSlot, fpeSlot, fpeSlot ? *fpeSlot : 0 };
	*infoSlot = pxcptPtrs;
	if (entry->signalNumber == SIGFPE)
	{
		*fpeSlot = entry->fpeCode;
		_clearfp();
		typedef void (__cdecl *WceFpeHandler)(int, int);
		WceFpeHandler handler;
		static_assert(sizeof(handler) == sizeof(action), "signal handler pointer size");
		memcpy(&handler, &action, sizeof(handler));
		handler(SIGFPE, entry->fpeCode);
	}
	else
		action(entry->signalNumber);
	return EXCEPTION_CONTINUE_EXECUTION;
}

DWORD WINAPI __security_gen_cookie2()
{
	DWORD cookie = GetTickCount() ^ GetCurrentProcessId() ^ (GetCurrentThreadId() << 16) ^ 0xBB40E64Eu;
	return cookie ? cookie : 0xBB40E64Eu;
}

void WINAPI __report_gsfailure_WCECL()
{
	TerminateProcess(GetCurrentProcess(), 0xC0000409u);
}
