// a32_veh_wcecl.cpp : Windows CE A32 (ARM) exception emulation for COREDLL.dll
//
// Windows 11 on ARM (SysArm32) runs ARMNT/Thumb-2 user mode code, but Windows
// CE A32 binaries contain ARM (A32) instructions and may access the WinCE
// KDataStruct at 0xFFFFC800. Two classes of exceptions need to be handled by a
// VEH:
//
//   0xC000001D STATUS_ILLEGAL_INSTRUCTION : SWP / SWPB (removed on ARMv8)
//   0xC0000005 STATUS_ACCESS_VIOLATION    : KDataStruct loads/stores
//
// After emulating the instruction, the handler must return to A32 mode. The
// essential rule (verified in docs/03_a32_veh_emulation.md) is:
//
//   ctx->Pc   = (ctx->Pc & ~1u) + 4;   // bit 0 MUST be clear
//   ctx->Cpsr &= ~0x20u;               // T bit MUST be clear
//   return EXCEPTION_CONTINUE_EXECUTION;
//
// Thumb faults are only offered to WinCE SEH after native virtual unwinding
// reaches a verified WinCE frame; instruction emulation remains A32-only.

#include "stdafx.h"
#include "a32_veh_internal.h"

#include <stdarg.h>
#include <stddef.h>

#if defined(_M_ARM) || defined(__arm__)

using namespace WceA32Internal;

namespace WceA32Internal
{
__declspec(thread) LONG g_wceVehEmulDepth = 0;

static INIT_ONCE g_traceOnce = INIT_ONCE_STATIC_INIT;
static bool g_traceEnabled = false;

static BOOL CALLBACK WceInitTraceOnce(PINIT_ONCE, PVOID, PVOID*)
{
	const DWORD lastError = GetLastError();
	WCHAR value[16] = { };
	const DWORD length = GetEnvironmentVariableW(L"WCECL_VEH_TRACE", value, _countof(value));
	g_traceEnabled = length > 0 && length < _countof(value) &&
		(wcscmp(value, L"1") == 0 || _wcsicmp(value, L"true") == 0 ||
		 _wcsicmp(value, L"yes") == 0 || _wcsicmp(value, L"on") == 0);
	SetLastError(lastError);
	return TRUE;
}

static bool WceA32TraceEnabled()
{
	InitOnceExecuteOnce(&g_traceOnce, WceInitTraceOnce, NULL, NULL);
	return g_traceEnabled;
}

void WceA32Trace(const WCHAR* format, ...)
{
	if (!WceA32TraceEnabled())
		return;
	WCHAR buffer[320] = { };
	va_list args;

	va_start(args, format);
	_vsnwprintf_s(buffer, _countof(buffer), _TRUNCATE, format, args);
	va_end(args);
	buffer[_countof(buffer) - 1] = L'\0';

	OutputDebugStringW(buffer);
}

} // namespace WceA32Internal

static BOOL WceA32ConditionPassed(DWORD cpsr, DWORD condition)
{
	const BOOL n = (cpsr & (1u << 31)) != 0;
	const BOOL z = (cpsr & (1u << 30)) != 0;
	const BOOL c = (cpsr & (1u << 29)) != 0;
	const BOOL v = (cpsr & (1u << 28)) != 0;

	switch (condition & 0xFu)
	{
	case 0x0: return z;                     // EQ
	case 0x1: return !z;                    // NE
	case 0x2: return c;                     // CS / HS
	case 0x3: return !c;                    // CC / LO
	case 0x4: return n;                     // MI
	case 0x5: return !n;                    // PL
	case 0x6: return v;                     // VS
	case 0x7: return !v;                    // VC
	case 0x8: return c && !z;               // HI
	case 0x9: return !c || z;               // LS
	case 0xA: return n == v;                // GE
	case 0xB: return n != v;                // LT
	case 0xC: return !z && (n == v);        // GT
	case 0xD: return z || (n != v);         // LE
	case 0xE: return TRUE;                  // AL
	default:  return FALSE;                 // NV / unconditional space
	}
}

static DWORD WceA32GetReg(const CONTEXT* context, unsigned reg)
{
	switch (reg)
	{
	case 0:  return context->R0;
	case 1:  return context->R1;
	case 2:  return context->R2;
	case 3:  return context->R3;
	case 4:  return context->R4;
	case 5:  return context->R5;
	case 6:  return context->R6;
	case 7:  return context->R7;
	case 8:  return context->R8;
	case 9:  return context->R9;
	case 10: return context->R10;
	case 11: return context->R11;
	case 12: return context->R12;
	case 13: return context->Sp;
	case 14: return context->Lr;
	case 15: return (context->Pc & ~1u) + 8; // PC reads as instruction + 8
	default: return 0;
	}
}

bool WceSehIsReadableRange(ULONG_PTR addr, SIZE_T size)
{
	if (addr == 0 || size == 0 || size > ~ULONG_PTR(0) - addr)
		return false;
	const ULONG_PTR end = addr + size;
	while (addr < end)
	{
		MEMORY_BASIC_INFORMATION mbi;
		if (!VirtualQuery((LPCVOID)addr, &mbi, sizeof(mbi)) ||
			mbi.State != MEM_COMMIT || (mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD)) != 0)
			return false;
		const DWORD protection = mbi.Protect & 0xFFu;
		if (protection != PAGE_READONLY && protection != PAGE_READWRITE &&
			protection != PAGE_WRITECOPY && protection != PAGE_EXECUTE_READ &&
			protection != PAGE_EXECUTE_READWRITE && protection != PAGE_EXECUTE_WRITECOPY)
			return false;
		const ULONG_PTR base = reinterpret_cast<ULONG_PTR>(mbi.BaseAddress);
		if (mbi.RegionSize > ~ULONG_PTR(0) - base)
			return false;
		const ULONG_PTR next = base + mbi.RegionSize;
		if (next <= addr)
			return false;
		addr = next;
	}
	return true;
}

static bool WceIsWritableRange(ULONG_PTR addr, SIZE_T size)
{
	// No page cache: SWP/SWPB access memory directly without a fault-catching
	// SEH frame. A stale writable mapping could turn emulation into a crash.
	if (size == 0 || size > ~ULONG_PTR(0) - addr)
		return false;
	const ULONG_PTR end = addr + size;
	while (addr < end)
	{
		MEMORY_BASIC_INFORMATION mbi;
		if (!VirtualQuery((LPCVOID)addr, &mbi, sizeof(mbi)) ||
			mbi.State != MEM_COMMIT || (mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD)) != 0)
			return false;
		const DWORD baseProt = mbi.Protect & 0xFFu;
		const bool writable =
			baseProt == PAGE_READWRITE ||
			baseProt == PAGE_WRITECOPY ||
			baseProt == PAGE_EXECUTE_READWRITE ||
			baseProt == PAGE_EXECUTE_WRITECOPY;
		if (!writable)
			return false;
		const ULONG_PTR base = reinterpret_cast<ULONG_PTR>(mbi.BaseAddress);
		if (mbi.RegionSize > ~ULONG_PTR(0) - base)
			return false;
		const ULONG_PTR next = base + mbi.RegionSize;
		if (next <= addr)
			return false;
		addr = next;
	}
	return true;
}

static bool WceSafeReadA32Insn(DWORD pc, DWORD& outInsn)
{
	// Even the exact faulting PC is not pinned by the CPU's earlier fetch:
	// another thread may VirtualFree/VirtualProtect it before this data read,
	// and execute permission alone does not imply readable protection.
	// WceVehEmulGuard only prevents recursion; it does NOT catch access faults.
	// Retain fresh validation (still inherently TOCTOU), never cache mappings
	// or bypass it on the strength of the exception PC alone.
	if ((pc & 3u) != 0 || pc < 0x00010000u || !WceIsReadableRange(pc, sizeof(DWORD)))
		return false;
	memcpy(&outInsn, reinterpret_cast<const void*>(static_cast<ULONG_PTR>(pc)), sizeof(DWORD));
	return true;
}

static DWORD WceA32ApplyShift(DWORD value, unsigned type, unsigned amount)
{
	if (type == 0) // LSL
	{
		return amount ? (value << amount) : value;
	}
	if (type == 1) // LSR
	{
		return amount ? (value >> amount) : 0;
	}
	if (type == 2) // ASR
	{
		return amount ? (DWORD)((LONG)value >> amount) : ((value & 0x80000000u) ? 0xFFFFFFFFu : 0);
	}
	// ROR
	amount &= 31u;
	if (!amount)
	{
		return value;
	}
	return (value >> amount) | (value << (32 - amount));
}

static DWORD WceA32SkipInstruction(CONTEXT* context)
{
	const DWORD instructionAddress = context->Pc & ~1u;
	context->Pc = instructionAddress + 4;
	context->Cpsr &= ~0x20u;
	return instructionAddress;
}

// Probes and diagnostics must not change the interrupted caller's LastError,
// including when a recovery helper declines the exception.
struct WceVehLastErrorGuard {
	DWORD value;
	WceVehLastErrorGuard() : value(::GetLastError()) { }
	~WceVehLastErrorGuard() { ::SetLastError(value); }
};

static bool WceReturnToLr(CONTEXT* ctx)
{
	if ((ctx->Lr & ~1u) == 0 || (ctx->Lr & ~1u) == (ctx->Pc & ~1u))
		return false;
	if ((ctx->Lr & 1u) == 0 && (ctx->Lr & 2u) != 0)
		return false;
	// On Windows ARMNT, NtContinue derives CPSR.T from Pc bit 0: preserve
	// Lr bit 0 (0=A32, 1=Thumb) alongside CPSR.T.
	ctx->Pc = ctx->Lr;
	ctx->Cpsr = (ctx->Cpsr & ~0x20u) | ((ctx->Lr & 1u) ? 0x20u : 0u);
	return true;
}

static bool WceEmulateWin32Psl(CONTEXT* context, DWORD trap)
{
	WceVehLastErrorGuard lastError;
	// Constant-initialized Windows TLS: these are compatibility state, not
	// actual host privilege or address-space permission changes.
	static __declspec(thread) BOOL kMode = FALSE;
	static __declspec(thread) DWORD procPermissions = 0xFFFFFFFFu;
	const DWORD argument = context->R0;
	switch (trap)
	{
	case 0xF000FE50u: // SH_WIN32 #108: SetKMode
		if (!WceReturnToLr(context))
			return false;
		context->R0 = static_cast<DWORD>(kMode);
		kMode = argument != 0 ? TRUE : FALSE;
		return true;
	case 0xF000FEE0u: // SH_WIN32 #72: SetProcPermissions
		if (!WceReturnToLr(context))
			return false;
		context->R0 = procPermissions;
		procPermissions = argument;
		return true;
	case 0xF000FE98u: // SH_WIN32 #90: compatibility no-op
		if (!WceReturnToLr(context))
			return false;
		context->R0 = 0;
		{
			static LONG logged = 0;
			if (WceA32TraceEnabled() && ::InterlockedCompareExchange(&logged, 1, 0) == 0)
				WceA32Trace(L"[WCE-VEH] PSL SH_WIN32 #90 @0xF000FE98 -> 0\n");
		}
		return true;
	default:
		return false;
	}
}

static bool WceQueryStackAllocation(NT_TIB* tib, MEMORY_BASIC_INFORMATION& mbi)
{
	const ULONG_PTR stackBase = reinterpret_cast<ULONG_PTR>(tib->StackBase);
	const ULONG_PTR stackLimit = reinterpret_cast<ULONG_PTR>(tib->StackLimit);
	if (stackBase < 0x1000u || stackLimit == 0 || stackLimit >= stackBase)
		return false;
	if (!::VirtualQuery(reinterpret_cast<LPCVOID>(stackLimit), &mbi, sizeof(mbi)) &&
		!::VirtualQuery(reinterpret_cast<LPCVOID>(stackBase - 0x1000u), &mbi, sizeof(mbi)))
		return false;
	const ULONG_PTR allocBase = reinterpret_cast<ULONG_PTR>(mbi.AllocationBase);
	return allocBase != 0 && allocBase <= stackLimit && allocBase < stackBase;
}

static bool WceRecoverStackJump(ULONG_PTR faultAddr)
{
	WceVehLastErrorGuard lastError;
	NT_TIB* const tib = reinterpret_cast<NT_TIB*>(NtCurrentTeb());
	const ULONG_PTR stackBase = reinterpret_cast<ULONG_PTR>(tib->StackBase);
	const ULONG_PTR stackLimit = reinterpret_cast<ULONG_PTR>(tib->StackLimit);
	if (faultAddr == 0 || faultAddr >= stackLimit || stackLimit > stackBase)
		return false;
	MEMORY_BASIC_INFORMATION mbiStack = { };
	if (!WceQueryStackAllocation(tib, mbiStack))
		return false;
	const ULONG_PTR allocBase = reinterpret_cast<ULONG_PTR>(mbiStack.AllocationBase);
	const ULONG_PTR faultPage = faultAddr & ~static_cast<ULONG_PTR>(0xFFFu);
	// Subtraction avoids overflowing allocBase + one page. Never consume the
	// bottom reserved page, even when no room for a new guard remains.
	if (faultPage < allocBase || faultPage - allocBase < 0x1000u || faultPage >= stackLimit)
		return false;
	MEMORY_BASIC_INFORMATION mbiFault = { };
	if (!::VirtualQuery(reinterpret_cast<LPCVOID>(faultPage), &mbiFault, sizeof(mbiFault)) ||
		mbiFault.AllocationBase != mbiStack.AllocationBase || mbiFault.State != MEM_RESERVE)
		return false;
	const SIZE_T size = stackLimit - faultPage;
	if (!::VirtualAlloc(reinterpret_cast<LPVOID>(faultPage), size, MEM_COMMIT, PAGE_READWRITE))
		return false;
	// VirtualAlloc does not reset protection on already committed pages.
	// Explicitly clear any old guard inside the newly accessible interval.
	DWORD oldProtection = 0;
	if (!::VirtualProtect(reinterpret_cast<LPVOID>(faultPage), size, PAGE_READWRITE, &oldProtection))
		return false;
	BOOL guardInstalled = FALSE;
	if (faultPage - allocBase >= 0x2000u)
	{
		MEMORY_BASIC_INFORMATION mbiGuard = { };
		if (::VirtualQuery(reinterpret_cast<LPCVOID>(faultPage - 0x1000u), &mbiGuard, sizeof(mbiGuard)) &&
			mbiGuard.AllocationBase == mbiStack.AllocationBase &&
			mbiGuard.State == MEM_RESERVE)
		{
			guardInstalled = ::VirtualAlloc(reinterpret_cast<LPVOID>(faultPage - 0x1000u),
				0x1000u, MEM_COMMIT, PAGE_READWRITE | PAGE_GUARD) != NULL;
		}
	}
	tib->StackLimit = reinterpret_cast<PVOID>(faultPage);
	WceA32Trace(L"[WCE-VEH] stack jump commit 0x%08X..0x%08X guard=%u\n",
		(unsigned)faultPage, (unsigned)stackLimit, (unsigned)guardInstalled);
	return true;
}

static bool WceIsPlausibleA32Thunk(ULONG_PTR address)
{
	if (!WceIsReadableRange(address, sizeof(DWORD)))
		return false;
	DWORD insn = 0;
	memcpy(&insn, reinterpret_cast<const void*>(address), sizeof(insn));
	// Require an unconditional A32 (cond == AL == 0xE) entry instruction:
	// covers ATL/WTL thunks (ldr/mov/b/bl/bx/push/sub sp) and JIT stubs while
	// rejecting NULL, small ints, pointers, UTF-16/ASCII strings, and 0xF* poison.
	return ((insn >> 28) & 0xFu) == 0xEu;
}

static bool WceRecoverA32HeapExecute(CONTEXT* context, ULONG_PTR faultAddr)
{
	WceVehLastErrorGuard lastError;
	if ((context->Cpsr & 0x20u) != 0 || faultAddr != (context->Pc & ~1u) ||
		(faultAddr & 3u) != 0)
		return false;
	MEMORY_BASIC_INFORMATION mbiPage = { };
	if (!::VirtualQuery(reinterpret_cast<LPCVOID>(faultAddr), &mbiPage, sizeof(mbiPage)) ||
		mbiPage.State != MEM_COMMIT || mbiPage.Type != MEM_PRIVATE ||
		(mbiPage.Protect & PAGE_GUARD) != 0)
		return false;
	const DWORD pageProt = mbiPage.Protect & 0xFFu;
	// Accept PAGE_EXECUTE_READWRITE too so a second thread racing on the same
	// private heap page after Thread 1's VirtualProtect retries cleanly.
	if (pageProt != PAGE_READWRITE && pageProt != PAGE_EXECUTE_READWRITE)
		return false;
	NT_TIB* const tib = reinterpret_cast<NT_TIB*>(NtCurrentTeb());
	MEMORY_BASIC_INFORMATION mbiStack = { };
	// Fail closed if we cannot identify the current stack allocation.
	if (!WceQueryStackAllocation(tib, mbiStack))
		return false;
	const ULONG_PTR allocBase = reinterpret_cast<ULONG_PTR>(mbiStack.AllocationBase);
	const ULONG_PTR stackBase = reinterpret_cast<ULONG_PTR>(tib->StackBase);
	if ((faultAddr >= allocBase && faultAddr < stackBase) || !WceIsPlausibleA32Thunk(faultAddr))
		return false;
	const ULONG_PTR page = faultAddr & ~static_cast<ULONG_PTR>(0xFFFu);
	// Guard against infinite VEH retry if a non-NX execute fault occurs on an
	// already-RWX page: grant at most one consecutive already-RWX retry per PC
	// on this thread (sufficient for a concurrent thread winning VirtualProtect).
	static __declspec(thread) ULONG_PTR lastRwxRetryPc = 0;
	DWORD oldProtection = 0;
	if (pageProt == PAGE_READWRITE)
	{
		if (!::VirtualProtect(reinterpret_cast<LPVOID>(page), 0x1000u, PAGE_EXECUTE_READWRITE, &oldProtection))
			return false;
		lastRwxRetryPc = 0;
	}
	else
	{
		if (lastRwxRetryPc == faultAddr)
			return false;
		lastRwxRetryPc = faultAddr;
	}
	::FlushInstructionCache(::GetCurrentProcess(), reinterpret_cast<LPCVOID>(page), 0x1000u);
	// A thunk's trailing code/literals may straddle the next page within the
	// same allocation. Promotion there is optional and independently validated.
	if ((faultAddr & 0xFFFu) > 0x1000u - 24u && page <= ~ULONG_PTR(0) - 0x1000u)
	{
		const ULONG_PTR nextPage = page + 0x1000u;
		MEMORY_BASIC_INFORMATION mbiNext = { };
		if (!(nextPage >= allocBase && nextPage < stackBase) &&
			::VirtualQuery(reinterpret_cast<LPCVOID>(nextPage), &mbiNext, sizeof(mbiNext)) &&
			mbiNext.AllocationBase == mbiPage.AllocationBase &&
			mbiNext.State == MEM_COMMIT && mbiNext.Type == MEM_PRIVATE &&
			(mbiNext.Protect & PAGE_GUARD) == 0)
		{
			const DWORD nextProt = mbiNext.Protect & 0xFFu;
			if (nextProt == PAGE_EXECUTE_READWRITE ||
				(nextProt == PAGE_READWRITE &&
				 ::VirtualProtect(reinterpret_cast<LPVOID>(nextPage), 0x1000u, PAGE_EXECUTE_READWRITE, &oldProtection)))
				::FlushInstructionCache(::GetCurrentProcess(), reinterpret_cast<LPCVOID>(nextPage), 0x1000u);
		}
	}
	// On Windows ARMNT, exception CONTEXT.Pc arrives with bit 0 set even
	// when CPSR.T==0, and NtContinue derives CPSR.T from Pc bit 0. Clear
	// bit 0 explicitly so retry executes the heap thunk in A32 mode.
	context->Pc = static_cast<DWORD>(faultAddr);
	context->Cpsr &= ~0x20u;
	WceA32Trace(L"[WCE-VEH] A32 DEP heap promotion PC=0x%08X page=0x%08X alreadyRwx=%u\n",
		(unsigned)faultAddr, (unsigned)page, (unsigned)(pageProt == PAGE_EXECUTE_READWRITE));
	return true;
}

static bool WceA32EmulateSwp(CONTEXT* context, DWORD instruction, DWORD instructionAddress)
{
	const unsigned rn = (instruction >> 16) & 0xFu;
	const unsigned rd = (instruction >> 12) & 0xFu;
	const unsigned rm = instruction & 0xFu;
	// Architecturally UNPREDICTABLE when Rn, Rd, or Rm is PC (R15).
	if (rn == 15u || rd == 15u || rm == 15u)
	{
		WceA32Trace(L"[WCE-VEH] SWP rejected PC operand PC=0x%08X insn=0x%08X\n",
			(unsigned)instructionAddress, (unsigned)instruction);
		return false;
	}
	const bool isByte = (instruction & (1u << 22)) != 0;
	const DWORD address = WceA32GetReg(context, rn);
	const DWORD newValue = WceA32GetReg(context, rm);

	if (!isByte)
	{
		if ((address & 3u) != 0 || address < 0x00010000u ||
			!WceIsWritableRange(static_cast<ULONG_PTR>(address), sizeof(LONG)))
		{
			WceA32Trace(L"[WCE-VEH] SWP rejected invalid/unaligned/non-writable addr PC=0x%08X addr=0x%08X\n",
				(unsigned)instructionAddress, (unsigned)address);
			return false;
		}
		const LONG oldValue = InterlockedExchange((volatile LONG*)(ULONG_PTR)address, (LONG)newValue);
		WceA32SetReg(context, rd, (DWORD)oldValue);
		WceA32Trace(L"[WCE-VEH] SWP PC=0x%08X addr=0x%08X old=0x%08X new=0x%08X\n",
			(unsigned)instructionAddress, (unsigned)address,
			(unsigned)(DWORD)oldValue, (unsigned)newValue);
		return true;
	}

	// SWPB: atomically replace one byte inside the containing aligned word.
	const ULONG_PTR alignedAddress = (ULONG_PTR)address & ~(ULONG_PTR)3u;
	if (alignedAddress < 0x00010000u || !WceIsWritableRange(alignedAddress, sizeof(LONG)))
	{
		WceA32Trace(L"[WCE-VEH] SWPB rejected invalid/non-writable addr PC=0x%08X addr=0x%08X\n",
			(unsigned)instructionAddress, (unsigned)address);
		return false;
	}
	const unsigned shift = (unsigned)((address & 3u) * 8u);
	const DWORD mask = 0xFFu << shift;
	// The successful InterlockedCompareExchange still supplies SWPB's full
	// ordering. Its returned word also supplies the next retry's comparison,
	// avoiding a second full-barrier RMW just to read the current word.
	DWORD assumed = __atomic_load_n(reinterpret_cast<const DWORD*>(alignedAddress), __ATOMIC_RELAXED);
	DWORD oldWord;

	do
	{
		const DWORD desired = (assumed & ~mask) | ((newValue & 0xFFu) << shift);
		oldWord = (DWORD)InterlockedCompareExchange((volatile LONG*)alignedAddress,
			(LONG)desired, (LONG)assumed);
		if (oldWord == assumed)
			break;
		assumed = oldWord;
	} while (true);

	const DWORD oldByte = (assumed >> shift) & 0xFFu;
	WceA32SetReg(context, rd, oldByte);
	WceA32Trace(L"[WCE-VEH] SWPB PC=0x%08X addr=0x%08X old=0x%02X new=0x%02X\n",
		(unsigned)instructionAddress, (unsigned)address,
		(unsigned)oldByte, (unsigned)(newValue & 0xFFu));
	return true;
}

// --- Emulated KData page access helpers -------------------------------------
// Offsets 0x00 (lpvTls), 0x08 (current thread id) and 0x0C (current process
// id) hold per-thread values, not shared page content. Reads of any size
// overlay the caller's own values byte by byte, and writes to those bytes
// are dropped instead of being propagated into the shared page (issue #41).
static unsigned WceA32PopCount16(DWORD value)
{
	unsigned count = 0;
	while (value)
	{
		count += value & 1u;
		value >>= 1;
	}
	return count;
}

static bool WceA32EmulateKdataAccess(CONTEXT* context, DWORD instruction,
	DWORD instructionAddress, DWORD faultAddress, DWORD accessType)
{
	// Only data reads (0) and writes (1) are valid KData accesses; never emulate
	// instruction fetch faults (accessType == 8) directed at the KData range.
	if (accessType != 0u && accessType != 1u)
	{
		return false;
	}

	const DWORD kdataOffset = faultAddress - WCE_KDATA_BASE;
	if (kdataOffset >= WCE_KDATA_SIZE)
	{
		return false;
	}

	const unsigned rn = (instruction >> 16) & 0xFu;
	const unsigned rd = (instruction >> 12) & 0xFu;
	const bool preIndex = (instruction & (1u << 24)) != 0;
	const bool addOffset = (instruction & (1u << 23)) != 0;
	const bool writebackBit = (instruction & (1u << 21)) != 0;
	// Not const: in the extra load/store space, bit 20 does not by itself
	// decide load vs store for the doubleword forms (0xD with L=0 is LDRD,
	// 0xF with L=0 is STRD), so the switch below may reassign this.
	bool isLoad = (instruction & (1u << 20)) != 0;

	// SWP / SWPB against the emulated page (issue #22). The swap runs as a
	// read-modify-write through the KData helpers; guest code never touches
	// the real (unmapped) page, and the special offsets keep their
	// per-thread meaning for the read side.
	if ((instruction & 0x0FB00FF0u) == 0x01000090u)
	{
		const unsigned rm = instruction & 0xFu;
		const bool isByte = (instruction & (1u << 22)) != 0;
		const DWORD accessSize = isByte ? 1u : 4u;
		const DWORD address = WceA32GetReg(context, rn);
		const DWORD accessOffset = address - WCE_KDATA_BASE;
		if (rn == 15u || rd == 15u || rm == 15u ||
			(!isByte && (address & 3u) != 0) ||
			address < WCE_KDATA_BASE ||
			accessOffset + accessSize > WCE_KDATA_SIZE)
		{
			return false;
		}

		WceEnsureKdataInitialized();
		BYTE oldBytes[4] = { };
		WceKdataRead(accessOffset, accessSize, oldBytes);
		DWORD oldValue = 0;
		memcpy(&oldValue, oldBytes, accessSize);
		const DWORD newValue = WceA32GetReg(context, rm);
		WceKdataWrite(accessOffset, accessSize,
			reinterpret_cast<const BYTE*>(&newValue));
		WceA32SetReg(context, rd, oldValue);
		WceA32Trace(L"[WCE-VEH] KData %s PC=0x%08X addr=0x%08X old=0x%08X new=0x%08X\n",
			isByte ? L"SWPB" : L"SWP",
			(unsigned)instructionAddress, (unsigned)address,
			(unsigned)oldValue, (unsigned)newValue);
		return true;
	}

	// LDM / STM (issue #22).
	if ((instruction & 0x0E000000u) == 0x08000000u)
	{
		// The S bit (user-mode registers / SPSR restore) has no safe meaning
		// here, and a base of PC cannot be written back past the handler's
		// instruction skip. Leave both to the default exception path.
		if ((instruction & (1u << 22)) != 0 || rn == 15u ||
			(isLoad && accessType != 0u) || (!isLoad && accessType != 1u))
		{
			return false;
		}
		const DWORD regList = instruction & 0xFFFFu;
		const unsigned count = WceA32PopCount16(regList);
		if (count == 0 || (isLoad && (regList & 0x8000u) != 0))
		{
			// An empty list is architecturally a PC-only transfer with a
			// 0x40 base adjustment, and a loaded PC would be overwritten by
			// the handler's instruction skip. Neither is emulated.
			return false;
		}

		const DWORD base = WceA32GetReg(context, rn);
		DWORD startAddress;
		DWORD newBase;
		if (addOffset)
		{
			startAddress = preIndex ? (base + 4u) : base;
			newBase = base + 4u * count;
		}
		else
		{
			startAddress = preIndex ? (base - 4u * count) : (base - 4u * count + 4u);
			newBase = base - 4u * count;
		}
		const DWORD startOffset = startAddress - WCE_KDATA_BASE;
		if (startAddress < WCE_KDATA_BASE ||
			startOffset + 4u * count > WCE_KDATA_SIZE)
		{
			WceA32Trace(L"[WCE-VEH] KData block out-of-range PC=0x%08X fault=0x%08X base=0x%08X count=%u\n",
				(unsigned)instructionAddress, (unsigned)faultAddress,
				(unsigned)base, count);
			return false;
		}

		WceEnsureKdataInitialized();
		const bool rnInList = (regList & (1u << rn)) != 0;
		unsigned firstReg = 0;
		while ((regList & (1u << firstReg)) == 0)
		{
			firstReg++;
		}
		DWORD address = startAddress;
		for (unsigned reg = 0; reg < 16u; reg++)
		{
			if ((regList & (1u << reg)) == 0)
			{
				continue;
			}
			const DWORD accessOffset = address - WCE_KDATA_BASE;
			if (isLoad)
			{
				DWORD value = 0;
				WceKdataRead(accessOffset, 4, reinterpret_cast<BYTE*>(&value));
				WceA32SetReg(context, reg, value);
			}
			else
			{
				// With writeback, Rn stored from a non-first position takes
				// the written-back base (the original value is architecturally
				// unpredictable there); from the first position, and whenever
				// there is no writeback, it takes the original base, which
				// WceA32GetReg still returns because Rn is only written back
				// after the loop.
				const DWORD value = (writebackBit && reg == rn && rnInList && reg != firstReg)
					? newBase : WceA32GetReg(context, reg);
				WceKdataWrite(accessOffset, 4,
					reinterpret_cast<const BYTE*>(&value));
			}
			address += 4u;
		}
		if (writebackBit && !(isLoad && rnInList))
		{
			// For a load, a listed Rn keeps its loaded value.
			WceA32SetReg(context, rn, newBase);
		}
		WceA32Trace(L"[WCE-VEH] KData %s PC=0x%08X fault=0x%08X base=0x%08X count=%u\n",
			isLoad ? L"LDM" : L"STM",
			(unsigned)instructionAddress, (unsigned)faultAddress,
			(unsigned)base, count);
		return true;
	}

	const bool isSingleTransfer = (instruction & 0x0C000000u) == 0x04000000u;
	bool isExtraTransfer = false;
	bool isDouble = false;
	bool isSigned = false;
	DWORD accessSize = 4;
	const WCHAR* loadName = L"LDR";
	const WCHAR* storeName = L"STR";
	if (isSingleTransfer)
	{
		if ((instruction & (1u << 22)) != 0)
		{
			accessSize = 1;
			loadName = L"LDRB";
			storeName = L"STRB";
		}
	}
	else if ((instruction & 0x0E000000u) == 0u && (instruction & 0x80u) != 0)
	{
		// Extra load/store space (bits 27-25 == 000, bit 7 set), selected by
		// bits 7-4. SWP (1001) was handled above.
		switch ((instruction >> 4) & 0xFu)
		{
		case 0xB: // LDRH / STRH
			isExtraTransfer = true;
			accessSize = 2;
			loadName = L"LDRH";
			storeName = L"STRH";
			break;
		case 0xD: // L=1: LDRSB, L=0: LDRD
			if ((instruction & (1u << 20)) == 0)
			{
				// LDRD. Rd must be even and not R14 (Rd+1 would be the PC).
				// A writeback (post-indexed, or pre-indexed with W set) onto
				// a base that is also a destination register is unpredictable,
				// so leave it to the default exception path.
				if ((rd & 1u) != 0 || rd == 14u ||
					((!preIndex || writebackBit) && (rn == rd || rn == rd + 1u)))
				{
					return false;
				}
				isExtraTransfer = true;
				isDouble = true;
				isLoad = true;
				accessSize = 8;
				loadName = L"LDRD";
				break;
			}
			isExtraTransfer = true;
			isSigned = true;
			accessSize = 1;
			loadName = L"LDRSB";
			break;
		case 0xF: // L=1: LDRSH, L=0: STRD
			if ((instruction & (1u << 20)) == 0)
			{
				// STRD. Rd must be even.
				if ((rd & 1u) != 0)
				{
					return false;
				}
				isExtraTransfer = true;
				isDouble = true;
				isLoad = false;
				accessSize = 8;
				storeName = L"STRD";
				break;
			}
			isExtraTransfer = true;
			isSigned = true;
			accessSize = 2;
			loadName = L"LDRSH";
			break;
		default:
			break;
		}
	}

	if (!isSingleTransfer && !isExtraTransfer)
	{
		WceA32Trace(L"[WCE-VEH] KData unhandled PC=0x%08X fault=0x%08X insn=0x%08X\n",
			(unsigned)instructionAddress, (unsigned)faultAddress, (unsigned)instruction);
		return false;
	}

	if ((isLoad && accessType != 0u) || (!isLoad && accessType != 1u) || (isLoad && rd == 15u))
	{
		return false;
	}

	DWORD offset;
	if (isSingleTransfer)
	{
		if (instruction & (1u << 25))
		{
			const unsigned rm = instruction & 0xFu;
			unsigned shiftType = (instruction >> 5) & 0x3u;
			unsigned shiftAmount = (instruction >> 7) & 0x1Fu;
			if (instruction & (1u << 4))
			{
				shiftAmount = WceA32GetReg(context, (instruction >> 8) & 0xFu) & 0xFFu;
			}
			offset = WceA32ApplyShift(WceA32GetReg(context, rm), shiftType, shiftAmount);
		}
		else
		{
			offset = instruction & 0xFFFu;
		}
	}
	else
	{
		if (instruction & (1u << 22))
		{
			offset = ((instruction >> 4) & 0xF0u) | (instruction & 0xFu);
		}
		else
		{
			offset = WceA32GetReg(context, instruction & 0xFu);
		}
	}

	const DWORD base = WceA32GetReg(context, rn);
	const DWORD offsetAddress = addOffset ? (base + offset) : (base - offset);
	const DWORD accessAddress = preIndex ? offsetAddress : base;
	const DWORD accessOffset = accessAddress - WCE_KDATA_BASE;

	if (accessAddress < WCE_KDATA_BASE ||
		accessOffset + accessSize > WCE_KDATA_SIZE)
	{
		WceA32Trace(L"[WCE-VEH] KData out-of-range PC=0x%08X fault=0x%08X addr=0x%08X size=%u\n",
			(unsigned)instructionAddress, (unsigned)faultAddress,
			(unsigned)accessAddress, (unsigned)accessSize);
		return false;
	}

	WceEnsureKdataInitialized();

	if (isLoad)
	{
		const bool quietHotPath = accessSize == 4u &&
			(accessOffset == 0x00u || accessOffset == 0x08u || accessOffset == 0x0Cu);
		if (isDouble)
		{
			BYTE bytes[8] = { };
			WceKdataRead(accessOffset, 8, bytes);
			DWORD low = 0;
			DWORD high = 0;
			memcpy(&low, bytes, 4);
			memcpy(&high, bytes + 4, 4);
			WceA32SetReg(context, rd, low);
			WceA32SetReg(context, rd + 1u, high);
			WceA32Trace(L"[WCE-VEH] KData LDRD PC=0x%08X fault=0x%08X -> Rt=r%u val=0x%08X_%08X\n",
				(unsigned)instructionAddress, (unsigned)faultAddress,
				(unsigned)rd, (unsigned)high, (unsigned)low);
		}
		else
		{
			DWORD value = 0;
			WceKdataRead(accessOffset, accessSize, reinterpret_cast<BYTE*>(&value));
			if (isSigned)
			{
				value = (accessSize == 1u)
					? static_cast<DWORD>(static_cast<LONG>(static_cast<signed char>(value & 0xFFu)))
					: static_cast<DWORD>(static_cast<LONG>(static_cast<SHORT>(value & 0xFFFFu)));
			}
			WceA32SetReg(context, rd, value);

			static LONG g_kdataLogCount = 0;
			if (WceA32TraceEnabled() && (!quietHotPath ||
				(__atomic_load_n(&g_kdataLogCount, __ATOMIC_RELAXED) < 8 &&
				 ::InterlockedIncrement(&g_kdataLogCount) <= 8)))
			{
				WceA32Trace(L"[WCE-VEH] KData %s PC=0x%08X fault=0x%08X -> Rt=r%u val=0x%08X\n",
					loadName,
					(unsigned)instructionAddress, (unsigned)faultAddress,
					(unsigned)rd, (unsigned)value);
			}
		}
	}
	else
	{
		if (isDouble)
		{
			const DWORD low = WceA32GetReg(context, rd);
			const DWORD high = WceA32GetReg(context, rd + 1u);
			BYTE bytes[8] = { };
			memcpy(bytes, &low, 4);
			memcpy(bytes + 4, &high, 4);
			WceKdataWrite(accessOffset, 8, bytes);
			WceA32Trace(L"[WCE-VEH] KData STRD PC=0x%08X fault=0x%08X <- Rt=r%u val=0x%08X_%08X\n",
				(unsigned)instructionAddress, (unsigned)faultAddress,
				(unsigned)rd, (unsigned)high, (unsigned)low);
		}
		else
		{
			const DWORD value = WceA32GetReg(context, rd);
			WceKdataWrite(accessOffset, accessSize,
				reinterpret_cast<const BYTE*>(&value));
			WceA32Trace(L"[WCE-VEH] KData %s PC=0x%08X fault=0x%08X <- Rt=r%u val=0x%08X\n",
				storeName,
				(unsigned)instructionAddress, (unsigned)faultAddress,
				(unsigned)rd, (unsigned)value);
		}
	}

	if (!preIndex || writebackBit)
	{
		if (rn != 15)
		{
			WceA32SetReg(context, rn, offsetAddress);
		}
	}

	return true;
}

#endif // ARM

LONG CALLBACK WceA32VehHandler(PEXCEPTION_POINTERS exceptionInfo)
{
#if defined(_M_ARM) || defined(__arm__)
	if (!exceptionInfo || !exceptionInfo->ExceptionRecord || !exceptionInfo->ContextRecord)
	{
		return EXCEPTION_CONTINUE_SEARCH;
	}

	EXCEPTION_RECORD* const record = exceptionInfo->ExceptionRecord;
	CONTEXT* const context = exceptionInfo->ContextRecord;

	// If a secondary exception occurs inside our own instruction emulation
	// path, bail out immediately so the fault is never recursively masked.
	if (g_wceVehEmulDepth > 0)
	{
		return EXCEPTION_CONTINUE_SEARCH;
	}
	// VEH handler jumps resume with CONTINUE_EXECUTION, which the OS forbids
	// for non-continuable records. Leave those to native frame-based dispatch.
	if ((record->ExceptionFlags & EXCEPTION_NONCONTINUABLE) != 0)
		return EXCEPTION_CONTINUE_SEARCH;

	// Stack growth and direct PSL calls are independent of the interrupted
	// instruction's ISA. Keep the historical TerminateProcess path below intact.
	if (record->ExceptionCode == 0xC0000005u && record->NumberParameters >= 2)
	{
		WceVehEmulGuard emulGuard;
		const ULONG_PTR accessType = record->ExceptionInformation[0];
		const ULONG_PTR faultAddress = record->ExceptionInformation[1];
		const DWORD pc = context->Pc & ~1u;
		if ((accessType == 0u || accessType == 1u) && WceRecoverStackJump(faultAddress))
		{
			// Normalize Pc bit 0 to match CPSR.T before NtContinue retries the
			// faulting instruction (ARMNT delivers A32 faults with Pc bit 0=1).
			if ((context->Cpsr & 0x20u) == 0)
			{
				context->Pc &= ~1u;
				context->Cpsr &= ~0x20u;
			}
			else
			{
				context->Pc |= 1u;
			}
			return EXCEPTION_CONTINUE_EXECUTION;
		}
		if (accessType == 8u && faultAddress >= 0xF0000000u && faultAddress < 0xF0010000u &&
			pc == static_cast<DWORD>(faultAddress) &&
			WceEmulateWin32Psl(context, static_cast<DWORD>(faultAddress)))
			return EXCEPTION_CONTINUE_EXECUTION;
	}

	if ((context->Cpsr & 0x20u) != 0)
	{
		const DWORD lastError = GetLastError();
		if (record->ExceptionCode != 0x80000003u && record->ExceptionCode != 0x80000004u &&
			record->ExceptionCode != 0x40010006u && record->ExceptionCode != 0x4001000Au &&
			WceDispatchThumbToWinCeSeh(exceptionInfo))
			return EXCEPTION_CONTINUE_EXECUTION;
		SetLastError(lastError);
		return EXCEPTION_CONTINUE_SEARCH;
	}

	{
		WceVehEmulGuard emulGuard;

		if (record->ExceptionCode == 0xC000001Du) // STATUS_ILLEGAL_INSTRUCTION
		{
			const DWORD instructionAddress = context->Pc & ~1u;
			DWORD instruction = 0;
			if (WceSafeReadA32Insn(instructionAddress, instruction))
			{
				const DWORD cond = (instruction >> 28) & 0xFu;
				const bool isSwp = cond != 0xFu && (instruction & 0x0FB00FF0u) == 0x01000090u;
				const bool isMidr = cond != 0xFu && (instruction & 0x0FFF0FFFu) == 0x0E100F10u &&
					(((instruction >> 12) & 0xFu) != 15u);

				// ARMv4 conditional undefined opcodes are NOPs when false.
				// AL and the unconditional extension space must never be skipped.
				if (cond < 0xEu && !WceA32ConditionPassed(context->Cpsr, cond))
				{
					WceA32Trace(L"[WCE-VEH] cond-false code=0x%08X PC=0x%08X insn=0x%08X -> skip\n",
						(unsigned)record->ExceptionCode, (unsigned)instructionAddress, (unsigned)instruction);
					WceA32SkipInstruction(context);
					return EXCEPTION_CONTINUE_EXECUTION;
				}

				if (isSwp)
				{
					// A SWP aimed at the KData page must go through the KData
					// emulation: the page is unmapped, so the direct atomic
					// exchange would fault again inside the handler.
					const unsigned swpRn = (instruction >> 16) & 0xFu;
					if (swpRn != 15u)
					{
						const DWORD swpAddress = WceA32GetReg(context, swpRn);
						if (swpAddress >= WCE_KDATA_BASE &&
							swpAddress < WCE_KDATA_BASE + WCE_KDATA_SIZE)
						{
							if (WceA32EmulateKdataAccess(context, instruction, instructionAddress, swpAddress, 1u))
							{
								WceA32SkipInstruction(context);
								return EXCEPTION_CONTINUE_EXECUTION;
							}
						}
						else if (WceA32EmulateSwp(context, instruction, instructionAddress))
						{
							WceA32SkipInstruction(context);
							return EXCEPTION_CONTINUE_EXECUTION;
						}
					}
				}

				// MRC<cond> p15, 0, Rd, c0, c0, 0 (MIDR / Main ID Register)
				if (isMidr)
				{
					const DWORD rd = (instruction >> 12) & 0xFu;
					const DWORD midr = 0x41129200u; // ARM920T MIDR
					WceA32SetReg(context, rd, midr);
					WceA32Trace(L"[WCE-VEH] MRC p15 MIDR PC=0x%08X insn=0x%08X -> r%u=0x%08X\n",
						(unsigned)instructionAddress, (unsigned)instruction,
						(unsigned)rd, (unsigned)midr);
					WceA32SkipInstruction(context);
					return EXCEPTION_CONTINUE_EXECUTION;
				}
			}
		}

		if (record->ExceptionCode == 0xC0000005u && record->NumberParameters >= 2) // STATUS_ACCESS_VIOLATION
		{
			const DWORD accessType = (DWORD)record->ExceptionInformation[0];
			const DWORD faultAddress = (DWORD)record->ExceptionInformation[1];

			// WinCE ARM CRT exit() invokes TerminateProcess(GetCurrentProcess()=0x42, exitCode)
			// via the implicit PSL kernel trap address 0xF000F7F8 (apiSet=2 SH_CURPROC, method=2).
			if (accessType == 8u && faultAddress == 0xF000F7F8u)
			{
				WceA32Trace(L"[WCE-VEH] PSL TerminateProcess(hProc=0x%08X, exitCode=%u) @0xF000F7F8 LR=0x%08X\n",
					(unsigned)context->R0, (unsigned)context->R1, (unsigned)context->Lr);
				if (context->R0 == 0x42u)
				{
					ExitProcess(context->R1);
				}
				else
				{
					BOOL ok = TerminateProcess((HANDLE)(ULONG_PTR)context->R0, context->R1);
					context->R0 = ok ? 1u : 0u;
					context->Pc = context->Lr;
					if ((context->Lr & 1u) != 0)
						context->Cpsr |= 0x20u;
					else
						context->Cpsr &= ~0x20u;
					return EXCEPTION_CONTINUE_EXECUTION;
				}
			}

			if (accessType == 8u && WceRecoverA32HeapExecute(context, faultAddress))
				return EXCEPTION_CONTINUE_EXECUTION;

			if ((accessType == 0u || accessType == 1u) &&
				faultAddress >= WCE_KDATA_BASE && faultAddress < WCE_KDATA_BASE + WCE_KDATA_SIZE)
			{
				const DWORD instructionAddress = context->Pc & ~1u;
				DWORD instruction = 0;
				if (WceSafeReadA32Insn(instructionAddress, instruction))
				{
					if (!WceA32ConditionPassed(context->Cpsr, instruction >> 28))
					{
						WceA32Trace(L"[WCE-VEH] cond-false code=0x%08X PC=0x%08X insn=0x%08X -> skip\n",
							(unsigned)record->ExceptionCode, (unsigned)instructionAddress, (unsigned)instruction);
						WceA32SkipInstruction(context);
						return EXCEPTION_CONTINUE_EXECUTION;
					}

					if (WceA32EmulateKdataAccess(context, instruction, instructionAddress, faultAddress, accessType))
					{
						WceA32SkipInstruction(context);
						return EXCEPTION_CONTINUE_EXECUTION;
					}
				}
			}
		}
	}

	if (record->ExceptionCode != 0x80000003u && record->ExceptionCode != 0x80000004u &&
		record->ExceptionCode != 0x40010006u && record->ExceptionCode != 0x4001000Au)
	{
		if (WceDispatchWinCeSeh(exceptionInfo))
			return EXCEPTION_CONTINUE_EXECUTION;
	}
	if (record->ExceptionCode == 0xC000001Du && WceA32TraceEnabled())
	{
		const DWORD instructionAddress = context->Pc & ~1u;
		DWORD insn = 0;
		if (WceSafeReadA32Insn(instructionAddress, insn))
		{
			WceA32Trace(L"[WCE-VEH] illegal instruction not emulated PC=0x%08X insn=0x%08X cpsr=0x%08X\n",
				(unsigned)instructionAddress, (unsigned)insn, (unsigned)context->Cpsr);
		}
		else
		{
			WceA32Trace(L"[WCE-VEH] illegal instruction not emulated PC=0x%08X (unreadable/unaligned) cpsr=0x%08X\n",
				(unsigned)instructionAddress, (unsigned)context->Cpsr);
		}
	}
#else
	(void)exceptionInfo;
#endif

	return EXCEPTION_CONTINUE_SEARCH;
}
