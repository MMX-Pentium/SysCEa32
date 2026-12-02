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
// Thumb mode (CPSR.T == 1) is never touched by this handler.

#include "stdafx.h"
#include "a32_veh_wcecl.h"

#include <stdarg.h>
#include <stddef.h>

#if defined(_M_ARM) || defined(__arm__)

#define WCE_KDATA_BASE 0xFFFFC800u
#define WCE_KDATA_SIZE 0x800u
#define WCE_TLS_SLOTS  64u

struct WceThreadTlsNode {
	DWORD slots[WCE_TLS_SLOTS]; // MUST be at offset 0 so pointer to node == DWORD* array
	WceThreadTlsNode* prev;
	WceThreadTlsNode* next;
	DWORD sehDepth;
};
static_assert(offsetof(WceThreadTlsNode, slots) == 0, "WceThreadTlsNode::slots must be at offset 0");
static_assert(sizeof(DWORD) == sizeof(LPVOID), "ARM32 DWORD/LPVOID TLS slot size mismatch");

static BYTE g_kdataPage[WCE_KDATA_SIZE] = { };
static DWORD g_fallbackTlsArray[WCE_TLS_SLOTS] = { };
static DWORD g_hostTlsSlot = TLS_OUT_OF_INDEXES;
static ULONGLONG g_wceTlsBitmap = 0xFull; // slots 0..3 reserved for WinCE system/CRT
static WceThreadTlsNode* g_wceTlsHead = NULL;
static CRITICAL_SECTION g_wceTlsCs;
static INIT_ONCE g_kdataOnce = INIT_ONCE_STATIC_INIT;

static void WceA32Trace(const WCHAR* format, ...)
{
	WCHAR buffer[320] = { };
	va_list args;

	va_start(args, format);
	vswprintf_s(buffer, _countof(buffer), format, args);
	va_end(args);

	OutputDebugStringW(buffer);
}

static BOOL CALLBACK WceInitKdataOnce(PINIT_ONCE initOnce, PVOID parameter, PVOID* context)
{
	(void)initOnce;
	(void)parameter;
	(void)context;

	InitializeCriticalSection(&g_wceTlsCs);
	g_hostTlsSlot = TlsAlloc();

	// offset 0x00: fallback lpvTls (live reads of offset 0x00 return per-thread TLS pointer)
	const DWORD tlsPointer = (DWORD)(ULONG_PTR)g_fallbackTlsArray;
	memcpy(g_kdataPage + 0x00, &tlsPointer, sizeof(tlsPointer));

	// offset 0x04: recognizable marker ("WCE\0" little endian)
	const DWORD marker = 0x57434500u;
	memcpy(g_kdataPage + 0x04, &marker, sizeof(marker));

	return TRUE;
}

static void WceEnsureKdataInitialized()
{
	InitOnceExecuteOnce(&g_kdataOnce, WceInitKdataOnce, NULL, NULL);
}

static WceThreadTlsNode* WceGetThreadTlsNode()
{
	WceEnsureKdataInitialized();
	if (g_hostTlsSlot == TLS_OUT_OF_INDEXES)
		return NULL;

	DWORD lastErr = GetLastError();
	WceThreadTlsNode* node = static_cast<WceThreadTlsNode*>(TlsGetValue(g_hostTlsSlot));
	if (!node)
	{
		node = static_cast<WceThreadTlsNode*>(
			::HeapAlloc(::GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(WceThreadTlsNode)));
		if (node)
		{
			if (TlsSetValue(g_hostTlsSlot, node))
			{
				EnterCriticalSection(&g_wceTlsCs);
				node->prev = NULL;
				node->next = g_wceTlsHead;
				if (g_wceTlsHead)
					g_wceTlsHead->prev = node;
				g_wceTlsHead = node;
				LeaveCriticalSection(&g_wceTlsCs);
			}
			else
			{
				::HeapFree(::GetProcessHeap(), 0, node);
				node = NULL;
			}
		}
	}
	SetLastError(lastErr);
	return node;
}

DWORD* WceGetThreadTlsArray()
{
	WceThreadTlsNode* node = WceGetThreadTlsNode();
	return node ? node->slots : g_fallbackTlsArray;
}

DWORD WceTlsAlloc()
{
	WceEnsureKdataInitialized();
	EnterCriticalSection(&g_wceTlsCs);
	DWORD found = TLS_OUT_OF_INDEXES;
	ULONGLONG freeBits = (~g_wceTlsBitmap) & ~0xFull;
	if (freeBits != 0)
	{
		found = static_cast<DWORD>(__builtin_ctzll(freeBits));
		g_wceTlsBitmap |= (1ULL << found);
		for (WceThreadTlsNode* node = g_wceTlsHead; node != NULL; node = node->next)
		{
			node->slots[found] = 0;
		}
		g_fallbackTlsArray[found] = 0;
	}
	LeaveCriticalSection(&g_wceTlsCs);
	return found;
}

BOOL WceTlsFree(DWORD dwTlsIndex)
{
	WceEnsureKdataInitialized();
	if (dwTlsIndex < 4 || dwTlsIndex >= WCE_TLS_SLOTS)
	{
		SetLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	EnterCriticalSection(&g_wceTlsCs);
	BOOL wasSet = (g_wceTlsBitmap & (1ULL << dwTlsIndex)) != 0;
	if (wasSet)
	{
		for (WceThreadTlsNode* node = g_wceTlsHead; node != NULL; node = node->next)
		{
			node->slots[dwTlsIndex] = 0;
		}
		g_fallbackTlsArray[dwTlsIndex] = 0;
		g_wceTlsBitmap &= ~(1ULL << dwTlsIndex);
	}
	LeaveCriticalSection(&g_wceTlsCs);
	if (!wasSet)
	{
		SetLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	return TRUE;
}

LPVOID WceTlsGetValue(DWORD dwTlsIndex)
{
	if (dwTlsIndex < WCE_TLS_SLOTS)
	{
		DWORD* arr = WceGetThreadTlsArray();
		SetLastError(ERROR_SUCCESS);
		return reinterpret_cast<LPVOID>(static_cast<ULONG_PTR>(arr[dwTlsIndex]));
	}
	return ::TlsGetValue(dwTlsIndex);
}

BOOL WceTlsSetValue(DWORD dwTlsIndex, LPVOID lpvTlsValue)
{
	if (dwTlsIndex < WCE_TLS_SLOTS)
	{
		DWORD* arr = WceGetThreadTlsArray();
		arr[dwTlsIndex] = static_cast<DWORD>(reinterpret_cast<ULONG_PTR>(lpvTlsValue));
		return TRUE;
	}
	return ::TlsSetValue(dwTlsIndex, lpvTlsValue);
}

void WceA32VehThreadDetach()
{
	if (g_hostTlsSlot == TLS_OUT_OF_INDEXES)
		return;
	WceThreadTlsNode* node = static_cast<WceThreadTlsNode*>(TlsGetValue(g_hostTlsSlot));
	if (node && reinterpret_cast<DWORD*>(node) != g_fallbackTlsArray)
	{
		EnterCriticalSection(&g_wceTlsCs);
		if (node->prev)
			node->prev->next = node->next;
		else if (g_wceTlsHead == node)
			g_wceTlsHead = node->next;
		if (node->next)
			node->next->prev = node->prev;
		node->prev = NULL;
		node->next = NULL;
		LeaveCriticalSection(&g_wceTlsCs);

		TlsSetValue(g_hostTlsSlot, NULL);
		::HeapFree(::GetProcessHeap(), 0, node);
	}
}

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

static void WceA32SetReg(CONTEXT* context, unsigned reg, DWORD value)
{
	switch (reg)
	{
	case 0:  context->R0 = value; break;
	case 1:  context->R1 = value; break;
	case 2:  context->R2 = value; break;
	case 3:  context->R3 = value; break;
	case 4:  context->R4 = value; break;
	case 5:  context->R5 = value; break;
	case 6:  context->R6 = value; break;
	case 7:  context->R7 = value; break;
	case 8:  context->R8 = value; break;
	case 9:  context->R9 = value; break;
	case 10: context->R10 = value; break;
	case 11: context->R11 = value; break;
	case 12: context->R12 = value; break;
	case 13: context->Sp = value; break;
	case 14: context->Lr = value; break;
	case 15: context->Pc = value; break;
	default: break;
	}
}

__attribute__((section(".text"), aligned(4)))
static const DWORD g_wceCallA32SehFilterCode[8] = {
	0xE92D4830u, // push {r4, r5, r11, lr}
	0xE1A04000u, // mov  r4, r0
	0xE1A00001u, // mov  r0, r1
	0xE1A0B002u, // mov  r11, r2
	0xE1A01002u, // mov  r1, r2
	0xE12FFF34u, // blx  r4
	0xE8BD4830u, // pop  {r4, r5, r11, lr}
	0xE12FFF1Eu  // bx   lr
};

static int WceCallA32SehFilter(DWORD target, PEXCEPTION_POINTERS excPtrs, DWORD frameR11)
{
	typedef int (*WceA32SehFilterBridgeFn)(DWORD, PEXCEPTION_POINTERS, DWORD);
	const ULONG_PTR volatile rawAddr = reinterpret_cast<ULONG_PTR>(g_wceCallA32SehFilterCode);
	WceA32SehFilterBridgeFn bridge = reinterpret_cast<WceA32SehFilterBridgeFn>(rawAddr & ~ULONG_PTR(1));
	return bridge(target, excPtrs, frameR11);
}

static bool WceIsReadableRange(ULONG_PTR addr, SIZE_T size)
{
	if (size > ~ULONG_PTR(0) - addr)
		return false;
	const ULONG_PTR end = addr + size;
	while (addr < end)
	{
		MEMORY_BASIC_INFORMATION mbi;
		if (!VirtualQuery((LPCVOID)addr, &mbi, sizeof(mbi)) ||
			mbi.State != MEM_COMMIT || (mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD)) != 0)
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

struct WcePdataRuntimeEntry {
	DWORD beginAddress;
	DWORD flags;
};

struct WceScopeRecord {
	DWORD beginAddr;
	DWORD endAddr;
	DWORD handlerAddr;
	DWORD jumpTarget;
};

static bool WceFindWinCeModulePdata(DWORD pc, ULONG_PTR& outModBase, ULONG_PTR& outModEnd,
	const WcePdataRuntimeEntry*& outEntries, DWORD& outCount)
{
	HMODULE module = NULL;
	if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
		GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, (LPCWSTR)(ULONG_PTR)pc, &module))
	{
		MEMORY_BASIC_INFORMATION mbi;
		if (!VirtualQuery((LPCVOID)(ULONG_PTR)pc, &mbi, sizeof(mbi)))
			return false;
		module = (HMODULE)mbi.AllocationBase;
	}
	const ULONG_PTR modBase = reinterpret_cast<ULONG_PTR>(module);
	if (!WceIsReadableRange(modBase, sizeof(IMAGE_DOS_HEADER)))
		return false;
	const IMAGE_DOS_HEADER* dos = (const IMAGE_DOS_HEADER*)modBase;
	if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew < 0 ||
		(ULONG_PTR)dos->e_lfanew > ~ULONG_PTR(0) - modBase)
		return false;
	const ULONG_PTR ntAddr = modBase + dos->e_lfanew;
	if (!WceIsReadableRange(ntAddr, sizeof(IMAGE_NT_HEADERS32)))
		return false;
	const IMAGE_NT_HEADERS32* nt = (const IMAGE_NT_HEADERS32*)ntAddr;
	if (nt->Signature != IMAGE_NT_SIGNATURE || nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR32_MAGIC ||
		nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].VirtualAddress != 0 ||
		nt->OptionalHeader.SizeOfImage > ~ULONG_PTR(0) - modBase)
		return false;
	const ULONG_PTR modEnd = modBase + nt->OptionalHeader.SizeOfImage;
	const IMAGE_SECTION_HEADER* sections = IMAGE_FIRST_SECTION(nt);
	if (!WceIsReadableRange((ULONG_PTR)sections, nt->FileHeader.NumberOfSections * sizeof(IMAGE_SECTION_HEADER)))
		return false;
	for (unsigned i = 0; i < nt->FileHeader.NumberOfSections; ++i)
	{
		const IMAGE_SECTION_HEADER& sec = sections[i];
		if (memcmp(sec.Name, ".pdata", 6) != 0 || sec.Name[6] != '\0')
			continue;
		const DWORD span = sec.Misc.VirtualSize ? sec.Misc.VirtualSize : sec.SizeOfRawData;
		if (span < sizeof(WcePdataRuntimeEntry) || sec.VirtualAddress > ~ULONG_PTR(0) - modBase ||
			!WceIsReadableRange(modBase + sec.VirtualAddress, span))
			return false;
		const WcePdataRuntimeEntry* entries = (const WcePdataRuntimeEntry*)(modBase + sec.VirtualAddress);
		const DWORD begin = entries[0].beginAddress & ~1u;
		if (begin < modBase || begin >= modEnd)
			return false;
		outModBase = modBase;
		outModEnd = modEnd;
		outEntries = entries;
		outCount = span / 8u;
		return true;
	}
	return false;
}

static const WcePdataRuntimeEntry* WceLookupPdataEntry(const WcePdataRuntimeEntry* entries,
	DWORD count, DWORD pc)
{
	DWORD low = 0;
	DWORD high = count;
	while (low < high)
	{
		const DWORD mid = low + (high - low) / 2u;
		const WcePdataRuntimeEntry& e = entries[mid];
		const DWORD begin = e.beginAddress & ~1u;
		const DWORD funcLen = (e.flags >> 8) & 0x3FFFFFu;
		const bool isArm32 = (e.flags & 0x40000000u) != 0;
		const DWORD end = begin + funcLen * (isArm32 ? 4u : 2u);
		if (pc < begin)
			high = mid;
		else if (pc >= end)
			low = mid + 1u;
		else
			return &e;
	}
	return NULL;
}

static bool WceUnwindOneArmFrame(CONTEXT& cur, DWORD pc,
	const WcePdataRuntimeEntry& entry, bool& lrRestored)
{
	lrRestored = false;
	const DWORD prolog = entry.flags & 0xFFu;
	if ((entry.flags & 0x40000000u) == 0 || prolog == 0)
		return false;
	const DWORD begin = entry.beginAddress & ~1u;
	const DWORD execProlog = (pc >= begin && pc < begin + prolog * 4u) ? ((pc - begin) / 4u) : prolog;
	for (DWORD k = execProlog; k > 0; --k)
	{
		const DWORD idx = k - 1u;
		const DWORD addr = begin + idx * 4u;
		if (!WceIsReadableRange(addr, 4))
			return false;
		const DWORD w = *(const DWORD*)(ULONG_PTR)addr;
		if ((w & 0xFFFFF000u) == 0xE24DD000u)
		{
			const DWORD imm8 = w & 0xFFu;
			const DWORD rot = ((w >> 8) & 0xFu) * 2u;
			const DWORD val = rot ? ((imm8 >> rot) | (imm8 << (32 - rot))) : imm8;
			cur.Sp += val;
		}
		else if (w == 0xE04DD00Cu)
		{
			bool found = false;
			for (int j = (int)idx - 1; j >= 0; --j)
			{
				const DWORD prevAddr = begin + (DWORD)j * 4u;
				if (!WceIsReadableRange(prevAddr, 4))
					return false;
				const DWORD prev = *(const DWORD*)(ULONG_PTR)prevAddr;
				if ((prev & 0xFFFFF000u) == 0xE59FC000u)
				{
					const DWORD litAddr = prevAddr + 8u + (prev & 0xFFFu);
					if (!WceIsReadableRange(litAddr, 4))
						return false;
					cur.Sp += *(const DWORD*)(ULONG_PTR)litAddr;
					found = true;
					break;
				}
			}
			if (!found)
				return false;
		}
		else if ((w & 0xFFFF0000u) == 0xE92D0000u)
		{
			if ((cur.Sp & 3u) != 0)
				return false;
			for (unsigned r = 0; r < 16; ++r)
			{
				if ((w & (1u << r)) == 0)
					continue;
				if (!WceIsReadableRange(cur.Sp, 4))
					return false;
				const DWORD val = *(const DWORD*)(ULONG_PTR)cur.Sp;
				if (r != 13 && r != 15)
					WceA32SetReg(&cur, r, val);
				if (r == 14)
					lrRestored = true;
				cur.Sp += 4;
			}
		}
		else if ((w & 0xFFFF0000u) == 0xE52D0000u)
		{
			if ((cur.Sp & 3u) != 0 || !WceIsReadableRange(cur.Sp, 4))
				return false;
			const DWORD val = *(const DWORD*)(ULONG_PTR)cur.Sp;
			const DWORD rn = (w >> 12) & 0xFu;
			if (rn != 13 && rn != 15)
				WceA32SetReg(&cur, rn, val);
			if (rn == 14)
				lrRestored = true;
			cur.Sp += w & 0xFFFu;
		}
		// Frame-pointer setup, literal loads and other prologue instructions need no action.
	}
	return true;
}

static bool WceDispatchWinCeSeh(PEXCEPTION_POINTERS exceptionInfo)
{
	WceThreadTlsNode* node = WceGetThreadTlsNode();
	if (node && node->sehDepth >= 4)
		return false;
	if (node)
		++node->sehDepth;
	struct WceSehDepthGuard {
		WceThreadTlsNode* node;
		~WceSehDepthGuard() { if (node) --node->sehDepth; }
	} guard = { node };
	struct WceSehFrameRecord {
		CONTEXT ctx;
		DWORD pc;
		DWORD scopeTable;
		DWORD scopeCount;
		ULONG_PTR modBase;
		ULONG_PTR modEnd;
	} frames[16];
	CONTEXT cur = *exceptionInfo->ContextRecord;
	DWORD pc = cur.Pc & ~1u;
	for (unsigned depth = 0; depth < 16; ++depth)
	{
		ULONG_PTR modBase, modEnd;
		const WcePdataRuntimeEntry* entries;
		DWORD count;
		if (!WceFindWinCeModulePdata(pc, modBase, modEnd, entries, count))
			break;
		frames[depth].ctx = cur;
		frames[depth].pc = pc;
		frames[depth].scopeTable = 0;
		frames[depth].scopeCount = 0;
		frames[depth].modBase = modBase;
		frames[depth].modEnd = modEnd;
		const WcePdataRuntimeEntry* entry = WceLookupPdataEntry(entries, count, pc);
		if (entry && (entry->flags & 0x80000000u) != 0)
		{
			const DWORD begin = entry->beginAddress & ~1u;
			if (begin >= modBase + 8 && WceIsReadableRange(begin - 8u, 8))
			{
				const DWORD scopeTable = *(const DWORD*)(ULONG_PTR)(begin - 4u);
				if (scopeTable >= modBase && scopeTable < modEnd && WceIsReadableRange(scopeTable, 4))
				{
					const DWORD scopeCount = *(const DWORD*)(ULONG_PTR)scopeTable;
					if (scopeCount > 0 && scopeCount <= 64 &&
						WceIsReadableRange(scopeTable + 4u, scopeCount * sizeof(WceScopeRecord)))
					{
						frames[depth].scopeTable = scopeTable;
						frames[depth].scopeCount = scopeCount;
						const WceScopeRecord* scopes = (const WceScopeRecord*)(ULONG_PTR)(scopeTable + 4u);
						for (DWORD i = 0; i < scopeCount; ++i)
						{
							const WceScopeRecord& s = scopes[i];
							if (s.jumpTarget == 0 || !(pc >= s.beginAddr && pc < s.endAddr))
								continue;
							int filterRes;
							if (s.handlerAddr == 1u)
								filterRes = 1;
							else if (s.handlerAddr >= modBase && s.handlerAddr < modEnd)
								filterRes = WceCallA32SehFilter(s.handlerAddr, exceptionInfo, cur.R11);
							else
								continue;
							if (filterRes < 0)
								return true;
							if (filterRes > 0)
							{
								if (s.jumpTarget < modBase || s.jumpTarget >= modEnd)
									continue;
								for (unsigned f = 0; f <= depth; ++f)
								{
									if (frames[f].scopeCount == 0)
										continue;
									const WceScopeRecord* unwindScopes = (const WceScopeRecord*)(ULONG_PTR)(frames[f].scopeTable + 4u);
									const DWORD limit = f == depth ? i : frames[f].scopeCount;
									for (DWORD j = 0; j < limit; ++j)
									{
										const WceScopeRecord& fj = unwindScopes[j];
										if (fj.jumpTarget == 0 && frames[f].pc >= fj.beginAddr &&
											frames[f].pc < fj.endAddr && fj.handlerAddr >= frames[f].modBase &&
											fj.handlerAddr < frames[f].modEnd)
											WceCallA32SehFilter(fj.handlerAddr, (PEXCEPTION_POINTERS)(ULONG_PTR)1, frames[f].ctx.R11);
									}
								}
								*exceptionInfo->ContextRecord = cur;
								exceptionInfo->ContextRecord->Pc = s.jumpTarget & ~1u;
								if (s.jumpTarget & 1u)
									exceptionInfo->ContextRecord->Cpsr |= 0x20u;
								else
									exceptionInfo->ContextRecord->Cpsr &= ~0x20u;
								WceA32Trace(L"[WCE-VEH] WinCE SEH caught code=0x%08X faultPC=0x%08X -> jump=0x%08X (depth=%u)\n",
									(unsigned)exceptionInfo->ExceptionRecord->ExceptionCode, (unsigned)frames[0].pc,
									(unsigned)s.jumpTarget, depth);
								return true;
							}
						}
					}
				}
			}
		}
		if (!entry || (entry->flags & 0xFFu) == 0)
		{
			if (depth != 0)
				break;
		}
		else if ((entry->flags & 0x40000000u) != 0)
		{
			bool lrRestored = false;
			if (!WceUnwindOneArmFrame(cur, pc, *entry, lrRestored))
				break;
			if (!lrRestored && depth > 0)
				break;
		}
		else
			break;
		const DWORD prevPc = pc;
		const DWORD rawLr = cur.Lr;
		if ((rawLr & ~1u) < 0x10000u)
			break;
		pc = (rawLr & ~1u) - ((rawLr & 1u) ? 2u : 4u);
		if (pc == prevPc)
			break;
		cur.Pc = pc;
	}
	return false;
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

static bool WceA32EmulateSwp(CONTEXT* context, DWORD instruction, DWORD instructionAddress)
{
	const unsigned rn = (instruction >> 16) & 0xFu;
	const unsigned rd = (instruction >> 12) & 0xFu;
	const unsigned rm = instruction & 0xFu;
	const bool isByte = (instruction & (1u << 22)) != 0;
	const DWORD address = WceA32GetReg(context, rn);
	const DWORD newValue = WceA32GetReg(context, rm);

	if (!isByte)
	{
		const LONG oldValue = InterlockedExchange((volatile LONG*)(ULONG_PTR)address, (LONG)newValue);
		WceA32SetReg(context, rd, (DWORD)oldValue);
		WceA32Trace(L"[WCE-VEH] SWP PC=0x%08X addr=0x%08X old=0x%08X new=0x%08X\n",
			(unsigned)instructionAddress, (unsigned)address,
			(unsigned)(DWORD)oldValue, (unsigned)newValue);
		return true;
	}

	// SWPB: atomically replace one byte inside the containing aligned word.
	const ULONG_PTR alignedAddress = (ULONG_PTR)address & ~(ULONG_PTR)3u;
	const unsigned shift = (unsigned)((address & 3u) * 8u);
	const DWORD mask = 0xFFu << shift;
	DWORD assumed;
	DWORD oldWord;

	do
	{
		assumed = (DWORD)InterlockedCompareExchange((volatile LONG*)alignedAddress, 0, 0);
		const DWORD desired = (assumed & ~mask) | ((newValue & 0xFFu) << shift);
		oldWord = (DWORD)InterlockedCompareExchange((volatile LONG*)alignedAddress,
			(LONG)desired, (LONG)assumed);
	} while (oldWord != assumed);

	const DWORD oldByte = (assumed >> shift) & 0xFFu;
	WceA32SetReg(context, rd, oldByte);
	WceA32Trace(L"[WCE-VEH] SWPB PC=0x%08X addr=0x%08X old=0x%02X new=0x%02X\n",
		(unsigned)instructionAddress, (unsigned)address,
		(unsigned)oldByte, (unsigned)(newValue & 0xFFu));
	return true;
}

static bool WceA32EmulateKdataAccess(CONTEXT* context, DWORD instruction,
	DWORD instructionAddress, DWORD faultAddress)
{
	const DWORD kdataOffset = faultAddress - WCE_KDATA_BASE;
	if (kdataOffset >= WCE_KDATA_SIZE)
	{
		return false;
	}

	const bool isSwp = (instruction & 0x0FB00FF0u) == 0x01000090u;
	const bool isSingleTransfer = (instruction & 0x0C000000u) == 0x04000000u;
	const bool isHalfword = !isSwp &&
		((instruction & 0x0E000090u) == 0x00000090u) &&
		((instruction & 0x00000060u) == 0x00000020u);

	if (!isSingleTransfer && !isHalfword)
	{
		WceA32Trace(L"[WCE-VEH] KData unhandled PC=0x%08X fault=0x%08X insn=0x%08X\n",
			(unsigned)instructionAddress, (unsigned)faultAddress, (unsigned)instruction);
		return false;
	}

	const unsigned rn = (instruction >> 16) & 0xFu;
	const unsigned rd = (instruction >> 12) & 0xFu;
	const bool preIndex = (instruction & (1u << 24)) != 0;
	const bool addOffset = (instruction & (1u << 23)) != 0;
	const bool writebackBit = (instruction & (1u << 21)) != 0;
	const bool isLoad = (instruction & (1u << 20)) != 0;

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

	const bool isByte = isSingleTransfer && ((instruction & (1u << 22)) != 0);
	const bool isHalf = isHalfword;
	const DWORD accessSize = isByte ? 1u : (isHalf ? 2u : 4u);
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
		DWORD value = 0;
		bool quietHotPath = false;
		if (accessOffset == 0x00 && accessSize == 4)
		{
			// KDataStruct + 0x00 (lpvTls) is per-thread TLS array pointer.
			value = static_cast<DWORD>(reinterpret_cast<ULONG_PTR>(WceGetThreadTlsArray()));
			quietHotPath = true;
		}
		else if (accessOffset == 0x08 && accessSize == 4)
		{
			// KDataStruct + 0x08 (ahSys[SH_CURTHREAD]): inlined WinCE GetCurrentThreadId().
			value = ::GetCurrentThreadId();
			quietHotPath = true;
		}
		else if (accessOffset == 0x0C && accessSize == 4)
		{
			// KDataStruct + 0x0C (ahSys[SH_CURPROC]): inlined WinCE GetCurrentProcessId().
			value = ::GetCurrentProcessId();
			quietHotPath = true;
		}
		else
		{
			memcpy(&value, g_kdataPage + accessOffset, accessSize);
		}
		WceA32SetReg(context, rd, value);

		static LONG g_kdataLogCount = 0;
		if (!quietHotPath || ::InterlockedIncrement(&g_kdataLogCount) <= 8)
		{
			WceA32Trace(L"[WCE-VEH] KData %s PC=0x%08X fault=0x%08X -> Rt=r%u val=0x%08X\n",
				isByte ? L"LDRB" : (isHalf ? L"LDRH" : L"LDR"),
				(unsigned)instructionAddress, (unsigned)faultAddress,
				(unsigned)rd, (unsigned)value);
		}
	}
	else
	{
		const DWORD value = WceA32GetReg(context, rd);
		memcpy(g_kdataPage + accessOffset, &value, accessSize);

		WceA32Trace(L"[WCE-VEH] KData %s PC=0x%08X fault=0x%08X <- Rt=r%u val=0x%08X\n",
			isByte ? L"STRB" : (isHalf ? L"STRH" : L"STR"),
			(unsigned)instructionAddress, (unsigned)faultAddress,
			(unsigned)rd, (unsigned)value);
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

	// Never intervene in Thumb mode.
	if ((context->Cpsr & 0x20u) != 0)
	{
		return EXCEPTION_CONTINUE_SEARCH;
	}

	if (record->ExceptionCode == 0xC000001Du) // STATUS_ILLEGAL_INSTRUCTION
	{
		const DWORD instructionAddress = context->Pc & ~1u;
		const DWORD instruction = *(const DWORD*)(ULONG_PTR)instructionAddress;

		// Evaluate the ARM condition code before doing any emulation. An
		// instruction whose condition is false must simply be skipped in A32 mode.
		if (!WceA32ConditionPassed(context->Cpsr, instruction >> 28))
		{
			WceA32Trace(L"[WCE-VEH] cond-false code=0x%08X PC=0x%08X insn=0x%08X -> skip\n",
				(unsigned)record->ExceptionCode, (unsigned)instructionAddress, (unsigned)instruction);
			WceA32SkipInstruction(context);
			return EXCEPTION_CONTINUE_EXECUTION;
		}

		if ((instruction & 0x0FB00FF0u) == 0x01000090u)
		{
			if (WceA32EmulateSwp(context, instruction, instructionAddress))
			{
				WceA32SkipInstruction(context);
				return EXCEPTION_CONTINUE_EXECUTION;
			}
		}

		// MRC<cond> p15, 0, Rd, c0, c0, 0 (MIDR / Main ID Register)
		if ((instruction & 0x0FFF0FFFu) == 0x0E100F10u)
		{
			const DWORD rd = (instruction >> 12) & 0xFu;
			if (rd != 15u)
			{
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

		if (faultAddress >= WCE_KDATA_BASE && faultAddress < WCE_KDATA_BASE + WCE_KDATA_SIZE)
		{
			const DWORD instructionAddress = context->Pc & ~1u;
			const DWORD instruction = *(const DWORD*)(ULONG_PTR)instructionAddress;

			if (!WceA32ConditionPassed(context->Cpsr, instruction >> 28))
			{
				WceA32Trace(L"[WCE-VEH] cond-false code=0x%08X PC=0x%08X insn=0x%08X -> skip\n",
					(unsigned)record->ExceptionCode, (unsigned)instructionAddress, (unsigned)instruction);
				WceA32SkipInstruction(context);
				return EXCEPTION_CONTINUE_EXECUTION;
			}

			if (WceA32EmulateKdataAccess(context, instruction, instructionAddress, faultAddress))
			{
				WceA32SkipInstruction(context);
				return EXCEPTION_CONTINUE_EXECUTION;
			}
		}
	}
	if (record->ExceptionCode != 0x80000003u && record->ExceptionCode != 0x80000004u &&
		record->ExceptionCode != 0x40010006u && record->ExceptionCode != 0x4001000Au)
	{
		if (WceDispatchWinCeSeh(exceptionInfo))
			return EXCEPTION_CONTINUE_EXECUTION;
	}
	if (record->ExceptionCode == 0xC000001Du)
	{
		const DWORD instructionAddress = context->Pc & ~1u;
		WceA32Trace(L"[WCE-VEH] illegal instruction not emulated PC=0x%08X insn=0x%08X\n",
			(unsigned)instructionAddress, (unsigned)*(const DWORD*)(ULONG_PTR)instructionAddress);
	}
#else
	(void)exceptionInfo;
#endif

	return EXCEPTION_CONTINUE_SEARCH;
}
