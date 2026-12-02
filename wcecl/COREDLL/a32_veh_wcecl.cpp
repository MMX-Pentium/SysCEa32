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

DWORD* WceGetThreadTlsArray()
{
	WceEnsureKdataInitialized();
	if (g_hostTlsSlot == TLS_OUT_OF_INDEXES)
		return g_fallbackTlsArray;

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
		if (!node)
		{
			SetLastError(lastErr);
			return g_fallbackTlsArray;
		}
	}
	SetLastError(lastErr);
	return node->slots;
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

// --- Emulated KData page access helpers -------------------------------------
// Offsets 0x00 (lpvTls), 0x08 (current thread id) and 0x0C (current process
// id) hold per-thread values, not shared page content. Reads of any size
// overlay the caller's own values byte by byte, and writes to those bytes
// are dropped instead of being propagated into the shared page (issue #41).
static bool WceKdataIsSpecialByte(DWORD offset)
{
	return offset < 0x04u || (offset >= 0x08u && offset < 0x10u);
}

static DWORD WceKdataSpecialDword(DWORD fieldOffset)
{
	switch (fieldOffset)
	{
	case 0x00u: return static_cast<DWORD>(reinterpret_cast<ULONG_PTR>(WceGetThreadTlsArray()));
	case 0x08u: return ::GetCurrentThreadId();
	case 0x0Cu: return ::GetCurrentProcessId();
	default: return 0;
	}
}

static void WceKdataRead(DWORD offset, DWORD size, BYTE* destination)
{
	memcpy(destination, g_kdataPage + offset, size);
	static const DWORD fields[] = { 0x00u, 0x08u, 0x0Cu };
	for (unsigned i = 0; i < _countof(fields); i++)
	{
		const DWORD field = fields[i];
		const DWORD begin = (offset > field) ? offset : field;
		const DWORD end = (offset + size < field + 4u) ? (offset + size) : (field + 4u);
		if (begin < end)
		{
			const DWORD value = WceKdataSpecialDword(field);
			memcpy(destination + (begin - offset),
				reinterpret_cast<const BYTE*>(&value) + (begin - field), end - begin);
		}
	}
}

static void WceKdataWrite(DWORD offset, DWORD size, const BYTE* source)
{
	for (DWORD i = 0; i < size; i++)
	{
		if (!WceKdataIsSpecialByte(offset + i))
		{
			g_kdataPage[offset + i] = source[i];
		}
	}
}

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
	DWORD instructionAddress, DWORD faultAddress)
{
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
	const bool isLoad = (instruction & (1u << 20)) != 0;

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
		if (rd == 15u || address < WCE_KDATA_BASE ||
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
		if ((instruction & (1u << 22)) != 0 || rn == 15u)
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
				// Rn stored from a non-first position takes the written-back
				// base (the original value is architecturally unpredictable
				// there); from the first position it takes the original base,
				// which WceA32GetReg still returns because Rn is only
				// written back after the loop.
				const DWORD value = (reg == rn && rnInList && reg != firstReg)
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
		case 0xD: // LDRSB (load only)
			if (!isLoad)
			{
				return false;
			}
			isExtraTransfer = true;
			isSigned = true;
			accessSize = 1;
			loadName = L"LDRSB";
			break;
		case 0xF: // LDRSH (load only)
			if (!isLoad)
			{
				return false;
			}
			isExtraTransfer = true;
			isSigned = true;
			accessSize = 2;
			loadName = L"LDRSH";
			break;
		case 0xC: // LDRD (bit 20 is fixed 0; Rd must be even and not R14)
			if ((instruction & (1u << 20)) != 0 || (rd & 1u) != 0 || rd == 14u)
			{
				return false;
			}
			isExtraTransfer = true;
			isDouble = true;
			accessSize = 8;
			loadName = L"LDRD";
			break;
		case 0xE: // STRD (bit 20 is fixed 0; Rd must be even)
			if ((instruction & (1u << 20)) != 0 || (rd & 1u) != 0)
			{
				return false;
			}
			isExtraTransfer = true;
			isDouble = true;
			accessSize = 8;
			storeName = L"STRD";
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
			if (!quietHotPath || ::InterlockedIncrement(&g_kdataLogCount) <= 8)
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
			// A SWP aimed at the KData page must go through the KData
			// emulation: the page is unmapped, so the direct atomic
			// exchange would fault again inside the handler.
			const unsigned swpRn = (instruction >> 16) & 0xFu;
			const DWORD swpAddress = WceA32GetReg(context, swpRn);
			if (swpAddress >= WCE_KDATA_BASE &&
				swpAddress < WCE_KDATA_BASE + WCE_KDATA_SIZE &&
				WceA32EmulateKdataAccess(context, instruction, instructionAddress, swpAddress))
			{
				WceA32SkipInstruction(context);
				return EXCEPTION_CONTINUE_EXECUTION;
			}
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

		WceA32Trace(L"[WCE-VEH] illegal instruction not emulated PC=0x%08X insn=0x%08X\n",
			(unsigned)instructionAddress, (unsigned)instruction);
		return EXCEPTION_CONTINUE_SEARCH;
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
#else
	(void)exceptionInfo;
#endif

	return EXCEPTION_CONTINUE_SEARCH;
}
