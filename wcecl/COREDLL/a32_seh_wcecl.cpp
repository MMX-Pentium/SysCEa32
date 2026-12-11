// WinCE ARM .pdata SEH unwinding, scope bridges and dispatch.
#include "a32_veh_internal.h"

#if defined(_M_ARM) || defined(__arm__)

using namespace WceA32Internal;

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

int WceSehInvokeA32Filter(DWORD target, PEXCEPTION_POINTERS excPtrs, DWORD frameR11)
{
	typedef int (*WceA32SehFilterBridgeFn)(DWORD, PEXCEPTION_POINTERS, DWORD);
	const ULONG_PTR volatile rawAddr = reinterpret_cast<ULONG_PTR>(g_wceCallA32SehFilterCode);
	WceA32SehFilterBridgeFn bridge = reinterpret_cast<WceA32SehFilterBridgeFn>(rawAddr & ~ULONG_PTR(1));
	return bridge(target, excPtrs, frameR11);
}

void WceSehInvokeA32Finally(DWORD targetAddr, DWORD frameR11)
{
	// The shared bridge moves its second argument into r0 and supplies r11.
	(void)WceSehInvokeA32Filter(targetAddr, reinterpret_cast<PEXCEPTION_POINTERS>(ULONG_PTR(1)), frameR11);
}

namespace WceA32Internal
{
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

bool WceDispatchWinCeSeh(PEXCEPTION_POINTERS exceptionInfo,
	const CONTEXT* initialContext, bool isReturnAddr)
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
	CONTEXT cur = initialContext ? *initialContext : *exceptionInfo->ContextRecord;
	for (unsigned depth = 0; depth < 16; ++depth)
	{
		const DWORD resumePc = cur.Pc & ~1u;
		const DWORD adjustment = isReturnAddr ? ((cur.Cpsr & 0x20u) ? 2u : 4u) : 0u;
		if (resumePc < 0x10000u + adjustment)
			break;
		// Scope lookup uses the call site, never the return address at EndAddress.
		const DWORD pc = resumePc - adjustment;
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
							else if (s.handlerAddr >= modBase && s.handlerAddr < modEnd &&
								WceIsReadableRange(s.handlerAddr & ~1u, 4))
								filterRes = WceSehInvokeA32Filter(s.handlerAddr, exceptionInfo, cur.R11);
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
											fj.handlerAddr < frames[f].modEnd &&
											WceIsReadableRange(fj.handlerAddr & ~1u, 4))
											WceSehInvokeA32Finally(fj.handlerAddr, frames[f].ctx.R11);
									}
								}
								*exceptionInfo->ContextRecord = cur;
								exceptionInfo->ContextRecord->Pc = s.jumpTarget & ~1u;
								exceptionInfo->ContextRecord->ContextFlags &= ~CONTEXT_UNWOUND_TO_CALL;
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
		cur.Pc = rawLr & ~1u;
		if (rawLr & 1u)
			cur.Cpsr |= 0x20u;
		else
			cur.Cpsr &= ~0x20u;
		isReturnAddr = true;
		if (cur.Pc - ((rawLr & 1u) ? 2u : 4u) == prevPc)
			break;
	}
	return false;
}

static bool WceUnwindAlignVeneerFrame(CONTEXT& cur, DWORD pc, ULONG_PTR stackHigh)
{
	if ((pc & 3u) != 0 || pc < 0x10008u || !WceIsReadableRange(pc - 8u, 16u))
		return false;

	const DWORD prev1 = *reinterpret_cast<const DWORD*>(static_cast<ULONG_PTR>(pc - 4u));
	if (prev1 != 0xE12FFF3Cu) // blx r12
		return false;

	const DWORD insn0 = *reinterpret_cast<const DWORD*>(static_cast<ULONG_PTR>(pc));
	const DWORD insn1 = *reinterpret_cast<const DWORD*>(static_cast<ULONG_PTR>(pc + 4u));

	// __wce_a32_align_call0: push {lr}; blx r12; pop {lr}; bx lr
	if (*reinterpret_cast<const DWORD*>(static_cast<ULONG_PTR>(pc - 8u)) == 0xE52DE004u &&
		insn0 == 0xE49DE004u && insn1 == 0xE12FFF1Eu)
	{
		if (cur.Sp >= stackHigh || stackHigh - cur.Sp < 4u || !WceIsReadableRange(cur.Sp, 4u))
			return false;
		const DWORD lr = *reinterpret_cast<const DWORD*>(static_cast<ULONG_PTR>(cur.Sp));
		if ((lr & ~1u) < 0x10000u)
			return false;
		cur.Sp += 4u;
		cur.Lr = lr;
		cur.Pc = lr & ~1u;
		cur.Cpsr = (cur.Cpsr & ~0x20u) | ((lr & 1u) ? 0x20u : 0u);
		return true;
	}

	// __wce_a32_align_call: blx r12; add sp, sp, #128; pop {r4-r9, lr}; bx lr
	if (insn0 == 0xE28DD080u && insn1 == 0xE8BD43F0u &&
		WceIsReadableRange(pc, 12u) &&
		*reinterpret_cast<const DWORD*>(static_cast<ULONG_PTR>(pc + 8u)) == 0xE12FFF1Eu)
	{
		if (cur.Sp >= stackHigh || stackHigh - cur.Sp < 156u)
			return false;
		const DWORD saveBase = cur.Sp + 128u;
		if (!WceIsReadableRange(saveBase, 28u))
			return false;
		const DWORD* saved = reinterpret_cast<const DWORD*>(static_cast<ULONG_PTR>(saveBase));
		const DWORD lr = saved[6];
		if ((lr & ~1u) < 0x10000u)
			return false;
		cur.R4 = saved[0];
		cur.R5 = saved[1];
		cur.R6 = saved[2];
		cur.R7 = saved[3];
		cur.R8 = saved[4];
		cur.R9 = saved[5];
		cur.Lr = lr;
		cur.Sp = saveBase + 28u;
		cur.Pc = lr & ~1u;
		cur.Cpsr = (cur.Cpsr & ~0x20u) | ((lr & 1u) ? 0x20u : 0u);
		return true;
	}

	return false;
}

bool WceDispatchThumbToWinCeSeh(PEXCEPTION_POINTERS exceptionInfo)
{
	CONTEXT cur = *exceptionInfo->ContextRecord;
	const NT_TIB* tib = reinterpret_cast<const NT_TIB*>(NtCurrentTeb());
	const ULONG_PTR stackLow = reinterpret_cast<ULONG_PTR>(tib->StackLimit);
	const ULONG_PTR stackHigh = reinterpret_cast<ULONG_PTR>(tib->StackBase);
	if (cur.Sp < stackLow || cur.Sp >= stackHigh || (cur.Sp & 3u) != 0 ||
		!WceIsReadableRange(cur.Sp, stackHigh - cur.Sp))
		return false;
	for (unsigned depth = 0; depth < 16; ++depth)
	{
		const DWORD pc = cur.Pc & ~1u;
		ULONG_PTR modBase, modEnd;
		const WcePdataRuntimeEntry* entries;
		DWORD count;
		if (depth > 0 && pc >= 4u && (pc & 3u) == 0 &&
			WceFindWinCeModulePdata(pc - 4u, modBase, modEnd, entries, count))
		{
			const WcePdataRuntimeEntry* guestEntry = WceLookupPdataEntry(entries, count, pc - 4u);
			if (!guestEntry || (guestEntry->flags & 0x40000000u) == 0)
				return false;
			// ARMNT unwinders need not know about A32: derive execution mode
			// from the verified WinCE runtime entry rather than retained CPSR.T.
			cur.Pc = pc;
			cur.Cpsr &= ~0x20u;
			// Keep the real Thumb fault context for CONTINUE_EXECUTION filters.
			// Commit only on a positive/negative WinCE filter result, never search.
			CONTEXT result = *exceptionInfo->ContextRecord;
			EXCEPTION_RECORD candidateRecord = *exceptionInfo->ExceptionRecord;
			EXCEPTION_POINTERS candidate = { &candidateRecord, &result };
			if (!WceDispatchWinCeSeh(&candidate, &cur, true))
				return false;
			*exceptionInfo->ExceptionRecord = candidateRecord;
			*exceptionInfo->ContextRecord = result;
			return true;
		}
		// Any secondary fault in veneer/native metadata/stack unwinding must not
		// recursively enter this bridge. The guard ends before guest filters on
		// the next iteration.
		WceVehEmulGuard unwindGuard;
		// ARMNT RtlVirtualUnwind keeps CPSR.T set even when returning into one
		// of WCECL's A32 stack-aligning entry veneers (__wce_a32_align_call0 /
		// __wce_a32_align_call), which have no ARMNT .pdata entries. Step out
		// of the veneer regardless of CPSR.T so odd-aligned guest callers reach SEH.
		if (depth > 0 && WceUnwindAlignVeneerFrame(cur, pc, stackHigh))
			continue;
		if ((cur.Cpsr & 0x20u) == 0)
			return false;
		if (pc < 0x10000u)
			return false;
		const DWORD lookupPc = (depth > 0 || (cur.ContextFlags & CONTEXT_UNWOUND_TO_CALL) != 0)
			? pc - 2u : pc;
		DWORD imageBase = 0;
		PRUNTIME_FUNCTION entry = RtlLookupFunctionEntry(lookupPc, &imageBase, NULL);
		const DWORD oldSp = cur.Sp;
		const DWORD oldPc = cur.Pc;
		if (entry)
		{
			if (!WceIsReadableRange(reinterpret_cast<ULONG_PTR>(entry), sizeof(*entry)))
				return false;
			PVOID handlerData = NULL;
			DWORD establisherFrame = 0;
			RtlVirtualUnwind(UNW_FLAG_NHANDLER, imageBase, lookupPc, entry, &cur,
				&handlerData, &establisherFrame, NULL);
		}
		else
		{
			// Native ARMNT leaf functions need no unwind entry: LR is their
			// caller and SP is unchanged. Only trust this rule for executable
			// image code, never arbitrary addresses or manually mapped guests.
			MEMORY_BASIC_INFORMATION mbi;
			if (!VirtualQuery(reinterpret_cast<LPCVOID>(ULONG_PTR(lookupPc)), &mbi, sizeof(mbi)) ||
				mbi.Type != MEM_IMAGE || mbi.State != MEM_COMMIT ||
				(mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) != 0)
				return false;
			const DWORD protection = mbi.Protect & 0xFFu;
			if (protection != PAGE_EXECUTE && protection != PAGE_EXECUTE_READ &&
				protection != PAGE_EXECUTE_READWRITE && protection != PAGE_EXECUTE_WRITECOPY)
				return false;
			const ULONG_PTR base = reinterpret_cast<ULONG_PTR>(mbi.AllocationBase);
			if (!WceIsReadableRange(base, sizeof(IMAGE_DOS_HEADER)))
				return false;
			const IMAGE_DOS_HEADER* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
			if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew < 0 ||
				ULONG_PTR(dos->e_lfanew) > ~ULONG_PTR(0) - base ||
				!WceIsReadableRange(base + dos->e_lfanew, sizeof(IMAGE_NT_HEADERS32)))
				return false;
			const IMAGE_NT_HEADERS32* nt = reinterpret_cast<const IMAGE_NT_HEADERS32*>(base + dos->e_lfanew);
			if (nt->Signature != IMAGE_NT_SIGNATURE || nt->FileHeader.Machine != IMAGE_FILE_MACHINE_ARMNT ||
				(cur.Lr & ~1u) < 0x10000u || (cur.Lr & ~1u) == pc)
				return false;
			cur.Pc = cur.Lr & ~1u;
			cur.Cpsr = (cur.Cpsr & ~0x20u) | ((cur.Lr & 1u) ? 0x20u : 0u);
			cur.ContextFlags |= CONTEXT_UNWOUND_TO_CALL;
		}
		// Leaf frames may retain SP, but must advance PC. All other progress
		// must remain inside this thread's committed, readable stack.
		if (cur.Sp < oldSp || cur.Sp >= stackHigh || (cur.Sp & 3u) != 0 ||
			(cur.Sp == oldSp && cur.Pc == oldPc) ||
			!WceIsReadableRange(cur.Sp, sizeof(DWORD)))
			return false;
	}
	return false;
}

} // namespace WceA32Internal
#endif // ARM
