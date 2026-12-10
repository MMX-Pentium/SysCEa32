#pragma once
#include "stdafx.h"
#include "a32_veh_wcecl.h"
#include <stddef.h>

#if defined(_M_ARM) || defined(__arm__)
#define WCE_KDATA_BASE 0xFFFFC800u
#define WCE_KDATA_SIZE 0x800u
#define WCE_TLS_SLOTS  64u

// Private C++ bridges only; these are not COREDLL exports.
namespace WceA32Internal
{
struct WceThreadTlsNode {
	DWORD slots[WCE_TLS_SLOTS]; // MUST be at offset 0 so pointer to node == DWORD* array
	WceThreadTlsNode* prev;
	WceThreadTlsNode* next;
	DWORD sehDepth;
};
static_assert(offsetof(WceThreadTlsNode, slots) == 0, "WceThreadTlsNode::slots must be at offset 0");
static_assert(sizeof(DWORD) == sizeof(LPVOID), "ARM32 DWORD/LPVOID TLS slot size mismatch");

void WceA32Trace(const WCHAR* format, ...);
void WceEnsureKdataInitialized();
WceThreadTlsNode* WceGetThreadTlsNode();
void WceKdataRead(DWORD offset, DWORD size, BYTE* destination);
void WceKdataWrite(DWORD offset, DWORD size, const BYTE* source);
bool WceDispatchWinCeSeh(PEXCEPTION_POINTERS exceptionInfo,
	const CONTEXT* initialContext = NULL, bool isReturnAddr = false);
bool WceDispatchThumbToWinCeSeh(PEXCEPTION_POINTERS exceptionInfo);

static inline void WceA32SetReg(CONTEXT* context, unsigned reg, DWORD value)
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

static inline bool WceIsReadableRange(ULONG_PTR addr, SIZE_T size)
{
	return WceSehIsReadableRange(addr, size);
}

// Per-thread reentrancy guard for the A32 instruction emulation path only.
// Kept separate from WceThreadTlsNode::sehDepth so legitimate nested WinCE SEH
// filters/finally blocks may still execute emulated SWP/KData instructions,
// while any secondary fault inside emulation itself immediately returns
// EXCEPTION_CONTINUE_SEARCH without recursing or masking the original fault.
// One definition in a32_veh_wcecl.cpp. This constant-initialized scalar uses
// Windows static TLS, without a cross-TU C++ dynamic-initialization thunk.
extern __declspec(thread) LONG g_wceVehEmulDepth;

struct WceVehEmulGuard {
	WceVehEmulGuard() { ++g_wceVehEmulDepth; }
	~WceVehEmulGuard() { --g_wceVehEmulDepth; }
};

} // namespace WceA32Internal
#endif // ARM
