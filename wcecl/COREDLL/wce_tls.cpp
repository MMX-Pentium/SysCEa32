// WinCE TLS slot table and KData TLS-array synchronization.
#include "a32_veh_internal.h"

#if defined(_M_ARM) || defined(__arm__)

using namespace WceA32Internal;

namespace WceA32Internal
{
static BYTE g_kdataPage[WCE_KDATA_SIZE] = { };
static DWORD g_fallbackTlsArray[WCE_TLS_SLOTS] = { };
static DWORD g_hostTlsSlot = TLS_OUT_OF_INDEXES;
static ULONGLONG g_wceTlsBitmap = 0xFull; // slots 0..3 reserved for WinCE system/CRT
static WceThreadTlsNode* g_wceTlsHead = NULL;
static CRITICAL_SECTION g_wceTlsCs;
static INIT_ONCE g_kdataOnce = INIT_ONCE_STATIC_INIT;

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

void WceEnsureKdataInitialized()
{
	InitOnceExecuteOnce(&g_kdataOnce, WceInitKdataOnce, NULL, NULL);
}

WceThreadTlsNode* WceGetThreadTlsNode()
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

} // namespace WceA32Internal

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

namespace WceA32Internal
{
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

void WceKdataRead(DWORD offset, DWORD size, BYTE* destination)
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

void WceKdataWrite(DWORD offset, DWORD size, const BYTE* source)
{
	for (DWORD i = 0; i < size; i++)
	{
		if (!WceKdataIsSpecialByte(offset + i))
		{
			g_kdataPage[offset + i] = source[i];
		}
	}
}

} // namespace WceA32Internal
#endif // ARM
