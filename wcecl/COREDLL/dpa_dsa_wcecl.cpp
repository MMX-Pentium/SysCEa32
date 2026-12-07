// dpa_dsa_wcecl.cpp : Self-contained DPA_* and DSA_* implementations for COREDLL.dll.
// Avoids importing DPA_*/DSA_* by name from desktop comctl32.dll (v5.82 lacks
// named exports for them) and replaces the unimplemented DSA_Clone/DSA_Search stubs.

#include "stdafx.h"
#include <commctrl.h>

struct WceCoreDsa
{
	int count;
	int alloc;
	int grow;
	int itemSize;
	unsigned char* data;
};

struct WceCoreDpa
{
	int count;
	int alloc;
	int grow;
	void** items;
	HANDLE hheap;
};

extern "C" HDSA WINAPI DSA_Create_WCECL(int cbItem, int cItemGrow)
{
	if (cbItem <= 0)
		return NULL;
	WceCoreDsa* d = static_cast<WceCoreDsa*>(calloc(1, sizeof(WceCoreDsa)));
	if (!d)
		return NULL;
	d->itemSize = cbItem;
	d->grow = cItemGrow > 0 ? cItemGrow : 4;
	return reinterpret_cast<HDSA>(d);
}

extern "C" BOOL WINAPI DSA_Destroy_WCECL(HDSA hdsa)
{
	if (!hdsa)
		return TRUE;
	WceCoreDsa* d = reinterpret_cast<WceCoreDsa*>(hdsa);
	free(d->data);
	free(d);
	return TRUE;
}

extern "C" BOOL WINAPI DSA_Grow_WCECL(HDSA hdsa, int cItemGrow)
{
	if (!hdsa || cItemGrow <= 0)
		return FALSE;
	WceCoreDsa* d = reinterpret_cast<WceCoreDsa*>(hdsa);
	if (d->count > 0x7FFFFFFF - cItemGrow)
		return FALSE;
	int need = d->count + cItemGrow;
	if (need <= d->alloc)
		return TRUE;
	int growStep = d->grow > 0 ? d->grow : 4;
	int nextAlloc = ((need + growStep - 1) / growStep) * growStep;
	unsigned char* nd = static_cast<unsigned char*>(
		realloc(d->data, static_cast<size_t>(nextAlloc) * static_cast<size_t>(d->itemSize)));
	if (!nd)
		return FALSE;
	memset(nd + static_cast<size_t>(d->alloc) * static_cast<size_t>(d->itemSize), 0,
		static_cast<size_t>(nextAlloc - d->alloc) * static_cast<size_t>(d->itemSize));
	d->data = nd;
	d->alloc = nextAlloc;
	return TRUE;
}

extern "C" void WINAPI DSA_DestroyCallback_WCECL(HDSA hdsa, PFNDAENUMCALLBACK pfnCB, void* pData)
{
	if (!hdsa)
		return;
	WceCoreDsa* d = reinterpret_cast<WceCoreDsa*>(hdsa);
	if (pfnCB)
	{
		for (int i = 0; i < d->count; ++i)
		{
			if (!pfnCB(d->data + i * d->itemSize, pData))
				break;
		}
	}
	DSA_Destroy_WCECL(hdsa);
}

extern "C" void WINAPI DSA_EnumCallback_WCECL(HDSA hdsa, PFNDAENUMCALLBACK pfnCB, void* pData)
{
	if (!hdsa || !pfnCB)
		return;
	WceCoreDsa* d = reinterpret_cast<WceCoreDsa*>(hdsa);
	for (int i = 0; i < d->count; ++i)
	{
		if (!pfnCB(d->data + i * d->itemSize, pData))
			break;
	}
}

extern "C" void* WINAPI DSA_GetItemPtr_WCECL(HDSA hdsa, int i)
{
	WceCoreDsa* d = reinterpret_cast<WceCoreDsa*>(hdsa);
	if (!d || i < 0 || i >= d->count)
		return NULL;
	return d->data + i * d->itemSize;
}

extern "C" BOOL WINAPI DSA_GetItem_WCECL(HDSA hdsa, int i, void* pitem)
{
	void* ptr = DSA_GetItemPtr_WCECL(hdsa, i);
	if (!ptr || !pitem)
		return FALSE;
	WceCoreDsa* d = reinterpret_cast<WceCoreDsa*>(hdsa);
	memcpy(pitem, ptr, static_cast<size_t>(d->itemSize));
	return TRUE;
}

extern "C" BOOL WINAPI DSA_SetItem_WCECL(HDSA hdsa, int i, const void* pitem)
{
	WceCoreDsa* d = reinterpret_cast<WceCoreDsa*>(hdsa);
	if (!d || !pitem || i < 0)
		return FALSE;
	if (i >= d->count)
	{
		int need = i + 1;
		if (need > d->alloc)
		{
			int nextAlloc = d->alloc + d->grow;
			if (nextAlloc < need)
				nextAlloc = need;
			unsigned char* nd = static_cast<unsigned char*>(
				realloc(d->data, static_cast<size_t>(nextAlloc) * static_cast<size_t>(d->itemSize)));
			if (!nd)
				return FALSE;
			memset(nd + d->alloc * d->itemSize, 0,
				static_cast<size_t>(nextAlloc - d->alloc) * static_cast<size_t>(d->itemSize));
			d->data = nd;
			d->alloc = nextAlloc;
		}
		d->count = need;
	}
	memcpy(d->data + i * d->itemSize, pitem, static_cast<size_t>(d->itemSize));
	return TRUE;
}

extern "C" int WINAPI DSA_InsertItem_WCECL(HDSA hdsa, int i, const void* pitem)
{
	WceCoreDsa* d = reinterpret_cast<WceCoreDsa*>(hdsa);
	if (!d || !pitem)
		return -1;
	if (i < 0 || i > d->count)
		i = d->count;
	if (d->count + 1 > d->alloc)
	{
		int nextAlloc = d->alloc + d->grow;
		unsigned char* nd = static_cast<unsigned char*>(
			realloc(d->data, static_cast<size_t>(nextAlloc) * static_cast<size_t>(d->itemSize)));
		if (!nd)
			return -1;
		d->data = nd;
		d->alloc = nextAlloc;
	}
	if (i < d->count)
	{
		memmove(
			d->data + (i + 1) * d->itemSize,
			d->data + i * d->itemSize,
			static_cast<size_t>(d->count - i) * static_cast<size_t>(d->itemSize));
	}
	memcpy(d->data + i * d->itemSize, pitem, static_cast<size_t>(d->itemSize));
	d->count++;
	return i;
}

extern "C" BOOL WINAPI DSA_DeleteItem_WCECL(HDSA hdsa, int i)
{
	WceCoreDsa* d = reinterpret_cast<WceCoreDsa*>(hdsa);
	if (!d || i < 0 || i >= d->count)
		return FALSE;
	if (i + 1 < d->count)
	{
		memmove(
			d->data + i * d->itemSize,
			d->data + (i + 1) * d->itemSize,
			static_cast<size_t>(d->count - i - 1) * static_cast<size_t>(d->itemSize));
	}
	d->count--;
	return TRUE;
}

extern "C" BOOL WINAPI DSA_DeleteAllItems_WCECL(HDSA hdsa)
{
	WceCoreDsa* d = reinterpret_cast<WceCoreDsa*>(hdsa);
	if (!d)
		return FALSE;
	d->count = 0;
	return TRUE;
}

extern "C" HDSA WINAPI DSA_Clone_WCECL(HDSA hdsa)
{
	WceCoreDsa* src = reinterpret_cast<WceCoreDsa*>(hdsa);
	if (!src)
		return NULL;
	HDSA dstH = DSA_Create_WCECL(src->itemSize, src->grow);
	if (!dstH)
		return NULL;
	WceCoreDsa* dst = reinterpret_cast<WceCoreDsa*>(dstH);
	if (src->count > 0)
	{
		dst->data = static_cast<unsigned char*>(
			malloc(static_cast<size_t>(src->count) * static_cast<size_t>(src->itemSize)));
		if (!dst->data)
		{
			free(dst);
			return NULL;
		}
		memcpy(dst->data, src->data, static_cast<size_t>(src->count) * static_cast<size_t>(src->itemSize));
		dst->count = src->count;
		dst->alloc = src->count;
	}
	return dstH;
}

#ifndef DPAS_SORTED
#define DPAS_SORTED       0x0001
#endif
#ifndef DPAS_INSERTBEFORE
#define DPAS_INSERTBEFORE 0x0002
#endif
#ifndef DPAS_INSERTAFTER
#define DPAS_INSERTAFTER  0x0004
#endif

extern "C" int WINAPI DSA_Search_WCECL(
	HDSA hdsa,
	const void* pFind,
	int iStart,
	PFNDACOMPARE pfnCompare,
	LPARAM lParam,
	UINT options)
{
	WceCoreDsa* d = reinterpret_cast<WceCoreDsa*>(hdsa);
	if (!d || !pfnCompare)
		return -1;

	if ((options & DPAS_SORTED) != 0)
	{
		int lo = 0;
		int hi = d->count;
		while (lo < hi)
		{
			int mid = lo + (hi - lo) / 2;
			int cmp = pfnCompare(
				const_cast<void*>(pFind),
				d->data + static_cast<size_t>(mid) * static_cast<size_t>(d->itemSize),
				lParam);
			if (cmp < 0)
			{
				hi = mid;
			}
			else if (cmp > 0)
			{
				lo = mid + 1;
			}
			else
			{
				if ((options & DPAS_INSERTBEFORE) != 0)
				{
					while (mid > 0 && pfnCompare(
						const_cast<void*>(pFind),
						d->data + static_cast<size_t>(mid - 1) * static_cast<size_t>(d->itemSize),
						lParam) == 0)
					{
						--mid;
					}
					return mid;
				}
				if ((options & DPAS_INSERTAFTER) != 0)
				{
					while (mid + 1 < d->count && pfnCompare(
						const_cast<void*>(pFind),
						d->data + static_cast<size_t>(mid + 1) * static_cast<size_t>(d->itemSize),
						lParam) == 0)
					{
						++mid;
					}
					return mid + 1;
				}
				return mid;
			}
		}
		if ((options & (DPAS_INSERTBEFORE | DPAS_INSERTAFTER)) != 0)
			return lo;
		return -1;
	}

	for (int i = iStart < 0 ? 0 : iStart; i < d->count; ++i)
	{
		if (pfnCompare(
			const_cast<void*>(pFind),
			d->data + static_cast<size_t>(i) * static_cast<size_t>(d->itemSize),
			lParam) == 0)
		{
			return i;
		}
	}
	return -1;
}

extern "C" HDPA WINAPI DPA_CreateEx_WCECL(int cpGrow, HANDLE hheap)
{
	HANDLE heap = hheap ? hheap : ::GetProcessHeap();
	WceCoreDpa* d = static_cast<WceCoreDpa*>(::HeapAlloc(heap, HEAP_ZERO_MEMORY, sizeof(WceCoreDpa)));
	if (!d)
		return NULL;
	d->grow = cpGrow > 0 ? cpGrow : 8;
	d->hheap = heap;
	return reinterpret_cast<HDPA>(d);
}

extern "C" HDPA WINAPI DPA_Create_WCECL(int cpGrow)
{
	return DPA_CreateEx_WCECL(cpGrow, NULL);
}

extern "C" BOOL WINAPI DPA_Destroy_WCECL(HDPA hdpa)
{
	if (!hdpa)
		return TRUE;
	WceCoreDpa* d = reinterpret_cast<WceCoreDpa*>(hdpa);
	HANDLE heap = d->hheap ? d->hheap : ::GetProcessHeap();
	if (d->items)
		::HeapFree(heap, 0, d->items);
	::HeapFree(heap, 0, d);
	return TRUE;
}

extern "C" void WINAPI DPA_DestroyCallback_WCECL(HDPA hdpa, PFNDAENUMCALLBACK pfnCB, void* pData)
{
	if (!hdpa)
		return;
	WceCoreDpa* d = reinterpret_cast<WceCoreDpa*>(hdpa);
	if (pfnCB)
	{
		for (int i = 0; i < d->count; ++i)
		{
			if (!pfnCB(d->items[i], pData))
				break;
		}
	}
	DPA_Destroy_WCECL(hdpa);
}

extern "C" void WINAPI DPA_EnumCallback_WCECL(HDPA hdpa, PFNDAENUMCALLBACK pfnCB, void* pData)
{
	if (!hdpa || !pfnCB)
		return;
	WceCoreDpa* d = reinterpret_cast<WceCoreDpa*>(hdpa);
	for (int i = 0; i < d->count; ++i)
	{
		if (!pfnCB(d->items[i], pData))
			break;
	}
}

extern "C" BOOL WINAPI DPA_Grow_WCECL(HDPA hdpa, int cp)
{
	WceCoreDpa* d = reinterpret_cast<WceCoreDpa*>(hdpa);
	if (!d || cp < 0)
		return FALSE;
	if (cp <= d->alloc)
		return TRUE;

	if (d->grow <= 0)
		d->grow = 8;

	size_t cpSize = static_cast<size_t>(cp);
	size_t growSize = static_cast<size_t>(d->grow);
	size_t nextAlloc = ((cpSize + growSize - 1) / growSize) * growSize;
	if (nextAlloc < cpSize)
		nextAlloc = cpSize;
	if (nextAlloc > static_cast<size_t>(-1) / sizeof(void*))
		return FALSE;

	size_t bytes = nextAlloc * sizeof(void*);
	HANDLE heap = d->hheap ? d->hheap : ::GetProcessHeap();
	void** ni = d->items
		? static_cast<void**>(::HeapReAlloc(heap, HEAP_ZERO_MEMORY, d->items, bytes))
		: static_cast<void**>(::HeapAlloc(heap, HEAP_ZERO_MEMORY, bytes));
	if (!ni)
		return FALSE;
	d->items = ni;
	d->alloc = static_cast<int>(nextAlloc);

	if (d->grow < 256)
	{
		int g2 = d->grow * 2;
		d->grow = g2 < 256 ? g2 : 256;
	}
	return TRUE;
}

extern "C" HDPA WINAPI DPA_Clone_WCECL(const HDPA hdpaSource, HDPA hdpaNew)
{
	WceCoreDpa* src = reinterpret_cast<WceCoreDpa*>(hdpaSource);
	if (!src)
		return NULL;
	HDPA dstH = hdpaNew ? hdpaNew : DPA_CreateEx_WCECL(src->grow, src->hheap);
	if (!dstH)
		return NULL;
	WceCoreDpa* dst = reinterpret_cast<WceCoreDpa*>(dstH);
	if (src->count > 0)
	{
		if (!DPA_Grow_WCECL(dstH, src->count))
		{
			if (!hdpaNew)
				DPA_Destroy_WCECL(dstH);
			return NULL;
		}
		memcpy(dst->items, src->items, static_cast<size_t>(src->count) * sizeof(void*));
	}
	dst->count = src->count;
	return dstH;
}

extern "C" void* WINAPI DPA_GetPtr_WCECL(HDPA hdpa, INT_PTR i)
{
	WceCoreDpa* d = reinterpret_cast<WceCoreDpa*>(hdpa);
	if (!d || i < 0 || i >= d->count)
		return NULL;
	return d->items[i];
}

extern "C" BOOL WINAPI DPA_SetPtr_WCECL(HDPA hdpa, int i, void* p)
{
	WceCoreDpa* d = reinterpret_cast<WceCoreDpa*>(hdpa);
	if (!d || i < 0)
		return FALSE;
	if (i >= d->alloc && !DPA_Grow_WCECL(hdpa, i + d->grow))
		return FALSE;
	if (i >= d->count)
		d->count = i + 1;
	d->items[i] = p;
	return TRUE;
}

extern "C" int WINAPI DPA_InsertPtr_WCECL(HDPA hdpa, int i, void* p)
{
	WceCoreDpa* d = reinterpret_cast<WceCoreDpa*>(hdpa);
	if (!d)
		return -1;
	if (i < 0 || i > d->count)
		i = d->count;
	if (d->count + 1 > d->alloc && !DPA_Grow_WCECL(hdpa, d->alloc + d->grow))
		return -1;
	if (i < d->count)
		memmove(d->items + i + 1, d->items + i, static_cast<size_t>(d->count - i) * sizeof(void*));
	d->items[i] = p;
	d->count++;
	return i;
}

extern "C" BOOL WINAPI DPA_Sort_WCECL(HDPA hdpa, PFNDACOMPARE pfnCompare, LPARAM lParam)
{
	WceCoreDpa* d = reinterpret_cast<WceCoreDpa*>(hdpa);
	if (!d || !pfnCompare)
		return FALSE;
	for (int i = 1; i < d->count; ++i)
	{
		void* key = d->items[i];
		int j = i - 1;
		while (j >= 0 && pfnCompare(d->items[j], key, lParam) > 0)
		{
			d->items[j + 1] = d->items[j];
			--j;
		}
		d->items[j + 1] = key;
	}
	return TRUE;
}

extern "C" BOOL WINAPI DPA_DeleteAllPtrs_WCECL(HDPA hdpa)
{
	WceCoreDpa* d = reinterpret_cast<WceCoreDpa*>(hdpa);
	if (!d)
		return FALSE;
	d->count = 0;
	return TRUE;
}

extern "C" void* WINAPI DPA_DeletePtr_WCECL(HDPA hdpa, int i)
{
	WceCoreDpa* d = reinterpret_cast<WceCoreDpa*>(hdpa);
	if (!d || i < 0 || i >= d->count)
		return NULL;
	void* old = d->items[i];
	if (i + 1 < d->count)
		memmove(d->items + i, d->items + i + 1, static_cast<size_t>(d->count - i - 1) * sizeof(void*));
	d->count--;
	return old;
}

extern "C" int WINAPI DPA_GetPtrIndex_WCECL(HDPA hdpa, const void* p)
{
	WceCoreDpa* d = reinterpret_cast<WceCoreDpa*>(hdpa);
	if (!d)
		return -1;
	for (int i = 0; i < d->count; ++i)
	{
		if (d->items[i] == p)
			return i;
	}
	return -1;
}

extern "C" int WINAPI DPA_Search_WCECL(
	HDPA hdpa,
	void* pFind,
	int iStart,
	PFNDACOMPARE pfnCompare,
	LPARAM lParam,
	UINT options)
{
	WceCoreDpa* d = reinterpret_cast<WceCoreDpa*>(hdpa);
	if (!d || !pfnCompare)
		return -1;

	if ((options & DPAS_SORTED) != 0)
	{
		int lo = 0;
		int hi = d->count;
		while (lo < hi)
		{
			int mid = lo + (hi - lo) / 2;
			int cmp = pfnCompare(pFind, d->items[mid], lParam);
			if (cmp < 0)
			{
				hi = mid;
			}
			else if (cmp > 0)
			{
				lo = mid + 1;
			}
			else
			{
				if ((options & DPAS_INSERTBEFORE) != 0)
				{
					while (mid > 0 && pfnCompare(pFind, d->items[mid - 1], lParam) == 0)
						--mid;
					return mid;
				}
				if ((options & DPAS_INSERTAFTER) != 0)
				{
					while (mid + 1 < d->count && pfnCompare(pFind, d->items[mid + 1], lParam) == 0)
						++mid;
					return mid + 1;
				}
				return mid;
			}
		}
		if ((options & (DPAS_INSERTBEFORE | DPAS_INSERTAFTER)) != 0)
			return lo;
		return -1;
	}

	for (int i = iStart < 0 ? 0 : iStart; i < d->count; ++i)
	{
		if (pfnCompare(pFind, d->items[i], lParam) == 0)
			return i;
	}
	return -1;
}

extern "C" BOOL WINAPI DSA_SetRange_WCECL(HDSA hdsa, int iFirst, int cItems, const void* pItems)
{
	WceCoreDsa* d = reinterpret_cast<WceCoreDsa*>(hdsa);
	if (!d || iFirst < 0 || cItems < 0 || (cItems > 0 && !pItems))
		return FALSE;
	for (int i = 0; i < cItems; ++i)
	{
		if (!DSA_SetItem_WCECL(hdsa, iFirst + i, static_cast<const unsigned char*>(pItems) + i * d->itemSize))
			return FALSE;
	}
	return TRUE;
}

extern "C" BOOL WINAPI DSA_Sort_WCECL(HDSA hdsa, PFNDACOMPARE pfnCompare, LPARAM lParam)
{
	WceCoreDsa* d = reinterpret_cast<WceCoreDsa*>(hdsa);
	if (!d || !pfnCompare)
		return FALSE;
	if (d->count <= 1)
		return TRUE;
	unsigned char* tmp = static_cast<unsigned char*>(malloc(static_cast<size_t>(d->itemSize)));
	if (!tmp)
		return FALSE;
	for (int i = 1; i < d->count; ++i)
	{
		memcpy(tmp, d->data + i * d->itemSize, static_cast<size_t>(d->itemSize));
		int j = i - 1;
		while (j >= 0 && pfnCompare(d->data + j * d->itemSize, tmp, lParam) > 0)
		{
			memcpy(d->data + (j + 1) * d->itemSize, d->data + j * d->itemSize, static_cast<size_t>(d->itemSize));
			--j;
		}
		memcpy(d->data + (j + 1) * d->itemSize, tmp, static_cast<size_t>(d->itemSize));
	}
	free(tmp);
	return TRUE;
}
