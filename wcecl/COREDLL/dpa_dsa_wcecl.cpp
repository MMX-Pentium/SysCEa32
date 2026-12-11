// dpa_dsa_wcecl.cpp : DPA_* and DSA_* exports for COREDLL.dll.
//
// The actual implementation lives in common/wce_dpa_dsa.h so COREDLL.dll,
// commctrl.dll and any other shim share one struct layout and one allocator
// (Win32 ProcessHeap / an explicit DPA_CreateEx heap). This file only keeps
// the WinCE-era exported names and calling conventions as thin wrappers.

#include "stdafx.h"
#include <commctrl.h>
#include "wce_dpa_dsa.h"

extern "C" HDSA WINAPI DSA_Create_WCECL(int cbItem, int cItemGrow)
{
	return WceDsaCreate(cbItem, cItemGrow);
}

extern "C" BOOL WINAPI DSA_Destroy_WCECL(HDSA hdsa)
{
	return WceDsaDestroy(hdsa);
}

extern "C" BOOL WINAPI DSA_Grow_WCECL(HDSA hdsa, int cItemGrow)
{
	return WceDsaGrow(hdsa, cItemGrow);
}

extern "C" void WINAPI DSA_DestroyCallback_WCECL(HDSA hdsa, PFNDAENUMCALLBACK pfnCB, void* pData)
{
	WceDsaDestroyCallback(hdsa, pfnCB, pData);
}

extern "C" void WINAPI DSA_EnumCallback_WCECL(HDSA hdsa, PFNDAENUMCALLBACK pfnCB, void* pData)
{
	WceDsaEnumCallback(hdsa, pfnCB, pData);
}

extern "C" void* WINAPI DSA_GetItemPtr_WCECL(HDSA hdsa, int i)
{
	return WceDsaGetItemPtr(hdsa, i);
}

extern "C" BOOL WINAPI DSA_GetItem_WCECL(HDSA hdsa, int i, void* pitem)
{
	return WceDsaGetItem(hdsa, i, pitem);
}

extern "C" BOOL WINAPI DSA_SetItem_WCECL(HDSA hdsa, int i, const void* pitem)
{
	return WceDsaSetItem(hdsa, i, pitem);
}

extern "C" int WINAPI DSA_InsertItem_WCECL(HDSA hdsa, int i, const void* pitem)
{
	return WceDsaInsertItem(hdsa, i, pitem);
}

extern "C" BOOL WINAPI DSA_DeleteItem_WCECL(HDSA hdsa, int i)
{
	return WceDsaDeleteItem(hdsa, i);
}

extern "C" BOOL WINAPI DSA_DeleteAllItems_WCECL(HDSA hdsa)
{
	return WceDsaDeleteAllItems(hdsa);
}

extern "C" HDSA WINAPI DSA_Clone_WCECL(HDSA hdsa)
{
	return WceDsaClone(hdsa);
}

extern "C" int WINAPI DSA_Search_WCECL(
	HDSA hdsa,
	const void* pFind,
	int iStart,
	PFNDACOMPARE pfnCompare,
	LPARAM lParam,
	UINT options)
{
	return WceDsaSearch(hdsa, pFind, iStart, pfnCompare, lParam, options);
}

extern "C" HDPA WINAPI DPA_CreateEx_WCECL(int cpGrow, HANDLE hheap)
{
	return WceDpaCreateEx(cpGrow, hheap);
}

extern "C" HDPA WINAPI DPA_Create_WCECL(int cpGrow)
{
	return WceDpaCreate(cpGrow);
}

extern "C" BOOL WINAPI DPA_Destroy_WCECL(HDPA hdpa)
{
	return WceDpaDestroy(hdpa);
}

extern "C" void WINAPI DPA_DestroyCallback_WCECL(HDPA hdpa, PFNDAENUMCALLBACK pfnCB, void* pData)
{
	WceDpaDestroyCallback(hdpa, pfnCB, pData);
}

extern "C" void WINAPI DPA_EnumCallback_WCECL(HDPA hdpa, PFNDAENUMCALLBACK pfnCB, void* pData)
{
	WceDpaEnumCallback(hdpa, pfnCB, pData);
}

extern "C" BOOL WINAPI DPA_Grow_WCECL(HDPA hdpa, int cp)
{
	return WceDpaGrow(hdpa, cp);
}

extern "C" HDPA WINAPI DPA_Clone_WCECL(const HDPA hdpaSource, HDPA hdpaNew)
{
	return WceDpaClone(hdpaSource, hdpaNew);
}

extern "C" void* WINAPI DPA_GetPtr_WCECL(HDPA hdpa, INT_PTR i)
{
	return WceDpaGetPtr(hdpa, i);
}

extern "C" BOOL WINAPI DPA_SetPtr_WCECL(HDPA hdpa, int i, void* p)
{
	return WceDpaSetPtr(hdpa, i, p);
}

extern "C" int WINAPI DPA_InsertPtr_WCECL(HDPA hdpa, int i, void* p)
{
	return WceDpaInsertPtr(hdpa, i, p);
}

extern "C" BOOL WINAPI DPA_Sort_WCECL(HDPA hdpa, PFNDACOMPARE pfnCompare, LPARAM lParam)
{
	return WceDpaSort(hdpa, pfnCompare, lParam);
}

extern "C" BOOL WINAPI DPA_DeleteAllPtrs_WCECL(HDPA hdpa)
{
	return WceDpaDeleteAllPtrs(hdpa);
}

extern "C" void* WINAPI DPA_DeletePtr_WCECL(HDPA hdpa, int i)
{
	return WceDpaDeletePtr(hdpa, i);
}

extern "C" int WINAPI DPA_GetPtrIndex_WCECL(HDPA hdpa, const void* p)
{
	return WceDpaGetPtrIndex(hdpa, p);
}

extern "C" int WINAPI DPA_Search_WCECL(
	HDPA hdpa,
	void* pFind,
	int iStart,
	PFNDACOMPARE pfnCompare,
	LPARAM lParam,
	UINT options)
{
	return WceDpaSearch(hdpa, pFind, iStart, pfnCompare, lParam, options);
}

extern "C" BOOL WINAPI DSA_SetRange_WCECL(HDSA hdsa, int iFirst, int cItems, const void* pItems)
{
	return WceDsaSetRange(hdsa, iFirst, cItems, pItems);
}

extern "C" BOOL WINAPI DSA_Sort_WCECL(HDSA hdsa, PFNDACOMPARE pfnCompare, LPARAM lParam)
{
	return WceDsaSort(hdsa, pfnCompare, lParam);
}
