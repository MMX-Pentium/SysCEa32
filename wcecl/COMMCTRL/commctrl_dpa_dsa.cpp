// DSA_* / DPA_* wrappers forwarding to the shared WceDsa/WceDpa
// implementation in common/wce_dpa_dsa.h.

#include "commctrl_internal.h"

// --- DSA / DPA exports backed by the shared implementation ---
// Windows comctl32.dll v5.82 (loaded when the process has no v6 activation context)
// does not export DSA_* / DPA_* by name, causing STATUS_ENTRYPOINT_NOT_FOUND (0xC0000139)
// if statically imported by name. The shared WceDsa/WceDpa implementation in
// common/wce_dpa_dsa.h avoids any v5/v6 dependency and uses ProcessHeap so a
// handle created by COREDLL.dll can be mutated/destroyed here (and vice versa).

extern "C" HDSA WINAPI DSA_Create_WCE(int cbItem, int cItemGrow)
{
    return WceDsaCreate(cbItem, cItemGrow);
}

extern "C" BOOL WINAPI DSA_Destroy_WCE(HDSA hdsa)
{
    return WceDsaDestroy(hdsa);
}

extern "C" void WINAPI DSA_DestroyCallback_WCE(HDSA hdsa, PFNDAENUMCALLBACK pfnCB, void* pData)
{
    WceDsaDestroyCallback(hdsa, pfnCB, pData);
}

extern "C" void WINAPI DSA_EnumCallback_WCE(HDSA hdsa, PFNDAENUMCALLBACK pfnCB, void* pData)
{
    WceDsaEnumCallback(hdsa, pfnCB, pData);
}

extern "C" void* WINAPI DSA_GetItemPtr_WCE(HDSA hdsa, int i)
{
    return WceDsaGetItemPtr(hdsa, i);
}

extern "C" BOOL WINAPI DSA_GetItem_WCE(HDSA hdsa, int i, void* pitem)
{
    return WceDsaGetItem(hdsa, i, pitem);
}

extern "C" BOOL WINAPI DSA_SetItem_WCE(HDSA hdsa, int i, const void* pitem)
{
    return WceDsaSetItem(hdsa, i, pitem);
}

extern "C" int WINAPI DSA_InsertItem_WCE(HDSA hdsa, int i, const void* pitem)
{
    return WceDsaInsertItem(hdsa, i, pitem);
}

extern "C" BOOL WINAPI DSA_DeleteItem_WCE(HDSA hdsa, int i)
{
    return WceDsaDeleteItem(hdsa, i);
}

extern "C" BOOL WINAPI DSA_DeleteAllItems_WCE(HDSA hdsa)
{
    return WceDsaDeleteAllItems(hdsa);
}

extern "C" HDSA WINAPI DSA_Clone_WCE(HDSA hdsa)
{
    return WceDsaClone(hdsa);
}

extern "C" int WINAPI DSA_Search_WCE(
    HDSA hdsa,
    const void* pFind,
    int iStart,
    PFNDACOMPARE pfnCompare,
    LPARAM lParam,
    UINT options)
{
    return WceDsaSearch(hdsa, pFind, iStart, pfnCompare, lParam, options);
}

extern "C" HDPA WINAPI DPA_Create_WCE(int cpGrow)
{
    return WceDpaCreate(cpGrow);
}

extern "C" BOOL WINAPI DPA_Destroy_WCE(HDPA hdpa)
{
    return WceDpaDestroy(hdpa);
}

extern "C" void WINAPI DPA_DestroyCallback_WCE(HDPA hdpa, PFNDAENUMCALLBACK pfnCB, void* pData)
{
    WceDpaDestroyCallback(hdpa, pfnCB, pData);
}

extern "C" BOOL WINAPI DPA_Grow_WCE(HDPA hdpa, int cp)
{
    return WceDpaGrow(hdpa, cp);
}

extern "C" void* WINAPI DPA_GetPtr_WCE(HDPA hdpa, INT_PTR i)
{
    return WceDpaGetPtr(hdpa, i);
}

extern "C" BOOL WINAPI DPA_SetPtr_WCE(HDPA hdpa, int i, void* p)
{
    return WceDpaSetPtr(hdpa, i, p);
}

extern "C" int WINAPI DPA_InsertPtr_WCE(HDPA hdpa, int i, void* p)
{
    return WceDpaInsertPtr(hdpa, i, p);
}

extern "C" BOOL WINAPI DPA_Sort_WCE(HDPA hdpa, PFNDACOMPARE pfnCompare, LPARAM lParam)
{
    return WceDpaSort(hdpa, pfnCompare, lParam);
}

extern "C" void* WINAPI DPA_DeletePtr_WCE(HDPA hdpa, int i)
{
    return WceDpaDeletePtr(hdpa, i);
}

extern "C" BOOL WINAPI DPA_DeleteAllPtrs_WCE(HDPA hdpa)
{
    return WceDpaDeleteAllPtrs(hdpa);
}

extern "C" int WINAPI DPA_GetPtrIndex_WCE(HDPA hdpa, const void* p)
{
    return WceDpaGetPtrIndex(hdpa, p);
}

extern "C" int WINAPI DPA_Search_WCE(HDPA hdpa, void* pFind, int iStart, PFNDACOMPARE pfnCompare, LPARAM lParam, UINT options)
{
    return WceDpaSearch(hdpa, pFind, iStart, pfnCompare, lParam, options);
}

extern "C" BOOL WINAPI DSA_Sort_WCE(HDSA hdsa, PFNDACOMPARE pfnCompare, LPARAM lParam)
{
    return WceDsaSort(hdsa, pfnCompare, lParam);
}

// DSA_SetRange: copies nCount consecutive items to the DSA starting at iFirst.
// Uses the shared WceDsa layout (desktop comctl32 v5.82 has no DSA exports).
extern "C" BOOL WINAPI DSA_SetRange_WCE(void* hdsa, int iFirst, int nCount, const void* pItems)
{
    return WceDsaSetRange(reinterpret_cast<HDSA>(hdsa), iFirst, nCount, pItems);
}

