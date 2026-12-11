#pragma once

#include <windows.h>
#include <commctrl.h>
#include <stddef.h>
#include <string.h>

// Unified self-contained DPA_* and DSA_* implementation shared by COREDLL.dll
// and commctrl.dll.
//
// Struct layouts match the canonical WinCE / Win32 _DPA and _DSA layouts so
// WinCE guest binaries compiled with inline <commctrl.h> macros
// (DPA_GetPtrCount, DPA_GetPtrPtr, DPA_FastGetPtr, DSA_GetItemCount) read
// exact offsets:
//   _DPA: +0x00 count, +0x04 items (void**), +0x08 hheap, +0x0C alloc, +0x10 grow
//   _DSA: +0x00 count, +0x04 data (byte*),   +0x08 alloc, +0x0C itemSize, +0x10 grow
//
// Both WceDsa and WceDpa allocate exclusively via Win32 ProcessHeap (or an
// explicit hheap passed to DPA_CreateEx), guaranteeing 100% struct-layout and
// allocator compatibility even when a WinCE application creates an HDSA/HDPA
// through COREDLL.dll and mutates or destroys it through commctrl.dll (both
// DLLs are statically linked against separate CRT heaps).

#ifndef DPAS_SORTED
#define DPAS_SORTED       0x0001
#endif
#ifndef DPAS_INSERTBEFORE
#define DPAS_INSERTBEFORE 0x0002
#endif
#ifndef DPAS_INSERTAFTER
#define DPAS_INSERTAFTER  0x0004
#endif

struct WceDsa
{
    int count;
    unsigned char* data;
    int alloc;
    int itemSize;
    int grow;
};

struct WceDpa
{
    int count;
    void** items;
    HANDLE hheap;
    int alloc;
    int grow;
};

static_assert(offsetof(WceDpa, count) == 0, "DPA_GetPtrCount ABI offset");
static_assert(offsetof(WceDpa, items) == sizeof(void*), "DPA_GetPtrPtr ABI offset");
static_assert(offsetof(WceDsa, count) == 0, "DSA_GetItemCount ABI offset");
static_assert(offsetof(WceDsa, data) == sizeof(void*), "DSA data ABI offset");

inline HDSA WceDsaCreate(int cbItem, int cItemGrow)
{
    if (cbItem <= 0)
        return NULL;
    WceDsa* d = static_cast<WceDsa*>(
        ::HeapAlloc(::GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(WceDsa)));
    if (!d)
        return NULL;
    d->itemSize = cbItem;
    d->grow = cItemGrow > 0 ? cItemGrow : 4;
    return reinterpret_cast<HDSA>(d);
}

inline BOOL WceDsaDestroy(HDSA hdsa)
{
    if (!hdsa)
        return TRUE;
    WceDsa* d = reinterpret_cast<WceDsa*>(hdsa);
    HANDLE heap = ::GetProcessHeap();
    if (d->data)
        ::HeapFree(heap, 0, d->data);
    ::HeapFree(heap, 0, d);
    return TRUE;
}

inline BOOL WceDsaReserve(WceDsa* d, int need)
{
    if (!d || need < 0)
        return FALSE;
    if (need <= d->alloc)
        return TRUE;
    int growStep = d->grow > 0 ? d->grow : 4;
    size_t needSize = static_cast<size_t>(need);
    size_t growSize = static_cast<size_t>(growStep);
    size_t nextAlloc = needSize;
    if (needSize <= static_cast<size_t>(0x7FFFFFFF) - (growSize - 1))
        nextAlloc = ((needSize + growSize - 1) / growSize) * growSize;
    if (nextAlloc > static_cast<size_t>(0x7FFFFFFF))
        nextAlloc = static_cast<size_t>(0x7FFFFFFF);
    if (nextAlloc < needSize)
        return FALSE;
    size_t itemSize = static_cast<size_t>(d->itemSize);
    if (itemSize == 0 || nextAlloc > static_cast<size_t>(-1) / itemSize)
        return FALSE;

    size_t bytes = nextAlloc * itemSize;
    HANDLE heap = ::GetProcessHeap();
    unsigned char* nd = d->data
        ? static_cast<unsigned char*>(::HeapReAlloc(heap, HEAP_ZERO_MEMORY, d->data, bytes))
        : static_cast<unsigned char*>(::HeapAlloc(heap, HEAP_ZERO_MEMORY, bytes));
    if (!nd)
        return FALSE;
    d->data = nd;
    d->alloc = static_cast<int>(nextAlloc);
    return TRUE;
}

inline BOOL WceDsaGrow(HDSA hdsa, int cItemGrow)
{
    if (!hdsa || cItemGrow <= 0)
        return FALSE;
    WceDsa* d = reinterpret_cast<WceDsa*>(hdsa);
    if (d->count > 0x7FFFFFFF - cItemGrow)
        return FALSE;
    return WceDsaReserve(d, d->count + cItemGrow);
}

inline void WceDsaDestroyCallback(HDSA hdsa, PFNDAENUMCALLBACK pfnCB, void* pData)
{
    if (!hdsa)
        return;
    WceDsa* d = reinterpret_cast<WceDsa*>(hdsa);
    if (pfnCB)
    {
        for (int i = 0; i < d->count; ++i)
        {
            if (!pfnCB(d->data + static_cast<size_t>(i) * static_cast<size_t>(d->itemSize), pData))
                break;
        }
    }
    WceDsaDestroy(hdsa);
}

inline void WceDsaEnumCallback(HDSA hdsa, PFNDAENUMCALLBACK pfnCB, void* pData)
{
    if (!hdsa || !pfnCB)
        return;
    WceDsa* d = reinterpret_cast<WceDsa*>(hdsa);
    for (int i = 0; i < d->count; ++i)
    {
        if (!pfnCB(d->data + static_cast<size_t>(i) * static_cast<size_t>(d->itemSize), pData))
            break;
    }
}

inline void* WceDsaGetItemPtr(HDSA hdsa, int i)
{
    WceDsa* d = reinterpret_cast<WceDsa*>(hdsa);
    if (!d || i < 0 || i >= d->count)
        return NULL;
    return d->data + static_cast<size_t>(i) * static_cast<size_t>(d->itemSize);
}

inline BOOL WceDsaGetItem(HDSA hdsa, int i, void* pitem)
{
    void* ptr = WceDsaGetItemPtr(hdsa, i);
    if (!ptr || !pitem)
        return FALSE;
    WceDsa* d = reinterpret_cast<WceDsa*>(hdsa);
    memcpy(pitem, ptr, static_cast<size_t>(d->itemSize));
    return TRUE;
}

inline BOOL WceDsaSetItem(HDSA hdsa, int i, const void* pitem)
{
    WceDsa* d = reinterpret_cast<WceDsa*>(hdsa);
    if (!d || !pitem || i < 0)
        return FALSE;
    size_t itemSize = static_cast<size_t>(d->itemSize);
    if (i >= d->count)
    {
        if (i == 0x7FFFFFFF)
            return FALSE;
        int need = i + 1;
        if (!WceDsaReserve(d, need))
            return FALSE;
        if (i > d->count)
        {
            memset(
                d->data + static_cast<size_t>(d->count) * itemSize,
                0,
                static_cast<size_t>(i - d->count) * itemSize);
        }
        d->count = need;
    }
    memmove(d->data + static_cast<size_t>(i) * itemSize, pitem, itemSize);
    return TRUE;
}

inline int WceDsaInsertItem(HDSA hdsa, int i, const void* pitem)
{
    WceDsa* d = reinterpret_cast<WceDsa*>(hdsa);
    if (!d || !pitem)
        return -1;
    if (i < 0 || i > d->count)
        i = d->count;
    if (d->count == 0x7FFFFFFF)
        return -1;
    if (!WceDsaReserve(d, d->count + 1))
        return -1;
    size_t itemSize = static_cast<size_t>(d->itemSize);
    if (i < d->count)
    {
        memmove(
            d->data + static_cast<size_t>(i + 1) * itemSize,
            d->data + static_cast<size_t>(i) * itemSize,
            static_cast<size_t>(d->count - i) * itemSize);
    }
    memmove(d->data + static_cast<size_t>(i) * itemSize, pitem, itemSize);
    d->count++;
    return i;
}

inline BOOL WceDsaDeleteItem(HDSA hdsa, int i)
{
    WceDsa* d = reinterpret_cast<WceDsa*>(hdsa);
    if (!d || i < 0 || i >= d->count)
        return FALSE;
    size_t itemSize = static_cast<size_t>(d->itemSize);
    if (i + 1 < d->count)
    {
        memmove(
            d->data + static_cast<size_t>(i) * itemSize,
            d->data + static_cast<size_t>(i + 1) * itemSize,
            static_cast<size_t>(d->count - i - 1) * itemSize);
    }
    d->count--;
    return TRUE;
}

inline BOOL WceDsaDeleteAllItems(HDSA hdsa)
{
    WceDsa* d = reinterpret_cast<WceDsa*>(hdsa);
    if (!d)
        return FALSE;
    d->count = 0;
    return TRUE;
}

inline HDSA WceDsaClone(HDSA hdsa)
{
    WceDsa* src = reinterpret_cast<WceDsa*>(hdsa);
    if (!src)
        return NULL;
    HDSA dstH = WceDsaCreate(src->itemSize, src->grow);
    if (!dstH)
        return NULL;
    WceDsa* dst = reinterpret_cast<WceDsa*>(dstH);
    if (src->count > 0)
    {
        size_t bytes = static_cast<size_t>(src->count) * static_cast<size_t>(src->itemSize);
        dst->data = static_cast<unsigned char*>(::HeapAlloc(::GetProcessHeap(), 0, bytes));
        if (!dst->data)
        {
            ::HeapFree(::GetProcessHeap(), 0, dst);
            return NULL;
        }
        memcpy(dst->data, src->data, bytes);
        dst->count = src->count;
        dst->alloc = src->count;
    }
    return dstH;
}

inline int WceDsaSearch(
    HDSA hdsa,
    const void* pFind,
    int iStart,
    PFNDACOMPARE pfnCompare,
    LPARAM lParam,
    UINT options)
{
    WceDsa* d = reinterpret_cast<WceDsa*>(hdsa);
    if (!d || !pfnCompare)
        return -1;
    size_t itemSize = static_cast<size_t>(d->itemSize);

    if ((options & DPAS_SORTED) != 0)
    {
        int lo = 0;
        int hi = d->count;
        while (lo < hi)
        {
            int mid = lo + (hi - lo) / 2;
            int cmp = pfnCompare(
                const_cast<void*>(pFind),
                d->data + static_cast<size_t>(mid) * itemSize,
                lParam);
            if (cmp < 0)
                hi = mid;
            else if (cmp > 0)
                lo = mid + 1;
            else
            {
                if ((options & DPAS_INSERTBEFORE) != 0)
                {
                    while (mid > 0 && pfnCompare(
                        const_cast<void*>(pFind),
                        d->data + static_cast<size_t>(mid - 1) * itemSize,
                        lParam) == 0)
                        --mid;
                    return mid;
                }
                if ((options & DPAS_INSERTAFTER) != 0)
                {
                    while (mid + 1 < d->count && pfnCompare(
                        const_cast<void*>(pFind),
                        d->data + static_cast<size_t>(mid + 1) * itemSize,
                        lParam) == 0)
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
        if (pfnCompare(
            const_cast<void*>(pFind),
            d->data + static_cast<size_t>(i) * itemSize,
            lParam) == 0)
            return i;
    }
    return -1;
}

inline BOOL WceDsaSetRange(HDSA hdsa, int iFirst, int cItems, const void* pItems)
{
    WceDsa* d = reinterpret_cast<WceDsa*>(hdsa);
    if (!d || iFirst < 0 || cItems < 0 || (cItems > 0 && !pItems))
        return FALSE;
    if (cItems == 0)
        return TRUE;
    if (cItems > 0x7FFFFFFF - iFirst)
        return FALSE;
    int need = iFirst + cItems;
    if (!WceDsaReserve(d, need))
        return FALSE;
    size_t itemSize = static_cast<size_t>(d->itemSize);
    if (iFirst > d->count)
    {
        memset(
            d->data + static_cast<size_t>(d->count) * itemSize,
            0,
            static_cast<size_t>(iFirst - d->count) * itemSize);
    }
    memmove(
        d->data + static_cast<size_t>(iFirst) * itemSize,
        pItems,
        static_cast<size_t>(cItems) * itemSize);
    if (need > d->count)
        d->count = need;
    return TRUE;
}

inline BOOL WceDsaSort(HDSA hdsa, PFNDACOMPARE pfnCompare, LPARAM lParam)
{
    WceDsa* d = reinterpret_cast<WceDsa*>(hdsa);
    if (!d || !pfnCompare)
        return FALSE;
    if (d->count <= 1)
        return TRUE;
    size_t itemSize = static_cast<size_t>(d->itemSize);
    HANDLE heap = ::GetProcessHeap();
    unsigned char* tmp = static_cast<unsigned char*>(::HeapAlloc(heap, 0, itemSize));
    if (!tmp)
        return FALSE;
    for (int i = 1; i < d->count; ++i)
    {
        memcpy(tmp, d->data + static_cast<size_t>(i) * itemSize, itemSize);
        int j = i - 1;
        while (j >= 0 && pfnCompare(d->data + static_cast<size_t>(j) * itemSize, tmp, lParam) > 0)
        {
            memcpy(d->data + static_cast<size_t>(j + 1) * itemSize,
                   d->data + static_cast<size_t>(j) * itemSize, itemSize);
            --j;
        }
        memcpy(d->data + static_cast<size_t>(j + 1) * itemSize, tmp, itemSize);
    }
    ::HeapFree(heap, 0, tmp);
    return TRUE;
}

inline HDPA WceDpaCreateEx(int cpGrow, HANDLE hheap)
{
    HANDLE heap = hheap ? hheap : ::GetProcessHeap();
    WceDpa* d = static_cast<WceDpa*>(::HeapAlloc(heap, HEAP_ZERO_MEMORY, sizeof(WceDpa)));
    if (!d)
        return NULL;
    d->grow = cpGrow > 0 ? cpGrow : 8;
    d->hheap = heap;
    return reinterpret_cast<HDPA>(d);
}

inline HDPA WceDpaCreate(int cpGrow)
{
    return WceDpaCreateEx(cpGrow, NULL);
}

inline BOOL WceDpaDestroy(HDPA hdpa)
{
    if (!hdpa)
        return TRUE;
    WceDpa* d = reinterpret_cast<WceDpa*>(hdpa);
    HANDLE heap = d->hheap ? d->hheap : ::GetProcessHeap();
    if (d->items)
        ::HeapFree(heap, 0, d->items);
    ::HeapFree(heap, 0, d);
    return TRUE;
}

inline void WceDpaDestroyCallback(HDPA hdpa, PFNDAENUMCALLBACK pfnCB, void* pData)
{
    if (!hdpa)
        return;
    WceDpa* d = reinterpret_cast<WceDpa*>(hdpa);
    if (pfnCB)
    {
        for (int i = 0; i < d->count; ++i)
        {
            if (!pfnCB(d->items[i], pData))
                break;
        }
    }
    WceDpaDestroy(hdpa);
}

inline void WceDpaEnumCallback(HDPA hdpa, PFNDAENUMCALLBACK pfnCB, void* pData)
{
    if (!hdpa || !pfnCB)
        return;
    WceDpa* d = reinterpret_cast<WceDpa*>(hdpa);
    for (int i = 0; i < d->count; ++i)
    {
        if (!pfnCB(d->items[i], pData))
            break;
    }
}

inline BOOL WceDpaGrow(HDPA hdpa, int cp)
{
    WceDpa* d = reinterpret_cast<WceDpa*>(hdpa);
    if (!d || cp < 0)
        return FALSE;
    if (cp <= d->alloc)
        return TRUE;

    if (d->grow <= 0)
        d->grow = 8;

    size_t cpSize = static_cast<size_t>(cp);
    size_t growSize = static_cast<size_t>(d->grow);
    size_t nextAlloc = cpSize;
    if (cpSize <= static_cast<size_t>(0x7FFFFFFF) - (growSize - 1))
        nextAlloc = ((cpSize + growSize - 1) / growSize) * growSize;
    if (nextAlloc > static_cast<size_t>(0x7FFFFFFF))
        nextAlloc = static_cast<size_t>(0x7FFFFFFF);
    if (nextAlloc < cpSize)
        return FALSE;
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

inline HDPA WceDpaClone(const HDPA hdpaSource, HDPA hdpaNew)
{
    WceDpa* src = reinterpret_cast<WceDpa*>(hdpaSource);
    if (!src)
        return NULL;
    HDPA dstH = hdpaNew ? hdpaNew : WceDpaCreateEx(src->grow, src->hheap);
    if (!dstH)
        return NULL;
    WceDpa* dst = reinterpret_cast<WceDpa*>(dstH);
    if (dst != src)
    {
        if (src->count > 0)
        {
            if (!WceDpaGrow(dstH, src->count))
            {
                if (!hdpaNew)
                    WceDpaDestroy(dstH);
                return NULL;
            }
            memcpy(dst->items, src->items, static_cast<size_t>(src->count) * sizeof(void*));
        }
        dst->count = src->count;
    }
    return dstH;
}

inline void* WceDpaGetPtr(HDPA hdpa, INT_PTR i)
{
    WceDpa* d = reinterpret_cast<WceDpa*>(hdpa);
    if (!d || i < 0 || i >= d->count)
        return NULL;
    return d->items[i];
}

inline BOOL WceDpaSetPtr(HDPA hdpa, int i, void* p)
{
    WceDpa* d = reinterpret_cast<WceDpa*>(hdpa);
    if (!d || i < 0 || i == 0x7FFFFFFF)
        return FALSE;
    if (i >= d->alloc && !WceDpaGrow(hdpa, i + 1))
        return FALSE;
    if (i > d->count)
        memset(d->items + d->count, 0, static_cast<size_t>(i - d->count) * sizeof(void*));
    if (i >= d->count)
        d->count = i + 1;
    d->items[i] = p;
    return TRUE;
}

inline int WceDpaInsertPtr(HDPA hdpa, int i, void* p)
{
    WceDpa* d = reinterpret_cast<WceDpa*>(hdpa);
    if (!d || d->count == 0x7FFFFFFF)
        return -1;
    if (i < 0 || i > d->count)
        i = d->count;
    if (d->count + 1 > d->alloc && !WceDpaGrow(hdpa, d->count + 1))
        return -1;
    if (i < d->count)
        memmove(d->items + i + 1, d->items + i, static_cast<size_t>(d->count - i) * sizeof(void*));
    d->items[i] = p;
    d->count++;
    return i;
}

inline BOOL WceDpaSort(HDPA hdpa, PFNDACOMPARE pfnCompare, LPARAM lParam)
{
    WceDpa* d = reinterpret_cast<WceDpa*>(hdpa);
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

inline BOOL WceDpaDeleteAllPtrs(HDPA hdpa)
{
    WceDpa* d = reinterpret_cast<WceDpa*>(hdpa);
    if (!d)
        return FALSE;
    d->count = 0;
    return TRUE;
}

inline void* WceDpaDeletePtr(HDPA hdpa, int i)
{
    WceDpa* d = reinterpret_cast<WceDpa*>(hdpa);
    if (!d || i < 0 || i >= d->count)
        return NULL;
    void* old = d->items[i];
    if (i + 1 < d->count)
        memmove(d->items + i, d->items + i + 1, static_cast<size_t>(d->count - i - 1) * sizeof(void*));
    d->count--;
    return old;
}

inline int WceDpaGetPtrIndex(HDPA hdpa, const void* p)
{
    WceDpa* d = reinterpret_cast<WceDpa*>(hdpa);
    if (!d)
        return -1;
    for (int i = 0; i < d->count; ++i)
    {
        if (d->items[i] == p)
            return i;
    }
    return -1;
}

inline int WceDpaSearch(
    HDPA hdpa,
    void* pFind,
    int iStart,
    PFNDACOMPARE pfnCompare,
    LPARAM lParam,
    UINT options)
{
    WceDpa* d = reinterpret_cast<WceDpa*>(hdpa);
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
                hi = mid;
            else if (cmp > 0)
                lo = mid + 1;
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
