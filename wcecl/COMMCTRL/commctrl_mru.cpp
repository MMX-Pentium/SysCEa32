// MRU list API for the commctrl.dll shim (in-memory, SRWLOCK protected).

#include "commctrl_internal.h"

// --- MRU List API (in-memory, SRWLOCK protected) ---
// The desktop comctl32.dll does not provide a usable MRU implementation for
// the WinCE calling convention, so keep the lists entirely in this shim.
// Entries are kept most-recent-first; adding a duplicate moves it to the
// front and the list is trimmed to the caller supplied maximum.

#define WCE_MRU_BINARY 0x00000001u

struct WceMruEntry
{
    BOOL binary;
    std::wstring text;
    std::vector<BYTE> data;
};

struct WceMruList
{
    SRWLOCK lock;
    UINT maxItems;
    UINT flags;
    std::vector<WceMruEntry> entries;

    WceMruList() : maxItems(0), flags(0)
    {
        InitializeSRWLock(&lock);
    }
};

// Mirrors the WinCE MRUINFO layout. The A variant uses LPCSTR for lpszSubKey.
struct WceMruInfoW
{
    DWORD cbSize;
    UINT uMax;
    UINT fFlags;
    HKEY hKey;
    LPCWSTR lpszSubKey;
    void* lpfnCompare;
};

struct WceMruInfoA
{
    DWORD cbSize;
    UINT uMax;
    UINT fFlags;
    HKEY hKey;
    LPCSTR lpszSubKey;
    void* lpfnCompare;
};

static void WceMruTrimLocked(WceMruList* mru)
{
    if (mru->maxItems > 0 && mru->entries.size() > mru->maxItems)
        mru->entries.resize(mru->maxItems);
}

static HANDLE WceMruCreate(DWORD cbSize, UINT uMax, UINT fFlags)
{
    if (cbSize < 16 || uMax == 0)
        return NULL;
    WceMruList* mru = new (std::nothrow) WceMruList();
    if (!mru)
        return NULL;
    mru->maxItems = uMax;
    mru->flags = fFlags;
    return reinterpret_cast<HANDLE>(mru);
}

extern "C" HANDLE WINAPI CreateMRUListW_WCE(LPVOID lpmi)
{
    if (!lpmi)
        return NULL;
    const WceMruInfoW* mi = static_cast<const WceMruInfoW*>(lpmi);
    return WceMruCreate(mi->cbSize, mi->uMax, mi->fFlags);
}

extern "C" HANDLE WINAPI CreateMRUListA_WCE(LPVOID lpmi)
{
    if (!lpmi)
        return NULL;
    const WceMruInfoA* mi = static_cast<const WceMruInfoA*>(lpmi);
    return WceMruCreate(mi->cbSize, mi->uMax, mi->fFlags);
}

extern "C" int WINAPI FreeMRUList_WCE(HANDLE hMRU)
{
    if (!hMRU)
        return 0;
    delete reinterpret_cast<WceMruList*>(hMRU);
    return 1;
}

static int WceMruAddString(WceMruList* mru, const std::wstring& text)
{
    WceMruEntry entry;
    entry.binary = FALSE;
    entry.text = text;

    AcquireSRWLockExclusive(&mru->lock);
    size_t slot = mru->entries.size();
    for (size_t i = 0; i < mru->entries.size(); ++i)
    {
        if (!mru->entries[i].binary && _wcsicmp(mru->entries[i].text.c_str(), text.c_str()) == 0)
        {
            slot = i;
            break;
        }
    }
    if (slot < mru->entries.size())
        mru->entries.erase(mru->entries.begin() + static_cast<std::ptrdiff_t>(slot));
    mru->entries.insert(mru->entries.begin(), entry);
    WceMruTrimLocked(mru);
    // Documented MRU semantics: the new item is at slot 0 and its index is
    // returned; failure is reported as -1.
    ReleaseSRWLockExclusive(&mru->lock);
    return 0;
}

extern "C" int WINAPI AddMRUStringW_WCE(HANDLE hMRU, LPCWSTR szString)
{
    if (!hMRU || !szString)
        return -1;
    return WceMruAddString(reinterpret_cast<WceMruList*>(hMRU), std::wstring(szString));
}

extern "C" int WINAPI AddMRUStringA_WCE(HANDLE hMRU, LPCSTR szString)
{
    if (!hMRU || !szString)
        return -1;
    const int cch = MultiByteToWideChar(CP_ACP, 0, szString, -1, NULL, 0);
    if (cch <= 0)
        return -1;
    std::wstring wide(static_cast<size_t>(cch), L'\0');
    MultiByteToWideChar(CP_ACP, 0, szString, -1, &wide[0], cch);
    wide.resize(static_cast<size_t>(cch - 1));
    return WceMruAddString(reinterpret_cast<WceMruList*>(hMRU), wide);
}

extern "C" int WINAPI AddMRUData_WCE(HANDLE hMRU, LPCVOID lpData, UINT cbData)
{
    if (!hMRU || (!lpData && cbData > 0))
        return -1;
    WceMruList* mru = reinterpret_cast<WceMruList*>(hMRU);

    AcquireSRWLockExclusive(&mru->lock);
    WceMruEntry entry;
    entry.binary = TRUE;
    if (lpData && cbData > 0)
    {
        const BYTE* bytes = static_cast<const BYTE*>(lpData);
        entry.data.assign(bytes, bytes + cbData);
    }
    mru->entries.insert(mru->entries.begin(), entry);
    WceMruTrimLocked(mru);
    ReleaseSRWLockExclusive(&mru->lock);
    return 0;
}

extern "C" BOOL WINAPI DelMRUString_WCE(HANDLE hMRU, int nItem)
{
    if (!hMRU || nItem < 0)
        return FALSE;
    WceMruList* mru = reinterpret_cast<WceMruList*>(hMRU);
    AcquireSRWLockExclusive(&mru->lock);
    BOOL ok = FALSE;
    if (static_cast<size_t>(nItem) < mru->entries.size())
    {
        mru->entries.erase(mru->entries.begin() + nItem);
        ok = TRUE;
    }
    ReleaseSRWLockExclusive(&mru->lock);
    return ok;
}

static int WceMruEnumW(WceMruList* mru, int nItem, LPVOID lpData, UINT uLen)
{
    AcquireSRWLockShared(&mru->lock);
    if (nItem == -1)
    {
        const int count = static_cast<int>(mru->entries.size());
        ReleaseSRWLockShared(&mru->lock);
        return count;
    }
    if (nItem < 0 || static_cast<size_t>(nItem) >= mru->entries.size())
    {
        ReleaseSRWLockShared(&mru->lock);
        return -1;
    }
    const WceMruEntry& entry = mru->entries[static_cast<size_t>(nItem)];
    int result = -1;
    if (entry.binary)
    {
        const UINT cb = static_cast<UINT>(entry.data.size());
        if (lpData && uLen >= cb)
        {
            if (cb > 0)
                memcpy(lpData, entry.data.data(), cb);
            result = static_cast<int>(cb);
        }
    }
    else
    {
        const UINT cch = static_cast<UINT>(entry.text.size() + 1);
        if (lpData && uLen >= cch * sizeof(WCHAR))
        {
            memcpy(lpData, entry.text.c_str(), static_cast<size_t>(cch) * sizeof(WCHAR));
            result = static_cast<int>(cch);
        }
    }
    ReleaseSRWLockShared(&mru->lock);
    return result;
}

extern "C" int WINAPI EnumMRUListW_WCE(HANDLE hMRU, int nItem, LPVOID lpData, UINT uLen)
{
    if (!hMRU)
        return -1;
    return WceMruEnumW(reinterpret_cast<WceMruList*>(hMRU), nItem, lpData, uLen);
}

extern "C" int WINAPI EnumMRUListA_WCE(HANDLE hMRU, int nItem, LPVOID lpData, UINT uLen)
{
    if (!hMRU)
        return -1;
    WceMruList* mru = reinterpret_cast<WceMruList*>(hMRU);

    AcquireSRWLockShared(&mru->lock);
    if (nItem == -1)
    {
        const int count = static_cast<int>(mru->entries.size());
        ReleaseSRWLockShared(&mru->lock);
        return count;
    }
    if (nItem < 0 || static_cast<size_t>(nItem) >= mru->entries.size())
    {
        ReleaseSRWLockShared(&mru->lock);
        return -1;
    }
    const WceMruEntry& entry = mru->entries[static_cast<size_t>(nItem)];
    int result = -1;
    if (entry.binary)
    {
        const UINT cb = static_cast<UINT>(entry.data.size());
        if (lpData && uLen >= cb)
        {
            if (cb > 0)
                memcpy(lpData, entry.data.data(), cb);
            result = static_cast<int>(cb);
        }
    }
    else if (lpData && uLen > 0)
    {
        const int cch = WideCharToMultiByte(CP_ACP, 0, entry.text.c_str(), -1,
                                            static_cast<LPSTR>(lpData),
                                            static_cast<int>(uLen), NULL, NULL);
        if (cch > 0)
            result = cch;
    }
    ReleaseSRWLockShared(&mru->lock);
    return result;
}

static int WceMruFindStringW(WceMruList* mru, const std::wstring& text)
{
    AcquireSRWLockShared(&mru->lock);
    int found = -1;
    for (size_t i = 0; i < mru->entries.size(); ++i)
    {
        if (!mru->entries[i].binary &&
            _wcsicmp(mru->entries[i].text.c_str(), text.c_str()) == 0)
        {
            found = static_cast<int>(i);
            break;
        }
    }
    ReleaseSRWLockShared(&mru->lock);
    return found;
}

extern "C" int WINAPI FindMRUStringW_WCE(HANDLE hMRU, LPCWSTR szString, LPINT lpiSlot)
{
    if (lpiSlot)
        *lpiSlot = -1;
    if (!hMRU || !szString)
        return -1;
    const int found = WceMruFindStringW(reinterpret_cast<WceMruList*>(hMRU),
                                        std::wstring(szString));
    if (found >= 0 && lpiSlot)
        *lpiSlot = found;
    return found;
}

extern "C" int WINAPI FindMRUStringA_WCE(HANDLE hMRU, LPCSTR szString, LPINT lpiSlot)
{
    if (lpiSlot)
        *lpiSlot = -1;
    if (!hMRU || !szString)
        return -1;
    const int cch = MultiByteToWideChar(CP_ACP, 0, szString, -1, NULL, 0);
    if (cch <= 0)
        return -1;
    std::wstring wide(static_cast<size_t>(cch), L'\0');
    MultiByteToWideChar(CP_ACP, 0, szString, -1, &wide[0], cch);
    wide.resize(static_cast<size_t>(cch - 1));

    const int found = WceMruFindStringW(reinterpret_cast<WceMruList*>(hMRU), wide);
    if (found >= 0 && lpiSlot)
        *lpiSlot = found;
    return found;
}

extern "C" int WINAPI FindMRUData_WCE(HANDLE hMRU, LPCVOID lpData, UINT cbData, LPINT lpiSlot)
{
    if (lpiSlot)
        *lpiSlot = -1;
    if (!hMRU || (!lpData && cbData > 0))
        return -1;

    WceMruList* mru = reinterpret_cast<WceMruList*>(hMRU);
    AcquireSRWLockShared(&mru->lock);
    int found = -1;
    for (size_t i = 0; i < mru->entries.size(); ++i)
    {
        const WceMruEntry& entry = mru->entries[i];
        if (!entry.binary || entry.data.size() != cbData)
            continue;
        if (cbData == 0 || memcmp(entry.data.data(), lpData, cbData) == 0)
        {
            found = static_cast<int>(i);
            break;
        }
    }
    ReleaseSRWLockShared(&mru->lock);
    if (found >= 0 && lpiSlot)
        *lpiSlot = found;
    return found;
}

extern "C" int WINAPI PopulateComboWithMRU_WCE(HANDLE hMRU, HWND hwndCombo)
{
    if (!hMRU || !hwndCombo)
        return 0;
    WceMruList* mru = reinterpret_cast<WceMruList*>(hMRU);

    AcquireSRWLockShared(&mru->lock);
    int added = 0;
    for (size_t i = 0; i < mru->entries.size(); ++i)
    {
        if (mru->entries[i].binary)
            continue;
        if (SendMessageW(hwndCombo, CB_ADDSTRING, 0,
                         reinterpret_cast<LPARAM>(mru->entries[i].text.c_str())) >= 0)
            ++added;
    }
    ReleaseSRWLockShared(&mru->lock);
    return added;
}

extern "C" int WINAPI PopulateMenuWithMRU_WCE(HANDLE hMRU, HMENU hMenu, UINT uPos, UINT idFirst)
{
    if (!hMRU || !hMenu)
        return 0;
    WceMruList* mru = reinterpret_cast<WceMruList*>(hMRU);

    AcquireSRWLockShared(&mru->lock);
    int added = 0;
    for (size_t i = 0; i < mru->entries.size(); ++i)
    {
        if (mru->entries[i].binary)
            continue;
        if (InsertMenuW(hMenu, uPos + static_cast<UINT>(added), MF_BYPOSITION | MF_STRING,
                        idFirst + static_cast<UINT>(added),
                        mru->entries[i].text.c_str()))
            ++added;
    }
    ReleaseSRWLockShared(&mru->lock);
    return added;
}
