// Native ARMNT WinCE doclist.dll compatibility shim.
// Implements Pocket PC DocList_Create (@1) on top of a host container window
// and Desktop SysListView32, unblocking MFC 3.0 (mfcce300.dll) applications
// that statically import doclist.dll!DocList_Create.

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <commctrl.h>
#include <cstddef>
#include <cstring>
#include <new>
#include <string>
#include <vector>

namespace {

static HINSTANCE g_hModule = NULL;
static const WCHAR kDocListClassName[] = L"DocList";
static const WCHAR kDocListStateProp[] = L"WCECL_DocListState";

// Pocket PC / WinCE doclist.h DOCLISTCREATE layout (verified 24 bytes against
// real WinCE ARM DocList.dll: cmp r3, #24).
struct WceDocListCreate
{
    DWORD   dwStructSize;  // 0x00: sizeof(WceDocListCreate) == 24
    HWND    hwndParent;    // 0x04
    LPCWSTR pszFolder;     // 0x08
    LPCWSTR pstrFilter;    // 0x0C (double-NUL filter string)
    WORD    wFilterIndex;  // 0x10
    WORD    wId;           // 0x12
    DWORD   dwFlags;       // 0x14 (DLF_SHOWEXTENSION = 0x0001)
};

static_assert(sizeof(WceDocListCreate) == 24, "WinCE DOCLISTCREATE must be 24 bytes");
static_assert(offsetof(WceDocListCreate, wFilterIndex) == 0x10, "DOCLISTCREATE::wFilterIndex offset mismatch");

// Pocket PC doclist.h window messages (verified against mfcce300.dll CCeDocList
// and WinCE ARM DocList.dll: WM_USER + 0x258 .. WM_USER + 0x26E).
constexpr UINT kDlmRefresh         = WM_USER + 0x258;
constexpr UINT kDlmSetFilterIndex  = WM_USER + 0x259;
constexpr UINT kDlmUpdate          = WM_USER + 0x25A;
constexpr UINT kDlmDisableUpdates  = WM_USER + 0x25B;
constexpr UINT kDlmEnableUpdates   = WM_USER + 0x25C;
constexpr UINT kDlmGetSelPathName  = WM_USER + 0x25E;
constexpr UINT kDlmSelectItem      = WM_USER + 0x25F;
constexpr UINT kDlmSetSelect       = WM_USER + 0x260;
constexpr UINT kDlmSetFolder       = WM_USER + 0x264;
constexpr UINT kDlmGetSelCount     = WM_USER + 0x265;
constexpr UINT kDlmGetFilterIndex  = WM_USER + 0x266;
constexpr UINT kDlmGetItemCount    = WM_USER + 0x26D;

constexpr DWORD kDlfShowExtension  = 0x0001u;

struct DocListItem
{
    std::wstring displayName;
    std::wstring fullVfsPath;
};

struct DocListState
{
    HWND hwndList = NULL;
    std::wstring folder;
    WORD filterIndex = 0;
    DWORD flags = 0;
    int updatesDisabled = 0;
    std::vector<DocListItem> items;
};

typedef DWORD (WINAPI *PFN_RESOLVE_READ)(LPCWSTR, LPWSTR, DWORD);

static PFN_RESOLVE_READ GetResolveReadFn()
{
    static PFN_RESOLVE_READ s_fn = NULL;
    PFN_RESOLVE_READ fn = s_fn;
    if (!fn)
    {
        HMODULE hCore = GetModuleHandleW(L"COREDLL.dll");
        if (hCore)
        {
            fn = reinterpret_cast<PFN_RESOLVE_READ>(
                GetProcAddress(hCore, "WceclResolveReadPathW"));
            if (fn)
                s_fn = fn;
        }
    }
    return fn;
}

static bool ResolveVfsReadPath(const std::wstring& wcePath, std::wstring& outHostPath)
{
    PFN_RESOLVE_READ fn = GetResolveReadFn();
    if (!fn)
        return false;
    WCHAR buf[1024] = {};
    DWORD len = fn(wcePath.c_str(), buf, static_cast<DWORD>(sizeof(buf) / sizeof(buf[0])));
    if (len == 0 || len >= static_cast<DWORD>(sizeof(buf) / sizeof(buf[0])))
        return false;
    outHostPath.assign(buf, len);
    return !outHostPath.empty();
}

static std::wstring NormalizeFolderPath(LPCWSTR pszFolder)
{
    if (!pszFolder || !pszFolder[0])
        return L"\\My Documents";
    if (pszFolder[0] == L'\\' || pszFolder[0] == L'/' ||
        (pszFolder[1] == L':' && (pszFolder[2] == L'\\' || pszFolder[2] == L'/')))
        return std::wstring(pszFolder);
    return std::wstring(L"\\My Documents\\") + pszFolder;
}

static bool IsDriveRoot(const std::wstring& path)
{
    return path.size() == 3 && path[1] == L':' && (path[2] == L'\\' || path[2] == L'/');
}

static void PopulateDocList(DocListState* st)
{
    if (!st || !st->hwndList)
        return;

    ListView_DeleteAllItems(st->hwndList);
    st->items.clear();

    std::wstring vfsDir = st->folder.empty() ? L"\\My Documents" : st->folder;
    while (vfsDir.size() > 1 && !IsDriveRoot(vfsDir) &&
           (vfsDir.back() == L'\\' || vfsDir.back() == L'/'))
    {
        vfsDir.pop_back();
    }

    std::wstring hostDir;
    if (!ResolveVfsReadPath(vfsDir, hostDir))
        return;

    std::wstring pattern = hostDir;
    if (!pattern.empty() && pattern.back() != L'\\' && pattern.back() != L'/')
        pattern.push_back(L'\\');
    pattern.push_back(L'*');

    WIN32_FIND_DATAW fd = {};
    HANDLE hFind = FindFirstFileW(pattern.c_str(), &fd);
    if (hFind == INVALID_HANDLE_VALUE)
        return;

    const bool dirHasTrailingSep = !vfsDir.empty() &&
        (vfsDir.back() == L'\\' || vfsDir.back() == L'/');
    int idx = 0;
    do
    {
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
            continue;
        if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0)
            continue;

        DocListItem item;
        item.fullVfsPath = dirHasTrailingSep
            ? (vfsDir + fd.cFileName)
            : (vfsDir + L"\\" + fd.cFileName);
        item.displayName = fd.cFileName;
        if ((st->flags & kDlfShowExtension) == 0)
        {
            size_t dot = item.displayName.rfind(L'.');
            if (dot != std::wstring::npos && dot > 0)
                item.displayName.resize(dot);
        }

        LVITEMW lvi = {};
        lvi.mask = LVIF_TEXT;
        lvi.iItem = idx;
        lvi.pszText = const_cast<LPWSTR>(item.displayName.c_str());
        if (ListView_InsertItem(st->hwndList, &lvi) >= 0)
        {
            st->items.push_back(std::move(item));
            ++idx;
        }
    } while (FindNextFileW(hFind, &fd));

    FindClose(hFind);
}

static LRESULT CALLBACK DocListWndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam)
{
    DocListState* st = reinterpret_cast<DocListState*>(GetPropW(hwnd, kDocListStateProp));

    switch (msg)
    {
    case WM_SIZE:
        if (st && st->hwndList)
        {
            const int w = LOWORD(lParam);
            const int h = HIWORD(lParam);
            MoveWindow(st->hwndList, 0, 0, w, h, TRUE);
            ListView_SetColumnWidth(st->hwndList, 0, w > 4 ? (w - 4) : LVSCW_AUTOSIZE_USEHEADER);
        }
        return 0;

    case WM_SETFOCUS:
        if (st && st->hwndList)
            SetFocus(st->hwndList);
        return 0;

    case LVM_GETNEXTITEM:
    case LVM_SETITEMSTATE:
        if (st && st->hwndList)
            return SendMessageW(st->hwndList, msg, wParam, lParam);
        return -1;

    case kDlmGetItemCount:
        return st && st->hwndList ? ListView_GetItemCount(st->hwndList) : 0;

    case kDlmGetSelCount:
        return st && st->hwndList ? ListView_GetSelectedCount(st->hwndList) : 0;

    case kDlmGetSelPathName:
        if (st && st->hwndList && lParam != 0 && wParam > 0)
        {
            int sel = ListView_GetNextItem(st->hwndList, -1, LVNI_SELECTED);
            if (sel >= 0 && static_cast<size_t>(sel) < st->items.size())
            {
                const std::wstring& path = st->items[static_cast<size_t>(sel)].fullVfsPath;
                const size_t maxChars = static_cast<size_t>(wParam);
                if (path.size() + 1 <= maxChars)
                {
                    std::memcpy(reinterpret_cast<void*>(lParam), path.c_str(),
                                (path.size() + 1) * sizeof(WCHAR));
                    return TRUE;
                }
            }
        }
        return FALSE;

    case kDlmSetSelect:
        if (st && st->hwndList)
        {
            const int item = static_cast<int>(wParam);
            ListView_SetItemState(st->hwndList, item, LVIS_SELECTED | LVIS_FOCUSED,
                                  LVIS_SELECTED | LVIS_FOCUSED);
            return TRUE;
        }
        return FALSE;

    case kDlmSelectItem:
        if (st && st->hwndList && lParam != 0)
        {
            LPCWSTR target = reinterpret_cast<LPCWSTR>(lParam);
            for (size_t i = 0; i < st->items.size(); ++i)
            {
                if (_wcsicmp(st->items[i].fullVfsPath.c_str(), target) == 0 ||
                    _wcsicmp(st->items[i].displayName.c_str(), target) == 0)
                {
                    ListView_SetItemState(st->hwndList, static_cast<int>(i),
                                          LVIS_SELECTED | LVIS_FOCUSED,
                                          LVIS_SELECTED | LVIS_FOCUSED);
                    if (wParam)
                        ListView_EnsureVisible(st->hwndList, static_cast<int>(i), FALSE);
                    return TRUE;
                }
            }
        }
        return FALSE;

    case kDlmSetFolder:
        if (st)
        {
            st->folder = NormalizeFolderPath(reinterpret_cast<LPCWSTR>(lParam));
            if (st->updatesDisabled == 0)
                PopulateDocList(st);
            return TRUE;
        }
        return FALSE;

    case kDlmRefresh:
    case kDlmUpdate:
        if (st)
        {
            if (st->updatesDisabled == 0)
                PopulateDocList(st);
            return TRUE;
        }
        return FALSE;

    case kDlmDisableUpdates:
        if (st)
            ++st->updatesDisabled;
        return TRUE;

    case kDlmEnableUpdates:
        if (st && st->updatesDisabled > 0)
        {
            --st->updatesDisabled;
            if (st->updatesDisabled == 0)
                PopulateDocList(st);
        }
        return TRUE;

    case kDlmSetFilterIndex:
        if (st)
        {
            st->filterIndex = static_cast<WORD>(wParam);
            if (st->updatesDisabled == 0)
                PopulateDocList(st);
            return TRUE;
        }
        return FALSE;

    case kDlmGetFilterIndex:
        return st ? static_cast<LRESULT>(st->filterIndex) : 0;

    case WM_NCDESTROY:
        if (st)
        {
            RemovePropW(hwnd, kDocListStateProp);
            delete st;
        }
        return DefWindowProcW(hwnd, msg, wParam, lParam);

    default:
        return DefWindowProcW(hwnd, msg, wParam, lParam);
    }
}

static void EnsureDocListClassRegistered()
{
    WNDCLASSW wc = {};
    HINSTANCE hInst = g_hModule ? g_hModule : GetModuleHandleW(NULL);
    if (!GetClassInfoW(hInst, kDocListClassName, &wc))
    {
        wc.style = CS_GLOBALCLASS | CS_DBLCLKS;
        wc.lpfnWndProc = DocListWndProc;
        wc.hInstance = hInst;
        wc.hCursor = LoadCursorW(NULL, IDC_ARROW);
        wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_WINDOW + 1);
        wc.lpszClassName = kDocListClassName;
        RegisterClassW(&wc);
    }
}

} // namespace

extern "C" HWND WINAPI DocList_Create_WCE(const WceDocListCreate* pdlc)
{
    if (!pdlc || pdlc->dwStructSize < sizeof(WceDocListCreate) || !IsWindow(pdlc->hwndParent))
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return NULL;
    }

    INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_LISTVIEW_CLASSES };
    InitCommonControlsEx(&icc);
    EnsureDocListClassRegistered();

    RECT rc = {};
    GetClientRect(pdlc->hwndParent, &rc);
    const int width = rc.right - rc.left;
    const int height = rc.bottom - rc.top;

    HINSTANCE hInst = g_hModule ? g_hModule : GetModuleHandleW(NULL);
    HWND hwnd = CreateWindowExW(
        0,
        kDocListClassName,
        L"",
        WS_CHILD | WS_VISIBLE | WS_CLIPCHILDREN,
        0, 0, width, height,
        pdlc->hwndParent,
        reinterpret_cast<HMENU>(static_cast<UINT_PTR>(pdlc->wId)),
        hInst,
        NULL);
    if (!hwnd)
        return NULL;

    DocListState* st = new (std::nothrow) DocListState();
    if (!st)
    {
        DestroyWindow(hwnd);
        SetLastError(ERROR_OUTOFMEMORY);
        return NULL;
    }

    st->folder = NormalizeFolderPath(pdlc->pszFolder);
    st->filterIndex = pdlc->wFilterIndex;
    st->flags = pdlc->dwFlags;

    st->hwndList = CreateWindowExW(
        0,
        WC_LISTVIEWW,
        L"",
        WS_CHILD | WS_VISIBLE | LVS_REPORT | LVS_NOCOLUMNHEADER | LVS_SHOWSELALWAYS,
        0, 0, width, height,
        hwnd,
        reinterpret_cast<HMENU>(static_cast<UINT_PTR>(1)),
        hInst,
        NULL);
    if (!st->hwndList || !SetPropW(hwnd, kDocListStateProp, st))
    {
        const DWORD err = GetLastError();
        delete st;
        DestroyWindow(hwnd);
        SetLastError(err);
        return NULL;
    }

    LVCOLUMNW col = {};
    col.mask = LVCF_WIDTH;
    col.cx = width > 4 ? (width - 4) : 200;
    ListView_InsertColumn(st->hwndList, 0, &col);

    PopulateDocList(st);
    return hwnd;
}

extern "C" BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved)
{
    if (fdwReason == DLL_PROCESS_ATTACH)
    {
        g_hModule = hinstDLL;
        DisableThreadLibraryCalls(hinstDLL);
    }
    else if (fdwReason == DLL_PROCESS_DETACH && lpvReserved == NULL)
    {
        UnregisterClassW(kDocListClassName, hinstDLL);
    }
    return TRUE;
}
