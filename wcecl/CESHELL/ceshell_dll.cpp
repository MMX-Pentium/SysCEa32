// Native ARMNT WinCE ceshell.dll shim. Filesystem PIDLs belong to our IMalloc;
// desktop shell PIDLs must not be passed to these helpers.
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <shlobj.h>
#include <shellapi.h>
#include <commdlg.h>
#include <stdint.h>
#include <string.h>
#include <wchar.h>

static HMODULE g_module;

BOOL APIENTRY DllMain(HMODULE module, DWORD reason, LPVOID)
{
    if (reason == DLL_PROCESS_ATTACH)
        g_module = module;
    return TRUE;
}

static BOOL CALLBACK LoadShcore(PINIT_ONCE, PVOID, PVOID* context)
{
    WCHAR path[MAX_PATH];
    HMODULE module = NULL;
    DWORD n = GetModuleFileNameW(g_module, path, MAX_PATH);
    if (n && n < MAX_PATH)
    {
        WCHAR* base = wcsrchr(path, L'\\');
        if (base && (base - path) + 12 < MAX_PATH)
        {
            wcscpy(base + 1, L"wceshc.dll");
            module = LoadLibraryW(path);
        }
    }
    if (!module)
        module = LoadLibraryW(L"wceshc.dll");
    *context = module;
    return TRUE;
}

static HMODULE ShcoreModule()
{
    static INIT_ONCE once = INIT_ONCE_STATIC_INIT;
    PVOID context = NULL;
    InitOnceExecuteOnce(&once, LoadShcore, NULL, &context);
    return static_cast<HMODULE>(context);
}

template<typename Fn> static Fn PathProc(LPCSTR name)
{
    HMODULE module = ShcoreModule();
    return module ? reinterpret_cast<Fn>(GetProcAddress(module, name)) : NULL;
}

template<typename Fn> static Fn CoreProc(LPCSTR name)
{
    HMODULE core = GetModuleHandleW(L"COREDLL.dll");
    return core ? reinterpret_cast<Fn>(GetProcAddress(core, name)) : NULL;
}

static BOOL Missing()
{
    SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return FALSE;
}

static HRESULT CopyPath(LPWSTR out, UINT capacity, LPCWSTR path)
{
    if (!out || !capacity || !path)
        return E_INVALIDARG;
    size_t n = wcslen(path);
    size_t copied = n < capacity ? n : capacity - 1;
    memmove(out, path, copied * sizeof(WCHAR));
    out[copied] = 0;
    return n < capacity ? S_OK : HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER);
}

static bool IsSep(WCHAR c) { return c == L'\\' || c == L'/'; }

// Keep relative '..', protect drive/UNC roots, and allow in-place calls.
static BOOL Canonicalize(LPWSTR out, LPCWSTR input)
{
    if (!out || !input)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    WCHAR path[MAX_PATH];
    size_t length = wcslen(input);
    if (length >= MAX_PATH)
    {
        SetLastError(ERROR_FILENAME_EXCED_RANGE);
        return FALSE;
    }
    size_t read = 0, used = 0, count = 0, protectedParts = 0;
    size_t starts[MAX_PATH / 2];
    bool parents[MAX_PATH / 2];
    bool rooted = IsSep(input[0]);
    bool unc = rooted && IsSep(input[1]);
    if (unc)
    {
        path[used++] = L'\\';
        path[used++] = L'\\';
        read = 2;
    }
    else if (rooted)
    {
        path[used++] = L'\\';
        read = 1;
    }
    else if (length >= 2 && input[1] == L':')
    {
        path[used++] = input[read++];
        path[used++] = input[read++];
        rooted = IsSep(input[read]);
        if (rooted)
        {
            path[used++] = L'\\';
            ++read;
        }
    }
    while (input[read])
    {
        while (IsSep(input[read]))
            ++read;
        size_t begin = read;
        while (input[read] && !IsSep(input[read]))
            ++read;
        size_t n = read - begin;
        if (!n || (n == 1 && input[begin] == L'.'))
            continue;
        bool parent = n == 2 && input[begin] == L'.' && input[begin + 1] == L'.';
        if (parent && count > protectedParts && !parents[count - 1])
        {
            used = starts[--count];
            continue;
        }
        if (parent && rooted)
            continue;
        starts[count] = used;
        parents[count++] = parent;
        if (used && path[used - 1] != L'\\' && path[used - 1] != L':')
            path[used++] = L'\\';
        memcpy(path + used, input + begin, n * sizeof(WCHAR));
        used += n;
        if (unc && protectedParts < 2)
            protectedParts = count;
    }
    if (!used)
        path[used++] = L'.';
    path[used] = 0;
    memcpy(out, path, (used + 1) * sizeof(WCHAR));
    return TRUE;
}

// Self-contained IMalloc COM singleton backed by GetProcessHeap() with 12-byte
// A32 interworking veneers in its vtable so pure ARMv4 (0x01C0) callers using
// `mov lr, pc; mov pc, rN` never crash when invoking pMalloc->Free(pidl).
struct WceIMallocVtbl
{
    const void* QueryInterface;
    const void* AddRef;
    const void* Release;
    const void* Alloc;
    const void* Realloc;
    const void* Free;
    const void* GetSize;
    const void* DidAlloc;
    const void* HeapMinimize;
};

struct WceIMallocObj
{
    const WceIMallocVtbl* lpVtbl;
};

extern "C" {
HRESULT STDMETHODCALLTYPE ShellMalloc_QueryInterface(void* self, REFIID iid, void** object)
{
    if (!object)
        return E_POINTER;
    *object = NULL;
    static const IID unknown = {0, 0, 0, {0xc0, 0, 0, 0, 0, 0, 0, 0x46}};
    static const IID mallocId = {2, 0, 0, {0xc0, 0, 0, 0, 0, 0, 0, 0x46}};
    if (memcmp(&iid, &unknown, sizeof(IID)) && memcmp(&iid, &mallocId, sizeof(IID)))
        return E_NOINTERFACE;
    *object = self;
    return S_OK;
}
ULONG STDMETHODCALLTYPE ShellMalloc_AddRef(void*) { return 2; }
ULONG STDMETHODCALLTYPE ShellMalloc_Release(void*) { return 1; }
void* STDMETHODCALLTYPE ShellMalloc_Alloc(void*, SIZE_T size)
{
    return HeapAlloc(GetProcessHeap(), 0, size);
}
void* STDMETHODCALLTYPE ShellMalloc_Realloc(void*, void* memory, SIZE_T size)
{
    if (!memory)
        return HeapAlloc(GetProcessHeap(), 0, size);
    if (!size)
    {
        HeapFree(GetProcessHeap(), 0, memory);
        return NULL;
    }
    return HeapReAlloc(GetProcessHeap(), 0, memory, size);
}
void STDMETHODCALLTYPE ShellMalloc_Free(void*, void* memory)
{
    if (memory)
        HeapFree(GetProcessHeap(), 0, memory);
}
SIZE_T STDMETHODCALLTYPE ShellMalloc_GetSize(void*, void* memory)
{
    return memory ? HeapSize(GetProcessHeap(), 0, memory) : static_cast<SIZE_T>(-1);
}
int STDMETHODCALLTYPE ShellMalloc_DidAlloc(void*, void* memory)
{
    return memory && HeapValidate(GetProcessHeap(), 0, memory) ? 1 : 0;
}
void STDMETHODCALLTYPE ShellMalloc_HeapMinimize(void*)
{
    HeapCompact(GetProcessHeap(), 0);
}

// All 9 IMalloc COM vtable methods take <= 3 32-bit scalar/pointer args.
// Emit a contiguous A32 block with a shared 4-instruction 8-byte SP-aligning
// helper (__a32_imalloc_align_call0) and 20-byte aligning veneers so WinCE
// ARMv4 callers entering with SP % 8 == 4 reach heap APIs with SP % 8 == 0.
extern const char __a32_imalloc_QueryInterface[];
extern const char __a32_imalloc_AddRef[];
extern const char __a32_imalloc_Release[];
extern const char __a32_imalloc_Alloc[];
extern const char __a32_imalloc_Realloc[];
extern const char __a32_imalloc_Free[];
extern const char __a32_imalloc_GetSize[];
extern const char __a32_imalloc_DidAlloc[];
extern const char __a32_imalloc_HeapMinimize[];

#define WCE_A32_VTABLE_ENTRY(name, branch_word) \
    "__a32_imalloc_" #name ":\n" \
    "    .long 0xE59FC008\n" /* ldr  r12, [pc, #8] */ \
    "    .long 0xE31D0004\n" /* tst  sp, #4 */ \
    "    .long 0x012FFF1C\n" /* bxeq r12 */ \
    "    .long " #branch_word "\n" /* b __a32_imalloc_align_call0 */ \
    "    .long ShellMalloc_" #name "\n"

__asm__(
    ".section .text.wce_imalloc_a32,\"ax\"\n"
    ".p2align 2\n"
    "__a32_imalloc_align_call0:\n"
    "    .long 0xE52DE004\n" /* push {lr} */
    "    .long 0xE12FFF3C\n" /* blx  r12 */
    "    .long 0xE49DE004\n" /* pop  {lr} */
    "    .long 0xE12FFF1E\n" /* bx   lr */
    WCE_A32_VTABLE_ENTRY(QueryInterface, 0xEAFFFFF7)
    WCE_A32_VTABLE_ENTRY(AddRef,         0xEAFFFFF2)
    WCE_A32_VTABLE_ENTRY(Release,        0xEAFFFFED)
    WCE_A32_VTABLE_ENTRY(Alloc,          0xEAFFFFE8)
    WCE_A32_VTABLE_ENTRY(Realloc,        0xEAFFFFE3)
    WCE_A32_VTABLE_ENTRY(Free,           0xEAFFFFDE)
    WCE_A32_VTABLE_ENTRY(GetSize,        0xEAFFFFD9)
    WCE_A32_VTABLE_ENTRY(DidAlloc,       0xEAFFFFD4)
    WCE_A32_VTABLE_ENTRY(HeapMinimize,   0xEAFFFFCF)
    ".text\n"
);
#undef WCE_A32_VTABLE_ENTRY
} // extern "C"

static WceIMallocVtbl g_mallocVtbl;
static WceIMallocObj g_malloc = { &g_mallocVtbl };

static BOOL CALLBACK InitMallocVtbl(PINIT_ONCE, PVOID, PVOID*)
{
    auto a32 = [](const void* sym) -> const void* {
        return reinterpret_cast<const void*>(
            reinterpret_cast<uintptr_t>(sym) & ~static_cast<uintptr_t>(1));
    };
    g_mallocVtbl.QueryInterface = a32(__a32_imalloc_QueryInterface);
    g_mallocVtbl.AddRef = a32(__a32_imalloc_AddRef);
    g_mallocVtbl.Release = a32(__a32_imalloc_Release);
    g_mallocVtbl.Alloc = a32(__a32_imalloc_Alloc);
    g_mallocVtbl.Realloc = a32(__a32_imalloc_Realloc);
    g_mallocVtbl.Free = a32(__a32_imalloc_Free);
    g_mallocVtbl.GetSize = a32(__a32_imalloc_GetSize);
    g_mallocVtbl.DidAlloc = a32(__a32_imalloc_DidAlloc);
    g_mallocVtbl.HeapMinimize = a32(__a32_imalloc_HeapMinimize);
    return TRUE;
}

static const USHORT kPidlMagic = 0xce51;

// One SHITEMID: cb, magic, UTF-16 path including NUL, then a zero SHITEMID.
static LPCWSTR PidlPath(LPCITEMIDLIST pidl)
{
    if (!pidl)
        return NULL;
    USHORT cb = pidl->mkid.cb;
    if (cb < 6 || cb > 4 + MAX_PATH * sizeof(WCHAR) || cb % 2)
        return NULL;
    const USHORT* words = reinterpret_cast<const USHORT*>(pidl);
    LPCWSTR path = reinterpret_cast<LPCWSTR>(words + 2);
    size_t chars = (cb - 4) / sizeof(WCHAR);
    if (words[1] != kPidlMagic || words[cb / 2] || path[chars - 1] ||
        wmemchr(path, 0, chars - 1))
        return NULL;
    return path;
}

static LPITEMIDLIST MakePidl(LPCWSTR path)
{
    size_t n = wcslen(path);
    if (n >= MAX_PATH)
        return NULL;
    USHORT cb = static_cast<USHORT>(4 + (n + 1) * sizeof(WCHAR));
    USHORT* data = static_cast<USHORT*>(ShellMalloc_Alloc(NULL, cb + sizeof(USHORT)));
    if (!data)
        return NULL;
    data[0] = cb;
    data[1] = kPidlMagic;
    memcpy(data + 2, path, (n + 1) * sizeof(WCHAR));
    data[cb / 2] = 0;
    return reinterpret_cast<LPITEMIDLIST>(data);
}

extern "C" {

#define PATH_FORWARD(ret, name, target, params, args, fallback) \
    ret WINAPI name##_WCE params \
    { \
        auto fn = PathProc<ret (WINAPI*) params>(target); \
        if (fn) return fn args; \
        Missing(); \
        return fallback; \
    }

PATH_FORWARD(BOOL, PathIsValidFileName, "PathIsValidFileName", (LPCWSTR p), (p), FALSE)
PATH_FORWARD(BOOL, PathIsValidPath, "PathIsValidPath", (LPCWSTR p), (p), FALSE)
PATH_FORWARD(void, PathRemoveBlanks, "PathRemoveBlanksW", (LPWSTR p), (p), void())
PATH_FORWARD(void, PathRemoveTrailingSlashes, "PathRemoveTrailingSlashes", (LPWSTR p), (p), void())
PATH_FORWARD(LPWSTR, PathFindExtension, "PathFindExtensionW", (LPCWSTR p), (p), NULL)
PATH_FORWARD(LPWSTR, PathFindFileName, "PathFindFileNameW", (LPCWSTR p), (p), NULL)
PATH_FORWARD(void, PathStripPath, "PathStripPathW", (LPWSTR p), (p), void())
PATH_FORWARD(BOOL, PathCompactSlashes, "PathCompactSlashes", (LPWSTR p), (p), FALSE)
PATH_FORWARD(BOOL, PathCompactPath, "PathCompactPathW", (HDC dc, LPWSTR p, UINT width), (dc, p, width), FALSE)
PATH_FORWARD(BOOL, PathIsDirectory, "PathIsDirectoryW", (LPCWSTR p), (p), FALSE)
PATH_FORWARD(BOOL, PathGetAssociation, "PathGetAssociation", (LPCWSTR p, LPWSTR out), (p, out), FALSE)
PATH_FORWARD(BOOL, PathIsExe, "PathIsExe", (LPCWSTR p), (p), FALSE)
PATH_FORWARD(BOOL, PathIsLink, "PathIsLink", (LPCWSTR p), (p), FALSE)
PATH_FORWARD(BOOL, PathIsExtension, "PathIsExtension", (LPCWSTR p, LPCWSTR ext), (p, ext), FALSE)
PATH_FORWARD(BOOL, PathMakePretty, "PathMakePrettyW", (LPWSTR p), (p), FALSE)
PATH_FORWARD(BOOL, PathFileExists, "PathFileExistsW", (LPCWSTR p), (p), FALSE)
PATH_FORWARD(void, PathRemoveExtension, "PathRemoveExtensionW", (LPWSTR p), (p), void())
PATH_FORWARD(BOOL, PathRemoveFileSpec, "PathRemoveFileSpecW", (LPWSTR p), (p), FALSE)
PATH_FORWARD(void, PathRemoveArgs, "PathRemoveArgsW", (LPWSTR p), (p), void())
PATH_FORWARD(LPWSTR, PathGetArgs, "PathGetArgsW", (LPCWSTR p), (p), NULL)
PATH_FORWARD(BOOL, PathRemoveQuotesAndArgs, "PathRemoveQuotesAndArgs", (LPWSTR p), (p), FALSE)
PATH_FORWARD(BOOL, PathRemoveQuotes, "PathRemoveQuotes", (LPWSTR p), (p), FALSE)
PATH_FORWARD(BOOL, PathMatchSpec, "PathMatchSpecW", (LPCWSTR p, LPCWSTR spec), (p, spec), FALSE)
PATH_FORWARD(BOOL, PathMakeUniqueName, "PathMakeUniqueName",
    (LPCWSTR p, LPCWSTR first, LPCWSTR second, BOOL link, LPWSTR out),
    (p, first, second, link, out), FALSE)
PATH_FORWARD(BOOL, PathIsGUID, "PathIsGUID", (LPCWSTR p), (p), FALSE)
PATH_FORWARD(BOOL, PathIsRemovableDevice, "PathIsRemovableDevice", (LPCWSTR p), (p), FALSE)
PATH_FORWARD(LPWSTR, PathFindRootDevice, "PathFindRootDevice", (LPWSTR p), (p), NULL)
#undef PATH_FORWARD

#define CORE_FORWARD(ret, name, target, params, args, fallback) \
    ret WINAPI name##_WCE params \
    { \
        auto fn = CoreProc<ret (WINAPI*) params>(target); \
        if (fn) return fn args; \
        Missing(); \
        return fallback; \
    }

CORE_FORWARD(DWORD, DLL_SHGetFileInfo, "SHGetFileInfo",
    (LPCWSTR p, DWORD attr, SHFILEINFOW* info, UINT size, UINT flags),
    (p, attr, info, size, flags), 0)
CORE_FORWARD(HBITMAP, SHLoadDIBitmap, "SHLoadDIBitmap", (LPCWSTR p), (p), NULL)
CORE_FORWARD(BOOL, SHCreateShortcut, "SHCreateShortcut", (LPWSTR p, LPWSTR target), (p, target), FALSE)
CORE_FORWARD(BOOL, SHGetShortcutTarget, "SHGetShortcutTarget", (LPCWSTR p, LPWSTR out, int size), (p, out, size), FALSE)
CORE_FORWARD(void, SHAddToRecentDocs, "SHAddToRecentDocs", (UINT flags, LPCVOID data), (flags, data), void())
CORE_FORWARD(BOOL, SHCreateShortcutEx, "SHCreateShortcutEx",
    (LPWSTR dir, LPWSTR target, LPWSTR shortcut, LPDWORD size), (dir, target, shortcut, size), FALSE)
CORE_FORWARD(BOOL, SHGetOpenFileName, "GetOpenFileNameW", (OPENFILENAMEW* info), (info), FALSE)
#undef CORE_FORWARD

int WINAPI SHFileOperationW_WCE(SHFILEOPSTRUCTW* op)
{
    if (!op)
        return ERROR_INVALID_PARAMETER;
    static PVOID s_pfn = NULL;
    typedef int (WINAPI* PfnSHFileOperationW)(LPSHFILEOPSTRUCTW);
    PfnSHFileOperationW fn = reinterpret_cast<PfnSHFileOperationW>(
        InterlockedCompareExchangePointer(&s_pfn, NULL, NULL));
    if (!fn)
    {
        HMODULE shell32 = LoadLibraryExW(L"shell32.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
        if (shell32)
        {
            fn = reinterpret_cast<PfnSHFileOperationW>(GetProcAddress(shell32, "SHFileOperationW"));
            if (fn)
                InterlockedCompareExchangePointer(&s_pfn, reinterpret_cast<PVOID>(fn), NULL);
        }
    }
    if (!fn)
    {
        Missing();
        return ERROR_CALL_NOT_IMPLEMENTED;
    }
    auto translateList = [](LPCWSTR zz, WCHAR* out, size_t cap) -> LPCWSTR {
        if (!zz)
            return NULL;
        auto resolve = CoreProc<DWORD (WINAPI*)(LPCWSTR, LPWSTR, DWORD)>("WceclResolveReadPathW");
        if (!resolve)
            return zz;
        size_t pos = 0;
        for (LPCWSTR p = zz; *p; p += wcslen(p) + 1)
        {
            WCHAR host[MAX_PATH * 2];
            DWORD n = resolve(p, host, MAX_PATH * 2);
            LPCWSTR src = (n > 0 && n < MAX_PATH * 2) ? host : p;
            size_t len = wcslen(src);
            if (pos + len + 2 > cap)
                return zz;
            memcpy(out + pos, src, (len + 1) * sizeof(WCHAR));
            pos += len + 1;
        }
        out[pos] = 0;
        return out;
    };
    WCHAR fromBuf[MAX_PATH * 4], toBuf[MAX_PATH * 4];
    SHFILEOPSTRUCTW copy = *op;
    copy.pFrom = translateList(op->pFrom, fromBuf, MAX_PATH * 4);
    copy.pTo = translateList(op->pTo, toBuf, MAX_PATH * 4);
    int rc = fn(&copy);
    op->fAnyOperationsAborted = copy.fAnyOperationsAborted;
    return rc;
}

DWORD WINAPI SHGetFileInfo_WCE(LPCWSTR path, DWORD attr, SHFILEINFOW* info, UINT size, UINT flags)
{
    return DLL_SHGetFileInfo_WCE(path, attr, info, size, flags);
}

HBRUSH WINAPI SHLoadDIBitmapBrush_WCE(LPCWSTR path)
{
    HBITMAP bitmap = SHLoadDIBitmap_WCE(path);
    if (!bitmap)
        return NULL;
    HBRUSH brush = CreatePatternBrush(bitmap);
    DeleteObject(bitmap);
    return brush;
}

BOOL WINAPI DLL_SHGetSpecialFolderPath_WCE(HWND owner, LPWSTR path, int folder, BOOL create)
{
    if (!path)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    path[0] = 0;
    auto fn = CoreProc<BOOL (WINAPI*)(HWND, LPWSTR, int, BOOL)>("SHGetSpecialFolderPath");
    if (fn)
        return fn(owner, path, folder, create);
    LPCWSTR fallback;
    switch (folder & 0xff)
    {
    case CSIDL_DESKTOP: fallback = L"\\"; break;
    case CSIDL_PERSONAL: fallback = L"\\My Documents"; break;
    case CSIDL_PROGRAMS: fallback = L"\\Windows\\Programs"; break;
    case CSIDL_STARTUP: fallback = L"\\Windows\\StartUp"; break;
    case CSIDL_RECENT: fallback = L"\\Windows\\Recent"; break;
    case CSIDL_FAVORITES: fallback = L"\\Windows\\Favorites"; break;
    case CSIDL_FONTS: fallback = L"\\Windows\\Fonts"; break;
    case CSIDL_WINDOWS: case CSIDL_SYSTEM: fallback = L"\\Windows"; break;
    case CSIDL_PROGRAM_FILES: fallback = L"\\Program Files"; break;
    default: SetLastError(ERROR_PATH_NOT_FOUND); return FALSE;
    }
    wcscpy(path, fallback);
    return TRUE;
}

HRESULT WINAPI SHGetMalloc_WCE(IMalloc** allocator)
{
    if (!allocator)
        return E_POINTER;
    static INIT_ONCE once = INIT_ONCE_STATIC_INIT;
    InitOnceExecuteOnce(&once, InitMallocVtbl, NULL, NULL);
    *allocator = reinterpret_cast<IMalloc*>(&g_malloc);
    return S_OK;
}

HRESULT WINAPI SHGetSpecialFolderLocation_WCE(HWND owner, int folder, LPITEMIDLIST* pidl)
{
    if (!pidl)
        return E_POINTER;
    *pidl = NULL;
    WCHAR path[MAX_PATH];
    if (!DLL_SHGetSpecialFolderPath_WCE(owner, path, folder, FALSE))
        return HRESULT_FROM_WIN32(GetLastError());
    *pidl = MakePidl(path);
    return *pidl ? S_OK : E_OUTOFMEMORY;
}

BOOL WINAPI SHGetPathFromIDList_WCE(LPCITEMIDLIST pidl, LPWSTR path)
{
    LPCWSTR source = PidlPath(pidl);
    if (path)
        path[0] = 0;
    return source && SUCCEEDED(CopyPath(path, MAX_PATH, source));
}

BOOL WINAPI ILIsPidl_WCE(LPCITEMIDLIST pidl)
{ return pidl && (!pidl->mkid.cb || PidlPath(pidl)); }
BOOL WINAPI ILIsFileSystemPidl_WCE(LPCITEMIDLIST pidl) { return PidlPath(pidl) != NULL; }
BOOL WINAPI ILIsNameSpacePidl_WCE(LPCITEMIDLIST) { return FALSE; }
BOOL WINAPI ILIsGUIDPidl_WCE(LPCITEMIDLIST) { return FALSE; }
void WINAPI ILFree_WCE(LPITEMIDLIST pidl) { ShellMalloc_Free(NULL, pidl); }

LPITEMIDLIST WINAPI ILCopy_WCE(LPCITEMIDLIST pidl, UINT items)
{
    LPCWSTR path = PidlPath(pidl);
    if (!ILIsPidl_WCE(pidl))
        return NULL;
    // Our filesystem PIDL has one item; IL_ALL is UINT_MAX.
    if (path && items)
        return MakePidl(path);
    USHORT* empty = static_cast<USHORT*>(ShellMalloc_Alloc(NULL, sizeof(USHORT)));
    if (empty)
        *empty = 0;
    return reinterpret_cast<LPITEMIDLIST>(empty);
}

LPITEMIDLIST WINAPI ILConcatenate_WCE(LPCITEMIDLIST first, LPCITEMIDLIST second)
{
    if (!first || !first->mkid.cb)
        return ILCopy_WCE(second, UINT_MAX);
    if (!second || !second->mkid.cb)
        return ILCopy_WCE(first, UINT_MAX);
    LPCWSTR a = PidlPath(first), b = PidlPath(second);
    if (!a || !b)
        return NULL;
    WCHAR joined[MAX_PATH], normalized[MAX_PATH];
    size_t n = wcslen(a);
    while (IsSep(*b))
        ++b;
    bool separator = n && !IsSep(a[n - 1]) && *b;
    if (n + separator + wcslen(b) >= MAX_PATH)
        return NULL;
    memcpy(joined, a, n * sizeof(WCHAR));
    if (separator)
        joined[n++] = L'\\';
    wcscpy(joined + n, b);
    return Canonicalize(normalized, joined) ? MakePidl(normalized) : NULL;
}

BOOL WINAPI ILIsRemovableDevice_WCE(LPCITEMIDLIST pidl)
{
    LPCWSTR path = PidlPath(pidl);
    return path ? PathIsRemovableDevice_WCE(path) : FALSE;
}

BOOL WINAPI ILRealPathFromPidl_WCE(LPCITEMIDLIST pidl, LPWSTR path)
{
    return SHGetPathFromIDList_WCE(pidl, path);
}

LPCWSTR WINAPI ILGetFileSystemPidlData_WCE(LPCITEMIDLIST pidl)
{
    return PidlPath(pidl);
}

BOOL WINAPI SHGetDocumentsFolder_WCE(LPCWSTR, LPWSTR path)
{
    return DLL_SHGetSpecialFolderPath_WCE(NULL, path, CSIDL_PERSONAL, FALSE);
}

LONG WINAPI SHRegQuerySZEx_WCE(HKEY root, LPCWSTR subkey, LPCWSTR value, LPWSTR out, LPDWORD bytes)
{
    if (!bytes || (out && (*bytes < sizeof(WCHAR) || *bytes % sizeof(WCHAR))))
        return ERROR_INVALID_PARAMETER;
    DWORD capacity = *bytes;
    if (out)
        out[0] = 0;
    HKEY key;
    auto regOpen = CoreProc<LONG (WINAPI*)(HKEY, LPCWSTR, DWORD, REGSAM, PHKEY)>("RegOpenKeyExW");
    auto regQuery = CoreProc<LONG (WINAPI*)(HKEY, LPCWSTR, LPDWORD, LPDWORD, LPBYTE, LPDWORD)>("RegQueryValueExW");
    auto regClose = CoreProc<LONG (WINAPI*)(HKEY)>("RegCloseKey");
    LONG rc = regOpen ? regOpen(root, subkey, 0, KEY_QUERY_VALUE, &key)
                      : RegOpenKeyExW(root, subkey, 0, KEY_QUERY_VALUE, &key);
    if (rc != ERROR_SUCCESS)
        return rc;
    DWORD type = 0;
    rc = regQuery ? regQuery(key, value, NULL, &type, reinterpret_cast<LPBYTE>(out), bytes)
                  : RegQueryValueExW(key, value, NULL, &type, reinterpret_cast<LPBYTE>(out), bytes);
    if (regClose)
        regClose(key);
    else
        RegCloseKey(key);
    if (rc == ERROR_SUCCESS && type != REG_SZ && type != REG_EXPAND_SZ)
        rc = ERROR_INVALID_DATATYPE;
    if (out)
    {
        DWORD end = *bytes / sizeof(WCHAR);
        if (end >= capacity / sizeof(WCHAR))
            end = capacity / sizeof(WCHAR) - 1;
        out[end] = 0;
        if (rc != ERROR_SUCCESS)
            out[0] = 0;
    }
    return rc;
}

LONG WINAPI SHRegQuerySZ_WCE(HKEY root, LPCWSTR subkey, LPCWSTR value, LPWSTR out, DWORD chars)
{
    if (chars > MAXDWORD / sizeof(WCHAR))
        return ERROR_INVALID_PARAMETER;
    DWORD bytes = chars * sizeof(WCHAR);
    return SHRegQuerySZEx_WCE(root, subkey, value, out, &bytes);
}

BOOL WINAPI SHCenterWindow_WCE(HWND window, HWND parent)
{
    RECT bounds, rect;
    if (!GetWindowRect(window, &rect))
        return FALSE;
    if (!parent)
        parent = GetParent(window);
    if (!parent || !GetWindowRect(parent, &bounds))
    {
        if (!SystemParametersInfoW(SPI_GETWORKAREA, 0, &bounds, 0))
            return FALSE;
    }
    int x = bounds.left + ((bounds.right - bounds.left) - (rect.right - rect.left)) / 2;
    int y = bounds.top + ((bounds.bottom - bounds.top) - (rect.bottom - rect.top)) / 2;
    if (GetWindowLongW(window, GWL_STYLE) & WS_CHILD)
    {
        POINT point = {x, y};
        ScreenToClient(GetParent(window), &point);
        x = point.x;
        y = point.y;
    }
    return SetWindowPos(window, NULL, x, y, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
}

BOOL WINAPI SHCanonicalizePath_WCE(LPWSTR out, LPCWSTR input)
{
    return Canonicalize(out, input);
}

HRESULT WINAPI StrRetToBufW_WCE(STRRET* value, LPCITEMIDLIST pidl, LPWSTR out, UINT chars)
{
    if (!value || !out || !chars)
        return E_INVALIDARG;
    out[0] = 0;
    if (value->uType == STRRET_WSTR)
    {
        HRESULT hr = CopyPath(out, chars, value->pOleStr);
        // STRRET_WSTR is owned by the caller's shell allocator.
        ShellMalloc_Free(NULL, value->pOleStr);
        value->pOleStr = NULL;
        return hr;
    }
    LPCSTR source;
    size_t limit;
    if (value->uType == STRRET_CSTR)
    {
        source = value->cStr;
        limit = sizeof(value->cStr);
    }
    else if (value->uType == STRRET_OFFSET && pidl && value->uOffset < pidl->mkid.cb)
    {
        source = reinterpret_cast<LPCSTR>(pidl) + value->uOffset;
        limit = pidl->mkid.cb - value->uOffset;
    }
    else
        return E_INVALIDARG;
    const char* end = static_cast<const char*>(memchr(source, 0, limit));
    if (!end)
        return E_INVALIDARG;
    int required = MultiByteToWideChar(CP_ACP, 0, source, static_cast<int>(end - source + 1), NULL, 0);
    if (!required)
        return HRESULT_FROM_WIN32(GetLastError());
    if (static_cast<UINT>(required) > chars)
        return HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER);
    return MultiByteToWideChar(CP_ACP, 0, source, -1, out, required) ? S_OK : HRESULT_FROM_WIN32(GetLastError());
}

void WINAPI SHFlushCache_WCE() { }
BOOL WINAPI SHRemoveFontResource_WCE(LPCWSTR path)
{
    auto fn = CoreProc<BOOL (WINAPI*)(LPCWSTR)>("RemoveFontResourceW");
    return fn ? fn(path) : RemoveFontResourceW(path);
}
BOOL WINAPI DLL_SHRemoveFontResource_WCE(LPCWSTR path, UINT flags)
{ return RemoveFontResourceExW(path, flags, NULL); }
BOOL WINAPI SHIsFileOperationRestricted_WCE(LPCWSTR, LPCWSTR) { return FALSE; }
BOOL WINAPI SHIsFileOperationRestrictedEx_WCE(LPCWSTR, LPCWSTR, BOOL) { return FALSE; }
BOOL WINAPI SHIsRestrictedProcess_WCE() { return FALSE; }
BOOL WINAPI PathIsRestricted_WCE(LPCWSTR) { return FALSE; }
BOOL WINAPI PathIsRestrictedEx_WCE(LPCWSTR, int) { return FALSE; }
HRESULT WINAPI SHGetCEString_WCE(DWORD, LPWSTR out)
{
    if (!out) return E_POINTER;
    out[0] = 0;
    return E_NOTIMPL;
}
HRESULT WINAPI SHUnpackDirID_WCE(LPWSTR, DWORD chars, LPWSTR out)
{
    if (!out || !chars) return E_INVALIDARG;
    out[0] = 0;
    return E_NOTIMPL;
}
void WINAPI SHShowOutOfMemory_WCE(HWND owner)
{
    MessageBoxW(owner, L"Not enough memory to complete this operation.", L"Windows", MB_OK | MB_ICONERROR);
}

BOOL WINAPI SHSetSystemEUDCFont_WCE(LPCWSTR) { return Missing(); }
HRESULT WINAPI DoDragDrop_WCE(IDataObject*, IDropSource*, DWORD, DWORD* effect)
{
    if (effect) *effect = DROPEFFECT_NONE;
    return E_NOTIMPL;
}
HRESULT WINAPI RegisterDragDrop_WCE(HWND, IDropTarget*) { return E_NOTIMPL; }
HRESULT WINAPI RevokeDragDrop_WCE(HWND) { return E_NOTIMPL; }
HRESULT WINAPI SHGetDesktopFolder_WCE(IShellFolder** folder)
{
    if (!folder) return E_POINTER;
    *folder = NULL;
    return E_NOTIMPL;
}
HRESULT WINAPI DllCanUnloadNow_WCE() { return S_FALSE; }
HRESULT WINAPI DllGetClassObject_WCE(REFCLSID, REFIID, void** object)
{
    if (!object) return E_POINTER;
    *object = NULL;
    return CLASS_E_CLASSNOTAVAILABLE;
}
HRESULT WINAPI SHBindToParent_WCE(LPCITEMIDLIST, REFIID, void** parent, LPCITEMIDLIST* child)
{
    if (child) *child = NULL;
    if (!parent) return E_POINTER;
    *parent = NULL;
    return E_NOTIMPL;
}
LPITEMIDLIST WINAPI SHBrowseForFolder_WCE(BROWSEINFOW*) { Missing(); return NULL; }

// These private CE host services have no desktop counterpart.
BOOL WINAPI Host_ShowFileError_WCE() { return Missing(); }
HWND WINAPI Host_FindBigDaddy_WCE() { return NULL; }
BOOL WINAPI Host_MaxWindow_WCE() { return Missing(); }
HANDLE WINAPI Host_OpenPositionDB_WCE() { Missing(); return NULL; }
BOOL WINAPI Host_CheckStack_WCE() { return Missing(); }
int WINAPI Host_MessageBox_WCE() { Missing(); return 0; }
BOOL WINAPI Host_Exec_WCE() { return Missing(); }
LPWSTR WINAPI Host_ShortcutGetArgs_WCE() { Missing(); return NULL; }
BOOL WINAPI Host_ShortcutRemoveArgs_WCE() { return Missing(); }

} // extern "C"
