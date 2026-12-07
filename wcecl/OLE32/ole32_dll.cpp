// Native ARMNT WinCE OLE shim, built as wce32.dll.
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <ole2.h>
#include <string.h>

// Legacy ole32 export omitted from current SDK headers.
extern "C" HRESULT WINAPI CoSetState(IUnknown* state);

static BOOL CALLBACK InitSystemOle32(PINIT_ONCE, PVOID, PVOID* context)
{
    HMODULE module = LoadLibraryExW(L"ole32.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!module)
    {
        WCHAR path[MAX_PATH];
        UINT length = GetSystemDirectoryW(path, MAX_PATH);
        static const WCHAR suffix[] = L"\\ole32.dll";
        if (length && length + ARRAYSIZE(suffix) <= MAX_PATH)
        {
            memcpy(path + length, suffix, sizeof(suffix));
            module = LoadLibraryExW(path, NULL, 0);
        }
    }
    *context = module;
    return TRUE;
}

static HMODULE SystemOle32()
{
    static INIT_ONCE once = INIT_ONCE_STATIC_INIT;
    PVOID context = NULL;
    InitOnceExecuteOnce(&once, InitSystemOle32, NULL, &context);
    return static_cast<HMODULE>(context);
}

static void* ResolveProc(void* volatile* cache, LPCSTR name, bool core = false)
{
    void* proc = InterlockedCompareExchangePointer(cache, NULL, NULL);
    if (proc)
        return proc;
    HMODULE module = core ? GetModuleHandleW(L"COREDLL.dll") : SystemOle32();
    if (!module)
        return NULL;
    proc = reinterpret_cast<void*>(GetProcAddress(module, name));
    if (proc)
    {
        void* previous = InterlockedCompareExchangePointer(cache, proc, NULL);
        if (previous)
            proc = previous;
    }
    return proc;
}

static LPCWSTR ResolveReadPath(LPCWSTR path, WCHAR (&host)[MAX_PATH * 2])
{
    if (!path)
        return path;
    using Fn = DWORD (WINAPI*)(LPCWSTR, LPWSTR, DWORD);
    static PVOID cache = NULL;
    auto fn = reinterpret_cast<Fn>(ResolveProc(&cache, "WceclResolveReadPathW", true));
    if (fn)
    {
        DWORD length = fn(path, host, ARRAYSIZE(host));
        if (length && length < ARRAYSIZE(host))
            return host;
    }
    return path;
}

#define FORWARD(ret, name, params, args, missing) \
    extern "C" ret WINAPI name##_WCE params \
    { \
        static PVOID cache = NULL; \
        auto fn = reinterpret_cast<decltype(&::name)>(ResolveProc(&cache, #name)); \
        if (fn) return fn args; \
        SetLastError(ERROR_CALL_NOT_IMPLEMENTED); \
        return missing; \
    }

extern "C" BOOL APIENTRY DllMain(HMODULE, DWORD, LPVOID) { return TRUE; }

extern "C" SIZE_T WINAPI CoTaskMemSize_WCE(LPVOID pv)
{
    if (!pv)
        return static_cast<SIZE_T>(-1);
    static PVOID cache = NULL;
    auto fn = reinterpret_cast<decltype(&::CoGetMalloc)>(ResolveProc(&cache, "CoGetMalloc"));
    IMalloc* allocator = NULL;
    if (!fn || FAILED(fn(1, &allocator)))
        return static_cast<SIZE_T>(-1);
    SIZE_T size = allocator->GetSize(pv);
    allocator->Release();
    return size;
}

extern "C" HINSTANCE WINAPI CoLoadLibrary_WCE(LPOLESTR name, BOOL autoFree)
{
    // The CE loader applies PE patching and VFS translation to bundled servers.
    static PVOID coreCache = NULL;
    auto load = reinterpret_cast<decltype(&::LoadLibraryW)>(ResolveProc(&coreCache, "LoadLibraryW", true));
    if (load)
    {
        HMODULE module = load(name);
        if (module)
            return module;
    }
    static PVOID cache = NULL;
    auto fn = reinterpret_cast<decltype(&::CoLoadLibrary)>(ResolveProc(&cache, "CoLoadLibrary"));
    return fn ? fn(name, autoFree) : NULL;
}

extern "C" void WINAPI CoFreeLibrary_WCE(HINSTANCE instance)
{
    ::FreeLibrary(instance);
}

extern "C" HRESULT WINAPI GetClassFile_WCE(LPCOLESTR filename, CLSID* clsid)
{
    static PVOID cache = NULL;
    auto fn = reinterpret_cast<decltype(&::GetClassFile)>(ResolveProc(&cache, "GetClassFile"));
    if (!fn)
        return E_NOTIMPL;
    WCHAR host[MAX_PATH * 2];
    return fn(ResolveReadPath(filename, host), clsid);
}

extern "C" HRESULT WINAPI StgCreateDocfile_WCE(const WCHAR* name, DWORD mode,
                                              DWORD reserved, IStorage** storage)
{
    static PVOID cache = NULL;
    auto fn = reinterpret_cast<decltype(&::StgCreateDocfile)>(ResolveProc(&cache, "StgCreateDocfile"));
    if (!fn)
        return E_NOTIMPL;
    WCHAR host[MAX_PATH * 2];
    return fn(ResolveReadPath(name, host), mode, reserved, storage);
}

extern "C" HRESULT WINAPI StgOpenStorage_WCE(const WCHAR* name, IStorage* priority,
                                            DWORD mode, SNB exclude, DWORD reserved,
                                            IStorage** storage)
{
    static PVOID cache = NULL;
    auto fn = reinterpret_cast<decltype(&::StgOpenStorage)>(ResolveProc(&cache, "StgOpenStorage"));
    if (!fn)
        return E_NOTIMPL;
    WCHAR host[MAX_PATH * 2];
    return fn(ResolveReadPath(name, host), priority, mode, exclude, reserved, storage);
}

FORWARD(HRESULT, CLSIDFromProgID,
    (LPCOLESTR lpszProgID, LPCLSID lpclsid),
    (lpszProgID, lpclsid), E_NOTIMPL)

FORWARD(HRESULT, CLSIDFromString,
    (LPCOLESTR lpsz, LPCLSID pclsid),
    (lpsz, pclsid), E_NOTIMPL)

FORWARD(HRESULT, CoCreateInstance,
    (REFCLSID rclsid, LPUNKNOWN pUnkOuter, DWORD dwClsContext, REFIID riid, LPVOID *ppv),
    (rclsid, pUnkOuter, dwClsContext, riid, ppv), E_NOTIMPL)

FORWARD(void, CoFreeUnusedLibraries,
    (),
    (), )

FORWARD(void, CoFreeUnusedLibrariesEx,
    (DWORD dwUnloadDelay, DWORD dwReserved),
    (dwUnloadDelay, dwReserved), )

FORWARD(HRESULT, CoGetClassObject,
    (REFCLSID rclsid, DWORD dwClsContext, LPVOID pvReserved, REFIID riid, LPVOID *ppv),
    (rclsid, dwClsContext, pvReserved, riid, ppv), E_NOTIMPL)

FORWARD(HRESULT, CoInitializeEx,
    (LPVOID pvReserved, DWORD dwCoInit),
    (pvReserved, dwCoInit), E_NOTIMPL)

FORWARD(HRESULT, CoSetState,
    (IUnknown* state),
    (state), E_NOTIMPL)

FORWARD(LPVOID, CoTaskMemAlloc,
    (SIZE_T cb),
    (cb), NULL)

FORWARD(void, CoTaskMemFree,
    (LPVOID pv),
    (pv), )

FORWARD(LPVOID, CoTaskMemRealloc,
    (LPVOID pv, SIZE_T cb),
    (pv, cb), NULL)

FORWARD(void, CoUninitialize,
    (),
    (), )

FORWARD(HRESULT, CreateBindCtx,
    (DWORD reserved, LPBC *ppbc),
    (reserved, ppbc), E_NOTIMPL)

FORWARD(HRESULT, CreateOleAdviseHolder,
    (LPOLEADVISEHOLDER *ppOAHolder),
    (ppOAHolder), E_NOTIMPL)

FORWARD(HRESULT, CreateStreamOnHGlobal,
    (HGLOBAL hGlobal, WINBOOL fDeleteOnRelease, LPSTREAM *ppstm),
    (hGlobal, fDeleteOnRelease, ppstm), E_NOTIMPL)

FORWARD(HRESULT, GetHGlobalFromStream,
    (LPSTREAM pstm, HGLOBAL *phglobal),
    (pstm, phglobal), E_NOTIMPL)

FORWARD(HRESULT, OleCreate,
    (REFCLSID rclsid, REFIID riid, DWORD renderopt, LPFORMATETC pFormatEtc, LPOLECLIENTSITE pClientSite, LPSTORAGE pStg, LPVOID *ppvObj),
    (rclsid, riid, renderopt, pFormatEtc, pClientSite, pStg, ppvObj), E_NOTIMPL)

FORWARD(HRESULT, OleDraw,
    (LPUNKNOWN pUnknown, DWORD dwAspect, HDC hdcDraw, LPCRECT lprcBounds),
    (pUnknown, dwAspect, hdcDraw, lprcBounds), E_NOTIMPL)

FORWARD(WINBOOL, OleIsRunning,
    (LPOLEOBJECT pObject),
    (pObject), FALSE)

FORWARD(HRESULT, OleRun,
    (LPUNKNOWN pUnknown),
    (pUnknown), E_NOTIMPL)

FORWARD(HRESULT, OleSave,
    (LPPERSISTSTORAGE pPS, LPSTORAGE pStg, WINBOOL fSameAsLoad),
    (pPS, pStg, fSameAsLoad), E_NOTIMPL)

FORWARD(HRESULT, OleSetContainedObject,
    (LPUNKNOWN pUnknown, WINBOOL fContained),
    (pUnknown, fContained), E_NOTIMPL)

FORWARD(HRESULT, OleSetMenuDescriptor,
    (HOLEMENU holemenu, HWND hwndFrame, HWND hwndActiveObject, LPOLEINPLACEFRAME lpFrame, LPOLEINPLACEACTIVEOBJECT lpActiveObj),
    (holemenu, hwndFrame, hwndActiveObject, lpFrame, lpActiveObj), E_NOTIMPL)

FORWARD(HRESULT, ProgIDFromCLSID,
    (REFCLSID clsid, LPOLESTR *lplpszProgID),
    (clsid, lplpszProgID), E_NOTIMPL)

FORWARD(HRESULT, ReadClassStg,
    (LPSTORAGE pStg, CLSID *pclsid),
    (pStg, pclsid), E_NOTIMPL)

FORWARD(HRESULT, ReadClassStm,
    (LPSTREAM pStm, CLSID *pclsid),
    (pStm, pclsid), E_NOTIMPL)

FORWARD(void, ReleaseStgMedium,
    (LPSTGMEDIUM medium),
    (medium), )

FORWARD(HRESULT, StgCreateDocfileOnILockBytes,
    (ILockBytes *plkbyt, DWORD grfMode, DWORD reserved, IStorage **ppstgOpen),
    (plkbyt, grfMode, reserved, ppstgOpen), E_NOTIMPL)

FORWARD(HRESULT, StgOpenStorageOnILockBytes,
    (ILockBytes *plkbyt, IStorage *pstgPriority, DWORD grfMode, SNB snbExclude, DWORD reserved, IStorage **ppstgOpen),
    (plkbyt, pstgPriority, grfMode, snbExclude, reserved, ppstgOpen), E_NOTIMPL)

FORWARD(HRESULT, StringFromCLSID,
    (REFCLSID rclsid, LPOLESTR *lplpsz),
    (rclsid, lplpsz), E_NOTIMPL)

FORWARD(int, StringFromGUID2,
    (REFGUID rguid, LPOLESTR lpsz, int cchMax),
    (rguid, lpsz, cchMax), 0)

FORWARD(HRESULT, StringFromIID,
    (REFIID rclsid, LPOLESTR *lplpsz),
    (rclsid, lplpsz), E_NOTIMPL)

FORWARD(HRESULT, WriteClassStg,
    (LPSTORAGE pStg, REFCLSID rclsid),
    (pStg, rclsid), E_NOTIMPL)

FORWARD(HRESULT, WriteClassStm,
    (LPSTREAM pStm, REFCLSID rclsid),
    (pStm, rclsid), E_NOTIMPL)

FORWARD(HRESULT, CoCreateGuid,
    (GUID *pguid),
    (pguid), E_NOTIMPL)

#undef FORWARD
