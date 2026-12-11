// Native ARMNT WinCE URLMON shim, built as wceurl.dll.
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <urlmon.h>
#include <string.h>

#include "wce_dynload.h"

// Legacy exports omitted from current SDK headers.
extern "C" HRESULT WINAPI AsyncGetClassBits(REFCLSID rclsid, LPCWSTR type,
    LPCWSTR extension, DWORD versionMS, DWORD versionLS, LPCWSTR codeBase,
    IBindCtx* context, DWORD classContext, REFIID riid, DWORD flags);
extern "C" HRESULT WINAPI BindAsyncMoniker(IMoniker* moniker, DWORD options,
    IBindStatusCallback* callback, REFIID riid, void** result);
extern "C" HRESULT WINAPI GetMarkOfTheWeb(LPCSTR url, LPCSTR file, DWORD flags, LPSTR* mark);
extern "C" DWORD WINAPI UrlMkBuildVersion();

WCE_DEFINE_SYSTEM_DLL_LOADER(SystemUrlmon, L"urlmon.dll")

#define FORWARD(ret, name, params, args, missing) \
    extern "C" ret WINAPI name##_WCE params \
    { \
        auto fn = reinterpret_cast<decltype(&::name)>(WCE_RESOLVE_PROC_CACHED(SystemUrlmon(), #name)); \
        if (fn) return fn args; \
        SetLastError(ERROR_CALL_NOT_IMPLEMENTED); \
        return missing; \
    }

extern "C" BOOL APIENTRY DllMain(HMODULE, DWORD, LPVOID) { return TRUE; }

extern "C" HRESULT WINAPI RegisterMediaTypesW_WCE(UINT cTypes,
    const LPCWSTR* rgszTypes, CLIPFORMAT* rgcfTypes)
{
    auto fn = reinterpret_cast<decltype(&::RegisterMediaTypes)>(
        WCE_RESOLVE_PROC_CACHED(SystemUrlmon(), "RegisterMediaTypes"));
    if (!fn)
        return E_NOTIMPL;
    if (!cTypes)
        return fn(0, NULL, rgcfTypes);
    if (!rgszTypes || cTypes > static_cast<SIZE_T>(-1) / sizeof(LPSTR))
        return E_INVALIDARG;
    HANDLE heap = GetProcessHeap();
    auto types = static_cast<LPSTR*>(HeapAlloc(heap, HEAP_ZERO_MEMORY, cTypes * sizeof(LPSTR)));
    if (!types)
        return E_OUTOFMEMORY;
    HRESULT hr = S_OK;
    for (UINT i = 0; i < cTypes; ++i)
    {
        int length = WideCharToMultiByte(CP_ACP, 0, rgszTypes[i], -1, NULL, 0, NULL, NULL);
        if (!length)
        {
            hr = HRESULT_FROM_WIN32(GetLastError());
            break;
        }
        types[i] = static_cast<LPSTR>(HeapAlloc(heap, 0, length));
        if (!types[i])
        {
            hr = E_OUTOFMEMORY;
            break;
        }
        if (!WideCharToMultiByte(CP_ACP, 0, rgszTypes[i], -1, types[i], length, NULL, NULL))
        {
            hr = HRESULT_FROM_WIN32(GetLastError());
            break;
        }
    }
    if (SUCCEEDED(hr))
        hr = fn(cTypes, types, rgcfTypes);
    for (UINT i = 0; i < cTypes; ++i)
        if (types[i])
            HeapFree(heap, 0, types[i]);
    HeapFree(heap, 0, types);
    return hr;
}

extern "C" HRESULT WINAPI URLDownloadToFileW_WCE(LPUNKNOWN caller, LPCWSTR url,
    LPCWSTR filename, DWORD reserved, LPBINDSTATUSCALLBACK callback)
{
    auto fn = reinterpret_cast<decltype(&::URLDownloadToFileW)>(
        WCE_RESOLVE_PROC_CACHED(SystemUrlmon(), "URLDownloadToFileW"));
    if (!fn)
        return E_NOTIMPL;
    WCHAR hostBuf[1024];
    LPCWSTR target = filename ? WceResolveReadPathBufViaCoredllW(filename, hostBuf, 1024) : NULL;
    return fn(caller, url, target, reserved, callback);
}

extern "C" HRESULT WINAPI URLDownloadToFileA_WCE(LPUNKNOWN caller, LPCSTR url,
    LPCSTR filename, DWORD reserved, LPBINDSTATUSCALLBACK callback)
{
    auto fn = reinterpret_cast<decltype(&::URLDownloadToFileA)>(
        WCE_RESOLVE_PROC_CACHED(SystemUrlmon(), "URLDownloadToFileA"));
    if (!fn)
        return E_NOTIMPL;
    char hostBuf[1024];
    LPCSTR target = filename ? WceResolveReadPathBufViaCoredllA(filename, hostBuf, 1024) : NULL;
    return fn(caller, url, target, reserved, callback);
}

FORWARD(HRESULT, AsyncGetClassBits,
    (REFCLSID rclsid, LPCWSTR type, LPCWSTR extension, DWORD versionMS, DWORD versionLS,
     LPCWSTR codeBase, IBindCtx* context, DWORD classContext, REFIID riid, DWORD flags),
    (rclsid, type, extension, versionMS, versionLS, codeBase, context, classContext, riid, flags), E_NOTIMPL)

FORWARD(HRESULT, AsyncInstallDistributionUnit,
    (LPCWSTR unit, LPCWSTR type, LPCWSTR extension, DWORD versionMS, DWORD versionLS,
     LPCWSTR url, IBindCtx* context, LPVOID reserved, DWORD flags),
    (unit, type, extension, versionMS, versionLS, url, context, reserved, flags), E_NOTIMPL)

FORWARD(HRESULT, BindAsyncMoniker,
    (IMoniker* moniker, DWORD options, IBindStatusCallback* callback, REFIID riid, void** result),
    (moniker, options, callback, riid, result), E_NOTIMPL)

FORWARD(HRESULT, CoGetClassObjectFromURL,
    (REFCLSID rclsid, LPCWSTR code, DWORD versionMS, DWORD versionLS, LPCWSTR type,
     LPBINDCTX context, DWORD classContext, LPVOID reserved, REFIID riid, LPVOID* result),
    (rclsid, code, versionMS, versionLS, type, context, classContext, reserved, riid, result), E_NOTIMPL)

FORWARD(HRESULT, CoInternetCombineUrl,
    (LPCWSTR base, LPCWSTR relative, DWORD flags, LPWSTR result, DWORD capacity, DWORD* length, DWORD reserved),
    (base, relative, flags, result, capacity, length, reserved), E_NOTIMPL)

FORWARD(HRESULT, CoInternetCompareUrl,
    (LPCWSTR first, LPCWSTR second, DWORD flags), (first, second, flags), E_NOTIMPL)

FORWARD(HRESULT, CoInternetCreateSecurityManager,
    (IServiceProvider* provider, IInternetSecurityManager** manager, DWORD reserved),
    (provider, manager, reserved), E_NOTIMPL)

FORWARD(HRESULT, CoInternetCreateZoneManager,
    (IServiceProvider* provider, IInternetZoneManager** manager, DWORD reserved),
    (provider, manager, reserved), E_NOTIMPL)

FORWARD(HRESULT, CoInternetGetProtocolFlags,
    (LPCWSTR url, DWORD* flags, DWORD reserved), (url, flags, reserved), E_NOTIMPL)

FORWARD(HRESULT, CoInternetGetSecurityUrl,
    (LPCWSTR url, LPWSTR* result, PSUACTION action, DWORD reserved),
    (url, result, action, reserved), E_NOTIMPL)

FORWARD(HRESULT, CoInternetGetSession,
    (DWORD mode, IInternetSession** session, DWORD reserved), (mode, session, reserved), E_NOTIMPL)

FORWARD(HRESULT, CoInternetParseUrl,
    (LPCWSTR url, PARSEACTION action, DWORD flags, LPWSTR result, DWORD capacity, DWORD* length, DWORD reserved),
    (url, action, flags, result, capacity, length, reserved), E_NOTIMPL)

FORWARD(HRESULT, CoInternetQueryInfo,
    (LPCWSTR url, QUERYOPTION option, DWORD flags, LPVOID buffer, DWORD capacity, DWORD* length, DWORD reserved),
    (url, option, flags, buffer, capacity, length, reserved), E_NOTIMPL)

FORWARD(HRESULT, CompareSecurityIds,
    (BYTE* first, DWORD firstLength, BYTE* second, DWORD secondLength, DWORD reserved),
    (first, firstLength, second, secondLength, reserved), E_NOTIMPL)

FORWARD(HRESULT, CopyBindInfo,
    (const BINDINFO* source, BINDINFO* dest), (source, dest), E_NOTIMPL)

FORWARD(HRESULT, CopyStgMedium,
    (const STGMEDIUM* source, STGMEDIUM* dest), (source, dest), E_NOTIMPL)

FORWARD(HRESULT, CreateAsyncBindCtx,
    (DWORD reserved, IBindStatusCallback* callback, IEnumFORMATETC* formats, IBindCtx** context),
    (reserved, callback, formats, context), E_NOTIMPL)

FORWARD(HRESULT, CreateAsyncBindCtxEx,
    (IBindCtx* base, DWORD options, IBindStatusCallback* callback,
     IEnumFORMATETC* formats, IBindCtx** context, DWORD reserved),
    (base, options, callback, formats, context, reserved), E_NOTIMPL)

FORWARD(HRESULT, CreateFormatEnumerator,
    (UINT count, FORMATETC* formats, IEnumFORMATETC** enumerator), (count, formats, enumerator), E_NOTIMPL)

FORWARD(HRESULT, CreateURLMoniker,
    (LPMONIKER context, LPCWSTR url, LPMONIKER* moniker), (context, url, moniker), E_NOTIMPL)

FORWARD(HRESULT, CreateURLMonikerEx,
    (LPMONIKER context, LPCWSTR url, LPMONIKER* moniker, DWORD flags),
    (context, url, moniker, flags), E_NOTIMPL)

FORWARD(HRESULT, DllCanUnloadNow, (), (), S_FALSE)

FORWARD(HRESULT, DllGetClassObject,
    (REFCLSID rclsid, REFIID riid, LPVOID* result), (rclsid, riid, result), E_NOTIMPL)

FORWARD(HRESULT, FindMediaType,
    (LPCSTR type, CLIPFORMAT* format), (type, format), E_NOTIMPL)

FORWARD(HRESULT, FindMediaTypeClass,
    (LPBC context, LPCSTR type, CLSID* clsid, DWORD reserved), (context, type, clsid, reserved), E_NOTIMPL)

FORWARD(HRESULT, FindMimeFromData,
    (LPBC context, LPCWSTR url, LPVOID buffer, DWORD size, LPCWSTR proposed,
     DWORD flags, LPWSTR* mime, DWORD reserved),
    (context, url, buffer, size, proposed, flags, mime, reserved), E_NOTIMPL)

FORWARD(HRESULT, GetClassFileOrMime,
    (LPBC context, LPCWSTR filename, LPVOID buffer, DWORD size,
     LPCWSTR mime, DWORD reserved, CLSID* clsid),
    (context, filename, buffer, size, mime, reserved, clsid), E_NOTIMPL)

FORWARD(HRESULT, GetClassURL, (LPCWSTR url, CLSID* clsid), (url, clsid), E_NOTIMPL)

FORWARD(HRESULT, GetMarkOfTheWeb,
    (LPCSTR url, LPCSTR file, DWORD flags, LPSTR* mark), (url, file, flags, mark), E_NOTIMPL)

FORWARD(HRESULT, IsAsyncMoniker, (IMoniker* moniker), (moniker), E_NOTIMPL)

FORWARD(HRESULT, IsValidURL,
    (LPBC context, LPCWSTR url, DWORD reserved), (context, url, reserved), E_NOTIMPL)

FORWARD(HRESULT, MkParseDisplayNameEx,
    (IBindCtx* context, LPCWSTR name, ULONG* eaten, LPMONIKER* moniker),
    (context, name, eaten, moniker), E_NOTIMPL)

FORWARD(HRESULT, ObtainUserAgentString,
    (DWORD option, LPSTR buffer, DWORD* size), (option, buffer, size), E_NOTIMPL)

FORWARD(HRESULT, RegisterBindStatusCallback,
    (LPBC context, IBindStatusCallback* callback, IBindStatusCallback** previous, DWORD reserved),
    (context, callback, previous, reserved), E_NOTIMPL)

FORWARD(HRESULT, RegisterFormatEnumerator,
    (LPBC context, IEnumFORMATETC* formats, DWORD reserved), (context, formats, reserved), E_NOTIMPL)

FORWARD(HRESULT, RegisterMediaTypeClass,
    (LPBC context, UINT count, const LPCSTR* types, CLSID* classes, DWORD reserved),
    (context, count, types, classes, reserved), E_NOTIMPL)

FORWARD(HRESULT, RegisterMediaTypes,
    (UINT count, const LPCSTR* types, CLIPFORMAT* formats), (count, types, formats), E_NOTIMPL)

FORWARD(void, ReleaseBindInfo, (BINDINFO* info), (info), )

FORWARD(HRESULT, RevokeBindStatusCallback,
    (LPBC context, IBindStatusCallback* callback), (context, callback), E_NOTIMPL)

FORWARD(HRESULT, RevokeFormatEnumerator,
    (LPBC context, IEnumFORMATETC* formats), (context, formats), E_NOTIMPL)

// Cache filenames are output buffers and must not undergo VFS translation.
FORWARD(HRESULT, URLDownloadToCacheFileA,
    (LPUNKNOWN caller, LPCSTR url, LPSTR filename, DWORD capacity, DWORD reserved, LPBINDSTATUSCALLBACK callback),
    (caller, url, filename, capacity, reserved, callback), E_NOTIMPL)

FORWARD(HRESULT, URLDownloadToCacheFileW,
    (LPUNKNOWN caller, LPCWSTR url, LPWSTR filename, DWORD capacity, DWORD reserved, LPBINDSTATUSCALLBACK callback),
    (caller, url, filename, capacity, reserved, callback), E_NOTIMPL)

FORWARD(HRESULT, URLOpenBlockingStreamA,
    (LPUNKNOWN caller, LPCSTR url, LPSTREAM* stream, DWORD reserved, LPBINDSTATUSCALLBACK callback),
    (caller, url, stream, reserved, callback), E_NOTIMPL)

FORWARD(HRESULT, URLOpenBlockingStreamW,
    (LPUNKNOWN caller, LPCWSTR url, LPSTREAM* stream, DWORD reserved, LPBINDSTATUSCALLBACK callback),
    (caller, url, stream, reserved, callback), E_NOTIMPL)

FORWARD(HRESULT, URLOpenPullStreamA,
    (LPUNKNOWN caller, LPCSTR url, DWORD reserved, LPBINDSTATUSCALLBACK callback),
    (caller, url, reserved, callback), E_NOTIMPL)

FORWARD(HRESULT, URLOpenPullStreamW,
    (LPUNKNOWN caller, LPCWSTR url, DWORD reserved, LPBINDSTATUSCALLBACK callback),
    (caller, url, reserved, callback), E_NOTIMPL)

FORWARD(HRESULT, URLOpenStreamA,
    (LPUNKNOWN caller, LPCSTR url, DWORD reserved, LPBINDSTATUSCALLBACK callback),
    (caller, url, reserved, callback), E_NOTIMPL)

FORWARD(HRESULT, URLOpenStreamW,
    (LPUNKNOWN caller, LPCWSTR url, DWORD reserved, LPBINDSTATUSCALLBACK callback),
    (caller, url, reserved, callback), E_NOTIMPL)

FORWARD(DWORD, UrlMkBuildVersion, (), (), 0)

FORWARD(HRESULT, UrlMkGetSessionOption,
    (DWORD option, LPVOID buffer, DWORD size, DWORD* length, DWORD reserved),
    (option, buffer, size, length, reserved), E_NOTIMPL)

FORWARD(HRESULT, UrlMkSetSessionOption,
    (DWORD option, LPVOID buffer, DWORD size, DWORD reserved), (option, buffer, size, reserved), E_NOTIMPL)

#undef FORWARD
