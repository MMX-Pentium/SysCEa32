// Native ARMNT WinCE Automation shim, built as wceoleau.dll.
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <oleauto.h>
#include <propidl.h>
#include <stdint.h>
#include <string.h>

// OACreateTypeLib2 aliases CreateTypeLib2 in the CE ROM export table.
extern "C" HRESULT WINAPI OACreateTypeLib2(SYSKIND, LPCOLESTR, ICreateTypeLib2**);
extern "C" HRESULT WINAPI DllCanUnloadNow();
extern "C" HRESULT WINAPI DllGetClassObject(REFCLSID, REFIID, void**);
extern "C" HRESULT WINAPI DllRegisterServer();
extern "C" HRESULT WINAPI DllUnregisterServer();

static HMODULE LoadSystemLibrary(LPCWSTR name)
{
    HMODULE module = LoadLibraryExW(name, NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!module)
    {
        WCHAR path[MAX_PATH];
        UINT length = GetSystemDirectoryW(path, MAX_PATH);
        size_t suffix = wcslen(name) + 1;
        if (length && length + 1 + suffix <= MAX_PATH)
        {
            path[length++] = L'\\';
            memcpy(path + length, name, suffix * sizeof(WCHAR));
            module = LoadLibraryExW(path, NULL, 0);
        }
    }
    return module;
}

struct HostModules { HMODULE automation; HMODULE ole; };

static BOOL CALLBACK InitHostModules(PINIT_ONCE, PVOID, PVOID* context)
{
    static HostModules modules;
    modules.automation = LoadSystemLibrary(L"oleaut32.dll");
    modules.ole = LoadSystemLibrary(L"ole32.dll");
    *context = &modules;
    return TRUE;
}

enum class Module { Automation, Ole, Core };

static void* ResolveProc(void* volatile* cache, LPCSTR name,
                         Module source = Module::Automation)
{
    void* proc = InterlockedCompareExchangePointer(cache, NULL, NULL);
    if (proc)
        return proc;
    HMODULE module;
    if (source == Module::Core)
        module = GetModuleHandleW(L"COREDLL.dll");
    else
    {
        static INIT_ONCE once = INIT_ONCE_STATIC_INIT;
        PVOID context = NULL;
        InitOnceExecuteOnce(&once, InitHostModules, NULL, &context);
        auto modules = static_cast<HostModules*>(context);
        module = modules ? (source == Module::Ole ? modules->ole : modules->automation) : NULL;
    }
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
    auto fn = reinterpret_cast<Fn>(ResolveProc(&cache, "WceclResolveReadPathW", Module::Core));
    if (fn)
    {
        DWORD length = fn(path, host, ARRAYSIZE(host));
        if (length && length < ARRAYSIZE(host))
            return host;
    }
    return path;
}

// CE ARMv4 passes floating-point bits in core registers. The SDK function
// pointer types below make the host call use ARMNT VFP registers instead.
// CY is integer data; floating-point/VARIANT/DECIMAL pointers need no bridge.
// None of the 231 CE exports returns a floating-point value by value.
template<typename Real, typename Bits>
static Real FromBits(Bits bits)
{
    static_assert(sizeof(Real) == sizeof(Bits), "floating-point ABI size");
    Real value;
    memcpy(&value, &bits, sizeof(value));
    return value;
}

#define FORWARD_FROM(ret, name, params, args, missing, source) \
    extern "C" ret WINAPI name##_WCE params \
    { \
        static PVOID cache = NULL; \
        auto fn = reinterpret_cast<decltype(&::name)>(ResolveProc(&cache, #name, source)); \
        if (fn) return fn args; \
        SetLastError(ERROR_CALL_NOT_IMPLEMENTED); \
        return missing; \
    }

#define FORWARD(ret, name, params, args, missing) \
    FORWARD_FROM(ret, name, params, args, missing, Module::Automation)

extern "C" BOOL APIENTRY DllMain(HMODULE, DWORD, LPVOID) { return TRUE; }

FORWARD(HRESULT, BstrFromVector,
    (SAFEARRAY *psa, BSTR *pbstr),
    (psa, pbstr), E_NOTIMPL)

FORWARD(HRESULT, CreateErrorInfo,
    (ICreateErrorInfo **pperrinfo),
    (pperrinfo), E_NOTIMPL)

FORWARD(HRESULT, CreateTypeLib2,
    (SYSKIND syskind, LPCOLESTR szFile, ICreateTypeLib2 **ppctlib),
    (syskind, szFile, ppctlib), E_NOTIMPL)

FORWARD(HRESULT, DispCallFunc,
    (void *pvInstance, ULONG_PTR oVft, CALLCONV cc, VARTYPE vtReturn, UINT cActuals, VARTYPE *prgvt, VARIANTARG **prgpvarg, VARIANT *pvargResult),
    (pvInstance, oVft, cc, vtReturn, cActuals, prgvt, prgpvarg, pvargResult), E_NOTIMPL)

FORWARD(HRESULT, DispGetIDsOfNames,
    (ITypeInfo *ptinfo, LPOLESTR *rgszNames, UINT cNames, DISPID *rgdispid),
    (ptinfo, rgszNames, cNames, rgdispid), E_NOTIMPL)

FORWARD(HRESULT, DispGetParam,
    (DISPPARAMS *pdispparams, UINT position, VARTYPE vtTarg, VARIANT *pvarResult, UINT *puArgErr),
    (pdispparams, position, vtTarg, pvarResult, puArgErr), E_NOTIMPL)

FORWARD(HRESULT, DispInvoke,
    (void *_this, ITypeInfo *ptinfo, DISPID dispidMember, WORD wFlags, DISPPARAMS *pparams, VARIANT *pvarResult, EXCEPINFO *pexcepinfo, UINT *puArgErr),
    (_this, ptinfo, dispidMember, wFlags, pparams, pvarResult, pexcepinfo, puArgErr), E_NOTIMPL)

FORWARD(HRESULT, DllCanUnloadNow,
    (),
    (), E_NOTIMPL)

FORWARD(HRESULT, DllGetClassObject,
    (REFCLSID clsid, REFIID iid, void **object),
    (clsid, iid, object), E_NOTIMPL)

FORWARD(HRESULT, DllRegisterServer,
    (),
    (), E_NOTIMPL)

FORWARD(HRESULT, DllUnregisterServer,
    (),
    (), E_NOTIMPL)

FORWARD_FROM(HRESULT, FreePropVariantArray,
    (ULONG count, PROPVARIANT *variants),
    (count, variants), E_NOTIMPL, Module::Ole)

FORWARD(HRESULT, GetErrorInfo,
    (ULONG dwReserved, IErrorInfo **pperrinfo),
    (dwReserved, pperrinfo), E_NOTIMPL)

FORWARD(HRESULT, LoadRegTypeLib,
    (REFGUID rguid, WORD wVerMajor, WORD wVerMinor, LCID lcid, ITypeLib **pptlib),
    (rguid, wVerMajor, wVerMinor, lcid, pptlib), E_NOTIMPL)

extern "C" HRESULT WINAPI LoadTypeLib_WCE(LPCOLESTR szFile, ITypeLib **pptlib)
{
    static PVOID cache = NULL;
    auto fn = reinterpret_cast<decltype(&::LoadTypeLib)>(ResolveProc(&cache, "LoadTypeLib"));
    if (!fn)
        return E_NOTIMPL;
    WCHAR host[MAX_PATH * 2];
    return fn(ResolveReadPath(szFile, host), pptlib);
}

FORWARD(HRESULT, OACreateTypeLib2,
    (SYSKIND syskind, LPCOLESTR szFile, ICreateTypeLib2 **ppctlib),
    (syskind, szFile, ppctlib), E_NOTIMPL)

FORWARD_FROM(HRESULT, PropVariantClear,
    (PROPVARIANT *variant),
    (variant), E_NOTIMPL, Module::Ole)

FORWARD_FROM(HRESULT, PropVariantCopy,
    (PROPVARIANT *dest, const PROPVARIANT *src),
    (dest, src), E_NOTIMPL, Module::Ole)

extern "C" HRESULT WINAPI RegisterTypeLib_WCE(ITypeLib *ptlib, LPCOLESTR szFullPath, LPCOLESTR szHelpDir)
{
    static PVOID cache = NULL;
    auto fn = reinterpret_cast<decltype(&::RegisterTypeLib)>(ResolveProc(&cache, "RegisterTypeLib"));
    if (!fn)
        return E_NOTIMPL;
    WCHAR host[MAX_PATH * 2];
    return fn(ptlib, ResolveReadPath(szFullPath, host), szHelpDir);
}

FORWARD(HRESULT, SafeArrayAccessData,
    (SAFEARRAY *psa, void **ppvData),
    (psa, ppvData), E_NOTIMPL)

FORWARD(HRESULT, SafeArrayAllocData,
    (SAFEARRAY *psa),
    (psa), E_NOTIMPL)

FORWARD(HRESULT, SafeArrayAllocDescriptor,
    (UINT cDims, SAFEARRAY **ppsaOut),
    (cDims, ppsaOut), E_NOTIMPL)

FORWARD(HRESULT, SafeArrayCopy,
    (SAFEARRAY *psa, SAFEARRAY **ppsaOut),
    (psa, ppsaOut), E_NOTIMPL)

FORWARD(HRESULT, SafeArrayCopyData,
    (SAFEARRAY *psaSource, SAFEARRAY *psaTarget),
    (psaSource, psaTarget), E_NOTIMPL)

FORWARD(SAFEARRAY *, SafeArrayCreate,
    (VARTYPE vt, UINT cDims, SAFEARRAYBOUND *rgsabound),
    (vt, cDims, rgsabound), NULL)

FORWARD(SAFEARRAY *, SafeArrayCreateVector,
    (VARTYPE vt, LONG lLbound, ULONG cElements),
    (vt, lLbound, cElements), NULL)

FORWARD(HRESULT, SafeArrayDestroy,
    (SAFEARRAY *psa),
    (psa), E_NOTIMPL)

FORWARD(HRESULT, SafeArrayDestroyData,
    (SAFEARRAY *psa),
    (psa), E_NOTIMPL)

FORWARD(HRESULT, SafeArrayDestroyDescriptor,
    (SAFEARRAY *psa),
    (psa), E_NOTIMPL)

FORWARD(UINT, SafeArrayGetDim,
    (SAFEARRAY *psa),
    (psa), 0)

FORWARD(HRESULT, SafeArrayGetElement,
    (SAFEARRAY *psa, LONG *rgIndices, void *pv),
    (psa, rgIndices, pv), E_NOTIMPL)

FORWARD(UINT, SafeArrayGetElemsize,
    (SAFEARRAY *psa),
    (psa), 0)

FORWARD(HRESULT, SafeArrayGetLBound,
    (SAFEARRAY *psa, UINT nDim, LONG *plLbound),
    (psa, nDim, plLbound), E_NOTIMPL)

FORWARD(HRESULT, SafeArrayGetUBound,
    (SAFEARRAY *psa, UINT nDim, LONG *plUbound),
    (psa, nDim, plUbound), E_NOTIMPL)

FORWARD(HRESULT, SafeArrayLock,
    (SAFEARRAY *psa),
    (psa), E_NOTIMPL)

FORWARD(HRESULT, SafeArrayPtrOfIndex,
    (SAFEARRAY *psa, LONG *rgIndices, void **ppvData),
    (psa, rgIndices, ppvData), E_NOTIMPL)

FORWARD(HRESULT, SafeArrayPutElement,
    (SAFEARRAY *psa, LONG *rgIndices, void *pv),
    (psa, rgIndices, pv), E_NOTIMPL)

FORWARD(HRESULT, SafeArrayRedim,
    (SAFEARRAY *psa, SAFEARRAYBOUND *psaboundNew),
    (psa, psaboundNew), E_NOTIMPL)

FORWARD(HRESULT, SafeArrayUnaccessData,
    (SAFEARRAY *psa),
    (psa), E_NOTIMPL)

FORWARD(HRESULT, SafeArrayUnlock,
    (SAFEARRAY *psa),
    (psa), E_NOTIMPL)

FORWARD(HRESULT, SetErrorInfo,
    (ULONG dwReserved, IErrorInfo *perrinfo),
    (dwReserved, perrinfo), E_NOTIMPL)

FORWARD(BSTR, SysAllocString,
    (const OLECHAR *source),
    (source), NULL)

FORWARD(BSTR, SysAllocStringByteLen,
    (LPCSTR psz, UINT len),
    (psz, len), NULL)

FORWARD(BSTR, SysAllocStringLen,
    (const OLECHAR *source, UINT length),
    (source, length), NULL)

FORWARD(void, SysFreeString,
    (BSTR value),
    (value), )

FORWARD(INT, SysReAllocString,
    (BSTR *dest, const OLECHAR *source),
    (dest, source), 0)

FORWARD(INT, SysReAllocStringLen,
    (BSTR *dest, const OLECHAR *source, UINT length),
    (dest, source, length), 0)

FORWARD(UINT, SysStringByteLen,
    (BSTR bstr),
    (bstr), 0)

FORWARD(UINT, SysStringLen,
    (BSTR value),
    (value), 0)

FORWARD(INT, SystemTimeToVariantTime,
    (LPSYSTEMTIME lpSystemTime, DOUBLE *pvtime),
    (lpSystemTime, pvtime), 0)

FORWARD(HRESULT, VarBoolFromCy,
    (CY cyIn, VARIANT_BOOL *pboolOut),
    (cyIn, pboolOut), E_NOTIMPL)

FORWARD(HRESULT, VarBoolFromDate,
    (uint64_t dateIn, VARIANT_BOOL *pboolOut),
    (FromBits<DATE>(dateIn), pboolOut), E_NOTIMPL)

FORWARD(HRESULT, VarBoolFromDec,
    (DECIMAL *pdecIn, VARIANT_BOOL *pboolOut),
    (pdecIn, pboolOut), E_NOTIMPL)

FORWARD(HRESULT, VarBoolFromDisp,
    (IDispatch *pdispIn, LCID lcid, VARIANT_BOOL *pboolOut),
    (pdispIn, lcid, pboolOut), E_NOTIMPL)

FORWARD(HRESULT, VarBoolFromI1,
    (CHAR cIn, VARIANT_BOOL *pboolOut),
    (cIn, pboolOut), E_NOTIMPL)

FORWARD(HRESULT, VarBoolFromI2,
    (SHORT sIn, VARIANT_BOOL *pboolOut),
    (sIn, pboolOut), E_NOTIMPL)

FORWARD(HRESULT, VarBoolFromI4,
    (LONG lIn, VARIANT_BOOL *pboolOut),
    (lIn, pboolOut), E_NOTIMPL)

FORWARD(HRESULT, VarBoolFromR4,
    (uint32_t fltIn, VARIANT_BOOL *pboolOut),
    (FromBits<FLOAT>(fltIn), pboolOut), E_NOTIMPL)

FORWARD(HRESULT, VarBoolFromR8,
    (uint64_t dblIn, VARIANT_BOOL *pboolOut),
    (FromBits<DOUBLE>(dblIn), pboolOut), E_NOTIMPL)

FORWARD(HRESULT, VarBoolFromStr,
    (LPCOLESTR strIn, LCID lcid, ULONG dwFlags, VARIANT_BOOL *pboolOut),
    (strIn, lcid, dwFlags, pboolOut), E_NOTIMPL)

FORWARD(HRESULT, VarBoolFromUI1,
    (BYTE bIn, VARIANT_BOOL *pboolOut),
    (bIn, pboolOut), E_NOTIMPL)

FORWARD(HRESULT, VarBoolFromUI2,
    (USHORT uiIn, VARIANT_BOOL *pboolOut),
    (uiIn, pboolOut), E_NOTIMPL)

FORWARD(HRESULT, VarBoolFromUI4,
    (ULONG ulIn, VARIANT_BOOL *pboolOut),
    (ulIn, pboolOut), E_NOTIMPL)

FORWARD(HRESULT, VarBstrFromBool,
    (VARIANT_BOOL boolIn, LCID lcid, ULONG dwFlags, BSTR *pbstrOut),
    (boolIn, lcid, dwFlags, pbstrOut), E_NOTIMPL)

FORWARD(HRESULT, VarBstrFromCy,
    (CY cyIn, LCID lcid, ULONG dwFlags, BSTR *pbstrOut),
    (cyIn, lcid, dwFlags, pbstrOut), E_NOTIMPL)

FORWARD(HRESULT, VarBstrFromDate,
    (uint64_t dateIn, LCID lcid, ULONG dwFlags, BSTR *pbstrOut),
    (FromBits<DATE>(dateIn), lcid, dwFlags, pbstrOut), E_NOTIMPL)

FORWARD(HRESULT, VarBstrFromDec,
    (DECIMAL *pdecIn, LCID lcid, ULONG dwFlags, BSTR *pbstrOut),
    (pdecIn, lcid, dwFlags, pbstrOut), E_NOTIMPL)

FORWARD(HRESULT, VarBstrFromDisp,
    (IDispatch *pdispIn, LCID lcid, ULONG dwFlags, BSTR *pbstrOut),
    (pdispIn, lcid, dwFlags, pbstrOut), E_NOTIMPL)

FORWARD(HRESULT, VarBstrFromI1,
    (CHAR cIn, LCID lcid, ULONG dwFlags, BSTR *pbstrOut),
    (cIn, lcid, dwFlags, pbstrOut), E_NOTIMPL)

FORWARD(HRESULT, VarBstrFromI2,
    (SHORT iVal, LCID lcid, ULONG dwFlags, BSTR *pbstrOut),
    (iVal, lcid, dwFlags, pbstrOut), E_NOTIMPL)

FORWARD(HRESULT, VarBstrFromI4,
    (LONG lIn, LCID lcid, ULONG dwFlags, BSTR *pbstrOut),
    (lIn, lcid, dwFlags, pbstrOut), E_NOTIMPL)

FORWARD(HRESULT, VarBstrFromR4,
    (uint32_t fltIn, LCID lcid, ULONG dwFlags, BSTR *pbstrOut),
    (FromBits<FLOAT>(fltIn), lcid, dwFlags, pbstrOut), E_NOTIMPL)

FORWARD(HRESULT, VarBstrFromR8,
    (uint64_t dblIn, LCID lcid, ULONG dwFlags, BSTR *pbstrOut),
    (FromBits<DOUBLE>(dblIn), lcid, dwFlags, pbstrOut), E_NOTIMPL)

FORWARD(HRESULT, VarBstrFromUI1,
    (BYTE bVal, LCID lcid, ULONG dwFlags, BSTR *pbstrOut),
    (bVal, lcid, dwFlags, pbstrOut), E_NOTIMPL)

FORWARD(HRESULT, VarBstrFromUI2,
    (USHORT uiIn, LCID lcid, ULONG dwFlags, BSTR *pbstrOut),
    (uiIn, lcid, dwFlags, pbstrOut), E_NOTIMPL)

FORWARD(HRESULT, VarBstrFromUI4,
    (ULONG ulIn, LCID lcid, ULONG dwFlags, BSTR *pbstrOut),
    (ulIn, lcid, dwFlags, pbstrOut), E_NOTIMPL)

FORWARD(HRESULT, VarCyFromBool,
    (VARIANT_BOOL boolIn, CY *pcyOut),
    (boolIn, pcyOut), E_NOTIMPL)

FORWARD(HRESULT, VarCyFromDate,
    (uint64_t dateIn, CY *pcyOut),
    (FromBits<DATE>(dateIn), pcyOut), E_NOTIMPL)

FORWARD(HRESULT, VarCyFromDec,
    (DECIMAL *pdecIn, CY *pcyOut),
    (pdecIn, pcyOut), E_NOTIMPL)

FORWARD(HRESULT, VarCyFromDisp,
    (IDispatch *pdispIn, LCID lcid, CY *pcyOut),
    (pdispIn, lcid, pcyOut), E_NOTIMPL)

FORWARD(HRESULT, VarCyFromI1,
    (CHAR cIn, CY *pcyOut),
    (cIn, pcyOut), E_NOTIMPL)

FORWARD(HRESULT, VarCyFromI2,
    (SHORT sIn, CY *pcyOut),
    (sIn, pcyOut), E_NOTIMPL)

FORWARD(HRESULT, VarCyFromI4,
    (LONG lIn, CY *pcyOut),
    (lIn, pcyOut), E_NOTIMPL)

FORWARD(HRESULT, VarCyFromR4,
    (uint32_t fltIn, CY *pcyOut),
    (FromBits<FLOAT>(fltIn), pcyOut), E_NOTIMPL)

FORWARD(HRESULT, VarCyFromR8,
    (uint64_t dblIn, CY *pcyOut),
    (FromBits<DOUBLE>(dblIn), pcyOut), E_NOTIMPL)

FORWARD(HRESULT, VarCyFromStr,
    (LPCOLESTR strIn, LCID lcid, ULONG dwFlags, CY *pcyOut),
    (strIn, lcid, dwFlags, pcyOut), E_NOTIMPL)

FORWARD(HRESULT, VarCyFromUI1,
    (BYTE bIn, CY *pcyOut),
    (bIn, pcyOut), E_NOTIMPL)

FORWARD(HRESULT, VarCyFromUI2,
    (USHORT uiIn, CY *pcyOut),
    (uiIn, pcyOut), E_NOTIMPL)

FORWARD(HRESULT, VarCyFromUI4,
    (ULONG ulIn, CY *pcyOut),
    (ulIn, pcyOut), E_NOTIMPL)

FORWARD(HRESULT, VarDateFromBool,
    (VARIANT_BOOL boolIn, DATE *pdateOut),
    (boolIn, pdateOut), E_NOTIMPL)

FORWARD(HRESULT, VarDateFromCy,
    (CY cyIn, DATE *pdateOut),
    (cyIn, pdateOut), E_NOTIMPL)

FORWARD(HRESULT, VarDateFromDec,
    (DECIMAL *pdecIn, DATE *pdateOut),
    (pdecIn, pdateOut), E_NOTIMPL)

FORWARD(HRESULT, VarDateFromDisp,
    (IDispatch *pdispIn, LCID lcid, DATE *pdateOut),
    (pdispIn, lcid, pdateOut), E_NOTIMPL)

FORWARD(HRESULT, VarDateFromI1,
    (CHAR cIn, DATE *pdateOut),
    (cIn, pdateOut), E_NOTIMPL)

FORWARD(HRESULT, VarDateFromI2,
    (SHORT sIn, DATE *pdateOut),
    (sIn, pdateOut), E_NOTIMPL)

FORWARD(HRESULT, VarDateFromI4,
    (LONG lIn, DATE *pdateOut),
    (lIn, pdateOut), E_NOTIMPL)

FORWARD(HRESULT, VarDateFromR4,
    (uint32_t fltIn, DATE *pdateOut),
    (FromBits<FLOAT>(fltIn), pdateOut), E_NOTIMPL)

FORWARD(HRESULT, VarDateFromR8,
    (uint64_t dblIn, DATE *pdateOut),
    (FromBits<DOUBLE>(dblIn), pdateOut), E_NOTIMPL)

FORWARD(HRESULT, VarDateFromStr,
    (LPCOLESTR strIn, LCID lcid, ULONG dwFlags, DATE *pdateOut),
    (strIn, lcid, dwFlags, pdateOut), E_NOTIMPL)

FORWARD(HRESULT, VarDateFromUI1,
    (BYTE bIn, DATE *pdateOut),
    (bIn, pdateOut), E_NOTIMPL)

FORWARD(HRESULT, VarDateFromUI2,
    (USHORT uiIn, DATE *pdateOut),
    (uiIn, pdateOut), E_NOTIMPL)

FORWARD(HRESULT, VarDateFromUI4,
    (ULONG ulIn, DATE *pdateOut),
    (ulIn, pdateOut), E_NOTIMPL)

FORWARD(HRESULT, VarDateFromUdate,
    (UDATE *pudateIn, ULONG dwFlags, DATE *pdateOut),
    (pudateIn, dwFlags, pdateOut), E_NOTIMPL)

FORWARD(HRESULT, VarDecFromBool,
    (VARIANT_BOOL boolIn, DECIMAL *pdecOut),
    (boolIn, pdecOut), E_NOTIMPL)

FORWARD(HRESULT, VarDecFromCy,
    (CY cyIn, DECIMAL *pdecOut),
    (cyIn, pdecOut), E_NOTIMPL)

FORWARD(HRESULT, VarDecFromDate,
    (uint64_t dateIn, DECIMAL *pdecOut),
    (FromBits<DATE>(dateIn), pdecOut), E_NOTIMPL)

FORWARD(HRESULT, VarDecFromDisp,
    (IDispatch *pdispIn, LCID lcid, DECIMAL *pdecOut),
    (pdispIn, lcid, pdecOut), E_NOTIMPL)

FORWARD(HRESULT, VarDecFromI1,
    (CHAR cIn, DECIMAL *pdecOut),
    (cIn, pdecOut), E_NOTIMPL)

FORWARD(HRESULT, VarDecFromI2,
    (SHORT uiIn, DECIMAL *pdecOut),
    (uiIn, pdecOut), E_NOTIMPL)

FORWARD(HRESULT, VarDecFromI4,
    (LONG lIn, DECIMAL *pdecOut),
    (lIn, pdecOut), E_NOTIMPL)

FORWARD(HRESULT, VarDecFromR4,
    (uint32_t fltIn, DECIMAL *pdecOut),
    (FromBits<FLOAT>(fltIn), pdecOut), E_NOTIMPL)

FORWARD(HRESULT, VarDecFromR8,
    (uint64_t dblIn, DECIMAL *pdecOut),
    (FromBits<DOUBLE>(dblIn), pdecOut), E_NOTIMPL)

FORWARD(HRESULT, VarDecFromStr,
    (LPCOLESTR strIn, LCID lcid, ULONG dwFlags, DECIMAL *pdecOut),
    (strIn, lcid, dwFlags, pdecOut), E_NOTIMPL)

FORWARD(HRESULT, VarDecFromUI1,
    (BYTE bIn, DECIMAL *pdecOut),
    (bIn, pdecOut), E_NOTIMPL)

FORWARD(HRESULT, VarDecFromUI2,
    (USHORT uiIn, DECIMAL *pdecOut),
    (uiIn, pdecOut), E_NOTIMPL)

FORWARD(HRESULT, VarDecFromUI4,
    (ULONG ulIn, DECIMAL *pdecOut),
    (ulIn, pdecOut), E_NOTIMPL)

FORWARD(HRESULT, VarI1FromBool,
    (VARIANT_BOOL boolIn, CHAR *pcOut),
    (boolIn, pcOut), E_NOTIMPL)

FORWARD(HRESULT, VarI1FromCy,
    (CY cyIn, CHAR *pcOut),
    (cyIn, pcOut), E_NOTIMPL)

FORWARD(HRESULT, VarI1FromDate,
    (uint64_t dateIn, CHAR *pcOut),
    (FromBits<DATE>(dateIn), pcOut), E_NOTIMPL)

FORWARD(HRESULT, VarI1FromDec,
    (DECIMAL *pdecIn, CHAR *pcOut),
    (pdecIn, pcOut), E_NOTIMPL)

FORWARD(HRESULT, VarI1FromDisp,
    (IDispatch *pdispIn, LCID lcid, CHAR *pcOut),
    (pdispIn, lcid, pcOut), E_NOTIMPL)

FORWARD(HRESULT, VarI1FromI2,
    (SHORT uiIn, CHAR *pcOut),
    (uiIn, pcOut), E_NOTIMPL)

FORWARD(HRESULT, VarI1FromI4,
    (LONG lIn, CHAR *pcOut),
    (lIn, pcOut), E_NOTIMPL)

FORWARD(HRESULT, VarI1FromR4,
    (uint32_t fltIn, CHAR *pcOut),
    (FromBits<FLOAT>(fltIn), pcOut), E_NOTIMPL)

FORWARD(HRESULT, VarI1FromR8,
    (uint64_t dblIn, CHAR *pcOut),
    (FromBits<DOUBLE>(dblIn), pcOut), E_NOTIMPL)

FORWARD(HRESULT, VarI1FromStr,
    (LPCOLESTR strIn, LCID lcid, ULONG dwFlags, CHAR *pcOut),
    (strIn, lcid, dwFlags, pcOut), E_NOTIMPL)

FORWARD(HRESULT, VarI1FromUI1,
    (BYTE bIn, CHAR *pcOut),
    (bIn, pcOut), E_NOTIMPL)

FORWARD(HRESULT, VarI1FromUI2,
    (USHORT uiIn, CHAR *pcOut),
    (uiIn, pcOut), E_NOTIMPL)

FORWARD(HRESULT, VarI1FromUI4,
    (ULONG ulIn, CHAR *pcOut),
    (ulIn, pcOut), E_NOTIMPL)

FORWARD(HRESULT, VarI2FromBool,
    (VARIANT_BOOL boolIn, SHORT *psOut),
    (boolIn, psOut), E_NOTIMPL)

FORWARD(HRESULT, VarI2FromCy,
    (CY cyIn, SHORT *psOut),
    (cyIn, psOut), E_NOTIMPL)

FORWARD(HRESULT, VarI2FromDate,
    (uint64_t dateIn, SHORT *psOut),
    (FromBits<DATE>(dateIn), psOut), E_NOTIMPL)

FORWARD(HRESULT, VarI2FromDec,
    (DECIMAL *pdecIn, SHORT *psOut),
    (pdecIn, psOut), E_NOTIMPL)

FORWARD(HRESULT, VarI2FromDisp,
    (IDispatch *pdispIn, LCID lcid, SHORT *psOut),
    (pdispIn, lcid, psOut), E_NOTIMPL)

FORWARD(HRESULT, VarI2FromI1,
    (CHAR cIn, SHORT *psOut),
    (cIn, psOut), E_NOTIMPL)

FORWARD(HRESULT, VarI2FromI4,
    (LONG lIn, SHORT *psOut),
    (lIn, psOut), E_NOTIMPL)

FORWARD(HRESULT, VarI2FromR4,
    (uint32_t fltIn, SHORT *psOut),
    (FromBits<FLOAT>(fltIn), psOut), E_NOTIMPL)

FORWARD(HRESULT, VarI2FromR8,
    (uint64_t dblIn, SHORT *psOut),
    (FromBits<DOUBLE>(dblIn), psOut), E_NOTIMPL)

FORWARD(HRESULT, VarI2FromStr,
    (LPCOLESTR strIn, LCID lcid, ULONG dwFlags, SHORT *psOut),
    (strIn, lcid, dwFlags, psOut), E_NOTIMPL)

FORWARD(HRESULT, VarI2FromUI1,
    (BYTE bIn, SHORT *psOut),
    (bIn, psOut), E_NOTIMPL)

FORWARD(HRESULT, VarI2FromUI2,
    (USHORT uiIn, SHORT *psOut),
    (uiIn, psOut), E_NOTIMPL)

FORWARD(HRESULT, VarI2FromUI4,
    (ULONG ulIn, SHORT *psOut),
    (ulIn, psOut), E_NOTIMPL)

FORWARD(HRESULT, VarI4FromBool,
    (VARIANT_BOOL boolIn, LONG *plOut),
    (boolIn, plOut), E_NOTIMPL)

FORWARD(HRESULT, VarI4FromCy,
    (CY cyIn, LONG *plOut),
    (cyIn, plOut), E_NOTIMPL)

FORWARD(HRESULT, VarI4FromDate,
    (uint64_t dateIn, LONG *plOut),
    (FromBits<DATE>(dateIn), plOut), E_NOTIMPL)

FORWARD(HRESULT, VarI4FromDec,
    (DECIMAL *pdecIn, LONG *plOut),
    (pdecIn, plOut), E_NOTIMPL)

FORWARD(HRESULT, VarI4FromDisp,
    (IDispatch *pdispIn, LCID lcid, LONG *plOut),
    (pdispIn, lcid, plOut), E_NOTIMPL)

FORWARD(HRESULT, VarI4FromI1,
    (CHAR cIn, LONG *plOut),
    (cIn, plOut), E_NOTIMPL)

FORWARD(HRESULT, VarI4FromI2,
    (SHORT sIn, LONG *plOut),
    (sIn, plOut), E_NOTIMPL)

FORWARD(HRESULT, VarI4FromR4,
    (uint32_t fltIn, LONG *plOut),
    (FromBits<FLOAT>(fltIn), plOut), E_NOTIMPL)

FORWARD(HRESULT, VarI4FromR8,
    (uint64_t dblIn, LONG *plOut),
    (FromBits<DOUBLE>(dblIn), plOut), E_NOTIMPL)

FORWARD(HRESULT, VarI4FromStr,
    (LPCOLESTR strIn, LCID lcid, ULONG dwFlags, LONG *plOut),
    (strIn, lcid, dwFlags, plOut), E_NOTIMPL)

FORWARD(HRESULT, VarI4FromUI1,
    (BYTE bIn, LONG *plOut),
    (bIn, plOut), E_NOTIMPL)

FORWARD(HRESULT, VarI4FromUI2,
    (USHORT uiIn, LONG *plOut),
    (uiIn, plOut), E_NOTIMPL)

FORWARD(HRESULT, VarI4FromUI4,
    (ULONG ulIn, LONG *plOut),
    (ulIn, plOut), E_NOTIMPL)

FORWARD(HRESULT, VarNumFromParseNum,
    (NUMPARSE *pnumprs, BYTE *rgbDig, ULONG dwVtBits, VARIANT *pvar),
    (pnumprs, rgbDig, dwVtBits, pvar), E_NOTIMPL)

FORWARD(HRESULT, VarParseNumFromStr,
    (LPCOLESTR strIn, LCID lcid, ULONG dwFlags, NUMPARSE *pnumprs, BYTE *rgbDig),
    (strIn, lcid, dwFlags, pnumprs, rgbDig), E_NOTIMPL)

FORWARD(HRESULT, VarR4FromBool,
    (VARIANT_BOOL boolIn, FLOAT *pfltOut),
    (boolIn, pfltOut), E_NOTIMPL)

FORWARD(HRESULT, VarR4FromCy,
    (CY cyIn, FLOAT *pfltOut),
    (cyIn, pfltOut), E_NOTIMPL)

FORWARD(HRESULT, VarR4FromDate,
    (uint64_t dateIn, FLOAT *pfltOut),
    (FromBits<DATE>(dateIn), pfltOut), E_NOTIMPL)

FORWARD(HRESULT, VarR4FromDec,
    (DECIMAL *pdecIn, FLOAT *pfltOut),
    (pdecIn, pfltOut), E_NOTIMPL)

FORWARD(HRESULT, VarR4FromDisp,
    (IDispatch *pdispIn, LCID lcid, FLOAT *pfltOut),
    (pdispIn, lcid, pfltOut), E_NOTIMPL)

FORWARD(HRESULT, VarR4FromI1,
    (CHAR cIn, FLOAT *pfltOut),
    (cIn, pfltOut), E_NOTIMPL)

FORWARD(HRESULT, VarR4FromI2,
    (SHORT sIn, FLOAT *pfltOut),
    (sIn, pfltOut), E_NOTIMPL)

FORWARD(HRESULT, VarR4FromI4,
    (LONG lIn, FLOAT *pfltOut),
    (lIn, pfltOut), E_NOTIMPL)

FORWARD(HRESULT, VarR4FromR8,
    (uint64_t dblIn, FLOAT *pfltOut),
    (FromBits<DOUBLE>(dblIn), pfltOut), E_NOTIMPL)

FORWARD(HRESULT, VarR4FromStr,
    (LPCOLESTR strIn, LCID lcid, ULONG dwFlags, FLOAT *pfltOut),
    (strIn, lcid, dwFlags, pfltOut), E_NOTIMPL)

FORWARD(HRESULT, VarR4FromUI1,
    (BYTE bIn, FLOAT *pfltOut),
    (bIn, pfltOut), E_NOTIMPL)

FORWARD(HRESULT, VarR4FromUI2,
    (USHORT uiIn, FLOAT *pfltOut),
    (uiIn, pfltOut), E_NOTIMPL)

FORWARD(HRESULT, VarR4FromUI4,
    (ULONG ulIn, FLOAT *pfltOut),
    (ulIn, pfltOut), E_NOTIMPL)

FORWARD(HRESULT, VarR8FromBool,
    (VARIANT_BOOL boolIn, DOUBLE *pdblOut),
    (boolIn, pdblOut), E_NOTIMPL)

FORWARD(HRESULT, VarR8FromCy,
    (CY cyIn, DOUBLE *pdblOut),
    (cyIn, pdblOut), E_NOTIMPL)

FORWARD(HRESULT, VarR8FromDate,
    (uint64_t dateIn, DOUBLE *pdblOut),
    (FromBits<DATE>(dateIn), pdblOut), E_NOTIMPL)

FORWARD(HRESULT, VarR8FromDec,
    (DECIMAL *pdecIn, DOUBLE *pdblOut),
    (pdecIn, pdblOut), E_NOTIMPL)

FORWARD(HRESULT, VarR8FromDisp,
    (IDispatch *pdispIn, LCID lcid, DOUBLE *pdblOut),
    (pdispIn, lcid, pdblOut), E_NOTIMPL)

FORWARD(HRESULT, VarR8FromI1,
    (CHAR cIn, DOUBLE *pdblOut),
    (cIn, pdblOut), E_NOTIMPL)

FORWARD(HRESULT, VarR8FromI2,
    (SHORT sIn, DOUBLE *pdblOut),
    (sIn, pdblOut), E_NOTIMPL)

FORWARD(HRESULT, VarR8FromI4,
    (LONG lIn, DOUBLE *pdblOut),
    (lIn, pdblOut), E_NOTIMPL)

FORWARD(HRESULT, VarR8FromR4,
    (uint32_t fltIn, DOUBLE *pdblOut),
    (FromBits<FLOAT>(fltIn), pdblOut), E_NOTIMPL)

FORWARD(HRESULT, VarR8FromStr,
    (LPCOLESTR strIn, LCID lcid, ULONG dwFlags, DOUBLE *pdblOut),
    (strIn, lcid, dwFlags, pdblOut), E_NOTIMPL)

FORWARD(HRESULT, VarR8FromUI1,
    (BYTE bIn, DOUBLE *pdblOut),
    (bIn, pdblOut), E_NOTIMPL)

FORWARD(HRESULT, VarR8FromUI2,
    (USHORT uiIn, DOUBLE *pdblOut),
    (uiIn, pdblOut), E_NOTIMPL)

FORWARD(HRESULT, VarR8FromUI4,
    (ULONG ulIn, DOUBLE *pdblOut),
    (ulIn, pdblOut), E_NOTIMPL)

FORWARD(HRESULT, VarUI1FromBool,
    (VARIANT_BOOL boolIn, BYTE *pbOut),
    (boolIn, pbOut), E_NOTIMPL)

FORWARD(HRESULT, VarUI1FromCy,
    (CY cyIn, BYTE *pbOut),
    (cyIn, pbOut), E_NOTIMPL)

FORWARD(HRESULT, VarUI1FromDate,
    (uint64_t dateIn, BYTE *pbOut),
    (FromBits<DATE>(dateIn), pbOut), E_NOTIMPL)

FORWARD(HRESULT, VarUI1FromDec,
    (DECIMAL *pdecIn, BYTE *pbOut),
    (pdecIn, pbOut), E_NOTIMPL)

FORWARD(HRESULT, VarUI1FromDisp,
    (IDispatch *pdispIn, LCID lcid, BYTE *pbOut),
    (pdispIn, lcid, pbOut), E_NOTIMPL)

FORWARD(HRESULT, VarUI1FromI1,
    (CHAR cIn, BYTE *pbOut),
    (cIn, pbOut), E_NOTIMPL)

FORWARD(HRESULT, VarUI1FromI2,
    (SHORT sIn, BYTE *pbOut),
    (sIn, pbOut), E_NOTIMPL)

FORWARD(HRESULT, VarUI1FromI4,
    (LONG lIn, BYTE *pbOut),
    (lIn, pbOut), E_NOTIMPL)

FORWARD(HRESULT, VarUI1FromR4,
    (uint32_t fltIn, BYTE *pbOut),
    (FromBits<FLOAT>(fltIn), pbOut), E_NOTIMPL)

FORWARD(HRESULT, VarUI1FromR8,
    (uint64_t dblIn, BYTE *pbOut),
    (FromBits<DOUBLE>(dblIn), pbOut), E_NOTIMPL)

FORWARD(HRESULT, VarUI1FromStr,
    (LPCOLESTR strIn, LCID lcid, ULONG dwFlags, BYTE *pbOut),
    (strIn, lcid, dwFlags, pbOut), E_NOTIMPL)

FORWARD(HRESULT, VarUI1FromUI2,
    (USHORT uiIn, BYTE *pbOut),
    (uiIn, pbOut), E_NOTIMPL)

FORWARD(HRESULT, VarUI1FromUI4,
    (ULONG ulIn, BYTE *pbOut),
    (ulIn, pbOut), E_NOTIMPL)

FORWARD(HRESULT, VarUI2FromBool,
    (VARIANT_BOOL boolIn, USHORT *puiOut),
    (boolIn, puiOut), E_NOTIMPL)

FORWARD(HRESULT, VarUI2FromCy,
    (CY cyIn, USHORT *puiOut),
    (cyIn, puiOut), E_NOTIMPL)

FORWARD(HRESULT, VarUI2FromDate,
    (uint64_t dateIn, USHORT *puiOut),
    (FromBits<DATE>(dateIn), puiOut), E_NOTIMPL)

FORWARD(HRESULT, VarUI2FromDec,
    (DECIMAL *pdecIn, USHORT *puiOut),
    (pdecIn, puiOut), E_NOTIMPL)

FORWARD(HRESULT, VarUI2FromDisp,
    (IDispatch *pdispIn, LCID lcid, USHORT *puiOut),
    (pdispIn, lcid, puiOut), E_NOTIMPL)

FORWARD(HRESULT, VarUI2FromI1,
    (CHAR cIn, USHORT *puiOut),
    (cIn, puiOut), E_NOTIMPL)

FORWARD(HRESULT, VarUI2FromI2,
    (SHORT uiIn, USHORT *puiOut),
    (uiIn, puiOut), E_NOTIMPL)

FORWARD(HRESULT, VarUI2FromI4,
    (LONG lIn, USHORT *puiOut),
    (lIn, puiOut), E_NOTIMPL)

FORWARD(HRESULT, VarUI2FromR4,
    (uint32_t fltIn, USHORT *puiOut),
    (FromBits<FLOAT>(fltIn), puiOut), E_NOTIMPL)

FORWARD(HRESULT, VarUI2FromR8,
    (uint64_t dblIn, USHORT *puiOut),
    (FromBits<DOUBLE>(dblIn), puiOut), E_NOTIMPL)

FORWARD(HRESULT, VarUI2FromStr,
    (LPCOLESTR strIn, LCID lcid, ULONG dwFlags, USHORT *puiOut),
    (strIn, lcid, dwFlags, puiOut), E_NOTIMPL)

FORWARD(HRESULT, VarUI2FromUI1,
    (BYTE bIn, USHORT *puiOut),
    (bIn, puiOut), E_NOTIMPL)

FORWARD(HRESULT, VarUI2FromUI4,
    (ULONG ulIn, USHORT *puiOut),
    (ulIn, puiOut), E_NOTIMPL)

FORWARD(HRESULT, VarUI4FromBool,
    (VARIANT_BOOL boolIn, ULONG *pulOut),
    (boolIn, pulOut), E_NOTIMPL)

FORWARD(HRESULT, VarUI4FromCy,
    (CY cyIn, ULONG *pulOut),
    (cyIn, pulOut), E_NOTIMPL)

FORWARD(HRESULT, VarUI4FromDate,
    (uint64_t dateIn, ULONG *pulOut),
    (FromBits<DATE>(dateIn), pulOut), E_NOTIMPL)

FORWARD(HRESULT, VarUI4FromDec,
    (DECIMAL *pdecIn, ULONG *pulOut),
    (pdecIn, pulOut), E_NOTIMPL)

FORWARD(HRESULT, VarUI4FromDisp,
    (IDispatch *pdispIn, LCID lcid, ULONG *pulOut),
    (pdispIn, lcid, pulOut), E_NOTIMPL)

FORWARD(HRESULT, VarUI4FromI1,
    (CHAR cIn, ULONG *pulOut),
    (cIn, pulOut), E_NOTIMPL)

FORWARD(HRESULT, VarUI4FromI2,
    (SHORT uiIn, ULONG *pulOut),
    (uiIn, pulOut), E_NOTIMPL)

FORWARD(HRESULT, VarUI4FromI4,
    (LONG lIn, ULONG *pulOut),
    (lIn, pulOut), E_NOTIMPL)

FORWARD(HRESULT, VarUI4FromR4,
    (uint32_t fltIn, ULONG *pulOut),
    (FromBits<FLOAT>(fltIn), pulOut), E_NOTIMPL)

FORWARD(HRESULT, VarUI4FromR8,
    (uint64_t dblIn, ULONG *pulOut),
    (FromBits<DOUBLE>(dblIn), pulOut), E_NOTIMPL)

FORWARD(HRESULT, VarUI4FromStr,
    (LPCOLESTR strIn, LCID lcid, ULONG dwFlags, ULONG *pulOut),
    (strIn, lcid, dwFlags, pulOut), E_NOTIMPL)

FORWARD(HRESULT, VarUI4FromUI1,
    (BYTE bIn, ULONG *pulOut),
    (bIn, pulOut), E_NOTIMPL)

FORWARD(HRESULT, VarUI4FromUI2,
    (USHORT uiIn, ULONG *pulOut),
    (uiIn, pulOut), E_NOTIMPL)

FORWARD(HRESULT, VarUdateFromDate,
    (uint64_t dateIn, ULONG dwFlags, UDATE *pudateOut),
    (FromBits<DATE>(dateIn), dwFlags, pudateOut), E_NOTIMPL)

FORWARD(HRESULT, VariantChangeType,
    (VARIANTARG *pvargDest, VARIANTARG *pvarSrc, USHORT wFlags, VARTYPE vt),
    (pvargDest, pvarSrc, wFlags, vt), E_NOTIMPL)

FORWARD(HRESULT, VariantChangeTypeEx,
    (VARIANTARG *pvargDest, VARIANTARG *pvarSrc, LCID lcid, USHORT wFlags, VARTYPE vt),
    (pvargDest, pvarSrc, lcid, wFlags, vt), E_NOTIMPL)

FORWARD(HRESULT, VariantClear,
    (VARIANTARG *pvarg),
    (pvarg), E_NOTIMPL)

FORWARD(HRESULT, VariantCopy,
    (VARIANTARG *pvargDest, VARIANTARG *pvargSrc),
    (pvargDest, pvargSrc), E_NOTIMPL)

FORWARD(HRESULT, VariantCopyInd,
    (VARIANT *pvarDest, VARIANTARG *pvargSrc),
    (pvarDest, pvargSrc), E_NOTIMPL)

FORWARD(void, VariantInit,
    (VARIANTARG *pvarg),
    (pvarg), )

FORWARD(INT, VariantTimeToSystemTime,
    (uint64_t vtime, LPSYSTEMTIME lpSystemTime),
    (FromBits<DOUBLE>(vtime), lpSystemTime), 0)

FORWARD(HRESULT, VectorFromBstr,
    (BSTR bstr, SAFEARRAY **ppsa),
    (bstr, ppsa), E_NOTIMPL)

// Kept local: LoadTypeLibEx is not in the 231-entry CE export manifest.
extern "C" HRESULT WINAPI LoadTypeLibEx_WCE(LPCOLESTR file, REGKIND kind, ITypeLib** library)
{
    static PVOID cache = NULL;
    auto fn = reinterpret_cast<decltype(&::LoadTypeLibEx)>(ResolveProc(&cache, "LoadTypeLibEx"));
    if (!fn)
        return E_NOTIMPL;
    WCHAR host[MAX_PATH * 2];
    return fn(ResolveReadPath(file, host), kind, library);
}

#undef FORWARD
#undef FORWARD_FROM
