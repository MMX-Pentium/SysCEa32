// Native ARMNT WinCE OLE shim, built as wce32.dll.
//
// WinCE ARMv4 (APCS-32, 4-byte aligned 64-bit args, A32 callers using
// `mov lr, pc; mov pc, rN` and 4-byte SP alignment) vs ARMNT (AAPCS, 8-byte
// aligned 64-bit args, Thumb-2 vtables, 8-byte SP alignment) COM ABI bridge:
//   - IStream::Seek, SetSize, LockRegion, and UnlockRegion pass LARGE_INTEGER /
//     ULARGE_INTEGER by value right after `this` (r0). WinCE ARMv4 passes the
//     64-bit value in (r1, r2) with subsequent args in r3 / [sp+0], whereas
//     host ARMNT coml2.dll/ole32.dll pads r1, reads the 64-bit value in (r2, r3),
//     and shifts stack args by +4 bytes. Calling raw host IStream::Seek from
//     WinCE ARMv4 drops the seek offset AND reads plibNewPosition from [sp+4]
//     (arbitrary caller stack memory).
//   - Every vtable slot of WceStreamWrapper, WceStorageWrapper, and
//     WceEnumStatStgWrapper points to an A32 (`bit 0 == 0`) interworking veneer
//     that realigns SP to 8 bytes before branching to the Thumb-2 C++ handler
//     (matching the pattern in wcecl/CESHELL/ceshell_dll.cpp).
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <ole2.h>
#include <stdint.h>
#include <string.h>

#include "wce_dynload.h"
#include "ole32_imaging.h"

// Legacy ole32 export omitted from current SDK headers.
extern "C" HRESULT WINAPI CoSetState(IUnknown* state);

WCE_DEFINE_SYSTEM_DLL_LOADER(SystemOle32, L"ole32.dll")

HMODULE WceImagingSystemOle32() { return SystemOle32(); }

namespace {

static const GUID kIidIUnknown =
    { 0x00000000, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kIidISequentialStream =
    { 0x0C733A30, 0x2A1C, 0x11CE, { 0xAD, 0xE5, 0x00, 0xAA, 0x00, 0x44, 0x77, 0x3D } };
static const GUID kIidIStream =
    { 0x0000000C, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kIidIStorage =
    { 0x0000000B, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kIidIEnumSTATSTG =
    { 0x0000000D, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };

static bool GuidEqual(REFIID a, const GUID& b)
{
    return memcmp(&a, &b, sizeof(GUID)) == 0;
}

struct WceStreamVtbl
{
    const void* slots[14];
};

struct WceStreamWrapper
{
    const WceStreamVtbl* lpVtbl;
    volatile LONG refCount;
    IStream* inner;
};

struct WceStorageVtbl
{
    const void* slots[18];
};

struct WceStorageWrapper
{
    const WceStorageVtbl* lpVtbl;
    volatile LONG refCount;
    IStorage* inner;
};

struct WceEnumStatStgVtbl
{
    const void* slots[7];
};

struct WceEnumStatStgWrapper
{
    const WceEnumStatStgVtbl* lpVtbl;
    volatile LONG refCount;
    IEnumSTATSTG* inner;
};

static HRESULT WrapStreamOrFail(IStream* raw, IStream** out);
static IStream* UnwrapStream(IStream* stream);
static HRESULT WrapStorageOrFail(IStorage* raw, IStorage** out);
static IStorage* UnwrapStorage(IStorage* storage);
static HRESULT WrapEnumStatStgOrFail(IEnumSTATSTG* raw, IEnumSTATSTG** out);
static IUnknown* UnwrapUnknown(IUnknown* unk);

} // namespace

// All COM wrapper methods have C linkage so the A32 interworking veneers below
// can reference them by plain symbol name.
extern "C" {

// --- IStream wrapper methods (WinCE ARMv4 APCS-32 arg layout) ---

HRESULT STDMETHODCALLTYPE WceStream_QueryInterface(WceStreamWrapper* self, REFIID riid, void** ppv)
{
    if (!ppv)
        return E_POINTER;
    *ppv = NULL;
    if (GuidEqual(riid, kIidIUnknown) || GuidEqual(riid, kIidISequentialStream) || GuidEqual(riid, kIidIStream))
    {
        ::InterlockedIncrement(&self->refCount);
        *ppv = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}

ULONG STDMETHODCALLTYPE WceStream_AddRef(WceStreamWrapper* self)
{
    return static_cast<ULONG>(::InterlockedIncrement(&self->refCount));
}

ULONG STDMETHODCALLTYPE WceStream_Release(WceStreamWrapper* self)
{
    LONG count = ::InterlockedDecrement(&self->refCount);
    if (count == 0)
    {
        if (self->inner)
            self->inner->Release();
        ::HeapFree(::GetProcessHeap(), 0, self);
    }
    return static_cast<ULONG>(count);
}

HRESULT STDMETHODCALLTYPE WceStream_Read(WceStreamWrapper* self, void* pv, ULONG cb, ULONG* pcbRead)
{
    return self->inner->Read(pv, cb, pcbRead);
}

HRESULT STDMETHODCALLTYPE WceStream_Write(WceStreamWrapper* self, const void* pv, ULONG cb, ULONG* pcbWritten)
{
    return self->inner->Write(pv, cb, pcbWritten);
}

HRESULT STDMETHODCALLTYPE WceStream_Seek(
    WceStreamWrapper* self, DWORD dlibMoveLo, LONG dlibMoveHi, DWORD dwOrigin, ULARGE_INTEGER* plibNewPosition)
{
    LARGE_INTEGER move;
    move.LowPart = dlibMoveLo;
    move.HighPart = dlibMoveHi;
    return self->inner->Seek(move, dwOrigin, plibNewPosition);
}

HRESULT STDMETHODCALLTYPE WceStream_SetSize(
    WceStreamWrapper* self, DWORD libNewSizeLo, DWORD libNewSizeHi)
{
    ULARGE_INTEGER size;
    size.LowPart = libNewSizeLo;
    size.HighPart = libNewSizeHi;
    return self->inner->SetSize(size);
}

HRESULT STDMETHODCALLTYPE WceStream_CopyTo(
    WceStreamWrapper* self, IStream* pstm, DWORD cbLo, DWORD cbHi, ULARGE_INTEGER* pcbRead, ULARGE_INTEGER* pcbWritten)
{
    ULARGE_INTEGER cb;
    cb.LowPart = cbLo;
    cb.HighPart = cbHi;
    return self->inner->CopyTo(UnwrapStream(pstm), cb, pcbRead, pcbWritten);
}

HRESULT STDMETHODCALLTYPE WceStream_Commit(WceStreamWrapper* self, DWORD grfCommitFlags)
{
    return self->inner->Commit(grfCommitFlags);
}

HRESULT STDMETHODCALLTYPE WceStream_Revert(WceStreamWrapper* self)
{
    return self->inner->Revert();
}

HRESULT STDMETHODCALLTYPE WceStream_LockRegion(
    WceStreamWrapper* self, DWORD offLo, DWORD offHi, DWORD cbLo, DWORD cbHi, DWORD dwLockType)
{
    ULARGE_INTEGER off, cb;
    off.LowPart = offLo;
    off.HighPart = offHi;
    cb.LowPart = cbLo;
    cb.HighPart = cbHi;
    return self->inner->LockRegion(off, cb, dwLockType);
}

HRESULT STDMETHODCALLTYPE WceStream_UnlockRegion(
    WceStreamWrapper* self, DWORD offLo, DWORD offHi, DWORD cbLo, DWORD cbHi, DWORD dwLockType)
{
    ULARGE_INTEGER off, cb;
    off.LowPart = offLo;
    off.HighPart = offHi;
    cb.LowPart = cbLo;
    cb.HighPart = cbHi;
    return self->inner->UnlockRegion(off, cb, dwLockType);
}

HRESULT STDMETHODCALLTYPE WceStream_Stat(WceStreamWrapper* self, STATSTG* pstatstg, DWORD grfStatFlag)
{
    return self->inner->Stat(pstatstg, grfStatFlag);
}

HRESULT STDMETHODCALLTYPE WceStream_Clone(WceStreamWrapper* self, IStream** ppstm)
{
    if (!ppstm)
        return self->inner->Clone(ppstm);
    *ppstm = NULL;
    IStream* raw = NULL;
    HRESULT hr = self->inner->Clone(&raw);
    if (SUCCEEDED(hr) && raw)
    {
        HRESULT wrapHr = WrapStreamOrFail(raw, ppstm);
        if (FAILED(wrapHr))
            hr = wrapHr;
    }
    return hr;
}

// --- IStorage wrapper methods ---

HRESULT STDMETHODCALLTYPE WceStorage_QueryInterface(WceStorageWrapper* self, REFIID riid, void** ppv)
{
    if (!ppv)
        return E_POINTER;
    *ppv = NULL;
    if (GuidEqual(riid, kIidIUnknown) || GuidEqual(riid, kIidIStorage))
    {
        ::InterlockedIncrement(&self->refCount);
        *ppv = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}

ULONG STDMETHODCALLTYPE WceStorage_AddRef(WceStorageWrapper* self)
{
    return static_cast<ULONG>(::InterlockedIncrement(&self->refCount));
}

ULONG STDMETHODCALLTYPE WceStorage_Release(WceStorageWrapper* self)
{
    LONG count = ::InterlockedDecrement(&self->refCount);
    if (count == 0)
    {
        if (self->inner)
            self->inner->Release();
        ::HeapFree(::GetProcessHeap(), 0, self);
    }
    return static_cast<ULONG>(count);
}

HRESULT STDMETHODCALLTYPE WceStorage_CreateStream(
    WceStorageWrapper* self, const OLECHAR* pwcsName, DWORD grfMode, DWORD reserved1, DWORD reserved2, IStream** ppstm)
{
    if (!ppstm)
        return self->inner->CreateStream(pwcsName, grfMode, reserved1, reserved2, ppstm);
    *ppstm = NULL;
    IStream* raw = NULL;
    HRESULT hr = self->inner->CreateStream(pwcsName, grfMode, reserved1, reserved2, &raw);
    if (SUCCEEDED(hr) && raw)
    {
        HRESULT wrapHr = WrapStreamOrFail(raw, ppstm);
        if (FAILED(wrapHr))
            hr = wrapHr;
    }
    return hr;
}

HRESULT STDMETHODCALLTYPE WceStorage_OpenStream(
    WceStorageWrapper* self, const OLECHAR* pwcsName, void* reserved1, DWORD grfMode, DWORD reserved2, IStream** ppstm)
{
    if (!ppstm)
        return self->inner->OpenStream(pwcsName, reserved1, grfMode, reserved2, ppstm);
    *ppstm = NULL;
    IStream* raw = NULL;
    HRESULT hr = self->inner->OpenStream(pwcsName, reserved1, grfMode, reserved2, &raw);
    if (SUCCEEDED(hr) && raw)
    {
        HRESULT wrapHr = WrapStreamOrFail(raw, ppstm);
        if (FAILED(wrapHr))
            hr = wrapHr;
    }
    return hr;
}

HRESULT STDMETHODCALLTYPE WceStorage_CreateStorage(
    WceStorageWrapper* self, const OLECHAR* pwcsName, DWORD grfMode, DWORD reserved1, DWORD reserved2, IStorage** ppstg)
{
    if (!ppstg)
        return self->inner->CreateStorage(pwcsName, grfMode, reserved1, reserved2, ppstg);
    *ppstg = NULL;
    IStorage* raw = NULL;
    HRESULT hr = self->inner->CreateStorage(pwcsName, grfMode, reserved1, reserved2, &raw);
    if (SUCCEEDED(hr) && raw)
    {
        HRESULT wrapHr = WrapStorageOrFail(raw, ppstg);
        if (FAILED(wrapHr))
            hr = wrapHr;
    }
    return hr;
}

HRESULT STDMETHODCALLTYPE WceStorage_OpenStorage(
    WceStorageWrapper* self, const OLECHAR* pwcsName, IStorage* pstgPriority, DWORD grfMode, SNB snbExclude, DWORD reserved, IStorage** ppstg)
{
    IStorage* rawPriority = UnwrapStorage(pstgPriority);
    if (!ppstg)
        return self->inner->OpenStorage(pwcsName, rawPriority, grfMode, snbExclude, reserved, ppstg);
    *ppstg = NULL;
    IStorage* raw = NULL;
    HRESULT hr = self->inner->OpenStorage(pwcsName, rawPriority, grfMode, snbExclude, reserved, &raw);
    if (SUCCEEDED(hr) && raw)
    {
        HRESULT wrapHr = WrapStorageOrFail(raw, ppstg);
        if (FAILED(wrapHr))
            hr = wrapHr;
    }
    return hr;
}

HRESULT STDMETHODCALLTYPE WceStorage_CopyTo(
    WceStorageWrapper* self, DWORD ciidExclude, const IID* rgiidExclude, SNB snbExclude, IStorage* pstgDest)
{
    return self->inner->CopyTo(ciidExclude, rgiidExclude, snbExclude, UnwrapStorage(pstgDest));
}

HRESULT STDMETHODCALLTYPE WceStorage_MoveElementTo(
    WceStorageWrapper* self, const OLECHAR* pwcsName, IStorage* pstgDest, const OLECHAR* pwcsNewName, DWORD grfFlags)
{
    return self->inner->MoveElementTo(pwcsName, UnwrapStorage(pstgDest), pwcsNewName, grfFlags);
}

HRESULT STDMETHODCALLTYPE WceStorage_Commit(WceStorageWrapper* self, DWORD grfCommitFlags)
{
    return self->inner->Commit(grfCommitFlags);
}

HRESULT STDMETHODCALLTYPE WceStorage_Revert(WceStorageWrapper* self)
{
    return self->inner->Revert();
}

HRESULT STDMETHODCALLTYPE WceStorage_EnumElements(
    WceStorageWrapper* self, DWORD reserved1, void* reserved2, DWORD reserved3, IEnumSTATSTG** ppenum)
{
    if (!ppenum)
        return self->inner->EnumElements(reserved1, reserved2, reserved3, ppenum);
    *ppenum = NULL;
    IEnumSTATSTG* raw = NULL;
    HRESULT hr = self->inner->EnumElements(reserved1, reserved2, reserved3, &raw);
    if (SUCCEEDED(hr) && raw)
    {
        HRESULT wrapHr = WrapEnumStatStgOrFail(raw, ppenum);
        if (FAILED(wrapHr))
            hr = wrapHr;
    }
    return hr;
}

HRESULT STDMETHODCALLTYPE WceStorage_DestroyElement(WceStorageWrapper* self, const OLECHAR* pwcsName)
{
    return self->inner->DestroyElement(pwcsName);
}

HRESULT STDMETHODCALLTYPE WceStorage_RenameElement(WceStorageWrapper* self, const OLECHAR* pwcsOldName, const OLECHAR* pwcsNewName)
{
    return self->inner->RenameElement(pwcsOldName, pwcsNewName);
}

HRESULT STDMETHODCALLTYPE WceStorage_SetElementTimes(
    WceStorageWrapper* self, const OLECHAR* pwcsName, const FILETIME* pctime, const FILETIME* patime, const FILETIME* pmtime)
{
    return self->inner->SetElementTimes(pwcsName, pctime, patime, pmtime);
}

HRESULT STDMETHODCALLTYPE WceStorage_SetClass(WceStorageWrapper* self, REFCLSID clsid)
{
    return self->inner->SetClass(clsid);
}

HRESULT STDMETHODCALLTYPE WceStorage_SetStateBits(WceStorageWrapper* self, DWORD grfStateBits, DWORD grfMask)
{
    return self->inner->SetStateBits(grfStateBits, grfMask);
}

HRESULT STDMETHODCALLTYPE WceStorage_Stat(WceStorageWrapper* self, STATSTG* pstatstg, DWORD grfStatFlag)
{
    return self->inner->Stat(pstatstg, grfStatFlag);
}

// --- IEnumSTATSTG wrapper methods ---

HRESULT STDMETHODCALLTYPE WceEnumStatStg_QueryInterface(WceEnumStatStgWrapper* self, REFIID riid, void** ppv)
{
    if (!ppv)
        return E_POINTER;
    *ppv = NULL;
    if (GuidEqual(riid, kIidIUnknown) || GuidEqual(riid, kIidIEnumSTATSTG))
    {
        ::InterlockedIncrement(&self->refCount);
        *ppv = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}

ULONG STDMETHODCALLTYPE WceEnumStatStg_AddRef(WceEnumStatStgWrapper* self)
{
    return static_cast<ULONG>(::InterlockedIncrement(&self->refCount));
}

ULONG STDMETHODCALLTYPE WceEnumStatStg_Release(WceEnumStatStgWrapper* self)
{
    LONG count = ::InterlockedDecrement(&self->refCount);
    if (count == 0)
    {
        if (self->inner)
            self->inner->Release();
        ::HeapFree(::GetProcessHeap(), 0, self);
    }
    return static_cast<ULONG>(count);
}

HRESULT STDMETHODCALLTYPE WceEnumStatStg_Next(
    WceEnumStatStgWrapper* self, ULONG celt, STATSTG* rgelt, ULONG* pceltFetched)
{
    return self->inner->Next(celt, rgelt, pceltFetched);
}

HRESULT STDMETHODCALLTYPE WceEnumStatStg_Skip(WceEnumStatStgWrapper* self, ULONG celt)
{
    return self->inner->Skip(celt);
}

HRESULT STDMETHODCALLTYPE WceEnumStatStg_Reset(WceEnumStatStgWrapper* self)
{
    return self->inner->Reset();
}

HRESULT STDMETHODCALLTYPE WceEnumStatStg_Clone(WceEnumStatStgWrapper* self, IEnumSTATSTG** ppenum)
{
    if (!ppenum)
        return self->inner->Clone(ppenum);
    *ppenum = NULL;
    IEnumSTATSTG* raw = NULL;
    HRESULT hr = self->inner->Clone(&raw);
    if (SUCCEEDED(hr) && raw)
    {
        HRESULT wrapHr = WrapEnumStatStgOrFail(raw, ppenum);
        if (FAILED(wrapHr))
            hr = wrapHr;
    }
    return hr;
}

// --- A32 interworking + 8-byte SP-realigning COM vtable veneers ---
// Each 20-byte veneer runs in A32 mode (bit 0 == 0):
//   ldr  r12, [pc, #8]   (load Thumb-2 target with bit 0 == 1)
//   tst  sp, #4          (already 8-byte aligned?)
//   bxeq r12             (fast tail-call into Thumb-2 if SP % 8 == 0)
//   b    __a32_ole_align_call<N>  (realign SP and copy exactly N stack DWORDs)
//   .long <target>

extern const char __a32_ole_WceStream_QueryInterface[];
extern const char __a32_ole_WceStream_AddRef[];
extern const char __a32_ole_WceStream_Release[];
extern const char __a32_ole_WceStream_Read[];
extern const char __a32_ole_WceStream_Write[];
extern const char __a32_ole_WceStream_Seek[];
extern const char __a32_ole_WceStream_SetSize[];
extern const char __a32_ole_WceStream_CopyTo[];
extern const char __a32_ole_WceStream_Commit[];
extern const char __a32_ole_WceStream_Revert[];
extern const char __a32_ole_WceStream_LockRegion[];
extern const char __a32_ole_WceStream_UnlockRegion[];
extern const char __a32_ole_WceStream_Stat[];
extern const char __a32_ole_WceStream_Clone[];

extern const char __a32_ole_WceStorage_QueryInterface[];
extern const char __a32_ole_WceStorage_AddRef[];
extern const char __a32_ole_WceStorage_Release[];
extern const char __a32_ole_WceStorage_CreateStream[];
extern const char __a32_ole_WceStorage_OpenStream[];
extern const char __a32_ole_WceStorage_CreateStorage[];
extern const char __a32_ole_WceStorage_OpenStorage[];
extern const char __a32_ole_WceStorage_CopyTo[];
extern const char __a32_ole_WceStorage_MoveElementTo[];
extern const char __a32_ole_WceStorage_Commit[];
extern const char __a32_ole_WceStorage_Revert[];
extern const char __a32_ole_WceStorage_EnumElements[];
extern const char __a32_ole_WceStorage_DestroyElement[];
extern const char __a32_ole_WceStorage_RenameElement[];
extern const char __a32_ole_WceStorage_SetElementTimes[];
extern const char __a32_ole_WceStorage_SetClass[];
extern const char __a32_ole_WceStorage_SetStateBits[];
extern const char __a32_ole_WceStorage_Stat[];

extern const char __a32_ole_WceEnumStatStg_QueryInterface[];
extern const char __a32_ole_WceEnumStatStg_AddRef[];
extern const char __a32_ole_WceEnumStatStg_Release[];
extern const char __a32_ole_WceEnumStatStg_Next[];
extern const char __a32_ole_WceEnumStatStg_Skip[];
extern const char __a32_ole_WceEnumStatStg_Reset[];
extern const char __a32_ole_WceEnumStatStg_Clone[];

#define WCE_OLE_A32_VENEER(fn, helper) \
    "__a32_ole_" #fn ":\n" \
    "    .long 0xE59FC008\n" /* ldr  r12, [pc, #8] */ \
    "    .long 0xE31D0004\n" /* tst  sp, #4 */ \
    "    .long 0x012FFF1C\n" /* bxeq r12 */ \
    "    .long 0xEA000000 + (((" #helper " - . - 8) >> 2) & 0x00FFFFFF)\n" \
    "    .long " #fn "\n"

__asm__(
    ".section .text.wce_ole_a32,\"ax\"\n"
    ".p2align 2\n"

    // 0 stack args (SP % 8 == 4 at entry -> push {lr} aligns SP to 8 bytes)
    "__a32_ole_align_call0:\n"
    "    .long 0xE52DE004\n" /* push {lr} */
    "    .long 0xE12FFF3C\n" /* blx  r12 */
    "    .long 0xE49DE004\n" /* pop  {lr} */
    "    .long 0xE12FFF1E\n" /* bx   lr */

    // 1 stack arg (SP % 8 == 4 at entry -> SP-20 is 8-byte aligned; arg0 at [SP+20])
    "__a32_ole_align_call1:\n"
    "    .long 0xE92D4010\n" /* push {r4, lr} */
    "    .long 0xE24DD00C\n" /* sub  sp, sp, #12 */
    "    .long 0xE59D4014\n" /* ldr  r4, [sp, #20] */
    "    .long 0xE58D4000\n" /* str  r4, [sp, #0] */
    "    .long 0xE12FFF3C\n" /* blx  r12 */
    "    .long 0xE28DD00C\n" /* add  sp, sp, #12 */
    "    .long 0xE8BD4010\n" /* pop  {r4, lr} */
    "    .long 0xE12FFF1E\n" /* bx   lr */

    // 2 stack args (arg0 at [SP+20], arg1 at [SP+24])
    "__a32_ole_align_call2:\n"
    "    .long 0xE92D4010\n" /* push {r4, lr} */
    "    .long 0xE24DD00C\n" /* sub  sp, sp, #12 */
    "    .long 0xE59D4014\n" /* ldr  r4, [sp, #20] */
    "    .long 0xE58D4000\n" /* str  r4, [sp, #0] */
    "    .long 0xE59D4018\n" /* ldr  r4, [sp, #24] */
    "    .long 0xE58D4004\n" /* str  r4, [sp, #4] */
    "    .long 0xE12FFF3C\n" /* blx  r12 */
    "    .long 0xE28DD00C\n" /* add  sp, sp, #12 */
    "    .long 0xE8BD4010\n" /* pop  {r4, lr} */
    "    .long 0xE12FFF1E\n" /* bx   lr */

    // 3 stack args (arg0 at [SP+20], arg1 at [SP+24], arg2 at [SP+28])
    "__a32_ole_align_call3:\n"
    "    .long 0xE92D4010\n" /* push {r4, lr} */
    "    .long 0xE24DD00C\n" /* sub  sp, sp, #12 */
    "    .long 0xE59D4014\n" /* ldr  r4, [sp, #20] */
    "    .long 0xE58D4000\n" /* str  r4, [sp, #0] */
    "    .long 0xE59D4018\n" /* ldr  r4, [sp, #24] */
    "    .long 0xE58D4004\n" /* str  r4, [sp, #4] */
    "    .long 0xE59D401C\n" /* ldr  r4, [sp, #28] */
    "    .long 0xE58D4008\n" /* str  r4, [sp, #8] */
    "    .long 0xE12FFF3C\n" /* blx  r12 */
    "    .long 0xE28DD00C\n" /* add  sp, sp, #12 */
    "    .long 0xE8BD4010\n" /* pop  {r4, lr} */
    "    .long 0xE12FFF1E\n" /* bx   lr */

    // IStream (14 slots)
    WCE_OLE_A32_VENEER(WceStream_QueryInterface, __a32_ole_align_call0)
    WCE_OLE_A32_VENEER(WceStream_AddRef,         __a32_ole_align_call0)
    WCE_OLE_A32_VENEER(WceStream_Release,        __a32_ole_align_call0)
    WCE_OLE_A32_VENEER(WceStream_Read,           __a32_ole_align_call0)
    WCE_OLE_A32_VENEER(WceStream_Write,          __a32_ole_align_call0)
    WCE_OLE_A32_VENEER(WceStream_Seek,           __a32_ole_align_call1)
    WCE_OLE_A32_VENEER(WceStream_SetSize,        __a32_ole_align_call0)
    WCE_OLE_A32_VENEER(WceStream_CopyTo,         __a32_ole_align_call2)
    WCE_OLE_A32_VENEER(WceStream_Commit,         __a32_ole_align_call0)
    WCE_OLE_A32_VENEER(WceStream_Revert,         __a32_ole_align_call0)
    WCE_OLE_A32_VENEER(WceStream_LockRegion,     __a32_ole_align_call2)
    WCE_OLE_A32_VENEER(WceStream_UnlockRegion,   __a32_ole_align_call2)
    WCE_OLE_A32_VENEER(WceStream_Stat,           __a32_ole_align_call0)
    WCE_OLE_A32_VENEER(WceStream_Clone,          __a32_ole_align_call0)

    // IStorage (18 slots)
    WCE_OLE_A32_VENEER(WceStorage_QueryInterface,  __a32_ole_align_call0)
    WCE_OLE_A32_VENEER(WceStorage_AddRef,          __a32_ole_align_call0)
    WCE_OLE_A32_VENEER(WceStorage_Release,         __a32_ole_align_call0)
    WCE_OLE_A32_VENEER(WceStorage_CreateStream,    __a32_ole_align_call2)
    WCE_OLE_A32_VENEER(WceStorage_OpenStream,      __a32_ole_align_call2)
    WCE_OLE_A32_VENEER(WceStorage_CreateStorage,   __a32_ole_align_call2)
    WCE_OLE_A32_VENEER(WceStorage_OpenStorage,     __a32_ole_align_call3)
    WCE_OLE_A32_VENEER(WceStorage_CopyTo,          __a32_ole_align_call1)
    WCE_OLE_A32_VENEER(WceStorage_MoveElementTo,   __a32_ole_align_call1)
    WCE_OLE_A32_VENEER(WceStorage_Commit,          __a32_ole_align_call0)
    WCE_OLE_A32_VENEER(WceStorage_Revert,          __a32_ole_align_call0)
    WCE_OLE_A32_VENEER(WceStorage_EnumElements,    __a32_ole_align_call1)
    WCE_OLE_A32_VENEER(WceStorage_DestroyElement,  __a32_ole_align_call0)
    WCE_OLE_A32_VENEER(WceStorage_RenameElement,   __a32_ole_align_call0)
    WCE_OLE_A32_VENEER(WceStorage_SetElementTimes, __a32_ole_align_call1)
    WCE_OLE_A32_VENEER(WceStorage_SetClass,        __a32_ole_align_call0)
    WCE_OLE_A32_VENEER(WceStorage_SetStateBits,    __a32_ole_align_call0)
    WCE_OLE_A32_VENEER(WceStorage_Stat,            __a32_ole_align_call0)

    // IEnumSTATSTG (7 slots)
    WCE_OLE_A32_VENEER(WceEnumStatStg_QueryInterface, __a32_ole_align_call0)
    WCE_OLE_A32_VENEER(WceEnumStatStg_AddRef,         __a32_ole_align_call0)
    WCE_OLE_A32_VENEER(WceEnumStatStg_Release,        __a32_ole_align_call0)
    WCE_OLE_A32_VENEER(WceEnumStatStg_Next,           __a32_ole_align_call0)
    WCE_OLE_A32_VENEER(WceEnumStatStg_Skip,           __a32_ole_align_call0)
    WCE_OLE_A32_VENEER(WceEnumStatStg_Reset,          __a32_ole_align_call0)
    WCE_OLE_A32_VENEER(WceEnumStatStg_Clone,          __a32_ole_align_call0)

    ".text\n"
);
#undef WCE_OLE_A32_VENEER

} // extern "C"

namespace {

static WceStreamVtbl g_wceStreamVtbl;
static WceStorageVtbl g_wceStorageVtbl;
static WceEnumStatStgVtbl g_wceEnumStatStgVtbl;
static INIT_ONCE g_wceOleVtblsOnce = INIT_ONCE_STATIC_INIT;

static const void* StripThumbBit(const void* sym)
{
    return reinterpret_cast<const void*>(
        reinterpret_cast<uintptr_t>(sym) & ~static_cast<uintptr_t>(1));
}

// On ARMNT COFF, lld sets bit 0 on all code-section symbol relocations.
// Strip bit 0 at runtime (same pattern as wcecl/CESHELL/ceshell_dll.cpp) so
// every vtable slot is a true A32 address (bit 0 == 0).
static BOOL CALLBACK InitWceOleVtbls(PINIT_ONCE, PVOID, PVOID*)
{
    static const void* const kStreamSyms[14] = {
        __a32_ole_WceStream_QueryInterface,
        __a32_ole_WceStream_AddRef,
        __a32_ole_WceStream_Release,
        __a32_ole_WceStream_Read,
        __a32_ole_WceStream_Write,
        __a32_ole_WceStream_Seek,
        __a32_ole_WceStream_SetSize,
        __a32_ole_WceStream_CopyTo,
        __a32_ole_WceStream_Commit,
        __a32_ole_WceStream_Revert,
        __a32_ole_WceStream_LockRegion,
        __a32_ole_WceStream_UnlockRegion,
        __a32_ole_WceStream_Stat,
        __a32_ole_WceStream_Clone
    };
    static const void* const kStorageSyms[18] = {
        __a32_ole_WceStorage_QueryInterface,
        __a32_ole_WceStorage_AddRef,
        __a32_ole_WceStorage_Release,
        __a32_ole_WceStorage_CreateStream,
        __a32_ole_WceStorage_OpenStream,
        __a32_ole_WceStorage_CreateStorage,
        __a32_ole_WceStorage_OpenStorage,
        __a32_ole_WceStorage_CopyTo,
        __a32_ole_WceStorage_MoveElementTo,
        __a32_ole_WceStorage_Commit,
        __a32_ole_WceStorage_Revert,
        __a32_ole_WceStorage_EnumElements,
        __a32_ole_WceStorage_DestroyElement,
        __a32_ole_WceStorage_RenameElement,
        __a32_ole_WceStorage_SetElementTimes,
        __a32_ole_WceStorage_SetClass,
        __a32_ole_WceStorage_SetStateBits,
        __a32_ole_WceStorage_Stat
    };
    static const void* const kEnumSyms[7] = {
        __a32_ole_WceEnumStatStg_QueryInterface,
        __a32_ole_WceEnumStatStg_AddRef,
        __a32_ole_WceEnumStatStg_Release,
        __a32_ole_WceEnumStatStg_Next,
        __a32_ole_WceEnumStatStg_Skip,
        __a32_ole_WceEnumStatStg_Reset,
        __a32_ole_WceEnumStatStg_Clone
    };
    for (size_t i = 0; i < 14; ++i)
        g_wceStreamVtbl.slots[i] = StripThumbBit(kStreamSyms[i]);
    for (size_t i = 0; i < 18; ++i)
        g_wceStorageVtbl.slots[i] = StripThumbBit(kStorageSyms[i]);
    for (size_t i = 0; i < 7; ++i)
        g_wceEnumStatStgVtbl.slots[i] = StripThumbBit(kEnumSyms[i]);
    return TRUE;
}

static void EnsureWceOleVtbls()
{
    ::InitOnceExecuteOnce(&g_wceOleVtblsOnce, InitWceOleVtbls, NULL, NULL);
}

static HRESULT WrapStreamOrFail(IStream* raw, IStream** out)
{
    if (!raw)
    {
        *out = NULL;
        return S_OK;
    }
    if (*reinterpret_cast<const void* const*>(raw) == &g_wceStreamVtbl)
    {
        *out = raw;
        return S_OK;
    }
    EnsureWceOleVtbls();
    WceStreamWrapper* wrap = static_cast<WceStreamWrapper*>(
        ::HeapAlloc(::GetProcessHeap(), 0, sizeof(WceStreamWrapper)));
    if (!wrap)
    {
        raw->Release();
        *out = NULL;
        return E_OUTOFMEMORY;
    }
    wrap->lpVtbl = &g_wceStreamVtbl;
    wrap->refCount = 1;
    wrap->inner = raw;
    *out = reinterpret_cast<IStream*>(wrap);
    return S_OK;
}

static IStream* UnwrapStream(IStream* stream)
{
    if (!stream)
        return NULL;
    if (*reinterpret_cast<const void* const*>(stream) == &g_wceStreamVtbl)
        return reinterpret_cast<WceStreamWrapper*>(stream)->inner;
    return stream;
}

static HRESULT WrapStorageOrFail(IStorage* raw, IStorage** out)
{
    if (!raw)
    {
        *out = NULL;
        return S_OK;
    }
    if (*reinterpret_cast<const void* const*>(raw) == &g_wceStorageVtbl)
    {
        *out = raw;
        return S_OK;
    }
    EnsureWceOleVtbls();
    WceStorageWrapper* wrap = static_cast<WceStorageWrapper*>(
        ::HeapAlloc(::GetProcessHeap(), 0, sizeof(WceStorageWrapper)));
    if (!wrap)
    {
        raw->Release();
        *out = NULL;
        return E_OUTOFMEMORY;
    }
    wrap->lpVtbl = &g_wceStorageVtbl;
    wrap->refCount = 1;
    wrap->inner = raw;
    *out = reinterpret_cast<IStorage*>(wrap);
    return S_OK;
}

static IStorage* UnwrapStorage(IStorage* storage)
{
    if (!storage)
        return NULL;
    if (*reinterpret_cast<const void* const*>(storage) == &g_wceStorageVtbl)
        return reinterpret_cast<WceStorageWrapper*>(storage)->inner;
    return storage;
}

static HRESULT WrapEnumStatStgOrFail(IEnumSTATSTG* raw, IEnumSTATSTG** out)
{
    if (!raw)
    {
        *out = NULL;
        return S_OK;
    }
    if (*reinterpret_cast<const void* const*>(raw) == &g_wceEnumStatStgVtbl)
    {
        *out = raw;
        return S_OK;
    }
    EnsureWceOleVtbls();
    WceEnumStatStgWrapper* wrap = static_cast<WceEnumStatStgWrapper*>(
        ::HeapAlloc(::GetProcessHeap(), 0, sizeof(WceEnumStatStgWrapper)));
    if (!wrap)
    {
        raw->Release();
        *out = NULL;
        return E_OUTOFMEMORY;
    }
    wrap->lpVtbl = &g_wceEnumStatStgVtbl;
    wrap->refCount = 1;
    wrap->inner = raw;
    *out = reinterpret_cast<IEnumSTATSTG*>(wrap);
    return S_OK;
}

static IUnknown* UnwrapUnknown(IUnknown* unk)
{
    if (!unk)
        return NULL;
    const void* vtbl = *reinterpret_cast<const void* const*>(unk);
    if (vtbl == &g_wceStreamVtbl)
        return reinterpret_cast<WceStreamWrapper*>(unk)->inner;
    if (vtbl == &g_wceStorageVtbl)
        return reinterpret_cast<WceStorageWrapper*>(unk)->inner;
    if (vtbl == &g_wceEnumStatStgVtbl)
        return reinterpret_cast<WceEnumStatStgWrapper*>(unk)->inner;
    return unk;
}

// --- REGDB_E_CLASSNOTREG diagnostics -------------------------------------
// wce32.dll must stay free of <string>/libc++, and this path can run before
// any guest CRT is usable, so the CLSID/IID text is produced with pure
// integer hex formatting into fixed stack buffers. No swprintf_s means no
// chance of a truncation-triggered __fastfail(7) hiding the COM failure.
static WCHAR* WceAppendHexDigits(WCHAR* out, unsigned long value, int digits)
{
    static const WCHAR kHexDigits[] = L"0123456789ABCDEF";
    for (int shift = (digits - 1) * 4; shift >= 0; shift -= 4)
        *out++ = kHexDigits[(value >> shift) & 0xFu];
    return out;
}

static void WceFormatGuidForLog(REFGUID guid, WCHAR out[40])
{
    // "{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}" + NUL == 39 WCHARs.
    WCHAR* p = out;
    *p++ = L'{';
    p = WceAppendHexDigits(p, guid.Data1, 8);
    *p++ = L'-';
    p = WceAppendHexDigits(p, guid.Data2, 4);
    *p++ = L'-';
    p = WceAppendHexDigits(p, guid.Data3, 4);
    *p++ = L'-';
    p = WceAppendHexDigits(p, guid.Data4[0], 2);
    p = WceAppendHexDigits(p, guid.Data4[1], 2);
    *p++ = L'-';
    for (int i = 2; i < 8; ++i)
        p = WceAppendHexDigits(p, guid.Data4[i], 2);
    *p++ = L'}';
    *p = L'\0';
}

static WCHAR* WceAppendTextTo(WCHAR* dst, const WCHAR* end, const WCHAR* text)
{
    while (text && *text && dst < end)
        *dst++ = *text++;
    return dst;
}

static volatile LONG g_wceOle32ClassNotRegLogCount = 0;

static void WceLogClassNotRegistered(const WCHAR* api, REFCLSID clsid, REFIID iid)
{
    if (::InterlockedIncrement(&g_wceOle32ClassNotRegLogCount) > 32)
        return;
    WCHAR clsidText[40];
    WCHAR iidText[40];
    WceFormatGuidForLog(clsid, clsidText);
    WceFormatGuidForLog(iid, iidText);

    WCHAR msg[192];
    WCHAR* p = msg;
    WCHAR* const end = msg + _countof(msg) - 1;
    p = WceAppendTextTo(p, end, L"[WCE-OLE32] ");
    p = WceAppendTextTo(p, end, api);
    p = WceAppendTextTo(p, end, L" REGDB_E_CLASSNOTREG clsid=");
    p = WceAppendTextTo(p, end, clsidText);
    p = WceAppendTextTo(p, end, L" iid=");
    p = WceAppendTextTo(p, end, iidText);
    p = WceAppendTextTo(p, end, L"\n");
    *p = L'\0';
    ::OutputDebugStringW(msg);
}

} // namespace

#define FORWARD(ret, name, params, args, missing) \
    extern "C" ret WINAPI name##_WCE params \
    { \
        auto fn = reinterpret_cast<decltype(&::name)>(WCE_RESOLVE_PROC_CACHED(SystemOle32(), #name)); \
        if (fn) return fn args; \
        SetLastError(ERROR_CALL_NOT_IMPLEMENTED); \
        return missing; \
    }

extern "C" BOOL APIENTRY DllMain(HMODULE, DWORD, LPVOID) { return TRUE; }

extern "C" SIZE_T WINAPI CoTaskMemSize_WCE(LPVOID pv)
{
    if (!pv)
        return static_cast<SIZE_T>(-1);
    auto fn = reinterpret_cast<decltype(&::CoGetMalloc)>(
        WCE_RESOLVE_PROC_CACHED(SystemOle32(), "CoGetMalloc"));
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
    auto load = reinterpret_cast<decltype(&::LoadLibraryW)>(
        WCE_RESOLVE_CORE_PROC_CACHED("LoadLibraryW"));
    if (load)
    {
        HMODULE module = load(name);
        if (module)
            return module;
    }
    auto fn = reinterpret_cast<decltype(&::CoLoadLibrary)>(
        WCE_RESOLVE_PROC_CACHED(SystemOle32(), "CoLoadLibrary"));
    return fn ? fn(name, autoFree) : NULL;
}

extern "C" void WINAPI CoFreeLibrary_WCE(HINSTANCE instance)
{
    ::FreeLibrary(instance);
}

extern "C" HRESULT WINAPI GetClassFile_WCE(LPCOLESTR filename, CLSID* clsid)
{
    auto fn = reinterpret_cast<decltype(&::GetClassFile)>(
        WCE_RESOLVE_PROC_CACHED(SystemOle32(), "GetClassFile"));
    if (!fn)
    {
        SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
        return E_NOTIMPL;
    }
    WCHAR hostBuf[1024];
    LPCWSTR target = filename ? WceResolveReadPathBufViaCoredllW(filename, hostBuf, 1024) : NULL;
    return fn(target, clsid);
}

extern "C" HRESULT WINAPI StgCreateDocfile_WCE(const WCHAR* name, DWORD mode,
                                              DWORD reserved, IStorage** storage)
{
    if (storage)
        *storage = NULL;
    auto fn = reinterpret_cast<decltype(&::StgCreateDocfile)>(
        WCE_RESOLVE_PROC_CACHED(SystemOle32(), "StgCreateDocfile"));
    if (!fn)
    {
        SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
        return E_NOTIMPL;
    }
    WCHAR hostBuf[1024];
    LPCWSTR target = name ? WceResolveReadPathBufViaCoredllW(name, hostBuf, 1024) : NULL;
    if (!storage)
        return fn(target, mode, reserved, storage);
    IStorage* raw = NULL;
    HRESULT hr = fn(target, mode, reserved, &raw);
    if (SUCCEEDED(hr) && raw)
    {
        HRESULT wrapHr = WrapStorageOrFail(raw, storage);
        if (FAILED(wrapHr))
            hr = wrapHr;
    }
    return hr;
}

extern "C" HRESULT WINAPI StgOpenStorage_WCE(const WCHAR* name, IStorage* priority,
                                            DWORD mode, SNB exclude, DWORD reserved,
                                            IStorage** storage)
{
    if (storage)
        *storage = NULL;
    auto fn = reinterpret_cast<decltype(&::StgOpenStorage)>(
        WCE_RESOLVE_PROC_CACHED(SystemOle32(), "StgOpenStorage"));
    if (!fn)
    {
        SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
        return E_NOTIMPL;
    }
    WCHAR hostBuf[1024];
    LPCWSTR target = name ? WceResolveReadPathBufViaCoredllW(name, hostBuf, 1024) : NULL;
    IStorage* rawPriority = UnwrapStorage(priority);
    if (!storage)
        return fn(target, rawPriority, mode, exclude, reserved, storage);
    IStorage* raw = NULL;
    HRESULT hr = fn(target, rawPriority, mode, exclude, reserved, &raw);
    if (SUCCEEDED(hr) && raw)
    {
        HRESULT wrapHr = WrapStorageOrFail(raw, storage);
        if (FAILED(wrapHr))
            hr = wrapHr;
    }
    return hr;
}

FORWARD(HRESULT, CLSIDFromProgID,
    (LPCOLESTR lpszProgID, LPCLSID lpclsid),
    (lpszProgID, lpclsid), E_NOTIMPL)

FORWARD(HRESULT, CLSIDFromString,
    (LPCOLESTR lpsz, LPCLSID pclsid),
    (lpsz, pclsid), E_NOTIMPL)

// Explicit wrappers (not FORWARD) so a host-side REGDB_E_CLASSNOTREG is
// diagnosable: the guest-visible HRESULT and LastError are preserved exactly,
// only an OutputDebugStringW line with the requested CLSID/IID is added.
extern "C" HRESULT WINAPI CoCreateInstance_WCE(
    REFCLSID rclsid, LPUNKNOWN pUnkOuter, DWORD dwClsContext, REFIID riid, LPVOID *ppv)
{
    if (IsEqualCLSID(rclsid, CLSID_WceImagingFactory))
        return WceCreateImagingFactory(pUnkOuter, riid, ppv);
    auto fn = reinterpret_cast<decltype(&::CoCreateInstance)>(
        WCE_RESOLVE_PROC_CACHED(SystemOle32(), "CoCreateInstance"));
    if (!fn)
    {
        SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
        return E_NOTIMPL;
    }
    // WCECL wrapper objects (IStream/IStorage/IEnumSTATSTG) must not leak into
    // host ole32 when used as the aggregation unknown; UnwrapUnknown is the
    // same identity-preserving convention used by OleRun/OleDraw.
    const HRESULT hr = fn(rclsid, UnwrapUnknown(pUnkOuter), dwClsContext, riid, ppv);
    if (hr == REGDB_E_CLASSNOTREG)
    {
        const DWORD savedError = ::GetLastError();
        WceLogClassNotRegistered(L"CoCreateInstance", rclsid, riid);
        ::SetLastError(savedError);
    }
    return hr;
}

FORWARD(void, CoFreeUnusedLibraries,
    (),
    (), )

FORWARD(void, CoFreeUnusedLibrariesEx,
    (DWORD dwUnloadDelay, DWORD dwReserved),
    (dwUnloadDelay, dwReserved), )

extern "C" HRESULT WINAPI CoGetClassObject_WCE(
    REFCLSID rclsid, DWORD dwClsContext, LPVOID pvReserved, REFIID riid, LPVOID *ppv)
{
    if (IsEqualCLSID(rclsid, CLSID_WceImagingFactory))
        return WceGetImagingFactoryClassObject(riid, ppv);
    auto fn = reinterpret_cast<decltype(&::CoGetClassObject)>(
        WCE_RESOLVE_PROC_CACHED(SystemOle32(), "CoGetClassObject"));
    if (!fn)
    {
        SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
        return E_NOTIMPL;
    }
    const HRESULT hr = fn(rclsid, dwClsContext, pvReserved, riid, ppv);
    if (hr == REGDB_E_CLASSNOTREG)
    {
        const DWORD savedError = ::GetLastError();
        WceLogClassNotRegistered(L"CoGetClassObject", rclsid, riid);
        ::SetLastError(savedError);
    }
    return hr;
}

FORWARD(HRESULT, CoInitializeEx,
    (LPVOID pvReserved, DWORD dwCoInit),
    (pvReserved, dwCoInit), E_NOTIMPL)

FORWARD(HRESULT, CoSetState,
    (IUnknown* state),
    (UnwrapUnknown(state)), E_NOTIMPL)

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

extern "C" HRESULT WINAPI CreateStreamOnHGlobal_WCE(HGLOBAL hGlobal, WINBOOL fDeleteOnRelease, LPSTREAM *ppstm)
{
    if (ppstm)
        *ppstm = NULL;
    auto fn = reinterpret_cast<decltype(&::CreateStreamOnHGlobal)>(
        WCE_RESOLVE_PROC_CACHED(SystemOle32(), "CreateStreamOnHGlobal"));
    if (!fn)
    {
        SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
        return E_NOTIMPL;
    }
    if (!ppstm)
        return fn(hGlobal, fDeleteOnRelease, ppstm);
    IStream* raw = NULL;
    HRESULT hr = fn(hGlobal, fDeleteOnRelease, &raw);
    if (SUCCEEDED(hr) && raw)
    {
        HRESULT wrapHr = WrapStreamOrFail(raw, ppstm);
        if (FAILED(wrapHr))
            hr = wrapHr;
    }
    return hr;
}

FORWARD(HRESULT, GetHGlobalFromStream,
    (LPSTREAM pstm, HGLOBAL *phglobal),
    (UnwrapStream(pstm), phglobal), E_NOTIMPL)

FORWARD(HRESULT, OleCreate,
    (REFCLSID rclsid, REFIID riid, DWORD renderopt, LPFORMATETC pFormatEtc, LPOLECLIENTSITE pClientSite, LPSTORAGE pStg, LPVOID *ppvObj),
    (rclsid, riid, renderopt, pFormatEtc, pClientSite, UnwrapStorage(pStg), ppvObj), E_NOTIMPL)

FORWARD(HRESULT, OleDraw,
    (LPUNKNOWN pUnknown, DWORD dwAspect, HDC hdcDraw, LPCRECT lprcBounds),
    (UnwrapUnknown(pUnknown), dwAspect, hdcDraw, lprcBounds), E_NOTIMPL)

FORWARD(WINBOOL, OleIsRunning,
    (LPOLEOBJECT pObject),
    (pObject), FALSE)

FORWARD(HRESULT, OleRun,
    (LPUNKNOWN pUnknown),
    (UnwrapUnknown(pUnknown)), E_NOTIMPL)

FORWARD(HRESULT, OleSave,
    (LPPERSISTSTORAGE pPS, LPSTORAGE pStg, WINBOOL fSameAsLoad),
    (pPS, UnwrapStorage(pStg), fSameAsLoad), E_NOTIMPL)

FORWARD(HRESULT, OleSetContainedObject,
    (LPUNKNOWN pUnknown, WINBOOL fContained),
    (UnwrapUnknown(pUnknown), fContained), E_NOTIMPL)

FORWARD(HRESULT, OleSetMenuDescriptor,
    (HOLEMENU holemenu, HWND hwndFrame, HWND hwndActiveObject, LPOLEINPLACEFRAME lpFrame, LPOLEINPLACEACTIVEOBJECT lpActiveObj),
    (holemenu, hwndFrame, hwndActiveObject, lpFrame, lpActiveObj), E_NOTIMPL)

FORWARD(HRESULT, ProgIDFromCLSID,
    (REFCLSID clsid, LPOLESTR *lplpszProgID),
    (clsid, lplpszProgID), E_NOTIMPL)

FORWARD(HRESULT, ReadClassStg,
    (LPSTORAGE pStg, CLSID *pclsid),
    (UnwrapStorage(pStg), pclsid), E_NOTIMPL)

FORWARD(HRESULT, ReadClassStm,
    (LPSTREAM pStm, CLSID *pclsid),
    (UnwrapStream(pStm), pclsid), E_NOTIMPL)

FORWARD(void, ReleaseStgMedium,
    (LPSTGMEDIUM medium),
    (medium), )

extern "C" HRESULT WINAPI StgCreateDocfileOnILockBytes_WCE(ILockBytes *plkbyt, DWORD grfMode, DWORD reserved, IStorage **ppstgOpen)
{
    if (ppstgOpen)
        *ppstgOpen = NULL;
    auto fn = reinterpret_cast<decltype(&::StgCreateDocfileOnILockBytes)>(
        WCE_RESOLVE_PROC_CACHED(SystemOle32(), "StgCreateDocfileOnILockBytes"));
    if (!fn)
    {
        SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
        return E_NOTIMPL;
    }
    if (!ppstgOpen)
        return fn(plkbyt, grfMode, reserved, ppstgOpen);
    IStorage* raw = NULL;
    HRESULT hr = fn(plkbyt, grfMode, reserved, &raw);
    if (SUCCEEDED(hr) && raw)
    {
        HRESULT wrapHr = WrapStorageOrFail(raw, ppstgOpen);
        if (FAILED(wrapHr))
            hr = wrapHr;
    }
    return hr;
}

extern "C" HRESULT WINAPI StgOpenStorageOnILockBytes_WCE(ILockBytes *plkbyt, IStorage *pstgPriority, DWORD grfMode, SNB snbExclude, DWORD reserved, IStorage **ppstgOpen)
{
    if (ppstgOpen)
        *ppstgOpen = NULL;
    auto fn = reinterpret_cast<decltype(&::StgOpenStorageOnILockBytes)>(
        WCE_RESOLVE_PROC_CACHED(SystemOle32(), "StgOpenStorageOnILockBytes"));
    if (!fn)
    {
        SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
        return E_NOTIMPL;
    }
    IStorage* rawPriority = UnwrapStorage(pstgPriority);
    if (!ppstgOpen)
        return fn(plkbyt, rawPriority, grfMode, snbExclude, reserved, ppstgOpen);
    IStorage* raw = NULL;
    HRESULT hr = fn(plkbyt, rawPriority, grfMode, snbExclude, reserved, &raw);
    if (SUCCEEDED(hr) && raw)
    {
        HRESULT wrapHr = WrapStorageOrFail(raw, ppstgOpen);
        if (FAILED(wrapHr))
            hr = wrapHr;
    }
    return hr;
}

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
    (UnwrapStorage(pStg), rclsid), E_NOTIMPL)

FORWARD(HRESULT, WriteClassStm,
    (LPSTREAM pStm, REFCLSID rclsid),
    (UnwrapStream(pStm), rclsid), E_NOTIMPL)

FORWARD(HRESULT, CoCreateGuid,
    (GUID *pguid),
    (pguid), E_NOTIMPL)

#undef FORWARD
