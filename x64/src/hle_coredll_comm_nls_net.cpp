// HLE for COREDLL Serial/Comm, NLS/Locale/CodePage, WNet and RAS exports.
//
// Guest file HANDLEs are sub-system ids resolved through MinimalHle::Lookup();
// the native host handle comes from Handle::Native().  Guest wide strings and
// the 32-bit ARM NETRESOURCEW / dialog structures are marshalled explicitly so
// no host pointer ever leaks into guest memory.

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "minimal_hle.h"
#include "abi_marshal.h"
#include "hle_handle.h"

#include <windows.h>
#include <winnetwk.h>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <cwchar>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

namespace wcecl {
namespace {

using U = uint32_t;

constexpr U kMaxBytes = 64u << 20;

// ---------------------------------------------------------------------------
// Shared small helpers
// ---------------------------------------------------------------------------

U FailCode(GuestCpu& cpu, U error) {
    cpu.SetLastError(error);
    return error;
}

HWND ToGuestHwnd(U value) {
    return reinterpret_cast<HWND>(static_cast<INT_PTR>(static_cast<int32_t>(value)));
}

// ---------------------------------------------------------------------------
// NLS user-default locale (SetUserDefaultLCID / Enum*)
// ---------------------------------------------------------------------------

std::atomic<uint32_t> g_userDefaultLcid{0};

LCID ResolveLocale(LCID locale) {
    if (locale == LOCALE_USER_DEFAULT) {
        const uint32_t custom = g_userDefaultLcid.load(std::memory_order_relaxed);
        if (custom != 0)
            return static_cast<LCID>(custom);
    }
    return locale;
}

// ---------------------------------------------------------------------------
// Guest enumeration callback bridge
// ---------------------------------------------------------------------------

struct GuestEnumCall {
    GuestCpu* cpu{};
    U proc{};
    U scratch{};
    U lparam{};
    bool failed{};
};

thread_local GuestEnumCall* g_enumCall = nullptr;

BOOL InvokeGuestNameCallback(const wchar_t* name, bool withParam) {
    GuestEnumCall* call = g_enumCall;
    if (!call || !call->cpu || !call->proc)
        return FALSE;

    const size_t length = std::wcslen(name);
    if (length >= 250u) {
        call->failed = true;
        return FALSE;
    }
    const U bytes = static_cast<U>((length + 1) * sizeof(wchar_t));
    if (!call->cpu->Memory().WriteBytes(call->scratch, name, bytes)) {
        call->failed = true;
        return FALSE;
    }

    std::vector<U> args{call->scratch};
    if (withParam)
        args.push_back(call->lparam);
    U result{};
    if (call->cpu->CallGuest(call->proc, args, &result) != StopReason::ReturnSentinel || !result) {
        call->failed = true;
        return FALSE;
    }
    return TRUE;
}

BOOL CALLBACK NameEnumProc(LPWSTR name) {
    return InvokeGuestNameCallback(name, false);
}

BOOL CALLBACK UiLanguageEnumProc(LPWSTR name, LONG_PTR lparam) {
    (void)lparam;
    return InvokeGuestNameCallback(name, true);
}

// Runs a host enumeration with a freshly allocated guest scratch string.
template <class F>
BOOL RunNameEnum(GuestCpu& cpu, GuestHeap& heap, U proc, U lparam, F&& enumerate) {
    if (!proc) {
        cpu.SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    const U scratch = heap.Alloc(512);
    if (!scratch) {
        cpu.SetLastError(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    GuestEnumCall call;
    call.cpu = &cpu;
    call.proc = proc;
    call.scratch = scratch;
    call.lparam = lparam;
    GuestEnumCall* previous = g_enumCall;
    g_enumCall = &call;
    const BOOL ok = enumerate();
    g_enumCall = previous;
    heap.Free(scratch);
    const BOOL success = ok && !call.failed;
    cpu.SetLastError(success ? ERROR_SUCCESS : GetLastError());
    return success;
}

// ---------------------------------------------------------------------------
// Text marshalling helpers
// ---------------------------------------------------------------------------

bool ReadText(GuestMemory& mem, U src, int cch, std::wstring& text) {
    text.clear();
    if (!src)
        return false;
    if (cch < -1)
        return false;
    if (cch == -1) {
        text = ReadWide(mem, src);
        return true;
    }
    if (cch == 0)
        return true;
    if (static_cast<U>(cch) > kMaxBytes / sizeof(wchar_t))
        return false;
    text.resize(static_cast<size_t>(cch));
    return mem.ReadBytes(src, text.data(), static_cast<size_t>(cch) * sizeof(wchar_t));
}

// int-returning NLS helper shared by GetStringTypeW / GetStringTypeExW.
int QueryStringType(GuestCpu& cpu, LCID locale, bool useLocale, DWORD infoType, U src, int cchSrc, U dst) {
    std::wstring text;
    if (!ReadText(cpu.Memory(), src, cchSrc, text)) {
        cpu.SetLastError(ERROR_NOACCESS);
        return 0;
    }
    const int count = cchSrc == -1 ? static_cast<int>(text.size()) + 1 : cchSrc;
    if (count < 0 || static_cast<U>(count) > kMaxBytes / sizeof(wchar_t)) {
        cpu.SetLastError(ERROR_INVALID_PARAMETER);
        return 0;
    }
    std::vector<WORD> types(static_cast<size_t>(count) > 0 ? static_cast<size_t>(count) : 1u, 0);
    BOOL ok = useLocale ? ::GetStringTypeExW(locale, infoType, text.c_str(), cchSrc, types.data())
                        : ::GetStringTypeW(infoType, text.c_str(), cchSrc, types.data());
    if (!ok) {
        cpu.SetLastError(GetLastError());
        return 0;
    }
    if (cchSrc != 0 && !cpu.Memory().WriteBytes(dst, types.data(), static_cast<size_t>(count) * sizeof(WORD))) {
        cpu.SetLastError(ERROR_NOACCESS);
        return 0;
    }
    cpu.SetLastError(ERROR_SUCCESS);
    return count;
}

// ---------------------------------------------------------------------------
// Comm structures: identical field layout on ARM32 and x64 (no pointers).
// ---------------------------------------------------------------------------

static_assert(sizeof(DCB) == 28, "DCB must be pointer-free (28 bytes)");
static_assert(sizeof(COMMTIMEOUTS) == 20, "COMMTIMEOUTS must be 20 bytes");
static_assert(sizeof(COMSTAT) == 12, "COMSTAT must be 12 bytes");
static_assert(sizeof(COMMPROP) == 64, "COMMPROP must be 64 bytes");

// ---------------------------------------------------------------------------
// WNet structures (guest side is 32-bit)
// ---------------------------------------------------------------------------

struct GuestNetResource {
    U scope{};
    U type{};
    U display{};
    U usage{};
    U local{};
    U remote{};
    U comment{};
    U provider{};
};
static_assert(sizeof(GuestNetResource) == 32, "ARM NETRESOURCEW is 32 bytes");

struct GuestConnectDlg {
    U cbStructure{};
    U hwndOwner{};
    U connRes{};
    U flags{};
    U devNum{};
};
static_assert(sizeof(GuestConnectDlg) == 20, "ARM CONNECTDLGSTRUCTW is 20 bytes");

struct GuestDiscDlg {
    U cbStructure{};
    U hwndOwner{};
    U local{};
    U remote{};
    U flags{};
};
static_assert(sizeof(GuestDiscDlg) == 20, "ARM DISCDLGSTRUCTW is 20 bytes");

bool ReadNetResource(GuestMemory& mem, U va, NETRESOURCEW& out, std::wstring& local,
                     std::wstring& remote, std::wstring& comment, std::wstring& provider) {
    out = NETRESOURCEW{};
    local.clear();
    remote.clear();
    comment.clear();
    provider.clear();
    if (!va)
        return true;

    GuestNetResource guest;
    if (!mem.ReadBytes(va, &guest, sizeof(guest)))
        return false;

    if (guest.local)
        local = ReadWide(mem, guest.local);
    if (guest.remote)
        remote = ReadWide(mem, guest.remote);
    if (guest.comment)
        comment = ReadWide(mem, guest.comment);
    if (guest.provider)
        provider = ReadWide(mem, guest.provider);

    out.dwScope = guest.scope;
    out.dwType = guest.type;
    out.dwDisplayType = guest.display;
    out.dwUsage = guest.usage;
    out.lpLocalName = guest.local ? local.data() : nullptr;
    out.lpRemoteName = guest.remote ? remote.data() : nullptr;
    out.lpComment = guest.comment ? comment.data() : nullptr;
    out.lpProvider = guest.provider ? provider.data() : nullptr;
    return true;
}

// Append a wide string to a byte image, returning its byte offset.
U AppendWide(std::vector<BYTE>& image, const wchar_t* text) {
    const size_t offset = image.size();
    if (!text)
        return 0u;
    const size_t bytes = (std::wcslen(text) + 1) * sizeof(wchar_t);
    const size_t old = image.size();
    image.resize(old + bytes);
    std::memcpy(image.data() + old, text, bytes);
    while ((image.size() & 3u) != 0)
        image.push_back(0);
    return static_cast<U>(offset);
}

void WriteWord(std::vector<BYTE>& image, U offset, U value) {
    if (static_cast<size_t>(offset) + 4u <= image.size())
        std::memcpy(image.data() + offset, &value, 4);
}

// Packs a host UNIVERSAL_NAME_INFOW / REMOTE_NAME_INFOW into ARM layout.
bool PackUniversalName(U level, const void* hostBuffer, U guestBase, std::vector<BYTE>& out) {
    out.clear();
    if (level == UNIVERSAL_NAME_INFO_LEVEL) {
        const auto* info = static_cast<const UNIVERSAL_NAME_INFOW*>(hostBuffer);
        out.resize(4);
        const U offset = AppendWide(out, info->lpUniversalName);
        WriteWord(out, 0, offset ? guestBase + offset : 0u);
        return true;
    }
    if (level == REMOTE_NAME_INFO_LEVEL) {
        const auto* info = static_cast<const REMOTE_NAME_INFOW*>(hostBuffer);
        out.resize(12);
        const U universal = AppendWide(out, info->lpUniversalName);
        const U connection = AppendWide(out, info->lpConnectionName);
        const U remainder = AppendWide(out, info->lpRemainingPath);
        WriteWord(out, 0, universal ? guestBase + universal : 0u);
        WriteWord(out, 4, connection ? guestBase + connection : 0u);
        WriteWord(out, 8, remainder ? guestBase + remainder : 0u);
        return true;
    }
    return false;
}

// Packs a host NETRESOURCEW array into the ARM 32-bit layout.
void PackNetResourceArray(const NETRESOURCEW* items, U count, U guestBase, std::vector<BYTE>& out) {
    out.assign(static_cast<size_t>(count) * 32u, 0);
    const size_t countSize = static_cast<size_t>(count);
    std::vector<U> local(countSize), remote(countSize), comment(countSize), provider(countSize);
    for (U i = 0; i < count; ++i) {
        local[i] = AppendWide(out, items[i].lpLocalName);
        remote[i] = AppendWide(out, items[i].lpRemoteName);
        comment[i] = AppendWide(out, items[i].lpComment);
        provider[i] = AppendWide(out, items[i].lpProvider);
    }
    for (U i = 0; i < count; ++i) {
        GuestNetResource guest;
        guest.scope = items[i].dwScope;
        guest.type = items[i].dwType;
        guest.display = items[i].dwDisplayType;
        guest.usage = items[i].dwUsage;
        guest.local = local[i] ? guestBase + local[i] : 0u;
        guest.remote = remote[i] ? guestBase + remote[i] : 0u;
        guest.comment = comment[i] ? guestBase + comment[i] : 0u;
        guest.provider = provider[i] ? guestBase + provider[i] : 0u;
        std::memcpy(out.data() + static_cast<size_t>(i) * 32u, &guest, sizeof(guest));
    }
}

// ---------------------------------------------------------------------------
// mpr.dll (WNet) dynamic binding
// ---------------------------------------------------------------------------

#pragma warning(push)
#pragma warning(disable : 4191)

template <class T>
T ResolveMpr(HMODULE module, const char* name) {
    return reinterpret_cast<T>(::GetProcAddress(module, name));
}

#pragma warning(pop)

using PfnWNetAddConnection3W = DWORD(WINAPI*)(HWND, LPNETRESOURCEW, LPCWSTR, LPCWSTR, DWORD);
using PfnWNetCancelConnection2W = DWORD(WINAPI*)(LPCWSTR, DWORD, BOOL);
using PfnWNetConnectionDialog1W = DWORD(WINAPI*)(LPCONNECTDLGSTRUCTW);
using PfnWNetDisconnectDialog = DWORD(WINAPI*)(HWND, DWORD);
using PfnWNetDisconnectDialog1W = DWORD(WINAPI*)(LPDISCDLGSTRUCTW);
using PfnWNetGetConnectionW = DWORD(WINAPI*)(LPCWSTR, LPWSTR, LPDWORD);
using PfnWNetGetUniversalNameW = DWORD(WINAPI*)(LPCWSTR, DWORD, LPVOID, LPDWORD);
using PfnWNetGetUserW = DWORD(WINAPI*)(LPCWSTR, LPWSTR, LPDWORD);
using PfnWNetOpenEnumW = DWORD(WINAPI*)(DWORD, DWORD, DWORD, LPNETRESOURCEW, LPHANDLE);
using PfnWNetCloseEnum = DWORD(WINAPI*)(HANDLE);
using PfnWNetEnumResourceW = DWORD(WINAPI*)(HANDLE, LPDWORD, LPVOID, LPDWORD);

struct MprApi {
    HMODULE module{};
    PfnWNetAddConnection3W addConnection3{};
    PfnWNetCancelConnection2W cancelConnection2{};
    PfnWNetConnectionDialog1W connectionDialog1{};
    PfnWNetDisconnectDialog disconnectDialog{};
    PfnWNetDisconnectDialog1W disconnectDialog1{};
    PfnWNetGetConnectionW getConnection{};
    PfnWNetGetUniversalNameW getUniversalName{};
    PfnWNetGetUserW getUser{};
    PfnWNetOpenEnumW openEnum{};
    PfnWNetCloseEnum closeEnum{};
    PfnWNetEnumResourceW enumResource{};

    MprApi() {
        module = ::LoadLibraryW(L"mpr.dll");
        if (!module)
            return;
        addConnection3 = ResolveMpr<PfnWNetAddConnection3W>(module, "WNetAddConnection3W");
        cancelConnection2 = ResolveMpr<PfnWNetCancelConnection2W>(module, "WNetCancelConnection2W");
        connectionDialog1 = ResolveMpr<PfnWNetConnectionDialog1W>(module, "WNetConnectionDialog1W");
        disconnectDialog = ResolveMpr<PfnWNetDisconnectDialog>(module, "WNetDisconnectDialog");
        disconnectDialog1 = ResolveMpr<PfnWNetDisconnectDialog1W>(module, "WNetDisconnectDialog1W");
        getConnection = ResolveMpr<PfnWNetGetConnectionW>(module, "WNetGetConnectionW");
        getUniversalName = ResolveMpr<PfnWNetGetUniversalNameW>(module, "WNetGetUniversalNameW");
        getUser = ResolveMpr<PfnWNetGetUserW>(module, "WNetGetUserW");
        openEnum = ResolveMpr<PfnWNetOpenEnumW>(module, "WNetOpenEnumW");
        closeEnum = ResolveMpr<PfnWNetCloseEnum>(module, "WNetCloseEnum");
        enumResource = ResolveMpr<PfnWNetEnumResourceW>(module, "WNetEnumResourceW");
    }
};

MprApi& Mpr() {
    static MprApi api;
    return api;
}

struct WNetEnumTable {
    std::mutex mutex;
    U next{0x78000001u};
    std::map<U, HANDLE> handles;

    ~WNetEnumTable() {
        std::vector<HANDLE> remaining;
        {
            std::lock_guard lock(mutex);
            remaining.reserve(handles.size());
            for (const auto& [_, h] : handles)
                if (h) remaining.push_back(h);
            handles.clear();
        }
        if (!remaining.empty()) {
            if (const auto closeFn = Mpr().closeEnum) {
                for (HANDLE h : remaining) closeFn(h);
            }
        }
    }
};

} // namespace

void MinimalHle::RegisterCoreDllCommNlsNet() {
    auto enumTable = std::make_shared<WNetEnumTable>();
    auto reg = [this](uint16_t ord, const char* name, auto fn) {
        loader_.RegisterFunction(ord, name, BindApi(fn));
    };

    // Resolve a guest file handle and return the native host handle.
    auto commHandle = [this](GuestCpu& cpu, U id) -> HANDLE {
        Ref handle = Lookup(id);
        if (!handle || handle->kind != Handle::File) {
            cpu.SetLastError(ERROR_INVALID_HANDLE);
            return INVALID_HANDLE_VALUE;
        }
        return handle->Native();
    };

    // -----------------------------------------------------------------------
    // Serial / Comm (@107..@122)
    // -----------------------------------------------------------------------
    reg(107, "ClearCommBreak", [commHandle](GuestCpu& cpu, U id) {
        const HANDLE native = commHandle(cpu, id);
        if (native == INVALID_HANDLE_VALUE)
            return FALSE;
        const BOOL ok = ::ClearCommBreak(native);
        cpu.SetLastError(ok ? ERROR_SUCCESS : GetLastError());
        return ok;
    });
    reg(108, "ClearCommError", [commHandle](GuestCpu& cpu, U id, U errorsVa, U statVa) {
        const HANDLE native = commHandle(cpu, id);
        if (native == INVALID_HANDLE_VALUE)
            return FALSE;
        DWORD errors = 0;
        COMSTAT stat{};
        const BOOL ok = ::ClearCommError(native, &errors, &stat);
        const DWORD hostError = ok ? ERROR_SUCCESS : GetLastError();
        if (errorsVa && !cpu.Memory().WriteBytes(errorsVa, &errors, sizeof(errors))) {
            cpu.SetLastError(ERROR_NOACCESS);
            return FALSE;
        }
        if (ok && statVa && !cpu.Memory().WriteBytes(statVa, &stat, sizeof(stat))) {
            cpu.SetLastError(ERROR_NOACCESS);
            return FALSE;
        }
        cpu.SetLastError(hostError);
        return ok;
    });
    reg(109, "EscapeCommFunction", [commHandle](GuestCpu& cpu, U id, U function) {
        const HANDLE native = commHandle(cpu, id);
        if (native == INVALID_HANDLE_VALUE)
            return FALSE;
        const BOOL ok = ::EscapeCommFunction(native, function);
        cpu.SetLastError(ok ? ERROR_SUCCESS : GetLastError());
        return ok;
    });
    reg(110, "GetCommMask", [commHandle](GuestCpu& cpu, U id, U out) {
        const HANDLE native = commHandle(cpu, id);
        if (native == INVALID_HANDLE_VALUE)
            return FALSE;
        DWORD mask = 0;
        const BOOL ok = ::GetCommMask(native, &mask);
        cpu.SetLastError(ok ? ERROR_SUCCESS : GetLastError());
        if (!ok)
            return FALSE;
        if (!out || !cpu.Memory().WriteBytes(out, &mask, sizeof(mask))) {
            cpu.SetLastError(ERROR_NOACCESS);
            return FALSE;
        }
        return TRUE;
    });
    reg(111, "GetCommModemStatus", [commHandle](GuestCpu& cpu, U id, U out) {
        const HANDLE native = commHandle(cpu, id);
        if (native == INVALID_HANDLE_VALUE)
            return FALSE;
        DWORD status = 0;
        const BOOL ok = ::GetCommModemStatus(native, &status);
        cpu.SetLastError(ok ? ERROR_SUCCESS : GetLastError());
        if (!ok)
            return FALSE;
        if (!out || !cpu.Memory().WriteBytes(out, &status, sizeof(status))) {
            cpu.SetLastError(ERROR_NOACCESS);
            return FALSE;
        }
        return TRUE;
    });
    reg(112, "GetCommProperties", [commHandle](GuestCpu& cpu, U id, U out) {
        const HANDLE native = commHandle(cpu, id);
        if (native == INVALID_HANDLE_VALUE)
            return FALSE;
        COMMPROP prop{};
        const BOOL ok = ::GetCommProperties(native, &prop);
        cpu.SetLastError(ok ? ERROR_SUCCESS : GetLastError());
        if (!ok)
            return FALSE;
        if (!out || !cpu.Memory().WriteBytes(out, &prop, sizeof(prop))) {
            cpu.SetLastError(ERROR_NOACCESS);
            return FALSE;
        }
        return TRUE;
    });
    reg(113, "GetCommState", [commHandle](GuestCpu& cpu, U id, U out) {
        const HANDLE native = commHandle(cpu, id);
        if (native == INVALID_HANDLE_VALUE)
            return FALSE;
        DCB dcb{};
        dcb.DCBlength = sizeof(DCB);
        const BOOL ok = ::GetCommState(native, &dcb);
        cpu.SetLastError(ok ? ERROR_SUCCESS : GetLastError());
        if (!ok)
            return FALSE;
        if (!out || !cpu.Memory().WriteBytes(out, &dcb, sizeof(dcb))) {
            cpu.SetLastError(ERROR_NOACCESS);
            return FALSE;
        }
        return TRUE;
    });
    reg(114, "GetCommTimeouts", [commHandle](GuestCpu& cpu, U id, U out) {
        const HANDLE native = commHandle(cpu, id);
        if (native == INVALID_HANDLE_VALUE)
            return FALSE;
        COMMTIMEOUTS timeouts{};
        const BOOL ok = ::GetCommTimeouts(native, &timeouts);
        cpu.SetLastError(ok ? ERROR_SUCCESS : GetLastError());
        if (!ok)
            return FALSE;
        if (!out || !cpu.Memory().WriteBytes(out, &timeouts, sizeof(timeouts))) {
            cpu.SetLastError(ERROR_NOACCESS);
            return FALSE;
        }
        return TRUE;
    });
    reg(115, "PurgeComm", [commHandle](GuestCpu& cpu, U id, U flags) {
        const HANDLE native = commHandle(cpu, id);
        if (native == INVALID_HANDLE_VALUE)
            return FALSE;
        const BOOL ok = ::PurgeComm(native, flags);
        cpu.SetLastError(ok ? ERROR_SUCCESS : GetLastError());
        return ok;
    });
    reg(116, "SetCommBreak", [commHandle](GuestCpu& cpu, U id) {
        const HANDLE native = commHandle(cpu, id);
        if (native == INVALID_HANDLE_VALUE)
            return FALSE;
        const BOOL ok = ::SetCommBreak(native);
        cpu.SetLastError(ok ? ERROR_SUCCESS : GetLastError());
        return ok;
    });
    reg(117, "SetCommMask", [commHandle](GuestCpu& cpu, U id, U mask) {
        const HANDLE native = commHandle(cpu, id);
        if (native == INVALID_HANDLE_VALUE)
            return FALSE;
        const BOOL ok = ::SetCommMask(native, mask);
        cpu.SetLastError(ok ? ERROR_SUCCESS : GetLastError());
        return ok;
    });
    reg(118, "SetCommState", [commHandle](GuestCpu& cpu, U id, U in) {
        const HANDLE native = commHandle(cpu, id);
        if (native == INVALID_HANDLE_VALUE)
            return FALSE;
        DCB dcb{};
        if (!in || !cpu.Memory().ReadBytes(in, &dcb, sizeof(dcb))) {
            cpu.SetLastError(ERROR_NOACCESS);
            return FALSE;
        }
        const BOOL ok = ::SetCommState(native, &dcb);
        cpu.SetLastError(ok ? ERROR_SUCCESS : GetLastError());
        return ok;
    });
    reg(119, "SetCommTimeouts", [commHandle](GuestCpu& cpu, U id, U in) {
        const HANDLE native = commHandle(cpu, id);
        if (native == INVALID_HANDLE_VALUE)
            return FALSE;
        COMMTIMEOUTS timeouts{};
        if (!in || !cpu.Memory().ReadBytes(in, &timeouts, sizeof(timeouts))) {
            cpu.SetLastError(ERROR_NOACCESS);
            return FALSE;
        }
        const BOOL ok = ::SetCommTimeouts(native, &timeouts);
        cpu.SetLastError(ok ? ERROR_SUCCESS : GetLastError());
        return ok;
    });
    reg(120, "SetupComm", [commHandle](GuestCpu& cpu, U id, U inQueue, U outQueue) {
        const HANDLE native = commHandle(cpu, id);
        if (native == INVALID_HANDLE_VALUE)
            return FALSE;
        const BOOL ok = ::SetupComm(native, inQueue, outQueue);
        cpu.SetLastError(ok ? ERROR_SUCCESS : GetLastError());
        return ok;
    });
    reg(121, "TransmitCommChar", [commHandle](GuestCpu& cpu, U id, U value) {
        const HANDLE native = commHandle(cpu, id);
        if (native == INVALID_HANDLE_VALUE)
            return FALSE;
        const BOOL ok = ::TransmitCommChar(native, static_cast<char>(value));
        cpu.SetLastError(ok ? ERROR_SUCCESS : GetLastError());
        return ok;
    });
    reg(122, "WaitCommEvent", [commHandle](GuestCpu& cpu, U id, U maskVa, U overlapped) {
        const HANDLE native = commHandle(cpu, id);
        if (native == INVALID_HANDLE_VALUE)
            return FALSE;
        // Guest OVERLAPPED uses 32-bit pointers; fall back to synchronous mode.
        (void)overlapped;
        DWORD mask = 0;
        const BOOL ok = ::WaitCommEvent(native, &mask, nullptr);
        cpu.SetLastError(ok ? ERROR_SUCCESS : GetLastError());
        if (!ok)
            return FALSE;
        if (!maskVa || !cpu.Memory().WriteBytes(maskVa, &mask, sizeof(mask))) {
            cpu.SetLastError(ERROR_NOACCESS);
            return FALSE;
        }
        return TRUE;
    });

    // -----------------------------------------------------------------------
    // NLS / Locale / CodePage (@185..@220, @1320, @1795)
    // -----------------------------------------------------------------------
    reg(185, "IsValidCodePage", [](U codePage) {
        return ::IsValidCodePage(codePage);
    });
    reg(191, "IsDBCSLeadByte", [](U testChar) {
        return ::IsDBCSLeadByte(static_cast<BYTE>(testChar));
    });
    reg(192, "IsDBCSLeadByteEx", [](U codePage, U testChar) {
        return ::IsDBCSLeadByteEx(codePage, static_cast<BYTE>(testChar));
    });
    reg(201, "SetLocaleInfoW", [this](GuestCpu& cpu, U locale, U type, U dataVa) {
        if (!dataVa) {
            cpu.SetLastError(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        const std::wstring data = ReadWide(mem_, dataVa);
        const BOOL ok = ::SetLocaleInfoW(ResolveLocale(locale), type, data.c_str());
        cpu.SetLastError(ok ? ERROR_SUCCESS : GetLastError());
        return ok;
    });
    reg(206, "EnumCalendarInfoW", [this](GuestCpu& cpu, U proc, U locale, U calId, U calType) {
        return RunNameEnum(cpu, heap_, proc, 0, [&]() {
            return ::EnumCalendarInfoW(NameEnumProc, ResolveLocale(locale), calId, calType);
        });
    });
    reg(207, "EnumTimeFormatsW", [this](GuestCpu& cpu, U proc, U locale, U flags) {
        return RunNameEnum(cpu, heap_, proc, 0, [&]() {
            return ::EnumTimeFormatsW(NameEnumProc, ResolveLocale(locale), flags);
        });
    });
    reg(216, "GetStringTypeW", [](GuestCpu& cpu, U infoType, U src, int cchSrc, U dst) {
        return QueryStringType(cpu, 0, false, infoType, src, cchSrc, dst);
    });
    reg(217, "GetStringTypeExW", [](GuestCpu& cpu, U locale, U infoType, U src, int cchSrc, U dst) {
        return QueryStringType(cpu, static_cast<LCID>(locale), true, infoType, src, cchSrc, dst);
    });
    reg(218, "FoldStringW", [](GuestCpu& cpu, U flags, U src, int cchSrc, U dst, int cchDst) {
        std::wstring text;
        if (!ReadText(cpu.Memory(), src, cchSrc, text)) {
            cpu.SetLastError(ERROR_NOACCESS);
            return 0;
        }
        if (cchDst < 0 || static_cast<U>(cchDst) > kMaxBytes / sizeof(wchar_t)) {
            cpu.SetLastError(ERROR_INVALID_PARAMETER);
            return 0;
        }
        std::vector<wchar_t> out(static_cast<size_t>(cchDst) > 0 ? static_cast<size_t>(cchDst) : 1u, L'\0');
        const int result = ::FoldStringW(flags, text.c_str(), cchSrc, out.data(), cchDst);
        if (result <= 0) {
            cpu.SetLastError(GetLastError());
            return 0;
        }
        if (cchDst != 0 &&
            !cpu.Memory().WriteBytes(dst, out.data(), static_cast<size_t>(result) * sizeof(wchar_t))) {
            cpu.SetLastError(ERROR_NOACCESS);
            return 0;
        }
        cpu.SetLastError(ERROR_SUCCESS);
        return result;
    });
    reg(220, "EnumSystemCodePagesW", [this](GuestCpu& cpu, U proc, U flags) {
        return RunNameEnum(cpu, heap_, proc, 0, [&]() {
            return ::EnumSystemCodePagesW(NameEnumProc, flags);
        });
    });
    reg(1320, "EnumUILanguagesW", [this](GuestCpu& cpu, U proc, U flags, U lparam) {
        return RunNameEnum(cpu, heap_, proc, lparam, [&]() {
            return ::EnumUILanguagesW(UiLanguageEnumProc, flags, static_cast<LONG_PTR>(lparam));
        });
    });
    reg(1795, "SetUserDefaultLCID", [](GuestCpu& cpu, U lcid) {
        if (!::IsValidLocale(lcid, LCID_SUPPORTED)) {
            cpu.SetLastError(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        g_userDefaultLcid.store(lcid, std::memory_order_relaxed);
        cpu.SetLastError(ERROR_SUCCESS);
        return TRUE;
    });

    // -----------------------------------------------------------------------
    // RAS (@342, @343, @344)
    //
    // No WinCE RAS stack / modem is exposed by the emulator, so a dial is
    // rejected immediately instead of blocking the guest in rasapi32.
    // -----------------------------------------------------------------------
    reg(342, "RasDial", [](GuestCpu& cpu, U, U, U, U, U, U connVa) {
        if (!connVa) {
            cpu.SetLastError(ERROR_INVALID_PARAMETER);
            return U(ERROR_INVALID_PARAMETER);
        }
        const U none = 0;
        if (!cpu.Memory().WriteBytes(connVa, &none, sizeof(none))) {
            cpu.SetLastError(ERROR_NOACCESS);
            return U(ERROR_NOACCESS);
        }
        cpu.SetLastError(ERROR_NOT_SUPPORTED);
        return U(ERROR_NOT_SUPPORTED);
    });
    reg(343, "RasHangup", [](GuestCpu& cpu, U) {
        cpu.SetLastError(ERROR_INVALID_HANDLE);
        return U(ERROR_INVALID_HANDLE);
    });
    reg(344, "RasHangUp", [](GuestCpu& cpu, U) {
        cpu.SetLastError(ERROR_INVALID_HANDLE);
        return U(ERROR_INVALID_HANDLE);
    });

    // -----------------------------------------------------------------------
    // WNet (@444..@454) - mpr.dll is resolved dynamically.
    // -----------------------------------------------------------------------
    reg(444, "WNetAddConnection3W", [this](GuestCpu& cpu, U hwnd, U resourceVa, U passwordVa, U userVa,
                                           U flags) -> U {
        NETRESOURCEW resource{};
        std::wstring local, remote, comment, provider;
        if (!ReadNetResource(mem_, resourceVa, resource, local, remote, comment, provider))
            return FailCode(cpu, ERROR_NOACCESS);
        if (!resourceVa)
            return FailCode(cpu, ERROR_INVALID_PARAMETER);
        const std::wstring password = passwordVa ? ReadWide(mem_, passwordVa) : std::wstring();
        const std::wstring user = userVa ? ReadWide(mem_, userVa) : std::wstring();
        const auto fn = Mpr().addConnection3;
        if (!fn)
            return FailCode(cpu, ERROR_NOT_SUPPORTED);
        const U result = fn(ToGuestHwnd(hwnd), &resource, passwordVa ? password.c_str() : nullptr,
                            userVa ? user.c_str() : nullptr, flags);
        cpu.SetLastError(result);
        return result;
    });
    reg(445, "WNetCancelConnection2W", [this](GuestCpu& cpu, U nameVa, U flags, U force) -> U {
        if (!nameVa)
            return FailCode(cpu, ERROR_INVALID_PARAMETER);
        const std::wstring name = ReadWide(mem_, nameVa);
        const auto fn = Mpr().cancelConnection2;
        if (!fn)
            return FailCode(cpu, ERROR_NOT_SUPPORTED);
        const U result = fn(name.c_str(), flags, force ? TRUE : FALSE);
        cpu.SetLastError(result);
        return result;
    });
    reg(446, "WNetConnectionDialog1W", [this](GuestCpu& cpu, U dialogVa) -> U {
        if (!dialogVa)
            return FailCode(cpu, ERROR_INVALID_PARAMETER);
        GuestConnectDlg guest;
        if (!mem_.ReadBytes(dialogVa, &guest, sizeof(guest)))
            return FailCode(cpu, ERROR_NOACCESS);
        if (guest.cbStructure < sizeof(guest))
            return FailCode(cpu, ERROR_INVALID_PARAMETER);

        NETRESOURCEW resource{};
        std::wstring local, remote, comment, provider;
        if (!ReadNetResource(mem_, guest.connRes, resource, local, remote, comment, provider))
            return FailCode(cpu, ERROR_NOACCESS);

        const auto fn = Mpr().connectionDialog1;
        if (!fn)
            return FailCode(cpu, ERROR_NOT_SUPPORTED);

        CONNECTDLGSTRUCTW host{};
        host.cbStructure = sizeof(host);
        host.hwndOwner = ToGuestHwnd(guest.hwndOwner);
        host.lpConnRes = guest.connRes ? &resource : nullptr;
        host.dwFlags = guest.flags;
        host.dwDevNum = guest.devNum;
        const U result = fn(&host);
        if (!mem_.WriteBytes(dialogVa + offsetof(GuestConnectDlg, devNum), &host.dwDevNum, sizeof(U)))
            return FailCode(cpu, ERROR_NOACCESS);
        cpu.SetLastError(result);
        return result;
    });
    reg(447, "WNetDisconnectDialog", [](GuestCpu& cpu, U hwnd, U type) -> U {
        const auto fn = Mpr().disconnectDialog;
        if (!fn)
            return FailCode(cpu, ERROR_NOT_SUPPORTED);
        const U result = fn(ToGuestHwnd(hwnd), type);
        cpu.SetLastError(result);
        return result;
    });
    reg(448, "WNetDisconnectDialog1W", [this](GuestCpu& cpu, U dialogVa) -> U {
        if (!dialogVa)
            return FailCode(cpu, ERROR_INVALID_PARAMETER);
        GuestDiscDlg guest;
        if (!mem_.ReadBytes(dialogVa, &guest, sizeof(guest)))
            return FailCode(cpu, ERROR_NOACCESS);
        if (guest.cbStructure < sizeof(guest))
            return FailCode(cpu, ERROR_INVALID_PARAMETER);

        const auto fn = Mpr().disconnectDialog1;
        if (!fn)
            return FailCode(cpu, ERROR_NOT_SUPPORTED);

        std::wstring local = guest.local ? ReadWide(mem_, guest.local) : std::wstring();
        std::wstring remote = guest.remote ? ReadWide(mem_, guest.remote) : std::wstring();
        DISCDLGSTRUCTW host{};
        host.cbStructure = sizeof(host);
        host.hwndOwner = ToGuestHwnd(guest.hwndOwner);
        host.lpLocalName = guest.local ? local.data() : nullptr;
        host.lpRemoteName = guest.remote ? remote.data() : nullptr;
        host.dwFlags = guest.flags;
        const U result = fn(&host);
        cpu.SetLastError(result);
        return result;
    });
    reg(449, "WNetGetConnectionW", [this](GuestCpu& cpu, U nameVa, U bufferVa, U lengthVa) -> U {
        if (!nameVa || !lengthVa)
            return FailCode(cpu, ERROR_INVALID_PARAMETER);
        U length = 0;
        if (!mem_.ReadBytes(lengthVa, &length, sizeof(length)))
            return FailCode(cpu, ERROR_NOACCESS);
        if (!bufferVa || length == 0)
            return FailCode(cpu, ERROR_INVALID_PARAMETER);
        if (length > 32768u)
            length = 32768u;
        const std::wstring name = ReadWide(mem_, nameVa);
        const auto fn = Mpr().getConnection;
        if (!fn)
            return FailCode(cpu, ERROR_NOT_SUPPORTED);

        std::vector<wchar_t> buffer(static_cast<size_t>(length) + 1u, L'\0');
        DWORD hostLength = length;
        const U result = fn(name.c_str(), buffer.data(), &hostLength);
        if (result == ERROR_SUCCESS) {
            U copied = static_cast<U>(std::wcslen(buffer.data()) + 1);
            if (copied > length)
                copied = length;
            hostLength = copied;
            if (!mem_.WriteBytes(bufferVa, buffer.data(), static_cast<size_t>(copied) * sizeof(wchar_t)))
                return FailCode(cpu, ERROR_NOACCESS);
        }
        if (!mem_.WriteBytes(lengthVa, &hostLength, sizeof(hostLength)))
            return FailCode(cpu, ERROR_NOACCESS);
        cpu.SetLastError(result);
        return result;
    });
    reg(450, "WNetGetUniversalNameW", [this](GuestCpu& cpu, U pathVa, U level, U bufferVa, U sizeVa) -> U {
        if (!pathVa || !sizeVa)
            return FailCode(cpu, ERROR_INVALID_PARAMETER);
        U guestSize = 0;
        if (!mem_.ReadBytes(sizeVa, &guestSize, sizeof(guestSize)))
            return FailCode(cpu, ERROR_NOACCESS);
        if (guestSize > kMaxBytes) {
            guestSize = kMaxBytes;
        }
        const std::wstring path = ReadWide(mem_, pathVa);
        const auto fn = Mpr().getUniversalName;
        if (!fn)
            return FailCode(cpu, ERROR_NOT_SUPPORTED);

        U hostCapacity = guestSize + 4096u;
        if (hostCapacity > kMaxBytes || hostCapacity < guestSize)
            hostCapacity = kMaxBytes;
        std::vector<BYTE> host(static_cast<size_t>(hostCapacity));
        DWORD hostSize = hostCapacity;
        U result = fn(path.c_str(), level, bufferVa ? host.data() : nullptr, &hostSize);

        if (result == ERROR_SUCCESS && bufferVa) {
            std::vector<BYTE> image;
            if (PackUniversalName(level, host.data(), bufferVa, image)) {
                const U needed = static_cast<U>(image.size());
                if (needed > guestSize) {
                    hostSize = needed;
                    result = ERROR_MORE_DATA;
                } else if (!mem_.WriteBytes(bufferVa, image.data(), image.size())) {
                    return FailCode(cpu, ERROR_NOACCESS);
                } else {
                    hostSize = needed;
                }
            }
        }
        if (!mem_.WriteBytes(sizeVa, &hostSize, sizeof(hostSize)))
            return FailCode(cpu, ERROR_NOACCESS);
        cpu.SetLastError(result);
        return result;
    });
    reg(451, "WNetGetUserW", [this](GuestCpu& cpu, U nameVa, U bufferVa, U lengthVa) -> U {
        if (!lengthVa || !bufferVa)
            return FailCode(cpu, ERROR_INVALID_PARAMETER);
        U length = 0;
        if (!mem_.ReadBytes(lengthVa, &length, sizeof(length)))
            return FailCode(cpu, ERROR_NOACCESS);
        if (length == 0)
            return FailCode(cpu, ERROR_INVALID_PARAMETER);
        if (length > 32768u)
            length = 32768u;
        const std::wstring name = nameVa ? ReadWide(mem_, nameVa) : std::wstring();
        const auto fn = Mpr().getUser;
        if (!fn)
            return FailCode(cpu, ERROR_NOT_SUPPORTED);

        std::vector<wchar_t> buffer(static_cast<size_t>(length) + 1u, L'\0');
        DWORD hostLength = length;
        const U result = fn(nameVa ? name.c_str() : nullptr, buffer.data(), &hostLength);
        if (result == ERROR_SUCCESS) {
            U copied = static_cast<U>(std::wcslen(buffer.data()) + 1);
            if (copied > length)
                copied = length;
            hostLength = copied;
            if (!mem_.WriteBytes(bufferVa, buffer.data(), static_cast<size_t>(copied) * sizeof(wchar_t)))
                return FailCode(cpu, ERROR_NOACCESS);
        }
        if (!mem_.WriteBytes(lengthVa, &hostLength, sizeof(hostLength)))
            return FailCode(cpu, ERROR_NOACCESS);
        cpu.SetLastError(result);
        return result;
    });
    reg(452, "WNetOpenEnumW", [this, enumTable](GuestCpu& cpu, U scope, U type, U usage, U resourceVa, U outVa) -> U {
        if (!outVa)
            return FailCode(cpu, ERROR_INVALID_PARAMETER);
        NETRESOURCEW resource{};
        std::wstring local, remote, comment, provider;
        if (!ReadNetResource(mem_, resourceVa, resource, local, remote, comment, provider))
            return FailCode(cpu, ERROR_NOACCESS);
        const auto fn = Mpr().openEnum;
        if (!fn)
            return FailCode(cpu, ERROR_NOT_SUPPORTED);

        HANDLE native = nullptr;
        const U result = fn(scope, type, usage, resourceVa ? &resource : nullptr, &native);
        if (result != ERROR_SUCCESS) {
            cpu.SetLastError(result);
            return result;
        }
        WNetEnumTable& table = *enumTable;
        U id = 0;
        {
            std::lock_guard lock(table.mutex);
            id = table.next++;
            table.handles.emplace(id, native);
        }
        if (!mem_.WriteBytes(outVa, &id, sizeof(id))) {
            const auto closeFn = Mpr().closeEnum;
            {
                std::lock_guard lock(table.mutex);
                table.handles.erase(id);
            }
            if (closeFn)
                closeFn(native);
            return FailCode(cpu, ERROR_NOACCESS);
        }
        cpu.SetLastError(ERROR_SUCCESS);
        return ERROR_SUCCESS;
    });
    reg(453, "WNetCloseEnum", [enumTable](GuestCpu& cpu, U id) -> U {
        WNetEnumTable& table = *enumTable;
        HANDLE native = nullptr;
        {
            std::lock_guard lock(table.mutex);
            const auto it = table.handles.find(id);
            if (it == table.handles.end())
                return FailCode(cpu, ERROR_INVALID_HANDLE);
            native = it->second;
            table.handles.erase(it);
        }
        const auto fn = Mpr().closeEnum;
        if (!fn)
            return FailCode(cpu, ERROR_NOT_SUPPORTED);
        const U result = fn(native);
        cpu.SetLastError(result);
        return result;
    });
    reg(454, "WNetEnumResourceW", [this, enumTable](GuestCpu& cpu, U id, U countVa, U bufferVa, U sizeVa) -> U {
        if (!countVa || !sizeVa)
            return FailCode(cpu, ERROR_INVALID_PARAMETER);
        U count = 0;
        U guestSize = 0;
        if (!mem_.ReadBytes(countVa, &count, sizeof(count)) || !mem_.ReadBytes(sizeVa, &guestSize, sizeof(guestSize)))
            return FailCode(cpu, ERROR_NOACCESS);
        if (count > 4096u)
            count = 4096u;
        if (guestSize > kMaxBytes)
            return FailCode(cpu, ERROR_INVALID_PARAMETER);

        WNetEnumTable& table = *enumTable;
        HANDLE native = nullptr;
        {
            std::lock_guard lock(table.mutex);
            const auto it = table.handles.find(id);
            if (it == table.handles.end())
                return FailCode(cpu, ERROR_INVALID_HANDLE);
            native = it->second;
        }
        const auto fn = Mpr().enumResource;
        if (!fn)
            return FailCode(cpu, ERROR_NOT_SUPPORTED);

        U hostCapacity = guestSize + 65536u;
        if (hostCapacity < guestSize || hostCapacity > kMaxBytes)
            hostCapacity = kMaxBytes;
        std::vector<BYTE> host(static_cast<size_t>(hostCapacity));
        DWORD hostCount = count;
        DWORD hostSize = hostCapacity;
        U result = fn(native, &hostCount, bufferVa ? host.data() : nullptr, &hostSize);

        if (result == ERROR_SUCCESS && bufferVa) {
            if (hostCount > count)
                hostCount = count;
            std::vector<BYTE> image;
            PackNetResourceArray(reinterpret_cast<const NETRESOURCEW*>(host.data()), hostCount, bufferVa,
                                 image);
            const U needed = static_cast<U>(image.size());
            if (needed > guestSize) {
                hostSize = needed;
                result = ERROR_MORE_DATA;
            } else if (needed && !mem_.WriteBytes(bufferVa, image.data(), image.size())) {
                return FailCode(cpu, ERROR_NOACCESS);
            } else {
                hostSize = needed;
            }
        }
        if (!mem_.WriteBytes(countVa, &hostCount, sizeof(hostCount)) ||
            !mem_.WriteBytes(sizeVa, &hostSize, sizeof(hostSize)))
            return FailCode(cpu, ERROR_NOACCESS);
        cpu.SetLastError(result);
        return result;
    });
}

} // namespace wcecl
