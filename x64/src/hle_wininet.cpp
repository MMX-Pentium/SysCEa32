#include "minimal_hle.h"
#include "abi_marshal.h"
#include "wce_vfs_x64.h"

#include <windows.h>
#include <wininet.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <mutex>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace wcecl {
namespace {

using U = uint32_t;

struct WinInetHandleTable {
    struct Entry {
        HANDLE handle;
        bool cache;
    };

    std::mutex mutex;
    std::unordered_map<U, Entry> entries;
    U next_id = 0x00010000u;

    ~WinInetHandleTable() { CloseAll(); }

    void CloseAll() {
        std::unordered_map<U, Entry> copy;
        {
            std::lock_guard<std::mutex> lock(mutex);
            copy.swap(entries);
        }
        for (auto& kv : copy) {
            if (!kv.second.handle) continue;
            if (kv.second.cache)
                FindCloseUrlCache(kv.second.handle);
            else
                InternetCloseHandle(static_cast<HINTERNET>(kv.second.handle));
        }
    }

    U Add(HANDLE handle, bool cache) {
        if (!handle) return 0;
        std::lock_guard<std::mutex> lock(mutex);
        for (U attempts = 0; attempts < 0x10000u; ++attempts) {
            const U id = next_id++;
            if (id == 0) continue;
            if (entries.find(id) == entries.end()) {
                entries.emplace(id, Entry{handle, cache});
                return id;
            }
        }
        return 0;
    }

    U AddInternet(HINTERNET handle) {
        return Add(static_cast<HANDLE>(handle), false);
    }

    U AddCache(HANDLE handle) {
        return Add(handle, true);
    }

    HANDLE Lookup(U id, bool* cache = nullptr) {
        if (!id) return nullptr;
        std::lock_guard<std::mutex> lock(mutex);
        auto it = entries.find(id);
        if (it == entries.end()) return nullptr;
        if (cache) *cache = it->second.cache;
        return it->second.handle;
    }

    HINTERNET LookupInternet(U id) {
        bool cache = false;
        HANDLE h = Lookup(id, &cache);
        if (!h || cache) return nullptr;
        return static_cast<HINTERNET>(h);
    }

    HANDLE Take(U id, bool* cache) {
        if (!id) return nullptr;
        std::lock_guard<std::mutex> lock(mutex);
        auto it = entries.find(id);
        if (it == entries.end()) return nullptr;
        if (cache) *cache = it->second.cache;
        HANDLE h = it->second.handle;
        entries.erase(it);
        return h;
    }
};

thread_local WinInetHandleTable* g_active_wininet_table = nullptr;

struct WinInetTableScope {
    WinInetHandleTable* prev;
    explicit WinInetTableScope(WinInetHandleTable& t) : prev(g_active_wininet_table) {
        g_active_wininet_table = &t;
    }
    ~WinInetTableScope() { g_active_wininet_table = prev; }
};

WinInetHandleTable& Handles() {
    return *g_active_wininet_table;
}

template <class T>
bool ReadPod(GuestMemory& mem, U addr, T& out) {
    if (!addr) return false;
    return mem.ReadBytes(addr, &out, sizeof(T));
}

template <class T>
bool WritePod(GuestMemory& mem, U addr, const T& value) {
    if (!addr) return false;
    return mem.WriteBytes(addr, &value, sizeof(T));
}

template <class Ch>
std::basic_string<Ch> ReadGuestString(GuestMemory& mem, U addr, U len = 0, bool* readOk = nullptr) {
    std::basic_string<Ch> out;
    if (readOk) *readOk = false;
    if (!addr) return out;
    constexpr size_t kMaxChars = 65536;
    if (len == 0 || len == 0xFFFFFFFFu) {
        for (size_t i = 0; i < kMaxChars; ++i) {
            const U cur = addr + U(i * sizeof(Ch));
            if (cur < addr) break;
            Ch ch{};
            if (!mem.ReadBytes(cur, &ch, sizeof(Ch))) break;
            if (ch == Ch{}) break;
            out.push_back(ch);
        }
        if (readOk) *readOk = true;
    } else {
        const size_t count = size_t(len) > kMaxChars ? kMaxChars : size_t(len);
        out.resize(count);
        if (count && !mem.ReadBytes(addr, out.data(), count * sizeof(Ch))) {
            out.clear();
            return out;
        }
        if (readOk) *readOk = true;
    }
    return out;
}

template <class Ch>
bool WriteGuestString(GuestMemory& mem, U addr, const std::basic_string<Ch>& text, U capacity) {
    if (!addr || capacity == 0) return false;
    size_t n = text.size();
    if (n >= size_t(capacity)) n = size_t(capacity) - 1;
    if (n && !mem.WriteBytes(addr, text.data(), n * sizeof(Ch))) return false;
    const Ch zero{};
    return mem.WriteBytes(addr + U(n * sizeof(Ch)), &zero, sizeof(Ch));
}

U SetError(GuestCpu& cpu, DWORD err) {
    cpu.SetLastError(err);
    return 0;
}

U SetLastErrorFromHost(GuestCpu& cpu) {
    cpu.SetLastError(GetLastError());
    return 0;
}

HINTERNET LookupInternetHandle(GuestCpu& cpu, U id) {
    HINTERNET h = Handles().LookupInternet(id);
    if (!h) cpu.SetLastError(ERROR_INVALID_HANDLE);
    return h;
}

struct GuestUrlComponents {
    U dwStructSize;
    U lpszScheme;
    U dwSchemeLength;
    U nScheme;
    U lpszHostName;
    U dwHostNameLength;
    U nPort;
    U lpszUserName;
    U dwUserNameLength;
    U lpszPassword;
    U dwPasswordLength;
    U lpszUrlPath;
    U dwUrlPathLength;
    U lpszExtraInfo;
    U dwExtraInfoLength;
};
static_assert(sizeof(GuestUrlComponents) == 60);

struct GuestInternetBuffers {
    U dwStructSize;
    U Next;
    U lpcszHeader;
    U dwHeadersLength;
    U dwHeadersTotal;
    U lpvBuffer;
    U dwBufferLength;
    U dwBufferTotal;
    U dwOffsetLow;
    U dwOffsetHigh;
};
static_assert(sizeof(GuestInternetBuffers) == 40);

template <class Ch, class HostComp>
static U CrackUrlImpl(GuestCpu& cpu, GuestMemory& mem, U urlAddr, DWORD urlLen, DWORD flags,
                      U compAddr, BOOL(WINAPI* hostFn)(const Ch*, DWORD, DWORD, HostComp*)) {
    GuestUrlComponents g{};
    if (!ReadPod(mem, compAddr, g)) return SetError(cpu, ERROR_NOACCESS);
    const bool explicitLen = urlLen != 0 && urlLen != 0xFFFFFFFFu;
    bool urlOk = true;
    std::basic_string<Ch> url = ReadGuestString<Ch>(mem, urlAddr, urlLen, &urlOk);
    if (explicitLen && !urlOk) return SetError(cpu, ERROR_NOACCESS);
    HostComp h{};
    h.dwStructSize = sizeof(HostComp);
    using Ptr = decltype(h.lpszScheme);
    std::array<std::basic_string<Ch>, 6> store;
    U guestPtrs[6] = {g.lpszScheme, g.lpszHostName, g.lpszUserName,
                      g.lpszPassword, g.lpszUrlPath, g.lpszExtraInfo};
    DWORD guestLens[6] = {g.dwSchemeLength, g.dwHostNameLength, g.dwUserNameLength,
                          g.dwPasswordLength, g.dwUrlPathLength, g.dwExtraInfoLength};
    auto prep = [&](int i, Ptr& hptr, DWORD& hlen) {
        if (guestPtrs[i]) {
            const size_t cap = guestLens[i] ? size_t(guestLens[i]) : 1;
            store[size_t(i)].resize(cap + 1, Ch{});
            hptr = store[size_t(i)].data();
            hlen = guestLens[i] ? guestLens[i] : 1;
        } else {
            hptr = nullptr;
            hlen = guestLens[i];
        }
    };
    prep(0, h.lpszScheme, h.dwSchemeLength);
    prep(1, h.lpszHostName, h.dwHostNameLength);
    prep(2, h.lpszUserName, h.dwUserNameLength);
    prep(3, h.lpszPassword, h.dwPasswordLength);
    prep(4, h.lpszUrlPath, h.dwUrlPathLength);
    prep(5, h.lpszExtraInfo, h.dwExtraInfoLength);
    h.nPort = static_cast<INTERNET_PORT>(g.nPort & 0xFFFFu);
    BOOL ok = hostFn(url.c_str(), DWORD(url.size()), flags, &h);
    const DWORD hostErr = ok ? 0 : GetLastError();
    Ptr outPtrs[6] = {h.lpszScheme, h.lpszHostName, h.lpszUserName,
                      h.lpszPassword, h.lpszUrlPath, h.lpszExtraInfo};
    DWORD outLens[6] = {h.dwSchemeLength, h.dwHostNameLength, h.dwUserNameLength,
                        h.dwPasswordLength, h.dwUrlPathLength, h.dwExtraInfoLength};
    GuestUrlComponents out = g;
    out.dwStructSize = sizeof(GuestUrlComponents);
    U newPtrs[6] = {};
    DWORD newLens[6] = {};
    const Ch* base = url.c_str();
    for (int i = 0; i < 6; ++i) {
        if (guestPtrs[i]) {
            newPtrs[i] = guestPtrs[i];
            if (ok && !store[size_t(i)].empty()) {
                const auto& s = store[size_t(i)];
                size_t n = 0;
                while (n < s.size() && s[n] != Ch{}) ++n;
                const DWORD cap = guestLens[i];
                if (cap > 0) {
                    if (n >= size_t(cap)) n = size_t(cap) - 1;
                    if (n) mem.WriteBytes(guestPtrs[i], s.data(), n * sizeof(Ch));
                    const Ch zero{};
                    mem.WriteBytes(guestPtrs[i] + U(n * sizeof(Ch)), &zero, sizeof(Ch));
                }
            }
        } else if (ok && outPtrs[i] && base) {
            const Ch* p = outPtrs[i];
            if (p >= base && p <= base + url.size())
                newPtrs[i] = urlAddr + U(size_t(p - base) * sizeof(Ch));
        }
        newLens[i] = outLens[i];
    }
    out.lpszScheme = newPtrs[0];
    out.dwSchemeLength = newLens[0];
    out.nScheme = static_cast<U>(h.nScheme);
    out.lpszHostName = newPtrs[1];
    out.dwHostNameLength = newLens[1];
    out.nPort = static_cast<U>(h.nPort);
    out.lpszUserName = newPtrs[2];
    out.dwUserNameLength = newLens[2];
    out.lpszPassword = newPtrs[3];
    out.dwPasswordLength = newLens[3];
    out.lpszUrlPath = newPtrs[4];
    out.dwUrlPathLength = newLens[4];
    out.lpszExtraInfo = newPtrs[5];
    out.dwExtraInfoLength = newLens[5];
    WritePod(mem, compAddr, out);
    if (!ok) return SetError(cpu, hostErr);
    return 1;
}

template <class Ch, class HostComp>
static U CreateUrlImpl(GuestCpu& cpu, GuestMemory& mem, U compAddr, DWORD flags, U urlAddr, U lenAddr,
                       BOOL(WINAPI* hostFn)(HostComp*, DWORD, Ch*, LPDWORD)) {
    GuestUrlComponents g{};
    if (!ReadPod(mem, compAddr, g)) return SetError(cpu, ERROR_NOACCESS);
    DWORD cap = 0;
    if (!ReadPod(mem, lenAddr, cap)) return SetError(cpu, ERROR_NOACCESS);
    HostComp h{};
    h.dwStructSize = sizeof(HostComp);
    using Ptr = decltype(h.lpszScheme);
    std::array<std::basic_string<Ch>, 6> store;
    U guestPtrs[6] = {g.lpszScheme, g.lpszHostName, g.lpszUserName,
                      g.lpszPassword, g.lpszUrlPath, g.lpszExtraInfo};
    DWORD guestLens[6] = {g.dwSchemeLength, g.dwHostNameLength, g.dwUserNameLength,
                          g.dwPasswordLength, g.dwUrlPathLength, g.dwExtraInfoLength};
    auto load = [&](int i, Ptr& hptr, DWORD& hlen) -> bool {
        if (guestPtrs[i]) {
            bool readOk = false;
            store[size_t(i)] = ReadGuestString<Ch>(mem, guestPtrs[i], guestLens[i], &readOk);
            if (guestLens[i] != 0 && guestLens[i] != 0xFFFFFFFFu && !readOk) return false;
            hptr = store[size_t(i)].data();
            hlen = DWORD(store[size_t(i)].size());
        } else {
            hptr = nullptr;
            hlen = 0;
        }
        return true;
    };
    if (!load(0, h.lpszScheme, h.dwSchemeLength) ||
        !load(1, h.lpszHostName, h.dwHostNameLength) ||
        !load(2, h.lpszUserName, h.dwUserNameLength) ||
        !load(3, h.lpszPassword, h.dwPasswordLength) ||
        !load(4, h.lpszUrlPath, h.dwUrlPathLength) ||
        !load(5, h.lpszExtraInfo, h.dwExtraInfoLength))
        return SetError(cpu, ERROR_NOACCESS);
    h.nScheme = static_cast<INTERNET_SCHEME>(g.nScheme);
    h.nPort = static_cast<INTERNET_PORT>(g.nPort & 0xFFFFu);
    if (cap == 0 || !urlAddr) {
        DWORD outLen = 0;
        BOOL ok = hostFn(&h, flags, nullptr, &outLen);
        const DWORD hostErr = ok ? 0 : GetLastError();
        WritePod(mem, lenAddr, outLen);
        if (!ok) return SetError(cpu, hostErr ? hostErr : ERROR_INSUFFICIENT_BUFFER);
        return 1;
    }
    std::basic_string<Ch> out(size_t(cap) + 1, Ch{});
    DWORD outLen = cap;
    BOOL ok = hostFn(&h, flags, out.data(), &outLen);
    const DWORD hostErr = ok ? 0 : GetLastError();
    WritePod(mem, lenAddr, outLen);
    if (ok) {
        size_t n = 0;
        while (n < size_t(cap) && out[n] != Ch{}) ++n;
        if (n) mem.WriteBytes(urlAddr, out.data(), n * sizeof(Ch));
        const Ch zero{};
        if (n < size_t(cap)) mem.WriteBytes(urlAddr + U(n * sizeof(Ch)), &zero, sizeof(Ch));
    }
    if (!ok) return SetError(cpu, hostErr);
    return 1;
}

template <class Ch>
static U CanonicalizeUrlImpl(GuestCpu& cpu, GuestMemory& mem, U urlAddr, U outAddr, U lenAddr, DWORD flags,
                             BOOL(WINAPI* hostFn)(const Ch*, Ch*, LPDWORD, DWORD)) {
    std::basic_string<Ch> url = ReadGuestString<Ch>(mem, urlAddr);
    DWORD cap = 0;
    if (!ReadPod(mem, lenAddr, cap)) return SetError(cpu, ERROR_NOACCESS);
    std::basic_string<Ch> out(size_t(cap ? cap : 1) + 1, Ch{});
    DWORD outLen = cap;
    BOOL ok = hostFn(url.c_str(), out.data(), &outLen, flags);
    const DWORD hostErr = ok ? 0 : GetLastError();
    WritePod(mem, lenAddr, outLen);
    if (ok && outAddr && cap) {
        size_t n = 0;
        while (n < size_t(cap) && out[n] != Ch{}) ++n;
        if (n) mem.WriteBytes(outAddr, out.data(), n * sizeof(Ch));
        const Ch zero{};
        if (n < size_t(cap)) mem.WriteBytes(outAddr + U(n * sizeof(Ch)), &zero, sizeof(Ch));
    }
    if (!ok) return SetError(cpu, hostErr);
    return 1;
}

template <class Ch>
static U CombineUrlImpl(GuestCpu& cpu, GuestMemory& mem, U baseAddr, U relAddr, U outAddr, U lenAddr, DWORD flags,
                        BOOL(WINAPI* hostFn)(const Ch*, const Ch*, Ch*, LPDWORD, DWORD)) {
    std::basic_string<Ch> base = ReadGuestString<Ch>(mem, baseAddr);
    std::basic_string<Ch> rel = ReadGuestString<Ch>(mem, relAddr);
    DWORD cap = 0;
    if (!ReadPod(mem, lenAddr, cap)) return SetError(cpu, ERROR_NOACCESS);
    std::basic_string<Ch> out(size_t(cap ? cap : 1) + 1, Ch{});
    DWORD outLen = cap;
    BOOL ok = hostFn(base.c_str(), rel.c_str(), out.data(), &outLen, flags);
    const DWORD hostErr = ok ? 0 : GetLastError();
    WritePod(mem, lenAddr, outLen);
    if (ok && outAddr && cap) {
        size_t n = 0;
        while (n < size_t(cap) && out[n] != Ch{}) ++n;
        if (n) mem.WriteBytes(outAddr, out.data(), n * sizeof(Ch));
        const Ch zero{};
        if (n < size_t(cap)) mem.WriteBytes(outAddr + U(n * sizeof(Ch)), &zero, sizeof(Ch));
    }
    if (!ok) return SetError(cpu, hostErr);
    return 1;
}

template <class Ch>
static const Ch* CStrOrNull(const std::basic_string<Ch>& s, U guestAddr) {
    return guestAddr ? s.c_str() : nullptr;
}

template <class Ch>
static U InternetOpenImpl(GuestCpu& cpu, GuestMemory& mem, U agentAddr, DWORD access,
                          U proxyAddr, U bypassAddr, DWORD flags) {
    auto agent = ReadGuestString<Ch>(mem, agentAddr);
    auto proxy = ReadGuestString<Ch>(mem, proxyAddr);
    auto bypass = ReadGuestString<Ch>(mem, bypassAddr);
    HINTERNET h = nullptr;
    if constexpr (sizeof(Ch) == 1)
        h = InternetOpenA(CStrOrNull(agent, agentAddr), access, CStrOrNull(proxy, proxyAddr),
                          CStrOrNull(bypass, bypassAddr), flags);
    else
        h = InternetOpenW(CStrOrNull(agent, agentAddr), access, CStrOrNull(proxy, proxyAddr),
                          CStrOrNull(bypass, bypassAddr), flags);
    if (!h) return SetLastErrorFromHost(cpu);
    const U id = Handles().AddInternet(h);
    if (!id) {
        const DWORD err = GetLastError();
        InternetCloseHandle(h);
        return SetError(cpu, err ? err : ERROR_NOT_ENOUGH_MEMORY);
    }
    return id;
}

template <class Ch>
static U InternetConnectImpl(GuestCpu& cpu, GuestMemory& mem, U hGuest, U serverAddr, U port,
                             U userAddr, U passAddr, DWORD service, DWORD flags, U context) {
    HINTERNET h = LookupInternetHandle(cpu, hGuest);
    if (!h) return 0;
    auto server = ReadGuestString<Ch>(mem, serverAddr);
    auto user = ReadGuestString<Ch>(mem, userAddr);
    auto pass = ReadGuestString<Ch>(mem, passAddr);
    HINTERNET out = nullptr;
    if constexpr (sizeof(Ch) == 1)
        out = InternetConnectA(h, CStrOrNull(server, serverAddr), static_cast<INTERNET_PORT>(port),
                               CStrOrNull(user, userAddr), CStrOrNull(pass, passAddr), service, flags, context);
    else
        out = InternetConnectW(h, CStrOrNull(server, serverAddr), static_cast<INTERNET_PORT>(port),
                               CStrOrNull(user, userAddr), CStrOrNull(pass, passAddr), service, flags, context);
    if (!out) return SetLastErrorFromHost(cpu);
    const U id = Handles().AddInternet(out);
    if (!id) {
        const DWORD err = GetLastError();
        InternetCloseHandle(out);
        return SetError(cpu, err ? err : ERROR_NOT_ENOUGH_MEMORY);
    }
    return id;
}

template <class Ch>
static U InternetOpenUrlImpl(GuestCpu& cpu, GuestMemory& mem, U hGuest, U urlAddr, U headersAddr,
                             DWORD headersLen, DWORD flags, U context) {
    HINTERNET h = LookupInternetHandle(cpu, hGuest);
    if (!h) return 0;
    auto url = ReadGuestString<Ch>(mem, urlAddr);
    bool headersOk = true;
    auto headers = ReadGuestString<Ch>(mem, headersAddr, headersLen, &headersOk);
    if (headersAddr && headersLen != 0 && headersLen != 0xFFFFFFFFu && !headersOk)
        return SetError(cpu, ERROR_NOACCESS);
    const DWORD actualHeadersLen = headersAddr ? DWORD(headers.size()) : 0;
    HINTERNET out = nullptr;
    if constexpr (sizeof(Ch) == 1)
        out = InternetOpenUrlA(h, url.c_str(), CStrOrNull(headers, headersAddr), actualHeadersLen, flags, context);
    else
        out = InternetOpenUrlW(h, url.c_str(), CStrOrNull(headers, headersAddr), actualHeadersLen, flags, context);
    if (!out) return SetLastErrorFromHost(cpu);
    const U id = Handles().AddInternet(out);
    if (!id) {
        const DWORD err = GetLastError();
        InternetCloseHandle(out);
        return SetError(cpu, err ? err : ERROR_NOT_ENOUGH_MEMORY);
    }
    return id;
}

static U CloseHandleImpl(GuestCpu& cpu, U hGuest) {
    bool cache = false;
    HANDLE h = Handles().Take(hGuest, &cache);
    if (!h) return SetError(cpu, ERROR_INVALID_HANDLE);
    BOOL ok = cache ? FindCloseUrlCache(h) : InternetCloseHandle(static_cast<HINTERNET>(h));
    if (!ok) return SetLastErrorFromHost(cpu);
    return 1;
}

template <class Ch>
static U CheckConnectionImpl(GuestCpu& cpu, GuestMemory& mem, U urlAddr, DWORD flags, DWORD reserved) {
    auto url = ReadGuestString<Ch>(mem, urlAddr);
    BOOL ok;
    if constexpr (sizeof(Ch) == 1)
        ok = InternetCheckConnectionA(CStrOrNull(url, urlAddr), flags, reserved);
    else
        ok = InternetCheckConnectionW(CStrOrNull(url, urlAddr), flags, reserved);
    if (!ok) return SetLastErrorFromHost(cpu);
    return 1;
}

static U GetConnectedStateImpl(GuestCpu& cpu, GuestMemory& mem, U flagsAddr, DWORD reserved) {
    DWORD flags = 0;
    BOOL ok = InternetGetConnectedState(&flags, reserved);
    const DWORD err = ok ? 0 : GetLastError();
    if (flagsAddr) WritePod(mem, flagsAddr, flags);
    if (!ok) return SetError(cpu, err);
    return 1;
}

template <class Ch>
static U GetConnectedStateExImpl(GuestCpu& cpu, GuestMemory& mem, U flagsAddr, U nameAddr,
                                 DWORD nameLen, DWORD reserved) {
    DWORD flags = 0;
    std::basic_string<Ch> name(size_t(nameLen ? nameLen : 1), Ch{});
    BOOL ok;
    if constexpr (sizeof(Ch) == 1)
        ok = InternetGetConnectedStateExA(&flags, name.data(), nameLen, reserved);
    else
        ok = InternetGetConnectedStateExW(&flags, name.data(), nameLen, reserved);
    const DWORD err = ok ? 0 : GetLastError();
    if (flagsAddr) WritePod(mem, flagsAddr, flags);
    if (ok && nameAddr && nameLen) WriteGuestString(mem, nameAddr, name, nameLen);
    if (!ok) return SetError(cpu, err);
    return 1;
}

template <class Ch>
static U TimeFromSystemTimeImpl(GuestCpu& cpu, GuestMemory& mem, U stAddr, DWORD rfc,
                                U bufAddr, DWORD bufLen) {
    SYSTEMTIME st{};
    if (!ReadPod(mem, stAddr, st)) return SetError(cpu, ERROR_NOACCESS);
    std::basic_string<Ch> out(size_t(bufLen ? bufLen : 1) + 1, Ch{});
    BOOL ok;
    if constexpr (sizeof(Ch) == 1)
        ok = InternetTimeFromSystemTimeA(&st, rfc, out.data(), bufLen);
    else
        ok = InternetTimeFromSystemTimeW(&st, rfc, out.data(), bufLen);
    const DWORD err = ok ? 0 : GetLastError();
    if (ok && bufAddr && bufLen) WriteGuestString(mem, bufAddr, out, bufLen);
    if (!ok) return SetError(cpu, err);
    return 1;
}

template <class Ch>
static U TimeToSystemTimeImpl(GuestCpu& cpu, GuestMemory& mem, U timeAddr, U stAddr, DWORD reserved) {
    auto text = ReadGuestString<Ch>(mem, timeAddr);
    SYSTEMTIME st{};
    BOOL ok;
    if constexpr (sizeof(Ch) == 1)
        ok = InternetTimeToSystemTimeA(text.c_str(), &st, reserved);
    else
        ok = InternetTimeToSystemTimeW(text.c_str(), &st, reserved);
    const DWORD err = ok ? 0 : GetLastError();
    if (ok) WritePod(mem, stAddr, st);
    if (!ok) return SetError(cpu, err);
    return 1;
}

static U InternetReadFileImpl(GuestCpu& cpu, GuestMemory& mem, U hGuest, U bufAddr, DWORD len, U readAddr) {
    HINTERNET h = LookupInternetHandle(cpu, hGuest);
    if (!h) return 0;
    std::vector<uint8_t> buf(static_cast<size_t>(len));
    DWORD got = 0;
    BOOL ok = InternetReadFile(h, buf.empty() ? nullptr : buf.data(), len, &got);
    const DWORD err = ok ? 0 : GetLastError();
    if (readAddr) WritePod(mem, readAddr, got);
    if (ok && bufAddr && got) {
        if (got > len) got = len;
        mem.WriteBytes(bufAddr, buf.data(), got);
    }
    if (!ok) return SetError(cpu, err);
    return 1;
}

static U InternetWriteFileImpl(GuestCpu& cpu, GuestMemory& mem, U hGuest, U bufAddr, DWORD len, U writtenAddr) {
    HINTERNET h = LookupInternetHandle(cpu, hGuest);
    if (!h) return 0;
    std::vector<uint8_t> buf(static_cast<size_t>(len));
    if (len && !mem.ReadBytes(bufAddr, buf.data(), len)) return SetError(cpu, ERROR_NOACCESS);
    DWORD written = 0;
    BOOL ok = InternetWriteFile(h, buf.empty() ? nullptr : buf.data(), len, &written);
    const DWORD err = ok ? 0 : GetLastError();
    if (writtenAddr) WritePod(mem, writtenAddr, written);
    if (!ok) return SetError(cpu, err);
    return 1;
}

static U InternetQueryDataAvailableImpl(GuestCpu& cpu, GuestMemory& mem, U hGuest, U availAddr,
                                        DWORD flags, U context) {
    HINTERNET h = LookupInternetHandle(cpu, hGuest);
    if (!h) return 0;
    DWORD avail = 0;
    BOOL ok = InternetQueryDataAvailable(h, &avail, flags, context);
    const DWORD err = ok ? 0 : GetLastError();
    if (availAddr) WritePod(mem, availAddr, avail);
    if (!ok) return SetError(cpu, err);
    return 1;
}

template <class Ch, class HB>
static bool InitBuffersIn(GuestMemory& mem, U gAddr, GuestInternetBuffers& g, HB& h,
                          std::vector<uint8_t>& data, std::basic_string<Ch>& hdr) {
    if (!ReadPod(mem, gAddr, g)) return false;
    h = {};
    h.dwStructSize = sizeof(HB);
    h.dwHeadersLength = 0;
    h.dwHeadersTotal = g.dwHeadersTotal;
    if (g.lpcszHeader && g.dwHeadersLength) {
        bool hdrOk = false;
        hdr = ReadGuestString<Ch>(mem, g.lpcszHeader, g.dwHeadersLength, &hdrOk);
        if (!hdrOk) return false;
        h.lpcszHeader = hdr.data();
        h.dwHeadersLength = DWORD(hdr.size());
    }
    if (g.lpvBuffer && g.dwBufferLength) {
        data.resize(size_t(g.dwBufferLength));
        if (!mem.ReadBytes(g.lpvBuffer, data.data(), data.size())) data.clear();
        h.lpvBuffer = data.empty() ? nullptr : data.data();
        h.dwBufferLength = data.empty() ? 0 : g.dwBufferLength;
    }
    h.dwBufferTotal = g.dwBufferTotal;
    h.dwOffsetLow = g.dwOffsetLow;
    h.dwOffsetHigh = g.dwOffsetHigh;
    return true;
}

template <class Ch, class HB>
static bool InitBuffersOut(GuestMemory& mem, U gAddr, GuestInternetBuffers& g, HB& h,
                           std::vector<uint8_t>& data, std::basic_string<Ch>& hdr) {
    if (!ReadPod(mem, gAddr, g)) return false;
    h = {};
    h.dwStructSize = sizeof(HB);
    h.dwHeadersLength = 0;
    h.dwHeadersTotal = g.dwHeadersTotal;
    if (g.lpcszHeader && g.dwHeadersLength) {
        bool hdrOk = false;
        hdr = ReadGuestString<Ch>(mem, g.lpcszHeader, g.dwHeadersLength, &hdrOk);
        if (!hdrOk) return false;
        h.lpcszHeader = hdr.data();
        h.dwHeadersLength = DWORD(hdr.size());
    }
    if (g.lpvBuffer && g.dwBufferLength) {
        data.resize(size_t(g.dwBufferLength));
        h.lpvBuffer = data.empty() ? nullptr : data.data();
        h.dwBufferLength = g.dwBufferLength;
    }
    h.dwBufferTotal = g.dwBufferTotal;
    h.dwOffsetLow = g.dwOffsetLow;
    h.dwOffsetHigh = g.dwOffsetHigh;
    return true;
}

template <class Ch, class HB>
static void StoreBuffersOut(GuestMemory& mem, U gAddr, const GuestInternetBuffers& orig,
                            const HB& h, const std::vector<uint8_t>& data,
                            const std::basic_string<Ch>& hdr) {
    GuestInternetBuffers g = orig;
    g.dwStructSize = sizeof(GuestInternetBuffers);
    size_t n = size_t(h.dwBufferLength);
    if (n > data.size()) n = data.size();
    if (n > size_t(orig.dwBufferLength)) n = size_t(orig.dwBufferLength);
    if (orig.lpvBuffer && n) mem.WriteBytes(orig.lpvBuffer, data.data(), n);
    g.dwBufferLength = DWORD(n);
    g.dwHeadersLength = h.dwHeadersLength;
    g.dwHeadersTotal = h.dwHeadersTotal;
    g.dwBufferTotal = h.dwBufferTotal;
    g.dwOffsetLow = h.dwOffsetLow;
    g.dwOffsetHigh = h.dwOffsetHigh;
    if (orig.lpcszHeader && !hdr.empty()) {
        size_t hn = 0;
        while (hn < hdr.size() && hdr[hn] != Ch{}) ++hn;
        if (hn > size_t(orig.dwHeadersLength)) hn = size_t(orig.dwHeadersLength);
        if (hn) mem.WriteBytes(orig.lpcszHeader, hdr.data(), hn * sizeof(Ch));
    }
    WritePod(mem, gAddr, g);
}

template <class Ch, class HB>
static U ReadFileExImpl(GuestCpu& cpu, GuestMemory& mem, U hGuest, U bufAddr, DWORD flags, U context,
                        BOOL(WINAPI* hostFn)(HINTERNET, HB*, DWORD, DWORD_PTR)) {
    HINTERNET h = LookupInternetHandle(cpu, hGuest);
    if (!h) return 0;
    GuestInternetBuffers g{};
    HB hb{};
    std::vector<uint8_t> data;
    std::basic_string<Ch> hdr;
    if (!InitBuffersOut(mem, bufAddr, g, hb, data, hdr)) return SetError(cpu, ERROR_NOACCESS);
    BOOL ok = hostFn(h, &hb, flags, context);
    const DWORD err = ok ? 0 : GetLastError();
    StoreBuffersOut(mem, bufAddr, g, hb, data, hdr);
    if (!ok) return SetError(cpu, err);
    return 1;
}

static U WriteFileExViaWriteFile(GuestCpu& cpu, GuestMemory& mem, U hGuest, U bufAddr) {
    HINTERNET h = LookupInternetHandle(cpu, hGuest);
    if (!h) return 0;
    GuestInternetBuffers g{};
    if (!ReadPod(mem, bufAddr, g)) return SetError(cpu, ERROR_NOACCESS);
    std::vector<uint8_t> data(static_cast<size_t>(g.dwBufferLength));
    if (g.dwBufferLength && (!g.lpvBuffer || !mem.ReadBytes(g.lpvBuffer, data.data(), data.size())))
        return SetError(cpu, ERROR_NOACCESS);
    DWORD written = 0;
    BOOL ok = InternetWriteFile(h, data.empty() ? nullptr : data.data(), g.dwBufferLength, &written);
    if (!ok) return SetLastErrorFromHost(cpu);
    g.dwBufferLength = written;
    WritePod(mem, bufAddr, g);
    return 1;
}

static bool AnsiToWideHost(const std::string& in, std::wstring& out) {
    out.clear();
    if (in.empty()) return true;
    const int needed = MultiByteToWideChar(CP_ACP, 0, in.data(), static_cast<int>(in.size()), nullptr, 0);
    if (needed <= 0) return false;
    out.resize(static_cast<size_t>(needed));
    return MultiByteToWideChar(CP_ACP, 0, in.data(), static_cast<int>(in.size()), out.data(), needed) > 0;
}

static bool WideToAnsiHost(const std::wstring& in, std::string& out) {
    out.clear();
    if (in.empty()) return true;
    const int needed = WideCharToMultiByte(CP_ACP, 0, in.data(), static_cast<int>(in.size()),
                                           nullptr, 0, nullptr, nullptr);
    if (needed <= 0) return false;
    out.resize(static_cast<size_t>(needed));
    return WideCharToMultiByte(CP_ACP, 0, in.data(), static_cast<int>(in.size()), out.data(), needed,
                               nullptr, nullptr) > 0;
}

struct GuestProxyInfo32 {
    U dwAccessType;
    U lpszProxy;
    U lpszProxyBypass;
};
static_assert(sizeof(GuestProxyInfo32) == 12);

template <class Ch>
struct HostProxyInfo {
    DWORD dwAccessType;
    const Ch* lpszProxy;
    const Ch* lpszProxyBypass;
};
static_assert(sizeof(HostProxyInfo<char>) == 24);
static_assert(sizeof(HostProxyInfo<wchar_t>) == 24);
static_assert(offsetof(HostProxyInfo<char>, lpszProxy) == 8);
static_assert(offsetof(HostProxyInfo<char>, lpszProxyBypass) == 16);
static_assert(offsetof(HostProxyInfo<wchar_t>, lpszProxy) == 8);
static_assert(offsetof(HostProxyInfo<wchar_t>, lpszProxyBypass) == 16);

template <class Ch>
static U QueryOptionImpl(GuestCpu& cpu, GuestMemory& mem, U hGuest, DWORD option, U bufAddr, U lenAddr,
                         BOOL(WINAPI* hostFn)(HINTERNET, DWORD, LPVOID, LPDWORD)) {
    HINTERNET h = nullptr;
    if (hGuest) {
        h = LookupInternetHandle(cpu, hGuest);
        if (!h) return 0;
    }
    DWORD cap = 0;
    if (!ReadPod(mem, lenAddr, cap)) return SetError(cpu, ERROR_NOACCESS);
    if (option == INTERNET_OPTION_PROXY) {
        DWORD hostLen = 0;
        BOOL ok = ::InternetQueryOptionA(h, option, nullptr, &hostLen);
        DWORD err = ok ? 0 : GetLastError();
        if (!ok && err != ERROR_INSUFFICIENT_BUFFER && err != ERROR_MORE_DATA)
            return SetError(cpu, err);
        constexpr DWORD kMaxProxyBytes = 1024u * 1024u;
        std::vector<uint8_t> hostBuf;
        DWORD gotLen = 0;
        for (int attempt = 0; attempt < 3; ++attempt) {
            if (hostLen < DWORD(sizeof(HostProxyInfo<char>))) hostLen = DWORD(sizeof(HostProxyInfo<char>));
            if (hostLen > kMaxProxyBytes) return SetError(cpu, ERROR_NOT_ENOUGH_MEMORY);
            hostBuf.assign(size_t(hostLen), 0);
            gotLen = hostLen;
            ok = ::InternetQueryOptionA(h, option, hostBuf.data(), &gotLen);
            err = ok ? 0 : GetLastError();
            if (ok) break;
            if (err != ERROR_INSUFFICIENT_BUFFER && err != ERROR_MORE_DATA)
                return SetError(cpu, err);
            if (gotLen <= hostLen) return SetError(cpu, err);
            hostLen = gotLen;
        }
        if (!ok) return SetError(cpu, err ? err : ERROR_INSUFFICIENT_BUFFER);
        const size_t hostBytes = hostBuf.size();
        if (hostBytes < sizeof(HostProxyInfo<char>)) return SetError(cpu, ERROR_INVALID_DATA);
        HostProxyInfo<char> hpi{};
        std::memcpy(&hpi, hostBuf.data(), sizeof(hpi));
        const uintptr_t hostBase = reinterpret_cast<uintptr_t>(hostBuf.data());
        auto readHostString = [&](const char* p, std::string& out) -> bool {
            out.clear();
            if (!p) return true;
            const uintptr_t ptr = reinterpret_cast<uintptr_t>(p);
            if (ptr < hostBase || ptr >= hostBase + hostBytes) return false;
            const size_t offset = size_t(ptr - hostBase);
            const size_t avail = hostBytes - offset;
            for (size_t i = 0; i < avail; ++i) {
                const char ch = static_cast<char>(hostBuf[offset + i]);
                if (!ch) return true;
                out.push_back(ch);
            }
            return false;
        };
        std::string proxyAnsi, bypassAnsi;
        if (!readHostString(hpi.lpszProxy, proxyAnsi) ||
            !readHostString(hpi.lpszProxyBypass, bypassAnsi))
            return SetError(cpu, ERROR_INVALID_DATA);
        std::basic_string<Ch> proxy, bypass;
        if constexpr (sizeof(Ch) == 1) {
            proxy = proxyAnsi;
            bypass = bypassAnsi;
        } else {
            if (!AnsiToWideHost(proxyAnsi, proxy) || !AnsiToWideHost(bypassAnsi, bypass))
                return SetError(cpu, ERROR_NO_UNICODE_TRANSLATION);
        }
        const bool hasProxy = hpi.lpszProxy != nullptr;
        const bool hasBypass = hpi.lpszProxyBypass != nullptr;
        size_t need = sizeof(GuestProxyInfo32);
        const size_t proxyOff = need;
        if (hasProxy) need += (proxy.size() + 1) * sizeof(Ch);
        const size_t bypassOff = need;
        if (hasBypass) need += (bypass.size() + 1) * sizeof(Ch);
        if (need > size_t(0xFFFFFFFFu)) return SetError(cpu, ERROR_NOT_ENOUGH_MEMORY);
        const DWORD need32 = DWORD(need);
        WritePod(mem, lenAddr, need32);
        if (!bufAddr || size_t(cap) < need) return SetError(cpu, ERROR_INSUFFICIENT_BUFFER);
        std::vector<uint8_t> outBuf(need, 0);
        GuestProxyInfo32 gi{};
        gi.dwAccessType = hpi.dwAccessType;
        gi.lpszProxy = hasProxy ? bufAddr + U(proxyOff) : 0;
        gi.lpszProxyBypass = hasBypass ? bufAddr + U(bypassOff) : 0;
        std::memcpy(outBuf.data(), &gi, sizeof(gi));
        if (hasProxy && !proxy.empty())
            std::memcpy(outBuf.data() + proxyOff, proxy.data(), proxy.size() * sizeof(Ch));
        if (hasBypass && !bypass.empty())
            std::memcpy(outBuf.data() + bypassOff, bypass.data(), bypass.size() * sizeof(Ch));
        if (!mem.WriteBytes(bufAddr, outBuf.data(), need32)) return SetError(cpu, ERROR_NOACCESS);
        return 1;
    }
    std::vector<uint8_t> buf(size_t(cap ? cap : 1));
    DWORD outLen = cap;
    BOOL ok = hostFn(h, option, cap ? buf.data() : nullptr, &outLen);
    const DWORD err = ok ? 0 : GetLastError();
    if (lenAddr) WritePod(mem, lenAddr, outLen);
    if (ok && bufAddr && cap && outLen) {
        size_t n = outLen;
        if (n > size_t(cap)) n = size_t(cap);
        mem.WriteBytes(bufAddr, buf.data(), n);
    }
    if (!ok) return SetError(cpu, err);
    return 1;
}

template <class Ch>
static U SetOptionImpl(GuestCpu& cpu, GuestMemory& mem, U hGuest, DWORD option, U bufAddr, DWORD len,
                       BOOL(WINAPI* hostFn)(HINTERNET, DWORD, LPVOID, DWORD)) {
    HINTERNET h = nullptr;
    if (hGuest) {
        h = LookupInternetHandle(cpu, hGuest);
        if (!h) return 0;
    }
    if (option == INTERNET_OPTION_PROXY) {
        if (!bufAddr || len < DWORD(sizeof(GuestProxyInfo32)))
            return SetError(cpu, ERROR_INVALID_PARAMETER);
        GuestProxyInfo32 gi{};
        if (!mem.ReadBytes(bufAddr, &gi, sizeof(gi))) return SetError(cpu, ERROR_NOACCESS);
        bool proxyOk = true, bypassOk = true;
        std::basic_string<Ch> proxy = ReadGuestString<Ch>(mem, gi.lpszProxy, 0, &proxyOk);
        std::basic_string<Ch> bypass = ReadGuestString<Ch>(mem, gi.lpszProxyBypass, 0, &bypassOk);
        if ((gi.lpszProxy && !proxyOk) || (gi.lpszProxyBypass && !bypassOk))
            return SetError(cpu, ERROR_NOACCESS);
        std::string proxyAnsi, bypassAnsi;
        if constexpr (sizeof(Ch) == 1) {
            proxyAnsi = proxy;
            bypassAnsi = bypass;
        } else {
            if ((gi.lpszProxy && !WideToAnsiHost(proxy, proxyAnsi)) ||
                (gi.lpszProxyBypass && !WideToAnsiHost(bypass, bypassAnsi)))
                return SetError(cpu, ERROR_NO_UNICODE_TRANSLATION);
        }
        HostProxyInfo<char> hpi{};
        hpi.dwAccessType = gi.dwAccessType;
        hpi.lpszProxy = gi.lpszProxy ? proxyAnsi.c_str() : nullptr;
        hpi.lpszProxyBypass = gi.lpszProxyBypass ? bypassAnsi.c_str() : nullptr;
        BOOL ok = ::InternetSetOptionA(h, option, &hpi, static_cast<DWORD>(sizeof(hpi)));
        if (!ok) return SetLastErrorFromHost(cpu);
        return 1;
    }
    if (len && !bufAddr) return SetError(cpu, ERROR_NOACCESS);
    std::vector<uint8_t> buf(static_cast<size_t>(len));
    if (len && !mem.ReadBytes(bufAddr, buf.data(), len)) return SetError(cpu, ERROR_NOACCESS);
    BOOL ok = hostFn(h, option, buf.empty() ? nullptr : buf.data(), len);
    if (!ok) return SetLastErrorFromHost(cpu);
    return 1;
}

template <class Ch>
static U GetLastResponseInfoImpl(GuestCpu& cpu, GuestMemory& mem, U errAddr, U bufAddr, U lenAddr) {
    DWORD cap = 0;
    if (!ReadPod(mem, lenAddr, cap)) return SetError(cpu, ERROR_NOACCESS);
    std::basic_string<Ch> buf(size_t(cap ? cap : 1) + 1, Ch{});
    DWORD len = cap;
    DWORD errCode = 0;
    BOOL ok;
    if constexpr (sizeof(Ch) == 1)
        ok = InternetGetLastResponseInfoA(&errCode, buf.data(), &len);
    else
        ok = InternetGetLastResponseInfoW(&errCode, buf.data(), &len);
    const DWORD err = ok ? 0 : GetLastError();
    if (errAddr) WritePod(mem, errAddr, errCode);
    if (lenAddr) WritePod(mem, lenAddr, len);
    if (ok && bufAddr && cap) WriteGuestString(mem, bufAddr, buf, cap);
    if (!ok) return SetError(cpu, err);
    return 1;
}

template <class Ch>
static U GetCookieImpl(GuestCpu& cpu, GuestMemory& mem, U urlAddr, U nameAddr, U dataAddr, U sizeAddr) {
    auto url = ReadGuestString<Ch>(mem, urlAddr);
    auto name = ReadGuestString<Ch>(mem, nameAddr);
    DWORD cap = 0;
    if (!ReadPod(mem, sizeAddr, cap)) return SetError(cpu, ERROR_NOACCESS);
    std::basic_string<Ch> data(size_t(cap ? cap : 1) + 1, Ch{});
    DWORD len = cap;
    BOOL ok;
    if constexpr (sizeof(Ch) == 1)
        ok = InternetGetCookieA(url.c_str(), CStrOrNull(name, nameAddr), data.data(), &len);
    else
        ok = InternetGetCookieW(url.c_str(), CStrOrNull(name, nameAddr), data.data(), &len);
    const DWORD err = ok ? 0 : GetLastError();
    if (sizeAddr) WritePod(mem, sizeAddr, len);
    if (ok && dataAddr && cap) WriteGuestString(mem, dataAddr, data, cap);
    if (!ok) return SetError(cpu, err);
    return 1;
}

template <class Ch>
static U SetCookieImpl(GuestCpu& cpu, GuestMemory& mem, U urlAddr, U nameAddr, U dataAddr) {
    auto url = ReadGuestString<Ch>(mem, urlAddr);
    auto name = ReadGuestString<Ch>(mem, nameAddr);
    auto data = ReadGuestString<Ch>(mem, dataAddr);
    BOOL ok;
    if constexpr (sizeof(Ch) == 1)
        ok = InternetSetCookieA(url.c_str(), CStrOrNull(name, nameAddr), CStrOrNull(data, dataAddr));
    else
        ok = InternetSetCookieW(url.c_str(), CStrOrNull(name, nameAddr), CStrOrNull(data, dataAddr));
    if (!ok) return SetLastErrorFromHost(cpu);
    return 1;
}

template <class Ch>
static U SetCookieExImpl(GuestCpu& cpu, GuestMemory& mem, U urlAddr, U nameAddr, U dataAddr,
                         DWORD flags, U reserved) {
    auto url = ReadGuestString<Ch>(mem, urlAddr);
    auto name = ReadGuestString<Ch>(mem, nameAddr);
    auto data = ReadGuestString<Ch>(mem, dataAddr);
    DWORD result;
    if constexpr (sizeof(Ch) == 1)
        result = InternetSetCookieExA(url.c_str(), CStrOrNull(name, nameAddr), CStrOrNull(data, dataAddr), flags, reserved);
    else
        result = InternetSetCookieExW(url.c_str(), CStrOrNull(name, nameAddr), CStrOrNull(data, dataAddr), flags, reserved);
    if (result) cpu.SetLastError(result);
    return result;
}

template <class Ch>
static U HttpOpenRequestImpl(GuestCpu& cpu, GuestMemory& mem, U hGuest, U verbAddr, U objAddr,
                             U verAddr, U refAddr, U acceptAddr, DWORD flags, U context) {
    HINTERNET h = LookupInternetHandle(cpu, hGuest);
    if (!h) return 0;
    auto verb = ReadGuestString<Ch>(mem, verbAddr);
    auto object = ReadGuestString<Ch>(mem, objAddr);
    auto version = ReadGuestString<Ch>(mem, verAddr);
    auto referrer = ReadGuestString<Ch>(mem, refAddr);
    std::vector<std::basic_string<Ch>> acceptStore;
    if (acceptAddr) {
        for (U i = 0; i < 256; ++i) {
            U p = 0;
            if (!ReadPod(mem, acceptAddr + i * 4u, p) || !p) break;
            acceptStore.push_back(ReadGuestString<Ch>(mem, p));
        }
    }
    std::vector<const Ch*> acceptPtrs;
    acceptPtrs.reserve(acceptStore.size() + 1);
    for (const auto& s : acceptStore) acceptPtrs.push_back(s.c_str());
    acceptPtrs.push_back(nullptr);
    HINTERNET out = nullptr;
    if constexpr (sizeof(Ch) == 1)
        out = HttpOpenRequestA(h, CStrOrNull(verb, verbAddr), CStrOrNull(object, objAddr),
                               CStrOrNull(version, verAddr), CStrOrNull(referrer, refAddr),
                               acceptAddr ? acceptPtrs.data() : nullptr, flags, context);
    else
        out = HttpOpenRequestW(h, CStrOrNull(verb, verbAddr), CStrOrNull(object, objAddr),
                               CStrOrNull(version, verAddr), CStrOrNull(referrer, refAddr),
                               acceptAddr ? acceptPtrs.data() : nullptr, flags, context);
    if (!out) return SetLastErrorFromHost(cpu);
    const U id = Handles().AddInternet(out);
    if (!id) {
        const DWORD err = GetLastError();
        InternetCloseHandle(out);
        return SetError(cpu, err ? err : ERROR_NOT_ENOUGH_MEMORY);
    }
    return id;
}

template <class Ch>
static U HttpAddRequestHeadersImpl(GuestCpu& cpu, GuestMemory& mem, U hGuest, U hdrAddr,
                                   DWORD hdrLen, DWORD modifiers) {
    HINTERNET h = LookupInternetHandle(cpu, hGuest);
    if (!h) return 0;
    bool hdrOk = true;
    auto headers = ReadGuestString<Ch>(mem, hdrAddr, hdrLen, &hdrOk);
    if (hdrAddr && hdrLen != 0 && hdrLen != 0xFFFFFFFFu && !hdrOk)
        return SetError(cpu, ERROR_NOACCESS);
    const DWORD actualLen = hdrAddr ? DWORD(headers.size()) : 0;
    BOOL ok;
    if constexpr (sizeof(Ch) == 1)
        ok = HttpAddRequestHeadersA(h, headers.c_str(), actualLen, modifiers);
    else
        ok = HttpAddRequestHeadersW(h, headers.c_str(), actualLen, modifiers);
    if (!ok) return SetLastErrorFromHost(cpu);
    return 1;
}

template <class Ch>
static U HttpSendRequestImpl(GuestCpu& cpu, GuestMemory& mem, U hGuest, U hdrAddr, DWORD hdrLen,
                             U dataAddr, DWORD dataLen) {
    HINTERNET h = LookupInternetHandle(cpu, hGuest);
    if (!h) return 0;
    bool hdrOk = true;
    auto headers = ReadGuestString<Ch>(mem, hdrAddr, hdrLen, &hdrOk);
    if (hdrAddr && hdrLen != 0 && hdrLen != 0xFFFFFFFFu && !hdrOk)
        return SetError(cpu, ERROR_NOACCESS);
    if (dataLen && !dataAddr) return SetError(cpu, ERROR_NOACCESS);
    std::vector<uint8_t> data(static_cast<size_t>(dataLen));
    if (dataLen && !mem.ReadBytes(dataAddr, data.data(), dataLen)) return SetError(cpu, ERROR_NOACCESS);
    const DWORD actualHdrLen = hdrAddr ? DWORD(headers.size()) : 0;
    const DWORD actualDataLen = data.empty() ? 0u : dataLen;
    BOOL ok;
    if constexpr (sizeof(Ch) == 1)
        ok = HttpSendRequestA(h, CStrOrNull(headers, hdrAddr), actualHdrLen,
                              data.empty() ? nullptr : data.data(), actualDataLen);
    else
        ok = HttpSendRequestW(h, CStrOrNull(headers, hdrAddr), actualHdrLen,
                              data.empty() ? nullptr : data.data(), actualDataLen);
    if (!ok) return SetLastErrorFromHost(cpu);
    return 1;
}

template <class Ch>
static U HttpSendRequestExImpl(GuestCpu& cpu, GuestMemory& mem, U hGuest, U inAddr, U outAddr,
                               DWORD flags, U context) {
    HINTERNET h = LookupInternetHandle(cpu, hGuest);
    if (!h) return 0;
    GuestInternetBuffers gIn{}, gOut{};
    std::vector<uint8_t> dataIn, dataOut;
    std::basic_string<Ch> hdrIn, hdrOut;
    if constexpr (sizeof(Ch) == 1) {
        INTERNET_BUFFERSA hin{}, hout{};
        if (inAddr && !InitBuffersIn<Ch, INTERNET_BUFFERSA>(mem, inAddr, gIn, hin, dataIn, hdrIn))
            return SetError(cpu, ERROR_NOACCESS);
        if (outAddr && !InitBuffersOut<Ch, INTERNET_BUFFERSA>(mem, outAddr, gOut, hout, dataOut, hdrOut))
            return SetError(cpu, ERROR_NOACCESS);
        BOOL ok = HttpSendRequestExA(h, inAddr ? &hin : nullptr, outAddr ? &hout : nullptr, flags, context);
        const DWORD err = ok ? 0 : GetLastError();
        if (ok && outAddr) StoreBuffersOut<Ch, INTERNET_BUFFERSA>(mem, outAddr, gOut, hout, dataOut, hdrOut);
        if (!ok) return SetError(cpu, err);
        return 1;
    } else {
        INTERNET_BUFFERSW hin{}, hout{};
        if (inAddr && !InitBuffersIn<Ch, INTERNET_BUFFERSW>(mem, inAddr, gIn, hin, dataIn, hdrIn))
            return SetError(cpu, ERROR_NOACCESS);
        if (outAddr && !InitBuffersOut<Ch, INTERNET_BUFFERSW>(mem, outAddr, gOut, hout, dataOut, hdrOut))
            return SetError(cpu, ERROR_NOACCESS);
        BOOL ok = HttpSendRequestExW(h, inAddr ? &hin : nullptr, outAddr ? &hout : nullptr, flags, context);
        const DWORD err = ok ? 0 : GetLastError();
        if (ok && outAddr) StoreBuffersOut<Ch, INTERNET_BUFFERSW>(mem, outAddr, gOut, hout, dataOut, hdrOut);
        if (!ok) return SetError(cpu, err);
        return 1;
    }
}

template <class Ch>
static U HttpEndRequestImpl(GuestCpu& cpu, GuestMemory& mem, U hGuest, U bufAddr, DWORD flags, U context) {
    HINTERNET h = LookupInternetHandle(cpu, hGuest);
    if (!h) return 0;
    GuestInternetBuffers g{};
    std::vector<uint8_t> data;
    std::basic_string<Ch> hdr;
    if constexpr (sizeof(Ch) == 1) {
        INTERNET_BUFFERSA hb{};
        if (bufAddr && !InitBuffersOut<Ch, INTERNET_BUFFERSA>(mem, bufAddr, g, hb, data, hdr))
            return SetError(cpu, ERROR_NOACCESS);
        BOOL ok = HttpEndRequestA(h, bufAddr ? &hb : nullptr, flags, context);
        const DWORD err = ok ? 0 : GetLastError();
        if (ok && bufAddr) StoreBuffersOut<Ch, INTERNET_BUFFERSA>(mem, bufAddr, g, hb, data, hdr);
        if (!ok) return SetError(cpu, err);
        return 1;
    } else {
        INTERNET_BUFFERSW hb{};
        if (bufAddr && !InitBuffersOut<Ch, INTERNET_BUFFERSW>(mem, bufAddr, g, hb, data, hdr))
            return SetError(cpu, ERROR_NOACCESS);
        BOOL ok = HttpEndRequestW(h, bufAddr ? &hb : nullptr, flags, context);
        const DWORD err = ok ? 0 : GetLastError();
        if (ok && bufAddr) StoreBuffersOut<Ch, INTERNET_BUFFERSW>(mem, bufAddr, g, hb, data, hdr);
        if (!ok) return SetError(cpu, err);
        return 1;
    }
}

template <class Ch>
static U HttpQueryInfoImpl(GuestCpu& cpu, GuestMemory& mem, U hGuest, DWORD level,
                           U bufAddr, U lenAddr, U indexAddr) {
    HINTERNET h = LookupInternetHandle(cpu, hGuest);
    if (!h) return 0;
    DWORD cap = 0;
    if (!ReadPod(mem, lenAddr, cap)) return SetError(cpu, ERROR_NOACCESS);
    DWORD index = 0;
    if (indexAddr && !ReadPod(mem, indexAddr, index)) return SetError(cpu, ERROR_NOACCESS);
    std::vector<uint8_t> buf(size_t(cap ? cap : 1));
    DWORD len = cap;
    BOOL ok;
    if constexpr (sizeof(Ch) == 1)
        ok = HttpQueryInfoA(h, level, cap ? buf.data() : nullptr, &len, &index);
    else
        ok = HttpQueryInfoW(h, level, cap ? buf.data() : nullptr, &len, &index);
    const DWORD err = ok ? 0 : GetLastError();
    if (lenAddr) WritePod(mem, lenAddr, len);
    if (indexAddr) WritePod(mem, indexAddr, index);
    if (ok && bufAddr && cap && len) {
        size_t n = len;
        if (n > size_t(cap)) n = size_t(cap);
        mem.WriteBytes(bufAddr, buf.data(), n);
    }
    if (!ok) return SetError(cpu, err);
    return 1;
}

template <class Ch>
static U FtpOnePathImpl(GuestCpu& cpu, GuestMemory& mem, U hGuest, U pathAddr,
                        BOOL(WINAPI* hostFn)(HINTERNET, const Ch*)) {
    HINTERNET h = LookupInternetHandle(cpu, hGuest);
    if (!h) return 0;
    auto path = ReadGuestString<Ch>(mem, pathAddr);
    BOOL ok = hostFn(h, path.c_str());
    if (!ok) return SetLastErrorFromHost(cpu);
    return 1;
}

template <class Ch>
static U FtpTwoPathImpl(GuestCpu& cpu, GuestMemory& mem, U hGuest, U firstAddr, U secondAddr,
                        BOOL(WINAPI* hostFn)(HINTERNET, const Ch*, const Ch*)) {
    HINTERNET h = LookupInternetHandle(cpu, hGuest);
    if (!h) return 0;
    auto first = ReadGuestString<Ch>(mem, firstAddr);
    auto second = ReadGuestString<Ch>(mem, secondAddr);
    BOOL ok = hostFn(h, first.c_str(), second.c_str());
    if (!ok) return SetLastErrorFromHost(cpu);
    return 1;
}

template <class Ch>
static U FtpGetCurrentDirectoryImpl(GuestCpu& cpu, GuestMemory& mem, U hGuest, U bufAddr, U lenAddr,
                                    BOOL(WINAPI* hostFn)(HINTERNET, Ch*, LPDWORD)) {
    HINTERNET h = LookupInternetHandle(cpu, hGuest);
    if (!h) return 0;
    DWORD cap = 0;
    if (!ReadPod(mem, lenAddr, cap)) return SetError(cpu, ERROR_NOACCESS);
    std::basic_string<Ch> buf(size_t(cap ? cap : 1) + 1, Ch{});
    DWORD len = cap;
    BOOL ok = hostFn(h, buf.data(), &len);
    const DWORD err = ok ? 0 : GetLastError();
    if (lenAddr) WritePod(mem, lenAddr, len);
    if (ok && bufAddr && cap) WriteGuestString(mem, bufAddr, buf, cap);
    if (!ok) return SetError(cpu, err);
    return 1;
}

template <class Ch>
static U FtpOpenFileImpl(GuestCpu& cpu, GuestMemory& mem, U hGuest, U fileAddr, DWORD access,
                         DWORD flags, U context,
                         HINTERNET(WINAPI* hostFn)(HINTERNET, const Ch*, DWORD, DWORD, DWORD_PTR)) {
    HINTERNET h = LookupInternetHandle(cpu, hGuest);
    if (!h) return 0;
    auto file = ReadGuestString<Ch>(mem, fileAddr);
    HINTERNET out = hostFn(h, file.c_str(), access, flags, context);
    if (!out) return SetLastErrorFromHost(cpu);
    const U id = Handles().AddInternet(out);
    if (!id) {
        const DWORD err = GetLastError();
        InternetCloseHandle(out);
        return SetError(cpu, err ? err : ERROR_NOT_ENOUGH_MEMORY);
    }
    return id;
}

template <class Ch>
static bool ResolveLocalFilePath(WceVfsX64& vfs, const std::basic_string<Ch>& local, bool forWrite,
                                 std::basic_string<Ch>& resolved, DWORD& err) {
    resolved.clear();
    err = ERROR_SUCCESS;
    if (local.empty()) {
        err = ERROR_PATH_NOT_FOUND;
        return false;
    }
    std::wstring wide;
    if constexpr (sizeof(Ch) == 1) {
        if (!AnsiToWideHost(local, wide)) {
            err = ERROR_NO_UNICODE_TRANSLATION;
            return false;
        }
    } else {
        wide = local;
    }
    const VfsResult r = vfs.Resolve(wide, forWrite ? VfsIntent::Create : VfsIntent::Lookup);
    if (r.win32Error != ERROR_SUCCESS || r.hostPath.empty()) {
        err = r.win32Error ? r.win32Error : ERROR_PATH_NOT_FOUND;
        return false;
    }
    if (forWrite && r.needMaterializeParents && !WceVfsX64::MaterializeParents(r.hostPath)) {
        err = GetLastError();
        if (!err) err = ERROR_PATH_NOT_FOUND;
        return false;
    }
    if constexpr (sizeof(Ch) == 1) {
        if (!WideToAnsiHost(r.hostPath, resolved)) {
            err = ERROR_NO_UNICODE_TRANSLATION;
            return false;
        }
    } else {
        resolved = r.hostPath;
    }
    return true;
}

template <class Ch>
static U FtpGetFileImpl(GuestCpu& cpu, GuestMemory& mem, WceVfsX64& vfs, U hGuest, U remoteAddr,
                        U localAddr, U failIfExists, DWORD localFlags, DWORD internetFlags, U context,
                        BOOL(WINAPI* hostFn)(HINTERNET, const Ch*, const Ch*, BOOL, DWORD, DWORD, DWORD_PTR)) {
    HINTERNET h = LookupInternetHandle(cpu, hGuest);
    if (!h) return 0;
    auto remote = ReadGuestString<Ch>(mem, remoteAddr);
    auto local = ReadGuestString<Ch>(mem, localAddr);
    std::basic_string<Ch> hostLocal;
    DWORD resolveErr = ERROR_SUCCESS;
    if (!ResolveLocalFilePath<Ch>(vfs, local, true, hostLocal, resolveErr))
        return SetError(cpu, resolveErr);
    BOOL ok = hostFn(h, remote.c_str(), hostLocal.c_str(), failIfExists ? TRUE : FALSE,
                     localFlags, internetFlags, context);
    if (!ok) return SetLastErrorFromHost(cpu);
    return 1;
}

template <class Ch>
static U FtpPutFileImpl(GuestCpu& cpu, GuestMemory& mem, WceVfsX64& vfs, U hGuest, U localAddr, U remoteAddr,
                        DWORD flags, U context,
                        BOOL(WINAPI* hostFn)(HINTERNET, const Ch*, const Ch*, DWORD, DWORD_PTR)) {
    HINTERNET h = LookupInternetHandle(cpu, hGuest);
    if (!h) return 0;
    auto local = ReadGuestString<Ch>(mem, localAddr);
    auto remote = ReadGuestString<Ch>(mem, remoteAddr);
    std::basic_string<Ch> hostLocal;
    DWORD resolveErr = ERROR_SUCCESS;
    if (!ResolveLocalFilePath<Ch>(vfs, local, false, hostLocal, resolveErr))
        return SetError(cpu, resolveErr);
    BOOL ok = hostFn(h, hostLocal.c_str(), remote.c_str(), flags, context);
    if (!ok) return SetLastErrorFromHost(cpu);
    return 1;
}

template <class Ch>
static U FtpCommandImpl(GuestCpu& cpu, GuestMemory& mem, U hGuest, U expect, DWORD flags,
                        U cmdAddr, U context, U respAddr,
                        BOOL(WINAPI* hostFn)(HINTERNET, BOOL, DWORD, const Ch*, DWORD_PTR, HINTERNET*)) {
    HINTERNET h = LookupInternetHandle(cpu, hGuest);
    if (!h) return 0;
    auto cmd = ReadGuestString<Ch>(mem, cmdAddr);
    HINTERNET out = nullptr;
    BOOL ok = hostFn(h, expect ? TRUE : FALSE, flags, cmd.c_str(), context, &out);
    const DWORD err = ok ? 0 : GetLastError();
    U id = 0;
    if (ok && out) {
        id = Handles().AddInternet(out);
        if (!id) {
            InternetCloseHandle(out);
            return SetError(cpu, err ? err : ERROR_NOT_ENOUGH_MEMORY);
        }
    }
    if (respAddr) WritePod(mem, respAddr, id);
    if (!ok) return SetError(cpu, err);
    return 1;
}

template <class Ch>
static U FtpFindFirstFileImpl(GuestCpu& cpu, GuestMemory& mem, U hGuest, U searchAddr, U findAddr,
                              DWORD flags, U context) {
    HINTERNET h = LookupInternetHandle(cpu, hGuest);
    if (!h) return 0;
    auto search = ReadGuestString<Ch>(mem, searchAddr);
    if constexpr (sizeof(Ch) == 1) {
        WIN32_FIND_DATAA fd{};
        HINTERNET out = FtpFindFirstFileA(h, search.c_str(), &fd, flags, context);
        const DWORD err = out ? 0 : GetLastError();
        if (!out) return SetError(cpu, err);
        const U id = Handles().AddInternet(out);
        if (!id) {
            InternetCloseHandle(out);
            return SetError(cpu, err ? err : ERROR_NOT_ENOUGH_MEMORY);
        }
        if (findAddr) mem.WriteBytes(findAddr, &fd, sizeof(fd));
        return id;
    } else {
        WIN32_FIND_DATAW fd{};
        HINTERNET out = FtpFindFirstFileW(h, search.c_str(), &fd, flags, context);
        const DWORD err = out ? 0 : GetLastError();
        if (!out) return SetError(cpu, err);
        const U id = Handles().AddInternet(out);
        if (!id) {
            InternetCloseHandle(out);
            return SetError(cpu, err ? err : ERROR_NOT_ENOUGH_MEMORY);
        }
        if (findAddr) mem.WriteBytes(findAddr, &fd, sizeof(fd));
        return id;
    }
}

template <class Ch>
static U InternetFindNextFileImpl(GuestCpu& cpu, GuestMemory& mem, U hGuest, U findAddr) {
    HINTERNET h = LookupInternetHandle(cpu, hGuest);
    if (!h) return 0;
    if constexpr (sizeof(Ch) == 1) {
        WIN32_FIND_DATAA fd{};
        BOOL ok = InternetFindNextFileA(h, &fd);
        const DWORD err = ok ? 0 : GetLastError();
        if (ok && findAddr) mem.WriteBytes(findAddr, &fd, sizeof(fd));
        if (!ok) return SetError(cpu, err);
        return 1;
    } else {
        WIN32_FIND_DATAW fd{};
        BOOL ok = InternetFindNextFileW(h, &fd);
        const DWORD err = ok ? 0 : GetLastError();
        if (ok && findAddr) mem.WriteBytes(findAddr, &fd, sizeof(fd));
        if (!ok) return SetError(cpu, err);
        return 1;
    }
}

static U FtpGetFileSizeImpl(GuestCpu& cpu, GuestMemory& mem, U hGuest, U highAddr) {
    HINTERNET h = LookupInternetHandle(cpu, hGuest);
    if (!h) return 0;
    DWORD high = 0;
    DWORD low = FtpGetFileSize(h, &high);
    const DWORD err = (low == 0xFFFFFFFFu) ? GetLastError() : 0;
    if (highAddr) WritePod(mem, highAddr, high);
    if (low == 0xFFFFFFFFu && err) cpu.SetLastError(err);
    return low;
}

static U InternetSetFilePointerImpl(GuestCpu& cpu, U hGuest, LONG distance, U bufferAddr,
                                    DWORD moveMethod, U context) {
    HINTERNET h = LookupInternetHandle(cpu, hGuest);
    if (!h) return 0xFFFFFFFFu;
    if (bufferAddr) {
        cpu.SetLastError(ERROR_INVALID_PARAMETER);
        return 0xFFFFFFFFu;
    }
    SetLastError(ERROR_SUCCESS);
    DWORD res = InternetSetFilePointer(h, distance, nullptr, moveMethod, context);
    if (res == 0xFFFFFFFFu) {
        const DWORD err = GetLastError();
        cpu.SetLastError(err);
    }
    return res;
}

static U InternetAttemptConnectImpl(GuestCpu& cpu, DWORD reserved) {
    DWORD res = InternetAttemptConnect(reserved);
    if (res != ERROR_SUCCESS) cpu.SetLastError(res);
    return res;
}

template <class Ch>
static U DeleteUrlCacheEntryImpl(GuestCpu& cpu, GuestMemory& mem, U urlAddr) {
    auto url = ReadGuestString<Ch>(mem, urlAddr);
    BOOL ok;
    if constexpr (sizeof(Ch) == 1)
        ok = DeleteUrlCacheEntryA(url.c_str());
    else
        ok = DeleteUrlCacheEntryW(url.c_str());
    if (!ok) return SetLastErrorFromHost(cpu);
    return 1;
}

template <class Ch>
static U CreateUrlCacheEntryImpl(GuestCpu& cpu, GuestMemory& mem, U urlAddr, DWORD expectedSize,
                                 U extAddr, U fileAddr, DWORD fileLen) {
    auto url = ReadGuestString<Ch>(mem, urlAddr);
    auto ext = ReadGuestString<Ch>(mem, extAddr);
    std::basic_string<Ch> file(size_t(fileLen ? fileLen : 1) + 1, Ch{});
    BOOL ok;
    if constexpr (sizeof(Ch) == 1)
        ok = CreateUrlCacheEntryA(url.c_str(), expectedSize, CStrOrNull(ext, extAddr),
                                  file.data(), fileLen);
    else
        ok = CreateUrlCacheEntryW(url.c_str(), expectedSize, CStrOrNull(ext, extAddr),
                                  file.data(), fileLen);
    const DWORD err = ok ? 0 : GetLastError();
    if (ok && fileAddr && fileLen) WriteGuestString(mem, fileAddr, file, fileLen);
    if (!ok) return SetError(cpu, err);
    return 1;
}

static FILETIME FileTimeFromU64(uint64_t value) {
    FILETIME ft{};
    ft.dwLowDateTime = static_cast<DWORD>(value & 0xFFFFFFFFu);
    ft.dwHighDateTime = static_cast<DWORD>(value >> 32);
    return ft;
}

template <class Ch>
static U CommitUrlCacheEntryImpl(GuestCpu& cpu, GuestMemory& mem, U urlAddr, U localAddr,
                                 uint64_t expire, uint64_t lastModified, DWORD entryType,
                                 U headerAddr, DWORD headerSize, U extAddr, U origAddr) {
    auto url = ReadGuestString<Ch>(mem, urlAddr);
    auto local = ReadGuestString<Ch>(mem, localAddr);
    auto ext = ReadGuestString<Ch>(mem, extAddr);
    auto orig = ReadGuestString<Ch>(mem, origAddr);
    std::vector<uint8_t> header(static_cast<size_t>(headerSize));
    if (headerSize && headerAddr && !mem.ReadBytes(headerAddr, header.data(), headerSize))
        return SetError(cpu, ERROR_NOACCESS);
    const FILETIME ftExpire = FileTimeFromU64(expire);
    const FILETIME ftLast = FileTimeFromU64(lastModified);
    BOOL ok;
    if constexpr (sizeof(Ch) == 1) {
        ok = CommitUrlCacheEntryA(url.c_str(), local.c_str(), ftExpire, ftLast, entryType,
                                  header.empty() ? nullptr : header.data(), headerSize,
                                  CStrOrNull(ext, extAddr), CStrOrNull(orig, origAddr));
    } else {
        LPWSTR hdrPtr = header.empty() ? nullptr : reinterpret_cast<LPWSTR>(header.data());
        ok = CommitUrlCacheEntryW(url.c_str(), local.c_str(), ftExpire, ftLast, entryType,
                                  hdrPtr, headerSize,
                                  CStrOrNull(ext, extAddr), CStrOrNull(orig, origAddr));
    }
    if (!ok) return SetLastErrorFromHost(cpu);
    return 1;
}

template <class Ch>
static U FreeUrlCacheSpaceImpl(GuestCpu& cpu, GuestMemory& mem, U pathAddr, DWORD sizePct, DWORD flags) {
    auto path = ReadGuestString<Ch>(mem, pathAddr);
    HMODULE mod = GetModuleHandleW(L"wininet.dll");
    BOOL ok = FALSE;
    if constexpr (sizeof(Ch) == 1) {
        using Fn = BOOL(WINAPI*)(LPCSTR, DWORD, DWORD);
        auto fn = mod ? reinterpret_cast<Fn>(GetProcAddress(mod, "FreeUrlCacheSpaceA")) : nullptr;
        if (!fn) return SetError(cpu, ERROR_CALL_NOT_IMPLEMENTED);
        ok = fn(pathAddr ? path.c_str() : nullptr, sizePct, flags);
    } else {
        using Fn = BOOL(WINAPI*)(LPCWSTR, DWORD, DWORD);
        auto fn = mod ? reinterpret_cast<Fn>(GetProcAddress(mod, "FreeUrlCacheSpaceW")) : nullptr;
        if (!fn) return SetError(cpu, ERROR_CALL_NOT_IMPLEMENTED);
        ok = fn(pathAddr ? path.c_str() : nullptr, sizePct, flags);
    }
    if (!ok) return SetLastErrorFromHost(cpu);
    return 1;
}

template <class Ch>
static U IsUrlCacheEntryExpiredImpl(GuestCpu& cpu, GuestMemory& mem, U urlAddr, DWORD flags, U ftAddr) {
    auto url = ReadGuestString<Ch>(mem, urlAddr);
    FILETIME ft{};
    HMODULE mod = GetModuleHandleW(L"wininet.dll");
    BOOL ok = FALSE;
    if constexpr (sizeof(Ch) == 1) {
        using Fn = BOOL(WINAPI*)(LPCSTR, DWORD, FILETIME*);
        auto fn = mod ? reinterpret_cast<Fn>(GetProcAddress(mod, "IsUrlCacheEntryExpiredA")) : nullptr;
        if (!fn) return SetError(cpu, ERROR_CALL_NOT_IMPLEMENTED);
        ok = fn(url.c_str(), flags, &ft);
    } else {
        using Fn = BOOL(WINAPI*)(LPCWSTR, DWORD, FILETIME*);
        auto fn = mod ? reinterpret_cast<Fn>(GetProcAddress(mod, "IsUrlCacheEntryExpiredW")) : nullptr;
        if (!fn) return SetError(cpu, ERROR_CALL_NOT_IMPLEMENTED);
        ok = fn(url.c_str(), flags, &ft);
    }
    const DWORD err = ok ? 0 : GetLastError();
    if (ftAddr) WritePod(mem, ftAddr, ft);
    if (!ok) return SetError(cpu, err);
    return 1;
}

static U StubFail(GuestCpu& cpu) {
    return SetError(cpu, ERROR_CALL_NOT_IMPLEMENTED);
}

void RegisterExportAuto(GuestLoader& loader, U module, U ordinal, const char* name,
                        GuestLoader::Handler h) {
    loader.RegisterFunction(module, static_cast<uint16_t>(ordinal), name, std::move(h));
}

}  // namespace

void MinimalHle::RegisterWinInet() {
    const U mod = loader_.FindModule(L"wininet.dll");
    if (!mod) return;
    auto table = std::make_shared<WinInetHandleTable>();
    auto reg = [this, mod, table](U ord, const char* name, GuestLoader::Handler h) {
        RegisterExportAuto(loader_, mod, ord, name, [table, h = std::move(h)](GuestCpu& cpu) {
            WinInetTableScope scope(*table);
            h(cpu);
        });
    };
    auto stub = [](GuestCpu& cpu) -> U { return StubFail(cpu); };
#define REG(ord, name, ...) reg(ord, #name, BindApi(__VA_ARGS__))

    REG(112, IsProfilesEnabled, []() -> U { return 0; });
    REG(113, CommitUrlCacheEntryA, [](GuestCpu& cpu, GuestMemory& mem, U url, U local, uint64_t exp,
                                      uint64_t last, U type, U hdr, U hdrSize, U ext, U orig) -> U {
        return CommitUrlCacheEntryImpl<char>(cpu, mem, url, local, exp, last, type, hdr, hdrSize, ext, orig);
    });
    REG(114, CommitUrlCacheEntryW, [](GuestCpu& cpu, GuestMemory& mem, U url, U local, uint64_t exp,
                                      uint64_t last, U type, U hdr, U hdrSize, U ext, U orig) -> U {
        return CommitUrlCacheEntryImpl<wchar_t>(cpu, mem, url, local, exp, last, type, hdr, hdrSize, ext, orig);
    });
    REG(115, CreateUrlCacheEntryA, [](GuestCpu& cpu, GuestMemory& mem, U url, U expected,
                                      U ext, U file, U fileLen) -> U {
        return CreateUrlCacheEntryImpl<char>(cpu, mem, url, expected, ext, file, fileLen);
    });
    REG(116, CreateUrlCacheEntryW, [](GuestCpu& cpu, GuestMemory& mem, U url, U expected,
                                      U ext, U file, U fileLen) -> U {
        return CreateUrlCacheEntryImpl<wchar_t>(cpu, mem, url, expected, ext, file, fileLen);
    });
    REG(117, CreateUrlCacheGroup, [](GuestCpu& cpu, U flags, U reserved) -> uint64_t {
        (void)reserved;
        GROUPID gid = CreateUrlCacheGroup(flags, nullptr);
        if (gid == 0) SetLastErrorFromHost(cpu);
        return static_cast<uint64_t>(gid);
    });
    REG(118, DeleteUrlCacheEntry, [](GuestCpu& cpu, GuestMemory& mem, U url) -> U {
        return DeleteUrlCacheEntryImpl<char>(cpu, mem, url);
    });
    REG(119, DeleteUrlCacheEntryA, [](GuestCpu& cpu, GuestMemory& mem, U url) -> U {
        return DeleteUrlCacheEntryImpl<char>(cpu, mem, url);
    });
    REG(120, DeleteUrlCacheEntryW, [](GuestCpu& cpu, GuestMemory& mem, U url) -> U {
        return DeleteUrlCacheEntryImpl<wchar_t>(cpu, mem, url);
    });
    REG(121, DeleteUrlCacheGroup, stub);
    REG(122, FindCloseUrlCache, [](GuestCpu& cpu, U id) -> U {
        bool cache = false;
        HANDLE h = Handles().Take(id, &cache);
        if (!h) return SetError(cpu, ERROR_INVALID_HANDLE);
        BOOL ok = cache ? FindCloseUrlCache(h) : InternetCloseHandle(static_cast<HINTERNET>(h));
        if (!ok) return SetLastErrorFromHost(cpu);
        return 1;
    });
    REG(123, FindFirstUrlCacheEntryA, stub);
    REG(124, FindFirstUrlCacheEntryExA, stub);
    REG(125, FindFirstUrlCacheEntryExW, stub);
    REG(126, FindFirstUrlCacheEntryW, stub);
    REG(127, FindFirstUrlCacheGroup, stub);
    REG(128, FindNextUrlCacheEntryA, stub);
    REG(129, FindNextUrlCacheEntryExA, stub);
    REG(130, FindNextUrlCacheEntryExW, stub);
    REG(131, FindNextUrlCacheEntryW, stub);
    REG(132, FindNextUrlCacheGroup, stub);
    REG(133, FreeUrlCacheSpaceA, [](GuestCpu& cpu, GuestMemory& mem, U path, U pct, U flags) -> U {
        return FreeUrlCacheSpaceImpl<char>(cpu, mem, path, pct, flags);
    });
    REG(134, FreeUrlCacheSpaceW, [](GuestCpu& cpu, GuestMemory& mem, U path, U pct, U flags) -> U {
        return FreeUrlCacheSpaceImpl<wchar_t>(cpu, mem, path, pct, flags);
    });
    REG(135, FtpCommandA, [](GuestCpu& cpu, GuestMemory& mem, U h, U expect, U flags, U cmd,
                             U ctx, U resp) -> U {
        return FtpCommandImpl<char>(cpu, mem, h, expect, flags, cmd, ctx, resp, FtpCommandA);
    });
    REG(136, FtpCommandW, [](GuestCpu& cpu, GuestMemory& mem, U h, U expect, U flags, U cmd,
                             U ctx, U resp) -> U {
        return FtpCommandImpl<wchar_t>(cpu, mem, h, expect, flags, cmd, ctx, resp, FtpCommandW);
    });
    REG(137, FtpCreateDirectoryA, [](GuestCpu& cpu, GuestMemory& mem, U h, U path) -> U {
        return FtpOnePathImpl<char>(cpu, mem, h, path, FtpCreateDirectoryA);
    });
    REG(138, FtpCreateDirectoryW, [](GuestCpu& cpu, GuestMemory& mem, U h, U path) -> U {
        return FtpOnePathImpl<wchar_t>(cpu, mem, h, path, FtpCreateDirectoryW);
    });
    REG(139, FtpDeleteFileA, [](GuestCpu& cpu, GuestMemory& mem, U h, U path) -> U {
        return FtpOnePathImpl<char>(cpu, mem, h, path, FtpDeleteFileA);
    });
    REG(140, FtpDeleteFileW, [](GuestCpu& cpu, GuestMemory& mem, U h, U path) -> U {
        return FtpOnePathImpl<wchar_t>(cpu, mem, h, path, FtpDeleteFileW);
    });
    REG(141, FtpFindFirstFileA, [](GuestCpu& cpu, GuestMemory& mem, U h, U search, U find,
                                   U flags, U ctx) -> U {
        return FtpFindFirstFileImpl<char>(cpu, mem, h, search, find, flags, ctx);
    });
    REG(142, FtpFindFirstFileW, [](GuestCpu& cpu, GuestMemory& mem, U h, U search, U find,
                                   U flags, U ctx) -> U {
        return FtpFindFirstFileImpl<wchar_t>(cpu, mem, h, search, find, flags, ctx);
    });
    REG(143, FtpGetCurrentDirectoryA, [](GuestCpu& cpu, GuestMemory& mem, U h, U buf, U len) -> U {
        return FtpGetCurrentDirectoryImpl<char>(cpu, mem, h, buf, len, FtpGetCurrentDirectoryA);
    });
    REG(144, FtpGetCurrentDirectoryW, [](GuestCpu& cpu, GuestMemory& mem, U h, U buf, U len) -> U {
        return FtpGetCurrentDirectoryImpl<wchar_t>(cpu, mem, h, buf, len, FtpGetCurrentDirectoryW);
    });
    REG(145, FtpGetFileA, [this](GuestCpu& cpu, GuestMemory& mem, U h, U remote, U local, U failIf,
                                 U localFlags, U netFlags, U ctx) -> U {
        return FtpGetFileImpl<char>(cpu, mem, Vfs(), h, remote, local, failIf, localFlags, netFlags, ctx, FtpGetFileA);
    });
    REG(146, FtpGetFileEx, stub);
    REG(147, FtpGetFileSize, [](GuestCpu& cpu, GuestMemory& mem, U h, U high) -> U {
        return FtpGetFileSizeImpl(cpu, mem, h, high);
    });
    REG(148, FtpGetFileW, [this](GuestCpu& cpu, GuestMemory& mem, U h, U remote, U local, U failIf,
                                 U localFlags, U netFlags, U ctx) -> U {
        return FtpGetFileImpl<wchar_t>(cpu, mem, Vfs(), h, remote, local, failIf, localFlags, netFlags, ctx, FtpGetFileW);
    });
    REG(149, FtpOpenFileA, [](GuestCpu& cpu, GuestMemory& mem, U h, U file, U access,
                              U flags, U ctx) -> U {
        return FtpOpenFileImpl<char>(cpu, mem, h, file, access, flags, ctx, FtpOpenFileA);
    });
    REG(150, FtpOpenFileW, [](GuestCpu& cpu, GuestMemory& mem, U h, U file, U access,
                              U flags, U ctx) -> U {
        return FtpOpenFileImpl<wchar_t>(cpu, mem, h, file, access, flags, ctx, FtpOpenFileW);
    });
    REG(151, FtpPutFileA, [this](GuestCpu& cpu, GuestMemory& mem, U h, U local, U remote,
                                 U flags, U ctx) -> U {
        return FtpPutFileImpl<char>(cpu, mem, Vfs(), h, local, remote, flags, ctx, FtpPutFileA);
    });
    REG(152, FtpPutFileEx, stub);
    REG(153, FtpPutFileW, [this](GuestCpu& cpu, GuestMemory& mem, U h, U local, U remote,
                                 U flags, U ctx) -> U {
        return FtpPutFileImpl<wchar_t>(cpu, mem, Vfs(), h, local, remote, flags, ctx, FtpPutFileW);
    });
    REG(154, FtpRemoveDirectoryA, [](GuestCpu& cpu, GuestMemory& mem, U h, U path) -> U {
        return FtpOnePathImpl<char>(cpu, mem, h, path, FtpRemoveDirectoryA);
    });
    REG(155, FtpRemoveDirectoryW, [](GuestCpu& cpu, GuestMemory& mem, U h, U path) -> U {
        return FtpOnePathImpl<wchar_t>(cpu, mem, h, path, FtpRemoveDirectoryW);
    });
    REG(156, FtpRenameFileA, [](GuestCpu& cpu, GuestMemory& mem, U h, U first, U second) -> U {
        return FtpTwoPathImpl<char>(cpu, mem, h, first, second, FtpRenameFileA);
    });
    REG(157, FtpRenameFileW, [](GuestCpu& cpu, GuestMemory& mem, U h, U first, U second) -> U {
        return FtpTwoPathImpl<wchar_t>(cpu, mem, h, first, second, FtpRenameFileW);
    });
    REG(158, FtpSetCurrentDirectoryA, [](GuestCpu& cpu, GuestMemory& mem, U h, U path) -> U {
        return FtpOnePathImpl<char>(cpu, mem, h, path, FtpSetCurrentDirectoryA);
    });
    REG(159, FtpSetCurrentDirectoryW, [](GuestCpu& cpu, GuestMemory& mem, U h, U path) -> U {
        return FtpOnePathImpl<wchar_t>(cpu, mem, h, path, FtpSetCurrentDirectoryW);
    });
    REG(160, GetUrlCacheConfigInfoA, stub);
    REG(161, GetUrlCacheConfigInfoW, stub);
    REG(162, GetUrlCacheEntryInfoA, stub);
    REG(163, GetUrlCacheEntryInfoExA, stub);
    REG(164, GetUrlCacheEntryInfoExW, stub);
    REG(165, GetUrlCacheEntryInfoW, stub);
    REG(166, GetUrlCacheGroupAttributeA, stub);
    REG(167, GetUrlCacheGroupAttributeW, stub);
    REG(168, GetUrlCacheHeaderData, stub);
    REG(169, HttpAddRequestHeadersA, [](GuestCpu& cpu, GuestMemory& mem, U h, U hdr, U len, U mods) -> U {
        return HttpAddRequestHeadersImpl<char>(cpu, mem, h, hdr, len, mods);
    });
    REG(170, HttpAddRequestHeadersW, [](GuestCpu& cpu, GuestMemory& mem, U h, U hdr, U len, U mods) -> U {
        return HttpAddRequestHeadersImpl<wchar_t>(cpu, mem, h, hdr, len, mods);
    });
    REG(171, HttpEndRequestA, [](GuestCpu& cpu, GuestMemory& mem, U h, U buf, U flags, U ctx) -> U {
        return HttpEndRequestImpl<char>(cpu, mem, h, buf, flags, ctx);
    });
    REG(172, HttpEndRequestW, [](GuestCpu& cpu, GuestMemory& mem, U h, U buf, U flags, U ctx) -> U {
        return HttpEndRequestImpl<wchar_t>(cpu, mem, h, buf, flags, ctx);
    });
    REG(173, HttpOpenRequestA, [](GuestCpu& cpu, GuestMemory& mem, U h, U verb, U obj, U ver,
                                  U ref, U accept, U flags, U ctx) -> U {
        return HttpOpenRequestImpl<char>(cpu, mem, h, verb, obj, ver, ref, accept, flags, ctx);
    });
    REG(174, HttpOpenRequestW, [](GuestCpu& cpu, GuestMemory& mem, U h, U verb, U obj, U ver,
                                  U ref, U accept, U flags, U ctx) -> U {
        return HttpOpenRequestImpl<wchar_t>(cpu, mem, h, verb, obj, ver, ref, accept, flags, ctx);
    });
    REG(175, HttpQueryInfoA, [](GuestCpu& cpu, GuestMemory& mem, U h, U level, U buf,
                                U len, U index) -> U {
        return HttpQueryInfoImpl<char>(cpu, mem, h, level, buf, len, index);
    });
    REG(176, HttpQueryInfoW, [](GuestCpu& cpu, GuestMemory& mem, U h, U level, U buf,
                                U len, U index) -> U {
        return HttpQueryInfoImpl<wchar_t>(cpu, mem, h, level, buf, len, index);
    });
    REG(177, HttpSendRequestA, [](GuestCpu& cpu, GuestMemory& mem, U h, U hdr, U hdrLen,
                                  U data, U dataLen) -> U {
        return HttpSendRequestImpl<char>(cpu, mem, h, hdr, hdrLen, data, dataLen);
    });
    REG(178, HttpSendRequestExA, [](GuestCpu& cpu, GuestMemory& mem, U h, U in, U out,
                                    U flags, U ctx) -> U {
        return HttpSendRequestExImpl<char>(cpu, mem, h, in, out, flags, ctx);
    });
    REG(179, HttpSendRequestExW, [](GuestCpu& cpu, GuestMemory& mem, U h, U in, U out,
                                    U flags, U ctx) -> U {
        return HttpSendRequestExImpl<wchar_t>(cpu, mem, h, in, out, flags, ctx);
    });
    REG(180, HttpSendRequestW, [](GuestCpu& cpu, GuestMemory& mem, U h, U hdr, U hdrLen,
                                  U data, U dataLen) -> U {
        return HttpSendRequestImpl<wchar_t>(cpu, mem, h, hdr, hdrLen, data, dataLen);
    });
    REG(181, IncrementUrlCacheHeaderData, stub);
    REG(182, InternetAttemptConnect, [](GuestCpu& cpu, U reserved) -> U {
        return InternetAttemptConnectImpl(cpu, reserved);
    });
    REG(183, InternetCanonicalizeUrlA, [](GuestCpu& cpu, GuestMemory& mem, U url, U out,
                                          U len, U flags) -> U {
        return CanonicalizeUrlImpl<char>(cpu, mem, url, out, len, flags, InternetCanonicalizeUrlA);
    });
    REG(184, InternetCanonicalizeUrlW, [](GuestCpu& cpu, GuestMemory& mem, U url, U out,
                                          U len, U flags) -> U {
        return CanonicalizeUrlImpl<wchar_t>(cpu, mem, url, out, len, flags, InternetCanonicalizeUrlW);
    });
    REG(185, InternetCheckConnectionA, [](GuestCpu& cpu, GuestMemory& mem, U url,
                                          U flags, U reserved) -> U {
        return CheckConnectionImpl<char>(cpu, mem, url, flags, reserved);
    });
    REG(186, InternetCheckConnectionW, [](GuestCpu& cpu, GuestMemory& mem, U url,
                                          U flags, U reserved) -> U {
        return CheckConnectionImpl<wchar_t>(cpu, mem, url, flags, reserved);
    });
    REG(187, InternetCloseHandle, [](GuestCpu& cpu, U h) -> U { return CloseHandleImpl(cpu, h); });
    REG(188, InternetCombineUrlA, [](GuestCpu& cpu, GuestMemory& mem, U base, U rel, U out,
                                     U len, U flags) -> U {
        return CombineUrlImpl<char>(cpu, mem, base, rel, out, len, flags, InternetCombineUrlA);
    });
    REG(189, InternetCombineUrlW, [](GuestCpu& cpu, GuestMemory& mem, U base, U rel, U out,
                                     U len, U flags) -> U {
        return CombineUrlImpl<wchar_t>(cpu, mem, base, rel, out, len, flags, InternetCombineUrlW);
    });
    REG(190, InternetConfirmZoneCrossingW, stub);
    REG(191, InternetConnectA, [](GuestCpu& cpu, GuestMemory& mem, U h, U server, U port,
                                  U user, U pass, U service, U flags, U ctx) -> U {
        return InternetConnectImpl<char>(cpu, mem, h, server, port, user, pass, service, flags, ctx);
    });
    REG(192, InternetConnectW, [](GuestCpu& cpu, GuestMemory& mem, U h, U server, U port,
                                  U user, U pass, U service, U flags, U ctx) -> U {
        return InternetConnectImpl<wchar_t>(cpu, mem, h, server, port, user, pass, service, flags, ctx);
    });
    REG(193, InternetCrackUrlA, [](GuestCpu& cpu, GuestMemory& mem, U url, U urlLen,
                                   U flags, U comp) -> U {
        return CrackUrlImpl<char, URL_COMPONENTSA>(cpu, mem, url, urlLen, flags, comp, InternetCrackUrlA);
    });
    REG(194, InternetCrackUrlW, [](GuestCpu& cpu, GuestMemory& mem, U url, U urlLen,
                                   U flags, U comp) -> U {
        return CrackUrlImpl<wchar_t, URL_COMPONENTSW>(cpu, mem, url, urlLen, flags, comp, InternetCrackUrlW);
    });
    REG(195, InternetCreateUrlA, [](GuestCpu& cpu, GuestMemory& mem, U comp, U flags,
                                    U url, U len) -> U {
        return CreateUrlImpl<char, URL_COMPONENTSA>(cpu, mem, comp, flags, url, len, InternetCreateUrlA);
    });
    REG(196, InternetCreateUrlW, [](GuestCpu& cpu, GuestMemory& mem, U comp, U flags,
                                    U url, U len) -> U {
        return CreateUrlImpl<wchar_t, URL_COMPONENTSW>(cpu, mem, comp, flags, url, len, InternetCreateUrlW);
    });
    REG(197, InternetErrorDlg, stub);
    REG(198, InternetFindNextFileA, [](GuestCpu& cpu, GuestMemory& mem, U h, U find) -> U {
        return InternetFindNextFileImpl<char>(cpu, mem, h, find);
    });
    REG(199, InternetFindNextFileW, [](GuestCpu& cpu, GuestMemory& mem, U h, U find) -> U {
        return InternetFindNextFileImpl<wchar_t>(cpu, mem, h, find);
    });
    REG(200, InternetGetCertByURL, stub);
    REG(201, InternetGetCertByURLA, stub);
    REG(202, InternetGetConnectedState, [](GuestCpu& cpu, GuestMemory& mem, U flags, U reserved) -> U {
        return GetConnectedStateImpl(cpu, mem, flags, reserved);
    });
    REG(203, InternetGetConnectedStateEx, [](GuestCpu& cpu, GuestMemory& mem, U flags, U name,
                                             U nameLen, U reserved) -> U {
        return GetConnectedStateExImpl<char>(cpu, mem, flags, name, nameLen, reserved);
    });
    REG(204, InternetGetConnectedStateExA, [](GuestCpu& cpu, GuestMemory& mem, U flags, U name,
                                              U nameLen, U reserved) -> U {
        return GetConnectedStateExImpl<char>(cpu, mem, flags, name, nameLen, reserved);
    });
    REG(205, InternetGetConnectedStateExW, [](GuestCpu& cpu, GuestMemory& mem, U flags, U name,
                                              U nameLen, U reserved) -> U {
        return GetConnectedStateExImpl<wchar_t>(cpu, mem, flags, name, nameLen, reserved);
    });
    REG(206, InternetGetCookieA, [](GuestCpu& cpu, GuestMemory& mem, U url, U name,
                                    U data, U size) -> U {
        return GetCookieImpl<char>(cpu, mem, url, name, data, size);
    });
    REG(207, InternetGetCookieW, [](GuestCpu& cpu, GuestMemory& mem, U url, U name,
                                    U data, U size) -> U {
        return GetCookieImpl<wchar_t>(cpu, mem, url, name, data, size);
    });
    REG(208, InternetGetLastResponseInfoA, [](GuestCpu& cpu, GuestMemory& mem, U err,
                                              U buf, U len) -> U {
        return GetLastResponseInfoImpl<char>(cpu, mem, err, buf, len);
    });
    REG(209, InternetGetLastResponseInfoW, [](GuestCpu& cpu, GuestMemory& mem, U err,
                                              U buf, U len) -> U {
        return GetLastResponseInfoImpl<wchar_t>(cpu, mem, err, buf, len);
    });
    REG(210, InternetGoOnline, stub);
    REG(211, InternetGoOnlineA, stub);
    REG(212, InternetGoOnlineW, stub);
    REG(213, InternetLockRequestFile, stub);
    REG(214, InternetOpenA, [](GuestCpu& cpu, GuestMemory& mem, U agent, U access, U proxy,
                               U bypass, U flags) -> U {
        return InternetOpenImpl<char>(cpu, mem, agent, access, proxy, bypass, flags);
    });
    REG(215, InternetOpenUrlA, [](GuestCpu& cpu, GuestMemory& mem, U h, U url, U headers,
                                  U headersLen, U flags, U ctx) -> U {
        return InternetOpenUrlImpl<char>(cpu, mem, h, url, headers, headersLen, flags, ctx);
    });
    REG(216, InternetOpenUrlW, [](GuestCpu& cpu, GuestMemory& mem, U h, U url, U headers,
                                  U headersLen, U flags, U ctx) -> U {
        return InternetOpenUrlImpl<wchar_t>(cpu, mem, h, url, headers, headersLen, flags, ctx);
    });
    REG(217, InternetOpenW, [](GuestCpu& cpu, GuestMemory& mem, U agent, U access, U proxy,
                               U bypass, U flags) -> U {
        return InternetOpenImpl<wchar_t>(cpu, mem, agent, access, proxy, bypass, flags);
    });
    REG(218, InternetQueryDataAvailable, [](GuestCpu& cpu, GuestMemory& mem, U h, U avail,
                                            U flags, U ctx) -> U {
        return InternetQueryDataAvailableImpl(cpu, mem, h, avail, flags, ctx);
    });
    REG(219, InternetQueryOptionA, [](GuestCpu& cpu, GuestMemory& mem, U h, U opt,
                                      U buf, U len) -> U {
        return QueryOptionImpl<char>(cpu, mem, h, opt, buf, len, InternetQueryOptionA);
    });
    REG(220, InternetQueryOptionW, [](GuestCpu& cpu, GuestMemory& mem, U h, U opt,
                                      U buf, U len) -> U {
        return QueryOptionImpl<wchar_t>(cpu, mem, h, opt, buf, len, InternetQueryOptionW);
    });
    REG(221, InternetReadFile, [](GuestCpu& cpu, GuestMemory& mem, U h, U buf, U len, U read) -> U {
        return InternetReadFileImpl(cpu, mem, h, buf, len, read);
    });
    REG(222, InternetReadFileExA, [](GuestCpu& cpu, GuestMemory& mem, U h, U buf,
                                     U flags, U ctx) -> U {
        return ReadFileExImpl<char, INTERNET_BUFFERSA>(cpu, mem, h, buf, flags, ctx, InternetReadFileExA);
    });
    REG(223, InternetReadFileExW, [](GuestCpu& cpu, GuestMemory& mem, U h, U buf,
                                     U flags, U ctx) -> U {
        return ReadFileExImpl<wchar_t, INTERNET_BUFFERSW>(cpu, mem, h, buf, flags, ctx, InternetReadFileExW);
    });
    REG(224, InternetSetCookieA, [](GuestCpu& cpu, GuestMemory& mem, U url, U name, U data) -> U {
        return SetCookieImpl<char>(cpu, mem, url, name, data);
    });
    REG(225, InternetSetCookieExA, [](GuestCpu& cpu, GuestMemory& mem, U url, U name, U data,
                                      U flags, U reserved) -> U {
        return SetCookieExImpl<char>(cpu, mem, url, name, data, flags, reserved);
    });
    REG(226, InternetSetCookieExW, [](GuestCpu& cpu, GuestMemory& mem, U url, U name, U data,
                                      U flags, U reserved) -> U {
        return SetCookieExImpl<wchar_t>(cpu, mem, url, name, data, flags, reserved);
    });
    REG(227, InternetSetCookieW, [](GuestCpu& cpu, GuestMemory& mem, U url, U name, U data) -> U {
        return SetCookieImpl<wchar_t>(cpu, mem, url, name, data);
    });
    REG(228, InternetSetFilePointer, [](GuestCpu& cpu, U h, U dist, U buf, U method, U ctx) -> U {
        return InternetSetFilePointerImpl(cpu, h, static_cast<LONG>(dist), buf, method, ctx);
    });
    REG(229, InternetSetOptionA, [](GuestCpu& cpu, GuestMemory& mem, U h, U opt,
                                    U buf, U len) -> U {
        return SetOptionImpl<char>(cpu, mem, h, opt, buf, len, InternetSetOptionA);
    });
    REG(230, InternetSetOptionExA, [](GuestCpu& cpu, GuestMemory& mem, U h, U opt,
                                      U buf, U len, U flags) -> U {
        (void)flags;
        return SetOptionImpl<char>(cpu, mem, h, opt, buf, len, InternetSetOptionA);
    });
    REG(231, InternetSetOptionExW, [](GuestCpu& cpu, GuestMemory& mem, U h, U opt,
                                      U buf, U len, U flags) -> U {
        (void)flags;
        return SetOptionImpl<wchar_t>(cpu, mem, h, opt, buf, len, InternetSetOptionW);
    });
    REG(232, InternetSetOptionW, [](GuestCpu& cpu, GuestMemory& mem, U h, U opt,
                                    U buf, U len) -> U {
        return SetOptionImpl<wchar_t>(cpu, mem, h, opt, buf, len, InternetSetOptionW);
    });
    auto statusCbStub = [](GuestCpu& cpu) -> U {
        SetError(cpu, ERROR_CALL_NOT_IMPLEMENTED);
        return 0xFFFFFFFFu;
    };
    REG(233, InternetSetStatusCallback, statusCbStub);
    REG(234, InternetSetStatusCallbackA, statusCbStub);
    REG(235, InternetSetStatusCallbackW, statusCbStub);
    REG(236, InternetShowSecurityInfoByURL, stub);
    REG(237, InternetShowSecurityInfoByURLW, stub);
    REG(238, InternetTimeFromSystemTime, [](GuestCpu& cpu, GuestMemory& mem, U st, U rfc,
                                            U buf, U len) -> U {
        return TimeFromSystemTimeImpl<char>(cpu, mem, st, rfc, buf, len);
    });
    REG(239, InternetTimeFromSystemTimeA, [](GuestCpu& cpu, GuestMemory& mem, U st, U rfc,
                                             U buf, U len) -> U {
        return TimeFromSystemTimeImpl<char>(cpu, mem, st, rfc, buf, len);
    });
    REG(240, InternetTimeFromSystemTimeW, [](GuestCpu& cpu, GuestMemory& mem, U st, U rfc,
                                             U buf, U len) -> U {
        return TimeFromSystemTimeImpl<wchar_t>(cpu, mem, st, rfc, buf, len);
    });
    REG(241, InternetTimeToSystemTime, [](GuestCpu& cpu, GuestMemory& mem, U text,
                                          U st, U reserved) -> U {
        return TimeToSystemTimeImpl<char>(cpu, mem, text, st, reserved);
    });
    REG(242, InternetTimeToSystemTimeA, [](GuestCpu& cpu, GuestMemory& mem, U text,
                                           U st, U reserved) -> U {
        return TimeToSystemTimeImpl<char>(cpu, mem, text, st, reserved);
    });
    REG(243, InternetTimeToSystemTimeW, [](GuestCpu& cpu, GuestMemory& mem, U text,
                                           U st, U reserved) -> U {
        return TimeToSystemTimeImpl<wchar_t>(cpu, mem, text, st, reserved);
    });
    REG(244, InternetUnlockRequestFile, stub);
    REG(245, InternetWriteFile, [](GuestCpu& cpu, GuestMemory& mem, U h, U buf,
                                   U len, U written) -> U {
        return InternetWriteFileImpl(cpu, mem, h, buf, len, written);
    });
    REG(246, InternetWriteFileExA, [](GuestCpu& cpu, GuestMemory& mem, U h, U buf,
                                      U, U) -> U {
        return WriteFileExViaWriteFile(cpu, mem, h, buf);
    });
    REG(247, InternetWriteFileExW, [](GuestCpu& cpu, GuestMemory& mem, U h, U buf,
                                      U, U) -> U {
        return WriteFileExViaWriteFile(cpu, mem, h, buf);
    });
    REG(248, IsHostInProxyBypassList, stub);
    REG(249, IsUrlCacheEntryExpiredA, [](GuestCpu& cpu, GuestMemory& mem, U url, U flags, U ft) -> U {
        return IsUrlCacheEntryExpiredImpl<char>(cpu, mem, url, flags, ft);
    });
    REG(250, IsUrlCacheEntryExpiredW, [](GuestCpu& cpu, GuestMemory& mem, U url, U flags, U ft) -> U {
        return IsUrlCacheEntryExpiredImpl<wchar_t>(cpu, mem, url, flags, ft);
    });
    REG(251, LoadUrlCacheContent, stub);
    REG(252, ReadUrlCacheEntryStream, stub);
    REG(253, RegisterUrlCacheNotification, stub);
    REG(254, ResumeSuspendedDownload, stub);
    REG(255, RetrieveUrlCacheEntryFileA, stub);
    REG(256, RetrieveUrlCacheEntryFileW, stub);
    REG(257, RetrieveUrlCacheEntryStreamA, stub);
    REG(258, RetrieveUrlCacheEntryStreamW, stub);
    REG(259, SetUrlCacheConfigInfoA, stub);
    REG(260, SetUrlCacheConfigInfoW, stub);
    REG(261, SetUrlCacheEntryGroup, stub);
    REG(262, SetUrlCacheEntryGroupA, stub);
    REG(263, SetUrlCacheEntryGroupW, stub);
    REG(264, SetUrlCacheEntryInfoA, stub);
    REG(265, SetUrlCacheEntryInfoW, stub);
    REG(266, SetUrlCacheGroupAttributeA, stub);
    REG(267, SetUrlCacheGroupAttributeW, stub);
    REG(268, SetUrlCacheHeaderData, stub);
    REG(269, ShowClientAuthCerts, stub);
    REG(270, ShowSecurityInfo, stub);
    REG(271, ShowX509EncodedCertificate, stub);
    REG(272, UnlockUrlCacheEntryFile, stub);
    REG(273, UnlockUrlCacheEntryFileA, stub);
    REG(274, UnlockUrlCacheEntryFileW, stub);
    REG(275, UnlockUrlCacheEntryStream, stub);
    REG(276, UpdateUrlCacheContentPath, stub);
    REG(277, UrlZonesDetach, [](GuestCpu& cpu) -> void { SetError(cpu, ERROR_CALL_NOT_IMPLEMENTED); });
    REG(278, ParseX509EncodedCertificateForListBoxEntry, stub);

#undef REG
}

}  // namespace wcecl








