#define _WINSOCK_DEPRECATED_NO_WARNINGS
#include <winsock2.h>
#include <ws2tcpip.h>
#include "hle_gui_state.h"
#include "hle_crt_files.h"
#include "wce_vfs_x64.h"
#include <algorithm>
#include <cstdio>
#include <cstring>
#include <utility>

namespace wcecl {
namespace {
constexpr U invalid = UINT32_MAX;
constexpr U processHeap = 0x50000001;
bool fail(GuestCpu& c, U error) {
    c.SetLastError(error);
    return false;
}

struct Process32 {
    U size, usage, pid, heap, module, threads, parent, priority, flags;
    wchar_t exe[MAX_PATH];
    U base, key;
};
struct Module32 {
    U size, id, pid, globalRefs, refs, base, bytes, handle;
    wchar_t name[MAX_PATH], path[MAX_PATH];
    U flags;
};
struct Thread32 {
    U size, usage, tid, pid, priority, delta, flags, key, currentPid;
};
struct HeapList32 {
    U size, pid, heap, flags;
};
struct HeapEntry32 {
    U size, handle, address, bytes, flags, locks, reserved, pid, heap;
};
static_assert(sizeof(Process32) == 564 && sizeof(Module32) == 1076 && sizeof(Thread32) == 36);
static_assert(sizeof(HeapList32) == 16 && sizeof(HeapEntry32) == 36);

struct Snapshot {
    Process32 process{};
    Thread32 thread{};
    HeapList32 heap{};
    std::vector<GuestLoader::ModuleSnapshot> modules;
    U flags{}, cursor[4]{};
};
struct Snapshots {
    std::mutex mutex;
    U next = 0x76000001;
    std::map<U, Snapshot> items;
};

struct WsaData32 {
    WORD version, high;
    char description[257], status[129];
    WORD sockets, datagram;
    U vendor;
};
struct Set32 {
    U count, ids[64];
};
struct Addr32 {
    int flags, family, type, protocol;
    U length, name, address, next;
};
static_assert(sizeof(WsaData32) == 400 && sizeof(WSADATA) == 408);
static_assert(sizeof(Set32) == 260 && sizeof(timeval) == 8 && sizeof(Addr32) == 32);

std::string ascii(GuestMemory& mem, U p) {
    std::string s;
    char ch;
    while (p && s.size() < 65536 && mem.ReadBytes(p++, &ch, 1)) {
        if (!ch)
            return s;
        s += ch;
    }
    return {};
}
std::wstring widen(const std::string& s) {
    int n = MultiByteToWideChar(CP_ACP, 0, s.data(), int(s.size()), nullptr, 0);
    std::wstring result(n, L'\0');
    if (n)
        MultiByteToWideChar(CP_ACP, 0, s.data(), int(s.size()), result.data(), n);
    return result;
}

// Construct one contiguous guest allocation. Pointer fields initially contain
// offsets so host pointers never appear in guest memory.
struct Record {
    std::vector<char> data;
    std::vector<U> pointers;
    U reserve(U n) {
        U pos = U(data.size() + 3) & ~3u;
        data.resize(size_t(pos) + n);
        return pos;
    }
    void word(U at, U value) { memcpy(data.data() + at, &value, 4); }
    void link(U at, U offset) {
        pointers.push_back(at);
        word(at, offset);
    }
    void bytes(U at, const void* src, U n) {
        if (!src)
            return;
        U pos = reserve(n);
        memcpy(data.data() + pos, src, n);
        link(at, pos);
    }
    void string(U at, const char* s) {
        if (s)
            bytes(at, s, U(strlen(s) + 1));
    }
    void list(U at, char** values, U width = 0) {
        U n = 0;
        while (values && values[n])
            ++n;
        U pos = reserve(4 * (n + 1));
        link(at, pos);
        for (U i = 0; i < n; ++i) {
            if (width)
                bytes(pos + 4 * i, values[i], width);
            else
                string(pos + 4 * i, values[i]);
        }
    }
    bool write(GuestMemory& mem, U base) {
        for (U at : pointers) {
            U offset;
            memcpy(&offset, data.data() + at, 4);
            word(at, base + offset);
        }
        return mem.WriteBytes(base, data.data(), data.size());
    }
};
struct Network {
    SocketTable& table;
    std::mutex mutex;
    U startups = 0;
    std::map<std::pair<DWORD, U>, U> buffers;
    std::set<U> addresses;
    explicit Network(SocketTable& t) : table(t) {}
    ~Network() {
        {
            std::lock_guard lock(table.mutex);
            for (auto& item : table.sockets)
                ::closesocket(static_cast<SOCKET>(item.second));
            table.sockets.clear();
        }
        while (startups) {
            ::WSACleanup();
            --startups;
        }
    }
    SOCKET lookup(U id) {
        std::lock_guard lock(table.mutex);
        auto it = table.sockets.find(id);
        return it == table.sockets.end() ? INVALID_SOCKET : static_cast<SOCKET>(it->second);
    }
    U add(GuestCpu& c, SOCKET s) {
        if (s == INVALID_SOCKET) {
            c.SetLastError(WSAGetLastError());
            return invalid;
        }
        std::lock_guard lock(table.mutex);
        table.sockets.emplace(table.next, static_cast<uintptr_t>(s));
        return table.next++;
    }
    U save(GuestCpu& c, GuestHeap& heap, U kind, Record& r) {
        std::lock_guard lock(mutex);
        U& p = buffers[{GetCurrentThreadId(), kind}];
        if (!p || heap.Size(p) < r.data.size()) {
            if (p)
                heap.Free(p);
            p = heap.Alloc(U(r.data.size()));
        }
        if (!p || !r.write(c.Memory(), p)) {
            c.SetLastError(WSAENOBUFS);
            return 0;
        }
        return p;
    }
};
int result(GuestCpu& c, int value) {
    if (value == SOCKET_ERROR)
        c.SetLastError(WSAGetLastError());
    return value;
}
int fault(GuestCpu& c, int error = WSAEFAULT) {
    c.SetLastError(error);
    return SOCKET_ERROR;
}
} // namespace

void MinimalHle::RegisterNetSysExt() {
    const uint32_t th = loader_.FindModule(L"toolhelp.dll");
    auto tool = [this, th](uint16_t ord, const char* name, auto fn) {
        loader_.RegisterFunction(th, ord, name, BindApi(fn));
    };
    auto snaps = std::make_shared<Snapshots>();
    tool(1, "CloseToolhelp32Snapshot", [snaps](GuestCpu& c, U id) {
        std::lock_guard lock(snaps->mutex);
        return snaps->items.erase(id) != 0 || fail(c, ERROR_INVALID_HANDLE);
    });
    tool(2, "CreateToolhelp32Snapshot", [this, snaps](GuestCpu& c, U flags, U target) {
        U pid = GetCurrentProcessId();
        if (flags & 0x10)
            flags |= 8; // TH32CS_SNAPMODULE32
        if (target && target != pid && (flags & 9)) {
            c.SetLastError(ERROR_INVALID_PARAMETER);
            return invalid;
        }
        try {
            Snapshot s{};
            s.flags = flags;
            auto& p = s.process;
            p.size = sizeof p;
            p.pid = pid;
            p.heap = processHeap;
            p.threads = 1;
            p.priority = 8;
            p.base = loader_.FindModule(L"");
            auto name = std::filesystem::path(loader_.GetModuleFileName(0)).filename().wstring();
            wcsncpy_s(p.exe, name.c_str(), _TRUNCATE);
            s.thread = {sizeof(Thread32), 0, GetCurrentThreadId(), pid, 8, 0, 0, 0, pid};
            s.heap = {sizeof(HeapList32), pid, processHeap, 1};
            if (flags & 8)
                s.modules = loader_.LoadedModules();
            std::lock_guard lock(snaps->mutex);
            snaps->items.emplace(snaps->next, std::move(s));
            return snaps->next++;
        } catch (const std::bad_alloc&) {
            c.SetLastError(ERROR_NOT_ENOUGH_MEMORY);
            return invalid;
        }
    });
    tool(3, "DllMain", [] { return 1u; });
    tool(4, "Heap32First", [](GuestCpu& c, U, U, U) { return fail(c, ERROR_NO_MORE_FILES); });
    tool(7, "Heap32Next", [](GuestCpu& c, U) { return fail(c, ERROR_NO_MORE_FILES); });
    auto enumeration = [&](uint16_t ord, const char* name, U kind, bool first) {
        tool(ord, name, [this, snaps, kind, first](GuestCpu& c, U id, U out) {
            std::lock_guard lock(snaps->mutex);
            auto it = snaps->items.find(id);
            if (it == snaps->items.end())
                return fail(c, ERROR_INVALID_HANDLE);
            auto& s = it->second;
            auto& index = s.cursor[kind];
            if (first)
                index = 0;
            constexpr U masks[] = {1, 8, 2, 4};
            if (!(s.flags & masks[kind]) || index >= (kind == 1 ? s.modules.size() : 1))
                return fail(c, ERROR_NO_MORE_FILES);
            U size = 0;
            if (!mem_.ReadBytes(out, &size, 4))
                return fail(c, ERROR_NOACCESS);
            auto emit = [&](const auto& entry, U minimum) {
                if (size < minimum)
                    return fail(c, ERROR_BAD_LENGTH);
                auto copy = entry;
                copy.size = size;
                if (!mem_.WriteBytes(out, &copy, std::min<size_t>(size, sizeof copy)))
                    return fail(c, ERROR_NOACCESS);
                ++index;
                return true;
            };
            if (kind == 0)
                return emit(s.heap, sizeof(HeapList32));
            if (kind == 2)
                return emit(s.process, 556);
            if (kind == 3)
                return emit(s.thread, 28);
            const auto& m = s.modules[index];
            Module32 entry{};
            entry.size = sizeof entry;
            entry.pid = s.process.pid;
            entry.id = entry.base = entry.handle = m.base;
            entry.bytes = m.size;
            entry.globalRefs = entry.refs = m.ref_count;
            wcsncpy_s(entry.name, m.name.c_str(), _TRUNCATE);
            wcsncpy_s(entry.path, m.path.c_str(), _TRUNCATE);
            return emit(entry, 1064);
        });
    };
    enumeration(5, "Heap32ListFirst", 0, true);
    enumeration(6, "Heap32ListNext", 0, false);
    enumeration(8, "Module32First", 1, true);
    enumeration(9, "Module32Next", 1, false);
    enumeration(10, "Process32First", 2, true);
    enumeration(11, "Process32Next", 2, false);
    enumeration(12, "Thread32First", 3, true);
    enumeration(13, "Thread32Next", 3, false);
    tool(14, "Toolhelp32ReadProcessMemory", [this](GuestCpu& c, U pid, U src, U dst, U n, U count) {
        U done = 0;
        if (count && !mem_.WriteBytes(count, &done, 4))
            return fail(c, ERROR_NOACCESS);
        if (pid && pid != GetCurrentProcessId())
            return fail(c, ERROR_INVALID_PARAMETER);
        if (n && (src > invalid - (n - 1) || dst > invalid - (n - 1)))
            return fail(c, ERROR_PARTIAL_COPY);
        char temp[4096];
        while (done < n) {
            U len = std::min<U>(sizeof temp, n - done);
            U off = dst > src ? n - done - len : done;
            if (!mem_.ReadBytes(src + off, temp, len) || !mem_.WriteBytes(dst + off, temp, len))
                break;
            done += len;
        }
        if (count)
            mem_.WriteBytes(count, &done, 4);
        return done == n || fail(c, ERROR_PARTIAL_COPY);
    });

    const U ws = loader_.FindModule(L"ws2.dll"), old = loader_.FindModule(L"winsock.dll");
    auto net = std::make_shared<Network>(sockets_);
    auto sock = [this, ws, old](uint16_t ord, uint16_t legacy, const char* name, auto fn) {
        auto handler = BindApi(fn);
        loader_.RegisterFunction(ws, ord, name, handler);
        loader_.RegisterFunction(old, legacy, name, handler);
    };
    sock(17, 0, "WSAGetLastError", [](GuestCpu& c) { return c.LastError(); });
    sock(35, 0, "WSASetLastError", [](GuestCpu& c, U error) {
        c.SetLastError(error);
        WSASetLastError(int(error));
    });
    sock(38, 4, "WSAStartup", [this, net](U version, U out) {
        WSADATA d{};
        std::lock_guard lock(net->mutex);
        // CE exposes Winsock 2 services even to applications requesting 1.1.
        const bool upgrade = LOBYTE(version) == 1 || (LOBYTE(version) == 2 && HIBYTE(version) < 2);
        int e = ::WSAStartup(upgrade ? MAKEWORD(2, 2) : WORD(version), &d);
        if (e)
            return e;
        WsaData32 g{};
        g.version = upgrade ? WORD(version) : d.wVersion;
        g.high = d.wHighVersion;
        g.sockets = d.iMaxSockets;
        g.datagram = d.iMaxUdpDg;
        memcpy(g.description, d.szDescription, sizeof g.description);
        memcpy(g.status, d.szSystemStatus, sizeof g.status);
        if (!mem_.WriteBytes(out, &g, sizeof g)) {
            ::WSACleanup();
            return int(WSAEFAULT);
        }
        ++net->startups;
        return 0;
    });
    sock(8, 2, "WSACleanup", [net](GuestCpu& c) {
        std::lock_guard lock(net->mutex);
        if (!net->startups)
            return fault(c, WSANOTINITIALISED);
        int rc = result(c, ::WSACleanup());
        if (!rc && !--net->startups) {
            std::lock_guard slock(net->table.mutex);
            net->table.sockets.clear();
        }
        return rc;
    });
    sock(82, 33, "socket",
         [net](GuestCpu& c, int af, int type, int proto) { return net->add(c, ::socket(af, type, proto)); });
    sock(49, 9, "closesocket", [net](GuestCpu& c, U h) {
        std::lock_guard lock(net->table.mutex);
        auto it = net->table.sockets.find(h);
        if (it == net->table.sockets.end())
            return fault(c, WSAENOTSOCK);
        int rc = result(c, ::closesocket(static_cast<SOCKET>(it->second)));
        if (!rc)
            net->table.sockets.erase(it);
        return rc;
    });
    sock(71, 22, "listen", [net](GuestCpu& c, U h, int n) { return result(c, ::listen(net->lookup(h), n)); });
    sock(81, 32, "shutdown",
         [net](GuestCpu& c, U h, int how) { return result(c, ::shutdown(net->lookup(h), how)); });
    for (bool bindOp : {true, false}) {
        sock(bindOp ? 48 : 50, bindOp ? 8 : 10, bindOp ? "bind" : "connect",
             [this, net, bindOp](GuestCpu& c, U h, U p, int n) {
                 sockaddr_storage addr{};
                 if (n < 0 || size_t(n) > sizeof addr || !mem_.ReadBytes(p, &addr, n))
                     return fault(c);
                 auto a = reinterpret_cast<sockaddr*>(&addr);
                 auto s = net->lookup(h);
                 return result(c, bindOp ? ::bind(s, a, n) : ::connect(s, a, n));
             });
    }
    auto nameOp = [&](uint16_t ord, uint16_t legacy, const char* name) {
        sock(ord, legacy, name, [this, net, ord](GuestCpu& c, U h, U p, U len) -> U {
            sockaddr_storage addr{};
            auto a = reinterpret_cast<sockaddr*>(&addr);
            int n = 0;
            if ((p || ord != 47) && (!p || !mem_.ReadBytes(len, &n, 4) || n < 0))
                return U(fault(c));
            n = std::min(n, int(sizeof addr));
            auto s = net->lookup(h);
            SOCKET accepted = INVALID_SOCKET;
            if (ord == 47) {
                accepted = ::accept(s, p ? a : nullptr, p ? &n : nullptr);
                if (accepted == INVALID_SOCKET)
                    return U(result(c, SOCKET_ERROR));
            } else if (result(c, ord == 57 ? ::getpeername(s, a, &n) : ::getsockname(s, a, &n)))
                return invalid;
            if (p && (!mem_.WriteBytes(p, &addr, n) || !mem_.WriteBytes(len, &n, 4))) {
                if (accepted != INVALID_SOCKET)
                    ::closesocket(accepted);
                return U(fault(c));
            }
            return ord == 47 ? net->add(c, accepted) : 0u;
        });
    };
    nameOp(47, 7, "accept");
    nameOp(57, 14, "getpeername");
    nameOp(62, 15, "getsockname");
    sock(70, 21, "ioctlsocket", [this, net](GuestCpu& c, U h, long cmd, U p) {
        u_long arg{};
        if (!mem_.ReadBytes(p, &arg, 4))
            return fault(c);
        int rc = result(c, ::ioctlsocket(net->lookup(h), cmd, &arg));
        return !rc && !mem_.WriteBytes(p, &arg, 4) ? fault(c) : rc;
    });
    sock(80, 31, "setsockopt", [this, net](GuestCpu& c, U h, int level, int opt, U p, int n) {
        if (n < 0 || n > 65536)
            return fault(c);
        std::vector<char> data(size_t(n) + 1);
        if (n && !mem_.ReadBytes(p, data.data(), n))
            return fault(c);
        return result(c, ::setsockopt(net->lookup(h), level, opt, p ? data.data() : nullptr, n));
    });
    sock(63, 16, "getsockopt", [this, net](GuestCpu& c, U h, int level, int opt, U p, U len) {
        int n;
        if (!mem_.ReadBytes(len, &n, 4) || n < 0)
            return fault(c);
        n = std::min(n, 65536);
        std::vector<char> data(size_t(n) + 1);
        int rc = result(c, ::getsockopt(net->lookup(h), level, opt, data.data(), &n));
        if (!rc &&
            (size_t(n) > data.size() || !mem_.WriteBytes(p, data.data(), n) || !mem_.WriteBytes(len, &n, 4)))
            return fault(c);
        return rc;
    });
    auto transfer = [this, net](GuestCpu& c, U h, U p, int n, int flags, U address, U length, bool sendOp,
                                bool datagram) {
        if (n < 0 || n > 64 * 1024 * 1024)
            return fault(c, WSAEMSGSIZE);
        std::vector<char> data(size_t(n) + 1);
        sockaddr_storage addr{};
        auto a = address ? reinterpret_cast<sockaddr*>(&addr) : nullptr;
        SOCKET s = net->lookup(h);
        if (sendOp) {
            if (n && !mem_.ReadBytes(p, data.data(), n))
                return fault(c);
            if (a && (length > sizeof addr || !mem_.ReadBytes(address, a, length)))
                return fault(c);
            return result(c, datagram ? ::sendto(s, data.data(), n, flags, a, int(length))
                                      : ::send(s, data.data(), n, flags));
        }
        int size = 0;
        if (a && (!mem_.ReadBytes(length, &size, 4) || size < 0))
            return fault(c);
        size = std::min(size, int(sizeof addr));
        int rc = result(c, datagram ? ::recvfrom(s, data.data(), n, flags, a, a ? &size : nullptr)
                                    : ::recv(s, data.data(), n, flags));
        if (rc >= 0 && ((rc && !mem_.WriteBytes(p, data.data(), rc)) ||
                        (a && (!mem_.WriteBytes(address, a, size) || !mem_.WriteBytes(length, &size, 4)))))
            return fault(c);
        return rc;
    };
    for (bool tx : {true, false}) {
        sock(tx ? 77 : 74, tx ? 28 : 25, tx ? "send" : "recv",
             [transfer, tx](GuestCpu& c, U h, U p, int n, int flags) {
                 return transfer(c, h, p, n, flags, 0, 0, tx, false);
             });
        sock(tx ? 78 : 75, tx ? 29 : 26, tx ? "sendto" : "recvfrom",
             [transfer, tx](GuestCpu& c, U h, U p, int n, int flags, U a, U len) {
                 return transfer(c, h, p, n, flags, a, len, tx, true);
             });
    }
    auto readSet = [this](U p, Set32& g) {
        return mem_.ReadBytes(p, &g.count, 4) && g.count <= 64 && p <= invalid - 4 &&
               (!g.count || mem_.ReadBytes(p + 4, g.ids, 4 * g.count));
    };
    sock(46, 6, "__WSAFDIsSet", [readSet](U h, U p) {
        Set32 g{};
        return readSet(p, g) && std::find(g.ids, g.ids + g.count, h) != g.ids + g.count;
    });
    sock(76, 27, "select", [this, net, readSet](GuestCpu& c, int nfds, U r, U w, U e, U timeout) {
        U va[] = {r, w, e};
        Set32 guest[3]{};
        fd_set host[3]{};
        SOCKET original[3][64]{};
        timeval tv{};
        if (timeout && !mem_.ReadBytes(timeout, &tv, sizeof tv))
            return fault(c);
        for (int i = 0; i < 3; ++i) {
            if (!va[i])
                continue;
            if (!readSet(va[i], guest[i]))
                return fault(c);
            for (U j = 0; j < guest[i].count; ++j) {
                SOCKET s = net->lookup(guest[i].ids[j]);
                if (s == INVALID_SOCKET)
                    return fault(c, WSAENOTSOCK);
                original[i][j] = s;
                host[i].fd_array[host[i].fd_count++] = s;
            }
        }
        int rc = result(c, ::select(nfds, r ? host : nullptr, w ? host + 1 : nullptr, e ? host + 2 : nullptr,
                                    timeout ? &tv : nullptr));
        if (rc < 0)
            return rc;
        for (int i = 0; i < 3; ++i) {
            if (!va[i])
                continue;
            auto& g = guest[i];
            U count = 0;
            for (U j = 0; j < g.count; ++j)
                if (FD_ISSET(original[i][j], &host[i]))
                    g.ids[count++] = g.ids[j];
            g.count = count;
            if (!mem_.WriteBytes(va[i], &g, 4 + 4 * count))
                return fault(c);
        }
        return rc;
    });
    sock(64, 17, "htonl", [](U v) { return ::htonl(v); });
    sock(65, 18, "htons", [](U v) { return ::htons(WORD(v)); });
    sock(72, 23, "ntohl", [](U v) { return ::ntohl(v); });
    sock(73, 24, "ntohs", [](U v) { return ::ntohs(WORD(v)); });
    sock(68, 19, "inet_addr", [this](U p) { return ::inet_addr(ascii(mem_, p).c_str()); });
    sock(69, 20, "inet_ntoa", [this, net](GuestCpu& c, U ip) {
        in_addr addr{};
        addr.s_addr = ip;
        const char* s = ::inet_ntoa(addr);
        if (!s) {
            c.SetLastError(WSAGetLastError());
            return 0u;
        }
        Record rec;
        rec.data.assign(s, s + strlen(s) + 1);
        return net->save(c, heap_, 0, rec);
    });
    sock(55, 13, "gethostname", [this](GuestCpu& c, U p, int n) {
        char name[256]{};
        if (n <= 0)
            return fault(c);
        int rc = result(c, ::gethostname(name, std::min(n, 256)));
        return !rc && !mem_.WriteBytes(p, name, strlen(name) + 1) ? fault(c) : rc;
    });
    auto host = [this, net](GuestCpu& c, hostent* h) {
        if (!h) {
            c.SetLastError(WSAGetLastError());
            return 0u;
        }
        Record r;
        r.reserve(16);
        r.string(0, h->h_name);
        r.list(4, h->h_aliases);
        r.word(8, U(WORD(h->h_addrtype)) | (U(WORD(h->h_length)) << 16));
        r.list(12, h->h_addr_list, U(h->h_length));
        return net->save(c, heap_, 1, r);
    };
    sock(54, 12, "gethostbyname", [this, host](GuestCpu& c, U p) {
        auto name = ascii(mem_, p);
        return host(c, ::gethostbyname(p ? name.c_str() : nullptr));
    });
    sock(53, 11, "gethostbyaddr", [this, host](GuestCpu& c, U p, int len, int type) {
        char addr[16]{};
        if (len <= 0 || len > 16 || !mem_.ReadBytes(p, addr, len)) {
            fault(c);
            return 0u;
        }
        return host(c, ::gethostbyaddr(addr, len, type));
    });
    auto service = [this, net](GuestCpu& c, servent* s) {
        if (!s) {
            c.SetLastError(WSAGetLastError());
            return 0u;
        }
        Record r;
        r.reserve(16);
        r.string(0, s->s_name);
        r.list(4, s->s_aliases);
        r.word(8, WORD(s->s_port));
        r.string(12, s->s_proto);
        return net->save(c, heap_, 2, r);
    };
    sock(60, 0, "getservbyname", [this, service](GuestCpu& c, U name, U proto) {
        auto n = ascii(mem_, name), p = ascii(mem_, proto);
        return service(c, ::getservbyname(n.c_str(), proto ? p.c_str() : nullptr));
    });
    sock(61, 0, "getservbyport", [this, service](GuestCpu& c, int port, U proto) {
        auto p = ascii(mem_, proto);
        return service(c, ::getservbyport(port, proto ? p.c_str() : nullptr));
    });
    auto protocol = [this, net](GuestCpu& c, protoent* p) {
        if (!p) {
            c.SetLastError(WSAGetLastError());
            return 0u;
        }
        Record r;
        r.reserve(12);
        r.string(0, p->p_name);
        r.list(4, p->p_aliases);
        r.word(8, WORD(p->p_proto));
        return net->save(c, heap_, 3, r);
    };
    sock(58, 0, "getprotobyname", [this, protocol](GuestCpu& c, U name) {
        auto n = ascii(mem_, name);
        return protocol(c, ::getprotobyname(n.c_str()));
    });
    sock(59, 0, "getprotobynumber",
         [protocol](GuestCpu& c, int n) { return protocol(c, ::getprotobynumber(n)); });
    sock(52, 0, "getaddrinfo", [this, net](GuestCpu& c, U node, U serviceName, U hints, U out) -> int {
        U base = 0;
        auto error = [&](int code) {
            c.SetLastError(U(code));
            return code;
        };
        if (!mem_.WriteBytes(out, &base, 4))
            return error(WSAEFAULT);
        addrinfo input{};
        if (hints) {
            Addr32 g{};
            if (!mem_.ReadBytes(hints, &g, sizeof g))
                return error(WSAEFAULT);
            input.ai_flags = g.flags;
            input.ai_family = g.family;
            input.ai_socktype = g.type;
            input.ai_protocol = g.protocol;
        }
        auto n = ascii(mem_, node), s = ascii(mem_, serviceName);
        addrinfo* head = nullptr;
        int rc = ::getaddrinfo(node ? n.c_str() : nullptr, serviceName ? s.c_str() : nullptr,
                               hints ? &input : nullptr, &head);
        if (rc)
            return error(rc);
        std::unique_ptr<addrinfo, decltype(&::freeaddrinfo)> owner(head, ::freeaddrinfo);
        Record rec;
        U prev = 0;
        for (auto a = head; a; a = a->ai_next) {
            U pos = rec.reserve(sizeof(Addr32));
            if (pos)
                rec.link(prev + offsetof(Addr32, next), pos);
            Addr32 item{a->ai_flags, a->ai_family, a->ai_socktype, a->ai_protocol, U(a->ai_addrlen), 0, 0, 0};
            memcpy(rec.data.data() + pos, &item, sizeof item);
            rec.string(pos + offsetof(Addr32, name), a->ai_canonname);
            rec.bytes(pos + offsetof(Addr32, address), a->ai_addr, item.length);
            prev = pos;
        }
        base = heap_.Alloc(U(rec.data.size()));
        if (!base)
            return error(WSAENOBUFS);
        std::lock_guard lock(net->mutex);
        if (!rec.write(mem_, base) || !mem_.WriteBytes(out, &base, 4)) {
            heap_.Free(base);
            return error(WSAEFAULT);
        }
        net->addresses.insert(base);
        return 0;
    });
    sock(51, 0, "freeaddrinfo", [this, net](U p) {
        std::lock_guard lock(net->mutex);
        if (net->addresses.erase(p))
            heap_.Free(p);
    });

    auto reg = [this](uint16_t ord, const char* name, auto fn) {
        loader_.RegisterFunction(ord, name, BindApi(fn));
    };
    for (bool wide : {false, true}) {
        reg(wide ? 1145 : 1113, wide ? "_wfopen" : "fopen", [this, wide](U name, U mode) {
            auto m = wide ? ReadWide(mem_, mode) : widen(ascii(mem_, mode));
            if (!IsValidCrtOpenMode(m))
                return 0u;
            std::wstring raw = wide ? ReadWide(mem_, name) : widen(ascii(mem_, name));
            if (raw.empty())
                return 0u;
            auto vr = Vfs().ResolveOpen(raw, WceVfsX64::ModeToOpenOptions(m));
            if (vr.win32Error != ERROR_SUCCESS || vr.hostPath.empty())
                return 0u;
            if (vr.needMaterializeParents && !WceVfsX64::MaterializeParents(vr.hostPath))
                return 0u;
            FILE* f = nullptr;
            if (_wfopen_s(&f, vr.hostPath.c_str(), m.c_str()) != 0 || !f)
                return 0u;
            return CrtFiles().Insert(f);
        });
    }
    reg(1118, "fclose", [this](U id) {
        bool was_std = false;
        auto [slot, os_id] = CrtFiles().DetachForClose(id, was_std);
        if (!slot)
            return EOF;
        if (was_std) {
            std::lock_guard io_lock(slot->io_mutex);
            return slot->file ? fflush(slot->file) : EOF;
        }
        ReleaseHandle(os_id);
        FILE* f = nullptr;
        {
            std::lock_guard io_lock(slot->io_mutex);
            f = std::exchange(slot->file, nullptr);
        }
        return f ? fclose(f) : EOF;
    });
    for (bool write : {false, true}) {
        reg(write ? 1121 : 1120, write ? "fwrite" : "fread",
            [this, write](U p, U size, U count, U id) {
                if (!size || count > invalid / size || size * count > invalid - p)
                    return 0u;
                auto slot = CrtFiles().Lookup(id);
                if (!slot)
                    return 0u;
                std::lock_guard io_lock(slot->io_mutex);
                FILE* f = slot->file;
                if (!f)
                    return 0u;
                char buf[16384];
                U done = 0, total = size * count;
                while (done < total) {
                    U n = std::min<U>(sizeof buf, total - done);
                    if (write && !mem_.ReadBytes(p + done, buf, n))
                        break;
                    U actual = U(write ? _fwrite_nolock(buf, 1, n, f) : _fread_nolock(buf, 1, n, f));
                    if (!write && actual && !mem_.WriteBytes(p + done, buf, actual))
                        break;
                    done += actual;
                    if (actual < n)
                        break;
                }
                return done / size;
            });
    }
    reg(1122, "fflush", [this](U id) {
        auto& files = CrtFiles();
        if (id) {
            auto slot = files.Lookup(id);
            if (!slot) return EOF;
            std::lock_guard io_lock(slot->io_mutex);
            return slot->file ? fflush(slot->file) : EOF;
        }
        files.FlushAll();
        return 0;
    });
    reg(1125, "feof", [this](U id) {
        auto slot = CrtFiles().Lookup(id);
        if (!slot) return 0;
        std::lock_guard io_lock(slot->io_mutex);
        return slot->file ? feof(slot->file) : 0;
    });
    reg(1126, "ferror", [this](U id) {
        auto slot = CrtFiles().Lookup(id);
        if (!slot) return 1;
        std::lock_guard io_lock(slot->io_mutex);
        return slot->file ? ferror(slot->file) : 1;
    });
    reg(1130, "fseek", [this](U id, long offset, int whence) {
        auto slot = CrtFiles().Lookup(id);
        if (!slot || whence < 0 || whence > 2) return -1;
        std::lock_guard io_lock(slot->io_mutex);
        return slot->file ? fseek(slot->file, offset, whence) : -1;
    });
    reg(1131, "ftell", [this](U id) {
        auto slot = CrtFiles().Lookup(id);
        if (!slot) return -1L;
        std::lock_guard io_lock(slot->io_mutex);
        return slot->file ? ftell(slot->file) : -1L;
    });
    reg(1140, "fgetwc", [this](U id) -> U {
        auto slot = CrtFiles().Lookup(id);
        if (!slot) return U(WEOF);
        std::lock_guard io_lock(slot->io_mutex);
        return slot->file ? U(_fgetwc_nolock(slot->file)) : U(WEOF);
    });
    reg(1109, "fgets", [this](U p, int n, U id) {
        auto slot = CrtFiles().Lookup(id);
        if (!slot || !p || n <= 0 || U(n - 1) > invalid - p)
            return 0u;
        std::lock_guard io_lock(slot->io_mutex);
        FILE* f = slot->file;
        if (!f)
            return 0u;
        char buf[4096];
        U done = 0, used = 0;
        // Count bytes explicitly so embedded NULs do not truncate binary input.
        while (done + used < U(n - 1)) {
            int ch = _fgetc_nolock(f);
            if (ch == EOF) {
                if ((!done && !used) || ferror(f))
                    return 0u;
                break;
            }
            buf[used++] = char(ch);
            if (used == sizeof buf) {
                if (!mem_.WriteBytes(p + done, buf, used))
                    return 0u;
                done += used;
                used = 0;
            }
            if (ch == '\n')
                break;
        }
        buf[used] = 0;
        return mem_.WriteBytes(p + done, buf, used + 1) ? p : 0u;
    });
    reg(1111, "fputs", [this](U p, U id) {
        auto slot = CrtFiles().Lookup(id);
        if (!slot || !p)
            return EOF;
        std::lock_guard io_lock(slot->io_mutex);
        FILE* f = slot->file;
        if (!f)
            return EOF;
        char buf[4096];
        while (p) {
            U n = std::min<U>(sizeof buf, 4096 - (p & 4095));
            if (!mem_.ReadBytes(p, buf, n))
                return EOF;
            auto end = std::find(buf, buf + n, '\0');
            if (end != buf + n)
                return fputs(buf, f);
            if (fwrite(buf, 1, n, f) != n)
                return EOF;
            p += n;
        }
        return EOF;
    });
    reg(909, "CreateDCW", [this](GuestCpu& c, U driver, U device, U output, U init) {
        auto d = ReadWide(mem_, driver);
        HDC dc;
        if (!driver || !_wcsicmp(d.c_str(), L"DISPLAY"))
            dc = ::CreateDCW(L"DISPLAY", nullptr, nullptr, nullptr);
        else {
            auto dev = ReadWide(mem_, device), out = ReadWide(mem_, output);
            DEVMODEW mode{};
            if (init) {
                if (!mem_.ReadBytes(init, &mode, offsetof(DEVMODEW, dmFields)) ||
                    mode.dmSize < offsetof(DEVMODEW, dmFields) || mode.dmSize > sizeof mode ||
                    mode.dmDriverExtra || !mem_.ReadBytes(init, &mode, mode.dmSize)) {
                    c.SetLastError(ERROR_INVALID_PARAMETER);
                    return 0u;
                }
            }
            dc = ::CreateDCW(d.c_str(), device ? dev.c_str() : nullptr, output ? out.c_str() : nullptr,
                             init ? &mode : nullptr);
        }
        if (!dc)
            c.SetLastError(GetLastError());
        return ToGuestHandle(dc);
    });
    reg(1495, "SendMessageTimeout", [this](GuestCpu& c, U hwnd, U msg, U w, U l, U flags, U timeout, U out) {
        switch (msg) {
        case WM_NULL:
        case WM_CLOSE:
        case WM_GETTEXTLENGTH:
        case WM_ENABLE:
        case WM_SHOWWINDOW:
        case WM_COMMAND:
        case WM_SYSCOMMAND:
        case WM_ACTIVATE:
        case WM_SIZE:
        case WM_MOVE:
        case WM_SETREDRAW:
        case WM_PAINT:
        case WM_QUERYENDSESSION:
        case WM_ENDSESSION:
        case WM_KEYDOWN:
        case WM_KEYUP:
        case WM_CHAR:
        case WM_GETFONT:
        case WM_SETFONT:
        case WM_GETICON:
        case WM_SETICON:
        case WM_TIMECHANGE:
        case WM_CANCELMODE:
            break;
        default:
            if (msg < 0xC000u || msg > 0xFFFFu)
                return fail(c, ERROR_NOT_SUPPORTED);
            break;
        }
        DWORD_PTR value = 0;
        LRESULT rc = 0;
        WithGuiContext(*gui_, c, [&](GuestCpu&) {
            rc = ::SendMessageTimeoutW(Win(hwnd), msg, w, LPARAM(int32_t(l)), flags, timeout, &value);
        });
        if (!rc)
            return fail(c, GetLastError());
        U low = U(value);
        return !out || mem_.WriteBytes(out, &low, 4) || fail(c, ERROR_NOACCESS);
    });
    reg(200, "GetLocaleInfoW", [this](GuestCpu& c, U locale, U type, U p, int n) {
        if (n < 0 || n > 1048576 || (n && !p)) {
            c.SetLastError(ERROR_INVALID_PARAMETER);
            return 0;
        }
        std::vector<wchar_t> buf(static_cast<size_t>(n));
        int rc = ::GetLocaleInfoW(locale, type, n ? buf.data() : nullptr, n);
        if (!rc)
            c.SetLastError(GetLastError());
        else if (n && !mem_.WriteBytes(p, buf.data(), size_t(rc) * 2)) {
            c.SetLastError(ERROR_NOACCESS);
            return 0;
        }
        return rc;
    });
    reg(188, "GetCPInfo", [this](GuestCpu& c, U cp, U p) {
        static_assert(sizeof(CPINFO) == 20);
        CPINFO info{};
        if (!::GetCPInfo(cp, &info))
            return fail(c, GetLastError());
        return mem_.WriteBytes(p, &info, sizeof info) || fail(c, ERROR_NOACCESS);
    });
    reg(1771, "GetKeyboardType", [](int type) { return ::GetKeyboardType(type); });
    reg(1229, "GetKeyboardLayout", [](U) { return U(uintptr_t(::GetKeyboardLayout(0))); });
    reg(1160, "GetKeyboardLayoutNameW", [this](GuestCpu& c, U p) {
        wchar_t name[KL_NAMELENGTH]{};
        if (!::GetKeyboardLayoutNameW(name))
            return fail(c, GetLastError());
        return mem_.WriteBytes(p, name, sizeof name) || fail(c, ERROR_NOACCESS);
    });
    reg(323, "GetStoreInformation", [this](GuestCpu& c, U p) {
        ULARGE_INTEGER available{}, total{};
        if (!GetDiskFreeSpaceExW(directory_.empty() ? nullptr : directory_.c_str(), &available, &total,
                                 nullptr))
            return fail(c, GetLastError());
        U store[] = {U(std::min<ULONGLONG>(total.QuadPart, invalid)),
                     U(std::min<ULONGLONG>(available.QuadPart, invalid))};
        return mem_.WriteBytes(p, store, sizeof store) || fail(c, ERROR_NOACCESS);
    });
    reg(1581, "GetSystemPowerState", [this](U p, U n, U flags) -> U {
        U on = 0x10000;
        if (p && n < 3)
            return ERROR_INSUFFICIENT_BUFFER;
        if ((p && !mem_.WriteBytes(p, L"on", 6)) || (flags && !mem_.WriteBytes(flags, &on, 4)))
            return ERROR_NOACCESS;
        return ERROR_SUCCESS;
    });
    auto power = [this](GuestCpu& c, U p, U len) -> U {
        struct Power {
            SYSTEM_POWER_STATUS main;
            BYTE reserved, backupFlag, backupPercent, pad;
            U backupLife, backupFull;
            U voltage, current, average, interval, consumed, temperature, backupVoltage;
            BYTE chemistry, padding[3];
        } status{};
        static_assert(offsetof(Power, voltage) == 24 && sizeof(Power) == 56);
        if (!GetSystemPowerStatus(&status.main)) {
            c.SetLastError(GetLastError());
            return 0;
        }
        status.main.SystemStatusFlag = 0;
        status.backupFlag = 1;
        status.backupPercent = 100;
        status.backupLife = status.backupFull = invalid;
        U n = std::min<U>(sizeof status, len);
        if (n && !mem_.WriteBytes(p, &status, n)) {
            c.SetLastError(ERROR_NOACCESS);
            return 0;
        }
        return n;
    };
    reg(715, "GetSystemPowerStatusEx", [power](GuestCpu& c, U p, U) { return power(c, p, 24) == 24; });
    reg(1358, "GetSystemPowerStatusEx2", [power](GuestCpu& c, U p, U len, U) { return power(c, p, len); });
    reg(557, "KernelIoControl", [this](GuestCpu& c, U code, U, U, U out, U capacity, U returned) {
        U n = 0;
        if (returned && !mem_.WriteBytes(returned, &n, 4))
            return fail(c, ERROR_NOACCESS);
        auto emit = [&](const void* data, U bytes) {
            if (!out || capacity < bytes)
                return fail(c, ERROR_INSUFFICIENT_BUFFER);
            if (!mem_.WriteBytes(out, data, bytes) || (returned && !mem_.WriteBytes(returned, &bytes, 4)))
                return fail(c, ERROR_NOACCESS);
            return true;
        };
        if (code == 0x01010054) {
            struct DeviceId {
                U size, presetOffset, presetBytes, platformOffset, platformBytes;
                char preset[8], platform[8];
            };
            static_assert(sizeof(DeviceId) == 36);
            DeviceId id{sizeof(DeviceId), 20, 8, 28, 8, {}, {}};
            if (capacity >= 20 && capacity < sizeof id) {
                if (!emit(&id.size, 4))
                    return false;
                return fail(c, ERROR_INSUFFICIENT_BUFFER);
            }
            memcpy(id.preset, "WCECL001", 8);
            memcpy(id.platform, "WCECLX64", 8);
            return emit(&id, sizeof id);
        }
        if (code == 0x01010064) {
            struct Processor {
                WORD version;
                wchar_t core[40];
                WORD coreRevision;
                wchar_t name[40];
                WORD revision;
                wchar_t catalog[100], vendor[100];
                U instructions, hz;
            } info{};
            static_assert(sizeof(Processor) == 576);
            info.version = 1;
            wcscpy_s(info.core, L"ARM");
            wcscpy_s(info.name, L"ARMv7-ARMNT");
            wcscpy_s(info.vendor, L"WCECL");
            info.instructions = 0x00020004;
            info.hz = 1000000000;
            return emit(&info, sizeof info);
        }
        return fail(c, ERROR_NOT_SUPPORTED);
    });
}
} // namespace wcecl
