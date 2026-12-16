#include "wce_seh_dispatch.h"
#include "wce_vfs_x64.h"
#include "hle_crt_files.h"
#include "hle_handle.h"
#include "hle_gui_state.h"
#include <fcntl.h>
#include <io.h>
#include <algorithm>
#include <array>
#include <cmath>
#include <condition_variable>
#include <deque>
#include <cwctype>
#include <bcrypt.h>
#include <winver.h>
#define SECURITY_WIN32
#include <security.h>
#include <secext.h>
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "version.lib")
#pragma comment(lib, "secur32.lib")

namespace wcecl {
namespace {
using U = uint32_t;
using Cpu = GuestCpu;
using Bytes = std::vector<BYTE>;
constexpr U limit = 64u << 20;
U fail(Cpu &c, U error, U value = 0) {
    c.SetLastError(error);
    return value;
}
U result(Cpu &c, BOOL ok) { return ok ? 1 : fail(c, GetLastError()); }
template <class T> bool put(Cpu &c, U p, const T &v) {
    if (p && c.Memory().WriteBytes(p, &v, sizeof v))
        return true;
    c.SetLastError(ERROR_NOACCESS);
    return false;
}
template <class T> bool get(Cpu &c, U p, T &v) {
    if (p && c.Memory().ReadBytes(p, &v, sizeof v))
        return true;
    c.SetLastError(ERROR_NOACCESS);
    return false;
}
bool accessible(GuestMemory &m, U p, U n, U rights) {
    const uint64_t end = uint64_t(p) + n;
    if (end > 1ull << 32)
        return false;
    for (uint64_t pos = p; pos < end;) {
        auto r = m.Query(U(pos));
        if (!r.committed || (r.prot & rights) != rights)
            return false;
        auto next = uint64_t(r.base) + r.size;
        if (next <= pos)
            return false;
        pos = next;
    }
    return true;
}
bool copyGuest(Cpu &c, U dst, U src, U n) {
    auto &m = c.Memory();
    if (!accessible(m, src, n, kRead) || !accessible(m, dst, n, kWrite)) {
        c.SetLastError(ERROR_NOACCESS);
        return false;
    }
    std::array<BYTE, 16384> buf;
    for (U done = 0; done < n;) {
        U len = std::min<U>(n - done, U(buf.size()));
        U off = dst > src ? n - done - len : done;
        if (!m.ReadBytes(src + off, buf.data(), len) || !m.WriteBytes(dst + off, buf.data(), len)) {
            c.SetLastError(ERROR_NOACCESS);
            return false;
        }
        done += len;
    }
    return true;
}
struct Options {
    U size, flags, count, bytes, read;
};
struct Info {
    U size, flags, count, bytes, current, peak;
    WORD readers, writers;
};
static_assert(sizeof(Info) == 28);
struct Message {
    Bytes data;
    U flags;
};
std::wstring canonical(std::wstring s) {
    std::replace(s.begin(), s.end(), L'/', L'\\');
    size_t lead = 0;
    while (lead < s.size() && lead < 2 && s[lead] == L'\\')
        ++lead;
    std::vector<std::wstring> parts;
    for (size_t i = lead; i < s.size();) {
        auto next = s.find(L'\\', i);
        auto part = s.substr(i, next - i);
        if (part == L"..") {
            if (!parts.empty() && parts.back() != L"..")
                parts.pop_back();
            else if (!lead)
                parts.push_back(part);
        } else if (!part.empty() && part != L".")
            parts.push_back(part);
        if (next == s.npos)
            break;
        i = next + 1;
    }
    auto out = s.substr(0, lead);
    for (auto &part : parts) {
        if (out.size() > lead)
            out += L'\\';
        out += part;
    }
    return out;
}
uint64_t seed() {
    uint64_t v{};
    if (BCryptGenRandom(nullptr, reinterpret_cast<PUCHAR>(&v), sizeof v, BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0)
        v = GetTickCount64() ^ GetCurrentThreadId();
    return v;
}
} // namespace

// Keep this definition identical to hle_fs_reg.cpp until MappingObj has a shared header.
struct MinimalHle::MappingObj {
    Ref file;
    U size{}, base{}, refs{};
    bool writable{}, dirty{};
    std::vector<BYTE> saved;

    bool Transfer(GuestMemory &mem, bool write) {
        if (!file) {
            if (write)
                saved.resize(size);
            if (saved.empty())
                return true;
            return write ? mem.ReadBytes(base, saved.data(), size) : mem.WriteBytes(base, saved.data(), size);
        }
        auto h = file->value;
        LARGE_INTEGER zero{}, old{};
        if (!SetFilePointerEx(h, zero, &old, FILE_CURRENT) || !SetFilePointerEx(h, zero, nullptr, FILE_BEGIN))
            return false;
        std::array<BYTE, 65536> buf;
        bool ok = true;
        for (U off = 0; off < size;) {
            DWORD n = std::min<U>(size - off, U(buf.size())), done{};
            if (write)
                ok = mem.ReadBytes(base + off, buf.data(), n) &&
                     WriteFile(h, buf.data(), n, &done, nullptr) && done == n;
            else
                ok = ReadFile(h, buf.data(), n, &done, nullptr) &&
                     (!done || mem.WriteBytes(base + off, buf.data(), done));
            if (!ok || done < n)
                break;
            off += done;
        }
        SetFilePointerEx(h, old, nullptr, FILE_BEGIN);
        return ok && (!write || FlushFileBuffers(h));
    }
};

void MinimalHle::RegisterCoreDllKern() {
    auto reg = [this](uint16_t ord, const char *name, auto fn) {
        loader_.RegisterFunction(ord, name, BindApi(fn));
    };
    // Publish aliases directly to the target stub VA so caller register and
    // 4-byte-aligned stack arguments pass through unchanged without JIT re-entry.
    auto alias = [this](uint16_t ord, const char *name, U target) {
        if (auto va = loader_.GetProcAddress(GuestLoader::kCore, target))
            loader_.RegisterAlias(ord, name, va);
    };
    alias(17, "GetVersionEx", 717);
    alias(531, "FindResource", 532);
    alias(552, "CreateFileForMapping", 168);
    alias(1167, "CreateFileForMappingW", 168);
    alias(1761, "Int_CreateEventW", 495);
    alias(1762, "Int_CloseHandle", 553);
    alias(0, "LocalAllocTrace", 33);
    alias(37, "RemoteLocalAlloc", 33);
    alias(38, "RemoteLocalReAlloc", 34);
    alias(39, "RemoteLocalSize", 35);
    alias(40, "RemoteLocalFree", 36);
    alias(41, "LocalAllocInProcess", 33);
    alias(42, "LocalFreeInProcess", 36);
    alias(43, "LocalSizeInProcess", 35);
    alias(1604, "RemoteHeapAlloc", 46);
    alias(1605, "RemoteHeapReAlloc", 47);
    alias(1606, "RemoteHeapFree", 49);
    alias(1607, "RemoteHeapSize", 48);
    alias(1836, "CeHeapCreate", 44);
    alias(1997, "Int_HeapCreate", 44);
    alias(1998, "Int_HeapDestroy", 45);
    alias(1999, "HeapAllocTrace", 46);
    alias(2500, "Int_HeapAlloc", 46);
    alias(2501, "Int_HeapReAlloc", 47);
    alias(2502, "Int_HeapSize", 48);
    alias(2503, "Int_HeapFree", 49);
    auto validHeap = [this](Cpu &c, U h) {
        // HeapSize owns the heap ID validation in RegisterSystem.
        auto last = c.LastError();
        c.SetLastError(0);
        c.CallGuest(loader_.GetProcAddress(GuestLoader::kCore, 48), {h, 0, 0});
        if (c.LastError() == ERROR_INVALID_HANDLE)
            return false;
        c.SetLastError(last);
        return true;
    };
    reg(51, "HeapValidate",
        [this, validHeap](Cpu &c, U h, U, U p) { return validHeap(c, h) && (!p || heap_.Contains(p)); });
    // GuestHeap coalesces blocks on Free. There is no deferred compaction.
    reg(54, "CompactAllHeaps", [] {});
    reg(1884, "HeapCompact", [validHeap](Cpu &c, U h) {
        if (validHeap(c, h))
            c.SetLastError(ERROR_SUCCESS);
        return 0u;
    });
    reg(1049, "_msize", [this](U p) { return heap_.Size(p); });
    reg(1882, "CredFree", [this](U p) { return heap_.Free(p); });

    // The handle table owns each endpoint. Weak references allow CloseHandle
    // and DuplicateHandle to share exactly the same lifetime as CloseMsgQueue.
    struct Endpoint;
    struct Queue {
        Options options{};
        std::deque<Message> items;
        U peak{};
        std::vector<std::weak_ptr<Endpoint>> events;
        bool ready(bool read) const {
            return read ? !items.empty() : !options.count || items.size() < options.count;
        }
    };
    struct Endpoint : Handle {
        std::shared_ptr<Queue> q;
        bool read;
        Endpoint(HANDLE e, std::shared_ptr<Queue> queue, bool reader)
            : Handle(e, Event), q(std::move(queue)), read(reader) {}
    };
    struct Queues {
        std::mutex lock;
        std::condition_variable changed;
        std::map<std::wstring, std::weak_ptr<Queue>> names;
        std::map<Handle *, std::weak_ptr<Endpoint>> ends;
    };
    auto qs = std::make_shared<Queues>();
    auto endpoint = [qs](const Ref &h) {
        auto it = qs->ends.find(h.get());
        return it == qs->ends.end() ? std::shared_ptr<Endpoint>{} : it->second.lock();
    };
    auto update = [](Queue &q) {
        Info info{
            sizeof(Info), q.options.flags, q.options.count, q.options.bytes, U(q.items.size()), q.peak, 0, 0};
        std::erase_if(q.events, [&](const auto &item) {
            auto e = item.lock();
            if (!e)
                return true;
            if (e->read)
                ++info.readers;
            else
                ++info.writers;
            if (q.ready(e->read))
                SetEvent(e->value);
            else
                ResetEvent(e->value);
            return false;
        });
        return info;
    };
    auto open = [this, qs, endpoint, update](Cpu &c, U name, U source, U opts, bool existing) {
        Options o{};
        if (!get(c, opts, o) || o.size < sizeof o || (!existing && !o.bytes))
            return fail(c, ERROR_INVALID_PARAMETER);
        auto key = name ? ReadWide(mem_, name) : L"";
        auto h = existing ? Lookup(source) : Ref{};
        std::lock_guard lock(qs->lock);
        std::shared_ptr<Queue> q;
        if (existing) {
            auto e = endpoint(h);
            if (!e)
                return fail(c, ERROR_INVALID_HANDLE);
            q = e->q;
        } else if (!key.empty()) {
            std::erase_if(qs->names, [](const auto &item) { return item.second.expired(); });
            q = qs->names[key].lock();
        }
        c.SetLastError(q && !existing ? ERROR_ALREADY_EXISTS : 0);
        if (!q) {
            q = std::make_shared<Queue>();
            q->options = o;
            if (!key.empty())
                qs->names[key] = q;
        }
        auto info = update(*q);
        if ((o.read ? info.readers : info.writers) == 0xffff)
            return fail(c, ERROR_TOO_MANY_OPEN_FILES);
        auto event = CreateEventW(nullptr, TRUE, q->ready(o.read != 0), nullptr);
        if (!event)
            return fail(c, GetLastError());
        auto e = std::make_shared<Endpoint>(event, q, o.read != 0);
        q->events.emplace_back(e);
        std::erase_if(qs->ends, [](const auto &pair) { return pair.second.expired(); });
        qs->ends[e.get()] = e;
        return Insert(e);
    };
    reg(1529, "CreateMsgQueue", [open](Cpu &c, U name, U opts) { return open(c, name, 0, opts, false); });
    reg(1536, "OpenMsgQueue", [open](Cpu &c, U, U h, U opts) { return open(c, 0, h, opts, true); });
    reg(1533, "CloseMsgQueue", [this, qs, endpoint](Cpu &c, U id) {
        std::lock_guard lock(qs->lock);
        std::lock_guard handles(mutex_);
        auto it = handles_.find(id);
        if (it == handles_.end() || !endpoint(it->second))
            return fail(c, ERROR_INVALID_HANDLE);
        handles_.erase(it);
        qs->changed.notify_all();
        return 1u;
    });
    reg(1532, "GetMsgQueueInfo", [this, qs, endpoint, update](Cpu &c, U id, U dst) -> U {
        std::lock_guard lock(qs->lock);
        auto e = endpoint(Lookup(id));
        U size{};
        if (!e)
            return fail(c, ERROR_INVALID_HANDLE);
        if (!get(c, dst, size) || size < sizeof(Info))
            return fail(c, ERROR_INVALID_PARAMETER);
        return put(c, dst, update(*e->q));
    });
    auto transfer = [this, qs, endpoint, update](Cpu &c, bool read, U id, U p, U n, U count, U timeout,
                                                 U flags) -> U {
        std::unique_lock lock(qs->lock);
        auto e = endpoint(Lookup(id));
        if (!e)
            return fail(c, ERROR_INVALID_HANDLE);
        if (read != e->read)
            return fail(c, ERROR_ACCESS_DENIED);
        auto &q = *e->q;
        if ((read && (!count || !flags)) || (!read && (n > q.options.bytes || n > limit)) || (n && !p))
            return fail(c, ERROR_INVALID_PARAMETER);
        auto start = GetTickCount64();
        while (!q.ready(read)) {
            auto elapsed = GetTickCount64() - start;
            if (timeout != INFINITE && elapsed >= timeout)
                return fail(c, ERROR_TIMEOUT);
            auto ms = timeout == INFINITE ? 50u : std::min(50u, timeout - U(elapsed));
            qs->changed.wait_for(lock, std::chrono::milliseconds(ms));
            if (Lookup(id) != e || WaitForSingleObject(stop_->value, 0) == WAIT_OBJECT_0)
                return fail(c, ERROR_INVALID_HANDLE);
        }
        if (read) {
            auto &msg = q.items.front();
            if (!put(c, count, U(msg.data.size())) || !put(c, flags, msg.flags))
                return 0;
            if (n < msg.data.size())
                return fail(c, ERROR_INSUFFICIENT_BUFFER);
            if (!msg.data.empty() && !mem_.WriteBytes(p, msg.data.data(), msg.data.size()))
                return fail(c, ERROR_NOACCESS);
            q.items.pop_front();
        } else {
            Message msg{Bytes(static_cast<size_t>(n)), flags};
            if (n && !mem_.ReadBytes(p, msg.data.data(), n))
                return fail(c, ERROR_NOACCESS);
            q.items.push_back(std::move(msg));
            q.peak = std::max(q.peak, U(q.items.size()));
        }
        update(q);
        qs->changed.notify_all();
        return 1;
    };
    reg(1530, "ReadMsgQueue", [transfer](Cpu &c, U h, U p, U n, U count, U timeout, U flags) {
        return transfer(c, true, h, p, n, count, timeout, flags);
    });
    reg(1531, "WriteMsgQueue", [transfer](Cpu &c, U h, U p, U n, U timeout, U flags) {
        return transfer(c, false, h, p, n, 0, timeout, flags);
    });
    reg(1534, "SleepTillTick", [] { Sleep(1); });

    auto file = [this](Cpu &c, U id) {
        auto h = Lookup(id);
        if (!h || h->kind != Handle::File) {
            c.SetLastError(ERROR_INVALID_HANDLE);
            return Ref{};
        }
        return h;
    };
    reg(174, "GetFileInformationByHandle", [file](Cpu &c, U id, U p) {
        auto h = file(c, id);
        struct CeFileInfo {
            BY_HANDLE_FILE_INFORMATION file;
            DWORD oid;
        } info{};
        static_assert(sizeof(CeFileInfo) == 56);
        return h && result(c, GetFileInformationByHandle(h->value, &info.file)) && put(c, p, info);
    });
    reg(176, "GetFileTime", [file](Cpu &c, U id, U a, U b, U d) {
        auto h = file(c, id);
        FILETIME x{}, y{}, z{};
        return h && result(c, GetFileTime(h->value, &x, &y, &z)) && (!a || put(c, a, x)) &&
               (!b || put(c, b, y)) && (!d || put(c, d, z));
    });
    reg(177, "SetFileTime", [file](Cpu &c, U id, U a, U b, U d) {
        auto h = file(c, id);
        FILETIME x{}, y{}, z{};
        return h && (!a || get(c, a, x)) && (!b || get(c, b, y)) && (!d || get(c, d, z)) &&
               result(c, SetFileTime(h->value, a ? &x : nullptr, b ? &y : nullptr, d ? &z : nullptr));
    });
    reg(179, "DeviceIoControl", [file](Cpu &c, U id, U code, U in, U inSize, U out, U outSize, U count) {
        if (count && !put(c, count, 0u))
            return 0u;
        auto h = file(c, id);
        if (!h)
            return 0u;
        // Translate CE console requests explicitly. Never forward guest callbacks,
        // embedded pointers or unknown control numbers to a desktop driver.
        constexpr U console = 0x01020000;
        DWORD value{};
        switch (code) {
        case console + 4:
            if (inSize < 4 || !get(c, in, value))
                return fail(c, ERROR_INVALID_PARAMETER);
            return result(c, SetConsoleMode(h->value, value));
        case console + 8:
            if (!GetConsoleMode(h->value, &value))
                return fail(c, GetLastError());
            break;
        case console + 24:
            return result(c, FlushConsoleInputBuffer(h->value));
        case console + 28:
        case console + 36: {
            CONSOLE_SCREEN_BUFFER_INFO info{};
            if (!GetConsoleScreenBufferInfo(h->value, &info))
                return fail(c, GetLastError());
            value = DWORD(code == console + 28 ? info.dwSize.Y : info.dwSize.X);
            break;
        }
        default:
            return fail(c, ERROR_NOT_SUPPORTED);
        }
        if (outSize < 4)
            return fail(c, ERROR_INSUFFICIENT_BUFFER);
        return U(put(c, out, value) && (!count || put(c, count, 4u)));
    });
    reg(183, "DeleteAndRenameFile", [this](Cpu &c, U dst, U src) {
        auto s = Vfs().Resolve(ReadWide(mem_, src), VfsIntent::Delete);
        if (s.win32Error != ERROR_SUCCESS)
            return fail(c, s.win32Error);
        if (s.mountKind == VfsMountKind::Overlay && s.existsInUpper && s.upperIsDir && !s.lowerHostPath.empty())
            return fail(c, ERROR_ACCESS_DENIED);
        auto d = Vfs().Resolve(ReadWide(mem_, dst), VfsIntent::Create);
        if (d.win32Error != ERROR_SUCCESS)
            return fail(c, d.win32Error);
        if (d.isMountPoint || (d.existsInLower && d.lowerIsDir && !d.existsInUpper))
            return fail(c, ERROR_ACCESS_DENIED);
        if (d.needMaterializeParents && !WceVfsX64::MaterializeParents(d.hostPath))
            return fail(c, GetLastError());
        return result(c, MoveFileExW(s.hostPath.c_str(), d.hostPath.c_str(), MOVEFILE_REPLACE_EXISTING));
    });
    reg(1958, "CopyFileExW", [this](Cpu &c, U src, U dst, U callback, U, U cancel, U flags) {
        BOOL stop{};
        if (callback)
            return fail(c, ERROR_NOT_SUPPORTED);
        if (cancel && !get(c, cancel, stop))
            return 0u;
        auto s = Vfs().Resolve(ReadWide(mem_, src), VfsIntent::Read);
        if (s.win32Error != ERROR_SUCCESS)
            return fail(c, s.win32Error);
        auto d = Vfs().Resolve(ReadWide(mem_, dst), VfsIntent::Create);
        if (d.win32Error != ERROR_SUCCESS)
            return fail(c, d.win32Error);
        if (d.isMountPoint || (d.existsInLower && d.lowerIsDir && !d.existsInUpper))
            return fail(c, ERROR_ACCESS_DENIED);
        if ((flags & COPY_FILE_FAIL_IF_EXISTS) && (d.existsInUpper || d.existsInLower))
            return fail(c, ERROR_FILE_EXISTS);
        if (d.needMaterializeParents && !WceVfsX64::MaterializeParents(d.hostPath))
            return fail(c, GetLastError());
        return result(
            c, CopyFileExW(s.hostPath.c_str(), d.hostPath.c_str(), nullptr, nullptr, &stop, flags));
    });
    reg(1235, "FindFirstFileExW", [this](Cpu &c, U path, U level, U dst, U search) -> U {
        if (!dst)
            return fail(c, ERROR_INVALID_PARAMETER, UINT32_MAX);
        CeFindData32 out{};
        DWORD err = ERROR_SUCCESS;
        U id = Vfs().FindFirstFileEx(ReadWide(mem_, path), level, out, search, err);
        if (id == UINT32_MAX)
            return fail(c, err, UINT32_MAX);
        if (!mem_.WriteBytes(dst, &out, sizeof out)) {
            DWORD closeErr{};
            Vfs().FindClose(id, closeErr);
            return fail(c, ERROR_NOACCESS, UINT32_MAX);
        }
        c.SetLastError(0);
        return id;
    });
    auto flush = [this](Cpu &c, U p, U n) {
        std::lock_guard lock(map_mutex_);
        for (auto &entry : views_) {
            auto &obj = *entry.second.first;
            if (p < entry.first || p - obj.base >= obj.size || n > obj.size - (p - obj.base))
                continue;
            if (!obj.dirty || !obj.file)
                return 1u;
            // Transfer uses the same backing file and file-position preservation as UnmapViewOfFile.
            return obj.Transfer(mem_, true) ? 1u : fail(c, ERROR_WRITE_FAULT);
        }
        return fail(c, ERROR_INVALID_ADDRESS);
    };
    reg(551, "FlushViewOfFile", flush);
    reg(1215, "FlushViewOfFileMaybe", flush);
    struct Overlap32 {
        U status, done, lo, hi, event;
    };
    auto io = [this, file](Cpu &c, bool read, bool scatter, U id, U p, U n, U count, U ov, U lo, U hi) -> U {
        auto h = file(c, id);
        if (!h)
            return 0;
        Overlap32 state{};
        if (ov && !get(c, ov, state))
            return 0;
        if (scatter) {
            if (!ov || n % 4096)
                return fail(c, ERROR_INVALID_PARAMETER);
            lo = state.lo;
            hi = state.hi;
            count = 0;
        }
        if (count && !put(c, count, 0u))
            return 0;
        if (!scatter && !accessible(mem_, p, n, read ? kWrite : kRead))
            return fail(c, ERROR_NOACCESS);
        if (scatter && !accessible(mem_, p, n / 4096 * 8, kRead))
            return fail(c, ERROR_NOACCESS);
        std::lock_guard lock(map_mutex_);
        LARGE_INTEGER old{};
        if (!SetFilePointerEx(h->value, {}, &old, FILE_CURRENT))
            return fail(c, GetLastError());
        U total{}, error{};
        std::array<BYTE, 65536> buf;
        while (total < n) {
            U len = std::min<U>(n - total, scatter ? 4096u : U(buf.size()));
            U addr = p + total;
            if (scatter && !get(c, p + total / 4096 * 8, addr)) {
                error = ERROR_NOACCESS;
                break;
            }
            if (!read && !mem_.ReadBytes(addr, buf.data(), len)) {
                error = ERROR_NOACCESS;
                break;
            }
            OVERLAPPED offset{};
            auto pos = ((uint64_t(hi) << 32) | lo) + total;
            offset.Offset = U(pos);
            offset.OffsetHigh = U(pos >> 32);
            DWORD done{};
            BOOL ok = read ? ReadFile(h->value, buf.data(), len, &done, &offset)
                           : WriteFile(h->value, buf.data(), len, &done, &offset);
            if (!ok) {
                error = GetLastError();
                if (read && error == ERROR_HANDLE_EOF)
                    error = 0;
                break;
            }
            if (read && done && !mem_.WriteBytes(addr, buf.data(), done)) {
                error = ERROR_NOACCESS;
                break;
            }
            total += done;
            if (done < len)
                break;
        }
        if (!SetFilePointerEx(h->value, old, nullptr, FILE_BEGIN) && !error)
            error = GetLastError();
        if (count && !put(c, count, total))
            return 0;
        if (ov) {
            state.lo = lo;
            state.hi = hi;
            state.done = total;
            state.status = error;
            if (!put(c, ov, state))
                return 0;
            auto event = Lookup(state.event);
            if (event && event->kind == Handle::Event)
                SetEvent(event->value);
        }
        return error ? fail(c, error) : 1u;
    };
    reg(243, "ReadFileWithSeek", [io](Cpu &c, U h, U p, U n, U count, U ov, U lo, U hi) {
        return io(c, true, false, h, p, n, count, ov, lo, hi);
    });
    reg(718, "WriteFileWithSeek", [io](Cpu &c, U h, U p, U n, U count, U ov, U lo, U hi) {
        return io(c, false, false, h, p, n, count, ov, lo, hi);
    });
    reg(1831, "ReadFileScatter",
        [io](Cpu &c, U h, U p, U n, U, U ov) { return io(c, true, true, h, p, n, 0, ov, 0, 0); });
    reg(1832, "WriteFileGather",
        [io](Cpu &c, U h, U p, U n, U, U ov) { return io(c, false, true, h, p, n, 0, ov, 0, 0); });
    auto rangeLock = [file](Cpu &c, bool acquire, U id, U flags, U lo, U hi, U p) {
        auto h = file(c, id);
        Overlap32 in{};
        if (!h || !get(c, p, in))
            return 0u;
        OVERLAPPED ov{};
        ov.Offset = in.lo;
        ov.OffsetHigh = in.hi;
        return result(c, acquire ? LockFileEx(h->value, flags, 0, lo, hi, &ov)
                                 : UnlockFileEx(h->value, 0, lo, hi, &ov));
    };
    reg(1968, "LockFileEx", [rangeLock](Cpu &c, U id, U flags, U, U lo, U hi, U p) {
        return rangeLock(c, true, id, flags, lo, hi, p);
    });
    reg(1969, "UnlockFileEx",
        [rangeLock](Cpu &c, U id, U, U lo, U hi, U p) { return rangeLock(c, false, id, 0, lo, hi, p); });

    struct Change : Handle {
        explicit Change(HANDLE h) : Handle(h, Event) { predefined = true; }
        ~Change() { FindCloseChangeNotification(value); }
    };
    auto changes = std::make_shared<std::map<Handle *, std::weak_ptr<Change>>>();
    reg(1682, "FindFirstChangeNotificationW", [this, changes](Cpu &c, U p, U tree, U mask) {
        auto v = FindFirstChangeNotificationW(Path(p).c_str(), tree != 0, mask);
        if (v == INVALID_HANDLE_VALUE)
            return fail(c, GetLastError(), UINT32_MAX);
        auto h = std::make_shared<Change>(v);
        {
            std::lock_guard lock(mutex_);
            (*changes)[h.get()] = h;
        }
        return Insert(h);
    });
    auto change = [this, changes](Cpu &c, U id, bool close) {
        std::lock_guard lock(mutex_);
        auto it = handles_.find(id);
        if (it == handles_.end() || (*changes)[it->second.get()].expired())
            return fail(c, ERROR_INVALID_HANDLE);
        if (!close)
            return result(c, FindNextChangeNotification(it->second->value));
        handles_.erase(it);
        return 1u;
    };
    reg(1683, "FindNextChangeNotification", [change](Cpu &c, U id) { return change(c, id, false); });
    reg(1684, "FindCloseChangeNotification", [change](Cpu &c, U id) { return change(c, id, true); });

    reg(1461, "GetFileVersionInfoSizeW", [this](Cpu &c, U path, U out) -> U {
        DWORD ignored{};
        auto n = GetFileVersionInfoSizeW(Path(path).c_str(), &ignored);
        if (!n)
            c.SetLastError(GetLastError());
        return !out || put(c, out, ignored) ? n : 0;
    });
    reg(1460, "GetFileVersionInfoW", [this](Cpu &c, U path, U, U n, U dst) {
        if (!n || n > limit || !accessible(mem_, dst, n, kWrite))
            return fail(c, ERROR_INVALID_PARAMETER);
        Bytes bytes(static_cast<size_t>(n));
        if (!GetFileVersionInfoW(Path(path).c_str(), 0, n, bytes.data()))
            return fail(c, GetLastError());
        return mem_.WriteBytes(dst, bytes.data(), n) ? 1u : fail(c, ERROR_NOACCESS);
    });
    reg(1459, "VerQueryValueW", [this](Cpu &c, U block, U sub, U out, U length) -> U {
        WORD size{};
        if (!get(c, block, size) || size < 6 || !sub)
            return fail(c, ERROR_INVALID_DATA);
        // wLength covers the Unicode resource. Keep padding for version.dll's
        // scratch space, but never expose it as an address in guest memory.
        Bytes bytes(size_t(size) * 2 + 8);
        if (!mem_.ReadBytes(block, bytes.data(), size))
            return fail(c, ERROR_NOACCESS);
        auto key = ReadWide(mem_, sub);
        void *value{};
        UINT len{};
        if (!VerQueryValueW(bytes.data(), key.c_str(), &value, &len))
            return fail(c, ERROR_RESOURCE_DATA_NOT_FOUND);
        auto off = reinterpret_cast<uintptr_t>(value) - reinterpret_cast<uintptr_t>(bytes.data());
        auto width = _wcsnicmp(key.c_str(), L"\\StringFileInfo\\", 16) == 0 ? 2u : 1u;
        if (off >= size || uint64_t(len) * width > size - off)
            return fail(c, ERROR_INVALID_DATA);
        return put(c, out, block + U(off)) && put(c, length, len);
    });

    auto identity = [](U p) { return p; };
    reg(598, "MapPtrToProcess", identity);
    reg(599, "MapPtrUnsecure", identity);
    reg(640, "GetProcessIndexFromID", [](Cpu &c, U h_proc) {
        if (h_proc == 0u || h_proc == 0x42u || h_proc == GetCurrentProcessId()) {
            c.SetLastError(ERROR_SUCCESS);
            return 0u;
        }
        c.SetLastError(ERROR_INVALID_PARAMETER);
        return UINT32_MAX;
    });
    reg(1602, "MapCallerPtr", identity);
    reg(1603, "MapPtrToProcWithSize", identity);
    reg(521, "IsBadCodePtr", [this](U p) { return !accessible(mem_, p & ~1u, 2, kExec); });
    reg(522, "IsBadReadPtr", [this](U p, U n) { return !accessible(mem_, p, n, kRead); });
    reg(523, "IsBadWritePtr", [this](U p, U n) { return !accessible(mem_, p, n, kWrite); });
    reg(601, "IsBadPtr",
        [this](U flags, U p, U n) { return !accessible(mem_, p, n, flags & 2 ? kWrite : kRead); });
    reg(2508, "CeSafeCopyMemory", copyGuest);
    reg(1765, "CacheRangeFlush", [this](U p, U n) {
        mem_.InvalidateCodeRange(p, n);
        return 0u;
    });
    reg(9, "InterlockedTestExchange", [this](Cpu &c, U p, U expected, U value) {
        U old{};
        if (!mem_.Atomic32(p, GuestMemory::AtomicOp::CompareExchange, value, expected, old))
            return fail(c, ERROR_NOACCESS);
        return old;
    });
    reg(1491, "InterlockedExchangeAdd", [this](Cpu &c, U p, U add) {
        U old{}, observed{};
        do {
            old = observed;
            if (!mem_.Atomic32(p, GuestMemory::AtomicOp::CompareExchange, old + add, old, observed))
                return fail(c, ERROR_NOACCESS);
        } while (old != observed);
        return old;
    });
    auto permissions = std::make_shared<std::atomic<U>>(UINT32_MAX);
    auto kmode = std::make_shared<std::atomic<bool>>(false);
    reg(611, "SetProcPermissions", [permissions](U mask) { return permissions->exchange(mask); });
    reg(612, "GetCurrentPermissions", [permissions] { return permissions->load(); });
    reg(630, "SetKMode", [kmode](U mode) { return kmode->exchange(mode != 0); });
    reg(1395, "CeGetCallerTrust", [] { return 2u; });
    reg(607, "GetCallerProcess", [] { return GetCurrentProcessId(); });
    // Only this guest address space can be accessed. Process handles wait on
    // the stop event through a SYNCHRONIZE-only duplicate.
    auto process = std::make_shared<Handle>(nullptr, Handle::Event);
    DuplicateHandle(GetCurrentProcess(), stop_->value, GetCurrentProcess(), &process->value, SYNCHRONIZE,
                    FALSE, 0);
    auto self = [this, process](U id) {
        return id == kCurrentProcessHandle || id == UINT32_MAX || id == GetCurrentProcessId() ||
               (id && Lookup(id) == process);
    };
    auto unsupported = [](Cpu &c) { return fail(c, ERROR_NOT_SUPPORTED); };
    reg(493, "CreateProcessW", unsupported);
    reg(509, "OpenProcess", [this, self, process](Cpu &c, U, U, U pid) {
        return process->value && (!pid || self(pid)) ? Insert(process) : fail(c, ERROR_INVALID_PARAMETER);
    });
    reg(519, "GetExitCodeProcess", [this, self](Cpu &c, U id, U dst) -> U {
        if (!self(id))
            return fail(c, ERROR_INVALID_HANDLE);
        std::lock_guard lock(mutex_);
        return put(c, dst, exit_code_.value_or(STILL_ACTIVE));
    });
    reg(536, "GetProcessVersion", [this, self](Cpu &c, U id) -> U {
        if (id && !self(id))
            return fail(c, ERROR_INVALID_PARAMETER);
        auto base = loader_.FindModule(L"");
        DWORD nt{};
        WORD ver[2]{};
        if (base && mem_.ReadBytes(base + 60, &nt, 4) && nt < 0x100000 &&
            mem_.ReadBytes(base + nt + 24 + 48, ver, 4))
            return U(ver[0]) << 16 | ver[1];
        return U(config_.os_major) << 16 | config_.os_minor;
    });
    reg(1213, "IsProcessDying", [this] { return WaitForSingleObject(stop_->value, 0) == WAIT_OBJECT_0; });
    auto processCopy = [self](Cpu &c, U id, U src, U dst, U n, U count) -> U {
        if (count && !put(c, count, 0u))
            return 0;
        if (!self(id))
            return fail(c, ERROR_INVALID_HANDLE);
        return copyGuest(c, dst, src, n) && (!count || put(c, count, n));
    };
    reg(506, "ReadProcessMemory", processCopy);
    reg(507, "WriteProcessMemory", [processCopy](Cpu &c, U id, U dst, U src, U n, U count) {
        return processCopy(c, id, src, dst, n, count);
    });
    reg(2507, "CheckRemoteDebuggerPresent", [self](Cpu &c, U id, U p) -> U {
        if (!self(id))
            return fail(c, ERROR_INVALID_HANDLE);
        return put(c, p, 0u);
    });
    reg(511, "THCreateSnapshot", [this](Cpu &c, U flags, U pid) {
        U out{};
        auto th = loader_.FindModule(L"toolhelp.dll");
        auto addr = th ? loader_.GetProcAddress(th, 2) : 0;
        if (!addr)
            return fail(c, ERROR_MOD_NOT_FOUND);
        c.CallGuest(addr, {flags, pid}, &out);
        return out == UINT32_MAX ? 0u : out;
    });
    reg(1721, "GetModuleInformation", [this, self](Cpu &c, U id, U module, U dst, U n) -> U {
        if (!self(id) || n < 12)
            return fail(c, ERROR_INVALID_PARAMETER);
        auto base = ModuleBase(module);
        for (auto &m : loader_.LoadedModules())
            if (m.base == base) {
                U nt{}, entry{};
                if (!m.is_virtual && mem_.ReadBytes(base + 60, &nt, 4) && nt < 0x100000 &&
                    mem_.ReadBytes(base + nt + 40, &entry, 4) && entry && entry < m.size)
                    entry += base;
                else
                    entry = 0;
                U info[]{base, m.size, entry};
                return put(c, dst, info);
            }
        return fail(c, ERROR_MOD_NOT_FOUND);
    });
    reg(1241, "LoadLibraryExW", [this](Cpu &c, U p, U, U flags) {
        U base{};
        if (!p)
            return fail(c, ERROR_MOD_NOT_FOUND);
        std::wstring raw = ReadWide(mem_, p);
        if (raw.empty())
            return fail(c, ERROR_MOD_NOT_FOUND);
        std::wstring target = raw;
        if (raw.find_first_of(L"\\/") != std::wstring::npos) {
            auto r = Vfs().Resolve(raw, VfsIntent::Read);
            if (r.win32Error != ERROR_SUCCESS || r.isSynthetic || r.hostPath.empty())
                return fail(c, ERROR_MOD_NOT_FOUND);
            target = r.hostPath;
            if (!r.existsInUpper && !r.existsInLower) {
                size_t slash = raw.find_last_of(L"\\/");
                std::wstring_view leaf =
                    (slash == std::wstring::npos) ? std::wstring_view(raw) : std::wstring_view(raw).substr(slash + 1);
                if (!leaf.empty() && leaf.find(L'.') == std::wstring_view::npos) {
                    auto r2 = Vfs().Resolve(raw + L".dll", VfsIntent::Read);
                    if (r2.win32Error == ERROR_SUCCESS && !r2.isSynthetic && !r2.hostPath.empty() &&
                        (r2.existsInUpper || r2.existsInLower)) {
                        target = r2.hostPath;
                    }
                }
            }
        }
        return loader_.LoadDll(target, c, !(flags & 3), base) ? base : fail(c, ERROR_MOD_NOT_FOUND);
    });
    reg(1216, "FreeLibraryAndExitThread", [this](Cpu &c, U base, U code) {
        loader_.FreeLibrary(base, c);
        c.Regs()[0] = code;
        c.ExitThread();
    });
    reg(1535, "DuplicateHandle",
        [this, self, process](Cpu &c, U srcProc, U id, U dstProc, U dst, U, U, U options) -> U {
            if (!self(srcProc) || !self(dstProc))
                return fail(c, ERROR_INVALID_HANDLE);
            auto h = id == kCurrentProcessHandle || id == UINT32_MAX ? process : Lookup(id);
            if (!h)
                return fail(c, ERROR_INVALID_HANDLE);
            auto copy = Insert(h);
            bool ok = put(c, dst, copy);
            std::lock_guard lock(mutex_);
            if (!ok)
                handles_.erase(copy);
            if (options & DUPLICATE_CLOSE_SOURCE)
                handles_.erase(id);
            return ok;
        });
    auto current = [](U id) { return id == 0x41 || id == U(-2); };
    auto thread = [this, current](U id, Ref &ref) -> HANDLE {
        if (current(id))
            return GetCurrentThread();
        ref = Lookup(id);
        return ref && ref->kind == Handle::Thread ? ref->native_thread : nullptr;
    };
    reg(491, "TerminateThread", [current, thread](Cpu &c, U id, U code) {
        Ref ref;
        auto h = thread(id, ref);
        if (!h)
            return fail(c, ERROR_INVALID_HANDLE);
        // Killing a native worker can strand emulator locks and bypass RunThread cleanup.
        if (!current(id) && GetThreadId(h) != GetCurrentThreadId())
            return fail(c, ERROR_NOT_SUPPORTED);
        c.Regs()[0] = code;
        c.ExitThread();
        return code;
    });
    auto suspend = [this, thread](Cpu &c, U id, bool pause) -> U {
        Ref ref;
        auto h = thread(id, ref);
        if (!h)
            return fail(c, ERROR_INVALID_HANDLE, UINT32_MAX);
        if (GetThreadId(h) == GetCurrentThreadId())
            return fail(c, ERROR_NOT_SUPPORTED, UINT32_MAX);
        U previous{};
        if (AdjustGuestThreadSuspend(ref, pause, previous))
            return previous;
        auto v = pause ? SuspendThread(h) : ResumeThread(h);
        if (v == UINT32_MAX)
            c.SetLastError(GetLastError());
        return v;
    };
    reg(499, "SuspendThread", [suspend](Cpu &c, U id) { return suspend(c, id, true); });
    reg(500, "ResumeThread", [suspend](Cpu &c, U id) { return suspend(c, id, false); });
    reg(1186, "GetThreadTimes", [thread](Cpu &c, U id, U a, U b, U d, U e) {
        Ref ref;
        auto h = thread(id, ref);
        FILETIME w{}, x{}, y{}, z{};
        return result(c, GetThreadTimes(h, &w, &x, &y, &z)) && put(c, a, w) && put(c, b, x) && put(c, d, y) &&
               put(c, e, z);
    });
    auto priorities = std::make_shared<std::map<DWORD, std::pair<int, U>>>();
    reg(621, "CeSetThreadPriority", [this, thread, priorities](Cpu &c, U id, U priority) {
        if (priority > 255)
            return fail(c, ERROR_INVALID_PARAMETER);
        Ref ref;
        auto h = thread(id, ref);
        int level = priority <= 248   ? THREAD_PRIORITY_TIME_CRITICAL
                    : priority >= 254 ? THREAD_PRIORITY_IDLE
                                      : 251 - int(priority);
        if (!SetThreadPriority(h, level))
            return fail(c, GetLastError());
        std::lock_guard lock(mutex_);
        (*priorities)[GetThreadId(h)] = {level, priority};
        return 1u;
    });
    reg(622, "CeGetThreadPriority", [this, thread, priorities](Cpu &c, U id) {
        Ref ref;
        auto h = thread(id, ref);
        int level = GetThreadPriority(h);
        if (level == THREAD_PRIORITY_ERROR_RETURN)
            return fail(c, GetLastError(), THREAD_PRIORITY_ERROR_RETURN);
        std::lock_guard lock(mutex_);
        auto it = priorities->find(GetThreadId(h));
        if (it != priorities->end() && it->second.first == level)
            return it->second.second;
        return U(std::clamp(251 - level, 248, 255));
    });
    // CE ARM integer/control prefix. The host CONTEXT describes the emulator
    // itself and must never be copied to the guest.
    struct ArmContext {
        U flags, r[16], psr;
    };
    auto context = [thread](Cpu &c, U id, U p, bool set) -> U {
        Ref ref;
        auto h = thread(id, ref);
        if (!h)
            return fail(c, ERROR_INVALID_HANDLE);
        if (GetThreadId(h) != GetCurrentThreadId())
            return fail(c, ERROR_NOT_SUPPORTED);
        ArmContext ctx{};
        if (!get(c, p, ctx))
            return 0;
        constexpr U control = 1, integer = 2;
        auto &r = c.Regs();
        if (!set) {
            if (ctx.flags & integer)
                std::copy_n(r.begin(), 13, ctx.r);
            if (ctx.flags & control) {
                ctx.r[13] = r[13];
                ctx.r[14] = r[14];
                ctx.r[15] = r[14] & ~1u;
                ctx.psr = (c.Cpsr() & ~0x20u) | ((r[14] & 1u) << 5);
            }
            return put(c, p, ctx);
        }
        if (ctx.flags & control) {
            const U pc = ctx.r[15] & ~1u;
            if (pc != kReturnSentinel && !accessible(c.Memory(), pc, 2, kExec))
                return fail(c, ERROR_INVALID_ADDRESS);
            r[13] = ctx.r[13];
            r[14] = ctx.r[14];
            r[15] = pc;
            constexpr U userFlags = 0xf8000020u;
            c.SetCpsr((c.Cpsr() & ~userFlags) | (ctx.psr & userFlags));
        }
        if (ctx.flags & integer)
            std::copy_n(ctx.r, 13, r.begin());
        return (ctx.flags & (integer | control)) == (integer | control) ? ctx.r[0] : 1u;
    };
    reg(502, "SetThreadContext", [context](Cpu &c, U id, U p) { return context(c, id, p, true); });
    reg(1148, "GetThreadContext", [context](Cpu &c, U id, U p) { return context(c, id, p, false); });
    reg(503, "WaitForDebugEvent", unsupported);
    reg(504, "ContinueDebugEvent", unsupported);
    reg(505, "DebugActiveProcess", unsupported);
    reg(1991, "DebugActiveProcessStop", unsupported);
    reg(1992, "DebugSetProcessKillOnExit", unsupported);

    auto named = [this](U p) {
        auto key = ReadWide(mem_, p);
        std::lock_guard lock(mutex_);
        auto it = named_.find(key);
        auto h = it != named_.end() ? it->second.lock() : Ref{};
        return h && h->kind == Handle::Event ? h : Ref{};
    };
    reg(1496, "OpenEventW", [this, named](Cpu &c, U, U, U p) {
        auto h = named(p);
        return h ? Insert(h) : fail(c, ERROR_FILE_NOT_FOUND);
    });
    reg(1981, "IsNamedEventSignaled", [named](Cpu &c, U p) {
        auto h = named(p);
        if (!h)
            return fail(c, ERROR_FILE_NOT_FOUND);
        return U(WaitForSingleObject(h->value, 0) == WAIT_OBJECT_0);
    });
    using EventValues = std::map<std::weak_ptr<Handle>, U, std::owner_less<std::weak_ptr<Handle>>>;
    auto values = std::make_shared<EventValues>();
    auto eventData = [this, values](Cpu &c, U id, bool set, U data) {
        auto h = Lookup(id);
        if (!h || h->kind != Handle::Event)
            return fail(c, ERROR_INVALID_HANDLE);
        std::lock_guard lock(mutex_);
        if (set) {
            std::erase_if(*values, [](const auto &item) { return item.first.expired(); });
            (*values)[h] = data;
            return 1u;
        }
        auto it = values->find(h);
        return it == values->end() ? 0u : it->second;
    };
    reg(1527, "GetEventData", [eventData](Cpu &c, U id) { return eventData(c, id, false, 0); });
    reg(1528, "SetEventData", [eventData](Cpu &c, U id, U value) { return eventData(c, id, true, value); });

    // A guest can adjust its clock without changing the workstation's time.
    auto delta = std::make_shared<std::atomic<uint64_t>>(0);
    auto now = []() {
        FILETIME ft{};
        GetSystemTimeAsFileTime(&ft);
        return std::bit_cast<uint64_t>(ft);
    };
    auto getFt = [delta, now](Cpu &c, U p) { return put(c, p, now() + delta->load()); };
    reg(0, "GetSystemTimeAsFileTime", getFt);
    reg(29, "GetCurrentFT", getFt);
    reg(570, "GetRealTime", [delta, now](Cpu &c, U p) {
        auto ft = std::bit_cast<FILETIME>(now() + delta->load());
        SYSTEMTIME st{};
        return result(c, FileTimeToSystemTime(&ft, &st)) && put(c, p, st);
    });
    auto setTime = [delta, now](Cpu &c, U p, bool local) {
        SYSTEMTIME st{}, utc{};
        FILETIME ft{};
        if (!get(c, p, st))
            return 0u;
        if (local && !TzSpecificLocalTimeToSystemTime(nullptr, &st, &utc))
            return fail(c, GetLastError());
        if (!SystemTimeToFileTime(local ? &utc : &st, &ft))
            return fail(c, GetLastError());
        delta->store(std::bit_cast<uint64_t>(ft) - now());
        return 1u;
    };
    reg(24, "SetLocalTime", [setTime](Cpu &c, U p) { return setTime(c, p, true); });
    reg(26, "SetSystemTime", [setTime](Cpu &c, U p) { return setTime(c, p, false); });
    reg(571, "SetRealTime", [setTime](Cpu &c, U p) { return setTime(c, p, false); });
    reg(608, "GetIdleTime", [] {
        LASTINPUTINFO info{sizeof(info), 0};
        return GetLastInputInfo(&info) ? GetTickCount() - info.dwTime : 0;
    });
    reg(837, "SystemIdleTimerReset",
        [] { SetThreadExecutionState(ES_SYSTEM_REQUIRED | ES_DISPLAY_REQUIRED); });
    reg(1443, "CeGetRandomSeed", seed);
    reg(1601, "CeGenRandom", [this](Cpu &c, U n, U dst) {
        if (!accessible(mem_, dst, n, kWrite))
            return fail(c, ERROR_NOACCESS);
        std::array<BYTE, 4096> bytes;
        while (n) {
            U chunk = std::min(n, U(bytes.size()));
            if (BCryptGenRandom(nullptr, bytes.data(), chunk, BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0)
                return fail(c, ERROR_GEN_FAILURE);
            if (!mem_.WriteBytes(dst, bytes.data(), chunk))
                return fail(c, ERROR_NOACCESS);
            n -= chunk;
            dst += chunk;
        }
        return 1u;
    });
    auto cookie = []() {
        auto v = U(seed());
        return v ? v : 0xbb40e64eu;
    };
    reg(1875, "__security_gen_cookie", cookie);
    reg(2696, "__security_gen_cookie2", cookie);

    auto atom = [this](Cpu &c, U p, bool add) -> U {
        auto text = p >= 65536 ? ReadWide(mem_, p) : L"";
        auto name = p >= 65536 ? text.c_str() : MAKEINTRESOURCEW(WORD(p));
        ATOM a = add ? GlobalAddAtomW(name) : GlobalFindAtomW(name);
        if (!a)
            c.SetLastError(GetLastError());
        return a;
    };
    reg(1519, "GlobalAddAtomW", [atom](Cpu &c, U p) { return atom(c, p, true); });
    reg(1521, "GlobalFindAtomW", [atom](Cpu &c, U p) { return atom(c, p, false); });
    reg(1520, "GlobalDeleteAtom", [](U id) { return GlobalDeleteAtom(ATOM(id)); });
    reg(1677, "QueryInstructionSet", [](Cpu &c, U set, U out) {
        return (!out || put(c, out, 0x20004u)) &&
               (!set || set == 0x20001 || set == 0x20003 || set == 0x20004);
    });
    reg(1686, "GetUserDirectory", [this](Cpu &c, U dst, U size) -> U {
        U n{};
        if (!get(c, size, n))
            return 0;
        wchar_t buf[MAX_PATH]{};
        auto len = GetEnvironmentVariableW(L"USERPROFILE", buf, MAX_PATH);
        if (!len || len >= MAX_PATH)
            wcscpy_s(buf, L"\\My Documents");
        U needed = U(wcslen(buf)) + 1;
        if (!put(c, size, needed))
            return 0;
        if (!dst || n < needed)
            return fail(c, ERROR_INSUFFICIENT_BUFFER);
        return mem_.WriteBytes(dst, buf, needed * 2) ? 1u : fail(c, ERROR_NOACCESS);
    });
    reg(1503, "GetUserNameExW", [this](Cpu &c, U format, U dst, U size) -> U {
        ULONG n{};
        if (!get(c, size, n))
            return 0;
        n = dst ? std::min(n, 32768ul) : 0;
        std::wstring buf(n, L'\0');
        if (!GetUserNameExW(static_cast<EXTENDED_NAME_FORMAT>(format), n ? buf.data() : nullptr, &n)) {
            auto error = GetLastError();
            put(c, size, n);
            return fail(c, error);
        }
        return n > 0 && mem_.WriteBytes(dst, buf.c_str(), size_t(n) * sizeof(wchar_t)) &&
               put(c, size, n);
    });
    reg(1957, "CeGetCanonicalPathNameW", [this](Cpu &c, U p, U dst, U cap) {
        if (!p)
            return fail(c, ERROR_INVALID_PARAMETER);
        auto s = canonical(ReadWide(mem_, p));
        if (dst && cap <= s.size())
            return fail(c, ERROR_INSUFFICIENT_BUFFER);
        if (dst && !mem_.WriteBytes(dst, s.c_str(), (s.size() + 1) * 2))
            return fail(c, ERROR_NOACCESS);
        return U(s.size());
    });
    reg(1959, "MatchesWildcardMask", [this](Cpu &c, U wn, U wp, U tn, U tp) -> U {
        if (wn > limit / 2 || tn > limit / 2)
            return fail(c, ERROR_INVALID_PARAMETER);
        std::wstring w(wn, 0), t(tn, 0);
        if ((wn && !mem_.ReadBytes(wp, w.data(), wn * 2)) || (tn && !mem_.ReadBytes(tp, t.data(), tn * 2)))
            return fail(c, ERROR_NOACCESS);
        U i = 0, j = 0, star = UINT32_MAX, retry = 0;
        while (j < tn) {
            if (i < wn && w[i] == L'*') {
                star = i++;
                retry = j;
            } else if (i < wn && (w[i] == L'?' || towlower(w[i]) == towlower(t[j]))) {
                ++i;
                ++j;
            } else if (star != UINT32_MAX) {
                i = star + 1;
                j = ++retry;
            } else
                return 0;
        }
        while (i < wn && w[i] == L'*')
            ++i;
        return i == wn;
    });
    reg(225, "CharPrevW", [](U start, U p) { return p > start && p - start >= 2 ? p - 2 : start; });
    reg(1042, "_memccpy", [this](Cpu &c, U dst, U src, U ch, U n) {
        for (U i = 0; i < n; ++i) {
            BYTE v{};
            if (i > UINT32_MAX - src || i > UINT32_MAX - dst || !mem_.ReadBytes(src + i, &v, 1) ||
                !mem_.WriteBytes(dst + i, &v, 1))
                return fail(c, ERROR_NOACCESS);
            if (v == BYTE(ch))
                return dst + i + 1;
        }
        return 0u;
    });
    reg(1045, "_memicmp", [this](Cpu &c, U a, U b, U n) -> int {
        std::array<BYTE, 4096> x{}, y{};
        if (n && ((n - 1) > UINT32_MAX - a || (n - 1) > UINT32_MAX - b))
            return -1;
        while (n) {
            auto len = std::min(n, U(x.size()));
            if (!mem_.ReadBytes(a, x.data(), len) || !mem_.ReadBytes(b, y.data(), len)) {
                c.SetLastError(ERROR_NOACCESS);
                return -1;
            }
            int cmp = _memicmp(x.data(), y.data(), len);
            if (cmp)
                return cmp;
            n -= len;
            a += len;
            b += len;
        }
        return 0;
    });
    reg(1087, "_ld12tod", [](Cpu &c, U p, U dst) {
        BYTE bytes[12]{};
        if (!get(c, p, bytes))
            return 1;
        uint64_t mant{};
        WORD exp{};
        memcpy(&mant, bytes + 2, 8);
        memcpy(&exp, bytes + 10, 2);
        double v = (exp & 0x7fff) == 0x7fff
                       ? std::bit_cast<double>(0x7ff0000000000000ull | ((mant >> 11) & 0xfffffffffffffull))
                       : std::ldexp(double(mant), int(exp & 0x7fff) - 16383 - 63);
        return put(c, dst, (exp & 0x8000) ? -v : v) ? 0 : 1;
    });
    reg(1621, "_abs64", [](uint64_t v) { return v >> 63 ? 0 - v : v; });
    reg(1622, "_byteswap_uint64", [](uint64_t v) { return _byteswap_uint64(v); });
    reg(1623, "_byteswap_ulong", [](U v) { return _byteswap_ulong(v); });
    reg(1624, "_byteswap_ushort", [](U v) { return _byteswap_ushort(WORD(v)); });
    auto modes = std::make_shared<std::map<U, U>>();
    reg(1187, "_setmode", [this, modes](U fd, U mode) -> U {
        if (auto slot = CrtFiles().LookupByOsHandle(fd)) {
            if (mode != _O_TEXT && mode != _O_BINARY)
                return UINT32_MAX;
            std::lock_guard io_lock(slot->io_mutex);
            if (!slot->file)
                return UINT32_MAX;
            int host_fd = ::_fileno(slot->file);
            if (host_fd < 0)
                return UINT32_MAX;
            int prev = ::_setmode(host_fd, static_cast<int>(mode));
            return prev < 0 ? UINT32_MAX : static_cast<U>(prev);
        }
        std::lock_guard lock(mutex_);
        auto it = modes->try_emplace(fd, 0x4000u).first;
        return std::exchange(it->second, mode);
    });

    reg(545, "NKDbgPrintfW", [this](Cpu &c, U fmt) {
        // Marshal the register arguments and stack tail into a CE va_list.
        constexpr U cap = 4096;
        U block = heap_.Alloc(cap * 2 + 1024, true);
        if (!block)
            return fail(c, ERROR_OUTOFMEMORY);
        U list = block + cap * 2;
        AbiSlotReader args(c, 1);
        for (U i = 0; i < 256; ++i) {
            auto word = args.Next();
            if (!args.ok() || !mem_.WriteBytes(list + i * 4, &word, 4))
                break;
        }
        U len{};
        c.CallGuest(loader_.GetProcAddress(GuestLoader::kCore, 1132), {block, cap - 1, fmt, list}, &len);
        c.CallGuest(loader_.GetProcAddress(GuestLoader::kCore, 541), {block});
        heap_.Free(block);
        return len;
    });
    // Guest exceptions must never unwind through the native C++ stack.
    auto fatal = [](Cpu &c, U code) {
        c.Regs()[0] = code;
        c.ExitThread();
    };
    reg(543, "RaiseException", [this, fatal](Cpu &c, U code, U flags, U n_args, U args_ptr) {
        const U lr = c.Regs()[14];
        const U pc = (lr & ~1u) - ((lr & 1u) ? 2u : 4u);
        std::array<U, 15> args{};
        const U count = args_ptr ? std::min<U>(n_args, U(args.size())) : 0u;
        if (args_ptr && count) mem_.ReadBytes(args_ptr, args.data(), count * sizeof(U));
        if (code != 0x406d1388u &&
            !DispatchGuestException(c, loader_, heap_, code, pc, 0, false, flags, count, args.data()))
            fatal(c, code);
    });
    reg(1474, "ThreadExceptionExit", [fatal](Cpu &c) { fatal(c, 1); });
    reg(1092, "_purecall", [fatal](Cpu &c) { fatal(c, 0xc0000025u); });
    reg(1551, "_CxxThrowException", [this, fatal](Cpu &c, U object, U throw_info) {
        const U lr = c.Regs()[14];
        const U pc = (lr & ~1u) - ((lr & 1u) ? 2u : 4u);
        const std::array<U, 3> args{0x19930520u, object, throw_info};
        if (!DispatchGuestException(c, loader_, heap_, 0xE06D7363u, pc, 0, false, 1, U(args.size()),
                                    args.data()))
            fatal(c, 0xE06D7363u);
    });
    reg(1876, "__report_gsfailure", [fatal](Cpu &c) { fatal(c, 0xc0000409u); });
    reg(87, "_except_handler4_common", [] { return U(ExceptionContinueSearch); });
    reg(1645, "_XcptFilter", [] { return EXCEPTION_CONTINUE_SEARCH; });

    reg(733, "GetCursor", [] { return ToGuestHandle(GetCursor()); });
    reg(834, "GetAsyncShiftFlags", [] {
        return (GetAsyncKeyState(VK_SHIFT) < 0 ? 0x10000u : 0u) |
               (GetAsyncKeyState(VK_CONTROL) < 0 ? 0x20000u : 0u) |
               (GetAsyncKeyState(VK_MENU) < 0 ? 0x40000u : 0u) |
               (GetKeyState(VK_CAPITAL) & 1 ? 0x80000u : 0u) | (GetKeyState(VK_NUMLOCK) & 1 ? 0x100000u : 0u);
    });
    reg(823, "SendInput", [this](Cpu &c, U count, U addr, U size) {
        struct Input32 {
            U kind;
            U data[6];
        };
        if (!count || count > 4096 || size != sizeof(Input32) || !accessible(mem_, addr, count * size, kRead))
            return fail(c, ERROR_INVALID_PARAMETER);
        std::vector<INPUT> inputs(static_cast<size_t>(count));
        for (auto &in : inputs) {
            Input32 raw{};
            if (!get(c, addr, raw))
                return 0u;
            addr += size;
            in.type = raw.kind;
            auto d = raw.data;
            if (in.type == INPUT_MOUSE)
                in.mi = {LONG(d[0]), LONG(d[1]), d[2], d[3], d[4], d[5]};
            else if (in.type == INPUT_KEYBOARD)
                in.ki = {WORD(d[0]), WORD(d[0] >> 16), d[1], d[2], d[3]};
            else
                return fail(c, ERROR_NOT_SUPPORTED);
        }
        auto n = SendInput(count, inputs.data(), sizeof(INPUT));
        if (!n)
            c.SetLastError(GetLastError());
        return n;
    });
    reg(955, "AbortDoc", [](U dc) { return AbortDoc(Dc(dc)); });
    reg(956, "CloseEnhMetaFile", [](U dc) { return ToGuestHandle(CloseEnhMetaFile(Dc(dc))); });
    reg(957, "CreateEnhMetaFileW", [this](Cpu &c, U dc, U path, U bounds, U desc) {
        RECT rect{};
        if (bounds && !get(c, bounds, rect))
            return 0u;
        auto name = path ? Path(path, true) : L"";
        auto text = desc ? ReadWide(mem_, desc) : L"";
        text.append(2, L'\0');
        return ToGuestHandle(CreateEnhMetaFileW(Dc(dc), path ? name.c_str() : nullptr,
                                                bounds ? &rect : nullptr, desc ? text.c_str() : nullptr));
    });
    reg(958, "DeleteEnhMetaFile", [](U h) { return DeleteEnhMetaFile(ToHostHandle<HENHMETAFILE>(h)); });
    reg(986, "EnableEUDC", [](Cpu &c, U enable) {
        using Enable = BOOL(WINAPI *)(BOOL);
        auto fn = std::bit_cast<Enable>(GetProcAddress(GetModuleHandleW(L"gdi32.dll"), "EnableEUDC"));
        return fn ? result(c, fn(enable != 0)) : fail(c, ERROR_NOT_SUPPORTED);
    });
}
} // namespace wcecl
