#include "hle_handle.h"
#include "abi_marshal.h"
#include "wce_vfs_x64.h"
#include <algorithm>
#include <cwchar>
#include <ranges>

namespace wcecl {
namespace {
using U = uint32_t;
bool Result(GuestCpu& c, BOOL ok) {
    c.SetLastError(ok ? 0 : GetLastError());
    return ok != 0;
}
} // namespace

std::wstring MinimalHle::Path(U addr, bool for_write) {
    auto s = ReadWide(mem_, addr);
    if (s.empty()) return {};
    auto r = Vfs().Resolve(s, for_write ? VfsIntent::Create : VfsIntent::Lookup);
    if (r.win32Error != ERROR_SUCCESS) return {};
    if (for_write && r.needMaterializeParents) {
        WceVfsX64::MaterializeParents(r.hostPath);
    }
    return r.hostPath;
}

struct MinimalHle::MappingObj {
    Ref file;
    U size{}, base{}, refs{};
    bool writable{}, snapshot_pending{};
    std::vector<BYTE> saved, baseline;

    bool Load(GuestMemory& mem) {
        if (!file) return saved.empty() || mem.WriteBytes(base, saved.data(), size);
        baseline.assign(size, 0);
        auto h = file->value;
        LARGE_INTEGER zero{}, old{};
        if (!SetFilePointerEx(h, zero, &old, FILE_CURRENT) || !SetFilePointerEx(h, zero, nullptr, FILE_BEGIN))
            return false;
        bool ok = true;
        for (U off = 0; off < size;) {
            DWORD n = std::min<U>(size - off, 65536), done{};
            ok = ReadFile(h, baseline.data() + off, n, &done, nullptr);
            if (!ok || !done) break;
            off += done;
        }
        return SetFilePointerEx(h, old, nullptr, FILE_BEGIN) && ok && mem.WriteBytes(base, baseline.data(), size);
    }

    bool TransferRange(GuestMemory& mem, U off, U len, bool flush_buffers) {
        auto h = file->value;
        LARGE_INTEGER zero{}, old{};
        if (!SetFilePointerEx(h, zero, &old, FILE_CURRENT)) return false;
        std::array<BYTE, 65536> buf;
        bool ok = true;
        while (ok && len) {
            U n = std::min(len, U(buf.size()));
            if (!mem.ReadBytes(base + off, buf.data(), n)) {
                ok = false;
                break;
            }
            // Another mapping may have updated even the unchanged bytes inside this view.
            auto original = baseline.data() + off;
            for (U i = 0; ok && i < n;) {
                while (i < n && buf[i] == original[i]) ++i;
                U start = i;
                while (i < n && buf[i] != original[i]) ++i;
                if (start == i) break;
                LARGE_INTEGER pos{};
                pos.QuadPart = off + start;
                DWORD done{};
                ok = SetFilePointerEx(h, pos, nullptr, FILE_BEGIN) &&
                     WriteFile(h, buf.data() + start, i - start, &done, nullptr);
                std::copy_n(buf.data() + start, done, original + start);
                ok = ok && done == i - start;
            }
            off += n;
            len -= n;
        }
        return SetFilePointerEx(h, old, nullptr, FILE_BEGIN) && ok && (!flush_buffers || FlushFileBuffers(h));
    }
};

uint32_t MinimalHle::FlushMappingView(GuestCpu& c, U p, U n) {
    std::lock_guard lock(map_mutex_);
    for (auto it = views_.upper_bound(p); it != views_.begin();) {
        --it;
        U delta = p - it->first;
        for (auto& view : std::views::reverse(it->second)) {
            if (delta >= view.length || n > view.length - delta) continue;
            if (!view.writable || !view.obj->file) return 1;
            if (view.obj->TransferRange(mem_, view.offset + delta, n ? n : view.length - delta, true))
                return 1;
            c.SetLastError(ERROR_WRITE_FAULT);
            return 0;
        }
    }
    c.SetLastError(ERROR_INVALID_ADDRESS);
    return 0;
}

void MinimalHle::RegisterFiles() {
    loader_.RegisterFunction(168, "CreateFileW", [this](GuestCpu& c) {
        auto& r = c.Regs();
        AbiSlotReader args(c, 4);
        auto disposition = args.Next();
        auto flags = args.Next();
        if (!args.ok()) {
            c.SetLastError(ERROR_NOACCESS);
            r[0] = UINT32_MAX;
            return;
        }
        auto raw = ReadWide(mem_, r[0]);
        VfsOpenOptions opts{r[1], disposition, flags};
        auto vr = Vfs().ResolveOpen(raw, opts);
        if (vr.win32Error != ERROR_SUCCESS) {
            c.SetLastError(vr.win32Error);
            r[0] = UINT32_MAX;
            return;
        }
        if (vr.needMaterializeParents && !WceVfsX64::MaterializeParents(vr.hostPath)) {
            c.SetLastError(GetLastError());
            r[0] = UINT32_MAX;
            return;
        }
        SetLastError(0);
        auto file = CreateFileW(vr.hostPath.c_str(), r[1], r[2], nullptr, disposition,
                                flags & ~FILE_FLAG_OVERLAPPED, nullptr);
        if (file == INVALID_HANDLE_VALUE) {
            c.SetLastError(GetLastError());
            r[0] = UINT32_MAX;
        } else {
            c.SetLastError(vr.setAlreadyExistsOnSuccess ? ERROR_ALREADY_EXISTS : GetLastError());
            r[0] = Insert(std::make_shared<Handle>(file));
        }
    });
    for (bool read : {false, true}) {
        loader_.RegisterFunction(
            read ? 170 : 171, read ? "ReadFile" : "WriteFile", [this, read](GuestCpu& c) {
                auto& r = c.Regs();
                auto h = Lookup(r[0]);
                r[0] = 0;
                if (!h || h->kind != Handle::File) {
                    c.SetLastError(ERROR_INVALID_HANDLE);
                    return;
                }
                std::array<BYTE, 65536> buffer;
                DWORD total{};
                if (r[3] && !mem_.WriteBytes(r[3], &total, 4)) {
                    c.SetLastError(ERROR_NOACCESS);
                    return;
                }
                while (total < r[2]) {
                    DWORD n = std::min<DWORD>(r[2] - total, DWORD(buffer.size()));
                    DWORD done{};
                    if (!read && !mem_.ReadBytes(r[1] + total, buffer.data(), n)) {
                        c.SetLastError(ERROR_NOACCESS);
                        return;
                    }
                    if (!(read ? ReadFile(h->value, buffer.data(), n, &done, nullptr)
                               : WriteFile(h->value, buffer.data(), n, &done, nullptr))) {
                        c.SetLastError(GetLastError());
                        return;
                    }
                    if (read && done && !mem_.WriteBytes(r[1] + total, buffer.data(), done)) {
                        c.SetLastError(ERROR_NOACCESS);
                        return;
                    }
                    total += done;
                    if (done < n) break;
                }
                if (r[3] && !mem_.WriteBytes(r[3], &total, 4)) {
                    c.SetLastError(ERROR_NOACCESS);
                    return;
                }
                r[0] = 1;
            });
    }

    auto reg = [this](uint16_t ord, const char* name, auto fn) {
        loader_.RegisterFunction(ord, name, BindApi(fn));
    };
    auto file = [this](GuestCpu& c, U id) -> Ref {
        auto h = Lookup(id);
        if (h && h->kind == Handle::File) return h;
        c.SetLastError(ERROR_INVALID_HANDLE);
        return {};
    };
    reg(173, "SetFilePointer", [this, file](GuestCpu& c, U id, int32_t low, U high, U method) -> U {
        auto h = file(c, id);
        if (!h) return UINT32_MAX;
        LONG hi{};
        if (high && !mem_.ReadBytes(high, &hi, 4)) {
            c.SetLastError(ERROR_NOACCESS);
            return UINT32_MAX;
        }
        SetLastError(0);
        auto pos = SetFilePointer(h->value, low, high ? &hi : nullptr, method);
        c.SetLastError(pos == INVALID_SET_FILE_POINTER ? GetLastError() : 0);
        if (high && !mem_.WriteBytes(high, &hi, 4)) {
            c.SetLastError(ERROR_NOACCESS);
            return UINT32_MAX;
        }
        return pos;
    });
    reg(172, "GetFileSize", [this, file](GuestCpu& c, U id, U high) -> U {
        auto h = file(c, id);
        if (!h) return UINT32_MAX;
        DWORD hi{};
        SetLastError(0);
        auto size = GetFileSize(h->value, &hi);
        c.SetLastError(size == INVALID_FILE_SIZE ? GetLastError() : 0);
        if (high && !mem_.WriteBytes(high, &hi, 4)) {
            c.SetLastError(ERROR_NOACCESS);
            return UINT32_MAX;
        }
        return size;
    });
    reg(178, "SetEndOfFile", [file](GuestCpu& c, U id) {
        auto h = file(c, id);
        return h && Result(c, SetEndOfFile(h->value));
    });
    reg(175, "FlushFileBuffers", [file](GuestCpu& c, U id) {
        auto h = file(c, id);
        return h && Result(c, FlushFileBuffers(h->value));
    });
    reg(160, "CreateDirectoryW", [this](GuestCpu& c, U p) {
        auto r = Vfs().Resolve(ReadWide(mem_, p), VfsIntent::Create);
        if (r.win32Error != ERROR_SUCCESS) {
            c.SetLastError(r.win32Error);
            return false;
        }
        if (r.isMountPoint || r.existsInUpper || r.existsInLower) {
            c.SetLastError(ERROR_ALREADY_EXISTS);
            return false;
        }
        if (r.needMaterializeParents && !WceVfsX64::MaterializeParents(r.hostPath)) {
            c.SetLastError(GetLastError());
            return false;
        }
        return Result(c, CreateDirectoryW(r.hostPath.c_str(), nullptr));
    });
    reg(161, "RemoveDirectoryW", [this](GuestCpu& c, U p) {
        auto r = Vfs().Resolve(ReadWide(mem_, p), VfsIntent::Delete);
        if (r.win32Error != ERROR_SUCCESS) {
            c.SetLastError(r.win32Error);
            return false;
        }
        if (r.mountKind == VfsMountKind::Overlay && !Vfs().IsOverlayDirEmpty(r.normalizedVfsPath)) {
            c.SetLastError(ERROR_DIR_NOT_EMPTY);
            return false;
        }
        return Result(c, RemoveDirectoryW(r.hostPath.c_str()));
    });
    reg(165, "DeleteFileW", [this](GuestCpu& c, U p) {
        auto r = Vfs().Resolve(ReadWide(mem_, p), VfsIntent::Delete);
        if (r.win32Error != ERROR_SUCCESS) {
            c.SetLastError(r.win32Error);
            return false;
        }
        return Result(c, DeleteFileW(r.hostPath.c_str()));
    });
    reg(163, "MoveFileW", [this](GuestCpu& c, U a, U b) {
        auto src = Vfs().Resolve(ReadWide(mem_, a), VfsIntent::Delete);
        if (src.win32Error != ERROR_SUCCESS) {
            c.SetLastError(src.win32Error);
            return false;
        }
        if (src.mountKind == VfsMountKind::Overlay && src.existsInUpper && src.upperIsDir &&
            !src.lowerHostPath.empty()) {
            c.SetLastError(ERROR_ACCESS_DENIED);
            return false;
        }
        auto dst = Vfs().Resolve(ReadWide(mem_, b), VfsIntent::Create);
        if (dst.win32Error != ERROR_SUCCESS) {
            c.SetLastError(dst.win32Error);
            return false;
        }
        if (dst.isMountPoint || dst.existsInUpper || dst.existsInLower) {
            c.SetLastError(ERROR_ALREADY_EXISTS);
            return false;
        }
        if (dst.needMaterializeParents && !WceVfsX64::MaterializeParents(dst.hostPath)) {
            c.SetLastError(GetLastError());
            return false;
        }
        return Result(c, MoveFileW(src.hostPath.c_str(), dst.hostPath.c_str()));
    });
    reg(164, "CopyFileW", [this](GuestCpu& c, U a, U b, U fail) {
        auto src = Vfs().Resolve(ReadWide(mem_, a), VfsIntent::Read);
        if (src.win32Error != ERROR_SUCCESS) {
            c.SetLastError(src.win32Error);
            return false;
        }
        auto dst = Vfs().Resolve(ReadWide(mem_, b), VfsIntent::Create);
        if (dst.win32Error != ERROR_SUCCESS) {
            c.SetLastError(dst.win32Error);
            return false;
        }
        if (dst.isMountPoint || (dst.existsInLower && dst.lowerIsDir && !dst.existsInUpper)) {
            c.SetLastError(ERROR_ACCESS_DENIED);
            return false;
        }
        if (fail && (dst.existsInUpper || dst.existsInLower)) {
            c.SetLastError(ERROR_FILE_EXISTS);
            return false;
        }
        if (dst.needMaterializeParents && !WceVfsX64::MaterializeParents(dst.hostPath)) {
            c.SetLastError(GetLastError());
            return false;
        }
        return Result(c, CopyFileW(src.hostPath.c_str(), dst.hostPath.c_str(), fail != 0));
    });
    reg(166, "GetFileAttributesW", [this](GuestCpu& c, U p) -> DWORD {
        auto r = Vfs().Resolve(ReadWide(mem_, p), VfsIntent::Lookup);
        if (r.win32Error != ERROR_SUCCESS) {
            c.SetLastError(r.win32Error);
            return INVALID_FILE_ATTRIBUTES;
        }
        if (r.isSynthetic) {
            c.SetLastError(0);
            return r.virtualAttrs ? r.virtualAttrs : FILE_ATTRIBUTE_DIRECTORY;
        }
        DWORD attr = GetFileAttributesW(r.hostPath.c_str());
        if (attr == INVALID_FILE_ATTRIBUTES && r.isMountPoint && r.virtualAttrs) {
            c.SetLastError(0);
            return r.virtualAttrs;
        }
        if (attr != INVALID_FILE_ATTRIBUTES && r.isMountPoint && r.virtualAttrs) {
            attr |= r.virtualAttrs;
        }
        Result(c, attr != INVALID_FILE_ATTRIBUTES);
        return attr;
    });
    reg(1237, "GetFileAttributesExW", [this](GuestCpu& c, U p, U level, U dst) {
        if (level || !dst) {
            c.SetLastError(ERROR_INVALID_PARAMETER);
            return false;
        }
        auto r = Vfs().Resolve(ReadWide(mem_, p), VfsIntent::Lookup);
        if (r.win32Error != ERROR_SUCCESS) {
            c.SetLastError(r.win32Error);
            return false;
        }
        WIN32_FILE_ATTRIBUTE_DATA data{};
        if (r.isSynthetic) {
            data.dwFileAttributes = r.virtualAttrs ? r.virtualAttrs : FILE_ATTRIBUTE_DIRECTORY;
            c.SetLastError(0);
            return mem_.WriteBytes(dst, &data, sizeof data);
        }
        BOOL ok = GetFileAttributesExW(r.hostPath.c_str(), GetFileExInfoStandard, &data);
        if (!ok && r.isMountPoint && r.virtualAttrs) {
            data = {};
            data.dwFileAttributes = r.virtualAttrs;
            c.SetLastError(0);
            return mem_.WriteBytes(dst, &data, sizeof data);
        }
        if (ok && r.isMountPoint && r.virtualAttrs) {
            data.dwFileAttributes |= r.virtualAttrs;
        }
        return Result(c, ok) && mem_.WriteBytes(dst, &data, sizeof data);
    });
    reg(162, "GetTempPathW", [this](GuestCpu& c, U cap, U dst) {
        std::wstring path;
        if (Vfs().UseHostPathOutput()) {
            path = Vfs().TempDir();
            if (!path.empty() && path.back() != L'\\') path.push_back(L'\\');
        } else {
            path = L"\\Temp\\";
        }
        U n = U(path.size());
        if (!n) {
            c.SetLastError(ERROR_PATH_NOT_FOUND);
            return 0u;
        }
        if (!dst || cap <= n) return n + 1;
        c.SetLastError(0);
        return mem_.WriteBytes(dst, path.c_str(), 2 * (n + 1)) ? n : 0;
    });
    reg(1234, "GetTempFileNameW", [this](GuestCpu& c, U dir, U prefix, U unique, U dst) -> UINT {
        if (!dst) {
            c.SetLastError(ERROR_INVALID_PARAMETER);
            return 0u;
        }
        auto r = Vfs().Resolve(ReadWide(mem_, dir), VfsIntent::Lookup);
        if (r.win32Error != ERROR_SUCCESS) {
            c.SetLastError(r.win32Error);
            return 0u;
        }
        if (r.mountKind == VfsMountKind::Synthetic && r.hostPath.empty()) {
            c.SetLastError(ERROR_ACCESS_DENIED);
            return 0u;
        }
        std::wstring hostDir = r.hostPath;
        if (r.mountKind == VfsMountKind::Overlay && r.normalizedVfsPath == L"\\") {
            hostDir = Vfs().VirtualRootDir();
            WceVfsX64::MaterializeParents(hostDir + L"\\_");
        } else if (r.mountKind == VfsMountKind::Overlay && !r.existsInUpper && r.existsInLower && r.lowerIsDir) {
            hostDir = Vfs().VirtualRootDir() + r.normalizedVfsPath;
            WceVfsX64::MaterializeParents(hostDir + L"\\_");
        } else if (r.mountKind == VfsMountKind::Direct && r.isMountPoint && !hostDir.empty()) {
            WceVfsX64::MaterializeParents(hostDir + L"\\_");
        }
        wchar_t hostOut[MAX_PATH]{};
        UINT n = GetTempFileNameW(hostDir.c_str(), ReadWide(mem_, prefix).c_str(), unique, hostOut);
        if (!Result(c, n != 0)) return 0u;
        std::wstring vfsOut = Vfs().HostToVfs(hostOut, false);
        if (vfsOut.size() >= MAX_PATH) vfsOut.resize(MAX_PATH - 1);
        return mem_.WriteBytes(dst, vfsOut.c_str(), 2 * (vfsOut.size() + 1)) ? n : 0u;
    });
    reg(167, "FindFirstFileW", [this](GuestCpu& c, U p, U dst) -> U {
        if (!dst) {
            c.SetLastError(ERROR_INVALID_PARAMETER);
            return UINT32_MAX;
        }
        CeFindData32 out{};
        DWORD err = ERROR_SUCCESS;
        U id = Vfs().FindFirstFileEx(ReadWide(mem_, p), 0u, out, 0u, err);
        if (id == UINT32_MAX) {
            c.SetLastError(err);
            return UINT32_MAX;
        }
        if (!mem_.WriteBytes(dst, &out, sizeof out)) {
            DWORD closeErr{};
            Vfs().FindClose(id, closeErr);
            c.SetLastError(ERROR_NOACCESS);
            return UINT32_MAX;
        }
        c.SetLastError(0);
        return id;
    });
    reg(181, "FindNextFileW", [this](GuestCpu& c, U id, U dst) {
        if (!dst) {
            c.SetLastError(ERROR_INVALID_PARAMETER);
            return false;
        }
        CeFindData32 out{};
        DWORD err = ERROR_SUCCESS;
        if (!Vfs().FindNextFile(id, out, err)) {
            c.SetLastError(err);
            return false;
        }
        if (!mem_.WriteBytes(dst, &out, sizeof out)) {
            c.SetLastError(ERROR_NOACCESS);
            return false;
        }
        c.SetLastError(0);
        return true;
    });
    reg(180, "FindClose", [this](GuestCpu& c, U id) {
        DWORD err = ERROR_SUCCESS;
        if (!Vfs().FindClose(id, err)) {
            c.SetLastError(err);
            return false;
        }
        c.SetLastError(0);
        return true;
    });
    reg(548, "CreateFileMappingW", [this, file](GuestCpu& c, U id, U, U prot, U high, U size, U name) {
        std::lock_guard lock(map_mutex_);
        auto key = ReadWide(mem_, name);
        auto obj = key.empty() ? nullptr : mappings_[key].lock();
        if (obj)
            c.SetLastError(ERROR_ALREADY_EXISTS);
        else {
            obj = std::make_shared<MappingObj>();
            if (id != UINT32_MAX) {
                obj->file = file(c, id);
                if (!obj->file) return 0u;
                if (!size) {
                    LARGE_INTEGER n{};
                    if (!Result(c, GetFileSizeEx(obj->file->value, &n))) return 0u;
                    size = n.LowPart;
                    high = U(n.HighPart);
                }
            }
            if (high || !size || size > 0x60000000 || (prot != PAGE_READWRITE && prot != PAGE_READONLY)) {
                c.SetLastError(id != UINT32_MAX && !size && !high ? ERROR_FILE_INVALID : ERROR_INVALID_PARAMETER);
                return 0u;
            }
            obj->size = size;
            obj->writable = prot == PAGE_READWRITE;
            if (!key.empty()) mappings_[key] = obj;
            c.SetLastError(0);
        }
        auto h = std::make_shared<Handle>(nullptr, Handle::Mapping);
        h->mapping = obj;
        return Insert(h);
    });
    reg(549, "MapViewOfFile", [this](GuestCpu& c, U id, U access, U high, U off, U n) {
        auto h = Lookup(id);
        if (!h || !h->mapping) {
            c.SetLastError(ERROR_INVALID_HANDLE);
            return 0u;
        }
        std::lock_guard lock(map_mutex_);
        auto& obj = *h->mapping;
        if (high || off >= obj.size || n > obj.size - off || (off & 65535)) {
            c.SetLastError(ERROR_INVALID_PARAMETER);
            return 0u;
        }
        bool write = (access & FILE_MAP_WRITE) != 0;
        if (write && !obj.writable) {
            c.SetLastError(ERROR_ACCESS_DENIED);
            return 0u;
        }
        if (!obj.refs) {
            obj.base = mem_.Allocate(obj.size, kRead | kWrite);
            if (!obj.base) {
                c.SetLastError(ERROR_NOT_ENOUGH_MEMORY);
                return 0u;
            }
            if (!obj.Load(mem_)) {
                mem_.Free(obj.base);
                c.SetLastError(ERROR_READ_FAULT);
                return 0u;
            }
            if (!obj.writable) mem_.Protect(obj.base, obj.size, kRead);
        }
        views_[obj.base + off].push_back({h->mapping, off, n ? n : obj.size - off, write});
        if (!obj.file && write) obj.snapshot_pending = true;
        ++obj.refs;
        return obj.base + off;
    });
    reg(550, "UnmapViewOfFile", [this](GuestCpu& c, U va) {
        std::lock_guard lock(map_mutex_);
        auto it = views_.find(va);
        if (it == views_.end()) {
            c.SetLastError(ERROR_INVALID_ADDRESS);
            return false;
        }
        auto view = it->second.back();
        it->second.pop_back();
        if (it->second.empty()) views_.erase(it);
        auto& obj = *view.obj;
        bool ok = true;
        if (obj.file && view.writable) {
            ok = obj.TransferRange(mem_, view.offset, view.length, true);
        } else if (obj.refs == 1 && obj.snapshot_pending) {
            // A writable alias may have been unmapped before the final reader.
            obj.snapshot_pending = false;
            obj.saved.resize(obj.size);
            ok = mem_.ReadBytes(obj.base, obj.saved.data(), obj.size);
        }
        if (!--obj.refs) mem_.Free(obj.base);
        if (!ok) c.SetLastError(ERROR_WRITE_FAULT);
        return ok;
    });
}

namespace {
constexpr wchar_t store[] = L"Software\\WCECL\\VirtualStore\\HKLM";
std::wstring JoinKey(const std::wstring& parent, const std::wstring& child) {
    if (parent.empty() || child.empty()) return parent + child;
    return parent + L"\\" + child;
}
bool Root(U id) { return id >= 0x80000000 && id <= 0x80000003; }
struct IgnoreCase {
    bool operator()(const std::wstring& a, const std::wstring& b) const {
        return _wcsicmp(a.c_str(), b.c_str()) < 0;
    }
};
using Entries = std::map<std::wstring, DWORD, IgnoreCase>;
LSTATUS Collect(HKEY key, bool values, Entries& entries) {
    if (!key) return ERROR_SUCCESS;
    wchar_t buf[16384];
    for (DWORD i = 0;; ++i) {
        DWORD len = DWORD(std::size(buf)), bytes{};
        auto rc = values ? RegEnumValueW(key, i, buf, &len, nullptr, nullptr, nullptr, &bytes)
                         : RegEnumKeyExW(key, i, buf, &len, nullptr, nullptr, nullptr, nullptr);
        if (rc == ERROR_NO_MORE_ITEMS) return ERROR_SUCCESS;
        if (rc) return rc;
        entries.try_emplace(std::wstring(buf, len), bytes);
    }
}
} // namespace

void MinimalHle::RegisterRegistry() {
    auto reg = [this](uint16_t ord, const char* name, auto fn) {
        loader_.RegisterFunction(ord, name, [this, call = BindApi(fn)](GuestCpu& c) {
            std::lock_guard lock(reg_mutex_);
            call(c);
        });
    };
    auto key = [this](U id) -> Ref {
        if (!Root(id)) {
            auto h = Lookup(id);
            if (!h || h->kind != Handle::Key) return {};
            // Another open handle may have created the overlay since this key was opened.
            if (h->is_hklm && !h->overlay) {
                auto path = JoinKey(store, h->hklm_subkey);
                RegOpenKeyExW(HKEY_CURRENT_USER, path.c_str(), 0, h->rights, &h->overlay);
            }
            return h;
        }
        auto h = std::make_shared<Handle>(reinterpret_cast<HKEY>(intptr_t(int32_t(id))), Handle::Key);
        h->predefined = true;
        h->is_hklm = id == 0x80000002;
        if (h->is_hklm) RegOpenKeyExW(HKEY_CURRENT_USER, store, 0, KEY_READ | KEY_WRITE, &h->overlay);
        return h;
    };
    auto put = [this](U dst, DWORD n) { return !dst || mem_.WriteBytes(dst, &n, 4); };
    auto open = [this, key, put](U id, U path, U access, U dst, U disp, bool create) -> LSTATUS {
        auto parent = key(id);
        if (!parent) return ERROR_INVALID_HANDLE;
        if (!dst || !put(dst, 0)) return ERROR_INVALID_PARAMETER;
        auto sub = ReadWide(mem_, path);
        auto h = std::make_shared<Handle>(nullptr, Handle::Key);
        h->is_hklm = parent->is_hklm;
        h->hklm_subkey = JoinKey(parent->hklm_subkey, sub);
        auto root = h->is_hklm ? HKEY_LOCAL_MACHINE : parent->Native();
        auto name = h->is_hklm ? h->hklm_subkey.c_str() : sub.c_str();
        auto overlay = JoinKey(store, h->hklm_subkey);
        DWORD disposition = REG_OPENED_EXISTING_KEY;
        HKEY native{};
        REGSAM rights = access ? access : KEY_READ | KEY_WRITE;
        h->rights = rights;
        if (h->is_hklm) RegOpenKeyExW(HKEY_CURRENT_USER, overlay.c_str(), 0, rights, &h->overlay);
        LSTATUS rc;
        if (create && !h->overlay) {
            rc = RegCreateKeyExW(root, name, 0, nullptr, 0, rights, nullptr, &native, &disposition);
            if (rc == ERROR_ACCESS_DENIED && h->is_hklm)
                rc = RegCreateKeyExW(HKEY_CURRENT_USER, overlay.c_str(), 0, nullptr, 0, rights, nullptr,
                                     &h->overlay, &disposition);
        } else
            rc = RegOpenKeyExW(root, name, 0, rights, &native);
        if (!native && (h->overlay || (rc == ERROR_ACCESS_DENIED && (!access || h->is_hklm))))
            rc = RegOpenKeyExW(root, name, 0, KEY_READ, &native);
        if (rc && !h->overlay) return rc;
        h->value = native;
        if (!put(disp, disposition)) return ERROR_NOACCESS;
        const auto handle = Insert(h);
        if (put(dst, handle)) return ERROR_SUCCESS;
        std::lock_guard lock(mutex_);
        handles_.erase(handle);
        return ERROR_NOACCESS;
    };
    reg(461, "RegOpenKeyExW",
        [open](U id, U path, U, U access, U dst) { return open(id, path, access, dst, 0, false); });
    reg(456, "RegCreateKeyExW", [open](U id, U path, U, U, U, U access, U, U dst, U disp) {
        return open(id, path, access, dst, disp, true);
    });
    reg(455, "RegCloseKey", [this, key](U id) {
        if (Root(id)) return ERROR_SUCCESS;
        if (!key(id)) return ERROR_INVALID_HANDLE;
        std::lock_guard lock(mutex_);
        handles_.erase(id);
        return ERROR_SUCCESS;
    });
    reg(457, "RegDeleteKeyW", [this, key](U id, U path) -> LSTATUS {
        auto h = key(id);
        if (!h) return ERROR_INVALID_HANDLE;
        auto sub = ReadWide(mem_, path);
        if (sub.empty()) return ERROR_INVALID_PARAMETER;
        if (h->is_hklm) {
            auto overlay = JoinKey(store, JoinKey(h->hklm_subkey, sub));
            auto rc = RegDeleteKeyW(HKEY_CURRENT_USER, overlay.c_str());
            if (rc != ERROR_FILE_NOT_FOUND && rc != ERROR_PATH_NOT_FOUND) return rc;
        }
        return h->value ? RegDeleteKeyW(h->Native(), sub.c_str()) : ERROR_FILE_NOT_FOUND;
    });
    auto change = [this, key](U id, U name, U type, U data, U n, bool remove) -> LSTATUS {
        auto h = key(id);
        if (!h) return ERROR_INVALID_HANDLE;
        if (!(h->rights & KEY_SET_VALUE)) return ERROR_ACCESS_DENIED;
        auto s = ReadWide(mem_, name);
        if (n > 64 * 1024 * 1024) return ERROR_NOT_ENOUGH_MEMORY;
        std::vector<BYTE> buf(n);
        if (n && !mem_.ReadBytes(data, buf.data(), n)) return ERROR_NOACCESS;
        auto apply = [&](HKEY k) {
            return remove ? RegDeleteValueW(k, s.c_str())
                          : RegSetValueExW(k, s.c_str(), 0, type, buf.data(), n);
        };
        if (h->overlay) {
            auto rc = apply(h->overlay);
            if (!remove || rc != ERROR_FILE_NOT_FOUND || !h->value) return rc;
        }
        auto rc = apply(h->Native());
        if (rc != ERROR_ACCESS_DENIED || !h->is_hklm || h->overlay) return rc;
        auto path = JoinKey(store, h->hklm_subkey);
        rc = RegCreateKeyExW(HKEY_CURRENT_USER, path.c_str(), 0, nullptr, 0, KEY_READ | KEY_WRITE, nullptr,
                             &h->overlay, nullptr);
        return rc ? rc : apply(h->overlay);
    };
    reg(464, "RegSetValueExW",
        [change](U id, U name, U, U type, U data, U n) { return change(id, name, type, data, n, false); });
    reg(458, "RegDeleteValueW", [change](U id, U name) { return change(id, name, 0, 0, 0, true); });
    auto query = [this, put](Ref h, const std::wstring& name, U type, U data, U size) -> LSTATUS {
        if (!h) return ERROR_INVALID_HANDLE;
        DWORD cap{}, n{}, t{};
        if ((data && !size) || (size && !mem_.ReadBytes(size, &cap, 4))) return ERROR_INVALID_PARAMETER;
        auto k = h->overlay ? h->overlay : h->Native();
        auto rc = RegQueryValueExW(k, name.c_str(), nullptr, &t, nullptr, &n);
        if (rc == ERROR_FILE_NOT_FOUND && h->overlay && h->value) {
            k = h->Native();
            rc = RegQueryValueExW(k, name.c_str(), nullptr, &t, nullptr, &n);
        }
        if (rc) return rc;
        if (!put(type, t) || !put(size, n)) return ERROR_NOACCESS;
        if (!data || !n) return ERROR_SUCCESS;
        if (n > cap) return ERROR_MORE_DATA;
        std::vector<BYTE> buf(n);
        rc = RegQueryValueExW(k, name.c_str(), nullptr, &t, buf.data(), &n);
        if (!put(size, n) || (!rc && !mem_.WriteBytes(data, buf.data(), n))) return ERROR_NOACCESS;
        return rc;
    };
    reg(463, "RegQueryValueExW", [this, key, query](U id, U name, U, U type, U data, U size) {
        return query(key(id), ReadWide(mem_, name), type, data, size);
    });
    auto collect = [](Ref h, bool values, Entries& entries) -> LSTATUS {
        if (!h) return ERROR_INVALID_HANDLE;
        auto rc = Collect(h->overlay, values, entries);
        return rc ? rc : Collect(h->Native(), values, entries);
    };
    reg(459, "RegEnumValueW",
        [this, key, collect, query, put](U id, U index, U name, U len, U, U type, U data, U size) -> LSTATUS {
            auto h = key(id);
            Entries entries;
            auto rc = collect(h, true, entries);
            if (rc) return rc;
            if (index >= entries.size()) return ERROR_NO_MORE_ITEMS;
            auto& s = std::next(entries.begin(), index)->first;
            DWORD cap{};
            if (!mem_.ReadBytes(len, &cap, 4)) return ERROR_INVALID_PARAMETER;
            if (cap <= s.size()) return ERROR_MORE_DATA;
            if (!mem_.WriteBytes(name, s.c_str(), 2 * (s.size() + 1)) || !put(len, DWORD(s.size())))
                return ERROR_NOACCESS;
            return query(h, s, type, data, size);
        });
    reg(460, "RegEnumKeyExW",
        [this, key, collect, put](U id, U index, U name, U len, U, U cls, U clsLen, U lastWrite) -> LSTATUS {
            auto h = key(id);
            Entries entries;
            auto rc = collect(h, false, entries);
            if (rc) return rc;
            if (index >= entries.size()) return ERROR_NO_MORE_ITEMS;
            auto& s = std::next(entries.begin(), index)->first;
            DWORD cap{};
            if (!len || !mem_.ReadBytes(len, &cap, 4)) return ERROR_INVALID_PARAMETER;
            if (cap <= s.size()) return ERROR_MORE_DATA;
            if (!mem_.WriteBytes(name, s.c_str(), 2 * (s.size() + 1)) || !put(len, DWORD(s.size())))
                return ERROR_NOACCESS;
            if (cls && clsLen) {
                DWORD ccap{};
                if (mem_.ReadBytes(clsLen, &ccap, 4) && ccap > 0) {
                    wchar_t z = 0;
                    mem_.WriteBytes(cls, &z, 2);
                    put(clsLen, 0);
                }
            }
            if (lastWrite) {
                FILETIME ft{};
                mem_.WriteBytes(lastWrite, &ft, sizeof ft);
            }
            return ERROR_SUCCESS;
        });
    reg(1152, "RegFlushKey", [key](U id) -> LSTATUS {
        auto h = key(id);
        if (!h) return ERROR_INVALID_HANDLE;
        LSTATUS rc = ERROR_SUCCESS;
        if (h->overlay) rc = RegFlushKey(h->overlay);
        if (h->Native()) {
            LSTATUS rc2 = RegFlushKey(h->Native());
            if (!rc) rc = rc2;
        }
        return rc;
    });
    reg(1478, "RegSaveKey", [](U, U, U) -> LSTATUS { return ERROR_CALL_NOT_IMPLEMENTED; });
    reg(462, "RegQueryInfoKeyW",
        [this, key, put, collect](U id, U cls, U clsLen, U, U sub, U maxSub, U maxClass, U count, U maxName,
                                  U maxData, U security, U time) -> LSTATUS {
            auto h = key(id);
            Entries keys, values;
            auto rc = collect(h, false, keys);
            if (!rc) rc = collect(h, true, values);
            if (rc) return rc;
            DWORD a{}, b{}, d{}, classMax{}, sec{}, len = 256;
            FILETIME stamp{};
            wchar_t buf[256]{};
            rc = RegQueryInfoKeyW(h->overlay ? h->overlay : h->Native(), buf, &len, nullptr, nullptr, nullptr,
                                  &classMax, nullptr, nullptr, nullptr, &sec, &stamp);
            if (rc) return rc;
            for (auto& item : keys)
                a = std::max(a, DWORD(item.first.size()));
            for (auto& [s, n] : values) {
                b = std::max(b, DWORD(s.size()));
                d = std::max(d, n);
            }
            if (cls) {
                DWORD cap{};
                if (!mem_.ReadBytes(clsLen, &cap, 4)) return ERROR_INVALID_PARAMETER;
                if (cap <= len) return ERROR_MORE_DATA;
                if (!mem_.WriteBytes(cls, buf, 2 * (len + 1))) return ERROR_NOACCESS;
            }
            return put(clsLen, len) && put(sub, DWORD(keys.size())) && put(maxSub, a) &&
                           put(maxClass, classMax) && put(count, DWORD(values.size())) && put(maxName, b) &&
                           put(maxData, d) && put(security, sec) &&
                           (!time || mem_.WriteBytes(time, &stamp, sizeof stamp))
                       ? ERROR_SUCCESS
                       : ERROR_NOACCESS;
        });
}
} // namespace wcecl
