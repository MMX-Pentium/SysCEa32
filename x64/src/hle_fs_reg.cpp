#include "hle_handle.h"
#include "abi_marshal.h"
#include "wce_vfs_rules.h"
#include <algorithm>
#include <cwchar>

namespace wcecl {
namespace {
using U = uint32_t;
struct CeFindData {
    WIN32_FILE_ATTRIBUTE_DATA data;
    DWORD oid;
    wchar_t name[MAX_PATH];
};
static_assert(sizeof(WIN32_FILE_ATTRIBUTE_DATA) == 36);
static_assert(sizeof(CeFindData) == 560 && offsetof(CeFindData, name) == 40);

bool FindResult(GuestCpu& c, HANDLE h, U dst, WIN32_FIND_DATAW* first = nullptr) {
    WIN32_FIND_DATAW next{};
    for (;;) {
        if (!first && !FindNextFileW(h, &next)) {
            c.SetLastError(GetLastError());
            return false;
        }
        auto& data = first ? *first : next;
        first = nullptr;
        if (!wcscmp(data.cFileName, L".") || !wcscmp(data.cFileName, L"..")) continue;
        CeFindData out{};
        memcpy(&out.data, &data, sizeof out.data);
        wcscpy_s(out.name, data.cFileName);
        bool ok = c.Memory().WriteBytes(dst, &out, sizeof out);
        c.SetLastError(ok ? 0 : ERROR_NOACCESS);
        return ok;
    }
}
std::wstring Temp() {
    wchar_t buf[MAX_PATH + 1]{};
    auto n = GetTempPathW(MAX_PATH + 1, buf);
    return n <= MAX_PATH ? buf : L"";
}
bool Result(GuestCpu& c, BOOL ok) {
    c.SetLastError(ok ? 0 : GetLastError());
    return ok != 0;
}
} // namespace

std::wstring MinimalHle::Path(U addr, bool for_write) {
    auto s = ReadWide(mem_, addr);
    if (s.empty()) return {};
    // Some CE apps build file:/// + GetModuleFileNameW() and unescape to /C:/... or \C:\...
    if (s.size() >= 3 && (s[0] == L'\\' || s[0] == L'/') &&
        ((s[1] >= L'A' && s[1] <= L'Z') || (s[1] >= L'a' && s[1] <= L'z')) &&
        s[2] == L':' && (s.size() == 3 || s[3] == L'\\' || s[3] == L'/')) {
        s.erase(0, 1);
        if (s.size() == 2) s.push_back(L'\\');
    }
    std::filesystem::path p(s);
    if (!p.is_absolute() && p.has_root_directory()) {
        // Some CE callers strip the drive from GetModuleFileNameW.
        const auto prefix = directory_.root_directory() / directory_.relative_path();
        const auto& root = prefix.native();
        if (!root.empty() && !_wcsnicmp(s.c_str(), root.c_str(), root.size()) &&
            (s.size() == root.size() || s[root.size()] == L'\\'))
            return (directory_.root_name() / p).wstring();
    }
    auto roots = wcecl::vfs::VfsRoots::FromEnvironment(directory_.wstring());
    auto resolved = wcecl::vfs::ResolvePath(roots, s);
    if (for_write) {
        if (resolved.kind == wcecl::vfs::MountKind::Direct ||
            resolved.kind == wcecl::vfs::MountKind::Overlay) {
            wcecl::vfs::EnsureDirectoryTree(roots.wcecl_root);
        }
        return wcecl::vfs::SelectForWrite(resolved, false);
    }
    return wcecl::vfs::SelectForRead(resolved);
}

struct MinimalHle::MappingObj {
    Ref file;
    U size{}, base{}, refs{};
    bool writable{}, dirty{};
    std::vector<BYTE> saved;

    bool Transfer(GuestMemory& mem, bool write) {
        if (!file) {
            if (write) saved.resize(size);
            if (saved.empty()) return true;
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
            if (!ok || done < n) break;
            off += done;
        }
        SetFilePointerEx(h, old, nullptr, FILE_BEGIN);
        return ok && (!write || FlushFileBuffers(h));
    }
};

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
        bool creating = disposition == CREATE_NEW || disposition == CREATE_ALWAYS ||
                        disposition == OPEN_ALWAYS;
        auto path = Path(r[0], creating);
        SetLastError(0);
        auto file = CreateFileW(path.c_str(), r[1], r[2], nullptr, disposition, flags & ~FILE_FLAG_OVERLAPPED,
                                nullptr);
        if (file == INVALID_HANDLE_VALUE) {
            c.SetLastError(GetLastError());
            r[0] = UINT32_MAX;
        } else {
            c.SetLastError(GetLastError());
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
    reg(160, "CreateDirectoryW",
        [this](GuestCpu& c, U p) { return Result(c, CreateDirectoryW(Path(p, true).c_str(), nullptr)); });
    reg(161, "RemoveDirectoryW",
        [this](GuestCpu& c, U p) { return Result(c, RemoveDirectoryW(Path(p).c_str())); });
    reg(165, "DeleteFileW",
        [this](GuestCpu& c, U p) { return Result(c, DeleteFileW(Path(p).c_str())); });
    reg(163, "MoveFileW",
        [this](GuestCpu& c, U a, U b) { return Result(c, MoveFileW(Path(a).c_str(), Path(b, true).c_str())); });
    reg(164, "CopyFileW", [this](GuestCpu& c, U a, U b, U fail) {
        return Result(c, CopyFileW(Path(a).c_str(), Path(b, true).c_str(), fail != 0));
    });
    reg(166, "GetFileAttributesW", [this](GuestCpu& c, U p) {
        auto attr = GetFileAttributesW(Path(p).c_str());
        Result(c, attr != INVALID_FILE_ATTRIBUTES);
        return attr;
    });
    reg(1237, "GetFileAttributesExW", [this](GuestCpu& c, U p, U level, U dst) {
        WIN32_FILE_ATTRIBUTE_DATA data{};
        if (level) {
            c.SetLastError(ERROR_INVALID_PARAMETER);
            return false;
        }
        return Result(c, GetFileAttributesExW(Path(p).c_str(), GetFileExInfoStandard, &data)) &&
               mem_.WriteBytes(dst, &data, sizeof data);
    });
    reg(162, "GetTempPathW", [this](GuestCpu& c, U cap, U dst) {
        auto path = Temp();
        U n = U(path.size());
        if (!n) {
            c.SetLastError(GetLastError());
            return 0u;
        }
        if (cap <= n) return n + 1;
        c.SetLastError(0);
        return mem_.WriteBytes(dst, path.c_str(), 2 * (n + 1)) ? n : 0;
    });
    reg(1234, "GetTempFileNameW", [this](GuestCpu& c, U dir, U prefix, U unique, U dst) {
        wchar_t buf[MAX_PATH]{};
        auto n = GetTempFileNameW(Path(dir).c_str(), ReadWide(mem_, prefix).c_str(), unique, buf);
        return Result(c, n != 0) && mem_.WriteBytes(dst, buf, 2 * (wcslen(buf) + 1)) ? n : 0;
    });
    reg(167, "FindFirstFileW", [this](GuestCpu& c, U p, U dst) {
        auto raw = ReadWide(mem_, p);
        auto roots = wcecl::vfs::VfsRoots::FromEnvironment(directory_.wstring());
        auto resolved = wcecl::vfs::ResolvePath(roots, raw);
        auto try_open = [&](const std::wstring& pattern) -> uint32_t {
            if (pattern.empty()) return UINT32_MAX;
            WIN32_FIND_DATAW data{};
            auto h = FindFirstFileW(pattern.c_str(), &data);
            if (h == INVALID_HANDLE_VALUE) return UINT32_MAX;
            auto ref = std::make_shared<Handle>(h, Handle::Find);
            if (FindResult(c, h, dst, &data)) return Insert(ref);
            return UINT32_MAX;
        };
        auto primary = Path(p);
        uint32_t id = try_open(primary);
        if (id != UINT32_MAX) return id;
        DWORD err = GetLastError();
        if (resolved.kind == wcecl::vfs::MountKind::Overlay && !resolved.fallback.empty() &&
            resolved.fallback != primary) {
            id = try_open(resolved.fallback);
            if (id != UINT32_MAX) return id;
        }
        c.SetLastError(err == ERROR_FILE_NOT_FOUND ? ERROR_NO_MORE_FILES : err);
        return UINT32_MAX;
    });
    reg(181, "FindNextFileW", [this](GuestCpu& c, U id, U dst) {
        auto h = Lookup(id);
        if (!h || h->kind != Handle::Find) {
            c.SetLastError(ERROR_INVALID_HANDLE);
            return false;
        }
        return FindResult(c, h->value, dst);
    });
    reg(180, "FindClose", [this](GuestCpu& c, U id) {
        auto h = Lookup(id);
        if (!h || h->kind != Handle::Find) {
            c.SetLastError(ERROR_INVALID_HANDLE);
            return false;
        }
        std::lock_guard lock(mutex_);
        return handles_.erase(id) != 0;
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
                c.SetLastError(ERROR_INVALID_PARAMETER);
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
            if (!obj.Transfer(mem_, false)) {
                mem_.Free(obj.base);
                c.SetLastError(ERROR_READ_FAULT);
                return 0u;
            }
            if (!obj.writable) mem_.Protect(obj.base, obj.size, kRead);
        }
        obj.dirty |= write;
        ++obj.refs;
        auto& view = views_[obj.base + off];
        view.first = h->mapping;
        ++view.second;
        return obj.base + off;
    });
    reg(550, "UnmapViewOfFile", [this](GuestCpu& c, U va) {
        std::lock_guard lock(map_mutex_);
        auto it = views_.find(va);
        if (it == views_.end()) {
            c.SetLastError(ERROR_INVALID_ADDRESS);
            return false;
        }
        auto obj = it->second.first;
        // Only the last pagefile view needs a snapshot for subsequent maps.
        if (obj->dirty && (obj->file || obj->refs == 1) && !obj->Transfer(mem_, true)) {
            c.SetLastError(ERROR_WRITE_FAULT);
            return false;
        }
        if (!--it->second.second) views_.erase(it);
        if (!--obj->refs) {
            mem_.Free(obj->base);
            obj->dirty = false;
        }
        return true;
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
