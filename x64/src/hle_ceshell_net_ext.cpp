#define _WINSOCK_DEPRECATED_NO_WARNINGS
#include <winsock2.h>
#include <ws2tcpip.h>
#include <ws2spi.h>
#include "hle_gui_state.h"
#include "hle_handle.h"
#include "wce_vfs_x64.h"
#include <shellapi.h>
#include <shlobj.h>
#include <objbase.h>
#include <tlhelp32.h>
#include <algorithm>
#include <cstddef>
#include <cwchar>
#include <cwctype>
#include <cstring>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <type_traits>
#include <vector>
#include <cstdint>

namespace wcecl {
namespace {

constexpr USHORT kPidlMagic = 0xce52;
constexpr size_t kMaxGuestChars = 32768;

struct ShellExt {
    std::mutex mutex;
    std::set<U> pidls;
};

std::wstring ReadGuestWide(GuestMemory& mem, U va, size_t maxChars = kMaxGuestChars) {
    std::wstring s;
    if (!va) return s;
    U pos = va;
    for (size_t i = 0; i < maxChars; ++i) {
        wchar_t ch = 0;
        if (!mem.ReadBytes(pos, &ch, 2) || !ch) break;
        s.push_back(ch);
        if (pos > UINT32_MAX - 2) break;
        pos += 2;
    }
    return s;
}

bool WriteGuestWide(GuestMemory& mem, U va, size_t maxChars, const std::wstring& s) {
    if (!va || !maxChars) return true;
    size_t n = std::min(s.size(), maxChars - 1);
    std::vector<wchar_t> buf(n + 1, 0);
    if (n) std::memcpy(buf.data(), s.data(), n * sizeof(wchar_t));
    return mem.WriteBytes(va, buf.data(), buf.size() * sizeof(wchar_t));
}

bool WriteGuestWideExact(GuestMemory& mem, U va, const std::wstring& s) {
    return WriteGuestWide(mem, va, s.size() + 1, s);
}

std::vector<std::wstring> ReadDoubleNullWide(GuestMemory& mem, U va) {
    std::vector<std::wstring> out;
    if (!va) return out;
    U pos = va;
    for (size_t item = 0; item < 1024; ++item) {
        std::wstring s;
        bool done = false;
        for (size_t i = 0; i < kMaxGuestChars; ++i) {
            wchar_t ch = 0;
            if (!mem.ReadBytes(pos, &ch, 2)) return out;
            if (pos > UINT32_MAX - 2) return out;
            pos += 2;
            if (!ch) {
                done = true;
                break;
            }
            s.push_back(ch);
        }
        if (!done) return out;
        if (s.empty()) break;
        out.push_back(std::move(s));
    }
    return out;
}

bool IsSep(wchar_t c) { return c == L'\\' || c == L'/'; }
wchar_t LowerCh(wchar_t c) { return (c >= L'A' && c <= L'Z') ? wchar_t(c + 32) : c; }

std::wstring LowerText(std::wstring s) {
    for (auto& c : s) c = LowerCh(c);
    return s;
}

bool ReadPidlPath(GuestMemory& mem, U pidl, std::wstring& out) {
    out.clear();
    if (!pidl) return false;
    WORD cb = 0, magic = 0;
    if (!mem.ReadBytes(pidl, &cb, 2)) return false;
    if (!cb) return true;
    if (cb < 6 || cb > WORD(4 + 260 * sizeof(wchar_t)) || (cb & 1)) return false;
    if (!mem.ReadBytes(pidl + 2, &magic, 2) || magic != kPidlMagic) return false;
    WORD zero = 0;
    if (!mem.ReadBytes(pidl + cb, &zero, 2) || zero) return false;
    size_t chars = (cb - 4) / sizeof(wchar_t);
    if (!chars) return false;
    U pos = pidl + 4;
    bool ended = false;
    for (size_t i = 0; i < chars; ++i) {
        wchar_t ch = 0;
        if (pos > UINT32_MAX - 2 || !mem.ReadBytes(pos, &ch, 2)) return false;
        pos += 2;
        if (!ch) {
            if (i != chars - 1) return false;
            ended = true;
            break;
        }
        out.push_back(ch);
    }
    return ended;
}

U MakePidl(GuestMemory& mem, GuestHeap& heap, ShellExt& sh, const std::wstring& path) {
    if (path.size() >= 260) return 0;
    WORD cb = WORD(4 + (path.size() + 1) * sizeof(wchar_t));
    U total = U(cb) + 2;
    U p = 0;
    {
        std::lock_guard lock(sh.mutex);
        p = heap.Alloc(total);
        if (!p) return 0;
        std::vector<BYTE> buf(total, 0);
        std::memcpy(buf.data(), &cb, 2);
        WORD magic = kPidlMagic;
        std::memcpy(buf.data() + 2, &magic, 2);
        if (!path.empty())
            std::memcpy(buf.data() + 4, path.data(), path.size() * sizeof(wchar_t));
        if (!mem.WriteBytes(p, buf.data(), total)) {
            heap.Free(p);
            return 0;
        }
        sh.pidls.insert(p);
    }
    return p;
}

void FreePidl(GuestHeap& heap, ShellExt& sh, U pidl) {
    if (!pidl) return;
    std::lock_guard lock(sh.mutex);
    if (sh.pidls.erase(pidl)) heap.Free(pidl);
}

std::wstring CanonicalText(const std::wstring& input) {
    std::wstring prefix;
    size_t read = 0;
    bool rooted = false, unc = false;
    if (input.size() >= 2 && IsSep(input[0]) && IsSep(input[1])) {
        prefix = L"\\\\";
        read = 2;
        rooted = true;
        unc = true;
    } else if (!input.empty() && IsSep(input[0])) {
        prefix = L"\\";
        read = 1;
        rooted = true;
    } else if (input.size() >= 2 && input[1] == L':') {
        prefix = input.substr(0, 2);
        read = 2;
        if (read < input.size() && IsSep(input[read])) {
            prefix.push_back(L'\\');
            ++read;
            rooted = true;
        }
    }
    std::vector<std::wstring> parts;
    while (read < input.size()) {
        while (read < input.size() && IsSep(input[read])) ++read;
        size_t begin = read;
        while (read < input.size() && !IsSep(input[read])) ++read;
        if (begin == read) break;
        std::wstring part = input.substr(begin, read - begin);
        if (part == L".") continue;
        if (part == L"..") {
            if (!parts.empty() && parts.back() != L".." && (unc ? parts.size() > 2 : true)) {
                parts.pop_back();
                continue;
            }
            if (rooted) continue;
        }
        parts.push_back(std::move(part));
    }
    std::wstring out = prefix;
    for (size_t i = 0; i < parts.size(); ++i) {
        if (!out.empty() && out.back() != L'\\' && out.back() != L':') out.push_back(L'\\');
        out += parts[i];
    }
    if (out.empty()) out = L".";
    return out;
}

size_t BaseNamePos(const std::wstring& s) {
    size_t p = s.find_last_of(L"\\/");
    return p == std::wstring::npos ? 0 : p + 1;
}

size_t ExtPos(const std::wstring& s) {
    size_t base = BaseNamePos(s);
    size_t dot = s.find_last_of(L'.');
    if (dot == std::wstring::npos || dot < base) return std::wstring::npos;
    return dot;
}

size_t ArgsPos(const std::wstring& s) {
    bool quoted = false;
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == L'"') quoted = !quoted;
        else if (!quoted && (s[i] == L' ' || s[i] == L'\t')) return i;
    }
    return std::wstring::npos;
}

int HexVal(wchar_t c) {
    if (c >= L'0' && c <= L'9') return int(c - L'0');
    if (c >= L'a' && c <= L'f') return int(c - L'a' + 10);
    if (c >= L'A' && c <= L'F') return int(c - L'A' + 10);
    return -1;
}

bool IsGuidText(const std::wstring& s) {
    std::wstring t = s;
    if (t.size() > 2 && t[0] == L':' && t[1] == L':') t.erase(0, 2);
    if (t.size() != 38 || t.front() != L'{' || t.back() != L'}') return false;
    for (size_t i = 1; i < 37; ++i) {
        if (i == 9 || i == 14 || i == 19 || i == 24) {
            if (t[i] != L'-') return false;
        } else if (HexVal(t[i]) < 0) {
            return false;
        }
    }
    return true;
}

bool WildMatch(const wchar_t* pat, const wchar_t* txt) {
    const wchar_t* star = nullptr;
    const wchar_t* back = nullptr;
    while (*txt) {
        if (*pat == L'?' || (*pat && LowerCh(*pat) == LowerCh(*txt))) {
            ++pat;
            ++txt;
        } else if (*pat == L'*') {
            star = pat++;
            back = txt;
        } else if (star) {
            pat = star + 1;
            txt = ++back;
        } else {
            return false;
        }
    }
    while (*pat == L'*') ++pat;
    return *pat == 0;
}

HKEY MapRegRoot(U root) {
    switch (root) {
    case 0x80000000u: return HKEY_CLASSES_ROOT;
    case 0x80000001u: return HKEY_CURRENT_USER;
    case 0x80000002u: return HKEY_LOCAL_MACHINE;
    case 0x80000003u: return HKEY_USERS;
    case 0x80000005u: return HKEY_CURRENT_CONFIG;
    default: return reinterpret_cast<HKEY>(static_cast<ULONG_PTR>(root));
    }
}

bool WriteShortcutFile(const std::wstring& hostPath, const std::wstring& target) {
    HANDLE h = CreateFileW(hostPath.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr,
                           CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    std::wstring data = target;
    data.push_back(L'\n');
    DWORD wrote = 0;
    DWORD bytes = DWORD(data.size() * sizeof(wchar_t));
    BOOL ok = WriteFile(h, data.data(), bytes, &wrote, nullptr);
    CloseHandle(h);
    return ok && wrote == bytes;
}

bool ReadShortcutFile(const std::wstring& hostPath, std::wstring& target) {
    HANDLE h = CreateFileW(hostPath.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER size{};
    if (!GetFileSizeEx(h, &size) || size.QuadPart <= 0 || size.QuadPart > 65536) {
        CloseHandle(h);
        return false;
    }
    std::vector<BYTE> raw(static_cast<size_t>(size.QuadPart));
    DWORD got = 0;
    BOOL ok = ReadFile(h, raw.data(), DWORD(raw.size()), &got, nullptr);
    CloseHandle(h);
    if (!ok || !got) return false;
    raw.resize(got);
    std::wstring text;
    if (raw.size() >= 2 && raw[0] == 0xFF && raw[1] == 0xFE) {
        size_t chars = (raw.size() - 2) / 2;
        text.resize(chars);
        if (chars)
            std::memcpy(text.data(), raw.data() + 2, chars * sizeof(wchar_t));
    } else {
        bool wide = raw.size() >= 2 && raw[1] == 0;
        if (wide) {
            size_t chars = raw.size() / 2;
            text.resize(chars);
            std::memcpy(text.data(), raw.data(), chars * sizeof(wchar_t));
        } else {
            int n = MultiByteToWideChar(CP_ACP, 0, reinterpret_cast<const char*>(raw.data()),
                                        int(raw.size()), nullptr, 0);
            if (n <= 0) return false;
            text.resize(size_t(n));
            MultiByteToWideChar(CP_ACP, 0, reinterpret_cast<const char*>(raw.data()),
                                int(raw.size()), text.data(), n);
        }
    }
    while (!text.empty() && (text.back() == 0 || text.back() == L'\n' || text.back() == L'\r'))
        text.pop_back();
    size_t nl = text.find_first_of(L"\r\n");
    if (nl != std::wstring::npos) text.resize(nl);
    if (text.size() >= 2 && text.front() == L'"' && text.back() == L'"')
        text = text.substr(1, text.size() - 2);
    if (text.empty()) return false;
    target = std::move(text);
    return true;
}

LONG RegQuerySz(GuestMemory& mem, U root, U subkeyVa, U valueVa, U out, U bytesVa) {
    DWORD capacity = 0;
    if (!bytesVa || !mem.ReadBytes(bytesVa, &capacity, 4))
        return ERROR_INVALID_PARAMETER;
    HKEY key = nullptr;
    std::wstring subkey = ReadGuestWide(mem, subkeyVa);
    std::wstring value = ReadGuestWide(mem, valueVa);
    LONG rc = RegOpenKeyExW(MapRegRoot(root), subkey.empty() ? nullptr : subkey.c_str(), 0,
                            KEY_QUERY_VALUE, &key);
    if (rc != ERROR_SUCCESS) return LONG(rc);
    DWORD type = 0;
    DWORD bytes = capacity;
    std::vector<BYTE> buf(capacity ? capacity : 1, 0);
    rc = RegQueryValueExW(key, valueVa ? value.c_str() : nullptr, nullptr, &type,
                          buf.data(), &bytes);
    RegCloseKey(key);
    if (rc == ERROR_SUCCESS && type != REG_SZ && type != REG_EXPAND_SZ)
        rc = ERROR_INVALID_DATATYPE;
    if (rc == ERROR_SUCCESS && out && capacity) {
        if (!mem.WriteBytes(out, buf.data(), std::min<DWORD>(bytes, capacity)))
            return ERROR_NOACCESS;
    }
    if (!mem.WriteBytes(bytesVa, &bytes, 4)) return ERROR_NOACCESS;
    if (rc == ERROR_SUCCESS && out && size_t(capacity) >= sizeof(wchar_t)) {
        const DWORD copyBytes = std::min<DWORD>(bytes, capacity);
        const size_t chars = size_t(copyBytes) / sizeof(wchar_t);
        if (chars > 0) {
            wchar_t zero = 0;
            const U end = out + static_cast<U>((chars - 1) * sizeof(wchar_t));
            if (!mem.WriteBytes(end, &zero, sizeof(wchar_t))) return ERROR_NOACCESS;
        }
    }
    return rc;
}

bool PathExistsHostW(const std::wstring& path) {
    return GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES;
}

std::wstring JoinPathW(const std::wstring& dir, const std::wstring& name) {
    if (dir.empty()) return name;
    std::wstring out = dir;
    if (!IsSep(out.back())) out.push_back(L'\\');
    out += name;
    return out;
}

std::wstring BaseNameW(const std::wstring& path) {
    size_t end = path.size();
    while (end > 0 && IsSep(path[end - 1])) --end;
    size_t p = end;
    while (p > 0 && !IsSep(path[p - 1])) --p;
    return path.substr(p, end - p);
}

std::wstring ParentPathW(const std::wstring& path) {
    size_t end = path.size();
    while (end > 0 && IsSep(path[end - 1])) --end;
    size_t p = end;
    while (p > 0 && !IsSep(path[p - 1])) --p;
    if (p == 0) return {};
    size_t parentEnd = p - 1;
    if (parentEnd == 0) return std::wstring(1, L'\\');
    if (parentEnd == 2 && path[1] == L':') return path.substr(0, 3);
    while (parentEnd > 1 && IsSep(path[parentEnd - 1])) --parentEnd;
    return path.substr(0, parentEnd);
}

std::wstring UniqueCollisionPathW(const std::wstring& path) {
    if (!PathExistsHostW(path)) return path;
    const std::wstring parent = ParentPathW(path);
    const std::wstring name = BaseNameW(path);
    const size_t dot = name.find_last_of(L'.');
    const bool hasExt = dot != std::wstring::npos && dot > 0;
    const std::wstring stem = hasExt ? name.substr(0, dot) : name;
    const std::wstring ext = hasExt ? name.substr(dot) : std::wstring();
    for (unsigned n = 1; n < 10000; ++n) {
        const std::wstring candidate =
            JoinPathW(parent, stem + L" (" + std::to_wstring(n) + L")" + ext);
        if (!PathExistsHostW(candidate)) return candidate;
    }
    return {};
}

bool SamePathHostW(const std::wstring& a, const std::wstring& b) {
    return _wcsicmp(a.c_str(), b.c_str()) == 0;
}

bool PathStartsWithHostW(const std::wstring& path, const std::wstring& prefix) {
    size_t plen = prefix.size();
    while (plen > 1 && IsSep(prefix[plen - 1])) --plen;
    if (plen == 0) return true;
    if (path.size() < plen) return false;
    if (CompareStringOrdinal(path.c_str(), int(plen), prefix.c_str(), int(plen), TRUE) != CSTR_EQUAL)
        return false;
    return path.size() == plen || IsSep(path[plen]);
}

bool DeletePathRecursiveW(const std::wstring& path, DWORD& err) {
    const DWORD attr = GetFileAttributesW(path.c_str());
    if (attr == INVALID_FILE_ATTRIBUTES) {
        err = GetLastError();
        if (!err) err = ERROR_PATH_NOT_FOUND;
        return false;
    }
    if (attr & DWORD(FILE_ATTRIBUTE_READONLY))
        SetFileAttributesW(path.c_str(), attr & ~DWORD(FILE_ATTRIBUTE_READONLY));
    if (!(attr & DWORD(FILE_ATTRIBUTE_DIRECTORY))) {
        if (!DeleteFileW(path.c_str())) {
            err = GetLastError();
            if (!err) err = 1;
            return false;
        }
        return true;
    }
    const std::wstring pattern = JoinPathW(path, L"*");
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW(pattern.c_str(), &fd);
    if (h != INVALID_HANDLE_VALUE) {
        bool ok = true;
        do {
            if (std::wcscmp(fd.cFileName, L".") == 0 || std::wcscmp(fd.cFileName, L"..") == 0)
                continue;
            if (!DeletePathRecursiveW(JoinPathW(path, fd.cFileName), err)) {
                ok = false;
                break;
            }
        } while (FindNextFileW(h, &fd));
        if (ok) {
            const DWORD findErr = GetLastError();
            if (findErr != ERROR_NO_MORE_FILES && findErr != ERROR_SUCCESS) {
                ok = false;
                err = findErr;
            }
        }
        FindClose(h);
        if (!ok) return false;
    } else {
        const DWORD findErr = GetLastError();
        if (findErr != ERROR_FILE_NOT_FOUND && findErr != ERROR_NO_MORE_FILES) {
            err = findErr;
            return false;
        }
    }
    if (!RemoveDirectoryW(path.c_str())) {
        err = GetLastError();
        if (!err) err = 1;
        return false;
    }
    return true;
}

bool CopyPathRecursiveW(const std::wstring& src, const std::wstring& dst, DWORD& err) {
    const DWORD srcAttr = GetFileAttributesW(src.c_str());
    if (srcAttr == INVALID_FILE_ATTRIBUTES) {
        err = GetLastError();
        if (!err) err = ERROR_FILE_NOT_FOUND;
        return false;
    }
    DWORD dstAttr = GetFileAttributesW(dst.c_str());
    if (!(srcAttr & DWORD(FILE_ATTRIBUTE_DIRECTORY))) {
        if (dstAttr != INVALID_FILE_ATTRIBUTES) {
            if (dstAttr & DWORD(FILE_ATTRIBUTE_DIRECTORY)) {
                err = ERROR_ACCESS_DENIED;
                return false;
            }
            if (dstAttr & DWORD(FILE_ATTRIBUTE_READONLY)) {
                SetFileAttributesW(dst.c_str(), dstAttr & ~DWORD(FILE_ATTRIBUTE_READONLY));
            }
        }
        if (!CopyFileW(src.c_str(), dst.c_str(), FALSE)) {
            err = GetLastError();
            if (!err) err = 1;
            return false;
        }
        return true;
    }
    if (PathStartsWithHostW(dst, src)) {
        err = ERROR_ACCESS_DENIED;
        return false;
    }
    if (dstAttr != INVALID_FILE_ATTRIBUTES) {
        if (!(dstAttr & DWORD(FILE_ATTRIBUTE_DIRECTORY))) {
            err = ERROR_ALREADY_EXISTS;
            return false;
        }
    } else if (!CreateDirectoryW(dst.c_str(), nullptr)) {
        const DWORD createErr = GetLastError();
        if (createErr != ERROR_ALREADY_EXISTS) {
            err = createErr;
            if (!err) err = 1;
            return false;
        }
    }
    const std::wstring pattern = JoinPathW(src, L"*");
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW(pattern.c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) {
        const DWORD findErr = GetLastError();
        if (findErr == ERROR_FILE_NOT_FOUND || findErr == ERROR_NO_MORE_FILES) return true;
        err = findErr;
        if (!err) err = 1;
        return false;
    }
    bool ok = true;
    do {
        if (std::wcscmp(fd.cFileName, L".") == 0 || std::wcscmp(fd.cFileName, L"..") == 0)
            continue;
        if (!CopyPathRecursiveW(JoinPathW(src, fd.cFileName), JoinPathW(dst, fd.cFileName), err)) {
            ok = false;
            break;
        }
    } while (FindNextFileW(h, &fd));
    if (ok) {
        const DWORD findErr = GetLastError();
        if (findErr != ERROR_NO_MORE_FILES && findErr != ERROR_SUCCESS) {
            ok = false;
            err = findErr;
        }
    }
    FindClose(h);
    return ok;
}

bool MovePathW(const std::wstring& src, const std::wstring& dst, DWORD& err) {
    const DWORD srcAttr = GetFileAttributesW(src.c_str());
    if (srcAttr == INVALID_FILE_ATTRIBUTES) {
        err = GetLastError();
        if (!err) err = ERROR_FILE_NOT_FOUND;
        return false;
    }
    const DWORD dstAttr = GetFileAttributesW(dst.c_str());
    if (!(srcAttr & DWORD(FILE_ATTRIBUTE_DIRECTORY))) {
        if (dstAttr != INVALID_FILE_ATTRIBUTES) {
            if (dstAttr & DWORD(FILE_ATTRIBUTE_DIRECTORY)) {
                err = ERROR_ACCESS_DENIED;
                return false;
            }
            if (dstAttr & DWORD(FILE_ATTRIBUTE_READONLY))
                SetFileAttributesW(dst.c_str(), dstAttr & ~DWORD(FILE_ATTRIBUTE_READONLY));
        }
        if (!MoveFileExW(src.c_str(), dst.c_str(),
                         MOVEFILE_REPLACE_EXISTING | MOVEFILE_COPY_ALLOWED)) {
            err = GetLastError();
            if (!err) err = 1;
            return false;
        }
        return true;
    }
    if (dstAttr == INVALID_FILE_ATTRIBUTES) {
        if (MoveFileExW(src.c_str(), dst.c_str(), MOVEFILE_COPY_ALLOWED)) return true;
    } else if (!(dstAttr & DWORD(FILE_ATTRIBUTE_DIRECTORY))) {
        err = ERROR_ALREADY_EXISTS;
        return false;
    }
    if (!CopyPathRecursiveW(src, dst, err)) return false;
    if (!DeletePathRecursiveW(src, err)) return false;
    return true;
}

int ShellFileOp(GuestMemory& mem, U opVa, const std::function<std::wstring(const std::wstring&, bool)>& resolve) {
    struct ShFileOp32 {
        U hwnd, wFunc, pFrom, pTo;
        WORD flags, pad;
        int aborted;
        U mappings, title;
    };
    static_assert(sizeof(ShFileOp32) == 32);
    if (!opVa) return ERROR_INVALID_PARAMETER;
    ShFileOp32 op{};
    if (!mem.ReadBytes(opVa, &op, sizeof op)) return ERROR_INVALID_PARAMETER;
    auto finish = [&](int code) {
        int aborted = code ? 1 : 0;
        mem.WriteBytes(opVa + U(offsetof(ShFileOp32, aborted)), &aborted, 4);
        return code;
    };
    auto from = ReadDoubleNullWide(mem, op.pFrom);
    auto to = ReadDoubleNullWide(mem, op.pTo);
    std::vector<std::wstring> src, dst;
    for (const auto& s : from) src.push_back(resolve(s, false));
    for (const auto& s : to) dst.push_back(resolve(s, true));
    const WORD flags = op.flags;
    const bool multiDest = (flags & WORD(FOF_MULTIDESTFILES)) != 0;
    const bool renameOnCollision = (flags & WORD(FOF_RENAMEONCOLLISION)) != 0;
    if (op.wFunc == static_cast<U>(FO_COPY) || op.wFunc == static_cast<U>(FO_MOVE)) {
        if (src.empty() || dst.empty()) return finish(ERROR_INVALID_PARAMETER);
        if (multiDest && src.size() != dst.size()) return finish(ERROR_INVALID_PARAMETER);
        for (const auto& s : src) if (s.empty()) return finish(ERROR_PATH_NOT_FOUND);
        for (const auto& d : dst) if (d.empty()) return finish(ERROR_PATH_NOT_FOUND);
        bool destIsDir = false;
        if (!multiDest) {
            const DWORD attr = GetFileAttributesW(dst[0].c_str());
            destIsDir = attr != INVALID_FILE_ATTRIBUTES &&
                        (attr & DWORD(FILE_ATTRIBUTE_DIRECTORY)) != 0;
            if (!to.empty() && !to[0].empty() && IsSep(to[0].back())) destIsDir = true;
            if (!dst[0].empty() && IsSep(dst[0].back())) destIsDir = true;
            if (src.size() > 1) destIsDir = true;
            if (destIsDir && !PathExistsHostW(dst[0])) {
                if (!CreateDirectoryW(dst[0].c_str(), nullptr)) {
                    const DWORD e = GetLastError();
                    if (e != ERROR_ALREADY_EXISTS)
                        return finish(int(e ? e : ERROR_PATH_NOT_FOUND));
                }
            }
        }
        for (size_t i = 0; i < src.size(); ++i) {
            std::wstring target;
            if (multiDest) {
                target = dst[i];
            } else if (destIsDir) {
                const std::wstring name = BaseNameW(src[i]);
                if (name.empty()) return finish(ERROR_INVALID_PARAMETER);
                target = JoinPathW(dst[0], name);
            } else {
                target = dst[0];
            }
            if (renameOnCollision) {
                target = UniqueCollisionPathW(target);
                if (target.empty()) return finish(ERROR_FILE_EXISTS);
            }
            if (SamePathHostW(src[i], target)) {
                if (op.wFunc == static_cast<U>(FO_COPY)) return finish(ERROR_ACCESS_DENIED);
                continue;
            }
            DWORD err = 0;
            const bool ok = op.wFunc == static_cast<U>(FO_COPY)
                                ? CopyPathRecursiveW(src[i], target, err)
                                : MovePathW(src[i], target, err);
            if (!ok) return finish(int(err ? err : 1));
        }
    } else if (op.wFunc == static_cast<U>(FO_DELETE)) {
        if (src.empty()) return finish(ERROR_INVALID_PARAMETER);
        for (const auto& s : src) {
            if (s.empty()) return finish(ERROR_PATH_NOT_FOUND);
            DWORD err = 0;
            if (!DeletePathRecursiveW(s, err)) return finish(int(err ? err : 1));
        }
    } else if (op.wFunc == static_cast<U>(FO_RENAME)) {
        if (src.empty() || dst.empty()) return finish(ERROR_INVALID_PARAMETER);
        if (src[0].empty() || dst[0].empty()) return finish(ERROR_PATH_NOT_FOUND);
        if (!SamePathHostW(src[0], dst[0]) &&
            !MoveFileExW(src[0].c_str(), dst[0].c_str(), 0)) {
            const DWORD e = GetLastError();
            return finish(int(e ? e : 1));
        }
    } else {
        return finish(ERROR_INVALID_FUNCTION);
    }
    return finish(0);
}

} // namespace

void MinimalHle::RegisterCeShellNetExt() {
    const uint32_t ceshell = loader_.FindModule(L"ceshell.dll");
    auto sh = std::make_shared<ShellExt>();
    auto reg = [this, ceshell](uint16_t ord, const char* name, auto fn) {
        loader_.RegisterFunction(ceshell, ord, name, BindApi(fn));
    };
    auto resolveText = [this](const std::wstring& s, bool write) -> std::wstring {
        if (s.empty()) return {};
        size_t bytes = (s.size() + 1) * sizeof(wchar_t);
        U tmp = heap_.Alloc(U(bytes));
        if (!tmp) return {};
        bool ok = mem_.WriteBytes(tmp, s.data(), bytes);
        std::wstring result = ok ? Path(tmp, write) : std::wstring{};
        heap_.Free(tmp);
        return result;
    };
    auto failCall = [](GuestCpu& c) {
        c.SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
        return false;
    };
    auto hostPath = [this](U va, bool write = false) -> std::wstring {
        return va ? Path(va, write) : std::wstring{};
    };
    auto storeZero = [this](U out) {
        U zero = 0;
        return !out || mem_.WriteBytes(out, &zero, 4);
    };

    reg(5, "SHSetSystemEUDCFont", [failCall](GuestCpu& c, U) { return failCall(c); });
    reg(6, "DoDragDrop", [this](U, U, U, U effect) -> int {
        U zero = 0;
        if (effect) mem_.WriteBytes(effect, &zero, 4);
        return int(E_NOTIMPL);
    });
    reg(7, "RegisterDragDrop", [](U, U) -> int { return int(E_NOTIMPL); });
    reg(8, "RevokeDragDrop", [](U) -> int { return int(E_NOTIMPL); });
    reg(9, "SHGetDesktopFolder", [storeZero](U out) -> int {
        storeZero(out);
        return int(E_NOTIMPL);
    });
    reg(10, "SHGetSpecialFolderLocation", [this, sh](GuestCpu& c, U, int folder, U out) -> int {
        if (!out) return int(E_POINTER);
        U zero = 0;
        if (!mem_.WriteBytes(out, &zero, 4)) return int(E_INVALIDARG);
        std::wstring path;
        if (!Vfs().GetSpecialFolderPath(folder, false, path)) {
            DWORD err = GetLastError();
            if (!err) err = ERROR_PATH_NOT_FOUND;
            c.SetLastError(err);
            return int(HRESULT_FROM_WIN32(err));
        }
        U pidl = MakePidl(mem_, heap_, *sh, path);
        if (!pidl) return int(E_OUTOFMEMORY);
        if (!mem_.WriteBytes(out, &pidl, 4)) {
            FreePidl(heap_, *sh, pidl);
            return int(E_INVALIDARG);
        }
        return int(S_OK);
    });
    reg(11, "SHGetPathFromIDList", [this](U pidl, U out) {
        std::wstring path;
        bool ok = ReadPidlPath(mem_, pidl, path) && !path.empty();
        if (out && !WriteGuestWide(mem_, out, 260, ok ? path : std::wstring{})) return false;
        return ok;
    });
    reg(12, "SHGetMalloc", [storeZero](U out) -> int {
        if (!out) return int(E_POINTER);
        storeZero(out);
        return int(E_NOTIMPL);
    });
    reg(14, "SHFileOperationW", [this, resolveText](U opVa) {
        return ShellFileOp(mem_, opVa, [resolveText](const std::wstring& s, bool write) {
            return resolveText(s, write);
        });
    });
    reg(15, "SHLoadDIBitmapBrush", [hostPath](U pathVa) -> U {
        auto path = hostPath(pathVa);
        if (path.empty()) return 0;
        HBITMAP bmp = reinterpret_cast<HBITMAP>(::LoadImageW(nullptr, path.c_str(), IMAGE_BITMAP, 0, 0,
                                                            LR_LOADFROMFILE | LR_CREATEDIBSECTION));
        if (!bmp) return 0;
        HBRUSH brush = CreatePatternBrush(bmp);
        DeleteObject(bmp);
        return ToGuestHandle(brush);
    });
    reg(17, "SHCreateShortcut", [this, resolveText](U pathVa, U targetVa) {
        auto path = ReadGuestWide(mem_, pathVa);
        auto target = ReadGuestWide(mem_, targetVa);
        if (path.empty() || target.empty()) return false;
        auto host = resolveText(path, true);
        return !host.empty() && WriteShortcutFile(host, target);
    });
    reg(18, "SHGetShortcutTarget", [this, hostPath](U pathVa, U out, int size) {
        if (!out || size <= 0) return false;
        auto host = hostPath(pathVa);
        std::wstring target;
        if (host.empty() || !ReadShortcutFile(host, target)) return false;
        return WriteGuestWide(mem_, out, size_t(size), target);
    });
    reg(19, "SHAddToRecentDocs", [](U, U) {});
    reg(20, "SHRegQuerySZ", [this](U root, U sub, U val, U out, U chars) -> LONG {
        if (chars > MAXDWORD / sizeof(wchar_t)) return ERROR_INVALID_PARAMETER;
        U bytesVa = heap_.Alloc(4);
        if (!bytesVa) return ERROR_NOT_ENOUGH_MEMORY;
        DWORD bytes = DWORD(chars * sizeof(wchar_t));
        mem_.WriteBytes(bytesVa, &bytes, 4);
        LONG rc = RegQuerySz(mem_, root, sub, val, out, bytesVa);
        heap_.Free(bytesVa);
        return rc;
    });
    reg(21, "SHRegQuerySZEx", [this](U root, U sub, U val, U out, U bytesVa) -> LONG {
        return RegQuerySz(mem_, root, sub, val, out, bytesVa);
    });
    reg(22, "SHFlushCache", []() {});
    reg(23, "SHRemoveFontResource", [hostPath](U pathVa) {
        auto host = hostPath(pathVa);
        return !host.empty() && RemoveFontResourceW(host.c_str()) != FALSE;
    });
    reg(24, "DLL_SHRemoveFontResource", [hostPath](U pathVa, U flags) {
        auto host = hostPath(pathVa);
        return !host.empty() && RemoveFontResourceExW(host.c_str(), flags, nullptr) != FALSE;
    });
    reg(25, "SHIsFileOperationRestricted", [](U, U) { return false; });

    auto validName = [](const std::wstring& s) {
        if (s.empty()) return false;
        for (wchar_t c : s) {
            if (c < 32) return false;
            if (std::wcschr(L"\\/:*?\"<>|", c)) return false;
        }
        return true;
    };
    auto validPath = [](const std::wstring& s) {
        if (s.empty() || s.size() >= 260) return false;
        for (wchar_t c : s)
            if (c < 32 || std::wcschr(L"*?\"<>|", c)) return false;
        return true;
    };
    auto findExtPtr = [this](U va) -> U {
        auto s = ReadGuestWide(mem_, va);
        size_t e = ExtPos(s);
        size_t off = e == std::wstring::npos ? s.size() : e;
        if (off > (UINT32_MAX - va) / sizeof(wchar_t)) return 0;
        return va + U(off * sizeof(wchar_t));
    };
    auto findFilePtr = [this](U va) -> U {
        auto s = ReadGuestWide(mem_, va);
        size_t off = BaseNamePos(s);
        if (off > (UINT32_MAX - va) / sizeof(wchar_t)) return 0;
        return va + U(off * sizeof(wchar_t));
    };
    auto pathIsRemovable = [this, hostPath](U va) {
        auto s = LowerText(ReadGuestWide(mem_, va));
        if (s.find(L"storage card") != std::wstring::npos || s.find(L"\\sd") != std::wstring::npos)
            return true;
        auto host = hostPath(va);
        if (host.empty()) return false;
        UINT type = GetDriveTypeW(host.c_str());
        return type == DRIVE_REMOVABLE;
    };
    reg(26, "PathIsValidFileName", [this, validName](U va) {
        return validName(ReadGuestWide(mem_, va));
    });
    reg(27, "PathIsValidPath", [this, validPath](U va) {
        return validPath(ReadGuestWide(mem_, va));
    });
    reg(28, "PathRemoveBlanks", [this](U va) {
        if (!va) return;
        auto s = ReadGuestWide(mem_, va);
        size_t a = 0, b = s.size();
        while (a < b && std::iswspace(s[a])) ++a;
        while (b > a && std::iswspace(s[b - 1])) --b;
        WriteGuestWideExact(mem_, va, s.substr(a, b - a));
    });
    auto stripTrail = [](std::wstring s) {
        while (s.size() > 1 && IsSep(s.back())) {
            if (s.size() == 2 && IsSep(s[0])) break;
            if (s.size() == 3 && s[1] == L':' && IsSep(s[2])) break;
            s.pop_back();
        }
        return s;
    };
    reg(29, "PathRemoveTrailingSlashes", [this, stripTrail](U va) {
        if (!va) return;
        WriteGuestWideExact(mem_, va, stripTrail(ReadGuestWide(mem_, va)));
    });
    reg(30, "PathFindExtension", findExtPtr);
    reg(31, "PathFindFileName", findFilePtr);
    reg(32, "PathStripPath", [this](U va) {
        if (!va) return;
        auto s = ReadGuestWide(mem_, va);
        WriteGuestWideExact(mem_, va, s.substr(BaseNamePos(s)));
    });
    reg(33, "PathCompactSlashes", [this](U va) {
        if (!va) return false;
        auto s = ReadGuestWide(mem_, va);
        std::wstring out;
        bool prevSep = false;
        for (size_t i = 0; i < s.size(); ++i) {
            wchar_t c = s[i];
            if (IsSep(c)) {
                if (prevSep && !(i == 1 && IsSep(s[0]))) continue;
                out.push_back(L'\\');
                prevSep = true;
            } else {
                out.push_back(c);
                prevSep = false;
            }
        }
        return WriteGuestWideExact(mem_, va, out);
    });
    reg(34, "PathCompactPath", [this](U, U va, U) {
        return va && !ReadGuestWide(mem_, va).empty();
    });
    reg(35, "PathIsDirectory", [hostPath](U va) {
        auto host = hostPath(va);
        if (host.empty()) return false;
        DWORD attr = GetFileAttributesW(host.c_str());
        return attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY) != 0;
    });
    reg(36, "PathGetAssociation", [this](U, U out) {
        if (out) WriteGuestWide(mem_, out, 260, L"");
        return false;
    });
    auto extIs = [this](U va, const wchar_t* ext) {
        auto s = ReadGuestWide(mem_, va);
        size_t e = ExtPos(s);
        if (e == std::wstring::npos) return false;
        return LowerText(s.substr(e)) == ext;
    };
    reg(37, "PathIsExe", [extIs](U va) {
        return extIs(va, L".exe") || extIs(va, L".com") || extIs(va, L".bat") ||
               extIs(va, L".cmd") || extIs(va, L".pif");
    });
    reg(38, "PathIsLink", [extIs](U va) { return extIs(va, L".lnk"); });
    reg(39, "PathIsExtension", [this](U va, U extVa) {
        auto s = ReadGuestWide(mem_, va);
        auto ext = ReadGuestWide(mem_, extVa);
        if (ext.empty()) return false;
        size_t e = ExtPos(s);
        if (e == std::wstring::npos) return false;
        auto se = LowerText(s.substr(e));
        auto ex = LowerText(ext);
        if (ex.front() != L'.') ex.insert(ex.begin(), L'.');
        return se == ex;
    });
    reg(40, "PathMakePretty", [this](U va) {
        if (!va) return false;
        auto s = ReadGuestWide(mem_, va);
        bool hasLower = false, hasUpper = false;
        for (wchar_t c : s) {
            if (c >= L'a' && c <= L'z') hasLower = true;
            if (c >= L'A' && c <= L'Z') hasUpper = true;
        }
        if (hasUpper && !hasLower) s = LowerText(s);
        return WriteGuestWideExact(mem_, va, s);
    });
    reg(41, "PathFileExists", [hostPath](U va) {
        auto host = hostPath(va);
        return !host.empty() && GetFileAttributesW(host.c_str()) != INVALID_FILE_ATTRIBUTES;
    });
    reg(42, "PathRemoveExtension", [this](U va) {
        if (!va) return;
        auto s = ReadGuestWide(mem_, va);
        size_t e = ExtPos(s);
        if (e != std::wstring::npos) s.resize(e);
        WriteGuestWideExact(mem_, va, s);
    });
    reg(43, "PathRemoveFileSpec", [this](U va) {
        if (!va) return false;
        auto s = ReadGuestWide(mem_, va);
        size_t pos = s.find_last_of(L"\\/");
        if (pos == std::wstring::npos) {
            if (s.empty()) return false;
            WriteGuestWideExact(mem_, va, L"");
            return true;
        }
        if (pos == 0) s.resize(1);
        else if (pos == 2 && s[1] == L':') s.resize(3);
        else s.resize(pos);
        return WriteGuestWideExact(mem_, va, s);
    });
    reg(44, "PathRemoveArgs", [this](U va) {
        if (!va) return;
        auto s = ReadGuestWide(mem_, va);
        size_t p = ArgsPos(s);
        if (p != std::wstring::npos) s.resize(p);
        while (!s.empty() && s.back() == L'"') {
            size_t q = s.find_last_of(L'"', s.size() - 2);
            if (q == std::wstring::npos) break;
            s.pop_back();
            s.erase(q, 1);
        }
        WriteGuestWideExact(mem_, va, s);
    });
    reg(45, "PathGetArgs", [this](U va) -> U {
        auto s = ReadGuestWide(mem_, va);
        size_t p = ArgsPos(s);
        if (p == std::wstring::npos) {
            if (s.size() > (UINT32_MAX - va) / 2) return 0;
            return va + U(s.size() * sizeof(wchar_t));
        }
        while (p < s.size() && (s[p] == L' ' || s[p] == L'\t')) ++p;
        if (p > (UINT32_MAX - va) / 2) return 0;
        return va + U(p * sizeof(wchar_t));
    });
    reg(46, "PathRemoveQuotesAndArgs", [this](U va) {
        if (!va) return;
        auto s = ReadGuestWide(mem_, va);
        size_t p = ArgsPos(s);
        if (p != std::wstring::npos) s.resize(p);
        std::wstring out;
        for (wchar_t c : s) if (c != L'"') out.push_back(c);
        WriteGuestWideExact(mem_, va, out);
    });
    reg(47, "PathRemoveQuotes", [this](U va) {
        if (!va) return;
        auto s = ReadGuestWide(mem_, va);
        std::wstring out;
        for (wchar_t c : s) if (c != L'"') out.push_back(c);
        WriteGuestWideExact(mem_, va, out);
    });
    reg(48, "PathMatchSpec", [this](U va, U specVa) {
        auto s = ReadGuestWide(mem_, va);
        auto spec = ReadGuestWide(mem_, specVa);
        return WildMatch(spec.c_str(), s.c_str());
    });
    reg(49, "PathMakeUniqueName", [this](U va, U firstVa, U secondVa, U, U out) {
        auto s = ReadGuestWide(mem_, va);
        if (s.empty()) s = ReadGuestWide(mem_, firstVa);
        if (s.empty()) s = ReadGuestWide(mem_, secondVa);
        return out && !s.empty() && WriteGuestWide(mem_, out, 260, s);
    });
    reg(50, "PathIsGUID", [this](U va) { return IsGuidText(ReadGuestWide(mem_, va)); });
    reg(51, "PathIsRemovableDevice", pathIsRemovable);
    reg(52, "PathIsRestricted", [](U) { return false; });
    reg(53, "Host_ShowFileError", [failCall](GuestCpu& c) { return failCall(c); });
    reg(54, "Host_FindBigDaddy", []() -> U { return 0; });
    reg(55, "Host_MaxWindow", [failCall](GuestCpu& c) { return failCall(c); });
    reg(56, "Host_OpenPositionDB", []() -> U { return 0; });
    reg(57, "Host_CheckStack", [failCall](GuestCpu& c) { return failCall(c); });
    reg(58, "Host_MessageBox", []() -> int { return 0; });
    reg(59, "Host_Exec", [failCall](GuestCpu& c) { return failCall(c); });
    reg(60, "Host_ShortcutGetArgs", []() -> U { return 0; });
    reg(61, "Host_ShortcutRemoveArgs", [failCall](GuestCpu& c) { return failCall(c); });

    reg(62, "ILIsFileSystemPidl", [this](U pidl) {
        std::wstring p;
        return ReadPidlPath(mem_, pidl, p) && !p.empty();
    });
    reg(63, "ILIsNameSpacePidl", [](U) { return false; });
    reg(64, "ILIsGUIDPidl", [](U) { return false; });
    reg(65, "ILIsPidl", [this](U pidl) {
        std::wstring p;
        return pidl && ReadPidlPath(mem_, pidl, p);
    });
    reg(66, "ILFree", [this, sh](U pidl) { FreePidl(heap_, *sh, pidl); });
    reg(67, "ILConcatenate", [this, sh](U first, U second) -> U {
        std::wstring a, b;
        bool okA = ReadPidlPath(mem_, first, a);
        bool okB = ReadPidlPath(mem_, second, b);
        if (!okA || !okB) return 0;
        if (a.empty()) return MakePidl(mem_, heap_, *sh, b);
        if (b.empty()) return MakePidl(mem_, heap_, *sh, a);
        while (!b.empty() && IsSep(b.front())) b.erase(b.begin());
        std::wstring joined = a;
        if (!joined.empty() && !IsSep(joined.back())) joined.push_back(L'\\');
        joined += b;
        return MakePidl(mem_, heap_, *sh, CanonicalText(joined));
    });
    reg(68, "ILCopy", [this, sh](U pidl, U) -> U {
        std::wstring p;
        if (!pidl || !ReadPidlPath(mem_, pidl, p)) return 0;
        return MakePidl(mem_, heap_, *sh, p);
    });
    reg(69, "ILIsRemovableDevice", [pathIsRemovable](U pidl) {
        return pidl && pathIsRemovable(pidl + 4);
    });
    reg(70, "ILRealPathFromPidl", [this](U pidl, U out) {
        std::wstring p;
        bool ok = ReadPidlPath(mem_, pidl, p) && !p.empty();
        if (out && !WriteGuestWide(mem_, out, 260, ok ? p : std::wstring{})) return false;
        return ok;
    });
    reg(71, "ILGetFileSystemPidlData", [this](U pidl) -> U {
        std::wstring p;
        if (!pidl || !ReadPidlPath(mem_, pidl, p) || p.empty()) return 0;
        return pidl + 4;
    });
    reg(74, "SHIsRestrictedProcess", []() { return false; });
    reg(75, "SHGetDocumentsFolder", [this](U, U out) {
        if (!out) return false;
        std::wstring path;
        if (!Vfs().GetSpecialFolderPath(CSIDL_PERSONAL, false, path)) return false;
        return WriteGuestWide(mem_, out, 260, path);
    });
    reg(77, "SHGetCEString", [this](U, U out) -> int {
        if (!out) return int(E_POINTER);
        WriteGuestWide(mem_, out, 260, L"");
        return int(E_NOTIMPL);
    });
    reg(78, "SHUnpackDirID", [this](U, U chars, U out) -> int {
        if (!out || !chars) return int(E_INVALIDARG);
        WriteGuestWide(mem_, out, chars, L"");
        return int(E_NOTIMPL);
    });
    reg(79, "SHIsFileOperationRestrictedEx", [](U, U, U) { return false; });
    reg(80, "SHCanonicalizePath", [this](U out, U in) {
        if (!out || !in) return false;
        auto s = ReadGuestWide(mem_, in);
        return WriteGuestWide(mem_, out, 260, CanonicalText(s));
    });
    reg(81, "PathIsRestrictedEx", [](U, U) { return false; });
    reg(82, "SHCenterWindow", [](U window, U parent) {
        HWND w = Win(window);
        if (!w || !IsWindow(w)) return false;
        RECT rect{}, bounds{};
        if (!GetWindowRect(w, &rect)) return false;
        HWND p = parent ? Win(parent) : GetParent(w);
        if (!p || !GetWindowRect(p, &bounds)) {
            if (!SystemParametersInfoW(SPI_GETWORKAREA, 0, &bounds, 0)) {
                bounds = {0, 0, GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN)};
            }
        }
        int x = bounds.left + ((bounds.right - bounds.left) - (rect.right - rect.left)) / 2;
        int y = bounds.top + ((bounds.bottom - bounds.top) - (rect.bottom - rect.top)) / 2;
        return SetWindowPos(w, nullptr, x, y, 0, 0,
                            SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE) != FALSE;
    });
    reg(83, "PathFindRootDevice", [](U va) -> U { return va; });
    reg(84, "StrRetToBufW", [this](U retVa, U pidl, U out, U chars) -> int {
        if (!retVa || !out || !chars) return int(E_INVALIDARG);
        U type = 0;
        U unionVal = 0;
        if (!mem_.ReadBytes(retVa, &type, 4) || !mem_.ReadBytes(retVa + 4, &unionVal, 4))
            return int(E_INVALIDARG);
        WriteGuestWide(mem_, out, chars, L"");
        std::wstring text;
        constexpr U kStrretWstr = 0;
        constexpr U kStrretOffset = 1;
        constexpr U kStrretCstr = 2;
        if (type == kStrretWstr) {
            text = ReadGuestWide(mem_, unionVal);
        } else if (type == kStrretOffset) {
            U cb = 0;
            if (!pidl || !mem_.ReadBytes(pidl, &cb, 2) || unionVal >= cb) return int(E_INVALIDARG);
            text = ReadGuestWide(mem_, pidl + unionVal);
        } else if (type == kStrretCstr) {
            char raw[260]{};
            if (!mem_.ReadBytes(retVa + 4, raw, sizeof raw)) return int(E_INVALIDARG);
            raw[sizeof(raw) - 1] = 0;
            int n = MultiByteToWideChar(CP_ACP, 0, raw, -1, nullptr, 0);
            if (n > 1) {
                std::wstring w(size_t(n), L'\0');
                MultiByteToWideChar(CP_ACP, 0, raw, -1, w.data(), n);
                w.resize(size_t(n - 1));
                text = std::move(w);
            }
        } else {
            return int(E_INVALIDARG);
        }
        return WriteGuestWide(mem_, out, chars, text) ? int(S_OK)
                                                      : int(HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER));
    });
    reg(85, "SHCreateShortcutEx", [this, resolveText](U dirVa, U targetVa, U shortcutVa, U sizeVa) {
        auto dir = ReadGuestWide(mem_, dirVa);
        auto target = ReadGuestWide(mem_, targetVa);
        auto shortcut = ReadGuestWide(mem_, shortcutVa);
        if (target.empty() || shortcut.empty()) return false;
        if (ExtPos(shortcut) == std::wstring::npos) shortcut += L".lnk";
        std::wstring full = dir;
        if (!full.empty() && !IsSep(full.back())) full.push_back(L'\\');
        full += shortcut;
        auto host = resolveText(full, true);
        if (host.empty() || !WriteShortcutFile(host, target)) return false;
        if (sizeVa) {
            U n = U(shortcut.size());
            mem_.WriteBytes(sizeVa, &n, 4);
        }
        return true;
    });
    reg(86, "SHShowOutOfMemory", [](U) {});
    reg(0, "DllCanUnloadNow", []() -> int { return int(S_FALSE); });
    reg(0, "DllGetClassObject", [this](U, U, U out) -> int {
        if (out) {
            U zero = 0;
            mem_.WriteBytes(out, &zero, 4);
        }
        return int(CLASS_E_CLASSNOTAVAILABLE);
    });
    reg(0, "SHBindToParent", [this](U, U, U parent, U child) -> int {
        if (child) {
            U zero = 0;
            mem_.WriteBytes(child, &zero, 4);
        }
        if (!parent) return int(E_POINTER);
        U zero = 0;
        mem_.WriteBytes(parent, &zero, 4);
        return int(E_NOTIMPL);
    });
    reg(0, "SHBrowseForFolder", [](GuestCpu& c, U) -> U {
        c.SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
        return 0;
    });
    reg(0, "SHGetOpenFileName", [](U) { return false; });

    const uint32_t ws = loader_.FindModule(L"ws2.dll");
    const uint32_t old = loader_.FindModule(L"winsock.dll");
    struct NetExt {
        SocketTable& table;
        explicit NetExt(SocketTable& t) : table(t) {}
        SOCKET get(U h) {
            std::lock_guard lock(table.mutex);
            auto it = table.sockets.find(h);
            return it == table.sockets.end() ? INVALID_SOCKET : static_cast<SOCKET>(it->second);
        }
        U add(SOCKET s) {
            if (s == INVALID_SOCKET) return UINT32_MAX;
            std::lock_guard lock(table.mutex);
            U id = table.next++;
            table.sockets[id] = static_cast<uintptr_t>(s);
            return id;
        }
    };
    auto net = std::make_shared<NetExt>(sockets_);
    auto regws = [this, ws](uint16_t ord, const char* name, auto fn) {
        loader_.RegisterFunction(ws, ord, name, BindApi(fn));
    };
    auto regold = [this, old](uint16_t ord, const char* name, auto fn) {
        loader_.RegisterFunction(old, ord, name, BindApi(fn));
    };
    auto sockreg = [this, ws, old](uint16_t ord, uint16_t legacy, const char* name, auto fn) {
        auto handler = BindApi(fn);
        loader_.RegisterFunction(ws, ord, name, handler);
        loader_.RegisterFunction(old, legacy, name, handler);
    };
    auto errc = [](GuestCpu& c, U e) {
        c.SetLastError(e);
        return SOCKET_ERROR;
    };
    auto result = [](GuestCpu& c, int v) {
        if (v == SOCKET_ERROR) c.SetLastError(U(::WSAGetLastError()));
        return v;
    };
    auto addSock = [net, errc](GuestCpu& c, SOCKET s) -> U {
        if (s == INVALID_SOCKET) {
            errc(c, U(::WSAGetLastError()));
            return UINT32_MAX;
        }
        return net->add(s);
    };
    auto readAddr = [this](U p, int len, sockaddr_storage& out) {
        if (!p || len < 0 || size_t(len) > sizeof(out)) return false;
        out = sockaddr_storage{};
        return mem_.ReadBytes(p, &out, size_t(len));
    };
    auto lookupEvent = [this](U ev) -> Ref {
        if (!ev) return {};
        auto h = Lookup(ev);
        if (!h || h->kind >= Handle::Find) return {};
        return h;
    };

    regws(2, "WSAAccept", [this, net, errc](GuestCpu& c, U h, U addr, U lenPtr, U, U) -> U {
        sockaddr_storage ss{};
        int len = 0;
        if (addr && (!lenPtr || !mem_.ReadBytes(lenPtr, &len, 4) || len < 0))
            return U(errc(c, WSAEFAULT));
        len = std::min(len, int(sizeof ss));
        SOCKET s = net->get(h);
        SOCKET a = ::WSAAccept(s, addr ? reinterpret_cast<sockaddr*>(&ss) : nullptr,
                               addr ? &len : nullptr, nullptr, 0);
        if (a == INVALID_SOCKET) return U(errc(c, U(::WSAGetLastError())));
        if (addr) {
            if (!mem_.WriteBytes(addr, &ss, size_t(len)) || !mem_.WriteBytes(lenPtr, &len, 4)) {
                ::closesocket(a);
                return U(errc(c, WSAEFAULT));
            }
        }
        U id = net->add(a);
        if (id == UINT32_MAX) ::closesocket(a);
        return id;
    });
    regws(37, "WSASocketW", [addSock](GuestCpu& c, int af, int type, int proto, U, U group, U flags) -> U {
        SOCKET s = ::WSASocketW(af, type, proto, nullptr, DWORD(group), DWORD(flags));
        return addSock(c, s);
    });
    regws(10, "WSAConnect", [net, errc, readAddr, result](GuestCpu& c, U h, U name, int namelen, U, U, U, U) {
        sockaddr_storage ss{};
        if (!readAddr(name, namelen, ss)) return errc(c, WSAEFAULT);
        return result(c, ::WSAConnect(net->get(h), reinterpret_cast<sockaddr*>(&ss), namelen,
                                      nullptr, nullptr, nullptr, nullptr));
    });
    regws(22, "WSAJoinLeaf", [net, errc, readAddr, addSock](
                                  GuestCpu& c, U h, U name, int namelen, U, U, U, U, U flags) -> U {
        sockaddr_storage ss{};
        if (!readAddr(name, namelen, ss)) return U(errc(c, WSAEFAULT));
        SOCKET s = ::WSAJoinLeaf(net->get(h), reinterpret_cast<sockaddr*>(&ss), namelen,
                                 nullptr, nullptr, nullptr, nullptr, DWORD(flags));
        return addSock(c, s);
    });
    regws(12, "WSACreateEvent", [this](GuestCpu& c) -> U {
        WSAEVENT ev = ::WSACreateEvent();
        if (ev == WSA_INVALID_EVENT) {
            c.SetLastError(U(::WSAGetLastError()));
            return 0;
        }
        return Insert(std::make_shared<Handle>(ev, Handle::Event));
    });
    regws(9, "WSACloseEvent", [this](GuestCpu& c, U ev) {
        std::lock_guard lock(mutex_);
        auto it = handles_.find(ev);
        if (it == handles_.end() || it->second->kind != Handle::Event) {
            c.SetLastError(WSA_INVALID_HANDLE);
            return false;
        }
        handles_.erase(it);
        return true;
    });
    regws(31, "WSAResetEvent", [lookupEvent](GuestCpu& c, U ev) {
        auto h = lookupEvent(ev);
        if (!h || h->kind != Handle::Event) {
            c.SetLastError(WSA_INVALID_HANDLE);
            return false;
        }
        BOOL ok = ::WSAResetEvent(h->value);
        if (!ok) c.SetLastError(U(::WSAGetLastError()));
        return ok != FALSE;
    });
    regws(34, "WSASetEvent", [lookupEvent](GuestCpu& c, U ev) {
        auto h = lookupEvent(ev);
        if (!h || h->kind != Handle::Event) {
            c.SetLastError(WSA_INVALID_HANDLE);
            return false;
        }
        BOOL ok = ::WSASetEvent(h->value);
        if (!ok) c.SetLastError(U(::WSAGetLastError()));
        return ok != FALSE;
    });
    regws(40, "WSAWaitForMultipleEvents", [this, lookupEvent](GuestCpu& c, U count, U evVa,
                                                              U waitAll, U timeout, U alertable) -> U {
        if (!count || count > WSA_MAXIMUM_WAIT_EVENTS || !evVa) {
            c.SetLastError(WSA_INVALID_PARAMETER);
            return U(WSA_WAIT_FAILED);
        }
        std::vector<U> raw(count);
        if (!mem_.ReadBytes(evVa, raw.data(), count * sizeof(U))) {
            c.SetLastError(WSAEFAULT);
            return U(WSA_WAIT_FAILED);
        }
        std::vector<Ref> refs(count);
        std::vector<HANDLE> events(count);
        for (U i = 0; i < count; ++i) {
            refs[i] = lookupEvent(raw[i]);
            if (!refs[i]) {
                c.SetLastError(WSA_INVALID_HANDLE);
                return U(WSA_WAIT_FAILED);
            }
            events[i] = refs[i]->value;
        }
        const bool append = !waitAll && count < WSA_MAXIMUM_WAIT_EVENTS;
        if (append) events.push_back(stop_->value);
        const ULONGLONG start = GetTickCount64();
        DWORD left = timeout;
        for (;;) {
            if (WaitForSingleObject(stop_->value, 0) == WAIT_OBJECT_0) {
                c.SetLastError(WSAEINTR);
                return U(WSA_WAIT_FAILED);
            }
            DWORD slice = append ? left : std::min<DWORD>(left, 10u);
            DWORD rc = ::WSAWaitForMultipleEvents(
                DWORD(events.size()), events.data(), waitAll != 0, slice, alertable != 0);
            if (rc == WSA_WAIT_FAILED) {
                c.SetLastError(U(::WSAGetLastError()));
                return U(rc);
            }
            if (append && rc == WSA_WAIT_EVENT_0 + count) {
                c.SetLastError(WSAEINTR);
                return U(WSA_WAIT_FAILED);
            }
            if (rc != WSA_WAIT_TIMEOUT || append) return U(rc);
            if (timeout != WSA_INFINITE) {
                const ULONGLONG elapsed = GetTickCount64() - start;
                if (elapsed >= timeout) return U(WSA_WAIT_TIMEOUT);
                left = timeout - DWORD(elapsed);
            }
        }
    });
    regws(16, "WSAEventSelect", [net, lookupEvent, errc, result](GuestCpu& c, U h, U ev, U mask) {
        Ref evRef;
        if (mask && ev) {
            evRef = lookupEvent(ev);
            if (!evRef || evRef->kind != Handle::Event) return errc(c, WSAEINVAL);
        }
        return result(c, ::WSAEventSelect(net->get(h), evRef ? evRef->value : nullptr, long(mask)));
    });
    regws(14, "WSAEnumNetworkEvents", [this, net, lookupEvent, errc, result](GuestCpu& c, U h, U ev, U out) {
        if (!out) return errc(c, WSAEFAULT);
        Ref evRef;
        if (ev) {
            evRef = lookupEvent(ev);
            if (!evRef || evRef->kind != Handle::Event) return errc(c, WSA_INVALID_HANDLE);
        }
        WSANETWORKEVENTS ne{};
        int rc = result(c, ::WSAEnumNetworkEvents(net->get(h), evRef ? evRef->value : nullptr, &ne));
        if (rc == 0 && !mem_.WriteBytes(out, &ne, sizeof ne)) return errc(c, WSAEFAULT);
        return rc;
    });
    regws(6, "WSAAsyncSelect", [net, result](GuestCpu& c, U h, U hwnd, U msg, U mask) {
        return result(c, ::WSAAsyncSelect(net->get(h), Win(hwnd), msg, long(mask)));
    });
    sockreg(21, 3, "WSAIoctl", [this, net, errc, result](GuestCpu& c, U h, U code, U inBuf, U inLen,
                                                  U outBuf, U outLen, U retPtr, U ov, U comp) {
        if (ov || comp) return errc(c, WSAEOPNOTSUPP);
        if (inLen > 64 * 1024 * 1024 || outLen > 64 * 1024 * 1024) return errc(c, WSAEFAULT);
        std::vector<char> input(inLen ? size_t(inLen) : 1, 0);
        std::vector<char> output(outLen ? size_t(outLen) : 1, 0);
        if (inLen && (!inBuf || !mem_.ReadBytes(inBuf, input.data(), size_t(inLen))))
            return errc(c, WSAEFAULT);
        DWORD returned = 0;
        int rc = result(c, ::WSAIoctl(net->get(h), DWORD(code), inLen ? input.data() : nullptr,
                                      DWORD(inLen), outLen ? output.data() : nullptr, DWORD(outLen),
                                      &returned, nullptr, nullptr));
        if (rc != 0) return rc;
        if (outLen && outBuf) {
            size_t n = std::min<size_t>(returned, size_t(outLen));
            if (!mem_.WriteBytes(outBuf, output.data(), n)) return errc(c, WSAEFAULT);
        }
        if (retPtr && !mem_.WriteBytes(retPtr, &returned, 4)) return errc(c, WSAEFAULT);
        return rc;
    });
    regws(18, "WSAGetOverlappedResult", [](GuestCpu& c, U, U ov, U, U, U) {
        return ov ? (c.SetLastError(WSAEOPNOTSUPP), false)
                  : (c.SetLastError(WSAEINVAL), false);
    });
    regws(4, "WSAAsyncGetAddrInfo", [](GuestCpu& c, U hwnd, U, U node, U serv, U, U res) -> U {
        if (!hwnd || !res || (!node && !serv)) {
            c.SetLastError(WSAEINVAL);
            return 0;
        }
        c.SetLastError(WSAEOPNOTSUPP);
        return 0;
    });
    regws(5, "WSAAsyncGetHostByName", [](GuestCpu& c, U hwnd, U, U name, U buf, int buflen) -> U {
        if (!hwnd || !name || !buf || buflen <= 0) {
            c.SetLastError(WSAEINVAL);
            return 0;
        }
        c.SetLastError(WSAEOPNOTSUPP);
        return 0;
    });
    regws(7, "WSACancelAsyncRequest", [errc](GuestCpu& c, U h) {
        if (!h) return errc(c, WSAEINVAL);
        c.SetLastError(WSAEOPNOTSUPP);
        return SOCKET_ERROR;
    });

    regws(3, "WSAAddressToStringW", [this, errc](GuestCpu& c, U addrVa, U addrLen, U, U outStr,
                                                 U outLenPtr) {
        sockaddr_storage ss{};
        if (!addrVa || !outLenPtr || addrLen > sizeof(ss) ||
            !mem_.ReadBytes(addrVa, &ss, size_t(addrLen)))
            return errc(c, WSAEFAULT);
        DWORD chars = 0;
        if (!mem_.ReadBytes(outLenPtr, &chars, 4)) return errc(c, WSAEFAULT);
        DWORD cap = chars ? chars : 1;
        if (cap > 32768) cap = 32768;
        std::vector<wchar_t> buf(size_t(cap) + 1, 0);
        DWORD n = cap;
        int rc = ::WSAAddressToStringW(reinterpret_cast<sockaddr*>(&ss), addrLen, nullptr,
                                       buf.data(), &n);
        if (rc != 0) c.SetLastError(U(::WSAGetLastError()));
        if (outStr && rc == 0 && chars && n <= cap &&
            !mem_.WriteBytes(outStr, buf.data(), size_t(n) * sizeof(wchar_t)))
            return errc(c, WSAEFAULT);
        if (!mem_.WriteBytes(outLenPtr, &n, 4)) return errc(c, WSAEFAULT);
        return rc;
    });
    regws(39, "WSAStringToAddressW", [this, errc](GuestCpu& c, U strVa, int family, U, U addrOut,
                                                  U addrLenPtr) {
        if (!strVa || !addrOut || !addrLenPtr) return errc(c, WSAEFAULT);
        auto text = ReadGuestWide(mem_, strVa, 4096);
        int len = 0;
        if (!mem_.ReadBytes(addrLenPtr, &len, 4) || len < 0) return errc(c, WSAEFAULT);
        sockaddr_storage ss{};
        int n = std::min(len, int(sizeof ss));
        int rc = ::WSAStringToAddressW(text.data(), family, nullptr,
                                       reinterpret_cast<sockaddr*>(&ss), &n);
        if (rc != 0) {
            c.SetLastError(U(::WSAGetLastError()));
            mem_.WriteBytes(addrLenPtr, &n, 4);
            return rc;
        }
        if (n > len || !mem_.WriteBytes(addrOut, &ss, size_t(n)) ||
            !mem_.WriteBytes(addrLenPtr, &n, 4))
            return errc(c, WSAEFAULT);
        return rc;
    });
    regws(56, "getnameinfo", [this, errc](GuestCpu& c, U saVa, int saLen, U hostVa, U hostLen,
                                          U servVa, U servLen, int flags) {
        sockaddr_storage ss{};
        if (!saVa || saLen < 0 || size_t(saLen) > sizeof(ss) ||
            !mem_.ReadBytes(saVa, &ss, size_t(saLen)))
            return errc(c, WSAEFAULT);
        if (hostLen > 65536 || servLen > 65536) return errc(c, WSAEFAULT);
        std::vector<char> host(hostLen ? size_t(hostLen) : size_t(1), 0);
        std::vector<char> serv(servLen ? size_t(servLen) : size_t(1), 0);
        int rc = ::getnameinfo(reinterpret_cast<sockaddr*>(&ss), socklen_t(saLen),
                               hostVa && hostLen ? host.data() : nullptr, DWORD(hostLen),
                               servVa && servLen ? serv.data() : nullptr, DWORD(servLen), flags);
        if (rc != 0) {
            c.SetLastError(U(rc));
            return rc;
        }
        if (hostVa && hostLen && !mem_.WriteBytes(hostVa, host.data(), size_t(hostLen)))
            return errc(c, WSAEFAULT);
        if (servVa && servLen && !mem_.WriteBytes(servVa, serv.data(), size_t(servLen)))
            return errc(c, WSAEFAULT);
        return 0;
    });

    struct GuestBuf { U len, ptr; };
    static_assert(sizeof(GuestBuf) == 8);
    auto loadBufs = [this](U arr, U count, std::vector<std::vector<char>>& store,
                           std::vector<WSABUF>& host, bool readData) {
        if (count == 0) return true;
        if (!arr || count > 64) return false;
        std::vector<GuestBuf> gb(static_cast<size_t>(count));
        if (!mem_.ReadBytes(arr, gb.data(), size_t(count) * sizeof(GuestBuf))) return false;
        store.resize(size_t(count));
        host.resize(size_t(count));
        for (U i = 0; i < count; ++i) {
            if (gb[i].len > 64 * 1024 * 1024) return false;
            store[i].resize(gb[i].len ? size_t(gb[i].len) : size_t(1));
            if (readData && gb[i].len &&
                (!gb[i].ptr || !mem_.ReadBytes(gb[i].ptr, store[i].data(), size_t(gb[i].len))))
                return false;
            host[i].len = ULONG(gb[i].len);
            host[i].buf = store[i].data();
        }
        return true;
    };
    auto storeRecv = [this](U arr, U count, const std::vector<std::vector<char>>& store,
                            const std::vector<WSABUF>& host, U total) {
        if (count == 0) return true;
        std::vector<GuestBuf> gb(static_cast<size_t>(count));
        if (!mem_.ReadBytes(arr, gb.data(), size_t(count) * sizeof(GuestBuf))) return false;
        size_t remain = total;
        for (U i = 0; i < count && remain; ++i) {
            size_t n = std::min<size_t>(size_t(host[i].len), std::min(remain, store[i].size()));
            if (n && (!gb[i].ptr || !mem_.WriteBytes(gb[i].ptr, store[i].data(), n))) return false;
            remain -= n;
        }
        return true;
    };
    regws(32, "WSASend", [this, net, errc, result, loadBufs](GuestCpu& c, U h, U bufs, U count,
                                                             U sentPtr, U flags, U ov, U comp) {
        if (ov || comp) return errc(c, WSAEOPNOTSUPP);
        std::vector<std::vector<char>> store;
        std::vector<WSABUF> host;
        if (!loadBufs(bufs, count, store, host, true)) return errc(c, WSAEFAULT);
        DWORD sent = 0;
        int rc = result(c, ::WSASend(net->get(h), host.empty() ? nullptr : host.data(), count,
                                     &sent, DWORD(flags), nullptr, nullptr));
        if (rc == 0 && sentPtr && !mem_.WriteBytes(sentPtr, &sent, 4)) return errc(c, WSAEFAULT);
        return rc;
    });
    regws(29, "WSARecv", [this, net, errc, result, loadBufs, storeRecv](
                              GuestCpu& c, U h, U bufs, U count, U recvdPtr, U flagsPtr, U ov, U comp) {
        if (ov || comp) return errc(c, WSAEOPNOTSUPP);
        std::vector<std::vector<char>> store;
        std::vector<WSABUF> host;
        if (!loadBufs(bufs, count, store, host, false)) return errc(c, WSAEFAULT);
        DWORD flags = 0, recvd = 0;
        if (flagsPtr && !mem_.ReadBytes(flagsPtr, &flags, 4)) return errc(c, WSAEFAULT);
        int rc = result(c, ::WSARecv(net->get(h), host.empty() ? nullptr : host.data(), count,
                                     &recvd, &flags, nullptr, nullptr));
        if (rc != 0) return rc;
        if ((flagsPtr && !mem_.WriteBytes(flagsPtr, &flags, 4)) ||
            (recvdPtr && !mem_.WriteBytes(recvdPtr, &recvd, 4)) ||
            !storeRecv(bufs, count, store, host, recvd))
            return errc(c, WSAEFAULT);
        return rc;
    });
    regws(33, "WSASendTo", [this, net, errc, result, loadBufs, readAddr](
                                GuestCpu& c, U h, U bufs, U count, U sentPtr, U flags, U toVa, int toLen,
                                U ov, U comp) {
        if (ov || comp) return errc(c, WSAEOPNOTSUPP);
        std::vector<std::vector<char>> store;
        std::vector<WSABUF> host;
        if (!loadBufs(bufs, count, store, host, true)) return errc(c, WSAEFAULT);
        sockaddr_storage ss{};
        if (!readAddr(toVa, toLen, ss)) return errc(c, WSAEFAULT);
        DWORD sent = 0;
        int rc = result(c, ::WSASendTo(net->get(h), host.empty() ? nullptr : host.data(), count,
                                       &sent, DWORD(flags), reinterpret_cast<sockaddr*>(&ss),
                                       toLen, nullptr, nullptr));
        if (rc == 0 && sentPtr && !mem_.WriteBytes(sentPtr, &sent, 4)) return errc(c, WSAEFAULT);
        return rc;
    });
    regws(30, "WSARecvFrom", [this, net, errc, result, loadBufs, storeRecv](
                                  GuestCpu& c, U h, U bufs, U count, U recvdPtr, U flagsPtr, U fromVa,
                                  U fromLenPtr, U ov, U comp) {
        if (ov || comp) return errc(c, WSAEOPNOTSUPP);
        std::vector<std::vector<char>> store;
        std::vector<WSABUF> host;
        if (!loadBufs(bufs, count, store, host, false)) return errc(c, WSAEFAULT);
        sockaddr_storage ss{};
        int fromLen = 0;
        if (fromVa && (!fromLenPtr || !mem_.ReadBytes(fromLenPtr, &fromLen, 4) || fromLen < 0))
            return errc(c, WSAEFAULT);
        fromLen = std::min(fromLen, int(sizeof ss));
        DWORD flags = 0, recvd = 0;
        if (flagsPtr && !mem_.ReadBytes(flagsPtr, &flags, 4)) return errc(c, WSAEFAULT);
        int rc = result(c, ::WSARecvFrom(
                               net->get(h), host.empty() ? nullptr : host.data(), count, &recvd,
                               &flags, fromVa ? reinterpret_cast<sockaddr*>(&ss) : nullptr,
                               fromVa ? &fromLen : nullptr, nullptr, nullptr));
        if (rc != 0) return rc;
        if ((flagsPtr && !mem_.WriteBytes(flagsPtr, &flags, 4)) ||
            (recvdPtr && !mem_.WriteBytes(recvdPtr, &recvd, 4)) ||
            (fromVa && (!mem_.WriteBytes(fromVa, &ss, size_t(fromLen)) ||
                        !mem_.WriteBytes(fromLenPtr, &fromLen, 4))) ||
            !storeRecv(bufs, count, store, host, recvd))
            return errc(c, WSAEFAULT);
        return rc;
    });
    regws(19, "WSAHtonl", [this, net, errc, result](GuestCpu& c, U h, U hostlong, U out) {
        u_long v = 0;
        int rc = result(c, ::WSAHtonl(net->get(h), u_long(hostlong), &v));
        if (rc == 0 && (!out || !mem_.WriteBytes(out, &v, 4))) return errc(c, WSAEFAULT);
        return rc;
    });
    regws(20, "WSAHtons", [this, net, errc, result](GuestCpu& c, U h, U hostshort, U out) {
        u_short v = 0;
        int rc = result(c, ::WSAHtons(net->get(h), u_short(hostshort), &v));
        if (rc == 0 && (!out || !mem_.WriteBytes(out, &v, 2))) return errc(c, WSAEFAULT);
        return rc;
    });
    regws(27, "WSANtohl", [this, net, errc, result](GuestCpu& c, U h, U netlong, U out) {
        u_long v = 0;
        int rc = result(c, ::WSANtohl(net->get(h), u_long(netlong), &v));
        if (rc == 0 && (!out || !mem_.WriteBytes(out, &v, 4))) return errc(c, WSAEFAULT);
        return rc;
    });
    regws(28, "WSANtohs", [this, net, errc, result](GuestCpu& c, U h, U netshort, U out) {
        u_short v = 0;
        int rc = result(c, ::WSANtohs(net->get(h), u_short(netshort), &v));
        if (rc == 0 && (!out || !mem_.WriteBytes(out, &v, 2))) return errc(c, WSAEFAULT);
        return rc;
    });

    auto readProtoList = [this](U protosVa, std::vector<int>& list) {
        list.clear();
        if (!protosVa) return true;
        for (U i = 0; i < 64; ++i) {
            int v = 0;
            if (!mem_.ReadBytes(protosVa + i * 4, &v, 4)) return false;
            list.push_back(v);
            if (!v) return true;
        }
        list.clear();
        return false;
    };
    auto enumProtos = [this, readProtoList](GuestCpu& c, U protosVa, U bufVa, U lenPtr) -> int {
        DWORD len = 0;
        if (!lenPtr || !mem_.ReadBytes(lenPtr, &len, 4)) {
            c.SetLastError(WSAEFAULT);
            return SOCKET_ERROR;
        }
        std::vector<int> list;
        if (!readProtoList(protosVa, list)) {
            c.SetLastError(WSAEFAULT);
            return SOCKET_ERROR;
        }
        if (len > (1u << 20)) {
            c.SetLastError(WSAEFAULT);
            return SOCKET_ERROR;
        }
        std::vector<BYTE> buf(size_t(len ? len : 1), 0);
        LPWSAPROTOCOL_INFOW pb = (bufVa && len)
                                     ? reinterpret_cast<LPWSAPROTOCOL_INFOW>(buf.data())
                                     : nullptr;
        DWORD outLen = len;
        int rc = ::WSAEnumProtocolsW(protosVa ? list.data() : nullptr, pb, &outLen);
        if (rc == SOCKET_ERROR) {
            c.SetLastError(U(::WSAGetLastError()));
            mem_.WriteBytes(lenPtr, &outLen, 4);
            return SOCKET_ERROR;
        }
        if (pb && outLen <= len && !mem_.WriteBytes(bufVa, buf.data(), outLen)) {
            c.SetLastError(WSAEFAULT);
            return SOCKET_ERROR;
        }
        if (!mem_.WriteBytes(lenPtr, &outLen, 4)) {
            c.SetLastError(WSAEFAULT);
            return SOCKET_ERROR;
        }
        return rc;
    };
    regws(15, "WSAEnumProtocolsW", enumProtos);
    regold(1, "EnumProtocolsW", [enumProtos](GuestCpu& c, U protos, U bufVa, U lenPtr) {
        return enumProtos(c, protos, bufVa, lenPtr);
    });
    regws(13, "WSAEnumNameSpaceProvidersW", [this](GuestCpu& c, U lenPtr, U bufVa) -> int {
        if (!lenPtr) {
            c.SetLastError(WSAEFAULT);
            return SOCKET_ERROR;
        }
        DWORD guestLen = 0;
        if (!mem_.ReadBytes(lenPtr, &guestLen, 4)) {
            c.SetLastError(WSAEFAULT);
            return SOCKET_ERROR;
        }
        constexpr DWORD kMaxHostBuf = 1024u * 1024u;
        DWORD hostLen = 65536u;
        std::vector<BYTE> hostBuf;
        INT count = SOCKET_ERROR;
        int hostErr = 0;
        for (int attempt = 0; attempt < 4; ++attempt) {
            if (hostLen > kMaxHostBuf) hostLen = kMaxHostBuf;
            hostBuf.assign(size_t(hostLen), 0);
            DWORD gotLen = hostLen;
            count = ::WSAEnumNameSpaceProvidersW(
                &gotLen, reinterpret_cast<LPWSANAMESPACE_INFOW>(hostBuf.data()));
            if (count >= 0) break;
            hostErr = ::WSAGetLastError();
            if (hostErr != WSAENOBUFS && hostErr != WSAEFAULT &&
                hostErr != int(ERROR_INSUFFICIENT_BUFFER))
                break;
            if (gotLen <= hostLen || gotLen > kMaxHostBuf) break;
            hostLen = gotLen;
        }
        if (count < 0) {
            c.SetLastError(U(hostErr ? hostErr : WSAENOBUFS));
            return SOCKET_ERROR;
        }
        const size_t entryStride = sizeof(WSANAMESPACE_INFOW);
        if (size_t(count) > hostBuf.size() / entryStride) {
            c.SetLastError(WSAENOBUFS);
            return SOCKET_ERROR;
        }
        struct ProviderEntry {
            BYTE raw[32]{};
            std::wstring id;
            bool hasId = false;
        };
        std::vector<ProviderEntry> entries(static_cast<size_t>(count));
        const uintptr_t hostBase = reinterpret_cast<uintptr_t>(hostBuf.data());
        const uintptr_t hostEnd = hostBase + hostBuf.size();
        for (INT i = 0; i < count; ++i) {
            const auto* src =
                reinterpret_cast<const WSANAMESPACE_INFOW*>(hostBuf.data()) + size_t(i);
            ProviderEntry& e = entries[size_t(i)];
            std::memcpy(e.raw, &src->NSProviderId, sizeof(GUID));
            const DWORD ns = src->dwNameSpace;
            const BOOL active = src->fActive;
            const DWORD ver = src->dwVersion;
            std::memcpy(e.raw + 16, &ns, 4);
            std::memcpy(e.raw + 20, &active, 4);
            std::memcpy(e.raw + 24, &ver, 4);
            const wchar_t* idPtr = src->lpszIdentifier;
            if (!idPtr) continue;
            e.hasId = true;
            const uintptr_t ptr = reinterpret_cast<uintptr_t>(idPtr);
            if (ptr >= hostBase && ptr < hostEnd) {
                const size_t maxChars = (hostEnd - ptr) / sizeof(wchar_t);
                for (size_t j = 0; j < maxChars; ++j) {
                    wchar_t ch = 0;
                    std::memcpy(&ch, idPtr + j, sizeof(wchar_t));
                    if (!ch) break;
                    e.id.push_back(ch);
                }
            } else {
                for (size_t j = 0; j < 1024; ++j) {
                    const wchar_t ch = idPtr[j];
                    if (!ch) break;
                    e.id.push_back(ch);
                }
            }
        }
        size_t need = size_t(count) * 32u;
        for (const ProviderEntry& e : entries) {
            if (e.hasId) need += (e.id.size() + 1) * sizeof(wchar_t);
        }
        if (need > size_t(0xFFFFFFFFu)) {
            c.SetLastError(WSAENOBUFS);
            return SOCKET_ERROR;
        }
        const DWORD need32 = DWORD(need);
        if (!mem_.WriteBytes(lenPtr, &need32, 4)) {
            c.SetLastError(WSAEFAULT);
            return SOCKET_ERROR;
        }
        if (count == 0) return 0;
        if (!bufVa || guestLen < need32) {
            c.SetLastError(WSAENOBUFS);
            return SOCKET_ERROR;
        }
        std::vector<BYTE> outBuf(need, 0);
        size_t strOff = size_t(count) * 32u;
        for (size_t i = 0; i < entries.size(); ++i) {
            const ProviderEntry& e = entries[i];
            BYTE* dst = outBuf.data() + i * 32u;
            std::memcpy(dst, e.raw, 32);
            if (e.hasId) {
                const U va = bufVa + U(strOff);
                std::memcpy(dst + 28, &va, 4);
                if (!e.id.empty()) {
                    std::memcpy(outBuf.data() + strOff, e.id.data(),
                                e.id.size() * sizeof(wchar_t));
                }
                strOff += (e.id.size() + 1) * sizeof(wchar_t);
            }
        }
        if (!mem_.WriteBytes(bufVa, outBuf.data(), need32)) {
            c.SetLastError(WSAEFAULT);
            return SOCKET_ERROR;
        }
        return count;
    });
    regws(11, "WSAControl", [](U, U, U, U, U, U) -> U { return U(WSAEOPNOTSUPP); });
    regold(5, "WsControl", [](U, U, U, U, U, U) -> U { return U(WSAEOPNOTSUPP); });
    sockreg(79, 30, "sethostname", [](GuestCpu& c, U, int) {
        c.SetLastError(WSAEOPNOTSUPP);
        return SOCKET_ERROR;
    });
    auto unsupportedLookup = [](GuestCpu& c, U handleOut) {
        if (handleOut) {
            U zero = 0;
            c.Memory().WriteBytes(handleOut, &zero, 4);
        }
        c.SetLastError(WSAEOPNOTSUPP);
        return SOCKET_ERROR;
    };
    regws(23, "WSALookupServiceBeginW", [unsupportedLookup](GuestCpu& c, U, U, U hOut) {
        return unsupportedLookup(c, hOut);
    });
    regws(25, "WSALookupServiceNextW", [](GuestCpu& c, U, U, U, U) {
        c.SetLastError(WSAEOPNOTSUPP);
        return SOCKET_ERROR;
    });
    regws(24, "WSALookupServiceEnd", [](GuestCpu& c, U h) {
        c.SetLastError(h ? WSAEOPNOTSUPP : WSAEINVAL);
        return SOCKET_ERROR;
    });
    regws(36, "WSASetServiceW", [](GuestCpu& c, U, U, U) {
        c.SetLastError(WSAEOPNOTSUPP);
        return SOCKET_ERROR;
    });
    regws(26, "WSANSPIoctl", [](GuestCpu& c, U, U, U, U, U, U, U, U) {
        c.SetLastError(WSAEOPNOTSUPP);
        return SOCKET_ERROR;
    });
    auto spiFail = [this](GuestCpu& c, U errPtr) {
        int err = WSAEOPNOTSUPP;
        if (errPtr) mem_.WriteBytes(errPtr, &err, 4);
        c.SetLastError(WSAEOPNOTSUPP);
        return SOCKET_ERROR;
    };
    regws(41, "WSCDeinstallProvider", [spiFail](GuestCpu& c, U, U errPtr) {
        return spiFail(c, errPtr);
    });
    regws(42, "WSCEnumProtocols", [this, readProtoList](GuestCpu& c, U protosVa, U bufVa,
                                                         U lenPtr, U errPtr) -> int {
        DWORD len = 0;
        if (!lenPtr || !mem_.ReadBytes(lenPtr, &len, 4) || len > (1u << 20)) {
            int err = WSAEFAULT;
            if (errPtr) mem_.WriteBytes(errPtr, &err, 4);
            c.SetLastError(WSAEFAULT);
            return SOCKET_ERROR;
        }
        std::vector<int> list;
        if (!readProtoList(protosVa, list)) {
            int err = WSAEFAULT;
            if (errPtr) mem_.WriteBytes(errPtr, &err, 4);
            c.SetLastError(WSAEFAULT);
            return SOCKET_ERROR;
        }
        std::vector<BYTE> buf(size_t(len ? len : 1), 0);
        LPWSAPROTOCOL_INFOW pb = (bufVa && len) ? reinterpret_cast<LPWSAPROTOCOL_INFOW>(buf.data())
                                                : nullptr;
        DWORD outLen = len;
        int hostErr = 0;
        int rc = ::WSCEnumProtocols(protosVa ? list.data() : nullptr, pb, &outLen, &hostErr);
        if (rc == SOCKET_ERROR) {
            if (!hostErr) hostErr = ::WSAGetLastError();
            if (errPtr) mem_.WriteBytes(errPtr, &hostErr, 4);
            mem_.WriteBytes(lenPtr, &outLen, 4);
            c.SetLastError(U(hostErr));
            return SOCKET_ERROR;
        }
        if (pb && outLen <= len && !mem_.WriteBytes(bufVa, buf.data(), outLen)) {
            int err = WSAEFAULT;
            if (errPtr) mem_.WriteBytes(errPtr, &err, 4);
            c.SetLastError(WSAEFAULT);
            return SOCKET_ERROR;
        }
        if (!mem_.WriteBytes(lenPtr, &outLen, 4)) {
            c.SetLastError(WSAEFAULT);
            return SOCKET_ERROR;
        }
        if (errPtr) {
            int zero = 0;
            mem_.WriteBytes(errPtr, &zero, 4);
        }
        return rc;
    });
    regws(43, "WSCInstallNameSpace", [](GuestCpu& c, U, U, U, U, U) {
        c.SetLastError(WSAEOPNOTSUPP);
        return SOCKET_ERROR;
    });
    regws(44, "WSCInstallProvider", [spiFail](GuestCpu& c, U, U, U, U, U errPtr) {
        return spiFail(c, errPtr);
    });
    regws(45, "WSCUnInstallNameSpace", [](GuestCpu& c, U) {
        c.SetLastError(WSAEOPNOTSUPP);
        return SOCKET_ERROR;
    });
    regws(1, "WPUCompleteOverlappedRequest", [spiFail](GuestCpu& c, U, U, U, U, U errPtr) {
        return spiFail(c, errPtr);
    });
}

bool CeShellNetExtSelfTest() {
    if (CanonicalText(L"\\a\\b\\..\\c") != L"\\a\\c") return false;
    if (CanonicalText(L"C:\\foo\\bar\\..") != L"C:\\foo") return false;
    if (!WildMatch(L"*.txt", L"FOO.TXT") || WildMatch(L"*.txt", L"foo.bin")) return false;
    if (!WildMatch(L"a?c", L"abc") || WildMatch(L"a?c", L"ac")) return false;
    if (!IsGuidText(L"{01234567-89ab-cdef-0123-456789abcdef}")) return false;
    if (IsGuidText(L"not-a-guid")) return false;
    if (ExtPos(L"C:\\dir\\file.txt") != size_t(11) ||
        BaseNamePos(L"C:\\dir\\file.txt") != size_t(7))
        return false;
    if (ArgsPos(L"\"a b\" arg") != size_t(5) ||
        ArgsPos(L"\"noargs\"") != std::wstring::npos)
        return false;
    if (LowerText(L"AbC.TXT") != L"abc.txt") return false;

    WCHAR dir[MAX_PATH]{};
    if (GetTempPathW(MAX_PATH, dir)) {
        WCHAR file[MAX_PATH]{};
        if (!GetTempFileNameW(dir, L"wce", 0, file)) return false;
        bool ok = WriteShortcutFile(std::wstring(file), std::wstring(L"\\Windows\\app.exe"));
        std::wstring target;
        if (ok) ok = ReadShortcutFile(std::wstring(file), target) &&
                     target == L"\\Windows\\app.exe";
        DeleteFileW(file);
        if (!ok) return false;
    }

    if (::ntohl(::htonl(0x11223344u)) != 0x11223344u) return false;
    WSADATA wd{};
    if (::WSAStartup(MAKEWORD(2, 2), &wd) != 0) return false;
    sockaddr_in sin{};
    sin.sin_family = AF_INET;
    sin.sin_port = ::htons(80);
    sin.sin_addr.s_addr = ::inet_addr("127.0.0.1");
    WCHAR addrText[128]{};
    DWORD addrChars = 128;
    int rc = ::WSAAddressToStringW(reinterpret_cast<sockaddr*>(&sin), DWORD(sizeof(sin)), nullptr,
                                   addrText, &addrChars);
    if (rc != 0 || addrText[0] == 0) {
        ::WSACleanup();
        return false;
    }
    ::WSACleanup();

    HANDLE snap = ::CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap != INVALID_HANDLE_VALUE) {
        PROCESSENTRY32W pe{};
        pe.dwSize = DWORD(sizeof(pe));
        bool ok = ::Process32FirstW(snap, &pe) != FALSE;
        ::CloseHandle(snap);
        if (!ok) return false;
    }

    return true;
}
} // namespace wcecl
