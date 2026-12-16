#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include "hle_gui_state.h"

#include <commctrl.h>
#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <cwchar>
#include <cwctype>
#include <functional>
#include <memory>
#include <mutex>
#include <new>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace wcecl {
namespace {

using U = uint32_t;

constexpr U kE_NOTIMPL = 0x80004001u;
constexpr U kE_NOINTERFACE = 0x80004002u;
constexpr U kE_INVALIDARG = 0x80070057u;
constexpr U kE_OUTOFMEMORY = 0x8007000Eu;
constexpr U kLineErrOperationUnavail = 0x80000049u;
constexpr U kErrorCallNotImplemented = 120u;

bool IsSep(wchar_t ch) { return ch == L'\\' || ch == L'/'; }
bool IsAsciiAlpha(wchar_t ch) {
    return (ch >= L'A' && ch <= L'Z') || (ch >= L'a' && ch <= L'z');
}

bool IsDriveRoot(const std::wstring& path) {
    return path.size() == 3 && IsAsciiAlpha(path[0]) && path[1] == L':' && IsSep(path[2]);
}

std::wstring ReadGuestWide(GuestMemory& mem, U va) {
    if (!va) return {};
    return ReadWide(mem, va);
}

bool WriteGuestWide(GuestMemory& mem, U va, const std::wstring& s) {
    if (!va) return false;
    return mem.WriteBytes(va, s.c_str(), (s.size() + 1) * sizeof(wchar_t));
}

bool WriteGuestWideCap(GuestMemory& mem, U va, const std::wstring& s, U cap) {
    if (!va || cap == 0 || s.size() + 1 > cap) return false;
    return mem.WriteBytes(va, s.c_str(), (s.size() + 1) * sizeof(wchar_t));
}

bool FitsWidth(HDC hdc, const std::wstring& str, UINT dx) {
    SIZE sz{0, 0};
    if (!GetTextExtentPoint32W(hdc, str.c_str(), static_cast<int>(str.size()), &sz)) return false;
    return sz.cx <= static_cast<LONG>(dx);
}

bool WildcardMatchI(const wchar_t* pattern, const wchar_t* text) {
    const wchar_t* starPat = nullptr;
    const wchar_t* starText = nullptr;
    while (*text) {
        if (*pattern == L'*') {
            starPat = pattern++;
            starText = text;
        } else if (*pattern == L'?' ||
                   towlower(static_cast<wint_t>(*pattern)) ==
                       towlower(static_cast<wint_t>(*text))) {
            ++pattern;
            ++text;
        } else if (starPat) {
            pattern = starPat + 1;
            text = ++starText;
        } else {
            return false;
        }
    }
    while (*pattern == L'*') ++pattern;
    return *pattern == L'\0';
}

bool RegQueryDefaultStringW(HKEY root, const std::wstring& subKey, std::wstring& out) {
    out.clear();
    HKEY key = nullptr;
    if (RegOpenKeyExW(root, subKey.c_str(), 0, KEY_READ, &key) != ERROR_SUCCESS) return false;
    DWORD type = 0;
    DWORD cb = 0;
    LONG rc = RegQueryValueExW(key, nullptr, nullptr, &type, nullptr, &cb);
    if (rc != ERROR_SUCCESS || (type != REG_SZ && type != REG_EXPAND_SZ) ||
        cb < sizeof(wchar_t) || cb > (1u << 20)) {
        RegCloseKey(key);
        return false;
    }
    std::vector<wchar_t> buf(cb / sizeof(wchar_t) + 2, L'\0');
    rc = RegQueryValueExW(key, nullptr, nullptr, &type, reinterpret_cast<LPBYTE>(buf.data()), &cb);
    RegCloseKey(key);
    if (rc != ERROR_SUCCESS) return false;
    buf.back() = L'\0';
    std::wstring value(buf.data());
    if (value.empty()) return false;
    if (type == REG_EXPAND_SZ) {
        std::vector<wchar_t> expanded(4096, L'\0');
        DWORD n = ExpandEnvironmentStringsW(value.c_str(), expanded.data(),
                                            static_cast<DWORD>(expanded.size()));
        if (n > 0 && static_cast<size_t>(n) <= expanded.size())
            value.assign(expanded.data());
    }
    out = std::move(value);
    return !out.empty();
}

size_t FindExtensionOffset(const std::wstring& s) {
    size_t lastDot = std::wstring::npos;
    for (size_t i = 0; i < s.size(); ++i) {
        if (IsSep(s[i]) || s[i] == L':')
            lastDot = std::wstring::npos;
        else if (s[i] == L'.')
            lastDot = i;
    }
    return lastDot == std::wstring::npos ? s.size() : lastDot;
}

size_t FindFileNameOffset(const std::wstring& s) {
    size_t last = 0;
    for (size_t i = 0; i < s.size(); ++i) {
        if ((IsSep(s[i]) || s[i] == L':') && i + 1 < s.size()) last = i + 1;
    }
    return last;
}

size_t GetArgsOffset(const std::wstring& s) {
    size_t i = 0;
    if (i < s.size() && s[i] == L'"') {
        ++i;
        while (i < s.size() && s[i] != L'"') ++i;
        if (i < s.size() && s[i] == L'"') ++i;
    } else {
        while (i < s.size() && s[i] != L' ' && s[i] != L'\t') ++i;
    }
    while (i < s.size() && (s[i] == L' ' || s[i] == L'\t')) ++i;
    return i;
}

size_t FindRootDeviceOffset(const std::wstring& s) {
    size_t i = 0;
    while (i < s.size() && IsSep(s[i])) ++i;
    while (i < s.size() && !IsSep(s[i])) ++i;
    return i;
}

void RemoveArgsImpl(std::wstring& s) {
    if (s.empty()) return;
    size_t i = 0;
    if (s[0] == L'"') {
        ++i;
        while (i < s.size() && s[i] != L'"') ++i;
        if (i < s.size() && s[i] == L'"') ++i;
    } else {
        while (i < s.size() && s[i] != L' ' && s[i] != L'\t') ++i;
    }
    s.resize(i);
}

void RemoveBlanksImpl(std::wstring& s) {
    size_t begin = 0;
    while (begin < s.size() && (s[begin] == L' ' || s[begin] == L'\t')) ++begin;
    size_t end = s.size();
    while (end > begin && (s[end - 1] == L' ' || s[end - 1] == L'\t')) --end;
    s = s.substr(begin, end - begin);
}

bool RemoveQuotesImpl(std::wstring& s) {
    if (s.size() >= 2 && s.front() == L'"' && s.back() == L'"') {
        s = s.substr(1, s.size() - 2);
        return true;
    }
    return false;
}

void RemoveTrailingSlashesImpl(std::wstring& s) {
    while (s.size() > 1 && IsSep(s.back())) {
        if (IsDriveRoot(s)) break;
        s.pop_back();
    }
}

void StripPathImpl(std::wstring& s) {
    const size_t off = FindFileNameOffset(s);
    if (off != 0 && off < s.size()) s.erase(0, off);
}

void CompactSlashesImpl(std::wstring& s) {
    std::wstring out;
    out.reserve(s.size());
    bool prevSep = false;
    for (wchar_t ch : s) {
        if (IsSep(ch)) {
            if (!prevSep) out.push_back(L'\\');
            prevSep = true;
        } else {
            out.push_back(ch);
            prevSep = false;
        }
    }
    s = std::move(out);
}

bool MakePrettyImpl(std::wstring& s) {
    if (s.empty()) return false;
    bool hasUpper = false;
    for (wchar_t ch : s) {
        if (iswlower(static_cast<wint_t>(ch))) return false;
        if (iswupper(static_cast<wint_t>(ch))) hasUpper = true;
    }
    if (!hasUpper) return false;
    for (size_t i = 1; i < s.size(); ++i)
        s[i] = static_cast<wchar_t>(towlower(static_cast<wint_t>(s[i])));
    return true;
}

bool ValidFileNameImpl(const std::wstring& s) {
    if (s.empty()) return false;
    for (wchar_t ch : s) {
        if (ch < 0x20 || ch == L'<' || ch == L'>' || ch == L':' || ch == L'"' ||
            ch == L'/' || ch == L'\\' || ch == L'|' || ch == L'?' || ch == L'*')
            return false;
    }
    return true;
}

bool ValidPathImpl(const std::wstring& s) {
    if (s.empty()) return false;
    for (size_t i = 0; i < s.size(); ++i) {
        const wchar_t ch = s[i];
        if (ch < 0x20 || ch == L'<' || ch == L'>' || ch == L'"' || ch == L'|' ||
            ch == L'?' || ch == L'*')
            return false;
        if (ch == L':') {
            if (!(i == 1 && IsAsciiAlpha(s[0]) &&
                  (i + 1 >= s.size() || IsSep(s[i + 1]))))
                return false;
        }
    }
    return true;
}

bool IsGuidImpl(const std::wstring& s) {
    if (s.size() != 38 || s[0] != L'{' || s[37] != L'}') return false;
    for (size_t i = 1; i < 37; ++i) {
        if (i == 9 || i == 14 || i == 19 || i == 24) {
            if (s[i] != L'-') return false;
        } else if (!iswxdigit(static_cast<wint_t>(s[i]))) {
            return false;
        }
    }
    return true;
}

bool IsExeImpl(const std::wstring& s) {
    if (s.empty()) return false;
    const size_t off = FindExtensionOffset(s);
    if (off >= s.size()) return false;
    const std::wstring ext = s.substr(off);
    return _wcsicmp(ext.c_str(), L".exe") == 0 || _wcsicmp(ext.c_str(), L".com") == 0 ||
           _wcsicmp(ext.c_str(), L".bat") == 0 || _wcsicmp(ext.c_str(), L".cmd") == 0 ||
           _wcsicmp(ext.c_str(), L".pif") == 0;
}

bool IsExtensionImpl(const std::wstring& path, const std::wstring& wanted) {
    const size_t off = FindExtensionOffset(path);
    const std::wstring ext = off < path.size() ? path.substr(off) : std::wstring{};
    if (_wcsicmp(ext.c_str(), wanted.c_str()) == 0) return true;
    if (!wanted.empty() && wanted[0] != L'.' && !ext.empty() && ext[0] == L'.' &&
        _wcsicmp(ext.c_str() + 1, wanted.c_str()) == 0)
        return true;
    return false;
}

bool RemoveFileSpecImpl(std::wstring& s) {
    if (s.empty()) return false;
    const size_t len = s.size();
    size_t p = len;
    while (p > 0) {
        --p;
        if (IsSep(s[p]) || s[p] == L':') break;
    }
    if (p == 0 && IsSep(s[0])) {
        if (len > 1) {
            s.resize(1);
            return true;
        }
        return false;
    }
    if (p == 2 && IsAsciiAlpha(s[0]) && s[1] == L':' && IsSep(s[2])) {
        if (len > 3) {
            s.resize(3);
            return true;
        }
        return false;
    }
    if (p == 1 && IsAsciiAlpha(s[0]) && s[1] == L':') {
        if (len > 2) {
            s.resize(2);
            return true;
        }
        return false;
    }
    if (IsSep(s[p])) {
        s.resize(p);
        return true;
    }
    s.clear();
    return true;
}

bool IsUrlImpl(const std::wstring& s) {
    if (s.empty() || !IsAsciiAlpha(s[0])) return false;
    size_t i = 1;
    while (i < s.size() &&
           (IsAsciiAlpha(s[i]) || (s[i] >= L'0' && s[i] <= L'9') || s[i] == L'+' ||
            s[i] == L'-' || s[i] == L'.'))
        ++i;
    return i >= 2 && i < s.size() && s[i] == L':';
}

bool IsAbsoluteDrivePath(const std::wstring& s) {
    size_t i = 0;
    if (i < s.size() && IsSep(s[i])) ++i;
    return i + 2 < s.size() && IsAsciiAlpha(s[i]) && s[i + 1] == L':' && IsSep(s[i + 2]);
}

bool DriveRootRemovable(const std::wstring& path) {
    size_t i = 0;
    if (path.size() >= 4 && path[0] == L'\\' && path[1] == L'\\' && path[2] == L'?' &&
        path[3] == L'\\')
        i = 4;
    else if (!path.empty() && IsSep(path[0]))
        i = 1;
    if (i + 1 >= path.size() || !IsAsciiAlpha(path[i]) || path[i + 1] != L':') return false;
    const wchar_t root[4] = {path[i], L':', L'\\', L'\0'};
    const UINT type = GetDriveTypeW(root);
    return type == DRIVE_REMOVABLE || type == DRIVE_CDROM;
}

void ExtractDeviceRoot(const std::wstring& path, std::wstring& out) {
    out.clear();
    if (path.empty()) return;
    if (path.size() >= 2 && IsAsciiAlpha(path[0]) && path[1] == L':') {
        out.push_back(static_cast<wchar_t>(towlower(static_cast<wint_t>(path[0]))));
        out.push_back(L':');
        return;
    }
    size_t i = 0;
    while (i < path.size() && IsSep(path[i])) ++i;
    while (i < path.size() && !IsSep(path[i])) {
        out.push_back(static_cast<wchar_t>(towlower(static_cast<wint_t>(path[i]))));
        ++i;
    }
}

bool CompactPathImpl(HDC hdc, std::wstring& path, UINT dx) {
    if (path.empty()) return true;
    HDC useDc = hdc;
    bool ownDc = false;
    if (!useDc) {
        useDc = GetDC(nullptr);
        ownDc = useDc != nullptr;
    }
    if (!useDc) return false;

    bool result = false;
    if (FitsWidth(useDc, path, dx)) {
        result = true;
    } else {
        size_t lastSep = std::wstring::npos;
        for (size_t i = 0; i < path.size(); ++i)
            if (IsSep(path[i])) lastSep = i;
        const size_t len = path.size();
        std::wstring scratch;
        if (lastSep != std::wstring::npos && lastSep + 1 < len &&
            len < static_cast<size_t>(MAX_PATH * 2)) {
            const size_t tailLen = len - lastSep;
            size_t maxPrefix = (len >= tailLen + 3) ? (len - tailLen - 3) : 0;
            if (maxPrefix > lastSep) maxPrefix = lastSep;
            for (size_t p = maxPrefix + 1; p > 0; --p) {
                const size_t prefLen = p - 1;
                scratch = path.substr(0, prefLen) + L"..." + path.substr(lastSep);
                if (FitsWidth(useDc, scratch, dx)) {
                    path = scratch;
                    result = true;
                    break;
                }
            }
        }
        if (!result) {
            const std::wstring src =
                (lastSep != std::wstring::npos && lastSep + 1 < len)
                    ? path.substr(lastSep + 1)
                    : path;
            size_t srcLen = src.size();
            if (srcLen >= static_cast<size_t>(MAX_PATH * 2))
                srcLen = static_cast<size_t>(MAX_PATH * 2 - 1);
            if (len >= 3) {
                const size_t maxKeep = (srcLen + 3 <= len) ? srcLen : (len - 3);
                for (size_t k = maxKeep + 1; k > 0; --k) {
                    const size_t keep = k - 1;
                    scratch = src.substr(0, std::min(keep, src.size())) + L"...";
                    if (FitsWidth(useDc, scratch, dx)) {
                        path = scratch;
                        result = true;
                        break;
                    }
                }
            }
            if (!result) path.clear();
        }
    }
    if (ownDc) ReleaseDC(nullptr, useDc);
    return result;
}

bool MakeUniqueNameImpl(GuestMemory& mem,
                        const std::function<bool(const std::wstring&)>& exists,
                        U pathVa, U t1Va, U t2Va, bool link, U outVa, U cap) {
    if (!pathVa || !outVa || cap == 0) return false;
    const wchar_t zero = L'\0';
    mem.WriteBytes(outVa, &zero, sizeof(zero));

    const std::wstring dirIn = ReadGuestWide(mem, pathVa);
    const std::wstring t1 = ReadGuestWide(mem, t1Va);
    const std::wstring t2 = ReadGuestWide(mem, t2Va);

    std::wstring base;
    if (!t1.empty()) {
        const size_t pct = t1.find(L"%s");
        if (pct != std::wstring::npos && !t2.empty()) {
            base = t1.substr(0, pct) + t2 + t1.substr(pct + 2);
        } else {
            base = t1;
        }
    } else if (!t2.empty()) {
        base = t2;
    } else {
        base = L"New File";
    }
    if (link) {
        const size_t off = FindExtensionOffset(base);
        const std::wstring ext = off < base.size() ? base.substr(off) : std::wstring{};
        if (_wcsicmp(ext.c_str(), L".lnk") != 0) base += L".lnk";
    }

    std::wstring dir = dirIn;
    while (dir.size() > 1 && IsSep(dir.back()) && !IsDriveRoot(dir)) dir.pop_back();
    const bool needSep = !dir.empty() && !IsSep(dir.back());
    const std::wstring prefix = dir + (needSep ? L"\\" : L"");

    std::wstring candidate = prefix + base;
    if (!exists(candidate)) return WriteGuestWideCap(mem, outVa, candidate, cap);

    const size_t extOff = FindExtensionOffset(base);
    const std::wstring stem = base.substr(0, extOff);
    const std::wstring ext = base.substr(extOff);
    for (int idx = 2; idx <= 999; ++idx) {
        candidate = prefix + stem + L" (" + std::to_wstring(idx) + L")" + ext;
        if (!exists(candidate)) return WriteGuestWideCap(mem, outVa, candidate, cap);
    }
    return false;
}

}  // namespace

namespace {

struct WceDocListCreate32 {
    U dwStructSize;
    U hwndParent;
    U pszFolder;
    U pstrFilter;
    uint16_t wFilterIndex;
    uint16_t wId;
    U dwFlags;
};
static_assert(sizeof(WceDocListCreate32) == 24);

constexpr UINT kDlmRefresh = WM_USER + 0x258;
constexpr UINT kDlmSetFilterIndex = WM_USER + 0x259;
constexpr UINT kDlmUpdate = WM_USER + 0x25A;
constexpr UINT kDlmDisableUpdates = WM_USER + 0x25B;
constexpr UINT kDlmEnableUpdates = WM_USER + 0x25C;
constexpr UINT kDlmGetSelPathName = WM_USER + 0x25E;
constexpr UINT kDlmSelectItem = WM_USER + 0x25F;
constexpr UINT kDlmSetSelect = WM_USER + 0x260;
constexpr UINT kDlmSetFolder = WM_USER + 0x264;
constexpr UINT kDlmGetSelCount = WM_USER + 0x265;
constexpr UINT kDlmGetFilterIndex = WM_USER + 0x266;
constexpr UINT kDlmGetItemCount = WM_USER + 0x26D;
constexpr U dwDlfShowExtension = 0x0001u;
constexpr wchar_t kDocListClassName[] = L"DocList";
constexpr wchar_t kDocListStateProp[] = L"WCECL_DocListState";

struct DocListEntry {
    std::wstring displayName;
    std::wstring fullVfsPath;
};

struct DocListStateUi {
    HWND hwndList{};
    std::wstring folder;
    uint16_t filterIndex{};
    U flags{};
    int updatesDisabled{};
    std::vector<DocListEntry> items;
    GuestMemory* mem{};
    std::function<std::wstring(const std::wstring&)> resolve;
};

std::wstring NormalizeDocListFolder(const std::wstring& input) {
    if (input.empty()) return L"\\My Documents";
    if (input[0] == L'\\' || input[0] == L'/' ||
        (input.size() >= 3 && input[1] == L':' && (input[2] == L'\\' || input[2] == L'/')))
        return input;
    return L"\\My Documents\\" + input;
}

void PopulateDocList(DocListStateUi* st) {
    if (!st || !st->hwndList) return;
    ListView_DeleteAllItems(st->hwndList);
    st->items.clear();
    std::wstring vfsDir = st->folder.empty() ? L"\\My Documents" : st->folder;
    while (vfsDir.size() > 1 && !IsDriveRoot(vfsDir) &&
           (vfsDir.back() == L'\\' || vfsDir.back() == L'/'))
        vfsDir.pop_back();
    const std::wstring hostDir = st->resolve ? st->resolve(vfsDir) : std::wstring{};
    if (hostDir.empty()) return;
    std::wstring pattern = hostDir;
    if (pattern.back() != L'\\' && pattern.back() != L'/') pattern.push_back(L'\\');
    pattern.push_back(L'*');
    WIN32_FIND_DATAW fd{};
    HANDLE hFind = FindFirstFileW(pattern.c_str(), &fd);
    if (hFind == INVALID_HANDLE_VALUE) return;
    const bool trailingSep = vfsDir.back() == L'\\' || vfsDir.back() == L'/';
    int idx = 0;
    do {
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
        if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
        DocListEntry item;
        item.fullVfsPath = trailingSep ? (vfsDir + fd.cFileName)
                                       : (vfsDir + L"\\" + fd.cFileName);
        item.displayName = fd.cFileName;
        if ((st->flags & dwDlfShowExtension) == 0) {
            const size_t dot = item.displayName.rfind(L'.');
            if (dot != std::wstring::npos && dot > 0) item.displayName.resize(dot);
        }
        LVITEMW lvi{};
        lvi.mask = LVIF_TEXT;
        lvi.iItem = idx;
        lvi.pszText = const_cast<LPWSTR>(item.displayName.c_str());
        if (ListView_InsertItem(st->hwndList, &lvi) >= 0) {
            st->items.push_back(std::move(item));
            ++idx;
        }
    } while (FindNextFileW(hFind, &fd));
    FindClose(hFind);
}

LRESULT CALLBACK DocListWndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    DocListStateUi* st =
        static_cast<DocListStateUi*>(GetPropW(hwnd, kDocListStateProp));
    switch (msg) {
    case WM_SIZE:
        if (st && st->hwndList) {
            const int w = LOWORD(lParam);
            const int h = HIWORD(lParam);
            MoveWindow(st->hwndList, 0, 0, w, h, TRUE);
            ListView_SetColumnWidth(st->hwndList, 0, w > 4 ? (w - 4) : LVSCW_AUTOSIZE_USEHEADER);
        }
        return 0;
    case WM_SETFOCUS:
        if (st && st->hwndList) SetFocus(st->hwndList);
        return 0;
    case LVM_GETNEXTITEM:
    case LVM_SETITEMSTATE:
        if (st && st->hwndList) return SendMessageW(st->hwndList, msg, wParam, lParam);
        return -1;
    case kDlmGetItemCount:
        return st && st->hwndList ? ListView_GetItemCount(st->hwndList) : 0;
    case kDlmGetSelCount:
        return st && st->hwndList ? ListView_GetSelectedCount(st->hwndList) : 0;
    case kDlmGetSelPathName:
        if (st && st->hwndList && st->mem && lParam != 0 && wParam > 0) {
            const int sel = ListView_GetNextItem(st->hwndList, -1, LVNI_SELECTED);
            if (sel >= 0 && static_cast<size_t>(sel) < st->items.size()) {
                const std::wstring& path = st->items[static_cast<size_t>(sel)].fullVfsPath;
                if (path.size() + 1 <= static_cast<size_t>(wParam)) {
                    st->mem->WriteBytes(static_cast<U>(lParam), path.c_str(),
                                        (path.size() + 1) * sizeof(wchar_t));
                    return TRUE;
                }
            }
        }
        return FALSE;
    case kDlmSetSelect:
        if (st && st->hwndList) {
            const int item = static_cast<int>(wParam);
            ListView_SetItemState(st->hwndList, item, LVIS_SELECTED | LVIS_FOCUSED,
                                  LVIS_SELECTED | LVIS_FOCUSED);
            return TRUE;
        }
        return FALSE;
    case kDlmSelectItem:
        if (st && st->mem && st->hwndList && lParam != 0) {
            const std::wstring target = ReadWide(*st->mem, static_cast<U>(lParam));
            for (size_t i = 0; i < st->items.size(); ++i) {
                if (_wcsicmp(st->items[i].fullVfsPath.c_str(), target.c_str()) == 0 ||
                    _wcsicmp(st->items[i].displayName.c_str(), target.c_str()) == 0) {
                    ListView_SetItemState(st->hwndList, static_cast<int>(i),
                                          LVIS_SELECTED | LVIS_FOCUSED,
                                          LVIS_SELECTED | LVIS_FOCUSED);
                    if (wParam) ListView_EnsureVisible(st->hwndList, static_cast<int>(i), FALSE);
                    return TRUE;
                }
            }
        }
        return FALSE;
    case kDlmSetFolder:
        if (st && st->mem) {
            const std::wstring raw =
                lParam ? ReadWide(*st->mem, static_cast<U>(lParam)) : std::wstring{};
            st->folder = NormalizeDocListFolder(raw);
            if (st->updatesDisabled == 0) PopulateDocList(st);
            return TRUE;
        }
        return FALSE;
    case kDlmRefresh:
    case kDlmUpdate:
        if (st) {
            if (st->updatesDisabled == 0) PopulateDocList(st);
            return TRUE;
        }
        return FALSE;
    case kDlmDisableUpdates:
        if (st) ++st->updatesDisabled;
        return TRUE;
    case kDlmEnableUpdates:
        if (st && st->updatesDisabled > 0) {
            --st->updatesDisabled;
            if (st->updatesDisabled == 0) PopulateDocList(st);
        }
        return TRUE;
    case kDlmSetFilterIndex:
        if (st) {
            st->filterIndex = static_cast<uint16_t>(wParam);
            if (st->updatesDisabled == 0) PopulateDocList(st);
            return TRUE;
        }
        return FALSE;
    case kDlmGetFilterIndex:
        return st ? static_cast<LRESULT>(st->filterIndex) : 0;
    case WM_NCDESTROY:
        if (st) {
            RemovePropW(hwnd, kDocListStateProp);
            delete st;
        }
        return DefWindowProcW(hwnd, msg, wParam, lParam);
    default:
        return DefWindowProcW(hwnd, msg, wParam, lParam);
    }
}

void EnsureDocListClassRegistered() {
    WNDCLASSW wc{};
    const HINSTANCE inst = Instance();
    if (!GetClassInfoW(inst, kDocListClassName, &wc)) {
        wc.style = CS_GLOBALCLASS | CS_DBLCLKS;
        wc.lpfnWndProc = DocListWndProc;
        wc.hInstance = inst;
        wc.hCursor = LoadCursorW(nullptr, MAKEINTRESOURCEW(32512));
        wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_WINDOW + 1);
        wc.lpszClassName = kDocListClassName;
        RegisterClassW(&wc);
    }
}

HWND CreateDocListHost(HWND parent, const WceDocListCreate32& dlc, const std::wstring& folder,
                       const std::function<std::wstring(const std::wstring&)>& resolve,
                       GuestMemory* mem) {
    INITCOMMONCONTROLSEX icc{sizeof(icc), ICC_LISTVIEW_CLASSES};
    InitCommonControlsEx(&icc);
    EnsureDocListClassRegistered();
    RECT rc{};
    GetClientRect(parent, &rc);
    const int width = rc.right - rc.left;
    const int height = rc.bottom - rc.top;
    const HINSTANCE inst = Instance();
    HWND hwnd = CreateWindowExW(
        0, kDocListClassName, L"", WS_CHILD | WS_VISIBLE | WS_CLIPCHILDREN, 0, 0, width, height,
        parent, reinterpret_cast<HMENU>(static_cast<UINT_PTR>(dlc.wId)), inst, nullptr);
    if (!hwnd) return nullptr;
    auto* st = new (std::nothrow) DocListStateUi();
    if (!st) {
        DestroyWindow(hwnd);
        SetLastError(ERROR_OUTOFMEMORY);
        return nullptr;
    }
    st->folder = NormalizeDocListFolder(folder);
    st->filterIndex = dlc.wFilterIndex;
    st->flags = dlc.dwFlags;
    st->resolve = resolve;
    st->mem = mem;
    st->hwndList = CreateWindowExW(
        0, WC_LISTVIEWW, L"",
        WS_CHILD | WS_VISIBLE | LVS_REPORT | LVS_NOCOLUMNHEADER | LVS_SHOWSELALWAYS, 0, 0, width,
        height, hwnd, reinterpret_cast<HMENU>(static_cast<UINT_PTR>(1)), inst, nullptr);
    if (!st->hwndList) {
        const DWORD err = GetLastError();
        delete st;
        DestroyWindow(hwnd);
        SetLastError(err);
        return nullptr;
    }
    if (!SetPropW(hwnd, kDocListStateProp, st)) {
        const DWORD err = GetLastError();
        delete st;
        DestroyWindow(hwnd);
        SetLastError(err);
        return nullptr;
    }
    LVCOLUMNW col{};
    col.mask = LVCF_WIDTH;
    col.cx = width > 4 ? (width - 4) : 200;
    ListView_InsertColumn(st->hwndList, 0, &col);
    PopulateDocList(st);
    return hwnd;
}

struct ConnInfo32 {
    U cbSize;
    U dwParams;
    U dwFlags;
    U dwPriority;
    U bExclusive;
    U bDisabled;
    GUID guidDestNet;
    U hWnd;
    U uMsg;
    U lParam;
    U ulMaxCost;
    U ulMinRcvBw;
    U ulMaxConnLatency;
};
static_assert(offsetof(ConnInfo32, hWnd) == 40);
static_assert(offsetof(ConnInfo32, uMsg) == 44);
static_assert(offsetof(ConnInfo32, lParam) == 48);

struct ConnMgrDetailed32 {
    U pNext;
    U dwVer;
    U dwParams;
    U dwType;
    U dwSubtype;
    U dwFlags;
    U dwSecure;
    GUID guidDestNet;
    GUID guidSourceNet;
    U szDescription;
    U szAdapterName;
    U dwConnectionStatus;
    SYSTEMTIME LastConnectTime;
    U dwSignalQuality;
    U pIPAddr;
};
static_assert(sizeof(ConnMgrDetailed32) == 96);
static_assert(offsetof(ConnMgrDetailed32, guidDestNet) == 28);
static_assert(offsetof(ConnMgrDetailed32, szDescription) == 60);
static_assert(offsetof(ConnMgrDetailed32, LastConnectTime) == 72);
static_assert(offsetof(ConnMgrDetailed32, pIPAddr) == 92);

constexpr DWORD kConnMgrStatusConnected = 0x10;
const GUID kDestNetInternet =
    {0x436EF144, 0xB4FB, 0x4863, {0xA0, 0x41, 0x8F, 0x90, 0x5A, 0x62, 0xC5, 0x72}};
const GUID kProxyExtension =
    {0xAF96B0BD, 0xA481, 0x482C, {0xA0, 0x94, 0xA8, 0x44, 0x87, 0x67, 0xA0, 0xC0}};

}  // namespace

void MinimalHle::RegisterShcoreCell() {
    auto& g = *gui_;
    const uint32_t shcore = loader_.FindModule(L"shcore.dll");
    const uint32_t doclist = loader_.FindModule(L"doclist.dll");
    const uint32_t cellcore = loader_.FindModule(L"cellcore.dll");

    auto makeHandler = [&g](auto fn) -> GuestLoader::Handler {
        return [&g, h = BindApi(std::move(fn))](GuestCpu& cpu) { WithGuiContext(g, cpu, h); };
    };
    auto regShcore = [this, shcore, &makeHandler](uint16_t ord, const char* name,
                                                  uint16_t aliasOrd, const char* alias, auto fn) {
        if (!shcore) return;
        auto handler = makeHandler(std::move(fn));
        loader_.RegisterFunction(shcore, ord, name, handler);
        if (alias) loader_.RegisterFunction(shcore, aliasOrd, alias, handler);
    };

    auto hostPath = [this](uint32_t va) -> std::wstring {
        if (!va) return {};
        const std::wstring s = ReadWide(mem_, va);
        if (s.empty()) return {};
        return Path(va, false);
    };
    auto resolveString = [this](const std::wstring& s) -> std::wstring {
        if (s.empty()) return {};
        const size_t bytes = (s.size() + 1) * sizeof(wchar_t);
        const size_t allocSize = (bytes + 4095) & ~size_t(4095);
        const uint32_t scratch = mem_.Allocate(allocSize, kRead | kWrite, 0x6F000000, 0x6FFFFFFF);
        if (!scratch) return {};
        std::wstring result;
        if (mem_.WriteBytes(scratch, s.c_str(), bytes)) result = Path(scratch, false);
        mem_.Free(scratch);
        return result;
    };
    auto existsGuest = [resolveString](const std::wstring& s) {
        const std::wstring host = resolveString(s);
        return !host.empty() && GetFileAttributesW(host.c_str()) != INVALID_FILE_ATTRIBUTES;
    };

    // @1 / alias
    regShcore(1, "PathCompactPathW", 32, "PathCompactPath",
        [this](GuestCpu&, uint32_t hdcVa, uint32_t pathVa, uint32_t dx) -> uint32_t {
            if (!pathVa) return 0;
            std::wstring path = ReadGuestWide(mem_, pathVa);
            if (path.empty()) return 1;
            const bool ok = CompactPathImpl(hdcVa ? Dc(hdcVa) : nullptr, path, static_cast<UINT>(dx));
            WriteGuestWide(mem_, pathVa, path);
            return ok ? 1u : 0u;
        });

    // @2
    regShcore(2, "PathCompactSlashes", 0, nullptr,
        [this](uint32_t pathVa) -> uint32_t {
            if (!pathVa) return 0;
            std::wstring s = ReadGuestWide(mem_, pathVa);
            CompactSlashesImpl(s);
            WriteGuestWide(mem_, pathVa, s);
            return 1;
        });

    // @3 / alias
    regShcore(3, "PathFileExistsW", 33, "PathFileExists",
        [this](uint32_t pathVa) -> uint32_t {
            if (!pathVa) return 0;
            const std::wstring s = ReadWide(mem_, pathVa);
            if (s.empty()) return 0;
            const std::wstring host = Path(pathVa, false);
            if (host.empty()) return 0;
            return GetFileAttributesW(host.c_str()) != INVALID_FILE_ATTRIBUTES ? 1u : 0u;
        });

    // @4 / alias
    regShcore(4, "PathFindExtensionW", 34, "PathFindExtension",
        [this](uint32_t pathVa) -> uint32_t {
            if (!pathVa) return 0;
            const std::wstring s = ReadWide(mem_, pathVa);
            const size_t off = FindExtensionOffset(s);
            return pathVa + static_cast<uint32_t>(off * sizeof(wchar_t));
        });

    // @5 / alias
    regShcore(5, "PathFindFileNameW", 35, "PathFindFileName",
        [this](uint32_t pathVa) -> uint32_t {
            if (!pathVa) return 0;
            const std::wstring s = ReadWide(mem_, pathVa);
            const size_t off = FindFileNameOffset(s);
            return pathVa + static_cast<uint32_t>(off * sizeof(wchar_t));
        });

    // @6
    regShcore(6, "PathFindRootDevice", 0, nullptr,
        [this](uint32_t pathVa) -> uint32_t {
            if (!pathVa) return 0;
            const std::wstring s = ReadWide(mem_, pathVa);
            return pathVa + static_cast<uint32_t>(FindRootDeviceOffset(s) * sizeof(wchar_t));
        });

    // @7 / alias
    regShcore(7, "PathGetArgsW", 36, "PathGetArgs",
        [this](uint32_t pathVa) -> uint32_t {
            if (!pathVa) return 0;
            const std::wstring s = ReadWide(mem_, pathVa);
            return pathVa + static_cast<uint32_t>(GetArgsOffset(s) * sizeof(wchar_t));
        });

    // @8
    regShcore(8, "PathGetAssociation", 0, nullptr,
        [this](uint32_t pathVa, uint32_t assocVa) -> uint32_t {
            if (!pathVa || !assocVa) return 0;
            const std::wstring path = ReadWide(mem_, pathVa);
            const wchar_t zero = L'\0';
            mem_.WriteBytes(assocVa, &zero, sizeof(zero));
            if (path.empty()) return 0;
            const size_t extOff = FindExtensionOffset(path);
            if (extOff >= path.size()) return 0;
            const std::wstring ext = path.substr(extOff);
            if (ext.empty()) return 0;

            std::wstring progId;
            std::wstring cmd;
            bool haveCmd = false;
            if (RegQueryDefaultStringW(HKEY_CLASSES_ROOT, ext, progId)) {
                haveCmd = RegQueryDefaultStringW(
                    HKEY_CLASSES_ROOT, progId + L"\\shell\\open\\command", cmd);
            }
            if (!haveCmd) {
                haveCmd = RegQueryDefaultStringW(
                    HKEY_CLASSES_ROOT, ext + L"\\shell\\open\\command", cmd);
            }
            if (!haveCmd || cmd.empty()) return 0;
            size_t i = 0;
            while (i < cmd.size() && (cmd[i] == L' ' || cmd[i] == L'\t')) ++i;
            size_t len = 0;
            if (i < cmd.size() && cmd[i] == L'"') {
                ++i;
                while (i + len < cmd.size() && cmd[i + len] != L'"') ++len;
            } else {
                while (i + len < cmd.size() && cmd[i + len] != L' ' && cmd[i + len] != L'\t')
                    ++len;
            }
            if (len == 0) return 0;
            if (len >= static_cast<size_t>(MAX_PATH))
                len = static_cast<size_t>(MAX_PATH - 1);
            const std::wstring assoc = cmd.substr(i, len);
            if (!WriteGuestWide(mem_, assocVa, assoc)) return 0;
            return 1;
        });

    // @9
    regShcore(9, "PathIsDatabase", 0, nullptr,
        [](uint32_t) -> uint32_t { return 0; });

    // @10 / alias
    regShcore(10, "PathIsDirectoryW", 37, "PathIsDirectory",
        [this](uint32_t pathVa) -> uint32_t {
            if (!pathVa) return 0;
            const std::wstring s = ReadWide(mem_, pathVa);
            if (s.empty()) return 0;
            const std::wstring host = Path(pathVa, false);
            if (host.empty()) return 0;
            const DWORD attr = GetFileAttributesW(host.c_str());
            return (attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY) != 0)
                       ? 1u
                       : 0u;
        });

    // @11
    regShcore(11, "PathIsExe", 0, nullptr,
        [this](uint32_t pathVa) -> uint32_t {
            if (!pathVa) return 0;
            return IsExeImpl(ReadWide(mem_, pathVa)) ? 1u : 0u;
        });

    // @12
    regShcore(12, "PathIsExtension", 0, nullptr,
        [this](uint32_t pathVa, uint32_t extVa) -> uint32_t {
            if (!pathVa || !extVa) return 0;
            return IsExtensionImpl(ReadWide(mem_, pathVa), ReadWide(mem_, extVa)) ? 1u : 0u;
        });

    // @13
    regShcore(13, "PathIsGUID", 0, nullptr,
        [this](uint32_t pathVa) -> uint32_t {
            if (!pathVa) return 0;
            return IsGuidImpl(ReadWide(mem_, pathVa)) ? 1u : 0u;
        });

    // @14
    regShcore(14, "PathIsLink", 0, nullptr,
        [this](uint32_t pathVa) -> uint32_t {
            if (!pathVa) return 0;
            const std::wstring s = ReadWide(mem_, pathVa);
            if (s.empty()) return 0;
            const size_t off = FindExtensionOffset(s);
            if (off >= s.size()) return 0;
            return _wcsicmp(s.c_str() + off, L".lnk") == 0 ? 1u : 0u;
        });

    // @15
    regShcore(15, "PathIsRemovableDevice", 0, nullptr,
        [this, hostPath](uint32_t pathVa) -> uint32_t {
            if (!pathVa) return 0;
            const std::wstring s = ReadWide(mem_, pathVa);
            if (s.empty()) return 0;
            static const wchar_t kPrefix1[] = L"\\Storage Card";
            static const wchar_t kPrefix2[] = L"/Storage Card";
            constexpr size_t kPrefixLen = 13;
            if (s.size() >= kPrefixLen &&
                (_wcsnicmp(s.c_str(), kPrefix1, kPrefixLen) == 0 ||
                 _wcsnicmp(s.c_str(), kPrefix2, kPrefixLen) == 0)) {
                if (s.size() == kPrefixLen || IsSep(s[kPrefixLen])) return 1;
                return 0;
            }
            if (IsAbsoluteDrivePath(s)) return DriveRootRemovable(s) ? 1u : 0u;
            const std::wstring host = hostPath(pathVa);
            return (!host.empty() && DriveRootRemovable(host)) ? 1u : 0u;
        });

    // @16
    regShcore(16, "PathIsSameDevice", 0, nullptr,
        [this](uint32_t path1, uint32_t path2) -> uint32_t {
            if (!path1 || !path2) return 0;
            const std::wstring s1 = ReadWide(mem_, path1);
            const std::wstring s2 = ReadWide(mem_, path2);
            if (s1.empty() || s2.empty()) return 0;
            std::wstring d1;
            std::wstring d2;
            ExtractDeviceRoot(s1, d1);
            ExtractDeviceRoot(s2, d2);
            if (d1.empty() || d2.empty()) return 0;
            return d1 == d2 ? 1u : 0u;
        });

    // @17 / alias
    regShcore(17, "PathIsURLW", 38, "PathIsURL",
        [this](uint32_t pathVa) -> uint32_t {
            if (!pathVa) return 0;
            return IsUrlImpl(ReadWide(mem_, pathVa)) ? 1u : 0u;
        });

    // @18
    regShcore(18, "PathIsValidFileName", 0, nullptr,
        [this](uint32_t pathVa) -> uint32_t {
            if (!pathVa) return 0;
            return ValidFileNameImpl(ReadWide(mem_, pathVa)) ? 1u : 0u;
        });

    // @19
    regShcore(19, "PathIsValidPath", 0, nullptr,
        [this](uint32_t pathVa) -> uint32_t {
            if (!pathVa) return 0;
            return ValidPathImpl(ReadWide(mem_, pathVa)) ? 1u : 0u;
        });

    // @20 / alias
    regShcore(20, "PathMakePrettyW", 39, "PathMakePretty",
        [this](uint32_t pathVa) -> uint32_t {
            if (!pathVa) return 0;
            std::wstring s = ReadWide(mem_, pathVa);
            if (!MakePrettyImpl(s)) return 0;
            WriteGuestWide(mem_, pathVa, s);
            return 1;
        });

    // @21
    regShcore(21, "PathMakeUniqueName", 0, nullptr,
        [this, existsGuest](uint32_t pathVa, uint32_t t1Va, uint32_t t2Va, uint32_t link,
                            uint32_t outVa) -> uint32_t {
            return MakeUniqueNameImpl(mem_, existsGuest, pathVa, t1Va, t2Va, link != 0, outVa,
                                      MAX_PATH)
                       ? 1u
                       : 0u;
        });

    // @22
    regShcore(22, "PathMakeUniqueNameEx", 0, nullptr,
        [this, existsGuest](uint32_t pathVa, uint32_t t1Va, uint32_t t2Va, uint32_t link,
                            uint32_t outVa, uint32_t cap) -> uint32_t {
            return MakeUniqueNameImpl(mem_, existsGuest, pathVa, t1Va, t2Va, link != 0, outVa, cap)
                       ? 1u
                       : 0u;
        });

    // @23 / alias
    regShcore(23, "PathMatchSpecW", 40, "PathMatchSpec",
        [this](uint32_t fileVa, uint32_t specVa) -> uint32_t {
            if (!fileVa || !specVa) return 0;
            const std::wstring file = ReadWide(mem_, fileVa);
            const std::wstring spec = ReadWide(mem_, specVa);
            size_t cur = 0;
            while (cur < spec.size()) {
                const size_t semi = spec.find(L';', cur);
                const size_t segLen = semi == std::wstring::npos ? spec.size() - cur : semi - cur;
                if (segLen > 0) {
                    const std::wstring seg = spec.substr(cur, std::min(segLen, size_t(MAX_PATH * 2 - 1)));
                    if (WildcardMatchI(seg.c_str(), file.c_str())) return 1;
                }
                if (semi == std::wstring::npos) break;
                cur = semi + 1;
            }
            return 0;
        });

    // @24 / alias
    regShcore(24, "PathRemoveArgsW", 41, "PathRemoveArgs",
        [this](uint32_t pathVa) -> void {
            if (!pathVa) return;
            std::wstring s = ReadWide(mem_, pathVa);
            if (s.empty()) return;
            RemoveArgsImpl(s);
            WriteGuestWide(mem_, pathVa, s);
        });

    // @25 / alias
    regShcore(25, "PathRemoveBlanksW", 42, "PathRemoveBlanks",
        [this](uint32_t pathVa) -> void {
            if (!pathVa) return;
            std::wstring s = ReadWide(mem_, pathVa);
            if (s.empty()) return;
            RemoveBlanksImpl(s);
            WriteGuestWide(mem_, pathVa, s);
        });

    // @26 / alias
    regShcore(26, "PathRemoveExtensionW", 43, "PathRemoveExtension",
        [this](uint32_t pathVa) -> void {
            if (!pathVa) return;
            std::wstring s = ReadWide(mem_, pathVa);
            const size_t off = FindExtensionOffset(s);
            if (off < s.size()) s.resize(off);
            WriteGuestWide(mem_, pathVa, s);
        });

    // @27 / alias
    regShcore(27, "PathRemoveFileSpecW", 44, "PathRemoveFileSpec",
        [this](uint32_t pathVa) -> uint32_t {
            if (!pathVa) return 0;
            std::wstring s = ReadWide(mem_, pathVa);
            if (s.empty()) return 0;
            const bool ok = RemoveFileSpecImpl(s);
            if (ok) WriteGuestWide(mem_, pathVa, s);
            return ok ? 1u : 0u;
        });

    // @28
    regShcore(28, "PathRemoveQuotes", 0, nullptr,
        [this](uint32_t pathVa) -> uint32_t {
            if (!pathVa) return 0;
            std::wstring s = ReadWide(mem_, pathVa);
            if (!RemoveQuotesImpl(s)) return 0;
            WriteGuestWide(mem_, pathVa, s);
            return 1;
        });

    // @29
    regShcore(29, "PathRemoveQuotesAndArgs", 0, nullptr,
        [this](uint32_t pathVa) -> uint32_t {
            if (!pathVa) return 0;
            std::wstring s = ReadWide(mem_, pathVa);
            if (s.empty()) return 0;
            RemoveArgsImpl(s);
            const bool ok = RemoveQuotesImpl(s);
            WriteGuestWide(mem_, pathVa, s);
            return ok ? 1u : 0u;
        });

    // @30
    regShcore(30, "PathRemoveTrailingSlashes", 0, nullptr,
        [this](uint32_t pathVa) -> void {
            if (!pathVa) return;
            std::wstring s = ReadWide(mem_, pathVa);
            if (s.empty()) return;
            RemoveTrailingSlashesImpl(s);
            WriteGuestWide(mem_, pathVa, s);
        });

    // @31 / alias
    regShcore(31, "PathStripPathW", 45, "PathStripPath",
        [this](uint32_t pathVa) -> void {
            if (!pathVa) return;
            std::wstring s = ReadWide(mem_, pathVa);
            if (s.empty()) return;
            StripPathImpl(s);
            WriteGuestWide(mem_, pathVa, s);
        });

    if (doclist) {
        loader_.RegisterFunction(
            doclist, 1, "DocList_Create",
            makeHandler([this, resolveString](GuestCpu& cpu, uint32_t dlcVa) -> uint32_t {
                if (!dlcVa) {
                    cpu.SetLastError(ERROR_INVALID_PARAMETER);
                    return 0;
                }
                WceDocListCreate32 dlc{};
                if (!mem_.ReadBytes(dlcVa, &dlc, sizeof(dlc)) ||
                    dlc.dwStructSize < static_cast<uint32_t>(sizeof(dlc))) {
                    cpu.SetLastError(ERROR_INVALID_PARAMETER);
                    return 0;
                }
                const HWND parent = Win(dlc.hwndParent);
                if (!dlc.hwndParent || !IsWindow(parent)) {
                    cpu.SetLastError(ERROR_INVALID_PARAMETER);
                    return 0;
                }
                const std::wstring folder =
                    dlc.pszFolder ? ReadWide(mem_, dlc.pszFolder) : std::wstring{};
                const std::function<std::wstring(const std::wstring&)> resolver = resolveString;
                HWND child = nullptr;
                WithGuiContext(*gui_, cpu, [&](GuestCpu&) {
                    child = CreateDocListHost(parent, dlc, folder, resolver, &mem_);
                });
                if (!child) {
                    const DWORD err = GetLastError();
                    cpu.SetLastError(err ? err : ERROR_INVALID_PARAMETER);
                    return 0;
                }
                return ToGuestHandle(child);
            }));
    }

    auto regCell = [this, cellcore](uint16_t ord, const char* name,
                                    GuestLoader::Handler handler) {
        if (cellcore) loader_.RegisterFunction(cellcore, ord, name, std::move(handler));
    };

    struct CellExportDesc {
        uint16_t first;
        const char* second;
    };
    static constexpr CellExportDesc kNotImplExports[] = {
        {1, "SimInitialize"}, {2, "SimDeinitialize"}, {3, "SimGetDevCaps"},
        {4, "SimReadPhonebookEntry"}, {5, "SimGetPhonebookStatus"},
        {6, "SimWritePhonebookEntry"}, {7, "SimDeletePhonebookEntry"},
        {8, "SimGetPhoneLockedState"}, {9, "SimUnlockPhone"},
        {10, "SimGetLockingStatus"}, {11, "SimSetLockingStatus"},
        {12, "SimChangeLockingPassword"}, {13, "SimGetSmsStorageStatus"},
        {14, "SimReadMessage"}, {15, "SimWriteMessage"}, {16, "SimDeleteMessage"},
        {17, "SimReadRecord"}, {18, "SimWriteRecord"}, {19, "SimGetRecordInfo"},
        {20, "SimReadRILMessage"}, {21, "SimGetIMSI"},
        {126, "ConnMgrRegisterScheduledConnection"},
        {127, "ConnMgrUnregisterScheduledConnection"},
        {150, "SetRadioState"}, {160, "ExecuteDialString"},
        {162, "CfgUtilCreateCharacteristic"}, {163, "CfgUtilCreateParm"},
        {164, "XMLHGetBstrVarFromAttr"}, {165, "XMLHGetStringAttributeVal"},
        {166, "XMLHGetIntAttributeVal"}, {167, "XMLHGetBooleanAttributeVal"},
        {168, "XMLHGetTranslatedAttributeVal"},
        {169, "XMLHGetCommaSeperatedIntAttributeVal"},
        {170, "XMLHGetRectAttributeVal"}, {171, "XMLHGetCOLORREFAttributeVal"},
        {172, "XMLHGetElementText"}, {173, "XMLHGetSearchElementText"},
        {174, "XMLHSkipXMLProlog"}, {175, "XMLHGetCLSIDAttributeVal"},
        {176, "XMLHGetIDValueList"}, {177, "XMLHChangeTagName"},
        {178, "XMLHDeleteNodeListFromDoc"}, {179, "XMLHDeleteNodeFromDoc"},
        {180, "XMLHDeleteAttributesWithExclusions"}, {183, "XMLHGetOwnerDoc"},
        {184, "XMLHCreateChildElement"}, {185, "XMLHSetTextAttribute"},
        {186, "XMLHInsertChildNodeByPosition"}, {187, "XMLHGetParentPosition"},
        {188, "XMLHPrintNode"}, {189, "XMLHChangeTagNameEx"},
    };
    static constexpr CellExportDesc kLineErrExports[] = {
        {40, "lineGetCallBarringCaps"}, {41, "lineGetCallBarringState"},
        {42, "lineGetCallWaitingCaps"}, {43, "lineGetCallWaitingState"},
        {44, "lineGetCurrentHSCSDStatus"}, {45, "lineGetCurrentOperator"},
        {46, "lineGetEquipmentState"}, {47, "lineGetGeneralInfo"},
        {48, "lineGetGPRSClass"}, {49, "lineGetHSCSDCaps"},
        {50, "lineGetHSCSDState"}, {51, "lineGetMuteState"},
        {52, "lineGetNumberCalls"}, {53, "lineGetOperatorStatus"},
        {54, "lineGetRadioPresence"}, {55, "lineGetRegisterStatus"},
        {56, "lineGetSendCallerIDState"}, {57, "lineGetUSSD"},
        {58, "lineRegister"}, {59, "lineSendUSSD"},
        {60, "lineSetCallBarringPassword"}, {61, "lineSetCallBarringState"},
        {62, "lineSetCallWaitingState"}, {63, "lineSetEquipmentState"},
        {64, "lineSetGPRSClass"}, {65, "lineSetHSCSDState"},
        {66, "lineSetMuteState"}, {67, "lineSetPreferredOperator"},
        {68, "lineSetSendCallerIDState"}, {69, "lineUnregister"},
        {70, "lineGetCurrentAddressID"}, {71, "lineSetCurrentAddressID"},
        {75, "lineGetCurrentSystemType"}, {100, "lineManageCalls"},
        {110, "tapiRequestMakeCallW"},
    };

    const auto notImplHandler = BindApi([]() -> uint32_t { return kE_NOTIMPL; });
    for (const auto& [ord, name] : kNotImplExports) regCell(ord, name, notImplHandler);
    const auto lineErrHandler = BindApi([]() -> uint32_t { return kLineErrOperationUnavail; });
    for (const auto& [ord, name] : kLineErrExports) regCell(ord, name, lineErrHandler);
    const auto falseHandler = BindApi([](GuestCpu& c) -> uint32_t {
        c.SetLastError(kErrorCallNotImplemented);
        return 0;
    });
    regCell(161, "ValidateAPIPermission", falseHandler);
    regCell(191, "IsSuspendResumeConnection", falseHandler);
    regCell(190, "IsAlwaysOnConnection", BindApi([]() -> uint32_t { return 1; }));

    struct ConnHandleSet {
        std::mutex mutex;
        std::set<U> handles;
    };
    const auto conns = std::make_shared<ConnHandleSet>();
    auto newConnection = [this, conns](GuestCpu& cpu) -> U {
        const U h = CreateSync(cpu, true, true, true, 0);
        if (h) {
            std::lock_guard lock(conns->mutex);
            conns->handles.insert(h);
        }
        return h;
    };
    auto isConnection = [conns](U h) -> bool {
        if (!h) return false;
        std::lock_guard lock(conns->mutex);
        return conns->handles.find(h) != conns->handles.end();
    };
    auto takeConnection = [this, conns](U h) -> bool {
        bool found = false;
        {
            std::lock_guard lock(conns->mutex);
            auto it = conns->handles.find(h);
            if (it != conns->handles.end()) {
                conns->handles.erase(it);
                found = true;
            }
        }
        if (found) {
            std::lock_guard lock(mutex_);
            handles_.erase(h);
        }
        return found;
    };
    auto establish = [this, newConnection, takeConnection](GuestCpu& cpu, U infoVa,
                                                          U phVa) -> U {
        if (!phVa) return kE_INVALIDARG;
        const U zero = 0;
        if (!mem_.WriteBytes(phVa, &zero, sizeof(zero))) return kE_INVALIDARG;
        if (!infoVa) return kE_INVALIDARG;
        U cbSize = 0;
        if (!mem_.ReadBytes(infoVa, &cbSize, sizeof(cbSize))) return kE_INVALIDARG;
        if (cbSize < sizeof(U) * 6 + sizeof(GUID)) return kE_INVALIDARG;
        const U h = newConnection(cpu);
        if (!h) return kE_OUTOFMEMORY;
        if (!mem_.WriteBytes(phVa, &h, sizeof(h))) {
            takeConnection(h);
            return kE_INVALIDARG;
        }
        return 0;
    };
    auto readField = [this](U base, size_t off, U& value) -> bool {
        return mem_.ReadBytes(base + static_cast<U>(off), &value, sizeof(value));
    };

    regCell(120, "ConnMgrEstablishConnection",
        BindApi([this, establish, takeConnection, readField](
                    GuestCpu& cpu, U infoVa, U phVa) -> uint32_t {
            const U hr = establish(cpu, infoVa, phVa);
            if (hr != 0) return hr;
            U ph = 0;
            if (!mem_.ReadBytes(phVa, &ph, sizeof(ph)) || !ph) return hr;
            U cbSize = 0;
            if (!readField(infoVa, offsetof(ConnInfo32, cbSize), cbSize)) return hr;
            if (cbSize >= offsetof(ConnInfo32, uMsg) + sizeof(U)) {
                U hWnd = 0;
                U uMsg = 0;
                if (readField(infoVa, offsetof(ConnInfo32, hWnd), hWnd) &&
                    readField(infoVa, offsetof(ConnInfo32, uMsg), uMsg) && hWnd != 0 &&
                    uMsg != 0) {
                    U notifyLParam = 0;
                    if (cbSize >= offsetof(ConnInfo32, lParam) + sizeof(U))
                        readField(infoVa, offsetof(ConnInfo32, lParam), notifyLParam);
                    if (!PostMessageW(Win(hWnd), uMsg,
                                      static_cast<WPARAM>(kConnMgrStatusConnected),
                                      static_cast<LPARAM>(notifyLParam))) {
                        const DWORD err = GetLastError();
                        takeConnection(ph);
                        const U zero = 0;
                        mem_.WriteBytes(phVa, &zero, sizeof(zero));
                        return static_cast<U>(HRESULT_FROM_WIN32(err));
                    }
                }
            }
            return 0;
        }));

    regCell(121, "ConnMgrConnectionStatus",
        BindApi([this, isConnection](U hConnection, U statusVa) -> uint32_t {
            if (!statusVa || !isConnection(hConnection)) return kE_INVALIDARG;
            const U status = kConnMgrStatusConnected;
            return mem_.WriteBytes(statusVa, &status, sizeof(status)) ? 0u : kE_INVALIDARG;
        }));

    regCell(122, "ConnMgrReleaseConnection",
        BindApi([takeConnection](U hConnection, U) -> uint32_t {
            if (hConnection == 0) return kE_INVALIDARG;
            takeConnection(hConnection);
            return 0;
        }));

    regCell(123, "ConnMgrSetConnectionPriority",
        BindApi([isConnection](U hConnection, U) -> uint32_t {
            return isConnection(hConnection) ? 0u : kE_INVALIDARG;
        }));

    regCell(124, "ConnMgrProviderMessage",
        BindApi([this](U, U pguidProvider, U, U, U, U pParams,
                       U cbParamSize) -> uint32_t {
            if (!pguidProvider) return kE_INVALIDARG;
            GUID guid{};
            if (mem_.ReadBytes(pguidProvider, &guid, sizeof(guid)) &&
                IsEqualGUID(guid, kProxyExtension) && pParams != 0 &&
                cbParamSize >= sizeof(U) && cbParamSize <= (1u << 20)) {
                std::vector<unsigned char> zeros(cbParamSize, 0);
                mem_.WriteBytes(pParams, zeros.data(), cbParamSize);
            }
            return kE_NOINTERFACE;
        }));

    regCell(125, "ConnMgrEnumDestinations",
        BindApi([this](int32_t nIndex, U pInfo) -> uint32_t {
            if (!pInfo) return kE_INVALIDARG;
            if (nIndex < 0) return kE_INVALIDARG;
            if (nIndex != 0) return static_cast<U>(HRESULT_FROM_WIN32(ERROR_NO_MORE_ITEMS));
            static const wchar_t description[] = L"Internet";
            if (!mem_.WriteBytes(pInfo, &kDestNetInternet, sizeof(kDestNetInternet))) return kE_INVALIDARG;
            if (!mem_.WriteBytes(pInfo + static_cast<U>(sizeof(GUID)), description,
                                 sizeof(description)))
                return kE_INVALIDARG;
            return 0;
        }));

    regCell(128, "ConnMgrMapURL",
        BindApi([this](U urlVa, U pguid, U pdwIndex) -> uint32_t {
            if (!urlVa || !pguid) return kE_INVALIDARG;
            if (!mem_.WriteBytes(pguid, &kDestNetInternet, sizeof(kDestNetInternet)))
                return kE_INVALIDARG;
            if (pdwIndex) {
                const U zero = 0;
                if (!mem_.WriteBytes(pdwIndex, &zero, sizeof(zero))) return kE_INVALIDARG;
            }
            return 0;
        }));

    regCell(129, "ConnMgrApiReadyEvent",
        BindApi([this](GuestCpu& cpu) -> uint32_t {
            return CreateSync(cpu, true, true, true, 0);
        }));

    regCell(130, "ConnMgrEstablishConnectionSync",
        BindApi([this, establish](GuestCpu& cpu, U infoVa, U phVa, U, U statusVa) -> uint32_t {
            const U hr = establish(cpu, infoVa, phVa);
            if (statusVa) {
                const U status = hr == 0 ? kConnMgrStatusConnected : 0x20u;
                mem_.WriteBytes(statusVa, &status, sizeof(status));
            }
            return hr;
        }));

    regCell(131, "ConnMgrQueryDetailedStatus",
        BindApi([this](U statusVa, U pcbVa) -> uint32_t {
            if (!pcbVa) return kE_INVALIDARG;
            U cb = 0;
            if (!mem_.ReadBytes(pcbVa, &cb, sizeof(cb))) return kE_INVALIDARG;
            static const wchar_t description[] = L"Internet";
            static const wchar_t adapterName[] = L"WCECL0";
            const U required = static_cast<U>(sizeof(ConnMgrDetailed32)) +
                               static_cast<U>(sizeof(description)) +
                               static_cast<U>(sizeof(adapterName));
            if (!statusVa || cb < required) {
                mem_.WriteBytes(pcbVa, &required, sizeof(required));
                return static_cast<U>(HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER));
            }
            std::vector<unsigned char> zeros(required, 0);
            if (!mem_.WriteBytes(statusVa, zeros.data(), required)) return kE_INVALIDARG;
            ConnMgrDetailed32 out{};
            out.dwVer = 1;
            out.dwParams = 0x7F7;
            out.dwType = 2;
            out.dwSubtype = 1;
            out.dwFlags = 2;
            out.guidDestNet = kDestNetInternet;
            out.szDescription = statusVa + static_cast<U>(sizeof(ConnMgrDetailed32));
            out.szAdapterName = out.szDescription + static_cast<U>(sizeof(description));
            out.dwConnectionStatus = kConnMgrStatusConnected;
            GetSystemTime(&out.LastConnectTime);
            out.dwSignalQuality = 255;
            if (!mem_.WriteBytes(statusVa, &out, sizeof(out))) return kE_INVALIDARG;
            if (!mem_.WriteBytes(out.szDescription, description, sizeof(description)) ||
                !mem_.WriteBytes(out.szAdapterName, adapterName, sizeof(adapterName)))
                return kE_INVALIDARG;
            if (!mem_.WriteBytes(pcbVa, &required, sizeof(required))) return kE_INVALIDARG;
            return 0;
        }));

    regCell(132, "ConnMgrRegisterForStatusChangeNotification",
        BindApi([](U, U hWnd) -> uint32_t { return hWnd != 0 ? 0u : kE_INVALIDARG; }));

    regCell(133, "ConnMgrMapConRef",
        BindApi([this](U, U szConRef, U pguid, U pdwIndex) -> uint32_t {
            if (!szConRef || !pguid) return kE_INVALIDARG;
            if (!mem_.WriteBytes(pguid, &kDestNetInternet, sizeof(kDestNetInternet)))
                return kE_INVALIDARG;
            if (pdwIndex) {
                const U zero = 0;
                if (!mem_.WriteBytes(pdwIndex, &zero, sizeof(zero))) return kE_INVALIDARG;
            }
            return 0;
        }));
}

}  // namespace wcecl
