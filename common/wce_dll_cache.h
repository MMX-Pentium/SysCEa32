#pragma once
#include "wce_pe_patcher.h"
#include <map>

static constexpr unsigned WCE_DLL_CACHE_SCHEMA_VERSION = 5;

inline ULONGLONG WceFnv1a64Update(ULONGLONG hash, const void* bytes, size_t size)
{
    const BYTE* p = static_cast<const BYTE*>(bytes);
    for (size_t i = 0; i < size; ++i) hash = (hash ^ p[i]) * 1099511628211ULL;
    return hash;
}

inline ULONGLONG WceFnv1a64StringW(const std::wstring& value, ULONGLONG hash = 14695981039346656037ULL)
{
    return WceFnv1a64Update(hash, value.data(), value.size() * sizeof(wchar_t));
}

inline std::wstring WceHashToHex16(ULONGLONG value)
{
    std::wstring result(16, L'0');
    for (int i = 15; i >= 0; --i) { result[i] = L"0123456789abcdef"[value & 15]; value >>= 4; }
    return result;
}

inline std::wstring WceU64ToWStr(ULONGLONG value)
{
    wchar_t buf[24];
    wchar_t* p = buf + 24;
    do { *--p = static_cast<wchar_t>(L'0' + (value % 10)); value /= 10; } while (value != 0);
    return std::wstring(p, buf + 24);
}

inline std::wstring WceCacheToLowerW(std::wstring value)
{
    for (wchar_t& c : value) c = towlower(c);
    return value;
}

inline std::wstring WceCacheFullPathW(const std::wstring& path)
{
    DWORD n = ::GetFullPathNameW(path.c_str(), 0, NULL, NULL);
    if (!n) return path;
    std::wstring result(n, L'\0');
    DWORD got = ::GetFullPathNameW(path.c_str(), n, &result[0], NULL);
    if (!got || got >= n) return path;
    result.resize(got);
    return result;
}

inline std::wstring WceCacheBaseNameOf(const std::wstring& path)
{
    size_t p = path.find_last_of(L"\\/");
    return p == std::wstring::npos ? path : path.substr(p + 1);
}

inline std::wstring WceCacheDirNameOf(const std::wstring& path)
{
    size_t p = path.find_last_of(L"\\/");
    if (p == std::wstring::npos) return L"";
    return path.substr(0, p == 2 && path[1] == L':' ? 3 : p);
}

inline bool WceCacheEnsureDirRecursive(const std::wstring& dir)
{
    if (dir.empty()) return false;
    DWORD attr = ::GetFileAttributesW(dir.c_str());
    if (attr != INVALID_FILE_ATTRIBUTES) return (attr & FILE_ATTRIBUTE_DIRECTORY) != 0;
    std::wstring parent = WceCacheDirNameOf(dir);
    if (!parent.empty() && parent != dir && !WceCacheEnsureDirRecursive(parent)) return false;
    return ::CreateDirectoryW(dir.c_str(), NULL) || ::GetLastError() == ERROR_ALREADY_EXISTS;
}

inline bool WceCacheFileExistsW(const std::wstring& path)
{
    DWORD attr = ::GetFileAttributesW(path.c_str());
    return attr != INVALID_FILE_ATTRIBUTES && !(attr & FILE_ATTRIBUTE_DIRECTORY);
}

inline bool WceCacheGetFileSize64(const std::wstring& path, ULONGLONG& size)
{
    WIN32_FILE_ATTRIBUTE_DATA data;
    if (!::GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &data) ||
        (data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) return false;
    size = (static_cast<ULONGLONG>(data.nFileSizeHigh) << 32) | data.nFileSizeLow;
    return true;
}

struct WceFileIdentity
{
    ULONGLONG fileSize;
    ULONGLONG mtime;
    DWORD volSerial;
    ULONGLONG fileIndex;
};

inline bool WceCacheGetFileIdentity(HANDLE file, WceFileIdentity& id)
{
    BY_HANDLE_FILE_INFORMATION data;
    if (!::GetFileInformationByHandle(file, &data) || (data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) return false;
    id.fileSize = (static_cast<ULONGLONG>(data.nFileSizeHigh) << 32) | data.nFileSizeLow;
    id.mtime = (static_cast<ULONGLONG>(data.ftLastWriteTime.dwHighDateTime) << 32) | data.ftLastWriteTime.dwLowDateTime;
    id.volSerial = data.dwVolumeSerialNumber;
    id.fileIndex = (static_cast<ULONGLONG>(data.nFileIndexHigh) << 32) | data.nFileIndexLow;
    return true;
}

inline std::wstring WceResolvePersistentCacheRoot(const std::wstring& wceclRootDir)
{
    DWORD n = ::GetEnvironmentVariableW(L"WCECL_DLL_CACHE_ROOT", NULL, 0);
    if (n > 1)
    {
        std::wstring root(n, L'\0');
        DWORD got = ::GetEnvironmentVariableW(L"WCECL_DLL_CACHE_ROOT", &root[0], n);
        if (got && got < n)
        {
            root.resize(got);
            while (root.size() > 1 && (root.back() == L'\\' || root.back() == L'/')) root.pop_back();
            return root;
        }
    }
    std::wstring parent = WceCacheDirNameOf(wceclRootDir);
    return parent.empty() ? L".\\WCECL_dllcache" : parent + L"\\dllcache";
}

inline bool WceLinkOrCopyImmutableFile(const std::wstring& srcImmutable, const std::wstring& dstPath)
{
    if (::CreateHardLinkW(dstPath.c_str(), srcImmutable.c_str(), NULL)) return true;
    return ::CopyFileW(srcImmutable.c_str(), dstPath.c_str(), TRUE) != FALSE;
}

inline std::wstring WceCacheTempSuffix()
{
    static volatile LONG s_seq = 0;
    const LONG seq = ::InterlockedIncrement(&s_seq);
    return WceU64ToWStr(::GetCurrentProcessId()) + L"_" + WceU64ToWStr(::GetCurrentThreadId()) + L"_" +
        WceU64ToWStr(::GetTickCount()) + L"_" + WceU64ToWStr(static_cast<ULONG>(seq));
}

inline void WceCacheRemoveTree(const std::wstring& dir)
{
    WIN32_FIND_DATAW data;
    HANDLE find = ::FindFirstFileW((dir + L"\\*").c_str(), &data);
    if (find != INVALID_HANDLE_VALUE)
    {
        do
        {
            if (!wcscmp(data.cFileName, L".") || !wcscmp(data.cFileName, L"..")) continue;
            std::wstring path = dir + L"\\" + data.cFileName;
            if (data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
            {
                if (!(data.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) WceCacheRemoveTree(path);
                else ::RemoveDirectoryW(path.c_str());
            }
            else ::DeleteFileW(path.c_str());
        } while (::FindNextFileW(find, &data));
        ::FindClose(find);
    }
    ::RemoveDirectoryW(dir.c_str());
}

inline bool WceCacheReadHandle(HANDLE file, ULONGLONG size, std::vector<BYTE>& buf, bool seekToStart = true)
{
    if (size > 64ULL * 1024 * 1024) return false;
    if (seekToStart)
    {
        LARGE_INTEGER start = {};
        if (!::SetFilePointerEx(file, start, NULL, FILE_BEGIN)) return false;
    }
    buf.resize(static_cast<size_t>(size));
    DWORD got = 0;
    return ::ReadFile(file, buf.data(), static_cast<DWORD>(buf.size()), &got, NULL) && got == buf.size();
}

// Optional maxBytes cap (0 = unlimited) lets callers read a file in one pass
// after CreateFile + GetFileInformationByHandle, without a separate
// WceCacheGetFileSize64 stat and without a SetFilePointerEx on a fresh handle.
inline bool WceCacheReadFile(const std::wstring& path, std::vector<BYTE>& buf, size_t maxBytes = 0)
{
    HANDLE file = ::CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) return false;
    WceFileIdentity id;
    bool ok = WceCacheGetFileIdentity(file, id) &&
        (maxBytes == 0 || id.fileSize <= maxBytes) &&
        WceCacheReadHandle(file, id.fileSize, buf, false);
    ::CloseHandle(file);
    return ok;
}

inline bool WceReadAndTransformDll(const std::wstring& path, std::vector<BYTE>& buf,
    WcePeTransformInfo& info, bool* outNotWcePe = nullptr, bool* outUnsupportedArch = nullptr)
{
    if (outNotWcePe) *outNotWcePe = false;
    if (outUnsupportedArch) *outUnsupportedArch = false;
    if (!WceCacheReadFile(path, buf)) return false;
    if (WceTransformWinCeDllPe(buf, info)) return true;
    if (outNotWcePe) *outNotWcePe = (info.status == WcePeTransformStatus::NotWcePe);
    if (outUnsupportedArch) *outUnsupportedArch = (info.status == WcePeTransformStatus::UnsupportedMachine);
    return false;
}

inline bool WceCacheWriteNewFile(const std::wstring& path, const void* bytes, size_t size)
{
    HANDLE file = ::CreateFileW(path.c_str(), GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0;
    bool ok = size <= MAXDWORD && ::WriteFile(file, bytes, static_cast<DWORD>(size), &written, NULL) && written == size;
    ::CloseHandle(file);
    if (!ok) ::DeleteFileW(path.c_str());
    return ok;
}

inline std::string WceCacheUtf8(const std::wstring& value)
{
    if (value.empty()) return "";
    int n = ::WideCharToMultiByte(CP_UTF8, 0, value.data(), static_cast<int>(value.size()), NULL, 0, NULL, NULL);
    std::string result(n, '\0');
    if (n) ::WideCharToMultiByte(CP_UTF8, 0, value.data(), static_cast<int>(value.size()), &result[0], n, NULL, NULL);
    return result;
}

inline std::wstring WceCacheFromUtf8(const std::vector<BYTE>& value)
{
    if (value.empty()) return L"";
    int n = ::MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, reinterpret_cast<const char*>(value.data()),
        static_cast<int>(value.size()), NULL, 0);
    std::wstring result(n, L'\0');
    if (n) ::MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, reinterpret_cast<const char*>(value.data()),
        static_cast<int>(value.size()), &result[0], n);
    return result;
}

struct WceStoreEntry
{
    std::wstring storeKey;
    std::wstring storeFile;
    std::wstring origFullPath;
    std::wstring origBase;
    WcePeTransformInfo info;
    ULONGLONG outSize = 0;
};

inline bool WceCacheSafeBase(const std::wstring& base)
{
    return !base.empty() && base.find_first_of(L"\\/:") == std::wstring::npos && base.find(L"..") == std::wstring::npos;
}

inline bool WceCacheValidateEntry(const std::wstring& dir, const std::wstring& src,
    const std::wstring& base, const WceFileIdentity& id, WceStoreEntry& entry)
{
    std::vector<BYTE> raw;
    if (!WceCacheReadFile(dir + L"\\_meta.txt", raw, 1024 * 1024)) return false;
    const std::wstring text = WceCacheFromUtf8(raw);
    std::map<std::wstring, std::wstring> fields;
    WcePeTransformInfo info;
    size_t pos = 0;
    while (pos < text.size())
    {
        size_t nl = text.find(L'\n', pos);
        std::wstring line = (nl == std::wstring::npos) ? text.substr(pos) : text.substr(pos, nl - pos);
        pos = (nl == std::wstring::npos) ? text.size() : (nl + 1);
        if (!line.empty() && line.back() == L'\r') line.pop_back();
        size_t eq = line.find(L'=');
        if (eq == std::wstring::npos) continue;
        std::wstring key = line.substr(0, eq), value = line.substr(eq + 1);
        if (key == L"dep") info.directImports.push_back(value);
        else if (!fields.emplace(key, value).second) return false;
    }
    auto number = [&](const wchar_t* key, ULONGLONG& out) {
        auto it = fields.find(key);
        if (it == fields.end() || it->second.empty()) return false;
        ULONGLONG n = 0;
        for (wchar_t c : it->second)
        {
            if (c < L'0' || c > L'9' || n > (~0ULL - (c - L'0')) / 10) return false;
            n = n * 10 + (c - L'0');
        }
        out = n;
        return true;
    };
    ULONGLONG v, size, mtime, vol, fid, outsize, machine, subsys, tramp, actual;
    if (!number(L"v", v) || v != WCE_DLL_CACHE_SCHEMA_VERSION ||
        _wcsicmp(fields[L"src"].c_str(), src.c_str()) ||
        !WceCacheSafeBase(fields[L"base"]) || _wcsicmp(fields[L"base"].c_str(), base.c_str()) ||
        !number(L"size", size) || size != id.fileSize || !number(L"mtime", mtime) || mtime != id.mtime ||
        !number(L"vol", vol) || vol != id.volSerial ||
        !number(L"fid", fid) || fid != id.fileIndex || !number(L"outsize", outsize) ||
        !number(L"origMachine", machine) || machine > 65535 || !number(L"origSubsys", subsys) || subsys > 65535 ||
        !number(L"tramp", tramp) || tramp > 3 ||
        !WceCacheGetFileSize64(dir + L"\\" + base, actual) || actual != outsize) return false;
    info.origMachine = static_cast<WORD>(machine);
    info.origSubsys = static_cast<WORD>(subsys);
    info.trampMode = static_cast<int>(tramp);
    entry.storeFile = dir + L"\\" + base;
    entry.origFullPath = src;
    entry.origBase = base;
    entry.info = info;
    entry.outSize = outsize;
    return true;
}

inline bool WceCacheEnsureStoreFile(const std::wstring& storeRoot, const std::wstring& srcPath,
    bool isStub, WceStoreEntry& entry, bool& hit, bool* outNotWcePe = nullptr,
    bool* outUnsupportedArch = nullptr)
{
    hit = false;
    if (outNotWcePe) *outNotWcePe = false;
    if (outUnsupportedArch) *outUnsupportedArch = false;
    entry = WceStoreEntry();
    HANDLE file = ::CreateFileW(srcPath.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) return false;
    WceFileIdentity id;
    if (!WceCacheGetFileIdentity(file, id) || id.fileSize < 0x100 || id.fileSize > 64ULL * 1024 * 1024)
    {
        ::CloseHandle(file);
        return false;
    }
    const std::wstring src = WceCacheFullPathW(srcPath), base = WceCacheBaseNameOf(srcPath);
    if (!WceCacheSafeBase(base)) { ::CloseHandle(file); return false; }
    const std::wstring key = (isStub ? L"stub_" : L"v" + WceU64ToWStr(WCE_DLL_CACHE_SCHEMA_VERSION) + L"_") +
        WceHashToHex16(WceFnv1a64StringW(WceCacheToLowerW(src))) + L"_" + WceHashToHex16(id.fileSize) + L"_" +
        WceHashToHex16(id.mtime) + L"_" + WceHashToHex16((static_cast<ULONGLONG>(id.volSerial) << 32) ^ id.fileIndex);
    const std::wstring finalDir = storeRoot + L"\\" + key;
    if (WceCacheValidateEntry(finalDir, src, base, id, entry))
    {
        ::CloseHandle(file);
        entry.storeKey = key;
        hit = true;
        return true;
    }
    std::vector<BYTE> bytes;
    bool readOk = WceCacheReadHandle(file, id.fileSize, bytes, false);
    ::CloseHandle(file);
    if (!readOk) return false;
    WcePeTransformInfo info;
    if (!isStub && !WceTransformWinCeDllPe(bytes, info))
    {
        if (outNotWcePe) *outNotWcePe = (info.status == WcePeTransformStatus::NotWcePe);
        if (outUnsupportedArch) *outUnsupportedArch = (info.status == WcePeTransformStatus::UnsupportedMachine);
        entry.info = info;
        return false;
    }
    if (!WceCacheEnsureDirRecursive(storeRoot)) return false;
    const std::wstring tmp = storeRoot + L"\\.tmp_" + WceCacheTempSuffix();
    if (!::CreateDirectoryW(tmp.c_str(), NULL)) return false;
    std::wstring meta = L"v=" + WceU64ToWStr(WCE_DLL_CACHE_SCHEMA_VERSION) + L"\nsrc=" + src + L"\nbase=" + base +
        L"\nsize=" + WceU64ToWStr(id.fileSize) + L"\nmtime=" + WceU64ToWStr(id.mtime) +
        L"\nvol=" + WceU64ToWStr(id.volSerial) +
        L"\nfid=" + WceU64ToWStr(id.fileIndex) + L"\noutsize=" + WceU64ToWStr(bytes.size()) +
        L"\norigMachine=" + WceU64ToWStr(info.origMachine) + L"\norigSubsys=" + WceU64ToWStr(info.origSubsys) +
        L"\ntramp=" + WceU64ToWStr(static_cast<unsigned>(info.trampMode)) + L"\n";
    for (const auto& dep : info.directImports) meta += L"dep=" + dep + L"\n";
    const std::string metaBytes = WceCacheUtf8(meta);
    bool written = WceCacheWriteNewFile(tmp + L"\\" + base, bytes.data(), bytes.size()) &&
        WceCacheWriteNewFile(tmp + L"\\_meta.txt", metaBytes.data(), metaBytes.size());
    if (written && ::MoveFileExW(tmp.c_str(), finalDir.c_str(), 0))
    {
        entry.storeKey = key;
        entry.storeFile = finalDir + L"\\" + base;
        entry.origFullPath = src;
        entry.origBase = base;
        entry.info = info;
        entry.outSize = bytes.size();
        return true;
    }
    WceCacheRemoveTree(tmp);
    if (written && WceCacheValidateEntry(finalDir, src, base, id, entry))
    {
        entry.storeKey = key;
        hit = true;
        return true;
    }
    return false;
}

inline bool WceEnsureDllInStore(const std::wstring& storeRoot, const std::wstring& srcPath,
    WceStoreEntry& outEntry, bool& outCacheHit, bool* outNotWcePe = nullptr,
    bool* outUnsupportedArch = nullptr)
{
    return WceCacheEnsureStoreFile(storeRoot, srcPath, false, outEntry, outCacheHit,
        outNotWcePe, outUnsupportedArch);
}

inline bool WceEnsureStubInStore(const std::wstring& storeRoot, const std::wstring& stubPath,
    std::wstring& outStubStoreKey, std::wstring& outStubStoreFile, bool& outHit)
{
    WceStoreEntry entry;
    if (!WceCacheEnsureStoreFile(storeRoot, stubPath, true, entry, outHit, nullptr)) return false;
    outStubStoreKey = entry.storeKey;
    outStubStoreFile = entry.storeFile;
    return true;
}
