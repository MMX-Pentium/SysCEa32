#pragma once

#include <windows.h>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

namespace wcecl {

enum class VfsIntent {
    Lookup,     // GetFileAttributes / GetFileAttributesEx / GetDiskFreeSpaceEx / existence check
    Read,       // Open existing file for reading
    Write,      // Modify existing file / SetFileAttributes / append
    Create,     // Create new file or directory (CreateDirectory, CopyFile/MoveFile dst)
    Delete,     // DeleteFile / RemoveDirectory / MoveFile src
    Enumerate   // FindFirstFile / FindFirstFileEx
};

enum class VfsMountKind {
    Direct,          // Direct 1:1 host dir (\My Documents, \Temp, \Windows, \Program Files, \Application Data, \Storage Card, \Host\<Drive>)
    Overlay,         // Root overlay: Upper = WCECL_ROOT (writable), Lower = targetExeDir (read-only)
    Synthetic,       // Virtual directory with no single physical dir (\Host)
    HostPassthrough  // Host absolute (C:\...), UNC (\\...), extended (\\?\...), device (\\.\..., COM1:)
};

struct VfsOpenOptions {
    DWORD desiredAccess = GENERIC_READ;
    DWORD creationDisposition = OPEN_EXISTING;
    DWORD flagsAndAttributes = FILE_ATTRIBUTE_NORMAL;
};

struct VfsResult {
    std::wstring hostPath;
    std::wstring lowerHostPath;
    std::wstring normalizedVfsPath;
    VfsMountKind mountKind = VfsMountKind::HostPassthrough;
    bool isSynthetic = false;
    bool isReadOnly = false;
    bool isMountPoint = false;
    bool existsInUpper = false;
    bool existsInLower = false;
    bool lowerIsDir = false;
    bool upperIsDir = false;
    DWORD virtualAttrs = 0;
    DWORD win32Error = ERROR_SUCCESS;
    bool needMaterializeParents = false;
    bool setAlreadyExistsOnSuccess = false;
};

struct CeFindData32 {
    WIN32_FILE_ATTRIBUTE_DATA data{};
    DWORD oid{};
    wchar_t name[MAX_PATH]{};
};
static_assert(sizeof(WIN32_FILE_ATTRIBUTE_DATA) == 36);
static_assert(sizeof(CeFindData32) == 560 && offsetof(CeFindData32, name) == 40);

class WceVfsX64 {
public:
    WceVfsX64();
    ~WceVfsX64();

    WceVfsX64(const WceVfsX64&) = delete;
    WceVfsX64& operator=(const WceVfsX64&) = delete;

    void SetTargetExeDir(const std::wstring& dir);
    void SetLauncherDir(const std::wstring& dir);

    bool UseHostPathOutput() const;
    std::wstring VirtualRootDir() const;
    std::wstring WindowsDir() const;
    std::wstring StorageCardDir() const;
    std::wstring DocumentsDir() const;
    std::wstring TempDir() const;

    VfsResult Resolve(const std::wstring& path, VfsIntent intent) const;
    VfsResult ResolveOpen(const std::wstring& path, const VfsOpenOptions& options) const;

    static bool MaterializeParents(const std::wstring& hostFilePath);
    bool IsOverlayDirEmpty(const std::wstring& normalizedVfsDir) const;

    std::wstring HostToVfs(const std::wstring& hostPath, bool forCreate = false) const;
    std::wstring HostToVfsAlways(const std::wstring& hostPath, bool forCreate = false) const;

    bool GetSpecialFolderPath(int nFolder, bool fCreate, std::wstring& outPath) const;

    static VfsOpenOptions ModeToOpenOptions(const std::wstring& mode);
    static bool WildcardMatchWin32(const std::wstring& pattern, const std::wstring& name);

    // Unified WinCE Find engine (instance-scoped, mutex-protected, O(1) streaming for
    // Direct/Passthrough and deduplicated merge for Overlay/Synthetic).
    // Returns guest find handle (0x7F000001..) or UINT32_MAX on failure.
    uint32_t FindFirstFileEx(const std::wstring& lpFileName, uint32_t fInfoLevelId,
                             CeFindData32& outData, uint32_t fSearchOp, DWORD& outErr);
    bool FindNextFile(uint32_t handle, CeFindData32& outData, DWORD& outErr);
    bool FindClose(uint32_t handle, DWORD& outErr);

private:
    struct DirectMountSpec {
        const wchar_t* name;
        const wchar_t* vfsPrefix;
        size_t vfsPrefixLen;
        std::wstring hostRoot;
        bool isStorageCard;
    };

    struct MountTable {
        std::wstring upperRoot;
        std::wstring lowerRoot;
        std::wstring targetExeDir;
        std::wstring tempDir;
        std::wstring documentsDir;
        std::wstring windowsDir;
        std::wstring storageCardDir;
        std::vector<DirectMountSpec> directMounts;
    };

    enum class PathClass {
        Invalid,
        Passthrough,
        VfsRootRelative
    };

    struct OverlayProbe {
        std::wstring upperRoot;
        std::wstring lowerRoot;
        std::wstring upperPath;
        std::wstring lowerPath;
        size_t componentCount = 0;
        bool shadowedByUpperAncestorFile = false;
        bool existsInUpper = false;
        bool upperIsDir = false;
        bool existsInLower = false;
        bool lowerIsDir = false;
        bool parentInUpper = false;
        bool parentInLower = false;
    };

    struct FindContext {
        std::mutex lock;
        bool isStreaming = false;
        bool limitDirs = false;
        HANDLE nativeFind = INVALID_HANDLE_VALUE;
        std::vector<CeFindData32> entries;
        size_t nextIndex = 0;

        ~FindContext() {
            if (nativeFind != INVALID_HANDLE_VALUE) {
                ::FindClose(nativeFind);
                nativeFind = INVALID_HANDLE_VALUE;
            }
        }
    };

    MountTable BuildMountTable() const;
    PathClass ClassifyPath(const MountTable& mt, const std::wstring& raw,
                           std::wstring& outPath, DWORD& outError) const;
    OverlayProbe ProbeOverlayPath(const MountTable& mt, const std::wstring& normVfs,
                                  bool needParentsOnLowerHit = true,
                                  bool needParentsOnMiss = true) const;
    VfsResult ResolveNormalizedVfs(const MountTable& mt, const std::wstring& normVfs,
                                   VfsIntent intent, std::wstring* outDirectMountHostRoot,
                                   bool mountOnly = false) const;

    uint32_t RegisterFindContext(std::shared_ptr<FindContext> ctx, DWORD& outErr);
    uint32_t StartStreamingFind(const std::wstring& hostPattern, bool limitDirs,
                                CeFindData32& outData, DWORD& outErr);
    uint32_t FinalizePreExpandedFind(std::vector<CeFindData32>& allEntries,
                                     const std::wstring& pattern, bool limitDirs,
                                     CeFindData32& outData, DWORD& outErr);

    mutable std::mutex cfg_mutex_;
    std::wstring target_exe_dir_;
    std::wstring launcher_dir_;

    std::mutex find_mutex_;
    std::map<uint32_t, std::shared_ptr<FindContext>> find_map_;
    uint32_t find_seq_ = 0;
};

} // namespace wcecl
