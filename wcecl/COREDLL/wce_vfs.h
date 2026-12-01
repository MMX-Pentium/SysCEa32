#pragma once

#include <windows.h>
#include <string>
#include <vector>

// Forward declaration matching stdafx.h WIN32_FIND_DATA_WCECL
struct tagWIN32_FIND_DATA_WCECL;
typedef struct tagWIN32_FIND_DATA_WCECL WIN32_FIND_DATA_WCECL;
typedef WIN32_FIND_DATA_WCECL* LPWIN32_FIND_DATA_WCECL;

// Operation intent for VFS path resolution (P0-1 / P0-2).
enum class VfsIntent {
    Lookup,     // GetFileAttributes / GetFileAttributesEx / GetDiskFreeSpaceEx / existence check
    Read,       // Open existing file for reading
    Write,      // Modify existing file / SetFileAttributes / append
    Create,     // Create new file or directory (CreateDirectory, CopyFile/MoveFile dst)
    Delete,     // DeleteFile / RemoveDirectory / MoveFile src
    Enumerate   // FindFirstFile / FindFirstFileEx
};

enum class VfsMountKind {
    Direct,          // Direct 1:1 host directory (\My Documents, \Temp, \Windows, \Program Files, \Application Data, \Storage Card, \Host\<Drive>)
    Overlay,         // Root overlay: Upper = WCECL_ROOT (writable), Lower = targetDir (read-only)
    Synthetic,       // Virtual directory with no single physical dir (\Host)
    HostPassthrough  // Host absolute (C:\...), UNC (\\...), extended (\\?\...), device (\\.\..., COM1:)
};

struct VfsOpenOptions {
    DWORD desiredAccess;
    DWORD creationDisposition;
    DWORD flagsAndAttributes;
};

struct VfsResult {
    std::wstring hostPath;          // Primary resolved host path (empty if synthetic or error)
    std::wstring lowerHostPath;     // Overlay lower path (used when enumerating or checking lower)
    std::wstring normalizedVfsPath; // Canonical WinCE path (e.g. "\My Documents\foo.txt") when VFS-backed
    VfsMountKind mountKind;
    bool         isSynthetic;       // True for \Host (and \ when queried as root itself)
    bool         isReadOnly;        // True when resolved to read-only lower layer or synthetic mount
    bool         isMountPoint;      // True when path is an exact reserved mount point
    bool         existsInUpper;
    bool         existsInLower;
    bool         lowerIsDir;
    bool         upperIsDir;
    DWORD        virtualAttrs;      // Non-zero when synthetic or mount-specific attrs apply (e.g. TEMPORARY on \Storage Card)
    DWORD        win32Error;        // ERROR_SUCCESS (0) on success; non-zero Win32 error code on rejection
    bool         needMaterializeParents; // True if Upper parent dirs must be created before Create/Write
    bool         setAlreadyExistsOnSuccess; // True for CREATE_ALWAYS / OPEN_ALWAYS when Lower existed
};

// Host path mode toggle (WCECL_HOST_PATHS=1 switches path-returning APIs to host format while keeping VFS input active).
BOOL WceUseHostPathOutput();

// Accessors for key VFS backing host directories (initialized via wce_path).
const std::wstring& WceGetVirtualRootDir();
const std::wstring& WceGetStorageCardDir();
const std::wstring& WceGetWindowsDir();
const std::wstring& WceGetDocumentsDir();
const std::wstring& WceGetTempDir();

// Generic VFS path resolver (handles classification, normalization, relative paths, mounts, overlay hierarchy).
VfsResult WceVfsResolve(LPCWSTR path, VfsIntent intent);

// CreateFileW-specific VFS resolver implementing full CreationDisposition & DELETE_ON_CLOSE semantics.
VfsResult WceVfsResolveOpen(LPCWSTR path, const VfsOpenOptions& options);

// Ensure parent directories exist in the Upper writable layer when VfsResult::needMaterializeParents is true.
BOOL WceVfsMaterializeParents(const std::wstring& hostFilePath);

// Reverse conversion: Host path -> WinCE VFS path with forward-resolution entity verification.
// If forCreate == true, validates against VfsIntent::Create instead of Lookup.
// Respects WCECL_HOST_PATHS=1 (returns normalized hostPath unchanged if enabled).
std::wstring WceHostToVfs(const std::wstring& hostPath, bool forCreate = false);

// Always convert host path to canonical WinCE VFS path (ignores WCECL_HOST_PATHS).
std::wstring WceHostToVfsAlways(const std::wstring& hostPath, bool forCreate = false);

// Helper to determine whether an overlay directory has any remaining entries across Upper + Lower.
BOOL WceVfsIsOverlayDirEmpty(const std::wstring& normalizedVfsDir);

// Unified WinCE Find engine (SRWLOCK-protected handle table; O(1) streaming for Direct FS,
// deduplicated hierarchy merge for Overlay & Synthetic FS; filters '.' / '..'; sets dwOID = 0).
HANDLE WceVfsFindFirstFileExW(
    LPCWSTR lpFileName,
    FINDEX_INFO_LEVELS fInfoLevelId,
    LPWIN32_FIND_DATA_WCECL lpFindFileData,
    FINDEX_SEARCH_OPS fSearchOp,
    LPVOID lpSearchFilter,
    DWORD dwAdditionalFlags);

BOOL WceVfsFindNextFileW(HANDLE hFindFile, LPWIN32_FIND_DATA_WCECL lpFindFileData);
BOOL WceVfsFindClose(HANDLE hFindFile);

// Returns TRUE if handle belongs to the VFS Find handle table (used by CloseHandle_WCECL guard).
BOOL WceVfsIsFindHandle(HANDLE h);

// WinCE special folder resolution (returns VFS path by default, or host path if WCECL_HOST_PATHS=1).
// If fCreate is TRUE, creates the backing host directory.
BOOL WceVfsGetSpecialFolderPath(int nFolder, BOOL fCreate, std::wstring& outPath);

// Helper to map fopen/wfopen mode string ("r", "w", "a", "r+", "wb+", ...) into VfsOpenOptions.
VfsOpenOptions WceModeToOpenOptions(const wchar_t* mode);
