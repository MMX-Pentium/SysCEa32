#include "stdafx.h"
#include <vector>
#include <string>
#include <limits>
#include <stdio.h>

#include "resource.h"
#include "platform.h"
#include "state.h"
#include "logging.h"
#include "pe_logging.h"
#include "pe_image.h"
#include "debug_trace.h"
#include "wce_staging.h"
#include "util.h"
#include "wce_dll_cache.h"
#include "wce_pe_patcher.h"
#include "wce_host_platform.h"
#include "child_peb.h"
#include "fixed_base_reserve.h"
#include "wce_trampoline.h"

// Console --quiet runs have no log sink, so skip expensive diagnostics that
// only exist to be printed (e.g. the 32MB VirtualQueryEx address-space scan).
static bool IsLoggingActive(HWND hDlg)
{
    return hDlg != NULL || !QuietMode;
}

// RAII guard for suspended child process, debug attachment, CONTEXT buffer,
// and temporary fallback DLL cache cleanup on abort or exit.
struct ScopedChildLaunch
{
    PROCESS_INFORMATION pi = {};
    bool debugAttached = false;
    CONTEXT* ctx = nullptr;
    std::wstring tempCacheDir;

    void AttachProcess(const PROCESS_INFORMATION& info, bool dbgAttached)
    {
        pi = info;
        debugAttached = dbgAttached;
    }

    void CloseHandlesAndCtx()
    {
        if (ctx)
        {
            VirtualFree(ctx, 0, MEM_RELEASE);
            ctx = nullptr;
        }
        if (pi.hThread && pi.hThread != INVALID_HANDLE_VALUE)
        {
            CloseHandle(pi.hThread);
            pi.hThread = nullptr;
        }
        if (pi.hProcess && pi.hProcess != INVALID_HANDLE_VALUE)
        {
            CloseHandle(pi.hProcess);
            pi.hProcess = nullptr;
        }
        pi.dwProcessId = 0;
        pi.dwThreadId = 0;
        debugAttached = false;
    }

    void ResetForRetry()
    {
        if (debugAttached && pi.dwProcessId != 0)
            DebugActiveProcessStop(pi.dwProcessId);
        if (pi.hThread && pi.hThread != INVALID_HANDLE_VALUE)
        {
            CloseHandle(pi.hThread);
            pi.hThread = nullptr;
        }
        if (pi.hProcess && pi.hProcess != INVALID_HANDLE_VALUE)
        {
            TerminateProcess(pi.hProcess, 1);
            WaitForSingleObject(pi.hProcess, 2000);
            CloseHandle(pi.hProcess);
            pi.hProcess = nullptr;
        }
        pi.dwProcessId = 0;
        pi.dwThreadId = 0;
        debugAttached = false;
    }

    int Abort(DWORD err = 0)
    {
        DWORD result = err ? err : GetLastError();
        if (IsDebuggerPresent()) DebugBreak();
        ResetForRetry();
        if (ctx)
        {
            VirtualFree(ctx, 0, MEM_RELEASE);
            ctx = nullptr;
        }
        if (!tempCacheDir.empty())
        {
            CleanupTempDirBestEffort(tempCacheDir);
            tempCacheDir.clear();
        }
        return result ? (int)result : -1;
    }

    void CompleteSuccess(bool cleanupTempDir)
    {
        CloseHandlesAndCtx();
        if (cleanupTempDir && !tempCacheDir.empty())
            CleanupTempDirBestEffort(tempCacheDir);
        tempCacheDir.clear();
    }

    ~ScopedChildLaunch()
    {
        if (pi.hProcess || pi.hThread || ctx)
        {
            ResetForRetry();
            if (ctx)
            {
                VirtualFree(ctx, 0, MEM_RELEASE);
                ctx = nullptr;
            }
            if (!tempCacheDir.empty())
                CleanupTempDirBestEffort(tempCacheDir);
        }
    }
};

int RunPortableExecutable(HWND hDlg)
{
#ifndef IgnoreMainCode
    LastChildExitCode = 0;
    WCHAR LogBuf[512] = { };
    WCHAR SizeBuf[128] = { };
    TCHAR FilePath[MAX_PATH] = { };

    if (!GetFullPathName(FilePathSafe, MAX_PATH, FilePath, NULL))
    {
        DWORD err = GetLastError();
        Logf(hDlg, L"GetFullPathName failed: %u", err);
        return err;
    }

    Logf(hDlg, L"Target: %s", FilePath);

    // Load file
    HANDLE hFile = CreateFile(
        FilePath,
        GENERIC_READ,
        FILE_SHARE_READ,
        NULL,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        NULL);

    if (hFile == INVALID_HANDLE_VALUE)
    {
        DWORD err = GetLastError();
        Logf(hDlg, L"CreateFile failed: %u", err);
        return err;
    }

    LARGE_INTEGER fileSizeLi = {};
    if (!GetFileSizeEx(hFile, &fileSizeLi))
    {
        DWORD err = GetLastError();
        CloseHandle(hFile);
        Logf(hDlg, L"GetFileSizeEx failed: %u", err);
        return err;
    }

    if (fileSizeLi.QuadPart <= 0 || (unsigned long long)fileSizeLi.QuadPart > (std::numeric_limits<SIZE_T>::max)())
    {
        CloseHandle(hFile);
        Logf(hDlg, L"File size invalid or too large");
        return ERROR_FILE_INVALID;
    }

    const SIZE_T fLen = (SIZE_T)fileSizeLi.QuadPart;
    DWORD fRead = 0;
    std::vector<char> binary;
    try { binary.resize(fLen); }
    catch (...) { CloseHandle(hFile); return ERROR_NOT_ENOUGH_MEMORY; }

    StrFormatByteSizeW(hDlg, fLen, SizeBuf, 128);
    swprintf_s(LogBuf, 512, L"Reading %s...", SizeBuf);
    SetStatus(hDlg, LogBuf);

    if (!ReadFile(hFile, binary.data(), (DWORD)fLen, &fRead, NULL) || fRead != (DWORD)fLen)
    {
        DWORD err = GetLastError();
        CloseHandle(hFile);
        Logf(hDlg, L"ReadFile failed or short read: %u (read=%u expected=%u)", err, fRead, (DWORD)fLen);
        return err ? err : ERROR_READ_FAULT;
    }

    CloseHandle(hFile);

    SetStatus(hDlg, L"Working with headers...");
    if (fLen >= sizeof(IMAGE_DOS_HEADER))
    {
        const IMAGE_DOS_HEADER* const dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(binary.data());
        if (dos->e_magic == IMAGE_DOS_SIGNATURE)
            LogDosHeader(hDlg, dos);
    }

    PeLogFn peLog = [hDlg](const wchar_t* msg) { SetStatus(hDlg, msg); };
    LoadedPeImage peImg;
    int parseErr = 0;
#if defined(EnvARM)
    const bool enforceArmOnly = true;
#else
    const bool enforceArmOnly = false;
#endif
    if (!ParseAndFlattenPeImage(reinterpret_cast<const BYTE*>(binary.data()), fLen,
            enforceArmOnly, peImg, peLog, parseErr))
    {
        return parseErr;
    }

    const BYTE* const origNtBase = reinterpret_cast<const BYTE*>(binary.data()) + peImg.e_lfanew;
    const IMAGE_SECTION_HEADER* origFirstSection = nullptr;
    if (peImg.is64)
    {
        const auto* nt64 = reinterpret_cast<const IMAGE_NT_HEADERS64*>(origNtBase);
        LogFileHeader(hDlg, &nt64->FileHeader);
        LogOptionalHeader64(hDlg, &nt64->OptionalHeader);
        origFirstSection = IMAGE_FIRST_SECTION(nt64);
    }
    else
    {
        const auto* nt32 = reinterpret_cast<const IMAGE_NT_HEADERS32*>(origNtBase);
        LogFileHeader(hDlg, &nt32->FileHeader);
        LogOptionalHeader32(hDlg, &nt32->OptionalHeader);
        origFirstSection = IMAGE_FIRST_SECTION(nt32);
    }
    LogSections(hDlg, const_cast<PIMAGE_SECTION_HEADER>(origFirstSection), peImg.numberOfSections);

    const bool is64 = peImg.is64;
    const DWORD entryRVA = peImg.entryRVA;
    const SIZE_T sizeOfImage = peImg.sizeOfImage;
    const SIZE_T sizeOfHeaders = peImg.sizeOfHeaders;
    const PVOID preferredBase = reinterpret_cast<PVOID>(static_cast<ULONG_PTR>(peImg.preferredBase));
    const WORD numberOfSections = peImg.numberOfSections;
    const BOOL relocsStripped = peImg.relocsStripped;
    const BOOL canRelocate = peImg.canRelocate;
    const DWORD baseRelocRva = peImg.baseRelocRva;
    const DWORD baseRelocSize = peImg.baseRelocSize;
    std::vector<BYTE>& image = peImg.image;
    const PIMAGE_SECTION_HEADER firstSection = const_cast<PIMAGE_SECTION_HEADER>(origFirstSection);

    // Detect Windows CE ARM/THUMB PE32 from the original headers and patch the
    // local image copy only (localImage == image). The child receives these
    // bytes through WriteProcessMemory; the file on disk is never modified.
    BOOL wcePeImage = FALSE;
    std::wstring wceDllCacheDir;
    std::wstring wceDllCacheRoot;
    bool wceCacheIsTempFallback = false;
    std::wstring launchStubPath(StubPath);
    std::vector<WCHAR> childEnvBlock;
    if (!is64)
    {
        auto localNt = reinterpret_cast<IMAGE_NT_HEADERS32*>(image.data() + peImg.e_lfanew);
        wcePeImage = PatchWcePe32Image(localNt, image.data(), sizeOfImage, peLog);

        if (wcePeImage)
        {
            std::wstring targetFull(FilePath);
            std::wstring targetDir = WceCacheDirNameOf(targetFull);
            std::wstring stubDir = WceCacheDirNameOf(std::wstring(StubPath));

            // Locate sibling pelauncher_cli.exe so child CreateProcessW calls can
            // seamlessly launch nested WinCE ARM executables.
            std::wstring launcherCliPath;
            WCHAR selfPath[MAX_PATH] = { };
            if (GetModuleFileNameW(NULL, selfPath, MAX_PATH) > 0)
            {
                std::wstring selfDir = WceCacheDirNameOf(selfPath);
                if (!selfDir.empty())
                {
                    std::wstring cand = (selfDir.back() == L'\\' ? selfDir : selfDir + L"\\") + L"pelauncher_cli.exe";
                    if (WceCacheFileExistsW(cand))
                        launcherCliPath = cand;
                }
            }
            if (launcherCliPath.empty() && !stubDir.empty())
            {
                std::wstring cand = (stubDir.back() == L'\\' ? stubDir : stubDir + L"\\") + L"pelauncher_cli.exe";
                if (WceCacheFileExistsW(cand))
                    launcherCliPath = cand;
            }

            WCHAR tmpBuf[MAX_PATH] = { };
            DWORD tmpLen = GetTempPathW(MAX_PATH, tmpBuf);
            std::wstring tmpRoot = tmpLen > 0 ? std::wstring(tmpBuf, tmpLen) : L".\\";
            while (!tmpRoot.empty() && (tmpRoot.back() == L'\\' || tmpRoot.back() == L'/'))
                tmpRoot.pop_back();

            std::wstring wceclRootDir = ResolveWceclRootDir(tmpRoot);
            std::wstring wceWindowsDir = wceclRootDir + L"\\Windows";

            std::vector<std::wstring> extraDirs = GetEffectiveExtraDllDirs();
            wceDllCacheRoot = WceCacheFullPathW(WceResolvePersistentCacheRoot(wceclRootDir));
            PrePatchResult staging = PrePatchTargetWceImports(
                hDlg, image.data(), sizeOfImage, &localNt->OptionalHeader, targetFull,
                targetDir, extraDirs, wceWindowsDir, wceclRootDir);
            wceDllCacheDir = staging.cacheDir;
            wceCacheIsTempFallback = staging.isTempFallback;
            if (staging.failed)
            {
                Logf(hDlg, L"WinCE DLL staging failed; refusing to launch with an incomplete dependency set");
                return ERROR_WRITE_FAULT;
            }
            if (!staging.shadowStubPath.empty())
            {
                launchStubPath = staging.shadowStubPath;
            }

            WCHAR noCacheEnv[8] = {};
            bool noDllCache = staging.noDllCache || DisableDllCache ||
                (GetEnvironmentVariableW(L"WCECL_NO_DLL_CACHE", noCacheEnv, 8) && wcscmp(noCacheEnv, L"1") == 0);
            std::wstring dllStoreDir = noDllCache ? L"" : wceDllCacheRoot + L"\\store";
            childEnvBlock = BuildWceChildEnvironmentBlock(
                targetFull, stubDir, targetDir, launcherCliPath, wceDllCacheDir,
                wceDllCacheRoot, dllStoreDir, noDllCache, HighDpiMode,
                ForceWindowedMode, ScreenSizeSpec, wceclRootDir, extraDirs);
            const wchar_t* cacheMode = staging.noDllCache ? (staging.isTempFallback ? L"disabled/temp" : L"disabled") : (staging.isTempFallback ? L"fallback/temp" : L"persistent");
            Logf(hDlg, L"WinCE DLL staging: %u DLL(s) (cache=%s, store hit=%u miss=%u, gen=%s) in %lu ms -> '%s'",
                staging.stagedCount, cacheMode, staging.storeHits, staging.storeMisses,
                staging.genHit ? L"hit" : L"miss", (unsigned long)staging.elapsedMs, staging.cacheDir.c_str());
            Logf(hDlg, L"WinCE env: WCECL_TARGET_EXE='%s' root='%s' cache='%s'",
                targetFull.c_str(), wceclRootDir.c_str(), wceDllCacheDir.c_str());
            Logf(hDlg, L"WinCE window mode: force-windowed=%s screen-size='%s' (inherit = WCECL env or wcecl.ini)",
                ForceWindowedMode < 0 ? L"inherit" : (ForceWindowedMode ? L"on" : L"off"),
                ScreenSizeSpec.empty() ? L"inherit" : ScreenSizeSpec.c_str());
        }
    }

    SetStatus(hDlg, L"Launching new instance...");

    ScopedChildLaunch launch;
    if (wceCacheIsTempFallback)
        launch.tempCacheDir = wceDllCacheDir;

    launch.ctx = (CONTEXT*)VirtualAlloc(NULL, sizeof(CONTEXT), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!launch.ctx)
    {
        DWORD err = GetLastError();
        Logf(hDlg, L"VirtualAlloc for CONTEXT failed: %u", err);
        return launch.Abort(err ? err : ERROR_NOT_ENOUGH_MEMORY);
    }

    WCHAR Args[ARGS_LEN] = { };
    swprintf_s(Args, ARGS_LEN, L"\"%s\" %s", launchStubPath.c_str(), FilePathArgs);
    DWORD creationFlags = CREATE_SUSPENDED | (DebugTraceChild ? DEBUG_ONLY_THIS_PROCESS : 0);
    LPVOID envPtr = NULL;
    if (!childEnvBlock.empty())
    {
        creationFlags |= CREATE_UNICODE_ENVIRONMENT;
        envPtr = childEnvBlock.data();
    }

    const WceHostProfile& host = WceGetCurrentHostProfile();
    Logf(hDlg, L"Host platform: %hs (OS %u.%u.%u, sku=0x%X, arch=%hs pm=0x%04X nm=0x%04X wow64=%d, quirks=0x%08X%hs%hs)",
        host.name,
        (unsigned)host.osMajor, (unsigned)host.osMinor, (unsigned)host.osBuild,
        (unsigned)host.productInfo,
        WceProcessArchStateName(host.arch.state),
        (unsigned)host.arch.processMachine,
        (unsigned)host.arch.nativeMachine,
        host.arch.isWow64Known ? (host.arch.isWow64 ? 1 : 0) : -1,
        (unsigned)host.quirks,
        host.overridden ? ", override from " : "",
        host.overridden ? WceHostPlatformName(host.detectedId) : "");
    if (wcePeImage && host.HasQuirk(WCE_HOST_QUIRK_NEEDS_EXTERNAL_A32_ENABLER))
    {
        Logf(hDlg, L"Host platform note: '%hs' requires an external A32 enabler driver for ARM (CPSR.T=0) execution",
            host.name);
    }

    WceChildPebInfo pebInfo;
    void* remoteBase = NULL;
    BOOL usedRelocationFallback = FALSE;
    const ULONGLONG preferredBase64 = peImg.preferredBase;
    const int maxLaunchAttempts = (!canRelocate) ? host.fixedBaseMaxLaunchAttempts : 1;

    uint64_t reserveBase64 = 0;
    uint64_t reserveSize64 = 0;
    bool tryFixedBaseReserve = false;
    if (!canRelocate)
    {
        const uint64_t maxUserAddress = (sizeof(void*) == 4)
            ? 0x7FFF0000ULL
            : 0x00007FFFFFFE0000ULL;
        tryFixedBaseReserve = ComputeFixedBaseReserveRange(
            preferredBase64, (uint64_t)sizeOfImage, maxUserAddress,
            &reserveBase64, &reserveSize64);
    }
    const ULONG_PTR reserveBase = (ULONG_PTR)reserveBase64;
    const SIZE_T reserveSize = (SIZE_T)reserveSize64;

    for (int attempt = 1; attempt <= maxLaunchAttempts; ++attempt)
    {
        STARTUPINFOW startup_info;
        PROCESS_INFORMATION process_info;
        SecureZeroMemory(&startup_info, sizeof(startup_info));
        SecureZeroMemory(&process_info, sizeof(process_info));
        startup_info.cb = sizeof(startup_info);
        pebInfo = WceChildPebInfo{};
        remoteBase = NULL;
        usedRelocationFallback = FALSE;

        Logf(hDlg, L"CreateProcess: '%s' args='%s' flags=0x%X (attempt %d/%d)",
            launchStubPath.c_str(), Args, (unsigned)creationFlags, attempt, maxLaunchAttempts);
        BOOL created = FALSE;
        DWORD createErr = ERROR_SUCCESS;
        WceFixedBaseReserveResult reserveResult = {};
        bool reserveArmed = false;
        {
            ScopedFixedBaseReserve reserveGuard;
            if (tryFixedBaseReserve)
            {
                reserveArmed = reserveGuard.Arm(reserveBase, reserveSize);
                if (attempt == 1)
                {
                    if (reserveArmed)
                    {
                        Logf(hDlg, L"Fixed-base pre-reserve: armed 0x%p..0x%p (size=0x%llX, IAT slots=%d)",
                            (void*)reserveBase, (void*)(reserveBase + reserveSize),
                            (unsigned long long)reserveSize, reserveGuard.HookedSlotCount());
                    }
                    else
                    {
                        Logf(hDlg, L"Fixed-base pre-reserve: not armed (IAT slots=%d); continuing without pre-reserve",
                            reserveGuard.HookedSlotCount());
                    }
                }
                if (!reserveArmed)
                    tryFixedBaseReserve = false;
            }
            created = CreateProcessW(launchStubPath.c_str(), Args, NULL, NULL, FALSE, creationFlags, envPtr, NULL, &startup_info, &process_info);
            if (!created)
                createErr = GetLastError();
            if (reserveArmed)
                reserveResult = reserveGuard.TakeResult();
        }
        if (reserveArmed)
        {
            if (reserveResult.applied)
            {
                Logf(hDlg, L"Fixed-base pre-reserve: PS_ATTRIBUTE_MEMORY_RESERVE applied (status=0x%08X)",
                    (unsigned)reserveResult.reserveStatus);
            }
            else if (reserveResult.fallbackUsed)
            {
                Logf(hDlg, L"Fixed-base pre-reserve: PS_ATTRIBUTE_MEMORY_RESERVE failed (status=0x%08X); fell back to standard CreateProcess",
                    (unsigned)reserveResult.reserveStatus);
                if ((uint32_t)reserveResult.reserveStatus != WCE_STATUS_CONFLICTING_ADDRESSES)
                    tryFixedBaseReserve = false;
            }
            else if (!reserveResult.intercepted)
            {
                Logf(hDlg, L"Fixed-base pre-reserve: NtCreateUserProcess not intercepted (IAT slots=%d); continuing without pre-reserve",
                    reserveResult.hookedSlots);
                tryFixedBaseReserve = false;
            }
            else
            {
                Logf(hDlg, L"Fixed-base pre-reserve: NtCreateUserProcess intercepted but injection skipped (status=0x%08X); continuing without pre-reserve",
                    (unsigned)reserveResult.reserveStatus);
                tryFixedBaseReserve = false;
            }
        }

        if (!created)
        {
            Logf(hDlg, L"CreateProcess failed: %u", createErr);
            return launch.Abort(createErr);
        }

        launch.AttachProcess(process_info, DebugTraceChild != FALSE);

        Logf(hDlg, L"Child created suspended: PID=%u TID=%u",
            (unsigned)launch.pi.dwProcessId, (unsigned)launch.pi.dwThreadId);

        if (attempt == 1 && IsLoggingActive(hDlg))
        {
            // Dump the child address space on the initial attempt while suspended.
            LogMemoryMap(hDlg, launch.pi.hProcess, 0x00000000, 0x02000000);
            LogMemoryRegion(hDlg, launch.pi.hProcess, 0x00010000, L"Probe");
        }

        SetStatus(hDlg, L"Getting context...");
#if defined(Env64)
        launch.ctx->ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
#else
        launch.ctx->ContextFlags = CONTEXT_FULL;
#endif
        if (!GetThreadContext(launch.pi.hThread, launch.ctx))
        {
            DWORD err = GetLastError();
            Logf(hDlg, L"GetThreadContext failed: %u", err);
            return launch.Abort(err);
        }

        if (attempt == 1)
        {
#if defined(EnvARM)
            Logf(hDlg, L"Initial CONTEXT: R0=0x%08X R1=0x%08X R2=0x%08X R3=0x%08X R11=0x%08X Sp=0x%08X Lr=0x%08X Pc=0x%08X Cpsr=0x%08X",
                (unsigned)launch.ctx->R0, (unsigned)launch.ctx->R1, (unsigned)launch.ctx->R2, (unsigned)launch.ctx->R3,
                (unsigned)launch.ctx->R11, (unsigned)launch.ctx->Sp, (unsigned)launch.ctx->Lr, (unsigned)launch.ctx->Pc,
                (unsigned)launch.ctx->Cpsr);
#else
            Logf(hDlg, L"Initial CONTEXT: PEB reg=0x%p Entry reg=0x%p",
                (void*)launch.ctx->PEB_PTR_REG, (void*)launch.ctx->ENTRY_REG);
#endif
        }

        DWORD pebErr = ERROR_SUCCESS;
        if (!InspectChildPeb(hDlg, launch.pi.hProcess, launch.ctx, attempt, pebInfo, pebErr))
            return launch.Abort(pebErr);

        const ULONG_PTR stubImageBase = pebInfo.stubImageBase;

        BOOL unmapStub = ForceUnmapStub;
        MEMORY_BASIC_INFORMATION preferredInfo;
        SecureZeroMemory(&preferredInfo, sizeof(preferredInfo));

        const BOOL preferredQueried =
            VirtualQueryEx(launch.pi.hProcess, preferredBase, &preferredInfo, sizeof(preferredInfo)) == sizeof(preferredInfo);

        ULONGLONG stubSpanStart = 0;
        SIZE_T stubSpanSize = 0;
        if (stubImageBase && QueryMappedImageSpan(launch.pi.hProcess, stubImageBase, &stubSpanStart, &stubSpanSize))
        {
            if (attempt == 1)
                Logf(hDlg, L"Stub image span: 0x%llX-0x%llX (0x%llX bytes)",
                    stubSpanStart, stubSpanStart + stubSpanSize,
                    (unsigned long long)stubSpanSize);
        }

        if (!unmapStub && preferredQueried)
        {
            if (attempt == 1)
            {
                Logf(hDlg, L"Preferred base check: 0x%p State=0x%04X(%-7s) Base=0x%p Size=0x%08X Type=0x%08X(%s) AllocBase=0x%p",
                    preferredBase, (unsigned)preferredInfo.State, MemStateName(preferredInfo.State),
                    (void*)(ULONG_PTR)preferredInfo.BaseAddress, (unsigned)preferredInfo.RegionSize,
                    (unsigned)preferredInfo.Type, MemTypeName(preferredInfo.Type),
                    (void*)(ULONG_PTR)preferredInfo.AllocationBase);
            }

            const BOOL stubAllocation = preferredInfo.State != MEM_FREE &&
                (ULONG_PTR)preferredInfo.AllocationBase == stubImageBase;
            const BOOL stubOverlap = stubSpanSize != 0 &&
                RangesOverlap((ULONGLONG)(ULONG_PTR)preferredBase, sizeOfImage,
                    stubSpanStart, stubSpanStart + stubSpanSize);

            if ((preferredInfo.State != MEM_FREE || preferredInfo.RegionSize < sizeOfImage) &&
                (stubAllocation || stubOverlap))
            {
                Logf(hDlg, L"Preferred base 0x%p collides with the stub image; unmapping the stub",
                    preferredBase);
                unmapStub = TRUE;
            }
        }

        if (unmapStub && stubImageBase)
            UnmapChildStubImage(hDlg, launch.pi.hProcess, stubImageBase);

        if (reserveResult.applied)
        {
            if (!ReleasePreReservedRange(hDlg, launch.pi.hProcess, reserveBase, reserveSize))
                tryFixedBaseReserve = false;
        }

        if (!canRelocate)
        {
            if (!CheckRemoteRangeFree(launch.pi.hProcess, (ULONG_PTR)preferredBase, sizeOfImage))
            {
                if (attempt < maxLaunchAttempts)
                {
                    Logf(hDlg,
                        L"Fixed base 0x%p..0x%p blocked by non-stub ASLR allocation (attempt %d/%d); terminating child and retrying",
                        preferredBase, (void*)((ULONG_PTR)preferredBase + sizeOfImage),
                        attempt, maxLaunchAttempts);
                    launch.ResetForRetry();
                    continue;
                }
                Logf(hDlg, L"Fixed base 0x%p unavailable after %d attempts", preferredBase, maxLaunchAttempts);
                return launch.Abort(ERROR_INVALID_ADDRESS);
            }
        }

        Logf(hDlg, L"Allocating remote image: preferred=0x%p size=0x%llX",
            preferredBase, (unsigned long long)sizeOfImage);
        remoteBase = VirtualAllocEx(launch.pi.hProcess, preferredBase, sizeOfImage,
            MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);

        if (!remoteBase)
        {
            const DWORD preferredAllocError = GetLastError();
            Logf(hDlg, L"VirtualAllocEx(preferred=0x%p) failed: %u",
                preferredBase, (unsigned)preferredAllocError);

            if (!canRelocate)
            {
                if (attempt < maxLaunchAttempts)
                {
                    Logf(hDlg, L"Fixed-base VirtualAllocEx failed (attempt %d/%d); retrying child process",
                        attempt, maxLaunchAttempts);
                    launch.ResetForRetry();
                    continue;
                }
                Logf(hDlg, L"Preferred base is unavailable and the image cannot be relocated (RELOCS_STRIPPED=%d dirRVA=0x%X dirSize=0x%X)",
                    relocsStripped ? 1 : 0, (unsigned)baseRelocRva, (unsigned)baseRelocSize);
                return launch.Abort(preferredAllocError);
            }

            Logf(hDlg, L"Falling back to an arbitrary base; base relocations will be applied");
            remoteBase = VirtualAllocEx(launch.pi.hProcess, NULL, sizeOfImage,
                MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
            if (!remoteBase)
            {
                DWORD err = GetLastError();
                Logf(hDlg, L"VirtualAllocEx(fallback) failed: %u", err);
                return launch.Abort(err);
            }
            usedRelocationFallback = TRUE;
        }

        if (attempt > 1)
        {
            Logf(hDlg, L"Fixed base 0x%p acquired on retry attempt %d/%d (PID=%u)",
                preferredBase, attempt, maxLaunchAttempts, (unsigned)launch.pi.dwProcessId);
            if (IsLoggingActive(hDlg))
                LogMemoryMap(hDlg, launch.pi.hProcess, 0x00000000, 0x02000000);
        }
        break;
    }

    Logf(hDlg, L"Remote image allocation: MEM_COMMIT|MEM_RESERVE PAGE_EXECUTE_READWRITE (IAT in read-only sections stays writable for the ntdll loader%s)",
        wcePeImage ? L", WinCE PE" : L"");

    const ULONGLONG remoteBase64 = (ULONGLONG)(ULONG_PTR)remoteBase;
    Logf(hDlg, L"Remote base: 0x%p (preferred=0x%p, relocationFallback=%d)",
        remoteBase, preferredBase, usedRelocationFallback ? 1 : 0);

    if (remoteBase64 != preferredBase64)
    {
        if (!canRelocate)
        {
            Logf(hDlg, L"Remote base differs from the preferred base but the image has no usable base relocations");
            return launch.Abort(ERROR_INVALID_ADDRESS);
        }

        BaseRelocCounts relocCounts;
        if (!ApplyBaseRelocations(image.data(), sizeOfImage,
                baseRelocRva, baseRelocSize, preferredBase64, remoteBase64, &relocCounts, peLog))
        {
            Logf(hDlg, L"Base relocation failed; aborting");
            return launch.Abort(ERROR_BAD_EXE_FORMAT);
        }
    }
    else
    {
        Logf(hDlg, L"Base relocations: not required (remote base matches the preferred base)");
    }

    // The child loader reads the image base from the PE headers too, so patch
    // the local copy to the address actually allocated in the child.
    if (is64)
    {
        auto nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(image.data() + peImg.e_lfanew);
        const ULONGLONG oldBase = nt->OptionalHeader.ImageBase;
        nt->OptionalHeader.ImageBase = remoteBase64;
        Logf(hDlg, L"OptionalHeader.ImageBase (PE32+): 0x%llX -> 0x%llX",
            oldBase, (unsigned long long)remoteBase64);
    }
    else
    {
        auto nt = reinterpret_cast<IMAGE_NT_HEADERS32*>(image.data() + peImg.e_lfanew);
        const DWORD oldBase = nt->OptionalHeader.ImageBase;
        nt->OptionalHeader.ImageBase = (DWORD)remoteBase64;
        Logf(hDlg, L"OptionalHeader.ImageBase (PE32): 0x%X -> 0x%X",
            (unsigned)oldBase, (unsigned)(DWORD)remoteBase64);
    }

    if (!WriteProcessMemory(launch.pi.hProcess, remoteBase, image.data(), sizeOfHeaders, NULL))
    {
        DWORD err = GetLastError();
        Logf(hDlg, L"Write headers failed: %u", err);
        return launch.Abort(err);
    }

    for (WORD i = 0; i < numberOfSections; ++i)
    {
        const PIMAGE_SECTION_HEADER sh = &firstSection[i];
        if (!sh->SizeOfRawData) continue;

        void* const dst = (BYTE*)remoteBase + sh->VirtualAddress;
        void* const src = image.data() + sh->VirtualAddress;

        if (!WriteProcessMemory(launch.pi.hProcess, dst, src, sh->SizeOfRawData, NULL))
        {
            DWORD err = GetLastError();
            Logf(hDlg, L"Section write failed idx=%u: %u", i, err);
            return launch.Abort(err);
        }
    }

    // The flattened image is now in the child and the original file buffer is
    // no longer referenced (firstSection pointed into it). Release both before
    // waiting so the launcher does not hold the whole PE while the WinCE app
    // runs.
    std::vector<char>().swap(binary);
    std::vector<BYTE>().swap(image);

    if (wcePeImage)
    {
        // The remote image was allocated with MEM_COMMIT|MEM_RESERVE and
        // PAGE_EXECUTE_READWRITE above and its protection has not changed since
        // (sections are copied with WriteProcessMemory, which preserves the
        // allocation protection). The previous explicit
        // VirtualProtectEx(PAGE_EXECUTE_READWRITE) was therefore a no-op; skip
        // the extra cross-process call but keep the intent visible in the log.
        Logf(hDlg, L"WinCE PE IAT support: remote image remains PAGE_EXECUTE_READWRITE (IAT writable for ntdll loader)");
    }

    // ARM cores cache instructions separately from data; the copy above is only
    // guaranteed to be visible to the target after an explicit cache flush.
    if (FlushInstructionCache(launch.pi.hProcess, remoteBase, sizeOfImage))
        Logf(hDlg, L"FlushInstructionCache(0x%p, 0x%X): OK", remoteBase, (unsigned)sizeOfImage);
    else
        Logf(hDlg, L"FlushInstructionCache failed: %u", GetLastError());

    DWORD pebWriteErr = ERROR_SUCCESS;
    if (!UpdateChildPebImageBase(hDlg, launch.pi.hProcess, pebInfo, remoteBase, SkipPeb64Update, pebWriteErr))
        return launch.Abort(pebWriteErr);

    SetStatus(hDlg, L"Setting thread context...");

    // WinCE images receive the four WinMain arguments through a trampoline.
    // Ordinary ARMNT PEs keep the direct entry behaviour.
    PVOID wceTrampoline = NULL;
    if (wcePeImage)
    {
        wceTrampoline = PrepareWceEntryTrampoline(hDlg, launch.pi.hProcess,
            remoteBase, entryRVA);
        if (!wceTrampoline)
            return launch.Abort(ERROR_NOT_ENOUGH_MEMORY);
    }

    DWORD_PTR previousEntry = (DWORD_PTR)launch.ctx->ENTRY_REG;
    launch.ctx->ENTRY_REG = wceTrampoline
        ? (DWORD_PTR)wceTrampoline
        : (DWORD_PTR)remoteBase + entryRVA;
    Logf(hDlg, L"Entry: ENTRY_REG (R0 on ARMNT) 0x%p -> 0x%p (bit0=%u, RVA=0x%X%s)",
        (void*)previousEntry, (void*)launch.ctx->ENTRY_REG,
        (unsigned)(launch.ctx->ENTRY_REG & 1), (unsigned)entryRVA,
        wceTrampoline ? L", WinCE trampoline" : L", direct");

    if (!SetThreadContext(launch.pi.hThread, launch.ctx))
    {
        DWORD err = GetLastError();
        Logf(hDlg, L"SetThreadContext failed: %u", err);
        return launch.Abort(err);
    }

    SetStatus(hDlg, L"Finalizing...");
    DWORD suspendCount = ResumeThread(launch.pi.hThread);
    if (suspendCount == (DWORD)-1)
    {
        DWORD err = GetLastError();
        Logf(hDlg, L"ResumeThread failed: %u", err);
        return launch.Abort(err);
    }
    Logf(hDlg, L"ResumeThread: previous suspend count=%u", (unsigned)suspendCount);

    if (DebugTraceChild)
        TraceChildDebugEvents(hDlg, launch.pi.hProcess, launch.pi.dwProcessId, FilePath, remoteBase);

    // In console mode there is no checkbox, so always wait for the child.
    BOOL waitForExit = hDlg
        ? (SendMessage(GetDlgItem(hDlg, IDC_WAIT_FOR_EXIT), BM_GETCHECK, 0, 0) == BST_CHECKED)
        : TRUE;

    if (waitForExit)
    {
        SetStatus(hDlg, L"Waiting for target exit...");
        DWORD waitResult = WaitForSingleObject(launch.pi.hProcess, INFINITE);
        if (waitResult == WAIT_OBJECT_0)
        {
            DWORD exitCode = 0;
            if (GetExitCodeProcess(launch.pi.hProcess, &exitCode))
            {
                LastChildExitCode = exitCode;
                Logf(hDlg, L"Target exited with code: %u (0x%08X)", exitCode, exitCode);
            }
            else
                Logf(hDlg, L"GetExitCodeProcess failed: %u", GetLastError());
        }
        else
        {
            Logf(hDlg, L"WaitForSingleObject returned 0x%08X: %u", waitResult, GetLastError());
        }
    }

    launch.CompleteSuccess(waitForExit && wceCacheIsTempFallback);
    return 0;
#else
    MessageBox(0, L"Platform unsupported: returning -1", L"PELauncher", 0);
    return -1;
#endif
}

