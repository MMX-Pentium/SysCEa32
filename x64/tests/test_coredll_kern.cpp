#include "minimal_hle.h"
#include <windows.h>
#include <cstdio>
#include <cstdlib>
#include <algorithm>

using namespace wcecl;
using U = uint32_t;

#define CHECK(expr)                                                                                          \
    do {                                                                                                     \
        if (!(expr)) {                                                                                       \
            std::fprintf(stderr, "line %d: %s\n", __LINE__, #expr);                                          \
            std::abort();                                                                                    \
        }                                                                                                    \
    } while (false)

int main() {
    MinimalHle hle;
    auto &mem = hle.Memory();
    auto &loader = hle.Loader();
    loader.EnableTrace();
    GuestCpu cpu(mem);
    loader.Bind(cpu);
    U base = mem.Allocate(0x10000, kRead | kWrite);
    CHECK(base);
    cpu.SetTlsBase(base + 4096);
    cpu.Regs()[13] = base + 0x10000;
    auto write = [&](U p, const auto &v) { CHECK(mem.WriteBytes(p, &v, sizeof v)); };
    auto wide = [&](U p, const std::wstring &s) { CHECK(mem.WriteBytes(p, s.c_str(), (s.size() + 1) * 2)); };
    auto read = [&](U p) {
        U v{};
        CHECK(mem.ReadBytes(p, &v, 4));
        return v;
    };
    auto call = [&](U va, const std::vector<U> &args) {
        U out{};
        CHECK(va && cpu.CallGuest(va, args, &out) == StopReason::ReturnSentinel);
        return out;
    };
    auto api = [&](U ord, const std::vector<U> &args) {
        return call(loader.GetProcAddress(GuestLoader::kCore, ord), args);
    };
    auto named = [&](const wchar_t *name) {
        wide(base, name);
        return loader.GetProcAddress(GuestLoader::kCore, base);
    };
    struct Export {
        U ordinal;
        const wchar_t *name;
    };
    constexpr Export exports[]{{0, L"GetSystemTimeAsFileTime"},
                               {0, L"LocalAllocTrace"},
                               {9, L"InterlockedTestExchange"},
                               {17, L"GetVersionEx"},
                               {24, L"SetLocalTime"},
                               {26, L"SetSystemTime"},
                               {29, L"GetCurrentFT"},
                               {37, L"RemoteLocalAlloc"},
                               {38, L"RemoteLocalReAlloc"},
                               {39, L"RemoteLocalSize"},
                               {40, L"RemoteLocalFree"},
                               {41, L"LocalAllocInProcess"},
                               {42, L"LocalFreeInProcess"},
                               {43, L"LocalSizeInProcess"},
                               {51, L"HeapValidate"},
                               {54, L"CompactAllHeaps"},
                               {87, L"_except_handler4_common"},
                               {174, L"GetFileInformationByHandle"},
                               {176, L"GetFileTime"},
                               {177, L"SetFileTime"},
                               {179, L"DeviceIoControl"},
                               {183, L"DeleteAndRenameFile"},
                               {225, L"CharPrevW"},
                               {243, L"ReadFileWithSeek"},
                               {491, L"TerminateThread"},
                               {493, L"CreateProcessW"},
                               {499, L"SuspendThread"},
                               {500, L"ResumeThread"},
                               {502, L"SetThreadContext"},
                               {503, L"WaitForDebugEvent"},
                               {504, L"ContinueDebugEvent"},
                               {505, L"DebugActiveProcess"},
                               {506, L"ReadProcessMemory"},
                               {507, L"WriteProcessMemory"},
                               {509, L"OpenProcess"},
                               {511, L"THCreateSnapshot"},
                               {519, L"GetExitCodeProcess"},
                               {521, L"IsBadCodePtr"},
                               {522, L"IsBadReadPtr"},
                               {523, L"IsBadWritePtr"},
                               {531, L"FindResource"},
                               {536, L"GetProcessVersion"},
                               {543, L"RaiseException"},
                               {545, L"NKDbgPrintfW"},
                               {551, L"FlushViewOfFile"},
                               {552, L"CreateFileForMapping"},
                               {570, L"GetRealTime"},
                               {571, L"SetRealTime"},
                               {598, L"MapPtrToProcess"},
                               {599, L"MapPtrUnsecure"},
                               {601, L"IsBadPtr"},
                               {607, L"GetCallerProcess"},
                               {608, L"GetIdleTime"},
                               {611, L"SetProcPermissions"},
                               {612, L"GetCurrentPermissions"},
                               {621, L"CeSetThreadPriority"},
                               {622, L"CeGetThreadPriority"},
                               {630, L"SetKMode"},
                               {718, L"WriteFileWithSeek"},
                               {733, L"GetCursor"},
                               {823, L"SendInput"},
                               {834, L"GetAsyncShiftFlags"},
                               {837, L"SystemIdleTimerReset"},
                               {955, L"AbortDoc"},
                               {956, L"CloseEnhMetaFile"},
                               {957, L"CreateEnhMetaFileW"},
                               {958, L"DeleteEnhMetaFile"},
                               {986, L"EnableEUDC"},
                               {1042, L"_memccpy"},
                               {1045, L"_memicmp"},
                               {1049, L"_msize"},
                               {1087, L"_ld12tod"},
                               {1092, L"_purecall"},
                               {1148, L"GetThreadContext"},
                               {1167, L"CreateFileForMappingW"},
                               {1186, L"GetThreadTimes"},
                               {1187, L"_setmode"},
                               {1213, L"IsProcessDying"},
                               {1215, L"FlushViewOfFileMaybe"},
                               {1216, L"FreeLibraryAndExitThread"},
                               {1235, L"FindFirstFileExW"},
                               {1241, L"LoadLibraryExW"},
                               {1395, L"CeGetCallerTrust"},
                               {1443, L"CeGetRandomSeed"},
                               {1459, L"VerQueryValueW"},
                               {1460, L"GetFileVersionInfoW"},
                               {1461, L"GetFileVersionInfoSizeW"},
                               {1474, L"ThreadExceptionExit"},
                               {1491, L"InterlockedExchangeAdd"},
                               {1496, L"OpenEventW"},
                               {1503, L"GetUserNameExW"},
                               {1519, L"GlobalAddAtomW"},
                               {1520, L"GlobalDeleteAtom"},
                               {1521, L"GlobalFindAtomW"},
                               {1527, L"GetEventData"},
                               {1528, L"SetEventData"},
                               {1529, L"CreateMsgQueue"},
                               {1530, L"ReadMsgQueue"},
                               {1531, L"WriteMsgQueue"},
                               {1532, L"GetMsgQueueInfo"},
                               {1533, L"CloseMsgQueue"},
                               {1534, L"SleepTillTick"},
                               {1535, L"DuplicateHandle"},
                               {1536, L"OpenMsgQueue"},
                               {1551, L"_CxxThrowException"},
                               {1601, L"CeGenRandom"},
                               {1602, L"MapCallerPtr"},
                               {1603, L"MapPtrToProcWithSize"},
                               {1604, L"RemoteHeapAlloc"},
                               {1605, L"RemoteHeapReAlloc"},
                               {1606, L"RemoteHeapFree"},
                               {1607, L"RemoteHeapSize"},
                               {1621, L"_abs64"},
                               {1622, L"_byteswap_uint64"},
                               {1623, L"_byteswap_ulong"},
                               {1624, L"_byteswap_ushort"},
                               {1645, L"_XcptFilter"},
                               {1677, L"QueryInstructionSet"},
                               {1682, L"FindFirstChangeNotificationW"},
                               {1683, L"FindNextChangeNotification"},
                               {1684, L"FindCloseChangeNotification"},
                               {1686, L"GetUserDirectory"},
                               {1721, L"GetModuleInformation"},
                               {1761, L"Int_CreateEventW"},
                               {1762, L"Int_CloseHandle"},
                               {1765, L"CacheRangeFlush"},
                               {1831, L"ReadFileScatter"},
                               {1832, L"WriteFileGather"},
                               {1836, L"CeHeapCreate"},
                               {1875, L"__security_gen_cookie"},
                               {1876, L"__report_gsfailure"},
                               {1882, L"CredFree"},
                               {1884, L"HeapCompact"},
                               {1957, L"CeGetCanonicalPathNameW"},
                               {1958, L"CopyFileExW"},
                               {1959, L"MatchesWildcardMask"},
                               {1968, L"LockFileEx"},
                               {1969, L"UnlockFileEx"},
                               {1981, L"IsNamedEventSignaled"},
                               {1991, L"DebugActiveProcessStop"},
                               {1992, L"DebugSetProcessKillOnExit"},
                               {1997, L"Int_HeapCreate"},
                               {1998, L"Int_HeapDestroy"},
                               {1999, L"HeapAllocTrace"},
                               {2500, L"Int_HeapAlloc"},
                               {2501, L"Int_HeapReAlloc"},
                               {2502, L"Int_HeapSize"},
                               {2503, L"Int_HeapFree"},
                               {2507, L"CheckRemoteDebuggerPresent"},
                               {2508, L"CeSafeCopyMemory"},
                               {2696, L"__security_gen_cookie2"}};
    static_assert(std::size(exports) == 151);
    for (auto &entry : exports) {
        auto va = named(entry.name);
        CHECK(va && (!entry.ordinal || va == loader.GetProcAddress(GuestLoader::kCore, entry.ordinal)));
    }
    const U name = base + 512, opts = base + 1280, info = opts + 64, src = info + 64, dst = src + 128,
            count = dst + 128, flags = count + 8;
    const U time = count + 32, data = time + 64;
    auto wait = [&](U h) { return api(497, {h, 0}); };
    wide(name, L"kernel.queue");
    U options[]{20, 0, 2, 16, 0};
    write(opts, options);
    auto writer = api(1529, {name, opts});
    CHECK(writer);
    write(opts + 16, 1u);
    auto reader = api(1536, {0x42, writer, opts});
    CHECK(reader && reader != writer);
    auto other = api(1529, {name, opts});
    CHECK(other && cpu.LastError() == ERROR_ALREADY_EXISTS);
    CHECK(wait(reader) == WAIT_TIMEOUT && wait(writer) == WAIT_OBJECT_0);
    auto receive = [&](U h, U n) { return api(1530, {h, dst, n, count, 0, flags}); };
    CHECK(!receive(reader, 4) && cpu.LastError() == ERROR_TIMEOUT);
    CHECK(!receive(writer, 4) && cpu.LastError() == ERROR_ACCESS_DENIED);
    CHECK(!api(1531, {writer, src, 17, 0, 0}) && cpu.LastError() == ERROR_INVALID_PARAMETER);
    write(src, 0x11223344u);
    CHECK(api(1531, {writer, src, 4, 0, 2}));
    write(src, 0x55667788u);
    CHECK(api(1531, {writer, src, 4, 0, 4}));
    CHECK(wait(reader) == WAIT_OBJECT_0 && wait(writer) == WAIT_TIMEOUT);
    CHECK(!api(1531, {writer, src, 4, 1, 0}) && cpu.LastError() == ERROR_TIMEOUT);
    write(info, 28u);
    CHECK(api(1532, {reader, info}));
    CHECK(read(info + 8) == 2 && read(info + 12) == 16 && read(info + 16) == 2 && read(info + 20) == 2 &&
          read(info + 24) == 0x10002);
    CHECK(!receive(reader, 3) && cpu.LastError() == ERROR_INSUFFICIENT_BUFFER && read(count) == 4);
    CHECK(receive(other, 16) && read(dst) == 0x11223344 && read(flags) == 2);
    CHECK(wait(writer) == WAIT_OBJECT_0);
    CHECK(receive(reader, 4) && read(dst) == 0x55667788 && read(flags) == 4);
    CHECK(wait(other) == WAIT_TIMEOUT);
    // A second CPU uses an independent guest stack and shares the handle table.
    std::thread producer([&] {
        GuestCpu second(mem);
        loader.Bind(second);
        second.SetTlsBase(base + 0x2000);
        second.Regs()[13] = base + 0x8000;
        auto send = loader.GetProcAddress(GuestLoader::kCore, 1531);
        for (U i = 0; i < 16; ++i) {
            U success{};
            write(src, i);
            CHECK(second.CallGuest(send, {writer, src, 4, 5000, 0}, &success) == StopReason::ReturnSentinel);
            CHECK(success);
        }
    });
    for (U i = 0; i < 16; ++i) {
        CHECK(api(1530, {reader, dst, 4, count, 5000, flags}));
        CHECK(read(dst) == i);
    }
    producer.join();
    write(src, 0x55667788u);
    CHECK(api(1533, {reader}) && api(1533, {other}) && api(1533, {writer}));
    CHECK(!api(1533, {reader}) && cpu.LastError() == ERROR_INVALID_HANDLE);

    wide(name, L"kernel.event");
    U event = api(1761, {0, 1, 1, name});
    U opened = api(1496, {SYNCHRONIZE, 0, name});
    CHECK(event && opened && api(1981, {name, 0}));
    CHECK(!api(1527, {opened}));
    CHECK(api(1528, {event, 0x12345678}) && api(1527, {opened}) == 0x12345678);
    CHECK(api(1535, {0x42, event, 0x42, dst, 0, 0, DUPLICATE_SAME_ACCESS}));
    CHECK(api(1762, {event}) && api(553, {opened}));
    CHECK(api(1527, {read(dst)}) == 0x12345678 && api(553, {read(dst)}));
    CHECK(!api(1496, {0, 0, name}));

    auto suffix = std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64());
    wide(name, L"wcecl-kern-" + suffix);
    U atom = api(1519, {name});
    CHECK(atom >= 0xc000 && api(1521, {name}) == atom);
    CHECK(api(1520, {atom}) == 0 && !api(1521, {name}));

    U local = call(named(L"LocalAllocTrace"), {LMEM_ZEROINIT, 64, 0, 0});
    CHECK(local && !read(local) && api(39, {local}) >= 64);
    CHECK(api(598, {local, 0x42}) == local && api(599, {local, 0x42}) == local);
    CHECK(api(1602, {local, 64}) == local && api(1603, {local, 64, 0x42}) == local);
    CHECK(!api(522, {local, 64}) && !api(523, {local, 64}) && !api(601, {2, local, 64}));
    CHECK(api(521, {local}) && api(522, {0, 8}) && api(601, {2, 0xfffffffe, 8}));
    CHECK(api(2508, {local, src, 4}) && read(local) == read(src));
    CHECK(!api(2508, {0, src, 4}) && !api(2508, {dst, 0, 4}));
    CHECK(api(9, {local, read(src), 10}) == read(src) && read(local) == 10);
    CHECK(api(1491, {local, 5}) == 10 && read(local) == 15);
    U process = api(509, {0, 0, api(607, {})});
    CHECK(process && api(507, {process, local, src, 4, count}) && read(count) == 4);
    CHECK(api(506, {process, local, dst, 4, count}) && read(dst) == read(src));
    CHECK(api(519, {process, dst}) && read(dst) == STILL_ACTIVE && api(553, {process}));
    CHECK(!api(42, {local, 0x42}));
    U heap = api(1836, {0, 0, 0, 0, 0});
    U p = api(2500, {heap, HEAP_ZERO_MEMORY, 32});
    CHECK(heap && p && !read(p) && api(51, {heap, 0, p}));
    p = api(1605, {heap, 0, p, 128});
    CHECK(p && api(2502, {heap, 0, p}) >= 128 && api(1606, {heap, 0, p}));
    CHECK(api(1998, {heap}));
    CHECK(!api(51, {heap, 0, 0}) && cpu.LastError() == ERROR_INVALID_HANDLE);

    // Custom heap ownership: HeapDestroy releases live allocations.
    U ownedHeap = api(44, {0, 0, 0});
    U ownedBlock = api(46, {ownedHeap, HEAP_ZERO_MEMORY, 64});
    CHECK(ownedHeap && ownedBlock && hle.Heap().Contains(ownedBlock));
    CHECK(api(48, {ownedHeap, 0, ownedBlock}) >= 64u);
    CHECK(api(45, {ownedHeap}));
    CHECK(!hle.Heap().Contains(ownedBlock));
    CHECK(api(48, {ownedHeap, 0, ownedBlock}) == UINT32_MAX && cpu.LastError() == ERROR_INVALID_HANDLE);

    // HeapReAlloc moves ownership to the resized block.
    U reallocHeap = api(44, {0, 0, 0});
    U reallocSmall = api(46, {reallocHeap, 0, 32});
    U reallocBig = api(47, {reallocHeap, 0, reallocSmall, 0x10000});
    CHECK(reallocHeap && reallocSmall && reallocBig && reallocBig != reallocSmall);
    CHECK(hle.Heap().Contains(reallocBig) && !hle.Heap().Contains(reallocSmall));
    CHECK(api(45, {reallocHeap}));
    CHECK(!hle.Heap().Contains(reallocBig));

    // Freeing a custom-heap block through another valid heap untracks it.
    U processHeap = api(50, {});
    U crossHeap = api(44, {0, 0, 0});
    U crossBlock = api(46, {crossHeap, 0, 0x10000});
    CHECK(processHeap && crossHeap && crossBlock && hle.Heap().Contains(crossBlock));
    CHECK(api(49, {processHeap, 0, crossBlock}));
    CHECK(!hle.Heap().Contains(crossBlock));
    U reusedBlock = api(46, {processHeap, 0, 0x10000});
    CHECK(reusedBlock == crossBlock && hle.Heap().Contains(reusedBlock));
    CHECK(api(45, {crossHeap}));
    CHECK(hle.Heap().Contains(reusedBlock));
    CHECK(api(48, {processHeap, 0, reusedBlock}) == 0x10000u);
    CHECK(api(49, {processHeap, 0, reusedBlock}));
    CHECK(!hle.Heap().Contains(reusedBlock));

    api(29, {time});
    call(named(L"GetSystemTimeAsFileTime"), {time + 8});
    CHECK(read(time + 4) && read(time + 12));
    CHECK(api(570, {data}));
    CHECK(api(1601, {64, dst}));
    BYTE random[64]{};
    CHECK(mem.ReadBytes(dst, random, sizeof random) &&
          std::any_of(std::begin(random), std::end(random), [](BYTE b) { return b != 0; }));
    CHECK(!api(1601, {32, 0}));
    write(data, 276u);
    CHECK(api(17, {data}) && read(data + 4) == hle.Config().os_major);
    write(data, 3u);
    CHECK(api(1148, {0x41, data}) && read(data + 4) == 0x41 && read(data + 64) == kReturnSentinel);
    CHECK(api(1186, {0x41, data, data + 8, data + 16, data + 24}));
    CHECK(!api(621, {0x41, 256}) && cpu.LastError() == ERROR_INVALID_PARAMETER);

    // WinCE 0..7 thread priorities map onto the host THREAD_PRIORITY_* scale.
    const int savedPriority = ::GetThreadPriority(::GetCurrentThread());
    CHECK(savedPriority != THREAD_PRIORITY_ERROR_RETURN);
    const int ceHostPriority[] = {THREAD_PRIORITY_TIME_CRITICAL, THREAD_PRIORITY_HIGHEST,
                                  THREAD_PRIORITY_ABOVE_NORMAL, THREAD_PRIORITY_NORMAL,
                                  THREAD_PRIORITY_BELOW_NORMAL, THREAD_PRIORITY_LOWEST,
                                  THREAD_PRIORITY_LOWEST, THREAD_PRIORITY_IDLE};
    for (U level = 0; level < 8; ++level) {
        CHECK(api(514, {0x41, level}));
        CHECK(::GetThreadPriority(::GetCurrentThread()) == ceHostPriority[size_t(level)]);
        CHECK(api(515, {0x41}) == (level == 6 ? 5u : level));
    }
    CHECK(::SetThreadPriority(::GetCurrentThread(), savedPriority));
    CHECK(!api(514, {0x41, 8u}) && cpu.LastError() == ERROR_INVALID_PARAMETER);
    CHECK(!api(514, {0x41, UINT32_MAX}) && cpu.LastError() == ERROR_INVALID_PARAMETER);

    wide(src, L"a?*.TXT");
    wide(dst, L"Abc.txt");
    CHECK(api(1959, {7, src, 7, dst}));
    CHECK(!api(1959, {7, src, 3, dst}));
    wide(src, L"\\Temp/foo\\..\\./bar");
    CHECK(api(1957, {src, 0, 0, 0}) == 9);
    CHECK(!api(1957, {src, dst, 9, 0}) && cpu.LastError() == ERROR_INSUFFICIENT_BUFFER);
    CHECK(api(1957, {src, dst, 10, 0}) == 9 && ReadWide(mem, dst) == L"\\Temp\\bar");

    // CREATE_NEW and delete-on-close keep the test isolated from existing files.
    wide(name, L"\\Temp\\wcecl-kern-" + suffix + L".tmp");
    U file = api(1167, {name, GENERIC_READ | GENERIC_WRITE | DELETE, FILE_SHARE_READ | FILE_SHARE_DELETE, 0,
                        CREATE_NEW, FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE, 0});
    CHECK(file && file != UINT32_MAX);
    write(src, 0x76543210u);
    CHECK(api(718, {file, src, 4, count, 0, 8, 0}) && read(count) == 4);
    CHECK(api(243, {file, dst, 4, count, 0, 8, 0}) && read(count) == 4 && read(dst) == read(src));
    CHECK(api(177, {file, 0, 0, time}));
    CHECK(api(176, {file, 0, 0, time + 16}));
    CHECK(read(time) == read(time + 16) && read(time + 4) == read(time + 20));
    write(data + sizeof(BY_HANDLE_FILE_INFORMATION), UINT32_MAX);
    CHECK(api(174, {file, data}));
    CHECK(read(data + sizeof(BY_HANDLE_FILE_INFORMATION)) == 0);
    CHECK(!api(179, {file, 0xffffffff, 0, 0, 0, 0, count, 0}) && cpu.LastError() == ERROR_NOT_SUPPORTED &&
          !read(count));
    BY_HANDLE_FILE_INFORMATION fi{};
    CHECK(mem.ReadBytes(data, &fi, sizeof fi) && fi.nFileSizeLow == 12 && fi.nFileSizeHigh == 0);
    constexpr U span = 65536;
    auto putWord = [&](U offset, U value) {
        write(src, value);
        CHECK(api(718, {file, src, 4, count, 0, offset, 0}) && read(count) == 4);
    };
    auto fileWord = [&](U offset) {
        CHECK(api(243, {file, dst, 4, count, 0, offset, 0}) && read(count) == 4);
        return read(dst);
    };
    putWord(2 * span - 4, 0);
    for (bool reverse : {false, true}) {
        putWord(0, 0);
        putWord(4, 0);
        putWord(12, 0);
        putWord(span, 0);
        U mapA = api(548, {file, 0, PAGE_READWRITE, 0, 0, 0});
        U mapB = api(548, {file, 0, PAGE_READWRITE, 0, 0, 0});
        CHECK(mapA && mapB && mapA != mapB);
        U a = api(549, {mapA, FILE_MAP_WRITE, 0, 0, span});
        U b = api(549, {mapB, FILE_MAP_WRITE, 0, span, 0});
        CHECK(a && b);
        write(a, 0x11111111u);
        write(a + 12, 0x33333333u);
        write(b, 0x22222222u);
        putWord(4, 0x44444444u);
        CHECK(!api(551, {a + span - 1, 2}) && cpu.LastError() == ERROR_INVALID_ADDRESS);
        CHECK(api(551, {a, 8}));
        CHECK(fileWord(0) == 0x11111111 && fileWord(4) == 0x44444444 && !fileWord(12));
        CHECK(api(1215, {b, 0}));
        CHECK(fileWord(0) == 0x11111111 && fileWord(span) == 0x22222222);
        CHECK(api(550, {reverse ? b : a}));
        CHECK(api(550, {reverse ? a : b}));
        CHECK(fileWord(0) == 0x11111111 && fileWord(span) == 0x22222222);
        CHECK(fileWord(4) == 0x44444444 && fileWord(12) == 0x33333333);
        CHECK(api(553, {mapA}) && api(553, {mapB}));
    }
    CHECK(api(553, {file}));
    CHECK(!api(174, {file, data}) && cpu.LastError() == ERROR_INVALID_HANDLE);

    // Use a local versioned system binary to check the guest-relative result.
    wchar_t system[MAX_PATH]{};
    auto len = GetSystemDirectoryW(system, MAX_PATH);
    CHECK(len && len < MAX_PATH);
    wide(name, std::wstring(system) + L"\\kernel32.dll");
    U size = api(1461, {name, count});
    CHECK(size >= sizeof(VS_FIXEDFILEINFO));
    U block = hle.Heap().Alloc(size);
    CHECK(block && api(1460, {name, 0, size, block}));
    wide(src, L"\\");
    CHECK(api(1459, {block, src, dst, count}));
    CHECK(read(count) == sizeof(VS_FIXEDFILEINFO) && read(dst) >= block);
    CHECK(read(dst) - block <= size - read(count) && read(read(dst)) == 0xfeef04bd);
    CHECK(hle.Heap().Free(block));

    // GetUserNameExW writes exactly the reported character count without overrunning the guest buffer.
    U userNameSize = base + 0x3000;
    U userNameBuf = base + 0x3010;
    write(userNameSize, 0u);
    CHECK(!api(1503, {2u, 0u, userNameSize}) && cpu.LastError() == ERROR_MORE_DATA);
    U userNameNeeded = read(userNameSize);
    CHECK(userNameNeeded > 1u && userNameNeeded < 0x1000u);
    const U userNameGuard = 8u;
    const U userNameBytes = userNameNeeded * 2u + userNameGuard;
    std::vector<BYTE> userNameInitial(userNameBytes, BYTE{0xA5});
    CHECK(mem.WriteBytes(userNameBuf, userNameInitial.data(), userNameInitial.size()));
    write(userNameSize, userNameNeeded);
    CHECK(api(1503, {2u, userNameBuf, userNameSize}));
    const U userNameWritten = read(userNameSize);
    CHECK(userNameWritten > 0u && userNameWritten <= userNameNeeded);
    uint16_t userNameFirst = 0xA5A5u;
    CHECK(mem.ReadBytes(userNameBuf, &userNameFirst, 2) && userNameFirst != 0u &&
          userNameFirst != 0xA5A5u);
    for (U offset = userNameWritten * 2u; offset < userNameBytes; ++offset) {
        BYTE guardByte{};
        CHECK(mem.ReadBytes(userNameBuf + offset, &guardByte, 1) && guardByte == 0xA5);
    }

    // WaitForMultipleObjects supports bWaitAll = TRUE with zero, finite, and infinite timeouts.
    U waitEventA = api(495, {0, 1, 0, 0});
    U waitEventB = api(495, {0, 1, 0, 0});
    U waitEvents = base + 0x6000;
    CHECK(waitEventA && waitEventB);
    write(waitEvents, waitEventA);
    write(waitEvents + 4, waitEventB);
    CHECK(api(498, {2u, waitEvents, 1u, 0u}) == WAIT_TIMEOUT);
    CHECK(api(498, {2u, waitEvents, 1u, 25u}) == WAIT_TIMEOUT);
    CHECK(api(494, {waitEventA, 3u}));
    CHECK(api(498, {2u, waitEvents, 1u, 0u}) == WAIT_TIMEOUT);
    CHECK(api(494, {waitEventB, 3u}));
    CHECK(api(498, {2u, waitEvents, 1u, 0u}) == WAIT_OBJECT_0);
    CHECK(api(498, {2u, waitEvents, 1u, INFINITE}) == WAIT_OBJECT_0);
    CHECK(api(553, {waitEventA}) && api(553, {waitEventB}));

    // Shared executable region for thread payloads and synthetic SEH pdata.
    U executable = mem.Allocate(0x20000, kRead | kWrite | kExec, 0x40000000u, 0x5FFFFFFFu);
    CHECK(executable);

    // CREATE_SUSPENDED threads wait for resume events and report suspend counts.
    U threadEntry = executable + 0x10000;
    U threadMarker = executable + 0x10400;
    const U threadCode[]{0xE3A0205Au, 0xE5802000u, 0xE3A0004Du, 0xE12FFF1Eu};
    CHECK(mem.WriteBytes(threadEntry, threadCode, sizeof threadCode));
    write(threadMarker, 0u);
    U guestThread = api(492, {0u, 0u, threadEntry, threadMarker, CREATE_SUSPENDED, 0u});
    CHECK(guestThread);
    CHECK(api(497, {guestThread, 0u}) == WAIT_TIMEOUT && read(threadMarker) == 0);
    CHECK(api(499, {guestThread}) == 1u);
    CHECK(api(500, {guestThread}) == 2u);
    CHECK(api(497, {guestThread, 0u}) == WAIT_TIMEOUT);
    CHECK(api(500, {guestThread}) == 1u);
    CHECK(api(497, {guestThread, 5000u}) == WAIT_OBJECT_0);
    CHECK(read(threadMarker) == 0x5A);
    write(count, 0u);
    CHECK(api(518, {guestThread, count}) && read(count) == 0x4Du);
    CHECK(api(553, {guestThread}));

    // RaiseException / _CxxThrowException populate EXCEPTION_RECORD flags and arguments.
    const U sehFn = executable + 0x1000;
    const U sehFilter = executable + 0x2000;
    const U sehTarget = executable + 0x3000;
    const U sehTable = executable + 0x4000;
    const U sehSnapshot = executable + 0x5000;
    const U sehArgs = executable + 0x6000;
    const U sehPdata = executable + 0x8000;
    const U sehFunctionCode[]{0xE92D4000u, 0xE12FFF3Cu, 0xE8BD8000u};
    CHECK(mem.WriteBytes(sehFn, sehFunctionCode, sizeof sehFunctionCode));
    const U sehTargetCode[]{0xE3A0005Au, 0xE8BD8000u};
    CHECK(mem.WriteBytes(sehTarget, sehTargetCode, sizeof sehTargetCode));
    std::vector<U> sehFilterCode{0xE5902000u, 0xE3A00001u};
    for (U offset = 0; offset < 80; offset += 4) {
        sehFilterCode.push_back(0xE5923000u | offset);
        sehFilterCode.push_back(0xE5813000u | offset);
    }
    sehFilterCode.push_back(0xE12FFF1Eu);
    CHECK(mem.WriteBytes(sehFilter, sehFilterCode.data(), sehFilterCode.size() * sizeof(U)));
    const U sehHandlers[]{sehFilter, sehTable};
    CHECK(mem.WriteBytes(sehFn - 8, sehHandlers, sizeof sehHandlers));
    const U sehScopes[]{1u, sehFn + 4, sehFn + 8, sehFilter, sehTarget};
    CHECK(mem.WriteBytes(sehTable, sehScopes, sizeof sehScopes));
    const U sehPdataWords[]{sehFn, 1u | (3u << 8) | (1u << 30) | (1u << 31)};
    CHECK(mem.WriteBytes(sehPdata, sehPdataWords, sizeof sehPdataWords));
    CHECK(loader.RegisterSyntheticPdata(executable, 0x10000, sehPdata, 8));
    U sehEmptyRecord[20]{};
    U sehRawArgs[16]{};
    for (U i = 0; i < 16; ++i) sehRawArgs[i] = 0xA0000000u + i;
    CHECK(mem.WriteBytes(sehArgs, sehRawArgs, sizeof sehRawArgs));
    U sehRecord[20]{};
    const U sehExceptionCode = 0xE0001234u;
    CHECK(mem.WriteBytes(sehSnapshot, sehEmptyRecord, sizeof sehEmptyRecord));
    cpu.Regs()[11] = sehSnapshot;
    cpu.Regs()[12] = loader.GetProcAddress(GuestLoader::kCore, 543);
    CHECK(cpu.Regs()[12]);
    CHECK(call(sehFn, {sehExceptionCode, 3u, 16u, sehArgs}) == 0x5A);
    CHECK(mem.ReadBytes(sehSnapshot, sehRecord, sizeof sehRecord));
    CHECK(sehRecord[0] == sehExceptionCode && sehRecord[1] == 3u && sehRecord[2] == 0u &&
          sehRecord[3] == sehFn + 4 && sehRecord[4] == 15u);
    for (U i = 0; i < 15; ++i) CHECK(sehRecord[5 + i] == sehRawArgs[i]);

    CHECK(mem.WriteBytes(sehSnapshot, sehEmptyRecord, sizeof sehEmptyRecord));
    cpu.Regs()[11] = sehSnapshot;
    CHECK(call(sehFn, {sehExceptionCode, 2u, 5u, 0u}) == 0x5A);
    CHECK(mem.ReadBytes(sehSnapshot, sehRecord, sizeof sehRecord) && sehRecord[4] == 0u);

    const U sehObject = 0x1234ABCDu;
    const U sehThrowInfo = 0x5678EF01u;
    CHECK(mem.WriteBytes(sehSnapshot, sehEmptyRecord, sizeof sehEmptyRecord));
    cpu.Regs()[11] = sehSnapshot;
    cpu.Regs()[12] = loader.GetProcAddress(GuestLoader::kCore, 1551);
    CHECK(cpu.Regs()[12]);
    CHECK(call(sehFn, {sehObject, sehThrowInfo}) == 0x5A);
    CHECK(mem.ReadBytes(sehSnapshot, sehRecord, sizeof sehRecord));
    CHECK(sehRecord[0] == 0xE06D7363u && sehRecord[1] == 1u && sehRecord[2] == 0u &&
          sehRecord[3] == sehFn + 4 && sehRecord[4] == 3u);
    CHECK(sehRecord[5] == 0x19930520u && sehRecord[6] == sehObject && sehRecord[7] == sehThrowInfo);
    for (U i = 8; i < 20; ++i) CHECK(sehRecord[i] == 0u);

    // coredll new/delete and malloc/free must zero-initialize recycled blocks.
    constexpr U kObjSize = 0xB8u;
    for (U ordAlloc : {1095u, 1041u}) {
        const U ordFree = ordAlloc == 1095u ? 1094u : 1018u;
        U obj = api(ordAlloc, {kObjSize});
        CHECK(obj);
        for (U off = 0; off < kObjSize; off += 4) write(obj + off, 0x0061006Du);
        api(ordFree, {obj});
        U recycled = api(ordAlloc, {kObjSize});
        CHECK(recycled);
        for (U off = 0; off < kObjSize; off += 4) CHECK(read(recycled + off) == 0);
        api(ordFree, {recycled});
    }

    CHECK(loader.UnimplSummary().empty());
    return 0;
}
