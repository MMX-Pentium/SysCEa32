#include "minimal_hle.h"
#include "wce_vfs_x64.h"
#include "pe_image.h"

#include <cstdio>
#include <cstdlib>
#include <fstream>

namespace {
using namespace wcecl;
namespace fs = std::filesystem;
#define CHECK(expr) do { if (!(expr)) { \
    std::fprintf(stderr, "Line %d failed: %s\n", __LINE__, #expr); \
    std::abort(); \
} } while (false)

constexpr uint32_t preferred = 0x200000;
constexpr uint32_t scratch = 0x500000;
constexpr uint32_t bx_lr = 0xE12FFF1E;

enum class DllMainMode { Normal, Tracked, FailAttach };

// One RX section at RVA 1000, file offset 200.
void MakeImage(const fs::path& path, bool dll, bool import_helper = false, bool terminate = false,
               DllMainMode dll_mode = DllMainMode::Normal) {
    std::vector<BYTE> bytes(0x1200);
    auto dos = reinterpret_cast<IMAGE_DOS_HEADER*>(bytes.data());
    dos->e_magic = IMAGE_DOS_SIGNATURE;
    dos->e_lfanew = 0x80;
    auto nt = reinterpret_cast<IMAGE_NT_HEADERS32*>(bytes.data() + 0x80);
    nt->Signature = IMAGE_NT_SIGNATURE;
    auto& fh = nt->FileHeader;
    fh.Machine = IMAGE_FILE_MACHINE_ARM;
    fh.NumberOfSections = 1;
    fh.SizeOfOptionalHeader = sizeof(nt->OptionalHeader);
    fh.Characteristics = IMAGE_FILE_EXECUTABLE_IMAGE | (dll ? IMAGE_FILE_DLL : 0);
    auto& oh = nt->OptionalHeader;
    oh.Magic = IMAGE_NT_OPTIONAL_HDR32_MAGIC;
    oh.ImageBase = preferred;
    oh.AddressOfEntryPoint = 0x1000;
    oh.SectionAlignment = 4096;
    oh.FileAlignment = 512;
    oh.SizeOfImage = 8192;
    oh.SizeOfHeaders = 512;
    oh.Subsystem = IMAGE_SUBSYSTEM_WINDOWS_CE_GUI;
    oh.NumberOfRvaAndSizes = IMAGE_NUMBEROF_DIRECTORY_ENTRIES;
    auto section = IMAGE_FIRST_SECTION(nt);
    section->VirtualAddress = 4096;
    section->PointerToRawData = 512;
    section->SizeOfRawData = 4096;
    // Exercise protection clamping for a section extending past SizeOfImage.
    section->Misc.VirtualSize = dll ? 4096 : 4097;
    section->Characteristics = IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_CNT_CODE;
    auto p = bytes.data() + 512;
    auto words = [p](size_t off, std::initializer_list<uint32_t> values) {
        memcpy(p + off, values.begin(), values.size() * 4);
    };
    oh.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC] = {0x1500, 12};
    words(0x500, {0x1000, 12, 0x3080});
    words(0x80, {preferred + 0x1040});
    if (dll) {
        switch (dll_mode) {
        case DllMainMode::Normal:
            words(0, {0xE59F2008, 0xE5821000, 0xE3A00001, bx_lr, scratch});
            break;
        case DllMainMode::Tracked:
            words(0, {0xE59F2018, 0xE5923000, 0xE3510001, 0x02833001, 0x12433001,
                      0xE5823000, 0xE3A00001, bx_lr, scratch});
            break;
        case DllMainMode::FailAttach:
            words(0, {0xE59F200C, 0xE3A03001, 0xE5823000, 0xE3A00000, bx_lr, scratch});
            break;
        }
        words(0x40, {0xE3A0002A, bx_lr});
        oh.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT] = {0x1200, 0x100};
        auto d = reinterpret_cast<IMAGE_EXPORT_DIRECTORY*>(p + 0x200);
        d->Base = 17;
        d->NumberOfFunctions = d->NumberOfNames = 1;
        d->AddressOfFunctions = 0x1240;
        d->AddressOfNames = 0x1244;
        d->AddressOfNameOrdinals = 0x1248;
        words(0x240, {0x1040, 0x1260, 0});
        memcpy(p + 0x260, "Answer", 7);
    } else {
        // Return the first UTF-16 command line character from r2.
        words(0, {0xE1D200B0, bx_lr});
        oh.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT] = {0x1100, 60};
        words(0x100, {0x1200, 0, 0, 0x1180, 0x1240});
        memcpy(p + 0x180, "CoReDlL", 8);
        words(0x200, {0x80000021, 0x1280, 0x8000049D, 0x12A0, 0x12C0});
        if (terminate) {
            // mov r0,#0; mov r1,#73; ldr pc,[pc,#0x244] -> IAT at RVA 1254
            words(0, {0xE3A00000, 0xE3A01049, 0xE59FF244});
            words(0x214, {IMAGE_ORDINAL_FLAG32 | 544});
        }
        memcpy(p + 0x282, "LocalFree", 10);
        memcpy(p + 0x2A2, "_fltused", 9);
        memcpy(p + 0x2C2, "RegMissing", 11);
        if (import_helper) {
            words(0x114, {0, 0, 0, 0x1190, 0x1300});
            memcpy(p + 0x190, "helper.dll", 11);
            words(0x300, {0x80000011, 0x1340});
            memcpy(p + 0x342, "Answer", 7);
        }
        LoadedPeImage loaded;
        int err{};
        CHECK(ParseAndFlattenPeImage(bytes.data(), bytes.size(), true, loaded, {}, err));
        CHECK(ReadU32LE(&loaded.image[0x1240]) == 0);
        FixWceEmptyIat(loaded.image.data(), loaded.image.size(), &oh);
        CHECK(ReadU32LE(&loaded.image[0x1240]) == 0x80000021);
    }
    std::ofstream file(path, std::ios::binary);
    CHECK(file.write(reinterpret_cast<char*>(bytes.data()), bytes.size()));
}

void TestFallbacks() {
    GuestMemory mem;
    GuestCpu cpu(mem);
    GuestLoader loader(mem);
    loader.Bind(cpu);
    CHECK(mem.AllocateAt(scratch, 4096, kRead | kWrite));
    auto fallback = [&](const std::wstring& name) {
        CHECK(mem.WriteBytes(scratch, name.c_str(), (name.size() + 1) * sizeof(wchar_t)));
        auto stub = loader.GetProcAddress(GuestLoader::kCore, scratch);
        uint32_t result{};
        CHECK(cpu.CallGuest(stub, {123}, &result) == StopReason::ReturnSentinel);
        CHECK(cpu.LastError() == ERROR_CALL_NOT_IMPLEMENTED);
        return result;
    };
    for (auto name : {L"CreateFileW", L"CreateFileA", L"CreateFileForMappingW", L"FindFirstFileMissing",
                      L"FindFirstChangeNotificationW", L"CreateToolhelp32Snapshot"})
        CHECK(fallback(name) == UINT32_MAX);
    for (auto name : {L"CreateEventMissing", L"OpenEventMissing", L"CreateFileMappingMissing",
                      L"CreateWindowW", L"CreateDirectoryW", L"CreateMutexW"})
        CHECK(fallback(name) == 0);
}

void TestApis(const fs::path& dir) {
    MinimalHle hle;
    auto& mem = hle.Memory();
    auto& loader = hle.Loader();
    GuestCpu cpu(mem);
    CHECK(mem.AllocateAt(scratch, 0x10000, kRead | kWrite | kExec));
    cpu.Regs()[13] = scratch + 0x10000;
    cpu.SetTlsBase(scratch + 0x2000);
    CHECK(mem.AllocateAt(preferred, 4096, kRead));
    std::string error;
    CHECK(loader.LoadExecutable((dir / "guest.exe").wstring(), cpu, error));
    auto exe = loader.FindModule(L"");
    CHECK(exe != preferred && cpu.MemoryRead32(exe + 0x1080) == exe + 0x1040);
    CHECK(!mem.WriteBytes(exe + 0x1240, &exe, 4));
    auto core = loader.FindModule(L"COREDLL.DLL");
    CHECK(core == GuestLoader::kCore && loader.FindModule(L"coredll") == core);
    auto api = [&](uint32_t ord) { return loader.GetProcAddress(core, ord); };
    auto wide = [&](const std::wstring& s) {
        CHECK(mem.WriteBytes(scratch + 32, s.c_str(), 2 * (s.size() + 1)));
        return scratch + 32;
    };
    auto call = [&](uint32_t va, std::vector<uint32_t> args = {}) {
        uint32_t result{};
        CHECK(cpu.CallGuest(va, args, &result) == StopReason::ReturnSentinel);
        return result;
    };
    CHECK(cpu.MemoryRead32(exe + 0x1240) == api(33));
    CHECK(cpu.MemoryRead32(exe + 0x1244) == api(36));
    CHECK(cpu.MemoryRead64(cpu.MemoryRead32(exe + 0x1248)) == 0x7FF0000000000000ULL);
    CHECK(cpu.MemoryRead32(cpu.MemoryRead32(exe + 0x124C)) == 0x9875);
    CHECK(call(cpu.MemoryRead32(exe + 0x1250)) == 120);
    CHECK(call(api(wide(L"OleMissing"))) == 0x80004001);
    CHECK(call(api(wide(L"OpenMissing"))) == 0);
    auto strict = loader.RegisterFunction(0, "StrictMissing", {}, UnimplPolicy::StrictHalt);
    CHECK(cpu.CallGuest(strict, {}) == StopReason::UndefinedInstruction);
    CHECK(cpu.Fault().fault_pc == strict + 4);
    CHECK(call(api(516)) == ERROR_CALL_NOT_IMPLEMENTED);
    CHECK(call(api(508), {0, 0, 0}) == 1);
    call(api(577));
    loader.RegisterAlias(0, "HugeAlias", api(1181));
    CHECK(api(wide(L"HugeAlias")) == api(1181));
    auto block = call(api(33), {0, 32});
    CHECK(block && call(api(36), {block}) == 0);

    cpu.SetLastError(77);
    auto pathOut = scratch + 0x1000;
    const auto expectedVfs = hle.Vfs().HostToVfs((dir / "guest.exe").wstring(), false);
    CHECK(!expectedVfs.empty());
    if (!hle.Vfs().UseHostPathOutput()) CHECK(expectedVfs.front() == L'\\');
    CHECK(call(api(1177), {0}) == 0x42);
    CHECK(call(api(537), {0x42, pathOut, 1024}) == expectedVfs.size());
    CHECK(call(api(537), {0, pathOut, 1024}) == expectedVfs.size());
    CHECK(ReadWide(mem, pathOut) == expectedVfs && cpu.LastError() == 77);
    CHECK(!call(api(537), {0, pathOut, 4}) && cpu.LastError() == ERROR_INVALID_PARAMETER);
    CHECK(!call(api(46), {0, 8, 32}) && cpu.LastError() == ERROR_INVALID_HANDLE);
    CHECK(call(api(48), {call(api(50)), 0, 1}) == UINT32_MAX);
    // The first 64-bit value straddles r3 and the stack.
    CHECK(call(api(1097), {pathOut, wide(L"%d|%I64X|%.2f"), 7, 1, 2, 0, 0x3ff80000}) == 16);
    CHECK(ReadWide(mem, pathOut) == L"7|200000001|1.50");
    const uint32_t slots[]{6, 3, 42, UINT32_MAX, UINT32_MAX};
    CHECK(mem.WriteBytes(pathOut + 512, slots, sizeof slots));
    CHECK(call(api(1099), {pathOut, wide(L"%*.*u|%lld"), pathOut + 512}) == 9);
    CHECK(ReadWide(mem, pathOut) == L"   042|-1");
    CHECK(call(api(1096), {pathOut, 3, wide(L"abcdef")}) == UINT32_MAX);
    wchar_t truncated[3]{};
    CHECK(mem.ReadBytes(pathOut, truncated, sizeof truncated));
    CHECK(std::wstring(truncated, 3) == L"abc");
    auto mapping = call(api(548), {UINT32_MAX, 0, PAGE_READWRITE, 0, 4096, wide(L"shared")});
    CHECK(mapping);
    auto view = call(api(549), {mapping, FILE_MAP_WRITE, 0, 0, 0});
    CHECK(view && mem.WriteBytes(view, slots, sizeof slots));
    CHECK(call(api(553), {mapping}));
    auto reopened = call(api(548), {UINT32_MAX, 0, PAGE_READWRITE, 0, 4096, wide(L"shared")});
    CHECK(reopened && cpu.LastError() == ERROR_ALREADY_EXISTS);
    CHECK(call(api(550), {view}));
    auto restored = call(api(549), {reopened, FILE_MAP_READ, 0, 0, 0});
    uint32_t firstWord{};
    CHECK(restored && mem.ReadBytes(restored, &firstWord, 4) && firstWord == slots[0]);
    CHECK(call(api(550), {restored}) && call(api(553), {reopened}));
    auto dll = call(api(528), {wide(L"helper.dll")});
    CHECK(dll && cpu.MemoryRead32(scratch) == 1);
    CHECK(cpu.MemoryRead16(dll + 0x80 + 4 + offsetof(IMAGE_FILE_HEADER, Characteristics)) & IMAGE_FILE_DLL);
    auto answer = call(api(530), {dll, wide(L"Answer")});
    CHECK(answer == call(api(530), {dll, 17}) && call(answer) == 42);
    CHECK(call(api(528), {wide(L"HELPER")}) == dll);
    CHECK(call(api(529), {dll}) && call(answer) == 42);
    CHECK(call(api(529), {dll}) && cpu.MemoryRead32(scratch) == 0);
    CHECK(cpu.CallGuest(answer, {}) == StopReason::MemoryFault);
    CHECK(cpu.Fault().is_exec);

    uint32_t lo{}, hi{};
    CHECK(cpu.CallGuest(api(2005), {3, uint32_t(-10)}, &lo, &hi) == StopReason::ReturnSentinel);
    CHECK(lo == uint32_t(-3) && hi == UINT32_MAX);
    CHECK(cpu.CallGuest(api(2008), {3, 10}, &lo, &hi) == StopReason::ReturnSentinel);
    CHECK(lo == 3 && hi == 1);
    CHECK(cpu.CallGuest(api(2000), {0, 0xFFFFFFFE, 2, 0}, &lo, &hi) == StopReason::ReturnSentinel);
    CHECK(lo == 0 && hi == UINT32_MAX);

    CHECK(call(api(520), {0, 0}) == 4);
    CHECK(call(api(16), {4, 55}));
    CHECK(call(api(15), {4}) == 55 && cpu.MemoryRead32(cpu.MemoryRead32(kKDataBase) + 16) == 55);
    call(api(517), {77});
    // Worker calls through the table in r4. Save initial last error, set TLS,
    // read it through both KData and the API, then set a private last error.
    const uint32_t table[]{api(516), api(16), api(15), api(517), kKDataBase};
    const uint32_t worker[]{
        0xE92D4010, 0xE1A04000,                       // push {r4,lr}; mov r4,r0
        0xE5943000, 0xE1A0E00F, 0xE12FFF13, 0xE5840014,
        0xE3A00004, 0xE3A01063, 0xE5943004, 0xE1A0E00F, 0xE12FFF13,
        0xE5942010, 0xE5922000, 0xE5922010, 0xE5842018,
        0xE3A00004, 0xE5943008, 0xE1A0E00F, 0xE12FFF13, 0xE584001C,
        0xE3A0002A, 0xE594300C, 0xE1A0E00F, 0xE12FFF13,
        0xE8BD4010, bx_lr};
    auto param = scratch + 0x3000;
    CHECK(mem.WriteBytes(param, table, sizeof(table)));
    CHECK(mem.WriteBytes(scratch + 0x4000, worker, sizeof(worker)));
    cpu.MemoryWrite32(param + 20, 1);
    auto thread = call(api(492), {0, 0, scratch + 0x4000, param, 0, 0});
    CHECK(thread && call(api(497), {thread, 5000}) == WAIT_OBJECT_0);
    CHECK(cpu.MemoryRead32(param + 20) == 0);
    CHECK(cpu.MemoryRead32(param + 24) == 99 && cpu.MemoryRead32(param + 28) == 99);
    CHECK(call(api(516)) == 77 && call(api(15), {4}) == 55);
    CHECK(call(api(553), {thread}) && call(api(520), {1, 4}));

    auto path = wide((dir / "file.bin").wstring());
    auto file = call(api(168), {path, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, 0, 0});
    CHECK(file != UINT32_MAX);
    auto buffer = scratch + 0x5000;
    cpu.MemoryWrite32(buffer, 0x12345678);
    const auto saved = cpu.Regs();
    CHECK(call(api(171), {file, buffer, 4, 0xDEADBEEF, 0}) == 0);
    CHECK(cpu.Regs() == saved && call(api(516)) == ERROR_NOACCESS);
    CHECK(call(api(171), {file, buffer, 4, scratch, 0}) && cpu.MemoryRead32(scratch) == 4);
    CHECK(call(api(553), {file}));
    file = call(api(168), {path, GENERIC_READ, 0, 0, OPEN_EXISTING, 0, 0});
    CHECK(call(api(170), {file, buffer + 4, 4, scratch, 0}));
    CHECK(cpu.MemoryRead32(buffer + 4) == 0x12345678 && call(api(553), {file}));
    call(api(541), {wide(L"guest debug")});
    CHECK(hle.DebugLog() == L"guest debug");
}

void TestDllInitialization(const fs::path& dir) {
    MakeImage(dir / "counted.dll", true, false, false, DllMainMode::Tracked);
    MakeImage(dir / "fail_attach.dll", true, false, false, DllMainMode::FailAttach);
    GuestMemory mem;
    GuestCpu cpu(mem);
    GuestLoader loader(mem);
    loader.Bind(cpu);
    CHECK(mem.AllocateAt(scratch, 4096, kRead | kWrite));
    auto counter = [&]() {
        uint32_t value{};
        CHECK(mem.ReadBytes(scratch, &value, sizeof(value)));
        return value;
    };
    auto refCount = [&](uint32_t base) {
        for (const auto& module : loader.LoadedModules())
            if (module.base == base) return module.ref_count;
        return 0u;
    };

    uint32_t datafile{};
    CHECK(loader.LoadDll((dir / "counted.dll").wstring(), cpu, false, datafile));
    CHECK(datafile && counter() == 0);
    uint32_t first{};
    CHECK(loader.LoadDll((dir / "counted.dll").wstring(), cpu, true, first));
    CHECK(first == datafile && counter() == 1 && refCount(first) == 2);
    uint32_t second{};
    CHECK(loader.LoadDll((dir / "counted.dll").wstring(), cpu, true, second));
    CHECK(second == first && counter() == 1 && refCount(second) == 3);
    CHECK(loader.FreeLibrary(second, cpu) && counter() == 1 && refCount(first) == 2);
    CHECK(loader.FreeLibrary(first, cpu) && counter() == 1 && refCount(datafile) == 1);
    CHECK(loader.FreeLibrary(datafile, cpu) && counter() == 0);
    CHECK(loader.FindModule(L"counted.dll") == 0);

    uint32_t zero{};
    CHECK(mem.WriteBytes(scratch, &zero, sizeof(zero)));
    uint32_t failed_datafile{};
    CHECK(loader.LoadDll((dir / "fail_attach.dll").wstring(), cpu, false, failed_datafile));
    CHECK(failed_datafile && counter() == 0);
    uint32_t failed_handle{};
    CHECK(!loader.LoadDll((dir / "fail_attach.dll").wstring(), cpu, true, failed_handle));
    CHECK(failed_handle == 0 && counter() == 1 && refCount(failed_datafile) == 1);
    CHECK(loader.FreeLibrary(failed_datafile, cpu));
    CHECK(counter() == 1 && loader.FindModule(L"fail_attach.dll") == 0);
}
}  // namespace

int main() {
    auto dir = fs::current_path() / ("loader-test-" + std::to_string(GetCurrentProcessId()));
    CHECK(fs::create_directory(dir));
    MakeImage(dir / "guest.exe", false);
    MakeImage(dir / "helper.dll", true);
    TestFallbacks();
    TestApis(dir);
    TestDllInitialization(dir);
    MakeImage(dir / "linked.exe", false, true);
    MinimalHle process;
    CHECK(process.Memory().AllocateAt(scratch, 4096, kRead | kWrite));
    uint32_t code{};
    CHECK(process.RunExecutable((dir / "linked.exe").wstring(), L"ABC", code));
    CHECK(code == 'A');
    auto base = process.Loader().FindModule(L"");
    auto dll = process.Loader().FindModule(L"helper");
    uint32_t imports[2]{};
    CHECK(dll && process.Memory().ReadBytes(base + 0x1300, imports, sizeof(imports)));
    CHECK(imports[0] == dll + 0x1040 && imports[0] == imports[1]);
    MakeImage(dir / "terminate.exe", false, false, true);
    MinimalHle terminating;
    CHECK(terminating.RunExecutable((dir / "terminate.exe").wstring(), L"", code));
    CHECK(code == 73);
    fs::remove_all(dir);
}
