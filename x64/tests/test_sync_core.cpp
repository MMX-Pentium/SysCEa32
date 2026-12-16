#include "minimal_hle.h"
#include "x64_exports_table.h"
#include <windows.h>
#include <chrono>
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

constexpr uint32_t scratch = 0x500000;
constexpr uint32_t cs = scratch + 512;
constexpr uint32_t counter = cs + 20;

uint32_t Call(GuestCpu& cpu, uint32_t va, const std::vector<uint32_t>& args) {
    uint32_t result{};
    CHECK(va && cpu.CallGuest(va, args, &result) == StopReason::ReturnSentinel);
    return result;
}

// Single-section CE DLL with either a real export or two forwarded exports.
void MakeDll(const fs::path& path, bool forward) {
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
    fh.Characteristics = IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_DLL;
    auto& oh = nt->OptionalHeader;
    oh.Magic = IMAGE_NT_OPTIONAL_HDR32_MAGIC;
    oh.ImageBase = forward ? 0x200000 : 0x300000;
    oh.SectionAlignment = 4096;
    oh.FileAlignment = 512;
    oh.SizeOfImage = 8192;
    oh.SizeOfHeaders = 512;
    oh.Subsystem = IMAGE_SUBSYSTEM_WINDOWS_CE_GUI;
    oh.NumberOfRvaAndSizes = IMAGE_NUMBEROF_DIRECTORY_ENTRIES;
    auto section = IMAGE_FIRST_SECTION(nt);
    section->VirtualAddress = 4096;
    section->PointerToRawData = 512;
    section->SizeOfRawData = section->Misc.VirtualSize = 4096;
    section->Characteristics = IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_CNT_CODE;
    auto p = bytes.data() + 512;
    oh.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT] = {0x1200, 0x100};
    auto d = reinterpret_cast<IMAGE_EXPORT_DIRECTORY*>(p + 0x200);
    d->Base = 17;
    d->NumberOfFunctions = d->NumberOfNames = forward ? 2 : 1;
    d->AddressOfFunctions = 0x1240;
    d->AddressOfNames = 0x1248;
    d->AddressOfNameOrdinals = 0x1250;
    const uint32_t tables[]{forward ? 0x1280u : 0x1000u, 0x1290, 0x1260, 0x1270, 0x00010000};
    memcpy(p + 0x240, tables, sizeof(tables));
    memcpy(p + 0x260, forward ? "FwdAdd" : "Answer", 7);
    memcpy(p + 0x270, "FwdOrd", 7);
    memcpy(p + 0x280, "helper.Answer", 14);
    memcpy(p + 0x290, "helper.#17", 11);
    const uint32_t code[]{0xE3A0002A, 0xE12FFF1E};
    memcpy(p, code, sizeof(code));
    std::ofstream file(path, std::ios::binary);
    CHECK(file.write(reinterpret_cast<char*>(bytes.data()), bytes.size()));
}

void TestLoader(GuestLoader& loader, GuestCpu& cpu) {
    auto& mem = cpu.Memory();
    static_assert(std::size(generated::kVirtualDlls) == 18);
    for (auto& dll : generated::kVirtualDlls) {
        CHECK(loader.FindModule(fs::path(dll.name).wstring()) == dll.base_va);
        if (dll.alias) {
            uint32_t base{};
            auto alias = fs::path(dll.alias).wstring();
            CHECK(loader.FindModule(alias) == dll.base_va);
            CHECK(loader.LoadDll(alias, cpu, true, base) && base == dll.base_va);
            CHECK(loader.FreeLibrary(base, cpu));
        }
    }
    auto proc = [&](uint32_t base, const char* name) {
        CHECK(mem.WriteBytes(scratch, name, strlen(name) + 1));
        return Call(cpu, loader.GetProcAddress(GuestLoader::kCore, 1230), {base, scratch});
    };
    auto ole = loader.FindModule(L"ole32.dll");
    CHECK(ole && ole == loader.FindModule(L"wce32.dll"));
    CHECK(Call(cpu, proc(ole, "CoCreateMissing"), {}) == 0x80004001);
    CHECK(Call(cpu, proc(ole, "RegisterMissing"), {}) == 0);
    CHECK(Call(cpu, proc(ole, "RegMissing"), {}) == ERROR_CALL_NOT_IMPLEMENTED);
    auto gx = loader.FindModule(L"gx");
    auto decorated = "?GXOpenDisplay@@YAHPAUHWND__@@K@Z";
    CHECK(proc(gx, decorated) == proc(gx, "GXOpenDisplay"));
    auto stub = loader.RegisterFunction(gx, 8, "", [](GuestCpu& c) { c.Regs()[0] = 42; });
    CHECK(stub && proc(gx, decorated) == stub && proc(gx, "GXOpenDisplay") == stub);
    auto ws = loader.FindModule(L"ws2");
    auto data = proc(ws, "in6addr_any");
    uint32_t words[4]{};
    CHECK(data && data == loader.GetProcAddressA(ws, 66));
    CHECK(mem.ReadBytes(data, words, sizeof(words)));
    for (auto word : words) CHECK(!word);
    CHECK(!mem.TryReadCode32(data, words[0]));

    auto dir = fs::current_path() / ("sync-test-" + std::to_string(GetCurrentProcessId()));
    CHECK(fs::create_directory(dir));
    MakeDll(dir / "forward.dll", true);
    MakeDll(dir / "helper.dll", false);
    loader.AddSearchPath(dir);
    uint32_t base{};
    CHECK(loader.LoadDll(L"forward", cpu, true, base));
    CHECK(!loader.FindModule(L"helper"));
    auto answer = proc(base, "FwdAdd");
    CHECK(answer && answer == proc(base, "FwdOrd") && Call(cpu, answer, {}) == 42);
    CHECK(loader.FreeLibrary(base, cpu) && !loader.FindModule(L"helper"));
    fs::remove_all(dir);
}

void TestThreadMessages(bool shutdown) {
    constexpr uint32_t buf = scratch + 64;
    const uint32_t filter = WM_APP + (shutdown ? 18 : 17);
    HANDLE ready = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    CHECK(ready);
    std::atomic<DWORD> workerId{};
    auto hle = std::make_unique<MinimalHle>();
    auto& mem = hle->Memory();
    auto& loader = hle->Loader();
    CHECK(mem.AllocateAt(scratch, 0x4000, kRead | kWrite));
    auto api = [&](uint16_t ord) { return loader.GetProcAddress(GuestLoader::kCore, ord); };
    const auto getMessage = api(861);
    auto entry = loader.RegisterFunction(0, "", [&](GuestCpu& worker) {
        MSG msg{};
        PeekMessageW(&msg, nullptr, 0, 0, PM_NOREMOVE); // Create the host queue before posting.
        workerId = GetCurrentThreadId();
        CHECK(SetEvent(ready));
        uint32_t result{};
        auto reason = worker.CallGuest(getMessage, {buf, 0, filter, filter}, &result);
        if (!shutdown) CHECK(reason == StopReason::ReturnSentinel && result == 1);
    });
    HANDLE native{};
    {
        GuestCpu cpu(mem);
        loader.Bind(cpu);
        cpu.SetTlsBase(scratch + 4096);
        cpu.Regs()[13] = scratch + 0x4000;
        auto th = Call(cpu, api(492), {0, 0, entry, 0, 0, scratch});
        CHECK(th && WaitForSingleObject(ready, 5000) == WAIT_OBJECT_0);
        uint32_t tid{};
        CHECK(mem.ReadBytes(scratch, &tid, 4) && tid && tid == workerId.load());
        native = OpenThread(SYNCHRONIZE | THREAD_QUERY_INFORMATION, FALSE, tid);
        CHECK(native && Call(cpu, api(553), {th}));
        CHECK(Call(cpu, api(290), {tid, WM_APP + 17, 12, 34}));
    }
    CloseHandle(ready);
    if (!shutdown) {
        CHECK(WaitForSingleObject(native, 5000) == WAIT_OBJECT_0);
        uint32_t msg[4]{};
        CHECK(mem.ReadBytes(buf, msg, sizeof msg));
        CHECK(msg[1] == filter && msg[2] == 12 && msg[3] == 34);
    } else {
        auto cpuTime = [&] {
            FILETIME start{}, end{}, kernel{}, user{};
            CHECK(GetThreadTimes(native, &start, &end, &kernel, &user));
            auto ticks = [](FILETIME t) { return (uint64_t(t.dwHighDateTime) << 32) | t.dwLowDateTime; };
            return ticks(kernel) + ticks(user);
        };
        // The unmatched post must leave the worker asleep. Allow for timer granularity.
        auto before = cpuTime();
        CHECK(WaitForSingleObject(native, 100) == WAIT_TIMEOUT);
        CHECK(cpuTime() - before < 500000); // 50 ms in 100 ns units
        std::thread watchdog([&] { CHECK(WaitForSingleObject(native, 5000) == WAIT_OBJECT_0); });
        auto start = std::chrono::steady_clock::now();
        hle.reset();
        CHECK(std::chrono::steady_clock::now() - start < std::chrono::milliseconds(200));
        watchdog.join();
    }
    CloseHandle(native);
}

void TestContention(GuestLoader& loader, GuestMemory& mem) {
    auto enter = loader.GetProcAddress(GuestLoader::kCore, 4);
    auto leave = loader.GetProcAddress(GuestLoader::kCore, 5);
    auto increment = loader.GetProcAddress(GuestLoader::kCore, 10);
    auto decrement = loader.GetProcAddress(GuestLoader::kCore, 11);
    auto exchange = loader.GetProcAddress(GuestLoader::kCore, 12);
    auto compare = loader.GetProcAddress(GuestLoader::kCore, 1492);
    auto worker = [&] {
        GuestCpu cpu(mem);
        loader.Bind(cpu);
        for (int i = 0; i < 20000; ++i) {
            Call(cpu, enter, {cs});
            uint32_t n{};
            CHECK(mem.ReadBytes(counter, &n, 4));
            ++n;
            CHECK(mem.WriteBytes(counter, &n, 4));
            Call(cpu, leave, {cs});
            Call(cpu, increment, {counter + 4});
            Call(cpu, decrement, {counter + 8});
            // Use compare-exchange and exchange as a spinlock around another counter.
            while (Call(cpu, compare, {counter + 12, 1, 0})) std::this_thread::yield();
            CHECK(mem.ReadBytes(counter + 16, &n, 4));
            ++n;
            CHECK(mem.WriteBytes(counter + 16, &n, 4));
            CHECK(Call(cpu, exchange, {counter + 12, 0}) == 1);
        }
    };
    std::thread first(worker), second(worker);
    first.join();
    second.join();
}
}  // namespace

int main() {
    TestThreadMessages(false);
    TestThreadMessages(true);
    MinimalHle hle;
    auto& mem = hle.Memory();
    auto& loader = hle.Loader();
    GuestCpu cpu(mem);
    loader.Bind(cpu);
    CHECK(mem.AllocateAt(scratch, 0x4000, kRead | kWrite | kExec));
    cpu.SetTlsBase(scratch + 4096);
    cpu.Regs()[13] = scratch + 0x4000;
    auto api = [&](uint32_t ord) { return loader.GetProcAddress(GuestLoader::kCore, ord); };
    auto call = [&](uint32_t ord, const std::vector<uint32_t>& args) { return Call(cpu, api(ord), args); };
    auto read = [&](uint32_t addr) {
        uint32_t value{};
        CHECK(mem.ReadBytes(addr, &value, 4));
        return value;
    };
    TestLoader(loader, cpu);
    CHECK(!call(544, {0xDEADBEEF, 42}) && cpu.LastError() == ERROR_INVALID_HANDLE);
    CHECK(call(520, {0, 0}) == 4);
    CHECK(!call(15, {9999}) && cpu.LastError() == ERROR_INVALID_PARAMETER);
    CHECK(!call(15, {4}) && !cpu.LastError());

    auto va = call(524, {0, 12288, MEM_RESERVE, PAGE_READWRITE});
    CHECK(va && !mem.WriteBytes(va, &va, 4));
    CHECK(call(524, {va + 8191, 2, MEM_COMMIT, PAGE_READWRITE}) == va + 4096);
    CHECK(!mem.WriteBytes(va, &va, 4) && mem.WriteBytes(va + 8190, &va, 4));
    CHECK(call(525, {va + 8193, 1, MEM_DECOMMIT}));
    CHECK(!mem.PageTable()[va / 4096 + 2] && !mem.WriteBytes(va + 8192, &va, 4));
    CHECK(!mem.AllocateAt(va + 8192, 4096, kRead));
    CHECK(call(524, {va + 8192, 1, MEM_COMMIT, PAGE_READWRITE}) == va + 8192);
    CHECK(!read(va + 8192) && call(525, {va, 0, MEM_RELEASE}));
    CHECK(call(524, {va + 1, 1, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE}) == va);
    CHECK(call(525, {va, 0, MEM_RELEASE}));

    call(2, {cs});
    CHECK(read(cs));
    call(4, {cs});
    call(4, {cs});
    call(5, {cs});
    call(5, {cs});
    TestContention(loader, mem);
    call(3, {cs});
    CHECK(!read(cs) && read(counter) == 40000 && read(counter + 4) == 40000);
    CHECK(read(counter + 8) == 0u - 40000u && read(counter + 16) == 40000);
    CHECK(call(11, {counter}) == 39999);
    CHECK(call(12, {counter, 45}) == 39999);
    CHECK(call(1492, {counter, 99, 44}) == 45 && read(counter) == 45);
    CHECK(call(1492, {counter, 99, 45}) == 45 && read(counter) == 99);
    CHECK(!call(10, {va}) && cpu.LastError() == ERROR_NOACCESS);

    CHECK(mem.WriteBytes(scratch, L"event", 12));
    auto ev = call(495, {0, 1, 0, scratch});
    auto dup = call(495, {0, 0, 1, scratch});
    CHECK(ev && dup && ev != dup && cpu.LastError() == ERROR_ALREADY_EXISTS);
    auto other = call(495, {0, 0, 1, 0});
    uint32_t ids[]{ev, other};
    auto list = scratch + 128;
    CHECK(mem.WriteBytes(list, ids, sizeof(ids)));
    CHECK(call(498, {2, list, 1, 0}) == WAIT_TIMEOUT);
    CHECK(call(498, {2, list, 0, 0}) == 1);
    CHECK(call(497, {other, 0}) == WAIT_TIMEOUT);
    CHECK(call(494, {dup, 3}) && call(494, {other, 3}));
    CHECK(call(498, {2, list, 1, 0}) == WAIT_OBJECT_0);
    CHECK(call(497, {ev, 0}) == WAIT_OBJECT_0);
    CHECK(call(494, {ev, 2}) && call(494, {ev, 1}));
    CHECK(call(497, {ev, 0}) == WAIT_TIMEOUT);
    CHECK(call(497, {UINT32_MAX, 0}) == WAIT_FAILED && cpu.LastError() == ERROR_INVALID_HANDLE);
    uint32_t many[MAXIMUM_WAIT_OBJECTS];
    for (auto& id : many) id = call(495, {0, 1, 0, 0});
    CHECK(mem.WriteBytes(list, many, sizeof(many)));
    CHECK(call(494, {many[MAXIMUM_WAIT_OBJECTS - 1], 3}));
    CHECK(call(498, {MAXIMUM_WAIT_OBJECTS, list, 0, 100}) == MAXIMUM_WAIT_OBJECTS - 1);
    CHECK(call(498, {MAXIMUM_WAIT_OBJECTS, list, 1, 1}) == WAIT_TIMEOUT);
    CHECK(mem.WriteBytes(scratch, L"mutex", 12));
    auto mutex = call(555, {0, 1, scratch});
    CHECK(mutex && call(555, {0, 0, scratch}) && cpu.LastError() == ERROR_ALREADY_EXISTS);
    CHECK(call(556, {mutex}));
    CHECK(!call(556, {mutex}) && cpu.LastError() == ERROR_NOT_OWNER);
    CHECK(!call(518, {mutex, scratch}) && cpu.LastError() == ERROR_INVALID_HANDLE);

    // WaitForSingleObject(param, INFINITE), then return 73.
    const uint32_t code[]{0xE92D4010, 0xE3E01000, 0xE59F300C, 0xE1A0E00F,
                          0xE12FFF13, 0xE3A00049, 0xE8BD8010, api(497)};
    auto entry = scratch + 8192;
    CHECK(mem.WriteBytes(entry, code, sizeof(code)));
    auto thread = hle.CreateGuestThread(entry, ev, 0);
    CHECK(thread && call(518, {thread, scratch}) && read(scratch) == STILL_ACTIVE);
    CHECK(call(494, {ev, 3}) && call(497, {thread, 5000}) == WAIT_OBJECT_0);
    CHECK(call(518, {thread, scratch}) && read(scratch) == 73);
}
