#include "minimal_hle.h"

#include <windows.h>
#include <algorithm>
#include <cstdio>

namespace wcecl {
namespace {
constexpr uint8_t rw = kRead | kWrite;
constexpr uint32_t stack_default = 256 * 1024;

uint32_t Arg(GuestCpu& cpu, unsigned i) {
    return i < 4 ? cpu.Regs()[i] : cpu.MemoryRead32(cpu.Regs()[13] + 4 * (i - 4));
}

uint8_t Protection(uint32_t flags) {
    switch (flags & 255) {
    case PAGE_READONLY: return kRead;
    case PAGE_READWRITE: return rw;
    case PAGE_EXECUTE:
    case PAGE_EXECUTE_READ: return kRead | kExec;
    case PAGE_EXECUTE_READWRITE: return rw | kExec;
    default: return 0;
    }
}

void Invalidate(GuestMemory& mem, uint32_t addr, uint32_t size) {
    if (!addr || !size) mem.InvalidateCodeRange(0, size_t{1} << 32);
    else mem.InvalidateCodeRange(addr, size);
}
}  // namespace

struct MinimalHle::Handle {
    HANDLE value;
    bool thread;
    uint32_t code{STILL_ACTIVE};
    explicit Handle(HANDLE h, bool is_thread = false) : value(h), thread(is_thread) {}
    ~Handle() { if (value) CloseHandle(value); }
};

MinimalHle::MinimalHle(bool verbose) : verbose_(verbose),
    stop_(std::make_shared<Handle>(CreateEventW(nullptr, TRUE, FALSE, nullptr))) {
    if (!stop_->value) throw std::runtime_error("cannot create shutdown event");
    RegisterApis();
    RegisterCrt();
}

MinimalHle::~MinimalHle() {
    Stop();
    Join();
}

uint32_t MinimalHle::Insert(Ref handle) {
    std::lock_guard lock(mutex_);
    auto id = next_handle_++;
    handles_.emplace(id, std::move(handle));
    return id;
}

MinimalHle::Ref MinimalHle::Lookup(uint32_t id) {
    std::lock_guard lock(mutex_);
    auto it = handles_.find(id);
    return it == handles_.end() ? nullptr : it->second;
}

std::wstring MinimalHle::DebugLog() {
    std::lock_guard lock(mutex_);
    return debug_;
}

void MinimalHle::Stop() {
    std::lock_guard lock(mutex_);
    SetEvent(stop_->value);
    for (auto& [cpu, tls] : threads_) cpu->RequestExit();
}

void MinimalHle::Join() {
    std::vector<std::thread> workers;
    {
        std::lock_guard lock(mutex_);
        workers.swap(workers_);
    }
    for (auto& worker : workers) worker.join();
}

StopReason MinimalHle::RunThread(GuestCpu& cpu, uint32_t stack_size, uint32_t& code,
                                 const std::function<StopReason()>& run) {
    if (!stack_size) stack_size = stack_default;
    auto stack = mem_.Allocate(size_t(stack_size) + 4096, rw, 0x40000000, 0x6EFFFFFF);
    if (!stack) {
        std::lock_guard lock(mutex_);
        std::fprintf(stderr, "[wcecl_x64] cannot allocate guest stack\n");
        faulted_ = true;
        code = 1;
        return StopReason::MemoryFault;
    }
    cpu.SetTlsBase(stack);
    cpu.Regs()[13] = (stack + 4096 + stack_size) & ~7u;
    loader_.Bind(cpu);
    {
        std::lock_guard lock(mutex_);
        threads_[&cpu] = stack;
        if (WaitForSingleObject(stop_->value, 0) == WAIT_OBJECT_0) cpu.RequestExit();
    }
    auto reason = run();
    {
        std::lock_guard lock(mutex_);
        threads_.erase(&cpu);
        if (reason != StopReason::ReturnSentinel && reason != StopReason::ThreadExit) {
            faulted_ = true;
            if (reason != StopReason::None) {
                const auto& f = cpu.Fault();
                std::fprintf(stderr, "[wcecl_x64] guest stop %d PC=%08X VA=%08X\n",
                             int(reason), f.fault_pc, f.fault_va);
            }
            code = 1;
        }
    }
    mem_.Free(stack);
    return reason;
}

uint32_t MinimalHle::CreateGuestThread(uint32_t entry, uint32_t param, uint32_t stack_size) {
    auto thread = std::make_shared<Handle>(CreateEventW(nullptr, TRUE, FALSE, nullptr), true);
    if (!thread->value) return 0;
    std::lock_guard lock(mutex_);
    if (WaitForSingleObject(stop_->value, 0) == WAIT_OBJECT_0) return 0;
    auto id = next_handle_++;
    handles_[id] = thread;
    try {
        workers_.emplace_back([this, thread, entry, param, stack_size] {
            GuestCpu cpu(mem_);
            RunThread(cpu, stack_size, thread->code, [&] {
                return cpu.CallGuest(entry, {param}, &thread->code);
            });
            SetEvent(thread->value);
        });
    } catch (const std::system_error&) {
        handles_.erase(id);
        return 0;
    }
    return id;
}

bool MinimalHle::RunExecutable(const std::wstring& path, const std::wstring& cmdline,
                               uint32_t& exit_code) {
    directory_ = std::filesystem::absolute(path).parent_path();
    auto bytes = (cmdline.size() + 1) * sizeof(wchar_t);
    command_line_ = mem_.Allocate(bytes, rw, 0x40000000, 0x6EFFFFFF);
    if (!command_line_ || !mem_.WriteBytes(command_line_, cmdline.c_str(), bytes)) return false;
    GuestCpu cpu(mem_);
    uint32_t result{};
    RunThread(cpu, stack_default, result, [&] {
        std::string error;
        if (!loader_.LoadExecutable(path, cpu, error)) {
            std::fprintf(stderr, "[wcecl_x64] %s\n", error.c_str());
            return StopReason::None;
        }
        return cpu.CallGuest(loader_.Entry(), {loader_.FindModule(L""), 0, command_line_, 1}, &result);
    });
    Stop();
    Join();
    exit_code = exit_code_.value_or(result);
    return !faulted_;
}

void MinimalHle::RegisterApis() {
    auto reg = [this](uint16_t ordinal, const char* name, GuestLoader::Handler fn) {
        return loader_.RegisterFunction(ordinal, name, std::move(fn));
    };
    reg(33, "LocalAlloc", [this](GuestCpu& c) {
        c.Regs()[0] = mem_.Allocate(c.Regs()[1], rw);
    });
    reg(36, "LocalFree", [this](GuestCpu& c) {
        if (mem_.Free(c.Regs()[0])) c.Regs()[0] = 0;
    });
    reg(524, "VirtualAlloc", [this](GuestCpu& c) {
        auto& r = c.Regs();
        auto prot = Protection(r[3]);
        if (!r[0]) r[0] = mem_.Allocate(r[1], prot);
        else if (!mem_.AllocateAt(r[0], r[1], prot) &&
                 !(r[2] == MEM_COMMIT && mem_.Protect(r[0], r[1], prot))) r[0] = 0;
    });
    reg(525, "VirtualFree", [this](GuestCpu& c) { c.Regs()[0] = mem_.Free(c.Regs()[0]); });
    reg(1177, "GetModuleHandleW", [this](GuestCpu& c) {
        auto name = ReadWide(mem_, c.Regs()[0]);
        c.Regs()[0] = c.Regs()[0] && name.empty() ? 0 : loader_.FindModule(name);
    });
    reg(528, "LoadLibraryW", [this](GuestCpu& c) {
        uint32_t base{};
        loader_.LoadDll(ReadWide(mem_, c.Regs()[0]), c, true, base);
        c.Regs()[0] = base;
    });
    reg(529, "FreeLibrary", [this](GuestCpu& c) {
        c.Regs()[0] = loader_.FreeLibrary(c.Regs()[0], c);
    });
    reg(530, "GetProcAddressW", [this](GuestCpu& c) {
        c.Regs()[0] = loader_.GetProcAddress(c.Regs()[0], c.Regs()[1]);
    });
    reg(1231, "GetCommandLineW", [this](GuestCpu& c) { c.Regs()[0] = command_line_; });
    auto terminate = [this](GuestCpu& c, uint32_t code) {
        {
            std::lock_guard lock(mutex_);
            if (!exit_code_) exit_code_ = code;
        }
        Stop();
        c.ExitThread();
    };
    reg(544, "TerminateProcess", [terminate](GuestCpu& c) { terminate(c, c.Regs()[1]); });
    reg(0, "ExitProcess", [terminate](GuestCpu& c) { terminate(c, c.Regs()[0]); });
    reg(492, "CreateThread", [this](GuestCpu& c) {
        auto& r = c.Regs();
        auto tid = Arg(c, 5);
        r[0] = CreateGuestThread(r[2], r[3], r[1]);
        if (tid) c.MemoryWrite32(tid, r[0]);
    });
    reg(6, "ExitThread", [](GuestCpu& c) { c.ExitThread(); });
    reg(497, "WaitForSingleObject", [this](GuestCpu& c) {
        auto h = Lookup(c.Regs()[0]);
        HANDLE events[]{stop_->value, h ? h->value : nullptr};
        auto status = h ? WaitForMultipleObjects(2, events, FALSE, c.Regs()[1]) : WAIT_FAILED;
        c.Regs()[0] = status == WAIT_OBJECT_0 + 1 ? WAIT_OBJECT_0 : status;
    });
    reg(553, "CloseHandle", [this](GuestCpu& c) {
        std::lock_guard lock(mutex_);
        c.Regs()[0] = handles_.erase(c.Regs()[0]) != 0;
    });
    reg(496, "Sleep", [this](GuestCpu& c) { WaitForSingleObject(stop_->value, c.Regs()[0]); });
    reg(535, "GetTickCount", [](GuestCpu& c) { c.Regs()[0] = GetTickCount(); });
    reg(520, "TlsCall", [this](GuestCpu& c) {
        std::lock_guard lock(mutex_);
        auto& func = c.Regs()[0];
        auto slot = c.Regs()[1];
        if (!func) {
            func = TLS_OUT_OF_INDEXES;
            for (uint32_t i = 0; i < slots_.size(); ++i) {
                if (slots_[i]) continue;
                slots_.set(i);
                func = i;
                break;
            }
        } else {
            func = func == 1 && slot < slots_.size() && slots_[slot];
            if (func) {
                slots_.reset(slot);
                uint32_t zero{};
                for (auto& [cpu, tls] : threads_) mem_.WriteBytes(tls + slot * 4, &zero, 4);
            }
        }
    });
    for (bool set : {false, true}) {
        reg(set ? 16 : 15, set ? "TlsSetValue" : "TlsGetValue", [this, set](GuestCpu& c) {
            std::lock_guard lock(mutex_);
            auto& slot = c.Regs()[0];
            if (slot >= slots_.size() || !slots_[slot]) {
                c.SetLastError(ERROR_INVALID_PARAMETER);
                slot = 0;
                return;
            }
            auto addr = c.MemoryRead32(kKDataBase) + slot * 4;
            if (set) slot = mem_.WriteBytes(addr, &c.Regs()[1], 4);
            else slot = c.MemoryRead32(addr);
        });
    }
    reg(516, "GetLastError", [](GuestCpu& c) { c.Regs()[0] = c.LastError(); });
    reg(517, "SetLastError", [](GuestCpu& c) { c.SetLastError(c.Regs()[0]); });
    reg(508, "FlushInstructionCache", [this](GuestCpu& c) {
        Invalidate(mem_, c.Regs()[1], c.Regs()[2]);
        c.Regs()[0] = 1;
    });
    reg(577, "CacheSync", [this](GuestCpu&) { Invalidate(mem_, 0, 0); });
    reg(541, "OutputDebugStringW", [this](GuestCpu& c) {
        auto s = ReadWide(mem_, c.Regs()[0]);
        std::lock_guard lock(mutex_);
        debug_ += s;
        if (verbose_) std::fprintf(stderr, "%ls", s.c_str());
    });
    reg(168, "CreateFileW", [this](GuestCpu& c) {
        auto& r = c.Regs();
        auto path = directory_ / ReadWide(mem_, r[0]);
        auto file = CreateFileW(path.c_str(), r[1], r[2], nullptr, Arg(c, 4),
                                Arg(c, 5) & ~FILE_FLAG_OVERLAPPED, nullptr);
        if (file == INVALID_HANDLE_VALUE) {
            c.SetLastError(GetLastError());
            r[0] = UINT32_MAX;
        } else r[0] = Insert(std::make_shared<Handle>(file));
    });
    for (bool read : {false, true}) {
        reg(read ? 170 : 171, read ? "ReadFile" : "WriteFile", [this, read](GuestCpu& c) {
            auto& r = c.Regs();
            auto h = Lookup(r[0]);
            r[0] = 0;
            if (!h || h->thread) {
                c.SetLastError(ERROR_INVALID_HANDLE);
                return;
            }
            std::array<BYTE, 65536> buffer;
            DWORD total{};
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
            if (r[3]) c.MemoryWrite32(r[3], total);
            r[0] = 1;
        });
    }
}

void MinimalHle::RegisterCrt() {
    auto reg = [this](uint16_t ordinal, const char* name, GuestLoader::Handler fn) {
        loader_.RegisterFunction(ordinal, name, std::move(fn));
    };
    reg(2005, "__rt_sdiv", [](GuestCpu& c) {
        auto& r = c.Regs();
        int64_t a = int32_t(r[1]), b = int32_t(r[0]);
        r[0] = b ? uint32_t(a / b) : 0;
        r[1] = b ? uint32_t(a % b) : uint32_t(a);
    });
    reg(2008, "__rt_udiv", [](GuestCpu& c) {
        auto& r = c.Regs();
        auto b = r[0];
        r[0] = b ? r[1] / b : 0;
        if (b) r[1] %= b;
    });
    const char* names[]{"__rt_sdiv64by64", "__rt_srem64by64", "__rt_udiv64by64", "__rt_urem64by64"};
    for (uint16_t i = 0; i < 4; ++i) {
        reg(uint16_t(2000 + i), names[i], [i](GuestCpu& c) {
            auto& r = c.Regs();
            uint64_t a = r[0] | (uint64_t(r[1]) << 32);
            uint64_t b = r[2] | (uint64_t(r[3]) << 32);
            uint64_t result = (i & 1) ? a : 0;
            if (b && i >= 2) result = i == 2 ? a / b : a % b;
            else if (b && int64_t(b) == -1) result = i ? 0 : 0ULL - a;
            else if (b) result = i ? int64_t(a) % int64_t(b) : int64_t(a) / int64_t(b);
            r[0] = uint32_t(result);
            r[1] = uint32_t(result >> 32);
        });
    }
    auto copy = [this](GuestCpu& c) {
        auto& r = c.Regs();
        std::array<BYTE, 65536> buffer;
        for (uint32_t left = r[2]; left;) {
            auto n = std::min(left, uint32_t(buffer.size()));
            auto off = r[0] > r[1] ? left - n : r[2] - left;
            if (!mem_.ReadBytes(r[1] + off, buffer.data(), n) ||
                !mem_.WriteBytes(r[0] + off, buffer.data(), n)) {
                r[0] = 0;
                break;
            }
            left -= n;
        }
    };
    reg(1044, "memcpy", copy);
    reg(1046, "memmove", copy);
    reg(1047, "memset", [this](GuestCpu& c) {
        auto& r = c.Regs();
        std::array<BYTE, 4096> buffer;
        buffer.fill(BYTE(r[1]));
        for (uint32_t left = r[2]; left;) {
            auto n = std::min(left, uint32_t(buffer.size()));
            if (!mem_.WriteBytes(r[0] + (r[2] - left), buffer.data(), n)) {
                r[0] = 0;
                break;
            }
            left -= n;
        }
    });
    reg(63, "wcslen", [this](GuestCpu& c) { c.Regs()[0] = uint32_t(ReadWide(mem_, c.Regs()[0]).size()); });
    auto data = [this](uint16_t ord, const char* name, auto value) {
        loader_.RegisterData(ord, name, std::as_bytes(std::span(&value, 1)));
    };
    data(1181, "_HUGE", 0x7FF0000000000000ULL);
    data(1093, "_fltused", 0x9875u);
    data(1647, "?nothrow@std@@3Unothrow_t@1@B", 0u);
    data(1579, "??_7exception@std@@6B@", std::array<uint32_t, 4>{});
}

}  // namespace wcecl
