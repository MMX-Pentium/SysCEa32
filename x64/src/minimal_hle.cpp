#include "wce_seh_dispatch.h"
#include "wce_vfs_x64.h"
#include "hle_crt_files.h"
#include "hle_handle.h"
#include "hle_gui_state.h"
#include "abi_marshal.h"
#include "wce_window_mode.h"

#include <windows.h>
#undef GetModuleFileName
#include <io.h>
#include <algorithm>
#include <cstdio>

namespace wcecl {
namespace {
constexpr uint8_t rw = kRead | kWrite;
constexpr uint32_t stack_default = 256 * 1024;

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

struct MinimalHle::HostCS {
    CRITICAL_SECTION native;
    HostCS() { InitializeCriticalSection(&native); }
    ~HostCS() { DeleteCriticalSection(&native); }
};

struct MinimalHle::ThreadGate {
    HANDLE resume;
    uint32_t suspend_count;
    std::mutex mutex;
    ThreadGate(HANDLE event, uint32_t count) : resume(event), suspend_count(count) {}
    ~ThreadGate() {
        if (resume) CloseHandle(resume);
    }
};

MinimalHle::MinimalHle(bool verbose) : verbose_(verbose),
    stop_(std::make_shared<Handle>(CreateEventW(nullptr, TRUE, FALSE, nullptr))) {
    if (!stop_->value) throw std::runtime_error("cannot create shutdown event");
    // Bind installs this for main, worker and DLL initialization CPUs alike.
    loader_.SetFaultHandler([this](GuestCpu& cpu, StopReason reason) {
        const auto fault = cpu.Fault();
        return DispatchGuestException(cpu, loader_, heap_,
            reason == StopReason::MemoryFault ? 0xC0000005u : 0xC000001Du,
            fault.fault_pc, fault.fault_va, fault.is_write);
    });
    slots_ = 0xF;
    vfs_ = std::make_unique<WceVfsX64>();
    crt_files_ = std::make_unique<CrtFileTable>();
    gui_ = std::make_unique<GuiState>(*this, loader_, mem_);
    RefreshConfig({});
    RegisterApis();
    RegisterSync();
    RegisterArmRt();
    RegisterCrt();
    RegisterSystem();
    RegisterWindow();
    RegisterGdi();
    RegisterShellControls();
    RegisterCommCtrlExt();
    RegisterMediaGx();
    RegisterNetSysExt();
    RegisterFiles();
    RegisterRegistry();
    RegisterStrings();
    RegisterShlwapi();
    RegisterShcoreCell();
    RegisterIpHlpUrl();
    RegisterWinInet();
    RegisterCeShellNetExt();
    RegisterOleCom();
    RegisterAygShellExt();
    RegisterCoreDllExt();
    RegisterCoreDllKern();
    RegisterCoreDllShellDpa();
    RegisterCoreDllUiGdi();
    RegisterCoreDllStrSafeCrt();
    RegisterCoreDllCryptoMedia();
    RegisterCoreDllCommNlsNet();
}

void MinimalHle::RefreshConfig(const std::wstring& target_exe_path) {
    wce_cfg::ResolveOptions opts;
    opts.target_exe_path = target_exe_path;
    wchar_t launcher_buf[MAX_PATH]{};
    if (DWORD n = ::GetModuleFileNameW(nullptr, launcher_buf, MAX_PATH); n > 0 && n < MAX_PATH) {
        opts.launcher_exe_path.assign(launcher_buf, n);
    }
    opts.default_oem_info = L"WCECL-x64";
    config_ = wce_cfg::ResolveConfig(opts);
    battery_idle_timeout_.store(config_.battery_idle_timeout, std::memory_order_relaxed);
    external_idle_timeout_.store(config_.external_idle_timeout, std::memory_order_relaxed);
    wakeup_idle_timeout_.store(config_.wakeup_idle_timeout, std::memory_order_relaxed);
    if (gui_) {
        gui_->force_windowed = cli_force_windowed_.value_or(config_.window_mode.forceWindowed != 0);
        if (cli_screen_size_.has_value()) {
            gui_->screen_width = cli_screen_size_->first;
            gui_->screen_height = cli_screen_size_->second;
        } else {
            gui_->screen_width = config_.window_mode.screenWidth;
            gui_->screen_height = config_.window_mode.screenHeight;
        }
    }
}

void MinimalHle::SetWindowMode(std::optional<bool> force_windowed,
                               std::optional<std::pair<int, int>> screen_size) {
    if (force_windowed.has_value()) cli_force_windowed_ = force_windowed;
    if (screen_size.has_value()) cli_screen_size_ = screen_size;
    if (!gui_) return;
    if (force_windowed.has_value()) gui_->force_windowed = *force_windowed;
    if (screen_size.has_value()) {
        gui_->screen_width = screen_size->first;
        gui_->screen_height = screen_size->second;
    }
}

void MinimalHle::SetHighDpi(std::optional<bool> high_dpi) {
    if (high_dpi.has_value()) cli_high_dpi_ = high_dpi;
}

bool MinimalHle::HighDpiEnabled() const {
    return cli_high_dpi_.value_or(config_.high_dpi);
}

namespace {
void ApplyProcessDpiAwareness(bool enabled, bool verbose) {
    const DWORD saved_err = ::GetLastError();
    if (!enabled) {
        if (verbose) std::fprintf(stderr, "[wcecl_x64] HighDpi=0 (DPI unaware / OS scaled)\n");
        ::SetLastError(saved_err);
        return;
    }

    // 1. Windows 10 1703+ / Windows 11: user32!SetProcessDpiAwarenessContext
    HMODULE h_user32 = ::GetModuleHandleW(L"user32.dll");
    if (h_user32) {
        using SetProcessDpiAwarenessContextFn = BOOL(WINAPI*)(HANDLE);
        auto p_set_ctx = reinterpret_cast<SetProcessDpiAwarenessContextFn>(
            ::GetProcAddress(h_user32, "SetProcessDpiAwarenessContext"));
        if (p_set_ctx) {
            // DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 = -4, PER_MONITOR_AWARE = -3, SYSTEM_AWARE = -2
            if (p_set_ctx(reinterpret_cast<HANDLE>(static_cast<INT_PTR>(-4)))) {
                if (verbose) std::fprintf(stderr, "[wcecl_x64] HighDpi=1 applied via SetProcessDpiAwarenessContext(PerMonitorV2)\n");
                ::SetLastError(saved_err);
                return;
            }
            DWORD err = ::GetLastError();
            if (err != ERROR_ACCESS_DENIED) {
                if (p_set_ctx(reinterpret_cast<HANDLE>(static_cast<INT_PTR>(-3)))) {
                    if (verbose) std::fprintf(stderr, "[wcecl_x64] HighDpi=1 applied via SetProcessDpiAwarenessContext(PerMonitor)\n");
                    ::SetLastError(saved_err);
                    return;
                }
                err = ::GetLastError();
                if (err != ERROR_ACCESS_DENIED &&
                    p_set_ctx(reinterpret_cast<HANDLE>(static_cast<INT_PTR>(-2)))) {
                    if (verbose) std::fprintf(stderr, "[wcecl_x64] HighDpi=1 applied via SetProcessDpiAwarenessContext(System)\n");
                    ::SetLastError(saved_err);
                    return;
                }
                err = ::GetLastError();
            }
            if (verbose) {
                std::fprintf(stderr, "[wcecl_x64] HighDpi=1 SetProcessDpiAwarenessContext failed (gle=%u)\n",
                             static_cast<unsigned>(err));
            }
            ::SetLastError(saved_err);
            return;
        }
    }

    // 2. Windows 8.1: System32 shcore.dll!SetProcessDpiAwareness
    if (HMODULE h_shcore = ::LoadLibraryExW(L"shcore.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32)) {
        using SetProcessDpiAwarenessFn = HRESULT(WINAPI*)(int);
        auto p_set_awareness = reinterpret_cast<SetProcessDpiAwarenessFn>(
            ::GetProcAddress(h_shcore, "SetProcessDpiAwareness"));
        if (p_set_awareness) {
            HRESULT hr = p_set_awareness(2); // PROCESS_PER_MONITOR_DPI_AWARE
            const char* mode = "PerMonitor";
            if (FAILED(hr) && hr != E_ACCESSDENIED) {
                hr = p_set_awareness(1); // PROCESS_SYSTEM_DPI_AWARE
                mode = "System";
            }
            ::FreeLibrary(h_shcore);
            if (verbose) {
                if (SUCCEEDED(hr)) {
                    std::fprintf(stderr, "[wcecl_x64] HighDpi=1 applied via shcore!SetProcessDpiAwareness(%s)\n", mode);
                } else {
                    std::fprintf(stderr, "[wcecl_x64] HighDpi=1 shcore!SetProcessDpiAwareness failed (hr=0x%08X)\n",
                                 static_cast<unsigned>(hr));
                }
            }
            ::SetLastError(saved_err);
            return;
        }
        ::FreeLibrary(h_shcore);
    }

    // 3. Legacy fallback
    if (h_user32) {
        using SetProcessDPIAwareFn = BOOL(WINAPI*)();
        auto p_set_aware = reinterpret_cast<SetProcessDPIAwareFn>(
            ::GetProcAddress(h_user32, "SetProcessDPIAware"));
        if (p_set_aware && p_set_aware()) {
            if (verbose) std::fprintf(stderr, "[wcecl_x64] HighDpi=1 applied via user32!SetProcessDPIAware()\n");
            ::SetLastError(saved_err);
            return;
        }
    }

    if (verbose) {
        std::fprintf(stderr, "[wcecl_x64] HighDpi=1 requested but no host DPI API succeeded (gle=%u)\n",
                     static_cast<unsigned>(::GetLastError()));
    }
    ::SetLastError(saved_err);
}
} // namespace

MinimalHle::~MinimalHle() {
    Stop();
    Join();
    crt_files_.reset();
}

WceVfsX64& MinimalHle::Vfs() { return *vfs_; }
CrtFileTable& MinimalHle::CrtFiles() { return *crt_files_; }

void MinimalHle::ReleaseHandle(uint32_t handle_id) {
    if (!handle_id) return;
    std::lock_guard lock(mutex_);
    handles_.erase(handle_id);
}

uint32_t MinimalHle::CrtStreamToOsHandle(uint32_t stream_id) {
    constexpr uint32_t kInvalidHandle = UINT32_MAX;
    std::shared_ptr<CrtStreamSlot> slot;
    uint32_t cached = 0;
    {
        std::lock_guard lock(crt_files_->mutex);
        auto it = crt_files_->entries.find(stream_id);
        if (it == crt_files_->entries.end() || !it->second.slot) return kInvalidHandle;
        slot = it->second.slot;
        cached = it->second.os_handle_id;
    }
    if (cached && Lookup(cached)) return cached;

    HANDLE dup = nullptr;
    HANDLE raw = INVALID_HANDLE_VALUE;
    FILE* expected_file = nullptr;
    bool duplicated = false;
    {
        std::lock_guard io_lock(slot->io_mutex);
        if (!slot->file) return kInvalidHandle;
        expected_file = slot->file;
        int fd = ::_fileno(slot->file);
        if (fd >= 0) {
            intptr_t osf = ::_get_osfhandle(fd);
            if (osf != -1 && osf != -2) raw = reinterpret_cast<HANDLE>(osf);
        }
        if (raw == INVALID_HANDLE_VALUE || raw == nullptr) {
            if (stream_id == CrtFileTable::kStdinHandle) raw = ::GetStdHandle(STD_INPUT_HANDLE);
            else if (stream_id == CrtFileTable::kStdoutHandle) raw = ::GetStdHandle(STD_OUTPUT_HANDLE);
            else if (stream_id == CrtFileTable::kStderrHandle) raw = ::GetStdHandle(STD_ERROR_HANDLE);
        }
        if (raw == INVALID_HANDLE_VALUE || raw == nullptr) return kInvalidHandle;
        duplicated = ::DuplicateHandle(::GetCurrentProcess(), raw, ::GetCurrentProcess(), &dup, 0, FALSE,
                                       DUPLICATE_SAME_ACCESS) &&
                     dup && dup != INVALID_HANDLE_VALUE;
    }

    Ref ref;
    if (duplicated) {
        ref = std::make_shared<Handle>(dup, Handle::File);
    } else {
        ref = std::make_shared<Handle>(raw, Handle::File);
        ref->predefined = true;
    }
    const uint32_t new_id = Insert(std::move(ref));

    uint32_t winner = new_id;
    bool discard_new = false;
    {
        std::lock_guard lock(crt_files_->mutex);
        auto it = crt_files_->entries.find(stream_id);
        if (it == crt_files_->entries.end() || it->second.slot != slot) {
            discard_new = true;
            winner = kInvalidHandle;
        } else if (it->second.os_handle_id != 0 && it->second.os_handle_id != cached) {
            discard_new = true;
            winner = it->second.os_handle_id;
        } else {
            if (it->second.os_handle_id) crt_files_->os_handle_to_stream.erase(it->second.os_handle_id);
            it->second.os_handle_id = new_id;
            crt_files_->os_handle_to_stream[new_id] = stream_id;
        }
    }
    if (!discard_new) {
        bool stale = false;
        {
            std::lock_guard io_lock(slot->io_mutex);
            stale = (slot->file != expected_file);
        }
        if (stale) {
            uint32_t revoked = crt_files_->DetachOsHandle(stream_id);
            ReleaseHandle(revoked ? revoked : new_id);
            return kInvalidHandle;
        }
    }
    if (discard_new) ReleaseHandle(new_id);
    return winner;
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
    ThreadGuiContext context(*gui_, cpu);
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

uint32_t MinimalHle::CreateGuestThread(uint32_t entry, uint32_t param, uint32_t stack_size,
                                       uint32_t creation_flags) {
    HANDLE completion = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!completion) return 0;
    std::shared_ptr<Handle> thread(new Handle(completion, Handle::Thread), [this](Handle* handle) {
        {
            std::lock_guard gate_lock(thread_gates_mutex_);
            thread_gates_.erase(handle);
        }
        delete handle;
    });
    std::shared_ptr<ThreadGate> gate;
    if (creation_flags & CREATE_SUSPENDED) {
        HANDLE resume = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!resume) return 0;
        gate = std::make_shared<ThreadGate>(resume, 1);
    }
    std::lock_guard lock(mutex_);
    if (WaitForSingleObject(stop_->value, 0) == WAIT_OBJECT_0) return 0;
    auto id = next_handle_++;
    handles_[id] = thread;
    if (gate) {
        std::lock_guard gate_lock(thread_gates_mutex_);
        thread_gates_[thread.get()] = gate;
    }
    try {
        workers_.emplace_back([this, thread, gate, entry, param, stack_size] {
            bool run = true;
            if (gate) {
                if (WaitForSingleObject(stop_->value, 0) == WAIT_OBJECT_0) {
                    run = false;
                } else {
                    HANDLE waits[]{gate->resume, stop_->value};
                    run = WaitForMultipleObjects(2, waits, FALSE, INFINITE) == WAIT_OBJECT_0 &&
                          WaitForSingleObject(stop_->value, 0) != WAIT_OBJECT_0;
                }
            }
            if (run) {
                GuestCpu cpu(mem_);
                RunThread(cpu, stack_size, thread->code, [&] {
                    return cpu.CallGuest(entry, {param}, &thread->code);
                });
            } else {
                thread->code = 0;
            }
            SetEvent(thread->value);
        });
        DuplicateHandle(GetCurrentProcess(), workers_.back().native_handle(), GetCurrentProcess(),
                        &thread->native_thread, 0, FALSE, DUPLICATE_SAME_ACCESS);
    } catch (const std::system_error&) {
        handles_.erase(id);
        return 0;
    }
    return id;
}

bool MinimalHle::AdjustGuestThreadSuspend(const Ref& handle, bool suspend, uint32_t& previous) {
    if (!handle) return false;
    std::shared_ptr<ThreadGate> gate;
    {
        std::lock_guard lock(thread_gates_mutex_);
        auto it = thread_gates_.find(handle.get());
        if (it == thread_gates_.end()) return false;
        gate = it->second;
    }
    std::lock_guard lock(gate->mutex);
    if (gate->suspend_count == 0) return false;
    previous = gate->suspend_count;
    if (suspend) {
        ++gate->suspend_count;
        return true;
    }
    if (--gate->suspend_count == 0) SetEvent(gate->resume);
    return true;
}

bool MinimalHle::RunExecutable(const std::wstring& path, const std::wstring& cmdline,
                               uint32_t& exit_code) {
    auto abs_path = std::filesystem::absolute(path);
    directory_ = abs_path.parent_path();
    vfs_->SetTargetExeDir(directory_.wstring());
    // ARMNT DLL search order: target exe dir -> WCECL_DLL_PATHS -> <WCECL_ROOT>\Windows
    loader_.AddSearchPath(directory_);
    {
        wchar_t env[4096]{};
        DWORD len = GetEnvironmentVariableW(L"WCECL_DLL_PATHS", env, DWORD(std::size(env)));
        if (len > 0 && len < std::size(env)) {
            std::wstring list(env, len);
            size_t pos = 0;
            while (pos < list.size()) {
                size_t semi = list.find(L';', pos);
                std::wstring tok = list.substr(pos, semi == std::wstring::npos ? std::wstring::npos : semi - pos);
                while (!tok.empty() && (tok.front() == L' ' || tok.front() == L'\t' || tok.front() == L'"')) tok.erase(tok.begin());
                while (!tok.empty() && (tok.back() == L' ' || tok.back() == L'\t' || tok.back() == L'"')) tok.pop_back();
                if (!tok.empty()) loader_.AddSearchPath(tok);
                if (semi == std::wstring::npos) break;
                pos = semi + 1;
            }
        }
        auto win_dir = vfs_->WindowsDir();
        if (!win_dir.empty()) loader_.AddSearchPath(win_dir);
    }
    RefreshConfig(abs_path.wstring());
    ApplyProcessDpiAwareness(HighDpiEnabled(), verbose_);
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

uint32_t MinimalHle::ModuleBase(uint32_t h) {
    return !h || h == kCurrentProcessHandle ? loader_.FindModule(L"") : h;
}

void MinimalHle::RegisterApis() {
    auto reg = [this](uint16_t ordinal, const char* name, GuestLoader::Handler fn) {
        return loader_.RegisterFunction(ordinal, name, std::move(fn));
    };
    reg(524, "VirtualAlloc", BindApi([this](GuestCpu& c, uint32_t addr, uint32_t size,
                                           uint32_t type, uint32_t flags) {
        auto va = mem_.AllocateVirtual(addr, size, Protection(flags),
                                       (type & MEM_RESERVE) != 0, (type & MEM_COMMIT) != 0);
        if (!va) c.SetLastError(ERROR_INVALID_PARAMETER);
        return va;
    }));
    auto native = [](uint8_t p) -> uint32_t {
        if (p & kExec) return p & kWrite ? PAGE_EXECUTE_READWRITE : PAGE_EXECUTE_READ;
        return p & kWrite ? PAGE_READWRITE : p & kRead ? PAGE_READONLY : PAGE_NOACCESS;
    };
    reg(526, "VirtualProtect", BindApi([this, native](GuestCpu& c, uint32_t addr, uint32_t size,
                                                    uint32_t flags, uint32_t out) {
        auto region = mem_.Query(addr);
        auto old = native(region.prot);
        if (region.committed && size && (Protection(flags) || flags == PAGE_NOACCESS) && mem_.WriteBytes(out, &old, 4)
            && mem_.Protect(addr, size, Protection(flags))) return true;
        c.SetLastError(ERROR_INVALID_PARAMETER);
        return false;
    }));
    reg(527, "VirtualQuery", BindApi([this, native](uint32_t addr, uint32_t out, uint32_t size) {
        auto r = mem_.Query(addr);
        uint32_t info[]{r.base, r.allocation, r.allocation ? native(r.original) : 0, r.size,
                        uint32_t(r.committed ? MEM_COMMIT : r.allocation ? MEM_RESERVE : MEM_FREE),
                        r.committed ? native(r.prot) : 0, r.allocation ? MEM_PRIVATE : 0u};
        return size >= sizeof(info) && mem_.WriteBytes(out, info, sizeof(info)) ? 28u : 0u;
    }));
    reg(525, "VirtualFree", BindApi([this](GuestCpu& c, uint32_t addr, uint32_t size, uint32_t type) {
        bool ok = type == MEM_DECOMMIT ? mem_.Decommit(addr, size)
                                      : type == MEM_RELEASE && !size && mem_.Free(addr);
        if (!ok) c.SetLastError(ERROR_INVALID_PARAMETER);
        return ok;
    }));
    reg(1177, "GetModuleHandleW", [this](GuestCpu& c) {
        // CE6 returns the process pseudo-handle for NULL and searches only DLLs by name.
        auto& arg = c.Regs()[0];
        if (!arg) {
            arg = kCurrentProcessHandle;
            return;
        }
        auto name = ReadWide(mem_, arg);
        arg = name.empty() ? 0 : loader_.FindModule(name);
        if (arg == loader_.FindModule(L"")) arg = 0;
        if (!arg) c.SetLastError(ERROR_FILE_NOT_FOUND);
    });
    reg(528, "LoadLibraryW", [this](GuestCpu& c) {
        uint32_t base{};
        std::wstring raw = ReadWide(mem_, c.Regs()[0]);
        std::wstring target = raw;
        bool ok = !raw.empty();
        if (ok && raw.find_first_of(L"\\/") != std::wstring::npos) {
            auto r = vfs_->Resolve(raw, VfsIntent::Read);
            if (r.win32Error != ERROR_SUCCESS || r.isSynthetic || r.hostPath.empty()) {
                ok = false;
            } else {
                target = r.hostPath;
                if (!r.existsInUpper && !r.existsInLower) {
                    size_t slash = raw.find_last_of(L"\\/");
                    std::wstring_view leaf =
                        (slash == std::wstring::npos) ? std::wstring_view(raw) : std::wstring_view(raw).substr(slash + 1);
                    if (!leaf.empty() && leaf.find(L'.') == std::wstring_view::npos) {
                        auto r2 = vfs_->Resolve(raw + L".dll", VfsIntent::Read);
                        if (r2.win32Error == ERROR_SUCCESS && !r2.isSynthetic && !r2.hostPath.empty() &&
                            (r2.existsInUpper || r2.existsInLower)) {
                            target = r2.hostPath;
                        }
                    }
                }
            }
        }
        if (ok) loader_.LoadDll(target, c, true, base);
        c.SetLastError(base ? 0 : ERROR_MOD_NOT_FOUND);
        c.Regs()[0] = base;
    });
    reg(529, "FreeLibrary", [this](GuestCpu& c) {
        c.Regs()[0] = loader_.FreeLibrary(c.Regs()[0], c);
    });
    reg(530, "GetProcAddressW", [this](GuestCpu& c) {
        c.Regs()[0] = loader_.GetProcAddress(ModuleBase(c.Regs()[0]), c.Regs()[1], &c);
        if (!c.Regs()[0]) c.SetLastError(ERROR_INVALID_PARAMETER);
    });
    reg(1230, "GetProcAddressA", BindApi([this](GuestCpu& c, uint32_t base, uint32_t arg) {
        auto result = loader_.GetProcAddressA(ModuleBase(base), arg, &c);
        if (!result) c.SetLastError(ERROR_INVALID_PARAMETER);
        return result;
    }));
    reg(537, "GetModuleFileNameW", BindApi([this](GuestCpu& c, uint32_t base, uint32_t dst, uint32_t cap) {
        auto host_path = loader_.GetModuleFileName(ModuleBase(base));
        if (host_path.empty()) {
            c.SetLastError(ERROR_INVALID_PARAMETER);
            return 0u;
        }
        auto path = vfs_->HostToVfs(host_path, false);
        if (path.empty()) path = host_path;
        // Both CE6 baselines report 0 and error 87 for a short buffer.
        if (path.size() >= cap) {
            c.SetLastError(ERROR_INVALID_PARAMETER);
            return 0u;
        }
        if (!mem_.WriteBytes(dst, path.c_str(), (path.size() + 1) * sizeof(wchar_t))) {
            c.SetLastError(ERROR_NOACCESS);
            return 0u;
        }
        return uint32_t(path.size());
    }));
    reg(1231, "GetCommandLineW", [this](GuestCpu& c) { c.Regs()[0] = command_line_; });
    auto terminate = [this](GuestCpu& c, uint32_t code) {
        {
            std::lock_guard lock(mutex_);
            if (!exit_code_) exit_code_ = code;
        }
        Stop();
        c.ExitThread();
    };
    reg(544, "TerminateProcess", [terminate](GuestCpu& c) {
        auto h = c.Regs()[0];
        if (!h || h == UINT32_MAX || h == kCurrentProcessHandle) terminate(c, c.Regs()[1]);
        else {
            c.SetLastError(ERROR_INVALID_HANDLE);
            c.Regs()[0] = 0;
        }
    });
    reg(0, "ExitProcess", [terminate](GuestCpu& c) { terminate(c, c.Regs()[0]); });
    reg(492, "CreateThread", [this](GuestCpu& c) {
        auto& r = c.Regs();
        AbiSlotReader args(c, 4);
        auto flags = args.Next();
        auto tid = args.Next();
        const uint32_t zero{};
        if (!args.ok() || (tid && !mem_.WriteBytes(tid, &zero, 4))) {
            c.SetLastError(ERROR_NOACCESS);
            r[0] = 0;
            return;
        }
        r[0] = CreateGuestThread(r[2], r[3], r[1], flags);
        // Keep the live thread handle if the guest unmapped tid during creation.
        if (tid && !mem_.WriteBytes(tid, &r[0], 4)) c.SetLastError(ERROR_NOACCESS);
    });
    reg(6, "ExitThread", [](GuestCpu& c) { c.ExitThread(); });
    reg(553, "CloseHandle", [this](GuestCpu& c) {
        std::lock_guard lock(mutex_);
        auto it = handles_.find(c.Regs()[0]);
        if (it == handles_.end() || it->second->kind == Handle::Find || it->second->kind == Handle::Key) {
            c.SetLastError(ERROR_INVALID_HANDLE);
            c.Regs()[0] = 0;
        } else {
            handles_.erase(it);
            c.Regs()[0] = 1;
        }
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
            func = func == 1 && slot >= 4 && slot < slots_.size() && slots_[slot];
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
            auto addr = c.TlsBase() + slot * 4;
            uint32_t result = 1;
            if (!(set ? mem_.WriteBytes(addr, &c.Regs()[1], 4) : mem_.ReadBytes(addr, &result, 4))) {
                c.SetLastError(ERROR_NOACCESS);
                result = 0;
            } else if (!set) c.SetLastError(0);
            slot = result;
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
}

uint32_t MinimalHle::CreateSync(GuestCpu& c, bool event, bool manual, bool initial, uint32_t name,
                                int count, int maximum) {
    auto key = name ? ReadWide(mem_, name) : std::wstring{};
    auto kind = maximum ? Handle::Semaphore : event ? Handle::Event : Handle::Mutex;
    std::lock_guard lock(mutex_);
    Ref h;
    if (!key.empty()) h = named_[key].lock();
    if (h) {
        if (h->kind != kind) {
            c.SetLastError(ERROR_INVALID_HANDLE);
            return 0;
        }
        c.SetLastError(ERROR_ALREADY_EXISTS);
    } else {
        HANDLE value = maximum ? CreateSemaphoreW(nullptr, count, maximum, nullptr)
                     : event ? CreateEventW(nullptr, manual, initial, nullptr)
                             : CreateMutexW(nullptr, initial, nullptr);
        if (!value) {
            c.SetLastError(GetLastError());
            return 0;
        }
        h = std::make_shared<Handle>(value, kind);
        if (!key.empty()) named_[key] = h;
        c.SetLastError(0);
    }
    auto id = next_handle_++;
    handles_[id] = h;
    return id;
}

uint32_t MinimalHle::Wait(GuestCpu& c, std::span<const uint32_t> ids, uint32_t timeout,
                          bool wait_all) {
    std::array<Ref, MAXIMUM_WAIT_OBJECTS> refs;
    HANDLE objects[MAXIMUM_WAIT_OBJECTS]{};
    DWORD count = DWORD(ids.size());
    for (DWORD i = 0; i < count; ++i) {
        refs[i] = Lookup(ids[i]);
        if (!refs[i] || refs[i]->kind >= Handle::Find) {
            c.SetLastError(ERROR_INVALID_HANDLE);
            return WAIT_FAILED;
        }
        objects[i] = refs[i]->value;
    }
    if (wait_all) {
        const auto start = GetTickCount64();
        DWORD left = timeout;
        for (;;) {
            if (WaitForSingleObject(stop_->value, 0) == WAIT_OBJECT_0) return WAIT_FAILED;
            const DWORD slice = timeout == INFINITE ? 25u : std::min<DWORD>(left, 25u);
            const DWORD status = WaitForMultipleObjects(count, objects, TRUE, slice);
            if (status != WAIT_TIMEOUT) {
                if (status == WAIT_FAILED) c.SetLastError(GetLastError());
                return status;
            }
            if (timeout == 0) return WAIT_TIMEOUT;
            if (timeout != INFINITE) {
                const auto elapsed = GetTickCount64() - start;
                if (elapsed >= timeout) return WAIT_TIMEOUT;
                left = timeout - DWORD(elapsed);
            }
        }
    }
    // A stop handle cannot participate in a full 64-handle set.
    const bool append = count < MAXIMUM_WAIT_OBJECTS;
    if (append) objects[count] = stop_->value;
    auto start = GetTickCount64();
    DWORD left = timeout;
    for (;;) {
        if (WaitForSingleObject(stop_->value, 0) == WAIT_OBJECT_0) return WAIT_FAILED;
        DWORD slice = append ? left : std::min<DWORD>(left, 10);
        DWORD status = WaitForMultipleObjects(count + DWORD(append), objects, FALSE, slice);
        if (status == WAIT_FAILED) c.SetLastError(GetLastError());
        if (append && status == WAIT_OBJECT_0 + count) return WAIT_FAILED;
        if (status != WAIT_TIMEOUT || append) return status;
        if (timeout != INFINITE) {
            auto elapsed = GetTickCount64() - start;
            if (elapsed >= timeout) return WAIT_TIMEOUT;
            left = timeout - DWORD(elapsed);
        }
    }
}

void MinimalHle::RegisterSync() {
    auto reg = [this](uint16_t ordinal, const char* name, auto fn) {
        loader_.RegisterFunction(ordinal, name, BindApi(fn));
    };
    reg(2, "InitializeCriticalSection", [this](GuestCpu& c, uint32_t addr) {
        const uint32_t marker[5]{0x4353};
        std::lock_guard lock(mutex_);
        if (!mem_.WriteBytes(addr, marker, sizeof(marker))) c.SetLastError(ERROR_NOACCESS);
        else sections_.try_emplace(addr, std::make_shared<HostCS>());
    });
    reg(3, "DeleteCriticalSection", [this](GuestCpu& c, uint32_t addr) {
        const uint32_t empty[5]{};
        std::lock_guard lock(mutex_);
        sections_.erase(addr);
        if (!mem_.WriteBytes(addr, empty, sizeof(empty))) c.SetLastError(ERROR_NOACCESS);
    });
    for (bool enter : {true, false}) {
        reg(enter ? 4 : 5, enter ? "EnterCriticalSection" : "LeaveCriticalSection",
            [this, enter](GuestCpu& c, uint32_t addr) {
                std::shared_ptr<HostCS> cs;
                {
                    std::lock_guard lock(mutex_);
                    auto it = sections_.find(addr);
                    if (it != sections_.end()) cs = it->second;
                }
                if (!cs) c.SetLastError(ERROR_INVALID_PARAMETER);
                else if (enter) ::EnterCriticalSection(&cs->native);
                else ::LeaveCriticalSection(&cs->native);
            });
    }
    reg(495, "CreateEventW", [this](GuestCpu& c, uint32_t, uint32_t manual, uint32_t initial, uint32_t name) {
        return CreateSync(c, true, manual != 0, initial != 0, name);
    });
    reg(1233, "TryEnterCriticalSection", [this](GuestCpu& c, uint32_t addr) {
        std::shared_ptr<HostCS> cs;
        {
            std::lock_guard lock(mutex_);
            auto it = sections_.find(addr);
            if (it != sections_.end()) cs = it->second;
        }
        if (!cs) c.SetLastError(ERROR_INVALID_PARAMETER);
        return cs && ::TryEnterCriticalSection(&cs->native);
    });
    reg(1238, "CreateSemaphoreW", [this](GuestCpu& c, uint32_t, int count, int max, uint32_t name) {
        if (max > 0) return CreateSync(c, false, false, false, name, count, max);
        c.SetLastError(ERROR_INVALID_PARAMETER);
        return 0u;
    });
    reg(1239, "ReleaseSemaphore", [this](GuestCpu& c, uint32_t id, int count, uint32_t out) {
        auto h = Lookup(id);
        LONG old{};
        if (!h || h->kind != Handle::Semaphore) c.SetLastError(ERROR_INVALID_HANDLE);
        else if (!::ReleaseSemaphore(h->value, count, &old)) c.SetLastError(ERROR_INVALID_PARAMETER);
        else return !out || mem_.WriteBytes(out, &old, 4);
        return false;
    });
    reg(555, "CreateMutexW", [this](GuestCpu& c, uint32_t, uint32_t initial, uint32_t name) {
        return CreateSync(c, false, false, initial != 0, name);
    });
    reg(494, "EventModify", [this](GuestCpu& c, uint32_t id, uint32_t func) {
        auto h = Lookup(id);
        if (!h || h->kind != Handle::Event) {
            c.SetLastError(ERROR_INVALID_HANDLE);
            return FALSE;
        }
        switch (func) {
        case 1: return PulseEvent(h->value);
        case 2: return ResetEvent(h->value);
        case 3: return SetEvent(h->value);
        default: c.SetLastError(ERROR_INVALID_PARAMETER); return FALSE;
        }
    });
    reg(556, "ReleaseMutex", [this](GuestCpu& c, uint32_t id) {
        auto h = Lookup(id);
        if (!h || h->kind != Handle::Mutex) c.SetLastError(ERROR_INVALID_HANDLE);
        else if (ReleaseMutex(h->value)) return true;
        else c.SetLastError(GetLastError());
        return false;
    });
    reg(497, "WaitForSingleObject", [this](GuestCpu& c, uint32_t id, uint32_t timeout) {
        return Wait(c, {&id, 1}, timeout);
    });
    reg(498, "WaitForMultipleObjects", [this](GuestCpu& c, uint32_t count, uint32_t addr,
                                              uint32_t all, uint32_t timeout) -> uint32_t {
        uint32_t ids[MAXIMUM_WAIT_OBJECTS];
        if (!count || count > MAXIMUM_WAIT_OBJECTS) c.SetLastError(ERROR_INVALID_PARAMETER);
        else if (!mem_.ReadBytes(addr, ids, count * 4)) c.SetLastError(ERROR_NOACCESS);
        else return Wait(c, {ids, count}, timeout, all != 0);
        return WAIT_FAILED;
    });
    reg(518, "GetExitCodeThread", [this](GuestCpu& c, uint32_t id, uint32_t dst) {
        auto h = Lookup(id);
        if (!h || h->kind != Handle::Thread) {
            c.SetLastError(ERROR_INVALID_HANDLE);
            return false;
        }
        // The worker publishes code before signaling its completion event.
        uint32_t code = WaitForSingleObject(h->value, 0) == WAIT_OBJECT_0 ? h->code : STILL_ACTIVE;
        if (mem_.WriteBytes(dst, &code, 4)) return true;
        c.SetLastError(ERROR_NOACCESS);
        return false;
    });
    using Op = GuestMemory::AtomicOp;
    auto atomic = [this](Op op) {
        return [this, op](GuestCpu& c, uint32_t addr, uint32_t value, uint32_t compare) {
            uint32_t result{};
            if (!mem_.Atomic32(addr, op, value, compare, result)) c.SetLastError(ERROR_NOACCESS);
            return result;
        };
    };
    reg(10, "InterlockedIncrement", atomic(Op::Increment));
    reg(11, "InterlockedDecrement", atomic(Op::Decrement));
    reg(12, "InterlockedExchange", atomic(Op::Exchange));
    reg(1492, "InterlockedCompareExchange", atomic(Op::CompareExchange));
}

void MinimalHle::RegisterCrt() {
    auto reg = [this](uint16_t ordinal, const char* name, GuestLoader::Handler fn) {
        loader_.RegisterFunction(ordinal, name, std::move(fn));
    };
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
