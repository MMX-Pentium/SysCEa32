#pragma once

#include "guest_loader.h"
#include "guest_heap.h"
#include "wce_ini_config.h"
#include <minwindef.h>
#include <atomic>
#include <bitset>
#include <thread>

namespace wcecl {

struct GuiState;
struct CrtFileTable;
class WceVfsX64;
struct SocketTable {
    std::mutex mutex;
    uint32_t next = 0x77000001u;
    std::map<uint32_t, uintptr_t> sockets;
};
class MinimalHle {
public:
    explicit MinimalHle(bool verbose = false);
    ~MinimalHle();
    GuestMemory& Memory() { return mem_; }
    GuestHeap& Heap() { return heap_; }
    GuestLoader& Loader() { return loader_; }
    WceVfsX64& Vfs();
    CrtFileTable& CrtFiles();
    uint32_t CrtStreamToOsHandle(uint32_t stream_id);
    void ReleaseHandle(uint32_t handle_id);
    const wce_cfg::ResolvedConfig& Config() const { return config_; }
    std::wstring DebugLog();
    uint32_t CreateGuestThread(uint32_t entry, uint32_t param, uint32_t stack_size,
                               uint32_t creation_flags = 0, uint32_t* out_tid = nullptr);
    HANDLE StopEvent() const;
    void SetWindowMode(std::optional<bool> force_windowed,
                       std::optional<std::pair<int, int>> screen_size);
    void SetHighDpi(std::optional<bool> high_dpi);
    bool HighDpiEnabled() const;
    bool RunExecutable(const std::wstring& path, const std::wstring& cmdline, uint32_t& exit_code);

private:
    static constexpr uint32_t kCurrentProcessHandle = 0x42;
    uint32_t ModuleBase(uint32_t h);
    struct HostCS;
    struct Handle;
    struct ThreadGate;
    uint32_t CreateSync(GuestCpu& cpu, bool event, bool manual, bool initial, uint32_t name, int count = 0, int maximum = 0);
    uint32_t Wait(GuestCpu& cpu, std::span<const uint32_t> ids, uint32_t timeout, bool wait_all = false);
    void RegisterSync();
    using Ref = std::shared_ptr<Handle>;
    bool AdjustGuestThreadSuspend(const Ref& handle, bool suspend, uint32_t& previous);
    uint32_t Insert(Ref handle);
    Ref Lookup(uint32_t id);
    void RegisterApis();
    void RegisterArmRt();
    void RegisterCrt();
    void RegisterSystem();
    void RegisterWindow();
    void RegisterGdi();
    void RegisterShellControls();
    void RegisterCommCtrlExt();
    void RegisterMediaGx();
    void RegisterNetSysExt();
    void RegisterShlwapi();
    void RegisterShcoreCell();
    void RegisterIpHlpUrl();
    void RegisterWinInet();
    void RegisterCeShellNetExt();
    void RegisterOleCom();
    void RegisterAygShellExt();
    void RegisterCoreDllExt();
    void RegisterCoreDllKern();
    void RegisterCoreDllShellDpa();
    void RegisterCoreDllUiGdi();
    void RegisterCoreDllStrSafeCrt();
    void RegisterCoreDllCryptoMedia();
    void RegisterCoreDllCommNlsNet();
    std::unique_ptr<GuiState> gui_;
    std::unique_ptr<WceVfsX64> vfs_;
    std::unique_ptr<CrtFileTable> crt_files_;
    void RegisterFiles();
    void RegisterRegistry();
    void RegisterStrings();
    std::wstring Path(uint32_t addr, bool for_write = false);
    struct MappingObj;
    struct MappedView {
        std::shared_ptr<MappingObj> obj;
        uint32_t offset{}, length{};
        bool writable{};
    };
    uint32_t FlushMappingView(GuestCpu& c, uint32_t p, uint32_t n);
    SocketTable sockets_;
    void Stop();
    void Join();
    StopReason RunThread(GuestCpu& cpu, uint32_t stack_size, uint32_t& code,
                         const std::function<StopReason()>& run);

    GuestMemory mem_;
    GuestHeap heap_{mem_};
    GuestLoader loader_{mem_};
    bool verbose_;
    wce_cfg::ResolvedConfig config_;
    std::optional<bool> cli_force_windowed_;
    std::optional<std::pair<int, int>> cli_screen_size_;
    std::optional<bool> cli_high_dpi_;
    std::atomic<uint32_t> battery_idle_timeout_{0};
    std::atomic<uint32_t> external_idle_timeout_{0};
    std::atomic<uint32_t> wakeup_idle_timeout_{0};
    void RefreshConfig(const std::wstring& target_exe_path);
    std::filesystem::path directory_;
    uint32_t command_line_{};
    std::mutex reg_mutex_;
    std::mutex map_mutex_;
    std::map<std::wstring, std::weak_ptr<MappingObj>> mappings_;
    std::map<uint32_t, std::vector<MappedView>> views_;
    std::map<std::pair<uint32_t, uint32_t>, uint32_t> resources_;
    std::mutex thread_gates_mutex_;
    std::map<const Handle*, std::shared_ptr<ThreadGate>> thread_gates_;
    std::mutex mutex_;
    std::wstring debug_;
    std::bitset<64> slots_;
    std::map<GuestCpu*, uint32_t> threads_;
    std::vector<std::thread> workers_;
    std::map<uint32_t, Ref> handles_;
    std::map<uint32_t, std::shared_ptr<HostCS>> sections_;
    std::map<std::wstring, std::weak_ptr<Handle>> named_;
    uint32_t next_handle_ = 0x100; // Keep CE pseudo-handles outside the table.
    Ref stop_;
    std::optional<uint32_t> exit_code_;
    bool faulted_{};
};

}  // namespace wcecl
