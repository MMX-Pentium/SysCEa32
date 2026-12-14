#pragma once

#include "guest_loader.h"
#include <bitset>
#include <thread>

namespace wcecl {

class MinimalHle {
public:
    explicit MinimalHle(bool verbose = false);
    ~MinimalHle();
    GuestMemory& Memory() { return mem_; }
    GuestLoader& Loader() { return loader_; }
    std::wstring DebugLog();
    uint32_t CreateGuestThread(uint32_t entry, uint32_t param, uint32_t stack_size);
    bool RunExecutable(const std::wstring& path, const std::wstring& cmdline, uint32_t& exit_code);

private:
    struct Handle;
    using Ref = std::shared_ptr<Handle>;
    uint32_t Insert(Ref handle);
    Ref Lookup(uint32_t id);
    void RegisterApis();
    void RegisterCrt();
    void Stop();
    void Join();
    StopReason RunThread(GuestCpu& cpu, uint32_t stack_size, uint32_t& code,
                         const std::function<StopReason()>& run);

    GuestMemory mem_;
    GuestLoader loader_{mem_};
    bool verbose_;
    std::filesystem::path directory_;
    uint32_t command_line_{};
    std::mutex mutex_;
    std::wstring debug_;
    std::bitset<64> slots_;
    std::map<GuestCpu*, uint32_t> threads_;
    std::vector<std::thread> workers_;
    std::map<uint32_t, Ref> handles_;
    uint32_t next_handle_ = 4;
    Ref stop_;
    std::optional<uint32_t> exit_code_;
    bool faulted_{};
};

}  // namespace wcecl
