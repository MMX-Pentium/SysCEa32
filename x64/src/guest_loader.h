#pragma once

#include "guest_cpu.h"
#include "wce_seh_pdata.h"

#include <array>
#include <atomic>
#include <filesystem>
#include <memory>
#include <span>

#ifdef GetModuleFileName
#undef GetModuleFileName
#endif

namespace wcecl {

namespace generated { struct VirtualExportDesc; }

enum class UnimplPolicy { Zero, InvalidHandle, ErrorCode, HResult, StrictHalt };

std::wstring ReadWide(GuestMemory& mem, uint32_t va);

class GuestLoader {
public:
    using Handler = std::function<void(GuestCpu&)>;
    static constexpr uint32_t kCore = 0x7E000000;

    explicit GuestLoader(GuestMemory& mem);
    ~GuestLoader();
    void EnableTrace() { trace_ = true; }
    void RecordUnimpl(const std::string& symbol);
    using Summary = std::vector<std::pair<std::string, uint64_t>>;
    Summary UnimplSummary();
    struct RuntimeFunctionMatch {
        wce_seh::DecodedRuntimeFunction fn;
        uint32_t module_base{}, preferred_base{}, module_size{}, reloc_delta{};
        uint32_t handler_va{}, handler_data_va{};
    };
    std::optional<RuntimeFunctionMatch> LookupRuntimeFunction(uint32_t pc);
    bool RegisterSyntheticPdata(uint32_t base, uint32_t size, uint32_t pdata_va, uint32_t pdata_size);
    void SetFaultHandler(GuestCpu::FaultHandler h) { fault_handler_ = std::move(h); }
    void Bind(GuestCpu& cpu);
    uint32_t RegisterFunction(uint16_t ordinal, std::string name, Handler handler,
                              UnimplPolicy policy = UnimplPolicy::Zero);
    uint32_t RegisterFunction(uint32_t base, uint16_t ordinal, std::string name, Handler handler,
                              UnimplPolicy policy = UnimplPolicy::Zero);
    uint32_t RegisterData(uint32_t base, uint16_t ordinal, std::string name, std::span<const std::byte> bytes);
    uint32_t RegisterData(uint16_t ordinal, std::string name, std::span<const std::byte> bytes);
    void RegisterAlias(uint16_t ordinal, std::string name, uint32_t va);

    void AddSearchPath(std::filesystem::path path);
    bool LoadExecutable(const std::wstring& path, GuestCpu& cpu, std::string& error);
    bool LoadDll(const std::wstring& name, GuestCpu& cpu, bool call_main, uint32_t& base);
    bool FreeLibrary(uint32_t base, GuestCpu& cpu);
    uint32_t FindModule(const std::wstring& name);
    uint32_t GetProcAddress(uint32_t base, uint32_t name_or_ord_va, GuestCpu* cpu = nullptr);
    uint32_t GetProcAddressA(uint32_t base, uint32_t arg, GuestCpu* cpu = nullptr);
    struct ModuleSnapshot {
        uint32_t base{}, size{};
        unsigned ref_count{};
        bool is_virtual{};
        std::wstring name;
        std::wstring path;
    };
    std::vector<ModuleSnapshot> LoadedModules();
    std::wstring GetModuleFileName(uint32_t base);
    uint32_t Entry();

private:
    struct Module {
        uint32_t base{}, size{}, entry_va{};
        uint32_t preferred_base{}, pdata_rva{}, pdata_size{};
        std::filesystem::path path;
        std::wstring name;
        unsigned ref_count = 1;
        bool is_dll{}, is_virtual{}, attached{}, initialized{};
        GuestCpu* loading_cpu{};
        std::map<std::string, uint32_t> exports;
        std::wstring alias;
        std::map<std::string, std::string> forwarders;
        std::map<std::string, const generated::VirtualExportDesc*> metadata;
        std::map<std::string, uint32_t> targets;
        void Publish(uint16_t ordinal, const std::string& name, uint32_t va);
        std::vector<uint32_t> dependencies;
    };

    uint32_t Resolve(uint32_t base, const std::string& symbol, GuestCpu* cpu,
                     unsigned depth = 0, bool call_main = true);
    bool EnsureInitialized(uint32_t base, GuestCpu& cpu, std::string& error);
    bool Load(std::filesystem::path path, GuestCpu& cpu, bool dll, bool call_main,
              uint32_t& base, std::string& error);
    GuestCpu::FaultHandler fault_handler_;
    bool trace_{};
    bool trace_calls_{};
    std::vector<std::string> trace_filters_;
    std::mutex trace_mutex_;
    std::map<std::string, uint64_t> counts_;
    GuestMemory& mem_;
    std::recursive_mutex mutex_;
    std::map<uint32_t, Module> modules_;
    std::vector<std::filesystem::path> paths_;
    static constexpr size_t kHandlerChunkShift = 10;
    static constexpr size_t kHandlerChunkSize = size_t(1) << kHandlerChunkShift;
    static constexpr size_t kMaxHandlerChunks = 64;
    struct HandlerChunk {
        std::array<Handler, kHandlerChunkSize> handlers;
        std::array<std::string, kHandlerChunkSize> names;
    };
    std::array<std::atomic<HandlerChunk*>, kMaxHandlerChunks> handler_chunks_{};
    std::vector<std::unique_ptr<HandlerChunk>> owned_handler_chunks_;
    std::atomic<size_t> handler_count_{0};
    uint32_t exe_{};
};

}  // namespace wcecl
