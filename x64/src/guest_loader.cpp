#include "guest_loader.h"
#include "pe_image.h"
#include "x64_exports_table.h"
#undef GetModuleFileName

#include <algorithm>
#include <fstream>

namespace wcecl {
namespace fs = std::filesystem;
namespace {
constexpr auto rw = kRead | kWrite;

std::wstring Key(fs::path path) {
    path = path.filename();
    if (!path.has_extension()) path += L".dll";
    auto name = path.wstring();
    std::transform(name.begin(), name.end(), name.begin(), towlower);
    return name;
}

std::string Ord(uint32_t n) { return "#" + std::to_string(n); }

// All offsets here are RVAs in the flattened image, including table indices.
struct Image {
    std::vector<BYTE>& bytes;

    template<class T> T& At(size_t rva) {
        if (!ImageRangeValid(rva, sizeof(T), bytes.size()))
            throw std::runtime_error("invalid PE table RVA");
        return *reinterpret_cast<T*>(bytes.data() + rva);
    }

    std::string String(size_t rva) {
        auto start = &At<char>(rva);
        auto end = static_cast<const char*>(memchr(start, 0, bytes.size() - rva));
        if (!end || end == start) throw std::runtime_error("invalid PE string");
        return {start, size_t(end - start)};
    }

    void Exports(IMAGE_DATA_DIRECTORY dir, uint32_t base, std::map<std::string, uint32_t>& out,
                 std::map<std::string, std::string>& forwarders) {
        if (!dir.VirtualAddress) return;
        auto d = At<IMAGE_EXPORT_DIRECTORY>(dir.VirtualAddress);
        for (size_t i = 0; i < d.NumberOfFunctions; ++i) {
            auto rva = At<DWORD>(d.AddressOfFunctions + i * 4);
            if (!rva || rva >= bytes.size()) continue;
            if (rva >= dir.VirtualAddress && rva - dir.VirtualAddress < dir.Size) {
                auto target = String(rva);
                if (target.size() >= dir.Size - (rva - dir.VirtualAddress))
                    throw std::runtime_error("unterminated forwarder");
                forwarders[Ord(d.Base + uint32_t(i))] = target;
                continue;
            }
            out[Ord(d.Base + uint32_t(i))] = base + rva;
        }
        for (size_t i = 0; i < d.NumberOfNames; ++i) {
            auto index = At<WORD>(d.AddressOfNameOrdinals + i * 2);
            if (index >= d.NumberOfFunctions) throw std::runtime_error("invalid export index");
            auto key = Ord(d.Base + index);
            auto name = String(At<DWORD>(d.AddressOfNames + i * 4));
            if (auto it = out.find(key); it != out.end()) out[name] = it->second;
            if (auto it = forwarders.find(key); it != forwarders.end()) forwarders[name] = it->second;
        }
    }
};
}  // namespace

std::wstring ReadWide(GuestMemory& mem, uint32_t va) {
    std::wstring s;
    return mem.ReadStringW(va, s, 32768) ? s : std::wstring{};
}

void GuestLoader::RecordUnimpl(const std::string& symbol) {
    if (!trace_) return;
    std::lock_guard lock(trace_mutex_);
    ++counts_[symbol];
}

GuestLoader::Summary GuestLoader::UnimplSummary() {
    Summary sorted;
    {
        std::lock_guard lock(trace_mutex_);
        sorted.assign(counts_.begin(), counts_.end());
    }
    std::stable_sort(sorted.begin(), sorted.end(), [](const auto& a, const auto& b) {
        return a.second > b.second;
    });
    return sorted;
}

GuestLoader::~GuestLoader() {
    if (!trace_) return;
    auto summary = UnimplSummary();
    std::fprintf(stderr, "[wcecl_x64] unimplemented API summary (%zu unique):\n", summary.size());
    for (auto& [symbol, count] : summary)
        std::fprintf(stderr, "  %8llu  %s\n", count, symbol.c_str());
}

GuestLoader::GuestLoader(GuestMemory& mem) : mem_(mem) {
    wchar_t env[2]{};
    trace_ = GetEnvironmentVariableW(L"WCECL_TRACE_UNIMPL", env, 2) == 1 && env[0] == L'1';
    wchar_t cenv[512]{};
    DWORD clen = GetEnvironmentVariableW(L"WCECL_TRACE_CALLS", cenv, DWORD(std::size(cenv)));
    if (clen > 0 && clen < std::size(cenv)) {
        std::wstring ws(cenv, clen);
        if (ws == L"1") {
            trace_calls_ = true;
        } else if (ws != L"0") {
            std::string s;
            s.reserve(ws.size());
            for (wchar_t ch : ws) s.push_back(ch < 128 ? static_cast<char>(ch) : '?');
            size_t pos = 0;
            while (pos < s.size()) {
                size_t comma = s.find(',', pos);
                std::string tok = s.substr(pos, comma == std::string::npos ? std::string::npos : comma - pos);
                if (!tok.empty()) trace_filters_.push_back(std::move(tok));
                if (comma == std::string::npos) break;
                pos = comma + 1;
            }
            trace_calls_ = !trace_filters_.empty();
        }
    }
    static_assert(generated::kVirtualDlls[0].base_va == kCore);
    for (const auto& dll : generated::kVirtualDlls) {
        auto& mod = modules_[dll.base_va];
        mod.base = dll.base_va;
        mod.name = Key(dll.name);
        if (dll.alias) mod.alias = Key(dll.alias);
        mod.is_dll = mod.is_virtual = true;
        mod.initialized = true;
        for (uint32_t i = 0; i < dll.export_count; ++i) {
            const auto& e = generated::kVirtualExports[dll.export_offset + i];
            mod.metadata[e.name] = &e;
            if (e.ordinal) mod.metadata[Ord(e.ordinal)] = &e;
        }
    }
}

void GuestLoader::Module::Publish(uint16_t ordinal, const std::string& symbol, uint32_t va) {
    auto bind = [&](const std::string& key) {
        auto it = metadata.find(key);
        if (it == metadata.end()) exports[key] = va;
        else targets[it->second->target] = va;
    };
    if (ordinal) bind(Ord(ordinal));
    if (!symbol.empty()) bind(symbol);
}

bool GuestLoader::RegisterSyntheticPdata(uint32_t base, uint32_t size, uint32_t pdata_va,
                                         uint32_t pdata_size) {
    if (!size || base > UINT32_MAX - (size - 1) || pdata_va - base >= size ||
        pdata_size > size - (pdata_va - base) || !pdata_size ||
        pdata_size % sizeof(wce_seh::PdataEntryRaw)) return false;
    std::lock_guard lock(mutex_);
    auto [it, inserted] = modules_.try_emplace(base);
    if (!inserted) return false;
    auto& mod = it->second;
    mod.base = mod.preferred_base = base;
    mod.size = size;
    mod.pdata_rva = pdata_va - base;
    mod.pdata_size = pdata_size;
    return true;
}

std::optional<GuestLoader::RuntimeFunctionMatch> GuestLoader::LookupRuntimeFunction(uint32_t pc) {
    std::lock_guard lock(mutex_);
    auto it = modules_.upper_bound(pc & ~1u);
    if (it == modules_.begin()) return {};
    const auto& mod = (--it)->second;
    const auto count = mod.pdata_size / sizeof(wce_seh::PdataEntryRaw);
    if ((pc & ~1u) - mod.base >= mod.size || !count || mod.pdata_rva >= mod.size ||
        mod.pdata_size > mod.size - mod.pdata_rva) return {};
    std::vector<wce_seh::PdataEntryRaw> entries(count);
    if (!mem_.ReadBytes(mod.base + mod.pdata_rva, entries.data(), count * sizeof(entries[0]))) return {};
    const uint32_t delta = entries[0].begin_va - mod.base < mod.size ? 0 : mod.base - mod.preferred_base;
    auto fn = wce_seh::FindRuntimeFunction(entries.data(), count, pc, delta);
    if (!fn || fn->begin_va - mod.base >= mod.size) return {};
    RuntimeFunctionMatch match{*fn, mod.base, mod.preferred_base, mod.size, delta};
    if (fn->has_exception_handler && fn->begin_va - mod.base >= 8) {
        auto slot = [&](uint32_t addr) {
            uint32_t va{};
            if (!mem_.ReadBytes(addr, &va, sizeof(va))) return 0u;
            if (delta && va && va - mod.preferred_base < mod.size) va += delta;
            return va;
        };
        match.handler_va = slot(fn->HandlerSlotVa());
        match.handler_data_va = slot(fn->HandlerDataSlotVa());
    }
    return match;
}

void GuestLoader::Bind(GuestCpu& cpu) {
    if (fault_handler_) cpu.SetFaultHandler(fault_handler_);
    cpu.SetSvcHandler([this](GuestCpu& c, uint32_t id) {
        const size_t count = handler_count_.load(std::memory_order_acquire);
        if (id >= count) {
            c.StopWith(StopReason::UndefinedInstruction, c.Regs()[15]);
            return;
        }
        HandlerChunk* chunk =
            handler_chunks_[id >> kHandlerChunkShift].load(std::memory_order_acquire);
        if (!chunk) {
            c.StopWith(StopReason::UndefinedInstruction, c.Regs()[15]);
            return;
        }
        const size_t slot = id & (kHandlerChunkSize - 1);
        const Handler& h = chunk->handlers[slot];
        if (trace_calls_) {
            const std::string& cand = chunk->names[slot];
            bool log_call = !cand.empty();
            if (log_call && !trace_filters_.empty()) {
                log_call = false;
                for (const auto& f : trace_filters_) {
                    if (cand.find(f) != std::string::npos) {
                        log_call = true;
                        break;
                    }
                }
            }
            if (log_call && h) {
                const uint32_t r0 = c.Regs()[0], r1 = c.Regs()[1], r2 = c.Regs()[2], r3 = c.Regs()[3];
                h(c);
                std::fprintf(stderr, "[call] %s(%08X,%08X,%08X,%08X) -> %08X (err=%u)\n",
                             cand.c_str(), r0, r1, r2, r3, c.Regs()[0], c.LastError());
                return;
            }
        }
        if (h) h(c);
        else c.StopWith(StopReason::UndefinedInstruction, c.Regs()[15]);
    });
}

void GuestLoader::RegisterAlias(uint16_t ordinal, std::string name, uint32_t va) {
    std::lock_guard lock(mutex_);
    modules_.at(kCore).Publish(ordinal, name, va);
}

uint32_t GuestLoader::RegisterFunction(uint16_t ordinal, std::string name, Handler handler,
                                       UnimplPolicy policy) {
    return RegisterFunction(kCore, ordinal, std::move(name), std::move(handler), policy);
}

uint32_t GuestLoader::RegisterFunction(uint32_t base, uint16_t ordinal, std::string name,
                                       Handler handler, UnimplPolicy policy) {
    std::lock_guard lock(mutex_);
    auto it = modules_.find(base);
    if (it == modules_.end() || !it->second.is_virtual) return 0;
    if (!handler) {
        handler = [this, policy, dll = fs::path(it->second.name).string(),
                   label = name.empty() ? Ord(ordinal) : name](GuestCpu& c) {
            if (trace_) RecordUnimpl(dll + "!" + label);
            else std::fprintf(stderr, "[wcecl_x64] UNIMPL %s!%s\n", dll.c_str(), label.c_str());
            c.SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
            auto& result = c.Regs()[0];
            switch (policy) {
            case UnimplPolicy::Zero: result = 0; break;
            case UnimplPolicy::InvalidHandle: result = UINT32_MAX; break;
            case UnimplPolicy::ErrorCode: result = ERROR_CALL_NOT_IMPLEMENTED; break;
            case UnimplPolicy::HResult: result = 0x80004001; break;
            case UnimplPolicy::StrictHalt:
                c.StopWith(StopReason::UndefinedInstruction, c.Regs()[15]);
                break;
            }
        };
    }
    const size_t count = handler_count_.load(std::memory_order_relaxed);
    if (count >= kMaxHandlerChunks * kHandlerChunkSize) return 0;
    const auto id = uint32_t(count);
    const auto va = 0xFE000000u + id * 8;
    const uint32_t code[]{0xEF000000u | id, 0xE12FFF1E};
    if (va > 0xFEFFFBF8 || (!(va % 4096) && !mem_.AllocateAt(va, 4096, rw | kExec)) ||
        !mem_.WriteBytes(va, code, sizeof(code))) return 0;
    const std::string handler_name =
        fs::path(it->second.name).string() + "!" + (name.empty() ? Ord(ordinal) : name);
    const size_t chunk_index = id >> kHandlerChunkShift;
    const size_t slot = id & (kHandlerChunkSize - 1);
    if (slot == 0) {
        auto owned = std::make_unique<HandlerChunk>();
        HandlerChunk* chunk = owned.get();
        owned_handler_chunks_.push_back(std::move(owned));
        handler_chunks_[chunk_index].store(chunk, std::memory_order_release);
    }
    HandlerChunk* chunk = handler_chunks_[chunk_index].load(std::memory_order_relaxed);
    chunk->handlers[slot] = std::move(handler);
    chunk->names[slot] = handler_name;
    handler_count_.store(count + 1, std::memory_order_release);
    it->second.Publish(ordinal, name, va);
    return va;
}

uint32_t GuestLoader::RegisterData(uint16_t ordinal, std::string name,
                                  std::span<const std::byte> bytes) {
    return RegisterData(kCore, ordinal, std::move(name), bytes);
}

uint32_t GuestLoader::RegisterData(uint32_t base, uint16_t ordinal, std::string name,
                                   std::span<const std::byte> bytes) {
    std::lock_guard lock(mutex_);
    auto it = modules_.find(base);
    if (it == modules_.end() || !it->second.is_virtual) return 0;
    auto va = mem_.Allocate(bytes.size(), rw, 0x6F000000, 0x6FFFFFFF);
    if (!va || !mem_.WriteBytes(va, bytes.data(), bytes.size())) return 0;
    it->second.Publish(ordinal, name, va);
    return va;
}

uint32_t GuestLoader::Resolve(uint32_t base, const std::string& symbol,
                               GuestCpu* cpu, unsigned depth, bool call_main) {
    std::unique_lock lock(mutex_);
    auto found = modules_.find(base);
    if (found == modules_.end() || symbol.empty()) return 0;
    auto& mod = found->second;
    if (auto it = mod.exports.find(symbol); it != mod.exports.end()) return it->second;
    if (!mod.is_virtual) {
        if (mod.exports.empty() && mod.forwarders.empty() && mod.size >= sizeof(IMAGE_DOS_HEADER)) {
            // Re-scan live guest image once (e.g., UPX-packed DLL unpacked in DllMain).
            std::vector<BYTE> live(mod.size);
            if (mem_.ReadBytes(mod.base, live.data(), live.size())) {
                try {
                    Image img{live};
                    auto& nt = img.At<IMAGE_NT_HEADERS32>(img.At<IMAGE_DOS_HEADER>(0).e_lfanew);
                    img.Exports(nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT],
                                mod.base, mod.exports, mod.forwarders);
                } catch (const std::runtime_error&) {
                    mod.exports.clear();
                    mod.forwarders.clear();
                }
            }
            if (auto it = mod.exports.find(symbol); it != mod.exports.end()) return it->second;
        }
        auto it = mod.forwarders.find(symbol);
        if (it == mod.forwarders.end() || depth >= 8) return 0;
        auto target = it->second;
        auto dot = target.rfind('.');
        if (!dot || dot == std::string::npos || dot + 1 == target.size()) return 0;
        auto dll = fs::path(target.substr(0, dot)).wstring();
        lock.unlock(); // DllMain can reenter the loader.
        std::unique_ptr<GuestCpu> local;
        if (!cpu) {
            local = std::make_unique<GuestCpu>(mem_);
            cpu = local.get();
            Bind(*cpu);
            call_main = false;
        }
        uint32_t dep{};
        if (!LoadDll(dll, *cpu, call_main, dep)) return 0;
        auto va = Resolve(dep, target.substr(dot + 1), cpu, depth + 1, call_main);
        lock.lock();
        auto owner = modules_.find(base);
        if (owner == modules_.end() || !owner->second.ref_count) va = 0;
        if (va) {
            auto [entry, inserted] = owner->second.exports.emplace(symbol, va);
            if (inserted) {
                owner->second.dependencies.push_back(dep);
                return va;
            }
            va = entry->second;
        }
        lock.unlock();
        FreeLibrary(dep, *cpu);
        return va;
    }
    if (auto it = mod.metadata.find(symbol); it != mod.metadata.end()) {
        const auto& desc = *it->second;
        auto bound = mod.targets.find(desc.target);
        if (bound != mod.targets.end()) return bound->second;
        if (desc.is_data) return RegisterData(base, desc.ordinal, desc.name, std::array<std::byte, 16>{});
        return RegisterFunction(base, desc.ordinal, desc.name, {}, UnimplPolicy(desc.policy));
    }
    auto policy = UnimplPolicy::Zero;
    if (symbol.starts_with("Reg") && !symbol.starts_with("Register")) policy = UnimplPolicy::ErrorCode;
    else if (symbol.starts_with("CoCreate") || symbol.starts_with("CoInitialize") ||
             symbol.starts_with("Ole") || symbol.starts_with("Stg")) policy = UnimplPolicy::HResult;
    else if (symbol == "CreateFileW" || symbol == "CreateFileA" || symbol == "CreateFileForMappingW" ||
             symbol.starts_with("FindFirstFile") || symbol.starts_with("FindFirstChangeNotification") ||
             symbol == "CreateToolhelp32Snapshot")
        policy = UnimplPolicy::InvalidHandle;
    return RegisterFunction(base, 0, symbol, {}, policy);
}

uint32_t GuestLoader::GetProcAddress(uint32_t base, uint32_t arg, GuestCpu* cpu) {
    if (arg < 65536) return Resolve(base, Ord(arg), cpu);
    auto name = ReadWide(mem_, arg);
    if (std::any_of(name.begin(), name.end(), [](wchar_t ch) { return ch > 127; })) return 0;
    std::string ascii;
    for (auto ch : name) ascii += static_cast<char>(ch);
    return Resolve(base, ascii, cpu);
}

uint32_t GuestLoader::GetProcAddressA(uint32_t base, uint32_t arg, GuestCpu* cpu) {
    if (arg < 65536) return Resolve(base, Ord(arg), cpu);
    std::string name;
    char ch;
    while (name.size() < 32768 && mem_.ReadBytes(arg++, &ch, 1)) {
        if (!ch) return Resolve(base, name, cpu);
        if (uint8_t(ch) > 127 || !arg) break;
        name += ch;
    }
    return 0;
}

std::vector<GuestLoader::ModuleSnapshot> GuestLoader::LoadedModules() {
    std::lock_guard lock(mutex_);
    std::vector<ModuleSnapshot> out;
    out.reserve(modules_.size());
    for (const auto& [base, mod] : modules_) {
        out.push_back({base, mod.size, mod.ref_count, mod.is_virtual, mod.name,
                       mod.is_virtual ? (L"\\Windows\\" + mod.name) : mod.path.wstring()});
    }
    return out;
}

std::wstring GuestLoader::GetModuleFileName(uint32_t base) {
    std::lock_guard lock(mutex_);
    auto it = modules_.find(base ? base : exe_);
    if (it == modules_.end()) return {};
    auto& mod = it->second;
    return mod.is_virtual ? L"\\Windows\\" + mod.name : mod.path.wstring();
}

uint32_t GuestLoader::FindModule(const std::wstring& name) {
    std::lock_guard lock(mutex_);
    if (name.empty()) return exe_;
    auto key = Key(name);
    for (auto& [base, mod] : modules_) if (mod.name == key || mod.alias == key) return base;
    return 0;
}

uint32_t GuestLoader::Entry() {
    std::lock_guard lock(mutex_);
    return exe_ ? modules_.at(exe_).entry_va : 0;
}

void GuestLoader::AddSearchPath(fs::path path) {
    std::lock_guard lock(mutex_);
    paths_.push_back(std::move(path));
}

bool GuestLoader::LoadExecutable(const std::wstring& path, GuestCpu& cpu, std::string& error) {
    Bind(cpu);
    uint32_t base{};
    return Load(path, cpu, false, true, base, error);
}

bool GuestLoader::LoadDll(const std::wstring& name, GuestCpu& cpu, bool call_main, uint32_t& base) {
    std::string error;
    if (Load(name, cpu, true, call_main, base, error)) return true;
    std::fprintf(stderr, "[wcecl_x64] %s\n", error.c_str());
    return false;
}

bool GuestLoader::EnsureInitialized(uint32_t base, GuestCpu& cpu, std::string& error) {
    std::vector<uint32_t> dependencies;
    uint32_t entry_va{};
    {
        std::lock_guard lock(mutex_);
        auto it = modules_.find(base);
        if (it == modules_.end()) {
            error = "module not found";
            return false;
        }
        auto& mod = it->second;
        if (!mod.is_dll || mod.is_virtual || mod.initialized) return true;
        if (mod.loading_cpu == &cpu) return true;
        if (mod.loading_cpu && mod.loading_cpu != &cpu) {
            error = "module is initializing";
            return false;
        }
        mod.loading_cpu = &cpu;
        dependencies = mod.dependencies;
        entry_va = mod.entry_va;
    }
    for (uint32_t dep : dependencies) {
        if (!EnsureInitialized(dep, cpu, error)) {
            {
                std::lock_guard lock(mutex_);
                auto it = modules_.find(base);
                if (it != modules_.end()) it->second.loading_cpu = nullptr;
            }
            return false;
        }
    }
    if (entry_va) {
        uint32_t ok{};
        if (cpu.CallGuest(entry_va, {base, 1, 0}, &ok) != StopReason::ReturnSentinel || !ok) {
            {
                std::lock_guard lock(mutex_);
                auto it = modules_.find(base);
                if (it != modules_.end()) it->second.loading_cpu = nullptr;
            }
            error = "DllMain attach failed";
            return false;
        }
    }
    {
        std::lock_guard lock(mutex_);
        auto it = modules_.find(base);
        if (it == modules_.end()) {
            error = "module not found";
            return false;
        }
        auto& mod = it->second;
        mod.loading_cpu = nullptr;
        mod.initialized = true;
        mod.attached = entry_va != 0;
    }
    return true;
}

bool GuestLoader::Load(fs::path path, GuestCpu& cpu, bool dll, bool call_main,
                       uint32_t& base, std::string& error) {
    base = 0;
    Module mod;
    bool published = false;
    try {
        if (path.empty()) throw std::runtime_error("missing module name");
        {
            std::unique_lock lock(mutex_);
            if (dll) {
                if (auto found = FindModule(path.wstring())) {
                    auto& existing = modules_.at(found);
                    if (!existing.ref_count || (existing.loading_cpu && existing.loading_cpu != &cpu))
                        throw std::runtime_error("module is initializing or unloading");
                    ++existing.ref_count;
                    if (call_main && !existing.initialized && !existing.is_virtual) {
                        lock.unlock();
                        if (!EnsureInitialized(found, cpu, error)) {
                            lock.lock();
                            auto it = modules_.find(found);
                            if (it != modules_.end()) --it->second.ref_count;
                            return false;
                        }
                    }
                    base = found;
                    return true;
                }
                if (!path.has_extension()) path += L".dll";
                if (path.is_relative()) {
                    for (const auto& dir : paths_) {
                        if (fs::is_regular_file(dir / path)) {
                            path = dir / path;
                            break;
                        }
                    }
                }
            } else {
                paths_.insert(paths_.begin(), fs::absolute(path).parent_path());
            }
        }
        std::ifstream file(path, std::ios::binary | std::ios::ate);
        if (!file || file.tellg() <= 0) throw std::runtime_error("cannot open image");
        std::vector<BYTE> data(static_cast<size_t>(file.tellg()));
        file.seekg(0);
        if (!file.read(reinterpret_cast<char*>(data.data()), data.size()))
            throw std::runtime_error("cannot read image");
        // The shared launcher parser rejects DLLs and requires a nonzero
        // entry. Adapt only our private input and restore the guest headers.
        bool no_entry = false;
        if (dll) {
            Image input{data};
            auto& header = input.At<IMAGE_NT_HEADERS32>(input.At<IMAGE_DOS_HEADER>(0).e_lfanew);
            if (!(header.FileHeader.Characteristics & IMAGE_FILE_DLL))
                throw std::runtime_error("expected DLL");
            header.FileHeader.Characteristics &= ~IMAGE_FILE_DLL;
            no_entry = !header.OptionalHeader.AddressOfEntryPoint;
            if (no_entry) header.OptionalHeader.AddressOfEntryPoint = 1;
        }
        LoadedPeImage pe;
        int err{};
        if (!ParseAndFlattenPeImage(data.data(), data.size(), true, pe, {}, err))
            throw std::runtime_error("ARM PE parse failed (" + std::to_string(err) + ")");
        Image image{pe.image};
        auto size = pe.image.size();
        auto preferred = pe.preferredBase;
        if (preferred >= 0x10000 && preferred + size <= 0x70000000 &&
            mem_.AllocateAt(uint32_t(preferred), size, rw)) {
            mod.base = uint32_t(preferred);
        } else {
            BaseRelocCounts counts{};
            if (!pe.canRelocate || !(mod.base = mem_.Allocate(size, rw, 0x10000000, 0x3FFFFFFF)) ||
                !ApplyBaseRelocations(pe.image.data(), size, pe.baseRelocRva, pe.baseRelocSize,
                                      preferred, mod.base, &counts))
                throw std::runtime_error("cannot map or relocate image");
        }
        auto& nt = image.At<IMAGE_NT_HEADERS32>(pe.e_lfanew);
        auto& oh = nt.OptionalHeader;
        if (dll) nt.FileHeader.Characteristics |= IMAGE_FILE_DLL;
        if (no_entry) oh.AddressOfEntryPoint = pe.entryRVA = 0;
        FixWceEmptyIat(pe.image.data(), size, &oh);
        mod.size = uint32_t(size);
        mod.preferred_base = oh.ImageBase;
        const auto& pdata = oh.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
        mod.pdata_rva = pdata.VirtualAddress;
        mod.pdata_size = pdata.Size;
        mod.path = fs::absolute(path);
        mod.name = Key(path);
        mod.entry_va = no_entry ? 0 : mod.base + pe.entryRVA;
        mod.is_dll = dll;
        mod.loading_cpu = &cpu;
        // UPX and similar packers leave IMAGE_DIRECTORY_ENTRY_EXPORT pointing
        // into compressed sections until runtime unpacking; tolerate malformed
        // export tables at load time and allow Resolve() to re-scan live memory.
        try {
            image.Exports(oh.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT], mod.base, mod.exports, mod.forwarders);
        } catch (const std::runtime_error&) {
            mod.exports.clear();
            mod.forwarders.clear();
        }
        // Publish exports before walking imports so circular references can bind.
        {
            std::lock_guard lock(mutex_);
            if (FindModule(mod.name)) throw std::runtime_error("duplicate module load");
            modules_.emplace(mod.base, mod);
            if (!dll) exe_ = mod.base;
            published = true;
        }
        auto dir = oh.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
        for (size_t off = 0; dir.VirtualAddress && off + sizeof(IMAGE_IMPORT_DESCRIPTOR) <= dir.Size;
             off += sizeof(IMAGE_IMPORT_DESCRIPTOR)) {
            auto desc = image.At<IMAGE_IMPORT_DESCRIPTOR>(dir.VirtualAddress + off);
            if (!desc.Name && !desc.FirstThunk && !desc.OriginalFirstThunk) break;
            if (!desc.Name || !desc.FirstThunk) throw std::runtime_error("invalid import descriptor");
            auto name = image.String(desc.Name);
            uint32_t dep{};
            if (!Load(std::wstring(name.begin(), name.end()), cpu, true, call_main, dep, error))
                throw std::runtime_error(error);
            mod.dependencies.push_back(dep);
            size_t src = desc.OriginalFirstThunk ? desc.OriginalFirstThunk : desc.FirstThunk;
            for (size_t dst = desc.FirstThunk; ; src += 4, dst += 4) {
                auto thunk = image.At<DWORD>(src);
                if (!thunk) break;
                auto symbol = IMAGE_SNAP_BY_ORDINAL32(thunk) ? Ord(IMAGE_ORDINAL32(thunk))
                                                            : image.String(thunk + 2);
                auto va = Resolve(dep, symbol, &cpu, 0, call_main);
                if (!va) throw std::runtime_error("missing import " + name + "!" + symbol);
                image.At<DWORD>(dst) = va;
            }
        }
        // Resolve in the staging image, then seal pages, merging shared sections.
        if (!mem_.WriteBytes(mod.base, pe.image.data(), size))
            throw std::runtime_error("image copy failed");
        std::vector<uint8_t> pages((size + 4095) / 4096);
        std::fill_n(pages.begin(), (pe.sizeOfHeaders + 4095) / 4096, uint8_t(kRead));
        size_t sections = pe.e_lfanew + offsetof(IMAGE_NT_HEADERS32, OptionalHeader)
                          + nt.FileHeader.SizeOfOptionalHeader;
        for (size_t i = 0; i < pe.numberOfSections; ++i) {
            auto s = image.At<IMAGE_SECTION_HEADER>(sections + i * sizeof(IMAGE_SECTION_HEADER));
            auto flags = s.Characteristics;
            uint8_t prot = 0;
            if (flags & IMAGE_SCN_MEM_READ) prot |= kRead;
            if (flags & IMAGE_SCN_MEM_WRITE) prot |= kWrite;
            if (flags & IMAGE_SCN_MEM_EXECUTE) prot |= kExec;
            size_t end = size_t(s.VirtualAddress) + std::max(s.Misc.VirtualSize, s.SizeOfRawData);
            if (s.VirtualAddress >= size) throw std::runtime_error("invalid section range");
            end = std::min(end, size);
            for (size_t p = s.VirtualAddress / 4096; p * 4096 < end; ++p) pages[p] |= prot;
        }
        for (size_t p = 0; p < pages.size(); ++p)
            if (!mem_.Protect(mod.base + uint32_t(p * 4096), 4096, pages[p]))
                throw std::runtime_error("page protection failed");

        if (dll && call_main && !no_entry) {
            uint32_t ok{};
            if (cpu.CallGuest(mod.entry_va, {mod.base, 1, 0}, &ok) != StopReason::ReturnSentinel || !ok)
                throw std::runtime_error("DllMain attach failed");
        }
        std::lock_guard lock(mutex_);
        auto& loaded = modules_.at(mod.base);
        loaded.loading_cpu = nullptr;
        loaded.dependencies.insert(loaded.dependencies.end(), mod.dependencies.begin(), mod.dependencies.end());
        loaded.initialized = !dll || call_main;
        loaded.attached = dll && call_main && !no_entry;
        base = mod.base;
        return true;
    } catch (const std::exception& ex) {
        auto file = path.filename().u8string();
        error = std::string(reinterpret_cast<const char*>(file.c_str())) + ": " + ex.what();
        if (published) {
            std::lock_guard lock(mutex_);
            auto& extra = modules_.at(mod.base).dependencies;
            mod.dependencies.insert(mod.dependencies.end(), extra.begin(), extra.end());
            modules_.erase(mod.base);
            if (!dll) exe_ = 0;
        }
        if (mod.base) mem_.Free(mod.base);
        for (auto dep : mod.dependencies) FreeLibrary(dep, cpu);
        return false;
    }
}

bool GuestLoader::FreeLibrary(uint32_t base, GuestCpu& cpu) {
    Module mod;
    {
        std::lock_guard lock(mutex_);
        auto it = modules_.find(base);
        if (it == modules_.end() || !it->second.is_dll || !it->second.ref_count) return false;
        if (it->second.loading_cpu && it->second.ref_count == 1) return false;
        if (it->second.is_virtual && it->second.ref_count == 1) return true;
        if (--it->second.ref_count) return true;
        mod = it->second;
    }
    bool ok = !mod.attached ||
        cpu.CallGuest(mod.entry_va, {base, 0, 0}) == StopReason::ReturnSentinel;
    {
        std::lock_guard lock(mutex_);
        modules_.erase(base);
    }
    mem_.Free(base);
    for (auto dep : mod.dependencies) FreeLibrary(dep, cpu);
    return ok;
}

}  // namespace wcecl

