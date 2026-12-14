#include "guest_loader.h"
#include "pe_image.h"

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

    void Exports(IMAGE_DATA_DIRECTORY dir, uint32_t base, std::map<std::string, uint32_t>& out) {
        if (!dir.VirtualAddress) return;
        auto d = At<IMAGE_EXPORT_DIRECTORY>(dir.VirtualAddress);
        for (size_t i = 0; i < d.NumberOfFunctions; ++i) {
            auto rva = At<DWORD>(d.AddressOfFunctions + i * 4);
            if (!rva || rva >= bytes.size()) continue;
            if (rva >= dir.VirtualAddress && rva - dir.VirtualAddress < dir.Size)
                continue; // Forwarder strings cannot be called as code.
            out[Ord(d.Base + uint32_t(i))] = base + rva;
        }
        for (size_t i = 0; i < d.NumberOfNames; ++i) {
            auto index = At<WORD>(d.AddressOfNameOrdinals + i * 2);
            if (index >= d.NumberOfFunctions) throw std::runtime_error("invalid export index");
            auto it = out.find(Ord(d.Base + index));
            if (it != out.end()) out[String(At<DWORD>(d.AddressOfNames + i * 4))] = it->second;
        }
    }
};
}  // namespace

std::wstring ReadWide(GuestMemory& mem, uint32_t va) {
    std::wstring s;
    wchar_t ch;
    for (size_t i = 0; i < 32768 && mem.ReadBytes(va, &ch, 2); ++i, va += 2) {
        if (!ch) return s;
        s += ch;
    }
    return {};
}

GuestLoader::GuestLoader(GuestMemory& mem) : mem_(mem) {
    auto& core = modules_[kCore];
    core.base = kCore;
    core.name = L"coredll.dll";
    core.is_dll = core.is_virtual = true;
}

void GuestLoader::Bind(GuestCpu& cpu) {
    cpu.SetSvcHandler([this](GuestCpu& c, uint32_t id) {
        Handler h;
        {
            std::lock_guard lock(mutex_);
            if (id < handlers_.size()) h = handlers_[id];
        }
        if (h) h(c);
        else c.ExceptionRaised(c.Regs()[15], Dynarmic::A32::Exception::UndefinedInstruction);
    });
}

void GuestLoader::RegisterAlias(uint16_t ordinal, std::string name, uint32_t va) {
    std::lock_guard lock(mutex_);
    auto& exports = modules_.at(kCore).exports;
    if (ordinal) exports[Ord(ordinal)] = va;
    if (!name.empty()) exports[name] = va;
}

uint32_t GuestLoader::RegisterFunction(uint16_t ordinal, std::string name, Handler handler,
                                       UnimplPolicy policy) {
    std::lock_guard lock(mutex_);
    if (!handler) {
        handler = [policy, label = name.empty() ? Ord(ordinal) : name](GuestCpu& c) {
            std::fprintf(stderr, "[wcecl_x64] UNIMPL COREDLL.dll!%s\n", label.c_str());
            c.SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
            auto& result = c.Regs()[0];
            switch (policy) {
            case UnimplPolicy::Zero: result = 0; break;
            case UnimplPolicy::InvalidHandle: result = UINT32_MAX; break;
            case UnimplPolicy::ErrorCode: result = ERROR_CALL_NOT_IMPLEMENTED; break;
            case UnimplPolicy::HResult: result = 0x80004001; break;
            case UnimplPolicy::StrictHalt:
                c.ExceptionRaised(c.Regs()[15], Dynarmic::A32::Exception::UndefinedInstruction);
                break;
            }
        };
    }
    const auto id = uint32_t(handlers_.size());
    const auto va = 0xFE000000u + id * 8;
    const uint32_t code[]{0xEF000000u | id, 0xE12FFF1E};
    if (va > 0xFEFFFBF8 || (!(va % 4096) && !mem_.AllocateAt(va, 4096, rw | kExec)) ||
        !mem_.WriteBytes(va, code, sizeof(code))) return 0;
    handlers_.push_back(std::move(handler));
    RegisterAlias(ordinal, name, va);
    return va;
}

uint32_t GuestLoader::RegisterData(uint16_t ordinal, std::string name,
                                  std::span<const std::byte> bytes) {
    auto va = mem_.Allocate(bytes.size(), rw, 0x6F000000, 0x6FFFFFFF);
    if (!va || !mem_.WriteBytes(va, bytes.data(), bytes.size())) return 0;
    RegisterAlias(ordinal, name, va);
    return va;
}

uint32_t GuestLoader::Resolve(uint32_t base, const std::string& symbol) {
    std::lock_guard lock(mutex_);
    auto mod = modules_.find(base);
    if (mod == modules_.end() || symbol.empty()) return 0;
    auto& exports = mod->second.exports;
    auto it = exports.find(symbol);
    if (it != exports.end()) return it->second;
    if (!mod->second.is_virtual) return 0;
    // Unknown ordinals and other names return zero with last error 120.
    // Explicit registration overrides these name-based defaults.
    auto policy = UnimplPolicy::Zero;
    if (symbol.starts_with("Reg")) policy = UnimplPolicy::ErrorCode;
    else if (symbol.starts_with("Co") || symbol.starts_with("Ole")) policy = UnimplPolicy::HResult;
    else if (symbol.starts_with("Create") || symbol.starts_with("Open"))
        policy = UnimplPolicy::InvalidHandle;
    return RegisterFunction(0, symbol, {}, policy);
}

uint32_t GuestLoader::GetProcAddress(uint32_t base, uint32_t arg) {
    if (arg < 65536) return Resolve(base, Ord(arg));
    auto name = ReadWide(mem_, arg);
    if (std::any_of(name.begin(), name.end(), [](wchar_t ch) { return ch > 127; })) return 0;
    std::string ascii;
    for (auto ch : name) ascii += static_cast<char>(ch);
    return Resolve(base, ascii);
}

uint32_t GuestLoader::FindModule(const std::wstring& name) {
    std::lock_guard lock(mutex_);
    if (name.empty()) return exe_;
    auto key = Key(name);
    for (auto& [base, mod] : modules_) if (mod.name == key) return base;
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

bool GuestLoader::Load(fs::path path, GuestCpu& cpu, bool dll, bool call_main,
                       uint32_t& base, std::string& error) {
    base = 0;
    Module mod;
    bool published = false;
    try {
        if (path.empty()) throw std::runtime_error("missing module name");
        {
            std::lock_guard lock(mutex_);
            if (dll) {
                if (auto found = FindModule(path.wstring())) {
                    auto& existing = modules_.at(found);
                    if (!existing.ref_count || (existing.loading_cpu && existing.loading_cpu != &cpu))
                        throw std::runtime_error("module is initializing or unloading");
                    ++existing.ref_count;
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
        mod.path = path;
        mod.name = Key(path);
        mod.entry_va = no_entry ? 0 : mod.base + pe.entryRVA;
        mod.is_dll = dll;
        mod.loading_cpu = &cpu;
        image.Exports(oh.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT], mod.base, mod.exports);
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
                auto va = Resolve(dep, symbol);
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
            if (end > size) throw std::runtime_error("invalid section range");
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
        loaded.dependencies = std::move(mod.dependencies);
        loaded.attached = dll && call_main && !no_entry;
        base = mod.base;
        return true;
    } catch (const std::exception& ex) {
        auto file = path.filename().u8string();
        error = std::string(reinterpret_cast<const char*>(file.c_str())) + ": " + ex.what();
        if (published) {
            std::lock_guard lock(mutex_);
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

