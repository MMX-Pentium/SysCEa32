#include "guest_rsrc.h"

#include <algorithm>
#include <cstdint>
#include <string>
#include <variant>
#include <windows.h>

namespace wcecl {
namespace {

constexpr uint32_t kDirectoryBit = 0x80000000u;
constexpr uint32_t kOffsetMask = 0x7FFFFFFFu;
constexpr uint32_t kMaxId = 0x10000u;
constexpr uint32_t kMaxNameChars = 0x1000u;
constexpr uint16_t kPrimaryLangMask = 0x3FFu;

bool Fits(uint64_t offset, uint64_t length, uint64_t limit) {
    return offset <= limit && length <= limit - offset;
}

bool ReadGuestName(GuestMemory& mem, uint32_t va, std::wstring& out) {
    out.clear();
    for (uint32_t i = 0; i < kMaxNameChars; ++i) {
        const uint64_t addr = uint64_t(va) + uint64_t(i) * sizeof(wchar_t);
        if (addr + sizeof(wchar_t) > 0x100000000ull) return false;
        wchar_t ch{};
        if (!mem.ReadBytes(uint32_t(addr), &ch, sizeof(ch))) return false;
        if (!ch) return true;
        out.push_back(ch);
    }
    return false;
}

using ResourceKey = std::variant<uint32_t, std::wstring_view>;

ResourceKey ParseName(std::wstring_view name) {
    if (name.size() < 2 || name.front() != L'#') return name;
    uint32_t id = 0;
    for (wchar_t ch : name.substr(1)) {
        if (ch < L'0' || ch > L'9') return name;
        id = id * 10 + uint32_t(ch - L'0');
        if (id >= kMaxId) return name;
    }
    return id;
}

class ResourceReader {
public:
    ResourceReader(GuestMemory& mem, uint32_t module_base, uint32_t rsrc_rva, uint32_t rsrc_size)
        : mem_(mem), root_(module_base + rsrc_rva), size_(rsrc_size) {}

    bool ReadDirectory(uint32_t rel, IMAGE_RESOURCE_DIRECTORY& dir) const {
        if (!Fits(rel, sizeof(dir), size_)) return false;
        return mem_.ReadBytes(root_ + rel, &dir, sizeof(dir));
    }

    bool ReadEntry(uint32_t dir_rel, uint32_t index,
                   IMAGE_RESOURCE_DIRECTORY_ENTRY& entry) const {
        IMAGE_RESOURCE_DIRECTORY dir{};
        if (!ReadDirectory(dir_rel, dir)) return false;
        const uint32_t count = uint32_t(dir.NumberOfNamedEntries) + dir.NumberOfIdEntries;
        if (index >= count) return false;
        const uint64_t rel = uint64_t(dir_rel) + sizeof(dir) + uint64_t(index) * sizeof(entry);
        if (!Fits(rel, sizeof(entry), size_)) return false;
        return mem_.ReadBytes(root_ + uint32_t(rel), &entry, sizeof(entry));
    }

    bool ReadDataEntry(uint32_t rel, IMAGE_RESOURCE_DATA_ENTRY& entry) const {
        if (!Fits(rel, sizeof(entry), size_)) return false;
        return mem_.ReadBytes(root_ + rel, &entry, sizeof(entry));
    }

    bool FindEntry(uint32_t dir_rel, ResourceKey wanted,
                   IMAGE_RESOURCE_DIRECTORY_ENTRY& out) const {
        std::wstring storage;
        if (auto value = std::get_if<uint32_t>(&wanted); value && *value >= kMaxId) {
            if (!ReadGuestName(mem_, *value, storage)) return false;
            wanted = ParseName(storage);
        }
        IMAGE_RESOURCE_DIRECTORY dir{};
        if (!ReadDirectory(dir_rel, dir)) return false;
        const uint32_t count = uint32_t(dir.NumberOfNamedEntries) + dir.NumberOfIdEntries;
        for (uint32_t i = 0; i < count; ++i) {
            IMAGE_RESOURCE_DIRECTORY_ENTRY entry{};
            if (!ReadEntry(dir_rel, i, entry)) return false;
            if (!Matches(entry, wanted)) continue;
            out = entry;
            return true;
        }
        return false;
    }

private:
    bool Matches(const IMAGE_RESOURCE_DIRECTORY_ENTRY& entry, ResourceKey wanted) const {
        const bool named = (entry.Name & kDirectoryBit) != 0;
        if (auto id = std::get_if<uint32_t>(&wanted)) return !named && entry.Name == *id;
        auto text = std::get<std::wstring_view>(wanted);
        if (!named) return false;
        const uint32_t rel = entry.Name & kOffsetMask;
        WORD length{};
        if (!Fits(rel, sizeof(length), size_) ||
            !mem_.ReadBytes(root_ + rel, &length, sizeof(length)))
            return false;
        if (length != text.size()) return false;
        const uint64_t chars = length;
        if (!Fits(uint64_t(rel) + sizeof(length), chars * sizeof(wchar_t), size_)) return false;
        std::wstring name(size_t(chars), L'\0');
        if (chars && !mem_.ReadBytes(root_ + rel + sizeof(length), name.data(),
                                     uint32_t(chars * sizeof(wchar_t))))
            return false;
        return !length || CompareStringOrdinal(name.data(), length, text.data(), length, TRUE) == CSTR_EQUAL;
    }

    GuestMemory& mem_;
    uint32_t root_;
    uint32_t size_;
};

bool ReadModuleInfo(GuestMemory& mem, uint32_t base, uint32_t& rsrc_rva, uint32_t& rsrc_size,
                    uint32_t& image_size) {
    IMAGE_DOS_HEADER dos{};
    if (!mem.ReadBytes(base, &dos, sizeof(dos)) || dos.e_magic != IMAGE_DOS_SIGNATURE) return false;
    if (dos.e_lfanew < 0 ||
        uint64_t(base) + uint32_t(dos.e_lfanew) >
            0x100000000ull - sizeof(IMAGE_NT_HEADERS32))
        return false;
    IMAGE_NT_HEADERS32 nt{};
    const uint32_t nt_va = base + uint32_t(dos.e_lfanew);
    if (!mem.ReadBytes(nt_va, &nt, sizeof(nt)) || nt.Signature != IMAGE_NT_SIGNATURE ||
        nt.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR32_MAGIC)
        return false;
    image_size = nt.OptionalHeader.SizeOfImage;
    if (image_size == 0 || !Fits(uint32_t(dos.e_lfanew), sizeof(IMAGE_NT_HEADERS32), image_size))
        return false;
    const IMAGE_DATA_DIRECTORY& dir =
        nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE];
    rsrc_rva = dir.VirtualAddress;
    rsrc_size = dir.Size;
    if (rsrc_rva == 0 || rsrc_size == 0 || !Fits(rsrc_rva, rsrc_size, image_size)) return false;
    return uint64_t(base) + rsrc_rva + rsrc_size <= 0x100000000ull;
}

std::optional<uint32_t> FindLanguageEntry(const ResourceReader& reader, uint32_t dir_rel,
                                          uint16_t lang) {
    IMAGE_RESOURCE_DIRECTORY dir{};
    if (!reader.ReadDirectory(dir_rel, dir)) return std::nullopt;
    const uint32_t count = uint32_t(dir.NumberOfNamedEntries) + dir.NumberOfIdEntries;
    const uint16_t preferred = lang == 0 ? uint16_t(::GetUserDefaultLangID()) : lang;
    bool have_chosen = false;
    int chosen_rank = 4;
    uint32_t chosen = 0;
    for (uint32_t i = 0; i < count; ++i) {
        IMAGE_RESOURCE_DIRECTORY_ENTRY entry{};
        if (!reader.ReadEntry(dir_rel, i, entry)) return std::nullopt;
        if ((entry.Name & kDirectoryBit) != 0 || entry.DataIsDirectory) continue;
        const uint16_t entry_lang = uint16_t(entry.Name & 0xFFFFu);
        int rank = 3;
        if (entry_lang == preferred) {
            rank = 0;
        } else if (uint16_t(entry_lang & kPrimaryLangMask) ==
                   uint16_t(preferred & kPrimaryLangMask)) {
            rank = 1;
        } else if (entry_lang == 0) {
            rank = 2;
        }
        if (rank < chosen_rank) {
            chosen_rank = rank;
            chosen = entry.OffsetToData & kOffsetMask;
            have_chosen = true;
            if (rank == 0) break;
        }
    }
    if (have_chosen) return chosen;
    return std::nullopt;
}

std::optional<GuestResource> FindResourceImpl(GuestMemory& mem, uint32_t module_base,
                                               ResourceKey name_or_id, uint32_t type_or_id,
                                               uint16_t lang) {
    uint32_t rsrc_rva{};
    uint32_t rsrc_size{};
    uint32_t image_size{};
    if (!ReadModuleInfo(mem, module_base, rsrc_rva, rsrc_size, image_size)) return std::nullopt;
    const ResourceReader reader(mem, module_base, rsrc_rva, rsrc_size);

    IMAGE_RESOURCE_DIRECTORY_ENTRY type_entry{};
    if (!reader.FindEntry(0, type_or_id, type_entry) || !type_entry.DataIsDirectory)
        return std::nullopt;
    IMAGE_RESOURCE_DIRECTORY_ENTRY name_entry{};
    if (!reader.FindEntry(type_entry.OffsetToDirectory & kOffsetMask, name_or_id, name_entry) ||
        !name_entry.DataIsDirectory)
        return std::nullopt;
    const auto data_rel =
        FindLanguageEntry(reader, name_entry.OffsetToDirectory & kOffsetMask, lang);
    if (!data_rel) return std::nullopt;
    IMAGE_RESOURCE_DATA_ENTRY data{};
    if (!reader.ReadDataEntry(*data_rel, data)) return std::nullopt;
    if (!Fits(data.OffsetToData, data.Size, image_size) ||
        uint64_t(module_base) + data.OffsetToData + data.Size > 0x100000000ull)
        return std::nullopt;
    return GuestResource{module_base + data.OffsetToData, data.Size};
}

}  // namespace

std::optional<GuestResource> FindGuestResource(GuestMemory& mem, uint32_t module_base,
                                               uint32_t name_or_id, uint32_t type_or_id,
                                               uint16_t lang) {
    return FindResourceImpl(mem, module_base, name_or_id, type_or_id, lang);
}

std::optional<GuestResource> FindGuestResource(GuestMemory& mem, uint32_t module_base,
                                               std::wstring_view name, uint32_t type_or_id,
                                               uint16_t lang) {
    return FindResourceImpl(mem, module_base, ParseName(name), type_or_id, lang);
}

std::optional<std::wstring> LoadGuestString(GuestMemory& mem, uint32_t module_base,
                                            uint32_t string_id, uint16_t lang,
                                            uint32_t* data_va) {
    constexpr uint32_t kTypeString = 6;
    constexpr uint32_t kSlots = 16;
    const uint32_t block_id = (string_id >> 4) + 1;
    const auto resource = FindGuestResource(mem, module_base, block_id, kTypeString, lang);
    if (!resource) return std::nullopt;
    uint32_t offset = 0;
    for (uint32_t slot = 0; slot < kSlots; ++slot) {
        uint16_t length{};
        if (!Fits(offset, sizeof(length), resource->size) ||
            !mem.ReadBytes(resource->data_va + offset, &length, sizeof(length)))
            return std::nullopt;
        offset += sizeof(length);
        const uint32_t bytes = uint32_t(length) * uint32_t(sizeof(wchar_t));
        if (!Fits(offset, bytes, resource->size)) return std::nullopt;
        if (slot == (string_id & 0xFu)) {
            if (length == 0) return std::nullopt;
            std::wstring text(length, L'\0');
            if (!mem.ReadBytes(resource->data_va + offset, text.data(), bytes))
                return std::nullopt;
            if (!text.empty() && text.back() == L'\0') text.pop_back();
            if (data_va) *data_va = resource->data_va + offset;
            return text;
        }
        offset += bytes;
    }
    return std::nullopt;
}

}  // namespace wcecl
