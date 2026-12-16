#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include "guest_rsrc.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <string_view>
#include <vector>

namespace {
using namespace wcecl;

#define CHECK(expr) do { if (!(expr)) { \
    std::fprintf(stderr, "Line %d failed: %s\n", __LINE__, #expr); \
    std::abort(); \
} } while (false)

constexpr uint32_t kRsrcRva = 0x1000;
constexpr uint8_t kRw = kRead | kWrite;
constexpr uint32_t kRtBitmap = 2;
constexpr uint32_t kRtString = 6;
constexpr uint32_t kRtRcdata = 10;

struct ResNode {
    bool named{};
    std::wstring name;
    uint32_t id{};
    std::vector<uint8_t> data;
    bool is_data{};
    std::vector<ResNode> children;
    uint32_t offset{};
    uint32_t name_off{};
    uint32_t payload_off{};
    bool has_name_off{};
};

void AppendU16(std::vector<uint8_t>& out, uint16_t value) {
    out.push_back(uint8_t(value & 0xFFu));
    out.push_back(uint8_t(value >> 8));
}

void AppendWide(std::vector<uint8_t>& out, const std::wstring& text) {
    for (wchar_t ch : text) AppendU16(out, uint16_t(ch));
}

std::vector<uint8_t> Bytes(std::string_view text) {
    return std::vector<uint8_t>(text.begin(), text.end());
}

ResNode Leaf(uint16_t lang, std::vector<uint8_t> data) {
    ResNode node;
    node.id = lang;
    node.is_data = true;
    node.data = std::move(data);
    return node;
}

std::vector<uint8_t> MakeStringBlock() {
    std::vector<uint8_t> out;
    for (uint32_t slot = 0; slot < 16; ++slot) {
        if (slot == 1) {
            const std::wstring text = L"CeDiffProbeStr";
            AppendU16(out, uint16_t(text.size() + 1));
            AppendWide(out, text);
            AppendU16(out, 0);
        } else if (slot == 2) {
            const std::wstring text = L"Hello";
            AppendU16(out, uint16_t(text.size()));
            AppendWide(out, text);
        } else {
            AppendU16(out, 0);
        }
    }
    return out;
}

ResNode MakeTree() {
    ResNode root;

    ResNode string_type;
    string_type.id = kRtString;
    ResNode block;
    block.id = 1;
    block.children.push_back(Leaf(0x0409, MakeStringBlock()));
    string_type.children.push_back(block);

    ResNode rcdata_type;
    rcdata_type.id = kRtRcdata;
    ResNode named;
    named.named = true;
    named.name = L"CUSTOM_RES";
    named.children.push_back(Leaf(0x0409, Bytes("CUSTOM_RES_DATA")));
    ResNode id101;
    id101.id = 101;
    id101.children.push_back(Leaf(0x0409, Bytes("WCE_DIFF_RCDATA!")));
    id101.children.push_back(Leaf(0x040C, Bytes("WCE_DIFF_RCDATA_FR")));
    rcdata_type.children.push_back(named);
    rcdata_type.children.push_back(id101);

    root.children.push_back(string_type);
    root.children.push_back(rcdata_type);
    return root;
}

void LayoutDirectories(ResNode& node, uint32_t& cursor) {
    node.offset = cursor;
    cursor += 16 + 8 * uint32_t(node.children.size());
    for (ResNode& child : node.children) {
        if (child.is_data) {
            child.offset = cursor;
            cursor += 16;
        } else {
            LayoutDirectories(child, cursor);
        }
    }
}

void LayoutNames(ResNode& node, uint32_t& cursor) {
    if (node.named) {
        node.name_off = cursor;
        node.has_name_off = true;
        cursor += 2 + 2 * uint32_t(node.name.size());
    }
    for (ResNode& child : node.children) LayoutNames(child, cursor);
}

void LayoutPayloads(ResNode& node, uint32_t& cursor) {
    if (node.is_data) {
        cursor = (cursor + 3u) & ~3u;
        node.payload_off = cursor;
        cursor += uint32_t(node.data.size());
        return;
    }
    for (ResNode& child : node.children) LayoutPayloads(child, cursor);
}

void WriteNames(std::vector<uint8_t>& out, const ResNode& node) {
    if (node.has_name_off) {
        const uint16_t length = uint16_t(node.name.size());
        std::memcpy(out.data() + node.name_off, &length, sizeof(length));
        if (!node.name.empty())
            std::memcpy(out.data() + node.name_off + sizeof(length), node.name.data(),
                        node.name.size() * sizeof(wchar_t));
    }
    for (const ResNode& child : node.children) WriteNames(out, child);
}

void WriteTree(std::vector<uint8_t>& out, const ResNode& node, uint32_t rsrc_rva) {
    if (node.is_data) {
        IMAGE_RESOURCE_DATA_ENTRY entry{};
        entry.OffsetToData = rsrc_rva + node.payload_off;
        entry.Size = uint32_t(node.data.size());
        std::memcpy(out.data() + node.offset, &entry, sizeof(entry));
        if (!node.data.empty())
            std::memcpy(out.data() + node.payload_off, node.data.data(), node.data.size());
        return;
    }
    uint32_t named = 0;
    for (const ResNode& child : node.children) {
        if (child.has_name_off) ++named;
    }
    IMAGE_RESOURCE_DIRECTORY dir{};
    dir.NumberOfNamedEntries = uint16_t(named);
    dir.NumberOfIdEntries = uint16_t(node.children.size() - named);
    std::memcpy(out.data() + node.offset, &dir, sizeof(dir));
    uint32_t entry_offset = node.offset + sizeof(IMAGE_RESOURCE_DIRECTORY);
    for (const ResNode& child : node.children) {
        IMAGE_RESOURCE_DIRECTORY_ENTRY entry{};
        entry.Name = child.has_name_off ? (0x80000000u | child.name_off) : child.id;
        entry.OffsetToData = child.is_data ? child.offset : (0x80000000u | child.offset);
        std::memcpy(out.data() + entry_offset, &entry, sizeof(entry));
        entry_offset += sizeof(IMAGE_RESOURCE_DIRECTORY_ENTRY);
        WriteTree(out, child, rsrc_rva);
    }
}

std::vector<uint8_t> BuildResources() {
    ResNode root = MakeTree();
    uint32_t cursor = 0;
    LayoutDirectories(root, cursor);
    LayoutNames(root, cursor);
    LayoutPayloads(root, cursor);
    std::vector<uint8_t> out(cursor, 0);
    WriteNames(out, root);
    WriteTree(out, root, kRsrcRva);
    return out;
}

uint32_t WritePeImage(GuestMemory& mem, const std::vector<uint8_t>& rsrc) {
    const uint32_t image_size = (kRsrcRva + uint32_t(rsrc.size()) + 0xFFFu) & ~0xFFFu;
    std::vector<uint8_t> image(image_size, 0);

    IMAGE_DOS_HEADER dos{};
    dos.e_magic = IMAGE_DOS_SIGNATURE;
    dos.e_lfanew = 0x80;
    std::memcpy(image.data(), &dos, sizeof(dos));

    IMAGE_NT_HEADERS32 nt{};
    nt.Signature = IMAGE_NT_SIGNATURE;
    nt.FileHeader.Machine = IMAGE_FILE_MACHINE_ARM;
    nt.FileHeader.NumberOfSections = 1;
    nt.FileHeader.SizeOfOptionalHeader = WORD(sizeof(IMAGE_OPTIONAL_HEADER32));
    nt.OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR32_MAGIC;
    nt.OptionalHeader.SizeOfImage = image_size;
    nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE].VirtualAddress = kRsrcRva;
    nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE].Size = uint32_t(rsrc.size());
    std::memcpy(image.data() + dos.e_lfanew, &nt, sizeof(nt));

    std::memcpy(image.data() + kRsrcRva, rsrc.data(), rsrc.size());

    const uint32_t base = mem.Allocate(image_size, kRw, 0x10000000u, 0x3FFFFFFFu);
    CHECK(base != 0);
    CHECK(mem.WriteBytes(base, image.data(), image.size()));
    return base;
}

uint32_t WriteGuestName(GuestMemory& mem, const std::wstring& name) {
    const uint32_t size = uint32_t((name.size() + 1) * sizeof(wchar_t));
    const uint32_t va = mem.Allocate(size, kRw, 0x10000000u, 0x6FFFFFFFu);
    CHECK(va != 0);
    CHECK(mem.WriteBytes(va, name.c_str(), size));
    return va;
}

void ReadResource(GuestMemory& mem, const GuestResource& resource, std::vector<uint8_t>& out) {
    out.resize(resource.size);
    if (!out.empty()) CHECK(mem.ReadBytes(resource.data_va, out.data(), out.size()));
}

void TestFindResource(GuestMemory& mem, uint32_t base) {
    const auto rcdata = FindGuestResource(mem, base, 101, kRtRcdata);
    CHECK(rcdata.has_value());
    std::vector<uint8_t> bytes;
    ReadResource(mem, *rcdata, bytes);
    CHECK(bytes == Bytes("WCE_DIFF_RCDATA!"));

    const auto hash = FindGuestResource(mem, base, std::wstring_view(L"#101"), kRtRcdata);
    CHECK(hash && hash->data_va == rcdata->data_va);
    CHECK(FindGuestResource(mem, base, WriteGuestName(mem, L"#101"), kRtRcdata));
    CHECK(FindGuestResource(mem, base, std::wstring_view(L"Custom_Res"), kRtRcdata));
    CHECK(!FindGuestResource(mem, base, L"#65637", kRtRcdata));
    CHECK(!FindGuestResource(mem, base, L"#101x", kRtRcdata));

    const auto french = FindGuestResource(mem, base, 101, kRtRcdata, 0x040C);
    CHECK(french.has_value());
    ReadResource(mem, *french, bytes);
    CHECK(bytes == Bytes("WCE_DIFF_RCDATA_FR"));

    const auto primary = FindGuestResource(mem, base, 101, kRtRcdata, 0x0809);
    CHECK(primary.has_value());
    ReadResource(mem, *primary, bytes);
    CHECK(bytes == Bytes("WCE_DIFF_RCDATA!"));

    const auto fallback = FindGuestResource(mem, base, 101, kRtRcdata, 0x0410);
    CHECK(fallback.has_value());
    ReadResource(mem, *fallback, bytes);
    CHECK(bytes == Bytes("WCE_DIFF_RCDATA!"));

    const uint32_t name_va = WriteGuestName(mem, L"CUSTOM_RES");
    const auto named = FindGuestResource(mem, base, name_va, kRtRcdata);
    CHECK(named.has_value());
    ReadResource(mem, *named, bytes);
    CHECK(bytes == Bytes("CUSTOM_RES_DATA"));

    const uint32_t lower_va = WriteGuestName(mem, L"custom_res");
    CHECK(FindGuestResource(mem, base, lower_va, kRtRcdata, 0x0409).has_value());
    CHECK(FindGuestResource(mem, base, lower_va, kRtRcdata, 0x040C).has_value());

    CHECK(!FindGuestResource(mem, base, 999, kRtRcdata).has_value());
    CHECK(!FindGuestResource(mem, base, 101, kRtBitmap).has_value());
    CHECK(!FindGuestResource(mem, base, 101, kRtString).has_value());
    CHECK(!FindGuestResource(mem, 0x50000000u, 101, kRtRcdata).has_value());
}

void TestStrings(GuestMemory& mem, uint32_t base) {
    const auto probe = LoadGuestString(mem, base, 1);
    CHECK(probe.has_value());
    CHECK(*probe == L"CeDiffProbeStr");
    CHECK(probe->size() == 14);

    const auto hello = LoadGuestString(mem, base, 2, 0x0409);
    CHECK(hello.has_value());
    CHECK(*hello == L"Hello");

    const auto fallback = LoadGuestString(mem, base, 1, 0x040C);
    CHECK(fallback.has_value());
    CHECK(*fallback == L"CeDiffProbeStr");

    CHECK(!LoadGuestString(mem, base, 0).has_value());
    CHECK(!LoadGuestString(mem, base, 3).has_value());
    CHECK(!LoadGuestString(mem, base, 17).has_value());
}

}  // namespace

int main() {
    GuestMemory mem;
    const std::vector<uint8_t> rsrc = BuildResources();
    const uint32_t base = WritePeImage(mem, rsrc);
    TestFindResource(mem, base);
    TestStrings(mem, base);
    std::puts("Guest resource passed");
}
