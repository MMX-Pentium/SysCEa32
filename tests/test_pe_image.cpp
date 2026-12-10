#include "pe_image.h"
#include "wce_pe_patcher.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#if !defined(_WIN32)
static_assert(sizeof(IMAGE_DOS_HEADER) == 64, "IMAGE_DOS_HEADER size mismatch");
static_assert(sizeof(IMAGE_NT_HEADERS32) == 248, "IMAGE_NT_HEADERS32 size mismatch");
static_assert(sizeof(IMAGE_NT_HEADERS64) == 264, "IMAGE_NT_HEADERS64 size mismatch");
static_assert(sizeof(IMAGE_SECTION_HEADER) == 40, "IMAGE_SECTION_HEADER size mismatch");
static_assert(sizeof(IMAGE_IMPORT_DESCRIPTOR) == 20, "IMAGE_IMPORT_DESCRIPTOR size mismatch");
static_assert(sizeof(IMAGE_DELAYLOAD_DESCRIPTOR) == 32, "IMAGE_DELAYLOAD_DESCRIPTOR size mismatch");
static_assert(sizeof(IMAGE_DEBUG_DIRECTORY) == 28, "IMAGE_DEBUG_DIRECTORY size mismatch");
static_assert(sizeof(IMAGE_BASE_RELOCATION) == 8, "IMAGE_BASE_RELOCATION size mismatch");
static_assert(sizeof(IMAGE_COR20_HEADER) == 72, "IMAGE_COR20_HEADER size mismatch");
#endif

static int g_checks = 0;
static int g_failures = 0;

#define CHECK(cond)                                                     \
    do {                                                                \
        ++g_checks;                                                     \
        if (!(cond)) {                                                  \
            ++g_failures;                                               \
            std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        }                                                               \
    } while (0)

struct SynthPeOptions
{
    WORD machine = 0x01C0;
    WORD subsystem = IMAGE_SUBSYSTEM_WINDOWS_CE_GUI;
    WORD characteristics = 0x0002; // EXECUTABLE_IMAGE
    DWORD imageBase = 0x00010000u;
    DWORD entryRva = 0x1000u;
    DWORD textRawSize = 0x200u;
    DWORD textVirtSize = 0x20u;
    DWORD rdataRawSize = 0x400u;
    DWORD rdataVirtSize = 0x400u;
    DWORD comDescRva = 0;
    DWORD comDescSize = 0;
    DWORD exceptionRva = 0;
    DWORD exceptionSize = 0;
    DWORD boundImportRva = 0;
    DWORD boundImportSize = 0;
};

static std::vector<BYTE> BuildSyntheticPe32(const SynthPeOptions& opt)
{
    const DWORD fileAlign = 0x200u;
    const DWORD secAlign = 0x1000u;
    const DWORD headerSize = 0x200u;
    const DWORD textFileOff = headerSize;
    const DWORD rdataFileOff = textFileOff + opt.textRawSize;
    const DWORD totalFileSize = rdataFileOff + opt.rdataRawSize;

    std::vector<BYTE> buf(totalFileSize, 0);

    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(buf.data());
    dos->e_magic = IMAGE_DOS_SIGNATURE;
    dos->e_lfanew = 0x40;

    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS32*>(buf.data() + dos->e_lfanew);
    nt->Signature = IMAGE_NT_SIGNATURE;
    nt->FileHeader.Machine = opt.machine;
    nt->FileHeader.NumberOfSections = 2;
    nt->FileHeader.SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER32);
    nt->FileHeader.Characteristics = opt.characteristics;

    nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR32_MAGIC;
    nt->OptionalHeader.AddressOfEntryPoint = opt.entryRva;
    nt->OptionalHeader.ImageBase = opt.imageBase;
    nt->OptionalHeader.SectionAlignment = secAlign;
    nt->OptionalHeader.FileAlignment = fileAlign;
    nt->OptionalHeader.MajorOperatingSystemVersion = 4;
    nt->OptionalHeader.MajorSubsystemVersion = 4;
    nt->OptionalHeader.SizeOfImage = 0x3000u;
    nt->OptionalHeader.SizeOfHeaders = headerSize;
    nt->OptionalHeader.Subsystem = opt.subsystem;

    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION] = { opt.exceptionRva, opt.exceptionSize };
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT] = { opt.boundImportRva, opt.boundImportSize };
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR] = { opt.comDescRva, opt.comDescSize };

    IMAGE_SECTION_HEADER* secs = IMAGE_FIRST_SECTION(nt);
    std::memcpy(secs[0].Name, ".text\0\0\0", 8);
    secs[0].Misc.VirtualSize = opt.textVirtSize;
    secs[0].VirtualAddress = 0x1000u;
    secs[0].SizeOfRawData = opt.textRawSize;
    secs[0].PointerToRawData = textFileOff;
    secs[0].Characteristics = IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ;

    std::memcpy(secs[1].Name, ".rdata\0\0", 8);
    secs[1].Misc.VirtualSize = opt.rdataVirtSize;
    secs[1].VirtualAddress = 0x2000u;
    secs[1].SizeOfRawData = opt.rdataRawSize;
    secs[1].PointerToRawData = rdataFileOff;
    secs[1].Characteristics = IMAGE_SCN_MEM_READ;

    return buf;
}

static void TestDllTransformSupportedMachines()
{
    // ARMv4 (0x01C0) with A32 entry point (bit0 == 0)
    {
        SynthPeOptions opt;
        opt.machine = 0x01C0;
        opt.characteristics = IMAGE_FILE_DLL | 0x0002;
        opt.entryRva = 0x1000u;
        std::vector<BYTE> buf = BuildSyntheticPe32(opt);
        WcePeTransformInfo info;
        CHECK(WceTransformWinCeDllPe(buf, info));
        CHECK(info.status == WcePeTransformStatus::Transformed);
        CHECK(info.origMachine == 0x01C0);
        CHECK(info.origSubsys == IMAGE_SUBSYSTEM_WINDOWS_CE_GUI);
        CHECK(info.trampMode == 1);
        auto* nt = reinterpret_cast<IMAGE_NT_HEADERS32*>(buf.data() + 0x40);
        CHECK(nt->FileHeader.Machine == IMAGE_FILE_MACHINE_ARMNT);
        CHECK(nt->OptionalHeader.Subsystem == IMAGE_SUBSYSTEM_WINDOWS_GUI);
        CHECK((nt->OptionalHeader.AddressOfEntryPoint & 1u) == 1u);
    }

    // ARMv4I (0x01C2) with Thumb entry point (bit0 == 1)
    {
        SynthPeOptions opt;
        opt.machine = 0x01C2;
        opt.characteristics = IMAGE_FILE_DLL | 0x0002;
        opt.entryRva = 0x1001u;
        std::vector<BYTE> buf = BuildSyntheticPe32(opt);
        WcePeTransformInfo info;
        CHECK(WceTransformWinCeDllPe(buf, info));
        CHECK(info.status == WcePeTransformStatus::Transformed);
        CHECK(info.origMachine == 0x01C2);
        CHECK(info.trampMode == 0);
        auto* nt = reinterpret_cast<IMAGE_NT_HEADERS32*>(buf.data() + 0x40);
        CHECK(nt->FileHeader.Machine == IMAGE_FILE_MACHINE_ARMNT);
        CHECK(nt->OptionalHeader.AddressOfEntryPoint == 0x1001u);
    }

    // ARMNT + CE Subsystem (0x01C4 + Subsys 9)
    {
        SynthPeOptions opt;
        opt.machine = 0x01C4;
        opt.subsystem = IMAGE_SUBSYSTEM_WINDOWS_CE_GUI;
        opt.characteristics = IMAGE_FILE_DLL | 0x0002;
        opt.entryRva = 0x1001u;
        std::vector<BYTE> buf = BuildSyntheticPe32(opt);
        WcePeTransformInfo info;
        CHECK(WceTransformWinCeDllPe(buf, info));
        CHECK(info.status == WcePeTransformStatus::Transformed);
        auto* nt = reinterpret_cast<IMAGE_NT_HEADERS32*>(buf.data() + 0x40);
        CHECK(nt->FileHeader.Machine == IMAGE_FILE_MACHINE_ARMNT);
        CHECK(nt->OptionalHeader.Subsystem == IMAGE_SUBSYSTEM_WINDOWS_GUI);
    }
}

static void TestDllTransformRejectsNonArmWce()
{
    const WORD nonArmMachines[] = { 0x014C /*x86*/, 0x0166 /*MIPS*/, 0x01A2 /*SH3*/, 0x01A6 /*SH4*/ };
    for (WORD m : nonArmMachines)
    {
        SynthPeOptions opt;
        opt.machine = m;
        opt.subsystem = IMAGE_SUBSYSTEM_WINDOWS_CE_GUI;
        opt.characteristics = IMAGE_FILE_DLL | 0x0002;
        std::vector<BYTE> buf = BuildSyntheticPe32(opt);
        WcePeTransformInfo info;
        CHECK(!WceTransformWinCeDllPe(buf, info));
        CHECK(info.status == WcePeTransformStatus::UnsupportedMachine);
        CHECK(info.origMachine == m);
        CHECK(info.origSubsys == IMAGE_SUBSYSTEM_WINDOWS_CE_GUI);
        auto* nt = reinterpret_cast<IMAGE_NT_HEADERS32*>(buf.data() + 0x40);
        CHECK(nt->FileHeader.Machine == m);
        CHECK(nt->OptionalHeader.Subsystem == IMAGE_SUBSYSTEM_WINDOWS_CE_GUI);
    }
}

static void TestDllTransformSkipsDesktopNonWce()
{
    const WORD desktopMachines[] = { IMAGE_FILE_MACHINE_ARMNT, 0x014Cu };
    for (WORD m : desktopMachines)
    {
        SynthPeOptions opt;
        opt.machine = m;
        opt.subsystem = IMAGE_SUBSYSTEM_WINDOWS_GUI;
        opt.characteristics = IMAGE_FILE_DLL | 0x0002;
        std::vector<BYTE> buf = BuildSyntheticPe32(opt);
        WcePeTransformInfo info;
        CHECK(!WceTransformWinCeDllPe(buf, info));
        CHECK(info.status == WcePeTransformStatus::NotWcePe);
    }

    // Non-MZ / non-PE file must be classified as NotWcePe (skipped, not failed)
    {
        std::vector<BYTE> nonPe(128, 0xCC);
        WcePeTransformInfo info;
        CHECK(!WceTransformWinCeDllPe(nonPe, info));
        CHECK(info.status == WcePeTransformStatus::NotWcePe);
    }
}

// Helper: populate .rdata (RVA 0x2000, fileOff 0x400) with 4 import descriptors:
//   0: "shcore.dll" (name at 0x2100) + UPX-style empty IAT at 0x2200 seeded from ILT at 0x2180 (2 thunks)
//      plus sentinel 0xDEADBEEF immediately after the 2 IAT slots at 0x2208
//   1: "COREDLL.dll" (built-in shim, excluded from directImports)
//   2: "custom_dep.dll" (non-shim, included in directImports)
//   3: "shcore" (no .dll extension, rewritten to "wceshc")
static void PopulateTestImportsInRdata(std::vector<BYTE>& buf, IMAGE_NT_HEADERS32* nt, DWORD rdataFileOff)
{
    const DWORD rdataRva = 0x2000u;
    auto atRva = [&](DWORD rva) -> BYTE* { return buf.data() + rdataFileOff + (rva - rdataRva); };

    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT] = { 0x2000u, 5 * sizeof(IMAGE_IMPORT_DESCRIPTOR) };

    const char* n0 = "shcore.dll";
    const char* n1 = "COREDLL.dll";
    const char* n2 = "custom_dep.dll";
    const char* n3 = "shcore";
    std::memcpy(atRva(0x2100u), n0, std::strlen(n0) + 1);
    std::memcpy(atRva(0x2120u), n1, std::strlen(n1) + 1);
    std::memcpy(atRva(0x2140u), n2, std::strlen(n2) + 1);
    std::memcpy(atRva(0x2160u), n3, std::strlen(n3) + 1);

    // ILT for desc 0: 2 ordinal imports + 0 terminator
    WriteU32LE(atRva(0x2180u), 0x80000001u);
    WriteU32LE(atRva(0x2184u), 0x80000002u);
    WriteU32LE(atRva(0x2188u), 0u);

    // Empty IAT for desc 0 (UPX style) followed directly by sentinel 0xDEADBEEF
    WriteU32LE(atRva(0x2200u), 0u);
    WriteU32LE(atRva(0x2204u), 0u);
    WriteU32LE(atRva(0x2208u), 0xDEADBEEFu);

    auto* d = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(atRva(0x2000u));
    d[0].OriginalFirstThunk = 0x2180u;
    d[0].Name = 0x2100u;
    d[0].FirstThunk = 0x2200u;

    d[1].Name = 0x2120u;
    d[2].Name = 0x2140u;
    d[3].Name = 0x2160u;
}

static void TestDllUpxIatAndShcoreRewrite()
{
    SynthPeOptions opt;
    opt.machine = 0x01C0;
    opt.characteristics = IMAGE_FILE_DLL | 0x0002;
    std::vector<BYTE> buf = BuildSyntheticPe32(opt);
    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS32*>(buf.data() + 0x40);
    PopulateTestImportsInRdata(buf, nt, 0x400u);

    WcePeTransformInfo info;
    CHECK(WceTransformWinCeDllPe(buf, info));
    CHECK(info.status == WcePeTransformStatus::Transformed);

    const DWORD rdataFileOff = 0x400u;
    CHECK(std::memcmp(buf.data() + rdataFileOff + 0x100u, "wceshc.dll", 11) == 0);
    CHECK(std::memcmp(buf.data() + rdataFileOff + 0x160u, "wceshc", 7) == 0);
    CHECK(ReadU32LE(buf.data() + rdataFileOff + 0x200u) == 0x80000001u);
    CHECK(ReadU32LE(buf.data() + rdataFileOff + 0x204u) == 0x80000002u);
    CHECK(ReadU32LE(buf.data() + rdataFileOff + 0x208u) == 0xDEADBEEFu);

    CHECK(info.directImports.size() == 1);
    if (!info.directImports.empty())
        CHECK(info.directImports[0] == L"custom_dep.dll");
}

static void TestExeParseFlattenAndPatch()
{
    // Non-ARM EXE must be rejected when enforceArmOnly == true
    for (WORD badMachine : { WORD(0x014C), WORD(0x0166), WORD(0x01A6) })
    {
        SynthPeOptions opt;
        opt.machine = badMachine;
        std::vector<BYTE> buf = BuildSyntheticPe32(opt);
        LoadedPeImage img;
        int err = 0;
        CHECK(!ParseAndFlattenPeImage(buf.data(), buf.size(), true, img, PeLogFn(), err));
        CHECK(err == ERROR_IMAGE_MACHINE_TYPE_MISMATCH);
    }

    // CLR assembly must be rejected with ERROR_NOT_SUPPORTED
    {
        SynthPeOptions opt;
        opt.machine = 0x01C0;
        opt.comDescRva = 0x2300u;
        opt.comDescSize = sizeof(IMAGE_COR20_HEADER);
        std::vector<BYTE> buf = BuildSyntheticPe32(opt);
        auto* cor = reinterpret_cast<IMAGE_COR20_HEADER*>(buf.data() + 0x400u + 0x300u);
        cor->cb = sizeof(IMAGE_COR20_HEADER);
        cor->Flags = 1u;
        LoadedPeImage img;
        int err = 0;
        CHECK(!ParseAndFlattenPeImage(buf.data(), buf.size(), true, img, PeLogFn(), err));
        CHECK(err == ERROR_NOT_SUPPORTED);
    }

    // Valid ARMv4 WinCE EXE: flatten + patch
    {
        SynthPeOptions opt;
        opt.machine = 0x01C0;
        opt.exceptionRva = 0x2300u;
        opt.exceptionSize = 16u;
        opt.boundImportRva = 0x2320u;
        opt.boundImportSize = 8u;
        std::vector<BYTE> buf = BuildSyntheticPe32(opt);
        auto* fileNt = reinterpret_cast<IMAGE_NT_HEADERS32*>(buf.data() + 0x40);
        PopulateTestImportsInRdata(buf, fileNt, 0x400u);

        LoadedPeImage img;
        int err = 0;
        CHECK(ParseAndFlattenPeImage(buf.data(), buf.size(), true, img, PeLogFn(), err));
        CHECK(err == 0);
        CHECK(img.sizeOfImage == 0x3000u);

        auto* memNt = reinterpret_cast<IMAGE_NT_HEADERS32*>(img.image.data() + img.e_lfanew);
        CHECK(PatchWcePe32Image(memNt, img.image.data(), img.sizeOfImage, PeLogFn()));
        CHECK(memNt->FileHeader.Machine == IMAGE_FILE_MACHINE_ARMNT);
        CHECK(memNt->OptionalHeader.Subsystem == IMAGE_SUBSYSTEM_WINDOWS_GUI);
        CHECK(memNt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].VirtualAddress == 0);
        CHECK(memNt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT].VirtualAddress == 0);
        CHECK(std::memcmp(img.image.data() + 0x2100u, "wceshc.dll", 11) == 0);
        CHECK(ReadU32LE(img.image.data() + 0x2200u) == 0x80000001u);
        CHECK(ReadU32LE(img.image.data() + 0x2204u) == 0x80000002u);
        CHECK(ReadU32LE(img.image.data() + 0x2208u) == 0xDEADBEEFu);

        std::vector<std::wstring> imports;
        CHECK(WceCollectImportsFromImage(img.image.data(), img.sizeOfImage, &memNt->OptionalHeader, imports));
        CHECK(imports.size() == 1);
        if (!imports.empty())
            CHECK(imports[0] == L"custom_dep.dll");
    }
}

static void TestBuiltInShimImportRewrites()
{
    const struct { const char* source; const char* expected; bool builtIn; } cases[] = {
        { "shcore.dll", "wceshc.dll", true },
        { "shcore", "wceshc", true },
        { "iphlpapi.dll", "wceiphlp.dll", true },
        { "iphlpapi", "wceiphlp", true },
        { "wininet.dll", "wceinet.dll", true },
        { "wininet", "wceinet", true },
        { "IpHlPaPi.DlL", "wceiphlp.dll", true },
        { "IPHLPAPI", "wceiphlp", true },
        { "WiNiNeT.DlL", "wceinet.dll", true },
        { "WININET", "wceinet", true },
        { "wceiphlp.dll", "wceiphlp.dll", true },
        { "wceiphlp", "wceiphlp", true },
        { "wceinet.dll", "wceinet.dll", true },
        { "wceinet", "wceinet", true },
        { "ceshell.dll", "ceshell.dll", true },
        { "CESHELL", "CESHELL", true },
        { "cellcore.dll", "cellcore.dll", true },
        { "CELLCORE", "CELLCORE", true },
        { "shlwapi.dll", "wceshlw.dll", true },
        { "shlwapi", "wceshlw", true },
        { "ShLwApi.DlL", "wceshlw.dll", true },
        { "SHLWAPI", "wceshlw", true },
        { "wceshlw.dll", "wceshlw.dll", true },
        { "wceshlw", "wceshlw", true },
        { "ole32.dll", "wce32.dll", true },
        { "ole32", "wce32", true },
        { "Ole32.DlL", "wce32.dll", true },
        { "OLE32", "wce32", true },
        { "wce32.dll", "wce32.dll", true },
        { "wce32", "wce32", true },
        { "oleaut32.dll", "wceoleau.dll", true },
        { "oleaut32", "wceoleau", true },
        { "OleAut32.DlL", "wceoleau.dll", true },
        { "OLEAUT32", "wceoleau", true },
        { "wceoleau.dll", "wceoleau.dll", true },
        { "wceoleau", "wceoleau", true },
        { "urlmon.dll", "wceurl.dll", true },
        { "urlmon", "wceurl", true },
        { "UrlMon.DlL", "wceurl.dll", true },
        { "URLMON", "wceurl", true },
        { "wceurl.dll", "wceurl.dll", true },
        { "wceurl", "wceurl", true },
        { "iphlpapi.dll.extra", "iphlpapi.dll.extra", false },
        { "wininet2.dll", "wininet2.dll", false },
        { "ole32x.dll", "ole32x.dll", false },
        { "shlwapi2.dll", "shlwapi2.dll", false },
        { "oleaut32x.dll", "oleaut32x.dll", false },
        { "urlmon2.dll", "urlmon2.dll", false }
    };

    for (const auto& test : cases)
    {
        for (bool isDll : { true, false })
        {
            SynthPeOptions opt;
            opt.entryRva = 0x1001u;
            if (isDll) opt.characteristics |= IMAGE_FILE_DLL;
            std::vector<BYTE> buf = BuildSyntheticPe32(opt);
            auto* nt = reinterpret_cast<IMAGE_NT_HEADERS32*>(buf.data() + 0x40);
            nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT] =
                { 0x2000u, 2 * sizeof(IMAGE_IMPORT_DESCRIPTOR) };
            auto* desc = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(buf.data() + 0x400u);
            desc->Name = 0x2100u;
            const size_t length = std::strlen(test.source);
            std::memcpy(buf.data() + 0x500u, test.source, length + 1);
            buf[0x4FFu] = buf[0x501u + length] = 0xA5;

            std::vector<std::wstring> imports;
            LoadedPeImage img;
            const BYTE* name = nullptr;
            if (isDll)
            {
                WcePeTransformInfo info;
                const size_t fileSize = buf.size();
                CHECK(WceTransformWinCeDllPe(buf, info));
                CHECK(buf.size() == fileSize);
                imports = info.directImports;
                name = buf.data() + 0x500u;
                desc = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(buf.data() + 0x400u);
            }
            else
            {
                // Exercise the host-testable EXE loading path used by the launcher.
                int err = 0;
                CHECK(ParseAndFlattenPeImage(buf.data(), buf.size(), true, img, PeLogFn(), err));
                CHECK(err == 0);
                auto* memNt = reinterpret_cast<IMAGE_NT_HEADERS32*>(img.image.data() + img.e_lfanew);
                CHECK(PatchWcePe32Image(memNt, img.image.data(), img.sizeOfImage));
                CHECK(WceCollectImportsFromImage(img.image.data(), img.sizeOfImage,
                    &memNt->OptionalHeader, imports));
                name = img.image.data() + 0x2100u;
                desc = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(img.image.data() + 0x2000u);
            }
            CHECK(desc->Name == 0x2100u);
            CHECK(std::memcmp(name, test.expected, length + 1) == 0);
            CHECK(name[-1] == 0xA5);
            CHECK(name[length + 1] == 0xA5);
            CHECK(imports.size() == (test.builtIn ? 0u : 1u));
            if (!test.builtIn && !imports.empty())
                CHECK(imports[0] == std::wstring(test.source, test.source + length));
        }
    }
}

static void TestBuiltInShimNames()
{
    const struct { const wchar_t* name; const wchar_t* canonical; } redirects[] = {
        { L"shcore", L"wceshc.dll" },
        { L"wceshc", L"wceshc.dll" },
        { L"iphlpapi", L"wceiphlp.dll" },
        { L"wceiphlp", L"wceiphlp.dll" },
        { L"wininet", L"wceinet.dll" },
        { L"wceinet", L"wceinet.dll" },
        { L"shlwapi", L"wceshlw.dll" },
        { L"wceshlw", L"wceshlw.dll" },
        { L"ole32", L"wce32.dll" },
        { L"wce32", L"wce32.dll" },
        { L"oleaut32", L"wceoleau.dll" },
        { L"wceoleau", L"wceoleau.dll" },
        { L"urlmon", L"wceurl.dll" },
        { L"wceurl", L"wceurl.dll" }
    };
    for (const auto& redirect : redirects)
        for (const wchar_t* ext : { L"", L".dll", L".DLL" })
        {
            std::wstring name = std::wstring(redirect.name) + ext;
            for (wchar_t& c : name) c = towupper(c);
            CHECK(WcePeIsBuiltInShim(name));
            const wchar_t* canonical = WcePeRedirectShimName(name);
            CHECK(canonical && std::wstring(canonical) == redirect.canonical);
        }
    for (const wchar_t* name : { L"urlmon.dll", L"urlmon", L"UrlMon.DlL", L"URLMON",
        L"wceurl.dll", L"wceurl" })
    {
        CHECK(WcePeIsBuiltInShim(name));
        const wchar_t* canonical = WcePeRedirectShimName(name);
        CHECK(canonical && std::wstring(canonical) == L"wceurl.dll");
    }
    for (const wchar_t* name : { L"ceshell", L"CESHELL.DLL", L"cellcore", L"CELLCORE.DLL", L"commdlg", L"COMMDLG.DLL", L"doclist", L"DOCLIST.DLL" })
        CHECK(WcePeIsBuiltInShim(name));
    for (const wchar_t* name : { L"", L"iphlpapi.dll.extra", L"wininet2.dll", L"ceshell.exe",
        L"ole32x.dll", L"shlwapi2.dll", L"oleaut32x.dll", L"urlmon2.dll" })
    {
        CHECK(!WcePeIsBuiltInShim(name));
        CHECK(!WcePeRedirectShimName(name));
    }

    // A matching prefix without a terminator inside the available bytes is unchanged.
    char bounded[] = "iphlpapi.dllX";
    CHECK(!WcePeRewriteImportDllName(bounded, 12));
    CHECK(std::strcmp(bounded, "iphlpapi.dllX") == 0);
}

static WORD EncodeThumbMovHw1Test(bool movt, WORD imm16)
{
    return (WORD)((movt ? 0xF2C0u : 0xF240u) | (((imm16 >> 11) & 1u) << 10) | ((imm16 >> 12) & 0xFu));
}

static WORD EncodeThumbMovHw2Test(WORD imm16, unsigned rd)
{
    return (WORD)((((imm16 >> 8) & 0x7u) << 12) | ((rd & 0xFu) << 8) | (imm16 & 0xFFu));
}

static void TestBaseRelocations()
{
    std::vector<BYTE> img(0x2000u, 0);
    const ULONGLONG preferred = 0x00010000ull;
    const ULONGLONG remote = 0x00450000ull;
    const DWORD delta32 = (DWORD)(remote - preferred); // 0x00440000

    // Targets at 0x1000..
    WriteU16LE(img.data() + 0x1000u, 0x0001u);               // HIGH: -> 0x0001 + 0x0044 = 0x0045
    WriteU16LE(img.data() + 0x1004u, 0x0001u);               // HIGHADJ with low 0x1234 -> (0x00011234 + 0x00440000 + 0x8000) >> 16 = 0x0045
    WriteU32LE(img.data() + 0x1008u, 0x00012345u);           // HIGHLOW -> 0x00452345

    // THUMB_MOV32 at 0x1010: r3 = 0x00015678
    WriteU16LE(img.data() + 0x1010u, EncodeThumbMovHw1Test(false, 0x5678u));
    WriteU16LE(img.data() + 0x1012u, EncodeThumbMovHw2Test(0x5678u, 3));
    WriteU16LE(img.data() + 0x1014u, EncodeThumbMovHw1Test(true, 0x0001u));
    WriteU16LE(img.data() + 0x1016u, EncodeThumbMovHw2Test(0x0001u, 3));

    // ARM_MOV32 at 0x1020: r5 = 0x0001ABCD (cond = 0xE)
    auto encArm = [](DWORD op, WORD imm16, unsigned rd) -> DWORD {
        return 0xE0000000u | op | (((DWORD)((imm16 >> 12) & 0xFu)) << 16) | ((rd & 0xFu) << 12) | (imm16 & 0xFFFu);
    };
    WriteU32LE(img.data() + 0x1020u, encArm(0x03000000u, 0xABCDu, 5));
    WriteU32LE(img.data() + 0x1024u, encArm(0x03400000u, 0x0001u, 5));

    // Build relocation block at RVA 0x0400
    std::vector<WORD> entries = {
        (WORD)((IMAGE_REL_BASED_HIGH << 12) | 0x000u),
        (WORD)((IMAGE_REL_BASED_HIGHADJ << 12) | 0x004u),
        0x1234u,
        (WORD)((IMAGE_REL_BASED_HIGHLOW << 12) | 0x008u),
        (WORD)((IMAGE_REL_BASED_THUMB_MOV32 << 12) | 0x010u),
        (WORD)((IMAGE_REL_BASED_ARM_MOV32 << 12) | 0x020u),
        (WORD)(IMAGE_REL_BASED_ABSOLUTE << 12)
    };
    const DWORD dirRva = 0x0400u;
    const DWORD blockSize = (DWORD)(sizeof(IMAGE_BASE_RELOCATION) + entries.size() * sizeof(WORD));
    auto* blk = reinterpret_cast<IMAGE_BASE_RELOCATION*>(img.data() + dirRva);
    blk->VirtualAddress = 0x1000u;
    blk->SizeOfBlock = blockSize;
    std::memcpy(img.data() + dirRva + sizeof(IMAGE_BASE_RELOCATION), entries.data(), entries.size() * sizeof(WORD));

    BaseRelocCounts counts = {};
    CHECK(ApplyBaseRelocations(img.data(), img.size(), dirRva, blockSize, preferred, remote, &counts));
    CHECK(counts.high == 1);
    CHECK(counts.highAdj == 1);
    CHECK(counts.highlow == 1);
    CHECK(counts.thumbMov32 == 1);
    CHECK(counts.armMov32 == 1);
    CHECK(counts.absolute == 1);
    CHECK(counts.unknown == 0);

    CHECK(ReadU16LE(img.data() + 0x1000u) == 0x0045u);
    CHECK(ReadU16LE(img.data() + 0x1004u) == 0x0045u);
    CHECK(ReadU32LE(img.data() + 0x1008u) == (0x00012345u + delta32));

    // Check THUMB_MOV32 patched value == 0x00455678 in r3
    CHECK(ReadU16LE(img.data() + 0x1010u) == EncodeThumbMovHw1Test(false, 0x5678u));
    CHECK(ReadU16LE(img.data() + 0x1012u) == EncodeThumbMovHw2Test(0x5678u, 3));
    CHECK(ReadU16LE(img.data() + 0x1014u) == EncodeThumbMovHw1Test(true, 0x0045u));
    CHECK(ReadU16LE(img.data() + 0x1016u) == EncodeThumbMovHw2Test(0x0045u, 3));

    // Check ARM_MOV32 patched value == 0x0045ABCD in r5
    CHECK(ReadU32LE(img.data() + 0x1020u) == encArm(0x03000000u, 0xABCDu, 5));
    CHECK(ReadU32LE(img.data() + 0x1024u) == encArm(0x03400000u, 0x0045u, 5));
}

int main()
{
    TestDllTransformSupportedMachines();
    TestDllTransformRejectsNonArmWce();
    TestDllTransformSkipsDesktopNonWce();
    TestDllUpxIatAndShcoreRewrite();
    TestExeParseFlattenAndPatch();
    TestBuiltInShimImportRewrites();
    TestBuiltInShimNames();
    TestBaseRelocations();

    std::printf("test_pe_image: %d checks, %d failures\n", g_checks, g_failures);
    return g_failures == 0 ? 0 : 1;
}
