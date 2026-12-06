#pragma once

// Portable PE32/PE32+ structure definitions for host (non-Windows) unit tests.
// Field layouts match WinNT/Win32 LLP64 definitions regardless of host LP64.

#if !defined(_WIN32)

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <strings.h>
#include <wchar.h>

using BYTE = uint8_t;
using WORD = uint16_t;
using DWORD = uint32_t;
using LONG = int32_t;
using INT32 = int32_t;
using ULONGLONG = uint64_t;
using ULONG_PTR = uintptr_t;
using SIZE_T = size_t;
using PVOID = void*;
using BOOL = int;

#ifndef TRUE
#define TRUE 1
#endif
#ifndef FALSE
#define FALSE 0
#endif

#ifndef SecureZeroMemory
#define SecureZeroMemory(ptr, cnt) std::memset((ptr), 0, (cnt))
#endif

inline int _stricmp(const char* a, const char* b) { return ::strcasecmp(a, b); }
inline int _strnicmp(const char* a, const char* b, size_t n) { return ::strncasecmp(a, b, n); }
inline int _wcsicmp(const wchar_t* a, const wchar_t* b) { return ::wcscasecmp(a, b); }

static constexpr WORD IMAGE_DOS_SIGNATURE = 0x5A4D;
static constexpr DWORD IMAGE_NT_SIGNATURE = 0x00004550u;
static constexpr WORD IMAGE_NT_OPTIONAL_HDR32_MAGIC = 0x010Bu;
static constexpr WORD IMAGE_NT_OPTIONAL_HDR64_MAGIC = 0x020Bu;

static constexpr WORD IMAGE_FILE_MACHINE_ARMNT = 0x01C4u;
static constexpr WORD IMAGE_SUBSYSTEM_WINDOWS_GUI = 2u;
static constexpr WORD IMAGE_SUBSYSTEM_WINDOWS_CE_GUI = 9u;

static constexpr WORD IMAGE_FILE_RELOCS_STRIPPED = 0x0001u;
static constexpr WORD IMAGE_FILE_DLL = 0x2000u;

static constexpr WORD IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE = 0x0040u;
static constexpr WORD IMAGE_DLLCHARACTERISTICS_NX_COMPAT = 0x0100u;
static constexpr WORD IMAGE_DLLCHARACTERISTICS_GUARD_CF = 0x4000u;

static constexpr int IMAGE_NUMBEROF_DIRECTORY_ENTRIES = 16;
static constexpr unsigned IMAGE_DIRECTORY_ENTRY_EXPORT = 0;
static constexpr unsigned IMAGE_DIRECTORY_ENTRY_IMPORT = 1;
static constexpr unsigned IMAGE_DIRECTORY_ENTRY_RESOURCE = 2;
static constexpr unsigned IMAGE_DIRECTORY_ENTRY_EXCEPTION = 3;
static constexpr unsigned IMAGE_DIRECTORY_ENTRY_SECURITY = 4;
static constexpr unsigned IMAGE_DIRECTORY_ENTRY_BASERELOC = 5;
static constexpr unsigned IMAGE_DIRECTORY_ENTRY_DEBUG = 6;
static constexpr unsigned IMAGE_DIRECTORY_ENTRY_TLS = 9;
static constexpr unsigned IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT = 11;
static constexpr unsigned IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT = 13;
static constexpr unsigned IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR = 14;

static constexpr int IMAGE_SIZEOF_SHORT_NAME = 8;
static constexpr DWORD IMAGE_SCN_CNT_CODE = 0x00000020u;
static constexpr DWORD IMAGE_SCN_MEM_EXECUTE = 0x20000000u;
static constexpr DWORD IMAGE_SCN_MEM_READ = 0x40000000u;

static constexpr unsigned IMAGE_REL_BASED_ABSOLUTE = 0;
static constexpr unsigned IMAGE_REL_BASED_HIGH = 1;
static constexpr unsigned IMAGE_REL_BASED_LOW = 2;
static constexpr unsigned IMAGE_REL_BASED_HIGHLOW = 3;
static constexpr unsigned IMAGE_REL_BASED_HIGHADJ = 4;
static constexpr unsigned IMAGE_REL_BASED_ARM_MOV32 = 5;
static constexpr unsigned IMAGE_REL_BASED_THUMB_MOV32 = 7;
static constexpr unsigned IMAGE_REL_BASED_DIR64 = 10;

static constexpr int ERROR_NOT_ENOUGH_MEMORY = 8;
static constexpr int ERROR_NOT_SUPPORTED = 50;
static constexpr int ERROR_BAD_EXE_FORMAT = 193;
static constexpr int ERROR_IMAGE_MACHINE_TYPE_MISMATCH = 4750;

#pragma pack(push, 1)
struct IMAGE_DOS_HEADER
{
    WORD e_magic;
    WORD e_cblp;
    WORD e_cp;
    WORD e_crlc;
    WORD e_cparhdr;
    WORD e_minalloc;
    WORD e_maxalloc;
    WORD e_ss;
    WORD e_sp;
    WORD e_csum;
    WORD e_ip;
    WORD e_cs;
    WORD e_lfarlc;
    WORD e_ovno;
    WORD e_res[4];
    WORD e_oemid;
    WORD e_oeminfo;
    WORD e_res2[10];
    LONG e_lfanew;
};

struct IMAGE_FILE_HEADER
{
    WORD Machine;
    WORD NumberOfSections;
    DWORD TimeDateStamp;
    DWORD PointerToSymbolTable;
    DWORD NumberOfSymbols;
    WORD SizeOfOptionalHeader;
    WORD Characteristics;
};

struct IMAGE_DATA_DIRECTORY
{
    DWORD VirtualAddress;
    DWORD Size;
};

struct IMAGE_OPTIONAL_HEADER32
{
    WORD Magic;
    BYTE MajorLinkerVersion;
    BYTE MinorLinkerVersion;
    DWORD SizeOfCode;
    DWORD SizeOfInitializedData;
    DWORD SizeOfUninitializedData;
    DWORD AddressOfEntryPoint;
    DWORD BaseOfCode;
    DWORD BaseOfData;
    DWORD ImageBase;
    DWORD SectionAlignment;
    DWORD FileAlignment;
    WORD MajorOperatingSystemVersion;
    WORD MinorOperatingSystemVersion;
    WORD MajorImageVersion;
    WORD MinorImageVersion;
    WORD MajorSubsystemVersion;
    WORD MinorSubsystemVersion;
    DWORD Win32VersionValue;
    DWORD SizeOfImage;
    DWORD SizeOfHeaders;
    DWORD CheckSum;
    WORD Subsystem;
    WORD DllCharacteristics;
    DWORD SizeOfStackReserve;
    DWORD SizeOfStackCommit;
    DWORD SizeOfHeapReserve;
    DWORD SizeOfHeapCommit;
    DWORD LoaderFlags;
    DWORD NumberOfRvaAndSizes;
    IMAGE_DATA_DIRECTORY DataDirectory[IMAGE_NUMBEROF_DIRECTORY_ENTRIES];
};

struct IMAGE_NT_HEADERS32
{
    DWORD Signature;
    IMAGE_FILE_HEADER FileHeader;
    IMAGE_OPTIONAL_HEADER32 OptionalHeader;
};

struct IMAGE_OPTIONAL_HEADER64
{
    WORD Magic;
    BYTE MajorLinkerVersion;
    BYTE MinorLinkerVersion;
    DWORD SizeOfCode;
    DWORD SizeOfInitializedData;
    DWORD SizeOfUninitializedData;
    DWORD AddressOfEntryPoint;
    DWORD BaseOfCode;
    ULONGLONG ImageBase;
    DWORD SectionAlignment;
    DWORD FileAlignment;
    WORD MajorOperatingSystemVersion;
    WORD MinorOperatingSystemVersion;
    WORD MajorImageVersion;
    WORD MinorImageVersion;
    WORD MajorSubsystemVersion;
    WORD MinorSubsystemVersion;
    DWORD Win32VersionValue;
    DWORD SizeOfImage;
    DWORD SizeOfHeaders;
    DWORD CheckSum;
    WORD Subsystem;
    WORD DllCharacteristics;
    ULONGLONG SizeOfStackReserve;
    ULONGLONG SizeOfStackCommit;
    ULONGLONG SizeOfHeapReserve;
    ULONGLONG SizeOfHeapCommit;
    DWORD LoaderFlags;
    DWORD NumberOfRvaAndSizes;
    IMAGE_DATA_DIRECTORY DataDirectory[IMAGE_NUMBEROF_DIRECTORY_ENTRIES];
};

struct IMAGE_NT_HEADERS64
{
    DWORD Signature;
    IMAGE_FILE_HEADER FileHeader;
    IMAGE_OPTIONAL_HEADER64 OptionalHeader;
};

struct IMAGE_SECTION_HEADER
{
    BYTE Name[IMAGE_SIZEOF_SHORT_NAME];
    union
    {
        DWORD PhysicalAddress;
        DWORD VirtualSize;
    } Misc;
    DWORD VirtualAddress;
    DWORD SizeOfRawData;
    DWORD PointerToRawData;
    DWORD PointerToRelocations;
    DWORD PointerToLinenumbers;
    WORD NumberOfRelocations;
    WORD NumberOfLinenumbers;
    DWORD Characteristics;
};

struct IMAGE_IMPORT_DESCRIPTOR
{
    union
    {
        DWORD Characteristics;
        DWORD OriginalFirstThunk;
    };
    DWORD TimeDateStamp;
    DWORD ForwarderChain;
    DWORD Name;
    DWORD FirstThunk;
};

struct IMAGE_DELAYLOAD_DESCRIPTOR
{
    union
    {
        DWORD AllAttributes;
        struct
        {
            DWORD RvaBased : 1;
            DWORD ReservedAttributes : 31;
        };
    } Attributes;
    DWORD DllNameRVA;
    DWORD ModuleHandleRVA;
    DWORD ImportAddressTableRVA;
    DWORD ImportNameTableRVA;
    DWORD BoundImportAddressTableRVA;
    DWORD UnloadInformationTableRVA;
    DWORD TimeDateStamp;
};

struct IMAGE_DEBUG_DIRECTORY
{
    DWORD Characteristics;
    DWORD TimeDateStamp;
    WORD MajorVersion;
    WORD MinorVersion;
    DWORD Type;
    DWORD SizeOfData;
    DWORD AddressOfRawData;
    DWORD PointerToRawData;
};

struct IMAGE_BASE_RELOCATION
{
    DWORD VirtualAddress;
    DWORD SizeOfBlock;
};

struct IMAGE_COR20_HEADER
{
    DWORD cb;
    WORD MajorRuntimeVersion;
    WORD MinorRuntimeVersion;
    IMAGE_DATA_DIRECTORY MetaData;
    DWORD Flags;
    union
    {
        DWORD EntryPointToken;
        DWORD EntryPointRVA;
    };
    IMAGE_DATA_DIRECTORY Resources;
    IMAGE_DATA_DIRECTORY StrongNameSignature;
    IMAGE_DATA_DIRECTORY CodeManagerTable;
    IMAGE_DATA_DIRECTORY VTableFixups;
    IMAGE_DATA_DIRECTORY ExportAddressTableJumps;
    IMAGE_DATA_DIRECTORY ManagedNativeHeader;
};
#pragma pack(pop)

using IMAGE_NT_HEADERS = IMAGE_NT_HEADERS32;
using PIMAGE_SECTION_HEADER = IMAGE_SECTION_HEADER*;

template <typename NtHdr>
inline IMAGE_SECTION_HEADER* IMAGE_FIRST_SECTION(NtHdr* nt)
{
    return reinterpret_cast<IMAGE_SECTION_HEADER*>(
        reinterpret_cast<BYTE*>(nt) + offsetof(NtHdr, OptionalHeader) + nt->FileHeader.SizeOfOptionalHeader);
}

template <typename NtHdr>
inline const IMAGE_SECTION_HEADER* IMAGE_FIRST_SECTION(const NtHdr* nt)
{
    return reinterpret_cast<const IMAGE_SECTION_HEADER*>(
        reinterpret_cast<const BYTE*>(nt) + offsetof(NtHdr, OptionalHeader) + nt->FileHeader.SizeOfOptionalHeader);
}

#endif
