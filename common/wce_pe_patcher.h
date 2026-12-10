#pragma once
#ifdef _WIN32
#include <windows.h>
#else
#include "wce_pe_portable_types.h"
#endif
#include <vector>
#include <string>
#include <cstring>
#include <cwctype>

enum class WcePeTransformStatus
{
    Transformed = 0,
    NotWcePe,
    UnsupportedMachine,
    InvalidPe
};

inline bool WcePeIsArmMachine(WORD machine)
{
    return machine == 0x01C0 || machine == 0x01C2 || machine == 0x01C4;
}

inline bool WcePeIsTransformableWinCe(WORD machine, WORD subsys)
{
    return machine == 0x01C0 || machine == 0x01C2 ||
        (machine == 0x01C4 && subsys == IMAGE_SUBSYSTEM_WINDOWS_CE_GUI);
}

inline bool WcePeIsUnsupportedWinCeArch(WORD machine, WORD subsys)
{
    return subsys == IMAGE_SUBSYSTEM_WINDOWS_CE_GUI && !WcePeIsArmMachine(machine);
}

struct WcePeTransformInfo
{
    WcePeTransformStatus status = WcePeTransformStatus::NotWcePe;
    WORD origMachine = 0;
    WORD origSubsys = 0;
    int trampMode = 0;
    std::vector<std::wstring> directImports;
};

struct WcePeShimRedirect
{
    const char* importName;
    const char* shimName;
    const wchar_t* wideImportName;
    const wchar_t* wideShimName;
};

static constexpr WcePeShimRedirect WCE_PE_SHIM_REDIRECTS[] = {
    { "shcore.dll", "wceshc.dll", L"shcore.dll", L"wceshc.dll" },
    { "iphlpapi.dll", "wceiphlp.dll", L"iphlpapi.dll", L"wceiphlp.dll" },
    { "wininet.dll", "wceinet.dll", L"wininet.dll", L"wceinet.dll" },
    { "shlwapi.dll", "wceshlw.dll", L"shlwapi.dll", L"wceshlw.dll" },
    { "ole32.dll", "wce32.dll", L"ole32.dll", L"wce32.dll" },
    { "oleaut32.dll", "wceoleau.dll", L"oleaut32.dll", L"wceoleau.dll" },
    { "urlmon.dll", "wceurl.dll", L"urlmon.dll", L"wceurl.dll" }
};

// Equal-length replacements preserve import RVAs, the terminator and adjacent data.
// Return the matched source name for logging (truncate it for extensionless imports).
inline const char* WcePeRewriteImportDllName(char* name, size_t available)
{
    for (const auto& redirect : WCE_PE_SHIM_REDIRECTS)
    {
        const size_t fullLength = strlen(redirect.importName);
        for (size_t length : { fullLength, fullLength - 4 })
            if (length < available && name[length] == '\0' &&
                _strnicmp(name, redirect.importName, length) == 0)
            {
                memcpy(name, redirect.shimName, length);
                return redirect.importName;
            }
    }
    return nullptr;
}

// Accept original and shim basenames, with or without .dll, in any case.
inline const wchar_t* WcePeRedirectShimName(std::wstring name)
{
    if (name.find(L'.') == std::wstring::npos) name += L".dll";
    for (const auto& redirect : WCE_PE_SHIM_REDIRECTS)
    {
        if (_wcsicmp(name.c_str(), redirect.wideImportName) == 0 ||
            _wcsicmp(name.c_str(), redirect.wideShimName) == 0)
            return redirect.wideShimName;
    }
    return nullptr;
}

inline bool WcePeIsBuiltInShim(std::wstring name)
{
    if (WcePeRedirectShimName(name)) return true;
    for (wchar_t& c : name) c = towlower(c);
    if (name.size() >= 4 && name.substr(name.size() - 4) == L".dll")
        name.resize(name.size() - 4);
    return name == L"coredll" || name == L"commctrl" || name == L"commdlg" ||
        name == L"doclist" || name == L"aygshell" || name == L"gx" ||
        name == L"ws2" || name == L"winsock" || name == L"toolhelp" ||
        name == L"ceshell" || name == L"cellcore";
}

inline bool WcePeRvaToOffset(const IMAGE_SECTION_HEADER* secs, WORD count,
    DWORD rva, size_t fileSize, size_t& offset)
{
    for (WORD i = 0; i < count; ++i)
    {
        const DWORD span = secs[i].Misc.VirtualSize > secs[i].SizeOfRawData
            ? secs[i].Misc.VirtualSize : secs[i].SizeOfRawData;
        if (rva >= secs[i].VirtualAddress && rva - secs[i].VirtualAddress < span)
        {
            DWORD delta = rva - secs[i].VirtualAddress;
            offset = static_cast<size_t>(secs[i].PointerToRawData) + delta;
            return delta < secs[i].SizeOfRawData && offset < fileSize;
        }
    }
    return false;
}

inline bool WceTransformWinCeDllPe(std::vector<BYTE>& buf, WcePeTransformInfo& outInfo)
{
    outInfo = WcePeTransformInfo();
    if (buf.size() < sizeof(IMAGE_DOS_HEADER)) return false;
    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(buf.data());
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew < 0 || (dos->e_lfanew & 3) ||
        static_cast<size_t>(dos->e_lfanew) + sizeof(IMAGE_NT_HEADERS32) > buf.size())
        return false;
    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS32*>(buf.data() + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE)
        return false;
    outInfo.origMachine = nt->FileHeader.Machine;
    if (nt->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC)
    {
        outInfo.status = WcePeTransformStatus::NotWcePe;
        return false;
    }
    if (nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR32_MAGIC)
        return false;
    outInfo.origSubsys = nt->OptionalHeader.Subsystem;
    if (WcePeIsUnsupportedWinCeArch(outInfo.origMachine, outInfo.origSubsys))
    {
        outInfo.status = WcePeTransformStatus::UnsupportedMachine;
        return false;
    }
    if (!WcePeIsTransformableWinCe(outInfo.origMachine, outInfo.origSubsys))
    {
        outInfo.status = WcePeTransformStatus::NotWcePe;
        return false;
    }
    outInfo.status = WcePeTransformStatus::InvalidPe;
    const WORD numSecs = nt->FileHeader.NumberOfSections;
    const size_t secOff = static_cast<size_t>(dos->e_lfanew) + sizeof(DWORD) +
        sizeof(IMAGE_FILE_HEADER) + nt->FileHeader.SizeOfOptionalHeader;
    if (nt->FileHeader.SizeOfOptionalHeader < sizeof(IMAGE_OPTIONAL_HEADER32) ||
        (secOff & 3) || secOff > buf.size() || static_cast<size_t>(numSecs) * sizeof(IMAGE_SECTION_HEADER) > buf.size() - secOff)
        return false;
    auto* secs = reinterpret_cast<IMAGE_SECTION_HEADER*>(buf.data() + secOff);

    const IMAGE_DATA_DIRECTORY impDir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    size_t impOff = 0;
    if (impDir.VirtualAddress && impDir.Size &&
        WcePeRvaToOffset(secs, numSecs, impDir.VirtualAddress, buf.size(), impOff))
    {
        const size_t impEnd = impDir.Size < buf.size() - impOff ? impOff + impDir.Size : buf.size();
        for (size_t pos = impOff; pos + sizeof(IMAGE_IMPORT_DESCRIPTOR) <= impEnd; pos += sizeof(IMAGE_IMPORT_DESCRIPTOR))
        {
            IMAGE_IMPORT_DESCRIPTOR descriptor;
            memcpy(&descriptor, buf.data() + pos, sizeof(descriptor));
            auto* desc = &descriptor;
            if (!desc->OriginalFirstThunk && !desc->FirstThunk && !desc->Name) break;
            size_t ilt = 0, iat = 0;
            if (desc->OriginalFirstThunk && desc->FirstThunk && desc->OriginalFirstThunk != desc->FirstThunk &&
                WcePeRvaToOffset(secs, numSecs, desc->OriginalFirstThunk, buf.size(), ilt) &&
                WcePeRvaToOffset(secs, numSecs, desc->FirstThunk, buf.size(), iat) && iat + 4 <= buf.size())
            {
                DWORD first = 0;
                memcpy(&first, buf.data() + iat, 4);
                if (!first)
                    for (size_t k = 0; ilt + k + 4 <= buf.size() && iat + k + 4 <= buf.size(); k += 4)
                    {
                        DWORD thunk = 0;
                        memcpy(&thunk, buf.data() + ilt + k, 4);
                        // Do not let the zero terminator overwrite adjacent data, such as a UPX OEP literal.
                        if (!thunk) break;
                        memcpy(buf.data() + iat + k, &thunk, 4);
                    }
            }
            size_t nameOff = 0;
            if (desc->Name && WcePeRvaToOffset(secs, numSecs, desc->Name, buf.size(), nameOff))
            {
                size_t len = 0;
                while (nameOff + len < buf.size() && len < 255 && buf[nameOff + len]) ++len;
                if (len && nameOff + len < buf.size() && !buf[nameOff + len])
                {
                    char* importName = reinterpret_cast<char*>(buf.data() + nameOff);
                    WcePeRewriteImportDllName(importName, len + 1);
                    std::string name(importName, len);
                    std::wstring wide;
                    for (unsigned char c : name) wide.push_back(c);
                    if (!WcePeIsBuiltInShim(wide))
                    {
                        bool found = false;
                        for (const auto& dep : outInfo.directImports)
                            if (_wcsicmp(dep.c_str(), wide.c_str()) == 0) { found = true; break; }
                        if (!found) outInfo.directImports.push_back(wide);
                    }
                }
            }
            if (desc->OriginalFirstThunk)
            {
                desc->TimeDateStamp = 0;
                desc->ForwarderChain = 0;
                memcpy(buf.data() + pos, desc, sizeof(*desc));
            }
        }
    }
    // Delay-loaded dependencies are staged by the same recursion as regular
    // imports, so their names must be collected here as well.
    const IMAGE_DATA_DIRECTORY delayDir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT];
    size_t delayOff = 0;
    if (delayDir.VirtualAddress && delayDir.Size &&
        WcePeRvaToOffset(secs, numSecs, delayDir.VirtualAddress, buf.size(), delayOff))
    {
        const size_t delayEnd = delayDir.Size < buf.size() - delayOff ? delayOff + delayDir.Size : buf.size();
        for (size_t pos = delayOff; pos + sizeof(IMAGE_DELAYLOAD_DESCRIPTOR) <= delayEnd; pos += sizeof(IMAGE_DELAYLOAD_DESCRIPTOR))
        {
            IMAGE_DELAYLOAD_DESCRIPTOR descriptor;
            memcpy(&descriptor, buf.data() + pos, sizeof(descriptor));
            if (!descriptor.DllNameRVA && !descriptor.ImportAddressTableRVA && !descriptor.ImportNameTableRVA) break;
            // v1 delay-load descriptors (VC6/eVC4) store absolute VAs
            // (ImageBase + RVA) instead of RVAs when the dlattrRva
            // attribute bit is clear; normalize the name pointer back to
            // an RVA before resolving it.
            DWORD nameRva = descriptor.DllNameRVA;
            if (!(descriptor.Attributes.AllAttributes & 1) && nameRva >= nt->OptionalHeader.ImageBase)
                nameRva -= nt->OptionalHeader.ImageBase;
            size_t nameOff = 0;
            if (nameRva && WcePeRvaToOffset(secs, numSecs, nameRva, buf.size(), nameOff))
            {
                size_t len = 0;
                while (nameOff + len < buf.size() && len < 255 && buf[nameOff + len]) ++len;
                if (len && nameOff + len < buf.size() && !buf[nameOff + len])
                {
                    std::string name(reinterpret_cast<char*>(buf.data() + nameOff), len);
                    std::wstring wide;
                    for (unsigned char c : name) wide.push_back(c);
                    if (!WcePeIsBuiltInShim(wide))
                    {
                        bool found = false;
                        for (const auto& dep : outInfo.directImports)
                            if (_wcsicmp(dep.c_str(), wide.c_str()) == 0) { found = true; break; }
                        if (!found) outInfo.directImports.push_back(wide);
                    }
                }
            }
        }
    }
    nt->FileHeader.Machine = IMAGE_FILE_MACHINE_ARMNT;
    if (nt->OptionalHeader.Subsystem == IMAGE_SUBSYSTEM_WINDOWS_CE_GUI)
        nt->OptionalHeader.Subsystem = IMAGE_SUBSYSTEM_WINDOWS_GUI;
    if (nt->OptionalHeader.MajorOperatingSystemVersion < 6)
    {
        nt->OptionalHeader.MajorOperatingSystemVersion = 6;
        nt->OptionalHeader.MinorOperatingSystemVersion = 0;
    }
    if (nt->OptionalHeader.MajorSubsystemVersion < 6)
    {
        nt->OptionalHeader.MajorSubsystemVersion = 6;
        nt->OptionalHeader.MinorSubsystemVersion = 0;
    }
    nt->OptionalHeader.DllCharacteristics = static_cast<WORD>(
        (nt->OptionalHeader.DllCharacteristics & ~IMAGE_DLLCHARACTERISTICS_GUARD_CF) |
        IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE | IMAGE_DLLCHARACTERISTICS_NX_COMPAT);
    nt->OptionalHeader.CheckSum = 0;
    for (unsigned dir : { IMAGE_DIRECTORY_ENTRY_EXCEPTION, IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT, IMAGE_DIRECTORY_ENTRY_SECURITY })
        nt->OptionalHeader.DataDirectory[dir] = IMAGE_DATA_DIRECTORY();
    // Wrap A32 DllMain (bit0 == 0) with a 32-byte PIC Thumb-2 -> A32 trampoline:
    //   1) Slack at end of entry section
    //   2) Slack at end of any other executable section
    //   3) Append new ".wce_tr" executable section (shifting raw data if header slack < 40)
    const DWORD origEntryRva = nt->OptionalHeader.AddressOfEntryPoint;
    int& trampMode = outInfo.trampMode;
    if (origEntryRva != 0 && (origEntryRva & 1u) == 0)
    {
        auto writeTramp = [&](BYTE* dst, DWORD trampRva) {
            const DWORD relDelta = origEntryRva - (trampRva + 0x14u);
            const DWORD trampWords[8] = {
                0x46C04778u, // Thumb: bx pc; nop
                0xE92D4010u, // A32:   push {r4, lr}
                0xE59F400Cu, // A32:   ldr  r4, [pc, #12] -> +0x1C
                0xE08F4004u, // A32:   add  r4, pc, r4    -> base + origEntryRva
                0xE12FFF34u, // A32:   blx  r4
                0xE8BD4010u, // A32:   pop  {r4, lr}
                0xE12FFF1Eu, // A32:   bx   lr
                relDelta
            };
            memcpy(dst, trampWords, sizeof(trampWords));
        };

        // 1) Try slack at end of entry section.
        for (WORD i = 0; i < numSecs; ++i)
        {
            const DWORD va = secs[i].VirtualAddress;
            const DWORD vsz = secs[i].Misc.VirtualSize;
            const DWORD rsz = secs[i].SizeOfRawData;
            if (origEntryRva >= va && origEntryRva - va < (vsz > rsz ? vsz : rsz))
            {
                if (vsz > 0xFFFFFFDCu) continue;
                const DWORD alignedEnd = (vsz + 3u) & ~3u;
                if (alignedEnd + 32u <= rsz &&
                    static_cast<size_t>(secs[i].PointerToRawData) + alignedEnd + 32u <= buf.size())
                {
                    const DWORD trampRva = va + alignedEnd;
                    writeTramp(buf.data() + static_cast<size_t>(secs[i].PointerToRawData) + alignedEnd, trampRva);
                    secs[i].Misc.VirtualSize = alignedEnd + 32u;
                    nt->OptionalHeader.AddressOfEntryPoint = trampRva | 1u;
                    trampMode = 1;
                }
                break;
            }
        }

        // 2) Try slack in any other executable section.
        if (trampMode == 0)
        {
            for (WORD i = 0; i < numSecs; ++i)
            {
                if ((secs[i].Characteristics & IMAGE_SCN_MEM_EXECUTE) == 0)
                    continue;
                const DWORD va = secs[i].VirtualAddress;
                const DWORD vsz = secs[i].Misc.VirtualSize;
                const DWORD rsz = secs[i].SizeOfRawData;
                if (vsz > 0xFFFFFFDCu) continue;
                const DWORD alignedEnd = (vsz + 3u) & ~3u;
                if (alignedEnd + 32u <= rsz &&
                    static_cast<size_t>(secs[i].PointerToRawData) + alignedEnd + 32u <= buf.size())
                {
                    const DWORD trampRva = va + alignedEnd;
                    writeTramp(buf.data() + static_cast<size_t>(secs[i].PointerToRawData) + alignedEnd, trampRva);
                    secs[i].Misc.VirtualSize = alignedEnd + 32u;
                    nt->OptionalHeader.AddressOfEntryPoint = trampRva | 1u;
                    trampMode = 2;
                    break;
                }
            }
        }

        // 3) Append new ".wce_tr" executable section.
        if (trampMode == 0)
        {
            auto alignUp = [](DWORD v, DWORD a) -> DWORD {
                return a ? ((v + a - 1u) & ~(a - 1u)) : v;
            };
            const DWORD fileAlign = nt->OptionalHeader.FileAlignment ? nt->OptionalHeader.FileAlignment : 0x200u;
            const DWORD secAlign = nt->OptionalHeader.SectionAlignment ? nt->OptionalHeader.SectionAlignment : 0x1000u;
            if ((fileAlign & (fileAlign - 1)) || (secAlign & (secAlign - 1)) ||
                fileAlign > 64u * 1024 * 1024 || secAlign > 64u * 1024 * 1024 || numSecs == 0xFFFF)
                return false;
            const size_t secTableOff = static_cast<size_t>(dos->e_lfanew) + sizeof(DWORD) +
                sizeof(IMAGE_FILE_HEADER) + nt->FileHeader.SizeOfOptionalHeader;
            const size_t newSecEnd = secTableOff + static_cast<size_t>(numSecs + 1) * sizeof(IMAGE_SECTION_HEADER);

            DWORD minRawPtr = 0xFFFFFFFFu;
            DWORD maxVaEnd = nt->OptionalHeader.SizeOfImage;
            for (WORD i = 0; i < numSecs; ++i)
            {
                if (secs[i].PointerToRawData != 0 && secs[i].SizeOfRawData != 0 &&
                    secs[i].PointerToRawData < minRawPtr)
                {
                    minRawPtr = secs[i].PointerToRawData;
                }
                const DWORD span = secs[i].Misc.VirtualSize > secs[i].SizeOfRawData
                    ? secs[i].Misc.VirtualSize : secs[i].SizeOfRawData;
                if (static_cast<ULONGLONG>(secs[i].VirtualAddress) + span + secAlign > 0xFFFFFFFFULL)
                    return false;
                const DWORD endVa = alignUp(secs[i].VirtualAddress + span, secAlign);
                if (endVa > maxVaEnd)
                    maxVaEnd = endVa;
            }

            if (minRawPtr != 0xFFFFFFFFu && minRawPtr < secTableOff + static_cast<size_t>(numSecs) * sizeof(IMAGE_SECTION_HEADER))
                return false;
            bool headerReady = (newSecEnd <= buf.size()) && (newSecEnd <= nt->OptionalHeader.SizeOfHeaders) &&
                (minRawPtr == 0xFFFFFFFFu || newSecEnd <= minRawPtr);
            if (!headerReady && minRawPtr != 0xFFFFFFFFu && minRawPtr <= buf.size())
            {
                const DWORD newHdrSize = alignUp(static_cast<DWORD>(newSecEnd), fileAlign);
                if (newHdrSize <= secAlign && newHdrSize > minRawPtr)
                {
                    const DWORD shift = newHdrSize - minRawPtr;
                    // Shift DebugDirectory PointerToRawData before inserting bytes.
                    const IMAGE_DATA_DIRECTORY dbgDir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG];
                    if (dbgDir.VirtualAddress && dbgDir.Size)
                    {
                        size_t dbgRaw = 0;
                        if (WcePeRvaToOffset(secs, numSecs, dbgDir.VirtualAddress, buf.size(), dbgRaw))
                        {
                            for (DWORD off = 0; off + sizeof(IMAGE_DEBUG_DIRECTORY) <= dbgDir.Size &&
                                 dbgRaw + off + sizeof(IMAGE_DEBUG_DIRECTORY) <= buf.size();
                                 off += sizeof(IMAGE_DEBUG_DIRECTORY))
                            {
                                IMAGE_DEBUG_DIRECTORY dd;
                                memcpy(&dd, buf.data() + dbgRaw + off, sizeof(dd));
                                if (dd.PointerToRawData >= minRawPtr) dd.PointerToRawData += shift;
                                memcpy(buf.data() + dbgRaw + off, &dd, sizeof(dd));
                            }
                        }
                    }
                    for (WORD i = 0; i < numSecs; ++i)
                    {
                        if (secs[i].PointerToRawData >= minRawPtr)
                            secs[i].PointerToRawData += shift;
                    }
                    nt->OptionalHeader.SizeOfHeaders = newHdrSize;
                    buf.insert(buf.begin() + minRawPtr, shift, 0);
                    // Re-fetch pointers after vector reallocation.
                    dos = reinterpret_cast<IMAGE_DOS_HEADER*>(buf.data());
                    nt = reinterpret_cast<IMAGE_NT_HEADERS32*>(buf.data() + dos->e_lfanew);
                    secs = IMAGE_FIRST_SECTION(nt);
                    headerReady = true;
                }
            }

            if (headerReady)
            {
                if (static_cast<ULONGLONG>(maxVaEnd) + 2ULL * secAlign > 0xFFFFFFFFULL) return false;
                const DWORD trampRva = alignUp(maxVaEnd, secAlign);
                const DWORD trampRawOff = alignUp(static_cast<DWORD>(buf.size()), fileAlign);
                const DWORD trampRawSz = alignUp(32u, fileAlign);
                if (static_cast<ULONGLONG>(trampRawOff) + trampRawSz > 64ULL * 1024 * 1024) return false;
                buf.resize(static_cast<size_t>(trampRawOff) + trampRawSz, 0);
                // Re-fetch pointers after vector resize.
                dos = reinterpret_cast<IMAGE_DOS_HEADER*>(buf.data());
                nt = reinterpret_cast<IMAGE_NT_HEADERS32*>(buf.data() + dos->e_lfanew);
                secs = IMAGE_FIRST_SECTION(nt);

                IMAGE_SECTION_HEADER& ns = secs[numSecs];
                memset(&ns, 0, sizeof(ns));
                memcpy(ns.Name, ".wce_tr", 7);
                ns.Misc.VirtualSize = 32u;
                ns.VirtualAddress = trampRva;
                ns.SizeOfRawData = trampRawSz;
                ns.PointerToRawData = trampRawOff;
                ns.Characteristics = IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ;

                nt->FileHeader.NumberOfSections = static_cast<WORD>(numSecs + 1);
                nt->OptionalHeader.SizeOfImage = trampRva + secAlign;
                writeTramp(buf.data() + trampRawOff, trampRva);
                nt->OptionalHeader.AddressOfEntryPoint = trampRva | 1u;
                trampMode = 3;
            }
        }
    }

    const bool ok = !origEntryRva || (origEntryRva & 1u) || trampMode != 0;
    outInfo.status = ok ? WcePeTransformStatus::Transformed : WcePeTransformStatus::InvalidPe;
    return ok;
}
