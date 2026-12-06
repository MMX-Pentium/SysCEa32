#include "pe_image.h"

#include <cstdarg>
#include <cstdio>
#include <cstring>

static void PeLogf(const PeLogFn& log, const wchar_t* fmt, ...)
{
    if (!log || !fmt)
        return;
#ifdef _WIN32
    wchar_t buf[1024] = { };
    va_list args;
    va_start(args, fmt);
    vswprintf_s(buf, (sizeof(buf) / sizeof(buf[0])) - 1, fmt, args);
    va_end(args);
    log(buf);
#else
    (void)fmt;
#endif
}

// ---------------------------------------------------------------------------
// Base relocation helpers
//
// The encode/decode helpers below intentionally use no Windows types.
// ---------------------------------------------------------------------------

// Thumb-2 MOVW/MOVT: 11110 i 10 0100 imm4 | 0 imm3 Rd imm8.
// The fixed mask excludes i (bit 10) and imm4 (bits 3:0).
static bool IsThumbMovW(unsigned short hw)
{
    return (hw & 0xFBF0) == 0xF240;
}

static bool IsThumbMovT(unsigned short hw)
{
    return (hw & 0xFBF0) == 0xF2C0;
}

static unsigned short DecodeThumbMovImm(unsigned short hw1, unsigned short hw2)
{
    const unsigned imm4 = hw1 & 0xF;
    const unsigned i = (hw1 >> 10) & 1;
    const unsigned imm3 = (hw2 >> 12) & 0x7;
    const unsigned imm8 = hw2 & 0xFF;
    return (unsigned short)((imm4 << 12) | (i << 11) | (imm3 << 8) | imm8);
}

static unsigned short EncodeThumbMovHw1(bool movt, unsigned short imm16)
{
    const unsigned imm4 = (imm16 >> 12) & 0xF;
    const unsigned i = (imm16 >> 11) & 1;
    return (unsigned short)((movt ? 0xF2C0u : 0xF240u) | (i << 10) | imm4);
}

static unsigned short EncodeThumbMovHw2(unsigned short imm16, unsigned rd)
{
    const unsigned imm3 = (imm16 >> 8) & 0x7;
    const unsigned imm8 = imm16 & 0xFF;
    return (unsigned short)((imm3 << 12) | ((rd & 0xF) << 8) | imm8);
}

// IMAGE_REL_BASED_THUMB_MOV32 (7): MOVW + MOVT, four 16-bit halfwords.
static bool DecodeThumbMov32Pair(const unsigned char* p, unsigned int* value, unsigned* rd)
{
    const unsigned short hw1 = ReadU16LE(p);
    const unsigned short hw2 = ReadU16LE(p + 2);
    const unsigned short hw3 = ReadU16LE(p + 4);
    const unsigned short hw4 = ReadU16LE(p + 6);

    if (!IsThumbMovW(hw1) || !IsThumbMovT(hw3))
        return false;

    const unsigned rdW = (hw2 >> 8) & 0xF;
    const unsigned rdT = (hw4 >> 8) & 0xF;
    if (rdW != rdT)
        return false;

    const unsigned int lo = DecodeThumbMovImm(hw1, hw2);
    const unsigned int hi = DecodeThumbMovImm(hw3, hw4);
    *value = (hi << 16) | lo;
    *rd = rdW;
    return true;
}

static void EncodeThumbMov32Pair(unsigned char* p, unsigned int value, unsigned rd)
{
    const unsigned short lo = (unsigned short)(value & 0xFFFF);
    const unsigned short hi = (unsigned short)(value >> 16);

    WriteU16LE(p, EncodeThumbMovHw1(false, lo));
    WriteU16LE(p + 2, EncodeThumbMovHw2(lo, rd));
    WriteU16LE(p + 4, EncodeThumbMovHw1(true, hi));
    WriteU16LE(p + 6, EncodeThumbMovHw2(hi, rd));
}

// A32 MOVW/MOVT: cond 0011 0000 imm4 Rd imm12 / cond 0011 0100 imm4 Rd imm12.
static bool IsArmMovW(unsigned int w)
{
    return (w & 0x0FF00000u) == 0x03000000u;
}

static bool IsArmMovT(unsigned int w)
{
    return (w & 0x0FF00000u) == 0x03400000u;
}

static unsigned short DecodeArmMovImm(unsigned int w)
{
    return (unsigned short)(((w >> 4) & 0xF000) | (w & 0xFFF));
}

static unsigned int EncodeArmMov(unsigned int original, unsigned short imm16, unsigned rd)
{
    return (original & 0xFFF00000u) |
           (((unsigned int)((imm16 >> 12) & 0xF)) << 16) |
           (((unsigned int)(rd & 0xF)) << 12) |
           (unsigned int)(imm16 & 0xFFF);
}

// IMAGE_REL_BASED_ARM_MOV32 (5): MOVW + MOVT, two 32-bit instructions.
static bool DecodeArmMov32Pair(const unsigned char* p, unsigned int* value, unsigned* rd)
{
    const unsigned int w1 = ReadU32LE(p);
    const unsigned int w2 = ReadU32LE(p + 4);

    if (!IsArmMovW(w1) || !IsArmMovT(w2))
        return false;

    const unsigned rd1 = (w1 >> 12) & 0xF;
    const unsigned rd2 = (w2 >> 12) & 0xF;
    if (rd1 != rd2)
        return false;

    const unsigned int lo = DecodeArmMovImm(w1);
    const unsigned int hi = DecodeArmMovImm(w2);
    *value = (hi << 16) | lo;
    *rd = rd1;
    return true;
}

static void EncodeArmMov32Pair(unsigned char* p, unsigned int value, unsigned rd)
{
    const unsigned short lo = (unsigned short)(value & 0xFFFF);
    const unsigned short hi = (unsigned short)(value >> 16);

    WriteU32LE(p, EncodeArmMov(ReadU32LE(p), lo, rd));
    WriteU32LE(p + 4, EncodeArmMov(ReadU32LE(p + 4), hi, rd));
}

BOOL ImageRangeValid(ULONGLONG offset, SIZE_T length, SIZE_T imageSize)
{
    return offset <= (ULONGLONG)imageSize &&
           (ULONGLONG)length <= (ULONGLONG)imageSize - offset;
}

BOOL ApplyBaseRelocations(BYTE* image, SIZE_T imageSize,
    DWORD relocRva, DWORD relocSize, ULONGLONG preferredBase, ULONGLONG remoteBase,
    BaseRelocCounts* counts, const PeLogFn& log)
{
    SecureZeroMemory(counts, sizeof(*counts));

    if (!relocRva || relocSize < sizeof(IMAGE_BASE_RELOCATION) ||
        !ImageRangeValid(relocRva, relocSize, imageSize))
    {
        PeLogf(log, L"Base relocation directory is invalid: RVA=0x%X Size=0x%X ImageSize=0x%llX",
            (unsigned)relocRva, (unsigned)relocSize, (unsigned long long)imageSize);
        return FALSE;
    }

    const unsigned int delta32 = (unsigned int)(remoteBase - preferredBase);
    const unsigned long long delta64 = remoteBase - preferredBase;

    PeLogf(log, L"Applying base relocations: delta=0x%llX (remote=0x%llX preferred=0x%llX)",
        delta64, remoteBase, preferredBase);

    SIZE_T offset = 0;
    unsigned blocks = 0;

    while (offset + sizeof(IMAGE_BASE_RELOCATION) <= relocSize)
    {
        const IMAGE_BASE_RELOCATION* const block =
            (const IMAGE_BASE_RELOCATION*)(image + relocRva + offset);
        const DWORD blockSize = block->SizeOfBlock;

        if (blockSize < sizeof(IMAGE_BASE_RELOCATION) ||
            (ULONGLONG)offset + blockSize > relocSize)
        {
            PeLogf(log, L"Malformed relocation block at offset 0x%X: SizeOfBlock=0x%X (dirSize=0x%X)",
                (unsigned)offset, (unsigned)blockSize, (unsigned)relocSize);
            return FALSE;
        }

        const DWORD entryCount = (blockSize - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(WORD);
        const WORD* const entries =
            (const WORD*)((const BYTE*)block + sizeof(IMAGE_BASE_RELOCATION));

        for (DWORD i = 0; i < entryCount; ++i)
        {
            const unsigned type = entries[i] >> 12;
            const unsigned entryOffset = entries[i] & 0xFFF;
            const ULONGLONG target64 = (ULONGLONG)block->VirtualAddress + entryOffset;
            const SIZE_T target = (SIZE_T)target64;

            switch (type)
            {
            case IMAGE_REL_BASED_ABSOLUTE:
                counts->absolute++;
                break;

            case IMAGE_REL_BASED_HIGH:
                if (!ImageRangeValid(target64, 2, imageSize))
                {
                    PeLogf(log, L"HIGH relocation out of range: RVA=0x%X", (unsigned)target64);
                    return FALSE;
                }
                // Only the high 16 bits of the 32-bit field are stored here;
                // add the high half of the delta (no carry from the low half,
                // which is what distinguishes HIGH from HIGHADJ).
                WriteU16LE(image + target, (unsigned short)(ReadU16LE(image + target) +
                    (unsigned short)(delta32 >> 16)));
                counts->high++;
                break;

            case IMAGE_REL_BASED_HIGHADJ:
            {
                if (!ImageRangeValid(target64, 2, imageSize))
                {
                    PeLogf(log, L"HIGHADJ relocation out of range: RVA=0x%X", (unsigned)target64);
                    return FALSE;
                }
                // The low 16 bits of the 32-bit field are stored in the next
                // relocation entry itself (the whole entry is data, not a
                // type/offset pair), treated as a signed value.
                if (i + 1 >= entryCount)
                {
                    PeLogf(log, L"HIGHADJ relocation at RVA=0x%X has no following low-part entry",
                        (unsigned)target64);
                    return FALSE;
                }
                const unsigned int combined = ((unsigned int)ReadU16LE(image + target) << 16) +
                    (unsigned int)(int)(short)entries[i + 1];
                // Per the PE/COFF spec (LdrProcessRelocationBlock), add a
                // 0x8000 rounding term before taking the high half so the
                // carry direction matches when the signed low part makes the
                // adjusted value's bit 15 set.
                WriteU16LE(image + target, (unsigned short)((combined + delta32 + 0x8000u) >> 16));
                counts->highAdj++;
                ++i; // consume the low-part entry
                break;
            }

            case IMAGE_REL_BASED_HIGHLOW:
                if (!ImageRangeValid(target64, 4, imageSize))
                {
                    PeLogf(log, L"HIGHLOW relocation out of range: RVA=0x%X", (unsigned)target64);
                    return FALSE;
                }
                WriteU32LE(image + target, ReadU32LE(image + target) + delta32);
                counts->highlow++;
                break;

            case IMAGE_REL_BASED_DIR64:
                if (!ImageRangeValid(target64, 8, imageSize))
                {
                    PeLogf(log, L"DIR64 relocation out of range: RVA=0x%X", (unsigned)target64);
                    return FALSE;
                }
                WriteU64LE(image + target, ReadU64LE(image + target) + delta64);
                counts->dir64++;
                break;

            case IMAGE_REL_BASED_THUMB_MOV32:
            {
                if (!ImageRangeValid(target64, 8, imageSize))
                {
                    PeLogf(log, L"THUMB_MOV32 relocation out of range: RVA=0x%X", (unsigned)target64);
                    return FALSE;
                }

                unsigned int value = 0;
                unsigned rd = 0;
                if (!DecodeThumbMov32Pair(image + target, &value, &rd))
                {
                    PeLogf(log, L"Invalid THUMB_MOV32 MOVW/MOVT pair at RVA=0x%X", (unsigned)target64);
                    return FALSE;
                }

                EncodeThumbMov32Pair(image + target, value + delta32, rd);
                counts->thumbMov32++;
                break;
            }

            case IMAGE_REL_BASED_ARM_MOV32:
            {
                if (!ImageRangeValid(target64, 8, imageSize))
                {
                    PeLogf(log, L"ARM_MOV32 relocation out of range: RVA=0x%X", (unsigned)target64);
                    return FALSE;
                }

                unsigned int value = 0;
                unsigned rd = 0;
                if (!DecodeArmMov32Pair(image + target, &value, &rd))
                {
                    PeLogf(log, L"Invalid ARM_MOV32 MOVW/MOVT pair at RVA=0x%X", (unsigned)target64);
                    return FALSE;
                }

                EncodeArmMov32Pair(image + target, value + delta32, rd);
                counts->armMov32++;
                break;
            }

            default:
                counts->unknown++;
                PeLogf(log, L"Unsupported base relocation type %u at RVA=0x%X",
                    type, (unsigned)target64);
                break;
            }
        }

        blocks++;
        offset += blockSize;
    }

    const unsigned total = counts->high + counts->highAdj + counts->highlow +
        counts->dir64 + counts->thumbMov32 + counts->armMov32 + counts->unknown;
    PeLogf(log, L"Base relocations applied: HIGH=%u HIGHADJ=%u HIGHLOW=%u DIR64=%u THUMB_MOV32=%u ARM_MOV32=%u ABSOLUTE=%u UNKNOWN=%u (applied=%u blocks=%u)",
        counts->high, counts->highAdj, counts->highlow, counts->dir64, counts->thumbMov32, counts->armMov32,
        counts->absolute, counts->unknown, total, blocks);

    return counts->unknown == 0;
}

static BOOL ReadImageDword(const BYTE* image, SIZE_T imageSize, DWORD rva, DWORD* value)
{
    if ((ULONGLONG)rva > (ULONGLONG)imageSize ||
        sizeof(DWORD) > imageSize - (SIZE_T)rva)
    {
        return FALSE;
    }

    *value = ReadU32LE(image + rva);
    return TRUE;
}

void FixWceEmptyIat(BYTE* image, SIZE_T imageSize,
    const IMAGE_OPTIONAL_HEADER32* oh, const PeLogFn& log)
{
    const IMAGE_DATA_DIRECTORY* const dir =
        &oh->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    const DWORD importRva = dir->VirtualAddress;
    const DWORD importSize = dir->Size;

    if (!importRva || !importSize)
    {
        PeLogf(log, L"WinCE PE IAT fix: import directory is empty");
        return;
    }

    if (!ImageRangeValid(importRva, importSize, imageSize) ||
        importSize < sizeof(IMAGE_IMPORT_DESCRIPTOR))
    {
        PeLogf(log, L"WinCE PE IAT fix: import directory out of range (RVA=0x%X Size=0x%X ImageSize=0x%llX)",
            importRva, importSize, (unsigned long long)imageSize);
        return;
    }

    unsigned descriptors = 0;
    unsigned emptyIats = 0;
    unsigned totalCopied = 0;

    for (DWORD offset = 0;
        (ULONGLONG)offset + sizeof(IMAGE_IMPORT_DESCRIPTOR) <= importSize;
        offset += sizeof(IMAGE_IMPORT_DESCRIPTOR))
    {
        IMAGE_IMPORT_DESCRIPTOR desc;
        memcpy(&desc, image + importRva + offset, sizeof(desc));

        if (!desc.OriginalFirstThunk && !desc.FirstThunk && !desc.Name)
            break;

        descriptors++;

        if (!desc.OriginalFirstThunk || !desc.FirstThunk)
        {
            PeLogf(log, L"WinCE PE IAT fix: descriptor %u skipped (OFT=0x%X FT=0x%X)",
                descriptors, desc.OriginalFirstThunk, desc.FirstThunk);
            continue;
        }

        char dllName[64] = { 0 };
        if (desc.Name && desc.Name < imageSize)
        {
            const SIZE_T maxChars = imageSize - desc.Name;
            SIZE_T n = 0;
            while (n < maxChars && n < (sizeof(dllName) - 1) &&
                image[desc.Name + n] != 0)
            {
                dllName[n] = (char)image[desc.Name + n];
                ++n;
            }
            dllName[n] = 0;
        }
        else
        {
            static const char invalidName[] = "<invalid-name>";
            memcpy(dllName, invalidName, sizeof(invalidName));
        }

        DWORD firstThunkValue = 0;
        if (!ReadImageDword(image, imageSize, desc.FirstThunk, &firstThunkValue))
        {
            PeLogf(log, L"WinCE PE IAT fix: %hs FirstThunk=0x%X is out of range",
                dllName, desc.FirstThunk);
            continue;
        }

        if (firstThunkValue != 0)
            continue;

        emptyIats++;

        // First pass: find the ILT terminator and validate the whole copy range
        // before modifying the image. A non-terminated ILT is rejected.
        DWORD count = 0;
        BOOL valid = TRUE;
        for (;;)
        {
            const ULONGLONG iltRva = (ULONGLONG)desc.OriginalFirstThunk +
                (ULONGLONG)count * sizeof(DWORD);
            if (iltRva > 0xFFFFFFFFull)
            {
                valid = FALSE;
                break;
            }

            DWORD thunk = 0;
            if (!ReadImageDword(image, imageSize, (DWORD)iltRva, &thunk))
            {
                valid = FALSE;
                break;
            }
            if (!thunk)
                break;
            count++;
        }

        if (!valid)
        {
            PeLogf(log, L"WinCE PE IAT fix: %hs ILT=0x%X is not terminated inside the image; skipped",
                dllName, desc.OriginalFirstThunk);
            continue;
        }

        if (count &&
            !ImageRangeValid(desc.FirstThunk, (SIZE_T)count * sizeof(DWORD), imageSize))
        {
            PeLogf(log, L"WinCE PE IAT fix: %hs IAT=0x%X count=%u is out of range; skipped",
                dllName, desc.FirstThunk, count);
            continue;
        }

        // Second pass: copy exactly the non-zero ILT entries. The terminator is
        // not copied so a following descriptor's IAT is never overwritten.
        for (DWORD i = 0; i < count; ++i)
        {
            const DWORD thunk = ReadU32LE(image + desc.OriginalFirstThunk +
                (SIZE_T)i * sizeof(DWORD));
            WriteU32LE(image + desc.FirstThunk + (SIZE_T)i * sizeof(DWORD), thunk);
        }

        totalCopied += count;
        PeLogf(log, L"WinCE PE IAT fix: %hs ILT=0x%X -> IAT=0x%X copied=%u (first IAT slot was 0)",
            dllName, desc.OriginalFirstThunk, desc.FirstThunk, count);
    }

    PeLogf(log, L"WinCE PE IAT fix: descriptors=%u emptyIAT=%u copied=%u",
        descriptors, emptyIats, totalCopied);
}

BOOL PatchWcePe32Image(IMAGE_NT_HEADERS32* nt,
    BYTE* localImage, SIZE_T localImageSize, const PeLogFn& log)
{
    if (!nt || !localImage)
        return FALSE;

    IMAGE_OPTIONAL_HEADER32* const oh = &nt->OptionalHeader;
    const WORD originalMachine = nt->FileHeader.Machine;
    const WORD originalSubsystem = oh->Subsystem;

    if (!WcePeIsTransformableWinCe(originalMachine, originalSubsystem))
        return FALSE;

    PeLogf(log, L"WinCE PE detected: Machine=0x%04X Subsystem=%u EntryRVA=0x%X",
        originalMachine, (unsigned)originalSubsystem, oh->AddressOfEntryPoint);

    if (originalMachine == 0x01C0 || originalMachine == 0x01C2)
    {
        nt->FileHeader.Machine = IMAGE_FILE_MACHINE_ARMNT;
        PeLogf(log, L"WinCE PE patch: FileHeader.Machine 0x%04X -> 0x%04X (ARMNT)",
            originalMachine, nt->FileHeader.Machine);
    }
    else
    {
        PeLogf(log, L"WinCE PE patch: FileHeader.Machine=0x%04X left unchanged",
            originalMachine);
    }

    if (oh->Subsystem == IMAGE_SUBSYSTEM_WINDOWS_CE_GUI)
    {
        oh->Subsystem = IMAGE_SUBSYSTEM_WINDOWS_GUI;
        PeLogf(log, L"WinCE PE patch: OptionalHeader.Subsystem 9 (WINDOWS_CE_GUI) -> %u (WINDOWS_GUI)",
            (unsigned)oh->Subsystem);
    }
    else
    {
        PeLogf(log, L"WinCE PE patch: OptionalHeader.Subsystem=%u left unchanged",
            (unsigned)oh->Subsystem);
    }

    const WORD oldDllCharacteristics = oh->DllCharacteristics;
    const WORD clearedMask = (WORD)(IMAGE_DLLCHARACTERISTICS_GUARD_CF | IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE);
    oh->DllCharacteristics &= (WORD)~clearedMask;
    PeLogf(log, L"WinCE PE patch: DllCharacteristics 0x%04X -> 0x%04X (CFG/DynamicBase cleared)",
        oldDllCharacteristics, oh->DllCharacteristics);

    const WORD oldMajor = oh->MajorSubsystemVersion;
    const WORD oldMinor = oh->MinorSubsystemVersion;
    if (oldMajor < 4)
    {
        oh->MajorSubsystemVersion = 4;
        PeLogf(log, L"WinCE PE patch: SubsystemVersion %u.%u -> %u.%u",
            (unsigned)oldMajor, (unsigned)oldMinor,
            (unsigned)oh->MajorSubsystemVersion, (unsigned)oh->MinorSubsystemVersion);
    }
    else
    {
        PeLogf(log, L"WinCE PE patch: SubsystemVersion %u.%u (>= 4.0, preserved)",
            (unsigned)oldMajor, (unsigned)oldMinor);
    }

    const DWORD importRva = oh->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
    const DWORD importSize = oh->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size;
    PeLogf(log, L"WinCE PE layout: SectionAlignment=0x%X FileAlignment=0x%X SizeOfImage=0x%X",
        oh->SectionAlignment, oh->FileAlignment, oh->SizeOfImage);
    PeLogf(log, L"WinCE PE import directory: RVA=0x%X Size=0x%X (IAT can be inside a read-only section)",
        importRva, importSize);

    if (importRva && importSize)
    {
        const PIMAGE_SECTION_HEADER sections = IMAGE_FIRST_SECTION(nt);
        for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i)
        {
            const PIMAGE_SECTION_HEADER sh = &sections[i];
            const DWORD span = sh->Misc.VirtualSize > sh->SizeOfRawData
                ? sh->Misc.VirtualSize : sh->SizeOfRawData;
            if (importRva >= sh->VirtualAddress && importRva < sh->VirtualAddress + span)
            {
                char name[9] = { 0 };
                memcpy(name, sh->Name, 8);
                PeLogf(log, L"WinCE PE import section: %-8hs VA=0x%X Characteristics=0x%08X",
                    name, sh->VirtualAddress, sh->Characteristics);
                break;
            }
        }
    }

    // WinCE .pdata is a table of 8-byte {begin,end} pairs, whereas ARMNT
    // expects .pdata records with .xdata indices. Handing the WinCE table to
    // ntdll makes RtlLookupFunctionEntry walk incompatible data while an
    // exception is being dispatched. Clear the directory in the in-memory copy
    // only; unwind information for the VEH-emulated A32 code is not needed.
    IMAGE_DATA_DIRECTORY* const exceptionDir =
        &oh->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
    if (exceptionDir->VirtualAddress || exceptionDir->Size)
    {
        PeLogf(log, L"WinCE PE patch: ExceptionDirectory (WinCE 8-byte .pdata) RVA=0x%X Size=0x%X -> cleared",
            exceptionDir->VirtualAddress, exceptionDir->Size);
        exceptionDir->VirtualAddress = 0;
        exceptionDir->Size = 0;
    }
    else
    {
        PeLogf(log, L"WinCE PE patch: ExceptionDirectory already empty");
    }

    IMAGE_DATA_DIRECTORY* const boundDir =
        &oh->DataDirectory[IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT];
    if (boundDir->VirtualAddress || boundDir->Size)
    {
        PeLogf(log, L"WinCE PE patch: BoundImport RVA=0x%X Size=0x%X -> cleared",
            boundDir->VirtualAddress, boundDir->Size);
        boundDir->VirtualAddress = 0;
        boundDir->Size = 0;
    }

    // Rewrite WinCE shcore[.dll] import descriptors in-place to wceshc[.dll]
    // so Desktop SysArm32\SHCore.dll never collides with WinCE shcore.dll ordinals.
    auto rewriteShcoreNameInPlace = [&](BYTE* basePtr, SIZE_T maxSize, DWORD nameRva) -> int
    {
        if (!nameRva || nameRva >= maxSize)
            return 0;
        char* p = reinterpret_cast<char*>(basePtr + nameRva);
        SIZE_T avail = maxSize - nameRva;
        SIZE_T len = 0;
        while (len < avail && p[len] != '\0' && len < 32)
            ++len;
        if (len >= avail)
            return 0;
        if (len == 10 && _strnicmp(p, "shcore.dll", 10) == 0)
        {
            memcpy(p, "wceshc.dll", 10);
            return 1;
        }
        if (len == 6 && _strnicmp(p, "shcore", 6) == 0)
        {
            memcpy(p, "wceshc", 6);
            return 2;
        }
        return 0;
    };

    const IMAGE_DATA_DIRECTORY& impDir = oh->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (impDir.VirtualAddress && impDir.Size)
    {
        for (SIZE_T off = impDir.VirtualAddress;
             off + sizeof(IMAGE_IMPORT_DESCRIPTOR) <= localImageSize;
             off += sizeof(IMAGE_IMPORT_DESCRIPTOR))
        {
            IMAGE_IMPORT_DESCRIPTOR* desc = (IMAGE_IMPORT_DESCRIPTOR*)(localImage + off);
            if (!desc->OriginalFirstThunk && !desc->TimeDateStamp &&
                !desc->ForwarderChain && !desc->Name && !desc->FirstThunk)
                break;
            int rw = rewriteShcoreNameInPlace(localImage, localImageSize, desc->Name);
            if (rw == 1)
                PeLogf(log, L"WinCE PE patch: import shcore.dll -> wceshc.dll");
            else if (rw == 2)
                PeLogf(log, L"WinCE PE patch: import shcore -> wceshc");
            if (desc->OriginalFirstThunk != 0)
            {
                desc->TimeDateStamp = 0;
                desc->ForwarderChain = 0;
            }
        }
    }

    FixWceEmptyIat(localImage, localImageSize, oh, log);

    const IMAGE_DATA_DIRECTORY& tlsDir = oh->DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS];
    if (tlsDir.VirtualAddress || tlsDir.Size)
    {
        PeLogf(log, L"WinCE PE note: TLS directory present RVA=0x%X Size=0x%X",
            tlsDir.VirtualAddress, tlsDir.Size);
    }

    const IMAGE_DATA_DIRECTORY& delayDir = oh->DataDirectory[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT];
    if (delayDir.VirtualAddress || delayDir.Size)
    {
        PeLogf(log, L"WinCE PE note: DelayImport directory present RVA=0x%X Size=0x%X",
            delayDir.VirtualAddress, delayDir.Size);
    }

    // The entry RVA itself is intentionally not modified. A WinCE A32 image
    // has bit 0 clear, and the launcher sets R0 to remoteBase + entryRVA later.
    PeLogf(log, L"WinCE PE entry: RVA=0x%X bit0=%u (A32 entry RVA preserved)",
        oh->AddressOfEntryPoint, (unsigned)(oh->AddressOfEntryPoint & 1u));
    return TRUE;
}

static bool ReadSmallStringA(const BYTE* buf, size_t fileSize, size_t off, std::string& out)
{
    out.clear();
    if (off >= fileSize)
        return false;
    size_t maxLen = fileSize - off;
    if (maxLen > 255)
        maxLen = 255;
    for (size_t i = 0; i < maxLen; ++i)
    {
        char c = static_cast<char>(buf[off + i]);
        if (c == '\0')
            return !out.empty();
        out.push_back(c);
    }
    return false;
}

static std::wstring AsciiToWide(const std::string& s)
{
    std::wstring w;
    w.reserve(s.size());
    for (unsigned char c : s)
        w.push_back(static_cast<wchar_t>(c));
    return w;
}

bool WceCollectImportsFromImage(const BYTE* image, SIZE_T imageSize,
    const IMAGE_OPTIONAL_HEADER32* oh, std::vector<std::wstring>& imports)
{
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS32*>(
        reinterpret_cast<const BYTE*>(oh) - offsetof(IMAGE_NT_HEADERS32, OptionalHeader));
    if (reinterpret_cast<const BYTE*>(IMAGE_FIRST_SECTION(nt) + nt->FileHeader.NumberOfSections) > image + imageSize) return false;
    const IMAGE_DATA_DIRECTORY& dir = oh->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (!dir.VirtualAddress || !dir.Size) return true;
    if (dir.VirtualAddress >= imageSize || dir.Size > imageSize - dir.VirtualAddress) return false;
    for (SIZE_T off = dir.VirtualAddress; off + sizeof(IMAGE_IMPORT_DESCRIPTOR) <= dir.VirtualAddress + dir.Size; off += sizeof(IMAGE_IMPORT_DESCRIPTOR))
    {
        IMAGE_IMPORT_DESCRIPTOR d = {};
        memcpy(&d, image + off, sizeof(d));
        if (!d.OriginalFirstThunk && !d.FirstThunk && !d.Name) break;
        if (!d.Name || d.Name >= imageSize) continue;
        std::string name;
        if (!ReadSmallStringA(image, imageSize, d.Name, name)) continue;
        std::wstring wide = AsciiToWide(name);
        if (!WcePeIsBuiltInShim(wide)) imports.push_back(wide);
    }
    // Delay-loaded DLLs must be pre-patched too: they are only resolved when
    // first called, long after the launcher's staging pass has finished.
    const IMAGE_DATA_DIRECTORY& delayDir = oh->DataDirectory[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT];
    if (delayDir.VirtualAddress && delayDir.Size)
    {
        if (delayDir.VirtualAddress >= imageSize || delayDir.Size > imageSize - delayDir.VirtualAddress) return false;
        for (SIZE_T off = delayDir.VirtualAddress; off + sizeof(IMAGE_DELAYLOAD_DESCRIPTOR) <= delayDir.VirtualAddress + delayDir.Size; off += sizeof(IMAGE_DELAYLOAD_DESCRIPTOR))
        {
            IMAGE_DELAYLOAD_DESCRIPTOR dd = {};
            memcpy(&dd, image + off, sizeof(dd));
            if (!dd.DllNameRVA && !dd.ImportAddressTableRVA && !dd.ImportNameTableRVA) break;
            // v1 delay-load descriptors (VC6/eVC4) store absolute VAs
            // (ImageBase + RVA) instead of RVAs when the dlattrRva
            // attribute bit is clear; normalize the name pointer back to
            // an RVA before resolving it.
            DWORD nameRva = dd.DllNameRVA;
            if (!(dd.Attributes.AllAttributes & 1) && nameRva >= oh->ImageBase)
                nameRva -= oh->ImageBase;
            if (!nameRva || nameRva >= imageSize) continue;
            std::string name;
            if (!ReadSmallStringA(image, imageSize, nameRva, name)) continue;
            std::wstring wide = AsciiToWide(name);
            if (!WcePeIsBuiltInShim(wide)) imports.push_back(wide);
        }
    }
    return true;
}

bool ParseAndFlattenPeImage(const BYTE* fileData, SIZE_T fileLen, bool enforceArmOnly,
    LoadedPeImage& out, const PeLogFn& log, int& outError)
{
    out = LoadedPeImage();
    outError = 0;

    if (!fileData || fileLen < sizeof(IMAGE_DOS_HEADER))
    {
        outError = -2;
        PeLogf(log, L"Invalid DOS header (file len=%llu)", (unsigned long long)fileLen);
        return false;
    }

    const IMAGE_DOS_HEADER* const dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(fileData);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE)
    {
        outError = -2;
        PeLogf(log, L"Invalid DOS header signature: 0x%04X", dos->e_magic);
        return false;
    }

    if (dos->e_lfanew < 0 || (SIZE_T)dos->e_lfanew >= fileLen)
    {
        outError = -2;
        PeLogf(log, L"e_lfanew out of range: 0x%08X (file len=%llu)", (unsigned)dos->e_lfanew, (unsigned long long)fileLen);
        return false;
    }

    const BYTE* const ntBase = fileData + dos->e_lfanew;
    if ((SIZE_T)dos->e_lfanew + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER) + sizeof(WORD) > fileLen)
    {
        outError = -2;
        PeLogf(log, L"NT headers truncated: e_lfanew=0x%08X file len=%llu",
            (unsigned)dos->e_lfanew, (unsigned long long)fileLen);
        return false;
    }

    const IMAGE_NT_HEADERS32* const nt32Probe = reinterpret_cast<const IMAGE_NT_HEADERS32*>(ntBase);
    if (nt32Probe->Signature != IMAGE_NT_SIGNATURE)
    {
        outError = -2;
        PeLogf(log, L"Invalid NT signature: 0x%08X", nt32Probe->Signature);
        return false;
    }

    const bool is64 = (nt32Probe->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC);
    if ((SIZE_T)dos->e_lfanew + (is64 ? sizeof(IMAGE_NT_HEADERS64) : sizeof(IMAGE_NT_HEADERS32)) > fileLen)
    {
        outError = -2;
        PeLogf(log, L"NT optional header truncated: e_lfanew=0x%08X file len=%llu is64=%d",
            (unsigned)dos->e_lfanew, (unsigned long long)fileLen, is64 ? 1 : 0);
        return false;
    }

    PeLogf(log, L"NT Headers: Signature=0x%08X Magic=0x%04X (is64=%d)",
        nt32Probe->Signature, nt32Probe->OptionalHeader.Magic, is64 ? 1 : 0);

    out.e_lfanew = (DWORD)dos->e_lfanew;
    out.is64 = is64;
    out.machine = nt32Probe->FileHeader.Machine;

    const IMAGE_SECTION_HEADER* firstSection = nullptr;
    IMAGE_DATA_DIRECTORY comDir = {};

    if (is64)
    {
        const IMAGE_NT_HEADERS64* nt64 = reinterpret_cast<const IMAGE_NT_HEADERS64*>(ntBase);
        out.entryRVA = nt64->OptionalHeader.AddressOfEntryPoint;
        out.sizeOfImage = nt64->OptionalHeader.SizeOfImage;
        out.sizeOfHeaders = nt64->OptionalHeader.SizeOfHeaders;
        out.preferredBase = nt64->OptionalHeader.ImageBase;
        out.numberOfSections = nt64->FileHeader.NumberOfSections;
        out.fileCharacteristics = nt64->FileHeader.Characteristics;
        out.baseRelocRva = nt64->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress;
        out.baseRelocSize = nt64->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size;
        comDir = nt64->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR];
        firstSection = IMAGE_FIRST_SECTION(nt64);
    }
    else
    {
        out.entryRVA = nt32Probe->OptionalHeader.AddressOfEntryPoint;
        out.sizeOfImage = nt32Probe->OptionalHeader.SizeOfImage;
        out.sizeOfHeaders = nt32Probe->OptionalHeader.SizeOfHeaders;
        out.preferredBase = nt32Probe->OptionalHeader.ImageBase;
        out.numberOfSections = nt32Probe->FileHeader.NumberOfSections;
        out.fileCharacteristics = nt32Probe->FileHeader.Characteristics;
        out.baseRelocRva = nt32Probe->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress;
        out.baseRelocSize = nt32Probe->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size;
        comDir = nt32Probe->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR];
        firstSection = IMAGE_FIRST_SECTION(nt32Probe);
    }

    const SIZE_T sectionTableOffset = (SIZE_T)(reinterpret_cast<const BYTE*>(firstSection) - fileData);
    if (sectionTableOffset > fileLen ||
        (SIZE_T)out.numberOfSections * sizeof(IMAGE_SECTION_HEADER) > fileLen - sectionTableOffset)
    {
        PeLogf(log, L"Section table out of range: offset=0x%llX count=%u file len=%llu",
            (unsigned long long)sectionTableOffset, (unsigned)out.numberOfSections,
            (unsigned long long)fileLen);
        outError = ERROR_BAD_EXE_FORMAT;
        return false;
    }

    if (comDir.VirtualAddress != 0 && comDir.Size >= sizeof(IMAGE_COR20_HEADER))
    {
        DWORD clrFlags = 0;
        size_t corOff = 0;
        if (WcePeRvaToOffset(firstSection, out.numberOfSections, comDir.VirtualAddress, fileLen, corOff) &&
            corOff + sizeof(IMAGE_COR20_HEADER) <= fileLen)
        {
            IMAGE_COR20_HEADER corHdr = {};
            memcpy(&corHdr, fileData + corOff, sizeof(corHdr));
            clrFlags = corHdr.Flags;
        }
        PeLogf(log,
            L"Managed .NET / .NET Compact Framework PE detected (CLR header RVA=0x%X Size=0x%X Flags=0x%X ILONLY=%d); native execution is unsupported without a CLR runtime",
            (unsigned)comDir.VirtualAddress, (unsigned)comDir.Size, (unsigned)clrFlags, (clrFlags & 1u) ? 1 : 0);
        outError = ERROR_NOT_SUPPORTED;
        return false;
    }

    if (enforceArmOnly && (is64 || !WcePeIsArmMachine(out.machine)))
    {
        PeLogf(log,
            L"Unsupported PE architecture: Machine=0x%04X is64=%d (only ARM 0x01C0/0x01C2/0x01C4 PE32 executables are supported)",
            (unsigned)out.machine, is64 ? 1 : 0);
        outError = ERROR_IMAGE_MACHINE_TYPE_MISMATCH;
        return false;
    }

    if (out.fileCharacteristics & IMAGE_FILE_DLL)
    {
        PeLogf(log, L"Target is a DLL (IMAGE_FILE_DLL), not an executable: Characteristics=0x%04X",
            (unsigned)out.fileCharacteristics);
        outError = ERROR_BAD_EXE_FORMAT;
        return false;
    }

    if (!out.entryRVA || out.entryRVA >= out.sizeOfImage)
    {
        PeLogf(log, L"Invalid entry point: AddressOfEntryPoint=0x%X SizeOfImage=0x%llX",
            (unsigned)out.entryRVA, (unsigned long long)out.sizeOfImage);
        outError = ERROR_BAD_EXE_FORMAT;
        return false;
    }

    out.relocsStripped = (out.fileCharacteristics & IMAGE_FILE_RELOCS_STRIPPED) != 0;
    const BOOL relocDirUsable = out.baseRelocRva != 0 &&
        out.baseRelocSize >= sizeof(IMAGE_BASE_RELOCATION) &&
        ImageRangeValid(out.baseRelocRva, out.baseRelocSize, out.sizeOfImage);
    out.canRelocate = !out.relocsStripped && relocDirUsable;

    PeLogf(log, L"Base relocations: dirRVA=0x%X dirSize=0x%X RELOCS_STRIPPED=%d usable=%d",
        (unsigned)out.baseRelocRva, (unsigned)out.baseRelocSize,
        out.relocsStripped ? 1 : 0, out.canRelocate ? 1 : 0);

    if (!out.sizeOfImage || !out.sizeOfHeaders || out.sizeOfHeaders > out.sizeOfImage)
    {
        PeLogf(log, L"Invalid image sizes: SizeOfImage=0x%llX SizeOfHeaders=0x%llX",
            (unsigned long long)out.sizeOfImage, (unsigned long long)out.sizeOfHeaders);
        outError = ERROR_BAD_EXE_FORMAT;
        return false;
    }

    const SIZE_T ntHeaderEnd = (SIZE_T)dos->e_lfanew +
        (is64 ? sizeof(IMAGE_NT_HEADERS64) : sizeof(IMAGE_NT_HEADERS32));
    if (out.sizeOfHeaders < ntHeaderEnd)
    {
        PeLogf(log, L"SizeOfHeaders 0x%llX does not cover the NT headers (end=0x%llX)",
            (unsigned long long)out.sizeOfHeaders, (unsigned long long)ntHeaderEnd);
        outError = ERROR_BAD_EXE_FORMAT;
        return false;
    }

    try { out.image.assign(out.sizeOfImage, 0); }
    catch (...)
    {
        PeLogf(log, L"Out of memory for local image (0x%llX bytes)", (unsigned long long)out.sizeOfImage);
        outError = ERROR_NOT_ENOUGH_MEMORY;
        return false;
    }

    const SIZE_T headersInFile = (out.sizeOfHeaders <= fileLen) ? out.sizeOfHeaders : fileLen;
    if (headersInFile)
        memcpy(out.image.data(), fileData, headersInFile);

    for (WORD i = 0; i < out.numberOfSections; ++i)
    {
        const IMAGE_SECTION_HEADER* sh = &firstSection[i];
        if (!sh->SizeOfRawData)
            continue;

        const ULONGLONG rawEnd = (ULONGLONG)sh->PointerToRawData + sh->SizeOfRawData;
        const ULONGLONG virtualEnd = (ULONGLONG)sh->VirtualAddress + sh->SizeOfRawData;

        if (rawEnd > (ULONGLONG)fileLen || virtualEnd > (ULONGLONG)out.sizeOfImage)
        {
            PeLogf(log, L"Section %u out of range: raw=0x%X+0x%X (file=0x%llX) va=0x%X+0x%X (image=0x%llX)",
                (unsigned)i,
                (unsigned)sh->PointerToRawData, (unsigned)sh->SizeOfRawData, (unsigned long long)fileLen,
                (unsigned)sh->VirtualAddress, (unsigned)sh->SizeOfRawData, (unsigned long long)out.sizeOfImage);
            out.image.clear();
            outError = ERROR_BAD_EXE_FORMAT;
            return false;
        }

        memcpy(out.image.data() + sh->VirtualAddress, fileData + sh->PointerToRawData, sh->SizeOfRawData);
    }

    PeLogf(log, L"Local image prepared: SizeOfImage=0x%llX SizeOfHeaders=0x%llX headersInFile=0x%llX",
        (unsigned long long)out.sizeOfImage, (unsigned long long)out.sizeOfHeaders, (unsigned long long)headersInFile);
    return true;
}
