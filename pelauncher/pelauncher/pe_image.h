#pragma once

// OS-independent PE32/PE32+ parsing, RVA layout flattening, base relocation,
// import collection, and WinCE PE32 in-memory patching for PELauncher.
// Has no Win32 OS/process dependencies so it can be unit-tested on Linux.

#include "wce_pe_patcher.h"
#include <cstddef>
#include <functional>
#include <string>
#include <vector>

using PeLogFn = std::function<void(const wchar_t*)>;

struct BaseRelocCounts
{
    unsigned absolute;
    unsigned high;
    unsigned highAdj;
    unsigned highlow;
    unsigned dir64;
    unsigned thumbMov32;
    unsigned armMov32;
    unsigned unknown;
};

struct LoadedPeImage
{
    DWORD e_lfanew = 0;
    bool is64 = false;
    WORD machine = 0;
    DWORD entryRVA = 0;
    SIZE_T sizeOfImage = 0;
    SIZE_T sizeOfHeaders = 0;
    ULONGLONG preferredBase = 0;
    WORD numberOfSections = 0;
    WORD fileCharacteristics = 0;
    BOOL relocsStripped = FALSE;
    BOOL canRelocate = FALSE;
    DWORD baseRelocRva = 0;
    DWORD baseRelocSize = 0;
    std::vector<BYTE> image;
};

inline unsigned short ReadU16LE(const unsigned char* p)
{
    return (unsigned short)(p[0] | ((unsigned short)p[1] << 8));
}

inline void WriteU16LE(unsigned char* p, unsigned short v)
{
    p[0] = (unsigned char)(v & 0xFF);
    p[1] = (unsigned char)(v >> 8);
}

inline unsigned int ReadU32LE(const unsigned char* p)
{
    return (unsigned int)p[0] |
           ((unsigned int)p[1] << 8) |
           ((unsigned int)p[2] << 16) |
           ((unsigned int)p[3] << 24);
}

inline void WriteU32LE(unsigned char* p, unsigned int v)
{
    p[0] = (unsigned char)(v & 0xFF);
    p[1] = (unsigned char)((v >> 8) & 0xFF);
    p[2] = (unsigned char)((v >> 16) & 0xFF);
    p[3] = (unsigned char)((v >> 24) & 0xFF);
}

inline unsigned long long ReadU64LE(const unsigned char* p)
{
    return (unsigned long long)ReadU32LE(p) | ((unsigned long long)ReadU32LE(p + 4) << 32);
}

inline void WriteU64LE(unsigned char* p, unsigned long long v)
{
    WriteU32LE(p, (unsigned int)(v & 0xFFFFFFFFu));
    WriteU32LE(p + 4, (unsigned int)(v >> 32));
}

BOOL ImageRangeValid(ULONGLONG offset, SIZE_T length, SIZE_T imageSize);

BOOL ApplyBaseRelocations(BYTE* image, SIZE_T imageSize,
    DWORD relocRva, DWORD relocSize, ULONGLONG preferredBase, ULONGLONG remoteBase,
    BaseRelocCounts* counts, const PeLogFn& log = PeLogFn());

void FixWceEmptyIat(BYTE* image, SIZE_T imageSize,
    const IMAGE_OPTIONAL_HEADER32* oh, const PeLogFn& log = PeLogFn());

BOOL PatchWcePe32Image(IMAGE_NT_HEADERS32* nt,
    BYTE* localImage, SIZE_T localImageSize, const PeLogFn& log = PeLogFn());

bool WceCollectImportsFromImage(const BYTE* image, SIZE_T imageSize,
    const IMAGE_OPTIONAL_HEADER32* oh, std::vector<std::wstring>& imports);

bool ParseAndFlattenPeImage(const BYTE* fileData, SIZE_T fileLen, bool enforceArmOnly,
    LoadedPeImage& out, const PeLogFn& log, int& outError);
