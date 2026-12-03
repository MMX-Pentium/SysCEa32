#include "stdafx.h"
#include <vector>
#include <algorithm>
#include <string>
#include <set>
#include <map>
#include <utility>
#include <limits>
#include <stdio.h>

#include "resource.h"
#include "platform.h"
#include "state.h"
#include "logging.h"
#include "pe_logging.h"
#include "util.h"
#include "wce_dll_cache.h"
#include "wce_pe_patcher.h"

// Not declared by the MinGW headers, exported by ntdll.
extern "C" NTSTATUS NTAPI NtUnmapViewOfSection(HANDLE ProcessHandle, PVOID BaseAddress);

// Hidden by the default _WIN32_WINNT in the MinGW headers; exported by kernel32.
extern "C" WINBASEAPI DWORD WINAPI GetFinalPathNameByHandleW(HANDLE hFile, LPWSTR lpszFilePath, DWORD cchFilePath, DWORD dwFlags);

#define RunPEResult (!success ? GetLastError() : rc)

static LPCWSTR MemStateName(DWORD State)
{
    switch (State)
    {
    case MEM_COMMIT:  return L"COMMIT";
    case MEM_RESERVE: return L"RESERVE";
    case MEM_FREE:    return L"FREE";
    default:          return L"?";
    }
}

static LPCWSTR MemProtectName(DWORD Protect)
{
    switch (Protect & 0xFF)
    {
    case PAGE_NOACCESS:          return L"NOACCESS";
    case PAGE_READONLY:          return L"READONLY";
    case PAGE_READWRITE:         return L"READWRITE";
    case PAGE_WRITECOPY:         return L"WRITECOPY";
    case PAGE_EXECUTE:           return L"EXECUTE";
    case PAGE_EXECUTE_READ:      return L"EXECUTE_READ";
    case PAGE_EXECUTE_READWRITE: return L"EXECUTE_READWRITE";
    case PAGE_EXECUTE_WRITECOPY: return L"EXECUTE_WRITECOPY";
    default:                     return L"?";
    }
}

static LPCWSTR MemTypeName(DWORD Type)
{
    switch (Type)
    {
    case MEM_IMAGE:   return L"IMAGE";
    case MEM_MAPPED:  return L"MAPPED";
    case MEM_PRIVATE: return L"PRIVATE";
    case 0:           return L"NONE";
    default:          return L"?";
    }
}

// ---------------------------------------------------------------------------
// Base relocation helpers
//
// The encode/decode helpers below intentionally use no Windows types. The
// block between the BEGIN/END markers is extracted verbatim by the host unit
// test, so keep it self-contained.
// BEGIN_BASE_RELOCATION_HELPERS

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

static unsigned short ReadU16LE(const unsigned char* p)
{
    return (unsigned short)(p[0] | ((unsigned short)p[1] << 8));
}

static void WriteU16LE(unsigned char* p, unsigned short v)
{
    p[0] = (unsigned char)(v & 0xFF);
    p[1] = (unsigned char)(v >> 8);
}

static unsigned int ReadU32LE(const unsigned char* p)
{
    return (unsigned int)p[0] |
           ((unsigned int)p[1] << 8) |
           ((unsigned int)p[2] << 16) |
           ((unsigned int)p[3] << 24);
}

static void WriteU32LE(unsigned char* p, unsigned int v)
{
    p[0] = (unsigned char)(v & 0xFF);
    p[1] = (unsigned char)((v >> 8) & 0xFF);
    p[2] = (unsigned char)((v >> 16) & 0xFF);
    p[3] = (unsigned char)((v >> 24) & 0xFF);
}

static unsigned long long ReadU64LE(const unsigned char* p)
{
    return (unsigned long long)ReadU32LE(p) | ((unsigned long long)ReadU32LE(p + 4) << 32);
}

static void WriteU64LE(unsigned char* p, unsigned long long v)
{
    WriteU32LE(p, (unsigned int)(v & 0xFFFFFFFFu));
    WriteU32LE(p + 4, (unsigned int)(v >> 32));
}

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

// END_BASE_RELOCATION_HELPERS

// [start, start+size) and [otherStart, otherEnd) intersect?
static BOOL RangesOverlap(ULONGLONG start, SIZE_T size, ULONGLONG otherStart, ULONGLONG otherEnd)
{
    const ULONGLONG end = start + size;
    return start < otherEnd && otherStart < end;
}

// Sum the contiguous regions that belong to one mapped image. Sections with
// different protections are reported as separate regions by VirtualQueryEx.
static BOOL QueryMappedImageSpan(HANDLE hProcess, ULONG_PTR base, ULONGLONG* spanStart, SIZE_T* spanSize)
{
    *spanStart = base;
    *spanSize = 0;

    if (!base)
        return FALSE;

    ULONGLONG end = base;
    ULONG_PTR address = base;

    for (unsigned i = 0; i < 1024; ++i)
    {
        MEMORY_BASIC_INFORMATION mbi;
        SecureZeroMemory(&mbi, sizeof(mbi));

        if (VirtualQueryEx(hProcess, (LPCVOID)address, &mbi, sizeof(mbi)) != sizeof(mbi))
            break;
        if ((ULONG_PTR)mbi.AllocationBase != base)
            break;
        if (mbi.State == MEM_FREE)
            break;

        const ULONGLONG regionEnd = (ULONGLONG)(ULONG_PTR)mbi.BaseAddress + mbi.RegionSize;
        if (regionEnd <= end)
            break;

        end = regionEnd;

        const ULONG_PTR next = (ULONG_PTR)end;
        if ((ULONGLONG)next != end)
            break;
        address = next;
    }

    *spanSize = (SIZE_T)(end - base);
    return end > base;
}

static BOOL ImageRangeValid(ULONGLONG offset, SIZE_T length, SIZE_T imageSize)
{
    return offset <= (ULONGLONG)imageSize &&
           (ULONGLONG)length <= (ULONGLONG)imageSize - offset;
}

static BOOL ApplyBaseRelocations(HWND hDlg, BYTE* image, SIZE_T imageSize,
    DWORD relocRva, DWORD relocSize, ULONGLONG preferredBase, ULONGLONG remoteBase,
    BaseRelocCounts* counts)
{
    SecureZeroMemory(counts, sizeof(*counts));

    if (!relocRva || relocSize < sizeof(IMAGE_BASE_RELOCATION) ||
        !ImageRangeValid(relocRva, relocSize, imageSize))
    {
        Logf(hDlg, L"Base relocation directory is invalid: RVA=0x%X Size=0x%X ImageSize=0x%llX",
            (unsigned)relocRva, (unsigned)relocSize, (unsigned long long)imageSize);
        return FALSE;
    }

    const unsigned int delta32 = (unsigned int)(remoteBase - preferredBase);
    const unsigned long long delta64 = remoteBase - preferredBase;

    Logf(hDlg, L"Applying base relocations: delta=0x%llX (remote=0x%llX preferred=0x%llX)",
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
            Logf(hDlg, L"Malformed relocation block at offset 0x%X: SizeOfBlock=0x%X (dirSize=0x%X)",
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
                    Logf(hDlg, L"HIGH relocation out of range: RVA=0x%X", (unsigned)target64);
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
                    Logf(hDlg, L"HIGHADJ relocation out of range: RVA=0x%X", (unsigned)target64);
                    return FALSE;
                }
                // The low 16 bits of the 32-bit field are stored in the next
                // relocation entry itself (the whole entry is data, not a
                // type/offset pair), treated as a signed value.
                if (i + 1 >= entryCount)
                {
                    Logf(hDlg, L"HIGHADJ relocation at RVA=0x%X has no following low-part entry",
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
                    Logf(hDlg, L"HIGHLOW relocation out of range: RVA=0x%X", (unsigned)target64);
                    return FALSE;
                }
                WriteU32LE(image + target, ReadU32LE(image + target) + delta32);
                counts->highlow++;
                break;

            case IMAGE_REL_BASED_DIR64:
                if (!ImageRangeValid(target64, 8, imageSize))
                {
                    Logf(hDlg, L"DIR64 relocation out of range: RVA=0x%X", (unsigned)target64);
                    return FALSE;
                }
                WriteU64LE(image + target, ReadU64LE(image + target) + delta64);
                counts->dir64++;
                break;

            case IMAGE_REL_BASED_THUMB_MOV32:
            {
                if (!ImageRangeValid(target64, 8, imageSize))
                {
                    Logf(hDlg, L"THUMB_MOV32 relocation out of range: RVA=0x%X", (unsigned)target64);
                    return FALSE;
                }

                unsigned int value = 0;
                unsigned rd = 0;
                if (!DecodeThumbMov32Pair(image + target, &value, &rd))
                {
                    Logf(hDlg, L"Invalid THUMB_MOV32 MOVW/MOVT pair at RVA=0x%X", (unsigned)target64);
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
                    Logf(hDlg, L"ARM_MOV32 relocation out of range: RVA=0x%X", (unsigned)target64);
                    return FALSE;
                }

                unsigned int value = 0;
                unsigned rd = 0;
                if (!DecodeArmMov32Pair(image + target, &value, &rd))
                {
                    Logf(hDlg, L"Invalid ARM_MOV32 MOVW/MOVT pair at RVA=0x%X", (unsigned)target64);
                    return FALSE;
                }

                EncodeArmMov32Pair(image + target, value + delta32, rd);
                counts->armMov32++;
                break;
            }

            default:
                counts->unknown++;
                Logf(hDlg, L"Unsupported base relocation type %u at RVA=0x%X",
                    type, (unsigned)target64);
                break;
            }
        }

        blocks++;
        offset += blockSize;
    }

    const unsigned total = counts->high + counts->highAdj + counts->highlow +
        counts->dir64 + counts->thumbMov32 + counts->armMov32 + counts->unknown;
    Logf(hDlg, L"Base relocations applied: HIGH=%u HIGHADJ=%u HIGHLOW=%u DIR64=%u THUMB_MOV32=%u ARM_MOV32=%u ABSOLUTE=%u UNKNOWN=%u (applied=%u blocks=%u)",
        counts->high, counts->highAdj, counts->highlow, counts->dir64, counts->thumbMov32, counts->armMov32,
        counts->absolute, counts->unknown, total, blocks);

    return counts->unknown == 0;
}

// One VirtualQueryEx result, including allocation base and protection modifiers.
static BOOL LogMemoryRegion(HWND hDlg, HANDLE hProcess, ULONG_PTR Address, LPCWSTR Label)
{
    MEMORY_BASIC_INFORMATION mbi;
    SecureZeroMemory(&mbi, sizeof(mbi));

    if (VirtualQueryEx(hProcess, (LPCVOID)Address, &mbi, sizeof(mbi)) != sizeof(mbi))
    {
        Logf(hDlg, L"  %s 0x%08X: VirtualQueryEx failed: %u", Label, (unsigned)Address, GetLastError());
        return FALSE;
    }

    Logf(hDlg, L"  %s 0x%08X: Base=0x%08X Size=0x%08X State=0x%04X(%-7s) Protect=0x%02X(%-16s) Type=0x%08X(%s) AllocBase=0x%08X",
        Label, (unsigned)Address,
        (unsigned)(ULONG_PTR)mbi.BaseAddress, (unsigned)mbi.RegionSize,
        (unsigned)mbi.State, MemStateName(mbi.State),
        (unsigned)(mbi.Protect & 0xFF), MemProtectName(mbi.Protect),
        (unsigned)mbi.Type, MemTypeName(mbi.Type),
        (unsigned)(ULONG_PTR)mbi.AllocationBase);
    return TRUE;
}

// Walk the child address space region by region, printing Base/Size/State/Protect/Type.
static VOID LogMemoryMap(HWND hDlg, HANDLE hProcess, ULONG_PTR Start, ULONG_PTR End)
{
    Logf(hDlg, L"Child memory map 0x%08X-0x%08X:", (unsigned)Start, (unsigned)End);

    ULONG_PTR Address = Start;
    while (Address < End)
    {
        MEMORY_BASIC_INFORMATION mbi;
        SecureZeroMemory(&mbi, sizeof(mbi));

        if (VirtualQueryEx(hProcess, (LPCVOID)Address, &mbi, sizeof(mbi)) != sizeof(mbi))
        {
            Logf(hDlg, L"  VirtualQueryEx(0x%08X) failed: %u", (unsigned)Address, GetLastError());
            return;
        }

        Logf(hDlg, L"  Base=0x%08X Size=0x%08X State=0x%04X(%-7s) Protect=0x%02X(%-16s) Type=0x%08X(%s)",
            (unsigned)(ULONG_PTR)mbi.BaseAddress, (unsigned)mbi.RegionSize,
            (unsigned)mbi.State, MemStateName(mbi.State),
            (unsigned)(mbi.Protect & 0xFF), MemProtectName(mbi.Protect),
            (unsigned)mbi.Type, MemTypeName(mbi.Type));

        ULONG_PTR Next = (ULONG_PTR)mbi.BaseAddress + mbi.RegionSize;
        if (Next <= Address)
            break;
        Address = Next;
    }
}

static LPCWSTR ExceptionName(DWORD Code)
{
    switch (Code)
    {
    case EXCEPTION_ACCESS_VIOLATION:         return L"ACCESS_VIOLATION";
    case EXCEPTION_DATATYPE_MISALIGNMENT:    return L"DATATYPE_MISALIGNMENT";
    case EXCEPTION_BREAKPOINT:               return L"BREAKPOINT";
    case EXCEPTION_SINGLE_STEP:              return L"SINGLE_STEP";
    case EXCEPTION_ARRAY_BOUNDS_EXCEEDED:    return L"ARRAY_BOUNDS_EXCEEDED";
    case EXCEPTION_FLT_DENORMAL_OPERAND:     return L"FLT_DENORMAL_OPERAND";
    case EXCEPTION_FLT_DIVIDE_BY_ZERO:       return L"FLT_DIVIDE_BY_ZERO";
    case EXCEPTION_FLT_INEXACT_RESULT:       return L"FLT_INEXACT_RESULT";
    case EXCEPTION_FLT_INVALID_OPERATION:    return L"FLT_INVALID_OPERATION";
    case EXCEPTION_FLT_OVERFLOW:             return L"FLT_OVERFLOW";
    case EXCEPTION_FLT_STACK_CHECK:          return L"FLT_STACK_CHECK";
    case EXCEPTION_FLT_UNDERFLOW:            return L"FLT_UNDERFLOW";
    case EXCEPTION_INT_DIVIDE_BY_ZERO:       return L"INT_DIVIDE_BY_ZERO";
    case EXCEPTION_INT_OVERFLOW:             return L"INT_OVERFLOW";
    case EXCEPTION_PRIV_INSTRUCTION:         return L"PRIV_INSTRUCTION";
    case EXCEPTION_IN_PAGE_ERROR:            return L"IN_PAGE_ERROR";
    case EXCEPTION_ILLEGAL_INSTRUCTION:      return L"ILLEGAL_INSTRUCTION";
    case EXCEPTION_NONCONTINUABLE_EXCEPTION: return L"NONCONTINUABLE_EXCEPTION";
    case EXCEPTION_STACK_OVERFLOW:           return L"STACK_OVERFLOW";
    case EXCEPTION_INVALID_DISPOSITION:      return L"INVALID_DISPOSITION";
    case EXCEPTION_GUARD_PAGE:               return L"GUARD_PAGE";
    case EXCEPTION_INVALID_HANDLE:           return L"INVALID_HANDLE";
    // NTSTATUS values that the Windows loader reports as exceptions while
    // resolving WinCE imports. These are not in the EXCEPTION_* list above.
    case 0xC0000138:                         return L"STATUS_ORDINAL_NOT_FOUND";
    case 0xC0000139:                         return L"STATUS_ENTRYPOINT_NOT_FOUND";
    case 0xC0000135:                         return L"STATUS_DLL_NOT_FOUND";
    case 0xC000007B:                         return L"STATUS_INVALID_IMAGE_FORMAT";
    case 0xC0000142:                         return L"STATUS_DLL_INIT_FAILED";
    case 0xC000013A:                         return L"STATUS_CONTROL_C_EXIT";
    default:                                 return L"?";
    }
}

static LPCWSTR AccessOperationName(ULONG_PTR Operation)
{
    switch (Operation)
    {
    case 0:  return L"read";
    case 1:  return L"write";
    case 8:  return L"execute";
    default: return L"?";
    }
}

// Read the faulting thread's context while the debug event is still pending,
// then dump the instruction bytes at the reported PC. The dump makes an
// unresolved import/blx through a null IAT slot immediately obvious.
static VOID LogDebugThreadContext(HWND hDlg, HANDLE hProcess, DWORD ThreadId)
{
    HANDLE hThread = OpenThread(THREAD_GET_CONTEXT | THREAD_QUERY_INFORMATION, FALSE, ThreadId);
    if (!hThread)
    {
        Logf(hDlg, L"  thread %u: OpenThread failed: %u", (unsigned)ThreadId, GetLastError());
        return;
    }

    CONTEXT dbgCtx;
    SecureZeroMemory(&dbgCtx, sizeof(dbgCtx));
    dbgCtx.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;

    if (!GetThreadContext(hThread, &dbgCtx))
    {
        Logf(hDlg, L"  thread %u: GetThreadContext failed: %u", (unsigned)ThreadId, GetLastError());
    }
    else
    {
        ULONG_PTR pc = 0;
#if defined(EnvARM)
        Logf(hDlg, L"  thread %u CONTEXT: R0=0x%08X R1=0x%08X R2=0x%08X R3=0x%08X R11=0x%08X Sp=0x%08X Lr=0x%08X Pc=0x%08X Cpsr=0x%08X",
            (unsigned)ThreadId, (unsigned)dbgCtx.R0, (unsigned)dbgCtx.R1,
            (unsigned)dbgCtx.R2, (unsigned)dbgCtx.R3, (unsigned)dbgCtx.R11,
            (unsigned)dbgCtx.Sp, (unsigned)dbgCtx.Lr, (unsigned)dbgCtx.Pc,
            (unsigned)dbgCtx.Cpsr);
        pc = (ULONG_PTR)(dbgCtx.Pc & ~1u);
#elif defined(Env64)
        Logf(hDlg, L"  thread %u CONTEXT: Rip=0x%p Rsp=0x%p Rbp=0x%p Rax=0x%p",
            (unsigned)ThreadId, (void*)dbgCtx.Rip, (void*)dbgCtx.Rsp,
            (void*)dbgCtx.Rbp, (void*)dbgCtx.Rax);
        pc = (ULONG_PTR)dbgCtx.Rip;
#else
        Logf(hDlg, L"  thread %u CONTEXT: Eip=0x%08X Esp=0x%08X Ebp=0x%08X Eax=0x%08X",
            (unsigned)ThreadId, (unsigned)dbgCtx.Eip, (unsigned)dbgCtx.Esp,
            (unsigned)dbgCtx.Ebp, (unsigned)dbgCtx.Eax);
        pc = (ULONG_PTR)dbgCtx.Eip;
#endif

        BYTE code[16] = { 0 };
        SIZE_T codeRead = 0;
        if (hProcess && pc && ReadProcessMemory(hProcess, (LPCVOID)pc, code,
                sizeof(code), &codeRead) && codeRead)
        {
            WCHAR hex[16 * 3 + 1] = { 0 };
            for (SIZE_T i = 0; i < codeRead; ++i)
                swprintf_s(hex + i * 3, _countof(hex) - i * 3, L"%02X ", code[i]);
            Logf(hDlg, L"  code @0x%08X (%u bytes): %s",
                (unsigned)pc, (unsigned)codeRead, hex);
        }
        else
        {
            Logf(hDlg, L"  code @0x%08X: ReadProcessMemory failed: %u",
                (unsigned)pc, GetLastError());
#if defined(EnvARM)
            const ULONG_PTR lrAddr = (ULONG_PTR)(dbgCtx.Lr & ~1u);
            if (hProcess && lrAddr >= 16)
            {
                BYTE lrCode[24] = { 0 };
                SIZE_T lrRead = 0;
                if (ReadProcessMemory(hProcess, (LPCVOID)(lrAddr - 16), lrCode, sizeof(lrCode), &lrRead) && lrRead)
                {
                    WCHAR hex[24 * 3 + 1] = { 0 };
                    for (SIZE_T i = 0; i < lrRead; ++i)
                        swprintf_s(hex + i * 3, _countof(hex) - i * 3, L"%02X ", lrCode[i]);
                    Logf(hDlg, L"  caller code @LR-16 (0x%08X, %u bytes): %s",
                        (unsigned)(lrAddr - 16), (unsigned)lrRead, hex);

                    // If instruction at LR-4 is A32 BL (cond 1011 imm24), also inspect its target!
                    if (lrRead >= 16)
                    {
                        DWORD callInsn = 0;
                        memcpy(&callInsn, lrCode + 12, sizeof(DWORD));
                        if ((callInsn & 0x0F000000u) == 0x0B000000u)
                        {
                            INT32 imm24 = static_cast<INT32>(callInsn & 0x00FFFFFFu);
                            if (imm24 & 0x00800000)
                                imm24 |= static_cast<INT32>(0xFF000000u);
                            ULONG_PTR targetAddr = (lrAddr - 4) + 8 + static_cast<ULONG_PTR>(static_cast<LONG_PTR>(imm24) << 2);
                            BYTE tgtCode[24] = { 0 };
                            SIZE_T tgtRead = 0;
                            if (ReadProcessMemory(hProcess, (LPCVOID)targetAddr, tgtCode, sizeof(tgtCode), &tgtRead) && tgtRead)
                            {
                                WCHAR thex[24 * 3 + 1] = { 0 };
                                for (SIZE_T i = 0; i < tgtRead; ++i)
                                    swprintf_s(thex + i * 3, _countof(thex) - i * 3, L"%02X ", tgtCode[i]);
                                Logf(hDlg, L"  BL target @0x%08X (%u bytes): %s",
                                    (unsigned)targetAddr, (unsigned)tgtRead, thex);
                            }
                        }
                    }
                }
            }
#endif
        }
    }

    CloseHandle(hThread);
}

static VOID LogDebugImagePath(HWND hDlg, HANDLE hFile, std::wstring* outPath = NULL)
{
    if (outPath)
        outPath->clear();
    if (!hFile)
    {
        Logf(hDlg, L"  path: <unavailable>");
        return;
    }

    WCHAR path[MAX_PATH] = { };
    DWORD len = GetFinalPathNameByHandleW(hFile, path, _countof(path), FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    if (len > 0 && len < _countof(path))
    {
        if (outPath)
            outPath->assign(path, len);
        Logf(hDlg, L"  path: %s", path);
    }
    else
    {
        Logf(hDlg, L"  path: <GetFinalPathNameByHandleW failed: %u>", GetLastError());
    }
}

namespace {

struct DiagExportSet
{
    std::wstring path;
    std::set<DWORD> ordinals;
    std::set<std::string> names;
};

static std::wstring DiagToLowerW(const std::wstring& s)
{
    std::wstring out = s;
    for (WCHAR& c : out)
        c = static_cast<WCHAR>(towlower(c));
    return out;
}

static std::wstring DiagBaseNameW(const std::wstring& s)
{
    size_t pos = s.find_last_of(L"\\/");
    return (pos == std::wstring::npos) ? s : s.substr(pos + 1);
}

static bool DiagReadFileBytes(const std::wstring& path, std::vector<BYTE>& outBuf)
{
    outBuf.clear();
    if (path.empty())
        return false;
    HANDLE hf = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
        NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE)
        return false;
    LARGE_INTEGER sz = {};
    if (!GetFileSizeEx(hf, &sz) || sz.QuadPart < 0x100 || sz.QuadPart > 64 * 1024 * 1024)
    {
        CloseHandle(hf);
        return false;
    }
    outBuf.resize(static_cast<size_t>(sz.QuadPart));
    DWORD br = 0;
    BOOL ok = ReadFile(hf, outBuf.data(), static_cast<DWORD>(outBuf.size()), &br, NULL) && br == outBuf.size();
    CloseHandle(hf);
    return ok != FALSE;
}

static bool DiagRvaToOff(const IMAGE_SECTION_HEADER* secs, WORD numSecs, DWORD rva, size_t fileLen, size_t* outOff)
{
    for (WORD i = 0; i < numSecs; ++i)
    {
        DWORD va = secs[i].VirtualAddress;
        DWORD span = secs[i].Misc.VirtualSize > secs[i].SizeOfRawData
            ? secs[i].Misc.VirtualSize : secs[i].SizeOfRawData;
        if (rva >= va && rva < va + span)
        {
            size_t off = static_cast<size_t>(secs[i].PointerToRawData) + (rva - va);
            if (off < fileLen)
            {
                *outOff = off;
                return true;
            }
            return false;
        }
    }
    return false;
}

static bool DiagReadCString(const std::vector<BYTE>& buf, size_t off, std::string& out)
{
    out.clear();
    if (off >= buf.size())
        return false;
    size_t maxLen = buf.size() - off;
    if (maxLen > 256)
        maxLen = 256;
    for (size_t i = 0; i < maxLen; ++i)
    {
        char c = static_cast<char>(buf[off + i]);
        if (c == '\0')
            return !out.empty();
        out.push_back(c);
    }
    return false;
}

static bool DiagParsePe32Exports(const std::wstring& path, DiagExportSet& out)
{
    std::vector<BYTE> buf;
    if (!DiagReadFileBytes(path, buf))
        return false;
    if (buf.size() < sizeof(IMAGE_DOS_HEADER))
        return false;
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(buf.data());
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew < 0 ||
        static_cast<size_t>(dos->e_lfanew) + sizeof(IMAGE_NT_HEADERS32) > buf.size())
        return false;
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS32*>(buf.data() + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE || nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR32_MAGIC)
        return false;
    const WORD numSecs = nt->FileHeader.NumberOfSections;
    const size_t secOff = static_cast<size_t>(dos->e_lfanew) + FIELD_OFFSET(IMAGE_NT_HEADERS32, OptionalHeader) + nt->FileHeader.SizeOfOptionalHeader;
    if (secOff + static_cast<size_t>(numSecs) * sizeof(IMAGE_SECTION_HEADER) > buf.size())
        return false;
    const auto* secs = reinterpret_cast<const IMAGE_SECTION_HEADER*>(buf.data() + secOff);

    out.path = path;
    const DWORD expRva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
    const DWORD expSz = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size;
    if (!expRva || !expSz)
        return true;

    size_t expOff = 0;
    if (!DiagRvaToOff(secs, numSecs, expRva, buf.size(), &expOff) || expOff + sizeof(IMAGE_EXPORT_DIRECTORY) > buf.size())
        return true;

    const auto* exp = reinterpret_cast<const IMAGE_EXPORT_DIRECTORY*>(buf.data() + expOff);
    size_t funcsOff = 0;
    if (exp->AddressOfFunctions && DiagRvaToOff(secs, numSecs, exp->AddressOfFunctions, buf.size(), &funcsOff))
    {
        for (DWORD i = 0; i < exp->NumberOfFunctions && i < 65536; ++i)
        {
            if (funcsOff + (i + 1) * sizeof(DWORD) > buf.size())
                break;
            DWORD fnRva = 0;
            memcpy(&fnRva, buf.data() + funcsOff + i * sizeof(DWORD), sizeof(DWORD));
            if (fnRva != 0)
                out.ordinals.insert(exp->Base + i);
        }
    }
    size_t namesOff = 0;
    if (exp->AddressOfNames && DiagRvaToOff(secs, numSecs, exp->AddressOfNames, buf.size(), &namesOff))
    {
        for (DWORD i = 0; i < exp->NumberOfNames && i < 65536; ++i)
        {
            if (namesOff + (i + 1) * sizeof(DWORD) > buf.size())
                break;
            DWORD nameRva = 0;
            memcpy(&nameRva, buf.data() + namesOff + i * sizeof(DWORD), sizeof(DWORD));
            size_t nOff = 0;
            std::string name;
            if (nameRva && DiagRvaToOff(secs, numSecs, nameRva, buf.size(), &nOff) && DiagReadCString(buf, nOff, name))
                out.names.insert(name);
        }
    }
    return true;
}

static bool DiagIsWindowsSystemPath(const std::wstring& path)
{
    std::wstring low = DiagToLowerW(path);
    return (low.find(L"\\windows\\sysarm32\\") != std::wstring::npos ||
            low.find(L"\\windows\\system32\\") != std::wstring::npos ||
            low.find(L"\\windows\\winsxs\\") != std::wstring::npos);
}

static void DiagnoseMissingImports(
    HWND hDlg,
    LPCWSTR targetFilePath,
    const std::map<LPVOID, std::wstring>& loadedDlls,
    std::set<std::wstring>& reportedKeys)
{
    std::map<std::wstring, DiagExportSet> exportsByDll;
    for (const auto& kv : loadedDlls)
    {
        if (kv.second.empty())
            continue;
        std::wstring key = DiagToLowerW(DiagBaseNameW(kv.second));
        if (exportsByDll.find(key) == exportsByDll.end())
        {
            DiagExportSet es;
            if (DiagParsePe32Exports(kv.second, es))
                exportsByDll.emplace(key, std::move(es));
        }
    }

    std::vector<std::wstring> modulesToCheck;
    if (targetFilePath && targetFilePath[0])
        modulesToCheck.push_back(targetFilePath);
    for (const auto& kv : loadedDlls)
    {
        if (!kv.second.empty() && !DiagIsWindowsSystemPath(kv.second))
            modulesToCheck.push_back(kv.second);
    }

    int reportedNow = 0;
    for (const auto& modPath : modulesToCheck)
    {
        std::vector<BYTE> buf;
        if (!DiagReadFileBytes(modPath, buf))
            continue;
        if (buf.size() < sizeof(IMAGE_DOS_HEADER))
            continue;
        const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(buf.data());
        if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew < 0 ||
            static_cast<size_t>(dos->e_lfanew) + sizeof(IMAGE_NT_HEADERS32) > buf.size())
            continue;
        const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS32*>(buf.data() + dos->e_lfanew);
        if (nt->Signature != IMAGE_NT_SIGNATURE || nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR32_MAGIC)
            continue;
        const WORD numSecs = nt->FileHeader.NumberOfSections;
        const size_t secOff = static_cast<size_t>(dos->e_lfanew) + FIELD_OFFSET(IMAGE_NT_HEADERS32, OptionalHeader) + nt->FileHeader.SizeOfOptionalHeader;
        if (secOff + static_cast<size_t>(numSecs) * sizeof(IMAGE_SECTION_HEADER) > buf.size())
            continue;
        const auto* secs = reinterpret_cast<const IMAGE_SECTION_HEADER*>(buf.data() + secOff);

        const DWORD impRva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
        if (!impRva)
            continue;
        size_t impOff = 0;
        if (!DiagRvaToOff(secs, numSecs, impRva, buf.size(), &impOff))
            continue;

        std::wstring modBase = DiagBaseNameW(modPath);
        for (size_t d = 0; d < 128; ++d)
        {
            if (impOff + (d + 1) * sizeof(IMAGE_IMPORT_DESCRIPTOR) > buf.size())
                break;
            IMAGE_IMPORT_DESCRIPTOR desc = {};
            memcpy(&desc, buf.data() + impOff + d * sizeof(desc), sizeof(desc));
            if (desc.OriginalFirstThunk == 0 && desc.Name == 0 && desc.FirstThunk == 0)
                break;
            size_t nameOff = 0;
            std::string dllA;
            if (!desc.Name || !DiagRvaToOff(secs, numSecs, desc.Name, buf.size(), &nameOff) ||
                !DiagReadCString(buf, nameOff, dllA))
                continue;
            std::wstring dllW;
            for (char c : dllA)
                dllW.push_back(static_cast<WCHAR>(static_cast<unsigned char>(c)));
            std::wstring dllKey = DiagToLowerW(dllW);
            if (dllKey == L"shcore" || dllKey == L"shcore.dll")
                dllKey = L"wceshc.dll";
            else if (dllKey.find(L'.') == std::wstring::npos &&
                     exportsByDll.find(dllKey) == exportsByDll.end())
                dllKey += L".dll";
            auto expIt = exportsByDll.find(dllKey);
            if (expIt == exportsByDll.end())
            {
                WCHAR keyBuf[512] = {};
                swprintf_s(keyBuf, _countof(keyBuf), L"%s->MISSING_DLL:%s", modBase.c_str(), dllKey.c_str());
                if (reportedKeys.insert(keyBuf).second)
                {
                    Logf(hDlg, L"  [MISSING DLL] %s -> %s (mapped=%s, not loaded)",
                        modBase.c_str(), dllW.c_str(), dllKey.c_str());
                    reportedNow++;
                }
                continue;
            }

            DWORD thunkRva = desc.OriginalFirstThunk ? desc.OriginalFirstThunk : desc.FirstThunk;
            size_t thunkOff = 0;
            if (!thunkRva || !DiagRvaToOff(secs, numSecs, thunkRva, buf.size(), &thunkOff))
                continue;

            for (size_t t = 0; t < 4096; ++t)
            {
                if (thunkOff + (t + 1) * sizeof(DWORD) > buf.size())
                    break;
                DWORD tv = 0;
                memcpy(&tv, buf.data() + thunkOff + t * sizeof(DWORD), sizeof(DWORD));
                if (tv == 0)
                    break;
                if (tv & IMAGE_ORDINAL_FLAG32)
                {
                    DWORD ord = tv & 0xFFFFu;
                    if (expIt->second.ordinals.find(ord) == expIt->second.ordinals.end())
                    {
                        WCHAR keyBuf[512] = {};
                        swprintf_s(keyBuf, _countof(keyBuf), L"%s->%s@%u", modBase.c_str(), dllW.c_str(), (unsigned)ord);
                        if (reportedKeys.insert(keyBuf).second)
                        {
                            Logf(hDlg, L"  [MISSING IMPORT] %s -> %s @%u (loaded: %s)",
                                modBase.c_str(), dllW.c_str(), (unsigned)ord, expIt->second.path.c_str());
                            reportedNow++;
                        }
                    }
                }
                else
                {
                    size_t ibnOff = 0;
                    std::string fnA;
                    if (DiagRvaToOff(secs, numSecs, tv + 2u, buf.size(), &ibnOff) &&
                        DiagReadCString(buf, ibnOff, fnA))
                    {
                        if (expIt->second.names.find(fnA) == expIt->second.names.end())
                        {
                            std::wstring fnW;
                            for (char c : fnA)
                                fnW.push_back(static_cast<WCHAR>(static_cast<unsigned char>(c)));
                            WCHAR keyBuf[512] = {};
                            swprintf_s(keyBuf, _countof(keyBuf), L"%s->%s!%s", modBase.c_str(), dllW.c_str(), fnW.c_str());
                            if (reportedKeys.insert(keyBuf).second)
                            {
                                Logf(hDlg, L"  [MISSING IMPORT] %s -> %s!%s (loaded: %s)",
                                    modBase.c_str(), dllW.c_str(), fnW.c_str(), expIt->second.path.c_str());
                                reportedNow++;
                            }
                        }
                    }
                }
            }
        }
    }
    if (reportedNow == 0)
        Logf(hDlg, L"  [MISSING IMPORT] (no additional unresolved static imports found in currently loaded modules)");
}

static void DiagnoseNullCallTarget(
    HWND hDlg,
    HANDLE hProcess,
    ULONG_PTR lrAddr,
    const std::map<LPVOID, std::wstring>& loadedDlls)
{
    // Find which loaded DLL contains lrAddr (highest base <= lrAddr within 64MB).
    ULONG_PTR modBase = 0;
    std::wstring modPath;
    for (const auto& kv : loadedDlls)
    {
        ULONG_PTR b = reinterpret_cast<ULONG_PTR>(kv.first);
        if (b <= lrAddr && (lrAddr - b) < 0x04000000u && b >= modBase)
        {
            modBase = b;
            modPath = kv.second;
        }
    }
    if (!modPath.empty())
    {
        Logf(hDlg, L"  [NULL CALL] LR=0x%08X is in %s + 0x%X",
            (unsigned)lrAddr, DiagBaseNameW(modPath).c_str(), (unsigned)(lrAddr - modBase));
    }

    if (lrAddr < 4)
        return;
    DWORD callInsn = 0;
    SIZE_T got = 0;
    if (!ReadProcessMemory(hProcess, (LPCVOID)(lrAddr - 4), &callInsn, sizeof(callInsn), &got) || got != 4)
        return;
    if ((callInsn & 0x0F000000u) != 0x0B000000u)
        return;

    INT32 imm24 = static_cast<INT32>(callInsn & 0x00FFFFFFu);
    if (imm24 & 0x00800000)
        imm24 |= static_cast<INT32>(0xFF000000u);
    ULONG_PTR targetAddr = (lrAddr - 4) + 8 + static_cast<ULONG_PTR>(static_cast<LONG_PTR>(imm24) << 2);

    DWORD words[6] = {};
    SIZE_T wGot = 0;
    if (!ReadProcessMemory(hProcess, (LPCVOID)targetAddr, words, sizeof(words), &wGot) || wGot < 12)
        return;

    // Detect WinCE/MSVC ARM IAT thunk:
    //   ldr r12, [pc, #0]  (0xE59FC000)
    //   ldr pc, [r12]      (0xE59CF000)
    //   .long iatSlotVA
    // or ldr r12, [pc, #imm] followed by ldr pc, [r12]
    ULONG_PTR slotVa = 0;
    if ((words[0] & 0xFFFFF000u) == 0xE59FC000u && words[1] == 0xE59CF000u)
    {
        DWORD imm12 = words[0] & 0xFFFu;
        ULONG_PTR litAddr = targetAddr + 8 + imm12;
        DWORD v = 0;
        SIZE_T vg = 0;
        if (ReadProcessMemory(hProcess, (LPCVOID)litAddr, &v, sizeof(v), &vg) && vg == 4)
            slotVa = v;
    }
    if (!slotVa)
        return;

    DWORD slotVal = 0;
    SIZE_T svGot = 0;
    ReadProcessMemory(hProcess, (LPCVOID)slotVa, &slotVal, sizeof(slotVal), &svGot);
    Logf(hDlg, L"  [NULL CALL] Thunk @0x%08X -> slot VA=0x%08X (RVA=0x%X, value=0x%08X)",
        (unsigned)targetAddr, (unsigned)slotVa,
        modBase ? (unsigned)(slotVa - modBase) : 0u, (unsigned)slotVal);

    if (!modBase || modPath.empty() || slotVa < modBase)
        return;
    const DWORD slotRva = static_cast<DWORD>(slotVa - modBase);

    std::vector<BYTE> buf;
    if (!DiagReadFileBytes(modPath, buf) || buf.size() < sizeof(IMAGE_DOS_HEADER))
        return;
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(buf.data());
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew < 0 ||
        static_cast<size_t>(dos->e_lfanew) + sizeof(IMAGE_NT_HEADERS32) > buf.size())
        return;
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS32*>(buf.data() + dos->e_lfanew);
    const WORD numSecs = nt->FileHeader.NumberOfSections;
    const size_t secOff = static_cast<size_t>(dos->e_lfanew) + FIELD_OFFSET(IMAGE_NT_HEADERS32, OptionalHeader) + nt->FileHeader.SizeOfOptionalHeader;
    if (secOff + static_cast<size_t>(numSecs) * sizeof(IMAGE_SECTION_HEADER) > buf.size())
        return;
    const auto* secs = reinterpret_cast<const IMAGE_SECTION_HEADER*>(buf.data() + secOff);

    const DWORD impRva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
    size_t impOff = 0;
    if (impRva && DiagRvaToOff(secs, numSecs, impRva, buf.size(), &impOff))
    {
        for (size_t d = 0; d < 128; ++d)
        {
            if (impOff + (d + 1) * sizeof(IMAGE_IMPORT_DESCRIPTOR) > buf.size())
                break;
            IMAGE_IMPORT_DESCRIPTOR desc = {};
            memcpy(&desc, buf.data() + impOff + d * sizeof(desc), sizeof(desc));
            if (desc.OriginalFirstThunk == 0 && desc.Name == 0 && desc.FirstThunk == 0)
                break;
            if (desc.FirstThunk && slotRva >= desc.FirstThunk && ((slotRva - desc.FirstThunk) & 3u) == 0)
            {
                DWORD idx = (slotRva - desc.FirstThunk) / 4u;
                DWORD iltRva = desc.OriginalFirstThunk ? desc.OriginalFirstThunk : desc.FirstThunk;
                size_t iltOff = 0, nameOff = 0;
                std::string dllA;
                if (DiagRvaToOff(secs, numSecs, iltRva, buf.size(), &iltOff) &&
                    iltOff + (idx + 1) * 4 <= buf.size() &&
                    desc.Name && DiagRvaToOff(secs, numSecs, desc.Name, buf.size(), &nameOff) &&
                    DiagReadCString(buf, nameOff, dllA))
                {
                    DWORD tv = 0;
                    memcpy(&tv, buf.data() + iltOff + idx * 4, sizeof(DWORD));
                    if (tv & IMAGE_ORDINAL_FLAG32)
                    {
                        Logf(hDlg, L"  [NULL CALL] IAT slot maps to IMPORT: %hs @%u", dllA.c_str(), (unsigned)(tv & 0xFFFFu));
                        return;
                    }
                    else if (tv)
                    {
                        size_t ibnOff = 0;
                        std::string fnA;
                        if (DiagRvaToOff(secs, numSecs, tv + 2u, buf.size(), &ibnOff) &&
                            DiagReadCString(buf, ibnOff, fnA))
                        {
                            Logf(hDlg, L"  [NULL CALL] IAT slot maps to IMPORT: %hs!%hs", dllA.c_str(), fnA.c_str());
                            return;
                        }
                    }
                }
            }
        }
    }
    Logf(hDlg, L"  [NULL CALL] slot RVA=0x%X is NOT a static IAT entry (likely runtime/delay-load/vtable pointer)", (unsigned)slotRva);
}

} // anonymous namespace

static VOID LogDebugStringEvent(HWND hDlg, HANDLE hProcess, DWORD threadId,
    const OUTPUT_DEBUG_STRING_INFO* info)
{
    if (!info)
        return;

    Logf(hDlg, L"DEBUG OUTPUT_DEBUG_STRING: tid=%u length=%u unicode=%d address=0x%p",
        (unsigned)threadId, (unsigned)info->nDebugStringLength, (int)info->fUnicode,
        (void*)info->lpDebugStringData);

    if (!hProcess || !info->lpDebugStringData || !info->nDebugStringLength)
        return;

    // The string lives in the debuggee; keep the copy bounded so a bad length
    // cannot stall the trace. nDebugStringLength is a byte count for both the
    // ANSI and UTF-16 forms.
    SIZE_T bytes = info->nDebugStringLength;
    if (bytes > 1024)
        bytes = 1024;

    if (info->fUnicode)
    {
        WCHAR text[513] = { };
        SIZE_T read = 0;
        const SIZE_T chars = bytes / sizeof(WCHAR);
        if (chars && ReadProcessMemory(hProcess, info->lpDebugStringData, text,
                chars * sizeof(WCHAR), &read) && read >= sizeof(WCHAR))
        {
            SIZE_T count = read / sizeof(WCHAR);
            if (count > _countof(text) - 1)
                count = _countof(text) - 1;
            text[count] = 0;
            while (count && (text[count - 1] == L'\r' || text[count - 1] == L'\n'))
                text[--count] = 0;
            Logf(hDlg, L"  debug string (UTF-16): \"%s\"", text);
        }
        else
        {
            Logf(hDlg, L"  debug string (UTF-16): <ReadProcessMemory failed: %u>", GetLastError());
        }
    }
    else
    {
        char ansi[1025] = { };
        SIZE_T read = 0;
        if (ReadProcessMemory(hProcess, info->lpDebugStringData, ansi, bytes, &read) && read)
        {
            WCHAR text[1025] = { };
            const int count = MultiByteToWideChar(CP_ACP, 0, ansi, (int)read, text, _countof(text) - 1);
            if (count > 0)
            {
                text[count] = 0;
                int len = count;
                while (len && (text[len - 1] == L'\r' || text[len - 1] == L'\n'))
                    text[--len] = 0;
                Logf(hDlg, L"  debug string (ANSI): \"%s\"", text);
            }
        }
        else
        {
            Logf(hDlg, L"  debug string (ANSI): <ReadProcessMemory failed: %u>", GetLastError());
        }
    }
}

// Child debug-event trace used by --debug. This must only be called after
// ResumeThread so the initial breakpoint and loader activity are observed.
static VOID TraceChildDebugEvents(HWND hDlg, HANDLE hProcess, DWORD targetPid, LPCWSTR targetFilePath)
{
    Logf(hDlg, L"Debug trace: waiting for events (initial breakpoint is continued with DBG_CONTINUE)");
    std::map<LPVOID, std::wstring> loadedDlls;
    std::set<std::wstring> reportedMissing;

    for (;;)
    {
        DEBUG_EVENT de;
        SecureZeroMemory(&de, sizeof(de));

        if (!WaitForDebugEvent(&de, INFINITE))
        {
            Logf(hDlg, L"WaitForDebugEvent failed: %u", GetLastError());
            return;
        }

        if (targetPid != 0 && de.dwProcessId != targetPid)
        {
            ContinueDebugEvent(de.dwProcessId, de.dwThreadId, DBG_CONTINUE);
            continue;
        }

        DWORD continueStatus = DBG_EXCEPTION_NOT_HANDLED;

        switch (de.dwDebugEventCode)
        {
        case CREATE_PROCESS_DEBUG_EVENT:
            Logf(hDlg, L"DEBUG CREATE_PROCESS: pid=%u tid=%u imageBase=0x%p image=0x%p",
                (unsigned)de.dwProcessId, (unsigned)de.dwThreadId,
                de.u.CreateProcessInfo.lpBaseOfImage, de.u.CreateProcessInfo.lpStartAddress);
            LogDebugImagePath(hDlg, de.u.CreateProcessInfo.hFile);
            if (de.u.CreateProcessInfo.hFile)
                CloseHandle(de.u.CreateProcessInfo.hFile);
            continueStatus = DBG_CONTINUE;
            break;

        case CREATE_THREAD_DEBUG_EVENT:
            Logf(hDlg, L"DEBUG CREATE_THREAD: tid=%u start=0x%p",
                (unsigned)de.dwThreadId, de.u.CreateThread.lpStartAddress);
            continueStatus = DBG_CONTINUE;
            break;

        case LOAD_DLL_DEBUG_EVENT:
        {
            Logf(hDlg, L"DEBUG LOAD_DLL: tid=%u base=0x%p",
                (unsigned)de.dwThreadId, de.u.LoadDll.lpBaseOfDll);
            std::wstring dllPath;
            LogDebugImagePath(hDlg, de.u.LoadDll.hFile, &dllPath);
            if (!dllPath.empty())
                loadedDlls[de.u.LoadDll.lpBaseOfDll] = std::move(dllPath);
            if (de.u.LoadDll.hFile)
                CloseHandle(de.u.LoadDll.hFile);
            continueStatus = DBG_CONTINUE;
            break;
        }

        case UNLOAD_DLL_DEBUG_EVENT:
            Logf(hDlg, L"DEBUG UNLOAD_DLL: tid=%u base=0x%p",
                (unsigned)de.dwThreadId, de.u.UnloadDll.lpBaseOfDll);
            loadedDlls.erase(de.u.UnloadDll.lpBaseOfDll);
            continueStatus = DBG_CONTINUE;
            break;

        case EXCEPTION_DEBUG_EVENT:
        {
            EXCEPTION_DEBUG_INFO* const info = &de.u.Exception;
            EXCEPTION_RECORD* const er = &info->ExceptionRecord;

            Logf(hDlg, L"DEBUG EXCEPTION: code=0x%08X (%s) firstChance=%d flags=0x%08X address=0x%p thread=%u",
                (unsigned)er->ExceptionCode, ExceptionName(er->ExceptionCode),
                (int)info->dwFirstChance, (unsigned)er->ExceptionFlags,
                er->ExceptionAddress, (unsigned)de.dwThreadId);

            if (er->ExceptionCode == EXCEPTION_ACCESS_VIOLATION && er->NumberParameters >= 2)
            {
                Logf(hDlg, L"  AccessViolation: %s address=0x%p",
                    AccessOperationName(er->ExceptionInformation[0]),
                    (void*)(ULONG_PTR)er->ExceptionInformation[1]);
#if defined(EnvARM)
                if (er->ExceptionInformation[0] == 8 && er->ExceptionInformation[1] == 0 && info->dwFirstChance)
                {
                    HANDLE hTh = OpenThread(THREAD_GET_CONTEXT | THREAD_QUERY_INFORMATION, FALSE, de.dwThreadId);
                    if (hTh)
                    {
                        CONTEXT c = {};
                        c.ContextFlags = CONTEXT_CONTROL;
                        if (GetThreadContext(hTh, &c))
                            DiagnoseNullCallTarget(hDlg, hProcess, (ULONG_PTR)(c.Lr & ~1u), loadedDlls);
                        CloseHandle(hTh);
                    }
                }
#endif
            }

            if (er->ExceptionCode == 0xC0000138 || er->ExceptionCode == 0xC0000139)
            {
                DiagnoseMissingImports(hDlg, targetFilePath, loadedDlls, reportedMissing);
            }

            LogDebugThreadContext(hDlg, hProcess, de.dwThreadId);

            if (er->ExceptionCode == EXCEPTION_BREAKPOINT)
            {
                Logf(hDlg, L"  continuing with DBG_CONTINUE (breakpoint)");
                continueStatus = DBG_CONTINUE;
            }
            else
            {
                Logf(hDlg, L"  continuing with DBG_EXCEPTION_NOT_HANDLED");
                continueStatus = DBG_EXCEPTION_NOT_HANDLED;
            }
            break;
        }

        case EXIT_THREAD_DEBUG_EVENT:
            Logf(hDlg, L"DEBUG EXIT_THREAD: tid=%u exitCode=%u (0x%08X)",
                (unsigned)de.dwThreadId, (unsigned)de.u.ExitThread.dwExitCode,
                (unsigned)de.u.ExitThread.dwExitCode);
            continueStatus = DBG_CONTINUE;
            break;

        case EXIT_PROCESS_DEBUG_EVENT:
            Logf(hDlg, L"DEBUG EXIT_PROCESS: pid=%u exitCode=%u (0x%08X)",
                (unsigned)de.dwProcessId, (unsigned)de.u.ExitProcess.dwExitCode,
                (unsigned)de.u.ExitProcess.dwExitCode);
            ContinueDebugEvent(de.dwProcessId, de.dwThreadId, DBG_CONTINUE);
            return;

        case OUTPUT_DEBUG_STRING_EVENT:
            LogDebugStringEvent(hDlg, hProcess, de.dwThreadId, &de.u.DebugString);
            continueStatus = DBG_CONTINUE;
            break;

        case RIP_EVENT:
            Logf(hDlg, L"DEBUG RIP_EVENT: tid=%u error=%u type=%u",
                (unsigned)de.dwThreadId, (unsigned)de.u.RipInfo.dwError,
                (unsigned)de.u.RipInfo.dwType);
            continueStatus = DBG_CONTINUE;
            break;

        default:
            Logf(hDlg, L"DEBUG event code=%u (unhandled)", (unsigned)de.dwDebugEventCode);
            continueStatus = DBG_CONTINUE;
            break;
        }

        if (!ContinueDebugEvent(de.dwProcessId, de.dwThreadId, continueStatus))
        {
            Logf(hDlg, L"ContinueDebugEvent(pid=%u tid=%u) failed: %u",
                (unsigned)de.dwProcessId, (unsigned)de.dwThreadId, GetLastError());
            return;
        }
    }
}

DWORD FinalizeRunPE(int success, int rc, HANDLE hProcess, HANDLE hThread, CONTEXT* ctx)
{
    DWORD result = RunPEResult;

    if (IsDebuggerPresent()) DebugBreak();

    if (ctx)
        VirtualFree(ctx, 0, MEM_RELEASE);

    if (hThread && hThread != INVALID_HANDLE_VALUE)
        CloseHandle(hThread);

    if (hProcess && hProcess != INVALID_HANDLE_VALUE)
    {
        TerminateProcess(hProcess, 0);
        CloseHandle(hProcess);
    }

    return result;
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

// Some packed WinCE images (notably UPX) leave the IAT slots zero and only
// keep the import lookup table. ntdll resolves through OriginalFirstThunk, but
// an all-zero FirstThunk contents can make the packed entry stub jump through
// a null slot before its own unpacker runs. Seed each empty IAT from the ILT
// so both tables start in the same shape. All accesses are bounds checked.
static VOID FixWceEmptyIat(HWND hDlg, BYTE* image, SIZE_T imageSize,
    const IMAGE_OPTIONAL_HEADER32* oh)
{
    const IMAGE_DATA_DIRECTORY* const dir =
        &oh->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    const DWORD importRva = dir->VirtualAddress;
    const DWORD importSize = dir->Size;

    if (!importRva || !importSize)
    {
        Logf(hDlg, L"WinCE PE IAT fix: import directory is empty");
        return;
    }

    if (!ImageRangeValid(importRva, importSize, imageSize) ||
        importSize < sizeof(IMAGE_IMPORT_DESCRIPTOR))
    {
        Logf(hDlg, L"WinCE PE IAT fix: import directory out of range (RVA=0x%X Size=0x%X ImageSize=0x%llX)",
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
            Logf(hDlg, L"WinCE PE IAT fix: descriptor %u skipped (OFT=0x%X FT=0x%X)",
                descriptors, desc.OriginalFirstThunk, desc.FirstThunk);
            continue;
        }

        char dllName[64] = { 0 };
        if (desc.Name && desc.Name < imageSize)
        {
            const SIZE_T maxChars = imageSize - desc.Name;
            SIZE_T n = 0;
            while (n < maxChars && n < _countof(dllName) - 1 &&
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
            Logf(hDlg, L"WinCE PE IAT fix: %hs FirstThunk=0x%X is out of range",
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
            Logf(hDlg, L"WinCE PE IAT fix: %hs ILT=0x%X is not terminated inside the image; skipped",
                dllName, desc.OriginalFirstThunk);
            continue;
        }

        if (count &&
            !ImageRangeValid(desc.FirstThunk, (SIZE_T)count * sizeof(DWORD), imageSize))
        {
            Logf(hDlg, L"WinCE PE IAT fix: %hs IAT=0x%X count=%u is out of range; skipped",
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
        Logf(hDlg, L"WinCE PE IAT fix: %hs ILT=0x%X -> IAT=0x%X copied=%u (first IAT slot was 0)",
            dllName, desc.OriginalFirstThunk, desc.FirstThunk, count);
    }

    Logf(hDlg, L"WinCE PE IAT fix: descriptors=%u emptyIAT=%u copied=%u",
        descriptors, emptyIats, totalCopied);
}

// Apply the in-memory header fixes required by the ARMNT (SysArm32) loader to
// a Windows CE ARM/THUMB PE32 image. This only touches the local copy that is
// about to be written with WriteProcessMemory; the file on disk is untouched.
static BOOL PatchWcePe32Image(HWND hDlg, IMAGE_NT_HEADERS32* nt,
    BYTE* localImage, SIZE_T localImageSize)
{
    if (!nt || !localImage)
        return FALSE;

    IMAGE_OPTIONAL_HEADER32* const oh = &nt->OptionalHeader;
    const WORD originalMachine = nt->FileHeader.Machine;
    const WORD originalSubsystem = oh->Subsystem;
    const BOOL wceMachine = originalMachine == 0x01C0 || originalMachine == 0x01C2;
    const BOOL wceSubsystem = originalSubsystem == IMAGE_SUBSYSTEM_WINDOWS_CE_GUI;

    if (!wceMachine && !wceSubsystem)
        return FALSE;

    Logf(hDlg, L"WinCE PE detected: Machine=0x%04X Subsystem=%u EntryRVA=0x%X",
        originalMachine, (unsigned)originalSubsystem, oh->AddressOfEntryPoint);

    if (originalMachine == 0x01C0 || originalMachine == 0x01C2)
    {
        nt->FileHeader.Machine = IMAGE_FILE_MACHINE_ARMNT;
        Logf(hDlg, L"WinCE PE patch: FileHeader.Machine 0x%04X -> 0x%04X (ARMNT)",
            originalMachine, nt->FileHeader.Machine);
    }
    else
    {
        Logf(hDlg, L"WinCE PE patch: FileHeader.Machine=0x%04X left unchanged",
            originalMachine);
    }

    if (oh->Subsystem == IMAGE_SUBSYSTEM_WINDOWS_CE_GUI)
    {
        oh->Subsystem = IMAGE_SUBSYSTEM_WINDOWS_GUI;
        Logf(hDlg, L"WinCE PE patch: OptionalHeader.Subsystem 9 (WINDOWS_CE_GUI) -> %u (WINDOWS_GUI)",
            (unsigned)oh->Subsystem);
    }
    else
    {
        Logf(hDlg, L"WinCE PE patch: OptionalHeader.Subsystem=%u left unchanged",
            (unsigned)oh->Subsystem);
    }

    const WORD oldDllCharacteristics = oh->DllCharacteristics;
    const WORD clearedMask = (WORD)(IMAGE_DLLCHARACTERISTICS_GUARD_CF | IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE);
    oh->DllCharacteristics &= (WORD)~clearedMask;
    Logf(hDlg, L"WinCE PE patch: DllCharacteristics 0x%04X -> 0x%04X (CFG/DynamicBase cleared)",
        oldDllCharacteristics, oh->DllCharacteristics);

    const WORD oldMajor = oh->MajorSubsystemVersion;
    const WORD oldMinor = oh->MinorSubsystemVersion;
    if (oldMajor < 4)
    {
        oh->MajorSubsystemVersion = 4;
        Logf(hDlg, L"WinCE PE patch: SubsystemVersion %u.%u -> %u.%u",
            (unsigned)oldMajor, (unsigned)oldMinor,
            (unsigned)oh->MajorSubsystemVersion, (unsigned)oh->MinorSubsystemVersion);
    }
    else
    {
        Logf(hDlg, L"WinCE PE patch: SubsystemVersion %u.%u (>= 4.0, preserved)",
            (unsigned)oldMajor, (unsigned)oldMinor);
    }

    const DWORD importRva = oh->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
    const DWORD importSize = oh->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size;
    Logf(hDlg, L"WinCE PE layout: SectionAlignment=0x%X FileAlignment=0x%X SizeOfImage=0x%X",
        oh->SectionAlignment, oh->FileAlignment, oh->SizeOfImage);
    Logf(hDlg, L"WinCE PE import directory: RVA=0x%X Size=0x%X (IAT can be inside a read-only section)",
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
                Logf(hDlg, L"WinCE PE import section: %-8hs VA=0x%X Characteristics=0x%08X",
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
        Logf(hDlg, L"WinCE PE patch: ExceptionDirectory (WinCE 8-byte .pdata) RVA=0x%X Size=0x%X -> cleared",
            exceptionDir->VirtualAddress, exceptionDir->Size);
        exceptionDir->VirtualAddress = 0;
        exceptionDir->Size = 0;
    }
    else
    {
        Logf(hDlg, L"WinCE PE patch: ExceptionDirectory already empty");
    }

    IMAGE_DATA_DIRECTORY* const boundDir =
        &oh->DataDirectory[IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT];
    if (boundDir->VirtualAddress || boundDir->Size)
    {
        Logf(hDlg, L"WinCE PE patch: BoundImport RVA=0x%X Size=0x%X -> cleared",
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
                Logf(hDlg, L"WinCE PE patch: import shcore.dll -> wceshc.dll");
            else if (rw == 2)
                Logf(hDlg, L"WinCE PE patch: import shcore -> wceshc");
            if (desc->OriginalFirstThunk != 0)
            {
                desc->TimeDateStamp = 0;
                desc->ForwarderChain = 0;
            }
        }
    }

    FixWceEmptyIat(hDlg, localImage, localImageSize, oh);

    const IMAGE_DATA_DIRECTORY& tlsDir = oh->DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS];
    if (tlsDir.VirtualAddress || tlsDir.Size)
    {
        Logf(hDlg, L"WinCE PE note: TLS directory present RVA=0x%X Size=0x%X",
            tlsDir.VirtualAddress, tlsDir.Size);
    }

    const IMAGE_DATA_DIRECTORY& delayDir = oh->DataDirectory[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT];
    if (delayDir.VirtualAddress || delayDir.Size)
    {
        Logf(hDlg, L"WinCE PE note: DelayImport directory present RVA=0x%X Size=0x%X",
            delayDir.VirtualAddress, delayDir.Size);
    }

    // The entry RVA itself is intentionally not modified. A WinCE A32 image
    // has bit 0 clear, and the launcher sets R0 to remoteBase + entryRVA later.
    Logf(hDlg, L"WinCE PE entry: RVA=0x%X bit0=%u (A32 entry RVA preserved)",
        oh->AddressOfEntryPoint, (unsigned)(oh->AddressOfEntryPoint & 1u));
    return TRUE;
}

#define WCE_TRAMPOLINE_PAGE_SIZE  4096
#define WCE_TRAMPOLINE_ARG_OFFSET 0x100

// Resolve a named export of the on-disk stub image to its RVA. The child
// stub image stays mapped as the process main image with its imports
// already resolved by the host loader, so the entry trampoline can call
// stubBase + RVA directly. Returns false when the file cannot be parsed,
// the export is absent, or the export is a forwarder string; the caller
// then keeps the previous behaviour (no stub call).
static bool WceFindStubExportRva(HWND hDlg, const std::wstring& stubPath,
    const char* exportName, DWORD& outRva)
{
    outRva = 0;

    HANDLE hf = CreateFileW(stubPath.c_str(), GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE)
    {
        Logf(hDlg, L"WinCE PE trampoline: stub export lookup: CreateFileW('%s') failed: %u",
            stubPath.c_str(), GetLastError());
        return false;
    }
    LARGE_INTEGER fileSize = {};
    std::vector<BYTE> buf;
    BOOL ok = GetFileSizeEx(hf, &fileSize) && fileSize.QuadPart >= 0x100 &&
        fileSize.QuadPart <= 64 * 1024 * 1024;
    if (ok)
    {
        buf.resize((size_t)fileSize.QuadPart);
        DWORD read = 0;
        ok = ReadFile(hf, buf.data(), (DWORD)buf.size(), &read, NULL) && read == buf.size();
    }
    CloseHandle(hf);
    if (!ok || buf.size() < sizeof(IMAGE_DOS_HEADER))
    {
        Logf(hDlg, L"WinCE PE trampoline: stub export lookup: cannot read '%s'", stubPath.c_str());
        return false;
    }

    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(buf.data());
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew < 0 ||
        (size_t)dos->e_lfanew + sizeof(IMAGE_NT_HEADERS32) > buf.size())
        return false;
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS32*>(buf.data() + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE ||
        nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR32_MAGIC)
        return false;

    const WORD numSecs = nt->FileHeader.NumberOfSections;
    const size_t secOff = (size_t)dos->e_lfanew +
        FIELD_OFFSET(IMAGE_NT_HEADERS32, OptionalHeader) + nt->FileHeader.SizeOfOptionalHeader;
    if (secOff + (size_t)numSecs * sizeof(IMAGE_SECTION_HEADER) > buf.size())
        return false;
    const auto* secs = reinterpret_cast<const IMAGE_SECTION_HEADER*>(buf.data() + secOff);

    auto rvaToOff = [&](DWORD rva, size_t& off) -> bool {
        for (WORD i = 0; i < numSecs; ++i)
        {
            const DWORD va = secs[i].VirtualAddress;
            const DWORD span = secs[i].Misc.VirtualSize > secs[i].SizeOfRawData
                ? secs[i].Misc.VirtualSize : secs[i].SizeOfRawData;
            if (rva >= va && rva < va + span)
            {
                const DWORD delta = rva - va;
                if (delta < secs[i].SizeOfRawData &&
                    (size_t)secs[i].PointerToRawData + delta < buf.size())
                {
                    off = (size_t)secs[i].PointerToRawData + delta;
                    return true;
                }
                return false;
            }
        }
        return false;
    };

    const DWORD expRva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
    const DWORD expSize = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size;
    size_t expOff = 0;
    if (!expRva || !expSize || !rvaToOff(expRva, expOff) ||
        expOff + sizeof(IMAGE_EXPORT_DIRECTORY) > buf.size())
    {
        Logf(hDlg, L"WinCE PE trampoline: stub '%s' has no export directory; stub call skipped",
            stubPath.c_str());
        return false;
    }
    const auto* exp = reinterpret_cast<const IMAGE_EXPORT_DIRECTORY*>(buf.data() + expOff);

    size_t namesOff = 0, ordsOff = 0, funcsOff = 0;
    if (!exp->AddressOfNames || !exp->AddressOfNameOrdinals || !exp->AddressOfFunctions ||
        !rvaToOff(exp->AddressOfNames, namesOff) ||
        !rvaToOff(exp->AddressOfNameOrdinals, ordsOff) ||
        !rvaToOff(exp->AddressOfFunctions, funcsOff))
        return false;

    const size_t wantLen = strlen(exportName);
    for (DWORD i = 0; i < exp->NumberOfNames && i < 65536; ++i)
    {
        if (namesOff + (i + 1) * sizeof(DWORD) > buf.size())
            break;
        DWORD nameRva = 0;
        memcpy(&nameRva, buf.data() + namesOff + i * sizeof(DWORD), sizeof(DWORD));
        size_t nOff = 0;
        if (!nameRva || !rvaToOff(nameRva, nOff))
            continue;
        if (nOff + wantLen + 1 > buf.size() ||
            memcmp(buf.data() + nOff, exportName, wantLen) != 0 ||
            buf[nOff + wantLen] != 0)
            continue;

        if (ordsOff + (i + 1) * sizeof(WORD) > buf.size())
            return false;
        WORD ordinalIndex = 0;
        memcpy(&ordinalIndex, buf.data() + ordsOff + i * sizeof(WORD), sizeof(WORD));
        if (funcsOff + ((size_t)ordinalIndex + 1) * sizeof(DWORD) > buf.size())
            return false;
        DWORD fnRva = 0;
        memcpy(&fnRva, buf.data() + funcsOff + (size_t)ordinalIndex * sizeof(DWORD), sizeof(DWORD));
        if (!fnRva || (fnRva >= expRva && fnRva < expRva + expSize))
        {
            // Zero or a forwarder string inside the export directory.
            Logf(hDlg, L"WinCE PE trampoline: stub export '%S' in '%s' is not a code RVA; stub call skipped",
                exportName, stubPath.c_str());
            return false;
        }
        outRva = fnRva;
        return true;
    }

    Logf(hDlg, L"WinCE PE trampoline: stub export '%S' not found in '%s'; stub call skipped",
        exportName, stubPath.c_str());
    return false;
}

// Build the WinCE entry trampoline in the child. The WinCE entry point follows
// the Windows CE signature
//     int WINAPI WinMain(HINSTANCE, HINSTANCE, LPWSTR, int)
// while the ARMNT thread start thunk enters ENTRY_REG directly. The trampoline
// first calls the stub's WceStubInitAudioSession export (issue #54: reset the
// stub process's own WASAPI session volumes, which a previous guest may have
// left at 0%/muted), then supplies the four arguments, calls the real entry
// with BLX (so both A32 with bit0=0 and Thumb with bit0=1 work), and returns
// the entry's exit code to the caller through r0.
//
// The instruction words below were verified with:
//   clang -target armv7-none-eabi -c trampoline.s
//   llvm-objdump -d trampoline.o
// The five literal words start at +0x3C and hold:
//   +0x3C stubAudioInit = child stub base + WceStubInitAudioSession RVA (0 = skip)
//   +0x40 hInstance     = remoteBase
//   +0x44 lpCmdLine     = trampBase + 0x100
//   +0x48 realEntry     = remoteBase + entryRVA (bit0 preserved)
//   +0x4C ExitProcess   = kernel32!ExitProcess
static PVOID PrepareWceEntryTrampoline(HWND hDlg, HANDLE hProcess,
    PVOID remoteBase, DWORD entryRVA, DWORD_PTR stubAudioInit)
{
    PVOID const trampBase = VirtualAllocEx(hProcess, NULL, WCE_TRAMPOLINE_PAGE_SIZE,
        MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!trampBase)
    {
        Logf(hDlg, L"WinCE PE trampoline: VirtualAllocEx(0x%X) failed: %u",
            WCE_TRAMPOLINE_PAGE_SIZE, GetLastError());
        return NULL;
    }

    const DWORD_PTR tramp = (DWORD_PTR)trampBase;
    const DWORD_PTR realEntry = (DWORD_PTR)remoteBase + entryRVA;
    FARPROC pExitProcess = GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "ExitProcess");

    static const DWORD trampolineCode[] =
    {
        0xE92D4010u, // push  {r4, lr}         (SP stays 8-byte aligned)
        0xE59F4030u, // ldr   r4, [pc, #0x30]  -> +0x3C (stub WceStubInitAudioSession, may be 0)
        0xE3540000u, // cmp   r4, #0
        0x112FFF34u, // blxne r4               (reset stub audio session volumes before entry)
        0xE59F0028u, // ldr   r0, [pc, #0x28]  -> +0x40 (hInstance)
        0xE3A01000u, // mov   r1, #0           (hPrevInstance = NULL)
        0xE59F2024u, // ldr   r2, [pc, #0x24]  -> +0x44 (lpCmdLine)
        0xE3A03001u, // mov   r3, #1           (nCmdShow = SW_SHOWNORMAL)
        0xE59F4020u, // ldr   r4, [pc, #0x20]  -> +0x48 (real entry)
        0xE12FFF34u, // blx   r4               (A32 or Thumb, bit0 decides)
        0xE59F401Cu, // ldr   r4, [pc, #0x1C]  -> +0x4C (kernel32!ExitProcess)
        0xE3540000u, // cmp   r4, #0
        0x112FFF34u, // blxne r4               (ExitProcess(r0) terminates background threads)
        0xE8BD4010u, // pop   {r4, lr}
        0xE12FFF1Eu, // bx    lr               (fallback return to BaseThreadInitThunk)
    };

    BYTE page[WCE_TRAMPOLINE_PAGE_SIZE];
    SecureZeroMemory(page, sizeof(page));
    memcpy(page, trampolineCode, sizeof(trampolineCode));

    WriteU32LE(page + 0x3C, (DWORD)stubAudioInit);
    WriteU32LE(page + 0x40, (DWORD)(DWORD_PTR)remoteBase);
    WriteU32LE(page + 0x44, (DWORD)(tramp + WCE_TRAMPOLINE_ARG_OFFSET));
    WriteU32LE(page + 0x48, (DWORD)realEntry);
    WriteU32LE(page + 0x4C, (DWORD)(ULONG_PTR)pExitProcess);

    WCHAR args[1024] = { 0 };
    if (FilePathArgs[0])
    {
        wcsncpy(args, FilePathArgs, _countof(args) - 1);
        args[_countof(args) - 1] = 0;
    }
    memcpy(page + WCE_TRAMPOLINE_ARG_OFFSET, args, sizeof(args));

    SIZE_T written = 0;
    if (!WriteProcessMemory(hProcess, trampBase, page, sizeof(page), &written) ||
        written != sizeof(page))
    {
        Logf(hDlg, L"WinCE PE trampoline: WriteProcessMemory(0x%p) failed: %u (written=%llu)",
            trampBase, GetLastError(), (unsigned long long)written);
        VirtualFreeEx(hProcess, trampBase, 0, MEM_RELEASE);
        return NULL;
    }

    if (!FlushInstructionCache(hProcess, trampBase, WCE_TRAMPOLINE_PAGE_SIZE))
    {
        Logf(hDlg, L"WinCE PE trampoline: FlushInstructionCache(0x%p) failed: %u",
            trampBase, GetLastError());
        VirtualFreeEx(hProcess, trampBase, 0, MEM_RELEASE);
        return NULL;
    }

    Logf(hDlg, L"WinCE PE trampoline: base=0x%p size=0x%X PAGE_EXECUTE_READWRITE",
        trampBase, WCE_TRAMPOLINE_PAGE_SIZE);
    Logf(hDlg, L"WinCE PE trampoline: hInstance=0x%p lpCmdLine=0x%p (base+0x%X) nCmdShow=1 realEntry=0x%p (bit0=%u, RVA=0x%X)",
        remoteBase, (void*)(tramp + WCE_TRAMPOLINE_ARG_OFFSET), WCE_TRAMPOLINE_ARG_OFFSET,
        (void*)realEntry, (unsigned)(realEntry & 1u), (unsigned)entryRVA);
    Logf(hDlg, L"WinCE PE trampoline: stubAudioInit=0x%p (%s)",
        (void*)stubAudioInit, stubAudioInit ? L"called before entry" : L"skipped");
    Logf(hDlg, L"WinCE PE trampoline: code=push {r4,lr}; ldr r4,lit; cmp r4,#0; blxne r4 (stub audio init); ldr r0,lit; mov r1,#0; ldr r2,lit; mov r3,#1; ldr r4,lit; blx r4; ldr r4,lit; cmp r4,#0; blxne r4 (ExitProcess); pop {r4,lr}; bx lr; FlushInstructionCache OK");

    return trampBase;
}

static std::wstring WceDirNameOf(const std::wstring& path)
{
    size_t pos = path.find_last_of(L"\\/");
    if (pos == std::wstring::npos)
        return L"";
    return path.substr(0, pos);
}

static std::wstring WceBaseNameOf(const std::wstring& path)
{
    size_t pos = path.find_last_of(L"\\/");
    if (pos == std::wstring::npos)
        return path;
    return path.substr(pos + 1);
}

static bool WceFileExistsW(const std::wstring& path)
{
    if (path.empty())
        return false;
    DWORD attr = GetFileAttributesW(path.c_str());
    return attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY) == 0;
}

static bool WceFileRvaToOffset(const IMAGE_SECTION_HEADER* secs, WORD numSecs, DWORD rva, size_t fileSize, size_t& outOff)
{
    for (WORD i = 0; i < numSecs; ++i)
    {
        const DWORD va = secs[i].VirtualAddress;
        const DWORD vsz = secs[i].Misc.VirtualSize;
        const DWORD rsz = secs[i].SizeOfRawData;
        const DWORD span = vsz > rsz ? vsz : rsz;
        if (rva >= va && rva < va + span)
        {
            const DWORD delta = rva - va;
            if (delta < rsz && static_cast<size_t>(secs[i].PointerToRawData) + delta < fileSize)
            {
                outOff = static_cast<size_t>(secs[i].PointerToRawData) + delta;
                return true;
            }
            return false;
        }
    }
    return false;
}

static bool WceReadSmallStringA(const BYTE* buf, size_t fileSize, size_t off, std::string& out)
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

static std::wstring WceAsciiToWide(const std::string& s)
{
    std::wstring w;
    w.reserve(s.size());
    for (unsigned char c : s)
        w.push_back(static_cast<WCHAR>(c));
    return w;
}

static std::wstring WceGetEnvW(const WCHAR* name)
{
    DWORD n = GetEnvironmentVariableW(name, NULL, 0);
    if (n <= 1)
        return L"";
    std::wstring val(n, L'\0');
    DWORD got = GetEnvironmentVariableW(name, &val[0], n);
    if (got == 0 || got >= n)
        return L"";
    val.resize(got);
    return val;
}

static std::wstring ResolveWceclRootDir(const std::wstring& tmpRoot)
{
    std::wstring root = WceGetEnvW(L"WCECL_ROOT");
    if (root.empty())
    {
        std::wstring localApp = WceGetEnvW(L"LOCALAPPDATA");
        while (!localApp.empty() && (localApp.back() == L'\\' || localApp.back() == L'/'))
            localApp.pop_back();
        if (!localApp.empty())
            root = localApp + L"\\WCECL\\root";
        else if (!tmpRoot.empty())
            root = tmpRoot + L"\\WCECL_root";
        else
            root = L".\\WCECL_root";
    }
    while (!root.empty() && (root.back() == L'\\' || root.back() == L'/'))
        root.pop_back();
    return root;
}

static std::vector<std::wstring> GetEffectiveExtraDllDirs()
{
    std::vector<std::wstring> out;
    std::set<std::wstring> seen;
    auto addDir = [&](std::wstring d)
    {
        while (!d.empty() && (d.front() == L' ' || d.front() == L'\t' || d.front() == L'"'))
            d.erase(d.begin());
        while (!d.empty() && (d.back() == L' ' || d.back() == L'\t' || d.back() == L'"' ||
                              d.back() == L'\\' || d.back() == L'/'))
            d.pop_back();
        if (d.empty())
            return;
        std::wstring low = DiagToLowerW(d);
        if (seen.insert(low).second)
            out.push_back(std::move(d));
    };

    for (const auto& d : ExtraDllDirs)
        addDir(d);

    std::wstring envDirs = WceGetEnvW(L"WCECL_DLL_PATHS");
    size_t pos = 0;
    while (pos < envDirs.size())
    {
        size_t semi = envDirs.find(L';', pos);
        std::wstring seg = (semi == std::wstring::npos)
            ? envDirs.substr(pos)
            : envDirs.substr(pos, semi - pos);
        addDir(seg);
        if (semi == std::wstring::npos)
            break;
        pos = semi + 1;
    }
    return out;
}

static std::wstring FindBundledWinCeDll(
    const std::wstring& dllName,
    const std::wstring& srcDir,
    const std::wstring& targetDir,
    const std::vector<std::wstring>& extraDirs,
    const std::wstring& wceWindowsDir)
{
    std::wstring base = WceBaseNameOf(dllName);
    bool hasDot = (base.find(L'.') != std::wstring::npos);

    auto tryDir = [&](const std::wstring& dir) -> std::wstring
    {
        if (dir.empty())
            return L"";
        std::wstring cand = dir + L"\\" + dllName;
        if (WceFileExistsW(cand))
            return cand;
        if (!hasDot)
        {
            std::wstring withExt = cand + L".dll";
            if (WceFileExistsW(withExt))
                return withExt;
        }
        return L"";
    };

    std::wstring hit = tryDir(srcDir);
    if (!hit.empty()) return hit;
    hit = tryDir(targetDir);
    if (!hit.empty()) return hit;
    for (const auto& d : extraDirs)
    {
        hit = tryDir(d);
        if (!hit.empty()) return hit;
    }
    return tryDir(wceWindowsDir);
}

static bool IsBuiltInWceShimName(const std::wstring& lowerName)
{
    return (lowerName == L"coredll.dll"  || lowerName == L"coredll"  ||
            lowerName == L"commctrl.dll" || lowerName == L"commctrl" ||
            lowerName == L"aygshell.dll" || lowerName == L"aygshell" ||
            lowerName == L"gx.dll"       || lowerName == L"gx"       ||
            lowerName == L"ws2.dll"      || lowerName == L"ws2"      ||
            lowerName == L"winsock.dll"  || lowerName == L"winsock"  ||
            lowerName == L"toolhelp.dll" || lowerName == L"toolhelp" ||
            lowerName == L"wceshc.dll"   || lowerName == L"wceshc"   ||
            lowerName == L"shcore.dll"   || lowerName == L"shcore");
}


struct PrePatchResult
{
    unsigned stagedCount = 0;
    std::wstring cacheDir;
    std::wstring shadowStubPath;
    bool isTempFallback = false;
    unsigned storeHits = 0;
    unsigned storeMisses = 0;
    bool genHit = false;
    bool noDllCache = false;
    bool failed = false;
    DWORD elapsedMs = 0;
};

static bool WceWriteNewFile(const std::wstring& path, const BYTE* data, DWORD size)
{
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, NULL, CREATE_NEW,
        FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0;
    bool ok = WriteFile(h, data, size, &written, NULL) && written == size;
    CloseHandle(h);
    if (!ok) DeleteFileW(path.c_str());
    return ok;
}

static bool WceWriteUtf8New(const std::wstring& path, const std::wstring& text)
{
    int n = WideCharToMultiByte(CP_UTF8, 0, text.c_str(), static_cast<int>(text.size()), NULL, 0, NULL, NULL);
    if (n < 0) return false;
    std::string utf8(static_cast<size_t>(n), '\0');
    if (n && WideCharToMultiByte(CP_UTF8, 0, text.c_str(), static_cast<int>(text.size()), &utf8[0], n, NULL, NULL) != n)
        return false;
    return WceWriteNewFile(path, reinterpret_cast<const BYTE*>(utf8.data()), static_cast<DWORD>(utf8.size()));
}

static bool WceCollectImportsFromImage(const BYTE* image, SIZE_T imageSize,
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
        if (!WceReadSmallStringA(image, imageSize, d.Name, name)) continue;
        std::wstring wide = WceAsciiToWide(name);
        if (!IsBuiltInWceShimName(DiagToLowerW(wide))) imports.push_back(wide);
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
            if (!WceReadSmallStringA(image, imageSize, nameRva, name)) continue;
            std::wstring wide = WceAsciiToWide(name);
            if (!IsBuiltInWceShimName(DiagToLowerW(wide))) imports.push_back(wide);
        }
    }
    return true;
}

enum class WceVisitState { Visiting, Done, Failed };
static bool WceStageDllTree(HWND hDlg, const std::wstring& srcPath,
    const std::wstring& targetDir, const std::vector<std::wstring>& extraDirs,
    const std::wstring& wceWindowsDir, const std::wstring& storeRoot, bool useStore,
    std::map<std::wstring, WceVisitState>& states, std::map<std::wstring, WceStoreEntry>& entries,
    std::map<std::wstring, std::vector<BYTE>>& directBytes,
    PrePatchResult& result, bool& cacheFailed, bool& treeFailed)
{
    const std::wstring norm = WceCacheFullPathW(srcPath);
    const std::wstring base = WceCacheBaseNameOf(srcPath);
    const std::wstring low = DiagToLowerW(base);
    auto known = states.find(low);
    if (known != states.end())
    {
        if (known->second == WceVisitState::Visiting || known->second == WceVisitState::Done)
        {
            auto prior = entries.find(low);
            if (prior != entries.end() && _wcsicmp(prior->second.origFullPath.c_str(), norm.c_str()) != 0)
                Logf(hDlg, L"WinCE DLL basename collision '%s': keeping '%s' ahead of '%s'", base.c_str(), prior->second.origFullPath.c_str(), norm.c_str());
            return true;
        }
        if (known->second == WceVisitState::Failed) return false;
    }
    states[low] = WceVisitState::Visiting;
    WceStoreEntry entry = {};
    bool hit = false;
    bool notPe = false;
    if (useStore)
    {
        if (!WceEnsureDllInStore(storeRoot, norm, entry, hit, &notPe))
        {
            if (notPe)
            {
                states[low] = WceVisitState::Done;
                return true;
            }
            cacheFailed = true;
            states[low] = WceVisitState::Failed;
            return false;
        }
        if (hit) ++result.storeHits; else ++result.storeMisses;
    }
    else
    {
        std::vector<BYTE> bytes;
        if (!WceCacheReadFile(norm, bytes))
        {
            states[low] = WceVisitState::Failed;
            treeFailed = true;
            return false;
        }
        if (!WceTransformWinCeDllPe(bytes, entry.info))
        {
            const bool recognizedWce = entry.info.origMachine == 0x01C0 || entry.info.origMachine == 0x01C2 ||
                entry.info.origSubsys == IMAGE_SUBSYSTEM_WINDOWS_CE_GUI;
            states[low] = recognizedWce ? WceVisitState::Failed : WceVisitState::Done;
            if (recognizedWce) treeFailed = true;
            return !recognizedWce;
        }
        entry.origBase = base;
        entry.origFullPath = norm;
        entry.outSize = bytes.size();
        directBytes[low] = std::move(bytes);
    }
    entry.origFullPath = norm;
    entry.origBase = base;
    entries[low] = entry;
    for (const auto& dep : entry.info.directImports)
    {
        if (IsBuiltInWceShimName(DiagToLowerW(dep))) continue;
        std::wstring found = FindBundledWinCeDll(dep, WceCacheDirNameOf(norm), targetDir, extraDirs, wceWindowsDir);
        if (found.empty()) continue;
        std::wstring depBaseLow = DiagToLowerW(WceCacheBaseNameOf(found));
        auto old = entries.find(depBaseLow);
        if (old != entries.end() && _wcsicmp(old->second.origFullPath.c_str(), WceCacheFullPathW(found).c_str()) != 0)
        {
            Logf(hDlg, L"WinCE DLL basename collision '%s': keeping '%s' ahead of '%s'",
                WceCacheBaseNameOf(found).c_str(), old->second.origFullPath.c_str(), found.c_str());
            continue;
        }
        if (!WceStageDllTree(hDlg, found, targetDir, extraDirs,
            wceWindowsDir, storeRoot, useStore, states, entries, directBytes, result, cacheFailed, treeFailed) && treeFailed)
        {
            states[low] = WceVisitState::Failed;
            return false;
        }
    }
    states[low] = WceVisitState::Done;
    return true;
}

static PrePatchResult PrePatchTargetWceImports(HWND hDlg, const BYTE* localImage, SIZE_T localImageSize,
    const IMAGE_OPTIONAL_HEADER32* oh, const std::wstring& targetFull, const std::wstring& targetDir,
    const std::vector<std::wstring>& extraDirs, const std::wstring& wceWindowsDir,
    const std::wstring& wceclRootDir)
{
    PrePatchResult result;
    const DWORD start = GetTickCount();
    const std::wstring cacheRoot = WceCacheFullPathW(WceResolvePersistentCacheRoot(wceclRootDir));
    const std::wstring storeRoot = cacheRoot + L"\\store";
    bool noCache = DisableDllCache;
    WCHAR env[8] = {};
    if (GetEnvironmentVariableW(L"WCECL_NO_DLL_CACHE", env, 8) && wcscmp(env, L"1") == 0) noCache = true;
    if (ClearDllCache) WceClearPersistentDllCache();
    std::vector<std::wstring> imports;
    if (!localImage || !oh || !WceCollectImportsFromImage(localImage, localImageSize, oh, imports))
    {
        result.noDllCache = noCache;
        return result;
    }
    std::map<std::wstring, WceVisitState> states;
    std::map<std::wstring, WceStoreEntry> entries;
    std::map<std::wstring, std::vector<BYTE>> directBytes;
    bool cacheFailed = false;
    bool treeFailed = false;
    for (const auto& dep : imports)
    {
        std::wstring found = FindBundledWinCeDll(dep, targetDir, targetDir, extraDirs, wceWindowsDir);
        if (found.empty()) continue;
        WceStageDllTree(hDlg, found, targetDir, extraDirs, wceWindowsDir,
            storeRoot, !noCache, states, entries, directBytes, result, cacheFailed, treeFailed);
    }

    std::wstring stubStoreFile, stubStoreKey;
    bool stubHit = false;
    if (!noCache && !entries.empty())
        if (!WceEnsureStubInStore(storeRoot, StubPath, stubStoreKey, stubStoreFile, stubHit)) cacheFailed = true;

    if (!noCache && cacheFailed)
    {
        Logf(hDlg, L"WinCE DLL cache fallback: persistent store error; using temporary directory");
        entries.clear();
        states.clear();
        directBytes.clear();
        result.storeHits = result.storeMisses = 0;
        noCache = true;
        treeFailed = false;
        for (const auto& dep : imports)
        {
            std::wstring found = FindBundledWinCeDll(dep, targetDir, targetDir, extraDirs, wceWindowsDir);
            if (!found.empty()) WceStageDllTree(hDlg, found, targetDir, extraDirs, wceWindowsDir,
                storeRoot, false, states, entries, directBytes, result, cacheFailed, treeFailed);
        }
        stubStoreFile.clear();
    }
    result.noDllCache = noCache;
    if (treeFailed) { result.failed = true; return result; }
    if (entries.empty())
    {
        result.elapsedMs = GetTickCount() - start;
        return result;
    }

    bool persistentOk = !noCache && !stubStoreFile.empty();
    std::wstring appKey, genKey, genDir;
    if (persistentOk)
    {
        std::wstring appData = WceCacheFullPathW(targetFull);
        for (const auto& d : extraDirs) appData += L"\n" + WceCacheFullPathW(d);
        appData += L"\n" + WceCacheFullPathW(wceWindowsDir);
        appKey = WceHashToHex16(WceFnv1a64StringW(appData));
        std::vector<std::wstring> sorted;
        for (const auto& kv : entries) sorted.push_back(kv.first + L"\n" + kv.second.storeKey + L"\n" + kv.second.origFullPath);
        std::sort(sorted.begin(), sorted.end());
        std::wstring genData = WceU64ToWStr(WCE_DLL_CACHE_SCHEMA_VERSION) + L"\n" + stubStoreKey;
        for (const auto& item : sorted) genData += L"\n" + item;
        genKey = WceHashToHex16(WceFnv1a64StringW(genData));
        genDir = cacheRoot + L"\\apps\\" + appKey + L"\\gen\\" + genKey;
        if (WceCacheFileExistsW(genDir + L"\\_ready") && WceCacheFileExistsW(genDir + L"\\pelauncher_stub.exe"))
        {
            result.cacheDir = genDir;
            result.shadowStubPath = genDir + L"\\pelauncher_stub.exe";
            result.genHit = true;
            result.stagedCount = static_cast<unsigned>(entries.size());
            result.elapsedMs = GetTickCount() - start;
            return result;
        }
        std::wstring tmpGen = cacheRoot + L"\\apps\\" + appKey + L"\\gen\\.tmp_" + WceCacheTempSuffix();
        const std::wstring genParent = WceCacheDirNameOf(tmpGen);
        bool tmpCreated = WceCacheEnsureDirRecursive(genParent) && CreateDirectoryW(tmpGen.c_str(), NULL);
        persistentOk = tmpCreated;
        if (persistentOk)
            for (const auto& kv : entries)
                if (!WceLinkOrCopyImmutableFile(kv.second.storeFile, tmpGen + L"\\" + kv.second.origBase)) persistentOk = false;
        if (persistentOk && !WceLinkOrCopyImmutableFile(stubStoreFile, tmpGen + L"\\pelauncher_stub.exe")) persistentOk = false;
        std::wstring map;
        for (const auto& kv : entries) map += kv.second.origBase + L"\t" + kv.second.origFullPath + L"\n";
        if (persistentOk && !WceWriteUtf8New(tmpGen + L"\\_wce_dllmap.txt", map)) persistentOk = false;
        if (persistentOk && !WceWriteNewFile(tmpGen + L"\\_ready", reinterpret_cast<const BYTE*>("1"), 1)) persistentOk = false;
        if (persistentOk && !MoveFileExW(tmpGen.c_str(), genDir.c_str(), 0))
            persistentOk = WceCacheFileExistsW(genDir + L"\\_ready") && WceCacheFileExistsW(genDir + L"\\pelauncher_stub.exe");
        if (tmpCreated) WceCacheRemoveTree(tmpGen);
        if (persistentOk)
        {
            result.cacheDir = genDir;
            result.shadowStubPath = genDir + L"\\pelauncher_stub.exe";
            result.stagedCount = static_cast<unsigned>(entries.size());
            result.elapsedMs = GetTickCount() - start;
            return result;
        }
    }

    result.isTempFallback = true;
    WCHAR tempPath[MAX_PATH] = {};
    DWORD tempLen = GetTempPathW(MAX_PATH, tempPath);
    std::wstring tempRoot = (tempLen && tempLen < MAX_PATH) ? std::wstring(tempPath, tempLen) : L".\\";
    while (!tempRoot.empty() && (tempRoot.back() == L'\\' || tempRoot.back() == L'/')) tempRoot.pop_back();
    result.cacheDir = tempRoot + L"\\WCECL_dllcache\\" + WceCacheTempSuffix();
    const std::wstring tempParent = WceCacheDirNameOf(result.cacheDir);
    if (!WceCacheEnsureDirRecursive(tempParent) || !CreateDirectoryW(result.cacheDir.c_str(), NULL))
    {
        result.cacheDir.clear();
        result.shadowStubPath.clear();
        result.failed = true;
        return result;
    }
    bool tempOk = true;
    for (const auto& kv : entries)
    {
        const std::wstring dst = result.cacheDir + L"\\" + kv.second.origBase;
        if (noCache)
        {
            auto bytes = directBytes.find(kv.first);
            if (bytes == directBytes.end() || !WceWriteNewFile(dst, bytes->second.data(), static_cast<DWORD>(bytes->second.size()))) tempOk = false;
        }
        else if (kv.second.storeFile.empty() || !WceLinkOrCopyImmutableFile(kv.second.storeFile, dst)) tempOk = false;
    }
    if (noCache) tempOk = CopyFileW(StubPath, (result.cacheDir + L"\\pelauncher_stub.exe").c_str(), TRUE) != FALSE && tempOk;
    else tempOk = !stubStoreFile.empty() && WceLinkOrCopyImmutableFile(stubStoreFile, result.cacheDir + L"\\pelauncher_stub.exe") && tempOk;
    std::wstring map;
    for (const auto& kv : entries) map += kv.second.origBase + L"\t" + kv.second.origFullPath + L"\n";
    if (!WceWriteUtf8New(result.cacheDir + L"\\_wce_dllmap.txt", map)) tempOk = false;
    if (!tempOk)
    {
        WceCacheRemoveTree(result.cacheDir);
        result.cacheDir.clear();
        result.shadowStubPath.clear();
        result.failed = true;
        return result;
    }
    result.shadowStubPath = result.cacheDir + L"\\pelauncher_stub.exe";
    result.stagedCount = static_cast<unsigned>(entries.size());
    result.elapsedMs = GetTickCount() - start;
    (void)hDlg;
    return result;
}

BOOL WceClearPersistentDllCache()
{
    WCHAR temp[MAX_PATH] = {};
    DWORD n = GetTempPathW(MAX_PATH, temp);
    std::wstring tmp = n && n < MAX_PATH ? std::wstring(temp, n) : L".\\";
    while (!tmp.empty() && (tmp.back() == L'\\' || tmp.back() == L'/')) tmp.pop_back();
    std::wstring root = ResolveWceclRootDir(tmp);
    std::wstring cache = WceCacheFullPathW(WceResolvePersistentCacheRoot(root));
    WceCacheRemoveTree(cache + L"\\store");
    WceCacheRemoveTree(cache + L"\\apps");
    return TRUE;
}

static std::vector<WCHAR> BuildWceChildEnvironmentBlock(
    const std::wstring& targetExePath,
    const std::wstring& stubDir,
    const std::wstring& targetDir,
    const std::wstring& launcherCliPath,
    const std::wstring& dllCacheDir,
    const std::wstring& dllCacheRoot,
    const std::wstring& dllStoreDir,
    bool noDllCache,
    const std::wstring& wceclRootDir,
    const std::vector<std::wstring>& extraDirs)
{
    std::vector<std::pair<std::wstring, std::wstring>> vars;
    LPWCH envRaw = GetEnvironmentStringsW();
    if (envRaw)
    {
        for (LPCWSTR p = envRaw; *p; p += wcslen(p) + 1)
        {
            // Keep leading '=' entries (like "=C:=C:\dir") intact.
            LPCWSTR eq = wcschr(p[0] == L'=' ? p + 1 : p, L'=');
            if (!eq)
                continue;
            vars.emplace_back(std::wstring(p, static_cast<size_t>(eq - p)), std::wstring(eq + 1));
        }
        FreeEnvironmentStringsW(envRaw);
    }

    auto setVar = [&](const std::wstring& key, const std::wstring& val)
    {
        for (auto& kv : vars)
        {
            if (_wcsicmp(kv.first.c_str(), key.c_str()) == 0)
            {
                kv.second = val;
                return;
            }
        }
        vars.emplace_back(key, val);
    };

    setVar(L"WCECL_TARGET_EXE", targetExePath);
    if (!launcherCliPath.empty())
        setVar(L"WCECL_LAUNCHER_EXE", launcherCliPath);
    if (!dllCacheDir.empty()) setVar(L"WCECL_DLL_CACHE_DIR", dllCacheDir);
    else for (auto it = vars.begin(); it != vars.end(); ++it)
        if (_wcsicmp(it->first.c_str(), L"WCECL_DLL_CACHE_DIR") == 0) { vars.erase(it); break; }
    if (!dllCacheRoot.empty()) setVar(L"WCECL_DLL_CACHE_ROOT", dllCacheRoot);
    if (!dllStoreDir.empty()) setVar(L"WCECL_DLL_STORE_DIR", dllStoreDir);
    else for (auto it = vars.begin(); it != vars.end(); ++it)
        if (_wcsicmp(it->first.c_str(), L"WCECL_DLL_STORE_DIR") == 0) { vars.erase(it); break; }
    if (noDllCache)
        setVar(L"WCECL_NO_DLL_CACHE", L"1");
    else
    {
        for (auto it = vars.begin(); it != vars.end(); ++it)
            if (_wcsicmp(it->first.c_str(), L"WCECL_NO_DLL_CACHE") == 0) { vars.erase(it); break; }
    }
    if (!wceclRootDir.empty())
        setVar(L"WCECL_ROOT", wceclRootDir);
    if (!extraDirs.empty())
    {
        std::wstring joined;
        for (size_t i = 0; i < extraDirs.size(); ++i)
        {
            if (i > 0)
                joined.push_back(L';');
            joined += extraDirs[i];
        }
        setVar(L"WCECL_DLL_PATHS", joined);
    }

    // Prepend stubDir (ARMNT COREDLL/commctrl), dllCacheDir (patched WinCE DLLs),
    // targetDir, and any extra DLL search dirs to PATH.
    std::wstring pathPrefix;
    if (!stubDir.empty())
        pathPrefix += stubDir + L";";
    if (!dllCacheDir.empty())
        pathPrefix += dllCacheDir + L";";
    if (!targetDir.empty() && _wcsicmp(targetDir.c_str(), stubDir.c_str()) != 0)
        pathPrefix += targetDir + L";";
    for (const auto& d : extraDirs)
    {
        if (!d.empty())
            pathPrefix += d + L";";
    }

    bool foundPath = false;
    for (auto& kv : vars)
    {
        if (_wcsicmp(kv.first.c_str(), L"PATH") == 0)
        {
            kv.second = pathPrefix + kv.second;
            foundPath = true;
            break;
        }
    }
    if (!foundPath && !pathPrefix.empty())
        vars.emplace_back(L"PATH", pathPrefix);

    std::vector<WCHAR> block;
    for (const auto& kv : vars)
    {
        block.insert(block.end(), kv.first.begin(), kv.first.end());
        block.push_back(L'=');
        block.insert(block.end(), kv.second.begin(), kv.second.end());
        block.push_back(L'\0');
    }
    block.push_back(L'\0');
    return block;
}

static void CleanupTempDirBestEffort(const std::wstring& dir)
{
    if (dir.empty())
        return;
    std::wstring pattern = dir + L"\\*";
    WIN32_FIND_DATAW fd = {};
    HANDLE hFind = FindFirstFileW(pattern.c_str(), &fd);
    if (hFind != INVALID_HANDLE_VALUE)
    {
        do
        {
            if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0)
                continue;
            std::wstring full = dir + L"\\" + fd.cFileName;
            DeleteFileW(full.c_str());
        } while (FindNextFileW(hFind, &fd));
        FindClose(hFind);
    }
    RemoveDirectoryW(dir.c_str());
}

static bool CheckRemoteRangeFree(HANDLE hProcess, ULONG_PTR base, SIZE_T size)
{
    if (!hProcess || !size)
        return false;
    ULONG_PTR addr = base;
    const ULONGLONG end = (ULONGLONG)base + size;
    for (unsigned step = 0; step < 512 && (ULONGLONG)addr < end; ++step)
    {
        MEMORY_BASIC_INFORMATION mbi = {};
        if (VirtualQueryEx(hProcess, (LPCVOID)addr, &mbi, sizeof(mbi)) != sizeof(mbi))
            return false;
        if (mbi.State != MEM_FREE)
            return false;
        const ULONGLONG regionEnd = (ULONGLONG)(ULONG_PTR)mbi.BaseAddress + mbi.RegionSize;
        if (regionEnd <= (ULONGLONG)addr)
            return false;
        if (regionEnd >= end)
            return true;
        addr = (ULONG_PTR)regionEnd;
    }
    return false;
}

static void TerminateRetryChild(PROCESS_INFORMATION& pi, bool debugAttached)
{
    if (debugAttached && pi.dwProcessId != 0)
        DebugActiveProcessStop(pi.dwProcessId);
    if (pi.hThread && pi.hThread != INVALID_HANDLE_VALUE)
        CloseHandle(pi.hThread);
    if (pi.hProcess && pi.hProcess != INVALID_HANDLE_VALUE)
    {
        TerminateProcess(pi.hProcess, 1);
        WaitForSingleObject(pi.hProcess, 2000);
        CloseHandle(pi.hProcess);
    }
    SecureZeroMemory(&pi, sizeof(pi));
}

int RunPortableExecutable(HWND hDlg)
{
#ifndef IgnoreMainCode
    LastChildExitCode = 0;
    WCHAR LogBuf[512] = { };
    WCHAR SizeBuf[128] = { };
    TCHAR FilePath[MAX_PATH] = { };

    if (!GetFullPathName(FilePathSafe, MAX_PATH, FilePath, NULL))
    {
        DWORD err = GetLastError();
        Logf(hDlg, L"GetFullPathName failed: %u", err);
        return err;
    }

    Logf(hDlg, L"Target: %s", FilePath);

    // Load file
    HANDLE hFile = CreateFile(
        FilePath,
        GENERIC_READ,
        FILE_SHARE_READ,
        NULL,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        NULL);

    if (hFile == INVALID_HANDLE_VALUE)
    {
        DWORD err = GetLastError();
        Logf(hDlg, L"CreateFile failed: %u", err);
        return err;
    }

    LARGE_INTEGER fileSizeLi = {};
    if (!GetFileSizeEx(hFile, &fileSizeLi))
    {
        DWORD err = GetLastError();
        CloseHandle(hFile);
        Logf(hDlg, L"GetFileSizeEx failed: %u", err);
        return err;
    }

    if (fileSizeLi.QuadPart <= 0 || (unsigned long long)fileSizeLi.QuadPart > (std::numeric_limits<SIZE_T>::max)())
    {
        CloseHandle(hFile);
        Logf(hDlg, L"File size invalid or too large");
        return ERROR_FILE_INVALID;
    }

    const SIZE_T fLen = (SIZE_T)fileSizeLi.QuadPart;
    DWORD fRead = 0;
    std::vector<char> binary;
    try { binary.resize(fLen); }
    catch (...) { CloseHandle(hFile); return ERROR_NOT_ENOUGH_MEMORY; }

    StrFormatByteSizeW(hDlg, fLen, SizeBuf, 128);
    swprintf_s(LogBuf, 512, L"Reading %s...", SizeBuf);
    SetStatus(hDlg, LogBuf);

    if (!ReadFile(hFile, binary.data(), (DWORD)fLen, &fRead, NULL) || fRead != (DWORD)fLen)
    {
        DWORD err = GetLastError();
        CloseHandle(hFile);
        Logf(hDlg, L"ReadFile failed or short read: %u (read=%u expected=%u)", err, fRead, (DWORD)fLen);
        return err ? err : ERROR_READ_FAULT;
    }

    CloseHandle(hFile);

    SetStatus(hDlg, L"Working with headers...");

    int success = 1, rc = 0;
    IMAGE_DOS_HEADER* const dos = (IMAGE_DOS_HEADER*)binary.data();

    if (!dos || dos->e_magic != IMAGE_DOS_SIGNATURE)
    {
        rc = -2;
        Logf(hDlg, L"Invalid DOS header signature: 0x%04X", dos ? dos->e_magic : 0);
        return rc;
    }

    LogDosHeader(hDlg, dos);

    if ((SIZE_T)dos->e_lfanew >= fLen)
    {
        rc = -2;
        Logf(hDlg, L"e_lfanew out of range: 0x%08X (file len=%llu)", (UINT)dos->e_lfanew, (unsigned long long)fLen);
        return rc;
    }

    BYTE* nt_base = (BYTE*)binary.data() + dos->e_lfanew;

    // The fixed part of the NT headers must be inside the file before any
    // field is dereferenced.
    if ((SIZE_T)dos->e_lfanew + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER) + sizeof(WORD) > fLen)
    {
        rc = -2;
        Logf(hDlg, L"NT headers truncated: e_lfanew=0x%08X file len=%llu",
            (UINT)dos->e_lfanew, (unsigned long long)fLen);
        return rc;
    }

    if (((IMAGE_NT_HEADERS*)nt_base)->Signature != IMAGE_NT_SIGNATURE) {
        rc = -2;
        Logf(hDlg, L"Invalid NT signature: 0x%08X", ((IMAGE_NT_HEADERS*)nt_base)->Signature);
        return RunPEResult;
    }

    bool is64 = (((IMAGE_NT_HEADERS*)nt_base)->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC);

    if ((SIZE_T)dos->e_lfanew + (is64 ? sizeof(IMAGE_NT_HEADERS64) : sizeof(IMAGE_NT_HEADERS32)) > fLen)
    {
        rc = -2;
        Logf(hDlg, L"NT optional header truncated: e_lfanew=0x%08X file len=%llu is64=%d",
            (UINT)dos->e_lfanew, (unsigned long long)fLen, is64 ? 1 : 0);
        return rc;
    }
    Logf(hDlg, L"NT Headers: Signature=0x%08X Magic=0x%04X (is64=%d)",
        ((IMAGE_NT_HEADERS*)nt_base)->Signature,
        ((IMAGE_NT_HEADERS*)nt_base)->OptionalHeader.Magic,
        is64 ? 1 : 0);

    DWORD entryRVA;
    SIZE_T sizeOfImage, sizeOfHeaders;
    PVOID preferredBase;
    WORD  numberOfSections;
    WORD  fileCharacteristics;
    DWORD baseRelocRva, baseRelocSize;
    PIMAGE_SECTION_HEADER firstSection;

    if (is64) {
        auto nt = (IMAGE_NT_HEADERS64*)nt_base;
        LogFileHeader(hDlg, &nt->FileHeader);
        LogOptionalHeader64(hDlg, &nt->OptionalHeader);
        entryRVA = nt->OptionalHeader.AddressOfEntryPoint;
        sizeOfImage = nt->OptionalHeader.SizeOfImage;
        sizeOfHeaders = nt->OptionalHeader.SizeOfHeaders;
        preferredBase = (PVOID)(ULONG_PTR)nt->OptionalHeader.ImageBase;
        numberOfSections = nt->FileHeader.NumberOfSections;
        fileCharacteristics = nt->FileHeader.Characteristics;
        baseRelocRva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress;
        baseRelocSize = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size;
        firstSection = IMAGE_FIRST_SECTION(nt);
    }
    else {
        auto nt = (IMAGE_NT_HEADERS32*)nt_base;
        LogFileHeader(hDlg, &nt->FileHeader);
        LogOptionalHeader32(hDlg, &nt->OptionalHeader);
        entryRVA = nt->OptionalHeader.AddressOfEntryPoint;
        sizeOfImage = nt->OptionalHeader.SizeOfImage;
        sizeOfHeaders = nt->OptionalHeader.SizeOfHeaders;
        preferredBase = (PVOID)(ULONG_PTR)nt->OptionalHeader.ImageBase;
        numberOfSections = nt->FileHeader.NumberOfSections;
        fileCharacteristics = nt->FileHeader.Characteristics;
        baseRelocRva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress;
        baseRelocSize = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size;
        firstSection = IMAGE_FIRST_SECTION(nt);
    }

    const SIZE_T sectionTableOffset = (SIZE_T)((const BYTE*)firstSection - (const BYTE*)binary.data());
    if (sectionTableOffset > fLen ||
        (SIZE_T)numberOfSections * sizeof(IMAGE_SECTION_HEADER) > fLen - sectionTableOffset)
    {
        Logf(hDlg, L"Section table out of range: offset=0x%llX count=%u file len=%llu",
            (unsigned long long)sectionTableOffset, (unsigned)numberOfSections,
            (unsigned long long)fLen);
        return ERROR_BAD_EXE_FORMAT;
    }

    LogSections(hDlg, firstSection, numberOfSections);

    // R5: Detect managed (.NET / .NET Compact Framework) CLR assemblies and
    // non-ARM architectures before allocating or spawning a stub process.
    {
        const IMAGE_DATA_DIRECTORY comDir = is64
            ? ((const IMAGE_NT_HEADERS64*)nt_base)->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR]
            : ((const IMAGE_NT_HEADERS32*)nt_base)->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR];
        const WORD fileMachine = ((const IMAGE_NT_HEADERS*)nt_base)->FileHeader.Machine;

        if (comDir.VirtualAddress != 0 && comDir.Size >= sizeof(IMAGE_COR20_HEADER))
        {
            DWORD clrFlags = 0;
            size_t corOff = 0;
            if (WceFileRvaToOffset(firstSection, numberOfSections, comDir.VirtualAddress, fLen, corOff) &&
                corOff + sizeof(IMAGE_COR20_HEADER) <= fLen)
            {
                IMAGE_COR20_HEADER corHdr = {};
                memcpy(&corHdr, binary.data() + corOff, sizeof(corHdr));
                clrFlags = corHdr.Flags;
            }
            Logf(hDlg,
                L"Managed .NET / .NET Compact Framework PE detected (CLR header RVA=0x%X Size=0x%X Flags=0x%X ILONLY=%d); native execution is unsupported without a CLR runtime",
                (unsigned)comDir.VirtualAddress, (unsigned)comDir.Size, (unsigned)clrFlags, (clrFlags & 1u) ? 1 : 0);
            return ERROR_NOT_SUPPORTED;
        }

#if defined(EnvARM)
        if (is64 || (fileMachine != 0x01C0 && fileMachine != 0x01C2 && fileMachine != 0x01C4))
        {
            Logf(hDlg,
                L"Unsupported PE architecture: Machine=0x%04X is64=%d (only ARM 0x01C0/0x01C2/0x01C4 PE32 executables are supported)",
                (unsigned)fileMachine, is64 ? 1 : 0);
            return ERROR_IMAGE_MACHINE_TYPE_MISMATCH;
        }
#endif

        // A DLL has no usable process entry point for this launcher, and an
        // executable without an entry point inside its own image can only
        // crash the stub; reject both here instead of mapping them.
        if (fileCharacteristics & IMAGE_FILE_DLL)
        {
            Logf(hDlg, L"Target is a DLL (IMAGE_FILE_DLL), not an executable: Characteristics=0x%04X",
                (unsigned)fileCharacteristics);
            return ERROR_BAD_EXE_FORMAT;
        }

        if (!entryRVA || entryRVA >= sizeOfImage)
        {
            Logf(hDlg, L"Invalid entry point: AddressOfEntryPoint=0x%X SizeOfImage=0x%llX",
                (unsigned)entryRVA, (unsigned long long)sizeOfImage);
            return ERROR_BAD_EXE_FORMAT;
        }
    }

    const BOOL relocsStripped = (fileCharacteristics & IMAGE_FILE_RELOCS_STRIPPED) != 0;
    const BOOL relocDirUsable = baseRelocRva != 0 &&
        baseRelocSize >= sizeof(IMAGE_BASE_RELOCATION) &&
        ImageRangeValid(baseRelocRva, baseRelocSize, sizeOfImage);
    const BOOL canRelocate = !relocsStripped && relocDirUsable;

    Logf(hDlg, L"Base relocations: dirRVA=0x%X dirSize=0x%X RELOCS_STRIPPED=%d usable=%d",
        (unsigned)baseRelocRva, (unsigned)baseRelocSize,
        relocsStripped ? 1 : 0, canRelocate ? 1 : 0);

    if (!sizeOfImage || !sizeOfHeaders || sizeOfHeaders > sizeOfImage)
    {
        Logf(hDlg, L"Invalid image sizes: SizeOfImage=0x%llX SizeOfHeaders=0x%llX",
            (unsigned long long)sizeOfImage, (unsigned long long)sizeOfHeaders);
        return ERROR_BAD_EXE_FORMAT;
    }

    const SIZE_T ntHeaderEnd = (SIZE_T)dos->e_lfanew +
        (is64 ? sizeof(IMAGE_NT_HEADERS64) : sizeof(IMAGE_NT_HEADERS32));
    if (sizeOfHeaders < ntHeaderEnd)
    {
        Logf(hDlg, L"SizeOfHeaders 0x%llX does not cover the NT headers (end=0x%llX)",
            (unsigned long long)sizeOfHeaders, (unsigned long long)ntHeaderEnd);
        return ERROR_BAD_EXE_FORMAT;
    }

    // Build a contiguous local image at its RVA layout. Base relocations and
    // the OptionalHeader.ImageBase patch are applied to this buffer before it
    // is written to the child.
    SetStatus(hDlg, L"Preparing local image...");

    std::vector<BYTE> image;
    try { image.assign(sizeOfImage, 0); }
    catch (...) { Logf(hDlg, L"Out of memory for local image (0x%llX bytes)", (unsigned long long)sizeOfImage); return ERROR_NOT_ENOUGH_MEMORY; }

    const SIZE_T headersInFile = (sizeOfHeaders <= fLen) ? sizeOfHeaders : fLen;
    if (headersInFile)
        memcpy(image.data(), binary.data(), headersInFile);

    for (WORD i = 0; i < numberOfSections; ++i)
    {
        const PIMAGE_SECTION_HEADER sh = &firstSection[i];
        if (!sh->SizeOfRawData)
            continue;

        const ULONGLONG rawEnd = (ULONGLONG)sh->PointerToRawData + sh->SizeOfRawData;
        const ULONGLONG virtualEnd = (ULONGLONG)sh->VirtualAddress + sh->SizeOfRawData;

        if (rawEnd > (ULONGLONG)fLen || virtualEnd > (ULONGLONG)sizeOfImage)
        {
            Logf(hDlg, L"Section %u out of range: raw=0x%X+0x%X (file=0x%llX) va=0x%X+0x%X (image=0x%llX)",
                (unsigned)i,
                (unsigned)sh->PointerToRawData, (unsigned)sh->SizeOfRawData, (unsigned long long)fLen,
                (unsigned)sh->VirtualAddress, (unsigned)sh->SizeOfRawData, (unsigned long long)sizeOfImage);
            return ERROR_BAD_EXE_FORMAT;
        }

        memcpy(image.data() + sh->VirtualAddress, binary.data() + sh->PointerToRawData, sh->SizeOfRawData);
    }

    Logf(hDlg, L"Local image prepared: SizeOfImage=0x%llX SizeOfHeaders=0x%llX headersInFile=0x%llX",
        (unsigned long long)sizeOfImage, (unsigned long long)sizeOfHeaders, (unsigned long long)headersInFile);

    // Detect Windows CE ARM/THUMB PE32 from the original headers and patch the
    // local image copy only (localImage == image). The child receives these
    // bytes through WriteProcessMemory; the file on disk is never modified.
    BOOL wcePeImage = FALSE;
    std::wstring wceDllCacheDir;
    std::wstring wceDllCacheRoot;
    bool wceCacheIsTempFallback = false;
    std::wstring launchStubPath(StubPath);
    std::vector<WCHAR> childEnvBlock;
    if (!is64)
    {
        auto localNt = (IMAGE_NT_HEADERS32*)(image.data() + dos->e_lfanew);
        wcePeImage = PatchWcePe32Image(hDlg, localNt, image.data(), sizeOfImage);

        if (wcePeImage)
        {
            std::wstring targetFull(FilePath);
            std::wstring targetDir = WceDirNameOf(targetFull);
            std::wstring stubDir = WceDirNameOf(std::wstring(StubPath));

            // Locate sibling pelauncher_cli.exe so child CreateProcessW calls can
            // seamlessly launch nested WinCE ARM executables.
            std::wstring launcherCliPath;
            WCHAR selfPath[MAX_PATH] = { };
            if (GetModuleFileNameW(NULL, selfPath, MAX_PATH) > 0)
            {
                std::wstring cand = WceDirNameOf(selfPath) + L"\\pelauncher_cli.exe";
                if (WceFileExistsW(cand))
                    launcherCliPath = cand;
            }
            if (launcherCliPath.empty() && !stubDir.empty())
            {
                std::wstring cand = stubDir + L"\\pelauncher_cli.exe";
                if (WceFileExistsW(cand))
                    launcherCliPath = cand;
            }

            WCHAR tmpBuf[MAX_PATH] = { };
            DWORD tmpLen = GetTempPathW(MAX_PATH, tmpBuf);
            std::wstring tmpRoot = tmpLen > 0 ? std::wstring(tmpBuf, tmpLen) : L".\\";
            while (!tmpRoot.empty() && (tmpRoot.back() == L'\\' || tmpRoot.back() == L'/'))
                tmpRoot.pop_back();

            std::wstring wceclRootDir = ResolveWceclRootDir(tmpRoot);
            std::wstring wceWindowsDir = wceclRootDir + L"\\Windows";

            std::vector<std::wstring> extraDirs = GetEffectiveExtraDllDirs();
            wceDllCacheRoot = WceCacheFullPathW(WceResolvePersistentCacheRoot(wceclRootDir));
            PrePatchResult staging = PrePatchTargetWceImports(
                hDlg, image.data(), sizeOfImage, &localNt->OptionalHeader, targetFull,
                targetDir, extraDirs, wceWindowsDir, wceclRootDir);
            wceDllCacheDir = staging.cacheDir;
            wceCacheIsTempFallback = staging.isTempFallback;
            if (staging.failed)
            {
                Logf(hDlg, L"WinCE DLL staging failed; refusing to launch with an incomplete dependency set");
                return ERROR_WRITE_FAULT;
            }
            if (!staging.shadowStubPath.empty())
            {
                launchStubPath = staging.shadowStubPath;
            }

            WCHAR noCacheEnv[8] = {};
            bool noDllCache = staging.noDllCache || DisableDllCache ||
                (GetEnvironmentVariableW(L"WCECL_NO_DLL_CACHE", noCacheEnv, 8) && wcscmp(noCacheEnv, L"1") == 0);
            std::wstring dllStoreDir = noDllCache ? L"" : wceDllCacheRoot + L"\\store";
            childEnvBlock = BuildWceChildEnvironmentBlock(
                targetFull, stubDir, targetDir, launcherCliPath, wceDllCacheDir,
                wceDllCacheRoot, dllStoreDir, noDllCache, wceclRootDir, extraDirs);
            const wchar_t* cacheMode = staging.noDllCache ? (staging.isTempFallback ? L"disabled/temp" : L"disabled") : (staging.isTempFallback ? L"fallback/temp" : L"persistent");
            Logf(hDlg, L"WinCE DLL staging: %u DLL(s) (cache=%s, store hit=%u miss=%u, gen=%s) in %lu ms -> '%s'",
                staging.stagedCount, cacheMode, staging.storeHits, staging.storeMisses,
                staging.genHit ? L"hit" : L"miss", (unsigned long)staging.elapsedMs, staging.cacheDir.c_str());
            Logf(hDlg, L"WinCE env: WCECL_TARGET_EXE='%s' root='%s' cache='%s'",
                targetFull.c_str(), wceclRootDir.c_str(), wceDllCacheDir.c_str());
        }
    }

    SetStatus(hDlg, L"Launching new instance...");

    STARTUPINFOW startup_info;
    PROCESS_INFORMATION process_info;
    SecureZeroMemory(&startup_info, sizeof(startup_info));
    SecureZeroMemory(&process_info, sizeof(process_info));
    startup_info.cb = sizeof(startup_info);

    CONTEXT* const ctx = (CONTEXT*)VirtualAlloc(NULL, sizeof(CONTEXT), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!ctx)
    {
        Logf(hDlg, L"VirtualAlloc for CONTEXT failed: %u", GetLastError());
        return ERROR_NOT_ENOUGH_MEMORY;
    }

    WCHAR Args[ARGS_LEN] = { };
    swprintf_s(Args, ARGS_LEN, L"\"%s\" %s", launchStubPath.c_str(), FilePathArgs);
    DWORD creationFlags = CREATE_SUSPENDED | (DebugTraceChild ? DEBUG_ONLY_THIS_PROCESS : 0);
    LPVOID envPtr = NULL;
    if (!childEnvBlock.empty())
    {
        creationFlags |= CREATE_UNICODE_ENVIRONMENT;
        envPtr = childEnvBlock.data();
    }

    ULONG_PTR pebBase = 0;
    void* pebImageBaseField = NULL;
    ULONG_PTR stubImageBase = 0;
    BOOL stubWasUnmapped = FALSE;
#if !defined(Env64)
    ULONGLONG peb64ImageBase = 0;
    ULONG_PTR peb64ImageBaseField = 0;
    BOOL peb64Detected = FALSE;
#endif
    void* remoteBase = NULL;
    BOOL usedRelocationFallback = FALSE;
    const ULONGLONG preferredBase64 = (ULONGLONG)(ULONG_PTR)preferredBase;
    const int maxLaunchAttempts = (!canRelocate) ? 12 : 1;

    for (int attempt = 1; attempt <= maxLaunchAttempts; ++attempt)
    {
        SecureZeroMemory(&startup_info, sizeof(startup_info));
        SecureZeroMemory(&process_info, sizeof(process_info));
        startup_info.cb = sizeof(startup_info);
        pebBase = 0;
        pebImageBaseField = NULL;
        stubImageBase = 0;
        stubWasUnmapped = FALSE;
#if !defined(Env64)
        peb64ImageBase = 0;
        peb64ImageBaseField = 0;
        peb64Detected = FALSE;
#endif
        remoteBase = NULL;
        usedRelocationFallback = FALSE;

        Logf(hDlg, L"CreateProcess: '%s' args='%s' flags=0x%X (attempt %d/%d)",
            launchStubPath.c_str(), Args, (unsigned)creationFlags, attempt, maxLaunchAttempts);
        success = CreateProcessW(launchStubPath.c_str(), Args, NULL, NULL, FALSE, creationFlags, envPtr, NULL, &startup_info, &process_info);

        if (!success)
        {
            DWORD err = GetLastError();
            Logf(hDlg, L"CreateProcess failed: %u", err);
            VirtualFree(ctx, 0, MEM_RELEASE);
            return err ? (int)err : -1;
        }

        Logf(hDlg, L"Child created suspended: PID=%u TID=%u",
            (unsigned)process_info.dwProcessId, (unsigned)process_info.dwThreadId);

        if (attempt == 1)
        {
            // Dump the child address space on the initial attempt while suspended.
            LogMemoryMap(hDlg, process_info.hProcess, 0x00000000, 0x02000000);
            LogMemoryRegion(hDlg, process_info.hProcess, 0x00010000, L"Probe");
        }

        SetStatus(hDlg, L"Getting context...");
#if defined(Env64)
        ctx->ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
#else
        ctx->ContextFlags = CONTEXT_FULL;
#endif
        success = GetThreadContext(process_info.hThread, ctx);
        if (!success)
        {
            Logf(hDlg, L"GetThreadContext failed: %u", GetLastError());
            return FinalizeRunPE(success, rc, process_info.hProcess, process_info.hThread, ctx);
        }

        if (attempt == 1)
        {
#if defined(EnvARM)
            Logf(hDlg, L"Initial CONTEXT: R0=0x%08X R1=0x%08X R2=0x%08X R3=0x%08X R11=0x%08X Sp=0x%08X Lr=0x%08X Pc=0x%08X Cpsr=0x%08X",
                (unsigned)ctx->R0, (unsigned)ctx->R1, (unsigned)ctx->R2, (unsigned)ctx->R3,
                (unsigned)ctx->R11, (unsigned)ctx->Sp, (unsigned)ctx->Lr, (unsigned)ctx->Pc,
                (unsigned)ctx->Cpsr);
#else
            Logf(hDlg, L"Initial CONTEXT: PEB reg=0x%p Entry reg=0x%p",
                (void*)ctx->PEB_PTR_REG, (void*)ctx->ENTRY_REG);
#endif
        }

        // The register pointing at the PEB is not guaranteed to be valid on every
        // platform (SysArm32 in particular), so ask the kernel and prefer its answer.
        PROCESS_BASIC_INFORMATION pbi;
        ULONG pbiLength = 0;
        SecureZeroMemory(&pbi, sizeof(pbi));

        NTSTATUS pbiStatus = NtQueryInformationProcess(
            process_info.hProcess,
            ProcessBasicInformation,
            &pbi,
            sizeof(pbi),
            &pbiLength);

        pebBase = (ULONG_PTR)pbi.PebBaseAddress;
        ULONG_PTR ctxPeb = (ULONG_PTR)ctx->PEB_PTR_REG;

        if (attempt == 1)
        {
            if (pbiStatus >= 0)
                Logf(hDlg, L"NtQueryInformationProcess(ProcessBasicInformation): status=0x%08X PEB=0x%08X len=%u",
                    (unsigned)pbiStatus, (unsigned)pebBase, (unsigned)pbiLength);
            else
                Logf(hDlg, L"NtQueryInformationProcess(ProcessBasicInformation) failed: status=0x%08X",
                    (unsigned)pbiStatus);

            Logf(hDlg, L"PEB check: ctx->PEB_PTR_REG=0x%08X PebBaseAddress=0x%08X %s",
                (unsigned)ctxPeb, (unsigned)pebBase,
                (pbiStatus >= 0 && pebBase == ctxPeb) ? L"(match)" : L"(mismatch)");
        }

        if (pbiStatus < 0 || pebBase == 0)
            pebBase = ctxPeb;

        if (!pebBase)
        {
            Logf(hDlg, L"PEB address is null; cannot continue");
            return FinalizeRunPE(FALSE, rc, process_info.hProcess, process_info.hThread, ctx);
        }

        pebImageBaseField = (void*)(pebBase + PEB_IMAGEBASE_OFF);
        SIZE_T pebRead = 0;
        if (ReadProcessMemory(process_info.hProcess, pebImageBaseField, &stubImageBase, sizeof(stubImageBase), &pebRead))
        {
            if (attempt == 1)
                Logf(hDlg, L"Stub ImageBaseAddress (PEB+0x%X)=0x%p", PEB_IMAGEBASE_OFF, (void*)stubImageBase);
        }
        else if (attempt == 1)
        {
            Logf(hDlg, L"ReadProcessMemory(PEB ImageBaseAddress) failed: %u", GetLastError());
        }

#if !defined(Env64)
        if (pebBase >= 0x1000)
        {
            peb64ImageBaseField = pebBase - 0x1000 + 0x10;
            SIZE_T peb64Read = 0;
            if (ReadProcessMemory(process_info.hProcess, (LPCVOID)peb64ImageBaseField,
                    &peb64ImageBase, sizeof(peb64ImageBase), &peb64Read))
            {
                if (attempt == 1)
                {
                    Logf(hDlg, L"PEB64 ImageBaseAddress (0x%08X = PEB32-0x1000+0x10)=0x%llX (stub=0x%llX)",
                        (unsigned)peb64ImageBaseField,
                        (unsigned long long)peb64ImageBase,
                        (unsigned long long)stubImageBase);
                }
                if (stubImageBase && (ULONG_PTR)peb64ImageBase == stubImageBase)
                {
                    peb64Detected = TRUE;
                    if (attempt == 1)
                        Logf(hDlg, L"PEB64 detected: ImageBaseAddress matches the stub image");
                }
            }
        }
#endif

        BOOL unmapStub = ForceUnmapStub;
        MEMORY_BASIC_INFORMATION preferredInfo;
        SecureZeroMemory(&preferredInfo, sizeof(preferredInfo));

        const BOOL preferredQueried =
            VirtualQueryEx(process_info.hProcess, preferredBase, &preferredInfo, sizeof(preferredInfo)) == sizeof(preferredInfo);

        ULONGLONG stubSpanStart = 0;
        SIZE_T stubSpanSize = 0;
        if (stubImageBase && QueryMappedImageSpan(process_info.hProcess, stubImageBase, &stubSpanStart, &stubSpanSize))
        {
            if (attempt == 1)
                Logf(hDlg, L"Stub image span: 0x%llX-0x%llX (0x%llX bytes)",
                    stubSpanStart, stubSpanStart + stubSpanSize,
                    (unsigned long long)stubSpanSize);
        }

        if (!unmapStub && preferredQueried)
        {
            if (attempt == 1)
            {
                Logf(hDlg, L"Preferred base check: 0x%p State=0x%04X(%-7s) Base=0x%p Size=0x%08X Type=0x%08X(%s) AllocBase=0x%p",
                    preferredBase, (unsigned)preferredInfo.State, MemStateName(preferredInfo.State),
                    (void*)(ULONG_PTR)preferredInfo.BaseAddress, (unsigned)preferredInfo.RegionSize,
                    (unsigned)preferredInfo.Type, MemTypeName(preferredInfo.Type),
                    (void*)(ULONG_PTR)preferredInfo.AllocationBase);
            }

            const BOOL stubAllocation = preferredInfo.State != MEM_FREE &&
                (ULONG_PTR)preferredInfo.AllocationBase == stubImageBase;
            const BOOL stubOverlap = stubSpanSize != 0 &&
                RangesOverlap((ULONGLONG)(ULONG_PTR)preferredBase, sizeOfImage,
                    stubSpanStart, stubSpanStart + stubSpanSize);

            if ((preferredInfo.State != MEM_FREE || preferredInfo.RegionSize < sizeOfImage) &&
                (stubAllocation || stubOverlap))
            {
                Logf(hDlg, L"Preferred base 0x%p collides with the stub image; unmapping the stub",
                    preferredBase);
                unmapStub = TRUE;
            }
        }

        if (unmapStub && stubImageBase)
        {
            NTSTATUS unmapStatus = NtUnmapViewOfSection(process_info.hProcess, (PVOID)stubImageBase);
            Logf(hDlg, L"NtUnmapViewOfSection(0x%p) status=0x%08X (%s)",
                (void*)stubImageBase, (unsigned)unmapStatus,
                unmapStatus >= 0 ? L"success" : L"failure");
            if (unmapStatus >= 0)
                stubWasUnmapped = TRUE;
        }

        if (!canRelocate)
        {
            if (!CheckRemoteRangeFree(process_info.hProcess, (ULONG_PTR)preferredBase, sizeOfImage))
            {
                if (attempt < maxLaunchAttempts)
                {
                    Logf(hDlg,
                        L"Fixed base 0x%p..0x%p blocked by non-stub ASLR allocation (attempt %d/%d); terminating child and retrying",
                        preferredBase, (void*)((ULONG_PTR)preferredBase + sizeOfImage),
                        attempt, maxLaunchAttempts);
                    TerminateRetryChild(process_info, DebugTraceChild != FALSE);
                    continue;
                }
                Logf(hDlg, L"Fixed base 0x%p unavailable after %d attempts", preferredBase, maxLaunchAttempts);
                return FinalizeRunPE(FALSE, rc, process_info.hProcess, process_info.hThread, ctx);
            }
        }

        Logf(hDlg, L"Allocating remote image: preferred=0x%p size=0x%llX",
            preferredBase, (unsigned long long)sizeOfImage);
        remoteBase = VirtualAllocEx(process_info.hProcess, preferredBase, sizeOfImage,
            MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);

        if (!remoteBase)
        {
            const DWORD preferredAllocError = GetLastError();
            Logf(hDlg, L"VirtualAllocEx(preferred=0x%p) failed: %u",
                preferredBase, (unsigned)preferredAllocError);

            if (!canRelocate)
            {
                if (attempt < maxLaunchAttempts)
                {
                    Logf(hDlg, L"Fixed-base VirtualAllocEx failed (attempt %d/%d); retrying child process",
                        attempt, maxLaunchAttempts);
                    TerminateRetryChild(process_info, DebugTraceChild != FALSE);
                    continue;
                }
                Logf(hDlg, L"Preferred base is unavailable and the image cannot be relocated (RELOCS_STRIPPED=%d dirRVA=0x%X dirSize=0x%X)",
                    relocsStripped ? 1 : 0, (unsigned)baseRelocRva, (unsigned)baseRelocSize);
                return FinalizeRunPE(FALSE, rc, process_info.hProcess, process_info.hThread, ctx);
            }

            Logf(hDlg, L"Falling back to an arbitrary base; base relocations will be applied");
            remoteBase = VirtualAllocEx(process_info.hProcess, NULL, sizeOfImage,
                MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
            if (!remoteBase)
            {
                Logf(hDlg, L"VirtualAllocEx(fallback) failed: %u", GetLastError());
                return FinalizeRunPE(FALSE, rc, process_info.hProcess, process_info.hThread, ctx);
            }
            usedRelocationFallback = TRUE;
        }

        if (attempt > 1)
        {
            Logf(hDlg, L"Fixed base 0x%p acquired on retry attempt %d/%d (PID=%u)",
                preferredBase, attempt, maxLaunchAttempts, (unsigned)process_info.dwProcessId);
            LogMemoryMap(hDlg, process_info.hProcess, 0x00000000, 0x02000000);
        }
        break;
    }

    Logf(hDlg, L"Remote image allocation: MEM_COMMIT|MEM_RESERVE PAGE_EXECUTE_READWRITE (IAT in read-only sections stays writable for the ntdll loader%s)",
        wcePeImage ? L", WinCE PE" : L"");

    const ULONGLONG remoteBase64 = (ULONGLONG)(ULONG_PTR)remoteBase;
    Logf(hDlg, L"Remote base: 0x%p (preferred=0x%p, relocationFallback=%d)",
        remoteBase, preferredBase, usedRelocationFallback ? 1 : 0);

    if (remoteBase64 != preferredBase64)
    {
        if (!canRelocate)
        {
            Logf(hDlg, L"Remote base differs from the preferred base but the image has no usable base relocations");
            return FinalizeRunPE(FALSE, rc, process_info.hProcess, process_info.hThread, ctx);
        }

        BaseRelocCounts relocCounts;
        if (!ApplyBaseRelocations(hDlg, image.data(), sizeOfImage,
                baseRelocRva, baseRelocSize, preferredBase64, remoteBase64, &relocCounts))
        {
            Logf(hDlg, L"Base relocation failed; aborting");
            return FinalizeRunPE(FALSE, rc, process_info.hProcess, process_info.hThread, ctx);
        }
    }
    else
    {
        Logf(hDlg, L"Base relocations: not required (remote base matches the preferred base)");
    }

    // The child loader reads the image base from the PE headers too, so patch
    // the local copy to the address actually allocated in the child.
    if (is64)
    {
        auto nt = (IMAGE_NT_HEADERS64*)(image.data() + dos->e_lfanew);
        const ULONGLONG oldBase = nt->OptionalHeader.ImageBase;
        nt->OptionalHeader.ImageBase = remoteBase64;
        Logf(hDlg, L"OptionalHeader.ImageBase (PE32+): 0x%llX -> 0x%llX",
            oldBase, (unsigned long long)remoteBase64);
    }
    else
    {
        auto nt = (IMAGE_NT_HEADERS32*)(image.data() + dos->e_lfanew);
        const DWORD oldBase = nt->OptionalHeader.ImageBase;
        nt->OptionalHeader.ImageBase = (DWORD)remoteBase64;
        Logf(hDlg, L"OptionalHeader.ImageBase (PE32): 0x%X -> 0x%X",
            (unsigned)oldBase, (unsigned)(DWORD)remoteBase64);
    }

    success = WriteProcessMemory(process_info.hProcess, remoteBase, image.data(), sizeOfHeaders, NULL);
    if (!success) { Logf(hDlg, L"Write headers failed: %u", GetLastError()); return FinalizeRunPE(success, rc, process_info.hProcess, process_info.hThread, ctx); }

    for (WORD i = 0; i < numberOfSections; ++i) {
        const PIMAGE_SECTION_HEADER sh = &firstSection[i];
        if (!sh->SizeOfRawData) continue;

        void* const dst = (BYTE*)remoteBase + sh->VirtualAddress;
        void* const src = image.data() + sh->VirtualAddress;

        success = WriteProcessMemory(process_info.hProcess, dst, src, sh->SizeOfRawData, NULL);
        if (!success) { Logf(hDlg, L"Section write failed idx=%u: %u", i, GetLastError()); return FinalizeRunPE(success, rc, process_info.hProcess, process_info.hThread, ctx); }
    }

    if (wcePeImage)
    {
        // Keep the whole WinCE image writable/executable. In particular, the
        // import address table may live in a section whose on-disk
        // characteristics are read-only (.rdata); ntdll must still be able to
        // patch it when it resolves imports after ResumeThread.
        DWORD oldImageProtect = 0;
        if (VirtualProtectEx(process_info.hProcess, remoteBase, sizeOfImage,
                PAGE_EXECUTE_READWRITE, &oldImageProtect))
        {
            Logf(hDlg, L"WinCE PE IAT support: VirtualProtectEx(0x%p, 0x%X, PAGE_EXECUTE_READWRITE) old=0x%X",
                remoteBase, (unsigned)sizeOfImage, oldImageProtect);
        }
        else
        {
            Logf(hDlg, L"WinCE PE IAT support: VirtualProtectEx failed: %u (allocation remains PAGE_EXECUTE_READWRITE)",
                GetLastError());
        }
    }

    // ARM cores cache instructions separately from data; the copy above is only
    // guaranteed to be visible to the target after an explicit cache flush.
    if (FlushInstructionCache(process_info.hProcess, remoteBase, sizeOfImage))
        Logf(hDlg, L"FlushInstructionCache(0x%p, 0x%X): OK", remoteBase, (unsigned)sizeOfImage);
    else
        Logf(hDlg, L"FlushInstructionCache failed: %u", GetLastError());

    PVOID newBase = remoteBase;
    success = WriteProcessMemory(process_info.hProcess, pebImageBaseField, &newBase, sizeof(newBase), NULL);
    if (!success) { Logf(hDlg, L"Write PEB ImageBase failed: %u", GetLastError()); return FinalizeRunPE(success, rc, process_info.hProcess, process_info.hThread, ctx); }
    Logf(hDlg, L"PEB ImageBaseAddress updated: 0x%p -> 0x%p",
        (void*)stubImageBase, remoteBase);

#if !defined(Env64)
    if (peb64Detected)
    {
        if (SkipPeb64Update)
        {
            Logf(hDlg, L"PEB64 ImageBaseAddress update skipped by --skip-peb64 (still 0x%llX)",
                (unsigned long long)peb64ImageBase);
        }
        else
        {
            ULONGLONG newPeb64Base = (ULONGLONG)(ULONG_PTR)remoteBase;
            SIZE_T peb64Written = 0;
            if (WriteProcessMemory(process_info.hProcess, (LPVOID)peb64ImageBaseField,
                    &newPeb64Base, sizeof(newPeb64Base), &peb64Written))
            {
                Logf(hDlg, L"PEB64 ImageBaseAddress updated: 0x%llX -> 0x%llX",
                    (unsigned long long)peb64ImageBase, (unsigned long long)newPeb64Base);
            }
            else
            {
                Logf(hDlg, L"WriteProcessMemory(PEB64 ImageBaseAddress 0x%08X) failed: %u",
                    (unsigned)peb64ImageBaseField, GetLastError());
            }
        }
    }
    else
    {
        Logf(hDlg, L"PEB64 not detected; only PEB32 ImageBaseAddress was updated");
    }
#endif

    SetStatus(hDlg, L"Setting thread context...");

    // WinCE images receive the four WinMain arguments through a trampoline.
    // Ordinary ARMNT PEs keep the direct entry behaviour.
    PVOID wceTrampoline = NULL;
    if (wcePeImage)
    {
        // Issue #54: resolve the stub's WceStubInitAudioSession export so
        // the trampoline can reset the stub process's audio session volumes
        // before the guest entry runs. Only possible while the stub image
        // is still mapped at the base the PEB reported; when it was
        // unmapped (or its base is unknown) the call is skipped.
        DWORD_PTR stubAudioInit = 0;
        if (stubImageBase && !stubWasUnmapped)
        {
            DWORD audioInitRva = 0;
            if (WceFindStubExportRva(hDlg, launchStubPath, "WceStubInitAudioSession", audioInitRva) &&
                audioInitRva)
            {
                stubAudioInit = (DWORD_PTR)stubImageBase + audioInitRva;
                Logf(hDlg, L"WinCE PE trampoline: stub audio init WceStubInitAudioSession at 0x%p (stubBase=0x%p + RVA=0x%X)",
                    (void*)stubAudioInit, (void*)stubImageBase, (unsigned)audioInitRva);
            }
        }
        else
        {
            Logf(hDlg, L"WinCE PE trampoline: stub audio init skipped (stubImageBase=0x%p unmapped=%d)",
                (void*)stubImageBase, stubWasUnmapped ? 1 : 0);
        }
        wceTrampoline = PrepareWceEntryTrampoline(hDlg, process_info.hProcess,
            remoteBase, entryRVA, stubAudioInit);
        if (!wceTrampoline)
            return FinalizeRunPE(FALSE, rc, process_info.hProcess, process_info.hThread, ctx);
    }

    DWORD_PTR previousEntry = (DWORD_PTR)ctx->ENTRY_REG;
    ctx->ENTRY_REG = wceTrampoline
        ? (DWORD_PTR)wceTrampoline
        : (DWORD_PTR)remoteBase + entryRVA;
    Logf(hDlg, L"Entry: ENTRY_REG (R0 on ARMNT) 0x%p -> 0x%p (bit0=%u, RVA=0x%X%s)",
        (void*)previousEntry, (void*)ctx->ENTRY_REG,
        (unsigned)(ctx->ENTRY_REG & 1), (unsigned)entryRVA,
        wceTrampoline ? L", WinCE trampoline" : L", direct");

    success = SetThreadContext(process_info.hThread, ctx);
    if (!success)
    {
        Logf(hDlg, L"SetThreadContext failed: %u", GetLastError());
        return FinalizeRunPE(success, rc, process_info.hProcess, process_info.hThread, ctx);
    }

    SetStatus(hDlg, L"Finalizing...");
    DWORD suspendCount = ResumeThread(process_info.hThread);
    if (suspendCount == (DWORD)-1)
    {
        Logf(hDlg, L"ResumeThread failed: %u", GetLastError());
        return FinalizeRunPE(FALSE, rc, process_info.hProcess, process_info.hThread, ctx);
    }
    Logf(hDlg, L"ResumeThread: previous suspend count=%u", (unsigned)suspendCount);

    if (DebugTraceChild)
        TraceChildDebugEvents(hDlg, process_info.hProcess, process_info.dwProcessId, FilePath);

    // In console mode there is no checkbox, so always wait for the child.
    BOOL waitForExit = hDlg
        ? (SendMessage(GetDlgItem(hDlg, IDC_WAIT_FOR_EXIT), BM_GETCHECK, 0, 0) == BST_CHECKED)
        : TRUE;

    if (waitForExit)
    {
        SetStatus(hDlg, L"Waiting for target exit...");
        DWORD waitResult = WaitForSingleObject(process_info.hProcess, INFINITE);
        if (waitResult == WAIT_OBJECT_0)
        {
            DWORD exitCode = 0;
            if (GetExitCodeProcess(process_info.hProcess, &exitCode))
            {
                LastChildExitCode = exitCode;
                Logf(hDlg, L"Target exited with code: %u (0x%08X)", exitCode, exitCode);
            }
            else
                Logf(hDlg, L"GetExitCodeProcess failed: %u", GetLastError());
        }
        else
        {
            Logf(hDlg, L"WaitForSingleObject returned 0x%08X: %u", waitResult, GetLastError());
        }
    }

    if (ctx)
        VirtualFree(ctx, 0, MEM_RELEASE);
    if (process_info.hThread && process_info.hThread != INVALID_HANDLE_VALUE)
        CloseHandle(process_info.hThread);
    if (process_info.hProcess && process_info.hProcess != INVALID_HANDLE_VALUE)
        CloseHandle(process_info.hProcess);

    if (waitForExit && wceCacheIsTempFallback && !wceDllCacheDir.empty())
        CleanupTempDirBestEffort(wceDllCacheDir);

    return RunPEResult;
#else
    MessageBox(0, L"Platform unsupported: returning -1", L"PELauncher", 0);
    return -1;
#endif
}

