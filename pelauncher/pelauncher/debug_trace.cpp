#include "stdafx.h"
#include <vector>
#include <string>
#include <set>
#include <map>
#include <stdio.h>

#include "platform.h"
#include "logging.h"
#include "debug_trace.h"
#include "wce_pe_patcher.h"
#include "wce_dll_cache.h"

// Hidden by the default _WIN32_WINNT in the MinGW headers; exported by kernel32.
extern "C" WINBASEAPI DWORD WINAPI GetFinalPathNameByHandleW(HANDLE hFile, LPWSTR lpszFilePath, DWORD cchFilePath, DWORD dwFlags);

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

static VOID LogAddressModuleOwner(
    HWND hDlg,
    LPCWSTR label,
    ULONG_PTR addr,
    const std::map<LPVOID, std::wstring>& loadedDlls,
    ULONG_PTR mainImageBase,
    const std::wstring& mainImagePath)
{
    if (!addr)
        return;
    ULONG_PTR bestBase = 0;
    std::wstring bestPath;
    if (mainImageBase && mainImageBase <= addr && (addr - mainImageBase) < 0x04000000u)
    {
        bestBase = mainImageBase;
        bestPath = mainImagePath;
    }
    for (const auto& kv : loadedDlls)
    {
        ULONG_PTR b = reinterpret_cast<ULONG_PTR>(kv.first);
        if (b && b <= addr && (addr - b) < 0x04000000u && b >= bestBase)
        {
            bestBase = b;
            bestPath = kv.second;
        }
    }
    if (!bestPath.empty())
    {
        Logf(hDlg, L"  %s 0x%08X -> %s + 0x%X (base=0x%08X)",
            label, (unsigned)addr, WceCacheBaseNameOf(bestPath).c_str(),
            (unsigned)(addr - bestBase), (unsigned)bestBase);
    }
}

// Read the faulting thread's context while the debug event is still pending,
// then dump the instruction bytes at the reported PC. The dump makes an
// unresolved import/blx through a null IAT slot or RT 8.1 illegal instruction
// immediately obvious.
static VOID LogDebugThreadContext(
    HWND hDlg,
    HANDLE hProcess,
    DWORD ThreadId,
    const std::map<LPVOID, std::wstring>& loadedDlls,
    ULONG_PTR mainImageBase,
    const std::wstring& mainImagePath)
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
        const bool isThumb = (dbgCtx.Cpsr & 0x20u) != 0;
        Logf(hDlg, L"  thread %u CONTEXT: R0=0x%08X R1=0x%08X R2=0x%08X R3=0x%08X R11=0x%08X Sp=0x%08X Lr=0x%08X Pc=0x%08X Cpsr=0x%08X (%s)",
            (unsigned)ThreadId, (unsigned)dbgCtx.R0, (unsigned)dbgCtx.R1,
            (unsigned)dbgCtx.R2, (unsigned)dbgCtx.R3, (unsigned)dbgCtx.R11,
            (unsigned)dbgCtx.Sp, (unsigned)dbgCtx.Lr, (unsigned)dbgCtx.Pc,
            (unsigned)dbgCtx.Cpsr, isThumb ? L"Thumb/T=1" : L"A32/T=0");
        pc = (ULONG_PTR)(dbgCtx.Pc & ~1u);
        LogAddressModuleOwner(hDlg, L"PC", pc, loadedDlls, mainImageBase, mainImagePath);
        LogAddressModuleOwner(hDlg, L"LR", (ULONG_PTR)(dbgCtx.Lr & ~1u), loadedDlls, mainImageBase, mainImagePath);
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
#if defined(EnvARM)
            if (codeRead >= 4)
            {
                DWORD word0 = 0;
                WORD hw0 = 0, hw1 = 0;
                memcpy(&word0, code, sizeof(word0));
                memcpy(&hw0, code, sizeof(hw0));
                memcpy(&hw1, code + 2, sizeof(hw1));
                if (isThumb)
                    Logf(hDlg, L"  code @0x%08X (%u bytes, Thumb hw0=0x%04X hw1=0x%04X): %s",
                        (unsigned)pc, (unsigned)codeRead, (unsigned)hw0, (unsigned)hw1, hex);
                else
                    Logf(hDlg, L"  code @0x%08X (%u bytes, A32 insn=0x%08X): %s",
                        (unsigned)pc, (unsigned)codeRead, (unsigned)word0, hex);
            }
            else
#endif
            {
                Logf(hDlg, L"  code @0x%08X (%u bytes): %s",
                    (unsigned)pc, (unsigned)codeRead, hex);
            }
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

static bool DiagReadPeBytes(const std::wstring& path, std::vector<BYTE>& outBuf)
{
    outBuf.clear();
    if (path.empty() || !WceCacheReadFile(path, outBuf) || outBuf.size() < 0x100)
    {
        outBuf.clear();
        return false;
    }
    return true;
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
    if (!DiagReadPeBytes(path, buf))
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
    if (!WcePeRvaToOffset(secs, numSecs, expRva, buf.size(), expOff) || expOff + sizeof(IMAGE_EXPORT_DIRECTORY) > buf.size())
        return true;

    const auto* exp = reinterpret_cast<const IMAGE_EXPORT_DIRECTORY*>(buf.data() + expOff);
    size_t funcsOff = 0;
    if (exp->AddressOfFunctions && WcePeRvaToOffset(secs, numSecs, exp->AddressOfFunctions, buf.size(), funcsOff))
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
    if (exp->AddressOfNames && WcePeRvaToOffset(secs, numSecs, exp->AddressOfNames, buf.size(), namesOff))
    {
        for (DWORD i = 0; i < exp->NumberOfNames && i < 65536; ++i)
        {
            if (namesOff + (i + 1) * sizeof(DWORD) > buf.size())
                break;
            DWORD nameRva = 0;
            memcpy(&nameRva, buf.data() + namesOff + i * sizeof(DWORD), sizeof(DWORD));
            size_t nOff = 0;
            std::string name;
            if (nameRva && WcePeRvaToOffset(secs, numSecs, nameRva, buf.size(), nOff) && DiagReadCString(buf, nOff, name))
                out.names.insert(name);
        }
    }
    return true;
}

static bool DiagIsWindowsSystemPath(const std::wstring& path)
{
    std::wstring low = WceCacheToLowerW(path);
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
        std::wstring key = WceCacheToLowerW(WceCacheBaseNameOf(kv.second));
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
        if (!DiagReadPeBytes(modPath, buf))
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
        if (!WcePeRvaToOffset(secs, numSecs, impRva, buf.size(), impOff))
            continue;

        std::wstring modBase = WceCacheBaseNameOf(modPath);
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
            if (!desc.Name || !WcePeRvaToOffset(secs, numSecs, desc.Name, buf.size(), nameOff) ||
                !DiagReadCString(buf, nameOff, dllA))
                continue;
            std::wstring dllW;
            for (char c : dllA)
                dllW.push_back(static_cast<WCHAR>(static_cast<unsigned char>(c)));
            std::wstring dllKey = WceCacheToLowerW(dllW);
            if (const wchar_t* shimName = WcePeRedirectShimName(dllKey))
                dllKey = shimName;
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
            if (!thunkRva || !WcePeRvaToOffset(secs, numSecs, thunkRva, buf.size(), thunkOff))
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
                    if (WcePeRvaToOffset(secs, numSecs, tv + 2u, buf.size(), ibnOff) &&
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
            (unsigned)lrAddr, WceCacheBaseNameOf(modPath).c_str(), (unsigned)(lrAddr - modBase));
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
    if (!DiagReadPeBytes(modPath, buf) || buf.size() < sizeof(IMAGE_DOS_HEADER))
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
    if (impRva && WcePeRvaToOffset(secs, numSecs, impRva, buf.size(), impOff))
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
                if (WcePeRvaToOffset(secs, numSecs, iltRva, buf.size(), iltOff) &&
                    iltOff + (idx + 1) * 4 <= buf.size() &&
                    desc.Name && WcePeRvaToOffset(secs, numSecs, desc.Name, buf.size(), nameOff) &&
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
                        if (WcePeRvaToOffset(secs, numSecs, tv + 2u, buf.size(), ibnOff) &&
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

VOID TraceChildDebugEvents(HWND hDlg, HANDLE hProcess, DWORD targetPid, LPCWSTR targetFilePath, PVOID targetRemoteBase)
{
    Logf(hDlg, L"Debug trace: waiting for events (initial breakpoint is continued with DBG_CONTINUE)");
    std::map<LPVOID, std::wstring> loadedDlls;
    std::set<std::wstring> reportedMissing;
    ULONG_PTR mainImageBase = reinterpret_cast<ULONG_PTR>(targetRemoteBase);
    std::wstring mainImagePath;
    if (targetFilePath && targetFilePath[0])
        mainImagePath = targetFilePath;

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
            if (!mainImageBase)
                mainImageBase = reinterpret_cast<ULONG_PTR>(de.u.CreateProcessInfo.lpBaseOfImage);
            {
                std::wstring stubPath;
                LogDebugImagePath(hDlg, de.u.CreateProcessInfo.hFile, &stubPath);
                if (!stubPath.empty())
                    loadedDlls[de.u.CreateProcessInfo.lpBaseOfImage] = std::move(stubPath);
            }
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

            LogAddressModuleOwner(hDlg, L"ExceptionAddress",
                reinterpret_cast<ULONG_PTR>(er->ExceptionAddress), loadedDlls, mainImageBase, mainImagePath);
            LogDebugThreadContext(hDlg, hProcess, de.dwThreadId, loadedDlls, mainImageBase, mainImagePath);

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
