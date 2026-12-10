// WinCE A32 entry trampoline construction for PELauncher.
// See wce_trampoline.h for the calling contract.

#include "stdafx.h"

#include "logging.h"
#include "pe_image.h"
#include "state.h"
#include "wce_trampoline.h"

#define WCE_TRAMPOLINE_PAGE_SIZE  4096
#define WCE_TRAMPOLINE_ARG_OFFSET 0x100
// String slots inside the extended trampoline page, before the argument area.
#define WCE_TRAMPOLINE_DLL_NAME_OFFSET  0x88  // UTF-16 "COREDLL.dll" (24 bytes)
#define WCE_TRAMPOLINE_PROC_NAME_OFFSET 0xA0  // ANSI "WceclInitAudioSession" (22 bytes)

// Build the WinCE entry trampoline in the child. The WinCE entry point follows
// the Windows CE signature
//     int WINAPI WinMain(HINSTANCE, HINSTANCE, LPWSTR, int)
// while the ARMNT thread start thunk enters ENTRY_REG directly. The trampoline
// supplies the four arguments, calls the real entry with BLX (so both A32 with
// bit0=0 and Thumb with bit0=1 work), and returns the entry's exit code to the
// caller through r0.
//
// Before the entry runs, the extended trampoline also resets the process audio
// session (issue #54): inside the child it calls
// kernel32!LoadLibraryW(L"COREDLL.dll"), resolves the COREDLL-internal export
// "WceclInitAudioSession" with kernel32!GetProcAddress, and calls it with no
// arguments. The kernel32 addresses are taken from the parent's kernel32,
// which is mapped at the same base in the child, and GetProcAddress returns
// the target address with the correct ARM/Thumb interworking bit, so a plain
// BLX reaches it. Going through LoadLibraryW (rather than calling into the
// stub image or a pre-resolved COREDLL address) means COREDLL is loaded and
// initialized by the host loader in the child before the init function runs.
// If LoadLibraryW/GetProcAddress cannot be resolved in the parent, the legacy
// trampoline without the audio-init prologue is emitted instead; if the DLL
// or the export is missing in the child, the prologue branches skip the call
// and fall through to the normal entry sequence.
//
// The instruction words below were verified with:
//   clang -target armv7-none-eabi -c trampoline.s
//   llvm-objdump -d trampoline.o
// Legacy trampoline: 12 words; the literal words at +0x30 hold:
//   +0x30 hInstance   = remoteBase
//   +0x34 lpCmdLine   = trampBase + 0x100
//   +0x38 realEntry   = remoteBase + entryRVA (bit0 preserved)
//   +0x3C ExitProcess = parent kernel32 address
// Extended trampoline: 26 words; the literal words at +0x68 hold:
//   +0x68 LoadLibraryW  = parent kernel32 address
//   +0x6C GetProcAddress = parent kernel32 address
//   +0x70 lpDllName     = trampBase + WCE_TRAMPOLINE_DLL_NAME_OFFSET
//   +0x74 lpProcName    = trampBase + WCE_TRAMPOLINE_PROC_NAME_OFFSET
//   +0x78 hInstance     = remoteBase
//   +0x7C lpCmdLine     = trampBase + 0x100
//   +0x80 realEntry     = remoteBase + entryRVA (bit0 preserved)
//   +0x84 ExitProcess   = parent kernel32 address
PVOID PrepareWceEntryTrampoline(HWND hDlg, HANDLE hProcess,
    PVOID remoteBase, DWORD entryRVA)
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
    HMODULE hKernel32 = GetModuleHandleW(L"kernel32.dll");
    FARPROC pExitProcess = GetProcAddress(hKernel32, "ExitProcess");
    FARPROC pLoadLibraryW = GetProcAddress(hKernel32, "LoadLibraryW");
    FARPROC pGetProcAddress = GetProcAddress(hKernel32, "GetProcAddress");
    const bool audioInit = pLoadLibraryW != NULL && pGetProcAddress != NULL;
    if (!audioInit)
    {
        Logf(hDlg, L"WinCE PE trampoline: LoadLibraryW=0x%p GetProcAddress=0x%p; audio session init unavailable, using legacy trampoline",
            (void*)pLoadLibraryW, (void*)pGetProcAddress);
    }

    // Legacy sequence: supply the WinMain arguments and call the real entry.
    static const DWORD trampolineCodeLegacy[] =
    {
        0xE92D4010u, // push  {r4, lr}         (SP stays 8-byte aligned)
        0xE59F0024u, // ldr   r0, [pc, #0x24]  -> +0x30 (hInstance)
        0xE3A01000u, // mov   r1, #0           (hPrevInstance = NULL)
        0xE59F2020u, // ldr   r2, [pc, #0x20]  -> +0x34 (lpCmdLine)
        0xE3A03001u, // mov   r3, #1           (nCmdShow = SW_SHOWNORMAL)
        0xE59F401Cu, // ldr   r4, [pc, #0x1C]  -> +0x38 (real entry)
        0xE12FFF34u, // blx   r4               (A32 or Thumb, bit0 decides)
        0xE59F4018u, // ldr   r4, [pc, #0x18]  -> +0x3C (kernel32!ExitProcess)
        0xE3540000u, // cmp   r4, #0
        0x112FFF34u, // blxne r4               (ExitProcess(r0) terminates background threads)
        0xE8BD4010u, // pop   {r4, lr}
        0xE12FFF1Eu, // bx    lr               (fallback return to BaseThreadInitThunk)
    };

    // Extended sequence: resolve and call COREDLL!WceclInitAudioSession inside
    // the child first (each failure branches forward to +0x3C), then run the
    // same argument setup and entry call as the legacy sequence. Only r4 is
    // kept across the calls; it is callee-saved, and push {r4, lr} preserves
    // the 8-byte stack alignment the legacy sequence relies on.
    static const DWORD trampolineCode[] =
    {
        0xE92D4010u, // push  {r4, lr}         (SP stays 8-byte aligned)
        0xE59F405Cu, // ldr   r4, [pc, #0x5C]  -> +0x68 (kernel32!LoadLibraryW)
        0xE3540000u, // cmp   r4, #0
        0x0A00000Au, // beq   +0x3C            (no LoadLibraryW: skip audio init)
        0xE59F0058u, // ldr   r0, [pc, #0x58]  -> +0x70 (address of L"COREDLL.dll")
        0xE12FFF34u, // blx   r4               (LoadLibraryW -> r0 = HMODULE)
        0xE3500000u, // cmp   r0, #0
        0x0A000006u, // beq   +0x3C            (DLL not loaded: skip audio init)
        0xE59F104Cu, // ldr   r1, [pc, #0x4C]  -> +0x74 (address of "WceclInitAudioSession")
        0xE59F4040u, // ldr   r4, [pc, #0x40]  -> +0x6C (kernel32!GetProcAddress)
        0xE12FFF34u, // blx   r4               (GetProcAddress(HMODULE, name) -> r0)
        0xE3500000u, // cmp   r0, #0
        0x0A000001u, // beq   +0x3C            (export missing: skip audio init)
        0xE1A04000u, // mov   r4, r0
        0xE12FFF34u, // blx   r4               (WceclInitAudioSession())
        0xE59F0034u, // ldr   r0, [pc, #0x34]  -> +0x78 (hInstance)
        0xE3A01000u, // mov   r1, #0           (hPrevInstance = NULL)
        0xE59F2030u, // ldr   r2, [pc, #0x30]  -> +0x7C (lpCmdLine)
        0xE3A03001u, // mov   r3, #1           (nCmdShow = SW_SHOWNORMAL)
        0xE59F402Cu, // ldr   r4, [pc, #0x2C]  -> +0x80 (real entry)
        0xE12FFF34u, // blx   r4               (A32 or Thumb, bit0 decides)
        0xE59F4028u, // ldr   r4, [pc, #0x28]  -> +0x84 (kernel32!ExitProcess)
        0xE3540000u, // cmp   r4, #0
        0x112FFF34u, // blxne r4               (ExitProcess(r0) terminates background threads)
        0xE8BD4010u, // pop   {r4, lr}
        0xE12FFF1Eu, // bx    lr               (fallback return to BaseThreadInitThunk)
    };

    BYTE page[WCE_TRAMPOLINE_PAGE_SIZE];
    SecureZeroMemory(page, sizeof(page));
    if (audioInit)
    {
        memcpy(page, trampolineCode, sizeof(trampolineCode));

        WriteU32LE(page + 0x68, (DWORD)(ULONG_PTR)pLoadLibraryW);
        WriteU32LE(page + 0x6C, (DWORD)(ULONG_PTR)pGetProcAddress);
        WriteU32LE(page + 0x70, (DWORD)(tramp + WCE_TRAMPOLINE_DLL_NAME_OFFSET));
        WriteU32LE(page + 0x74, (DWORD)(tramp + WCE_TRAMPOLINE_PROC_NAME_OFFSET));
        WriteU32LE(page + 0x78, (DWORD)(DWORD_PTR)remoteBase);
        WriteU32LE(page + 0x7C, (DWORD)(tramp + WCE_TRAMPOLINE_ARG_OFFSET));
        WriteU32LE(page + 0x80, (DWORD)realEntry);
        WriteU32LE(page + 0x84, (DWORD)(ULONG_PTR)pExitProcess);

        static const WCHAR coredllName[] = L"COREDLL.dll";
        memcpy(page + WCE_TRAMPOLINE_DLL_NAME_OFFSET, coredllName, sizeof(coredllName));
        static const char audioInitProcName[] = "WceclInitAudioSession";
        memcpy(page + WCE_TRAMPOLINE_PROC_NAME_OFFSET, audioInitProcName, sizeof(audioInitProcName));
    }
    else
    {
        memcpy(page, trampolineCodeLegacy, sizeof(trampolineCodeLegacy));

        WriteU32LE(page + 0x30, (DWORD)(DWORD_PTR)remoteBase);
        WriteU32LE(page + 0x34, (DWORD)(tramp + WCE_TRAMPOLINE_ARG_OFFSET));
        WriteU32LE(page + 0x38, (DWORD)realEntry);
        WriteU32LE(page + 0x3C, (DWORD)(ULONG_PTR)pExitProcess);
    }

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
    if (audioInit)
    {
        Logf(hDlg, L"WinCE PE trampoline: audio session init in child via LoadLibraryW=0x%p GetProcAddress=0x%p (%hs!%hs)",
            (void*)pLoadLibraryW, (void*)pGetProcAddress, "COREDLL.dll", "WceclInitAudioSession");
    }
    Logf(hDlg, L"WinCE PE trampoline: code=%s; FlushInstructionCache OK",
        audioInit
            ? L"push {r4,lr}; ldr r4,LoadLibraryW; cmp r4,#0; beq entry; ldr r0,COREDLL.dll; blx r4 (LoadLibraryW); cmp r0,#0; beq entry; ldr r1,WceclInitAudioSession; ldr r4,GetProcAddress; blx r4 (GetProcAddress); cmp r0,#0; beq entry; mov r4,r0; blx r4 (WceclInitAudioSession); ldr r0,lit; mov r1,#0; ldr r2,lit; mov r3,#1; ldr r4,lit; blx r4; ldr r4,ExitProcess; cmp r4,#0; blxne r4; pop {r4,lr}; bx lr"
            : L"push {r4,lr}; ldr r0,lit; mov r1,#0; ldr r2,lit; mov r3,#1; ldr r4,lit; blx r4; pop {r4,lr}; bx lr");

    return trampBase;
}
