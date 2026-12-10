// Child debug-event tracing for PELauncher (--debug).
// Diagnostic formatting and address/import resolution live in pe_diag.cpp.

#include "stdafx.h"
#include <string>
#include <set>
#include <map>
#include <utility>

#include "platform.h"
#include "logging.h"
#include "debug_trace.h"
#include "pe_diag.h"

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
