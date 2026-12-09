#pragma once

#include "stdafx.h"
#include <string>
#include <vector>

#define ARGS_LEN 1024

// Shared UI/loader state
extern TCHAR FilePathSafe[MAX_PATH];
extern TCHAR FilePathArgs[ARGS_LEN];
extern TCHAR RunArgumentExe[MAX_PATH];
extern TCHAR RunArgumentArgs[ARGS_LEN];
extern BOOL RunArgument;
extern TCHAR StubPath[MAX_PATH];
extern BOOL DebugTraceChild;
extern BOOL ForceUnmapStub;
extern BOOL SkipPeb64Update;
extern BOOL QuietMode;
extern BOOL DisableDllCache;
extern BOOL ClearDllCache;
// High-DPI mode for target WinCE process: -1 = inherit env/wcecl.ini (default OFF), 0 = OFF, 1 = ON.
extern int HighDpiMode;
BOOL WceClearPersistentDllCache();
extern DWORD LastChildExitCode;
extern std::vector<std::wstring> ExtraDllDirs;

