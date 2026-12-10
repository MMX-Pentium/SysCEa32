#include "stdafx.h"
#include "state.h"

TCHAR FilePathSafe[MAX_PATH] = { };
TCHAR FilePathArgs[ARGS_LEN] = { };
TCHAR RunArgumentExe[MAX_PATH] = { };
TCHAR RunArgumentArgs[ARGS_LEN] = { };
BOOL RunArgument = FALSE;
TCHAR StubPath[MAX_PATH] = { };
BOOL DebugTraceChild = FALSE;
BOOL ForceUnmapStub = FALSE;
BOOL SkipPeb64Update = FALSE;
BOOL QuietMode = FALSE;
BOOL DisableDllCache = FALSE;
BOOL ClearDllCache = FALSE;
int HighDpiMode = -1;
int ForceWindowedMode = -1;
std::wstring ScreenSizeSpec;
std::wstring PendingLaunchWarning;
DWORD LastChildExitCode = 0;
std::vector<std::wstring> ExtraDllDirs;

