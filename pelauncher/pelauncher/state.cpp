#include "stdafx.h"
#include "state.h"

TCHAR FilePathSafe[MAX_PATH] = { };
TCHAR FilePathArgs[ARGS_LEN] = { };
LPWSTR RunArgumentPath = nullptr;
BOOL RunArgument = FALSE;
TCHAR StubPath[MAX_PATH] = { };
BOOL DebugTraceChild = FALSE;
BOOL ForceUnmapStub = FALSE;
BOOL SkipPeb64Update = FALSE;
BOOL QuietMode = FALSE;
DWORD LastChildExitCode = 0;

