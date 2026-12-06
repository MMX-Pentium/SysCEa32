#include "stdafx.h"
#include "stdio_wcecl.h"
#include "wce_vfs.h"
#include <assert.h>
#include <io.h>
#include <map>
#include <string>

static HANDLE ControlEvent = NULL;

/* https://learn.microsoft.com/en-us/windows/console/clearing-the-screen */
static BOOL WceclConsoleClearScreen(
	HANDLE hDevice)
{
	CHAR_INFO charInfo;
	COORD scrollTarget;
	SMALL_RECT scrollRect;
	CONSOLE_SCREEN_BUFFER_INFO screenInfo;

	if (!GetConsoleScreenBufferInfo(hDevice, &screenInfo))
	{
		return FALSE;
	}

	charInfo.Char.UnicodeChar = L' ';
	charInfo.Attributes = screenInfo.wAttributes;

	scrollRect.Left = 0;
	scrollRect.Top = 0;
	scrollRect.Right = screenInfo.dwSize.X;
	scrollRect.Bottom = screenInfo.dwSize.Y;

	scrollTarget.X = 0;
	scrollTarget.Y = -screenInfo.dwSize.Y;

	if (ScrollConsoleScreenBufferW(
			hDevice,
			&scrollRect,
			NULL,
			scrollTarget,
			&charInfo) == 0)
	{
		return FALSE;
	}

	screenInfo.dwCursorPosition.X = 0;
	screenInfo.dwCursorPosition.Y = 0;

	return SetConsoleCursorPosition(hDevice, screenInfo.dwCursorPosition);
}

static DWORD GetWin32ConsoleModeFromWce(DWORD wceConsoleMode)
{
	DWORD out = 0;

	if (wceConsoleMode & CECONSOLE_MODE_ECHO_INPUT)
	{
		out |= ENABLE_ECHO_INPUT;
	}
	if (wceConsoleMode & CECONSOLE_MODE_LINE_INPUT)
	{
		out |= ENABLE_LINE_INPUT;
	}
	if (wceConsoleMode & CECONSOLE_MODE_PROCESSED_OUTPUT)
	{
		out |= ENABLE_PROCESSED_OUTPUT;
	}

	return out;
}

static DWORD GetWceConsoleModeFromWin32(DWORD win32ConsoleMode)
{
	DWORD out = 0;

	if (win32ConsoleMode & ENABLE_ECHO_INPUT)
	{
		out |= CECONSOLE_MODE_ECHO_INPUT;
	}
	if (win32ConsoleMode & ENABLE_LINE_INPUT)
	{
		out |= CECONSOLE_MODE_LINE_INPUT;
	}
	if (win32ConsoleMode & ENABLE_PROCESSED_OUTPUT)
	{
		out |= CECONSOLE_MODE_PROCESSED_OUTPUT;
	}

	return out;
}

static BOOL WceclConsoleSetMode(
	HANDLE hDevice,
	DWORD* lpInBuf,
	DWORD nInBufSize)
{
	if (nInBufSize < sizeof(DWORD))
	{
		SetLastError(ERROR_INSUFFICIENT_BUFFER);
		return FALSE;
	}
	return SetConsoleMode(
		hDevice,
		GetWin32ConsoleModeFromWce(*lpInBuf));
}

static BOOL WceclConsoleGetMode(
	HANDLE hDevice,
	DWORD* lpOutBuf,
	DWORD nOutBufSize)
{
	DWORD win32ConsoleMode;
	BOOL result;

	if (nOutBufSize < sizeof(DWORD))
	{
		SetLastError(ERROR_INSUFFICIENT_BUFFER);
		return FALSE;
	}
	result = GetConsoleMode(hDevice, &win32ConsoleMode);
	if (!result)
	{
		return FALSE;
	}
	*((DWORD*)lpOutBuf) = GetWceConsoleModeFromWin32(win32ConsoleMode);
	return TRUE;
}

static BOOL WceclConsoleSetTitle(
	LPCSTR lpInBuf,
	DWORD nInBufSize)
{
	BOOL result;
	
	/* Create a copy of the buffer to not read garbage if the original buffer 
	   is short. */
	char* bufferCopy = new char[nInBufSize + 1];
	bufferCopy[nInBufSize] = '\0';
	memcpy(bufferCopy, lpInBuf, nInBufSize);

	result = SetConsoleTitleA(bufferCopy);

	delete[] bufferCopy;
	return result;
}

static BOOL WceclConsoleGetTitle(
	LPSTR lpOutBuf,
	DWORD nOutBufSize)
{
	return GetConsoleTitleA(lpOutBuf, nOutBufSize);
}


static BOOL WceclConsoleGetRowsCols(
	HANDLE hDevice,
	PDWORD lpCols,
	PDWORD lpRows,
	DWORD nOutBufSize)
{
	CONSOLE_SCREEN_BUFFER_INFO screenInfo;
	DWORD win32ConsoleMode;
	BOOL result;

	if (nOutBufSize < sizeof(DWORD))
	{
		SetLastError(ERROR_INSUFFICIENT_BUFFER);
		return FALSE;
	}
	
	if (!GetConsoleScreenBufferInfo(hDevice, &screenInfo))
	{
		return FALSE;
	}

	if (lpRows != NULL)
	{
		*lpRows = screenInfo.dwSize.Y;
	}
	if (lpCols != NULL)
	{
		*lpCols = screenInfo.dwSize.X;
	}
	if (lpCols == NULL && lpRows == NULL)
	{
		return FALSE;
	}

	return TRUE;
}

BOOL WceclConsoleSetControlHandler(PHANDLER_ROUTINE* pInBuffer, DWORD nInBufSize)
{
	if (nInBufSize < sizeof(PHANDLER_ROUTINE))
	{
		SetLastError(ERROR_INSUFFICIENT_BUFFER);
		return FALSE;
	}
	return SetConsoleCtrlHandler(*pInBuffer, TRUE);
}

BOOL __stdcall WceclConsoleSignalControlEvent(DWORD ctrlType)
{
	(void)ctrlType;
	if (ControlEvent != NULL)
	{
		SetEvent(ControlEvent);
		return TRUE;
	}
	return FALSE;
}

BOOL WceclConsoleSetControlEvent(HANDLE* pInBuffer, DWORD nInBufSize)
{
	if (nInBufSize < sizeof(HANDLE))
	{
		SetLastError(ERROR_INSUFFICIENT_BUFFER);
		return FALSE;
	}
	ControlEvent = *pInBuffer;
	return SetConsoleCtrlHandler(WceclConsoleSignalControlEvent, TRUE);
}
BOOL WceclConsoleIoControl(
	HANDLE hDevice,
	DWORD dwIoControlCode,
	LPVOID lpInBuf,
	DWORD nInBufSize,
	LPVOID lpOutBuf,
	DWORD nOutBufSize,
	LPDWORD lpBytesReturned,
	LPOVERLAPPED lpOverlapped)
{
	switch (dwIoControlCode)
	{
	case IOCTL_CONSOLE_SETMODE:
		return WceclConsoleSetMode(hDevice, (DWORD*)lpInBuf, nInBufSize);
	case IOCTL_CONSOLE_GETMODE:
		return WceclConsoleGetMode(hDevice, (DWORD*)lpOutBuf, nOutBufSize);
	case IOCTL_CONSOLE_SETTITLE:
		return WceclConsoleSetTitle((LPCSTR)lpInBuf, nInBufSize);
	case IOCTL_CONSOLE_GETTITLE:
		return WceclConsoleGetTitle((LPSTR)lpOutBuf, nOutBufSize);
	case IOCTL_CONSOLE_CLS:
		return WceclConsoleClearScreen(hDevice);
	case IOCTL_CONSOLE_FLUSHINPUT:
		return FlushConsoleInputBuffer(hDevice);
	case IOCTL_CONSOLE_GETSCREENROWS:
		return WceclConsoleGetRowsCols(hDevice, NULL, (PDWORD)lpOutBuf, nOutBufSize);
	case IOCTL_CONSOLE_GETSCREENCOLS:
		return WceclConsoleGetRowsCols(hDevice, (PDWORD)lpOutBuf, NULL, nOutBufSize);
	case IOCTL_CONSOLE_SETCONTROLCHANDLER:
		return WceclConsoleSetControlHandler((PHANDLER_ROUTINE*)lpInBuf, nInBufSize);
	case IOCTL_CONSOLE_SETCONTROLCEVENT:
		return WceclConsoleSetControlEvent((PHANDLE)lpInBuf, nInBufSize);
	}

	return FALSE;
}

FILE* WINAPI _getstdfilex_WCECL(DWORD type)
{
	switch (type)
	{
	case 0:
		return stdin;
	case 1:
		return stdout;
	case 2:
		return stderr;
	default:
		SetLastError(ERROR_INVALID_PARAMETER);
		return NULL;
	}
}

BOOL WINAPI SetStdioPathW_WCECL(
	DWORD id,
	PWSTR pwszPath)
{
	if (!pwszPath || !pwszPath[0])
	{
		SetLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	FILE* stream;
	const WCHAR* mode;
	VfsIntent intent;
	switch (id)
	{
	case 0:
		stream = stdin;
		mode = L"r";
		intent = VfsIntent::Read;
		break;
	case 1:
		stream = stdout;
		mode = L"w";
		intent = VfsIntent::Create;
		break;
	case 2:
		stream = stderr;
		mode = L"w";
		intent = VfsIntent::Create;
		break;
	default:
		SetLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	VfsResult r = WceVfsResolve(pwszPath, intent);
	if (r.win32Error != ERROR_SUCCESS)
	{
		SetLastError(r.win32Error);
		return FALSE;
	}
	if (r.needMaterializeParents)
		WceVfsMaterializeParents(r.hostPath);
	const WCHAR* hostPath = r.hostPath.empty() ? pwszPath : r.hostPath.c_str();
	return (_wfreopen(hostPath, mode, stream) != NULL);
}

BOOL WINAPI GetStdioPathW_WCECL(
	DWORD id,
	PWSTR pwszBuf,
	LPDWORD lpdwLen)
{
	if (!lpdwLen || (!pwszBuf && *lpdwLen != 0))
	{
		SetLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	FILE* filePtr = _getstdfilex_WCECL(id);
	if (!filePtr)
		return FALSE;
	int fd = _fileno(filePtr);
	if (fd < 0)
	{
		SetLastError(ERROR_INVALID_HANDLE);
		return FALSE;
	}
	HANDLE hFile = (HANDLE)_get_osfhandle(fd);
	if (hFile == INVALID_HANDLE_VALUE ||
		reinterpret_cast<intptr_t>(hFile) == -2) // _NO_CONSOLE_FILENO
	{
		SetLastError(ERROR_INVALID_HANDLE);
		return FALSE;
	}
	WCHAR hostBuf[MAX_PATH] = { };
	DWORD got = GetFinalPathNameByHandleW(hFile, hostBuf, MAX_PATH, 0);
	if (got == 0)
		return FALSE;
	std::wstring hostPath;
	if (got < MAX_PATH)
	{
		hostPath.assign(hostBuf, got);
	}
	else
	{
		std::wstring big(got, L'\0');
		DWORD got2 = GetFinalPathNameByHandleW(
			hFile, &big[0], got, 0);
		if (got2 == 0 || got2 >= got)
			return FALSE;
		big.resize(got2);
		hostPath = big;
	}
	// Strip the extended-length prefix so the VFS reverse conversion
	// sees a plain DOS path.
	if (hostPath.rfind(L"\\\\?\\UNC\\", 0) == 0)
		hostPath = L"\\\\" + hostPath.substr(8);
	else if (hostPath.rfind(L"\\\\?\\", 0) == 0)
		hostPath = hostPath.substr(4);
	std::wstring cePath = WceHostToVfs(hostPath, false);
	DWORD needed = static_cast<DWORD>(cePath.size()) + 1;
	if (*lpdwLen < needed)
	{
		*lpdwLen = needed;
		SetLastError(ERROR_INSUFFICIENT_BUFFER);
		return FALSE;
	}
	memcpy(pwszBuf, cePath.c_str(), needed * sizeof(WCHAR));
	*lpdwLen = needed - 1;
	return TRUE;
}

static BOOL WceclTryGetStdHandle(FILE* file, PHANDLE handle)
{
	if (file == stdin)
	{
		*handle = GetStdHandle(STD_INPUT_HANDLE);
	}
	else if (file == stdout)
	{
		*handle = GetStdHandle(STD_OUTPUT_HANDLE);
	}
	else if (file == stderr)
	{
		*handle = GetStdHandle(STD_ERROR_HANDLE);
	}
	else
	{
		return FALSE;
	}
	return TRUE;
}

/* This is only really executed, if the WinCE application has been converted to 
   Win32 GUI application (WinCE has no distinction between GUI and CUI subsystems) */
static BOOL WceclAllocateStdio()
{
	HWND hWndConsole;
	BOOL bConsoleAllocated;

	HANDLE hOldStdIn, hOldStdOut, hOldStdErr;

	hWndConsole = GetConsoleWindow();

	hOldStdIn = GetStdHandle(STD_INPUT_HANDLE);
	hOldStdOut = GetStdHandle(STD_OUTPUT_HANDLE);
	hOldStdErr = GetStdHandle(STD_ERROR_HANDLE);

	if (hWndConsole == NULL)
	{
		AllocConsole();
		hWndConsole = GetConsoleWindow();

		if (hWndConsole == NULL)
		{
			return FALSE;
		}

		bConsoleAllocated = TRUE;
	}
	else
	{
		bConsoleAllocated = FALSE;
	}

	if (hOldStdIn == NULL)
	{
		if (freopen("CONIN$", "r", stdin) == NULL)
		{
			goto CLEANUP;
		}
	}
	if (hOldStdOut == NULL)
	{
		if (freopen("CONOUT$", "w", stdout) == NULL)
		{
			goto CLEANUP;
		}
	}
	if (hOldStdErr == NULL)
	{
		if (freopen("CONOUT$", "w", stderr) == NULL)
		{
			goto CLEANUP;
		}
	}

	return TRUE;
CLEANUP:
	if (bConsoleAllocated)
	{
		FreeConsole();
	}
	return FALSE;
}

/* It seems that CE programs launch a console only when it is about to be
   used. */
HANDLE WceclTryGetOrAllocStdHandle(FILE* file)
{
	HANDLE hFile = NULL;

	if (WceclTryGetStdHandle(file, &hFile) == FALSE)
	{
		return NULL;
	}

	if (hFile == NULL || hFile == INVALID_HANDLE_VALUE)
	{
		if (WceclAllocateStdio() == FALSE)
		{
			return NULL;
		}
		WceclTryGetStdHandle(file, &hFile);
	}

	return hFile;
}
// --- HANDLE -> host CRT fd tracking (for _setmode) ---
static SRWLOCK g_stdioTrackLock = SRWLOCK_INIT;
static std::map<HANDLE, int> g_stdioHandleToFd;

void WceclTrackStdioFile(FILE* file)
{
	if (!file)
		return;
	int fd = _fileno(file);
	if (fd < 0)
		return;
	HANDLE hFile = (HANDLE)_get_osfhandle(fd);
	if (hFile == INVALID_HANDLE_VALUE ||
		reinterpret_cast<intptr_t>(hFile) == -2)
		return;
	AcquireSRWLockExclusive(&g_stdioTrackLock);
	g_stdioHandleToFd[hFile] = fd;
	ReleaseSRWLockExclusive(&g_stdioTrackLock);
}

void WceclUntrackStdioFile(FILE* file)
{
	if (!file)
		return;
	int fd = _fileno(file);
	if (fd < 0)
		return;
	HANDLE hFile = (HANDLE)_get_osfhandle(fd);
	AcquireSRWLockExclusive(&g_stdioTrackLock);
	g_stdioHandleToFd.erase(hFile);
	ReleaseSRWLockExclusive(&g_stdioTrackLock);
}

void WceclClearStdioFileTracking()
{
	AcquireSRWLockExclusive(&g_stdioTrackLock);
	g_stdioHandleToFd.clear();
	ReleaseSRWLockExclusive(&g_stdioTrackLock);
}

BOOL WceclLookupStdioFd(HANDLE hFile, int* outFd)
{
	AcquireSRWLockShared(&g_stdioTrackLock);
	auto it = g_stdioHandleToFd.find(hFile);
	BOOL found = (it != g_stdioHandleToFd.end());
	if (found && outFd)
		*outFd = it->second;
	ReleaseSRWLockShared(&g_stdioTrackLock);
	return found;
}
