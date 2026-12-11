#pragma once

// Shared includes and stateless pseudo-handle normalization only. Stateful
// helpers remain in their owning implementation file.
#include "stdafx.h"
#include "a32_veh_wcecl.h"
#include "wce_device_config.h"
#include "wce_path.h"
#include "wce_vfs.h"
#include <bcrypt.h>
#include <cstdint>
#include <vector>

static inline HANDLE NormalizeWceThreadHandle(HANDLE hThread)
{
	// WinCE GetCurrentThread() is inlined to pseudo-handle 0x41.
	return (hThread == (HANDLE)0x41) ? ::GetCurrentThread() : hThread;
}

static inline HANDLE NormalizeWceProcessHandle(HANDLE hProcess)
{
	// WinCE GetCurrentProcess() is inlined to pseudo-handle 0x42.
	return (hProcess == (HANDLE)0x42) ? ::GetCurrentProcess() : hProcess;
}

static inline HANDLE NormalizeWceWaitHandle(HANDLE h)
{
	if (h == (HANDLE)0x41)
		return ::GetCurrentThread();
	if (h == (HANDLE)0x42)
		return ::GetCurrentProcess();
	return h;
}
