// Winbase sync APIs; structurally extracted from winbase_wcecl.cpp.
#include "winbase_internal.h"

VOID WINAPI Sleep_WCECL(DWORD dwMilliseconds)
{
	Sleep(dwMilliseconds);
}

HANDLE WINAPI CreateEventW_WCECL(
	LPSECURITY_ATTRIBUTES lpEventAttributes,
	BOOL bManualReset,
	BOOL bInitialState,
	LPCWSTR lpName)
{
	auto result = ::CreateEventW(
		lpEventAttributes,
		bManualReset,
		bInitialState,
		lpName);
	return result;
}

LPVOID WINAPI TlsGetValue_WCECL(DWORD dwTlsIndex)
{
	return WceTlsGetValue(dwTlsIndex);
}

BOOL WINAPI TlsSetValue_WCECL(
	DWORD dwTlsIndex,
	LPVOID lpvTlsValue)
{
	return WceTlsSetValue(dwTlsIndex, lpvTlsValue);
}

BOOL WINAPI SetThreadPriority_WCECL(
	HANDLE hThread,
	int nPriority)
{
	// WinCE SetThreadPriority uses the 0..7 THREAD_PRIORITY_* scale (not 0..255 CeSetThreadPriority).
	int win32Prio;
	switch (nPriority)
	{
	case 0: // THREAD_PRIORITY_TIME_CRITICAL
		win32Prio = THREAD_PRIORITY_TIME_CRITICAL;
		break;
	case 1: // THREAD_PRIORITY_HIGHEST
		win32Prio = THREAD_PRIORITY_HIGHEST;
		break;
	case 2: // THREAD_PRIORITY_ABOVE_NORMAL
		win32Prio = THREAD_PRIORITY_ABOVE_NORMAL;
		break;
	case 3: // THREAD_PRIORITY_NORMAL
		win32Prio = THREAD_PRIORITY_NORMAL;
		break;
	case 4: // THREAD_PRIORITY_BELOW_NORMAL
		win32Prio = THREAD_PRIORITY_BELOW_NORMAL;
		break;
	case 5: // THREAD_PRIORITY_LOWEST
	case 6: // THREAD_PRIORITY_ABOVE_IDLE
		win32Prio = THREAD_PRIORITY_LOWEST;
		break;
	case 7: // THREAD_PRIORITY_IDLE
		win32Prio = THREAD_PRIORITY_IDLE;
		break;
	default:
		SetLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	return ::SetThreadPriority(NormalizeWceThreadHandle(hThread), win32Prio);
}

int WINAPI GetThreadPriority_WCECL(HANDLE hThread)
{
	int p = ::GetThreadPriority(NormalizeWceThreadHandle(hThread));
	if (p == THREAD_PRIORITY_ERROR_RETURN)
		return THREAD_PRIORITY_ERROR_RETURN;
	if (p >= THREAD_PRIORITY_TIME_CRITICAL)
		return 0;
	if (p >= THREAD_PRIORITY_HIGHEST)
		return 1;
	if (p >= THREAD_PRIORITY_ABOVE_NORMAL)
		return 2;
	if (p == THREAD_PRIORITY_NORMAL)
		return 3;
	if (p == THREAD_PRIORITY_BELOW_NORMAL)
		return 4;
	if (p == THREAD_PRIORITY_LOWEST)
		return 5;
	if (p <= THREAD_PRIORITY_IDLE)
		return 7;
	return (p > THREAD_PRIORITY_NORMAL) ? 2 : 5;
}

DWORD WINAPI SuspendThread_WCECL(HANDLE hThread)
{
	return ::SuspendThread(NormalizeWceThreadHandle(hThread));
}

DWORD WINAPI ResumeThread_WCECL(HANDLE hThread)
{
	return ::ResumeThread(NormalizeWceThreadHandle(hThread));
}

BOOL WINAPI GetExitCodeThread_WCECL(HANDLE hThread, LPDWORD lpExitCode)
{
	return ::GetExitCodeThread(NormalizeWceThreadHandle(hThread), lpExitCode);
}

BOOL WINAPI GetThreadTimes_WCECL(
	HANDLE hThread,
	LPFILETIME lpCreationTime,
	LPFILETIME lpExitTime,
	LPFILETIME lpKernelTime,
	LPFILETIME lpUserTime)
{
	return ::GetThreadTimes(
		NormalizeWceThreadHandle(hThread),
		lpCreationTime,
		lpExitTime,
		lpKernelTime,
		lpUserTime);
}

BOOL WINAPI GetThreadContext_WCECL(HANDLE hThread, LPCONTEXT lpContext)
{
	return ::GetThreadContext(NormalizeWceThreadHandle(hThread), lpContext);
}

BOOL WINAPI SetThreadContext_WCECL(HANDLE hThread, CONST CONTEXT* lpContext)
{
	return ::SetThreadContext(NormalizeWceThreadHandle(hThread), lpContext);
}

BOOL WINAPI TerminateThread_WCECL(
	HANDLE hThread,
	DWORD dwExitCode)
{
	return ::TerminateThread(NormalizeWceThreadHandle(hThread), dwExitCode);
}

HANDLE WINAPI CreateThread_WCECL(
	LPSECURITY_ATTRIBUTES lpsa,
	DWORD   cbStack,
	LPTHREAD_START_ROUTINE lpStartAddr,
	LPVOID lpvThreadParam,
	DWORD fdwCreate,
	LPDWORD lpIDThread)
{
	auto result = CreateThread(lpsa, cbStack, lpStartAddr, lpvThreadParam, fdwCreate, lpIDThread);
	return result;
}

DWORD WINAPI WaitForSingleObject_WCECL(
	HANDLE hHandle,
	DWORD dwMilliseconds)
{
	// On WinCE, GetCurrentProcess() is pseudo-handle 0x42, NOT (HANDLE)-1.
	// Desktop ::WaitForSingleObject(INVALID_HANDLE_VALUE, ...) treats (HANDLE)-1
	// as the current process pseudo-handle (returning WAIT_TIMEOUT or deadlocking
	// on INFINITE) instead of failing with WAIT_FAILED / ERROR_INVALID_HANDLE.
	if (hHandle == INVALID_HANDLE_VALUE)
	{
		::SetLastError(ERROR_INVALID_HANDLE);
		return WAIT_FAILED;
	}
	auto result = ::WaitForSingleObject(NormalizeWceWaitHandle(hHandle), dwMilliseconds);
	return result;
}

DWORD WINAPI WaitForMultipleObjects_WCECL(
	DWORD cObjects,
	CONST HANDLE* lphObjects,
	BOOL fWaitAll,
	DWORD dwTimeout)
{
	if (cObjects > 0 && lphObjects != NULL && cObjects <= MAXIMUM_WAIT_OBJECTS)
	{
		// NtWaitForMultipleObjects rejects pseudo-handles (-1/-2); duplicate WinCE
		// 0x41/0x42 into real SYNCHRONIZE handles for the duration of the wait.
		HANDLE normalized[MAXIMUM_WAIT_OBJECTS];
		HANDLE toClose[MAXIMUM_WAIT_OBJECTS];
		DWORD closeCount = 0;
		for (DWORD i = 0; i < cObjects; ++i)
		{
			HANDLE h = lphObjects[i];
			if (h == (HANDLE)0x41 || h == (HANDLE)0x42)
			{
				HANDLE pseudo = (h == (HANDLE)0x41) ? ::GetCurrentThread() : ::GetCurrentProcess();
				HANDLE realH = NULL;
				if (::DuplicateHandle(::GetCurrentProcess(), pseudo, ::GetCurrentProcess(),
						&realH, SYNCHRONIZE, FALSE, 0) && realH)
				{
					normalized[i] = realH;
					toClose[closeCount++] = realH;
				}
				else
				{
					normalized[i] = pseudo;
				}
			}
			else
			{
				normalized[i] = h;
			}
		}
		DWORD res = ::WaitForMultipleObjects(cObjects, normalized, fWaitAll, dwTimeout);
		if (closeCount > 0)
		{
			DWORD savedErr = ::GetLastError();
			for (DWORD i = 0; i < closeCount; ++i)
				::CloseHandle(toClose[i]);
			::SetLastError(savedErr);
		}
		return res;
	}
	return ::WaitForMultipleObjects(cObjects, lphObjects, fWaitAll, dwTimeout);
}

// WinCE ARM sizeof(CRITICAL_SECTION) is 20 bytes (5 DWORDs), whereas desktop ARMNT
// RTL_CRITICAL_SECTION is 24 bytes (6 DWORDs). Forwarding directly to desktop
// InitializeCriticalSection overflows 4 bytes past the end of every WinCE CRITICAL_SECTION,
// corrupting adjacent elements in arrays like mfcce400.dll's _afxCriticalSection[] and
// adjacent heap/struct fields. Implement a self-contained 20-byte recursive critical section
// backed by a 4-byte SRWLOCK (zero heap allocation, full A32/ARMNT thread safety).
//
// WinCE ABI-visible fields are preserved one-for-one:
//   +0x04 OwnerThread   (0 while unlocked; only ever written by its owner thread)
//   +0x08 LockCount     (recursive enter depth, 1 at outermost acquisition)
//   +0x0C magic         (0x57434543 'WCEC' once the section is ready)
// The desktop SRWLOCK lives in the first DWORD, where a zero-filled (statically
// initialized) WinCE critical section already represents a valid unlocked SRW.
struct WceCriticalSection
{
	SRWLOCK       lock;           // +0x00 backing SRW; zero == unlocked
	LONG          ownerTid;       // +0x04 WinCE OwnerThread / OwningThread
	LONG          recursionCount; // +0x08 WinCE LockCount (recursion depth)
	DWORD         magic;          // +0x0C initialization marker
	DWORD         reserved;       // +0x10 initialization claim flag
};
static_assert(sizeof(WceCriticalSection) == 20, "WinCE CRITICAL_SECTION must be 20 bytes");

static constexpr DWORD kWceCsMagic = 0x57434543u;
static constexpr DWORD kWceCsInitializing = 0x494E4954u; // 'INIT'

// Lazily make a WinCE critical section usable. Zero-filled (statically
// allocated) sections are the common case and are already a valid unlocked
// SRW, so the steady-state cost is a single acquire load of the magic. The
// one-time path claims initialization with a compare-exchange so two threads
// entering a never-initialized section cannot both reset its lock word.
static inline WceCriticalSection* WceEnsureCsReady(LPCRITICAL_SECTION pCriticalSection)
{
	auto* wcs = reinterpret_cast<WceCriticalSection*>(pCriticalSection);
	if (__atomic_load_n(&wcs->magic, __ATOMIC_ACQUIRE) == kWceCsMagic)
		return wcs;

	DWORD observed = __atomic_load_n(&wcs->magic, __ATOMIC_RELAXED);
	if (observed != kWceCsInitializing &&
		__atomic_compare_exchange_n(&wcs->magic, &observed, kWceCsInitializing,
			false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
	{
		::InitializeSRWLock(&wcs->lock);
		__atomic_store_n(&wcs->ownerTid, 0L, __ATOMIC_RELAXED);
		__atomic_store_n(&wcs->recursionCount, 0L, __ATOMIC_RELAXED);
		wcs->reserved = 0;
		__atomic_store_n(&wcs->magic, kWceCsMagic, __ATOMIC_RELEASE);
		return wcs;
	}

	// Another thread claimed initialization; wait for it to publish.
	while (__atomic_load_n(&wcs->magic, __ATOMIC_ACQUIRE) != kWceCsMagic)
		YieldProcessor();
	return wcs;
}

// Recursive-ownership probe. Only the owning thread writes its own TID, so a
// relaxed load can never report a false owner and the owner is guaranteed to
// observe its own previous store; no read-modify-write is needed on this path.
static inline bool WceCsOwnedBy(const WceCriticalSection* wcs, LONG tid)
{
	return tid != 0 && __atomic_load_n(&wcs->ownerTid, __ATOMIC_RELAXED) == tid;
}

// Owner-only bookkeeping. Recursion depth is touched exclusively by the owner
// (either while holding the SRW or on its own recursive path), and the owner
// TID is published only while holding the SRW, so relaxed loads/stores replace
// the Interlocked* RMW operations.
static inline void WceCsSetOwner(WceCriticalSection* wcs, LONG tid)
{
	__atomic_store_n(&wcs->ownerTid, tid, __ATOMIC_RELAXED);
}

static inline LONG WceCsGetRecursion(const WceCriticalSection* wcs)
{
	return __atomic_load_n(&wcs->recursionCount, __ATOMIC_RELAXED);
}

static inline void WceCsSetRecursion(WceCriticalSection* wcs, LONG count)
{
	__atomic_store_n(&wcs->recursionCount, count, __ATOMIC_RELAXED);
}

void WINAPI InitializeCriticalSection_WCECL(LPCRITICAL_SECTION pCriticalSection)
{
	if (!pCriticalSection)
		return;
	auto* wcs = reinterpret_cast<WceCriticalSection*>(pCriticalSection);
	::InitializeSRWLock(&wcs->lock);
	WceCsSetOwner(wcs, 0);
	WceCsSetRecursion(wcs, 0);
	wcs->reserved = 0;
	__atomic_store_n(&wcs->magic, kWceCsMagic, __ATOMIC_RELEASE);
}

void WINAPI DeleteCriticalSection_WCECL(LPCRITICAL_SECTION pCriticalSection)
{
	if (!pCriticalSection)
		return;
	auto* wcs = reinterpret_cast<WceCriticalSection*>(pCriticalSection);
	WceCsSetOwner(wcs, 0);
	WceCsSetRecursion(wcs, 0);
	__atomic_store_n(&wcs->magic, 0u, __ATOMIC_RELEASE);
	wcs->reserved = 0;
}

void WINAPI EnterCriticalSection_WCECL(LPCRITICAL_SECTION pCriticalSection)
{
	if (!pCriticalSection)
		return;
	WceCriticalSection* wcs = WceEnsureCsReady(pCriticalSection);
	const LONG tid = static_cast<LONG>(::GetCurrentThreadId());
	if (WceCsOwnedBy(wcs, tid))
	{
		WceCsSetRecursion(wcs, WceCsGetRecursion(wcs) + 1);
		return;
	}
	::AcquireSRWLockExclusive(&wcs->lock);
	WceCsSetOwner(wcs, tid);
	WceCsSetRecursion(wcs, 1);
}

extern "C" BOOL WINAPI TryEnterCriticalSection_WCECL(LPCRITICAL_SECTION pCriticalSection)
{
	if (!pCriticalSection)
		return FALSE;
	WceCriticalSection* wcs = WceEnsureCsReady(pCriticalSection);
	const LONG tid = static_cast<LONG>(::GetCurrentThreadId());
	if (WceCsOwnedBy(wcs, tid))
	{
		WceCsSetRecursion(wcs, WceCsGetRecursion(wcs) + 1);
		return TRUE;
	}
	if (!::TryAcquireSRWLockExclusive(&wcs->lock))
		return FALSE;
	WceCsSetOwner(wcs, tid);
	WceCsSetRecursion(wcs, 1);
	return TRUE;
}

void WINAPI LeaveCriticalSection_WCECL(LPCRITICAL_SECTION pCriticalSection)
{
	if (!pCriticalSection)
		return;
	WceCriticalSection* wcs = WceEnsureCsReady(pCriticalSection);
	const LONG tid = static_cast<LONG>(::GetCurrentThreadId());
	if (!WceCsOwnedBy(wcs, tid))
		return;
	const LONG depth = WceCsGetRecursion(wcs) - 1;
	WceCsSetRecursion(wcs, depth);
	if (depth == 0)
	{
		// Publish the unlocked owner before releasing; ReleaseSRWLockExclusive
		// supplies the release ordering for the relaxed stores above.
		WceCsSetOwner(wcs, 0);
		::ReleaseSRWLockExclusive(&wcs->lock);
	}
}

