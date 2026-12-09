// mmsystem_wcecl.cpp : wce/mmsystem.h functions
// Wraps waveOut* APIs with automatic fallback when host winmm waveOutOpen fails
// (e.g. SysArm32 wdmaud.drv returning 0 devices):
//   1) WASAPI shared-mode PCM playback (IMMDeviceEnumerator + IAudioClient +
//      IAudioRenderClient with AUTOCONVERTPCM) for real hardware audio output.
//   2) Timer-paced Null waveOut fallback if no audio endpoint is available at all,
//      so games driven by MM_WOM_DONE (such as OUCC/tetris) still run smoothly.

#include "stdafx.h"
#include "wce_vfs.h"
#include "wce_device_config.h"
#include <stdarg.h>
#include <deque>
#include <map>
#include <set>
#include <vector>
#include <mmdeviceapi.h>
#include <audioclient.h>

static const GUID kClsidMMDeviceEnumerator =
	{ 0xbcde0395, 0xe52f, 0x467c, { 0x8e, 0x3d, 0xc4, 0x57, 0x92, 0x91, 0x69, 0x2e } };
static const GUID kIidIMMDeviceEnumerator =
	{ 0xa95664d2, 0x9614, 0x4f35, { 0xa7, 0x46, 0xde, 0x8d, 0xb6, 0x36, 0x17, 0xe6 } };
static const GUID kIidIAudioClient =
	{ 0x1cb9ad4c, 0xdbfa, 0x4c32, { 0xb1, 0x78, 0xc2, 0xf5, 0x68, 0xa7, 0x03, 0xb2 } };
static const GUID kIidIAudioRenderClient =
	{ 0xf294acfc, 0x3146, 0x4483, { 0xa7, 0xbf, 0xad, 0xdc, 0xa7, 0xc2, 0x60, 0xe2 } };
static const GUID kIidISimpleAudioVolume =
	{ 0x87ce5498, 0x68d6, 0x44e5, { 0x92, 0x15, 0x6d, 0xa4, 0x7e, 0xf8, 0x83, 0xd8 } };
static const GUID kIidIChannelAudioVolume =
	{ 0x1c158861, 0xb533, 0x4b30, { 0xb1, 0xcf, 0xe8, 0x53, 0xe5, 0x1c, 0x59, 0xb8 } };
// Event-context GUID attached to the session volume changes made by
// WceclInitAudioSession. The value is arbitrary; it only tags the
// origin of the change for audio session events.
static const GUID kWceVolEventContext =
	{ 0x3f7a1c58, 0x9d24, 0x4b6e, { 0xa5, 0x1c, 0x82, 0x6d, 0x0e, 0x47, 0x93, 0x5b } };
static const GUID kSubTypePcm =
	{ 0x00000001, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };

static bool ValidateSoftWaveFormat(LPCWAVEFORMATEX pwfx, WAVEFORMATEX* outPcm)
{
	if (!pwfx)
		return false;

	bool isPcm = false;
	if (pwfx->wFormatTag == WAVE_FORMAT_PCM)
	{
		isPcm = true;
	}
	else if (pwfx->wFormatTag == 0xFFFE /* WAVE_FORMAT_EXTENSIBLE */ && pwfx->cbSize >= 22)
	{
		// WAVEFORMATEXTENSIBLE layout after WAVEFORMATEX (18 bytes):
		//   offset 0: WORD  wValidBitsPerSample
		//   offset 2: DWORD dwChannelMask
		//   offset 6: GUID  SubFormat
		const BYTE* extra = reinterpret_cast<const BYTE*>(pwfx) + sizeof(WAVEFORMATEX);
		GUID subFormat = {};
		memcpy(&subFormat, extra + 6, sizeof(GUID));
		if (memcmp(&subFormat, &kSubTypePcm, sizeof(GUID)) == 0)
			isPcm = true;
	}

	if (!isPcm)
		return false;
	if (pwfx->nChannels < 1 || pwfx->nChannels > 2)
		return false;
	if (pwfx->nSamplesPerSec < 4000 || pwfx->nSamplesPerSec > 192000)
		return false;
	if (pwfx->wBitsPerSample != 8 && pwfx->wBitsPerSample != 16)
		return false;

	const WORD expectedAlign = static_cast<WORD>((pwfx->nChannels * pwfx->wBitsPerSample) / 8);
	if (pwfx->nBlockAlign != expectedAlign)
		return false;

	if (outPcm)
	{
		outPcm->wFormatTag = WAVE_FORMAT_PCM;
		outPcm->nChannels = pwfx->nChannels;
		outPcm->nSamplesPerSec = pwfx->nSamplesPerSec;
		outPcm->wBitsPerSample = pwfx->wBitsPerSample;
		outPcm->nBlockAlign = expectedAlign;
		// Always recompute instead of trusting the guest value: a
		// WAVEFORMATEX whose nAvgBytesPerSec disagrees with
		// nSamplesPerSec * nBlockAlign can make IAudioClient::Initialize
		// reject the format (AUDCLNT_E_UNSUPPORTED_FORMAT), which used
		// to degrade the stream to the silent Null fallback (#54). The
		// Null pacer and waveOutGetPosition also divide by this value.
		outPcm->nAvgBytesPerSec = pwfx->nSamplesPerSec * expectedAlign;
		outPcm->cbSize = 0;
	}
	return true;
}

struct WceSoftWaveOut
{
	CRITICAL_SECTION cs;
	HANDLE hWakeEvent;
	HANDLE hThread;
	DWORD threadId;
	UINT deviceId;
	BOOL workerDeletes;
	DWORD_PTR dwCallback;
	DWORD_PTR dwInstance;
	DWORD fdwOpen;
	WAVEFORMATEX wfx;
	DWORD nAvgBytesPerSec;
	DWORD volume;
	ULONGLONG bytesPlayed;
	BOOL paused;
	BOOL stopping;
	BOOL closing;
	BOOL resetPending;
	DWORD frontOffset;
	std::deque<LPWAVEHDR> queue;
};

static CRITICAL_SECTION g_waveCs;
static BOOL g_waveCsInit = FALSE;
static std::set<WceSoftWaveOut*> g_softWaveDevs;
static std::set<HWAVEOUT> g_closedSoftWaveHandles;
static std::map<HWAVEOUT, WAVEFORMATEX> g_desktopWaveWfx;

// Diagnostic tracing for the soft waveOut backend (#54: "no sound in
// any app"). Follows the swprintf_s + OutputDebugStringW style used
// elsewhere in COREDLL so the backend selection and every WASAPI
// failure point are visible in a debugger / DebugView.
static void WceWaveTrace(const WCHAR* format, ...)
{
	WCHAR msg[512] = {};
	va_list ap;
	va_start(ap, format);
	vswprintf_s(msg, _countof(msg), format, ap);
	va_end(ap);
	::OutputDebugStringW(msg);
}

// ---------------------------------------------------------------------------
// #54: reset this process's own default audio session volume before the
// guest entry point runs. A previous CE app (VolumeX) can leave the
// pelauncher_stub.exe audio session with every channel at 0, the master
// at 0 and/or muted, and that per-session state persists across
// launches, leaving every later app silent even though the WASAPI path
// itself is healthy.
//
// The reset lives in COREDLL (not in the stub EXE): by the time the
// entry trampoline runs, COREDLL is loaded and initialized by ntdll,
// while the stub's own IAT/CRT never get initialized in the RunPE
// flow. The trampoline calls the internal export WceclInitAudioSession
// once, before the guest entry; the COM work runs on a private MTA
// worker thread and the caller waits with a bounded timeout so a stuck
// audio stack can never hang startup. Only this process's default
// session is touched -- never the endpoint volume and never another
// process's session -- and nothing re-applies the reset afterwards, so
// a guest app remains free to change the volume while it runs.

static void WceVolLogChannels(const WCHAR* roleName, const WCHAR* when,
	IChannelAudioVolume* pChannels, UINT32 channelCount,
	ISimpleAudioVolume* pSimple)
{
	float master = 0.0f;
	BOOL mute = FALSE;
	if (pSimple)
	{
		pSimple->GetMasterVolume(&master);
		pSimple->GetMute(&mute);
	}
	WCHAR list[512] = {};
	for (UINT32 i = 0; i < channelCount && i < 16; ++i)
	{
		float v = 0.0f;
		HRESULT hrCh = pChannels ? pChannels->GetChannelVolume(i, &v)
			: E_POINTER;
		WCHAR one[40] = {};
		if (SUCCEEDED(hrCh))
		{
			swprintf_s(one, _countof(one), L"%s%.3f", i ? L" " : L"",
				(double)v);
		}
		else
		{
			// A channel whose value could not be read must not
			// be silently shown as 0.000.
			swprintf_s(one, _countof(one), L"%sch%u=ERR(0x%08X)",
				i ? L" " : L"", (unsigned)i, (unsigned)hrCh);
		}
		wcscat_s(list, _countof(list), one);
	}
	WceWaveTrace(L"[WCE-VOL] role=%s %s: master=%.3f mute=%d channels=%u [%s]\n",
		roleName, when, (double)master, mute ? 1 : 0,
		(unsigned)channelCount, list);
}

static HRESULT WceVolResetDeviceSession(IMMDevice* pDevice, const WCHAR* roleName)
{
	LPWSTR deviceId = NULL;
	pDevice->GetId(&deviceId);
	WceWaveTrace(L"[WCE-VOL] role=%s device=%s\n", roleName,
		deviceId ? deviceId : L"(unknown id)");
	if (deviceId)
		CoTaskMemFree(deviceId);

	IAudioClient* pClient = NULL;
	ISimpleAudioVolume* pSimple = NULL;
	IChannelAudioVolume* pChannels = NULL;
	WAVEFORMATEX* pMixFormat = NULL;

	const WCHAR* step = L"Activate(IAudioClient)";
	HRESULT hr = pDevice->Activate(kIidIAudioClient, CLSCTX_ALL, NULL,
		reinterpret_cast<void**>(&pClient));
	if (SUCCEEDED(hr) && pClient)
	{
		step = L"IAudioClient::GetMixFormat";
		hr = pClient->GetMixFormat(&pMixFormat);
	}
	if (SUCCEEDED(hr) && pMixFormat)
	{
		// Session GUID NULL: the stream joins this process's default
		// session, which is exactly the session whose volume state a
		// previous guest app may have left at 0/muted. No fixed format
		// is imposed (the endpoint mix format is used) and the stream
		// is never started; the client only has to exist so the
		// session is prepared and its volume interfaces are reachable.
		step = L"IAudioClient::Initialize";
		hr = pClient->Initialize(AUDCLNT_SHAREMODE_SHARED, 0, 0, 0,
			pMixFormat, NULL);
	}
	if (pMixFormat)
	{
		CoTaskMemFree(pMixFormat);
		pMixFormat = NULL;
	}
	if (SUCCEEDED(hr) && pClient)
	{
		step = L"GetService(ISimpleAudioVolume)";
		hr = pClient->GetService(kIidISimpleAudioVolume,
			reinterpret_cast<void**>(&pSimple));
	}
	if (SUCCEEDED(hr) && pClient)
	{
		step = L"GetService(IChannelAudioVolume)";
		hr = pClient->GetService(kIidIChannelAudioVolume,
			reinterpret_cast<void**>(&pChannels));
	}

	UINT32 channelCount = 0;
	if (SUCCEEDED(hr) && pChannels)
	{
		step = L"IChannelAudioVolume::GetChannelCount";
		hr = pChannels->GetChannelCount(&channelCount);
		if (SUCCEEDED(hr) && channelCount == 0)
		{
			// A session reporting no channels was not really
			// prepared; do not pretend the reset happened.
			WceWaveTrace(L"[WCE-VOL] role=%s channelCount=0; treating as failure\n",
				roleName);
			hr = E_FAIL;
		}
	}

	if (SUCCEEDED(hr) && pChannels && pSimple)
	{
		WceVolLogChannels(roleName, L"before", pChannels, channelCount, pSimple);

		std::vector<float> allOnes(channelCount, 1.0f);
		step = L"IChannelAudioVolume::SetAllVolumes";
		hr = pChannels->SetAllVolumes(channelCount, allOnes.data(),
			&kWceVolEventContext);
		if (SUCCEEDED(hr))
		{
			step = L"ISimpleAudioVolume::SetMasterVolume";
			hr = pSimple->SetMasterVolume(1.0f, &kWceVolEventContext);
		}
		if (SUCCEEDED(hr))
		{
			step = L"ISimpleAudioVolume::SetMute";
			hr = pSimple->SetMute(FALSE, &kWceVolEventContext);
		}
		if (SUCCEEDED(hr))
			WceVolLogChannels(roleName, L"after", pChannels, channelCount, pSimple);
	}

	WceWaveTrace(L"[WCE-VOL] role=%s step=%s hr=0x%08X\n",
		roleName, step, (unsigned)hr);

	// The client is released only after the new values are set: it is
	// what keeps the prepared session alive while we work on it.
	if (pChannels)
		pChannels->Release();
	if (pSimple)
		pSimple->Release();
	if (pClient)
		pClient->Release();
	return hr;
}

static HRESULT WceVolRunOnWorker()
{
	HRESULT hrCo = CoInitializeEx(NULL, COINIT_MULTITHREADED);
	if (FAILED(hrCo))
	{
		WceWaveTrace(L"[WCE-VOL] step=CoInitializeEx hr=0x%08X\n", (unsigned)hrCo);
		return hrCo;
	}

	HRESULT result = E_FAIL;
	IMMDeviceEnumerator* pEnum = NULL;
	HRESULT hr = CoCreateInstance(kClsidMMDeviceEnumerator, NULL, CLSCTX_ALL,
		kIidIMMDeviceEnumerator, reinterpret_cast<void**>(&pEnum));
	if (FAILED(hr) || !pEnum)
	{
		WceWaveTrace(L"[WCE-VOL] step=CoCreateInstance(MMDeviceEnumerator) hr=0x%08X\n",
			(unsigned)(FAILED(hr) ? hr : E_POINTER));
		if (pEnum)
			pEnum->Release();
		CoUninitialize();
		return FAILED(hr) ? hr : E_POINTER;
	}

	// mmsystem/winmm output resolves to the eConsole default device,
	// so that role is mandatory. eMultimedia can resolve to a
	// different endpoint; reset that session too when it does, and
	// skip it when both roles name the same device.
	IMMDevice* pConsole = NULL;
	hr = pEnum->GetDefaultAudioEndpoint(eRender, eConsole, &pConsole);
	if (FAILED(hr) || !pConsole)
	{
		WceWaveTrace(L"[WCE-VOL] step=GetDefaultAudioEndpoint(eConsole) hr=0x%08X\n",
			(unsigned)hr);
		result = FAILED(hr) ? hr : E_POINTER;
	}
	else
	{
		result = WceVolResetDeviceSession(pConsole, L"eConsole");

		LPWSTR consoleId = NULL;
		pConsole->GetId(&consoleId);

		IMMDevice* pMultimedia = NULL;
		HRESULT hrMm = pEnum->GetDefaultAudioEndpoint(eRender, eMultimedia,
			&pMultimedia);
		if (SUCCEEDED(hrMm) && pMultimedia)
		{
			LPWSTR mmId = NULL;
			pMultimedia->GetId(&mmId);
			if (consoleId && mmId && wcscmp(consoleId, mmId) == 0)
			{
				WceWaveTrace(L"[WCE-VOL] role=eMultimedia same device as eConsole; skipped\n");
			}
			else
			{
				// eMultimedia is best-effort only: its outcome
				// stays in the per-role log lines and must not
				// overwrite the overall result, which is
				// decided by the mandatory eConsole role alone.
				(void)WceVolResetDeviceSession(pMultimedia,
					L"eMultimedia");
			}
			if (mmId)
				CoTaskMemFree(mmId);
			pMultimedia->Release();
		}
		else
		{
			WceWaveTrace(L"[WCE-VOL] step=GetDefaultAudioEndpoint(eMultimedia) hr=0x%08X (optional role)\n",
				(unsigned)hrMm);
		}

		if (consoleId)
			CoTaskMemFree(consoleId);
		pConsole->Release();
	}

	pEnum->Release();
	CoUninitialize();
	return result;
}

// Result handoff through static storage: the worker writes its final
// HRESULT here before exiting, so it stays safe even when the caller
// has already stopped waiting after the timeout.
static volatile LONG g_wceVolResult = static_cast<LONG>(E_PENDING);
static CRITICAL_SECTION g_wceVolCs;
static INIT_ONCE g_wceVolCsOnce = INIT_ONCE_STATIC_INIT;

static BOOL CALLBACK WceVolInitCsOnce(PINIT_ONCE initOnce, PVOID parameter,
	PVOID* context)
{
	(void)initOnce;
	(void)parameter;
	(void)context;
	InitializeCriticalSection(&g_wceVolCs);
	return TRUE;
}

static DWORD WINAPI WceVolWorkerThreadProc(LPVOID)
{
	HRESULT hr = WceVolRunOnWorker();
	InterlockedExchange(&g_wceVolResult, static_cast<LONG>(hr));
	return 0;
}

static INIT_ONCE g_wceDpiOnce = INIT_ONCE_STATIC_INIT;

static BOOL CALLBACK WceApplyProcessDpiAwarenessCallback(PINIT_ONCE, PVOID, PVOID*)
{
	const DWORD savedErr = ::GetLastError();

	if (!WceIsHighDpiEnabled())
	{
		WceWaveTrace(L"[WCE-DPI] HighDpi=0 (DPI unaware / OS scaled)\n");
		::SetLastError(savedErr);
		return TRUE;
	}

	// 1. Windows 10 1703+ / Windows 11: user32!SetProcessDpiAwarenessContext
	HMODULE hUser32 = ::GetModuleHandleW(L"user32.dll");
	if (hUser32)
	{
		typedef BOOL(WINAPI* SetProcessDpiAwarenessContextFn)(HANDLE);
		auto pSetCtx = reinterpret_cast<SetProcessDpiAwarenessContextFn>(
			::GetProcAddress(hUser32, "SetProcessDpiAwarenessContext"));
		if (pSetCtx)
		{
			// DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 = -4, PER_MONITOR_AWARE = -3, SYSTEM_AWARE = -2
			if (pSetCtx(reinterpret_cast<HANDLE>(static_cast<INT_PTR>(-4))))
			{
				WceWaveTrace(L"[WCE-DPI] HighDpi=1 applied via SetProcessDpiAwarenessContext(PerMonitorV2)\n");
				::SetLastError(savedErr);
				return TRUE;
			}
			DWORD err = ::GetLastError();
			if (err != ERROR_ACCESS_DENIED)
			{
				if (pSetCtx(reinterpret_cast<HANDLE>(static_cast<INT_PTR>(-3))))
				{
					WceWaveTrace(L"[WCE-DPI] HighDpi=1 applied via SetProcessDpiAwarenessContext(PerMonitor)\n");
					::SetLastError(savedErr);
					return TRUE;
				}
				err = ::GetLastError();
				if (err != ERROR_ACCESS_DENIED &&
					pSetCtx(reinterpret_cast<HANDLE>(static_cast<INT_PTR>(-2))))
				{
					WceWaveTrace(L"[WCE-DPI] HighDpi=1 applied via SetProcessDpiAwarenessContext(System)\n");
					::SetLastError(savedErr);
					return TRUE;
				}
				err = ::GetLastError();
			}
			// Do not mask ERROR_ACCESS_DENIED by falling through to legacy SetProcessDPIAware().
			WceWaveTrace(L"[WCE-DPI] HighDpi=1 SetProcessDpiAwarenessContext failed (gle=%u)\n",
				static_cast<unsigned>(err));
			::SetLastError(savedErr);
			return TRUE;
		}
	}

	// 2. Windows 8.1 / Windows RT 8.1: System32 shcore.dll!SetProcessDpiAwareness
	// Safe here because WceclInitAudioSession runs outside Loader Lock before guest WinMain.
	HMODULE hShcore = ::LoadLibraryExW(L"shcore.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
	if (hShcore)
	{
		typedef HRESULT(WINAPI* SetProcessDpiAwarenessFn)(int);
		auto pSetAwareness = reinterpret_cast<SetProcessDpiAwarenessFn>(
			::GetProcAddress(hShcore, "SetProcessDpiAwareness"));
		if (pSetAwareness)
		{
			// PROCESS_PER_MONITOR_DPI_AWARE = 2, PROCESS_SYSTEM_DPI_AWARE = 1
			HRESULT hrDpi = pSetAwareness(2);
			const WCHAR* modeName = L"PerMonitor";
			if (FAILED(hrDpi) && hrDpi != E_ACCESSDENIED)
			{
				hrDpi = pSetAwareness(1);
				modeName = L"System";
			}
			::FreeLibrary(hShcore);
			if (SUCCEEDED(hrDpi))
			{
				WceWaveTrace(L"[WCE-DPI] HighDpi=1 applied via shcore!SetProcessDpiAwareness(%s)\n", modeName);
			}
			else
			{
				WceWaveTrace(L"[WCE-DPI] HighDpi=1 shcore!SetProcessDpiAwareness failed (hr=0x%08X)\n",
					static_cast<unsigned>(hrDpi));
			}
			::SetLastError(savedErr);
			return TRUE;
		}
		::FreeLibrary(hShcore);
	}

	// 3. Legacy fallback (only when neither SetProcessDpiAwarenessContext nor shcore exists)
	if (hUser32)
	{
		typedef BOOL(WINAPI* SetProcessDPIAwareFn)(void);
		auto pSetAware = reinterpret_cast<SetProcessDPIAwareFn>(
			::GetProcAddress(hUser32, "SetProcessDPIAware"));
		if (pSetAware && pSetAware())
		{
			WceWaveTrace(L"[WCE-DPI] HighDpi=1 applied via user32!SetProcessDPIAware()\n");
			::SetLastError(savedErr);
			return TRUE;
		}
	}

	WceWaveTrace(L"[WCE-DPI] HighDpi=1 requested but no host DPI API succeeded (gle=%u)\n",
		static_cast<unsigned>(::GetLastError()));
	::SetLastError(savedErr);
	return TRUE;
}

// Internal export (see Exports.def). Called once by the entry
// trampoline in the child process, before the guest entry point runs.
// Applies optional runtime High-DPI awareness (before any GUI window
// exists) and resets the audio session volume. Returns S_OK on success
// or the failing audio HRESULT; failures never block or abort startup.
extern "C" DWORD WINAPI WceclInitAudioSession(void)
{
	::InitOnceExecuteOnce(&g_wceDpiOnce, WceApplyProcessDpiAwarenessCallback, NULL, NULL);
	// InitOnceExecuteOnce blocks concurrent callers until the
	// critical section is fully initialized, so no thread can enter
	// a half-initialized section (the previous plain flag check raced).
	InitOnceExecuteOnce(&g_wceVolCsOnce, WceVolInitCsOnce, NULL, NULL);
	EnterCriticalSection(&g_wceVolCs);

	InterlockedExchange(&g_wceVolResult, static_cast<LONG>(E_PENDING));
	HANDLE hThread = CreateThread(NULL, 0, WceVolWorkerThreadProc, NULL, 0, NULL);
	DWORD ret;
	if (!hThread)
	{
		DWORD gle = GetLastError();
		WceWaveTrace(L"[WCE-VOL] step=CreateThread gle=%u\n", (unsigned)gle);
		ret = static_cast<DWORD>(HRESULT_FROM_WIN32(gle));
	}
	else
	{
		DWORD wait = WaitForSingleObject(hThread, 5000);
		if (wait == WAIT_OBJECT_0)
		{
			ret = static_cast<DWORD>(
				static_cast<HRESULT>(InterlockedCompareExchange(
					&g_wceVolResult, 0, 0)));
		}
		else
		{
			// Do not block startup indefinitely. The worker only
			// writes to static storage when it eventually finishes,
			// so abandoning the wait is safe.
			WceWaveTrace(L"[WCE-VOL] worker did not finish within 5000ms (wait=0x%08X); continuing startup\n",
				(unsigned)wait);
			ret = static_cast<DWORD>(HRESULT_FROM_WIN32(WAIT_TIMEOUT));
		}
		CloseHandle(hThread);
	}

	WceWaveTrace(L"[WCE-VOL] reset %s: hr=0x%08X\n",
		SUCCEEDED(static_cast<HRESULT>(ret)) ? L"succeeded" : L"FAILED",
		(unsigned)ret);
	LeaveCriticalSection(&g_wceVolCs);
	return ret;
}

static void EnsureWaveCs()
{
	if (!g_waveCsInit)
	{
		InitializeCriticalSection(&g_waveCs);
		g_waveCsInit = TRUE;
	}
}

static BOOL IsClosedSoftWaveOut(HWAVEOUT hwo)
{
	if (!g_waveCsInit || !hwo)
		return FALSE;
	EnterCriticalSection(&g_waveCs);
	BOOL found = (g_closedSoftWaveHandles.find(hwo) != g_closedSoftWaveHandles.end());
	LeaveCriticalSection(&g_waveCs);
	return found;
}

static WceSoftWaveOut* FindSoftWaveOut(HWAVEOUT hwo)
{
	if (!g_waveCsInit || !hwo)
		return NULL;
	WceSoftWaveOut* cand = reinterpret_cast<WceSoftWaveOut*>(hwo);
	EnterCriticalSection(&g_waveCs);
	WceSoftWaveOut* found = (g_softWaveDevs.find(cand) != g_softWaveDevs.end()) ? cand : NULL;
	LeaveCriticalSection(&g_waveCs);
	return found;
}

static void NotifySoftWaveOut(WceSoftWaveOut* dev, UINT msg, DWORD_PTR param1)
{
	HWAVEOUT hwo = reinterpret_cast<HWAVEOUT>(dev);
	DWORD cbType = dev->fdwOpen & CALLBACK_TYPEMASK;
	if (cbType == CALLBACK_WINDOW && dev->dwCallback)
	{
		PostMessageW(reinterpret_cast<HWND>(dev->dwCallback), msg, reinterpret_cast<WPARAM>(hwo), static_cast<LPARAM>(param1));
	}
	else if (cbType == CALLBACK_THREAD && dev->dwCallback)
	{
		PostThreadMessageW(static_cast<DWORD>(dev->dwCallback), msg, reinterpret_cast<WPARAM>(hwo), static_cast<LPARAM>(param1));
	}
	else if (cbType == CALLBACK_EVENT && dev->dwCallback)
	{
		SetEvent(reinterpret_cast<HANDLE>(dev->dwCallback));
	}
	else if (cbType == CALLBACK_FUNCTION && dev->dwCallback)
	{
		typedef void (CALLBACK *WaveOutProc)(HWAVEOUT, UINT, DWORD_PTR, DWORD_PTR, DWORD_PTR);
		WaveOutProc proc = reinterpret_cast<WaveOutProc>(dev->dwCallback);
		proc(hwo, msg, dev->dwInstance, param1, 0);
	}
}

static void ApplyVolumeToPcm(BYTE* dst, const BYTE* src, DWORD bytes, const WAVEFORMATEX& wfx, DWORD volume)
{
	if (volume == 0xFFFFFFFFu || wfx.wFormatTag != WAVE_FORMAT_PCM)
	{
		memcpy(dst, src, bytes);
		return;
	}

	const DWORD volL = volume & 0xFFFFu;
	const DWORD volR = (wfx.nChannels >= 2) ? ((volume >> 16) & 0xFFFFu) : volL;

	if (wfx.wBitsPerSample == 16 && (wfx.nChannels == 1 || wfx.nChannels == 2))
	{
		const SHORT* in = reinterpret_cast<const SHORT*>(src);
		SHORT* out = reinterpret_cast<SHORT*>(dst);
		const DWORD samples = bytes / 2;
		if (wfx.nChannels == 1)
		{
			for (DWORD i = 0; i < samples; ++i)
				out[i] = static_cast<SHORT>((static_cast<int>(in[i]) * static_cast<int>(volL)) / 65535);
		}
		else
		{
			for (DWORD i = 0; i + 1 < samples; i += 2)
			{
				out[i] = static_cast<SHORT>((static_cast<int>(in[i]) * static_cast<int>(volL)) / 65535);
				out[i + 1] = static_cast<SHORT>((static_cast<int>(in[i + 1]) * static_cast<int>(volR)) / 65535);
			}
		}
		return;
	}

	if (wfx.wBitsPerSample == 8 && (wfx.nChannels == 1 || wfx.nChannels == 2))
	{
		if (wfx.nChannels == 1)
		{
			for (DWORD i = 0; i < bytes; ++i)
			{
				int s = static_cast<int>(src[i]) - 128;
				dst[i] = static_cast<BYTE>(((s * static_cast<int>(volL)) / 65535) + 128);
			}
		}
		else
		{
			for (DWORD i = 0; i + 1 < bytes; i += 2)
			{
				int sL = static_cast<int>(src[i]) - 128;
				int sR = static_cast<int>(src[i + 1]) - 128;
				dst[i] = static_cast<BYTE>(((sL * static_cast<int>(volL)) / 65535) + 128);
				dst[i + 1] = static_cast<BYTE>(((sR * static_cast<int>(volR)) / 65535) + 128);
			}
		}
		return;
	}

	memcpy(dst, src, bytes);
}

static void RunNullWaveOutLoop(WceSoftWaveOut* dev)
{
	for (;;)
	{
		LPWAVEHDR pwh = NULL;
		ULONGLONG waitMsTotal = 0;

		EnterCriticalSection(&dev->cs);
		if (dev->stopping)
		{
			LeaveCriticalSection(&dev->cs);
			break;
		}
		if (!dev->paused && !dev->queue.empty())
		{
			pwh = dev->queue.front();
			DWORD bps = dev->nAvgBytesPerSec ? dev->nAvgBytesPerSec : 88200;
			ULONGLONG ms = (static_cast<ULONGLONG>(pwh->dwBufferLength) * 1000ULL) / bps;
			if (ms < 1) ms = 1;
			// #44: no upper cap; a buffer completes after its real
			// duration, however long that is.
			waitMsTotal = ms;
		}
		LeaveCriticalSection(&dev->cs);

		if (!pwh)
		{
			WaitForSingleObject(dev->hWakeEvent, INFINITE);
			continue;
		}

		// Pace the front buffer over its real duration. Wait in short
		// slices so stop/pause/queue changes are still noticed promptly
		// even for multi-second buffers.
		const ULONGLONG startTick = GetTickCount64();
		BOOL stop = FALSE;
		BOOL restart = FALSE;
		for (;;)
		{
			// Sample the elapsed time once: reading GetTickCount64()
			// separately for the comparison and the subtraction let
			// the deadline pass between the two reads, underflowing
			// the ULONGLONG remain and adding a spurious 100ms wait.
			ULONGLONG elapsed = GetTickCount64() - startTick;
			if (elapsed >= waitMsTotal)
				break;
			ULONGLONG remain = waitMsTotal - elapsed;
			DWORD slice = static_cast<DWORD>(remain < 100 ? remain : 100);
			DWORD wr = WaitForSingleObject(dev->hWakeEvent, slice);
			if (wr != WAIT_OBJECT_0)
				continue;
			EnterCriticalSection(&dev->cs);
			stop = dev->stopping;
			BOOL changed = dev->paused || dev->queue.empty() || dev->queue.front() != pwh;
			LeaveCriticalSection(&dev->cs);
			if (stop)
				break;
			if (changed)
			{
				restart = TRUE;
				break;
			}
			// Woken for an unrelated reason: keep pacing this buffer
			// against the same deadline.
		}
		if (stop)
			break;
		if (restart)
			continue;

		LPWAVEHDR doneHdr = NULL;
		EnterCriticalSection(&dev->cs);
		if (!dev->stopping && !dev->paused && !dev->queue.empty() && dev->queue.front() == pwh)
		{
			doneHdr = dev->queue.front();
			dev->queue.pop_front();
			dev->frontOffset = 0;
			doneHdr->dwFlags = (doneHdr->dwFlags & ~WHDR_INQUEUE) | WHDR_DONE;
			dev->bytesPlayed += doneHdr->dwBufferLength;
		}
		LeaveCriticalSection(&dev->cs);

		if (doneHdr)
		{
			NotifySoftWaveOut(dev, MM_WOM_DONE, reinterpret_cast<DWORD_PTR>(doneHdr));
		}
	}
}

static DWORD WINAPI SoftWaveOutThreadProc(LPVOID lpParam)
{
	WceSoftWaveOut* dev = static_cast<WceSoftWaveOut*>(lpParam);

	HRESULT hrCo = CoInitializeEx(NULL, COINIT_MULTITHREADED);

	IMMDeviceEnumerator* pEnum = NULL;
	IMMDevice* pDevice = NULL;
	IAudioClient* pAudioClient = NULL;
	IAudioRenderClient* pRenderClient = NULL;
	UINT32 bufferFrames = 0;

	HRESULT hrStart = E_FAIL;
	// #54 diagnostics: remember which initialization step failed and
	// its HRESULT. Previously any failure silently degraded the whole
	// stream to the (silent) Null fallback with no trace at all, which
	// made "no sound in any app" impossible to attribute.
	HRESULT hrInit = SUCCEEDED(hrCo) ? E_FAIL : hrCo;
	const WCHAR* initStep = L"CoInitializeEx";

	if (SUCCEEDED(hrCo))
	{
		initStep = L"CoCreateInstance(MMDeviceEnumerator)";
		hrInit = CoCreateInstance(kClsidMMDeviceEnumerator, NULL, CLSCTX_ALL,
			kIidIMMDeviceEnumerator, reinterpret_cast<void**>(&pEnum));
		if (SUCCEEDED(hrInit) && pEnum)
		{
			initStep = L"GetDefaultAudioEndpoint";
			hrInit = pEnum->GetDefaultAudioEndpoint(eRender, eConsole, &pDevice);
			if (SUCCEEDED(hrInit) && pDevice)
			{
				initStep = L"Activate(IAudioClient)";
				hrInit = pDevice->Activate(kIidIAudioClient, CLSCTX_ALL, NULL,
					reinterpret_cast<void**>(&pAudioClient));
				if (SUCCEEDED(hrInit) && pAudioClient)
				{
					WAVEFORMATEX req = dev->wfx;
					req.cbSize = 0;
					initStep = L"IAudioClient::Initialize";
					hrInit = pAudioClient->Initialize(
						AUDCLNT_SHAREMODE_SHARED,
						AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM | AUDCLNT_STREAMFLAGS_SRC_DEFAULT_QUALITY,
						1000000, // 100ms shared buffer
						0,
						&req,
						NULL);
					if (SUCCEEDED(hrInit))
					{
						pAudioClient->GetBufferSize(&bufferFrames);
						initStep = L"GetService(IAudioRenderClient)";
						hrInit = pAudioClient->GetService(kIidIAudioRenderClient,
							reinterpret_cast<void**>(&pRenderClient));
						if (SUCCEEDED(hrInit) && pRenderClient && bufferFrames > 0)
						{
							initStep = L"IAudioClient::Start";
							hrStart = pAudioClient->Start();
							hrInit = hrStart;
						}
					}
				}
			}
		}
	}

	BOOL wasapiActive = (SUCCEEDED(hrStart) && pRenderClient && pAudioClient && bufferFrames > 0);
	if (wasapiActive)
	{
		WceWaveTrace(L"[WCE-WAVE] backend=WASAPI fmt=%uHz %uch %ubit frames=%u\n",
			(unsigned)dev->wfx.nSamplesPerSec, (unsigned)dev->wfx.nChannels,
			(unsigned)dev->wfx.wBitsPerSample, (unsigned)bufferFrames);
	}
	else
	{
		WceWaveTrace(L"[WCE-WAVE] backend=NULL (SILENT) failedStep=%s hr=0x%08X fmt=%uHz %uch %ubit\n",
			initStep, (unsigned)hrInit,
			(unsigned)dev->wfx.nSamplesPerSec, (unsigned)dev->wfx.nChannels,
			(unsigned)dev->wfx.wBitsPerSample);
	}
	BOOL wasapiPaused = FALSE;
	const DWORD blockAlign = dev->wfx.nBlockAlign ? dev->wfx.nBlockAlign
		: (dev->wfx.nChannels * (dev->wfx.wBitsPerSample / 8 ? dev->wfx.wBitsPerSample / 8 : 2));
	std::vector<BYTE> scratch;

	while (wasapiActive)
	{
		BOOL stop = FALSE;
		BOOL paused = FALSE;
		BOOL doReset = FALSE;
		BOOL empty = FALSE;

		EnterCriticalSection(&dev->cs);
		stop = dev->stopping;
		paused = dev->paused;
		doReset = dev->resetPending;
		dev->resetPending = FALSE;
		empty = dev->queue.empty();
		LeaveCriticalSection(&dev->cs);

		if (stop)
			break;

		if (doReset)
		{
			pAudioClient->Stop();
			pAudioClient->Reset();
			if (!paused)
			{
				pAudioClient->Start();
				wasapiPaused = FALSE;
			}
			else
			{
				wasapiPaused = TRUE;
			}
			continue;
		}

		if (paused)
		{
			if (!wasapiPaused)
			{
				pAudioClient->Stop();
				wasapiPaused = TRUE;
			}
			WaitForSingleObject(dev->hWakeEvent, INFINITE);
			continue;
		}
		else if (wasapiPaused)
		{
			pAudioClient->Start();
			wasapiPaused = FALSE;
		}

		if (empty)
		{
			WaitForSingleObject(dev->hWakeEvent, INFINITE);
			continue;
		}

		UINT32 padding = 0;
		HRESULT hr = pAudioClient->GetCurrentPadding(&padding);
		if (FAILED(hr))
		{
			WceWaveTrace(L"[WCE-WAVE] GetCurrentPadding failed hr=0x%08X; falling back to NULL (SILENT)\n", (unsigned)hr);
			wasapiActive = FALSE;
			break;
		}

		UINT32 availFrames = (padding < bufferFrames) ? (bufferFrames - padding) : 0;
		if (availFrames == 0)
		{
			WaitForSingleObject(dev->hWakeEvent, 5);
			continue;
		}

		DWORD copyBytes = 0;
		DWORD copyFrames = 0;
		DWORD curVolume = 0xFFFFFFFFu;
		LPWAVEHDR doneHdr = NULL;

		EnterCriticalSection(&dev->cs);
		if (!dev->stopping && !dev->paused && !dev->resetPending && !dev->queue.empty())
		{
			LPWAVEHDR pwh = dev->queue.front();
			const DWORD totalLen = pwh->dwBufferLength;
			const DWORD remBytes = (dev->frontOffset < totalLen) ? (totalLen - dev->frontOffset) : 0;
			const DWORD remFrames = remBytes / blockAlign;

			if (remFrames == 0)
			{
				doneHdr = pwh;
				dev->queue.pop_front();
				dev->frontOffset = 0;
				doneHdr->dwFlags = (doneHdr->dwFlags & ~WHDR_INQUEUE) | WHDR_DONE;
			}
			else
			{
				copyFrames = (remFrames < availFrames) ? remFrames : availFrames;
				copyBytes = copyFrames * blockAlign;
				curVolume = dev->volume;
				scratch.resize(copyBytes);
				memcpy(scratch.data(), pwh->lpData + dev->frontOffset, copyBytes);
				dev->frontOffset += copyBytes;
				dev->bytesPlayed += copyBytes;
				if (dev->frontOffset + blockAlign > totalLen)
				{
					doneHdr = pwh;
					dev->queue.pop_front();
					dev->frontOffset = 0;
					doneHdr->dwFlags = (doneHdr->dwFlags & ~WHDR_INQUEUE) | WHDR_DONE;
				}
			}
		}
		LeaveCriticalSection(&dev->cs);

		if (copyFrames > 0)
		{
			BYTE* pData = NULL;
			hr = pRenderClient->GetBuffer(copyFrames, &pData);
			if (SUCCEEDED(hr) && pData)
			{
				ApplyVolumeToPcm(pData, scratch.data(), copyBytes, dev->wfx, curVolume);
				hr = pRenderClient->ReleaseBuffer(copyFrames, 0);
			}
			if (FAILED(hr))
			{
				WceWaveTrace(L"[WCE-WAVE] render GetBuffer/ReleaseBuffer failed hr=0x%08X; falling back to NULL (SILENT)\n", (unsigned)hr);
				wasapiActive = FALSE;
			}
		}

		if (doneHdr)
		{
			NotifySoftWaveOut(dev, MM_WOM_DONE, reinterpret_cast<DWORD_PTR>(doneHdr));
		}
	}

	if (pAudioClient)
		pAudioClient->Stop();
	if (pRenderClient)
		pRenderClient->Release();
	if (pAudioClient)
		pAudioClient->Release();
	if (pDevice)
		pDevice->Release();
	if (pEnum)
		pEnum->Release();
	if (SUCCEEDED(hrCo))
		CoUninitialize();

	// If WASAPI was unavailable or invalidated before stopping, continue with
	// timer-paced Null fallback so the app stays responsive.
	EnterCriticalSection(&dev->cs);
	BOOL stopping = dev->stopping;
	LeaveCriticalSection(&dev->cs);
	if (!stopping)
	{
		RunNullWaveOutLoop(dev);
	}

	// #19: if waveOutClose was called from this worker thread itself,
	// it handed ownership of dev to us (see waveOutClose_WCECL).
	EnterCriticalSection(&dev->cs);
	BOOL workerDeletes = dev->workerDeletes;
	LeaveCriticalSection(&dev->cs);
	if (workerDeletes)
	{
		if (dev->hWakeEvent)
			CloseHandle(dev->hWakeEvent);
		if (dev->hThread)
			CloseHandle(dev->hThread);
		DeleteCriticalSection(&dev->cs);
		delete dev;
	}

	return 0;
}

// Functions
BOOL APIENTRY sndPlaySoundW_WCECL(LPCWSTR lpszSoundName, UINT fuSound)
{
	if (lpszSoundName && !(fuSound & SND_MEMORY))
	{
		VfsResult r = WceVfsResolve(lpszSoundName, VfsIntent::Read);
		if (r.win32Error == ERROR_SUCCESS && !r.hostPath.empty())
			return ::sndPlaySoundW(r.hostPath.c_str(), fuSound);
	}
	return ::sndPlaySoundW(lpszSoundName, fuSound);
}

BOOL APIENTRY PlaySoundW_WCECL(LPCWSTR pszSound, HMODULE hmod, DWORD fdwSound)
{
	if (pszSound && !(fdwSound & (SND_MEMORY | SND_RESOURCE | SND_ALIAS_ID)))
	{
		VfsResult r = WceVfsResolve(pszSound, VfsIntent::Read);
		if (r.win32Error == ERROR_SUCCESS && !r.hostPath.empty())
			return ::PlaySoundW(r.hostPath.c_str(), hmod, fdwSound);
	}
	return ::PlaySoundW(pszSound, hmod, fdwSound);
}

MMRESULT WINAPI waveOutGetDevCaps_WCECL(UINT_PTR uDeviceID, LPWAVEOUTCAPSW pwoc, UINT cbwoc)
{
	return ::waveOutGetDevCapsW(uDeviceID, pwoc, cbwoc);
}

MMRESULT WINAPI waveInGetDevCaps_WCECL(UINT_PTR uDeviceID, LPWAVEINCAPSW pwic, UINT cbwic)
{
	return ::waveInGetDevCapsW(uDeviceID, pwic, cbwic);
}

UINT WINAPI waveOutGetNumDevs_WCECL(void)
{
	return ::waveOutGetNumDevs();
}

MMRESULT WINAPI waveOutOpen_WCECL(
	LPHWAVEOUT phwo,
	UINT uDeviceID,
	LPCWAVEFORMATEX pwfx,
	DWORD_PTR dwCallback,
	DWORD_PTR dwInstance,
	DWORD fdwOpen)
{
	if (!pwfx)
		return MMSYSERR_INVALPARAM;

	if (fdwOpen & WAVE_FORMAT_QUERY)
	{
		MMRESULT mr = ::waveOutOpen(NULL, uDeviceID, pwfx, 0, 0, fdwOpen);
		if (mr == MMSYSERR_NOERROR)
			return MMSYSERR_NOERROR;
		return ValidateSoftWaveFormat(pwfx, NULL) ? MMSYSERR_NOERROR : WAVERR_BADFORMAT;
	}

	MMRESULT mr = ::waveOutOpen(phwo, uDeviceID, pwfx, dwCallback, dwInstance, fdwOpen);
	if (mr == MMSYSERR_NOERROR)
	{
		if (phwo && *phwo)
		{
			EnsureWaveCs();
			EnterCriticalSection(&g_waveCs);
			g_desktopWaveWfx[*phwo] = *pwfx;
			LeaveCriticalSection(&g_waveCs);
		}
		return mr;
	}

	if (!phwo)
		return mr;

	// Host waveOut could not open this stream (on SysArm32 the host
	// typically has no usable waveOut device at all): use the soft
	// backend. Trace the route so #54 reports can tell "soft backend
	// in use" apart from a host device problem.
	WceWaveTrace(L"[WCE-WAVE] host waveOutOpen failed mr=%u; trying soft backend fmt=%uHz %uch %ubit tag=0x%04X\n",
		(unsigned)mr, (unsigned)pwfx->nSamplesPerSec, (unsigned)pwfx->nChannels,
		(unsigned)pwfx->wBitsPerSample, (unsigned)pwfx->wFormatTag);

	WAVEFORMATEX softWfx = {};
	if (!ValidateSoftWaveFormat(pwfx, &softWfx))
	{
		WceWaveTrace(L"[WCE-WAVE] soft backend rejected format (WAVERR_BADFORMAT)\n");
		return WAVERR_BADFORMAT;
	}

	EnsureWaveCs();
	WceSoftWaveOut* dev = new WceSoftWaveOut();
	InitializeCriticalSection(&dev->cs);
	dev->hWakeEvent = CreateEventW(NULL, FALSE, FALSE, NULL);
	dev->dwCallback = dwCallback;
	dev->dwInstance = dwInstance;
	dev->fdwOpen = fdwOpen;
	dev->wfx = softWfx;
	dev->nAvgBytesPerSec = dev->wfx.nAvgBytesPerSec ? dev->wfx.nAvgBytesPerSec : 88200;
	dev->volume = 0xFFFFFFFFu;
	dev->bytesPlayed = 0;
	dev->paused = FALSE;
	dev->stopping = FALSE;
	dev->closing = FALSE;
	dev->resetPending = FALSE;
	dev->frontOffset = 0;
	dev->deviceId = (uDeviceID == WAVE_MAPPER) ? 0u : uDeviceID;
	dev->threadId = 0;
	dev->workerDeletes = FALSE;
	dev->hThread = CreateThread(NULL, 0, SoftWaveOutThreadProc, dev, 0, &dev->threadId);

	EnterCriticalSection(&g_waveCs);
	g_closedSoftWaveHandles.erase(reinterpret_cast<HWAVEOUT>(dev));
	g_softWaveDevs.insert(dev);
	LeaveCriticalSection(&g_waveCs);

	*phwo = reinterpret_cast<HWAVEOUT>(dev);
	NotifySoftWaveOut(dev, MM_WOM_OPEN, 0);
	return MMSYSERR_NOERROR;
}

MMRESULT WINAPI waveOutPrepareHeader_WCECL(HWAVEOUT hwo, LPWAVEHDR pwh, UINT cbwh)
{
	if (FindSoftWaveOut(hwo))
	{
		if (!pwh || cbwh < sizeof(WAVEHDR))
			return MMSYSERR_INVALPARAM;
		pwh->dwFlags = (pwh->dwFlags & ~(WHDR_DONE | WHDR_INQUEUE)) | WHDR_PREPARED;
		return MMSYSERR_NOERROR;
	}
	return ::waveOutPrepareHeader(hwo, pwh, cbwh);
}

MMRESULT WINAPI waveOutUnprepareHeader_WCECL(HWAVEOUT hwo, LPWAVEHDR pwh, UINT cbwh)
{
	WceSoftWaveOut* dev = FindSoftWaveOut(hwo);
	if (dev)
	{
		if (!pwh || cbwh < sizeof(WAVEHDR))
			return MMSYSERR_INVALPARAM;
		EnterCriticalSection(&dev->cs);
		if ((pwh->dwFlags & WHDR_INQUEUE) != 0)
		{
			LeaveCriticalSection(&dev->cs);
			return WAVERR_STILLPLAYING;
		}
		pwh->dwFlags &= ~WHDR_PREPARED;
		LeaveCriticalSection(&dev->cs);
		return MMSYSERR_NOERROR;
	}
	if (IsClosedSoftWaveOut(hwo))
	{
		if (!pwh || cbwh < sizeof(WAVEHDR))
			return MMSYSERR_INVALPARAM;
		pwh->dwFlags &= ~WHDR_PREPARED;
		return MMSYSERR_NOERROR;
	}
	return ::waveOutUnprepareHeader(hwo, pwh, cbwh);
}

MMRESULT WINAPI waveOutWrite_WCECL(HWAVEOUT hwo, LPWAVEHDR pwh, UINT cbwh)
{
	WceSoftWaveOut* dev = FindSoftWaveOut(hwo);
	if (dev)
	{
		if (!pwh || cbwh < sizeof(WAVEHDR))
			return MMSYSERR_INVALPARAM;
		EnterCriticalSection(&dev->cs);
		if (dev->closing)
		{
			// waveOutClose has claimed this device; do not queue new
			// buffers into a device that is being torn down.
			LeaveCriticalSection(&dev->cs);
			return MMSYSERR_INVALHANDLE;
		}
		BOOL wasEmpty = dev->queue.empty();
		pwh->dwFlags = (pwh->dwFlags & ~WHDR_DONE) | WHDR_INQUEUE;
		dev->queue.push_back(pwh);
		LeaveCriticalSection(&dev->cs);
		if (wasEmpty)
			SetEvent(dev->hWakeEvent);
		return MMSYSERR_NOERROR;
	}
	return ::waveOutWrite(hwo, pwh, cbwh);
}

MMRESULT WINAPI waveOutReset_WCECL(HWAVEOUT hwo)
{
	WceSoftWaveOut* dev = FindSoftWaveOut(hwo);
	if (dev)
	{
		std::deque<LPWAVEHDR> drained;
		EnterCriticalSection(&dev->cs);
		drained.swap(dev->queue);
		dev->frontOffset = 0;
		dev->bytesPlayed = 0;
		dev->resetPending = TRUE;
		dev->paused = FALSE;
		LeaveCriticalSection(&dev->cs);
		SetEvent(dev->hWakeEvent);
		for (LPWAVEHDR hdr : drained)
		{
			hdr->dwFlags = (hdr->dwFlags & ~WHDR_INQUEUE) | WHDR_DONE;
			NotifySoftWaveOut(dev, MM_WOM_DONE, reinterpret_cast<DWORD_PTR>(hdr));
		}
		return MMSYSERR_NOERROR;
	}
	return ::waveOutReset(hwo);
}

MMRESULT WINAPI waveOutClose_WCECL(HWAVEOUT hwo)
{
	if (!g_waveCsInit || !hwo)
		return ::waveOutClose(hwo);

	// Claim the device atomically: the lookup, the #19 still-playing
	// check, setting stopping/closing and unregistering all happen
	// while holding g_waveCs (lock order g_waveCs -> dev->cs is used
	// consistently; no path takes g_waveCs while holding dev->cs).
	// Previously g_waveCs was dropped between FindSoftWaveOut and the
	// erase, so two concurrent waveOutClose calls could both proceed
	// to teardown (double free), and a concurrent waveOutWrite could
	// queue into a device whose teardown had already been decided.
	WceSoftWaveOut* dev = NULL;
	BOOL fromWorker = FALSE;
	{
		WceSoftWaveOut* cand = reinterpret_cast<WceSoftWaveOut*>(hwo);
		EnterCriticalSection(&g_waveCs);
		if (g_softWaveDevs.find(cand) != g_softWaveDevs.end())
		{
			EnterCriticalSection(&cand->cs);
			if (!cand->closing)
			{
				// #19: a device that still has queued (WHDR_INQUEUE)
				// buffers cannot be closed. Report WAVERR_STILLPLAYING
				// instead of silently discarding the queue and
				// returning success; nothing is claimed in that case.
				BOOL stillPlaying = FALSE;
				for (LPWAVEHDR hdr : cand->queue)
				{
					if (hdr && (hdr->dwFlags & WHDR_INQUEUE))
					{
						stillPlaying = TRUE;
						break;
					}
				}
				if (stillPlaying)
				{
					LeaveCriticalSection(&cand->cs);
					LeaveCriticalSection(&g_waveCs);
					return WAVERR_STILLPLAYING;
				}
				cand->closing = TRUE;
				cand->stopping = TRUE;
				fromWorker = (cand->threadId && GetCurrentThreadId() == cand->threadId);
				dev = cand;
			}
			LeaveCriticalSection(&cand->cs);
			if (dev)
			{
				// Unregister while still holding g_waveCs so no new
				// API call can find this device during teardown, and
				// a second waveOutClose observes the closed handle.
				g_softWaveDevs.erase(dev);
				g_closedSoftWaveHandles.insert(hwo);
			}
		}
		LeaveCriticalSection(&g_waveCs);
	}
	if (dev)
	{
		SetEvent(dev->hWakeEvent);

		if (fromWorker)
		{
			// Called from the worker thread itself (e.g. inside a
			// WOM_DONE function callback): we cannot wait for our own
			// exit. Hand ownership to the worker, which releases dev
			// at the end of SoftWaveOutThreadProc instead of freeing
			// it here while it is still in use. Notifying here is
			// safe: the callback already runs on the worker thread.
			EnterCriticalSection(&dev->cs);
			dev->workerDeletes = TRUE;
			LeaveCriticalSection(&dev->cs);
			NotifySoftWaveOut(dev, MM_WOM_CLOSE, 0);
			return MMSYSERR_NOERROR;
		}

		// Do not release dev or its synchronization objects until the
		// worker thread has actually exited (use-after-free avoidance).
		if (dev->hThread)
		{
			WaitForSingleObject(dev->hThread, INFINITE);
			CloseHandle(dev->hThread);
			dev->hThread = NULL;
		}
		// Deliver MM_WOM_CLOSE only after the worker has exited: an
		// application may release its playback state or buffers from
		// the WOM_CLOSE callback, and a still-running worker would
		// race with that teardown.
		NotifySoftWaveOut(dev, MM_WOM_CLOSE, 0);
		if (dev->hWakeEvent)
			CloseHandle(dev->hWakeEvent);
		DeleteCriticalSection(&dev->cs);
		delete dev;
		return MMSYSERR_NOERROR;
	}
	if (IsClosedSoftWaveOut(hwo))
		return MMSYSERR_INVALHANDLE;
	MMRESULT mr = ::waveOutClose(hwo);
	if (mr == MMSYSERR_NOERROR && g_waveCsInit)
	{
		EnterCriticalSection(&g_waveCs);
		g_desktopWaveWfx.erase(hwo);
		LeaveCriticalSection(&g_waveCs);
	}
	return mr;
}

MMRESULT WINAPI waveOutPause_WCECL(HWAVEOUT hwo)
{
	WceSoftWaveOut* dev = FindSoftWaveOut(hwo);
	if (dev)
	{
		EnterCriticalSection(&dev->cs);
		dev->paused = TRUE;
		LeaveCriticalSection(&dev->cs);
		SetEvent(dev->hWakeEvent);
		return MMSYSERR_NOERROR;
	}
	return ::waveOutPause(hwo);
}

MMRESULT WINAPI waveOutRestart_WCECL(HWAVEOUT hwo)
{
	WceSoftWaveOut* dev = FindSoftWaveOut(hwo);
	if (dev)
	{
		EnterCriticalSection(&dev->cs);
		dev->paused = FALSE;
		LeaveCriticalSection(&dev->cs);
		SetEvent(dev->hWakeEvent);
		return MMSYSERR_NOERROR;
	}
	return ::waveOutRestart(hwo);
}

MMRESULT WINAPI waveOutGetVolume_WCECL(HWAVEOUT hwo, LPDWORD pdwVolume)
{
	WceSoftWaveOut* dev = FindSoftWaveOut(hwo);
	if (dev)
	{
		if (pdwVolume) *pdwVolume = dev->volume;
		return MMSYSERR_NOERROR;
	}
	return ::waveOutGetVolume(hwo, pdwVolume);
}

MMRESULT WINAPI waveOutSetVolume_WCECL(HWAVEOUT hwo, DWORD dwVolume)
{
	WceSoftWaveOut* dev = FindSoftWaveOut(hwo);
	if (dev)
	{
		EnterCriticalSection(&dev->cs);
		dev->volume = dwVolume;
		LeaveCriticalSection(&dev->cs);
		return MMSYSERR_NOERROR;
	}
	return ::waveOutSetVolume(hwo, dwVolume);
}

MMRESULT WINAPI waveOutGetPosition_WCECL(HWAVEOUT hwo, LPMMTIME pmmt, UINT cbmmt)
{
	WceSoftWaveOut* dev = FindSoftWaveOut(hwo);
	if (dev)
	{
		if (!pmmt || cbmmt < sizeof(MMTIME))
			return MMSYSERR_INVALPARAM;
		EnterCriticalSection(&dev->cs);
		ULONGLONG bytes = dev->bytesPlayed;
		WAVEFORMATEX wfx = dev->wfx;
		LeaveCriticalSection(&dev->cs);

		DWORD blockAlign = wfx.nBlockAlign;
		if (blockAlign == 0)
			blockAlign = (static_cast<DWORD>(wfx.nChannels) * static_cast<DWORD>(wfx.wBitsPerSample)) / 8;
		if (blockAlign == 0)
			blockAlign = 1;

		DWORD avgBytesPerSec = wfx.nAvgBytesPerSec;
		if (avgBytesPerSec == 0)
			avgBytesPerSec = wfx.nSamplesPerSec * blockAlign;
		if (avgBytesPerSec == 0)
			avgBytesPerSec = 1;

		switch (pmmt->wType)
		{
		case TIME_SAMPLES:
			pmmt->wType = TIME_SAMPLES;
			pmmt->u.sample = static_cast<DWORD>(bytes / blockAlign);
			break;
		case TIME_MS:
			pmmt->wType = TIME_MS;
			pmmt->u.ms = static_cast<DWORD>((bytes * 1000ULL) / avgBytesPerSec);
			break;
		case TIME_BYTES:
		default:
			pmmt->wType = TIME_BYTES;
			pmmt->u.cb = static_cast<DWORD>(bytes);
			break;
		}
		return MMSYSERR_NOERROR;
	}
	UINT reqType = pmmt ? pmmt->wType : 0;
	MMRESULT mr = ::waveOutGetPosition(hwo, pmmt, cbmmt);
	if (mr == MMSYSERR_NOERROR && pmmt && reqType == TIME_MS && pmmt->wType != TIME_MS && g_waveCsInit)
	{
		WAVEFORMATEX wfx = {};
		bool haveWfx = false;
		EnterCriticalSection(&g_waveCs);
		auto it = g_desktopWaveWfx.find(hwo);
		if (it != g_desktopWaveWfx.end())
		{
			wfx = it->second;
			haveWfx = true;
		}
		LeaveCriticalSection(&g_waveCs);
		if (haveWfx)
		{
			if (pmmt->wType == TIME_BYTES)
			{
				DWORD avg = wfx.nAvgBytesPerSec;
				if (avg == 0)
					avg = wfx.nSamplesPerSec * (wfx.nBlockAlign ? wfx.nBlockAlign : 1);
				if (avg > 0)
				{
					pmmt->wType = TIME_MS;
					pmmt->u.ms = static_cast<DWORD>((static_cast<ULONGLONG>(pmmt->u.cb) * 1000ULL) / avg);
				}
			}
			else if (pmmt->wType == TIME_SAMPLES && wfx.nSamplesPerSec > 0)
			{
				pmmt->wType = TIME_MS;
				pmmt->u.ms = static_cast<DWORD>((static_cast<ULONGLONG>(pmmt->u.sample) * 1000ULL) / wfx.nSamplesPerSec);
			}
		}
	}
	return mr;
}

MMRESULT WINAPI waveOutBreakLoop_WCECL(HWAVEOUT hwo)
{
	if (FindSoftWaveOut(hwo))
		return MMSYSERR_NOERROR;
	return ::waveOutBreakLoop(hwo);
}

MMRESULT WINAPI waveOutGetID_WCECL(HWAVEOUT hwo, LPUINT puDeviceID)
{
	WceSoftWaveOut* dev = FindSoftWaveOut(hwo);
	if (dev)
	{
		if (!puDeviceID)
			return MMSYSERR_INVALPARAM;
		*puDeviceID = dev->deviceId;
		return MMSYSERR_NOERROR;
	}
	return ::waveOutGetID(hwo, puDeviceID);
}

MMRESULT WINAPI waveOutGetPitch_WCECL(HWAVEOUT hwo, LPDWORD pdwPitch)
{
	if (FindSoftWaveOut(hwo))
	{
		if (!pdwPitch)
			return MMSYSERR_INVALPARAM;
		*pdwPitch = 0x00010000u;
		return MMSYSERR_NOTSUPPORTED;
	}
	return ::waveOutGetPitch(hwo, pdwPitch);
}

MMRESULT WINAPI waveOutSetPitch_WCECL(HWAVEOUT hwo, DWORD dwPitch)
{
	if (FindSoftWaveOut(hwo))
		return MMSYSERR_NOTSUPPORTED;
	return ::waveOutSetPitch(hwo, dwPitch);
}

MMRESULT WINAPI waveOutGetPlaybackRate_WCECL(HWAVEOUT hwo, LPDWORD pdwRate)
{
	if (FindSoftWaveOut(hwo))
	{
		if (!pdwRate)
			return MMSYSERR_INVALPARAM;
		*pdwRate = 0x00010000u;
		return MMSYSERR_NOTSUPPORTED;
	}
	return ::waveOutGetPlaybackRate(hwo, pdwRate);
}

MMRESULT WINAPI waveOutSetPlaybackRate_WCECL(HWAVEOUT hwo, DWORD dwRate)
{
	if (FindSoftWaveOut(hwo))
		return MMSYSERR_NOTSUPPORTED;
	return ::waveOutSetPlaybackRate(hwo, dwRate);
}

MMRESULT WINAPI waveOutMessage_WCECL(HWAVEOUT hwo, UINT uMsg, DWORD_PTR dw1, DWORD_PTR dw2)
{
	if (FindSoftWaveOut(hwo))
		return MMSYSERR_NOTSUPPORTED;
	return ::waveOutMessage(hwo, uMsg, dw1, dw2);
}
