#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <mmsystem.h>
#include <mmdeviceapi.h>
#include <audioclient.h>
#include <audiopolicy.h>
#include <stdarg.h>
#include <stdio.h>

// Theming:
#pragma comment(linker,"/manifestdependency:\"type='win32' name='Microsoft.Windows.Common-Controls' version='6.0.0.0' processorArchitecture='*' publicKeyToken='6595b64144ccf1df' language='*'\"")

// ---------------------------------------------------------------------------
// WceStubInitAudioSession (issue #54)
//
// A WinCE app that changes its own WASAPI session volumes (e.g. VolumeX
// setting every channel to 0% and muting the session) leaves those settings
// attached to this stub process's default audio session, and they silently
// carry over to the next launch. The launcher therefore calls this export
// from the WinCE entry trampoline before the guest entry point runs, so
// every launch starts from a known-good session state:
//   - every channel volume -> 100%
//   - master volume        -> 100%
//   - mute                 -> off
// Only this process's own default session (GUID_NULL) on the default render
// endpoint is touched; physical endpoint volumes and other applications'
// sessions are never modified. The reset runs once at launch; nothing here
// prevents the guest from changing the volumes again afterwards.
//
// The work itself runs on a short-lived MTA worker thread: COM must not be
// initialised on the trampoline thread, and the caller waits with a finite
// timeout so a stuck audio stack can never block the launch indefinitely.
// All progress is logged with the [WCE-VOL] prefix via OutputDebugStringW.
// ---------------------------------------------------------------------------

#define WCE_VOL_MAX_CHANNELS 64
#define WCE_VOL_WORKER_TIMEOUT_MS 5000

// Event-context GUID attached to our volume changes, so the audio engine
// does not echo them back as external change notifications to listeners.
static const GUID WceVolEventContext =
    { 0x7c5d3b21, 0x9a4e, 0x4f08, { 0xa1, 0x6d, 0x2e, 0x90, 0xc4, 0x55, 0x18, 0xbd } };

// The Windows SDK exposes the per-channel session volume through
// IAudioSessionManager::GetChannelAudioVolume, the third method of
// IAudioSessionManager (vtable slot right after GetSimpleAudioVolume).
// mingw-w64's audiopolicy.h omits that method, so declare a
// layout-compatible extension locally; the object returned by
// IMMDevice::Activate(IID_IAudioSessionManager) implements the full
// interface regardless of which header described it.
struct WceIAudioSessionManager : public IAudioSessionManager
{
    virtual HRESULT STDMETHODCALLTYPE GetChannelAudioVolume(
        LPCGUID AudioSessionGuid, DWORD StreamFlags, IChannelAudioVolume** AudioVolume) = 0;
};

static void WceVolLog(const WCHAR* fmt, ...)
{
    WCHAR buf[1024];
    va_list ap;
    va_start(ap, fmt);
    _vsnwprintf_s(buf, _countof(buf), _TRUNCATE, fmt, ap);
    va_end(ap);
    OutputDebugStringW(buf);
}

static void WceVolLogLevels(const WCHAR* tag, ISimpleAudioVolume* simple,
    IChannelAudioVolume* chan, UINT32 channelCount)
{
    float master = 0.0f;
    BOOL mute = FALSE;
    if (simple)
    {
        simple->GetMasterVolume(&master);
        simple->GetMute(&mute);
    }
    WceVolLog(L"[WCE-VOL] %s: master=%.3f mute=%d channels=%u\n",
        tag, (double)master, mute ? 1 : 0, (unsigned)channelCount);
    if (chan && channelCount > 0 && channelCount <= WCE_VOL_MAX_CHANNELS)
    {
        float levels[WCE_VOL_MAX_CHANNELS];
        HRESULT hr = chan->GetAllVolumes(channelCount, levels);
        if (SUCCEEDED(hr))
        {
            WCHAR list[512];
            size_t used = 0;
            list[0] = L'\0';
            for (UINT32 i = 0; i < channelCount; ++i)
            {
                int n = swprintf_s(list + used, _countof(list) - used,
                    L"%sch%u=%.3f", i ? L" " : L"", (unsigned)i, (double)levels[i]);
                if (n < 0)
                    break;
                used += (size_t)n;
            }
            WceVolLog(L"[WCE-VOL] %s: %s\n", tag, list);
        }
    }
}

// Fetch the default-session volume interfaces and their channel count.
// Returns the channel count (0 when the session has no channels yet).
static UINT32 WceVolAcquireVolumes(WceIAudioSessionManager* mgr,
    ISimpleAudioVolume** outSimple, IChannelAudioVolume** outChan)
{
    *outSimple = NULL;
    *outChan = NULL;

    // NULL session GUID selects this process's default session (GUID_NULL).
    HRESULT hr = mgr->GetSimpleAudioVolume(NULL, FALSE, outSimple);
    if (FAILED(hr))
    {
        WceVolLog(L"[WCE-VOL] GetSimpleAudioVolume(default session) failed: hr=0x%08X\n", (unsigned)hr);
        return 0;
    }
    hr = mgr->GetChannelAudioVolume(NULL, FALSE, outChan);
    if (FAILED(hr))
    {
        WceVolLog(L"[WCE-VOL] GetChannelAudioVolume(default session) failed: hr=0x%08X\n", (unsigned)hr);
        (*outSimple)->Release();
        *outSimple = NULL;
        return 0;
    }
    UINT32 count = 0;
    hr = (*outChan)->GetChannelCount(&count);
    if (FAILED(hr))
    {
        WceVolLog(L"[WCE-VOL] GetChannelCount failed: hr=0x%08X\n", (unsigned)hr);
        return 0;
    }
    return count;
}

// Create this process's default session (GUID_NULL) on the device by
// initialising a shared-mode AudioClient. The stream is never started; the
// client only has to exist so the session (and its channel volumes) does.
// The caller keeps the client alive until the volume reset is done.
static IAudioClient* WceVolPrepareSession(IMMDevice* device)
{
    IAudioClient* client = NULL;
    HRESULT hr = device->Activate(__uuidof(IAudioClient), CLSCTX_ALL, NULL, (void**)&client);
    if (FAILED(hr))
    {
        WceVolLog(L"[WCE-VOL] Activate(IAudioClient) failed: hr=0x%08X\n", (unsigned)hr);
        return NULL;
    }
    WAVEFORMATEX wfx = {};
    wfx.wFormatTag = WAVE_FORMAT_PCM;
    wfx.nChannels = 2;
    wfx.nSamplesPerSec = 44100;
    wfx.wBitsPerSample = 16;
    wfx.nBlockAlign = (WORD)(wfx.nChannels * (wfx.wBitsPerSample / 8));
    wfx.nAvgBytesPerSec = wfx.nSamplesPerSec * wfx.nBlockAlign;
    // NULL session GUID -> default session (GUID_NULL).
    hr = client->Initialize(AUDCLNT_SHAREMODE_SHARED, 0, 10000000, 0, &wfx, NULL);
    WceVolLog(L"[WCE-VOL] AudioClient::Initialize (session preparation): hr=0x%08X\n", (unsigned)hr);
    if (FAILED(hr))
    {
        client->Release();
        return NULL;
    }
    return client;
}

static HRESULT WceVolResetSessionVolumes()
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    if (FAILED(hr))
    {
        WceVolLog(L"[WCE-VOL] CoInitializeEx(MTA) failed: hr=0x%08X\n", (unsigned)hr);
        return hr;
    }

    HRESULT result = E_FAIL;
    UINT32 channelCount = 0;
    IMMDeviceEnumerator* enumerator = NULL;
    IMMDevice* device = NULL;
    WceIAudioSessionManager* mgr = NULL;
    ISimpleAudioVolume* simple = NULL;
    IChannelAudioVolume* chan = NULL;
    IAudioClient* client = NULL;

    hr = CoCreateInstance(__uuidof(MMDeviceEnumerator), NULL, CLSCTX_ALL,
        __uuidof(IMMDeviceEnumerator), (void**)&enumerator);
    if (FAILED(hr))
    {
        WceVolLog(L"[WCE-VOL] CoCreateInstance(MMDeviceEnumerator) failed: hr=0x%08X\n", (unsigned)hr);
        result = hr;
        goto done;
    }

    hr = enumerator->GetDefaultAudioEndpoint(eRender, eMultimedia, &device);
    if (FAILED(hr))
    {
        WceVolLog(L"[WCE-VOL] GetDefaultAudioEndpoint(eRender, eMultimedia) failed: hr=0x%08X\n", (unsigned)hr);
        result = hr;
        goto done;
    }

    hr = device->Activate(__uuidof(IAudioSessionManager), CLSCTX_ALL, NULL, (void**)&mgr);
    if (FAILED(hr))
    {
        WceVolLog(L"[WCE-VOL] Activate(IAudioSessionManager) failed: hr=0x%08X\n", (unsigned)hr);
        result = hr;
        goto done;
    }

    channelCount = WceVolAcquireVolumes(mgr, &simple, &chan);
    if (channelCount == 0)
    {
        // No channels yet usually means this process has no session on the
        // endpoint. Prepare one and retry once; a still-empty session is a
        // failure, never a silent success.
        WceVolLog(L"[WCE-VOL] channel count is 0; preparing the default session and retrying\n");
        if (simple) { simple->Release(); simple = NULL; }
        if (chan) { chan->Release(); chan = NULL; }
        client = WceVolPrepareSession(device);
        if (client)
            channelCount = WceVolAcquireVolumes(mgr, &simple, &chan);
        if (channelCount == 0)
        {
            WceVolLog(L"[WCE-VOL] channel count is still 0 after session preparation; giving up\n");
            result = E_FAIL;
            goto done;
        }
    }
    if (channelCount > WCE_VOL_MAX_CHANNELS)
    {
        WceVolLog(L"[WCE-VOL] channel count %u exceeds the supported maximum %u; giving up\n",
            (unsigned)channelCount, (unsigned)WCE_VOL_MAX_CHANNELS);
        result = E_FAIL;
        goto done;
    }

    WceVolLogLevels(L"before", simple, chan, channelCount);

    result = S_OK;
    {
        float ones[WCE_VOL_MAX_CHANNELS];
        for (UINT32 i = 0; i < channelCount; ++i)
            ones[i] = 1.0f;
        hr = chan->SetAllVolumes(channelCount, ones, &WceVolEventContext);
        WceVolLog(L"[WCE-VOL] SetAllVolumes(%u channels, 1.0): hr=0x%08X\n", (unsigned)channelCount, (unsigned)hr);
        if (FAILED(hr) && SUCCEEDED(result))
            result = hr;
    }
    hr = simple->SetMasterVolume(1.0f, &WceVolEventContext);
    WceVolLog(L"[WCE-VOL] SetMasterVolume(1.0): hr=0x%08X\n", (unsigned)hr);
    if (FAILED(hr) && SUCCEEDED(result))
        result = hr;
    hr = simple->SetMute(FALSE, &WceVolEventContext);
    WceVolLog(L"[WCE-VOL] SetMute(FALSE): hr=0x%08X\n", (unsigned)hr);
    if (FAILED(hr) && SUCCEEDED(result))
        result = hr;

    WceVolLogLevels(L"after", simple, chan, channelCount);
    WceVolLog(L"[WCE-VOL] reset %s: hr=0x%08X\n", SUCCEEDED(result) ? L"succeeded" : L"FAILED", (unsigned)result);

done:
    if (client) client->Release();
    if (chan) chan->Release();
    if (simple) simple->Release();
    if (mgr) mgr->Release();
    if (device) device->Release();
    if (enumerator) enumerator->Release();
    CoUninitialize();
    return result;
}

struct WceVolWork
{
    HRESULT hr;
};

// Single-shot by design: the trampoline calls the export once per process.
// Static storage also keeps the result slot valid even if the worker thread
// outlives the caller's timeout.
static WceVolWork g_wceVolWork;

static DWORD WINAPI WceVolWorkerThread(LPVOID param)
{
    (void)param;
    g_wceVolWork.hr = WceVolResetSessionVolumes();
    return 0;
}

extern "C" __declspec(dllexport) DWORD WceStubInitAudioSession(void)
{
    WceVolLog(L"[WCE-VOL] WceStubInitAudioSession: resetting this process's audio session volumes\n");
    g_wceVolWork.hr = E_FAIL;
    HANDLE hThread = CreateThread(NULL, 0, WceVolWorkerThread, NULL, 0, NULL);
    if (!hThread)
    {
        DWORD err = GetLastError();
        WceVolLog(L"[WCE-VOL] CreateThread failed: %u; continuing launch without the reset\n", (unsigned)err);
        return err;
    }
    DWORD wait = WaitForSingleObject(hThread, WCE_VOL_WORKER_TIMEOUT_MS);
    CloseHandle(hThread);
    if (wait != WAIT_OBJECT_0)
    {
        // The worker may still be running; it only writes to static storage
        // and its own COM objects, so abandoning it here is safe.
        WceVolLog(L"[WCE-VOL] worker did not finish within %u ms (wait=0x%08X); continuing launch\n",
            (unsigned)WCE_VOL_WORKER_TIMEOUT_MS, (unsigned)wait);
        return (DWORD)HRESULT_FROM_WIN32(WAIT_TIMEOUT);
    }
    WceVolLog(L"[WCE-VOL] WceStubInitAudioSession done: hr=0x%08X\n", (unsigned)g_wceVolWork.hr);
    return (DWORD)g_wceVolWork.hr;
}

int APIENTRY wWinMain(_In_ HINSTANCE hInstance,
	_In_opt_ HINSTANCE hPrevInstance,
	_In_ LPWSTR    lpCmdLine,
	_In_ int       nCmdShow)
{
	(void)hInstance;
	(void)hPrevInstance;
	(void)nCmdShow;

	// Only displayed when the stub is started directly, not through pelauncher.
	MessageBox(NULL, lpCmdLine, L"PELauncher Stub", 0);
	return 0;
}
