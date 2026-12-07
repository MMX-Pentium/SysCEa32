// phase3_acm_wcecl.cpp : WinCE COREDLL ACM (Audio Compression Manager) exports.
//
// The WinCE COREDLL exposes the ACM API and WinCE is Unicode-only, so every
// string-taking entry point maps to the 'W' variant of the host msacm32.dll
// API. msacm32.dll and each entry point are resolved dynamically
// (LoadLibraryW + GetProcAddress) instead of through the import table, so a
// host without the ACM cannot prevent COREDLL from loading.
//
// stdafx.h redefines WINAPI to __cdecl for the COREDLL exports, therefore the
// host function pointers below use an explicit __stdcall calling convention.

#include "stdafx.h"
#include <mmsystem.h>

namespace {

// Load msacm32.dll once per process. A failed load is retried on the next
// call (nothing is cached) so a transient failure cannot latch forever.
HMODULE WceAcmModule()
{
	static PVOID volatile s_hMsacm = NULL;

	PVOID cached = ::InterlockedCompareExchangePointer(&s_hMsacm, NULL, NULL);
	if (cached != NULL)
		return reinterpret_cast<HMODULE>(cached);

	HMODULE hModule = ::LoadLibraryW(L"msacm32.dll");
	if (hModule != NULL)
		::InterlockedExchangePointer(&s_hMsacm, reinterpret_cast<PVOID>(hModule));
	return hModule;
}

// Resolve one entry point and cache it at the call site. Each export owns its
// own cache slot, so procedures that share an identical signature never alias.
PVOID WceAcmProc(PVOID volatile* cache, const char* name)
{
	PVOID proc = ::InterlockedCompareExchangePointer(cache, NULL, NULL);
	if (proc != NULL)
		return proc;

	HMODULE hModule = WceAcmModule();
	if (hModule == NULL)
		return NULL;

	proc = reinterpret_cast<PVOID>(::GetProcAddress(hModule, name));
	if (proc != NULL)
		::InterlockedExchangePointer(cache, proc);
	return proc;
}

} // namespace

extern "C" {

MMRESULT WINAPI acmDriverAdd_WCECL(LPVOID phadid, HINSTANCE hinstModule,
	LPARAM lParam, DWORD dwPriority, DWORD fdwAdd)
{
	typedef MMRESULT (__stdcall *PFN_ACM_DRIVER_ADD)(LPVOID, HINSTANCE, LPARAM,
		DWORD, DWORD);
	static PVOID volatile s_pfn = NULL;
	PFN_ACM_DRIVER_ADD pfn = reinterpret_cast<PFN_ACM_DRIVER_ADD>(
		WceAcmProc(&s_pfn, "acmDriverAddW"));
	if (pfn == NULL)
		return MMSYSERR_NOTSUPPORTED;
	return pfn(phadid, hinstModule, lParam, dwPriority, fdwAdd);
}

MMRESULT WINAPI acmDriverClose_WCECL(HANDLE had, DWORD fdwClose)
{
	typedef MMRESULT (__stdcall *PFN_ACM_DRIVER_CLOSE)(HANDLE, DWORD);
	static PVOID volatile s_pfn = NULL;
	PFN_ACM_DRIVER_CLOSE pfn = reinterpret_cast<PFN_ACM_DRIVER_CLOSE>(
		WceAcmProc(&s_pfn, "acmDriverClose"));
	if (pfn == NULL)
		return MMSYSERR_NOTSUPPORTED;
	return pfn(had, fdwClose);
}

MMRESULT WINAPI acmDriverDetails_WCECL(HANDLE hadid, LPVOID padd,
	DWORD fdwDetails)
{
	typedef MMRESULT (__stdcall *PFN_ACM_DRIVER_DETAILS)(HANDLE, LPVOID, DWORD);
	static PVOID volatile s_pfn = NULL;
	PFN_ACM_DRIVER_DETAILS pfn = reinterpret_cast<PFN_ACM_DRIVER_DETAILS>(
		WceAcmProc(&s_pfn, "acmDriverDetailsW"));
	if (pfn == NULL)
		return MMSYSERR_NOTSUPPORTED;
	return pfn(hadid, padd, fdwDetails);
}

MMRESULT WINAPI acmDriverEnum_WCECL(LPVOID fnCallback, DWORD_PTR dwInstance,
	DWORD fdwEnum)
{
	typedef MMRESULT (__stdcall *PFN_ACM_DRIVER_ENUM)(LPVOID, DWORD_PTR, DWORD);
	static PVOID volatile s_pfn = NULL;
	PFN_ACM_DRIVER_ENUM pfn = reinterpret_cast<PFN_ACM_DRIVER_ENUM>(
		WceAcmProc(&s_pfn, "acmDriverEnum"));
	if (pfn == NULL)
		return MMSYSERR_NOTSUPPORTED;
	return pfn(fnCallback, dwInstance, fdwEnum);
}

MMRESULT WINAPI acmDriverID_WCECL(HANDLE hao, LPVOID phadid,
	DWORD fdwDriverID)
{
	typedef MMRESULT (__stdcall *PFN_ACM_DRIVER_ID)(HANDLE, LPVOID, DWORD);
	static PVOID volatile s_pfn = NULL;
	PFN_ACM_DRIVER_ID pfn = reinterpret_cast<PFN_ACM_DRIVER_ID>(
		WceAcmProc(&s_pfn, "acmDriverID"));
	if (pfn == NULL)
		return MMSYSERR_NOTSUPPORTED;
	return pfn(hao, phadid, fdwDriverID);
}

LRESULT WINAPI acmDriverMessage_WCECL(HANDLE had, UINT uMsg, LPARAM lParam1,
	LPARAM lParam2)
{
	typedef LRESULT (__stdcall *PFN_ACM_DRIVER_MESSAGE)(HANDLE, UINT, LPARAM,
		LPARAM);
	static PVOID volatile s_pfn = NULL;
	PFN_ACM_DRIVER_MESSAGE pfn = reinterpret_cast<PFN_ACM_DRIVER_MESSAGE>(
		WceAcmProc(&s_pfn, "acmDriverMessage"));
	if (pfn == NULL)
		return 0;
	return pfn(had, uMsg, lParam1, lParam2);
}

MMRESULT WINAPI acmDriverOpen_WCECL(LPVOID phad, HANDLE hadid, DWORD fdwOpen)
{
	typedef MMRESULT (__stdcall *PFN_ACM_DRIVER_OPEN)(LPVOID, HANDLE, DWORD);
	static PVOID volatile s_pfn = NULL;
	PFN_ACM_DRIVER_OPEN pfn = reinterpret_cast<PFN_ACM_DRIVER_OPEN>(
		WceAcmProc(&s_pfn, "acmDriverOpen"));
	if (pfn == NULL)
		return MMSYSERR_NOTSUPPORTED;
	return pfn(phad, hadid, fdwOpen);
}

MMRESULT WINAPI acmDriverPriority_WCECL(HANDLE hadid, DWORD dwPriority,
	DWORD fdwPriority)
{
	typedef MMRESULT (__stdcall *PFN_ACM_DRIVER_PRIORITY)(HANDLE, DWORD, DWORD);
	static PVOID volatile s_pfn = NULL;
	PFN_ACM_DRIVER_PRIORITY pfn = reinterpret_cast<PFN_ACM_DRIVER_PRIORITY>(
		WceAcmProc(&s_pfn, "acmDriverPriority"));
	if (pfn == NULL)
		return MMSYSERR_NOTSUPPORTED;
	return pfn(hadid, dwPriority, fdwPriority);
}

MMRESULT WINAPI acmDriverRemove_WCECL(HANDLE hadid, DWORD fdwRemove)
{
	typedef MMRESULT (__stdcall *PFN_ACM_DRIVER_REMOVE)(HANDLE, DWORD);
	static PVOID volatile s_pfn = NULL;
	PFN_ACM_DRIVER_REMOVE pfn = reinterpret_cast<PFN_ACM_DRIVER_REMOVE>(
		WceAcmProc(&s_pfn, "acmDriverRemove"));
	if (pfn == NULL)
		return MMSYSERR_NOTSUPPORTED;
	return pfn(hadid, fdwRemove);
}

MMRESULT WINAPI acmFilterChoose_WCECL(LPVOID pafltrc)
{
	typedef MMRESULT (__stdcall *PFN_ACM_FILTER_CHOOSE)(LPVOID);
	static PVOID volatile s_pfn = NULL;
	PFN_ACM_FILTER_CHOOSE pfn = reinterpret_cast<PFN_ACM_FILTER_CHOOSE>(
		WceAcmProc(&s_pfn, "acmFilterChooseW"));
	if (pfn == NULL)
		return MMSYSERR_NOTSUPPORTED;
	return pfn(pafltrc);
}

MMRESULT WINAPI acmFilterDetails_WCECL(HANDLE had, LPVOID pafd,
	DWORD fdwDetails)
{
	typedef MMRESULT (__stdcall *PFN_ACM_FILTER_DETAILS)(HANDLE, LPVOID, DWORD);
	static PVOID volatile s_pfn = NULL;
	PFN_ACM_FILTER_DETAILS pfn = reinterpret_cast<PFN_ACM_FILTER_DETAILS>(
		WceAcmProc(&s_pfn, "acmFilterDetailsW"));
	if (pfn == NULL)
		return MMSYSERR_NOTSUPPORTED;
	return pfn(had, pafd, fdwDetails);
}

MMRESULT WINAPI acmFilterEnum_WCECL(HANDLE had, LPVOID pafd,
	LPVOID fnCallback, DWORD_PTR dwInstance, DWORD fdwEnum)
{
	typedef MMRESULT (__stdcall *PFN_ACM_FILTER_ENUM)(HANDLE, LPVOID, LPVOID,
		DWORD_PTR, DWORD);
	static PVOID volatile s_pfn = NULL;
	PFN_ACM_FILTER_ENUM pfn = reinterpret_cast<PFN_ACM_FILTER_ENUM>(
		WceAcmProc(&s_pfn, "acmFilterEnumW"));
	if (pfn == NULL)
		return MMSYSERR_NOTSUPPORTED;
	return pfn(had, pafd, fnCallback, dwInstance, fdwEnum);
}

MMRESULT WINAPI acmFilterTagDetails_WCECL(HANDLE had, LPVOID paftd,
	DWORD fdwDetails)
{
	typedef MMRESULT (__stdcall *PFN_ACM_FILTER_TAG_DETAILS)(HANDLE, LPVOID,
		DWORD);
	static PVOID volatile s_pfn = NULL;
	PFN_ACM_FILTER_TAG_DETAILS pfn =
		reinterpret_cast<PFN_ACM_FILTER_TAG_DETAILS>(
			WceAcmProc(&s_pfn, "acmFilterTagDetailsW"));
	if (pfn == NULL)
		return MMSYSERR_NOTSUPPORTED;
	return pfn(had, paftd, fdwDetails);
}

MMRESULT WINAPI acmFilterTagEnum_WCECL(HANDLE had, LPVOID paftd,
	LPVOID fnCallback, DWORD_PTR dwInstance, DWORD fdwEnum)
{
	typedef MMRESULT (__stdcall *PFN_ACM_FILTER_TAG_ENUM)(HANDLE, LPVOID,
		LPVOID, DWORD_PTR, DWORD);
	static PVOID volatile s_pfn = NULL;
	PFN_ACM_FILTER_TAG_ENUM pfn = reinterpret_cast<PFN_ACM_FILTER_TAG_ENUM>(
		WceAcmProc(&s_pfn, "acmFilterTagEnumW"));
	if (pfn == NULL)
		return MMSYSERR_NOTSUPPORTED;
	return pfn(had, paftd, fnCallback, dwInstance, fdwEnum);
}

MMRESULT WINAPI acmFormatChoose_WCECL(LPVOID pafmtc)
{
	typedef MMRESULT (__stdcall *PFN_ACM_FORMAT_CHOOSE)(LPVOID);
	static PVOID volatile s_pfn = NULL;
	PFN_ACM_FORMAT_CHOOSE pfn = reinterpret_cast<PFN_ACM_FORMAT_CHOOSE>(
		WceAcmProc(&s_pfn, "acmFormatChooseW"));
	if (pfn == NULL)
		return MMSYSERR_NOTSUPPORTED;
	return pfn(pafmtc);
}

MMRESULT WINAPI acmFormatDetails_WCECL(HANDLE had, LPVOID pafd,
	DWORD fdwDetails)
{
	typedef MMRESULT (__stdcall *PFN_ACM_FORMAT_DETAILS)(HANDLE, LPVOID, DWORD);
	static PVOID volatile s_pfn = NULL;
	PFN_ACM_FORMAT_DETAILS pfn = reinterpret_cast<PFN_ACM_FORMAT_DETAILS>(
		WceAcmProc(&s_pfn, "acmFormatDetailsW"));
	if (pfn == NULL)
		return MMSYSERR_NOTSUPPORTED;
	return pfn(had, pafd, fdwDetails);
}

MMRESULT WINAPI acmFormatEnum_WCECL(HANDLE had, LPVOID pafd,
	LPVOID fnCallback, DWORD_PTR dwInstance, DWORD fdwEnum)
{
	typedef MMRESULT (__stdcall *PFN_ACM_FORMAT_ENUM)(HANDLE, LPVOID, LPVOID,
		DWORD_PTR, DWORD);
	static PVOID volatile s_pfn = NULL;
	PFN_ACM_FORMAT_ENUM pfn = reinterpret_cast<PFN_ACM_FORMAT_ENUM>(
		WceAcmProc(&s_pfn, "acmFormatEnumW"));
	if (pfn == NULL)
		return MMSYSERR_NOTSUPPORTED;
	return pfn(had, pafd, fnCallback, dwInstance, fdwEnum);
}

MMRESULT WINAPI acmFormatSuggest_WCECL(HANDLE had, LPVOID pwfxSrc,
	LPVOID pwfxDst, DWORD cbwfxDst, DWORD fdwSuggest)
{
	typedef MMRESULT (__stdcall *PFN_ACM_FORMAT_SUGGEST)(HANDLE, LPVOID, LPVOID,
		DWORD, DWORD);
	static PVOID volatile s_pfn = NULL;
	PFN_ACM_FORMAT_SUGGEST pfn = reinterpret_cast<PFN_ACM_FORMAT_SUGGEST>(
		WceAcmProc(&s_pfn, "acmFormatSuggest"));
	if (pfn == NULL)
		return MMSYSERR_NOTSUPPORTED;
	return pfn(had, pwfxSrc, pwfxDst, cbwfxDst, fdwSuggest);
}

MMRESULT WINAPI acmFormatTagDetails_WCECL(HANDLE had, LPVOID paftd,
	DWORD fdwDetails)
{
	typedef MMRESULT (__stdcall *PFN_ACM_FORMAT_TAG_DETAILS)(HANDLE, LPVOID,
		DWORD);
	static PVOID volatile s_pfn = NULL;
	PFN_ACM_FORMAT_TAG_DETAILS pfn =
		reinterpret_cast<PFN_ACM_FORMAT_TAG_DETAILS>(
			WceAcmProc(&s_pfn, "acmFormatTagDetailsW"));
	if (pfn == NULL)
		return MMSYSERR_NOTSUPPORTED;
	return pfn(had, paftd, fdwDetails);
}

MMRESULT WINAPI acmFormatTagEnum_WCECL(HANDLE had, LPVOID paftd,
	LPVOID fnCallback, DWORD_PTR dwInstance, DWORD fdwEnum)
{
	typedef MMRESULT (__stdcall *PFN_ACM_FORMAT_TAG_ENUM)(HANDLE, LPVOID,
		LPVOID, DWORD_PTR, DWORD);
	static PVOID volatile s_pfn = NULL;
	PFN_ACM_FORMAT_TAG_ENUM pfn = reinterpret_cast<PFN_ACM_FORMAT_TAG_ENUM>(
		WceAcmProc(&s_pfn, "acmFormatTagEnumW"));
	if (pfn == NULL)
		return MMSYSERR_NOTSUPPORTED;
	return pfn(had, paftd, fnCallback, dwInstance, fdwEnum);
}

MMRESULT WINAPI acmStreamClose_WCECL(HANDLE has, DWORD fdwClose)
{
	typedef MMRESULT (__stdcall *PFN_ACM_STREAM_CLOSE)(HANDLE, DWORD);
	static PVOID volatile s_pfn = NULL;
	PFN_ACM_STREAM_CLOSE pfn = reinterpret_cast<PFN_ACM_STREAM_CLOSE>(
		WceAcmProc(&s_pfn, "acmStreamClose"));
	if (pfn == NULL)
		return MMSYSERR_NOTSUPPORTED;
	return pfn(has, fdwClose);
}

MMRESULT WINAPI acmStreamConvert_WCECL(HANDLE has, LPVOID pash,
	DWORD fdwConvert)
{
	typedef MMRESULT (__stdcall *PFN_ACM_STREAM_CONVERT)(HANDLE, LPVOID, DWORD);
	static PVOID volatile s_pfn = NULL;
	PFN_ACM_STREAM_CONVERT pfn = reinterpret_cast<PFN_ACM_STREAM_CONVERT>(
		WceAcmProc(&s_pfn, "acmStreamConvert"));
	if (pfn == NULL)
		return MMSYSERR_NOTSUPPORTED;
	return pfn(has, pash, fdwConvert);
}

MMRESULT WINAPI acmStreamMessage_WCECL(HANDLE has, UINT uMsg, LPARAM lParam1,
	LPARAM lParam2)
{
	typedef MMRESULT (__stdcall *PFN_ACM_STREAM_MESSAGE)(HANDLE, UINT, LPARAM,
		LPARAM);
	static PVOID volatile s_pfn = NULL;
	PFN_ACM_STREAM_MESSAGE pfn = reinterpret_cast<PFN_ACM_STREAM_MESSAGE>(
		WceAcmProc(&s_pfn, "acmStreamMessage"));
	if (pfn == NULL)
		return MMSYSERR_NOTSUPPORTED;
	return pfn(has, uMsg, lParam1, lParam2);
}

MMRESULT WINAPI acmStreamOpen_WCECL(LPVOID phas, HANDLE had,
	LPVOID pwfxSrc, LPVOID pwfxDst, LPVOID pwfltr, DWORD_PTR dwCallback,
	DWORD_PTR dwInstance, DWORD fdwOpen)
{
	typedef MMRESULT (__stdcall *PFN_ACM_STREAM_OPEN)(LPVOID, HANDLE, LPVOID,
		LPVOID, LPVOID, DWORD_PTR, DWORD_PTR, DWORD);
	static PVOID volatile s_pfn = NULL;
	PFN_ACM_STREAM_OPEN pfn = reinterpret_cast<PFN_ACM_STREAM_OPEN>(
		WceAcmProc(&s_pfn, "acmStreamOpen"));
	if (pfn == NULL)
		return MMSYSERR_NOTSUPPORTED;
	return pfn(phas, had, pwfxSrc, pwfxDst, pwfltr, dwCallback, dwInstance,
		fdwOpen);
}

MMRESULT WINAPI acmStreamPrepareHeader_WCECL(HANDLE has, LPVOID pash,
	DWORD fdwPrepare)
{
	typedef MMRESULT (__stdcall *PFN_ACM_STREAM_PREPARE_HEADER)(HANDLE, LPVOID,
		DWORD);
	static PVOID volatile s_pfn = NULL;
	PFN_ACM_STREAM_PREPARE_HEADER pfn =
		reinterpret_cast<PFN_ACM_STREAM_PREPARE_HEADER>(
			WceAcmProc(&s_pfn, "acmStreamPrepareHeader"));
	if (pfn == NULL)
		return MMSYSERR_NOTSUPPORTED;
	return pfn(has, pash, fdwPrepare);
}

MMRESULT WINAPI acmStreamReset_WCECL(HANDLE has, DWORD fdwReset)
{
	typedef MMRESULT (__stdcall *PFN_ACM_STREAM_RESET)(HANDLE, DWORD);
	static PVOID volatile s_pfn = NULL;
	PFN_ACM_STREAM_RESET pfn = reinterpret_cast<PFN_ACM_STREAM_RESET>(
		WceAcmProc(&s_pfn, "acmStreamReset"));
	if (pfn == NULL)
		return MMSYSERR_NOTSUPPORTED;
	return pfn(has, fdwReset);
}

MMRESULT WINAPI acmStreamSize_WCECL(HANDLE has, DWORD cbInput,
	LPDWORD pdwOutputBytes, DWORD fdwSize)
{
	typedef MMRESULT (__stdcall *PFN_ACM_STREAM_SIZE)(HANDLE, DWORD, LPDWORD,
		DWORD);
	static PVOID volatile s_pfn = NULL;
	PFN_ACM_STREAM_SIZE pfn = reinterpret_cast<PFN_ACM_STREAM_SIZE>(
		WceAcmProc(&s_pfn, "acmStreamSize"));
	if (pfn == NULL)
		return MMSYSERR_NOTSUPPORTED;
	return pfn(has, cbInput, pdwOutputBytes, fdwSize);
}

MMRESULT WINAPI acmStreamUnprepareHeader_WCECL(HANDLE has, LPVOID pash,
	DWORD fdwUnprepare)
{
	typedef MMRESULT (__stdcall *PFN_ACM_STREAM_UNPREPARE_HEADER)(HANDLE,
		LPVOID, DWORD);
	static PVOID volatile s_pfn = NULL;
	PFN_ACM_STREAM_UNPREPARE_HEADER pfn =
		reinterpret_cast<PFN_ACM_STREAM_UNPREPARE_HEADER>(
			WceAcmProc(&s_pfn, "acmStreamUnprepareHeader"));
	if (pfn == NULL)
		return MMSYSERR_NOTSUPPORTED;
	return pfn(has, pash, fdwUnprepare);
}

DWORD WINAPI acmGetVersion_WCECL(void)
{
	typedef DWORD (__stdcall *PFN_ACM_GET_VERSION)(void);
	static PVOID volatile s_pfn = NULL;
	PFN_ACM_GET_VERSION pfn = reinterpret_cast<PFN_ACM_GET_VERSION>(
		WceAcmProc(&s_pfn, "acmGetVersion"));
	if (pfn == NULL)
		return 0;
	return pfn();
}

MMRESULT WINAPI acmMetrics_WCECL(HANDLE hao, UINT uMetric, LPVOID pMetric)
{
	typedef MMRESULT (__stdcall *PFN_ACM_METRICS)(HANDLE, UINT, LPVOID);
	static PVOID volatile s_pfn = NULL;
	PFN_ACM_METRICS pfn = reinterpret_cast<PFN_ACM_METRICS>(
		WceAcmProc(&s_pfn, "acmMetrics"));
	if (pfn == NULL)
		return MMSYSERR_NOTSUPPORTED;
	return pfn(hao, uMetric, pMetric);
}

} // extern "C"
