// Image loading helpers (GDI + WIC) for the aygshell.dll shim.

#include "aygshell_internal.h"

static const GUID kClsidWicImagingFactory =
    { 0xcacaf262, 0x9370, 0x4615, { 0xa1, 0x3b, 0x9f, 0x55, 0x39, 0xda, 0x4c, 0x0a } };
static const GUID kIidWicImagingFactory =
    { 0xec5ec8a9, 0xc395, 0x4314, { 0x9c, 0x77, 0x54, 0xd7, 0xa9, 0x35, 0xff, 0x70 } };
static const GUID kWicPixelFormat32bppBGRA =
    { 0x6fddc324, 0x4e03, 0x4bfe, { 0xb1, 0x85, 0x3d, 0x77, 0x76, 0x8d, 0xc9, 0x0f } };

typedef HRESULT (WINAPI *PFN_CoInitializeEx)(LPVOID, DWORD);
typedef void    (WINAPI *PFN_CoUninitialize)(void);
typedef HRESULT (WINAPI *PFN_CoCreateInstance)(REFCLSID, LPUNKNOWN, DWORD, REFIID, LPVOID*);
typedef HRESULT (WINAPI *PFN_CreateStreamOnHGlobal)(HGLOBAL, BOOL, LPSTREAM*);

struct Ole32Procs {
    PFN_CoInitializeEx        pCoInitializeEx;
    PFN_CoUninitialize        pCoUninitialize;
    PFN_CoCreateInstance      pCoCreateInstance;
    PFN_CreateStreamOnHGlobal pCreateStreamOnHGlobal;
};

WCE_DEFINE_SYSTEM_DLL_LOADER(SystemOle32, L"ole32.dll")

static BOOL EnsureOle32Procs(Ole32Procs* procs)
{
    PFN_CoInitializeEx pCoInitializeEx = reinterpret_cast<PFN_CoInitializeEx>(
        WCE_RESOLVE_PROC_CACHED(SystemOle32(), "CoInitializeEx"));
    PFN_CoUninitialize pCoUninitialize = reinterpret_cast<PFN_CoUninitialize>(
        WCE_RESOLVE_PROC_CACHED(SystemOle32(), "CoUninitialize"));
    PFN_CoCreateInstance pCoCreateInstance = reinterpret_cast<PFN_CoCreateInstance>(
        WCE_RESOLVE_PROC_CACHED(SystemOle32(), "CoCreateInstance"));
    PFN_CreateStreamOnHGlobal pCreateStreamOnHGlobal = reinterpret_cast<PFN_CreateStreamOnHGlobal>(
        WCE_RESOLVE_PROC_CACHED(SystemOle32(), "CreateStreamOnHGlobal"));

    if (!pCoInitializeEx || !pCoUninitialize ||
        !pCoCreateInstance || !pCreateStreamOnHGlobal)
        return FALSE;

    if (procs)
    {
        procs->pCoInitializeEx = pCoInitializeEx;
        procs->pCoUninitialize = pCoUninitialize;
        procs->pCoCreateInstance = pCoCreateInstance;
        procs->pCreateStreamOnHGlobal = pCreateStreamOnHGlobal;
    }
    return TRUE;
}

static HBITMAP DecodeWicDecoderToBitmap(IWICImagingFactory* pFactory, IWICBitmapDecoder* pDecoder)
{
    if (!pFactory || !pDecoder)
        return NULL;

    IWICBitmapFrameDecode* pFrame = NULL;
    IWICFormatConverter* pConverter = NULL;
    HBITMAP hbm = NULL;

    HRESULT hr = pDecoder->GetFrame(0, &pFrame);
    if (SUCCEEDED(hr) && pFrame)
    {
        hr = pFactory->CreateFormatConverter(&pConverter);
    }
    if (SUCCEEDED(hr) && pConverter)
    {
        hr = pConverter->Initialize(
            pFrame,
            kWicPixelFormat32bppBGRA,
            WICBitmapDitherTypeNone,
            NULL,
            0.0,
            WICBitmapPaletteTypeCustom);
    }
    if (SUCCEEDED(hr) && pConverter)
    {
        UINT width = 0;
        UINT height = 0;
        hr = pConverter->GetSize(&width, &height);
        if (SUCCEEDED(hr) && width > 0 && height > 0 && width <= 16384 && height <= 16384)
        {
            BITMAPINFO bmi = {};
            bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
            bmi.bmiHeader.biWidth = static_cast<LONG>(width);
            bmi.bmiHeader.biHeight = -static_cast<LONG>(height);
            bmi.bmiHeader.biPlanes = 1;
            bmi.bmiHeader.biBitCount = 32;
            bmi.bmiHeader.biCompression = BI_RGB;

            void* pvBits = NULL;
            HDC hdc = GetDC(NULL);
            hbm = CreateDIBSection(hdc, &bmi, DIB_RGB_COLORS, &pvBits, NULL, 0);
            if (hdc)
                ReleaseDC(NULL, hdc);

            if (hbm && pvBits)
            {
                const UINT stride = width * 4;
                const UINT bufSize = stride * height;
                hr = pConverter->CopyPixels(NULL, stride, bufSize, static_cast<BYTE*>(pvBits));
                if (FAILED(hr))
                {
                    DeleteObject(hbm);
                    hbm = NULL;
                }
            }
            else if (hbm)
            {
                DeleteObject(hbm);
                hbm = NULL;
            }
        }
    }

    if (pConverter)
        pConverter->Release();
    if (pFrame)
        pFrame->Release();

    return hbm;
}

static HBITMAP LoadBitmapViaWic(LPCWSTR hostPath)
{
    if (!hostPath || !hostPath[0])
        return NULL;

    Ole32Procs ole = {};
    if (!EnsureOle32Procs(&ole))
        return NULL;

    HRESULT hrCo = ole.pCoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    BOOL needUninit = (hrCo == S_OK || hrCo == S_FALSE);
    if (FAILED(hrCo) && hrCo != RPC_E_CHANGED_MODE)
        return NULL;

    IWICImagingFactory* pFactory = NULL;
    IWICBitmapDecoder* pDecoder = NULL;
    HBITMAP hbm = NULL;

    HRESULT hr = ole.pCoCreateInstance(
        kClsidWicImagingFactory,
        NULL,
        CLSCTX_INPROC_SERVER,
        kIidWicImagingFactory,
        reinterpret_cast<void**>(&pFactory));
    if (SUCCEEDED(hr) && pFactory)
    {
        hr = pFactory->CreateDecoderFromFilename(
            hostPath,
            NULL,
            GENERIC_READ,
            WICDecodeMetadataCacheOnLoad,
            &pDecoder);
    }
    if (SUCCEEDED(hr) && pDecoder)
        hbm = DecodeWicDecoderToBitmap(pFactory, pDecoder);

    if (pDecoder)
        pDecoder->Release();
    if (pFactory)
        pFactory->Release();

    if (needUninit)
        ole.pCoUninitialize();

    return hbm;
}

static HBITMAP LoadBitmapFromMemoryViaWic(const void* data, DWORD size)
{
    if (!data || size == 0)
        return NULL;

    Ole32Procs ole = {};
    if (!EnsureOle32Procs(&ole))
        return NULL;

    HGLOBAL hMem = GlobalAlloc(GMEM_MOVEABLE, size);
    if (!hMem)
        return NULL;

    void* dst = GlobalLock(hMem);
    if (!dst)
    {
        GlobalFree(hMem);
        return NULL;
    }
    memcpy(dst, data, size);
    GlobalUnlock(hMem);

    IStream* pStream = NULL;
    HRESULT hr = ole.pCreateStreamOnHGlobal(hMem, TRUE, &pStream);
    if (FAILED(hr) || !pStream)
    {
        GlobalFree(hMem);
        return NULL;
    }

    HRESULT hrCo = ole.pCoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    BOOL needUninit = (hrCo == S_OK || hrCo == S_FALSE);
    if (FAILED(hrCo) && hrCo != RPC_E_CHANGED_MODE)
    {
        pStream->Release();
        return NULL;
    }

    IWICImagingFactory* pFactory = NULL;
    IWICBitmapDecoder* pDecoder = NULL;
    HBITMAP hbm = NULL;

    hr = ole.pCoCreateInstance(
        kClsidWicImagingFactory,
        NULL,
        CLSCTX_INPROC_SERVER,
        kIidWicImagingFactory,
        reinterpret_cast<void**>(&pFactory));
    if (SUCCEEDED(hr) && pFactory)
    {
        hr = pFactory->CreateDecoderFromStream(
            pStream,
            NULL,
            WICDecodeMetadataCacheOnLoad,
            &pDecoder);
    }
    if (SUCCEEDED(hr) && pDecoder)
        hbm = DecodeWicDecoderToBitmap(pFactory, pDecoder);

    if (pDecoder)
        pDecoder->Release();
    if (pFactory)
        pFactory->Release();
    pStream->Release();

    if (needUninit)
        ole.pCoUninitialize();

    return hbm;
}

static HBITMAP TryLoadImageRes(HINSTANCE mod, UINT id)
{
    if (!mod)
        return NULL;

    HBITMAP hbm = LoadBitmapW(mod, MAKEINTRESOURCEW(id));
    if (hbm)
        return hbm;

    const LPCWSTR kResTypes[] = {
        L"GIF", L"PNG", L"JPG", L"JPEG", MAKEINTRESOURCEW(10) /* RT_RCDATA */, L"IMAGE"
    };
    for (size_t i = 0; i < sizeof(kResTypes) / sizeof(kResTypes[0]); ++i)
    {
        HRSRC hRes = FindResourceW(mod, MAKEINTRESOURCEW(id), kResTypes[i]);
        if (!hRes)
            continue;
        DWORD size = SizeofResource(mod, hRes);
        if (size == 0)
            continue;
        HGLOBAL hData = LoadResource(mod, hRes);
        if (!hData)
            continue;
        const void* bytes = LockResource(hData);
        if (!bytes)
            continue;
        hbm = LoadBitmapFromMemoryViaWic(bytes, size);
        if (hbm)
            return hbm;
    }
    return NULL;
}

extern "C" {

HBITMAP WINAPI SHLoadImageFile_WCE(LPCWSTR pszFileName)
{
    if (!pszFileName || !pszFileName[0])
        return NULL;
    WCHAR hostBuf[1024];
    LPCWSTR hostPath = WceResolveReadPathBufViaCoredllW(pszFileName, hostBuf, 1024);
    HBITMAP hbm = reinterpret_cast<HBITMAP>(
        ::LoadImageW(NULL, hostPath, IMAGE_BITMAP, 0, 0, LR_LOADFROMFILE | LR_CREATEDIBSECTION));
    if (!hbm)
        hbm = LoadBitmapViaWic(hostPath);
    return hbm;
}

HBITMAP WINAPI SHLoadImageResource_WCE(HINSTANCE hinst, UINT uIdImageFile)
{
    HINSTANCE hExe = GetModuleHandleW(NULL);
    HINSTANCE h = hinst ? hinst : hExe;
    HBITMAP hbm = TryLoadImageRes(h, uIdImageFile);
    if (!hbm && h != hExe)
        hbm = TryLoadImageRes(hExe, uIdImageFile);
    return hbm;
}

// WinCE loads a formatted (skinned) image; the desktop shim ignores the
// formatting flags and falls back to the plain image loader.
HBITMAP WINAPI SHLoadFormattedImageFile_WCE(LPCWSTR szFileName, UINT uiFlags)
{
    (void)uiFlags;
    if (!szFileName || !szFileName[0])
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return NULL;
    }
    return SHLoadImageFile_WCE(szFileName);
}

} // extern "C"
