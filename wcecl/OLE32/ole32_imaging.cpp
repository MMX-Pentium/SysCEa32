// WinCE imaging.h COM implementation. No host COM or codec static imports.
#define WIN32_LEAN_AND_MEAN
#include "ole32_imaging.h"
#include <wincodec.h>
#include <stdint.h>
#include <string.h>

const GUID CLSID_WceImagingFactory =
    {0x327abda8,0x072b,0x11d3,{0x9d,0x7b,0,0,0xf8,0x1e,0xf3,0x2e}};
static const GUID kFactory =
    {0x327abda7,0x072b,0x11d3,{0x9d,0x7b,0,0,0xf8,0x1e,0xf3,0x2e}};
static const GUID kImage =
    {0x327abda9,0x072b,0x11d3,{0x9d,0x7b,0,0,0xf8,0x1e,0xf3,0x2e}};
static const GUID kBitmap =
    {0x327abdaa,0x072b,0x11d3,{0x9d,0x7b,0,0,0xf8,0x1e,0xf3,0x2e}};
static const GUID kUnknown = {0,0,0,{0xc0,0,0,0,0,0,0,0x46}};
static const GUID kClassFactory = {1,0,0,{0xc0,0,0,0,0,0,0,0x46}};
static const GUID kWicClass =
    {0xcacaf262,0x9370,0x4615,{0xa1,0x3b,0x9f,0x55,0x39,0xda,0x4c,0x0a}};
static const GUID kWicFactory =
    {0xec5ec8a9,0xc395,0x4314,{0x9c,0x77,0x54,0xd7,0xa9,0x35,0xff,0x70}};
static const GUID kPbgra =
    {0x6fddc324,0x4e03,0x4bfe,{0xb1,0x85,0x3d,0x77,0x76,0x8d,0xc9,0x10}};
static const DWORD kPARGB = 0xe200b, kARGB = 0x26200a, kRGB24 = 0x21808, kRGB565 = 0x21006;
static const UINT kLimit = 64 * 1024 * 1024;

// Avoid C++ guarded dynamic statics (__cxa_guard_* / libc++abi dependencies).
static HMODULE g_codecs, g_msimg;
static INIT_ONCE g_modulesOnce = INIT_ONCE_STATIC_INIT;
static BOOL CALLBACK InitModules(PINIT_ONCE, PVOID, PVOID*) {
    g_codecs = LoadLibraryW(L"windowscodecs.dll");
    g_msimg = LoadLibraryW(L"msimg32.dll");
    return TRUE;
}
static void EnsureModules() { InitOnceExecuteOnce(&g_modulesOnce,InitModules,NULL,NULL); }

struct ImagingObject;
struct ImagingInterface { const void** vtbl; ImagingObject* owner; };
struct ImagingObject {
    ImagingInterface image, bitmap;
    LONG refs;
    UINT kind; // 0 image, 1 imaging factory, 2 class factory
    UINT width, height;
    double xdpi, ydpi;
    GUID format;
    BYTE* pixels;
    BOOL alpha;
    BYTE* lock;
    RECT lockRect;
    UINT lockFlags;
    WceBitmapData lockData;
};
static const void* g_imageVtbl[9];
static const void* g_bitmapVtbl[8];
static const void* g_factoryVtbl[16];
static const void* g_classVtbl[5];
static void EnsureVtables();
static bool Equal(REFGUID a, REFGUID b) { return memcmp(&a,&b,sizeof(GUID)) == 0; }
static void* Alloc(SIZE_T n) { return HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, n); }
static void Free(void* p) { if (p) HeapFree(GetProcessHeap(),0,p); }
static HRESULT LastErrorHR() {
    DWORD e = GetLastError();
    return e ? HRESULT_FROM_WIN32(e) : E_FAIL;
}
static bool Supported(DWORD f) { return f == kPARGB || f == kARGB || f == kRGB24 || f == kRGB565; }
static UINT Bytes(DWORD f) { return f == kRGB24 ? 3 : f == kRGB565 ? 2 : 4; }
static GUID CeRawFormat(REFGUID container) {
    // WIC container GUIDs are not imaging.h/GDI+ ImageFormat GUIDs.
    static const struct { GUID wic; DWORD ce; } formats[] = {
        {{0x0af1d87e,0xfcfe,0x4188,{0xbd,0xeb,0xa7,0x90,0x64,0x71,0xcb,0xe3}},0xb96b3cab},
        {{0x19e4a5aa,0x5662,0x4fc5,{0xa0,0xc0,0x17,0x58,0x02,0x8e,0x10,0x57}},0xb96b3cae},
        {{0x1b7cfaf4,0x713f,0x473c,{0xbb,0xcd,0x61,0x37,0x42,0x5f,0xae,0xaf}},0xb96b3caf},
        {{0x1f8a5601,0x7d4d,0x4cbd,{0x9c,0x82,0x1b,0xc8,0xd4,0xee,0xb9,0xa5}},0xb96b3cb0},
        {{0x163bcc30,0xe2e9,0x4f0b,{0x96,0x1d,0xa3,0xe9,0xfd,0xb7,0x88,0xa3}},0xb96b3cb1},
        {{0xa3a860c4,0x338f,0x4c17,{0x91,0x9a,0xfb,0xa4,0xb5,0x62,0x8f,0x21}},0xb96b3cb5}
    };
    GUID result={0xb96b3caa,0x0728,0x11d3,{0x9d,0x7b,0,0,0xf8,0x1e,0xf3,0x2e}};
    for (UINT i=0;i<sizeof(formats)/sizeof(formats[0]);++i)
        if (Equal(container,formats[i].wic)) { result.Data1=formats[i].ce; break; }
    return result;
}
static void UpdateAlpha(ImagingObject* o) {
    o->alpha = FALSE;
    for (UINT n = 0; n < o->width * o->height; ++n)
        if (o->pixels[n*4+3] != 255) { o->alpha = TRUE; break; }
}
static ImagingObject* NewObject(UINT kind, UINT w = 0, UINT h = 0) {
    EnsureVtables();
    if (!kind && (!w || !h || w > 16384 || h > 16384 || w > kLimit / 4 / h))
        return NULL;
    ImagingObject* o = static_cast<ImagingObject*>(Alloc(sizeof(ImagingObject)));
    if (!o) return NULL;
    o->refs = 1; o->kind = kind; o->width = w; o->height = h;
    o->xdpi = o->ydpi = 96;
    const GUID noContainer = {};
    o->format = CeRawFormat(noContainer); // ImageFormatMemoryBMP
    o->image.owner = o; o->bitmap.owner = o;
    o->image.vtbl = kind == 1 ? g_factoryVtbl : kind == 2 ? g_classVtbl : g_imageVtbl;
    o->bitmap.vtbl = g_bitmapVtbl;
    if (!kind) {
        o->pixels = static_cast<BYTE*>(Alloc(w*h*4));
        if (!o->pixels) { Free(o); return NULL; }
        o->alpha = TRUE;
    }
    return o;
}

extern "C" HRESULT STDMETHODCALLTYPE WciQI(ImagingInterface* self, REFIID iid, void** out) {
    if (!out) return E_POINTER;
    *out = NULL;
    ImagingObject* o = self->owner;
    if (Equal(iid,kUnknown) || Equal(iid,o->kind == 1 ? kFactory : o->kind == 2 ? kClassFactory : kImage))
        *out = &o->image;
    else if (!o->kind && Equal(iid,kBitmap)) *out = &o->bitmap;
    else return E_NOINTERFACE;
    InterlockedIncrement(&o->refs);
    return S_OK;
}
extern "C" ULONG STDMETHODCALLTYPE WciAddRef(ImagingInterface* self) {
    return InterlockedIncrement(&self->owner->refs);
}
extern "C" ULONG STDMETHODCALLTYPE WciRelease(ImagingInterface* self) {
    ImagingObject* o = self->owner;
    LONG n = InterlockedDecrement(&o->refs);
    if (!n) { Free(o->pixels); Free(o->lock); Free(o); }
    return n;
}

static HRESULT Decode(const void* bytes, UINT size, void** out) {
    if (!out) return E_POINTER;
    *out = NULL;
    if (!bytes || !size || size > kLimit) return E_INVALIDARG;
    HMODULE ole = WceImagingSystemOle32();
    auto create = reinterpret_cast<HRESULT (WINAPI*)(REFCLSID,IUnknown*,DWORD,REFIID,void**)>(GetProcAddress(ole,"CoCreateInstance"));
    auto init = reinterpret_cast<HRESULT (WINAPI*)(void*,DWORD)>(GetProcAddress(ole,"CoInitializeEx"));
    auto uninit = reinterpret_cast<void (WINAPI*)()>(GetProcAddress(ole,"CoUninitialize"));
    IWICImagingFactory* factory = NULL;
    BOOL initialized = FALSE;
    HRESULT hr = create ? create(kWicClass,NULL,CLSCTX_INPROC_SERVER,kWicFactory,reinterpret_cast<void**>(&factory)) : E_NOTIMPL;
    if (hr == CO_E_NOTINITIALIZED && init && uninit) {
        HRESULT ih = init(NULL,COINIT_APARTMENTTHREADED);
        initialized = SUCCEEDED(ih);
        hr = create(kWicClass,NULL,CLSCTX_INPROC_SERVER,kWicFactory,reinterpret_cast<void**>(&factory));
    }
    if (FAILED(hr)) {
        // Keep this module loaded: codec objects retain code pointers into it.
        EnsureModules();
        auto proxy = reinterpret_cast<HRESULT (WINAPI*)(UINT,IWICImagingFactory**)>(GetProcAddress(g_codecs,"WICCreateImagingFactory_Proxy"));
        // WINCODEC_SDK_VERSION1 (0x0236) is absent from older mingw headers.
        if (proxy) hr = proxy(0x0236,&factory);
    }
    IWICStream* stream = NULL;
    IWICBitmapDecoder* decoder = NULL;
    IWICBitmapFrameDecode* frame = NULL;
    IWICFormatConverter* convert = NULL;
    ImagingObject* o = NULL;
    UINT w = 0, h = 0;
    if (SUCCEEDED(hr)) hr = factory->CreateStream(&stream);
    if (SUCCEEDED(hr)) hr = stream->InitializeFromMemory(static_cast<BYTE*>(const_cast<void*>(bytes)),size);
    if (SUCCEEDED(hr)) hr = factory->CreateDecoderFromStream(stream,NULL,WICDecodeMetadataCacheOnLoad,&decoder);
    if (SUCCEEDED(hr)) hr = decoder->GetFrame(0,&frame);
    if (SUCCEEDED(hr)) hr = frame->GetSize(&w,&h);
    if (SUCCEEDED(hr)) {
        if (!w || !h || w > 16384 || h > 16384 || w > kLimit/4/h) hr = E_INVALIDARG;
        else if (!(o = NewObject(0,w,h))) hr = E_OUTOFMEMORY;
    }
    if (SUCCEEDED(hr)) hr = factory->CreateFormatConverter(&convert);
    if (SUCCEEDED(hr)) hr = convert->Initialize(frame,kPbgra,WICBitmapDitherTypeNone,NULL,0.0,WICBitmapPaletteTypeCustom);
    if (SUCCEEDED(hr)) hr = convert->CopyPixels(NULL,w*4,w*h*4,o->pixels);
    if (SUCCEEDED(hr)) {
        double x = 96, y = 96;
        if (SUCCEEDED(frame->GetResolution(&x,&y))) {
            if (x >= 1 && x <= 100000) o->xdpi = x;
            if (y >= 1 && y <= 100000) o->ydpi = y;
        }
        GUID container = {};
        if (SUCCEEDED(decoder->GetContainerFormat(&container))) o->format = CeRawFormat(container);
        UpdateAlpha(o); *out = &o->image;
    } else if (o) WciRelease(&o->image);
    if (convert) convert->Release();
    if (frame) frame->Release();
    if (decoder) decoder->Release();
    if (stream) stream->Release();
    if (factory) factory->Release();
    if (initialized) uninit();
    return hr;
}

extern "C" HRESULT STDMETHODCALLTYPE WciFromBuffer(ImagingInterface*, const void* data, UINT size, UINT disposal, void** out) {
    if (out) *out = NULL;
    if (disposal > 3) return E_INVALIDARG;
    auto taskFree = reinterpret_cast<void (WINAPI*)(void*)>(GetProcAddress(WceImagingSystemOle32(),"CoTaskMemFree"));
    // WinCE imaging.h BufferDisposalFlag: 0=None, 1=GlobalFree, 2=CoTaskMemFree, 3=UnmapView.
    if (disposal == 2 && !taskFree) return E_NOTIMPL;
    HRESULT hr = Decode(data,size,out);
    // Ownership transfers only when image creation succeeds; pixels are eager.
    if (SUCCEEDED(hr)) {
        if (disposal == 1) GlobalFree(reinterpret_cast<HGLOBAL>(const_cast<void*>(data)));
        if (disposal == 2) taskFree(const_cast<void*>(data));
        if (disposal == 3) UnmapViewOfFile(data);
    }
    return hr;
}
extern "C" HRESULT STDMETHODCALLTYPE WciFromStream(ImagingInterface*, IStream* stream, void** out) {
    if (!out) return E_POINTER;
    *out = NULL;
    if (!stream) return E_INVALIDARG;
    UINT used = 0, capacity = 65536;
    BYTE* data = static_cast<BYTE*>(Alloc(capacity));
    if (!data) return E_OUTOFMEMORY;
    HRESULT hr = S_OK;
    for (;;) {
        if (used == capacity) {
            if (capacity == kLimit) {
                BYTE extra; ULONG got = 0;
                hr = stream->Read(&extra,1,&got);
                if (SUCCEEDED(hr) && got) hr = E_OUTOFMEMORY;
                break;
            }
            UINT next = capacity*2;
            void* p = HeapReAlloc(GetProcessHeap(),0,data,next);
            if (!p) { hr = E_OUTOFMEMORY; break; }
            data = static_cast<BYTE*>(p); capacity = next;
        }
        ULONG got = 0;
        // Only Read is called: no CE/ARMNT 64-bit Seek ABI mismatch, and the
        // interworking call supports both guest A32 and host Thumb vtables.
        hr = stream->Read(data+used,capacity-used,&got);
        if (FAILED(hr)) break;
        if (got > capacity-used) { hr = E_FAIL; break; }
        used += got;
        if (!got) break;
    }
    if (SUCCEEDED(hr)) hr = Decode(data,used,out);
    Free(data); return hr;
}
extern "C" HRESULT STDMETHODCALLTYPE WciFromFile(ImagingInterface*, const WCHAR* name, void** out) {
    if (!out) return E_POINTER;
    *out = NULL;
    if (!name) return E_INVALIDARG;
    auto open = reinterpret_cast<decltype(&CreateFileW)>(GetProcAddress(GetModuleHandleW(L"COREDLL.dll"),"CreateFileW"));
    HANDLE file = open ? open(name,GENERIC_READ,FILE_SHARE_READ,NULL,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,NULL)
                       : CreateFileW(name,GENERIC_READ,FILE_SHARE_READ,NULL,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,NULL);
    if (file == INVALID_HANDLE_VALUE) return LastErrorHR();
    LARGE_INTEGER size;
    HRESULT hr = S_OK;
    if (!GetFileSizeEx(file,&size)) hr = LastErrorHR();
    else if (size.QuadPart <= 0 || size.QuadPart > kLimit) hr = E_INVALIDARG;
    BYTE* data = SUCCEEDED(hr) ? static_cast<BYTE*>(Alloc(size.LowPart)) : NULL;
    if (SUCCEEDED(hr) && !data) hr = E_OUTOFMEMORY;
    DWORD used = 0;
    while (SUCCEEDED(hr) && used < size.LowPart) {
        DWORD got = 0;
        if (!ReadFile(file,data+used,size.LowPart-used,&got,NULL)) hr = LastErrorHR();
        else if (!got) hr = HRESULT_FROM_WIN32(ERROR_HANDLE_EOF);
        else used += got;
    }
    CloseHandle(file);
    if (SUCCEEDED(hr)) hr = Decode(data,used,out);
    Free(data); return hr;
}

extern "C" HRESULT STDMETHODCALLTYPE WciPhysical(ImagingInterface* self, SIZE* size) {
    if (!size) return E_POINTER;
    ImagingObject* o = self->owner;
    size->cx = MulDiv(o->width,2540,static_cast<int>(o->xdpi+0.5));
    size->cy = MulDiv(o->height,2540,static_cast<int>(o->ydpi+0.5));
    return S_OK;
}
extern "C" HRESULT STDMETHODCALLTYPE WciInfo(ImagingInterface* self, WceImageInfo* info) {
    if (!info) return E_POINTER;
    ImagingObject* o = self->owner;
    memset(info,0,sizeof(*info));
    info->RawDataFormat = o->format; info->PixelFormat = kPARGB;
    info->Width = info->TileWidth = o->width; info->Height = info->TileHeight = o->height;
    info->Xdpi = o->xdpi; info->Ydpi = o->ydpi;
    info->Flags = 0x3010 | (o->alpha ? 2 : 0);
    return S_OK;
}
extern "C" HRESULT STDMETHODCALLTYPE WciFlags(ImagingInterface*, UINT) { return S_OK; }
extern "C" HRESULT STDMETHODCALLTYPE WciSize(ImagingInterface* self, SIZE* size) {
    if (!size) return E_POINTER;
    size->cx = self->owner->width; size->cy = self->owner->height; return S_OK;
}
static LONG Clamp(LONG n, UINT hi) { return n < 0 ? 0 : n > static_cast<LONG>(hi) ? static_cast<LONG>(hi) : n; }
extern "C" HRESULT STDMETHODCALLTYPE WciDraw(ImagingInterface* self, HDC dc, const RECT* dst, const RECT* src) {
    if (!dc || !dst) return E_INVALIDARG;
    ImagingObject* o = self->owner;
    RECT r = {0,0,static_cast<LONG>(o->width),static_cast<LONG>(o->height)};
    if (src) {
        int x = static_cast<int>(o->xdpi+0.5), y = static_cast<int>(o->ydpi+0.5);
        r.left = Clamp(MulDiv(src->left,x,2540),o->width);
        r.right = Clamp(MulDiv(src->right,x,2540),o->width);
        r.top = Clamp(MulDiv(src->top,y,2540),o->height);
        r.bottom = Clamp(MulDiv(src->bottom,y,2540),o->height);
    }
    if (r.right <= r.left || r.bottom <= r.top || dst->right <= dst->left || dst->bottom <= dst->top) return E_INVALIDARG;
    BITMAPINFO bi = {};
    bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bi.bmiHeader.biWidth = o->width; bi.bmiHeader.biHeight = -static_cast<LONG>(o->height);
    bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = 32; bi.bmiHeader.biCompression = BI_RGB;
    HDC mem = CreateCompatibleDC(dc);
    if (!mem) return LastErrorHR();
    void* bits = NULL;
    HBITMAP bmp = CreateDIBSection(dc,&bi,DIB_RGB_COLORS,&bits,NULL,0);
    if (!bmp) { DeleteDC(mem); return LastErrorHR(); }
    memcpy(bits,o->pixels,o->width*o->height*4);
    HGDIOBJ old = SelectObject(mem,bmp);
    BOOL ok = FALSE;
    if (old && old != HGDI_ERROR) {
        if (o->alpha) {
            EnsureModules();
            auto blend = reinterpret_cast<BOOL (WINAPI*)(HDC,int,int,int,int,HDC,int,int,int,int,BLENDFUNCTION)>(GetProcAddress(g_msimg,"AlphaBlend"));
            if (!blend) blend = reinterpret_cast<decltype(blend)>(GetProcAddress(GetModuleHandleW(L"gdi32.dll"),"GdiAlphaBlend"));
            BLENDFUNCTION bf = {AC_SRC_OVER,0,255,AC_SRC_ALPHA};
            if (blend) ok = blend(dc,dst->left,dst->top,dst->right-dst->left,dst->bottom-dst->top,mem,r.left,r.top,r.right-r.left,r.bottom-r.top,bf);
        } else ok = StretchBlt(dc,dst->left,dst->top,dst->right-dst->left,dst->bottom-dst->top,mem,r.left,r.top,r.right-r.left,r.bottom-r.top,SRCCOPY);
        SelectObject(mem,old);
    }
    HRESULT hr = ok ? S_OK : E_FAIL;
    DeleteObject(bmp); DeleteDC(mem); return hr;
}

// Convert between guest straight RGB/ARGB and the internal premultiplied BGRA.
static BYTE Unpremul(BYTE c, UINT a) {
    if (!a) return 0;
    UINT v = (c * 255u + a / 2u) / a;
    return static_cast<BYTE>(v > 255u ? 255u : v);
}
static void PixelOut(const BYTE* p, BYTE* d, DWORD f) {
    UINT a = p[3];
    BYTE b = Unpremul(p[0], a);
    BYTE g = Unpremul(p[1], a);
    BYTE r = Unpremul(p[2], a);
    if (f == kPARGB) memcpy(d,p,4);
    else if (f == kRGB565) { UINT v = ((r>>3)<<11)|((g>>2)<<5)|(b>>3); d[0] = v; d[1] = v>>8; }
    else { d[0]=b; d[1]=g; d[2]=r; if (f == kARGB) d[3]=a; }
}
static void PixelIn(const BYTE* s, BYTE* p, DWORD f) {
    if (f == kPARGB) { memcpy(p,s,4); return; }
    UINT b=s[0], g=s[1], r=0, a=255;
    if (f == kRGB565) {
        UINT v=s[0]|(s[1]<<8); b=(v&31)*255/31; g=((v>>5)&63)*255/63; r=(v>>11)*255/31;
    } else { r=s[2]; if (f == kARGB) a=s[3]; }
    p[0]=(b*a+127)/255; p[1]=(g*a+127)/255; p[2]=(r*a+127)/255; p[3]=a;
}
extern "C" HRESULT STDMETHODCALLTYPE WciLock(ImagingInterface* self, const RECT* rect, UINT flags, DWORD format, WceBitmapData* data) {
    if (!data) return E_POINTER;
    ImagingObject* o = self->owner;
    if (o->lock) return E_FAIL;
    if (format == 0) format = kPARGB; // PixelFormatDontCare -> native format
    if (!Supported(format) || !(flags&3) || (flags&~3u)) return E_INVALIDARG;
    RECT r = {0,0,static_cast<LONG>(o->width),static_cast<LONG>(o->height)};
    if (rect) r=*rect;
    if (r.left<0 || r.top<0 || r.right>static_cast<LONG>(o->width) || r.bottom>static_cast<LONG>(o->height) || r.right<=r.left || r.bottom<=r.top) return E_INVALIDARG;
    UINT w=r.right-r.left, h=r.bottom-r.top, b=Bytes(format), stride=(w*b+3)&~3u;
    BYTE* lock=static_cast<BYTE*>(Alloc(stride*h));
    if (!lock) return E_OUTOFMEMORY;
    for (UINT y=0;y<h;++y) for (UINT x=0;x<w;++x)
        PixelOut(o->pixels+((y+r.top)*o->width+x+r.left)*4,lock+y*stride+x*b,format);
    o->lock=lock; o->lockRect=r; o->lockFlags=flags;
    WceBitmapData bd={w,h,static_cast<INT>(stride),format,lock,0};
    o->lockData=bd; *data=bd; return S_OK;
}
extern "C" HRESULT STDMETHODCALLTYPE WciUnlock(ImagingInterface* self, WceBitmapData* data) {
    ImagingObject* o=self->owner;
    if (!data) return E_POINTER;
    if (!o->lock || data->Scan0!=o->lock) return E_INVALIDARG;
    WceBitmapData d=o->lockData;
    if (o->lockFlags&2) {
        for (UINT y=0;y<d.Height;++y) for (UINT x=0;x<d.Width;++x)
            PixelIn(o->lock+y*d.Stride+x*Bytes(d.PixelFormat),o->pixels+((y+o->lockRect.top)*o->width+x+o->lockRect.left)*4,d.PixelFormat);
        UpdateAlpha(o);
    }
    Free(o->lock); o->lock=NULL; data->Scan0=NULL;
    return S_OK;
}

static HRESULT Scale(ImagingInterface* image, UINT w, UINT h, void** out, bool bitmap) {
    if (!out) return E_POINTER;
    *out=NULL;
    if (!image) return E_INVALIDARG;
    // Accept foreign IImage implementations through their public IBitmapImage
    // interface rather than assuming our private object layout.
    typedef HRESULT (STDMETHODCALLTYPE *QI)(void*,REFIID,void**);
    typedef HRESULT (STDMETHODCALLTYPE *SizeFn)(void*,SIZE*);
    typedef HRESULT (STDMETHODCALLTYPE *LockFn)(void*,const RECT*,UINT,DWORD,WceBitmapData*);
    typedef HRESULT (STDMETHODCALLTYPE *UnlockFn)(void*,WceBitmapData*);
    typedef ULONG (STDMETHODCALLTYPE *ReleaseFn)(void*);
    void* source=NULL;
    HRESULT hr=reinterpret_cast<QI>(const_cast<void*>(image->vtbl[0]))(image,kBitmap,&source);
    if (FAILED(hr)) return hr;
    const void* const* vt=*static_cast<const void* const**>(source);
    SIZE size={}; WceBitmapData d={};
    hr=reinterpret_cast<SizeFn>(const_cast<void*>(vt[3]))(source,&size);
    if (!w && size.cx>0) w=size.cx;
    if (!h && size.cy>0) h=size.cy;
    ImagingObject* o=NULL;
    if (SUCCEEDED(hr)) {
        if (!w || !h || w>16384 || h>16384 || w>kLimit/4/h || size.cx<=0 || size.cy<=0) hr=E_INVALIDARG;
        else if (!(o=NewObject(0,w,h))) hr=E_OUTOFMEMORY;
    }
    if (SUCCEEDED(hr)) hr=reinterpret_cast<LockFn>(const_cast<void*>(vt[4]))(source,NULL,1,kPARGB,&d);
    if (SUCCEEDED(hr)) {
        if (!d.Scan0 || d.Width!=static_cast<UINT>(size.cx) || d.Height!=static_cast<UINT>(size.cy)) hr=E_FAIL;
        else for (UINT y=0;y<h;++y) for (UINT x=0;x<w;++x) {
            UINT sy=static_cast<UINT>(static_cast<uint64_t>(y)*d.Height/h);
            UINT sx=static_cast<UINT>(static_cast<uint64_t>(x)*d.Width/w);
            memcpy(o->pixels+(y*w+x)*4,static_cast<BYTE*>(d.Scan0)+static_cast<INT_PTR>(sy)*d.Stride+sx*4,4);
        }
        HRESULT uh=reinterpret_cast<UnlockFn>(const_cast<void*>(vt[5]))(source,&d);
        if (SUCCEEDED(hr)) hr=uh;
    }
    reinterpret_cast<ReleaseFn>(const_cast<void*>(vt[2]))(source);
    if (SUCCEEDED(hr)) {
        if (image->vtbl==g_imageVtbl || image->vtbl==g_bitmapVtbl) {
            o->xdpi=image->owner->xdpi; o->ydpi=image->owner->ydpi; o->format=image->owner->format;
        }
        UpdateAlpha(o); *out=bitmap ? &o->bitmap : &o->image;
    } else if (o) WciRelease(&o->image);
    return hr;
}
extern "C" HRESULT STDMETHODCALLTYPE WciThumbnail(ImagingInterface* self, UINT w, UINT h, void** out) { return Scale(self,w,h,out,false); }
extern "C" HRESULT STDMETHODCALLTYPE WciNewBitmap(ImagingInterface*, UINT w, UINT h, DWORD format, void** out) {
    if (!out) return E_POINTER;
    *out=NULL;
    if (!Supported(format) || !w || !h || w>16384 || h>16384 || w>kLimit/4/h) return E_INVALIDARG;
    ImagingObject* o=NewObject(0,w,h);
    if (!o) return E_OUTOFMEMORY;
    if (format==kRGB24 || format==kRGB565) {
        for (UINT n=0;n<w*h;++n) o->pixels[n*4+3]=255;
        o->alpha=FALSE;
    }
    *out=&o->bitmap; return S_OK;
}
extern "C" HRESULT STDMETHODCALLTYPE WciBitmapFromImage(ImagingInterface*, ImagingInterface* image, UINT w, UINT h, DWORD format, UINT, void** out) {
    if (out) *out=NULL;
    if (format == 0) format = kPARGB; // PixelFormatDontCare -> native format
    if (!Supported(format)) return E_INVALIDARG;
    HRESULT hr=Scale(image,w,h,out,true);
    if (SUCCEEDED(hr) && (format==kRGB24 || format==kRGB565)) {
        ImagingObject* o=static_cast<ImagingInterface*>(*out)->owner;
        for (UINT n=0;n<o->width*o->height;++n) {
            BYTE converted[4];
            PixelOut(o->pixels+n*4,converted,format);
            PixelIn(converted,o->pixels+n*4,format);
        }
        UpdateAlpha(o);
    }
    return hr;
}
extern "C" HRESULT STDMETHODCALLTYPE WciBitmapFromBuffer(ImagingInterface*, const WceBitmapData* d, void** out) {
    if (!out) return E_POINTER;
    *out=NULL;
    if (!d || !d->Scan0 || !Supported(d->PixelFormat) || !d->Width || !d->Height || d->Width>16384 || d->Height>16384 || d->Width>kLimit/4/d->Height) return E_INVALIDARG;
    INT_PTR stride=d->Stride;
    uint64_t absStride = stride < 0 ? (0ULL - static_cast<uint64_t>(static_cast<int64_t>(stride))) : static_cast<uint64_t>(stride);
    if (absStride < static_cast<uint64_t>(d->Width) * Bytes(d->PixelFormat)) return E_INVALIDARG;
    ImagingObject* o=NewObject(0,d->Width,d->Height);
    if (!o) return E_OUTOFMEMORY;
    for (UINT y=0;y<d->Height;++y) for (UINT x=0;x<d->Width;++x)
        PixelIn(static_cast<BYTE*>(d->Scan0)+static_cast<INT_PTR>(y)*stride+x*Bytes(d->PixelFormat),o->pixels+(y*d->Width+x)*4,d->PixelFormat);
    UpdateAlpha(o); *out=&o->bitmap; return S_OK;
}
extern "C" HRESULT STDMETHODCALLTYPE WciNotImpl(ImagingInterface*) { return E_NOTIMPL; }
extern "C" HRESULT STDMETHODCALLTYPE WciInstalled(ImagingInterface*, UINT* count, void** codecs) {
    if (count) *count=0;
    if (codecs) *codecs=NULL;
    return count && codecs ? S_OK : E_POINTER;
}
extern "C" HRESULT STDMETHODCALLTYPE WciClassCreate(ImagingInterface*, IUnknown* outer, REFIID iid, void** out) { return WceCreateImagingFactory(outer,iid,out); }
extern "C" HRESULT STDMETHODCALLTYPE WciClassLock(ImagingInterface*, BOOL) { return S_OK; }

// Every slot, including unsupported methods, enters an A32 veneer. N is the
// number of DWORD stack arguments (after r0-r3); no 64-bit by-value ABI here.
#define WCI_METHODS(X) \
    X(WciQI,0) X(WciAddRef,0) X(WciRelease,0) \
    X(WciFromStream,0) X(WciFromFile,0) X(WciFromBuffer,1) \
    X(WciNewBitmap,1) X(WciBitmapFromImage,3) X(WciBitmapFromBuffer,0) \
    X(WciNotImpl,0) X(WciInstalled,0) X(WciPhysical,0) X(WciInfo,0) \
    X(WciFlags,0) X(WciDraw,0) X(WciThumbnail,0) X(WciSize,0) \
    X(WciLock,1) X(WciUnlock,0) X(WciClassCreate,0) X(WciClassLock,0)
#define WCI_DECLARE(fn,n) extern "C" const char __a32_img_##fn[];
WCI_METHODS(WCI_DECLARE)
#undef WCI_DECLARE
#define WCI_VENEER(fn,n) \
    "__a32_img_" #fn ":\n" \
    ".long 0xE59FC008\n" /* ldr ip,[pc,#8] */ \
    ".long 0xE31D0004\n" /* tst sp,#4 */ \
    ".long 0x012FFF1C\n" /* bxeq ip */ \
    ".long 0xEA000000 + (((__a32_img_align" #n " - . - 8) >> 2) & 0xffffff)\n" \
    ".long " #fn "\n"
__asm__(
    ".section .text.wce_imaging_a32,\"ax\"\n.p2align 2\n"
    "__a32_img_align0:\n"
    ".long 0xE52DE004\n.long 0xE12FFF3C\n.long 0xE49DE004\n.long 0xE12FFF1E\n"
    "__a32_img_align1:\n"
    ".long 0xE92D4010\n.long 0xE24DD00C\n"
    ".long 0xE59D4014\n.long 0xE58D4000\n"
    ".long 0xE12FFF3C\n.long 0xE28DD00C\n.long 0xE8BD4010\n.long 0xE12FFF1E\n"
    "__a32_img_align3:\n"
    ".long 0xE92D4010\n.long 0xE24DD00C\n"
    ".long 0xE59D4014\n.long 0xE58D4000\n"
    ".long 0xE59D4018\n.long 0xE58D4004\n"
    ".long 0xE59D401C\n.long 0xE58D4008\n"
    ".long 0xE12FFF3C\n.long 0xE28DD00C\n.long 0xE8BD4010\n.long 0xE12FFF1E\n"
    WCI_METHODS(WCI_VENEER)
    ".text\n"
);
#undef WCI_VENEER
#undef WCI_METHODS

static void SetSlots(const void** dst, const void* const* src, UINT count) {
    for (UINT i=0;i<count;++i) dst[i]=reinterpret_cast<const void*>(reinterpret_cast<uintptr_t>(src[i])&~static_cast<uintptr_t>(1));
}
static BOOL CALLBACK InitVtables(PINIT_ONCE,PVOID,PVOID*) {
#define V(fn) __a32_img_##fn
    static const void* const image[]={V(WciQI),V(WciAddRef),V(WciRelease),V(WciPhysical),V(WciInfo),V(WciFlags),V(WciDraw),V(WciNotImpl),V(WciThumbnail)};
    static const void* const bitmap[]={V(WciQI),V(WciAddRef),V(WciRelease),V(WciSize),V(WciLock),V(WciUnlock),V(WciNotImpl),V(WciNotImpl)};
    static const void* const factory[]={V(WciQI),V(WciAddRef),V(WciRelease),V(WciFromStream),V(WciFromFile),V(WciFromBuffer),V(WciNewBitmap),V(WciBitmapFromImage),V(WciBitmapFromBuffer),V(WciNotImpl),V(WciNotImpl),V(WciNotImpl),V(WciInstalled),V(WciInstalled),V(WciNotImpl),V(WciNotImpl)};
    static const void* const cls[]={V(WciQI),V(WciAddRef),V(WciRelease),V(WciClassCreate),V(WciClassLock)};
#undef V
    SetSlots(g_imageVtbl,image,9); SetSlots(g_bitmapVtbl,bitmap,8);
    SetSlots(g_factoryVtbl,factory,16); SetSlots(g_classVtbl,cls,5);
    return TRUE;
}
static void EnsureVtables() {
    static INIT_ONCE once=INIT_ONCE_STATIC_INIT;
    InitOnceExecuteOnce(&once,InitVtables,NULL,NULL);
}
HRESULT WceCreateImagingFactory(IUnknown* outer, REFIID iid, void** out) {
    if (!out) return E_POINTER;
    *out=NULL;
    if (outer) return CLASS_E_NOAGGREGATION;
    ImagingObject* o=NewObject(1);
    if (!o) return E_OUTOFMEMORY;
    HRESULT hr=WciQI(&o->image,iid,out); WciRelease(&o->image); return hr;
}
HRESULT WceGetImagingFactoryClassObject(REFIID iid, void** out) {
    if (!out) return E_POINTER;
    *out=NULL;
    ImagingObject* o=NewObject(2);
    if (!o) return E_OUTOFMEMORY;
    HRESULT hr=WciQI(&o->image,iid,out); WciRelease(&o->image); return hr;
}
