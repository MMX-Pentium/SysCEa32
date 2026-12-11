#pragma once
#include <windows.h>
#include <objidl.h>
#include <stddef.h>

extern const GUID CLSID_WceImagingFactory;
HRESULT WceCreateImagingFactory(IUnknown* outer, REFIID iid, void** out);
HRESULT WceGetImagingFactoryClassObject(REFIID iid, void** out);
HMODULE WceImagingSystemOle32();

// CE ARM uses eight-byte alignment for doubles, including this ABI structure.
struct WceImageInfo {
    GUID RawDataFormat;
    DWORD PixelFormat;
    UINT Width, Height, TileWidth, TileHeight;
    alignas(8) double Xdpi;
    double Ydpi;
    UINT Flags;
};
static_assert(offsetof(WceImageInfo, Width) == 0x14, "CE Width");
static_assert(offsetof(WceImageInfo, Height) == 0x18, "CE Height");
static_assert(offsetof(WceImageInfo, Xdpi) == 0x28, "CE Xdpi");
static_assert(offsetof(WceImageInfo, Ydpi) == 0x30, "CE Ydpi");
static_assert(offsetof(WceImageInfo, Flags) == 0x38, "CE Flags");
static_assert(sizeof(WceImageInfo) == 0x40, "CE ImageInfo");

struct WceBitmapData {
    UINT Width, Height;
    INT Stride;
    DWORD PixelFormat;
    void* Scan0;
    UINT Reserved;
};
static_assert(sizeof(WceBitmapData) == 24, "CE BitmapData");
