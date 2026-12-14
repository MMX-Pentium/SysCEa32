#include "hle_gui_state.h"
#include "abi_marshal.h"
#include "guest_rsrc.h"
#include "hle_handle.h"
#include <windows.h>
#include <algorithm>
#include <atomic>

namespace wcecl {
namespace {
using U = uint32_t;
constexpr U process_heap = 0x50000001;
bool ValidHeap(GuestCpu& c, U h) {
    if (h == process_heap) return true;
    c.SetLastError(ERROR_INVALID_HANDLE);
    return false;
}
} // namespace

void MinimalHle::RegisterSystem() {
    auto reg = [this](uint16_t ord, const char* name, auto fn) {
        loader_.RegisterFunction(ord, name, BindApi(fn));
    };

    reg(1346, "calloc",
        [this](U n, U size) { return size && n > UINT32_MAX / size ? 0u : heap_.Alloc(n * size, true); });
    for (bool freq : {true, false}) {
        reg(freq ? 539 : 538, freq ? "QueryPerformanceFrequency" : "QueryPerformanceCounter",
            [this, freq](U p) {
                LARGE_INTEGER v{};
                return (freq ? QueryPerformanceFrequency(&v) : QueryPerformanceCounter(&v)) &&
                       mem_.WriteBytes(p, &v, sizeof v);
            });
    }
    reg(88, "GlobalMemoryStatus", [this](U p) {
        MEMORYSTATUSEX m{};
        m.dwLength = sizeof m;
        if (!GlobalMemoryStatusEx(&m)) return;
        auto clamp = [](uint64_t n) { return U(std::min<uint64_t>(UINT32_MAX, n)); };
        U status[]{32,
                   m.dwMemoryLoad,
                   clamp(m.ullTotalPhys),
                   clamp(m.ullAvailPhys),
                   clamp(m.ullTotalPageFile),
                   clamp(m.ullAvailPageFile),
                   clamp(m.ullTotalVirtual),
                   clamp(m.ullAvailVirtual)};
        mem_.WriteBytes(p, status, sizeof status);
    });
    auto pages = std::make_shared<std::atomic<U>>(16384);
    reg(336, "GetSystemMemoryDivision", [this, pages](GuestCpu& c, U a, U b, U size) {
        U store = pages->load(), ram = 65536 - store, page = 4096;
        if (a && b && size && mem_.WriteBytes(a, &store, 4) && mem_.WriteBytes(b, &ram, 4) &&
            mem_.WriteBytes(size, &page, 4))
            return true;
        c.SetLastError(ERROR_INVALID_PARAMETER);
        return false;
    });
    reg(337, "SetSystemMemoryDivision", [pages](GuestCpu& c, U n) {
        if (n < 256 || n > 65536 - 1024) {
            c.SetLastError(ERROR_INVALID_PARAMETER);
            return 3;
        }
        pages->store(n);
        return 0;
    });
    reg(184, "GetDiskFreeSpaceExW", [this](GuestCpu& c, U path, U a, U b, U d) {
        ULARGE_INTEGER avail{}, total{}, freeBytes{};
        if (!GetDiskFreeSpaceExW(path ? Path(path).c_str() : nullptr, &avail, &total, &freeBytes)) {
            c.SetLastError(GetLastError());
            return false;
        }
        return (!a || mem_.WriteBytes(a, &avail, 8)) && (!b || mem_.WriteBytes(b, &total, 8)) &&
               (!d || mem_.WriteBytes(d, &freeBytes, 8));
    });
    // Guest thread handles wrap completion events. Keep the thread reference
    // alive until the priority operation on its native handle has finished.
    auto threadHandle = [](U id, const Ref& h) -> HANDLE {
        if (id == 0x41 || id == U(-2)) return GetCurrentThread();
        return h && h->kind == Handle::Thread ? h->native_thread : nullptr;
    };
    reg(514, "SetThreadPriority", [this, threadHandle](U id, int level) {
        auto h = Lookup(id);
        return SetThreadPriority(threadHandle(id, h), level);
    });
    reg(515, "GetThreadPriority", [this, threadHandle](U id) {
        auto h = Lookup(id);
        return GetThreadPriority(threadHandle(id, h));
    });
    reg(213, "GetSystemDefaultLCID", [] { return GetSystemDefaultLCID(); });
    reg(215, "GetUserDefaultLCID", [] { return GetUserDefaultLCID(); });
    reg(211, "GetSystemDefaultLangID", [] { return GetSystemDefaultLangID(); });
    reg(212, "GetUserDefaultLangID", [] { return GetUserDefaultLangID(); });
    reg(186, "GetACP", [] { return GetACP(); });
    reg(187, "GetOEMCP", [] { return GetOEMCP(); });

    reg(50, "GetProcessHeap", [] { return process_heap; });
    reg(46, "HeapAlloc", [this](GuestCpu& c, U h, U flags, U size) {
        return ValidHeap(c, h) ? heap_.Alloc(size, (flags & 8) != 0) : 0;
    });
    reg(47, "HeapReAlloc", [this](GuestCpu& c, U h, U flags, U p, U size) {
        return ValidHeap(c, h) ? heap_.ReAlloc(p, size, (flags & 8) != 0, (flags & 16) != 0) : 0;
    });
    reg(48, "HeapSize",
        [this](GuestCpu& c, U h, U, U p) { return ValidHeap(c, h) ? heap_.Size(p) : UINT32_MAX; });
    reg(49, "HeapFree", [this](GuestCpu& c, U h, U, U p) { return ValidHeap(c, h) && heap_.Free(p); });
    reg(33, "LocalAlloc",
        [this](U flags, U size) { return heap_.Alloc(size, (flags & LMEM_ZEROINIT) != 0); });
    reg(34, "LocalReAlloc", [this](U p, U size, U flags) {
        return heap_.ReAlloc(p, size, (flags & LMEM_ZEROINIT) != 0, !(flags & LMEM_MOVEABLE));
    });
    reg(35, "LocalSize", [this](U p) {
        auto n = heap_.Size(p);
        return n == UINT32_MAX ? 0 : n;
    });
    reg(36, "LocalFree", [this](U p) { return heap_.Free(p) ? 0 : p; });
    reg(1041, "malloc", [this](U n) { return heap_.Alloc(n); });
    reg(1054, "realloc", [this](U p, U n) {
        if (!p) return heap_.Alloc(n);
        if (n) return heap_.ReAlloc(p, n);
        heap_.Free(p);
        return 0u;
    });
    auto release = [this](U p) { heap_.Free(p); };
    reg(1018, "free", release);
    reg(1094, "delete", release);

    reg(532, "FindResourceW", [this](GuestCpu& c, U h, U name, U type) {
        auto base = ModuleBase(h);
        auto res = FindGuestResource(mem_, base, name, type);
        if (!res) {
            c.SetLastError(ERROR_RESOURCE_NAME_NOT_FOUND);
            return 0u;
        }
        std::lock_guard lock(mutex_);
        resources_[{base, res->data_va}] = res->size;
        return res->data_va;
    });
    for (bool size : {false, true}) {
        reg(size ? 534 : 533, size ? "SizeofResource" : "LoadResource", [this, size](GuestCpu& c, U h, U id) {
            auto base = ModuleBase(h);
            std::lock_guard lock(mutex_);
            auto it = resources_.find({base, id});
            if (it != resources_.end()) return size ? it->second : id;
            c.SetLastError(ERROR_INVALID_HANDLE);
            return 0u;
        });
    }
    auto bitmap = [this](GuestCpu& c, U h, U name) -> U {
        auto base = ModuleBase(h);
        auto res = FindGuestResource(mem_, base, name, 2 /*RT_BITMAP*/);
        if (!res || res->size < sizeof(BITMAPINFOHEADER)) {
            c.SetLastError(ERROR_RESOURCE_NAME_NOT_FOUND);
            return 0;
        }
        std::vector<BYTE> dib(res->size);
        if (!mem_.ReadBytes(res->data_va, dib.data(), dib.size())) {
            c.SetLastError(ERROR_NOACCESS);
            return 0;
        }
        BITMAPINFOHEADER hdr{};
        std::memcpy(&hdr, dib.data(), sizeof(hdr));
        if (hdr.biSize < sizeof(BITMAPINFOHEADER) || hdr.biSize > dib.size()) {
            c.SetLastError(ERROR_INVALID_DATA);
            return 0;
        }
        size_t colors = 0;
        if (hdr.biBitCount <= 8) colors = hdr.biClrUsed ? hdr.biClrUsed : (size_t{1} << hdr.biBitCount);
        else if (hdr.biCompression == BI_BITFIELDS) colors = 3;
        const size_t bits_off = size_t(hdr.biSize) + colors * sizeof(RGBQUAD);
        if (bits_off > dib.size()) {
            c.SetLastError(ERROR_INVALID_DATA);
            return 0;
        }
        HDC dc = GetDC(nullptr);
        HBITMAP bmp = CreateDIBitmap(dc, &hdr, CBM_INIT, dib.data() + bits_off,
                                     reinterpret_cast<const BITMAPINFO*>(dib.data()), DIB_RGB_COLORS);
        if (dc) ReleaseDC(nullptr, dc);
        if (!bmp) {
            c.SetLastError(GetLastError());
            return 0;
        }
        return static_cast<U>(reinterpret_cast<uintptr_t>(bmp));
    };
    reg(873, "LoadBitmapW", bitmap);
    reg(730, "LoadImageW", [this, bitmap](GuestCpu& c, U inst, U name, U type, int w, int h, U flags) {
        if (flags & LR_LOADFROMFILE) {
            auto image = LoadImageW(nullptr, Path(name).c_str(), type, w, h, flags);
            if (!image) c.SetLastError(GetLastError());
            return U(reinterpret_cast<uintptr_t>(image));
        }
        if (type != IMAGE_BITMAP) return 0u;
        auto handle = bitmap(c, inst, name);
        if (!handle || (!w && !h && !(flags & LR_CREATEDIBSECTION))) return handle;
        auto src = reinterpret_cast<HANDLE>(intptr_t(int32_t(handle)));
        auto image = CopyImage(src, type, w, h, flags);
        if (src != image) DeleteObject(src);
        return U(reinterpret_cast<uintptr_t>(image));
    });
    reg(874, "LoadStringW", [this](GuestCpu& c, U h, U id, U dst, U cap) {
        auto base = ModuleBase(h);
        U direct{};
        auto str = LoadGuestString(mem_, base, id, 0, &direct);
        if (!str) {
            c.SetLastError(ERROR_RESOURCE_NAME_NOT_FOUND);
            return 0u;
        }
        if (!dst || !cap) return direct;
        // CE6 counts the terminator in the buffered result.
        str->resize(std::min(str->size(), size_t(cap - 1)));
        U n = U(str->size() + 1);
        return mem_.WriteBytes(dst, str->c_str(), 2 * n) ? n : 0;
    });
    reg(717, "GetVersionExW", [this](GuestCpu& c, U dst) {
        U info[71]{0, 6, 0, 0, 3};
        if (!mem_.ReadBytes(dst, info, 4) || (info[0] != 276 && info[0] != 284)) {
            c.SetLastError(ERROR_INVALID_PARAMETER);
            return false;
        }
        return mem_.WriteBytes(dst, info, info[0]);
    });
    reg(542, "GetSystemInfo", [this](GuestCpu& c, U dst) {
        U info[]{5, 4096, 65536, 0x7fffffff, 1, 1, 2577, 65536, 0};
        if (!mem_.WriteBytes(dst, info, sizeof info)) c.SetLastError(ERROR_NOACCESS);
    });
    reg(89, "SystemParametersInfoW", [this](GuestCpu& c, U action, U bytes, U dst, U) {
        if (action == SPI_GETWORKAREA) {
            RECT area{};
            int vw = 0, vh = 0;
            if (gui_->VirtualScreen(vw, vh)) {
                area = {0, 0, vw, vh};
            } else if (!SystemParametersInfoW(SPI_GETWORKAREA, 0, &area, 0)) {
                area = {0, 0, GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN)};
            }
            return mem_.WriteBytes(dst, &area, sizeof area);
        }
        std::wstring_view s = action == 257 ? L"PocketPC" : L"WCECL x64";
        auto need = (s.size() + 1) * 2;
        if ((action != 257 && action != 258) || bytes < need) {
            c.SetLastError(ERROR_INVALID_PARAMETER);
            return false;
        }
        return mem_.WriteBytes(dst, s.data(), need);
    });
}
} // namespace wcecl
