#include "hle_gui_state.h"
#include "abi_marshal.h"
#include "guest_rsrc.h"
#include "hle_handle.h"
#include "wce_vfs_x64.h"
#include <windows.h>
#include <algorithm>
#include <atomic>
#include <map>
#include <set>

namespace wcecl {
namespace {
using U = uint32_t;
constexpr U process_heap = 0x50000001;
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
        std::wstring raw = path ? ReadWide(mem_, path) : std::wstring{};
        if (raw.empty()) raw = L"\\";
        auto r = Vfs().Resolve(raw, VfsIntent::Lookup);
        if (r.win32Error != ERROR_SUCCESS) {
            c.SetLastError(r.win32Error);
            return false;
        }
        if (r.isSynthetic && r.hostPath.empty()) {
            c.SetLastError(ERROR_PATH_NOT_FOUND);
            return false;
        }
        ULARGE_INTEGER avail{}, total{}, freeBytes{};
        BOOL ok = GetDiskFreeSpaceExW(r.hostPath.c_str(), &avail, &total, &freeBytes);
        if (!ok && r.isMountPoint && r.hostPath.size() >= 2 && r.hostPath[1] == L':') {
            wchar_t volRoot[4] = {r.hostPath[0], L':', L'\\', L'\0'};
            ok = GetDiskFreeSpaceExW(volRoot, &avail, &total, &freeBytes);
        }
        if (!ok) {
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
    reg(514, "SetThreadPriority", [this, threadHandle](GuestCpu& c, U id, int level) {
        int host_priority;
        switch (level) {
        case 0: host_priority = THREAD_PRIORITY_TIME_CRITICAL; break;
        case 1: host_priority = THREAD_PRIORITY_HIGHEST; break;
        case 2: host_priority = THREAD_PRIORITY_ABOVE_NORMAL; break;
        case 3: host_priority = THREAD_PRIORITY_NORMAL; break;
        case 4: host_priority = THREAD_PRIORITY_BELOW_NORMAL; break;
        case 5:
        case 6: host_priority = THREAD_PRIORITY_LOWEST; break;
        case 7: host_priority = THREAD_PRIORITY_IDLE; break;
        default:
            c.SetLastError(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        auto h = Lookup(id);
        if (!::SetThreadPriority(threadHandle(id, h), host_priority)) {
            c.SetLastError(::GetLastError());
            return FALSE;
        }
        return TRUE;
    });
    reg(515, "GetThreadPriority", [this, threadHandle](GuestCpu& c, U id) -> int {
        auto h = Lookup(id);
        const int priority = ::GetThreadPriority(threadHandle(id, h));
        if (priority == THREAD_PRIORITY_ERROR_RETURN) {
            c.SetLastError(::GetLastError());
            return priority;
        }
        if (priority >= THREAD_PRIORITY_TIME_CRITICAL) return 0;
        if (priority >= THREAD_PRIORITY_HIGHEST) return 1;
        if (priority >= THREAD_PRIORITY_ABOVE_NORMAL) return 2;
        if (priority == THREAD_PRIORITY_NORMAL) return 3;
        if (priority == THREAD_PRIORITY_BELOW_NORMAL) return 4;
        if (priority == THREAD_PRIORITY_LOWEST) return 5;
        if (priority <= THREAD_PRIORITY_IDLE) return 7;
        return priority > THREAD_PRIORITY_NORMAL ? 2 : 5;
    });
    reg(213, "GetSystemDefaultLCID", [] { return GetSystemDefaultLCID(); });
    reg(215, "GetUserDefaultLCID", [] { return GetUserDefaultLCID(); });
    reg(211, "GetSystemDefaultLangID", [] { return GetSystemDefaultLangID(); });
    reg(212, "GetUserDefaultLangID", [] { return GetUserDefaultLangID(); });
    reg(186, "GetACP", [] { return GetACP(); });
    reg(187, "GetOEMCP", [] { return GetOEMCP(); });

    struct HeapRegistry {
        std::mutex mutex;
        U next = process_heap;
        std::map<U, std::set<U>> owned;
    };
    auto heaps = std::make_shared<HeapRegistry>();
    reg(44, "HeapCreate", [heaps](U, U, U) {
        std::lock_guard lock(heaps->mutex);
        U id = ++heaps->next;
        heaps->owned.try_emplace(id);
        return id;
    });
    reg(45, "HeapDestroy", [this, heaps](GuestCpu& c, U h) {
        std::lock_guard lock(heaps->mutex);
        auto it = heaps->owned.find(h);
        if (it == heaps->owned.end()) {
            c.SetLastError(ERROR_INVALID_HANDLE);
            return false;
        }
        for (U p : it->second) heap_.Free(p);
        heaps->owned.erase(it);
        return true;
    });
    reg(50, "GetProcessHeap", [] { return process_heap; });
    reg(46, "HeapAlloc", [this, heaps](GuestCpu& c, U h, U flags, U size) -> U {
        std::lock_guard lock(heaps->mutex);
        if (h != process_heap && !heaps->owned.contains(h)) {
            c.SetLastError(ERROR_INVALID_HANDLE);
            return 0;
        }
        const U p = heap_.Alloc(size, (flags & 8) != 0);
        if (p) {
            for (auto& entry : heaps->owned) entry.second.erase(p);
            if (h != process_heap) heaps->owned[h].insert(p);
        }
        return p;
    });
    reg(47, "HeapReAlloc", [this, heaps](GuestCpu& c, U h, U flags, U p, U size) -> U {
        std::lock_guard lock(heaps->mutex);
        if (h != process_heap && !heaps->owned.contains(h)) {
            c.SetLastError(ERROR_INVALID_HANDLE);
            return 0;
        }
        bool tracked = false;
        for (const auto& entry : heaps->owned) {
            if (entry.second.contains(p)) {
                tracked = true;
                break;
            }
        }
        const U result = heap_.ReAlloc(p, size, (flags & 8) != 0, (flags & 16) != 0);
        if (result) {
            for (auto& entry : heaps->owned) entry.second.erase(p);
            if (tracked && h != process_heap) heaps->owned[h].insert(result);
        }
        return result;
    });
    reg(48, "HeapSize", [this, heaps](GuestCpu& c, U h, U, U p) -> U {
        std::lock_guard lock(heaps->mutex);
        if (h != process_heap && !heaps->owned.contains(h)) {
            c.SetLastError(ERROR_INVALID_HANDLE);
            return UINT32_MAX;
        }
        const U size = heap_.Size(p);
        if (size == UINT32_MAX && p) {
            for (auto& entry : heaps->owned) entry.second.erase(p);
        }
        return size;
    });
    reg(49, "HeapFree", [this, heaps](GuestCpu& c, U h, U, U p) {
        std::lock_guard lock(heaps->mutex);
        if (h != process_heap && !heaps->owned.contains(h)) {
            c.SetLastError(ERROR_INVALID_HANDLE);
            return false;
        }
        if (!heap_.Free(p)) return false;
        for (auto& entry : heaps->owned) entry.second.erase(p);
        return true;
    });
    auto rng_state = std::make_shared<std::atomic<U>>(GetTickCount() ^ 0x9E3779B9u);
    reg(80, "Random", [rng_state]() {
        U x = rng_state->load(std::memory_order_relaxed);
        for (;;) {
            U y = x ? x : 0x6D2B79F5u;
            y ^= y << 13;
            y ^= y >> 17;
            y ^= y << 5;
            if (rng_state->compare_exchange_weak(x, y, std::memory_order_relaxed)) return y;
        }
    });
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
    reg(1041, "malloc", [this](U n) { return heap_.Alloc(n, true); });
    reg(1054, "realloc", [this](U p, U n) {
        if (!p) return heap_.Alloc(n, true);
        if (n) return heap_.ReAlloc(p, n, true);
        heap_.Free(p);
        return 0u;
    });
    auto release = [this](U p) { heap_.Free(p); };
    auto alloc_new = [this](U n) { return heap_.Alloc(n ? n : 1u, true); };
    reg(1018, "free", release);
    reg(1094, "delete", release);
    reg(1095, "new", alloc_new);
    reg(1646, "??2@YAPAXIABUnothrow_t@std@@@Z", alloc_new);
    reg(1662, "??3@YAXPAXABUnothrow_t@std@@@Z", release);
    reg(1232, "DisableThreadLibraryCalls", [](U) { return 1; });
    reg(1758, "IsProcessorFeaturePresent", [](U feature) {
        // Report ARMv4T baseline capabilities cleanly (no VFP/NEON/WMMX).
        constexpr U kPfArmV4 = 0x80000001u;
        constexpr U kPfArmThumb = 0x80000005u;
        return (feature == kPfArmV4 || feature == kPfArmThumb) ? 1 : 0;
    });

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
    auto bitmap = [this](GuestCpu& c, U h, U name, bool map_3d) -> U {
        SetLastError(0);
        HBITMAP bmp = LoadGuestDibResource(mem_, ModuleBase(h), name, map_3d);
        if (!bmp) {
            DWORD err = GetLastError();
            c.SetLastError(err ? err : ERROR_RESOURCE_NAME_NOT_FOUND);
            return 0;
        }
        return static_cast<U>(reinterpret_cast<uintptr_t>(bmp));
    };
    reg(873, "LoadBitmapW", [bitmap](GuestCpu& c, U h, U name) { return bitmap(c, h, name, false); });
    reg(730, "LoadImageW", [this, bitmap](GuestCpu& c, U inst, U name, U type, int w, int h, U flags) {
        if (flags & LR_LOADFROMFILE) {
            auto image = LoadImageW(nullptr, Path(name).c_str(), type, w, h, flags);
            if (!image) c.SetLastError(GetLastError());
            return U(reinterpret_cast<uintptr_t>(image));
        }
        if (type == IMAGE_ICON || type == IMAGE_CURSOR) {
            if (!inst) {
                ResourceName r(mem_, name);
                auto image = LoadImageW(nullptr, r, type, w, h, flags);
                if (!image) c.SetLastError(GetLastError());
                return U(reinterpret_cast<uintptr_t>(image));
            }
            auto icon = LoadGuestIconResource(mem_, ModuleBase(inst), name, type == IMAGE_ICON, w, h, flags);
            if (!icon) c.SetLastError(ERROR_RESOURCE_NAME_NOT_FOUND);
            return U(reinterpret_cast<uintptr_t>(icon));
        }
        if (type != IMAGE_BITMAP) return 0u;
        auto handle = bitmap(c, inst, name, (flags & LR_LOADMAP3DCOLORS) != 0);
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
        U info[71]{};
        if (!mem_.ReadBytes(dst, info, 4) || (info[0] != 276 && info[0] != 284)) {
            c.SetLastError(ERROR_INVALID_PARAMETER);
            return false;
        }
        info[1] = config_.os_major;
        info[2] = config_.os_minor;
        info[3] = config_.os_build;
        info[4] = config_.os_platform_id;
        if (!config_.os_csd.empty()) {
            auto* csd = reinterpret_cast<wchar_t*>(&info[5]);
            const size_t n = std::min<size_t>(config_.os_csd.size(), 127);
            std::memcpy(csd, config_.os_csd.data(), n * sizeof(wchar_t));
            csd[n] = L'\0';
        }
        return mem_.WriteBytes(dst, info, info[0]);
    });
    reg(542, "GetSystemInfo", [this](GuestCpu& c, U dst) {
        U info[]{5, 4096, 65536, 0x7fffffff, 1, 1, 2577, 65536, 0};
        if (!mem_.WriteBytes(dst, info, sizeof info)) c.SetLastError(ERROR_NOACCESS);
    });
    reg(89, "SystemParametersInfoW", [this](GuestCpu& c, U action, U param, U dst, U) {
        auto write_str = [&](const std::wstring& s, bool chars_unit) {
            const size_t cap_bytes = chars_unit ? size_t(param) * sizeof(wchar_t) : size_t(param);
            const size_t need_bytes = (s.size() + 1) * sizeof(wchar_t);
            if (!dst || cap_bytes < need_bytes) {
                c.SetLastError(ERROR_INSUFFICIENT_BUFFER);
                return false;
            }
            return mem_.WriteBytes(dst, s.c_str(), need_bytes);
        };
        auto read_u32 = [&](U& out) { return dst && mem_.ReadBytes(dst, &out, 4); };
        auto write_u32 = [&](U val) { return dst && mem_.WriteBytes(dst, &val, 4); };
        switch (action) {
        case SPI_GETWORKAREA: {
            RECT area{};
            int vw = 0, vh = 0;
            if (gui_->VirtualScreen(vw, vh)) {
                area = {0, 0, vw, vh};
            } else if (!SystemParametersInfoW(SPI_GETWORKAREA, 0, &area, 0)) {
                area = {0, 0, GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN)};
            }
            return dst && mem_.WriteBytes(dst, &area, sizeof area);
        }
        case 225: { // SPI_GETSIPINFO
            U raw[12]{};
            if (!dst || !mem_.ReadBytes(dst, raw, 4) || raw[0] < 48) {
                c.SetLastError(ERROR_INVALID_PARAMETER);
                return false;
            }
            RECT area{};
            int vw = 0, vh = 0;
            if (gui_->VirtualScreen(vw, vh)) {
                area = {0, 0, vw, vh};
            } else if (!SystemParametersInfoW(SPI_GETWORKAREA, 0, &area, 0)) {
                area = {0, 0, GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN)};
            }
            raw[1] = 0; // SIPF_OFF
            raw[2] = U(area.left);
            raw[3] = U(area.top);
            raw[4] = U(area.right);
            raw[5] = U(area.bottom);
            raw[6] = 0;
            raw[7] = U(area.bottom);
            raw[8] = U(area.right);
            raw[9] = U(area.bottom);
            return mem_.WriteBytes(dst, raw, sizeof(raw));
        }
        case 251: { // SPI_SETBATTERYIDLETIMEOUT
            if (param) battery_idle_timeout_.store(param, std::memory_order_relaxed);
            else if (U v{}; read_u32(v) && v) battery_idle_timeout_.store(v, std::memory_order_relaxed);
            return true;
        }
        case 252: // SPI_GETBATTERYIDLETIMEOUT
            return write_u32(battery_idle_timeout_.load(std::memory_order_relaxed));
        case 253: { // SPI_SETEXTERNALIDLETIMEOUT
            if (param) external_idle_timeout_.store(param, std::memory_order_relaxed);
            else if (U v{}; read_u32(v) && v) external_idle_timeout_.store(v, std::memory_order_relaxed);
            return true;
        }
        case 254: // SPI_GETEXTERNALIDLETIMEOUT
            return write_u32(external_idle_timeout_.load(std::memory_order_relaxed));
        case 255: { // SPI_SETWAKEUPIDLETIMEOUT
            if (param) wakeup_idle_timeout_.store(param, std::memory_order_relaxed);
            else if (U v{}; read_u32(v) && v) wakeup_idle_timeout_.store(v, std::memory_order_relaxed);
            return true;
        }
        case 256: // SPI_GETWAKEUPIDLETIMEOUT
            return write_u32(wakeup_idle_timeout_.load(std::memory_order_relaxed));
        case 257: // SPI_GETPLATFORMTYPE
            return write_str(config_.platform_type,
                             config_.platform_type_unit == wce_cfg::SpiBufferUnit::Chars);
        case 258: // SPI_GETOEMINFO
            return write_str(config_.oem_info, false);
        case 260: // SPI_GETPLATFORMNAME
            return write_str(config_.platform_name, false);
        case 262: // SPI_GETPLATFORMMANUFACTURER
            return write_str(config_.platform_manufacturer, false);
        default:
            c.SetLastError(ERROR_INVALID_PARAMETER);
            return false;
        }
    });
}
} // namespace wcecl
