#include "hle_gui_state.h"
#include "guest_dpa_dsa.h"
#include "hle_handle.h"

#include <shellapi.h>
#include <shlwapi.h>
#include <algorithm>
#include <array>

namespace wcecl {
namespace {

bool Fail(GuestCpu& cpu, U code = ERROR_INVALID_PARAMETER) {
    cpu.SetLastError(code);
    return false;
}

struct SipInfo {
    U size, flags;
    RECT desktop, rect;
};
struct ImInfo {
    wchar_t name[MAX_PATH];
    GUID id;
};
struct WagInfo {
    U size, flags, owner, status, brush, height, width;
    BYTE horizontal, vertical, padding[2];
};
struct Gesture32 {
    U size, flags, id, target;
    POINTS location;
    U instance, sequence, reserved;
    uint64_t arguments;
    U extra, padding;
};
static_assert(sizeof(SipInfo) == 40 && sizeof(ImInfo) == 536);
static_assert(sizeof(WagInfo) == 32 && sizeof(Gesture32) == 48);

struct InputState {
    std::mutex mutex;
    U flags = 2;
    HWND notify{};
    std::optional<RECT> rect;
    GUID id{0x42429667, 0xae04, 0x11d0, {0xa4, 0xf8, 0, 0xaa, 0, 0xa7, 0x49, 0xb9}};
    std::map<HWND, WagInfo> windows;
};

constexpr U vertical = 2, horizontal = 4, lockAxes = 8, ignorePan = 16, ignoreScroll = 32;

GESTURECONFIG PanConfig(U flags) {
    GESTURECONFIG config{GID_PAN, 0, 0};
    if (!flags || (flags & ignorePan)) {
        config.dwBlock = GC_PAN;
        return config;
    }
    config.dwWant = GC_PAN;
    if (!(flags & (vertical | horizontal))) flags |= vertical | horizontal;
    if (flags & vertical) config.dwWant |= GC_PAN_WITH_SINGLE_FINGER_VERTICALLY;
    if (flags & horizontal) config.dwWant |= GC_PAN_WITH_SINGLE_FINGER_HORIZONTALLY;
    if (flags & lockAxes) config.dwWant |= GC_PAN_WITH_GUTTER;
    if (!(flags & ignoreScroll)) config.dwWant |= GC_PAN_WITH_INERTIA;
    return config;
}

U PanFlags(HWND window) {
    GESTURECONFIG config{GID_PAN, 0, 0};
    UINT count = 1;
    if (!GetGestureConfig(window, 0, 0, &count, &config, sizeof config)) return 0;
    if (config.dwBlock & GC_PAN) return ignorePan;
    U flags = 0;
    if (config.dwWant & GC_PAN_WITH_SINGLE_FINGER_VERTICALLY) flags |= vertical;
    if (config.dwWant & GC_PAN_WITH_SINGLE_FINGER_HORIZONTALLY) flags |= horizontal;
    if (config.dwWant & GC_PAN_WITH_GUTTER) flags |= lockAxes;
    if (!(config.dwWant & GC_PAN_WITH_INERTIA)) flags |= ignoreScroll;
    return flags;
}

} // namespace

void MinimalHle::RegisterCoreDllShellDpa() {
    // RegisterShellControls already publishes @295, @481-482, @487-489,
    // @738-769 (including the GUI's HIMAGELIST table), and the basic array APIs.
    // RegisterCommCtrlExt publishes the shared sort/search/clone/callback handlers.
    // Keep those original entry points so handles and guest callbacks interoperate.
    auto reg = [this](uint16_t ord, const char* name, auto fn) {
        loader_.RegisterFunction(ord, name, [this, api = BindApi(fn)](GuestCpu& cpu) {
            WithGuiContext(*gui_, cpu, api);
        });
    };
    // All these aliases have at most four arguments, entirely in r0-r3.
    auto forward = [this, reg](uint16_t ord, const char* name, const wchar_t* dll, U target) {
        reg(ord, name, [this, dll, target](GuestCpu& cpu, U a, U b, U c, U d) -> U {
            const U entry = loader_.GetProcAddress(loader_.FindModule(dll), target);
            U result{};
            if (!entry || cpu.CallGuest(entry, {a, b, c, d}, &result) != StopReason::ReturnSentinel)
                return 0;
            return result;
        });
    };
    forward(483, "SHAddToRecentDocs", L"ceshell.dll", 19);
    forward(484, "SHCreateShortcut", L"ceshell.dll", 17);
    forward(485, "SHGetShortcutTarget", L"ceshell.dll", 18);
    forward(1488, "SHCreateShortcutEx", L"ceshell.dll", 85);
    forward(1865, "DSA_SetRange", L"commctrl.dll", 58);

    reg(480, "ShellExecuteEx", [this](GuestCpu& cpu, U p) {
        struct Execute32 {
            U size, mask, owner, verb, file, params, directory;
            int show;
            U instance, pidl, className, classKey, hotkey, icon, process;
        } in{};
        static_assert(sizeof in == 60);
        if (!p || !mem_.ReadBytes(p, &in, sizeof in) || in.size < sizeof in || !in.file)
            return Fail(cpu);
        // PIDLs and registry keys cannot be passed directly to the host shell.
        if (in.mask & (SEE_MASK_IDLIST | (SEE_MASK_CLASSKEY & ~SEE_MASK_CLASSNAME)))
            return Fail(cpu, ERROR_NOT_SUPPORTED);
        auto file = Path(in.file);
        if (file.empty()) return Fail(cpu, ERROR_FILE_NOT_FOUND);
        auto dir = in.directory ? Path(in.directory) : std::wstring{};
        auto verb = ReadWide(mem_, in.verb);
        auto args = ReadWide(mem_, in.params);
        auto cls = ReadWide(mem_, in.className);
        SHELLEXECUTEINFOW host{};
        host.cbSize = sizeof host;
        host.fMask = in.mask;
        host.hwnd = Win(in.owner);
        host.lpVerb = in.verb ? verb.c_str() : nullptr;
        host.lpFile = file.c_str();
        host.lpParameters = in.params ? args.c_str() : nullptr;
        host.lpDirectory = dir.empty() ? nullptr : dir.c_str();
        host.lpClass = in.className ? cls.c_str() : nullptr;
        host.nShow = in.show;
        host.dwHotKey = in.hotkey;
        host.hIcon = ToHostHandle<HANDLE>(in.icon);
        const BOOL ok = ShellExecuteExW(&host);
        if (!ok) cpu.SetLastError(GetLastError());
        in.instance = ToGuestHandle(host.hInstApp);
        in.process = host.hProcess ? Insert(std::make_shared<Handle>(host.hProcess)) : 0;
        if (!mem_.WriteBytes(p, &in, sizeof in)) {
            if (in.process) {
                std::lock_guard lock(mutex_);
                handles_.erase(in.process);
            }
            return Fail(cpu);
        }
        return ok != FALSE;
    });
    reg(573, "ExtractResource", [this](GuestCpu& cpu, U file, U name, U type) -> U {
        auto path = Path(file);
        if (path.empty()) return Fail(cpu);
        ResourceName res(mem_, name), kind(mem_, type);
        HMODULE module = LoadLibraryExW(path.c_str(), nullptr, LOAD_LIBRARY_AS_DATAFILE);
        if (!module) return Fail(cpu, GetLastError());
        U out{};
        if (auto entry = FindResourceW(module, res, kind)) {
            U size = SizeofResource(module, entry);
            auto loaded = LoadResource(module, entry);
            auto bytes = loaded ? LockResource(loaded) : nullptr;
            if (bytes && size) {
                out = heap_.Alloc(size);
                if (out && !mem_.WriteBytes(out, bytes, size)) {
                    heap_.Free(out);
                    out = 0;
                }
            }
        }
        FreeLibrary(module);
        return out;
    });
    reg(727, "ExtractIconExW", [this](GuestCpu& cpu, U file, int index, U large, U smallOut, U count) -> U {
        auto path = Path(file);
        if (path.empty()) return Fail(cpu);
        if (index == -1 && !large && !smallOut)
            return ExtractIconExW(path.c_str(), index, nullptr, nullptr, 0);
        if (count > 65536) return Fail(cpu);
        std::vector<HICON> big(large ? count : 0), little(smallOut ? count : 0);
        U result = ExtractIconExW(path.c_str(), index, large ? big.data() : nullptr,
                                  smallOut ? little.data() : nullptr, count);
        if (result == UINT_MAX) return result;
        auto copy = [this, result](U dst, const std::vector<HICON>& icons) {
            for (U i = 0; i < std::min<size_t>(result, icons.size()); ++i) {
                U icon = ToGuestHandle(icons[i]);
                if (dst > UINT_MAX - i * 4 || !mem_.WriteBytes(dst + i * 4, &icon, 4)) return false;
            }
            return true;
        };
        if (!copy(large, big) || !copy(smallOut, little)) {
            for (auto icon : big) if (icon) DestroyIcon(icon);
            for (auto icon : little) if (icon) DestroyIcon(icon);
            return Fail(cpu);
        }
        return result;
    });
    reg(1977, "SHLoadIndirectString", [this](U source, U out, U cap, U) -> HRESULT {
        if (!source || !out || !cap) return E_INVALIDARG;
        auto text = ReadWide(mem_, source);
        // Resolve only the module path, leaving the resource index and any
        // version suffix intact. Environment-variable syntax belongs to shlwapi.
        const auto comma = text.rfind(L',');
        if (text.starts_with(L"@") && comma != std::wstring::npos && comma > 1 &&
            text.find(L'%') == std::wstring::npos && !text.starts_with(L"@{")) {
            const auto module = text.substr(1, comma - 1);
            const U bytes = U((module.size() + 1) * sizeof(wchar_t));
            const U tmp = heap_.Alloc(bytes);
            if (!tmp) return E_OUTOFMEMORY;
            auto path = mem_.WriteBytes(tmp, module.c_str(), bytes) ? Path(tmp) : std::wstring{};
            heap_.Free(tmp);
            if (!path.empty()) text.replace(1, comma - 1, path);
        }
        std::vector<wchar_t> buffer(std::min(cap, 65536u));
        HRESULT hr = SHLoadIndirectString(text.c_str(), buffer.data(), U(buffer.size()), nullptr);
        if (SUCCEEDED(hr) && !mem_.WriteBytes(out, buffer.data(), (wcslen(buffer.data()) + 1) * 2))
            return E_POINTER;
        return hr;
    });

    reg(1839, "DPA_Clone", [this](U src, U dst) -> U {
        GuestDpaHeader a{};
        if (!src || !mem_.ReadBytes(src, &a, sizeof a) || a.count < 0 || a.count > a.alloc ||
            a.grow <= 0 || (a.count && !a.items_va)) return 0;
        if (src == dst) return src;
        const U copy = dst ? dst : GuestDpaCreateEx(mem_, heap_, a.grow, a.hheap);
        if (!copy) return 0;
        // Reserve once by setting the last element, then overwrite the prefix.
        bool ok = !a.count || GuestDpaSetPtr(mem_, heap_, copy, a.count - 1, 0);
        GuestDpaHeader b{};
        ok = ok && mem_.ReadBytes(copy, &b, sizeof b);
        std::array<U, 256> chunk{};
        for (U i = 0; ok && i < U(a.count);) {
            const U n = std::min(256u, U(a.count) - i);
            ok = uint64_t(a.items_va) + 4ull * (i + n) <= (1ull << 32) &&
                 mem_.ReadBytes(a.items_va + i * 4, chunk.data(), n * 4) &&
                 mem_.WriteBytes(b.items_va + i * 4, chunk.data(), n * 4);
            i += n;
        }
        b.count = a.count;
        if (ok && mem_.WriteBytes(copy, &b, sizeof b)) return copy;
        if (!dst) GuestDpaDestroy(mem_, heap_, copy);
        return 0;
    });
    reg(1844, "DPA_EnumCallback", [this](GuestCpu& cpu, U h, U callback, U data) {
        GuestDpaHeader a{};
        for (int i = 0; callback && h && mem_.ReadBytes(h, &a, sizeof a) &&
             i < a.count && a.count <= a.alloc; ++i) {
            U next{};
            if (cpu.CallGuest(callback, {GuestDpaGetPtr(mem_, h, i), data}, &next) !=
                StopReason::ReturnSentinel || !next) break;
        }
    });
    reg(1861, "DSA_Grow", [this](U h, int extra) {
        GuestDsaHeader a{};
        if (!h || extra <= 0 || !mem_.ReadBytes(h, &a, sizeof a) || a.count < 0 ||
            a.alloc < a.count || a.item_size <= 0 || a.grow <= 0) return false;
        const uint64_t need = uint64_t(a.count) + extra;
        if (need <= U(a.alloc)) return true;
        const auto capacity = (need + a.grow - 1) / a.grow * a.grow;
        if (capacity > INT_MAX || capacity > UINT_MAX / U(a.item_size)) return false;
        U bytes = U(capacity * a.item_size);
        a.data_va = a.data_va ? heap_.ReAlloc(a.data_va, bytes, true) : heap_.Alloc(bytes, true);
        a.alloc = int(capacity);
        return a.data_va && mem_.WriteBytes(h, &a, sizeof a);
    });

    auto state = std::make_shared<InputState>();
    reg(1169, "SipStatus", [] { return 1u; });
    reg(1170, "SipRegisterNotification", [state](GuestCpu& cpu, U h) {
        if (!IsWindow(Win(h))) return Fail(cpu, ERROR_INVALID_WINDOW_HANDLE);
        std::lock_guard lock(state->mutex);
        state->notify = Win(h);
        return true;
    });
    reg(1171, "SipShowIM", [state](GuestCpu& cpu, U on) {
        if (on > 1) return Fail(cpu);
        std::lock_guard lock(state->mutex);
        state->flags = (state->flags & ~1u) | on;
        return true;
    });
    reg(1172, "SipGetInfo", [this, state](GuestCpu& cpu, U p) {
        SipInfo info{};
        if (!p || !mem_.ReadBytes(p, &info.size, 4) || info.size < sizeof info) return Fail(cpu);
        int w{}, h{};
        if (gui_->VirtualScreen(w, h)) SetRect(&info.desktop, 0, 0, w, h);
        else if (!SystemParametersInfoW(SPI_GETWORKAREA, 0, &info.desktop, 0))
            SetRect(&info.desktop, 0, 0, GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN));
        {
            std::lock_guard lock(state->mutex);
            info.flags = state->flags;
            info.rect = state->rect.value_or(RECT{0, info.desktop.bottom, info.desktop.right, info.desktop.bottom});
        }
        U zero{};
        return mem_.WriteBytes(p, &info, sizeof info) &&
               (info.size < 48 || mem_.WriteBytes(p + 40, &zero, 4));
    });
    reg(1173, "SipSetInfo", [this, state](GuestCpu& cpu, U p) {
        SipInfo info{};
        if (!p || !mem_.ReadBytes(p, &info, sizeof info) || info.size < sizeof info) return Fail(cpu);
        std::lock_guard lock(state->mutex);
        state->flags = info.flags & 7;
        state->rect = info.rect;
        return true;
    });
    reg(1174, "SipEnumIM", [this, state](GuestCpu& cpu, U callback) -> U {
        if (!callback) return 1;
        ImInfo info{L"Keyboard", {}};
        {
            std::lock_guard lock(state->mutex);
            info.id = state->id;
        }
        U p = heap_.Alloc(sizeof info);
        if (!p) return Fail(cpu, ERROR_OUTOFMEMORY);
        bool ok = mem_.WriteBytes(p, &info, sizeof info) &&
                  cpu.CallGuest(callback, {p}) == StopReason::ReturnSentinel;
        heap_.Free(p);
        return ok;
    });
    reg(1175, "SipGetCurrentIM", [this, state](GuestCpu& cpu, U p) {
        std::lock_guard lock(state->mutex);
        return (p && mem_.WriteBytes(p, &state->id, sizeof(GUID))) || Fail(cpu);
    });
    reg(1176, "SipSetCurrentIM", [this, state](GuestCpu& cpu, U p) {
        GUID id{};
        if (!p || !mem_.ReadBytes(p, &id, sizeof id)) return Fail(cpu);
        std::lock_guard lock(state->mutex);
        state->id = id;
        return true;
    });
    reg(1214, "SipSetDefaultRect", [this, state](GuestCpu& cpu, U p) {
        RECT rect{};
        if (!p || !mem_.ReadBytes(p, &rect, sizeof rect)) return Fail(cpu);
        std::lock_guard lock(state->mutex);
        state->rect = rect;
        return true;
    });

    auto lookup = [state](HWND window) {
        std::lock_guard lock(state->mutex);
        auto it = state->windows.find(window);
        return it == state->windows.end() ? WagInfo{} : it->second;
    };
    reg(2869, "GetWindowAutoGesture", [this, lookup](GuestCpu& cpu, U h, U p) {
        if (!IsWindow(Win(h))) return Fail(cpu, ERROR_INVALID_WINDOW_HANDLE);
        if (!p || ReadGui<U>(mem_, p) != sizeof(WagInfo)) return Fail(cpu);
        WagInfo info = lookup(Win(h));
        if (!info.size) {
            info.size = sizeof info;
            info.flags = PanFlags(Win(h));
        }
        return mem_.WriteBytes(p, &info, sizeof info);
    });
    reg(2870, "SetWindowAutoGesture", [this, state](GuestCpu& cpu, U h, U p) {
        if (!IsWindow(Win(h))) return Fail(cpu, ERROR_INVALID_WINDOW_HANDLE);
        WagInfo info{};
        if (!p || !mem_.ReadBytes(p, &info, sizeof info) || info.size != sizeof info) return Fail(cpu);
        auto config = PanConfig(info.flags);
        if (!SetGestureConfig(Win(h), 0, 1, &config, sizeof config)) return Fail(cpu, GetLastError());
        std::lock_guard lock(state->mutex);
        std::erase_if(state->windows, [](const auto& entry) { return !IsWindow(entry.first); });
        state->windows[Win(h)] = info;
        return true;
    });
    reg(2871, "GetAnimateMessageInfo", [this, lookup](GuestCpu& cpu, U h, U id, U pos, U p) {
        if (!IsWindow(Win(h))) return Fail(cpu, ERROR_INVALID_WINDOW_HANDLE);
        if (!p || ReadGui<U>(mem_, p) != 16) return Fail(cpu);
        auto info = lookup(Win(h));
        SCROLLINFO v{}, x{};
        v.cbSize = x.cbSize = sizeof v;
        v.fMask = x.fMask = SIF_POS;
        BOOL hasV = GetScrollInfo(Win(h), SB_VERT, &v);
        BOOL hasX = GetScrollInfo(Win(h), SB_HORZ, &x);
        U out[]{16, id, U(short(HIWORD(pos))), U(short(LOWORD(pos)))};
        if (hasV || hasX) {
            out[2] = hasV ? U(v.nPos) * std::max(info.height, 1u) : 0;
            out[3] = hasX ? U(x.nPos) * std::max(info.width, 1u) : 0;
        }
        return mem_.WriteBytes(p, out, sizeof out);
    });
    reg(2924, "CloseGestureInfoHandle", [](GuestCpu& cpu, U h) {
        if (!h) return Fail(cpu, ERROR_INVALID_HANDLE);
        return CloseGestureInfoHandle(ToHostHandle<HGESTUREINFO>(h)) || Fail(cpu, GetLastError());
    });
    reg(2925, "GetGestureInfo", [this](GuestCpu& cpu, U h, U p) {
        if (!h || !p || ReadGui<U>(mem_, p) != sizeof(Gesture32)) return Fail(cpu);
        GESTUREINFO host{};
        host.cbSize = sizeof host;
        if (!GetGestureInfo(ToHostHandle<HGESTUREINFO>(h), &host)) return Fail(cpu, GetLastError());
        Gesture32 info{sizeof(Gesture32), host.dwFlags, host.dwID, ToGuestHandle(host.hwndTarget),
                       host.ptsLocation, host.dwInstanceID, host.dwSequenceID, 0,
                       host.ullArguments, host.cbExtraArgs, 0};
        return mem_.WriteBytes(p, &info, sizeof info);
    });
    reg(2926, "GetGestureExtraArguments", [this](GuestCpu& cpu, U h, U bytes, U p) {
        if (!h) return Fail(cpu, ERROR_INVALID_HANDLE);
        if ((bytes && !p) || bytes > (16u << 20)) return Fail(cpu);
        std::vector<BYTE> data(static_cast<size_t>(bytes));
        if (!GetGestureExtraArgs(ToHostHandle<HGESTUREINFO>(h), bytes, data.data()))
            return Fail(cpu, GetLastError());
        return !bytes || mem_.WriteBytes(p, data.data(), bytes);
    });
    reg(2928, "RegisterDefaultGestureHandler", [](GuestCpu& cpu, U h, U enable) {
        if (!IsWindow(Win(h))) return Fail(cpu, ERROR_INVALID_WINDOW_HANDLE);
        GESTURECONFIG config{};
        (enable ? config.dwWant : config.dwBlock) = GC_ALLGESTURES;
        return SetGestureConfig(Win(h), 0, 1, &config, sizeof config) || Fail(cpu, GetLastError());
    });
}

} // namespace wcecl

