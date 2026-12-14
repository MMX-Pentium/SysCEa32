#pragma once
#include "minimal_hle.h"
#include "abi_marshal.h"
#include <windows.h>
#undef GetModuleFileName

namespace wcecl {
using U = uint32_t;
inline U ToGuestHandle(HANDLE h) { return U(reinterpret_cast<uintptr_t>(h)); }
template <class T> T ToHostHandle(U h) { return reinterpret_cast<T>(intptr_t(int32_t(h))); }
inline HWND Win(U h) { return ToHostHandle<HWND>(h); }
inline HDC Dc(U h) { return ToHostHandle<HDC>(h); }
inline HMENU Menu(U h) { return ToHostHandle<HMENU>(h); }
inline HINSTANCE Instance() { return GetModuleHandleW(nullptr); }
struct ResourceName {
    std::wstring text;
    U va;
    ResourceName(GuestMemory& mem, U p) : text(p >= 65536 ? ReadWide(mem, p) : L""), va(p) {}
    operator LPCWSTR() const { return va < 65536 ? MAKEINTRESOURCEW(WORD(va)) : text.c_str(); }
};
template <class T> T ReadGui(GuestMemory& mem, U p) {
    T t{};
    mem.ReadBytes(p, &t, sizeof t);
    return t;
}
struct WindowInfo {
    U proc{}, instance{}, ex{}, dialog{};
    WNDPROC previous{};
};
struct CreatingWindowCtx {
    WindowInfo info;
    U param{}, name{}, title{};
    HWND bound{};
};
struct DibShadow {
    void* bits;
    U va, size;
    int width, height, bpp, stride;
    bool owns_va;
    RGBQUAD palette[4]{};
    DWORD hostHash{};
};
struct GuiState {
    MinimalHle& hle;
    GuestLoader& loader;
    GuestMemory& mem;
    GuiState(MinimalHle& h, GuestLoader& l, GuestMemory& m) : hle(h), loader(l), mem(m) {}
    bool force_windowed{};
    int screen_width{};
    int screen_height{};
    bool VirtualScreen(int& w, int& h) const {
        if (screen_width <= 0 || screen_height <= 0) return false;
        w = screen_width;
        h = screen_height;
        return true;
    }
    std::mutex gui_mutex;
    using Class = std::array<U, 10>;
    std::map<ATOM, std::pair<std::wstring, Class>> classes;
    std::map<HWND, WindowInfo> windows;
    std::map<std::pair<HWND, U>, U> timers;
    std::map<WNDPROC, U> reverse;
    U Thunk(WNDPROC);
    U Long(HWND, int, bool, U);
    std::mutex gdi_mutex;
    std::map<HGDIOBJ, DibShadow> shadows;
    std::map<HDC, HGDIOBJ> selected;
    void SyncDcToHost(HDC);
    void SyncDcToGuest(HDC);
    std::mutex imagelist_mutex;
    std::map<U, void*> imagelists;
    U next_imagelist = 0x71000000;
    U SaveImageList(void* list) {
        if (!list) return 0;
        std::lock_guard lock(imagelist_mutex);
        for (auto [id, h] : imagelists)
            if (h == list) return id;
        imagelists[++next_imagelist] = list;
        return next_imagelist;
    }
    void* GetImageList(U id) {
        if (!id) return nullptr;
        std::lock_guard lock(imagelist_mutex);
        auto it = imagelists.find(id);
        return it == imagelists.end() ? nullptr : it->second;
    }
    void ForgetImageList(void* list) {
        if (!list) return;
        std::lock_guard lock(imagelist_mutex);
        std::erase_if(imagelists, [list](const auto& e) { return e.second == list; });
    }
};
struct ActiveMessageFrame;
struct ThreadGuiContext {
    inline static thread_local ThreadGuiContext* current{};
    GuiState& gui;
    GuestCpu& cpu;
    ThreadGuiContext* previous = current;
    CreatingWindowCtx* creating{};
    ActiveMessageFrame* frame{};
    ThreadGuiContext(GuiState& g, GuestCpu& c) : gui(g), cpu(c) { current = this; }
    ~ThreadGuiContext() { current = previous; }
};
template <class Fn>
inline void WithGuiContext(GuiState& g, GuestCpu& cpu, Fn&& fn) {
    auto ctx = ThreadGuiContext::current;
    if (ctx && &ctx->cpu == &cpu) {
        fn(cpu);
    } else {
        ThreadGuiContext scope(g, cpu);
        fn(cpu);
    }
}
} // namespace wcecl
