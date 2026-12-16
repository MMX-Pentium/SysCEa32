#pragma once
#include "minimal_hle.h"
#include "abi_marshal.h"
#include <algorithm>
#include <atomic>
#include <vector>
#include <windows.h>
#include <commctrl.h>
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
    U module_base{};
    const std::vector<BYTE>* tmpl_bytes{};
    bool images_applied{};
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
    std::atomic<uint32_t> shadow_count_{0};
    std::map<HDC, HGDIOBJ> selected;
    void SyncDcToHost(HDC, int y = 0, int h = -1);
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
    std::mutex tree_mutex;
    std::map<U, void*> tree_items;
    std::map<void*, U> tree_reverse;
    std::map<U, HWND> tree_owners;
    U next_tree_item = 0x72000000;
    U SaveTreeItem(void* item, HWND owner = nullptr) {
        if (!item) return 0;
        const auto raw = reinterpret_cast<uintptr_t>(item);
        if (raw >= 0xFFFF0000u && (raw <= 0xFFFFFFFFu || raw >= UINTPTR_MAX - 0xFFFFu))
            return static_cast<U>(raw);
        std::lock_guard lock(tree_mutex);
        if (auto it = tree_reverse.find(item); it != tree_reverse.end()) {
            if (owner) tree_owners[it->second] = owner;
            return it->second;
        }
        U id = ++next_tree_item;
        if (id >= 0xFFFF0000u || id == 0) id = next_tree_item = 0x72000001u;
        tree_items[id] = item;
        tree_reverse[item] = id;
        if (owner) tree_owners[id] = owner;
        return id;
    }
    void* GetTreeItem(U id) {
        if (!id) return nullptr;
        if (id >= 0xFFFF0000u)
            return reinterpret_cast<void*>(static_cast<intptr_t>(static_cast<int32_t>(id)));
        std::lock_guard lock(tree_mutex);
        auto it = tree_items.find(id);
        return it == tree_items.end() ? nullptr : it->second;
    }
    void ForgetTreeItem(void* item) {
        if (!item) return;
        std::lock_guard lock(tree_mutex);
        if (auto it = tree_reverse.find(item); it != tree_reverse.end()) {
            tree_items.erase(it->second);
            tree_owners.erase(it->second);
            tree_reverse.erase(it);
        }
    }
    void ForgetTreeItems(HWND owner) {
        if (!owner) return;
        std::lock_guard lock(tree_mutex);
        for (auto it = tree_owners.begin(); it != tree_owners.end();) {
            if (it->second != owner) {
                ++it;
                continue;
            }
            const U id = it->first;
            if (auto item = tree_items.find(id); item != tree_items.end()) {
                tree_reverse.erase(item->second);
                tree_items.erase(item);
            }
            it = tree_owners.erase(it);
        }
    }
    void ForgetTreeItemsForDeadWindows() {
        std::vector<HWND> owners;
        {
            std::lock_guard lock(tree_mutex);
            owners.reserve(tree_owners.size());
            for (const auto& entry : tree_owners) {
                if (entry.second && std::find(owners.begin(), owners.end(), entry.second) == owners.end())
                    owners.push_back(entry.second);
            }
        }
        for (HWND owner : owners) {
            if (!IsWindow(owner))
                ForgetTreeItems(owner);
        }
    }
    struct CommandBarState {
        bool has_menubar{};
        bool has_buttons{};
        bool in_rebar{};
        HMENU menu{};
    };
    std::mutex cmdbar_mutex;
    std::map<HWND, CommandBarState> cmdbars;
    std::map<HWND, std::vector<HBITMAP>> toolbar_bitmaps;
    std::map<HWND, std::vector<HICON>> dialog_icons;
    void RetainDialogIcon(HWND h, HICON ico) {
        if (!h || !ico) return;
        std::lock_guard lock(cmdbar_mutex);
        dialog_icons[h].push_back(ico);
    }
    void RetainToolbarBitmap(HWND h, HBITMAP bmp) {
        if (!h || !bmp) return;
        std::lock_guard lock(cmdbar_mutex);
        toolbar_bitmaps[h].push_back(bmp);
    }
    void ReleaseToolbarResources(HWND h) {
        std::vector<HBITMAP> bmps;
        std::vector<HICON> icons;
        {
            std::lock_guard lock(cmdbar_mutex);
            auto dead = [h](HWND owner) { return owner == h || !IsWindow(owner); };
            std::erase_if(cmdbars, [&](const auto& entry) { return dead(entry.first); });
            auto collect = [&](auto& resources, auto& out) {
                std::erase_if(resources, [&](const auto& entry) {
                    if (!dead(entry.first)) return false;
                    out.insert(out.end(), entry.second.begin(), entry.second.end());
                    return true;
                });
            };
            collect(toolbar_bitmaps, bmps);
            collect(dialog_icons, icons);
        }
        for (HBITMAP b : bmps) DeleteObject(b);
        for (HICON ico : icons) DestroyIcon(ico);
    }
    ~GuiState() {
        for (auto& [_, icons] : dialog_icons)
            for (HICON ico : icons) DestroyIcon(ico);
        for (auto& [_, bmps] : toolbar_bitmaps)
            for (HBITMAP b : bmps) DeleteObject(b);
    }
};
std::vector<BYTE> DialogBytes(GuestMemory& mem, U va, U limit);
void ApplyDialogTemplateImages(GuiState& g, HWND dlg, U module_base, const std::vector<BYTE>& tmpl_bytes);
HBITMAP LoadGuestDibResource(GuestMemory& mem, U base, U name, bool map_3d_colors = false);
HICON LoadGuestIconResource(GuestMemory& mem, U base, U name, bool is_icon, int cx = 0, int cy = 0,
                            UINT flags = 0);
void SetStaticImage(GuiState& g, HWND owner, HWND child, U base, U style, U name);

U InvokeGuestProc(GuestCpu& cpu, U proc, U h, U msg, U w, U l);
U ForwardGuiMessage(GuestCpu& cpu, WNDPROC proc, U h, U m, U w, U l, bool post = false);

// CE records and conversions shared by callback frames and message forwarding.
namespace gui_message {
using Pos = std::array<U, 7>;
inline Pos Pack(const WINDOWPOS& p) {
    return {
        ToGuestHandle(p.hwnd), ToGuestHandle(p.hwndInsertAfter), U(p.x), U(p.y), U(p.cx), U(p.cy), p.flags};
}
inline WINDOWPOS Unpack(const Pos& p) {
    return {Win(p[0]), Win(p[1]), int(p[2]), int(p[3]), int(p[4]), int(p[5]), p[6]};
}

struct CeButton {
    int bitmap, command;
    BYTE state, style, reserved[2];
    U data, text;
};
struct CeList {
    U mask;
    int item, sub;
    U state, stateMask, text;
    int count, image;
    U param;
    int indent;
};
struct CeTree {
    U mask, handle, state, stateMask, text;
    int count, image, selected, children;
    U param;
};
struct CeHeader {
    U mask;
    int width;
    U text, bitmap;
    int count, format;
    U param;
    int image, order;
};
struct CeCopy {
    U tag, size, data;
};
constexpr U maxChars = 0x100000;

CeList Pack(const LVITEMW& a, U text);
CeTree Pack(const TVITEMW& a, U text, HWND owner = nullptr);
CeHeader Pack(const HDITEMW& a, U text);
CeButton Pack(const TBBUTTON& a);
TBBUTTON NativeButton(const CeButton& b);
bool StringIn(U m);
bool StringOut(U m);
bool IsControlProc(WNDPROC proc);

struct NativeMessage {
    HWND hwnd;
    WNDPROC proc;
    U m;
    bool post;
    LRESULT operator()(WPARAM a, LPARAM b) const {
        if (post)
            return PostMessageW(hwnd, m, a, b);
        if (proc)
            return CallWindowProcW(proc, hwnd, m, a, b);
        return SendMessageW(hwnd, m, a, b);
    }
};
bool TryForwardFrame(NativeMessage& message, U w, U l, U& result);
} // namespace gui_message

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
