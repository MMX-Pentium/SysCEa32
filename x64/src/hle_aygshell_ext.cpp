#include "hle_gui_state.h"
#include "guest_rsrc.h"
#include "wce_ui_helpers.h"
#include "wce_dib_conv.h"
#include <commctrl.h>
#include <shlwapi.h>
#include <wincodec.h>
#include <wrl/client.h>
#include <algorithm>
#include <cstring>

#pragma comment(lib, "shlwapi.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "windowscodecs.lib")

namespace wcecl {
namespace {
constexpr wchar_t barProp[] = L"WCECL.AygBar";
constexpr wchar_t menuProp[] = L"WCECL.AygMenu";
constexpr wchar_t ownedProp[] = L"WCECL.AygOwned";
constexpr UINT frameFlags = SWP_NOACTIVATE | SWP_NOZORDER | SWP_FRAMECHANGED;

struct ShellState {
    std::atomic<U> sip{2}; // SIPF_DOCKED, initially hidden
    std::optional<RECT> panel;
    void ShowSip(bool show) {
        if (show)
            sip.fetch_or(1);
        else
            sip.fetch_and(~1u);
    }
    std::mutex mutex;
    std::array<U, 256> appKeys{};
    using Key = std::array<U, 5>; // CLSID and notification ID
    std::map<Key, std::vector<BYTE>> notifications;
};

RECT WorkArea(const GuiState& g) {
    int w{}, h{};
    if (g.VirtualScreen(w, h))
        return {0, 0, w, h};
    RECT r{};
    if (!SystemParametersInfoW(SPI_GETWORKAREA, 0, &r, 0))
        r = {0, 0, GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN)};
    return r;
}

void RemoveOk(HWND h) {
    U kind = ToGuestHandle(RemovePropW(h, WCECL_PROP_CAPTION_OK_MENU));
    HMENU m = GetMenu(h);
    if (!kind || !m)
        return;
    if (kind == WCECL_CAPTION_OK_OWNED_MENU && GetMenuItemCount(m) == 1 && GetMenuItemID(m, 0) == IDOK &&
        SetMenu(h, nullptr))
        DestroyMenu(m);
    else if (kind == WCECL_CAPTION_OK_APPENDED_ITEM)
        DeleteMenu(m, IDOK, MF_BYCOMMAND);
    DrawMenuBar(h);
}

bool Done(U handle, U state) {
    HWND h = Win(handle);
    if (!IsWindow(h))
        return false;
    LONG style = GetWindowLongW(h, GWL_STYLE);
    if (state & 5)
        style |= WS_SYSMENU;
    if (state & 2)
        style &= ~WS_SYSMENU;
    SetWindowLongW(h, GWL_STYLE, style);
    if (state & 6)
        RemoveOk(h);
    else if ((state & 1) && !(style & WS_CHILD) && !GetDlgItem(h, IDOK) &&
             !GetPropW(h, WCECL_PROP_CAPTION_OK_MENU)) {
        HMENU m = GetMenu(h);
        bool own = !m;
        if (own)
            m = CreateMenu();
        if (m && GetMenuState(m, IDOK, MF_BYCOMMAND) == UINT_MAX &&
            AppendMenuW(m, own ? MF_STRING : MF_STRING | MF_RIGHTJUSTIFY, IDOK, L"OK") &&
            (!own || WceAttachMenuPreservingClientHeight(h, m))) {
            SetPropW(h, WCECL_PROP_CAPTION_OK_MENU,
                     ToHostHandle<HANDLE>(own ? WCECL_CAPTION_OK_OWNED_MENU : WCECL_CAPTION_OK_APPENDED_ITEM));
            if (!own)
                DrawMenuBar(h);
        } else if (own && m)
            DestroyMenu(m);
    }
    SetWindowPos(h, nullptr, 0, 0, 0, 0, frameFlags | SWP_NOMOVE | SWP_NOSIZE);
    return true;
}

HWND FindBar(HWND h) {
    if (!h)
        return nullptr;
    auto bar = static_cast<HWND>(GetPropW(h, barProp));
    return bar && GetParent(bar) == h ? bar : FindWindowExW(h, nullptr, TOOLBARCLASSNAMEW, nullptr);
}

LRESULT CALLBACK BarProc(HWND bar, UINT msg, WPARAM w, LPARAM l, UINT_PTR, DWORD_PTR) {
    HWND parent = GetParent(bar);
    auto m = static_cast<HMENU>(GetPropW(bar, menuProp));
    if (!m)
        m = GetMenu(parent);
    switch (msg) {
    case 0x592:
        return reinterpret_cast<LRESULT>(m);
    case 0x593:
        return TRUE;
    case 0x590:
    case 0x591: {
        U id = msg == 0x591 && l ? U(l) : U(w);
        MENUITEMINFOW info{};
        info.cbSize = sizeof info;
        info.fMask = MIIM_SUBMENU;
        BOOL byPos = !GetMenuItemInfoW(m, id, FALSE, &info);
        if (msg == 0x591)
            return reinterpret_cast<LRESULT>(byPos ? GetSubMenu(m, int(id)) : info.hSubMenu);
        info.hSubMenu = reinterpret_cast<HMENU>(l);
        BOOL ok = SetMenuItemInfoW(m, id, byPos, &info);
        DrawMenuBar(parent);
        return ok;
    }
    case WM_ERASEBKGND:
        if (auto brush = static_cast<HBRUSH>(GetPropW(bar, L"WCECL.BarBrush"))) {
            RECT rect{};
            GetClientRect(bar, &rect);
            FillRect(reinterpret_cast<HDC>(w), &rect, brush);
            return TRUE;
        }
        break;
    case TB_SETBUTTONINFOW: {
        int pos = int(SendMessageW(bar, TB_COMMANDTOINDEX, w, 0));
        auto result = DefSubclassProc(bar, msg, w, l);
        if (result && m && pos >= 0) {
            wchar_t text[256]{};
            TBBUTTONINFOW button{};
            button.cbSize = sizeof button;
            button.dwMask = TBIF_BYINDEX | TBIF_TEXT | TBIF_STATE | TBIF_COMMAND;
            button.pszText = text;
            button.cchText = 256;
            if (SendMessageW(bar, TB_GETBUTTONINFOW, WPARAM(pos), LPARAM(&button)) >= 0) {
                MENUITEMINFOW item{};
                item.cbSize = sizeof item;
                item.fMask = MIIM_ID | MIIM_STATE;
                item.wID = UINT(button.idCommand);
                item.fState = (button.fsState & TBSTATE_ENABLED) ? MFS_ENABLED : MFS_DISABLED;
                if (button.fsState & TBSTATE_CHECKED)
                    item.fState |= MFS_CHECKED;
                if (*text) {
                    item.fMask |= MIIM_STRING;
                    item.dwTypeData = text;
                }
                SetMenuItemInfoW(m, UINT(w), FALSE, &item);
                DrawMenuBar(parent);
            }
        }
        return result;
    }
    case TB_ENABLEBUTTON:
    case TB_CHECKBUTTON:
    case TB_SETSTATE:
        if (m) {
            if (msg != TB_CHECKBUTTON)
                EnableMenuItem(m, U(w),
                               (LOWORD(l) & (msg == TB_SETSTATE ? TBSTATE_ENABLED : 1)) ? MF_ENABLED : MF_GRAYED);
            if (msg != TB_ENABLEBUTTON)
                CheckMenuItem(m, U(w), (l & 1) ? MF_CHECKED : MF_UNCHECKED);
            DrawMenuBar(parent);
        }
        break;
    case WM_NCDESTROY:
        if (GetPropW(parent, barProp) == bar)
            RemovePropW(parent, barProp);
        if (RemovePropW(bar, ownedProp) && IsMenu(m) && GetMenu(parent) != m)
            DestroyMenu(m);
        if (auto brush = RemovePropW(bar, L"WCECL.BarBrush"))
            DeleteObject(brush);
        RemoveWindowSubclass(bar, BarProc, 1);
        break;
    }
    return DefSubclassProc(bar, msg, w, l);
}

// LoadMenuIndirectW takes no length. Walk the variable-length item records
// (including nested popup terminators) before handing it guest bytes.
HMENU ReadMenu(GuestMemory& mem, U base, U id) {
    auto res = FindGuestResource(mem, base, id, 4);
    if (!res || res->size < 6 || res->size > 1048576 || res->size % 2)
        return nullptr;
    std::vector<WORD> words(res->size / 2);
    if (!mem.ReadBytes(res->data_va, words.data(), res->size) || words[0] > 1 || words[1] % 2)
        return nullptr;
    bool extended = words[0] == 1;
    size_t pos = 2 + words[1] / 2;
    if (extended && (pos < 4 || pos % 2))
        return nullptr;
    auto items = [&](auto& self, int depth) -> bool {
        if (depth > 32)
            return false;
        for (;;) {
            if (extended)
                pos = (pos + 1) & ~size_t(1);
            if (pos + (extended ? 7 : 1) > words.size())
                return false;
            if (extended)
                pos += 6;
            WORD flags = words[pos++];
            bool popup = (flags & (extended ? 1 : MF_POPUP)) != 0;
            if (!extended && !popup)
                ++pos;
            while (pos < words.size() && words[pos])
                ++pos;
            if (pos >= words.size())
                return false;
            ++pos;
            if (popup) {
                if (extended)
                    pos = ((pos + 1) & ~size_t(1)) + 2;
                if (!self(self, depth + 1))
                    return false;
            }
            if (flags & MF_END)
                return true;
        }
    };
    return items(items, 0) ? LoadMenuIndirectW(words.data()) : nullptr;
}

void PopulateBar(HWND bar, HMENU m, GuestMemory& mem, U base, const std::vector<WORD>& rc, bool images) {
    int original = std::max(0, GetMenuItemCount(m));
    int count = rc.empty() ? original : std::min<int>(rc[1], int((rc.size() - 2) / 7));
    for (int i = 0; i < std::min(count, 256); ++i) {
        const WORD* b = rc.empty() ? nullptr : &rc[2 + 7 * i];
        int sub = b ? b[6] : i;
        int index = sub != 65535 && GetSubMenu(m, sub) ? sub : i;
        wchar_t label[256]{};
        if (!GetMenuStringW(m, UINT(index), label, 256, MF_BYPOSITION))
            GetMenuStringW(m, UINT(i), label, 256, MF_BYPOSITION);
        std::wstring text = label;
        if (b && b[4])
            text = LoadGuestString(mem, base, b[4]).value_or(text);
        if (text.empty())
            text = L" ";
        TBBUTTON btn{};
        btn.idCommand = b ? int(b[1]) : int(GetMenuItemID(m, i));
        btn.fsStyle = b ? BYTE(b[3])
                        : BYTE((GetMenuState(m, UINT(i), MF_BYPOSITION) & MF_SEPARATOR) ? BTNS_SEP : BTNS_BUTTON);
        btn.fsState =
            b ? BYTE(b[2] ? b[2] : TBSTATE_ENABLED)
              : BYTE((GetMenuState(m, UINT(i), MF_BYPOSITION) & (MF_DISABLED | MF_GRAYED)) ? 0 : TBSTATE_ENABLED);
        btn.iBitmap = b && images ? int(short(b[0])) : I_IMAGENONE;
        if (!(btn.fsStyle & BTNS_SEP)) {
            btn.fsStyle |= BTNS_AUTOSIZE | BTNS_SHOWTEXT;
            btn.iString = reinterpret_cast<INT_PTR>(text.c_str());
            if (b) {
                MENUITEMINFOW item{};
                item.cbSize = sizeof item;
                item.fMask = MIIM_STRING | MIIM_ID | MIIM_STATE;
                item.wID = b[1];
                item.dwTypeData = text.data();
                item.fState = (btn.fsState & TBSTATE_ENABLED) ? MFS_ENABLED : MFS_DISABLED;
                if (index < original && (sub != 65535) == (GetSubMenu(m, index) != nullptr))
                    SetMenuItemInfoW(m, UINT(index), TRUE, &item);
                else
                    InsertMenuItemW(m, UINT_MAX, TRUE, &item);
            }
        }
        SendMessageW(bar, TB_ADDBUTTONSW, 1, reinterpret_cast<LPARAM>(&btn));
    }
}

bool CreateBar(GuiState& g, U p, U exe) {
    struct {
        U size, parent, flags, id, instance, bitmap, images, bar, color;
    } a{};
    auto& mem = g.mem;
    if (!p || !mem.ReadBytes(p, &a, 32) || a.size < 32 || !IsWindow(Win(a.parent)))
        return false;
    if (a.size >= 36 && !mem.ReadBytes(p + 32, &a.color, 4))
        return false;
    constexpr U empty = 1, hidden = 2, hideSip = 4, color = 8, fromMenu = 16;
    HWND parent = Win(a.parent);
    U base = a.instance && a.instance != 0x42 ? a.instance : exe;
    INITCOMMONCONTROLSEX init{sizeof init, ICC_BAR_CLASSES};
    InitCommonControlsEx(&init);
    HWND bar = CreateWindowExW(0, TOOLBARCLASSNAMEW, L"", WS_CHILD | CCS_BOTTOM | TBSTYLE_FLAT | TBSTYLE_LIST, 0, 0,
                               0, 0, parent, nullptr, Instance(), nullptr);
    if (!bar)
        return false;
    a.bar = ToGuestHandle(bar);
    if (!SetWindowSubclass(bar, BarProc, 1, 0) || !mem.WriteBytes(p + 28, &a.bar, 4)) {
        DestroyWindow(bar);
        return false;
    }
    SendMessageW(bar, TB_BUTTONSTRUCTSIZE, sizeof(TBBUTTON), 0);
    if ((a.flags & color) && a.size >= 36) {
        SendMessageW(bar, CCM_SETBKCOLOR, 0, a.color);
        if (auto brush = CreateSolidBrush(a.color))
            if (!SetPropW(bar, L"WCECL.BarBrush", brush))
                DeleteObject(brush);
    }
    // Desktop has no SIP button. Keep the preference on this bar.
    if (a.flags & hideSip)
        SetPropW(bar, L"WCECL.HideSip", bar);
    HMENU m{};
    std::vector<WORD> rc;
    if (a.flags & fromMenu) {
        if (IsMenu(Menu(a.id)))
            m = Menu(a.id);
    } else if (!(a.flags & empty) && a.id) {
        auto res = FindGuestResource(mem, base, a.id, 10);
        if (!res && base != exe) {
            res = FindGuestResource(mem, exe, a.id, 10);
            if (res)
                base = exe;
        }
        if (res && res->size >= 4) {
            rc.resize(std::min<size_t>(res->size / 2, 2 + 256 * 7));
            if (!mem.ReadBytes(res->data_va, rc.data(), rc.size() * 2))
                rc.clear();
        }
        U id = rc.empty() ? a.id : rc[0];
        if (id)
            m = ReadMenu(mem, base, id);
        if (!m && id && base != exe)
            m = ReadMenu(mem, exe, id);
        if (!m && !rc.empty())
            m = CreateMenu();
        if (m)
            SetPropW(bar, ownedProp, bar);
    }
    SetPropW(parent, barProp, bar);
    if (m) {
        SetPropW(bar, menuProp, m);
        bool images = false;
        if (a.bitmap && a.images && a.images <= 256) {
            if (auto bmp = LoadGuestDibResource(mem, base, a.bitmap, true)) {
                TBADDBITMAP data{nullptr, UINT_PTR(bmp)};
                images = SendMessageW(bar, TB_ADDBITMAP, a.images, LPARAM(&data)) != -1;
                g.RetainToolbarBitmap(bar, bmp);
            }
        }
        PopulateBar(bar, m, mem, base, rc, images);
        if (!(a.flags & hidden)) {
            RemoveOk(parent);
            WceAttachMenuPreservingClientHeight(parent, m);
        }
    }
    SendMessageW(bar, TB_AUTOSIZE, 0, 0);
    if (!(a.flags & hidden) && (!m || GetMenu(parent) != m))
        ShowWindow(bar, SW_SHOWNA);
    return true;
}

bool RegisterGuestDibShadow(GuiState& g, HGDIOBJ bmp) {
    if (!bmp)
        return false;
    DIBSECTION ds{};
    if (GetObjectW(bmp, int(sizeof ds), &ds) != int(sizeof ds) || !ds.dsBm.bmBits)
        return false;
    const BITMAPINFOHEADER& hdr = ds.dsBmih;
    const int height = WceValidDibHeight(hdr);
    const int bpp = hdr.biBitCount;
    if (!height || (bpp != 1 && bpp != 4 && bpp != 8 && bpp != 16 && bpp != 24 && bpp != 32))
        return false;
    const int stride = WceDibStride(hdr.biWidth, bpp);
    const uint64_t size = uint64_t(stride) * uint64_t(height);
    if (!size || size > UINT32_MAX)
        return false;
    GdiFlush();
    U va = g.mem.Allocate(size_t(size), kRead | kWrite);
    if (!va)
        return false;
    if (!g.mem.WriteBytes(va, ds.dsBm.bmBits, size_t(size))) {
        g.mem.Free(va);
        return false;
    }
    DibShadow shadow{ds.dsBm.bmBits, va, U(size), hdr.biWidth, hdr.biHeight, bpp, stride, true};
    std::lock_guard lock(g.gdi_mutex);
    if (g.shadows.insert_or_assign(bmp, shadow).second)
        g.shadow_count_.fetch_add(1, std::memory_order_relaxed);
    return true;
}

HBITMAP Decode(const wchar_t* path, std::vector<BYTE>* bytes) {
    using Microsoft::WRL::ComPtr;
    struct Apartment {
        HRESULT result = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
        ~Apartment() {
            if (SUCCEEDED(result))
                CoUninitialize();
        }
    } apartment;
    ComPtr<IWICImagingFactory> factory;
    if (FAILED(CoCreateInstance(CLSID_WICImagingFactory, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&factory))))
        return nullptr;
    ComPtr<IWICStream> stream;
    ComPtr<IWICBitmapDecoder> decoder;
    if (bytes) {
        if (FAILED(factory->CreateStream(&stream)) ||
            FAILED(stream->InitializeFromMemory(bytes->data(), DWORD(bytes->size()))) ||
            FAILED(factory->CreateDecoderFromStream(stream.Get(), nullptr, WICDecodeMetadataCacheOnLoad, &decoder)))
            return nullptr;
    } else if (FAILED(factory->CreateDecoderFromFilename(path, nullptr, GENERIC_READ, WICDecodeMetadataCacheOnLoad,
                                                         &decoder)))
        return nullptr;
    ComPtr<IWICBitmapFrameDecode> frame;
    ComPtr<IWICFormatConverter> conv;
    UINT w{}, h{};
    if (FAILED(decoder->GetFrame(0, &frame)) || FAILED(frame->GetSize(&w, &h)) || !w || !h ||
        uint64_t(w) * h > 33554432 || FAILED(factory->CreateFormatConverter(&conv)) ||
        FAILED(conv->Initialize(frame.Get(), GUID_WICPixelFormat32bppPBGRA, WICBitmapDitherTypeNone, nullptr, 0,
                                WICBitmapPaletteTypeCustom)))
        return nullptr;
    BITMAPINFO info{};
    info.bmiHeader = {sizeof(BITMAPINFOHEADER), LONG(w), -LONG(h), 1, 32, BI_RGB};
    void* bits{};
    auto bmp = CreateDIBSection(nullptr, &info, DIB_RGB_COLORS, &bits, nullptr, 0);
    if (bmp && FAILED(conv->CopyPixels(nullptr, w * 4, w * h * 4, static_cast<BYTE*>(bits)))) {
        DeleteObject(bmp);
        return nullptr;
    }
    return bmp;
}

bool Underline(GuiState& g, U dc, int x, int y, int width, U color) {
    if (!dc || width <= 0)
        return false;
    auto pen = CreatePen(PS_SOLID, 1, color);
    if (!pen)
        return false;
    HDC hdc = Dc(dc);
    g.SyncDcToHost(hdc);
    auto old = SelectObject(hdc, pen);
    MoveToEx(hdc, x, y, nullptr);
    BOOL ok = LineTo(hdc, int(U(x) + U(width)), y);
    SelectObject(hdc, old);
    DeleteObject(pen);
    g.SyncDcToGuest(hdc);
    return ok != FALSE;
}

thread_local U pendingWorker{};
LRESULT CALLBACK WorkerProc(HWND h, UINT msg, WPARAM w, LPARAM l) {
    if (msg == WM_NCCREATE && ThreadGuiContext::current) {
        auto create = reinterpret_cast<CREATESTRUCTW*>(l);
        U proc = pendingWorker;
        pendingWorker = 0;
        {
            SetWindowLongPtrW(h, 0, LONG_PTR(create->lpCreateParams));
            auto& g = ThreadGuiContext::current->gui;
            if (proc && g.Long(h, GWLP_WNDPROC, true, proc))
                return CallWindowProcW(reinterpret_cast<WNDPROC>(GetWindowLongPtrW(h, GWLP_WNDPROC)), h, msg, w, l);
        }
    }
    return DefWindowProcW(h, msg, w, l);
}

bool Navigate() {
    HWND current = GetActiveWindow();
    if (!current)
        current = GetForegroundWindow();
    auto local = [](HWND h) {
        DWORD pid{};
        return h && GetWindowThreadProcessId(h, &pid) && pid == GetCurrentProcessId();
    };
    if (!local(current))
        return false;
    HWND next = GetWindow(current, GW_OWNER);
    for (int i = 0; i <= 256; ++i) {
        if (next != current && local(next) && IsWindowVisible(next) && IsWindowEnabled(next) &&
            !(GetWindowLongW(next, GWL_EXSTYLE) & WS_EX_TOOLWINDOW)) {
            SetActiveWindow(next);
            SetForegroundWindow(next);
            return true;
        }
        next = GetWindow(i ? next : current, GW_HWNDNEXT);
        if (!next)
            break;
    }
    return false;
}

void Resize(GuiState& g, HWND h, bool full) {
    RECT r{}, work{};
    if (!GetWindowRect(h, &r))
        return;
    DWORD style = DWORD(GetWindowLongW(h, GWL_STYLE));
    bool child = (style & WS_CHILD) != 0;
    HWND owner = child ? GetParent(h) : GetWindow(h, GW_OWNER);
    if (child)
        MapWindowPoints(nullptr, owner, reinterpret_cast<POINT*>(&r), 2);
    if ((child || (full && IsWindowVisible(owner) && !IsIconic(owner))) && GetClientRect(owner, &work) &&
        !IsRectEmpty(&work)) {
        if (!child)
            MapWindowPoints(owner, nullptr, reinterpret_cast<POINT*>(&work), 2);
        if (full) {
            SetWindowPos(h, nullptr, work.left, work.top, work.right - work.left, work.bottom - work.top,
                         frameFlags);
            return;
        }
    } else if (!SystemParametersInfoW(SPI_GETWORKAREA, 0, &work, 0))
        work = WorkArea(g);
    LONG width = r.right - r.left, height = r.bottom - r.top;
    LONG maxWidth = work.right - work.left, maxHeight = work.bottom - work.top;
    if (full) {
        if (g.screen_width > 0 && g.screen_height > 0) {
            RECT target = WorkArea(g);
            AdjustWindowRectEx(&target, style, GetMenu(h) != nullptr, DWORD(GetWindowLongW(h, GWL_EXSTYLE)));
            width = std::min(maxWidth, target.right - target.left);
            height = std::min(maxHeight, target.bottom - target.top);
            r.left = work.left + (maxWidth - width) / 2;
            r.top = work.top + (maxHeight - height) / 2;
        } else {
            width = g.force_windowed ? std::min(maxWidth, width) : maxWidth;
            height = g.force_windowed ? std::min(maxHeight, height) : maxHeight;
        }
    }
    LONG x = std::max(work.left, std::min(r.left, work.right - width));
    LONG y = std::max(work.top, std::min(r.top, work.bottom - height));
    SetWindowPos(h, nullptr, x, y, width, height, frameFlags);
}

bool FullScreen(GuiState& g, U handle, U flags) {
    HWND h = Win(handle);
    if (!IsWindow(h))
        return false;
    LONG style = GetWindowLongW(h, GWL_STYLE);
    if (style & WS_CHILD)
        return true;
    constexpr const wchar_t* props[] = {L"WCECL.FsL", L"WCECL.FsT", L"WCECL.FsR", L"WCECL.FsB", L"WCECL.FsStyle"};
    constexpr wchar_t active[] = L"WCECL.AygFsActive";
    if (flags & 2) {
        if (g.force_windowed) {
            if (g.screen_width > 0)
                Resize(g, h, true);
        } else {
            RECT r{};
            if (!GetPropW(h, active) && GetWindowRect(h, &r)) {
                LONG saved[] = {r.left, r.top, r.right, r.bottom, style};
                for (size_t i = 0; i < 5; ++i)
                    SetPropW(h, props[i], ToHostHandle<HANDLE>(U(saved[i])));
                SetPropW(h, active, h);
            }
            MONITORINFO mon{};
            mon.cbSize = sizeof mon;
            if (GetMonitorInfoW(MonitorFromWindow(h, MONITOR_DEFAULTTONEAREST), &mon)) {
                r = mon.rcMonitor;
                SetWindowLongW(h, GWL_STYLE, LONG((U(style) & ~U(WS_OVERLAPPEDWINDOW)) | WS_POPUP));
                SetWindowPos(h, nullptr, r.left, r.top, r.right - r.left, r.bottom - r.top, frameFlags);
            }
        }
    }
    if ((flags & 1) && RemovePropW(h, active)) {
        LONG saved[5]{};
        for (size_t i = 0; i < 5; ++i)
            saved[i] = LONG(ToGuestHandle(RemovePropW(h, props[i])));
        SetWindowLongW(h, GWL_STYLE, saved[4]);
        SetWindowPos(h, nullptr, saved[0], saved[1], saved[2] - saved[0], saved[3] - saved[1], frameFlags);
    }
    return true;
}

U Gesture(GuiState& g, GuestCpu& cpu, U p) {
    struct {
        U size, client;
        POINT point;
        U flags;
    } a{};
    if (!p || !g.mem.ReadBytes(p, &a, sizeof a) || a.size < sizeof a || !IsWindow(Win(a.client)))
        return 0;
    constexpr U contextMenu = 1000;
    if (a.flags & 2) {
        HWND child = Win(a.client), parent = GetParent(child);
        if (!parent)
            parent = child;
        U id = U(GetDlgCtrlID(child));
        U proc{};
        {
            std::lock_guard lock(g.gui_mutex);
            auto it = g.windows.find(parent);
            if (it != g.windows.end())
                proc = it->second.dialog ? it->second.dialog : it->second.proc;
        }
        // The generic WM_NOTIFY bridge copies only NMHDR for unknown codes.
        if (proc) {
            U data[] = {a.client, id, contextMenu, U(a.point.x), U(a.point.y), 0};
            U va = g.hle.Heap().Alloc(sizeof data);
            if (va && g.mem.WriteBytes(va, data, sizeof data)) {
                U result{};
                cpu.CallGuest(proc, {ToGuestHandle(parent), WM_NOTIFY, id, va}, &result, nullptr);
            }
            if (va)
                g.hle.Heap().Free(va);
        } else {
            struct {
                NMHDR hdr;
                POINT pt;
                DWORD item;
            } nm{{child, id, contextMenu}, a.point, 0};
            SendMessageW(parent, WM_NOTIFY, id, LPARAM(&nm));
        }
    }
    return (a.flags & 1) ? contextMenu : 0;
}
} // namespace

void MinimalHle::RegisterAygShellExt() {
    U dll = loader_.FindModule(L"aygshell.dll");
    if (!dll)
        return;
    auto reg = [this, dll](uint16_t ord, const char* name, auto fn) {
        loader_.RegisterFunction(
            dll, ord, name, [this, handler = BindApi(fn)](GuestCpu& cpu) { WithGuiContext(*gui_, cpu, handler); });
    };
    auto state = std::make_shared<ShellState>();
    auto core = [this](GuestCpu& cpu, U ord, const std::vector<U>& args) {
        U result{};
        U entry = loader_.GetProcAddress(GuestLoader::kCore, ord);
        if (!entry || cpu.CallGuest(entry, args, &result, nullptr) != StopReason::ReturnSentinel)
            return UINT32_MAX;
        return result;
    };
    auto yes = [] { return 1; };
    auto zero = [] { return 0; };
    auto unsupported = [] { return E_NOTIMPL; };
    auto unavailable = [](GuestCpu& cpu) {
        cpu.SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
        return 0;
    };

    reg(9, "SHInitExtraControls", [] {
        INITCOMMONCONTROLSEX init{sizeof init, ICC_WIN95_CLASSES};
        WNDCLASSW wc{};
        wc.hInstance = Instance();
        wc.lpfnWndProc = DefWindowProcW;
        wc.lpszClassName = L"SIPPREF";
        RegisterClassW(&wc);
        if (GetClassInfoW(nullptr, L"EDIT", &wc)) {
            wc.hInstance = Instance();
            wc.lpszClassName = L"CAPEDIT";
            RegisterClassW(&wc);
        }
        return InitCommonControlsEx(&init);
    });
    auto create = [this](U p) { return CreateBar(*gui_, p, ModuleBase(0)); };
    reg(34, "SHCreateMenuBar", create);
    reg(74, "SHCreateMenuBarInternal", create);
    reg(188, "SHFindMenuBar", [](U h) { return ToGuestHandle(FindBar(Win(h))); });
    reg(36, "SHCommandBar_GetCommandBarByID", [](U h, U id) {
        HWND child = id ? GetDlgItem(Win(h), int(id)) : nullptr;
        return ToGuestHandle(child ? child : FindBar(Win(h)));
    });
    reg(37, "SHCommandBar_EnableCommand",
        [](U h, U cmd, U enable) { return SendMessageW(Win(h), TB_ENABLEBUTTON, cmd, enable != 0) != 0; });
    reg(38, "SHCommandBar_GetClientRect", [this](U h, U p) {
        RECT r{};
        return p && GetClientRect(Win(h), &r) && mem_.WriteBytes(p, &r, sizeof r);
    });
    reg(66, "SHMenuBar_GetMenu", [](U h, U) { return U(SendMessageW(Win(h), 0x592, 0, 0)); });
    reg(91, "SHLoadMenuPopup", [this](U inst, U id) {
        HMENU m = ReadMenu(mem_, ModuleBase(inst), id);
        if (!m)
            return 0u;
        auto sub = GetSubMenu(m, 0);
        if (sub)
            RemoveMenu(m, 0, MF_BYPOSITION);
        DestroyMenu(m);
        return ToGuestHandle(sub);
    });
    reg(69, "SHDoneButton", Done);
    reg(56, "SHInitDialog", [this, state](GuestCpu& cpu, U p) {
        // The legacy struct is the first three words of the 20-byte form.
        struct {
            U mask, window, flags, reserved[2];
        } a{};
        if (!p || (!mem_.ReadBytes(p, &a, sizeof a) && !mem_.ReadBytes(p, &a, 12)) || !IsWindow(Win(a.window))) {
            cpu.SetLastError(ERROR_INVALID_PARAMETER);
            return false;
        }
        HWND h = Win(a.window);
        if (a.flags & 0x30) {
            RemoveOk(h);
            SetMenu(h, nullptr);
            DrawMenuBar(h);
        }
        if (a.flags & 1)
            Done(a.window, 1);
        if (a.flags & 0x16)
            Resize(*gui_, h, (a.flags & 0x14) != 0);
        if (a.flags & 8)
            state->ShowSip(false);
        return true;
    });
    reg(65, "SHFullScreen", [this, state](U h, U flags) {
        if (!FullScreen(*gui_, h, flags))
            return false;
        if (flags & 8)
            state->ShowSip(false);
        return true;
    });
    auto sip = [this, state](U action, U, U p, U) {
        if (!p)
            return false;
        RECT work = WorkArea(*gui_);
        if (action == SPI_GETWORKAREA)
            return mem_.WriteBytes(p, &work, sizeof work);
        U cb = ReadGui<U>(mem_, p);
        if (cb < 40)
            return false;
        std::lock_guard lock(state->mutex);
        if (action == 224) {
            U flags{};
            if (!mem_.ReadBytes(p + 4, &flags, 4))
                return false;
            RECT rect{};
            if (!mem_.ReadBytes(p + 24, &rect, sizeof rect))
                return false;
            state->panel = rect;
            state->sip = flags & 7;
            return true;
        }
        if (action != 225)
            return false;
        struct {
            U size, flags;
            RECT desktop, panel;
            U bytes, data;
        } info{cb, state->sip.load(), work, {work.left, work.bottom, work.right, work.bottom}, 0, 0};
        if (state->panel)
            info.panel = *state->panel;
        return mem_.WriteBytes(p, &info, cb >= 48 ? 44 : 40);
    };
    reg(4, "SHSipInfo", sip);
    reg(0, "SHSipGetInfo", [sip](U p) { return sip(225, 0, p, 0); });
    reg(21, "SHSipPreference", [state](GuestCpu& cpu, U h, U mode) {
        if (h && !IsWindow(Win(h))) {
            cpu.SetLastError(ERROR_INVALID_WINDOW_HANDLE);
            return false;
        }
        if (mode <= 2)
            state->ShowSip(mode == 0);
        return true;
    });
    reg(52, "CancelSIPUp", zero);
    auto change = [this, state](U, U w, U, U p) {
        U a[3]{};
        if (!p || !mem_.ReadBytes(p, a, sizeof a) || a[0] < 12)
            return false;
        if (w != 224)
            return true;
        a[2] = (a[2] & ~1u) | (state->sip.load() & 1);
        return mem_.WriteBytes(p + 8, &a[2], 4);
    };
    reg(83, "SHHandleWMSettingChange", change);
    reg(30, "SHHandleSipChange", [change](U h, U, U l, U p) { return change(h, 224, l, p); });
    auto activate = [this, state](U h, U w, U, U p, U flags) {
        U a[3]{};
        if (!p || !mem_.ReadBytes(p, a, sizeof a) || a[0] < 12)
            return false;
        auto valid = [h](HWND f) { return f && IsWindow(f) && (f == Win(h) || IsChild(Win(h), f)); };
        if (LOWORD(w) == WA_INACTIVE) {
            HWND f = GetFocus();
            if (valid(f))
                a[1] = ToGuestHandle(f);
            a[2] = (a[2] & ~7u) | ((state->sip.load() & 1) ? 3u : 0u);
            if (!(flags & 1))
                state->ShowSip(false);
        } else {
            a[2] |= 4;
            if (valid(Win(a[1])))
                SetFocus(Win(a[1]));
            if (!(flags & 1))
                state->ShowSip((a[2] & 1) != 0);
        }
        return mem_.WriteBytes(p, a, sizeof a);
    };
    reg(31, "SHHandleActivate", activate);
    reg(84, "SHHandleWMActivate", activate);
    reg(40, "SHRecognizeGesture", [this](GuestCpu& cpu, U p) { return Gesture(*gui_, cpu, p); });

    auto save = [this, state](U p, U mask, bool add) -> U {
        // SHNOTIFICATIONDATA32: size, ID, priority, duration, icon, flags,
        // CLSID, sink, HTML, title, lParam, optional WM extension fields.
        U size = ReadGui<U>(mem_, p);
        if (!p || size < 40 || size > 4096)
            return ERROR_INVALID_PARAMETER;
        std::vector<BYTE> data(size);
        if (!mem_.ReadBytes(p, data.data(), size))
            return ERROR_INVALID_PARAMETER;
        ShellState::Key key{};
        memcpy(key.data(), data.data() + 24, 16);
        memcpy(&key[4], data.data() + 4, 4);
        std::lock_guard lock(state->mutex);
        if (add)
            state->notifications[key] = std::move(data);
        else {
            auto it = state->notifications.find(key);
            if (it == state->notifications.end())
                return ERROR_FILE_NOT_FOUND;
            auto& old = it->second;
            if (!mask || mask == UINT_MAX)
                old = std::move(data);
            else {
                enum : U {
                    SHNUM_PRIORITY = 0x0001,
                    SHNUM_DURATION = 0x0002,
                    SHNUM_ICON = 0x0004,
                    SHNUM_HTML = 0x0008,
                    SHNUM_TITLE = 0x0010,
                    SHNUM_SOFTKEYS = 0x0020,
                    SHNUM_TODAYKEY = 0x0040,
                    SHNUM_TODAYEXEC = 0x0080,
                    SHNUM_SOFTKEYCMDS = 0x0100,
                    SHNUM_FLAGS = 0x0200,
                };
                struct Field {
                    U flag, offset;
                };
                constexpr Field fields[] = {
                    {SHNUM_PRIORITY, 8},  {SHNUM_DURATION, 12}, {SHNUM_ICON, 16},
                    {SHNUM_HTML, 44},     {SHNUM_TITLE, 48},    {SHNUM_FLAGS, 20},
                };
                for (const auto& field : fields) {
                    if ((mask & field.flag) &&
                        field.offset + 4 <= std::min(old.size(), data.size()))
                        memcpy(old.data() + field.offset, data.data() + field.offset, 4);
                }
            }
        }
        return ERROR_SUCCESS;
    };
    reg(155, "SHNotificationAdd", [save](U p) { return save(p, 0, true); });
    reg(156, "SHNotificationUpdate", [save](U mask, U p) { return save(p, mask, false); });
    auto lookup = [this, state](U cls, U id, U out, bool remove) -> U {
        ShellState::Key key{};
        if (!cls || !mem_.ReadBytes(cls, key.data(), 16))
            return ERROR_INVALID_PARAMETER;
        key[4] = id;
        std::lock_guard lock(state->mutex);
        auto it = state->notifications.find(key);
        if (it == state->notifications.end())
            return ERROR_FILE_NOT_FOUND;
        if (remove)
            state->notifications.erase(it);
        else {
            if (!out)
                return ERROR_INVALID_PARAMETER;
            U cb{};
            if (!mem_.ReadBytes(out, &cb, sizeof cb))
                return ERROR_INVALID_PARAMETER;
            const U needed = U(it->second.size());
            if (cb < needed) {
                if (cb >= U(sizeof cb) && !mem_.WriteBytes(out, &needed, sizeof needed))
                    return ERROR_INVALID_PARAMETER;
                return ERROR_INSUFFICIENT_BUFFER;
            }
            if (!mem_.WriteBytes(out, it->second.data(), needed))
                return ERROR_INVALID_PARAMETER;
        }
        return ERROR_SUCCESS;
    };
    reg(157, "SHNotificationRemove", [lookup](U cls, U id) { return lookup(cls, id, 0, true); });
    reg(173, "SHNotificationGetData", [lookup](U cls, U id, U p) { return lookup(cls, id, p, false); });

    auto file = [this](U p) {
        if (!p || ReadGui<WORD>(mem_, p) == 0)
            return 0u;
        auto path = Path(p);
        auto bmp = LoadImageW(nullptr, path.c_str(), IMAGE_BITMAP, 0, 0, LR_LOADFROMFILE | LR_CREATEDIBSECTION);
        if (!bmp)
            bmp = Decode(path.c_str(), nullptr);
        if (!bmp)
            return 0u;
        RegisterGuestDibShadow(*gui_, bmp);
        return ToGuestHandle(bmp);
    };
    reg(75, "SHLoadImageFile", file);
    reg(89, "SHLoadFormattedImageFile", file);
    reg(0, "SHLoadDIBitmap", file);
    auto image = [this](U inst, U id) {
        U base = ModuleBase(inst), exe = ModuleBase(0);
        for (;;) {
            if (auto bmp = LoadGuestDibResource(mem_, base, id))
                return ToGuestHandle(bmp);
            for (auto type : {L"GIF", L"PNG", L"JPG", L"JPEG", L"", L"IMAGE"}) {
                U va = 10;
                if (*type) {
                    va = heap_.Alloc(16, true);
                    if (!va)
                        continue;
                    mem_.WriteBytes(va, type, (wcslen(type) + 1) * 2);
                }
                auto res = FindGuestResource(mem_, base, id, va);
                if (*type)
                    heap_.Free(va);
                if (!res || !res->size || res->size > (128u << 20))
                    continue;
                std::vector<BYTE> data(res->size);
                if (mem_.ReadBytes(res->data_va, data.data(), data.size()))
                    if (auto bmp = Decode(nullptr, &data)) {
                        RegisterGuestDibShadow(*gui_, bmp);
                        return ToGuestHandle(bmp);
                    }
            }
            if (base == exe)
                return 0u;
            base = exe;
        }
    };
    reg(64, "SHLoadImageResource", image);
    reg(0, "SHLoadBitmap", image);
    reg(3, "SHSetAppKeyWndAssoc", [state](U vk, U h) {
        std::lock_guard lock(state->mutex);
        state->appKeys[BYTE(vk)] = h;
        return 1;
    });
    // Hardware key mappings by executable name are separate from window associations.
    reg(2, "SHGetAppKeyAssoc", zero);
    reg(88, "SHSetNavBarText", [this](U h, U p) {
        return IsWindow(Win(h)) && SetWindowTextW(Win(h), p ? ReadWide(mem_, p).c_str() : L"");
    });
    reg(97, "SHSendBackToFocusWindow", [core](GuestCpu& cpu, U msg, U w, U l) {
        if (auto focus = GetFocus())
            core(cpu, 868, {ToGuestHandle(focus), msg, w, l});
        return 0;
    });
    reg(183, "SHNavigateBack", Navigate);
    reg(35, "SHCreateWorkerWindow", [](U proc, U parent, U ex, U style, U menu, U param) {
        WNDCLASSW wc{};
        wc.lpfnWndProc = WorkerProc;
        wc.cbWndExtra = sizeof(LONG_PTR);
        wc.hInstance = Instance();
        wc.lpszClassName = L"WCE_AYG_WORKER";
        RegisterClassW(&wc);
        U saved = pendingWorker;
        pendingWorker = proc;
        HWND h = CreateWindowExW(ex, wc.lpszClassName, L"", style, 0, 0, 0, 0, Win(parent), Menu(menu), Instance(),
                                 ToHostHandle<void*>(param));
        pendingWorker = saved;
        return ToGuestHandle(h);
    });
    reg(47, "SubClassThisWindow",
        [this](U h, U proc) { return h && proc ? gui_->Long(Win(h), GWLP_WNDPROC, true, proc) : 0u; });
    reg(59, "SHSetWindowBits", [this](U h, int index, U bits, U value) {
        if (!h)
            return 0u;
        U old = gui_->Long(Win(h), index, false, 0);
        gui_->Long(Win(h), index, true, (old & ~bits) | (value & bits));
        return old;
    });
    reg(131, "SHSetForegroundLastActivePopup", [](U h) {
        auto popup = GetLastActivePopup(Win(h));
        return h && SetForegroundWindow(popup ? popup : Win(h));
    });
    reg(129, "SHInvalidateScreen", [] { return InvalidateRect(nullptr, nullptr, TRUE); });
    reg(57, "SHTrackPopupMenu", [this](U menu, U flags, int x, int y, U h, U p) {
        TPMPARAMS params{};
        if (p && (!mem_.ReadBytes(p, &params, sizeof params) || params.cbSize != sizeof params))
            return 0;
        return TrackPopupMenuEx(Menu(menu), flags, x, y, Win(h), p ? &params : nullptr);
    });
    auto box = [this](U h, U text, U caption, U flags) {
        return MessageBoxW(Win(h), ReadWide(mem_, text).c_str(), ReadWide(mem_, caption).c_str(), flags);
    };
    reg(32, "SHMessageBox", box);
    reg(103, "SHBoxEx", box);
    reg(104, "SHBox", box);
    reg(53, "SHCreateSystemFont", [](int size, int weight) {
        return ToGuestHandle(CreateFontW(size ? size : -12, 0, 0, 0, weight ? weight : FW_NORMAL, 0, 0, 0,
                                         DEFAULT_CHARSET, 0, 0, 0, 0, L"Tahoma"));
    });
    reg(54, "SHFillRectClr", [this](U dc, U p, U color) {
        RECT r{};
        if (!dc || !p || !mem_.ReadBytes(p, &r, sizeof r))
            return false;
        HBRUSH brush = CreateSolidBrush(color);
        if (!brush)
            return false;
        HDC hdc = Dc(dc);
        gui_->SyncDcToHost(hdc);
        bool ok = FillRect(hdc, &r, brush) != 0;
        DeleteObject(brush);
        gui_->SyncDcToGuest(hdc);
        return ok;
    });
    reg(55, "SHColorDisplay", [] {
        auto dc = GetDC(nullptr);
        int bits = GetDeviceCaps(dc, BITSPIXEL) * GetDeviceCaps(dc, PLANES);
        ReleaseDC(nullptr, dc);
        return bits > 1;
    });
    reg(136, "SHDrawUnderlineColor",
        [this](U dc, int x, int y, int width, U color) { return Underline(*gui_, dc, x, y, width, color); });
    reg(58, "SHDrawUnderline", [this](U dc, int x, int y, int width) {
        return Underline(*gui_, dc, x, y, width, GetSysColor(COLOR_WINDOWTEXT));
    });
    reg(76, "SHHdrGrpSepLineDraw", [this](U dlg, U ctrl, U dc, U) {
        RECT r{};
        if (IsWindow(Win(dlg)) && GetWindowRect(Win(ctrl), &r))
            MapWindowPoints(nullptr, Win(dlg), reinterpret_cast<POINT*>(&r), 2);
        else if (!GetClientRect(Win(ctrl), &r) && !GetClientRect(Win(dlg), &r))
            return false;
        return r.bottom > r.top &&
               Underline(*gui_, dc, r.left, (r.top + r.bottom) / 2, r.right - r.left,
                         GetSysColor(COLOR_BTNSHADOW));
    });

    auto write = [this](U p, const std::wstring& s) {
        return p && mem_.WriteBytes(p, s.c_str(), (s.size() + 1) * sizeof(wchar_t));
    };
    auto copy = [this, write](const std::wstring& s) {
        U p = heap_.Alloc(U((s.size() + 1) * 2));
        if (p && !write(p, s)) {
            heap_.Free(p);
            return 0u;
        }
        return p;
    };
    reg(14, "Shell_HeapCreate",
        [core](GuestCpu& cpu, U flags, U init, U maxSize) { return core(cpu, 44, {flags, init, maxSize}); });
    reg(15, "Shell_Alloc", [this](U size) { return heap_.Alloc(size, true); });
    auto release = [this](U p) {
        if (p)
            heap_.Free(p);
        return 0;
    };
    reg(16, "Shell_Free", release);
    reg(115, "SHChangeNotifyFree", release);
    reg(17, "Shell_AllocString", [this, copy](U p) { return p ? copy(ReadWide(mem_, p)) : 0u; });
    reg(18, "Shell_CatStrAlloc",
        [this, copy](U a, U b) { return copy((a ? ReadWide(mem_, a) : L"") + (b ? ReadWide(mem_, b) : L"")); });
    reg(19, "Shell_LoadStringAlloc", [this, copy](U inst, U id) {
        auto s = LoadGuestString(mem_, ModuleBase(inst), id);
        return s && !s->empty() ? copy(*s) : 0u;
    });
    reg(20, "Shell_RegAllocString", [this, core](GuestCpu& cpu, U key, U sub, U name) {
        U tmp = heap_.Alloc(12, true);
        if (!tmp)
            return 0u;
        bool open = sub && ReadGui<WORD>(mem_, sub);
        if (open)
            key = core(cpu, 461, {key, sub, 0, KEY_QUERY_VALUE, tmp}) ? 0 : ReadGui<U>(mem_, tmp);
        U result{};
        if (key && !core(cpu, 463, {key, name, 0, tmp + 4, 0, tmp + 8})) {
            U type = ReadGui<U>(mem_, tmp + 4), bytes = ReadGui<U>(mem_, tmp + 8);
            if ((type == REG_SZ || type == REG_EXPAND_SZ) && bytes < (1u << 24)) {
                result = heap_.Alloc(bytes + 2, true);
                if (result && core(cpu, 463, {key, name, 0, tmp + 4, result, tmp + 8})) {
                    heap_.Free(result);
                    result = 0;
                }
            }
        }
        if (open && key)
            core(cpu, 455, {key});
        heap_.Free(tmp);
        return result;
    });
    auto find = [this](U p, bool extension) {
        if (!p)
            return 0u;
        auto s = ReadWide(mem_, p);
        auto ptr = extension ? PathFindExtensionW(s.c_str()) : PathFindFileNameW(s.c_str());
        return p + U(ptr - s.c_str()) * 2;
    };
    reg(23, "PathFindExtension", [find](U p) { return find(p, true); });
    reg(27, "PathFindFileName", [find](U p) { return find(p, false); });
    auto slash = [this, write](U p, bool add) {
        auto s = ReadWide(mem_, p);
        if (!p || s.size() >= MAX_PATH)
            return 0u;
        s.resize(MAX_PATH);
        auto ptr = add ? PathAddBackslashW(s.data()) : PathRemoveBackslashW(s.data());
        return ptr && write(p, s.c_str()) ? p + U(ptr - s.data()) * 2 : 0u;
    };
    reg(24, "PathAddBackslash", [slash](U p) { return slash(p, true); });
    reg(25, "PathRemoveBackslash", [slash](U p) { return slash(p, false); });
    reg(26, "PathCombine", [this, write](U out, U a, U b) {
        wchar_t buf[MAX_PATH]{};
        return PathCombineW(buf, a ? ReadWide(mem_, a).c_str() : nullptr,
                            b ? ReadWide(mem_, b).c_str() : nullptr) &&
                       write(out, buf)
                   ? out
                   : 0u;
    });
    reg(28, "PathIsRelative", [this](U p) { return PathIsRelativeW(ReadWide(mem_, p).c_str()); });
    reg(42, "PathRemoveBlanks", [this, write](U p) {
        auto s = ReadWide(mem_, p);
        PathRemoveBlanksW(s.data());
        write(p, s.c_str());
        return 0;
    });
    reg(51, "StrStrI", [this](U p, U q) {
        auto s = ReadWide(mem_, p);
        auto found = StrStrIW(s.c_str(), ReadWide(mem_, q).c_str());
        return found ? p + U(found - s.c_str()) * 2 : 0u;
    });
    reg(116, "PathIsPrefix",
        [this](U a, U b) { return PathIsPrefixW(ReadWide(mem_, a).c_str(), ReadWide(mem_, b).c_str()); });
    reg(90, "SHGetAutoRunPath", [write](U p) {
        write(p, L"");
        return 0;
    });
    reg(0, "SHGetDocumentsString", [write](U p, U cch) {
        constexpr wchar_t docs[] = L"My Documents";
        return cch >= std::size(docs) && write(p, docs);
    });
    reg(0, "SHPropertySheetAddPages", unsupported);
    auto clear = [this](U p) {
        U value{};
        if (p)
            mem_.WriteBytes(p, &value, 4);
    };
    reg(232, "SHGetInputContext", [clear](U, U, U, U size) {
        clear(size);
        return 0;
    });
    reg(231, "SHSetInputContext", yes);
    reg(100, "SHLoadContextMenuExtensions", [clear](U, U, U, U, U, U, U out) {
        clear(out);
        return E_NOTIMPL;
    });
    reg(2021, "DMProcessConfigXML", [clear](U, U, U out) {
        clear(out);
        return E_NOTIMPL;
    });
    reg(101, "SHInvokeContextMenuCommand", unsupported);
    reg(102, "SHFreeContextMenuExtensions", unsupported);
    reg(71, "SHFontMgrCreate", unavailable);
    reg(72, "SHFontMgrManageFonts", unsupported);
    reg(73, "SHFontMgrDestroy", unavailable);
    reg(10, "SHCloseApps", yes);
    reg(22, "SHAppNotifyDone", yes);
    reg(33, "SHForceBaseState", yes);
    reg(39, "SHInputDialog", zero);
    reg(48, "SHCheckForContextMenu", zero);
    reg(94, "SHIsPreRapierApp", zero);
    reg(96, "SHGetDeviceFeatureLevel", yes);
    reg(108, "SHCreateNewItem", unsupported);
    reg(113, "SHChangeNotifyRegister", yes);
    reg(114, "SHChangeNotifyDeregister", yes);
    reg(130, "SHBoldFontAllowed", yes);
    reg(2011, "ExitWindowsEx", zero);

    // Device-only exports mirror phase4_deferred_aygshell.inc. Preserve the
    // distinction between HRESULT failures and zero with guest last-error.
    struct Deferred {
        uint16_t ordinal;
        const char* name;
        bool hresult;
    };
    static constexpr Deferred deferred[] = {
        {5, "IsPhoneAppWindow", false},
        {8, "SHImListPopup", false},
        {11, "GetRegisteredAppInfo", false},
        {12, "SetRegisteredAppInfo", false},
        {13, "FreeRegisteredAppInfo", false},
        {29, "ComboEditAutoComplete", false},
        {41, "SHCreateContextMenu", true},
        {43, "SHCreateMainWindow", false},
        {44, "EditSubProc", false},
        {45, "ComboSubProc", false},
        {46, "ComboBoxEditSubProc", false},
        {49, "SHEnableEditMenu", false},
        {50, "SHRunCpl", true},
        {62, "IsSANMessage", false},
        {63, "MinPowerOff", false},
        {67, "SHShowContextMenu", true},
        {68, "SHAnimationSequenceIsAnimating", false},
        {70, "LFHeightForPoint", false},
        {79, "SHSignalDone", false},
        {80, "SHNewProfileObj", false},
        {81, "SHEndProfileObj", false},
        {82, "SHRunFontManager", true},
        {85, "SHStartIfNeeded", false},
        {86, "SHClearStartedBit", false},
        {87, "SHStartProfile", false},
        {92, "IsFullScreenWindow", false},
        {93, "SHStartAndBlock", false},
        {95, "SHSavePWWarning", false},
        {98, "SHEnumPropSheetHandlers", true},
        {99, "SHForceBaseStateEx", false},
        {105, "SHTextBox", false},
        {106, "PhoneGetCallPropertyBag", true},
        {107, "PhoneGetCallProperties", true},
        {109, "SHDocManagerCreate", true},
        {110, "SHDocManagerRegister", true},
        {111, "SHDocManagerQuery", true},
        {112, "SHDocManagerDestroy", true},
        {117, "SHAnimateRects", false},
        {118, "SHScanBuffer", true},
        {119, "SHScanFile", true},
        {120, "SHFreeScanners", true},
        {121, "SHLock", false},
        {122, "SHUnlock", false},
        {123, "SHIsLocked", false},
        {124, "SHWriteLockState", false},
        {128, "SHGetEmergencyCallList", true},
        {132, "SHFindForegroundMenuBar", false},
        {133, "SHGetKOBits", false},
        {134, "SHSetKOBits", false},
        {135, "SHOnFullScreenAppActivate", false},
        {137, "GetProtocol", false},
        {138, "SHMakeCall", false},
        {139, "DrawFocusRectColor", false},
        {143, "AssociateNoteWithCall", false},
        {144, "SHGetTimeFormat", false},
        {145, "GetStandardFont", true},
        {146, "ClearFontManager", false},
        {147, "OnSettingChange", false},
        {148, "GetAppMetric", false},
        {149, "SHInitPresetMessages", false},
        {150, "SHReleasePresetMessages", false},
        {151, "SHRunPresetMessagesEdit", false},
        {152, "SHPopulatePresetMessageMenu", false},
        {153, "SHGetPresetMessage", false},
        {154, "SHSetPresetMessage", false},
        {158, "SHAnimateListviewOpen", false},
        {160, "PathFindNextComponent", false},
        {161, "SHSetBubbleRegion", false},
        {162, "SHPaintBubbleFrame", false},
        {163, "SHGetPowerOnTime", false},
        {164, "SHCreateCOleWindow", false},
        {165, "SHNotifyAppsOnDock", false},
        {166, "CreateBackgroundSpec", true},
        {167, "SHGetMessageBoxIcon", false},
        {168, "SHFadeImage", false},
        {169, "SHSetAsWatermark", false},
        {170, "SHSetSimToolkitMenu", false},
        {171, "SHToolkitQueryShell", false},
        {172, "SHGetNavBarItemRect", false},
        {174, "SHSameWindowProcesses", false},
        {175, "SHPreProcessLogFont", false},
        {176, "SHRegSetValueEx", false},
        {177, "SHGetStyleBkColor", false},
        {178, "SHGetStyleColor", false},
        {179, "SHGetStyleFont", false},
        {180, "NotifyAppsOnEvent", false},
        {181, "SHInsertPresetMessage", false},
        {182, "SHHandleHotkey", false},
        {184, "SHSetBack", false},
        {189, "SHDrawGradientBubbleTitle", false},
        {190, "CreateImageCache", false},
        {191, "DrawAlignedIcon", false},
        {192, "SHEnableRadio", false},
        {193, "SHKeyToVerb", false},
        {194, "SHProcessVerb", false},
        {195, "SHNotifyAppsOnHeadset", false},
        {196, "TZFindOpen", false},
        {197, "TZFindNext", false},
        {198, "TZGetData", false},
        {199, "TZFindClose", false},
        {201, "SHEscapeBubbleHtml", false},
        {202, "SHOriginalClassNameFromATL", false},
        {203, "SHEscapeAccelerators", false},
        {204, "SHGetSimToolkitMenu", false},
        {205, "SHSoundManGetDisplayNameList", false},
        {206, "SHSoundManGetFileName", false},
        {207, "SHSoundManGetDisplayName", false},
        {208, "SHNotifyAppsOnCallConnect", false},
        {209, "SHFindPreviousInstance", false},
        {210, "SHNotifyAppsOnCarkit", false},
        {211, "SHNotifyAppsOnSpeakerPhone", false},
        {212, "SHFindPreviousInstanceEx", false},
        {213, "SHGetLastActiveWindow", false},
        {214, "SHNotifyAppsOnIncomingCall", false},
        {215, "SHRegGetHLMDWValue", false},
        {216, "SHLoadSKFromReg", false},
        {217, "SHGetSystemDefaultLCID", false},
        {218, "SHGetFontHeight", false},
        {219, "SHGetUiInfo", false},
        {220, "SHGradientInit", false},
        {221, "SHGradientDeInit", false},
        {222, "SHGradientDraw", false},
        {223, "SHCopyBitmap", false},
        {224, "SHGetCarrierBrandingFlag", false},
        {225, "SHGetCarrierBranding", false},
        {226, "DoEditContextMenu", false},
        {227, "SHOnVoiceMailCountChange", false},
        {228, "SHLoadMenuExtensions", false},
        {229, "SHQueryMenuExtensions", false},
        {230, "SHLoadFileContextMenuExtensions", false},
        {233, "SHDrawBranding", false},
        {234, "SHDrawClippedText", false},
        {235, "SHMakeValidFilename", false},
        {236, "VerifyTrust", false},
        {237, "DisplayNotRunnableAppDialog", false},
        {238, "SHOnMissedCallCountChange", false},
        {239, "SHRunSafeApplet", false},
        {240, "SHUnEscapeAccelerators", false},
        {241, "LoadStringEtcOver", false},
        {242, "SHGetLocaleInfo", false},
        {243, "SHLucySendMsg", false},
        {244, "SHLucyGetTestMode", false},
        {245, "SHResizeDialogProc", false},
        {246, "Dbg_DumpMenu", false},
        {247, "Dbg_DumpGUID", false},
        {248, "Dbg_MaskToMneStr", false},
        {249, "GetMenuItemCountEM", false},
        {250, "GetMenuItemIDEM", false},
        {251, "GetMenuStateEM", false},
        {252, "InsertMenuItemEM", false},
        {253, "RegOpenKeyEM", false},
        {254, "RegQueryValueEM", false},
        {255, "CreateFontVariant", false},
        {256, "SHGUIDFromStringW", false},
        {257, "IUnknown_Set", false},
        {258, "IUnknown_SetOwner", false},
        {259, "IUnknown_GetObjectOfPDP", false},
        {260, "InitializeKH", false},
        {261, "TranslateMessageKH", false},
        {262, "SetKeyHoldableKH", false},
        {263, "Shell_MergeMenus", false},
        {264, "Shell_UnMergeMenus", false},
        {266, "SHFixMenuIndex", false},
        {267, "SHGetMenuItemData", false},
        {268, "SHSetMenuItemData", false},
        {269, "SHOnSAN_NOTIFY", false},
        {270, "SHCleanMenu", false},
        {271, "GetNextSpan", false},
        {272, "GetAppHWND", false},
        {273, "ClearAppHWND", false},
        {274, "SetForegroundApp", false},
        {275, "SHSubclassWindow", false},
        {276, "SHDialogAutoClose", false},
        {277, "SHSendShellMessage", false},
        {278, "SHGetShellWindow", false},
        {279, "HomeHideOwnedWindows", false},
        {280, "SHMapCallerPtrArray", false},
        {281, "SHGetMetric", false},
        {282, "SHGetScreenOrientation", false},
        {283, "SHFindMenuBarInternal", false},
        {284, "SHStretchBitmap", false},
        {285, "SHGetBitmapLogPixels", false},
        {286, "HIDPI_ImageList_LoadImage", false},
        {287, "HIDPI_ImageList_ReplaceIcon", false},
        {288, "SHBorderRectangle", false},
        {289, "SHBorderPolyline", false},
        {290, "SHStretchBltBitmap", false},
        {291, "SHStretchBltBitmapEx", false},
        {292, "SHGetDPISpecificRegKey", false},
        {293, "SHRectangle", false},
        {294, "SHPolyline", false},
        {295, "SHIsPreOzoneUpdate", false},
        {296, "SetWindowPosOnRotate", false},
        {297, "SHRCMLDialogProc", false},
        {298, "SHSetDisplayRotation", false},
        {299, "SHGetDisplayRotation", false},
        {300, "SHSetStretchMode", false},
        {301, "SetDialogAutoScrollBar", false},
        {304, "SHRegGetHKCUDWValue", false},
        {305, "SHGetLandscapeRotationSettings", false},
        {306, "SHCopyIcon", false},
        {307, "SHStretchIcon", false},
        {308, "SHSkipDialogInitialFocus", false},
        {310, "DPI_LoadLibraryRes", false},
        {311, "DPI_LoadImageFile", false},
        {312, "SHGetUIMetrics", false},
        {313, "SHLoadFontFromResource", false},
        {314, "SHSipMightBlockUI", false},
        {315, "DelMRUString", false},
        {316, "CreateMRUListA", false},
        {317, "CreateMRUListW", false},
        {318, "FreeMRUList", false},
        {319, "AddMRUStringA", false},
        {320, "AddMRUStringW", false},
        {321, "FindMRUStringA", false},
        {322, "FindMRUStringW", false},
        {323, "EnumMRUListA", false},
        {324, "EnumMRUListW", false},
        {325, "AddMRUData", false},
        {326, "FindMRUData", false},
        {327, "PopulateComboWithMRU", false},
        {328, "PopulateMenuWithMRU", false},
        {329, "SHDeleteTodayWallpaper", false},
        {330, "DPI_ExtractIconEx", false},
        {331, "SHDrawTextOverImage", false},
        {332, "SHEnableSoftkey", false},
        {333, "RegistryGetDWORD", false},
        {334, "RegistryGetString", false},
        {335, "RegistrySetDWORD", false},
        {336, "RegistrySetString", false},
        {337, "RegistryTestExchangeDWORD", false},
        {338, "RegistryNotifyApp", false},
        {339, "RegistryNotifyWindow", false},
        {340, "RegistryNotifyMsgQueue", false},
        {341, "RegistryCloseNotification", false},
        {342, "RegistryStopNotification", false},
        {343, "RegistryBatchNotification", false},
        {344, "RegistryNotifyCallback", false},
        {345, "SHGetLegacySupportWindow", false},
        {346, "SHReleaseLegacySupportWindow", false},
        {347, "IsModulePreWinCE421", false},
        {348, "SHInitDialerClass", false},
        {349, "SHAppendAutorunPath", false},
        {350, "FileDrmIsDRM", false},
        {351, "FileDrmCreateFile", false},
        {352, "FileDrmCreateForwardableContent", false},
        {353, "FileDrmNotifyEnable", false},
        {354, "FileDrmNotifyDisable", false},
        {355, "FileDrmShowLicenseInfo", false},
        {356, "FileDrmHandleError", false},
        {357, "FileDrmRenewRights", false},
        {358, "FileDrmGetMetric", false},
        {359, "FileDrmVerifyRights", false},
        {360, "FileDrmCommitRights", false},
        {361, "FileDrmDeleteFile", false},
        {362, "FileDrmStoreContent", false},
        {363, "IsScreenRotationSupported", false},
        {364, "QueryPolicy", false},
        {365, "SKDrawGradientBackgroundEx", false},
        {366, "CheckPhoneFeatureLevel", false},
        {367, "SHLoadHelperObject", false},
        {368, "SHDrawMultipleGradientBackground", false},
        {369, "SHGetGradientColor", false},
        {370, "SHDrawMultipleGradient", false},
        {371, "SHUpdateSysColors", false},
        {372, "ActiveSyncStart", false},
        {373, "ActiveSyncStop", false},
        {374, "SHVerifyBackgroundImageRights", false},
        {375, "SHAnimationSequenceInit", false},
        {376, "SHAnimationSequenceFree", false},
        {377, "SHAnimationSequenceLaunch", false},
        {378, "SHAnimationSequenceHandleTimer", false},
        {379, "SHAnimationSequenceHalt", false},
        {380, "OnDefTalkButton", false},
        {381, "PopulateAndLaunchDialer", false},
        {382, "SHUpdateBaseHue", false},
        {383, "SHDrawIconEx", false},
        {384, "SHDrawIcon", false},
        {385, "SHDrawIconColor", false},
        {386, "FileDrmVerifyRightsEx", false},
        {387, "SndGetSoundDirectoriesList", false},
        {388, "SndGetSoundFileList", false},
        {389, "SndSetSound", false},
        {390, "SndGetSound", false},
        {391, "LoadStringEtcOverNoCache", false},
        {392, "SHCameraCapture", false},
        {393, "SHVerifyEventSoundRights", false},
        {394, "SHTranslateQwertyToPhone", false},
        {395, "SndSetSoundI", true},
        {423, "RegistryDeleteValue", false},
        {1000, "SHTurnScreenOn", false},
        {1003, "SHSetSoftKey", false},
        {1004, "SHShowSoftKeys", false},
        {1005, "UIHGetTextToStruct", false},
        {1006, "UIHSetTextFromStruct", false},
        {1007, "UIHLimitTextControls", false},
        {1008, "UIHSetHWNDToStruct", false},
        {2000, "SHVoiceTagTrain", false},
        {2001, "SHVoiceTagRecognize", false},
        {2002, "SHVoiceTagPlayback", false},
        {2003, "SHVoiceTagDelete", false},
        {2004, "SHGetStartMRU", true},
        {2005, "SHStartMRUHookProc", false},
        {2006, "SHIdleTimerReset", false},
        {2007, "SHCreateBannerDisplay", true},
        {2008, "SHOnPluginDataChange", true},
        {2009, "RegisterBackgroundControl", true},
        {2010, "AMIgnoreMetricChanges", false},
        {2012, "STHStreamBackgroundSpec", true},
        {2013, "SHEnumFiles", false},
        {2014, "SHGetSoundFileList", false},
        {2015, "Vibrate", true},
        {2016, "VibrateStop", true},
        {2017, "VibrateGetDeviceCaps", false},
        {2018, "SHShowSimToolkitUI", false},
        {2019, "VerifyFileTrust", false},
        {2020, "SHEnumFolders", false},
        {2022, "SHRefreshStartMenu", false},
        {2023, "SHGetDeviceStateInfo", false},
        {2024, "SystemStatusDisplay_Create", true},
        {2025, "SystemStatusDisplay_Destroy", true},
        {2026, "SystemStatusDisplay_SetAppType", true},
        {2027, "SystemStatusDisplay_GetWidth", true},
        {2028, "SystemStatusDisplay_Draw", true},
        {2029, "SystemStatusDisplay_LoadIconCache", true},
        {2030, "SystemStatusDisplay_ColorChange", true},
        {2031, "SystemStatusDisplay_GetBlinkRequirements", true},
        {2032, "SHCHGetCOLORREF", false},
        {2033, "SHCHSetColorFromAttribute", false},
        {2034, "SHCHSetColorFromString", false},
        {2035, "SHImeOnKeyPress", false},
        {2037, "SHImeGetClearMessage", false},
        {2038, "SHImeSetModeIcon", false},
        {2039, "SHImeSetCustomInputIcons", false},
        {2040, "SystemStatusDisplay_SetCustomInputIcons", true},
        {2042, "GetOpenFileNameEx", false},
        {2043, "SHGetSaveFileName", false},
        {2044, "CalendarNewAppointment", false},
        {2045, "ContactsNewContact", false},
        {0, "ADChgTaskList", false},
        {0, "ADChgTrustedSrcList", false},
        {0, "ADRegisterCallback", false},
        {0, "ADTaskInfo", false},
    };
    for (auto d : deferred) {
        if (d.hresult)
            reg(d.ordinal, d.name, unsupported);
        else
            reg(d.ordinal, d.name, unavailable);
    }
}
} // namespace wcecl
