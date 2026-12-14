#include "hle_gui_state.h"
#include "guest_rsrc.h"
#include <algorithm>
#include <utility>
#include <imm.h>
#include <commctrl.h>

namespace wcecl {
namespace {
using Pos = std::array<U, 7>;
Pos Pack(const WINDOWPOS& p) {
    return {
        ToGuestHandle(p.hwnd), ToGuestHandle(p.hwndInsertAfter), U(p.x), U(p.y), U(p.cx), U(p.cy), p.flags};
}
WINDOWPOS Unpack(const Pos& p) {
    return {Win(p[0]), Win(p[1]), int(p[2]), int(p[3]), int(p[4]), int(p[5]), p[6]};
}
bool StringIn(U m) {
    return m == WM_SETTEXT || m == LB_ADDSTRING || m == CB_ADDSTRING || m == LB_INSERTSTRING ||
           m == CB_INSERTSTRING;
}
bool StringOut(U m) { return m == WM_GETTEXT || m == LB_GETTEXT || m == CB_GETLBTEXT; }
U Invoke(GuestCpu& cpu, U proc, U h, U msg, U w, U l) {
    U result{};
    cpu.CallGuest(proc, {h, msg, w, l}, &result);
    return result;
}
} // namespace
// A frame owns the temporary CE representation for exactly one callback.
// Forwarding to USER32 keeps the native structure and refreshes the CE copy.
struct ActiveMessageFrame {
    ThreadGuiContext& ctx;
    HWND hwnd;
    U msg;
    WPARAM wp;
    LPARAM lp;
    ActiveMessageFrame* previous = ctx.frame;
    U w = U(wp), l = U(lp), temp{};
    size_t bytes{};
    GuestMemory& mem = ctx.gui.mem;
    void Copy(void* ptr, size_t n, bool toHost) {
        if (!temp) {
            temp = mem.Allocate(n, kRead | kWrite);
            l = temp;
            bytes = n;
        }
        if (!temp)
            return;
        if (toHost)
            mem.ReadBytes(temp, ptr, n);
        else
            mem.WriteBytes(temp, ptr, n);
    }
    void Convert(bool toHost, CreatingWindowCtx* create = nullptr) {
        if (msg == EM_GETSEL && (wp || lp)) {
            if (!temp) {
                temp = mem.Allocate(8, kRead | kWrite);
                w = wp ? temp : 0;
                l = lp && temp ? temp + 4 : 0;
            }
            if (!temp)
                return;
            if (toHost) {
                if (wp)
                    mem.ReadBytes(w, reinterpret_cast<void*>(wp), 4);
                if (lp)
                    mem.ReadBytes(l, reinterpret_cast<void*>(lp), 4);
            } else {
                if (wp)
                    mem.WriteBytes(w, reinterpret_cast<void*>(wp), 4);
                if (lp)
                    mem.WriteBytes(l, reinterpret_cast<void*>(lp), 4);
            }
            return;
        }
        if (!lp)
            return;
        auto ptr = reinterpret_cast<void*>(lp);
        if (msg == WM_CREATE || msg == WM_NCCREATE) {
            if (temp)
                return;
            auto& s = *static_cast<CREATESTRUCTW*>(ptr);
            if (create) {
                U data[]{create->param,
                         create->info.instance,
                         ToGuestHandle(s.hMenu),
                         ToGuestHandle(s.hwndParent),
                         U(s.cy),
                         U(s.cx),
                         U(s.y),
                         U(s.x),
                         U(s.style),
                         create->title,
                         create->name,
                         create->info.ex};
                Copy(data, sizeof data, false);
            } else {
                // Dialog-template child control created directly by USER32.
                bool has_title = s.lpszName && reinterpret_cast<uintptr_t>(s.lpszName) >= 65536;
                bool has_cls = s.lpszClass && reinterpret_cast<uintptr_t>(s.lpszClass) >= 65536;
                size_t title_bytes = has_title ? (wcslen(s.lpszName) + 1) * 2 : 0;
                size_t cls_bytes = has_cls ? (wcslen(s.lpszClass) + 1) * 2 : 0;
                size_t total = 48 + title_bytes + cls_bytes;
                temp = mem.Allocate(total, kRead | kWrite);
                if (!temp)
                    return;
                l = temp;
                bytes = total;
                U title_va = has_title ? temp + 48 : U(reinterpret_cast<uintptr_t>(s.lpszName));
                U cls_va = has_cls ? U(temp + 48 + title_bytes) : U(reinterpret_cast<uintptr_t>(s.lpszClass));
                U data[]{0u,
                         0u,
                         ToGuestHandle(s.hMenu),
                         ToGuestHandle(s.hwndParent),
                         U(s.cy),
                         U(s.cx),
                         U(s.y),
                         U(s.x),
                         U(s.style),
                         title_va,
                         cls_va,
                         U(s.dwExStyle)};
                mem.WriteBytes(temp, data, 48);
                if (has_title)
                    mem.WriteBytes(title_va, s.lpszName, title_bytes);
                if (has_cls)
                    mem.WriteBytes(cls_va, s.lpszClass, cls_bytes);
            }
        } else if (StringIn(msg)) {
            if (!toHost && !temp)
                Copy(ptr, (wcslen(static_cast<wchar_t*>(ptr)) + 1) * 2, false);
        } else if (StringOut(msg)) {
            if (!temp && msg != WM_GETTEXT) {
                auto len = SendMessageW(hwnd, msg == LB_GETTEXT ? LB_GETTEXTLEN : CB_GETLBTEXTLEN, wp, 0);
                if (len < 0 || len > 0x100000)
                    return;
                bytes = (size_t(len) + 1) * 2;
            } else if (msg == WM_GETTEXT)
                bytes = size_t(w) * 2;
            if (bytes && bytes <= 0x200002)
                Copy(ptr, bytes, toHost);
        } else if (msg == WM_GETMINMAXINFO)
            Copy(ptr, 40, toHost);
        else if (msg == WM_NOTIFY) {
            auto& hdr = *static_cast<NMHDR*>(ptr);
            U data[]{ToGuestHandle(hdr.hwndFrom), U(hdr.idFrom), hdr.code};
            if (!toHost)
                Copy(data, sizeof data, false);
        } else if (msg == WM_WINDOWPOSCHANGING || msg == WM_WINDOWPOSCHANGED) {
            auto& pos = *static_cast<WINDOWPOS*>(ptr);
            auto p = Pack(pos);
            Copy(&p, sizeof p, toHost);
            if (toHost && msg == WM_WINDOWPOSCHANGING)
                pos = Unpack(p);
        } else if (msg == WM_NCCALCSIZE) {
            if (!wp)
                Copy(ptr, 16, toHost);
            else {
                auto& s = *static_cast<NCCALCSIZE_PARAMS*>(ptr);
                struct Calc {
                    RECT r[3];
                    U va;
                    Pos pos;
                } data{};
                if (!temp) {
                    temp = mem.Allocate(sizeof data, kRead | kWrite);
                    l = temp;
                }
                if (!temp)
                    return;
                memcpy(data.r, s.rgrc, 48);
                data.va = temp + 52;
                data.pos = Pack(*s.lppos);
                Copy(&data, sizeof data, toHost);
                if (toHost) {
                    memcpy(s.rgrc, data.r, 48);
                    *s.lppos = Unpack(data.pos);
                }
            }
        }
    }
    ~ActiveMessageFrame() {
        ctx.frame = previous;
        if (temp) {
            Convert(true);
            mem.Free(temp);
        }
    }
};
namespace {
U Forward(GuestCpu& cpu, WNDPROC proc, U h, U m, U w, U l, bool post = false) {
    auto hwnd = Win(h);
    auto& mem = cpu.Memory();
    auto send = [&](WPARAM a, LPARAM b) -> U {
        if (post)
            return PostMessageW(hwnd, m, a, b);
        if (proc)
            return U(CallWindowProcW(proc, hwnd, m, a, b));
        return U(SendMessageW(hwnd, m, a, b));
    };
    auto ctx = ThreadGuiContext::current;
    if (proc && ctx)
        for (auto f = ctx->frame; f; f = f->previous) {
            if (f->hwnd == hwnd && f->msg == m && f->w == w && f->l == l) {
                f->Convert(true);
                auto result = send(f->wp, f->lp);
                f->Convert(false);
                return result;
            }
        }
    if (m == TB_INSERTMARKHITTEST || m == TB_ADDBUTTONSW || m == TB_BUTTONSTRUCTSIZE) {
        wchar_t cls[64]{};
        GetClassNameW(hwnd, cls, 64);
        if (!_wcsicmp(cls, TOOLBARCLASSNAMEW)) {
            // CE TB_ADDTOOLTIPS collides with desktop TB_INSERTMARKHITTEST.
            if (m == TB_INSERTMARKHITTEST) return TRUE;
            if (m == TB_BUTTONSTRUCTSIZE) return send(sizeof(TBBUTTON), 0);
            if (post || !l || w > 65535) return 0;
            struct CeButton {
                int bitmap, command;
                BYTE state, style, reserved[2];
                U data, text;
            };
            static_assert(sizeof(CeButton) == 20);
            std::vector<CeButton> input(w);
            if (!mem.ReadBytes(l, input.data(), w * sizeof(CeButton))) return 0;
            std::vector<TBBUTTON> buttons(w);
            std::vector<std::wstring> strings(w);
            for (U i = 0; i < w; ++i) {
                const auto& src = input[i];
                auto& dst = buttons[i];
                dst.iBitmap = src.bitmap;
                dst.idCommand = src.command;
                dst.fsState = src.state;
                dst.fsStyle = src.style;
                dst.dwData = src.data;
                if (src.text < 65536 || src.text == UINT32_MAX) {
                    dst.iString = int32_t(src.text);
                } else {
                    strings[i] = ReadWide(mem, src.text);
                    dst.iString = reinterpret_cast<INT_PTR>(strings[i].c_str());
                }
            }
            return send(w, LPARAM(buttons.data()));
        }
    }
    // USER32 requires synchronous delivery for messages carrying pointers.
    if (post && (StringIn(m) || StringOut(m) || m == EM_GETSEL || m == WM_NOTIFY || m == WM_GETMINMAXINFO ||
                 m == WM_WINDOWPOSCHANGING || m == WM_WINDOWPOSCHANGED || m == WM_NCCALCSIZE ||
                 m == WM_CREATE || m == WM_NCCREATE)) {
        cpu.SetLastError(ERROR_MESSAGE_SYNC_ONLY);
        return 0;
    }
    if (m == EM_GETSEL) {
        DWORD start{}, end{};
        auto result = send(w ? WPARAM(&start) : 0, l ? LPARAM(&end) : 0);
        if (w)
            mem.WriteBytes(w, &start, 4);
        if (l)
            mem.WriteBytes(l, &end, 4);
        return result;
    }
    if (l && StringIn(m)) {
        auto text = ReadWide(mem, l);
        return send(w, LPARAM(text.c_str()));
    }
    if (l && StringOut(m)) {
        auto n = m == WM_GETTEXT
                     ? LRESULT(w)
                     : SendMessageW(hwnd, m == LB_GETTEXT ? LB_GETTEXTLEN : CB_GETLBTEXTLEN, w, 0) + 1;
        if (n <= 0 || n > 0x100001)
            return 0;
        std::vector<wchar_t> buf(n);
        auto result = send(w, LPARAM(buf.data()));
        if (result < U(n))
            mem.WriteBytes(l, buf.data(), (size_t(result) + 1) * 2);
        return result;
    }
    if (l && (m == WM_WINDOWPOSCHANGING || m == WM_WINDOWPOSCHANGED)) {
        auto p = Unpack(ReadGui<Pos>(mem, l));
        auto r = send(w, LPARAM(&p));
        auto out = Pack(p);
        mem.WriteBytes(l, &out, sizeof out);
        return r;
    }
    if (l && (m == WM_GETMINMAXINFO || (m == WM_NCCALCSIZE && !w))) {
        MINMAXINFO info{};
        size_t n = m == WM_GETMINMAXINFO ? 40 : 16;
        if (!mem.ReadBytes(l, &info, n))
            return 0;
        auto r = send(w, LPARAM(&info));
        mem.WriteBytes(l, &info, n);
        return r;
    }
    if (l && m == WM_NOTIFY) {
        auto hdr = ReadGui<std::array<U, 3>>(mem, l);
        NMHDR native{Win(hdr[0]), hdr[1], hdr[2]};
        return send(w, LPARAM(&native));
    }
    if (l && m == WM_NCCALCSIZE && w) {
        NCCALCSIZE_PARAMS calc{};
        U posVa{};
        Pos packed{};
        if (l > UINT32_MAX - 52 || !mem.ReadBytes(l, calc.rgrc, 48) || !mem.ReadBytes(l + 48, &posVa, 4) ||
            !mem.ReadBytes(posVa, &packed, sizeof packed))
            return 0;
        auto pos = Unpack(packed);
        calc.lppos = &pos;
        auto result = send(w, LPARAM(&calc));
        packed = Pack(pos);
        mem.WriteBytes(l, calc.rgrc, 48);
        mem.WriteBytes(posVa, &packed, sizeof packed);
        return result;
    }
    if (l && (m == WM_CREATE || m == WM_NCCREATE))
        return 0;
    return send(w, int32_t(l));
}
LRESULT Dispatch(HWND h, U m, WPARAM w, LPARAM l, bool dialog) {
    auto ctx = ThreadGuiContext::current;
    if (ctx) {
        auto& g = ctx->gui;
        auto create = ctx->creating;
        WindowInfo info{};
        {
            std::lock_guard lock(g.gui_mutex);
            auto it = g.windows.find(h);
            if (it == g.windows.end() && create && !create->bound && bool(create->info.dialog) == dialog) {
                create->bound = h;
                it = g.windows.emplace(h, create->info).first;
            }
            if (it == g.windows.end() && !dialog) {
                if (auto atom = ATOM(GetClassLongPtrW(h, GCW_ATOM))) {
                    if (auto cls = g.classes.find(atom); cls != g.classes.end() && cls->second.second[1]) {
                        WindowInfo wi{};
                        wi.proc = cls->second.second[1];
                        wi.instance = cls->second.second[4];
                        wi.previous = DefWindowProcW;
                        it = g.windows.emplace(h, wi).first;
                    }
                }
            }
            if (it != g.windows.end())
                info = it->second;
        }
        U proc = dialog ? info.dialog : info.proc;
        if (proc) {
            ActiveMessageFrame frame{*ctx, h, m, w, l};
            ctx->frame = &frame;
            CreatingWindowCtx* matched_create = (create && create->bound == h) ? create : nullptr;
            frame.Convert(false, matched_create);
            auto result = Invoke(ctx->cpu, proc, ToGuestHandle(h), m, frame.w, frame.l);
            if (m == WM_NCDESTROY) {
                std::lock_guard lock(g.gui_mutex);
                g.windows.erase(h);
                std::erase_if(g.timers, [h](auto& t) { return t.first.first == h; });
            }
            return int32_t(result);
        }
    }
    return dialog ? 0 : DefWindowProcW(h, m, w, l);
}
LRESULT CALLBACK WceHostWndProc(HWND h, UINT m, WPARAM w, LPARAM l) { return Dispatch(h, m, w, l, false); }
INT_PTR CALLBACK WceHostDlgProc(HWND h, UINT m, WPARAM w, LPARAM l) { return Dispatch(h, m, w, l, true); }
void CALLBACK WceHostTimerProc(HWND h, UINT m, UINT_PTR id, DWORD) {
    auto ctx = ThreadGuiContext::current;
    if (!ctx)
        return;
    U proc{};
    {
        std::lock_guard lock(ctx->gui.gui_mutex);
        auto& t = ctx->gui.timers;
        if (auto it = t.find({h, U(id)}); it != t.end())
            proc = it->second;
    }
    if (proc)
        Invoke(ctx->cpu, proc, ToGuestHandle(h), m, U(id), GetTickCount());
}
} // namespace
U GuiState::Thunk(WNDPROC proc) {
    if (!proc)
        return 0;
    std::lock_guard lock(gui_mutex);
    auto& va = reverse[proc];
    if (!va)
        va = loader.RegisterFunction(
            0, "", BindApi([proc](GuestCpu& c, U h, U m, U w, U l) { return Forward(c, proc, h, m, w, l); }));
    return va;
}
U GuiState::Long(HWND h, int index, bool set, U value) {
    WindowInfo info{};
    {
        std::lock_guard lock(gui_mutex);
        if (auto it = windows.find(h); it != windows.end())
            info = it->second;
    }
    if (index == GWLP_WNDPROC) {
        auto native = reinterpret_cast<WNDPROC>(GetWindowLongPtrW(h, index));
        auto old = info.proc ? info.proc : Thunk(native);
        if (set && value && old) {
            if (native != WceHostWndProc && !SetWindowLongPtrW(h, index, LONG_PTR(WceHostWndProc)))
                return 0;
            std::lock_guard lock(gui_mutex);
            auto& win = windows[h];
            win.proc = value;
            if (native != WceHostWndProc)
                win.previous = native;
        }
        return old;
    }
    if (index == GWLP_HINSTANCE || (info.dialog && index == 4)) {
        auto old = index == 4 ? info.dialog : info.instance;
        if (set) {
            std::lock_guard lock(gui_mutex);
            (index == 4 ? windows[h].dialog : windows[h].instance) = value;
        }
        return old;
    }
    if (info.dialog && (index == 0 || index == 8))
        index = index ? DWLP_USER : DWLP_MSGRESULT;
    if (index == GWLP_USERDATA || index == GWLP_ID ||
        (info.dialog && (index == DWLP_USER || index == DWLP_MSGRESULT)))
        return U(set ? SetWindowLongPtrW(h, index, int32_t(value)) : GetWindowLongPtrW(h, index));
    U old = U(set ? SetWindowLongW(h, index, LONG(value)) : GetWindowLongW(h, index));
    if (index == GWL_EXSTYLE) {
        old |= info.ex & 0x80000000u;
        if (set) {
            std::lock_guard lock(gui_mutex);
            windows[h].ex = value;
        }
    }
    return old;
}

namespace {
GuiState::Class LookupClass(GuiState& g, const ResourceName& name, bool remove = false) {
    std::lock_guard lock(g.gui_mutex);
    for (auto& [atom, item] : g.classes) {
        if (name.va < 65536 ? name.va == atom : !_wcsicmp(item.first.c_str(), name.text.c_str())) {
            auto result = item.second;
            if (remove)
                g.classes.erase(atom);
            return result;
        }
    }
    return {};
}
struct Creating {
    ThreadGuiContext& ctx;
    CreatingWindowCtx data;
    CreatingWindowCtx* prev;
    Creating(ThreadGuiContext& c, CreatingWindowCtx d)
        : ctx(c), data(d), prev(std::exchange(c.creating, &data)) {}
    ~Creating() { ctx.creating = prev; }
};
struct GuestMsg {
    U h, msg, w, l, time;
    POINT point;
};
static_assert(sizeof(GuestMsg) == 28);
MSG NativeMsg(GuestMemory& mem, U p) {
    auto a = ReadGui<GuestMsg>(mem, p);
    MSG msg{Win(a.h), a.msg, a.w, int32_t(a.l), a.time, a.point};
    if (a.msg == WM_TIMER)
        msg.lParam = a.l ? LPARAM(WceHostTimerProc) : 0;
    return msg;
}
bool StoreMsg(GuiState& g, U p, const MSG& msg) {
    GuestMsg a{ToGuestHandle(msg.hwnd), msg.message, U(msg.wParam), U(msg.lParam), msg.time, msg.pt};
    if (a.msg == WM_TIMER && a.l) {
        std::lock_guard lock(g.gui_mutex);
        auto it = g.timers.find({msg.hwnd, a.w});
        a.l = it == g.timers.end() ? 0 : it->second;
    }
    return g.mem.WriteBytes(p, &a, sizeof a);
}
// Walk standard (CE) variable-length templates, including ordinal names and alignment.
std::vector<BYTE> Template(GuestMemory& mem, U p) {
    auto head = ReadGui<DLGTEMPLATE>(mem, p);
    size_t off = sizeof head;
    bool valid = true;
    auto word = [&]() {
        WORD x{};
        if (off > 0x100000 || p + off + 2 > 0x100000000ULL || !mem.ReadBytes(U(p + off), &x, 2))
            valid = false;
        off += 2;
        return x;
    };
    auto field = [&]() {
        auto x = word();
        if (x == 0xffff)
            word();
        else
            while (x && valid)
                x = word();
    };
    field();
    field();
    field();
    if (head.style & DS_SETFONT) {
        word();
        field();
    }
    for (U i = 0; i < head.cdit && valid; i++) {
        off = ((off + 3) & ~size_t(3)) + sizeof(DLGITEMTEMPLATE);
        field();
        field();
        auto extra = word();
        if (extra >= 2)
            off += extra - 2;
    }
    std::vector<BYTE> bytes(valid ? off : 0);
    if (!valid || !mem.ReadBytes(p, bytes.data(), off))
        return {};
    return bytes;
}
template <class F> int TextOutBuffer(GuestMemory& mem, U p, U n, F fn) {
    if (!n || n > 0x100000)
        return 0;
    std::vector<wchar_t> buf(n);
    int len = fn(buf.data(), int(n));
    if (len < 0 || U(len) >= n || !mem.WriteBytes(p, buf.data(), (size_t(len) + 1) * 2))
        return 0;
    return len;
}
} // namespace
void MinimalHle::RegisterWindow() {
    auto& g = *gui_;
    auto reg = [this, &g](uint16_t ord, const char* name, auto fn) {
        return loader_.RegisterFunction(ord, name, [&g, handler = BindApi(fn)](GuestCpu& cpu) {
            WithGuiContext(g, cpu, handler);
        });
    };

    reg(860, "GetKeyState", [](int k) { return int(GetKeyState(k)); });
    reg(826, "GetAsyncKeyState", [](int k) { return int(GetAsyncKeyState(k)); });
    reg(704, "SetFocus", [](U h) { return ToGuestHandle(SetFocus(Win(h))); });
    reg(705, "GetFocus", [] { return ToGuestHandle(GetFocus()); });
    reg(703, "SetActiveWindow", [](U h) { return ToGuestHandle(SetActiveWindow(Win(h))); });
    reg(706, "GetActiveWindow", [] { return ToGuestHandle(GetActiveWindow()); });
    reg(702, "SetForegroundWindow", [](U h) { return SetForegroundWindow(Win(h)); });
    reg(701, "GetForegroundWindow", [] { return ToGuestHandle(GetForegroundWindow()); });
    reg(708, "SetCapture", [](U h) { return ToGuestHandle(SetCapture(Win(h))); });
    reg(709, "ReleaseCapture", [] { return ReleaseCapture(); });
    reg(707, "GetCapture", [] { return ToGuestHandle(GetCapture()); });
    reg(734, "GetCursorPos", [this](U p) {
        POINT pos{};
        return GetCursorPos(&pos) && mem_.WriteBytes(p, &pos, sizeof pos);
    });
    reg(862, "GetMessagePos", [] { return GetMessagePos(); });
    reg(845, "TrackPopupMenuEx", [this](U menu, U flags, int x, int y, U h, U p) {
        TPMPARAMS params{};
        if (p && !mem_.ReadBytes(p, &params, sizeof params)) return FALSE;
        return TrackPopupMenuEx(Menu(menu), flags, x, y, Win(h), p ? &params : nullptr);
    });
    reg(682, "SetCursor", [](U h) { return ToGuestHandle(SetCursor(ToHostHandle<HCURSOR>(h))); });
    reg(737, "ShowCursor", [](int show) { return ShowCursor(show); });
    reg(835, "RegisterHotKey",
        [](U h, int id, U mods, U key) { return RegisterHotKey(Win(h), id, mods, key); });
    reg(836, "UnregisterHotKey", [](U h, int id) { return UnregisterHotKey(Win(h), id); });
    reg(1156, "UnregisterFunc1", [] { return TRUE; });
    for (bool icon : {true, false}) {
        reg(icon ? 728 : 683, icon ? "LoadIconW" : "LoadCursorW", [this, icon](U inst, U name) {
            if (!inst) {
                ResourceName resource(mem_, name);
                return ToGuestHandle(icon ? LoadIconW(nullptr, resource) : LoadCursorW(nullptr, resource));
            }
            U base = ModuleBase(inst);
            auto group = FindGuestResource(mem_, base, name, icon ? 14 : 12);
            if (group && group->size >= 20 && group->size <= 6 + 14 * 65535) {
                std::vector<BYTE> dir(group->size);
                if (!mem_.ReadBytes(group->data_va, dir.data(), dir.size())) return 0u;
                U count = dir[4] | (U(dir[5]) << 8);
                if (!count || 6 + count * 14 > dir.size()) return 0u;
                int id = LookupIconIdFromDirectoryEx(dir.data(), icon, 0, 0, LR_DEFAULTSIZE);
                auto image = FindGuestResource(mem_, base, U(id), icon ? 3 : 1);
                if (id && image && image->size >= 4 && image->size <= 16 * 1024 * 1024) {
                    std::vector<BYTE> data(image->size);
                    if (mem_.ReadBytes(image->data_va, data.data(), data.size())) {
                        auto h = CreateIconFromResourceEx(data.data(), image->size, icon, 0x30000, 0, 0,
                                                          LR_DEFAULTSIZE);
                        if (h) return ToGuestHandle(h);
                    }
                }
            }
            return icon ? 0u : ToGuestHandle(LoadCursorW(nullptr, MAKEINTRESOURCEW(32512) /* IDC_ARROW */));
        });
    }
    reg(726, "DrawIconEx", [&g](U dc, int x, int y, U icon, int w, int h, U frame, U brush, U flags) {
        g.SyncDcToHost(Dc(dc));
        auto ok = DrawIconEx(Dc(dc), x, y, ToHostHandle<HICON>(icon), w, h, frame,
                             ToHostHandle<HBRUSH>(brush), flags);
        g.SyncDcToGuest(Dc(dc));
        return ok;
    });
    reg(291, "EnumWindows", [](GuestCpu& c, U fn, U param) {
        std::vector<HWND> windows;
        if (!fn || !EnumWindows(
                       [](HWND h, LPARAM p) -> BOOL {
                           reinterpret_cast<std::vector<HWND>*>(p)->push_back(h);
                           return TRUE;
                       },
                       reinterpret_cast<LPARAM>(&windows)))
            return false;
        for (auto h : windows) {
            U result{};
            if (c.CallGuest(fn, {ToGuestHandle(h), param}, &result) != StopReason::ReturnSentinel || !result)
                return false;
        }
        return true;
    });

    reg(673, "RegisterClipboardFormatW",
        [this](U p) { return RegisterClipboardFormatW(ReadWide(mem_, p).c_str()); });
    reg(668, "OpenClipboard", [](U h) { return OpenClipboard(Win(h)); });
    reg(669, "CloseClipboard", [] { return CloseClipboard(); });
    reg(677, "EmptyClipboard", [] { return EmptyClipboard(); });
    reg(678, "IsClipboardFormatAvailable", [](U format) { return IsClipboardFormatAvailable(format); });
    reg(672, "GetClipboardData", [this](U format) {
        if (format != CF_TEXT && format != CF_UNICODETEXT) return 0u;
        auto data = GetClipboardData(format);
        if (!data) return 0u;
        auto size = GlobalSize(data);
        if (!size || size > UINT32_MAX) return 0u;
        auto src = GlobalLock(data);
        if (!src) return 0u;
        U dst = heap_.Alloc(U(size));
        if (dst && !mem_.WriteBytes(dst, src, size)) {
            heap_.Free(dst);
            dst = 0;
        }
        GlobalUnlock(data);
        return dst;
    });
    reg(671, "SetClipboardData", [this](U format, U p) {
        if (!p || (format != CF_TEXT && format != CF_UNICODETEXT)) return 0u;
        U unit = format == CF_TEXT ? 1u : 2u;
        U size = 0;
        WORD ch{};
        do {
            if (size >= 16 * 1024 * 1024 || size > UINT32_MAX - p || !mem_.ReadBytes(p + size, &ch, unit))
                return 0u;
            size += unit;
        } while (ch);
        auto data = GlobalAlloc(GMEM_MOVEABLE, size);
        if (!data) return 0u;
        auto dst = GlobalLock(data);
        bool ok = dst && mem_.ReadBytes(p, dst, size);
        if (dst) GlobalUnlock(data);
        if (ok && SetClipboardData(format, data)) return p;
        GlobalFree(data);
        return 0u;
    });

    reg(783, "ImmGetContext", [](U h) { return ToGuestHandle(ImmGetContext(Win(h))); });
    reg(803, "ImmReleaseContext",
        [](U h, U ctx) { return ImmReleaseContext(Win(h), ToHostHandle<HIMC>(ctx)); });
    reg(792, "ImmGetOpenStatus", [](U ctx) { return ImmGetOpenStatus(ToHostHandle<HIMC>(ctx)); });
    reg(814, "ImmSetOpenStatus",
        [](U ctx, int open) { return ImmSetOpenStatus(ToHostHandle<HIMC>(ctx), open); });
    reg(785, "ImmGetConversionStatus", [this](U ctx, U a, U b) {
        DWORD conversion{}, sentence{};
        return ImmGetConversionStatus(ToHostHandle<HIMC>(ctx), &conversion, &sentence) &&
               (!a || mem_.WriteBytes(a, &conversion, 4)) && (!b || mem_.WriteBytes(b, &sentence, 4));
    });
    reg(811, "ImmSetConversionStatus",
        [](U ctx, U a, U b) { return ImmSetConversionStatus(ToHostHandle<HIMC>(ctx), a, b); });
    reg(781, "ImmGetCompositionStringW", [this](U ctx, U index, U p, U len) -> LONG {
        if (!p || !len) return ImmGetCompositionStringW(ToHostHandle<HIMC>(ctx), index, nullptr, 0);
        if (len > 16 * 1024 * 1024) return IMM_ERROR_GENERAL;
        std::vector<BYTE> data(len);
        LONG n = ImmGetCompositionStringW(ToHostHandle<HIMC>(ctx), index, data.data(), len);
        if (index != GCS_CURSORPOS && index != GCS_DELTASTART && n > 0 && U(n) <= len &&
            !mem_.WriteBytes(p, data.data(), U(n)))
            return IMM_ERROR_GENERAL;
        return n;
    });

    reg(95, "RegisterClassW", [&g](U p) {
        auto a = ReadGui<GuiState::Class>(g.mem, p);
        ResourceName name(g.mem, a[9]);
        WNDCLASSW wc{a[0],
                     WceHostWndProc,
                     int(a[2]),
                     int(a[3]),
                     Instance(),
                     ToHostHandle<HICON>(a[5]),
                     ToHostHandle<HCURSOR>(a[6]),
                     ToHostHandle<HBRUSH>(a[7]),
                     nullptr,
                     name};
        if (!a[1] || !a[9])
            return ATOM{};
        auto atom = RegisterClassW(&wc);
        if (atom) {
            std::lock_guard lock(g.gui_mutex);
            g.classes[atom] = {name.text, a};
        }
        return atom;
    });
    reg(884, "UnregisterClassW", [&g](U p, U) {
        ResourceName name(g.mem, p);
        auto ok = UnregisterClassW(name, Instance());
        if (ok)
            LookupClass(g, name, true);
        return ok;
    });
    reg(878, "GetClassInfoW", [&g](U instance, U p, U out) {
        ResourceName name(g.mem, p);
        auto a = LookupClass(g, name);
        if (!a[1]) {
            WNDCLASSW wc{};
            if (!_wcsicmp(name.text.c_str(), L"DIALOG"))
                name.text = L"#32770";
            if (!GetClassInfoW(nullptr, name, &wc))
                return false;
            a = {wc.style,
                 g.Thunk(wc.lpfnWndProc),
                 U(wc.cbClsExtra),
                 U(wc.cbWndExtra),
                 instance,
                 ToGuestHandle(wc.hIcon),
                 ToGuestHandle(wc.hCursor),
                 ToGuestHandle(wc.hbrBackground),
                 0,
                 p};
        }
        return g.mem.WriteBytes(out, &a, sizeof a);
    });
    reg(246, "CreateWindowExW",
        [&g](U ex, U cls, U title, U style, int x, int y, int cx, int cy, U parent, U menu, U inst, U param) {
            ResourceName name(g.mem, cls);
            if (!_wcsicmp(name.text.c_str(), L"DIALOG"))
                name.text = L"#32770";
            auto a = LookupClass(g, name);
            Creating scope(*ThreadGuiContext::current,
                           {{a[1], inst, ex, 0, DefWindowProcW}, param, cls, title});
            auto text = ReadWide(g.mem, title);
            U host_ex = ex & 0x7fffffff;
            U host_style = style | WS_CLIPCHILDREN | WS_CLIPSIBLINGS;
            int host_x = x, host_y = y, host_cx = cx, host_cy = cy;
            if (g.force_windowed && !(style & WS_CHILD) && !parent) {
                host_ex &= ~U(WS_EX_TOPMOST);
                if ((style & WS_POPUP) && !(style & WS_CAPTION)) {
                    host_style = (host_style & ~U(WS_POPUP)) | WS_OVERLAPPEDWINDOW;
                }
                int vw = 0, vh = 0;
                if (g.VirtualScreen(vw, vh)) {
                    if (host_cx == CW_USEDEFAULT || host_cx <= 0 || host_cx >= vw) host_cx = vw;
                    if (host_cy == CW_USEDEFAULT || host_cy <= 0 || host_cy >= vh) host_cy = vh;
                    RECT r{0, 0, host_cx, host_cy};
                    if (AdjustWindowRectEx(&r, host_style, menu != 0, host_ex)) {
                        host_cx = r.right - r.left;
                        host_cy = r.bottom - r.top;
                    }
                    if (host_x == 0 && host_y == 0) {
                        host_x = CW_USEDEFAULT;
                        host_y = CW_USEDEFAULT;
                    }
                }
            }
            auto h = CreateWindowExW(host_ex, name, title ? text.c_str() : nullptr,
                                     host_style, host_x, host_y, host_cx, host_cy, Win(parent),
                                     Menu(menu), Instance(), ToHostHandle<void*>(param));
            if (h && !a[1]) {
                std::lock_guard lock(g.gui_mutex);
                g.windows[h] = {0, inst, ex};
            }
            return ToGuestHandle(h);
        });
    reg(258, "SetWindowLongW", [&g](U h, int i, U v) { return g.Long(Win(h), i, true, v); });
    reg(259, "GetWindowLongW", [&g](U h, int i) { return g.Long(Win(h), i, false, 0); });
    reg(285, "CallWindowProcW", [&g](GuestCpu& c, U proc, U h, U m, U w, U l) {
        WNDPROC native{};
        {
            std::lock_guard lock(g.gui_mutex);
            for (auto [host, va] : g.reverse) {
                if (proc == va) {
                    native = host;
                    break;
                }
            }
        }
        if (native)
            return Forward(c, native, h, m, w, l);
        return proc ? Invoke(c, proc, h, m, w, l) : 0u;
    });
    reg(264, "DefWindowProcW",
        [](GuestCpu& c, U h, U m, U w, U l) { return Forward(c, DefWindowProcW, h, m, w, l); });
    reg(868, "SendMessageW", [](GuestCpu& c, U h, U m, U w, U l) { return Forward(c, nullptr, h, m, w, l); });
    reg(865, "PostMessageW",
        [](GuestCpu& c, U h, U m, U w, U l) { return Forward(c, nullptr, h, m, w, l, true); });
    reg(866, "PostQuitMessage", [](int code) { PostQuitMessage(code); });
    reg(875, "SetTimer", [&g](U h, U id, U ms, U proc) {
        auto result = U(SetTimer(Win(h), id, ms, proc ? WceHostTimerProc : nullptr));
        if (result) {
            std::lock_guard lock(g.gui_mutex);
            g.timers[{Win(h), result}] = proc;
        }
        return result;
    });
    reg(876, "KillTimer", [&g](U h, U id) {
        auto ok = KillTimer(Win(h), id);
        if (ok) {
            std::lock_guard lock(g.gui_mutex);
            g.timers.erase({Win(h), id});
        }
        return ok;
    });
    reg(861, "GetMessageW", [&g](U p, U h, U lo, U hi) {
        MSG msg{};
        int result = GetMessageW(&msg, Win(h), lo, hi);
        return StoreMsg(g, p, msg) ? result : -1;
    });
    reg(864, "PeekMessageW", [&g](U p, U h, U lo, U hi, U flags) {
        MSG msg{};
        return PeekMessageW(&msg, Win(h), lo, hi, flags) && StoreMsg(g, p, msg);
    });
    reg(870, "TranslateMessage", [this](U p) {
        auto msg = NativeMsg(mem_, p);
        return TranslateMessage(&msg);
    });
    reg(859, "DispatchMessageW", [this](U p) {
        auto msg = NativeMsg(mem_, p);
        return U(DispatchMessageW(&msg));
    });
    reg(698, "IsDialogMessageW", [this](U h, U p) {
        auto msg = NativeMsg(mem_, p);
        return IsDialogMessageW(Win(h), &msg);
    });
    reg(265, "DestroyWindow", [&g](U h) {
        auto ok = DestroyWindow(Win(h));
        if (ok) {
            std::lock_guard lock(g.gui_mutex);
            g.windows.erase(Win(h));
        }
        return ok;
    });
    reg(292, "GetWindowThreadProcessId", [this](U h, U p) {
        DWORD pid{};
        auto t = GetWindowThreadProcessId(Win(h), &pid);
        if (p)
            mem_.WriteBytes(p, &pid, 4);
        return t;
    });
    reg(284, "MapWindowPoints", [this](U a, U b, U p, U n) {
        if (n > 65536)
            return 0;
        std::vector<POINT> pts(n);
        if (!mem_.ReadBytes(p, pts.data(), n * 8))
            return 0;
        int r = MapWindowPoints(Win(a), Win(b), pts.data(), n);
        mem_.WriteBytes(p, pts.data(), n * 8);
        return r;
    });
    reg(250, "InvalidateRect", [this](U h, U p, int erase) {
        auto r = ReadGui<RECT>(mem_, p);
        return InvalidateRect(Win(h), p ? &r : nullptr, erase);
    });
    reg(286, "FindWindowW", [this](U cls, U title) {
        auto t = ReadWide(mem_, title);
        return ToGuestHandle(FindWindowW(ResourceName(mem_, cls), title ? t.c_str() : nullptr));
    });
    reg(858, "MessageBoxW", [this](U h, U t, U cap, U flags) {
        auto text = t ? ReadWide(mem_, t) : std::wstring{};
        auto caption = cap ? ReadWide(mem_, cap) : std::wstring{};
        return MessageBoxW(Win(h), t ? text.c_str() : nullptr, cap ? caption.c_str() : nullptr, flags);
    });
    reg(282, "GetScrollInfo", [this](U h, int bar, U p) {
        auto s = ReadGui<SCROLLINFO>(mem_, p);
        return GetScrollInfo(Win(h), bar, &s) && mem_.WriteBytes(p, &s, sizeof s);
    });
    reg(279, "SetScrollInfo", [this](U h, int bar, U p, int redraw) {
        auto s = ReadGui<SCROLLINFO>(mem_, p);
        return SetScrollInfo(Win(h), bar, &s, redraw);
    });
    loader_.RegisterAlias(0, "SetPropW", reg(1497, "SetProp", [this](U h, U p, U v) {
                              return SetPropW(Win(h), ResourceName(mem_, p), ToHostHandle<HANDLE>(v));
                          }));
    loader_.RegisterAlias(0, "GetPropW", reg(1498, "GetProp", [this](U h, U p) {
                              return ToGuestHandle(GetPropW(Win(h), ResourceName(mem_, p)));
                          }));
    loader_.RegisterAlias(0, "RemovePropW", reg(1499, "RemoveProp", [this](U h, U p) {
                              return ToGuestHandle(RemovePropW(Win(h), ResourceName(mem_, p)));
                          }));

    reg(266, "ShowWindow", [](U h, int cmd) { return ShowWindow(Win(h), cmd); });
    reg(267, "UpdateWindow", [](U h) { return UpdateWindow(Win(h)); });
    reg(272, "MoveWindow", [](U h, int x, int y, int width, int height, int repaint) {
        return MoveWindow(Win(h), x, y, width, height, repaint);
    });
    reg(247, "SetWindowPos", [](U h, U after, int x, int y, int width, int height, U flags) {
        return SetWindowPos(Win(h), Win(after), x, y, width, height, flags);
    });
    reg(287, "EnableWindow", [](U h, int enable) { return EnableWindow(Win(h), enable); });
    reg(271, "IsWindow", [](U h) { return IsWindow(Win(h)); });
    reg(886, "IsWindowVisible", [](U h) { return IsWindowVisible(Win(h)); });
    reg(288, "IsWindowEnabled", [](U h) { return IsWindowEnabled(Win(h)); });
    reg(277, "IsChild", [](U parent, U child) { return IsChild(Win(parent), Win(child)); });
    reg(269, "GetParent", [](U h) { return ToGuestHandle(GetParent(Win(h))); });
    reg(268, "SetParent",
        [](U child, U parent) { return ToGuestHandle(SetParent(Win(child), Win(parent))); });
    reg(276, "GetWindowTextLengthW", [](U h) { return GetWindowTextLengthW(Win(h)); });
    reg(280, "SetScrollPos",
        [](U h, int bar, int pos, int redraw) { return SetScrollPos(Win(h), bar, pos, redraw); });
    reg(885, "GetSystemMetrics", [&g](int index) {
        int vw = 0, vh = 0;
        if (g.VirtualScreen(vw, vh)) {
            if (index == SM_CXSCREEN || index == SM_CXFULLSCREEN || index == SM_CXVIRTUALSCREEN)
                return vw;
            if (index == SM_CYSCREEN || index == SM_CYFULLSCREEN || index == SM_CYVIRTUALSCREEN)
                return vh;
        }
        return GetSystemMetrics(index);
    });
    reg(889, "GetSysColor", [](int index) { return GetSysColor(index); });
    reg(851, "CreateMenu", []() { return ToGuestHandle(CreateMenu()); });
    reg(852, "CreatePopupMenu", []() { return ToGuestHandle(CreatePopupMenu()); });
    reg(844, "DestroyMenu", [](U menu) { return DestroyMenu(Menu(menu)); });
    reg(850, "DeleteMenu", [](U menu, U id, U flags) { return DeleteMenu(Menu(menu), id, flags); });
    reg(843, "RemoveMenu", [](U menu, U id, U flags) { return RemoveMenu(Menu(menu), id, flags); });
    reg(847, "EnableMenuItem", [](U menu, U id, U flags) { return EnableMenuItem(Menu(menu), id, flags); });
    reg(848, "CheckMenuItem", [](U menu, U id, U flags) { return CheckMenuItem(Menu(menu), id, flags); });
    reg(855, "GetSubMenu", [](U menu, int pos) { return ToGuestHandle(GetSubMenu(Menu(menu), pos)); });
    reg(691, "EndDialog", [](U h, int result) { return EndDialog(Win(h), result); });
    reg(692, "GetDlgItem", [](U h, int id) { return ToGuestHandle(GetDlgItem(Win(h), id)); });
    reg(700, "SetDlgItemInt",
        [](U h, int id, U value, int sign) { return SetDlgItemInt(Win(h), id, value, sign); });
    reg(248, "GetWindowRect", [this](U h, U p) {
        auto v = ReadGui<RECT>(mem_, p);
        return GetWindowRect(Win(h), &v) && mem_.WriteBytes(p, &v, sizeof v);
    });
    reg(249, "GetClientRect", [this](U h, U p) {
        auto v = ReadGui<RECT>(mem_, p);
        return GetClientRect(Win(h), &v) && mem_.WriteBytes(p, &v, sizeof v);
    });
    reg(254, "ClientToScreen", [this](U h, U p) {
        auto v = ReadGui<POINT>(mem_, p);
        return ClientToScreen(Win(h), &v) && mem_.WriteBytes(p, &v, sizeof v);
    });
    reg(255, "ScreenToClient", [this](U h, U p) {
        auto v = ReadGui<POINT>(mem_, p);
        return ScreenToClient(Win(h), &v) && mem_.WriteBytes(p, &v, sizeof v);
    });
    reg(257, "GetWindowTextW", [this](U h, U p, U n) {
        return TextOutBuffer(mem_, p, n, [&](auto buf, int cap) { return GetWindowTextW(Win(h), buf, cap); });
    });
    reg(283, "GetClassNameW", [this](U h, U p, U n) {
        return TextOutBuffer(mem_, p, n, [&](auto buf, int cap) { return GetClassNameW(Win(h), buf, cap); });
    });
    reg(687, "GetDlgItemTextW", [this](U h, int id, U p, U n) {
        return TextOutBuffer(mem_, p, n,
                             [&](auto buf, int cap) { return GetDlgItemTextW(Win(h), id, buf, cap); });
    });
    reg(256, "SetWindowTextW",
        [this](U h, U p) { return SetWindowTextW(Win(h), ReadWide(mem_, p).c_str()); });
    reg(686, "SetDlgItemTextW",
        [this](U h, int id, U p) { return SetDlgItemTextW(Win(h), id, ReadWide(mem_, p).c_str()); });
    reg(695, "GetDlgItemInt", [this](U h, int id, U p, int sign) {
        BOOL ok{};
        auto v = GetDlgItemInt(Win(h), id, &ok, sign);
        if (p)
            mem_.WriteBytes(p, &ok, 4);
        return v;
    });
    for (bool modal : {true, false}) {
        reg(modal ? 690 : 688, modal ? "DialogBoxIndirectParamW" : "CreateDialogIndirectParamW",
            [this, modal](U inst, U p, U parent, U proc, U param) {
                auto bytes = Template(mem_, p);
                if (bytes.empty())
                    return modal ? UINT32_MAX : 0u;
                auto t = reinterpret_cast<DLGTEMPLATE*>(bytes.data());
                Creating scope(*ThreadGuiContext::current, {{0, inst, t->dwExtendedStyle, proc}, param});
                t->dwExtendedStyle &= 0x7fffffff;
                if (modal)
                    return U(
                        DialogBoxIndirectParamW(Instance(), t, Win(parent), WceHostDlgProc, int32_t(param)));
                return ToGuestHandle(
                    CreateDialogIndirectParamW(Instance(), t, Win(parent), WceHostDlgProc, int32_t(param)));
            });
    }
    reg(846, "LoadMenuW", [this](GuestCpu& c, U inst, U name) {
        auto res = FindGuestResource(mem_, ModuleBase(inst), name, 4);
        if (!res) {
            c.SetLastError(ERROR_RESOURCE_NAME_NOT_FOUND);
            return 0u;
        }
        std::vector<BYTE> data(res->size);
        if (!mem_.ReadBytes(res->data_va, data.data(), data.size()))
            return 0u;
        return ToGuestHandle(LoadMenuIndirectW(data.data()));
    });
    auto insert = [this](U h, U pos, U flags, U id, U p) {
        bool raw = (flags & (MF_BITMAP | MF_OWNERDRAW | MF_SEPARATOR)) != 0;
        auto text = raw ? std::wstring{} : ReadWide(mem_, p);
        auto item = raw ? ToHostHandle<LPCWSTR>(p) : text.c_str();
        if (pos == UINT32_MAX)
            return AppendMenuW(Menu(h), flags, id, item);
        return InsertMenuW(Menu(h), pos, flags, id, item);
    };
    reg(841, "InsertMenuW", insert);
    reg(842, "AppendMenuW", [insert](U h, U f, U id, U p) { return insert(h, UINT32_MAX, f, id, p); });
    reg(854, "GetMenuItemInfoW", [this](U h, U id, int byPos, U p) {
        std::array<U, 12> a{};
        if (!mem_.ReadBytes(p, &a, 44) || (a[0] != 44 && a[0] != 48) || a[10] > 0x100000)
            return false;
        MENUITEMINFOW m{};
        m.cbSize = sizeof m;
        m.fMask = a[1];
        std::vector<wchar_t> text(a[9] ? a[10] : 0);
        m.dwTypeData = text.empty() ? nullptr : text.data();
        m.cch = a[10];
        if (!GetMenuItemInfoW(Menu(h), id, byPos, &m))
            return false;
        if (!text.empty() && m.cch < text.size())
            mem_.WriteBytes(a[9], text.data(), (size_t(m.cch) + 1) * 2);
        a = {a[0],
             m.fMask,
             m.fType,
             m.fState,
             m.wID,
             ToGuestHandle(m.hSubMenu),
             ToGuestHandle(m.hbmpChecked),
             ToGuestHandle(m.hbmpUnchecked),
             U(m.dwItemData),
             a[9],
             m.cch,
             ToGuestHandle(m.hbmpItem)};
        return mem_.WriteBytes(p, &a, a[0]);
    });
    reg(100, "IsRectEmpty", [this](U p) {
        auto r = ReadGui<RECT>(mem_, p);
        return IsRectEmpty(&r);
    });
    reg(97, "EqualRect", [this](U a, U b) {
        auto x = ReadGui<RECT>(mem_, a), y = ReadGui<RECT>(mem_, b);
        return EqualRect(&x, &y);
    });
    reg(102, "PtInRect", [this](U a, int x, int y) {
        auto r = ReadGui<RECT>(mem_, a);
        return PtInRect(&r, {x, y});
    });
    reg(103, "SetRect", [this](U p, int l, int t, int r, int b) {
        auto v = ReadGui<RECT>(mem_, p);
        auto ok = SetRect(&v, l, t, r, b);
        return mem_.WriteBytes(p, &v, sizeof v) && ok;
    });
    reg(104, "SetRectEmpty", [this](U p) {
        auto v = ReadGui<RECT>(mem_, p);
        auto ok = SetRectEmpty(&v);
        return mem_.WriteBytes(p, &v, sizeof v) && ok;
    });
    reg(98, "InflateRect", [this](U p, int x, int y) {
        auto v = ReadGui<RECT>(mem_, p);
        auto ok = InflateRect(&v, x, y);
        return mem_.WriteBytes(p, &v, sizeof v) && ok;
    });
    reg(101, "OffsetRect", [this](U p, int x, int y) {
        auto v = ReadGui<RECT>(mem_, p);
        auto ok = OffsetRect(&v, x, y);
        return mem_.WriteBytes(p, &v, sizeof v) && ok;
    });
    reg(99, "IntersectRect", [this](U p, U a, U b) {
        auto v = ReadGui<RECT>(mem_, p);
        auto x = ReadGui<RECT>(mem_, a), y = ReadGui<RECT>(mem_, b);
        auto ok = IntersectRect(&v, &x, &y);
        return mem_.WriteBytes(p, &v, sizeof v) && ok;
    });
    reg(106, "UnionRect", [this](U p, U a, U b) {
        auto v = ReadGui<RECT>(mem_, p);
        auto x = ReadGui<RECT>(mem_, a), y = ReadGui<RECT>(mem_, b);
        auto ok = UnionRect(&v, &x, &y);
        return mem_.WriteBytes(p, &v, sizeof v) && ok;
    });
}
} // namespace wcecl
