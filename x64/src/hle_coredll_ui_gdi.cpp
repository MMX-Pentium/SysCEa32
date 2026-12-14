#include "hle_gui_state.h"
#include "hle_handle.h"
#include <algorithm>
#include <cstring>
#include <imm.h>
#include <immdev.h>

#pragma comment(lib, "imm32.lib")
namespace wcecl
{
namespace
{
constexpr U limit = 64u << 20;
template <class T> bool put(GuestMemory &m, U p, const T &t)
{
    return p && m.WriteBytes(p, &t, sizeof t);
}
template <class T> bool get(GuestMemory &m, U p, T &t)
{
    return p && m.ReadBytes(p, &t, sizeof t);
}
struct Text
{
    std::wstring s;
    U va;
    Text(GuestMemory &m, U p) : s(p ? ReadWide(m, p) : L""), va(p)
    {
    }
    operator const wchar_t *() const
    {
        return va ? s.c_str() : nullptr;
    }
};
struct Msg32
{
    U hwnd, msg, w, l, time;
    POINT pt;
};
Msg32 packMsg(GuiState &g, const MSG &msg)
{
    Msg32 out{ToGuestHandle(msg.hwnd), msg.message, U(msg.wParam), U(msg.lParam), msg.time, msg.pt};
    if (out.msg == WM_TIMER && out.l)
    {
        std::lock_guard guard(g.gui_mutex);
        auto i = g.timers.find({msg.hwnd, out.w});
        out.l = i == g.timers.end() ? 0 : i->second;
    }
    return out;
}
struct Icon32
{
    BOOL icon;
    DWORD x, y;
    U mask, color;
};
struct Callback
{
    GuestCpu &cpu;
    GuestHeap &heap;
    U fn, param;
    bool extended = false;
    int call(std::initializer_list<U> args)
    {
        U result{};
        return cpu.CallGuest(fn, args, &result) == StopReason::ReturnSentinel ? int(result) : 0;
    }
};
struct Scratch
{
    Callback &cb;
    U va;
    Scratch(Callback &c, const void *data, U n) : cb(c), va(n ? c.heap.Alloc(n) : 0)
    {
        if (va && !cb.cpu.Memory().WriteBytes(va, data, n))
        {
            cb.heap.Free(va);
            va = 0;
        }
    }
    ~Scratch()
    {
        if (va)
            cb.heap.Free(va);
    }
};
int CALLBACK fontProc(const LOGFONTW *font, const TEXTMETRICW *metrics, DWORD type, LPARAM data)
{
    auto &cb = *reinterpret_cast<Callback *>(data);
    Scratch a(cb, font, cb.extended ? sizeof(ENUMLOGFONTEXW) : sizeof(LOGFONTW));
    Scratch b(cb, metrics, cb.extended && (type & TRUETYPE_FONTTYPE) ? sizeof(NEWTEXTMETRICEXW) : sizeof(TEXTMETRICW));
    return a.va && b.va ? cb.call({a.va, b.va, type, cb.param}) : 0;
}
int CALLBACK propProc(HWND h, LPWSTR name, HANDLE value, ULONG_PTR data)
{
    auto &cb = *reinterpret_cast<Callback *>(data);
    bool atom = IS_INTRESOURCE(name);
    Scratch a(cb, name, atom ? 0 : U(2 * (wcslen(name) + 1)));
    return atom || a.va ? cb.call({ToGuestHandle(h), atom ? U(uintptr_t(name)) : a.va, ToGuestHandle(value), cb.param})
                        : 0;
}
int CALLBACK wordProc(LPCWSTR reading, DWORD style, LPCWSTR word, LPVOID data)
{
    auto &cb = *static_cast<Callback *>(data);
    Scratch a(cb, reading, reading ? U(2 * (wcslen(reading) + 1)) : 0);
    Scratch b(cb, word, word ? U(2 * (wcslen(word) + 1)) : 0);
    return cb.call({a.va, style, b.va, cb.param});
}

// Host callbacks run synchronously on the calling GUI thread.
thread_local std::map<HDC, U> abortFns;
BOOL CALLBACK abortProc(HDC dc, int error)
{
    auto ctx = ThreadGuiContext::current;
    auto i = abortFns.find(dc);
    U r{};
    return ctx && i != abortFns.end() &&
           ctx->cpu.CallGuest(i->second, {ToGuestHandle(dc), U(error)}, &r) == StopReason::ReturnSentinel && r;
}
struct Hook
{
    HHOOK handle;
    U fn;
};
thread_local std::map<int, Hook> hooks;
struct HookFrame
{
    U guest;
    LPARAM host;
};
thread_local HookFrame activeHook{};
template <int Kind> LRESULT CALLBACK hookProc(int code, WPARAM w, LPARAM l)
{
    auto ctx = ThreadGuiContext::current;
    auto i = hooks.find(Kind);
    if (!ctx || code < 0 || i == hooks.end())
        return CallNextHookEx(nullptr, code, w, l);
    Callback cb{ctx->cpu, ctx->gui.hle.Heap(), i->second.fn, 0};
    if constexpr (Kind == WH_KEYBOARD)
        return cb.call({U(code), U(w), U(l)});
    else if constexpr (Kind == WH_MOUSE)
    {
        const auto &mouse = *reinterpret_cast<const MOUSEHOOKSTRUCT *>(l);
        struct Mouse32
        {
            POINT point;
            U window, hit, extra;
        };
        Mouse32 msg{mouse.pt, ToGuestHandle(mouse.hwnd), mouse.wHitTestCode, U(mouse.dwExtraInfo)};
        Scratch a(cb, &msg, sizeof msg);
        if (!a.va)
            return CallNextHookEx(nullptr, code, w, l);
        auto prev = activeHook;
        activeHook = {a.va, l};
        int r = cb.call({U(code), U(w), a.va});
        activeHook = prev;
        return r;
    }
    else
    {
        Msg32 msg = packMsg(ctx->gui, *reinterpret_cast<MSG *>(l));
        Scratch a(cb, &msg, sizeof msg);
        if (!a.va)
            return CallNextHookEx(nullptr, code, w, l);
        auto prev = activeHook;
        activeHook = {a.va, l};
        int r = cb.call({U(code), U(w), a.va});
        activeHook = prev;
        Msg32 changed{};
        if (get(cb.cpu.Memory(), a.va, changed))
        {
            auto &native = *reinterpret_cast<MSG *>(l);
            if (changed.hwnd != msg.hwnd)
                native.hwnd = Win(changed.hwnd);
            if (changed.msg != msg.msg)
                native.message = changed.msg;
            if (changed.w != msg.w)
                native.wParam = changed.w;
            if (changed.l != msg.l)
                native.lParam = LONG(changed.l);
        }
        return r;
    }
}

U outline(GuestMemory &m, HDC dc, U capacity, U dest)
{
    // The fixed portion ends at otmsUnderscorePosition. Skip any host
    // alignment padding before the four pointer-sized string offsets.
    using O = OUTLINETEXTMETRICW;
    constexpr U prefix = offsetof(O, otmsUnderscorePosition) + sizeof(int);
    constexpr U fixed = prefix + 16;
    static_assert(fixed == 216);
    U n = GetOutlineTextMetricsW(dc, 0, nullptr);
    if (n < sizeof(O) || n > limit)
        return 0;
    U size = n - U(sizeof(O)) + fixed;
    if (!dest || !capacity)
        return size;
    if (capacity < fixed)
        return 0;
    std::vector<BYTE> buf(n);
    auto o = reinterpret_cast<O *>(buf.data());
    if (GetOutlineTextMetricsW(dc, n, o) != n)
        return 0;
    U bytes = std::min(capacity, size);
    std::array<U, 4> offsets{};
    int i = 0;
    for (auto ptr : {o->otmpFamilyName, o->otmpFaceName, o->otmpStyleName, o->otmpFullName})
    {
        uintptr_t off = uintptr_t(ptr);
        if (off >= sizeof(O) && off < n && bytes == size)
            offsets[i] = U(off - sizeof(O) + fixed);
        ++i;
    }
    o->otmSize = bytes;
    memcpy(buf.data() + prefix, offsets.data(), 16);
    memmove(buf.data() + fixed, buf.data() + sizeof(O), bytes - fixed);
    return m.WriteBytes(dest, buf.data(), bytes) ? bytes : 0;
}

HKL layout(U h)
{
    return ToHostHandle<HKL>(h);
}
HIMC imc(U h)
{
    return ToHostHandle<HIMC>(h);
}
struct Context32
{
    U window;
    BOOL open;
    POINT status, soft;
    DWORD conversion, sentence;
    LOGFONTW font;
    COMPOSITIONFORM comp;
    CANDIDATEFORM candidates[4];
    U str, cand, guide, priv, count, messages, init, reserved[3];
};
// HIMCC is a movable memory handle on desktop Windows. Keep full-width
// values private and mirror locked storage in the guest heap.
struct ImmStorage
{
    std::recursive_mutex mutex;
    struct Block
    {
        HIMCC host{};
        U va{}, locks{};
        bool owned{};
    };
    std::map<U, Block> blocks;
    std::map<U, U> contexts;
    U next = 0x76000000;
    U save(HIMCC h, bool owned = false)
    {
        if (!h)
            return 0;
        for (auto &[id, b] : blocks)
            if (b.host == h)
                return id;
        blocks[++next] = {h, 0, 0, owned};
        return next;
    }
    ~ImmStorage()
    {
        for (auto &[id, b] : blocks)
        {
            while (b.locks)
            {
                ImmUnlockIMCC(b.host);
                --b.locks;
            }
            if (b.owned)
                ImmDestroyIMCC(b.host);
        }
    }
};
struct Menu32
{
    U size, type, state, id, checked, unchecked, data;
    WCHAR text[IMEMENUITEM_STRING_SIZE];
    U bitmap;
};
Menu32 menuItem(const IMEMENUITEMINFOW &a)
{
    Menu32 b{sizeof(Menu32),
             a.fType,
             a.fState,
             a.wID,
             ToGuestHandle(a.hbmpChecked),
             ToGuestHandle(a.hbmpUnchecked),
             a.dwItemData,
             {},
             ToGuestHandle(a.hbmpItem)};
    memcpy(b.text, a.szString, sizeof b.text);
    return b;
}
} // namespace

void MinimalHle::RegisterCoreDllUiGdi()
{
    auto &m = mem_;
    auto reg = [this](uint16_t ord, const char *name, auto fn) {
        loader_.RegisterFunction(ord, name,
                                 [this, handler = BindApi(fn)](GuestCpu &cpu) { WithGuiContext(*gui_, cpu, handler); });
    };
    reg(0, "RegisterClipboardFormat", [&m](U p) { return p ? RegisterClipboardFormatW(ReadWide(m, p).c_str()) : 0u; });
    reg(105, "SubtractRect", [&m](U d, U a, U b) {
        RECT x{}, y{}, r{};
        if (!get(m, a, x) || !get(m, b, y))
            return false;
        BOOL ok = SubtractRect(&r, &x, &y);
        return put(m, d, r) && ok;
    });
    auto change = [&m](U p, bool upper) -> U {
        if (p < 65536)
        {
            auto ch = reinterpret_cast<LPWSTR>(uintptr_t(p));
            return LOWORD(upper ? CharUpperW(ch) : CharLowerW(ch));
        }
        auto s = ReadWide(m, p);
        if (upper)
            CharUpperW(s.data());
        else
            CharLowerW(s.data());
        return m.WriteBytes(p, s.c_str(), (s.size() + 1) * 2) ? p : 0;
    };
    auto buffer = [&m](U p, U n, bool upper) -> U {
        if (!n || n > limit / 2)
            return 0;
        std::vector<wchar_t> v(n);
        if (!m.ReadBytes(p, v.data(), n * 2))
            return 0;
        U r = upper ? CharUpperBuffW(v.data(), n) : CharLowerBuffW(v.data(), n);
        return m.WriteBytes(p, v.data(), n * 2) ? r : 0;
    };
    reg(221, "CharLowerW", [change](U p) { return change(p, false); });
    reg(222, "CharLowerBuffW", [buffer](U p, U n) { return buffer(p, n, false); });
    reg(223, "CharUpperBuffW", [buffer](U p, U n) { return buffer(p, n, true); });
    reg(224, "CharUpperW", [change](U p) { return change(p, true); });
    reg(290, "PostThreadMessageW", [](U t, U msg, U w, U l) { return PostThreadMessageW(t, msg, w, LONG(l)); });
    reg(662, "SetCaretPos", [](int x, int y) { return SetCaretPos(x, y); });
    reg(664, "SetCaretBlinkTime", [](U n) { return SetCaretBlinkTime(n); });
    reg(710, "SetKeyboardTarget", [](U h) { return ToGuestHandle(SetFocus(Win(h))); });
    reg(711, "GetKeyboardTarget", []() { return ToGuestHandle(GetFocus()); });
    reg(722, "CreateCursor", [&m](U, int x, int y, U w, U h, U a, U b) -> U {
        if (!w || !h || w > 16384 || h > 16384)
            return 0;
        U bytes = ((w + 15) / 16) * 2 * h;
        std::vector<BYTE> mask(bytes), color(bytes);
        if (!m.ReadBytes(a, mask.data(), bytes) || !m.ReadBytes(b, color.data(), bytes))
            return 0;
        return ToGuestHandle(CreateCursor(Instance(), x, y, int(w), int(h), mask.data(), color.data()));
    });
    reg(723, "CreateIconIndirect", [&m](U p) -> U {
        Icon32 a{};
        if (!get(m, p, a))
            return 0;
        ICONINFO i{a.icon, a.x, a.y, ToHostHandle<HBITMAP>(a.mask), ToHostHandle<HBITMAP>(a.color)};
        return ToGuestHandle(CreateIconIndirect(&i));
    });
    reg(724, "DestroyCursor", [](U h) { return DestroyCursor(ToHostHandle<HCURSOR>(h)); });
    reg(731, "ClipCursor", [&m](U p) {
        RECT r{};
        return (!p || get(m, p, r)) && ClipCursor(p ? &r : nullptr);
    });
    reg(732, "GetClipCursor", [&m](U p) {
        RECT r{};
        return GetClipCursor(&r) && put(m, p, r);
    });
    reg(736, "SetCursorPos", [](int x, int y) { return SetCursorPos(x, y); });

    auto state = std::make_shared<ImmStorage>();
    reg(770, "ImmAssociateContext", [](U h, U c) { return ToGuestHandle(ImmAssociateContext(Win(h), imc(c))); });
    reg(771, "ImmConfigureIMEW", [&m](U k, U h, U mode, U p) {
        REGISTERWORDW word{};
        std::array<U, 2> pair{};
        if (p && (mode != IME_CONFIG_REGISTERWORD || !get(m, p, pair)))
            return FALSE;
        auto a = ReadWide(m, pair[0]), b = ReadWide(m, pair[1]);
        word.lpReading = a.data();
        word.lpWord = b.data();
        return ImmConfigureIMEW(layout(k), Win(h), mode, p ? &word : nullptr);
    });
    reg(772, "ImmCreateIMCC", [state](U n) -> U {
        std::lock_guard lock(state->mutex);
        return n <= limit ? state->save(ImmCreateIMCC(n), true) : 0;
    });
    reg(773, "ImmDestroyIMCC", [state](U id) -> U {
        std::lock_guard lock(state->mutex);
        auto i = state->blocks.find(id);
        if (i == state->blocks.end() || i->second.locks || ImmDestroyIMCC(i->second.host))
            return id;
        state->blocks.erase(i);
        return 0;
    });
    reg(774, "ImmEnumRegisterWordW", [this, &m](GuestCpu &cpu, U k, U fn, U a, U style, U b, U data) {
        Callback cb{cpu, heap_, fn, data};
        return fn ? ImmEnumRegisterWordW(layout(k), wordProc, Text(m, a), style, Text(m, b), &cb) : 0u;
    });
    reg(775, "ImmEscapeW", [&m](U k, U h, U op, U p) -> U {
        if (!p)
            return U(ImmEscapeW(layout(k), imc(h), op, nullptr));
        if (op == IME_ESC_QUERY_SUPPORT)
        {
            U q{};
            return get(m, p, q) ? U(ImmEscapeW(layout(k), imc(h), op, &q)) : 0;
        }
        if (op == IME_ESC_SET_EUDC_DICTIONARY || op == IME_ESC_IME_NAME)
        {
            wchar_t buf[MAX_PATH]{};
            if (op == IME_ESC_SET_EUDC_DICTIONARY)
                wcsncpy_s(buf, ReadWide(m, p).c_str(), _TRUNCATE);
            U r = U(ImmEscapeW(layout(k), imc(h), op, buf));
            buf[MAX_PATH - 1] = 0;
            if (op == IME_ESC_IME_NAME && r && !m.WriteBytes(p, buf, 2 * (wcslen(buf) + 1)))
                return 0;
            return r;
        }
        return 0;
    });
    reg(776, "ImmGenerateMessage", [](U h) { return ImmGenerateMessage(imc(h)); });
    auto candidates = [&m](U p, U n, auto fn) -> U {
        if (n > limit)
            return 0;
        std::vector<BYTE> bytes(p ? n : 0);
        U r = fn(reinterpret_cast<CANDIDATELIST *>(bytes.data()), p ? n : 0);
        return r && p && r <= n && !m.WriteBytes(p, bytes.data(), r) ? 0 : r;
    };
    reg(777, "ImmGetCandidateListW", [candidates](U h, U i, U p, U n) {
        return candidates(p, n, [=](CANDIDATELIST *a, U size) { return ImmGetCandidateListW(imc(h), i, a, size); });
    });
    reg(778, "ImmGetCandidateListCountW", [&m](U h, U p) -> U {
        DWORD n{};
        U r = ImmGetCandidateListCountW(imc(h), &n);
        return put(m, p, n) ? r : 0;
    });
    reg(779, "ImmGetCandidateWindow", [&m](U h, U i, U p) {
        CANDIDATEFORM a{};
        return ImmGetCandidateWindow(imc(h), i, &a) && put(m, p, a);
    });
    reg(780, "ImmGetCompositionFontW", [&m](U h, U p) {
        LOGFONTW a{};
        return ImmGetCompositionFontW(imc(h), &a) && put(m, p, a);
    });
    reg(782, "ImmGetCompositionWindow", [&m](U h, U p) {
        COMPOSITIONFORM a{};
        return ImmGetCompositionWindow(imc(h), &a) && put(m, p, a);
    });
    reg(784, "ImmGetConversionListW", [&m, candidates](U k, U h, U src, U p, U n, U flags) {
        return candidates(p, n, [&](CANDIDATELIST *a, U size) {
            return ImmGetConversionListW(layout(k), imc(h), Text(m, src), a, size, flags);
        });
    });
    reg(786, "ImmGetDefaultIMEWnd", [](U h) { return ToGuestHandle(ImmGetDefaultIMEWnd(Win(h))); });
    auto stringOut = [&m](U p, U n, auto fn) -> U {
        if (n > limit / 2)
            return 0;
        std::vector<wchar_t> s(p ? n : 0);
        U r = fn(s.data(), p ? n : 0);
        return p && n && !m.WriteBytes(p, s.data(), 2 * std::min(n, r + 1)) ? 0 : r;
    };
    reg(787, "ImmGetDescriptionW", [stringOut](U k, U p, U n) {
        return stringOut(p, n, [k](LPWSTR s, U cap) { return ImmGetDescriptionW(layout(k), s, cap); });
    });
    reg(788, "ImmGetGuideLineW", [&m](U h, U i, U p, U n) -> U {
        if (n > limit)
            return 0;
        std::vector<wchar_t> s(p ? (n + 1) / 2 : 0);
        U r = ImmGetGuideLineW(imc(h), i, s.data(), p ? n : 0);
        return p && r && r <= n && (i == GGL_STRING || i == GGL_PRIVATE) && !m.WriteBytes(p, s.data(), r) ? 0 : r;
    });
    reg(789, "ImmGetIMCCLockCount", [state](U id) -> U {
        std::lock_guard lock(state->mutex);
        return state->blocks.contains(id) ? state->blocks.at(id).locks : 0;
    });
    reg(790, "ImmGetIMCCSize", [state](U id) -> U {
        std::lock_guard lock(state->mutex);
        return state->blocks.contains(id) ? ImmGetIMCCSize(state->blocks.at(id).host) : 0;
    });
    reg(791, "ImmGetIMCLockCount", [](U h) { return ImmGetIMCLockCount(imc(h)); });
    reg(793, "ImmGetProperty", [](U k, U i) { return ImmGetProperty(layout(k), i); });
    reg(794, "ImmGetRegisterWordStyleW", [&m](U k, U n, U p) -> U {
        if (n > 65536)
            return 0;
        std::vector<STYLEBUFW> a(n);
        U r = ImmGetRegisterWordStyleW(layout(k), n, a.data());
        return n && r && !m.WriteBytes(p, a.data(), std::min(n, r) * sizeof(STYLEBUFW)) ? 0 : r;
    });
    reg(796, "ImmIsUIMessageW", [](U h, U msg, U w, U l) { return ImmIsUIMessageW(Win(h), msg, w, LONG(l)); });
    reg(797, "ImmLockIMC", [this, &m, state](U h) -> U {
        std::lock_guard lock(state->mutex);
        auto a = ImmLockIMC(imc(h));
        if (!a)
            return 0;
        auto &va = state->contexts[h];
        if (va)
            return va;
        Context32 b{ToGuestHandle(a->hWnd),
                    a->fOpen,
                    a->ptStatusWndPos,
                    a->ptSoftKbdPos,
                    a->fdwConversion,
                    a->fdwSentence,
                    a->lfFont.W,
                    a->cfCompForm,
                    {},
                    state->save(a->hCompStr),
                    state->save(a->hCandInfo),
                    state->save(a->hGuideLine),
                    state->save(a->hPrivate),
                    a->dwNumMsgBuf,
                    state->save(a->hMsgBuf),
                    a->fdwInit,
                    {}};
        memcpy(b.candidates, a->cfCandForm, sizeof b.candidates);
        memcpy(b.reserved, a->dwReserve, sizeof b.reserved);
        va = heap_.Alloc(sizeof b);
        if (!put(m, va, b))
        {
            if (va)
                heap_.Free(va);
            va = 0;
            ImmUnlockIMC(imc(h));
        }
        return va;
    });
    reg(798, "ImmLockIMCC", [this, &m, state](U id) -> U {
        std::lock_guard lock(state->mutex);
        if (!state->blocks.contains(id))
            return 0;
        auto &b = state->blocks.at(id);
        U n = ImmGetIMCCSize(b.host);
        if (!n || n > limit)
            return 0;
        auto src = ImmLockIMCC(b.host);
        if (!src)
            return 0;
        if (!b.locks)
        {
            b.va = heap_.Alloc(n);
            if (!b.va || !m.WriteBytes(b.va, src, n))
            {
                if (b.va)
                    heap_.Free(b.va);
                b.va = 0;
                ImmUnlockIMCC(b.host);
                return 0;
            }
        }
        ++b.locks;
        return b.va;
    });
    reg(800, "ImmNotifyIME", [](U h, U a, U i, U v) { return ImmNotifyIME(imc(h), a, i, v); });
    reg(801, "ImmReSizeIMCC", [state](U id, U n) -> U {
        std::lock_guard lock(state->mutex);
        if (!state->blocks.contains(id) || n > limit)
            return 0;
        auto &b = state->blocks.at(id);
        if (b.locks)
            return 0;
        auto next = ImmReSizeIMCC(b.host, n);
        if (!next)
            return 0;
        b.host = next;
        return id;
    });
    reg(802, "ImmRegisterWordW",
        [&m](U k, U r, U s, U w) { return ImmRegisterWordW(layout(k), Text(m, r), s, Text(m, w)); });
    reg(804, "ImmSIPanelState", [&m, sip = std::make_shared<std::atomic<U>>(1)](GuestCpu &cpu, U cmd, U p) {
        if (cmd < 2)
        {
            sip->store(cmd);
            return true;
        }
        if (cmd == 3 || (cmd == 2 && put(m, p, sip->load())))
            return true;
        cpu.SetLastError(ERROR_INVALID_PARAMETER);
        return false;
    });
    reg(807, "ImmSetCandidateWindow", [&m](U h, U p) {
        CANDIDATEFORM a{};
        return get(m, p, a) && ImmSetCandidateWindow(imc(h), &a);
    });
    reg(808, "ImmSetCompositionFontW", [&m](U h, U p) {
        LOGFONTW a{};
        return get(m, p, a) && ImmSetCompositionFontW(imc(h), &a);
    });
    reg(809, "ImmSetCompositionStringW", [&m](U h, U i, U p, U n, U q, U len) {
        if (n > limit || len > limit)
            return false;
        std::vector<BYTE> a(n), b(len);
        return (!n || m.ReadBytes(p, a.data(), n)) && (!len || m.ReadBytes(q, b.data(), len)) &&
               ImmSetCompositionStringW(imc(h), i, a.data(), n, b.data(), len);
    });
    reg(810, "ImmSetCompositionWindow", [&m](U h, U p) {
        COMPOSITIONFORM a{};
        return get(m, p, a) && ImmSetCompositionWindow(imc(h), &a);
    });
    reg(812, "ImmSetHotKey", [](U i, U mods, U key, U k) { return ImmSetHotKey(i, mods, key, layout(k)); });
    reg(813, "ImmGetHotKey", [&m](U i, U a, U b, U c) {
        UINT mods{}, key{};
        HKL k{};
        return ImmGetHotKey(i, &mods, &key, &k) && put(m, a, mods) && put(m, b, key) && put(m, c, ToGuestHandle(k));
    });
    reg(815, "ImmSetStatusWindowPos", [&m](U h, U p) {
        POINT a{};
        return get(m, p, a) && ImmSetStatusWindowPos(imc(h), &a);
    });
    reg(816, "ImmSimulateHotKey", [](U h, U i) { return ImmSimulateHotKey(Win(h), i); });
    reg(817, "ImmUnlockIMC", [this, &m, state](U h) {
        std::lock_guard lock(state->mutex);
        auto i = state->contexts.find(h);
        if (i == state->contexts.end() || !i->second)
            return FALSE;
        if (ImmGetIMCLockCount(imc(h)) <= 1)
        {
            Context32 b{};
            auto a = ImmLockIMC(imc(h));
            if (a)
            {
                if (get(m, i->second, b))
                {
                    a->fOpen = b.open;
                    a->ptStatusWndPos = b.status;
                    a->ptSoftKbdPos = b.soft;
                    a->fdwConversion = b.conversion;
                    a->fdwSentence = b.sentence;
                    a->lfFont.W = b.font;
                    a->cfCompForm = b.comp;
                    a->fdwInit = b.init;
                    memcpy(a->cfCandForm, b.candidates, sizeof b.candidates);
                }
                ImmUnlockIMC(imc(h));
            }
            heap_.Free(i->second);
            state->contexts.erase(i);
        }
        return ImmUnlockIMC(imc(h));
    });
    reg(818, "ImmUnlockIMCC", [this, &m, state](U id) {
        std::lock_guard lock(state->mutex);
        if (!state->blocks.contains(id))
            return FALSE;
        auto &b = state->blocks.at(id);
        if (!b.locks)
            return FALSE;
        if (!--b.locks)
        {
            auto dst = ImmLockIMCC(b.host);
            if (dst)
            {
                m.ReadBytes(b.va, dst, ImmGetIMCCSize(b.host));
                ImmUnlockIMCC(b.host);
            }
            heap_.Free(b.va);
            b.va = 0;
        }
        return ImmUnlockIMCC(b.host);
    });
    reg(819, "ImmUnregisterWordW",
        [&m](U k, U r, U s, U w) { return ImmUnregisterWordW(layout(k), Text(m, r), s, Text(m, w)); });

    reg(820, "GetMouseMovePoints", [&m](U p, U n, U count) {
        POINT pts[64]{};
        if (!p || !n || !put(m, count, U{}) || !GetCursorPos(pts))
            return false;
        MOUSEMOVEPOINT seed{pts[0].x & 65535, pts[0].y & 65535, 0, 0}, history[64]{};
        int r = GetMouseMovePointsEx(sizeof seed, &seed, history, int(std::min(n, 64u)), GMMP_USE_DISPLAY_POINTS);
        for (int i = 0; i < r; ++i)
            pts[i] = {SHORT(history[i].x), SHORT(history[i].y)};
        if (r <= 0)
            r = 1;
        return m.WriteBytes(p, pts, sizeof(POINT) * r) && put(m, count, r);
    });
    reg(824, "mouse_event", [](U flags, U x, U y, U data, U extra) { mouse_event(flags, x, y, data, extra); });
    reg(831, "MapVirtualKeyW", [](U key, U type) { return MapVirtualKeyW(key, type); });
    reg(832, "PostKeybdMessage", [&m](U h, U key, U flags, U n, U states, U chars) {
        HWND target = h == UINT32_MAX ? GetForegroundWindow() : h ? Win(h) : GetFocus();
        if (!target && !h)
            target = GetActiveWindow();
        if (!target || n > 65536)
            return false;
        std::vector<U> codes(n), shift(n, flags);
        if (n && (!m.ReadBytes(chars, codes.data(), n * 4) || (states && !m.ReadBytes(states, shift.data(), n * 4))))
            return false;
        U lp = 1 | ((MapVirtualKeyW(key, MAPVK_VK_TO_VSC) & 255) << 16);
        bool down = (flags & 128) != 0;
        if (key && !PostMessageW(target, down ? WM_KEYDOWN : WM_KEYUP, key,
                                 LONG(lp | (down ? (flags & 64 ? 0x40000000u : 0) : 0xc0000000u))))
            return false;
        for (U i = 0; i < n; ++i)
        {
            if (!codes[i] || (shift[i] & 0x10000))
                continue;
            bool dead = (shift[i] & (states ? 0x20000 : 0x20020)) != 0;
            if (!PostMessageW(target, dead ? WM_DEADCHAR : WM_CHAR, codes[i], lp))
                return false;
        }
        return true;
    });
    reg(833, "keybd_event", [](U key, U scan, U flags, U extra) { keybd_event(BYTE(key), BYTE(scan), flags, extra); });
    reg(863, "GetMessageWNoWait", [this, &m](U p, U h, U lo, U hi) {
        MSG msg{};
        return PeekMessageW(&msg, Win(h), lo, hi, PM_REMOVE) && put(m, p, packMsg(*gui_, msg));
    });
    reg(869, "SendNotifyMessageW", [&m](U h, U msg, U w, U l) {
        if (msg == WM_SETTEXT && l)
        {
            auto s = ReadWide(m, l);
            return SendNotifyMessageW(Win(h), msg, w, LPARAM(s.c_str()));
        }
        return SendNotifyMessageW(Win(h), msg, w, LONG(l));
    });
    reg(871, "MsgWaitForMultipleObjectsEx", [this, &m](GuestCpu &cpu, U n, U p, U timeout, U mask, U flags) -> U {
        if (n >= MAXIMUM_WAIT_OBJECTS)
        {
            cpu.SetLastError(ERROR_INVALID_PARAMETER);
            return WAIT_FAILED;
        }
        std::array<U, MAXIMUM_WAIT_OBJECTS> ids{};
        std::array<Ref, MAXIMUM_WAIT_OBJECTS> refs{};
        HANDLE handles[MAXIMUM_WAIT_OBJECTS]{};
        if (n && !m.ReadBytes(p, ids.data(), 4 * n))
        {
            cpu.SetLastError(ERROR_NOACCESS);
            return WAIT_FAILED;
        }
        for (U i = 0; i < n; ++i)
        {
            if (ids[i] == 0x41)
                handles[i] = GetCurrentThread();
            else if (ids[i] == 0x42)
                handles[i] = GetCurrentProcess();
            else
            {
                refs[i] = Lookup(ids[i]);
                if (!refs[i])
                {
                    cpu.SetLastError(ERROR_INVALID_HANDLE);
                    return WAIT_FAILED;
                }
                handles[i] = refs[i]->value;
            }
        }
        U r = MsgWaitForMultipleObjectsEx(n, handles, timeout, mask, flags);
        if (r == WAIT_FAILED)
            cpu.SetLastError(GetLastError());
        return r;
    });
    reg(872, "GetMessageSource", []() { return (U(GetMessageExtraInfo()) & 0xffffff00u) == 0xff515700u; });
    reg(890, "SetSysColors", [&m](U n, U p, U q) {
        if (n > 256)
            return false;
        std::vector<int> ids(n);
        std::vector<COLORREF> colors(n);
        return m.ReadBytes(p, ids.data(), 4 * n) && m.ReadBytes(q, colors.data(), 4 * n) &&
               SetSysColors(int(n), ids.data(), colors.data());
    });
    reg(959, "EndDoc", [](U h) {
        int r = EndDoc(Dc(h));
        abortFns.erase(Dc(h));
        return r;
    });
    reg(960, "EndPage", [](U h) { return EndPage(Dc(h)); });
    reg(961, "PlayEnhMetaFile", [this, &m](U h, U file, U p) {
        RECT r{};
        if (!get(m, p, r))
            return FALSE;
        gui_->SyncDcToHost(Dc(h));
        BOOL ok = PlayEnhMetaFile(Dc(h), ToHostHandle<HENHMETAFILE>(file), &r);
        gui_->SyncDcToGuest(Dc(h));
        return ok;
    });
    reg(962, "SetAbortProc", [](U h, U fn) {
        int r = SetAbortProc(Dc(h), fn ? abortProc : nullptr);
        if (r > 0)
        {
            if (fn)
                abortFns[Dc(h)] = fn;
            else
                abortFns.erase(Dc(h));
        }
        return r;
    });
    reg(963, "StartDocW", [&m](U h, U p) {
        std::array<U, 5> a{};
        if (!get(m, p, a[0]) || a[0] < 12 || !m.ReadBytes(p, a.data(), a[0] >= 20 ? 20 : 12))
            return SP_ERROR;
        Text name(m, a[1]), out(m, a[2]), type(m, a[3]);
        DOCINFOW doc{sizeof(DOCINFOW), name, out, type, a[4]};
        return StartDocW(Dc(h), &doc);
    });
    reg(964, "StartPage", [](U h) { return StartPage(Dc(h)); });
    reg(966, "EnumFontsW", [this, &m](GuestCpu &cpu, U h, U p, U fn, U param) {
        Callback cb{cpu, heap_, fn, param};
        return fn ? EnumFontsW(Dc(h), Text(m, p), fontProc, LPARAM(&cb)) : 0;
    });
    reg(1166, "TranslateCharsetInfo", [&m](U src, U p, U flags) {
        CHARSETINFO info{};
        DWORD signature{};
        auto input = reinterpret_cast<DWORD *>(uintptr_t(src));
        if (flags == TCI_SRCFONTSIG)
        {
            if (!get(m, src, signature))
                return false;
            input = &signature;
        }
        else if (flags != TCI_SRCCHARSET && flags != TCI_SRCCODEPAGE)
            return false;
        return TranslateCharsetInfo(input, &info, flags) && put(m, p, info);
    });
    reg(1182, "ExtEscape", [&m](U h, int op, U n, U p, U cap, U q) {
        if (n > limit || cap > limit || (!q && cap))
            return 0;
        std::vector<char> in(n), out(cap);
        if (n && !m.ReadBytes(p, in.data(), n))
            return 0;
        int r = ExtEscape(Dc(h), op, int(n), in.data(), int(cap), out.data());
        return r > 0 && cap && !m.WriteBytes(q, out.data(), cap) ? 0 : r;
    });
    reg(1198, "ImmCreateContext", []() { return ToGuestHandle(ImmCreateContext()); });
    reg(1199, "ImmDestroyContext", [](U h) { return ImmDestroyContext(imc(h)); });
    reg(1200, "ImmGetStatusWindowPos", [&m](U h, U p) {
        POINT pt{};
        return ImmGetStatusWindowPos(imc(h), &pt) && put(m, p, pt);
    });
    reg(1202, "SetWindowsHookExW", [](GuestCpu &cpu, int kind, U fn, U, U tid) -> U {
        HOOKPROC proc = nullptr;
        switch (kind)
        {
        case WH_MOUSE:
            proc = hookProc<WH_MOUSE>;
            break;
        case WH_KEYBOARD:
            proc = hookProc<WH_KEYBOARD>;
            break;
        case WH_GETMESSAGE:
            proc = hookProc<WH_GETMESSAGE>;
            break;
        case WH_MSGFILTER:
            proc = hookProc<WH_MSGFILTER>;
            break;
        }
        if (!proc || !fn || hooks.contains(kind) || (tid && tid != GetCurrentThreadId()))
        {
            cpu.SetLastError(ERROR_NOT_SUPPORTED);
            return 0;
        }
        auto h = SetWindowsHookExW(kind, proc, nullptr, GetCurrentThreadId());
        if (h)
            hooks[kind] = {h, fn};
        else
            cpu.SetLastError(GetLastError());
        return ToGuestHandle(h);
    });
    reg(1203, "UnhookWindowsHookEx", [](U h) {
        auto hook = ToHostHandle<HHOOK>(h);
        BOOL ok = UnhookWindowsHookEx(hook);
        if (ok)
            std::erase_if(hooks, [hook](const auto &entry) { return entry.second.handle == hook; });
        return ok;
    });
    reg(1204, "CallNextHookEx", [](U h, int code, U w, U l) {
        return U(CallNextHookEx(ToHostHandle<HHOOK>(h), code, w,
                                l && activeHook.guest == l ? activeHook.host : LPARAM(LONG(l))));
    });
    reg(1205, "ImmAssociateContextEx", [](U h, U c, U flags) { return ImmAssociateContextEx(Win(h), imc(c), flags); });
    reg(1206, "ImmDisableIME", [](U tid) { return ImmDisableIME(tid); });
    reg(1207, "ImmGetIMEFileNameW", [stringOut](U k, U p, U n) {
        return stringOut(p, n, [k](LPWSTR s, U cap) { return ImmGetIMEFileNameW(layout(k), s, cap); });
    });
    reg(1209, "ImmIsIME", [](U k) { return ImmIsIME(layout(k)); });
    reg(1210, "ImmGetVirtualKey", [](U h) { return ImmGetVirtualKey(Win(h)); });
    reg(1211, "ImmGetImeMenuItemsW", [&m](U h, U flags, U type, U parent, U p, U bytes) -> U {
        U count = bytes / U(sizeof(Menu32));
        if (count > 65536)
            return 0;
        IMEMENUITEMINFOW root{};
        root.cbSize = sizeof root;
        if (parent)
        {
            Menu32 a{};
            if (!get(m, parent, a))
                return 0;
            root.fType = a.type;
            root.fState = a.state;
            root.wID = a.id;
            root.hbmpChecked = ToHostHandle<HBITMAP>(a.checked);
            root.hbmpUnchecked = ToHostHandle<HBITMAP>(a.unchecked);
            root.dwItemData = a.data;
            root.hbmpItem = ToHostHandle<HBITMAP>(a.bitmap);
            memcpy(root.szString, a.text, sizeof a.text);
        }
        std::vector<IMEMENUITEMINFOW> items(p ? count : 0);
        for (auto &item : items)
            item.cbSize = sizeof item;
        U r = ImmGetImeMenuItemsW(imc(h), flags, type, parent ? &root : nullptr, items.data(),
                                  U(items.size() * sizeof root));
        if (parent && !put(m, parent, menuItem(root)))
            return 0;
        if (p)
        {
            std::vector<Menu32> result;
            for (U i = 0; i < std::min(count, r); ++i)
                result.push_back(menuItem(items[i]));
            if (!result.empty() && !m.WriteBytes(p, result.data(), result.size() * sizeof(Menu32)))
                return 0;
        }
        return r;
    });
    reg(1225, "GetForegroundKeyboardTarget", []() {
        HWND h = GetFocus();
        return ToGuestHandle(h ? h : GetForegroundWindow());
    });
    reg(1242, "ImmRequestMessageW", [&m](U h, U op, U p) -> U {
        if (!p)
            return U(ImmRequestMessageW(imc(h), op, 0));
        U n{};
        switch (op)
        {
        case IMR_COMPOSITIONWINDOW:
            n = sizeof(COMPOSITIONFORM);
            break;
        case IMR_CANDIDATEWINDOW:
            n = sizeof(CANDIDATEFORM);
            break;
        case IMR_COMPOSITIONFONT:
            n = sizeof(LOGFONTW);
            break;
        case IMR_QUERYCHARPOSITION:
            n = sizeof(IMECHARPOSITION);
            break;
        case IMR_RECONVERTSTRING:
        case IMR_CONFIRMRECONVERTSTRING:
        case IMR_DOCUMENTFEED:
            if (!get(m, p, n) || n < sizeof(RECONVERTSTRING) || n > limit)
                return 0;
            break;
        default:
            return 0;
        }
        std::vector<BYTE> buf(n);
        if (!m.ReadBytes(p, buf.data(), n))
            return 0;
        U r = U(ImmRequestMessageW(imc(h), op, LPARAM(buf.data())));
        return m.WriteBytes(p, buf.data(), n) ? r : 0;
    });
    reg(1419, "InSendMessage", []() { return InSendMessage(); });
    reg(1420, "GetQueueStatus", [](U flags) { return GetQueueStatus(flags); });
    reg(1454, "GetWindowTextWDirect", [stringOut](U h, U p, U n) {
        return stringOut(p, n, [h](LPWSTR s, U cap) { return GetWindowTextW(Win(h), s, int(cap)); });
    });
    reg(1500, "EnumPropsEx", [this](GuestCpu &cpu, U h, U fn, U param) {
        Callback cb{cpu, heap_, fn, param};
        return fn ? EnumPropsExW(Win(h), propProc, LPARAM(&cb)) : -1;
    });
    reg(1617, "ExtCreateRegion", [&m](U transform, U n, U p) -> U {
        XFORM xf{};
        if ((transform && !get(m, transform, xf)) || n < sizeof(RGNDATAHEADER) || n > limit)
            return 0;
        std::vector<BYTE> bytes(n);
        if (!m.ReadBytes(p, bytes.data(), n))
            return 0;
        auto data = reinterpret_cast<RGNDATA *>(bytes.data());
        const auto &a = data->rdh;
        if (a.dwSize != sizeof a || a.iType != RDH_RECTANGLES || a.nCount > (n - sizeof a) / sizeof(RECT))
            return 0;
        return ToGuestHandle(ExtCreateRegion(transform ? &xf : nullptr, n, data));
    });
    reg(1766, "ActivateKeyboardLayout",
        [](U k, U flags) { return ToGuestHandle(ActivateKeyboardLayout(layout(k), flags)); });
    reg(1767, "GetKeyboardLayoutList", [&m](U n, U p) {
        if (!n || !p)
            return GetKeyboardLayoutList(0, nullptr);
        if (n > 65536)
            return 0;
        std::vector<HKL> keys(n);
        int count = GetKeyboardLayoutList(int(n), keys.data());
        std::vector<U> result;
        for (int i = 0; i < count; ++i)
            result.push_back(ToGuestHandle(keys[i]));
        return count > 0 && m.WriteBytes(p, result.data(), result.size() * 4) ? count : 0;
    });
    reg(1768, "LoadKeyboardLayoutW",
        [&m](U p, U flags) { return ToGuestHandle(LoadKeyboardLayoutW(ReadWide(m, p).c_str(), flags)); });
    // RegisterCommCtrlExt already publishes InvertRect on COREDLL at 1770.
    reg(1779, "GetCharABCWidths", [&m](U h, U first, U last, U p) {
        if (last < first || last - first >= 65536)
            return false;
        std::vector<ABC> a(last - first + 1);
        return GetCharABCWidthsW(Dc(h), first, last, a.data()) && m.WriteBytes(p, a.data(), a.size() * sizeof(ABC));
    });
    reg(1802, "GetForegroundKeyboardLayoutHandle", []() {
        auto h = GetForegroundWindow();
        return ToGuestHandle(GetKeyboardLayout(h ? GetWindowThreadProcessId(h, nullptr) : 0));
    });
    reg(1822, "GetIconInfo", [&m](U h, U p) {
        ICONINFO a{};
        if (!GetIconInfo(ToHostHandle<HICON>(h), &a))
            return false;
        if (put(m, p, Icon32{a.fIcon, a.xHotspot, a.yHotspot, ToGuestHandle(a.hbmMask), ToGuestHandle(a.hbmColor)}))
            return true;
        DeleteObject(a.hbmMask);
        DeleteObject(a.hbmColor);
        return false;
    });
    reg(1877, "MulDiv", [](int a, int b, int c) { return MulDiv(a, b, c); });
    reg(1885, "EnumFontFamiliesExW", [this, &m](GuestCpu &cpu, U h, U p, U fn, U param, U flags) {
        LOGFONTW lf{};
        Callback cb{cpu, heap_, fn, param, true};
        return fn && get(m, p, lf) ? EnumFontFamiliesExW(Dc(h), &lf, fontProc, LPARAM(&cb), flags) : 0;
    });
    reg(1887, "GetCharABCWidthsI", [&m](U h, U first, U n, U glyphs, U p) {
        if (!n || n > 65536)
            return false;
        std::vector<ABC> a(n);
        std::vector<WORD> ids(n);
        return (!glyphs || m.ReadBytes(glyphs, ids.data(), 2 * n)) &&
               GetCharABCWidthsI(Dc(h), first, n, glyphs ? ids.data() : nullptr, a.data()) &&
               m.WriteBytes(p, a.data(), n * sizeof(ABC));
    });
    reg(1888, "GetFontData", [&m](U h, U table, U offset, U p, U n) -> U {
        if (!p || !n)
            return GetFontData(Dc(h), table, offset, nullptr, 0);
        if (n > limit)
            return GDI_ERROR;
        std::vector<BYTE> data(n);
        U r = GetFontData(Dc(h), table, offset, data.data(), n);
        return r <= n && m.WriteBytes(p, data.data(), r) ? r : GDI_ERROR;
    });
    reg(1889, "GetOutlineTextMetricsW", [&m](U h, U n, U p) { return outline(m, Dc(h), n, p); });
    reg(2706, "SetWindowPosOnRotate", [](U h, int x, int y, int w, int height, BOOL noMove) {
        return h && IsWindow(Win(h)) &&
               SetWindowPos(Win(h), nullptr, x, y, w, height,
                            SWP_NOZORDER | SWP_NOACTIVATE | (noMove ? SWP_NOMOVE : 0));
    });
    reg(2715, "GetLayeredWindowAttributes", [&m](U h, U color, U alpha, U flags) {
        COLORREF c{};
        BYTE a{};
        DWORD f{};
        return GetLayeredWindowAttributes(Win(h), &c, &a, &f) && (!color || put(m, color, c)) &&
               (!alpha || put(m, alpha, a)) && (!flags || put(m, flags, f));
    });
}
} // namespace wcecl
