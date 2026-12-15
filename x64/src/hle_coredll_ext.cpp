#include "hle_gui_state.h"
#include "wce_ui_helpers.h"
#include "wce_vfs_x64.h"
#include <climits>
#include <cmath>
#include <float.h>
#include <wincrypt.h>

namespace wcecl {
namespace {
constexpr U MaxBuffer = 64u << 20;

template <class T> bool Put(GuestMemory &m, U p, const T &v) { return p && m.WriteBytes(p, &v, sizeof v); }
template <class T> bool Get(GuestMemory &m, U p, T &v) { return p && m.ReadBytes(p, &v, sizeof v); }
std::string Narrow(GuestMemory &m, U p) {
    std::string result;
    char ch{};
    for (U i = 0; i < 32768 && i <= UINT_MAX - p && Get(m, p + i, ch); ++i) {
        if (!ch)
            return result;
        result += ch;
    }
    return {};
}

struct Deferred {
    std::mutex mutex;
    std::map<U, HDWP> batches;
    U next = 0x72000000;
};

U ClassValue(GuiState &g, HWND h, int index, bool set, U value) {
    if (index == GCLP_WNDPROC) {
        auto atom = ATOM(GetClassLongPtrW(h, GCW_ATOM));
        std::lock_guard lock(g.gui_mutex);
        auto it = g.classes.find(atom);
        if (it == g.classes.end())
            return 0;
        auto &proc = it->second.second[1];
        U old = proc;
        if (set && value) {
            proc = value;
            for (auto &[window, info] : g.windows)
                if (info.proc == old && GetClassLongPtrW(window, GCW_ATOM) == atom)
                    info.proc = value;
        }
        return old;
    }
    if (index == GCLP_MENUNAME || index == GCLP_HMODULE) {
        auto atom = ATOM(GetClassLongPtrW(h, GCW_ATOM));
        std::lock_guard lock(g.gui_mutex);
        auto it = g.classes.find(atom);
        if (it == g.classes.end())
            return 0;
        auto &field = it->second.second[index == GCLP_HMODULE ? 4 : 8];
        U previous = field;
        if (set)
            field = value;
        return previous;
    }
    if (!set)
        return index < 0 ? U(GetClassLongPtrW(h, index)) : U(GetClassLongW(h, index));
    if (index == GCLP_HBRBACKGROUND)
        value = U(WceNormalizeClassBrush(value));
    if (index >= 0)
        return U(SetClassLongW(h, index, LONG(value)));
    if (index != GCLP_HBRBACKGROUND && index != GCLP_HICON && index != GCLP_HICONSM &&
        index != GCLP_HCURSOR && index != GCL_STYLE)
        return 0;
    SetLastError(ERROR_SUCCESS);
    auto old = SetClassLongPtrW(h, index, LONG_PTR(int32_t(value)));
    if (old || !GetLastError()) {
        auto atom = ATOM(GetClassLongPtrW(h, GCW_ATOM));
        std::lock_guard lock(g.gui_mutex);
        auto it = g.classes.find(atom);
        if (it != g.classes.end() && index != GCLP_HICONSM)
            it->second.second[index == GCL_STYLE      ? 0
                              : index == GCLP_HICON   ? 5
                              : index == GCLP_HCURSOR ? 6
                                                      : 7] = value;
    }
    return U(old);
}

struct MonitorCall {
    GuestCpu &cpu;
    U fn, param, rect;
};
BOOL CALLBACK MonitorProc(HMONITOR monitor, HDC dc, LPRECT rect, LPARAM data) {
    auto &ctx = *reinterpret_cast<MonitorCall *>(data);
    U result{};
    return Put(ctx.cpu.Memory(), ctx.rect, *rect) &&
           ctx.cpu.CallGuest(ctx.fn, {ToGuestHandle(monitor), ToGuestHandle(dc), ctx.rect, ctx.param},
                             &result) == StopReason::ReturnSentinel &&
           result;
}

template <class F> void WindowApis(F reg, GuiState &g) {
    auto &m = g.mem;
    auto batches = std::make_shared<Deferred>();
    reg(1157, "BeginDeferWindowPos", [batches](int count) {
        auto batch = BeginDeferWindowPos(count);
        if (!batch)
            return 0u;
        std::lock_guard lock(batches->mutex);
        batches->batches[++batches->next] = batch;
        return batches->next;
    });
    reg(1158, "DeferWindowPos", [batches](U id, U h, U after, int x, int y, int w, int height, U flags) {
        std::lock_guard lock(batches->mutex);
        auto it = batches->batches.find(id);
        if (it == batches->batches.end())
            return 0u;
        it->second = DeferWindowPos(it->second, Win(h), Win(after), x, y, w, height, flags);
        if (it->second)
            return id;
        batches->batches.erase(it);
        return 0u;
    });
    reg(1159, "EndDeferWindowPos", [batches](U id) {
        HDWP batch{};
        {
            std::lock_guard lock(batches->mutex);
            auto node = batches->batches.extract(id);
            if (node.empty())
                return FALSE;
            batch = node.mapped();
        }
        return EndDeferWindowPos(batch);
    });
    auto getClass = [&g](U h, int index) { return ClassValue(g, Win(h), index, false, 0); };
    auto setClass = [&g](U h, int index, U value) { return ClassValue(g, Win(h), index, true, value); };
    reg(879, "GetClassLongW", getClass);
    reg(880, "SetClassLongW", setClass);
    reg(881, "GetClassLong", getClass);
    reg(882, "SetClassLong", setClass);
    reg(299, "SetAssociatedMenu", [](U h, U menu) {
        if (!menu) {
            RemovePropW(Win(h), L"WCE_ASSOC_MENU");
            return IsWindow(Win(h));
        }
        return SetPropW(Win(h), L"WCE_ASSOC_MENU", Menu(menu));
    });
    reg(300, "GetAssociatedMenu", [](U h) {
        auto menu = GetPropW(Win(h), L"WCE_ASSOC_MENU");
        return menu ? ToGuestHandle(menu) : ToGuestHandle(GetMenu(Win(h)));
    });
    reg(1398, "SetWindowRgn",
        [](U h, U r, int redraw) { return SetWindowRgn(Win(h), ToHostHandle<HRGN>(r), redraw); });
    reg(1399, "GetWindowRgn", [](U h, U r) { return GetWindowRgn(Win(h), ToHostHandle<HRGN>(r)); });
    reg(1615, "InvalidateRgn",
        [](U h, U r, int erase) { return InvalidateRgn(Win(h), ToHostHandle<HRGN>(r), erase); });
    reg(1616, "ValidateRgn", [](U h, U r) { return ValidateRgn(Win(h), ToHostHandle<HRGN>(r)); });
    reg(273, "GetUpdateRgn",
        [](U h, U r, int erase) { return GetUpdateRgn(Win(h), ToHostHandle<HRGN>(r), erase); });
    reg(274, "GetUpdateRect", [&m](U h, U p, int erase) {
        RECT rect{};
        auto ok = GetUpdateRect(Win(h), &rect, erase);
        return (!p || Put(m, p, rect)) && ok;
    });
    reg(1672, "RedrawWindow", [&m](U h, U p, U r, U flags) {
        RECT rect{};
        return (!p || Get(m, p, rect)) &&
               RedrawWindow(Win(h), p ? &rect : nullptr, ToHostHandle<HRGN>(r), flags);
    });
    reg(289, "ScrollWindowEx", [&m](U h, int x, int y, U scroll, U clip, U region, U out, U flags) {
        RECT s{}, c{}, r{};
        if ((scroll && !Get(m, scroll, s)) || (clip && !Get(m, clip, c)))
            return ERROR;
        auto result = ScrollWindowEx(Win(h), x, y, scroll ? &s : nullptr, clip ? &c : nullptr,
                                     ToHostHandle<HRGN>(region), out ? &r : nullptr, flags);
        return !out || Put(m, out, r) ? result : ERROR;
    });
    reg(252, "WindowFromPoint", [](int x, int y) { return ToGuestHandle(WindowFromPoint({x, y})); });
    reg(253, "ChildWindowFromPoint",
        [](U h, int x, int y) { return ToGuestHandle(ChildWindowFromPoint(Win(h), {x, y})); });
    reg(275, "BringWindowToTop", [](U h) { return BringWindowToTop(Win(h)); });
    reg(1397, "GetDesktopWindow", [] { return ToGuestHandle(GetDesktopWindow()); });
    reg(684, "CheckRadioButton", [](U h, int a, int b, int i) { return CheckRadioButton(Win(h), a, b, i); });
    reg(685, "SendDlgItemMessageW", [](U h, int id, U msg, U w, U l) {
        // Route through the existing SendMessageW marshaler for pointer-valued messages.
        auto &ctx = *ThreadGuiContext::current;
        auto child = GetDlgItem(Win(h), id);
        U result{};
        if (child)
            ctx.cpu.CallGuest(ctx.gui.loader.GetProcAddress(GuestLoader::kCore, 868),
                              {ToGuestHandle(child), msg, w, l}, &result);
        return result;
    });
    reg(696, "GetNextDlgTabItem",
        [](U h, U item, int prev) { return ToGuestHandle(GetNextDlgTabItem(Win(h), Win(item), prev)); });
    reg(697, "GetNextDlgGroupItem",
        [](U h, U item, int prev) { return ToGuestHandle(GetNextDlgGroupItem(Win(h), Win(item), prev)); });
    reg(694, "GetDialogBaseUnits", [] { return GetDialogBaseUnits(); });
    reg(699, "MapDialogRect", [&m](U h, U p) {
        RECT r{};
        return Get(m, p, r) && MapDialogRect(Win(h), &r) && Put(m, p, r);
    });
    reg(857, "MessageBeep", [](U type) { return MessageBeep(type); });
    reg(888, "GetDoubleClickTime", [] { return GetDoubleClickTime(); });
    reg(660, "HideCaret", [](U h) { return HideCaret(Win(h)); });
    reg(661, "ShowCaret", [](U h) { return ShowCaret(Win(h)); });
    reg(658, "CreateCaret", [](U h, U bmp, int w, int height) {
        return CreateCaret(Win(h), ToHostHandle<HBITMAP>(bmp), w, height);
    });
    reg(659, "DestroyCaret", [] { return DestroyCaret(); });
    reg(663, "GetCaretPos", [&m](U p) {
        POINT pt{};
        return GetCaretPos(&pt) && Put(m, p, pt);
    });
    reg(665, "GetCaretBlinkTime", [] { return GetCaretBlinkTime(); });
    reg(670, "GetClipboardOwner", [] { return ToGuestHandle(GetClipboardOwner()); });
    reg(680, "GetOpenClipboardWindow", [] { return ToGuestHandle(GetOpenClipboardWindow()); });
    reg(674, "CountClipboardFormats", [] { return CountClipboardFormats(); });
    reg(675, "EnumClipboardFormats", [](U f) { return EnumClipboardFormats(f); });
    reg(676, "GetClipboardFormatNameW", [&m](U f, U p, int n) {
        if (n <= 0 || n > 65536)
            return 0;
        std::vector<wchar_t> name(n);
        int len = GetClipboardFormatNameW(f, name.data(), n);
        return len && m.WriteBytes(p, name.data(), (size_t(len) + 1) * 2) ? len : 0;
    });
    reg(679, "GetPriorityClipboardFormat", [&m](U p, int count) {
        if (count <= 0 || count > 65536)
            return -1;
        std::vector<UINT> formats(count);
        return m.ReadBytes(p, formats.data(), formats.size() * 4)
                   ? GetPriorityClipboardFormat(formats.data(), count)
                   : -1;
    });
    reg(681, "GetClipboardDataAlloc", [&g](U f) {
        if (f != CF_UNICODETEXT && f != CF_TEXT && f != CF_DIB && f != CF_DIBV5 && f < 0xc000)
            return 0u;
        auto data = GetClipboardData(f);
        auto size = data ? GlobalSize(data) : 0;
        if (!size || size > MaxBuffer)
            return 0u;
        auto bytes = GlobalLock(data);
        if (!bytes)
            return 0u;
        auto &heap = g.hle.Heap();
        auto p = heap.Alloc(U(size));
        if (p && !g.mem.WriteBytes(p, bytes, size)) {
            heap.Free(p);
            p = 0;
        }
        GlobalUnlock(data);
        return p;
    });
    reg(1522, "MonitorFromPoint",
        [](int x, int y, U flags) { return ToGuestHandle(MonitorFromPoint({x, y}, flags)); });
    reg(1523, "MonitorFromRect", [&m](U p, U flags) {
        RECT r{};
        return Get(m, p, r) ? ToGuestHandle(MonitorFromRect(&r, flags)) : 0u;
    });
    reg(1524, "MonitorFromWindow",
        [](U h, U flags) { return ToGuestHandle(MonitorFromWindow(Win(h), flags)); });
    reg(1525, "GetMonitorInfoW", [&g](U h, U p) {
        MONITORINFOEXW info{};
        if (!Get(g.mem, p, info.cbSize) || (info.cbSize != sizeof(MONITORINFO) && info.cbSize != sizeof info))
            return false;
        if (!GetMonitorInfoW(ToHostHandle<HMONITOR>(h), &info))
            return false;
        int w{}, height{};
        if (g.VirtualScreen(w, height))
            info.rcMonitor = info.rcWork = {0, 0, w, height};
        return g.mem.WriteBytes(p, &info, info.cbSize);
    });
    reg(1526, "EnumDisplayMonitors", [&g](GuestCpu &cpu, U dc, U clip, U fn, U param) {
        RECT r{};
        if (!fn || (clip && !Get(g.mem, clip, r)))
            return FALSE;
        MonitorCall ctx{cpu, fn, param, g.hle.Heap().Alloc(sizeof(RECT))};
        if (!ctx.rect)
            return FALSE;
        auto ok =
            EnumDisplayMonitors(Dc(dc), clip ? &r : nullptr, MonitorProc, reinterpret_cast<LPARAM>(&ctx));
        g.hle.Heap().Free(ctx.rect);
        return ok;
    });
    reg(1777, "EnumDisplaySettings", [&g](U device, U mode, U p) {
        DEVMODEW dm{};
        dm.dmSize = sizeof dm;
        auto name = ReadWide(g.mem, device);
        WORD size{};
        if (p > UINT_MAX - sizeof dm || !Get(g.mem, p + U(offsetof(DEVMODEW, dmSize)), size) ||
            size < offsetof(DEVMODEW, dmFields) + 4 || size > sizeof dm)
            return false;
        if (!EnumDisplaySettingsW(device ? name.c_str() : nullptr, mode, &dm))
            return false;
        int w{}, height{};
        if (mode == ENUM_CURRENT_SETTINGS && g.VirtualScreen(w, height)) {
            dm.dmPelsWidth = DWORD(w);
            dm.dmPelsHeight = DWORD(height);
        }
        dm.dmSize = size;
        return g.mem.WriteBytes(p, &dm, size);
    });
    reg(1611, "ChangeDisplaySettingsEx", [&g](U device, U p, U h, U flags, U extra) {
        if (g.force_windowed)
            return LONG(DISP_CHANGE_SUCCESSFUL);
        DEVMODEW dm{};
        if (extra || (p && (!Get(g.mem, p, dm) || dm.dmSize != sizeof dm || dm.dmDriverExtra)))
            return LONG(DISP_CHANGE_BADPARAM);
        auto name = ReadWide(g.mem, device);
        return ChangeDisplaySettingsExW(device ? name.c_str() : nullptr, p ? &dm : nullptr, Win(h), flags,
                                        nullptr);
    });
}

template <class F> void GraphicsApis(F reg, GuiState &g) {
    auto &m = g.mem;
    reg(91, "EqualRgn", [](U a, U b) { return EqualRgn(ToHostHandle<HRGN>(a), ToHostHandle<HRGN>(b)); });
    reg(974, "GetRgnBox", [&m](U h, U p) {
        RECT r{};
        int n = GetRgnBox(ToHostHandle<HRGN>(h), &r);
        return n && Put(m, p, r) ? n : ERROR;
    });
    reg(976, "OffsetRgn", [](U h, int x, int y) { return OffsetRgn(ToHostHandle<HRGN>(h), x, y); });
    reg(978, "RectInRegion", [&m](U h, U p) {
        RECT r{};
        return Get(m, p, r) && RectInRegion(ToHostHandle<HRGN>(h), &r);
    });
    reg(982, "SetRectRgn",
        [](U h, int l, int t, int r, int b) { return SetRectRgn(ToHostHandle<HRGN>(h), l, t, r, b); });
    reg(973, "GetRegionData", [&m](U h, U size, U p) {
        if (size > MaxBuffer)
            return DWORD(0);
        std::vector<BYTE> bytes(p ? size : 0);
        auto n = GetRegionData(ToHostHandle<HRGN>(h), size,
                               p ? reinterpret_cast<RGNDATA *>(bytes.data()) : nullptr);
        return !p || (n <= size && m.WriteBytes(p, bytes.data(), n)) ? n : DWORD(0);
    });
    reg(971, "GetClipBox", [&m](U d, U p) {
        RECT r{};
        int n = GetClipBox(Dc(d), &r);
        return n && Put(m, p, r) ? n : ERROR;
    });
    reg(975, "IntersectClipRect",
        [](U d, int l, int t, int r, int b) { return IntersectClipRect(Dc(d), l, t, r, b); });
    reg(981, "RectVisible", [&m](U d, U p) {
        RECT r{};
        return Get(m, p, r) && RectVisible(Dc(d), &r);
    });
    reg(927, "FillRgn", [&g](U d, U h, U brush) {
        g.SyncDcToHost(Dc(d));
        auto ok = FillRgn(Dc(d), ToHostHandle<HRGN>(h), ToHostHandle<HBRUSH>(brush));
        g.SyncDcToGuest(Dc(d));
        return ok;
    });

    reg(904, "MaskBlt",
        [&g](U d, int x, int y, int w, int h, U src, int sx, int sy, U mask, int mx, int my, U rop) {
            g.SyncDcToHost(Dc(d));
            if (src != d)
                g.SyncDcToHost(Dc(src));
            auto ok = MaskBlt(Dc(d), x, y, w, h, Dc(src), sx, sy, ToHostHandle<HBITMAP>(mask), mx, my, rop);
            g.SyncDcToGuest(Dc(d));
            return ok;
        });
    reg(985, "ScrollDC", [&g](U d, int dx, int dy, U scroll, U clip, U region, U out) {
        RECT s{}, c{}, r{};
        if ((scroll && !Get(g.mem, scroll, s)) || (clip && !Get(g.mem, clip, c)))
            return false;
        g.SyncDcToHost(Dc(d));
        auto ok = ScrollDC(Dc(d), dx, dy, scroll ? &s : nullptr, clip ? &c : nullptr,
                           ToHostHandle<HRGN>(region), out ? &r : nullptr);
        g.SyncDcToGuest(Dc(d));
        return ok && (!out || Put(g.mem, out, r));
    });
    reg(983, "SetViewportOrgEx", [&m](U d, int x, int y, U p) {
        POINT pt{};
        return SetViewportOrgEx(Dc(d), x, y, &pt) && (!p || Put(m, p, pt));
    });
    reg(1984, "SetWindowOrgEx", [&m](U d, int x, int y, U p) {
        POINT pt{};
        return SetWindowOrgEx(Dc(d), x, y, &pt) && (!p || Put(m, p, pt));
    });
    reg(1987, "OffsetViewportOrgEx", [&m](U d, int x, int y, U p) {
        POINT pt{};
        return OffsetViewportOrgEx(Dc(d), x, y, &pt) && (!p || Put(m, p, pt));
    });
    reg(943, "SetBrushOrgEx", [&m](U d, int x, int y, U p) {
        POINT pt{};
        return SetBrushOrgEx(Dc(d), x, y, &pt) && (!p || Put(m, p, pt));
    });
    reg(1988, "GetViewportOrgEx", [&m](U d, U p) {
        POINT pt{};
        return GetViewportOrgEx(Dc(d), &pt) && Put(m, p, pt);
    });
    reg(1985, "GetWindowOrgEx", [&m](U d, U p) {
        POINT pt{};
        return GetWindowOrgEx(Dc(d), &pt) && Put(m, p, pt);
    });
    reg(1986, "GetWindowExtEx", [&m](U d, U p) {
        SIZE pt{};
        return GetWindowExtEx(Dc(d), &pt) && Put(m, p, pt);
    });
    reg(1989, "GetViewportExtEx", [&m](U d, U p) {
        SIZE pt{};
        return GetViewportExtEx(Dc(d), &pt) && Put(m, p, pt);
    });
    reg(1653, "GetCurrentPositionEx", [&m](U d, U p) {
        POINT pt{};
        return GetCurrentPositionEx(Dc(d), &pt) && Put(m, p, pt);
    });
    reg(1655, "GetTextAlign", [](U d) { return GetTextAlign(Dc(d)); });
    reg(1824, "GetStretchBltMode", [](U d) { return GetStretchBltMode(Dc(d)); });
    reg(1825, "SetStretchBltMode", [](U d, int mode) { return SetStretchBltMode(Dc(d), mode); });
    reg(917, "GetObjectType", [](U h) { return GetObjectType(ToHostHandle<HGDIOBJ>(h)); });
    reg(928, "SetROP2", [](U d, int mode) { return SetROP2(Dc(d), mode); });
    reg(1990, "GetROP2", [](U d) { return GetROP2(Dc(d)); });
    reg(1890, "SetLayout", [](U d, U mode) { return SetLayout(Dc(d), mode); });
    reg(1891, "GetLayout", [](U d) { return GetLayout(Dc(d)); });
    reg(1962, "SetTextCharacterExtra", [](U d, int extra) { return SetTextCharacterExtra(Dc(d), extra); });
    reg(1963, "GetTextCharacterExtra", [](U d) { return GetTextCharacterExtra(Dc(d)); });
    reg(948, "GetNearestPaletteIndex",
        [](U h, U color) { return GetNearestPaletteIndex(ToHostHandle<HPALETTE>(h), color); });
    reg(949, "GetPaletteEntries", [&m](U h, U start, U count, U p) {
        if (count > 65536)
            return 0u;
        std::vector<PALETTEENTRY> entries(count);
        auto n = GetPaletteEntries(ToHostHandle<HPALETTE>(h), start, count, p ? entries.data() : nullptr);
        return !p || (n <= count && m.WriteBytes(p, entries.data(), n * sizeof(PALETTEENTRY))) ? n : 0u;
    });
    reg(951, "SetPaletteEntries", [&m](U h, U start, U count, U p) {
        if (count > 65536)
            return 0u;
        std::vector<PALETTEENTRY> entries(count);
        return m.ReadBytes(p, entries.data(), count * sizeof(PALETTEENTRY))
                   ? SetPaletteEntries(ToHostHandle<HPALETTE>(h), start, count, entries.data())
                   : 0u;
    });
    reg(1664, "GetCharWidth32", [&m](U d, U first, U last, U p) {
        if (last < first || last > 65535)
            return false;
        std::vector<int> widths(last - first + 1);
        return GetCharWidth32W(Dc(d), first, last, widths.data()) &&
               m.WriteBytes(p, widths.data(), widths.size() * 4);
    });
}

// The three CryptoAPI handle types are pointer-sized integers on the host.
// Serialize lookup and use so another guest thread cannot close a live handle.
struct Crypto {
    std::mutex mutex;
    using Table = std::map<U, ULONG_PTR>;
    Table providers, keys, hashes;
    U next = 0x73000000;
    ~Crypto() {
        for (auto entry : hashes)
            CryptDestroyHash(entry.second);
        for (auto entry : keys)
            CryptDestroyKey(entry.second);
        for (auto entry : providers)
            CryptReleaseContext(entry.second, 0);
    }
    static ULONG_PTR Find(const Table &t, U id) {
        auto it = t.find(id);
        return it == t.end() ? 0 : it->second;
    }
    static bool Fail(GuestCpu &cpu, DWORD error = GetLastError()) {
        cpu.SetLastError(error);
        return false;
    }
    bool Save(GuestCpu &cpu, Table &t, U p, ULONG_PTR handle) {
        if (!handle)
            return Fail(cpu);
        if (!Put(cpu.Memory(), p, ++next)) {
            if (&t == &providers)
                CryptReleaseContext(handle, 0);
            else if (&t == &keys)
                CryptDestroyKey(handle);
            else
                CryptDestroyHash(handle);
            return Fail(cpu, ERROR_NOACCESS);
        }
        t.emplace(next, handle);
        return true;
    }
    bool Close(GuestCpu &cpu, Table &t, U id, U flags = 0) {
        auto value = Find(t, id);
        if (!value)
            return Fail(cpu, ERROR_INVALID_HANDLE);
        BOOL ok = &t == &providers ? CryptReleaseContext(value, flags)
                  : &t == &keys    ? CryptDestroyKey(value)
                                   : CryptDestroyHash(value);
        if (!ok)
            return Fail(cpu);
        t.erase(id);
        return true;
    }
    bool Transform(GuestCpu &cpu, bool encrypt, U key, U hash, int final, U flags, U p, U len, U capacity) {
        auto &m = cpu.Memory();
        DWORD size{};
        if (!Get(m, len, size))
            return Fail(cpu, ERROR_NOACCESS);
        if (!encrypt)
            capacity = size;
        if ((p && (capacity < size || capacity > MaxBuffer)) || (!p && !encrypt))
            return Fail(cpu, ERROR_INVALID_PARAMETER);
        std::vector<BYTE> bytes(p ? size_t(capacity) + 1 : 0);
        if (p && size && !m.ReadBytes(p, bytes.data(), size))
            return Fail(cpu, ERROR_NOACCESS);
        std::lock_guard lock(mutex);
        auto k = Find(keys, key), h = Find(hashes, hash);
        if (!k || (hash && !h))
            return Fail(cpu, ERROR_INVALID_HANDLE);
        BOOL ok = encrypt ? CryptEncrypt(k, h, final, flags, p ? bytes.data() : nullptr, &size, capacity)
                          : CryptDecrypt(k, h, final, flags, bytes.data(), &size);
        auto error = GetLastError();
        if (!Put(m, len, size))
            return Fail(cpu, ERROR_NOACCESS);
        if (!ok)
            return Fail(cpu, error);
        return !p || (size <= capacity && m.WriteBytes(p, bytes.data(), size)) || Fail(cpu, ERROR_NOACCESS);
    }
};
template <class F> void CryptoApis(F reg) {
    auto s = std::make_shared<Crypto>();
    reg(126, "CryptAcquireContextW", [s](GuestCpu &c, U out, U container, U provider, U type, U flags) {
        auto name = ReadWide(c.Memory(), container), csp = ReadWide(c.Memory(), provider);
        HCRYPTPROV h{};
        if (!CryptAcquireContextW(&h, container ? name.c_str() : nullptr, provider ? csp.c_str() : nullptr,
                                  type, flags))
            return Crypto::Fail(c);
        if (flags & CRYPT_DELETEKEYSET)
            return true;
        std::lock_guard lock(s->mutex);
        return s->Save(c, s->providers, out, h);
    });
    reg(127, "CryptReleaseContext", [s](GuestCpu &c, U id, U flags) {
        std::lock_guard lock(s->mutex);
        return s->Close(c, s->providers, id, flags);
    });
    reg(130, "CryptDestroyKey", [s](GuestCpu &c, U id) {
        std::lock_guard lock(s->mutex);
        return s->Close(c, s->keys, id);
    });
    reg(140, "CryptDestroyHash", [s](GuestCpu &c, U id) {
        std::lock_guard lock(s->mutex);
        return s->Close(c, s->hashes, id);
    });
    reg(143, "CryptGenRandom", [s](GuestCpu &c, U id, U n, U p) {
        if (n > MaxBuffer)
            return Crypto::Fail(c, ERROR_INVALID_PARAMETER);
        std::vector<BYTE> bytes(n);
        std::lock_guard lock(s->mutex);
        auto h = s->Find(s->providers, id);
        if (!h)
            return Crypto::Fail(c, ERROR_INVALID_HANDLE);
        if (!CryptGenRandom(h, n, bytes.data()))
            return Crypto::Fail(c);
        return c.Memory().WriteBytes(p, bytes.data(), n) || Crypto::Fail(c, ERROR_NOACCESS);
    });
    reg(137, "CryptCreateHash", [s](GuestCpu &c, U id, U alg, U key, U flags, U out) {
        std::lock_guard lock(s->mutex);
        auto h = s->Find(s->providers, id), k = s->Find(s->keys, key);
        if (!h || (key && !k))
            return Crypto::Fail(c, ERROR_INVALID_HANDLE);
        HCRYPTHASH hash{};
        if (!CryptCreateHash(h, alg, k, flags, &hash))
            return Crypto::Fail(c);
        return s->Save(c, s->hashes, out, hash);
    });
    reg(139, "CryptHashData", [s](GuestCpu &c, U id, U p, U n, U flags) {
        if (n > MaxBuffer)
            return Crypto::Fail(c, ERROR_INVALID_PARAMETER);
        std::vector<BYTE> bytes(n);
        if (n && !c.Memory().ReadBytes(p, bytes.data(), n))
            return Crypto::Fail(c, ERROR_NOACCESS);
        std::lock_guard lock(s->mutex);
        auto h = s->Find(s->hashes, id);
        if (!h)
            return Crypto::Fail(c, ERROR_INVALID_HANDLE);
        return CryptHashData(h, bytes.data(), n, flags) || Crypto::Fail(c);
    });
    reg(146, "CryptGetHashParam", [s](GuestCpu &c, U id, U param, U p, U len, U flags) {
        DWORD n{};
        if (!Get(c.Memory(), len, n))
            return Crypto::Fail(c, ERROR_NOACCESS);
        if (p && n > MaxBuffer)
            return Crypto::Fail(c, ERROR_INVALID_PARAMETER);
        std::vector<BYTE> bytes(p ? size_t(n) + 1 : 0);
        std::lock_guard lock(s->mutex);
        auto h = s->Find(s->hashes, id);
        if (!h)
            return Crypto::Fail(c, ERROR_INVALID_HANDLE);
        auto ok = CryptGetHashParam(h, param, p ? bytes.data() : nullptr, &n, flags);
        auto error = GetLastError();
        if (!Put(c.Memory(), len, n))
            return Crypto::Fail(c, ERROR_NOACCESS);
        if (!ok)
            return Crypto::Fail(c, error);
        return !p || (n <= bytes.size() && c.Memory().WriteBytes(p, bytes.data(), n)) ||
               Crypto::Fail(c, ERROR_NOACCESS);
    });
    reg(128, "CryptGenKey", [s](GuestCpu &c, U id, U alg, U flags, U out) {
        std::lock_guard lock(s->mutex);
        auto h = s->Find(s->providers, id);
        if (!h)
            return Crypto::Fail(c, ERROR_INVALID_HANDLE);
        HCRYPTKEY k{};
        if (!CryptGenKey(h, alg, flags, &k))
            return Crypto::Fail(c);
        return s->Save(c, s->keys, out, k);
    });
    reg(129, "CryptDeriveKey", [s](GuestCpu &c, U id, U alg, U hash, U flags, U out) {
        std::lock_guard lock(s->mutex);
        auto prov = s->Find(s->providers, id), h = s->Find(s->hashes, hash);
        if (!prov || !h)
            return Crypto::Fail(c, ERROR_INVALID_HANDLE);
        HCRYPTKEY k{};
        if (!CryptDeriveKey(prov, alg, h, flags, &k))
            return Crypto::Fail(c);
        return s->Save(c, s->keys, out, k);
    });
    reg(135, "CryptEncrypt", [s](GuestCpu &c, U key, U hash, int final, U flags, U p, U len, U capacity) {
        return s->Transform(c, true, key, hash, final, flags, p, len, capacity);
    });
    reg(136, "CryptDecrypt", [s](GuestCpu &c, U key, U hash, int final, U flags, U p, U len) {
        return s->Transform(c, false, key, hash, final, flags, p, len, 0);
    });
    reg(155, "CryptDuplicateKey", [s](GuestCpu &c, U id, U reserved, U flags, U out) {
        std::lock_guard lock(s->mutex);
        auto h = s->Find(s->keys, id);
        if (!h || reserved)
            return Crypto::Fail(c, ERROR_INVALID_PARAMETER);
        ULONG_PTR copy{};
        if (!CryptDuplicateKey(h, nullptr, flags, &copy))
            return Crypto::Fail(c);
        return s->Save(c, s->keys, out, copy);
    });
    reg(156, "CryptDuplicateHash", [s](GuestCpu &c, U id, U reserved, U flags, U out) {
        std::lock_guard lock(s->mutex);
        auto h = s->Find(s->hashes, id);
        if (!h || reserved)
            return Crypto::Fail(c, ERROR_INVALID_PARAMETER);
        ULONG_PTR copy{};
        if (!CryptDuplicateHash(h, nullptr, flags, &copy))
            return Crypto::Fail(c);
        return s->Save(c, s->hashes, out, copy);
    });
}

template <class F> void RuntimeApis(F reg, GuestMemory &m, GuestHeap &heap) {
    reg(1000, "_chgsign", [](double x) { return _chgsign(x); });
    reg(1003, "_copysign", [](double x, double y) { return _copysign(x, y); });
    reg(1012, "_finite", [](double x) { return _finite(x); });
    reg(1015, "_fpclass", [](double x) { return _fpclass(x); });
    reg(1024, "_isnan", [](double x) { return _isnan(x); });
    reg(1023, "_hypot", [](double x, double y) { return _hypot(x, y); });
    reg(1050, "_nextafter", [](double x, double y) { return _nextafter(x, y); });
    reg(1035, "_logb", [](double x) { return _logb(x); });
    reg(1057, "_scalb", [](double x, int y) { return _scalb(x, y); });
    reg(1640, "ceilf", [](float x) { return ceilf(x); });
    reg(1641, "fabsf", [](float x) { return fabsf(x); });
    reg(1642, "floorf", [](float x) { return floorf(x); });
    reg(1643, "fmodf", [](float x, float y) { return fmodf(x, y); });
    reg(1644, "sqrtf", [](float x) { return sqrtf(x); });
    reg(1633, "_isnanf", [](float x) { return _isnanf(x); });
    reg(1634, "_isunordered", [](double x, double y) { return std::isunordered(x, y); });
    reg(1635, "_isunorderedf", [](float x, float y) { return std::isunordered(x, y); });
    reg(1418, "_atoi64", [&m](U p) { return _atoi64(Narrow(m, p).c_str()); });
    reg(995, "atof", [&m](U p) { return atof(Narrow(m, p).c_str()); });
    reg(993, "atoi", [&m](U p) { return atoi(Narrow(m, p).c_str()); });
    reg(994, "atol", [&m](U p) { return atol(Narrow(m, p).c_str()); });
    reg(1403, "strtod", [&m](U p, U end) {
        auto text = Narrow(m, p);
        char *stop{};
        auto result = strtod(text.c_str(), &stop);
        if (end)
            Put(m, end, p + U(stop - text.c_str()) * 1u);
        return result;
    });
    reg(1081, "wcstod", [&m](U p, U end) {
        auto text = ReadWide(m, p);
        wchar_t *stop{};
        auto result = wcstod(text.c_str(), &stop);
        if (end)
            Put(m, end, p + U(stop - text.c_str()) * 2u);
        return result;
    });
    reg(1404, "strtol", [&m](U p, U end, int base) {
        auto text = Narrow(m, p);
        char *stop{};
        auto result = strtol(text.c_str(), &stop, base);
        if (end)
            Put(m, end, p + U(stop - text.c_str()) * 1u);
        return result;
    });
    reg(1405, "strtoul", [&m](U p, U end, int base) {
        auto text = Narrow(m, p);
        char *stop{};
        auto result = strtoul(text.c_str(), &stop, base);
        if (end)
            Put(m, end, p + U(stop - text.c_str()) * 1u);
        return result;
    });
    struct CvtBuffers {
        std::mutex mutex;
        std::map<GuestCpu *, U> buffers;
    };
    auto convert = [&m, &heap, state = std::make_shared<CvtBuffers>()](GuestCpu &c, bool fixed, double x,
                                                                       int digits, U dec, U sign) {
        if (digits < 0 || digits > _CVTBUFSIZE - 2)
            return 0u;
        char buf[_CVTBUFSIZE]{};
        int pos{}, negative{};
        auto err = fixed ? _fcvt_s(buf, sizeof buf, x, digits, &pos, &negative)
                         : _ecvt_s(buf, sizeof buf, x, digits, &pos, &negative);
        if (err || !Put(m, dec, pos) || !Put(m, sign, negative))
            return 0u;
        // CRT conversion storage is reused by successive calls on the same guest thread.
        std::lock_guard lock(state->mutex);
        auto &dst = state->buffers[&c];
        if (!dst)
            dst = heap.Alloc(sizeof buf);
        return dst && m.WriteBytes(dst, buf, strlen(buf) + 1) ? dst : 0u;
    };
    reg(1008, "_ecvt", [convert](GuestCpu &c, double x, int n, U dec, U sign) {
        return convert(c, false, x, n, dec, sign);
    });
    reg(1011, "_fcvt",
        [convert](GuestCpu &c, double x, int n, U dec, U sign) { return convert(c, true, x, n, dec, sign); });
    reg(1022, "_gcvt", [&m](double x, int n, U p) {
        char buf[_CVTBUFSIZE]{};
        if (n <= 0 || n >= _CVTBUFSIZE || _gcvt_s(buf, sizeof buf, x, n))
            return 0u;
        return m.WriteBytes(p, buf, strlen(buf) + 1) ? p : 0u;
    });
    reg(18, "CompareFileTime", [&m](U a, U b) {
        FILETIME x{}, y{};
        return Get(m, a, x) && Get(m, b, y) ? CompareFileTime(&x, &y) : 0L;
    });
    reg(28, "SetTimeZoneInformation", [&m](U p) {
        TIME_ZONE_INFORMATION t{};
        return Get(m, p, t) && SetTimeZoneInformation(&t);
    });
    reg(210, "ConvertDefaultLocale", [](U locale) { return ConvertDefaultLocale(locale); });
    reg(209, "IsValidLocale", [](U locale, U flags) { return IsValidLocale(locale, flags); });
    reg(1317, "GetSystemDefaultUILanguage", [] { return GetSystemDefaultUILanguage(); });
    reg(1318, "GetUserDefaultUILanguage", [] { return GetUserDefaultUILanguage(); });
    auto format = [&m](bool date, U locale, U flags, U time, U fmt, U p, int count) {
        SYSTEMTIME st{};
        if (count < 0 || count > 1048576 || (time && !Get(m, time, st)))
            return 0;
        auto pattern = ReadWide(m, fmt);
        std::vector<wchar_t> out(count);
        auto fn = date ? GetDateFormatW : GetTimeFormatW;
        int n = fn(locale, flags, time ? &st : nullptr, fmt ? pattern.c_str() : nullptr, out.data(), count);
        return !count || (n > 0 && m.WriteBytes(p, out.data(), size_t(n) * 2)) ? n : 0;
    };
    reg(202, "GetTimeFormatW",
        [format](U l, U f, U t, U fmt, U p, int n) { return format(false, l, f, t, fmt, p, n); });
    reg(203, "GetDateFormatW",
        [format](U l, U f, U t, U fmt, U p, int n) { return format(true, l, f, t, fmt, p, n); });
    auto number = [&m](bool currency, U locale, U flags, U value, U fmt, U p, int count) {
        if (count < 0 || count > 1048576)
            return 0;
        auto text = ReadWide(m, value);
        std::vector<wchar_t> out(count);
        std::array<U, 8> fields{};
        if (fmt && !m.ReadBytes(fmt, fields.data(), currency ? 32 : 24))
            return 0;
        auto decimal = ReadWide(m, fields[3]), thousands = ReadWide(m, fields[4]),
             symbol = ReadWide(m, fields[7]);
        NUMBERFMTW nf{fields[0], fields[1], fields[2], decimal.data(), thousands.data(), fields[5]};
        CURRENCYFMTW cf{fields[0],        fields[1], fields[2], decimal.data(),
                        thousands.data(), fields[5], fields[6], symbol.data()};
        int n = currency
                    ? GetCurrencyFormatW(locale, flags, text.c_str(), fmt ? &cf : nullptr, out.data(), count)
                    : GetNumberFormatW(locale, flags, text.c_str(), fmt ? &nf : nullptr, out.data(), count);
        return !count || (n > 0 && m.WriteBytes(p, out.data(), size_t(n) * 2)) ? n : 0;
    };
    reg(204, "GetNumberFormatW",
        [number](U l, U f, U v, U fmt, U p, int n) { return number(false, l, f, v, fmt, p, n); });
    reg(205, "GetCurrencyFormatW",
        [number](U l, U f, U v, U fmt, U p, int n) { return number(true, l, f, v, fmt, p, n); });
    reg(199, "LCMapStringW", [&m](U locale, U flags, U src, int len, U dst, int count) {
        if (!src || len < -1 || len > 1048576 || count < 0 || count > 1048576)
            return 0;
        std::wstring text;
        if (len < 0)
            text = ReadWide(m, src);
        else {
            text.resize(len);
            if (!m.ReadBytes(src, text.data(), size_t(len) * 2))
                return 0;
        }
        std::vector<wchar_t> out(count);
        int n = LCMapStringW(locale, flags, text.c_str(), len, out.data(), count);
        return !count ||
                       (n > 0 && m.WriteBytes(dst, out.data(), size_t(n) * ((flags & LCMAP_SORTKEY) ? 1 : 2)))
                   ? n
                   : 0;
    });
    reg(219, "EnumSystemLocalesW", [&heap](GuestCpu &c, U fn, U flags) {
        struct Context {
            GuestCpu &cpu;
            U fn, p;
            bool failed;
        };
        static thread_local Context *current{};
        Context ctx{c, fn, heap.Alloc(64), false};
        if (!ctx.p)
            return false;
        auto previous = current;
        current = &ctx;
        auto ok =
            fn && EnumSystemLocalesW(
                      [](LPWSTR name) -> BOOL {
                          auto &call = *current;
                          U result{};
                          if (wcslen(name) >= 32 ||
                              !call.cpu.Memory().WriteBytes(call.p, name, (wcslen(name) + 1) * 2) ||
                              call.cpu.CallGuest(call.fn, {call.p}, &result) != StopReason::ReturnSentinel) {
                              call.failed = true;
                              return FALSE;
                          }
                          return result != 0;
                      },
                      flags);
        current = previous;
        heap.Free(ctx.p);
        return ok && !ctx.failed;
    });
}
} // namespace

void MinimalHle::RegisterCoreDllExt() {
    auto reg = [this](uint16_t ord, const char *name, auto fn) {
        loader_.RegisterFunction(ord, name, BindApi(fn));
    };
    auto gui = [this](uint16_t ord, const char *name, auto fn) {
        loader_.RegisterFunction(
            ord, name, [this, handler = BindApi(fn)](GuestCpu &cpu) { WithGuiContext(*gui_, cpu, handler); });
    };
    WindowApis(gui, *gui_);
    GraphicsApis(gui, *gui_);
    CryptoApis(reg);
    RuntimeApis(reg, mem_, heap_);
    reg(169, "SetFileAttributesW", [this](GuestCpu &c, U p, U attributes) -> BOOL {
        auto r = Vfs().Resolve(ReadWide(mem_, p), VfsIntent::Write);
        if (r.win32Error != ERROR_SUCCESS) {
            c.SetLastError(r.win32Error);
            return FALSE;
        }
        auto ok = SetFileAttributesW(r.hostPath.c_str(), attributes);
        if (!ok)
            c.SetLastError(GetLastError());
        return ok;
    });
    gui(893, "AddFontResourceW", [this](U p) { return AddFontResourceW(Path(p).c_str()); });
    gui(900, "RemoveFontResourceW", [this](U p) { return RemoveFontResourceW(Path(p).c_str()); });
}
} // namespace wcecl
