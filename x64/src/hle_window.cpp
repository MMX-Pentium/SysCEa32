#include "hle_gui_state.h"
#include "guest_rsrc.h"
#include "wce_dib_conv.h"
#include "wce_ui_helpers.h"
#include <algorithm>
#include <cstddef>
#include <cstdlib>
#include <cstring>
#include <vector>
#include <utility>
#include <imm.h>
#include <commctrl.h>
#include <prsht.h>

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
struct CeHdr {
    U from, id, code;
};
constexpr U kCeExStyleMask = 0xF4000000u;
struct CeBand {
    U size, mask, style, fore, back, text, count;
    int image;
    U child, minWidth, minHeight, width, bitmap, id, height, maxHeight, integral, ideal, param, header;
};
static_assert(sizeof(CeButton) == 20 && offsetof(CeButton, data) == 12 && sizeof(TBBUTTON) == 32);
static_assert(sizeof(CeList) == 40 && offsetof(CeList, text) == 20);
static_assert(sizeof(CeTree) == 40 && offsetof(CeTree, text) == 16);
static_assert(sizeof(CeHeader) == 36 && sizeof(CeCopy) == 12 && sizeof(CeHdr) == 12);
static_assert(sizeof(CeBand) == 80 && offsetof(CeBand, height) == 56);
static_assert(sizeof(RECT) == 16 && sizeof(POINT) == 8 && sizeof(SCROLLINFO) == 28);
static_assert(sizeof(TCHITTESTINFO) == 12 && sizeof(HDHITTESTINFO) == 16);
static_assert(offsetof(NMLVKEYDOWN, flags) - sizeof(NMHDR) == 2);
static_assert(offsetof(LVHITTESTINFO, iSubItem) == 16);

// Tree items are 64-bit heap pointers on x64. Map them to unique 32-bit tokens
// in GuiState (while passing reserved TVI_* values >= 0xFFFF0000 straight through).
U SaveTree(HTREEITEM item, HWND owner = nullptr) {
    if (!item)
        return 0;
    if (auto* ctx = ThreadGuiContext::current)
        return ctx->gui.SaveTreeItem(item, owner);
    return ToGuestHandle(item);
}
HTREEITEM TreeHandle(U key) {
    if (!key)
        return nullptr;
    if (key >= 0xffff0000u)
        return ToHostHandle<HTREEITEM>(key);
    if (auto* ctx = ThreadGuiContext::current)
        return static_cast<HTREEITEM>(ctx->gui.GetTreeItem(key));
    return ToHostHandle<HTREEITEM>(key);
}
CeList Pack(const LVITEMW& a, U text) {
    return {a.mask, a.iItem,      a.iSubItem, a.state,     a.stateMask,
            text,   a.cchTextMax, a.iImage,   U(a.lParam), a.iIndent};
}
CeTree Pack(const TVITEMW& a, U text, HWND owner = nullptr) {
    return {a.mask,       SaveTree(a.hItem, owner), a.state,          a.stateMask, text,
            a.cchTextMax, a.iImage,          a.iSelectedImage, a.cChildren, U(a.lParam)};
}
CeHeader Pack(const HDITEMW& a, U text) {
    return {a.mask, a.cxy, text, ToGuestHandle(a.hbm), a.cchTextMax, a.fmt, U(a.lParam), a.iImage, a.iOrder};
}
CeButton Pack(const TBBUTTON& a) {
    return {a.iBitmap, a.idCommand, a.fsState, a.fsStyle, {}, U(a.dwData), U(a.iString)};
}
TBBUTTON NativeButton(const CeButton& b) {
    return {b.bitmap,
            b.command,
            b.state,
            b.style,
            {},
            b.data,
            b.text < 65536 || b.text == UINT32_MAX ? INT_PTR(int32_t(b.text)) : 0};
}
TVITEMW NativeTree(const CeTree& a, LPWSTR text) {
    return {a.mask,  TreeHandle(a.handle), a.state,    a.stateMask,     text, a.count,
            a.image, a.selected,           a.children, int32_t(a.param)};
}
bool IsClass(HWND hwnd, LPCWSTR name) {
    wchar_t cls[64]{};
    return GetClassNameW(hwnd, cls, 64) && !_wcsicmp(cls, name);
}
constexpr U maxChars = 0x100000;
bool StringIn(U m) {
    return m == WM_SETTEXT || m == LB_ADDSTRING || m == CB_ADDSTRING || m == LB_INSERTSTRING ||
           m == CB_INSERTSTRING;
}
bool StringOut(U m) {
    return m == WM_GETTEXT || m == LB_GETTEXT || m == CB_GETLBTEXT;
}
U NormalizeWinCeSlot0CodeVa(GuestMemory& mem, U va) {
    if (va >= 0x02000000u && va < 0x04000000u && !mem.Query(va & ~1u).committed) {
        U slot0 = va & 0x01FFFFFFu;
        if (mem.Query(slot0 & ~1u).committed)
            return slot0;
    }
    return va;
}

U Invoke(GuestCpu& cpu, U proc, U h, U msg, U w, U l) {
    U result{};
    cpu.CallGuest(NormalizeWinCeSlot0CodeVa(cpu.Memory(), proc), {h, msg, w, l}, &result);
    return result;
}
void SweepDeadWindows(GuiState& g) {
    {
        std::lock_guard lock(g.gui_mutex);
        std::erase_if(g.windows, [](const auto& e) { return !IsWindow(e.first); });
        std::erase_if(g.timers, [](const auto& e) { return !IsWindow(e.first.first); });
    }
    g.ForgetTreeItemsForDeadWindows();
}
bool IsHostTranslatedNotify(UINT code) {
    switch (code) {
    case LVN_ITEMCHANGING:
    case LVN_ITEMCHANGED:
    case LVN_INSERTITEM:
    case LVN_DELETEITEM:
    case LVN_COLUMNCLICK:
    case LVN_BEGINDRAG:
    case LVN_BEGINRDRAG:
    case LVN_ITEMACTIVATE:
    case LVN_GETDISPINFOW:
    case LVN_SETDISPINFOW:
    case LVN_BEGINLABELEDITW:
    case LVN_ENDLABELEDITW:
    case LVN_KEYDOWN:
    case LVN_ODFINDITEMW:
    case TVN_SELCHANGINGW:
    case TVN_SELCHANGEDW:
    case TVN_ITEMEXPANDINGW:
    case TVN_ITEMEXPANDEDW:
    case TVN_DELETEITEMW:
    case TVN_BEGINDRAGW:
    case TVN_BEGINRDRAGW:
    case TVN_GETDISPINFOW:
    case TVN_SETDISPINFOW:
    case TVN_BEGINLABELEDITW:
    case TVN_ENDLABELEDITW:
    case TVN_KEYDOWN:
    case HDN_ITEMCHANGINGW:
    case HDN_ITEMCHANGEDW:
    case HDN_ITEMCLICKW:
    case HDN_ITEMDBLCLICKW:
    case HDN_DIVIDERDBLCLICKW:
    case HDN_BEGINTRACKW:
    case HDN_ENDTRACKW:
    case HDN_TRACKW:
    case HDN_GETDISPINFOW:
    case TTN_GETDISPINFOW:
    case TBN_GETBUTTONINFOW:
    case TBN_QUERYINSERT:
    case TBN_QUERYDELETE:
    case TBN_DROPDOWN:
    case NM_CUSTOMDRAW:
    case NM_CLICK:
    case NM_DBLCLK:
    case NM_RCLICK:
    case NM_RDBLCLK:
    case NM_KEYDOWN:
        return true;
    default:
        return false;
    }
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

    std::vector<U> aux_allocs{};
    U Aux(const void* src, size_t n) {
        if (!src || !n || n > UINT32_MAX)
            return 0;
        U va = ctx.gui.hle.Heap().Alloc(U(n), false);
        if (va) {
            aux_allocs.push_back(va);
            mem.WriteBytes(va, src, n);
        }
        return va;
    }
    U Text(LPCWSTR src, int count) {
        if (!src || src == LPSTR_TEXTCALLBACKW || IS_INTRESOURCE(src))
            return U(UINT_PTR(src));
        if (count <= 0 || U(count) > maxChars)
            return 0;
        std::vector<wchar_t> buf(static_cast<size_t>(count));
        std::copy_n(src, wcsnlen(src, size_t(count) - 1), buf.data());
        return Aux(buf.data(), buf.size() * 2);
    }
    void WriteText(LPWSTR dst, int count, U va) {
        if (!dst || dst == LPSTR_TEXTCALLBACKW || IS_INTRESOURCE(dst) || count <= 0 || U(count) > maxChars ||
            va < 65536 || va == UINT32_MAX)
            return;
        auto s = ReadWide(mem, va);
        auto n = std::min(s.size(), size_t(count) - 1);
        if (!wcsncmp(dst, s.c_str(), n) && !dst[n])
            return;
        std::copy_n(s.data(), n, dst);
        dst[n] = 0;
    }
    template <class T> bool Transfer(T& data, bool toHost) {
        if (toHost)
            return temp && sizeof data <= bytes && mem.ReadBytes(temp, &data, sizeof data);
        Copy(&data, sizeof data, false);
        return false;
    }
    void Notify(bool toHost) {
        auto& hdr = *reinterpret_cast<NMHDR*>(lp);
        CeHdr head{ToGuestHandle(hdr.hwndFrom), U(hdr.idFrom), hdr.code};
        auto code = hdr.code;
        const bool list = IsClass(hdr.hwndFrom, WC_LISTVIEWW);
        if (list && (code == NM_CLICK || code == NM_DBLCLK || code == NM_RCLICK || code == NM_RDBLCLK))
            code = LVN_ITEMACTIVATE;
        switch (code) {
        case LVN_ITEMCHANGING:
        case LVN_ITEMCHANGED:
        case LVN_INSERTITEM:
        case LVN_DELETEITEM:
        case LVN_COLUMNCLICK:
        case LVN_BEGINDRAG:
        case LVN_BEGINRDRAG:
        case LVN_ITEMACTIVATE: {
            if (toHost)
                return;
            auto packItem = [&](const auto& a, U keys) {
                struct {
                    CeHdr hdr;
                    int item, sub;
                    U state, old, changed;
                    POINT pt;
                    U param, keys;
                } data{head,       a.iItem,    a.iSubItem,  a.uNewState, a.uOldState,
                       a.uChanged, a.ptAction, U(a.lParam), keys};
                static_assert(sizeof data == 48);
                Copy(&data, code == LVN_ITEMACTIVATE ? 48 : 44, false);
            };
            if (code == LVN_ITEMACTIVATE) {
                auto& a = *reinterpret_cast<NMITEMACTIVATE*>(lp);
                packItem(a, a.uKeyFlags);
            } else
                packItem(*reinterpret_cast<NMLISTVIEW*>(lp), 0);
            return;
        }
        case LVN_GETDISPINFOW:
        case LVN_SETDISPINFOW:
        case LVN_BEGINLABELEDITW:
        case LVN_ENDLABELEDITW: {
            auto& a = reinterpret_cast<NMLVDISPINFOW*>(lp)->item;
            struct {
                CeHdr hdr;
                CeList item;
            } data{head, Pack(a, toHost || !(a.mask & LVIF_TEXT) ? 0 : Text(a.pszText, a.cchTextMax))};
            static_assert(sizeof data == 52);
            if (Transfer(data, toHost)) {
                if (a.mask & LVIF_TEXT)
                    WriteText(a.pszText, a.cchTextMax, data.item.text);
                a.mask = data.item.mask;
                a.iImage = data.item.image;
                a.state = data.item.state;
                a.lParam = int32_t(data.item.param);
            }
            return;
        }
        case LVN_KEYDOWN: {
            auto& a = *reinterpret_cast<NMLVKEYDOWN*>(lp);
            std::array<BYTE, 18> data{};
            memcpy(data.data(), &head, 12);
            memcpy(data.data() + 12, &a.wVKey, 2);
            memcpy(data.data() + 14, &a.flags, 4);
            if (!toHost)
                Copy(data.data(), 18, false);
            return;
        }
        case TVN_KEYDOWN: {
            auto& a = *reinterpret_cast<NMTVKEYDOWN*>(lp);
            std::array<BYTE, 18> data{};
            memcpy(data.data(), &head, 12);
            memcpy(data.data() + 12, &a.wVKey, 2);
            memcpy(data.data() + 14, &a.flags, 4);
            if (!toHost)
                Copy(data.data(), 18, false);
            return;
        }
        case LVN_ODFINDITEMW: {
            if (toHost)
                return;
            auto& a = *reinterpret_cast<NMLVFINDITEMW*>(lp);
            struct {
                CeHdr hdr;
                int start;
                U flags, text, param;
                POINT pt;
                U direction;
            } data{head, a.iStart, a.lvfi.flags, 0, U(a.lvfi.lParam), a.lvfi.pt, a.lvfi.vkDirection};
            static_assert(sizeof data == 40);
            if (a.lvfi.psz && a.lvfi.psz != LPSTR_TEXTCALLBACKW && !IS_INTRESOURCE(a.lvfi.psz)) {
                size_t n = wcsnlen(a.lvfi.psz, maxChars);
                if (n < maxChars)
                    data.text = Text(a.lvfi.psz, int(n) + 1);
            } else if (a.lvfi.psz)
                data.text = U(UINT_PTR(a.lvfi.psz));
            Copy(&data, sizeof data, false);
            return;
        }
        case TVN_SELCHANGINGW:
        case TVN_SELCHANGEDW:
        case TVN_ITEMEXPANDINGW:
        case TVN_ITEMEXPANDEDW:
        case TVN_DELETEITEMW:
        case TVN_BEGINDRAGW:
        case TVN_BEGINRDRAGW: {
            if (toHost)
                return;
            auto& a = *reinterpret_cast<NMTREEVIEWW*>(lp);
            auto tree = [&](const TVITEMW& t) {
                return Pack(t, (t.mask & TVIF_TEXT) ? Text(t.pszText, t.cchTextMax) : 0, hdr.hwndFrom);
            };
            struct {
                CeHdr hdr;
                U action;
                CeTree oldItem, newItem;
                POINT pt;
            } data{head, a.action, {}, {}, a.ptDrag};
            // Only selection changes supply both items. Other notifications
            // may leave one of the native TVITEM records uninitialized.
            if (code == TVN_DELETEITEMW || code == TVN_SELCHANGINGW || code == TVN_SELCHANGEDW)
                data.oldItem = tree(a.itemOld);
            if (code != TVN_DELETEITEMW)
                data.newItem = tree(a.itemNew);
            static_assert(sizeof data == 104);
            Copy(&data, sizeof data, false);
            return;
        }
        case TVN_GETDISPINFOW:
        case TVN_SETDISPINFOW:
        case TVN_BEGINLABELEDITW:
        case TVN_ENDLABELEDITW: {
            auto& a = reinterpret_cast<NMTVDISPINFOW*>(lp)->item;
            struct {
                CeHdr hdr;
                CeTree item;
            } data{head,
                   Pack(a, toHost || !(a.mask & TVIF_TEXT) ? 0 : Text(a.pszText, a.cchTextMax), hdr.hwndFrom)};
            if (Transfer(data, toHost)) {
                if (a.mask & TVIF_TEXT)
                    WriteText(a.pszText, a.cchTextMax, data.item.text);
                a.mask = data.item.mask;
                a.iImage = data.item.image;
                a.state = data.item.state;
                a.iSelectedImage = data.item.selected;
                a.cChildren = data.item.children;
                a.lParam = int32_t(data.item.param);
            }
            return;
        }
        case HDN_ITEMCHANGINGW:
        case HDN_ITEMCHANGEDW:
        case HDN_ITEMCLICKW:
        case HDN_ITEMDBLCLICKW:
        case HDN_DIVIDERDBLCLICKW:
        case HDN_BEGINTRACKW:
        case HDN_ENDTRACKW:
        case HDN_TRACKW: {
            auto& a = *reinterpret_cast<NMHEADERW*>(lp);
            struct {
                CeHdr hdr;
                int index, button;
                U item;
            } data{head, a.iItem, a.iButton, 0};
            if (auto p = a.pitem) {
                if (!toHost) {
                    auto item = Pack(*p, (p->mask & HDI_TEXT) ? Text(p->pszText, p->cchTextMax) : 0);
                    data.item = Aux(&item, sizeof item);
                } else if (Transfer(data, true) && data.item) {
                    CeHeader item{};
                    if (mem.ReadBytes(data.item, &item, sizeof item)) {
                        if (p->mask & HDI_TEXT)
                            WriteText(p->pszText, p->cchTextMax, item.text);
                        p->mask = item.mask;
                        p->hbm = ToHostHandle<HBITMAP>(item.bitmap);
                        p->cxy = item.width;
                        p->fmt = item.format;
                        p->iImage = item.image;
                        p->iOrder = item.order;
                        p->lParam = int32_t(item.param);
                    }
                }
            }
            if (!toHost)
                Copy(&data, sizeof data, false);
            return;
        }
        case HDN_GETDISPINFOW: {
            auto& a = *reinterpret_cast<NMHDDISPINFOW*>(lp);
            struct {
                CeHdr hdr;
                int item;
                U mask;
                U text;
                int count;
                int image;
                U param;
            } data{head,
                   a.iItem,
                   a.mask,
                   toHost || !(a.mask & HDI_TEXT) ? 0 : Text(a.pszText, a.cchTextMax),
                   a.cchTextMax,
                   a.iImage,
                   U(a.lParam)};
            static_assert(sizeof data == 36);
            if (Transfer(data, toHost)) {
                if (data.mask & HDI_TEXT)
                    WriteText(a.pszText, a.cchTextMax, data.text);
                a.mask = data.mask;
                a.cchTextMax = data.count;
                a.iImage = data.image;
                a.lParam = int32_t(data.param);
            }
            return;
        }
        case TTN_GETDISPINFOW: {
            auto& a = *reinterpret_cast<NMTTDISPINFOW*>(lp);
            struct Tip {
                CeHdr hdr;
                U text;
                wchar_t buf[80];
                U instance, flags, param;
            };
            static_assert(sizeof(Tip) == 188 && offsetof(Tip, instance) == 176);
            Tip data{head, 0, {}, ToGuestHandle(a.hinst), a.uFlags, U(a.lParam)};
            if (!toHost) {
                memcpy(data.buf, a.szText, sizeof data.buf);
                Copy(&data, sizeof data, false);
                if (temp) {
                    data.text = a.lpszText == a.szText ? temp + 16 : Text(a.lpszText, 80);
                    mem.WriteBytes(temp + 12, &data.text, 4);
                }
            } else if (Transfer(data, true)) {
                memcpy(a.szText, data.buf, sizeof data.buf);
                a.szText[79] = 0;
                a.uFlags = data.flags;
                if (data.text && data.text < 65536) {
                    auto s = LoadGuestString(
                        mem, data.instance ? data.instance : ctx.gui.loader.FindModule(L""), data.text);
                    if (s)
                        wcsncpy_s(a.szText, s->c_str(), _TRUNCATE);
                } else if (data.text != temp + 16)
                    WriteText(a.szText, 80, data.text);
                a.lpszText = a.szText;
                a.hinst = nullptr;
            }
            return;
        }
        case TBN_GETBUTTONINFOW:
        case TBN_QUERYINSERT:
        case TBN_QUERYDELETE:
        case TBN_DROPDOWN: {
            auto& a = *reinterpret_cast<NMTOOLBARW*>(lp);
            struct {
                CeHdr hdr;
                int index;
                CeButton button;
                int count;
                U text;
                RECT rect;
            } data{head, a.iItem, Pack(a.tbButton), a.cchText, 0, a.rcButton};
            static_assert(sizeof data == 60);
            if (!toHost && code == TBN_GETBUTTONINFOW)
                data.text = Text(a.pszText, a.cchText);
            if (data.button.text >= 65536 && data.button.text != UINT32_MAX)
                data.button.text = data.text;
            if (Transfer(data, toHost) && code == TBN_GETBUTTONINFOW) {
                a.tbButton = NativeButton(data.button);
                if (data.button.text >= 65536 && data.button.text != UINT32_MAX) {
                    WriteText(a.pszText, a.cchText, data.button.text);
                    a.tbButton.iString = INT_PTR(a.pszText);
                }
                WriteText(a.pszText, a.cchText, data.text);
            }
            return;
        }
        case NM_CUSTOMDRAW: {
            auto& a = *reinterpret_cast<NMCUSTOMDRAW*>(lp);
            struct {
                CeHdr hdr;
                U stage, dc;
                RECT rect;
                U spec, state, param, fore, back;
                int sub;
            } data{head,
                   a.dwDrawStage,
                   ToGuestHandle(a.hdc),
                   a.rc,
                   U(a.dwItemSpec),
                   a.uItemState,
                   U(a.lItemlParam),
                   0,
                   0,
                   0};
            static_assert(sizeof data == 60);
            auto colors = [&](auto& draw, int sub) {
                data.fore = draw.clrText;
                data.back = draw.clrTextBk;
                data.sub = sub;
                if (Transfer(data, toHost)) {
                    draw.clrText = data.fore;
                    draw.clrTextBk = data.back;
                }
            };
            if (list) {
                auto& draw = *reinterpret_cast<NMLVCUSTOMDRAW*>(lp);
                colors(draw, draw.iSubItem);
            } else if (IsClass(hdr.hwndFrom, WC_TREEVIEWW)) {
                auto& draw = *reinterpret_cast<NMTVCUSTOMDRAW*>(lp);
                colors(draw, draw.iLevel);
            } else if (!toHost)
                Copy(&data, 48, false);
            return;
        }
        case NM_CLICK:
        case NM_DBLCLK:
        case NM_RCLICK:
        case NM_RDBLCLK: {
            auto& a = *reinterpret_cast<NMMOUSE*>(lp);
            struct {
                CeHdr hdr;
                U spec, value;
                POINT pt;
                U hit;
            } data{head, U(a.dwItemSpec), U(a.dwItemData), a.pt, U(a.dwHitInfo)};
            static_assert(sizeof data == 32);
            if (!toHost)
                Copy(&data, sizeof data, false);
            return;
        }
        case NM_KEYDOWN: {
            auto& a = *reinterpret_cast<NMKEY*>(lp);
            struct {
                CeHdr hdr;
                U key, flags;
            } data{head, a.nVKey, a.uFlags};
            if (!toHost)
                Copy(&data, sizeof data, false);
            return;
        }
        default:
            if (!toHost)
                Copy(&head, sizeof head, false);
        }
    }
    void Copy(void* ptr, size_t n, bool toHost) {
        if (!temp) {
            if (n > UINT32_MAX) {
                l = 0;
                return;
            }
            temp = ctx.gui.hle.Heap().Alloc(U(n), false);
            l = temp;
            bytes = n;
        }
        if (!temp || (bytes && n > bytes))
            return;
        if (toHost)
            mem.ReadBytes(temp, ptr, n);
        else
            mem.WriteBytes(temp, ptr, n);
    }
    void Convert(bool toHost, CreatingWindowCtx* create = nullptr) {
        if ((msg == EM_GETSEL || msg == SBM_GETRANGE || msg == CB_GETEDITSEL) && (wp || lp)) {
            if (!temp) {
                temp = ctx.gui.hle.Heap().Alloc(8, false);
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
                temp = total <= UINT32_MAX ? ctx.gui.hle.Heap().Alloc(U(total), false) : 0;
                l = temp;
                if (!temp)
                    return;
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
        else if (msg == EM_GETRECT || msg == EM_SETRECT || msg == EM_SETRECTNP ||
                 msg == LB_GETITEMRECT || msg == CB_GETDROPPEDCONTROLRECT)
            Copy(ptr, 16, toHost);
        else if (msg == WM_NOTIFY)
            Notify(toHost);
        else if (msg == WM_DRAWITEM) {
            auto& a = *static_cast<DRAWITEMSTRUCT*>(ptr);
            struct {
                U type, id, item, action, state, window, dc;
                RECT rect;
                U value;
            } data{a.CtlType,
                   a.CtlID,
                   a.itemID,
                   a.itemAction,
                   a.itemState,
                   ToGuestHandle(a.hwndItem),
                   ToGuestHandle(a.hDC),
                   a.rcItem,
                   U(a.itemData)};
            static_assert(sizeof data == 48);
            if (!toHost)
                Copy(&data, sizeof data, false);
        } else if (msg == WM_MEASUREITEM) {
            auto& a = *static_cast<MEASUREITEMSTRUCT*>(ptr);
            U data[]{a.CtlType, a.CtlID, a.itemID, a.itemWidth, a.itemHeight, U(a.itemData)};
            if (Transfer(data, toHost)) {
                a.itemWidth = data[3];
                a.itemHeight = data[4];
            }
        } else if (msg == WM_COMPAREITEM) {
            auto& a = *static_cast<COMPAREITEMSTRUCT*>(ptr);
            U data[]{a.CtlType,      a.CtlID,        ToGuestHandle(a.hwndItem),
                     a.itemID1,      U(a.itemData1), a.itemID2,
                     U(a.itemData2), a.dwLocaleId};
            if (!toHost)
                Copy(&data, sizeof data, false);
        } else if (msg == WM_DELETEITEM) {
            auto& a = *static_cast<DELETEITEMSTRUCT*>(ptr);
            U data[]{a.CtlType, a.CtlID, a.itemID, ToGuestHandle(a.hwndItem), U(a.itemData)};
            if (!toHost)
                Copy(&data, sizeof data, false);
        } else if (msg == WM_COPYDATA) {
            if (!toHost) {
                auto& a = *static_cast<COPYDATASTRUCT*>(ptr);
                CeCopy data{U(a.dwData), a.cbData, Aux(a.lpData, a.cbData)};
                if (!data.data)
                    data.size = 0;
                Copy(&data, sizeof data, false);
            }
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
                    temp = ctx.gui.hle.Heap().Alloc(U(sizeof data), false);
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
            ctx.gui.hle.Heap().Free(temp);
        }
        for (U va : aux_allocs)
            ctx.gui.hle.Heap().Free(va);
    }
};
namespace {

struct CompareScope {
    static inline thread_local CompareScope* current{};
    GuestCpu& cpu;
    U fn;
    CompareScope* previous = current;
    CompareScope(GuestCpu& c, U address) : cpu(c), fn(address) { current = this; }
    ~CompareScope() { current = previous; }
    static int CALLBACK Compare(LPARAM a, LPARAM b, LPARAM param) {
        auto scope = current;
        U result{};
        if (scope)
            scope->cpu.CallGuest(scope->fn, {U(a), U(b), U(param)}, &result);
        return int32_t(result);
    }
};

// A native control may replace its text pointer. Keep the CE address in
// the original record and copy only the returned characters to that address.
struct ControlText {
    GuestMemory& mem;
    U va;
    int capacity;
    std::wstring buf;
    LPWSTR ptr{};
    ControlText(GuestMemory& memory, U address, int count, bool output)
        : mem(memory), va(address), capacity(count) {
        if (!va)
            return;
        if (va == UINT32_MAX && output)
            return;
        if (va == UINT32_MAX) {
            ptr = LPSTR_TEXTCALLBACKW;
            return;
        }
        if (output) {
            if (count <= 0 || U(count) > maxChars)
                return;
            buf.resize(size_t(count));
        } else
            buf = ReadWide(mem, va);
        ptr = buf.data();
    }
    void Store(LPCWSTR src) {
        if (!ptr || ptr == LPSTR_TEXTCALLBACKW || !src || src == LPSTR_TEXTCALLBACKW || capacity <= 0 ||
            U(capacity) > maxChars)
            return;
        auto n = wcsnlen(src, size_t(capacity) - 1);
        std::wstring value(src, n);
        mem.WriteBytes(va, value.c_str(), (n + 1) * 2);
    }
};
void MapDib3DColors(RGBQUAD* colors, size_t count) {
    for (size_t i = 0; i < count; ++i) {
        RGBQUAD& c = colors[i];
        int sys = -1;
        if (c.rgbRed == 128 && c.rgbGreen == 128 && c.rgbBlue == 128) sys = COLOR_3DSHADOW;
        else if (c.rgbRed == 192 && c.rgbGreen == 192 && c.rgbBlue == 192) sys = COLOR_3DFACE;
        else if (c.rgbRed == 223 && c.rgbGreen == 223 && c.rgbBlue == 223) sys = COLOR_3DLIGHT;
        if (sys < 0) continue;
        COLORREF m = GetSysColor(sys);
        c.rgbRed = GetRValue(m);
        c.rgbGreen = GetGValue(m);
        c.rgbBlue = GetBValue(m);
        c.rgbReserved = 0;
    }
}
} // namespace

template <class Name>
HBITMAP LoadGuestDibResource(GuestMemory& mem, U base, Name name, bool map_3d_colors) {
    auto resource = FindGuestResource(mem, base, name, 2 /*RT_BITMAP*/);
    if (!resource || resource->size < sizeof(BITMAPCOREHEADER) || resource->size > 64u * 1024 * 1024)
        return nullptr;
    std::vector<BYTE> src(resource->size);
    if (!mem.ReadBytes(resource->data_va, src.data(), src.size()))
        return nullptr;

    DWORD bi_size{};
    std::memcpy(&bi_size, src.data(), sizeof bi_size);
    if (bi_size < sizeof(BITMAPCOREHEADER) || bi_size > src.size())
        return nullptr;

    BITMAPINFOHEADER bih{};
    const bool core = (bi_size == sizeof(BITMAPCOREHEADER));
    size_t src_hdr = 0, src_color = 0, color_count = 0;
    size_t out_hdr = sizeof(BITMAPINFOHEADER), out_color = 0;
    if (core) {
        BITMAPCOREHEADER bch{};
        std::memcpy(&bch, src.data(), sizeof bch);
        if (!bch.bcWidth || !bch.bcHeight || !bch.bcBitCount) return nullptr;
        bih.biSize = sizeof(BITMAPINFOHEADER);
        bih.biWidth = bch.bcWidth;
        bih.biHeight = bch.bcHeight;
        bih.biPlanes = bch.bcPlanes;
        bih.biBitCount = bch.bcBitCount;
        bih.biCompression = BI_RGB;
        src_hdr = sizeof(BITMAPCOREHEADER);
        if (bch.bcBitCount <= 8) {
            color_count = size_t(1) << bch.bcBitCount;
            bih.biClrUsed = DWORD(color_count);
            src_color = color_count * sizeof(RGBTRIPLE);
            out_color = color_count * sizeof(RGBQUAD);
        }
    } else {
        if (bi_size < sizeof(BITMAPINFOHEADER)) return nullptr;
        std::memcpy(&bih, src.data(), sizeof bih);
        if (bih.biWidth <= 0 || !bih.biHeight || bih.biHeight == LONG_MIN || !bih.biBitCount ||
            bih.biPlanes != 1 || (bih.biCompression != BI_RGB && bih.biCompression != BI_BITFIELDS))
            return nullptr;
        switch (bih.biBitCount) {
        case 1: case 2: case 4: case 8: case 16: case 24: case 32: break;
        default: return nullptr;
        }
        src_hdr = bi_size;
        out_hdr = bi_size;
        if (bih.biCompression == BI_BITFIELDS && bi_size < 52) {
            src_color = 12;
            out_color = 12;
        } else if (bih.biBitCount <= 8) {
            DWORD entries = bih.biClrUsed ? bih.biClrUsed : (1u << bih.biBitCount);
            if (entries > 256) return nullptr;
            color_count = entries;
            src_color = color_count * sizeof(RGBQUAD);
            out_color = src_color;
        } else if (bih.biCompression == BI_RGB && bih.biClrUsed) {
            if (bih.biClrUsed > 256) return nullptr;
            color_count = bih.biClrUsed;
            src_color = color_count * sizeof(RGBQUAD);
            out_color = src_color;
        }
    }
    if (src_hdr > src.size() || src_color > src.size() - src_hdr) return nullptr;
    const size_t bits_off = src_hdr + src_color;
    if (bits_off >= src.size()) return nullptr;
    const uint64_t abs_h = uint64_t(bih.biHeight < 0 ? -int64_t(bih.biHeight) : int64_t(bih.biHeight));
    const uint64_t stride = ((uint64_t(uint32_t(bih.biWidth)) * bih.biBitCount + 31u) / 32u) * 4u;
    if (!stride || abs_h > (src.size() - bits_off) / stride) return nullptr;

    std::vector<BYTE> hdr_buf(out_hdr + out_color);
    if (core) std::memcpy(hdr_buf.data(), &bih, sizeof bih);
    else std::memcpy(hdr_buf.data(), src.data(), out_hdr);
    if (core && color_count) {
        auto* triples = reinterpret_cast<const RGBTRIPLE*>(src.data() + src_hdr);
        auto* quads = reinterpret_cast<RGBQUAD*>(hdr_buf.data() + out_hdr);
        for (size_t i = 0; i < color_count; ++i)
            quads[i] = {triples[i].rgbtBlue, triples[i].rgbtGreen, triples[i].rgbtRed, 0};
    } else if (src_color) {
        std::memcpy(hdr_buf.data() + out_hdr, src.data() + src_hdr, src_color);
    }
    if (map_3d_colors && bih.biBitCount <= 8 && color_count)
        MapDib3DColors(reinterpret_cast<RGBQUAD*>(hdr_buf.data() + out_hdr), color_count);

    // Expand WinCE 2bpp DIBs to 32bpp since desktop CreateDIBitmap rejects biBitCount == 2.
    if (bih.biBitCount == 2 && bih.biCompression == BI_RGB) {
        const int h = WceValidDibHeight(bih);
        if (!h) return nullptr;
        RGBQUAD pal[4]{};
        WceRead2bppPalette(pal, hdr_buf.data() + out_hdr, std::min<size_t>(color_count, 4));
        if (map_3d_colors) MapDib3DColors(pal, 4);
        const int src_stride = WceDibStride(bih.biWidth, 2);
        const int dst_stride = bih.biWidth * 4;
        std::vector<BYTE> bgra(size_t(dst_stride) * h);
        for (int y = 0; y < h; ++y) {
            WceExpandIndexedRow<2>(src.data() + bits_off + size_t(y) * src_stride,
                                   bgra.data() + size_t(y) * dst_stride, bih.biWidth, pal);
        }
        BITMAPINFO info32{};
        info32.bmiHeader = WceHost32bppHeader(bih);
        info32.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        HDC dc = GetDC(nullptr);
        HBITMAP bmp = dc ? CreateDIBitmap(dc, &info32.bmiHeader, CBM_INIT, bgra.data(), &info32,
                                          DIB_RGB_COLORS)
                         : nullptr;
        if (dc) ReleaseDC(nullptr, dc);
        return bmp;
    }

    HDC dc = GetDC(nullptr);
    if (!dc) return nullptr;
    HBITMAP bitmap = CreateDIBitmap(dc, reinterpret_cast<const BITMAPINFOHEADER*>(hdr_buf.data()),
                                    CBM_INIT, src.data() + bits_off,
                                    reinterpret_cast<const BITMAPINFO*>(hdr_buf.data()), DIB_RGB_COLORS);
    ReleaseDC(nullptr, dc);
    return bitmap;
}

HBITMAP LoadGuestDibResource(GuestMemory& mem, U base, U name, bool map_3d_colors) {
    return LoadGuestDibResource<U>(mem, base, name, map_3d_colors);
}

template <class Name>
HICON LoadGuestIconResource(GuestMemory& mem, U base, Name name, bool is_icon, int cx, int cy, UINT flags) {
    auto group = FindGuestResource(mem, base, name, is_icon ? 14 : 12);
    if (!group || group->size < 20 || group->size > 6 + 14 * 65535) return nullptr;
    std::vector<BYTE> dir(group->size);
    if (!mem.ReadBytes(group->data_va, dir.data(), dir.size())) return nullptr;
    U count = dir[4] | (U(dir[5]) << 8);
    if (!count || 6 + count * 14 > dir.size()) return nullptr;
    UINT lookup_flags = flags & (LR_DEFAULTSIZE | LR_MONOCHROME);
    int id = LookupIconIdFromDirectoryEx(dir.data(), is_icon, cx, cy, lookup_flags);
    auto image = FindGuestResource(mem, base, U(id), is_icon ? 3 : 1);
    if (!id || !image || image->size < 4 || image->size > 16 * 1024 * 1024) return nullptr;
    std::vector<BYTE> data(image->size);
    if (!mem.ReadBytes(image->data_va, data.data(), data.size())) return nullptr;
    return CreateIconFromResourceEx(data.data(), image->size, is_icon, 0x30000, cx, cy, lookup_flags);
}

HICON LoadGuestIconResource(GuestMemory& mem, U base, U name, bool is_icon, int cx, int cy, UINT flags) {
    return LoadGuestIconResource<U>(mem, base, name, is_icon, cx, cy, flags);
}

namespace {
enum class ControlKind {
    None,
    ListView,
    TreeView,
    Toolbar,
    StatusBar,
    Tab,
    Header,
    Rebar,
    DateTime,
    MonthCal,
    UpDown,
    Tooltips,
    ComboBoxEx,
    Trackbar,
    Progress,
    PropSheet,
};

ControlKind ControlKindFromName(const wchar_t* cls) {
    if (!cls || !*cls) return ControlKind::None;
    if (!_wcsicmp(cls, WC_LISTVIEWW)) return ControlKind::ListView;
    if (!_wcsicmp(cls, WC_TREEVIEWW)) return ControlKind::TreeView;
    if (!_wcsicmp(cls, TOOLBARCLASSNAMEW) || !_wcsicmp(cls, L"menu_worker") ||
        !_wcsicmp(cls, L"WceCommandBar") || !_wcsicmp(cls, L"ToolBar"))
        return ControlKind::Toolbar;
    if (!_wcsicmp(cls, STATUSCLASSNAMEW)) return ControlKind::StatusBar;
    if (!_wcsicmp(cls, WC_TABCONTROLW)) return ControlKind::Tab;
    if (!_wcsicmp(cls, WC_HEADERW)) return ControlKind::Header;
    if (!_wcsicmp(cls, REBARCLASSNAMEW)) return ControlKind::Rebar;
    if (!_wcsicmp(cls, DATETIMEPICK_CLASSW)) return ControlKind::DateTime;
    if (!_wcsicmp(cls, MONTHCAL_CLASSW)) return ControlKind::MonthCal;
    if (!_wcsicmp(cls, UPDOWN_CLASSW)) return ControlKind::UpDown;
    if (!_wcsicmp(cls, TOOLTIPS_CLASSW)) return ControlKind::Tooltips;
    if (!_wcsicmp(cls, WC_COMBOBOXEXW)) return ControlKind::ComboBoxEx;
    if (!_wcsicmp(cls, TRACKBAR_CLASSW)) return ControlKind::Trackbar;
    if (!_wcsicmp(cls, PROGRESS_CLASSW)) return ControlKind::Progress;
    return ControlKind::None;
}

ControlKind ControlKindFromProc(WNDPROC proc) {
    if (!proc) return ControlKind::None;
    static constexpr struct {
        const wchar_t* cls;
        ControlKind kind;
    } kNativeControls[] = {
        {WC_LISTVIEWW, ControlKind::ListView},
        {WC_TREEVIEWW, ControlKind::TreeView},
        {TOOLBARCLASSNAMEW, ControlKind::Toolbar},
        {STATUSCLASSNAMEW, ControlKind::StatusBar},
        {WC_TABCONTROLW, ControlKind::Tab},
        {WC_HEADERW, ControlKind::Header},
        {REBARCLASSNAMEW, ControlKind::Rebar},
        {DATETIMEPICK_CLASSW, ControlKind::DateTime},
        {MONTHCAL_CLASSW, ControlKind::MonthCal},
        {UPDOWN_CLASSW, ControlKind::UpDown},
        {TOOLTIPS_CLASSW, ControlKind::Tooltips},
        {WC_COMBOBOXEXW, ControlKind::ComboBoxEx},
        {TRACKBAR_CLASSW, ControlKind::Trackbar},
        {PROGRESS_CLASSW, ControlKind::Progress},
    };
    for (const auto& item : kNativeControls) {
        WNDCLASSW wc{};
        if (GetClassInfoW(nullptr, item.cls, &wc) && wc.lpfnWndProc == proc)
            return item.kind;
    }
    return ControlKind::None;
}

bool IsComctl32Proc(WNDPROC proc) {
    if (!proc) return false;
    HMODULE comctl = GetModuleHandleW(L"comctl32.dll");
    if (!comctl) return false;
    HMODULE owner = nullptr;
    return GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                                  GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                              reinterpret_cast<LPCWSTR>(proc), &owner) &&
           owner == comctl;
}

ControlKind ResolveControlKind(HWND hwnd, WNDPROC proc, GuiState* g) {
    wchar_t cls[64]{};
    GetClassNameW(hwnd, cls, 64);
    if (auto k = ControlKindFromName(cls); k != ControlKind::None) return k;
    if (auto k = ControlKindFromProc(proc); k != ControlKind::None) return k;
    if (g) {
        WNDPROC prev = nullptr;
        {
            std::lock_guard lock(g->gui_mutex);
            if (auto it = g->windows.find(hwnd); it != g->windows.end()) prev = it->second.previous;
        }
        if (auto k = ControlKindFromProc(prev); k != ControlKind::None) return k;
    }
    if (!wcscmp(cls, L"#32770")) {
        if (GetDlgItem(hwnd, 0x3020) != nullptr || IsComctl32Proc(proc))
            return ControlKind::PropSheet;
    }
    return ControlKind::None;
}

U Forward(GuestCpu& cpu, WNDPROC proc, U h, U m, U w, U l, bool post = false) {
    auto hwnd = Win(h);
    auto& mem = cpu.Memory();
    auto sendNative = [&](WPARAM a, LPARAM b) -> LRESULT {
        if (post)
            return PostMessageW(hwnd, m, a, b);
        if (proc)
            return CallWindowProcW(proc, hwnd, m, a, b);
        return SendMessageW(hwnd, m, a, b);
    };
    auto send = [&](WPARAM a, LPARAM b) { return U(sendNative(a, b)); };
    auto ctx = ThreadGuiContext::current;
    if (proc == DefWindowProcW && m == WM_NCCREATE && !IsWindow(hwnd) && ctx && ctx->frame &&
        ctx->frame->msg == WM_NCCREATE && IsWindow(ctx->frame->hwnd)) {
        // Some WinCE C++ apps (e.g. Nitrogen) store m_hWnd in WM_CREATE and
        // pass their uninitialized member to DefWindowProcW during WM_NCCREATE.
        hwnd = ctx->frame->hwnd;
    }
    if (proc && ctx)
        for (auto f = ctx->frame; f; f = f->previous) {
            if (f->hwnd == hwnd && f->msg == m && f->w == w && f->l == l) {
                const bool from_host = f->temp != 0 || !f->aux_allocs.empty() ||
                                       static_cast<uintptr_t>(f->lp) > UINT32_MAX ||
                                       static_cast<uintptr_t>(f->wp) > UINT32_MAX;
                if (from_host || m < WM_USER) {
                    f->Convert(true);
                    auto result = send(f->wp, f->lp);
                    f->Convert(false);
                    return result;
                }
                break;
            }
        }

    auto reject = [&]() -> U {
        cpu.SetLastError(ERROR_MESSAGE_SYNC_ONLY);
        return 0;
    };
    auto fixed = [&]<class T>(T value, size_t n = sizeof(T)) -> U {
        if (post)
            return reject();
        if (!l)
            return send(w, 0);
        if (n > sizeof value || !mem.ReadBytes(l, &value, n))
            return 0;
        auto result = send(w, LPARAM(&value));
        mem.WriteBytes(l, &value, n);
        return result;
    };
    auto ints = [&](U count) -> U {
        if (post)
            return reject();
        if (!l || !count)
            return send(w, 0);
        if (count > maxChars)
            return 0;
        std::vector<int> values(count);
        if (!mem.ReadBytes(l, values.data(), count * 4))
            return 0;
        auto result = send(w, LPARAM(values.data()));
        mem.WriteBytes(l, values.data(), count * 4);
        return result;
    };
    auto saveImg = [ctx](HIMAGELIST h) -> U {
        return ctx ? ctx->gui.SaveImageList(h) : ToGuestHandle(h);
    };
    auto getImg = [ctx](U id) -> HIMAGELIST {
        return ctx ? static_cast<HIMAGELIST>(ctx->gui.GetImageList(id)) : ToHostHandle<HIMAGELIST>(id);
    };
    auto imageList = [&](bool set) -> U {
        return saveImg(
            reinterpret_cast<HIMAGELIST>(LRESULT(sendNative(w, set ? LPARAM(getImg(l)) : 0))));
    };
    auto input = [&]() -> U {
        if (post)
            return reject();
        auto text = ReadWide(mem, l);
        return send(w, l ? LPARAM(text.c_str()) : 0);
    };
    auto unsupported = [&]() -> U { return post ? reject() : 0; };
    if (m == WM_SETFONT)
        return send(WPARAM(ToHostHandle<HFONT>(w)), l);
    if (m == WM_SETICON)
        return send(w, LPARAM(ToHostHandle<HICON>(l)));
    if (m == STM_SETICON || m == STM_GETICON || m == STM_SETIMAGE || m == STM_GETIMAGE) {
        WPARAM wp = m == STM_SETICON ? WPARAM(ToHostHandle<HICON>(w)) : WPARAM(w);
        LPARAM lp = m == STM_SETIMAGE ? LPARAM(ToHostHandle<HANDLE>(l)) : LPARAM(l);
        return ToGuestHandle(reinterpret_cast<HANDLE>(sendNative(wp, lp)));
    }
    if (m == WM_COPYDATA) {
        if (post)
            return reject();
        CeCopy data{};
        if (!mem.ReadBytes(l, &data, sizeof data) || data.size > 64u * 1024 * 1024)
            return 0;
        std::vector<BYTE> payload(data.size);
        if (data.size && !mem.ReadBytes(data.data, payload.data(), data.size))
            return 0;
        COPYDATASTRUCT native{data.tag, data.size, data.size ? payload.data() : nullptr};
        return send(WPARAM(Win(w)), LPARAM(&native));
    }
    if (m == WM_DRAWITEM || m == WM_MEASUREITEM || m == WM_DELETEITEM || m == WM_COMPAREITEM)
        return unsupported();
    if (m == EM_GETRECT || m == EM_SETRECT || m == EM_SETRECTNP || m == LB_GETITEMRECT ||
        m == CB_GETDROPPEDCONTROLRECT)
        return fixed(RECT{});
    if (m == EM_REPLACESEL)
        return input();
    if (m == EM_SETTABSTOPS || m == LB_SETTABSTOPS)
        return ints(w);
    if (m == EM_GETLINE) {
        if (post)
            return reject();
        WORD count = ReadGui<WORD>(mem, l);
        if (!count)
            return 0;
        std::vector<wchar_t> line(count);
        line[0] = count;
        U n = send(w, LPARAM(line.data()));
        if (n <= count)
            mem.WriteBytes(l, line.data(), n * 2);
        return n;
    }
    if (m == SBM_GETSCROLLINFO || m == SBM_SETSCROLLINFO)
        return fixed(SCROLLINFO{});
    if (m == LB_FINDSTRING || m == LB_FINDSTRINGEXACT || m == LB_SELECTSTRING || m == CB_FINDSTRING ||
        m == CB_FINDSTRINGEXACT || m == CB_SELECTSTRING || m == LB_DIR || m == CB_DIR || m == LB_ADDFILE)
        return input();
    if (m == LB_GETSELITEMS)
        return ints(w);
    // Unsupported messages with pointer or callback arguments must never reach
    // a native window procedure with the original CE addresses.
    switch (m) {
    case WM_GETDLGCODE:
        if (l)
            return unsupported();
        break;
    case WM_GETDPISCALEDSIZE:
    case WM_DPICHANGED:
    case WM_HELP:
    case WM_STYLECHANGING:
    case WM_STYLECHANGED:
    case WM_SIZING:
    case WM_MOVING:
    case WM_GETTITLEBARINFOEX:
    case WM_DEVICECHANGE:
    case WM_POWERBROADCAST:
    case WM_MDICREATE:
    case WM_MDIGETACTIVE:
    case WM_NEXTMENU:
    case WM_ASKCBFORMATNAME:
    case WM_PAINTCLIPBOARD:
    case WM_SIZECLIPBOARD:
    case EM_SETWORDBREAKPROC:
    case EM_SETHANDLE:
    case SBM_GETSCROLLBARINFO:
    case CB_GETCOMBOBOXINFO:
    case BCM_GETIDEALSIZE:
    case BCM_SETIMAGELIST:
    case BCM_GETIMAGELIST:
    case BCM_SETTEXTMARGIN:
    case BCM_GETTEXTMARGIN:
    case BCM_SETNOTE:
    case BCM_GETNOTE:
    case BCM_SETSPLITINFO:
    case BCM_GETSPLITINFO:
    case EM_SETCUEBANNER:
    case EM_GETCUEBANNER:
    case EM_SHOWBALLOONTIP:
    case CB_SETCUEBANNER:
    case CB_GETCUEBANNER:
    case CCM_SETCOLORSCHEME:
    case CCM_GETCOLORSCHEME:
    case CCM_SETWINDOWTHEME:
        return unsupported();
    }
    if (m >= WM_USER) {
        const auto kind = ResolveControlKind(hwnd, proc, ctx ? &ctx->gui : nullptr);
        if (kind == ControlKind::ListView) {
            switch (m) {
            case LVM_SETIMAGELIST:
            case LVM_GETIMAGELIST:
                return imageList(m == LVM_SETIMAGELIST);
            case LVM_GETHEADER:
                return ToGuestHandle(reinterpret_cast<HWND>(sendNative(w, 0)));
            case LVM_GETITEMRECT:
            case LVM_GETSUBITEMRECT:
            case LVM_GETVIEWRECT:
                return fixed(RECT{});
            case LVM_HITTEST:
            case LVM_SUBITEMHITTEST:
                return fixed(LVHITTESTINFO{}, 20);
            case LVM_GETORIGIN:
            case LVM_GETITEMPOSITION:
            case LVM_SETITEMPOSITION32:
                return fixed(POINT{});
            case LVM_SETCOLUMNORDERARRAY:
            case LVM_GETCOLUMNORDERARRAY:
                return ints(w);
            case LVM_GETSTRINGWIDTHW:
                return input();
            case LVM_SORTITEMS:
            case LVM_SORTITEMSEX: {
                if (post)
                    return reject();
                if (!l)
                    return 0;
                CompareScope scope(cpu, l);
                return send(w, LPARAM(&CompareScope::Compare));
            }
            case LVM_INSERTCOLUMNW:
            case LVM_SETCOLUMNW:
            case LVM_GETCOLUMNW: {
                if (post)
                    return reject();
                struct Column {
                    U mask;
                    int format, width;
                    U text;
                    int count, sub, image, order;
                } a{};
                static_assert(sizeof a == 32);
                if (!mem.ReadBytes(l, &a, 24))
                    return 0;
                size_t n = (a.mask & (LVCF_IMAGE | LVCF_ORDER)) ? 32 : 24;
                if (n > 24 && !mem.ReadBytes(l, &a, n))
                    return 0;
                bool get = m == LVM_GETCOLUMNW;
                ControlText text(mem, (a.mask & LVCF_TEXT) ? a.text : 0, a.count, get);
                LVCOLUMNW col{a.mask, a.format, a.width, text.ptr, a.count, a.sub, a.image, a.order};
                U result = send(w, LPARAM(&col));
                if (get && result) {
                    text.Store(col.pszText);
                    a = {col.mask,       col.fmt,      col.cx,     a.text,
                         col.cchTextMax, col.iSubItem, col.iImage, col.iOrder};
                    mem.WriteBytes(l, &a, n);
                }
                return result;
            }
            case LVM_INSERTITEMW:
            case LVM_SETITEMW:
            case LVM_GETITEMW:
            case LVM_GETITEMTEXTW:
            case LVM_SETITEMTEXTW:
            case LVM_SETITEMSTATE: {
                if (post)
                    return reject();
                CeList a{};
                if (!mem.ReadBytes(l, &a, sizeof a))
                    return 0;
                bool get = m == LVM_GETITEMW || m == LVM_GETITEMTEXTW;
                bool useText = m == LVM_GETITEMTEXTW || m == LVM_SETITEMTEXTW ||
                               (m != LVM_SETITEMSTATE && (a.mask & LVIF_TEXT));
                ControlText text(mem, useText ? a.text : 0, a.count, get);
                LVITEMW item{a.mask,   a.item,  a.sub,   a.state,          a.stateMask,
                             text.ptr, a.count, a.image, int32_t(a.param), a.indent};
                U result = send(w, LPARAM(&item));
                if (get && (result || m == LVM_GETITEMTEXTW)) {
                    text.Store(item.pszText);
                    a = Pack(item, item.pszText == LPSTR_TEXTCALLBACKW ? UINT32_MAX : a.text);
                    mem.WriteBytes(l, &a, sizeof a);
                }
                return result;
            }
            case LVM_FINDITEMW: {
                if (post)
                    return reject();
                struct {
                    U flags, text, param;
                    POINT pt;
                    U direction;
                } a{};
                static_assert(sizeof a == 24);
                if (!mem.ReadBytes(l, &a, sizeof a))
                    return 0;
                auto text = ReadWide(mem, a.text);
                LVFINDINFOW info{a.flags, a.text ? text.c_str() : nullptr, int32_t(a.param), a.pt,
                                 a.direction};
                return send(w, LPARAM(&info));
            }
            case LVM_GETITEMCOUNT:
            case LVM_DELETEITEM:
            case LVM_DELETEALLITEMS:
            case LVM_GETNEXTITEM:
            case LVM_GETITEMSTATE:
            case LVM_SETITEMCOUNT:
            case LVM_ENSUREVISIBLE:
            case LVM_SCROLL:
            case LVM_REDRAWITEMS:
            case LVM_GETCOLUMNWIDTH:
            case LVM_SETCOLUMNWIDTH:
            case LVM_DELETECOLUMN:
            case LVM_GETSELECTEDCOUNT:
            case LVM_SETEXTENDEDLISTVIEWSTYLE:
            case LVM_GETEXTENDEDLISTVIEWSTYLE:
            case LVM_GETTOPINDEX:
            case LVM_GETCOUNTPERPAGE:
            case LVM_SETBKCOLOR:
            case LVM_SETTEXTCOLOR:
            case LVM_SETTEXTBKCOLOR:
            case LVM_GETBKCOLOR:
            case LVM_GETTEXTCOLOR:
            case LVM_GETTEXTBKCOLOR:
            case LVM_SETSELECTIONMARK:
            case LVM_GETSELECTIONMARK:
            case LVM_SETITEMPOSITION:
            case LVM_EDITLABELW:
            case LVM_GETEDITCONTROL:
            case LVM_UPDATE:
            case LVM_ARRANGE:
            case LVM_GETITEMSPACING:
                return send(w, int32_t(l));
            default:
                if (m >= LVM_FIRST && m < LVM_FIRST + 0x200)
                    return unsupported();
            }
        } else if (kind == ControlKind::TreeView) {
            switch (m) {
            case TVM_SETIMAGELIST:
            case TVM_GETIMAGELIST:
                return imageList(m == TVM_SETIMAGELIST);
            case TVM_GETNEXTITEM:
                return SaveTree(reinterpret_cast<HTREEITEM>(sendNative(w, LPARAM(TreeHandle(l)))), hwnd);
            case TVM_DELETEITEM: {
                auto item = TreeHandle(l);
                std::vector<HTREEITEM> removed;
                if (ctx && item && l < 0xffff0000u) {
                    std::vector<HTREEITEM> pending{item};
                    while (!pending.empty() && removed.size() < size_t(65536)) {
                        auto node = pending.back();
                        pending.pop_back();
                        removed.push_back(node);
                        for (auto child = reinterpret_cast<HTREEITEM>(SendMessageW(
                                 hwnd, TVM_GETNEXTITEM, WPARAM(TVGN_CHILD), LPARAM(node)));
                             child; child = reinterpret_cast<HTREEITEM>(SendMessageW(
                                         hwnd, TVM_GETNEXTITEM, WPARAM(TVGN_NEXT), LPARAM(child))))
                            pending.push_back(child);
                    }
                }
                auto res = send(w, LPARAM(item));
                if (res && ctx) {
                    if (!l || l == 0xffff0000u)
                        ctx->gui.ForgetTreeItems(hwnd);
                    else
                        for (auto node : removed)
                            ctx->gui.ForgetTreeItem(node);
                }
                return res;
            }
            case TVM_SELECTITEM:
            case TVM_EXPAND:
            case TVM_ENSUREVISIBLE:
            case TVM_SORTCHILDREN:
            case TVM_EDITLABELW:
            case TVM_CREATEDRAGIMAGE:
                return send(w, LPARAM(TreeHandle(l)));
            case TVM_INSERTITEMW:
            case TVM_SETITEMW:
            case TVM_GETITEMW: {
                if (post)
                    return reject();
                struct Insert {
                    U parent, after;
                    CeTree item;
                } data{};
                static_assert(sizeof data == 48);
                bool insert = m == TVM_INSERTITEMW, get = m == TVM_GETITEMW;
                auto& a = data.item;
                if (insert ? !mem.ReadBytes(l, &data, sizeof data) : !mem.ReadBytes(l, &a, sizeof a))
                    return 0;
                ControlText text(mem, (a.mask & TVIF_TEXT) ? a.text : 0, a.count, get);
                auto item = NativeTree(a, text.ptr);
                if (insert) {
                    TVINSERTSTRUCTW native{};
                    native.hParent = TreeHandle(data.parent);
                    native.hInsertAfter = TreeHandle(data.after);
                    native.item = item;
                    return SaveTree(reinterpret_cast<HTREEITEM>(sendNative(w, LPARAM(&native))), hwnd);
                }
                U result = send(w, LPARAM(&item));
                if (get && result) {
                    text.Store(item.pszText);
                    a = Pack(item, item.pszText == LPSTR_TEXTCALLBACKW ? UINT32_MAX : a.text, hwnd);
                    mem.WriteBytes(l, &a, sizeof a);
                }
                return result;
            }
            case TVM_GETITEMRECT: {
                if (post)
                    return reject();
                RECT r{};
                auto item = TreeHandle(ReadGui<U>(mem, l));
                memcpy(&r, &item, sizeof item);
                auto result = send(w, LPARAM(&r));
                if (result)
                    mem.WriteBytes(l, &r, sizeof r);
                return result;
            }
            case TVM_HITTEST: {
                if (post)
                    return reject();
                struct {
                    POINT pt;
                    U flags, item;
                } a{};
                if (!mem.ReadBytes(l, &a, sizeof a))
                    return 0;
                TVHITTESTINFO hit{a.pt, a.flags, TreeHandle(a.item)};
                U result = SaveTree(reinterpret_cast<HTREEITEM>(sendNative(w, LPARAM(&hit))), hwnd);
                a.flags = hit.flags;
                a.item = SaveTree(hit.hItem, hwnd);
                mem.WriteBytes(l, &a, sizeof a);
                return result;
            }
            case TVM_SORTCHILDRENCB: {
                if (post)
                    return reject();
                auto a = ReadGui<std::array<U, 3>>(mem, l);
                if (!a[1])
                    return 0;
                CompareScope scope(cpu, a[1]);
                TVSORTCB cb{TreeHandle(a[0]), &CompareScope::Compare, int32_t(a[2])};
                return send(w, LPARAM(&cb));
            }
            case TVM_GETITEMSTATE:
                return send(WPARAM(TreeHandle(w)), l);
            case TVM_GETCOUNT:
            case TVM_GETINDENT:
            case TVM_SETINDENT:
            case TVM_GETVISIBLECOUNT:
            case TVM_ENDEDITLABELNOW:
            case TVM_SETBKCOLOR:
            case TVM_SETTEXTCOLOR:
            case TVM_GETBKCOLOR:
            case TVM_GETTEXTCOLOR:
            case TVM_GETEDITCONTROL:
            case TVM_SETITEMHEIGHT:
            case TVM_GETITEMHEIGHT:
            case TVM_SETSCROLLTIME:
            case TVM_GETSCROLLTIME:
                return send(w, int32_t(l));
            default:
                if (m >= TV_FIRST && m < TV_FIRST + 256)
                    return unsupported();
            }
        } else if (kind == ControlKind::Toolbar) {
            switch (m) {
            // CE TB_ADDTOOLTIPS shares this number with a desktop pointer message.
            case TB_INSERTMARKHITTEST:
                return TRUE;
            case TB_BUTTONSTRUCTSIZE:
                return send(sizeof(TBBUTTON), 0);
            case TB_SETIMAGELIST:
            case TB_GETIMAGELIST:
                return imageList(m == TB_SETIMAGELIST);
            case TB_GETRECT:
            case TB_GETITEMRECT:
                return fixed(RECT{});
            case TB_ADDBUTTONSW:
            case TB_ADDBUTTONSA:
            case TB_INSERTBUTTONW:
            case TB_INSERTBUTTONA: {
                if (post)
                    return reject();
                U count = (m == TB_INSERTBUTTONW || m == TB_INSERTBUTTONA) ? 1 : w;
                if (!count || count > 65535)
                    return 0;
                std::vector<CeButton> src(count);
                if (!mem.ReadBytes(l, src.data(), count * sizeof(CeButton)))
                    return 0;
                std::vector<TBBUTTON> buttons(count);
                std::vector<std::wstring> strings(count);
                // WinCE is Unicode-only and defines TB_ADDBUTTONS as WM_USER+20 (desktop
                // TB_ADDBUTTONSA) and TB_INSERTBUTTON as WM_USER+21 (desktop TB_INSERTBUTTONA),
                // both carrying UTF-16 iString pointers.
                for (U i = 0; i < count; ++i) {
                    buttons[i] = NativeButton(src[i]);
                    U va = src[i].text;
                    if (va < 65536 || va == UINT32_MAX)
                        continue;
                    strings[i] = ReadWide(mem, va);
                    buttons[i].iString = INT_PTR(strings[i].c_str());
                }
                const U native_m = (m == TB_ADDBUTTONSA) ? TB_ADDBUTTONSW
                                 : (m == TB_INSERTBUTTONA) ? TB_INSERTBUTTONW
                                 : m;
                auto res = U(proc ? CallWindowProcW(proc, hwnd, native_m, w, LPARAM(buttons.data()))
                                  : SendMessageW(hwnd, native_m, w, LPARAM(buttons.data())));
                if (res && ctx) {
                    bool re_show = false;
                    {
                        std::lock_guard lock(ctx->gui.cmdbar_mutex);
                        auto it = ctx->gui.cmdbars.find(hwnd);
                        if (it != ctx->gui.cmdbars.end()) {
                            re_show = !it->second.in_rebar && !it->second.has_buttons;
                            it->second.has_buttons = true;
                        }
                    }
                    if (re_show && !(GetWindowLongW(hwnd, GWL_STYLE) & WS_VISIBLE)) {
                        ShowWindow(hwnd, SW_SHOW);
                        SendMessageW(hwnd, TB_AUTOSIZE, 0, 0);
                    }
                }
                return res;
            }
            case TB_GETBUTTON: {
                if (post)
                    return reject();
                TBBUTTON button{};
                auto result = send(w, LPARAM(&button));
                auto data = Pack(button);
                if (result)
                    mem.WriteBytes(l, &data, sizeof data);
                return result;
            }
            case TB_GETBUTTONINFOW:
            case TB_SETBUTTONINFOW: {
                if (post)
                    return reject();
                struct {
                    U size, mask;
                    int command, image;
                    BYTE state, style;
                    WORD width;
                    U param, text;
                    int count;
                } a{};
                static_assert(sizeof a == 32);
                if (!mem.ReadBytes(l, &a, sizeof a) || a.size != sizeof a)
                    return UINT32_MAX;
                bool get = m == TB_GETBUTTONINFOW;
                ControlText text(mem, (a.mask & TBIF_TEXT) ? a.text : 0, a.count, get);
                TBBUTTONINFOW info{sizeof info, a.mask,  a.command, a.image,  a.state,
                                   a.style,     a.width, a.param,   text.ptr, a.count};
                auto result = send(w, LPARAM(&info));
                if (get && result != UINT32_MAX) {
                    text.Store(info.pszText);
                    a = {32,           info.dwMask, info.idCommand, info.iImage, info.fsState,
                         info.fsStyle, info.cx,     U(info.lParam), a.text,      info.cchText};
                    mem.WriteBytes(l, &a, sizeof a);
                }
                return result;
            }
            case TB_ADDBITMAP: {
                if (post)
                    return reject();
                auto a = ReadGui<std::array<U, 2>>(mem, l);
                TBADDBITMAP add{nullptr, a[1]};
                HBITMAP owned{};
                if (a[0] == UINT32_MAX)
                    add.hInst = HINST_COMMCTRL;
                else if (a[0]) {
                    owned = LoadGuestDibResource(mem, a[0], a[1], true);
                    if (!owned)
                        return UINT32_MAX;
                    add.nID = UINT_PTR(owned);
                } else
                    add.nID = UINT_PTR(ToHostHandle<HBITMAP>(a[1]));
                auto result = send(w, LPARAM(&add));
                if (result == UINT32_MAX) {
                    if (owned) DeleteObject(owned);
                    return result;
                }
                if (ctx) {
                    if (owned) ctx->gui.RetainToolbarBitmap(hwnd, owned);
                    bool re_show = false;
                    {
                        std::lock_guard lock(ctx->gui.cmdbar_mutex);
                        auto it = ctx->gui.cmdbars.find(hwnd);
                        if (it != ctx->gui.cmdbars.end()) {
                            re_show = !it->second.in_rebar && !it->second.has_buttons;
                            it->second.has_buttons = true;
                        }
                    }
                    if (re_show && !(GetWindowLongW(hwnd, GWL_STYLE) & WS_VISIBLE)) {
                        ShowWindow(hwnd, SW_SHOW);
                        SendMessageW(hwnd, TB_AUTOSIZE, 0, 0);
                    }
                }
                return result;
            }
            case TB_ADDSTRINGW: {
                if (post)
                    return reject();
                if (w) {
                    auto value = LoadGuestString(mem, w, l);
                    if (!value)
                        return UINT32_MAX;
                    value->push_back(0);
                    return send(0, LPARAM(value->c_str()));
                }
                if (l < 65536)
                    return UINT32_MAX;
                std::wstring strings;
                for (U i = 0; i < maxChars && i <= (UINT32_MAX - l) / 2; ++i) {
                    wchar_t ch{};
                    if (!mem.ReadBytes(l + 2 * i, &ch, 2))
                        break;
                    if (!ch && i && !strings.back())
                        return send(0, LPARAM(strings.c_str()));
                    strings += ch;
                }
                return UINT32_MAX;
            }
            case TB_GETBUTTONTEXTW: {
                if (post)
                    return reject();
                auto len = send(w, 0);
                if (!l || len > maxChars)
                    return len;
                std::vector<wchar_t> buf(size_t(len) + 1);
                auto result = send(w, LPARAM(buf.data()));
                if (result <= len)
                    mem.WriteBytes(l, buf.data(), (result + 1) * 2);
                return result;
            }
            case TB_BUTTONCOUNT:
            case TB_ENABLEBUTTON:
            case TB_CHECKBUTTON:
            case TB_PRESSBUTTON:
            case TB_HIDEBUTTON:
            case TB_INDETERMINATE:
            case TB_MARKBUTTON:
            case TB_ISBUTTONENABLED:
            case TB_ISBUTTONCHECKED:
            case TB_ISBUTTONPRESSED:
            case TB_ISBUTTONHIDDEN:
            case TB_ISBUTTONINDETERMINATE:
            case TB_SETSTATE:
            case TB_GETSTATE:
            case TB_DELETEBUTTON:
            case TB_COMMANDTOINDEX:
            case TB_AUTOSIZE:
            case TB_SETBUTTONSIZE:
            case TB_SETBITMAPSIZE:
            case TB_GETBUTTONSIZE:
            case TB_SETBUTTONWIDTH:
            case TB_SETSTYLE:
            case TB_GETSTYLE:
            case TB_SETEXTENDEDSTYLE:
            case TB_GETEXTENDEDSTYLE:
            case TB_SETMAXTEXTROWS:
            case TB_GETTEXTROWS:
            case TB_GETROWS:
            case TB_GETTOOLTIPS:
            case TB_SETTOOLTIPS:
            case TB_SETPARENT:
            case TB_CHANGEBITMAP:
            case TB_GETBITMAP:
            case TB_SETINDENT:
                return send(w, int32_t(l));
            default:
                if (m < WM_USER + 256)
                    return unsupported();
            }
        } else if (kind == ControlKind::StatusBar) {
            switch (m) {
            case SB_SETPARTS:
            case SB_GETPARTS:
                return ints(w);
            case SB_GETBORDERS:
                return ints(3);
            case SB_GETRECT:
                return fixed(RECT{});
            case SB_SETICON:
                return send(w, LPARAM(ToHostHandle<HICON>(l)));
            case SB_SETTEXTW:
                return (w & SBT_OWNERDRAW) ? send(w, l) : input();
            case SB_GETTEXTW: {
                if (post)
                    return reject();
                auto length = SendMessageW(hwnd, SB_GETTEXTLENGTHW, w, 0);
                if (HIWORD(length) & SBT_OWNERDRAW)
                    return send(w, 0);
                std::vector<wchar_t> text(65536);
                auto result = send(w, LPARAM(text.data()));
                if (l)
                    mem.WriteBytes(l, text.data(), (U(LOWORD(result)) + 1) * 2);
                return result;
            }
            case SB_SIMPLE:
            case SB_ISSIMPLE:
            case SB_GETTEXTLENGTHW:
            case SB_SETMINHEIGHT:
            case SB_GETICON:
                return send(w, int32_t(l));
            default:
                if (m < WM_USER + 256)
                    return unsupported();
            }
        } else if (kind == ControlKind::Tab) {
            switch (m) {
            case TCM_SETIMAGELIST:
            case TCM_GETIMAGELIST:
                return imageList(m == TCM_SETIMAGELIST);
            case TCM_GETITEMRECT:
            case TCM_ADJUSTRECT:
                return fixed(RECT{});
            case TCM_HITTEST:
                return fixed(TCHITTESTINFO{});
            case TCM_INSERTITEMW:
            case TCM_GETITEMW:
            case TCM_SETITEMW: {
                if (post)
                    return reject();
                struct {
                    U mask, state, stateMask, text;
                    int count, image;
                    U param;
                } a{};
                static_assert(sizeof a == 28);
                if (!mem.ReadBytes(l, &a, sizeof a))
                    return 0;
                bool get = m == TCM_GETITEMW;
                ControlText text(mem, (a.mask & TCIF_TEXT) ? a.text : 0, a.count, get);
                TCITEMW item{a.mask, a.state, a.stateMask, text.ptr, a.count, a.image, int32_t(a.param)};
                auto result = send(w, LPARAM(&item));
                if (get && result) {
                    text.Store(item.pszText);
                    a = {item.mask,       item.dwState, item.dwStateMask, a.text,
                         item.cchTextMax, item.iImage,  U(item.lParam)};
                    mem.WriteBytes(l, &a, sizeof a);
                }
                return result;
            }
            case TCM_GETITEMCOUNT:
            case TCM_DELETEITEM:
            case TCM_DELETEALLITEMS:
            case TCM_GETCURSEL:
            case TCM_SETCURSEL:
            case TCM_SETITEMSIZE:
            case TCM_SETPADDING:
            case TCM_GETROWCOUNT:
            case TCM_GETCURFOCUS:
            case TCM_SETCURFOCUS:
            case TCM_GETTOOLTIPS:
            case TCM_SETTOOLTIPS:
            case TCM_REMOVEIMAGE:
            case TCM_SETMINTABWIDTH:
            case TCM_HIGHLIGHTITEM:
            case TCM_SETEXTENDEDSTYLE:
            case TCM_GETEXTENDEDSTYLE:
                return send(w, int32_t(l));
            default:
                if (m >= TCM_FIRST && m < TCM_FIRST + 256)
                    return unsupported();
            }
        } else if (kind == ControlKind::Header) {
            switch (m) {
            case HDM_GETITEMRECT:
                return fixed(RECT{});
            case HDM_HITTEST:
                return fixed(HDHITTESTINFO{});
            case HDM_LAYOUT: {
                if (post)
                    return reject();
                auto a = ReadGui<std::array<U, 2>>(mem, l);
                RECT rect{};
                if (!mem.ReadBytes(a[0], &rect, sizeof rect) || !a[1])
                    return 0;
                WINDOWPOS pos{};
                HDLAYOUT layout{&rect, &pos};
                auto result = send(w, LPARAM(&layout));
                auto out = Pack(pos);
                mem.WriteBytes(a[0], &rect, sizeof rect);
                mem.WriteBytes(a[1], &out, sizeof out);
                return result;
            }
            case HDM_INSERTITEMW:
            case HDM_GETITEMW:
            case HDM_SETITEMW: {
                if (post)
                    return reject();
                CeHeader a{};
                if (!mem.ReadBytes(l, &a, sizeof a))
                    return 0;
                bool get = m == HDM_GETITEMW;
                ControlText text(mem, (a.mask & HDI_TEXT) ? a.text : 0, a.count, get);
                HDITEMW item{a.mask,  a.width,  text.ptr,         ToHostHandle<HBITMAP>(a.bitmap),
                             a.count, a.format, int32_t(a.param), a.image,
                             a.order};
                auto result = send(w, LPARAM(&item));
                if (get && result) {
                    text.Store(item.pszText);
                    a = Pack(item, a.text);
                    mem.WriteBytes(l, &a, sizeof a);
                }
                return result;
            }
            case HDM_GETORDERARRAY:
            case HDM_SETORDERARRAY:
                return ints(w);
            case HDM_SETIMAGELIST:
            case HDM_GETIMAGELIST:
                return imageList(m == HDM_SETIMAGELIST);
            case HDM_GETITEMCOUNT:
            case HDM_DELETEITEM:
            case HDM_ORDERTOINDEX:
            case HDM_SETHOTDIVIDER:
                return send(w, int32_t(l));
            default:
                if (m >= HDM_FIRST && m < HDM_FIRST + 256)
                    return unsupported();
            }
        } else if (kind == ControlKind::Rebar) {
            switch (m) {
            case RB_GETRECT:
                return fixed(RECT{});
            case RB_GETBARINFO:
            case RB_SETBARINFO: {
                if (post)
                    return reject();
                auto a = ReadGui<std::array<U, 3>>(mem, l);
                if (a[0] != 12)
                    return 0;
                REBARINFO info{sizeof info, a[1], getImg(a[2])};
                auto result = send(w, LPARAM(&info));
                if (result && m == RB_GETBARINFO) {
                    a[1] = info.fMask;
                    a[2] = saveImg(info.himl);
                    mem.WriteBytes(l, a.data(), 12);
                }
                return result;
            }
            case RB_INSERTBANDW:
            case RB_SETBANDINFOW:
            case RB_GETBANDINFOW: {
                if (post)
                    return reject();
                CeBand a{};
                auto size = ReadGui<U>(mem, l);
                size_t n = std::min<size_t>(size, sizeof a);
                if (n < 56 || n % 4 || !mem.ReadBytes(l, &a, n))
                    return 0;
                bool get = m == RB_GETBANDINFOW;
                ControlText text(mem, (a.mask & RBBIM_TEXT) ? a.text : 0, int(a.count), get);
                REBARBANDINFOW band{};
                band.cbSize = UINT(REBARBANDINFOW_V6_SIZE);
                band.fMask = a.mask;
                band.fStyle = a.style;
                band.clrFore = a.fore;
                band.clrBack = a.back;
                band.lpText = text.ptr;
                band.cch = a.count;
                band.iImage = a.image;
                band.hwndChild = Win(a.child);
                band.cxMinChild = a.minWidth;
                band.cyMinChild = a.minHeight;
                band.cx = a.width;
                band.hbmBack = ToHostHandle<HBITMAP>(a.bitmap);
                band.wID = a.id;
                band.cyChild = a.height;
                band.cyMaxChild = a.maxHeight;
                band.cyIntegral = a.integral;
                band.cxIdeal = a.ideal;
                band.lParam = int32_t(a.param);
                band.cxHeader = a.header;
                auto result = send(w, LPARAM(&band));
                if (!result) {
                    band.cbSize = UINT(REBARBANDINFOW_V3_SIZE);
                    result = send(w, LPARAM(&band));
                }
                if (get && result) {
                    text.Store(band.lpText);
                    a = {size,
                         band.fMask,
                         band.fStyle,
                         band.clrFore,
                         band.clrBack,
                         a.text,
                         band.cch,
                         band.iImage,
                         ToGuestHandle(band.hwndChild),
                         band.cxMinChild,
                         band.cyMinChild,
                         band.cx,
                         ToGuestHandle(band.hbmBack),
                         band.wID,
                         band.cyChild,
                         band.cyMaxChild,
                         band.cyIntegral,
                         band.cxIdeal,
                         U(band.lParam),
                         band.cxHeader};
                    mem.WriteBytes(l, &a, n);
                }
                return result;
            }
            case RB_DELETEBAND:
            case RB_GETBANDCOUNT:
            case RB_GETROWCOUNT:
            case RB_GETROWHEIGHT:
            case RB_GETBARHEIGHT:
            case RB_IDTOINDEX:
            case RB_SHOWBAND:
            case RB_MOVEBAND:
            case RB_MINIMIZEBAND:
            case RB_MAXIMIZEBAND:
            case RB_GETBKCOLOR:
            case RB_SETBKCOLOR:
            case RB_GETTEXTCOLOR:
            case RB_SETTEXTCOLOR:
                return send(w, int32_t(l));
            default:
                if (m < WM_USER + 256)
                    return unsupported();
            }
        } else if (kind == ControlKind::PropSheet) {
            switch (m) {
            case PSM_SETTITLEW:
            case PSM_SETFINISHTEXTW:
            case PSM_SETHEADERTITLEW:
            case PSM_SETHEADERSUBTITLEW: {
                if (post) return reject();
                if (!l || l < 65536u) return send(w, LPARAM(l));
                auto text = ReadWide(mem, l);
                return send(w, LPARAM(text.c_str()));
            }
            case PSM_SETCURSEL:
            case PSM_REMOVEPAGE:
                return l ? unsupported() : send(w, 0);
            case PSM_CHANGED:
            case PSM_UNCHANGED:
            case PSM_HWNDTOINDEX:
                return send(WPARAM(Win(w)), 0);
            case PSM_SETCURSELID:
            case PSM_APPLY:
            case PSM_CANCELTOCLOSE:
            case PSM_REBOOTSYSTEM:
            case PSM_RESTARTWINDOWS:
            case PSM_SETWIZBUTTONS:
            case PSM_PRESSBUTTON:
            case PSM_QUERYSIBLINGS:
            case PSM_IDTOINDEX:
            case PSM_INDEXTOID:
                return send(w, int32_t(l));
            case PSM_GETTABCONTROL:
            case PSM_GETCURRENTPAGEHWND:
            case PSM_INDEXTOHWND:
                return ToGuestHandle(reinterpret_cast<HWND>(sendNative(w, int32_t(l))));
            default:
                if (m >= WM_USER + 100 && m < WM_USER + 180)
                    return unsupported();
            }
        } else if (kind == ControlKind::DateTime) {
            switch (m) {
            case DTM_GETSYSTEMTIME:
            case DTM_SETSYSTEMTIME:
                return fixed(SYSTEMTIME{});
            case DTM_GETRANGE:
            case DTM_SETRANGE:
                return fixed(std::array<SYSTEMTIME, 2>{});
            case DTM_SETFORMATW:
            case DTM_SETFORMATA: {
                if (post) return reject();
                if (!l) return send(w, 0);
                auto fmt = ReadWide(mem, l);
                return U(proc ? CallWindowProcW(proc, hwnd, DTM_SETFORMATW, w, LPARAM(fmt.c_str()))
                              : SendMessageW(hwnd, DTM_SETFORMATW, w, LPARAM(fmt.c_str())));
            }
            case DTM_GETMONTHCAL:
                return ToGuestHandle(reinterpret_cast<HWND>(sendNative(0, 0)));
            case DTM_SETMCFONT:
                return send(WPARAM(ToHostHandle<HFONT>(w)), l);
            case DTM_GETMCFONT:
                return ToGuestHandle(reinterpret_cast<HFONT>(sendNative(0, 0)));
            case DTM_SETMCCOLOR:
            case DTM_GETMCCOLOR:
                return send(w, int32_t(l));
            default:
                if (m >= DTM_FIRST && m < DTM_FIRST + 256)
                    return unsupported();
            }
        } else if (kind == ControlKind::MonthCal) {
            switch (m) {
            case MCM_GETCURSEL:
            case MCM_SETCURSEL:
            case MCM_GETTODAY:
            case MCM_SETTODAY:
                return fixed(SYSTEMTIME{});
            case MCM_GETMINREQRECT:
                return fixed(RECT{});
            case MCM_GETSELRANGE:
            case MCM_SETSELRANGE:
            case MCM_GETRANGE:
            case MCM_SETRANGE:
                return fixed(std::array<SYSTEMTIME, 2>{});
            case MCM_GETCOLOR:
            case MCM_SETCOLOR:
            case MCM_GETFIRSTDAYOFWEEK:
            case MCM_SETFIRSTDAYOFWEEK:
            case MCM_GETMAXSELCOUNT:
            case MCM_SETMAXSELCOUNT:
            case MCM_GETMAXTODAYWIDTH:
            case MCM_GETMONTHDELTA:
            case MCM_SETMONTHDELTA:
                return send(w, int32_t(l));
            default:
                if (m >= MCM_FIRST && m < MCM_FIRST + 256)
                    return unsupported();
            }
        } else if (kind == ControlKind::UpDown) {
            switch (m) {
            case UDM_SETBUDDY:
                return ToGuestHandle(reinterpret_cast<HWND>(sendNative(WPARAM(Win(w)), 0)));
            case UDM_GETBUDDY:
                return ToGuestHandle(reinterpret_cast<HWND>(sendNative(0, 0)));
            case UDM_GETRANGE32: {
                if (post) return reject();
                int lo{}, hi{};
                auto r = send(w ? WPARAM(&lo) : 0, l ? LPARAM(&hi) : 0);
                if (w) mem.WriteBytes(w, &lo, 4);
                if (l) mem.WriteBytes(l, &hi, 4);
                return r;
            }
            case UDM_GETPOS32: {
                if (post) return reject();
                BOOL err{};
                auto r = send(0, l ? LPARAM(&err) : 0);
                if (l) mem.WriteBytes(l, &err, 4);
                return r;
            }
            case UDM_SETRANGE:
            case UDM_GETRANGE:
            case UDM_SETPOS:
            case UDM_GETPOS:
            case UDM_SETBASE:
            case UDM_GETBASE:
            case UDM_SETRANGE32:
            case UDM_SETPOS32:
                return send(w, int32_t(l));
            default:
                if (m >= WM_USER + 100 && m < WM_USER + 140)
                    return unsupported();
            }
        } else if (kind == ControlKind::Tooltips) {
            switch (m) {
            case TTM_ACTIVATE:
            case TTM_SETDELAYTIME:
            case TTM_GETDELAYTIME:
            case TTM_GETTOOLCOUNT:
            case TTM_SETMAXTIPWIDTH:
            case TTM_GETMAXTIPWIDTH:
            case TTM_SETTIPBKCOLOR:
            case TTM_SETTIPTEXTCOLOR:
            case TTM_GETTIPBKCOLOR:
            case TTM_GETTIPTEXTCOLOR:
            case TTM_POP:
            case TTM_UPDATE:
                return send(w, int32_t(l));
            default:
                if (m < WM_USER + 256)
                    return unsupported();
            }
        } else if (kind == ControlKind::ComboBoxEx) {
            switch (m) {
            case CBEM_SETIMAGELIST:
            case CBEM_GETIMAGELIST:
                return imageList(m == CBEM_SETIMAGELIST);
            case CBEM_GETCOMBOCONTROL:
            case CBEM_GETEDITCONTROL:
                return ToGuestHandle(reinterpret_cast<HWND>(sendNative(0, 0)));
            case CBEM_DELETEITEM:
            case CBEM_SETEXTENDEDSTYLE:
            case CBEM_GETEXTENDEDSTYLE:
                return send(w, int32_t(l));
            default:
                if (m < WM_USER + 256)
                    return unsupported();
            }
        } else if (kind == ControlKind::Trackbar) {
            switch (m) {
            case TBM_GETTHUMBRECT:
            case TBM_GETCHANNELRECT:
                return fixed(RECT{});
            case TBM_GETPTICS:
                return unsupported();
            case TBM_SETBUDDY:
                return ToGuestHandle(reinterpret_cast<HWND>(sendNative(w, LPARAM(Win(l)))));
            case TBM_GETBUDDY:
            case TBM_GETTOOLTIPS:
                return ToGuestHandle(reinterpret_cast<HWND>(sendNative(w, 0)));
            case TBM_SETTOOLTIPS:
                return send(WPARAM(Win(w)), 0);
            default:
                if (m < WM_USER + 64)
                    return send(w, int32_t(l));
            }
        } else if (kind == ControlKind::Progress) {
            switch (m) {
            case PBM_GETRANGE: {
                if (post) return reject();
                PBRANGE range{};
                auto r = send(w, l ? LPARAM(&range) : 0);
                if (l) mem.WriteBytes(l, &range, sizeof range);
                return r;
            }
            default:
                if (m < WM_USER + 32)
                    return send(w, int32_t(l));
            }
        }
    }
    // USER32 requires synchronous delivery for messages carrying pointers.
    if (post && (StringIn(m) || StringOut(m) || m == EM_GETSEL || m == SBM_GETRANGE || m == CB_GETEDITSEL ||
                 m == WM_NOTIFY || m == WM_GETMINMAXINFO || m == WM_WINDOWPOSCHANGING ||
                 m == WM_WINDOWPOSCHANGED || m == WM_NCCALCSIZE || m == WM_CREATE || m == WM_NCCREATE)) {
        cpu.SetLastError(ERROR_MESSAGE_SYNC_ONLY);
        return 0;
    }
    if (m == EM_GETSEL || m == SBM_GETRANGE || m == CB_GETEDITSEL) {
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
        // Preserve the complete guest notification structure when a guest
        // sends an application-defined notification to another guest window.
        if (ctx && !proc && !post) {
            U guest_proc{};
            bool is_dialog = false;
            {
                std::lock_guard lock(ctx->gui.gui_mutex);
                if (auto it = ctx->gui.windows.find(hwnd); it != ctx->gui.windows.end()) {
                    is_dialog = it->second.dialog != 0;
                    guest_proc = is_dialog ? it->second.dialog : it->second.proc;
                }
            }
            if (guest_proc && !IsHostTranslatedNotify(hdr[2])) {
                if (is_dialog) {
                    SetWindowLongPtrW(hwnd, DWLP_MSGRESULT, 0);
                    const U handled = Invoke(cpu, guest_proc, h, m, w, l);
                    return handled ? U(GetWindowLongPtrW(hwnd, DWLP_MSGRESULT)) : 0u;
                }
                return Invoke(cpu, guest_proc, h, m, w, l);
            }
        }
        // A guest window may synchronously receive the notification again.
        // Leave room for the derived native fields inspected by Notify().
        struct {
            NMHDR header;
            BYTE tail[sizeof(NMTTDISPINFOW)];
        } native{{Win(hdr[0]), hdr[1], hdr[2]}, {}};
        return send(w, LPARAM(&native.header));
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
            if (dialog && m == WM_INITDIALOG && matched_create && matched_create->tmpl_bytes &&
                !matched_create->images_applied) {
                matched_create->images_applied = true;
                ApplyDialogTemplateImages(g, h, matched_create->module_base, *matched_create->tmpl_bytes);
            }
            auto result = Invoke(ctx->cpu, proc, ToGuestHandle(h), m, frame.w, frame.l);
            if (m == WM_NCDESTROY) {
                {
                    std::lock_guard lock(g.gui_mutex);
                    g.windows.erase(h);
                    std::erase_if(g.timers, [h](auto& t) { return t.first.first == h; });
                }
                g.ForgetTreeItems(h);
                g.ReleaseToolbarResources(h);
                SweepDeadWindows(g);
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
            if (native != WceHostWndProc) {
                win.previous = native;
            } else {
                for (auto [host_proc, va] : reverse) {
                    if (value == va && ControlKindFromProc(host_proc) != ControlKind::None) {
                        win.previous = host_proc;
                        break;
                    }
                }
            }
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
    if (index == GWL_STYLE && set) {
        U current = U(GetWindowLongW(h, GWL_STYLE));
        U applied = value;
        if (!(current & WS_CHILD) && !GetParent(h) && (current & WS_CAPTION) == WS_CAPTION) {
            if (force_windowed || (!(current & WS_POPUP) && (current & WS_SYSMENU))) {
                applied |= WS_CAPTION | WS_SYSMENU | (current & (WS_THICKFRAME | WS_MINIMIZEBOX | WS_MAXIMIZEBOX));
                if (!(current & WS_POPUP)) applied &= ~U(WS_POPUP);
            }
        }
        U old = U(SetWindowLongW(h, index, LONG(applied)));
        constexpr U kFrameMask = WS_CAPTION | WS_BORDER | WS_THICKFRAME | WS_DLGFRAME | WS_SYSMENU |
                                 WS_MINIMIZEBOX | WS_MAXIMIZEBOX | WS_POPUP | WS_CHILD;
        if ((current ^ applied) & kFrameMask) {
            SetWindowPos(h, nullptr, 0, 0, 0, 0,
                         SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED);
        }
        return old;
    }
    U old = U(set ? SetWindowLongW(h, index, LONG(index == GWL_EXSTYLE ? value & ~kCeExStyleMask : value))
                  : GetWindowLongW(h, index));
    if (index == GWL_EXSTYLE) {
        old |= info.ex & kCeExStyleMask;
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
struct DialogImage {
    U index{}, style{}, id{};
    U ordinal{};
    std::wstring name;
};

// Use the same layout for sizing guest templates and inspecting the validated copy.
template <class Read>
size_t WalkDialog(size_t limit, Read read, std::vector<DialogImage>* images = nullptr) {
    size_t pos = 0;
    bool valid = true;
    auto word = [&]() {
        WORD value{};
        if (!valid || pos > limit || limit - pos < 2 || !read(pos, value)) valid = false;
        pos += 2;
        return value;
    };
    auto dword = [&]() {
        U low = word();
        return low | (U(word()) << 16);
    };
    auto field = [&](std::wstring* text = nullptr) -> U {
        WORD value = word();
        if (value == 0xffff) return word();
        while (valid && value) {
            if (text) text->push_back(wchar_t(value));
            value = word();
        }
        return UINT32_MAX; // String field, including an empty string.
    };
    U style = dword();
    const bool extended = HIWORD(style) == 0xffff;
    pos = extended ? 12 : 8;
    if (extended) style = dword();
    const WORD count = word();
    pos += 8;
    field();
    field();
    field();
    if (style & DS_SETFONT) {
        pos += extended ? 6 : 2;
        field();
    }
    for (U i = 0; valid && i < count; ++i) {
        pos = (pos + 3) & ~size_t(3);
        if (extended) pos += 8;
        DialogImage item{};
        item.index = i;
        item.style = dword();
        pos += extended ? 8 : 12;
        item.id = extended ? dword() : word();
        const U type = item.style & SS_TYPEMASK;
        const bool image = images && (type == SS_ICON || type == SS_BITMAP);
        std::wstring cls;
        U atom = field(image ? &cls : nullptr);
        const bool target = image && (atom == 0x82 || !_wcsicmp(cls.c_str(), L"STATIC"));
        item.ordinal = field(target ? &item.name : nullptr);
        // Only the standard format includes the count word in the byte count.
        const WORD extra = word();
        if (!extended && extra == 1) return 0;
        if (extra) pos += extended ? extra : extra - 2;
        if (target && (item.ordinal != UINT32_MAX || !item.name.empty())) images->push_back(std::move(item));
    }
    return valid && pos <= limit ? pos : 0;
}

template <class Name>
void SetStaticImage(GuiState& g, HWND owner, HWND child, U base, U style, Name name) {
    if ((style & SS_TYPEMASK) == SS_ICON) {
        UINT flags = style & SS_REALSIZEIMAGE ? 0 : LR_DEFAULTSIZE;
        if (auto ico = LoadGuestIconResource(g.mem, base, name, true, 0, 0, flags)) {
            SendMessageW(child, STM_SETICON, WPARAM(ico), 0);
            g.RetainDialogIcon(owner, ico);
        }
    } else if ((style & SS_TYPEMASK) == SS_BITMAP) {
        if (auto bmp = LoadGuestDibResource(g.mem, base, name, false)) {
            SendMessageW(child, STM_SETIMAGE, IMAGE_BITMAP, LPARAM(bmp));
            g.RetainToolbarBitmap(owner, bmp);
        }
    }
}
} // namespace

std::vector<BYTE> DialogBytes(GuestMemory& mem, U va, U limit) {
    if (!va) return {};
    limit = std::min({limit, 16u << 20, U(0 - va)});
    size_t size = WalkDialog(limit, [&](size_t pos, WORD& value) {
        return mem.ReadBytes(va + U(pos), &value, sizeof value);
    });
    std::vector<BYTE> bytes(size);
    if (size && !mem.ReadBytes(va, bytes.data(), size)) return {};
    return bytes;
}

void ApplyDialogTemplateImages(GuiState& g, HWND dlg, U module_base, const std::vector<BYTE>& tmpl_bytes) {
    std::vector<DialogImage> images;
    auto read = [&](size_t pos, WORD& value) {
        std::memcpy(&value, tmpl_bytes.data() + pos, sizeof value);
        return true;
    };
    if (!dlg || !WalkDialog(tmpl_bytes.size(), read, &images) || images.empty()) return;

    std::vector<HWND> children;
    EnumChildWindows(dlg, [](HWND child, LPARAM param) -> BOOL {
        reinterpret_cast<std::vector<HWND>*>(param)->push_back(child);
        return TRUE;
    }, LPARAM(&children));
    std::erase_if(children, [dlg](HWND child) { return GetParent(child) != dlg; });
    for (const auto& item : images) {
        auto matches = [&](HWND child) {
            wchar_t cls[32]{};
            return child && GetClassNameW(child, cls, 32) && !_wcsicmp(cls, L"Static") &&
                   (U(GetWindowLongW(child, GWL_STYLE)) & SS_TYPEMASK) == (item.style & SS_TYPEMASK);
        };
        HWND child = item.index < children.size() ? children[item.index] : nullptr;
        if (!matches(child)) {
            if (item.id == 0xffff || item.id == UINT32_MAX) continue;
            child = GetDlgItem(dlg, int(item.id));
            if (!matches(child)) continue;
        }
        if (item.name.empty())
            SetStaticImage(g, dlg, child, module_base, item.style, item.ordinal);
        else
            SetStaticImage(g, dlg, child, module_base, item.style, std::wstring_view(item.name));
    }
}

namespace {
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

    static_assert(sizeof(ACCEL) == 6 && offsetof(ACCEL, key) == 2 && offsetof(ACCEL, cmd) == 4);
    reg(92, "CreateAcceleratorTableW", [this](U p, int count) -> U {
        if (!p || count <= 0 || count > 65535)
            return 0;
        std::vector<ACCEL> entries(static_cast<size_t>(count));
        if (!mem_.ReadBytes(p, entries.data(), entries.size() * sizeof(ACCEL)))
            return 0;
        return ToGuestHandle(::CreateAcceleratorTableW(entries.data(), count));
    });
    reg(93, "DestroyAcceleratorTable",
        [](U h) { return ::DestroyAcceleratorTable(ToHostHandle<HACCEL>(h)); });
    reg(94, "LoadAcceleratorsW", [this](U instance, U name) -> U {
        auto resource = FindGuestResource(mem_, ModuleBase(instance), name, 9);
        if (!resource)
            return 0;
        struct Entry {
            WORD flags, key, cmd, padding;
        };
        static_assert(sizeof(Entry) == 8);
        std::vector<ACCEL> entries;
        for (U i = 0; i < resource->size / 8 && i < 65535; ++i) {
            Entry entry{};
            if (!mem_.ReadBytes(resource->data_va + i * 8, &entry, sizeof entry))
                return 0;
            entries.push_back({BYTE(entry.flags & 0x7f), entry.key, entry.cmd});
            if (entry.flags & 0x80)
                return ToGuestHandle(::CreateAcceleratorTableW(entries.data(), int(entries.size())));
        }
        return 0;
    });
    reg(838, "TranslateAcceleratorW", [this](U hwnd, U table, U p) {
        auto msg = NativeMsg(mem_, p);
        return ::TranslateAcceleratorW(Win(hwnd), ToHostHandle<HACCEL>(table), &msg);
    });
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
            auto h = LoadGuestIconResource(mem_, ModuleBase(inst), name, icon, 0, 0, LR_DEFAULTSIZE);
            if (h) return ToGuestHandle(h);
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
        if (!p) return 0u;
        U size = 0;
        if (format == CF_TEXT || format == CF_UNICODETEXT) {
            U unit = format == CF_TEXT ? 1u : 2u;
            WORD ch{};
            do {
                if (size >= 16 * 1024 * 1024 || size > UINT32_MAX - p || !mem_.ReadBytes(p + size, &ch, unit))
                    return 0u;
                size += unit;
            } while (ch);
        } else {
            size = heap_.Size(p);
            if (!size || size == UINT32_MAX) return 0u;
        }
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

    reg(95, "RegisterClassW", [&g](GuestCpu& c, U p) {
        auto a = ReadGui<GuiState::Class>(g.mem, p);
        ResourceName name(g.mem, a[9]);
        HBRUSH hbr = ((a[7] & 0x40000000u) != 0 && (a[7] & ~0x40000000u) <= 0x40u)
                         ? reinterpret_cast<HBRUSH>(WceNormalizeClassBrush(a[7]))
                         : ToHostHandle<HBRUSH>(a[7]);
        WNDCLASSW wc{a[0],
                     WceHostWndProc,
                     int(a[2]),
                     int(a[3]),
                     Instance(),
                     ToHostHandle<HICON>(a[5]),
                     ToHostHandle<HCURSOR>(a[6]),
                     hbr,
                     nullptr,
                     name};
        if (!a[1] || !a[9])
            return ATOM{};
        auto atom = RegisterClassW(&wc);
        if (!atom) {
            const DWORD err = GetLastError();
            if (err == ERROR_INVALID_CURSOR_HANDLE || err == ERROR_INVALID_ICON_HANDLE ||
                err == ERROR_INVALID_PARAMETER) {
                wc.hCursor = LoadCursorW(nullptr, MAKEINTRESOURCEW(32512));
                if (err == ERROR_INVALID_ICON_HANDLE) wc.hIcon = nullptr;
                atom = RegisterClassW(&wc);
            }
            if (!atom) c.SetLastError(GetLastError());
        }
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
        [this, &g](U ex, U cls, U title, U style, int x, int y, int cx, int cy, U parent, U menu, U inst, U param) {
            ResourceName name(g.mem, cls);
            if (!_wcsicmp(name.text.c_str(), L"DIALOG"))
                name.text = L"#32770";
            auto a = LookupClass(g, name);
            Creating scope(*ThreadGuiContext::current,
                           {{a[1], inst, ex, 0, DefWindowProcW}, param, cls, title});
            auto text = ReadWide(g.mem, title);
            // Strip WinCE-only high WS_EX_* bits (WS_EX_CAPTIONOKBTN 0x80000000,
            // WS_EX_NODRAG 0x40000000, WS_EX_ABOVESTARTUP 0x20000000,
            // WS_EX_INK 0x10000000, WS_EX_NOANIMATION 0x04000000) rejected by desktop Win32.
            U host_ex = ex & ~kCeExStyleMask;
            U host_style = style | WS_CLIPCHILDREN | WS_CLIPSIBLINGS;
            int host_x = x, host_y = y, host_cx = cx, host_cy = cy;
            if (parent && !(style & (WS_CHILD | WS_POPUP | WS_CAPTION)) &&
                (!_wcsicmp(name.text.c_str(), L"STATIC") || !_wcsicmp(name.text.c_str(), L"BUTTON") ||
                 !_wcsicmp(name.text.c_str(), L"EDIT") || !_wcsicmp(name.text.c_str(), L"LISTBOX") ||
                 !_wcsicmp(name.text.c_str(), L"COMBOBOX") || !_wcsicmp(name.text.c_str(), L"SCROLLBAR"))) {
                // Some WinCE apps (e.g. FileManCE2 splitter) create a child control with parent != NULL
                // and WS_VISIBLE while omitting WS_CHILD, which desktop Win32 turns into an owned top-level window.
                host_style |= WS_CHILD;
                if (host_x == CW_USEDEFAULT) host_x = 0;
                if (host_y == CW_USEDEFAULT) host_y = 0;
                if (host_cx == CW_USEDEFAULT) host_cx = 0;
                if (host_cy == CW_USEDEFAULT) host_cy = 0;
            }
            const bool is_top_level = !(host_style & WS_CHILD) && !parent;
            bool frame_injected = false;
            if (is_top_level) {
                const bool small_tool = (host_ex & WS_EX_TOOLWINDOW) && (style & WS_POPUP) &&
                                        cx > 0 && cx <= 128 && cy > 0 && cy <= 128;
                if (g.force_windowed) {
                    host_style &= ~U(WS_MAXIMIZE);
                    if (!small_tool) host_ex &= ~U(WS_EX_TOPMOST);
                    if ((style & WS_POPUP) && !(style & WS_CAPTION) && !small_tool) {
                        host_style = (host_style & ~U(WS_POPUP)) | WS_OVERLAPPEDWINDOW;
                        host_ex &= ~U(WS_EX_CONTEXTHELP);
                        frame_injected = true;
                    }
                }
                if (!(host_style & WS_POPUP)) {
                    if (!(host_ex & (WS_EX_TOOLWINDOW | WS_EX_DLGMODALFRAME)) &&
                        _wcsicmp(name.text.c_str(), L"#32770") != 0) {
                        const bool had_caption = (host_style & WS_CAPTION) == WS_CAPTION;
                        // WinCE top-level windows often omit WS_CAPTION/WS_SYSMENU/WS_MINIMIZEBOX/
                        // WS_MAXIMIZEBOX/WS_THICKFRAME (or pass only WS_BORDER like Solitaire).
                        host_style |= WS_OVERLAPPEDWINDOW;
                        host_ex &= ~U(WS_EX_CONTEXTHELP);
                        if (!had_caption) frame_injected = true;
                    }
                } else if ((host_style & WS_CAPTION) == WS_CAPTION && !(host_ex & WS_EX_TOOLWINDOW)) {
                    host_style |= WS_SYSMENU;
                    if (!(host_ex & WS_EX_DLGMODALFRAME)) host_style |= WS_MINIMIZEBOX;
                    host_ex &= ~U(WS_EX_CONTEXTHELP);
                }
                int vw = 0, vh = 0;
                const bool has_vscreen = g.VirtualScreen(vw, vh);
                if (g.force_windowed && has_vscreen) {
                    if (host_cx == CW_USEDEFAULT || host_cx <= 0 || host_cx >= vw) host_cx = vw;
                    if (host_cy == CW_USEDEFAULT || host_cy <= 0 || host_cy >= vh) host_cy = vh;
                    RECT r{0, 0, host_cx, host_cy};
                    if (AdjustWindowRectEx(&r, host_style, menu != 0, host_ex)) {
                        host_cx = r.right - r.left;
                        host_cy = r.bottom - r.top;
                    }
                } else if (frame_injected) {
                    const bool exp_w = host_cx != CW_USEDEFAULT && host_cx > 0;
                    const bool exp_h = host_cy != CW_USEDEFAULT && host_cy > 0;
                    if (exp_w || exp_h) {
                        RECT r{0, 0, exp_w ? host_cx : 0, exp_h ? host_cy : 0};
                        if (AdjustWindowRectEx(&r, host_style, menu != 0, host_ex)) {
                            if (exp_w) host_cx = r.right - r.left;
                            if (exp_h) host_cy = r.bottom - r.top;
                        }
                    }
                }
                if (host_x == CW_USEDEFAULT || host_y == CW_USEDEFAULT) {
                    RECT wa{};
                    if (SystemParametersInfoW(SPI_GETWORKAREA, 0, &wa, 0)) {
                        if (host_x == CW_USEDEFAULT) host_x = wa.left;
                        if (host_y == CW_USEDEFAULT) host_y = wa.top;
                    }
                }
                if (g.force_windowed) {
                    RECT wa{};
                    if (SystemParametersInfoW(SPI_GETWORKAREA, 0, &wa, 0)) {
                        int work_w = wa.right - wa.left;
                        int work_h = wa.bottom - wa.top;
                        if (work_w > 0 && host_cx != CW_USEDEFAULT && host_cx > work_w) host_cx = work_w;
                        if (work_h > 0 && host_cy != CW_USEDEFAULT && host_cy > work_h) host_cy = work_h;
                        if (host_x != CW_USEDEFAULT) host_x = std::clamp<int>(host_x, wa.left, wa.right - 64);
                        if (host_y != CW_USEDEFAULT) host_y = std::clamp<int>(host_y, wa.top, wa.bottom - 64);
                    }
                }
            }
            auto h = CreateWindowExW(host_ex, name, title ? text.c_str() : nullptr,
                                     host_style, host_x, host_y, host_cx, host_cy, Win(parent),
                                     Menu(menu), Instance(), ToHostHandle<void*>(param));
            if (h && inst && title && !_wcsicmp(name.text.c_str(), L"STATIC"))
                SetStaticImage(g, h, h, ModuleBase(inst), style, title);
            if (h && !a[1]) {
                std::lock_guard lock(g.gui_mutex);
                g.windows[h] = {0, inst, ex};
            }
            // If WM_CREATE attached a native desktop menu (e.g. via CommandBar_InsertMenubar),
            // SetMenu() delivered an early WM_SIZE before the rest of WM_CREATE created child
            // controls (such as FileManCE2's ListViews). Post a fresh WM_SIZE so it runs once
            // CreateWindowExW has returned and the app has stored its main/child HWNDs.
            if (h && is_top_level && !menu && GetMenu(h) != nullptr) {
                RECT rc{};
                if (GetClientRect(h, &rc)) {
                    PostMessageW(h, WM_SIZE, SIZE_RESTORED,
                                 MAKELPARAM(rc.right - rc.left, rc.bottom - rc.top));
                }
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
    reg(689, "DefDlgProcW",
        [](GuestCpu& c, U h, U m, U w, U l) { return Forward(c, DefDlgProcW, h, m, w, l); });
    reg(251, "GetWindow", [](U h, U cmd) { return ToGuestHandle(GetWindow(Win(h), cmd)); });
    reg(693, "GetDlgCtrlID", [](U h) { return GetDlgCtrlID(Win(h)); });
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
        HWND hwnd = Win(h);
        auto ok = DestroyWindow(hwnd);
        if (ok) {
            {
                std::lock_guard lock(g.gui_mutex);
                g.windows.erase(hwnd);
            }
            g.ForgetTreeItems(hwnd);
            g.ReleaseToolbarResources(hwnd);
            SweepDeadWindows(g);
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
    reg(278, "ValidateRect", [this](U h, U p) {
        auto r = ReadGui<RECT>(mem_, p);
        return ValidateRect(Win(h), p ? &r : nullptr);
    });
    reg(725, "DestroyIcon", [](U h) { return DestroyIcon(ToHostHandle<HICON>(h)); });
    reg(891, "RegisterWindowMessageW", [this](U p) {
        return p ? RegisterWindowMessageW(ReadWide(mem_, p).c_str()) : 0u;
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

    reg(266, "ShowWindow", [&g](U h, int cmd) {
        HWND hwnd = Win(h);
        int actual = cmd;
        if (cmd == 11) actual = SW_SHOWMAXIMIZED;       // WINCE_SW_SHOWMAXIMIZED
        else if (cmd == 12) actual = SW_MAXIMIZE;       // WINCE_SW_MAXIMIZE
        else if (cmd == 13) actual = SW_RESTORE;        // WINCE_SW_RESTORE
        else if (cmd > 13) actual = SW_SHOWMAXIMIZED;
        if (g.force_windowed && !(GetWindowLongW(hwnd, GWL_STYLE) & WS_CHILD) &&
            actual == SW_SHOWMAXIMIZED)
            actual = SW_SHOWNORMAL;
        return ShowWindow(hwnd, actual);
    });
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
    reg(281, "SetScrollRange", [](U h, int bar, int min_pos, int max_pos, int redraw) {
        return SetScrollRange(Win(h), bar, min_pos, max_pos, redraw);
    });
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
    reg(889, "GetSysColor", [](int index) { return GetSysColor(WceNormalizeSysColorIndex(index)); });
    reg(851, "CreateMenu", []() { return ToGuestHandle(CreateMenu()); });
    reg(852, "CreatePopupMenu", []() { return ToGuestHandle(CreatePopupMenu()); });
    reg(844, "DestroyMenu", [](U menu) { return DestroyMenu(Menu(menu)); });
    reg(850, "DeleteMenu", [](U menu, U id, U flags) { return DeleteMenu(Menu(menu), id, flags); });
    reg(843, "RemoveMenu", [](U menu, U id, U flags) { return RemoveMenu(Menu(menu), id, flags); });
    reg(847, "EnableMenuItem", [](U menu, U id, U flags) { return EnableMenuItem(Menu(menu), id, flags); });
    reg(848, "CheckMenuItem", [](U menu, U id, U flags) { return CheckMenuItem(Menu(menu), id, flags); });
    reg(849, "CheckMenuRadioItem", [](U menu, U first, U last, U check, U flags) {
        return CheckMenuRadioItem(Menu(menu), first, last, check, flags);
    });
    reg(853, "SetMenuItemInfoW", [this](U menu, U item, int byPos, U p) {
        std::array<U, 12> raw{};
        if (!p || !mem_.ReadBytes(p, raw.data(), 4) || (raw[0] != 44 && raw[0] != 48) ||
            !mem_.ReadBytes(p, raw.data(), raw[0]))
            return false;
        MENUITEMINFOW info{};
        info.cbSize = sizeof info;
        info.fMask = raw[1];
        info.fType = raw[2];
        info.fState = raw[3];
        info.wID = raw[4];
        info.hSubMenu = Menu(raw[5]);
        info.hbmpChecked = ToHostHandle<HBITMAP>(raw[6]);
        info.hbmpUnchecked = ToHostHandle<HBITMAP>(raw[7]);
        info.dwItemData = raw[8];
        std::wstring text;
        bool has_text = (info.fMask & MIIM_STRING) || ((info.fMask & MIIM_TYPE) && !(info.fType & (MFT_BITMAP | MFT_SEPARATOR | MFT_OWNERDRAW)));
        if (has_text && raw[9]) {
            text = ReadWide(mem_, raw[9]);
            info.dwTypeData = text.data();
            info.cch = U(text.size());
        } else {
            info.dwTypeData = reinterpret_cast<LPWSTR>(uintptr_t(raw[9]));
            info.cch = raw[10];
        }
        if (raw[0] == 48) info.hbmpItem = ToHostHandle<HBITMAP>(raw[11]);
        return SetMenuItemInfoW(Menu(menu), item, byPos, &info) != FALSE;
    });
    reg(855, "GetSubMenu", [](U menu, int pos) { return ToGuestHandle(GetSubMenu(Menu(menu), pos)); });
    reg(856, "DrawMenuBar", [](U h) { return DrawMenuBar(Win(h)); });
    reg(691, "EndDialog", [&g](U h, int result) {
        auto ok = EndDialog(Win(h), result);
        SweepDeadWindows(g);
        return ok;
    });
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
                auto bytes = DialogBytes(mem_, p, 1u << 20);
                if (bytes.size() < sizeof(DLGTEMPLATE))
                    return modal ? UINT32_MAX : 0u;
                auto t = reinterpret_cast<DLGTEMPLATE*>(bytes.data());
                WORD signature{};
                std::memcpy(&signature, bytes.data() + 2, sizeof signature);
                const bool extended = signature == 0xffff;
                BYTE* ex_ptr = bytes.data() + (extended ? 8 : 4);
                BYTE* style_ptr = bytes.data() + (extended ? 12 : 0);
                U orig_ex{}, style{};
                std::memcpy(&orig_ex, ex_ptr, sizeof orig_ex);
                std::memcpy(&style, style_ptr, sizeof style);
                U ex = orig_ex & ~kCeExStyleMask;
                if (!parent && !(style & WS_CHILD) && (style & WS_CAPTION) == WS_CAPTION &&
                    !(ex & WS_EX_TOOLWINDOW)) {
                    style |= WS_SYSMENU;
                    if (!(style & DS_MODALFRAME) && !(ex & WS_EX_DLGMODALFRAME))
                        style |= WS_MINIMIZEBOX;
                    ex &= ~DWORD(WS_EX_CONTEXTHELP);
                }
                std::memcpy(ex_ptr, &ex, sizeof ex);
                std::memcpy(style_ptr, &style, sizeof style);
                Creating scope(*ThreadGuiContext::current, {{0, inst, orig_ex, proc}, param});
                scope.data.module_base = ModuleBase(inst);
                scope.data.tmpl_bytes = &bytes;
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
    reg(96, "CopyRect", [this](U dst, U src) {
        if (!dst || !src) return FALSE;
        auto r = ReadGui<RECT>(mem_, src);
        return mem_.WriteBytes(dst, &r, sizeof r) ? TRUE : FALSE;
    });
    reg(887, "AdjustWindowRectEx", [this](U p, U style, int menu, U ex) {
        if (!p) return FALSE;
        auto r = ReadGui<RECT>(mem_, p);
        if (!AdjustWindowRectEx(&r, style, menu != 0, ex & 0x7fffffff)) return FALSE;
        return mem_.WriteBytes(p, &r, sizeof r) ? TRUE : FALSE;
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
