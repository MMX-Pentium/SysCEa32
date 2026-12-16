#include "hle_gui_state.h"
#include "guest_rsrc.h"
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
using namespace gui_message;

namespace {
struct CeHdr {
    U from, id, code;
};
constexpr U kCeExStyleMask = 0xF4000000u;
static_assert(sizeof(CeButton) == 20 && offsetof(CeButton, data) == 12 && sizeof(TBBUTTON) == 32);
static_assert(sizeof(CeList) == 40 && offsetof(CeList, text) == 20);
static_assert(sizeof(CeTree) == 40 && offsetof(CeTree, text) == 16);
static_assert(sizeof(CeHeader) == 36 && sizeof(CeCopy) == 12 && sizeof(CeHdr) == 12);
static_assert(sizeof(RECT) == 16 && sizeof(POINT) == 8 && sizeof(SCROLLINFO) == 28);
static_assert(sizeof(TCHITTESTINFO) == 12 && sizeof(HDHITTESTINFO) == 16);
static_assert(offsetof(NMLVKEYDOWN, flags) - sizeof(NMHDR) == 2);
static_assert(offsetof(LVHITTESTINFO, iSubItem) == 16);
bool IsClass(HWND hwnd, LPCWSTR name) {
    wchar_t cls[64]{};
    return GetClassNameW(hwnd, cls, 64) && !_wcsicmp(cls, name);
}
U NormalizeWinCeSlot0CodeVa(GuestMemory& mem, U va) {
    if (va >= 0x02000000u && va < 0x04000000u && !mem.Query(va & ~1u).committed) {
        U slot0 = va & 0x01FFFFFFu;
        if (mem.Query(slot0 & ~1u).committed)
            return slot0;
    }
    return va;
}
void SweepDeadWindows(GuiState& g) {
    {
        std::lock_guard lock(g.gui_mutex);
        std::erase_if(g.windows, [](const auto& e) { return !IsWindow(e.first); });
        std::erase_if(g.timers, [](const auto& e) { return !IsWindow(e.first.first); });
    }
    g.ForgetTreeItemsForDeadWindows();
}
} // namespace

U InvokeGuestProc(GuestCpu& cpu, U proc, U h, U msg, U w, U l) {
    U result{};
    cpu.CallGuest(NormalizeWinCeSlot0CodeVa(cpu.Memory(), proc), {h, msg, w, l}, &result);
    return result;
}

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

bool gui_message::TryForwardFrame(NativeMessage& message, U w, U l, U& result) {
    auto& [hwnd, proc, m, post] = message;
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
                    result = U(message(f->wp, f->lp));
                    f->Convert(false);
                    return true;
                }
                break;
            }
        }
    return false;
}

namespace {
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
            auto result = InvokeGuestProc(ctx->cpu, proc, ToGuestHandle(h), m, frame.w, frame.l);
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
        InvokeGuestProc(ctx->cpu, proc, ToGuestHandle(h), m, U(id), GetTickCount());
}
} // namespace
U GuiState::Thunk(WNDPROC proc) {
    if (!proc)
        return 0;
    std::lock_guard lock(gui_mutex);
    auto& va = reverse[proc];
    if (!va)
        va = loader.RegisterFunction(
            0, "", BindApi([proc](GuestCpu& c, U h, U m, U w, U l) { return ForwardGuiMessage(c, proc, h, m, w, l); }));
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
                    if (value == va && IsControlProc(host_proc)) {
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
            bool vscreen_adjusted = false;
            if (is_top_level) {
                const bool small_tool = (host_ex & WS_EX_TOOLWINDOW) && (style & WS_POPUP) &&
                                        cx > 0 && cx <= 128 && cy > 0 && cy <= 128;
                if (g.force_windowed) {
                    host_style &= ~U(WS_MAXIMIZE);
                    if (!small_tool) host_ex &= ~U(WS_EX_TOPMOST);
                    if ((style & WS_POPUP) && !(style & WS_CAPTION) && !small_tool) {
                        host_style = (host_style & ~U(WS_POPUP)) | WS_OVERLAPPEDWINDOW;
                        host_ex &= ~U(WS_EX_CONTEXTHELP);
                    }
                }
                if (!(host_style & WS_POPUP)) {
                    if (!(host_ex & (WS_EX_TOOLWINDOW | WS_EX_DLGMODALFRAME)) &&
                        _wcsicmp(name.text.c_str(), L"#32770") != 0) {
                        // WinCE top-level windows often omit WS_CAPTION/WS_SYSMENU/WS_MINIMIZEBOX/
                        // WS_MAXIMIZEBOX/WS_THICKFRAME (or pass only WS_BORDER like Solitaire).
                        host_style |= WS_OVERLAPPEDWINDOW;
                        host_ex &= ~U(WS_EX_CONTEXTHELP);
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
                    vscreen_adjusted = true;
                }
            }
            int added_frame_w = 0, added_frame_h = 0;
            if (!vscreen_adjusted && !(host_style & WS_CHILD)) {
                WceCompensateTopLevelCreateSize(style, ex, host_style, host_ex,
                                                menu != 0, &host_cx, &host_cy,
                                                &added_frame_w, &added_frame_h);
            }
            if (is_top_level) {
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
            HWND h{};
            {
                WcePendingCreateExcessScope pending_excess(style, ex, added_frame_w, added_frame_h);
                h = CreateWindowExW(host_ex, name, title ? text.c_str() : nullptr,
                                    host_style, host_x, host_y, host_cx, host_cy, Win(parent),
                                    Menu(menu), Instance(), ToHostHandle<void*>(param));
            }
            if (h) WceRecordCeWindowStyles(h, style, ex, added_frame_w, added_frame_h);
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
            return ForwardGuiMessage(c, native, h, m, w, l);
        return proc ? InvokeGuestProc(c, proc, h, m, w, l) : 0u;
    });
    reg(264, "DefWindowProcW",
        [](GuestCpu& c, U h, U m, U w, U l) { return ForwardGuiMessage(c, DefWindowProcW, h, m, w, l); });
    reg(689, "DefDlgProcW",
        [](GuestCpu& c, U h, U m, U w, U l) { return ForwardGuiMessage(c, DefDlgProcW, h, m, w, l); });
    reg(251, "GetWindow", [](U h, U cmd) { return ToGuestHandle(GetWindow(Win(h), cmd)); });
    reg(693, "GetDlgCtrlID", [](U h) { return GetDlgCtrlID(Win(h)); });
    reg(868, "SendMessageW", [](GuestCpu& c, U h, U m, U w, U l) { return ForwardGuiMessage(c, nullptr, h, m, w, l); });
    reg(865, "PostMessageW",
        [](GuestCpu& c, U h, U m, U w, U l) { return ForwardGuiMessage(c, nullptr, h, m, w, l, true); });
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
    reg(861, "GetMessageW", [&g](GuestCpu& c, U p, U h, U lo, U hi) {
        HWND hwnd = Win(h);
        if (h && !IsWindow(hwnd)) {
            c.SetLastError(ERROR_INVALID_WINDOW_HANDLE);
            return -1;
        }
        MSG msg{};
        HANDLE stop = g.hle.StopEvent();
        if (!stop) {
            int result = ::GetMessageW(&msg, hwnd, lo, hi);
            return StoreMsg(g, p, msg) ? result : -1;
        }
        for (;;) {
            if (PeekMessageW(&msg, hwnd, lo, hi, PM_REMOVE)) {
                if (!StoreMsg(g, p, msg)) return -1;
                return msg.message == WM_QUIT ? 0 : 1;
            }
            // Wait for new input so previously seen, filtered messages cannot spin the loop.
            DWORD result = WaitForSingleObject(stop, 0);
            if (result == WAIT_TIMEOUT)
                result = MsgWaitForMultipleObjects(1, &stop, FALSE, INFINITE, QS_ALLINPUT);
            if (result == WAIT_OBJECT_0) {
                MSG quit{};
                quit.message = WM_QUIT;
                StoreMsg(g, p, quit);
                return 0;
            }
            if (result == WAIT_FAILED) {
                c.SetLastError(GetLastError());
                return -1;
            }
        }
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
        HWND hwnd = Win(h);
        WceCompensateTopLevelResize(hwnd, &width, &height);
        return MoveWindow(hwnd, x, y, width, height, repaint);
    });
    reg(247, "SetWindowPos", [](U h, U after, int x, int y, int width, int height, U flags) {
        HWND hwnd = Win(h);
        if (!(flags & SWP_NOSIZE))
            WceCompensateTopLevelResize(hwnd, &width, &height);
        return SetWindowPos(hwnd, Win(after), x, y, width, height, flags);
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
        HWND hwnd = Win(h);
        if (!GetWindowRect(hwnd, &v)) return false;
        WceAdjustGuestWindowRect(hwnd, &v);
        return mem_.WriteBytes(p, &v, sizeof v);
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
        WceRecordHostAdjustedSize(r.right - r.left, r.bottom - r.top);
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
