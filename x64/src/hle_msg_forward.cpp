#include "hle_gui_state.h"
#include "guest_rsrc.h"
#include <algorithm>
#include <cstddef>
#include <cstdlib>
#include <cstring>
#include <vector>
#include <utility>
#include <commctrl.h>
#include <prsht.h>

namespace wcecl {
namespace gui_message {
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
CeTree Pack(const TVITEMW& a, U text, HWND owner) {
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
bool StringIn(U m) {
    return m == WM_SETTEXT || m == LB_ADDSTRING || m == CB_ADDSTRING || m == LB_INSERTSTRING ||
           m == CB_INSERTSTRING;
}
bool StringOut(U m) {
    return m == WM_GETTEXT || m == LB_GETTEXT || m == CB_GETLBTEXT;
}

namespace {
struct CeBand {
    U size, mask, style, fore, back, text, count;
    int image;
    U child, minWidth, minHeight, width, bitmap, id, height, maxHeight, integral, ideal, param, header;
};
static_assert(sizeof(CeBand) == 80 && offsetof(CeBand, height) == 56);
TVITEMW NativeTree(const CeTree& a, LPWSTR text) {
    return {a.mask,  TreeHandle(a.handle), a.state,    a.stateMask,     text, a.count,
            a.image, a.selected,           a.children, int32_t(a.param)};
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

} // namespace

bool IsControlProc(WNDPROC proc) {
    return ControlKindFromProc(proc) != ControlKind::None;
}
} // namespace gui_message

U ForwardGuiMessage(GuestCpu& cpu, WNDPROC proc, U h, U m, U w, U l, bool post) {
    using namespace gui_message;
    NativeMessage sendNative{Win(h), proc, m, post};
    U frame_result{};
    if (proc && TryForwardFrame(sendNative, w, l, frame_result))
        return frame_result;
    auto hwnd = sendNative.hwnd;
    auto& mem = cpu.Memory();
    auto send = [&](WPARAM a, LPARAM b) { return U(sendNative(a, b)); };
    auto ctx = ThreadGuiContext::current;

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
                    const U handled = InvokeGuestProc(cpu, guest_proc, h, m, w, l);
                    return handled ? U(GetWindowLongPtrW(hwnd, DWLP_MSGRESULT)) : 0u;
                }
                return InvokeGuestProc(cpu, guest_proc, h, m, w, l);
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
} // namespace wcecl
