#include "hle_gui_state.h"
#include "guest_dpa_dsa.h"
#include "guest_rsrc.h"

#include <commctrl.h>
#include <prsht.h>
#include <algorithm>
#include <cstdint>
#include <cstring>
#include <numeric>

namespace wcecl {
namespace {
BOOL InitClasses(DWORD mask) {
    INITCOMMONCONTROLSEX info{sizeof info, mask};
    return InitCommonControlsEx(&info);
}

BOOL Gradient(HDC hdc, const RECT* prc, COLORREF crStart,
                                           COLORREF crEnd, DWORD dwFlags)
{
    if (!hdc || !prc)
        return FALSE;

    const RECT rc = *prc;
    if (rc.right <= rc.left || rc.bottom <= rc.top)
        return FALSE;

    const BOOL horizontal = (dwFlags & 1u) != 0;
    const int strips = 32;
    const int startR = GetRValue(crStart);
    const int startG = GetGValue(crStart);
    const int startB = GetBValue(crStart);
    const int endR = GetRValue(crEnd);
    const int endG = GetGValue(crEnd);
    const int endB = GetBValue(crEnd);

    for (int i = 0; i < strips; ++i)
    {
        RECT band = rc;
        if (horizontal)
        {
            band.left = rc.left + static_cast<int>((static_cast<long long>(rc.right - rc.left) * i) / strips);
            band.right = rc.left + static_cast<int>((static_cast<long long>(rc.right - rc.left) * (i + 1)) / strips);
        }
        else
        {
            band.top = rc.top + static_cast<int>((static_cast<long long>(rc.bottom - rc.top) * i) / strips);
            band.bottom = rc.top + static_cast<int>((static_cast<long long>(rc.bottom - rc.top) * (i + 1)) / strips);
        }
        if (band.right <= band.left || band.bottom <= band.top)
            continue;

        const int num = (i * 255) / (strips - 1);
        const int den = 255 - num;
        const COLORREF cr = RGB(
            (startR * den + endR * num) / 255,
            (startG * den + endG * num) / 255,
            (startB * den + endB * num) / 255);

        HBRUSH brush = CreateSolidBrush(cr);
        if (!brush)
            return FALSE;
        FillRect(hdc, &band, brush);
        DeleteObject(brush);
    }
    return TRUE;
}



// Walk both standard and extended variable-length dialog templates.
std::vector<BYTE> DialogBytes(GuestMemory& mem, U va, U limit) {
    limit = std::min(limit, 16u << 20);
    size_t pos = 0;
    bool valid = va != 0;
    auto word = [&]() {
        WORD v{};
        if (pos + 2 > limit || va + pos + 2 > 0x100000000ULL ||
            !mem.ReadBytes(U(va + pos), &v, 2)) valid = false;
        pos += 2;
        return v;
    };
    auto field = [&]() {
        WORD v = word();
        if (v == 0xffff) word();
        else while (v && valid) v = word();
    };
    U style = word();
    style |= U(word()) << 16;
    bool extended = style == 0xffff0001;
    if (extended) {
        pos = 12;
        style = word();
        word();
    } else pos = 8;
    U count = word();
    pos += 8;
    field();
    field();
    field();
    if (style & DS_SETFONT) {
        pos += extended ? 6 : 2;
        field();
    }
    for (U i = 0; valid && i < count; ++i) {
        pos = ((pos + 3) & ~size_t(3)) + (extended ? 24 : 18);
        field();
        field();
        U extra = word();
        if (extra) pos += extended ? extra : extra - 2;
    }
    if (!valid || pos > limit || va + pos > 0x100000000ULL) return {};
    std::vector<BYTE> data(pos);
    if (!mem.ReadBytes(va, data.data(), pos)) return {};
    return data;
}

size_t HostReadableBytes(const BYTE* bytes, size_t cap) {
    if (!bytes) return 0;
    constexpr DWORD kReadable = PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY |
                                PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE |
                                PAGE_EXECUTE_WRITECOPY;
    size_t total = 0;
    uintptr_t address = reinterpret_cast<uintptr_t>(bytes);
    while (total < cap) {
        MEMORY_BASIC_INFORMATION info{};
        if (VirtualQuery(reinterpret_cast<LPCVOID>(address), &info, sizeof info) != sizeof info ||
            info.State != MEM_COMMIT || (info.Protect & (PAGE_GUARD | PAGE_NOACCESS)) != 0 ||
            (info.Protect & kReadable) == 0)
            break;
        const uintptr_t regionEnd = reinterpret_cast<uintptr_t>(info.BaseAddress) + info.RegionSize;
        if (regionEnd <= address) break;
        const uintptr_t chunk = std::min<uintptr_t>(
            regionEnd - address, static_cast<uintptr_t>(cap - total));
        if (!chunk || address > UINTPTR_MAX - chunk) break;
        total += static_cast<size_t>(chunk);
        address += chunk;
    }
    return total;
}

size_t HostDialogTemplateSize(const BYTE* bytes) {
    if (!bytes) return 0;
    const size_t limit = HostReadableBytes(bytes, 16u << 20);
    if (limit < 4) return 0;
    WORD signature{};
    std::memcpy(&signature, bytes + 2, sizeof signature);
    const bool extended = signature == 0xFFFF;
    const size_t header = extended ? 26 : 18;
    if (limit < header) return 0;

    size_t pos = header;
    bool valid = true;
    auto word = [&]() -> WORD {
        WORD value{};
        if (!valid || pos > limit || limit - pos < sizeof value) {
            valid = false;
            return value;
        }
        std::memcpy(&value, bytes + pos, sizeof value);
        pos += sizeof value;
        return value;
    };
    auto field = [&]() {
        WORD value = word();
        if (!valid) return;
        if (value == 0xFFFF) {
            (void)word();
            return;
        }
        while (value) {
            value = word();
            if (!valid) return;
        }
    };

    DWORD style{};
    WORD count{};
    if (extended) {
        std::memcpy(&style, bytes + 12, sizeof style);
        std::memcpy(&count, bytes + 16, sizeof count);
    } else {
        std::memcpy(&style, bytes, sizeof style);
        std::memcpy(&count, bytes + 8, sizeof count);
    }

    field();
    field();
    field();
    if (style & DS_SETFONT) {
        const size_t skip = extended ? 6 : 2;
        if (!valid || pos > limit || skip > limit - pos) return header;
        pos += skip;
        field();
    }
    for (U i = 0; valid && i < count; ++i) {
        if (pos > limit) return header;
        pos = (pos + 3) & ~size_t(3);
        const size_t item = extended ? 24 : 18;
        if (pos > limit || item > limit - pos) return header;
        pos += item;
        field();
        field();
        const WORD extra = word();
        if (!valid) return header;
        if (!extended && extra != 0 && extra < 2) return header;
        const size_t skip = extended ? size_t(extra) : size_t(extra ? extra - 2 : 0);
        if (skip > limit - pos) return header;
        pos += skip;
    }
    return valid && pos >= header && pos <= limit ? pos : header;
}

struct Page32 {
    U size, flags, instance, resource, icon, title, proc, param, callback, refParent;
};
struct Sheet32 {
    U size, flags, parent, instance, icon, caption, count, start, pages, callback;
};
static_assert(sizeof(Page32) == 40 && sizeof(Sheet32) == 40);

struct PageData {
    Page32 page{};
    U va{};
    std::vector<BYTE> bytes;
    std::wstring title;
    bool creating = true;
    bool released = false;
    GuestMemory* refMemory{};
    ~PageData() {
        U ignored{};
        if (refMemory)
            refMemory->Atomic32(page.refParent, GuestMemory::AtomicOp::Decrement, 0, 0, ignored);
    }
};

// comctl32 retains indirect templates until PSPCB_RELEASE, including modeless sheets.
UINT CALLBACK PageEvent(HWND hwnd, UINT event, LPPROPSHEETPAGEW host) {
    auto data = reinterpret_cast<PageData*>(host->lParam);
    auto ctx = ThreadGuiContext::current;
    U result = 1;
    if (ctx && (data->page.flags & PSP_USECALLBACK) && data->page.callback)
        ctx->cpu.CallGuest(data->page.callback, {ToGuestHandle(hwnd), event, data->va}, &result);
    if (event == PSPCB_RELEASE) {
        if (data->creating) data->released = true;
        else delete data;
    }
    return result;
}

INT_PTR CALLBACK PageDialog(HWND hwnd, UINT msg, WPARAM w, LPARAM l) {
    auto ctx = ThreadGuiContext::current;
    if (!ctx) return FALSE;
    auto& g = ctx->gui;
    U proc{}, param = U(l);
    {
        std::lock_guard lock(g.gui_mutex);
        if (msg == WM_INITDIALOG) {
            auto host = reinterpret_cast<const PROPSHEETPAGEW*>(l);
            auto data = reinterpret_cast<PageData*>(host->lParam);
            auto& info = g.windows[hwnd];
            info.dialog = data->page.proc;
            info.instance = data->page.instance;
            param = data->va;
        }
        auto it = g.windows.find(hwnd);
        if (it == g.windows.end()) return FALSE;
        proc = it->second.dialog;
    }
    // PSHNOTIFY adds one LPARAM to the 12-byte CE NMHDR.
    U scratch{};
    if (msg == WM_NOTIFY && l) {
        auto hdr = reinterpret_cast<const NMHDR*>(l);
        U notify[] = {ToGuestHandle(hdr->hwndFrom), U(hdr->idFrom), hdr->code, 0};
        if (hdr->code <= PSN_FIRST && hdr->code >= PSN_LAST)
            notify[3] = U(reinterpret_cast<const PSHNOTIFY*>(l)->lParam);
        scratch = g.hle.Heap().Alloc(sizeof notify, false);
        if (!scratch) return FALSE;
        g.mem.WriteBytes(scratch, notify, sizeof notify);
        param = scratch;
    }
    U result{};
    if (proc) ctx->cpu.CallGuest(proc, {ToGuestHandle(hwnd), msg, U(w), param}, &result);
    if (scratch) g.hle.Heap().Free(scratch);
    if (msg == WM_NCDESTROY) {
        std::lock_guard lock(g.gui_mutex);
        g.windows.erase(hwnd);
    }
    return int32_t(result);
}

thread_local U sheetCallback{};
int CALLBACK SheetEvent(HWND hwnd, UINT event, LPARAM param) {
    auto ctx = ThreadGuiContext::current;
    U result{};
    if (!ctx || !sheetCallback) return int(result);

    U guestParam = event == PSCB_PRECREATE ? 0u : U(param);
    U scratch{};
    BYTE* hostTemplate{};
    size_t templateSize{};
    if (event == PSCB_PRECREATE && param) {
        hostTemplate = reinterpret_cast<BYTE*>(param);
        templateSize = HostDialogTemplateSize(hostTemplate);
        if (templateSize) {
            scratch = ctx->gui.hle.Heap().Alloc(U(templateSize), false);
            if (scratch && ctx->gui.mem.WriteBytes(scratch, hostTemplate, templateSize))
                guestParam = scratch;
            else if (scratch) {
                ctx->gui.hle.Heap().Free(scratch);
                scratch = 0;
            }
        }
    }

    ctx->cpu.CallGuest(sheetCallback, {ToGuestHandle(hwnd), event, guestParam}, &result);

    if (scratch) {
        ctx->gui.mem.ReadBytes(scratch, hostTemplate, templateSize);
        ctx->gui.hle.Heap().Free(scratch);
    }
    return int(result);
}

struct PageTable {
    std::mutex mutex;
    U next = 0x74000000;
    std::map<U, HPROPSHEETPAGE> pages;
    std::map<std::pair<U, U>, HICON> icons;
    HICON SmallIcon(GuestMemory& mem, U base, U name) {
        auto group = FindGuestResource(mem, base, name, 14);
        if (!group || group->size < 20 || group->size > 6 + 14 * 65535) return nullptr;
        std::lock_guard lock(mutex);
        auto key = std::make_pair(base, group->data_va);
        if (auto it = icons.find(key); it != icons.end()) return it->second;
        std::vector<BYTE> dir(group->size);
        if (!mem.ReadBytes(group->data_va, dir.data(), dir.size())) return nullptr;
        U count = dir[4] | (U(dir[5]) << 8);
        if (!count || 6 + count * 14 > dir.size()) return nullptr;
        int cx = GetSystemMetrics(SM_CXSMICON), cy = GetSystemMetrics(SM_CYSMICON);
        int id = LookupIconIdFromDirectoryEx(dir.data(), TRUE, cx, cy, 0);
        if (!id) return nullptr;
        auto image = FindGuestResource(mem, base, U(id), 3);
        if (!image || !image->size || image->size > (16u << 20)) return nullptr;
        std::vector<BYTE> bytes(image->size);
        if (!mem.ReadBytes(image->data_va, bytes.data(), bytes.size())) return nullptr;
        auto icon = CreateIconFromResourceEx(bytes.data(), image->size, TRUE, 0x30000, cx, cy, 0);
        if (icon) icons.emplace(key, icon);
        return icon;
    }
    ~PageTable() {
        for (auto& entry : pages) DestroyPropertySheetPage(entry.second);
        for (auto& entry : icons) DestroyIcon(entry.second);
    }
};

struct Entry {
    bool binary{};
    std::wstring text;
    std::vector<BYTE> data;
};
struct MruList {
    U maximum, flags;
    std::vector<Entry> entries;
};
struct MruTable {
    std::mutex mutex;
    U next = 0x74100000;
    std::map<U, MruList> lists;
};

bool ReadAcp(GuestMemory& mem, U va, std::wstring& text) {
    std::string bytes;
    for (U i = 0; i < (1u << 20) && va + i >= va; ++i) {
        char c{};
        if (!mem.ReadBytes(va + i, &c, 1)) return false;
        if (!c) {
            int n = MultiByteToWideChar(CP_ACP, 0, bytes.c_str(), -1, nullptr, 0);
            if (!n) return false;
            text.resize(n);
            MultiByteToWideChar(CP_ACP, 0, bytes.c_str(), -1, text.data(), n);
            text.pop_back();
            return true;
        }
        bytes.push_back(c);
    }
    return false;
}

struct ArrayView {
    U base{}, width{};
    int count{};
    bool pointers{};
    bool Load(GuestMemory& mem, U h, bool dpa) {
        pointers = dpa;
        int capacity{};
        if (dpa) {
            auto a = ReadGui<GuestDpaHeader>(mem, h);
            base = a.items_va;
            width = 4;
            count = a.count;
            capacity = a.alloc;
            if (!a.grow) return false;
        } else {
            auto a = ReadGui<GuestDsaHeader>(mem, h);
            if (a.item_size <= 0) return false;
            base = a.data_va;
            width = U(a.item_size);
            count = a.count;
            capacity = a.alloc;
        }
        return h && count >= 0 && count <= capacity && (!count || base) &&
               base + uint64_t(width) * count <= 0x100000000ULL;
    }
    U Item(GuestMemory& mem, int i) const {
        U va = base + U(i) * width;
        return pointers ? ReadGui<U>(mem, va) : va;
    }
};
} // namespace

void MinimalHle::RegisterCommCtrlExt() {
    auto& g = *gui_;
    const U commctrl = loader_.FindModule(L"commctrl.dll");
    auto reg = [this, &g, commctrl](uint16_t ordinal, const char* name, auto fn, uint16_t core = 0) {
        auto handler = [&g, api = BindApi(fn)](GuestCpu& cpu) { WithGuiContext(g, cpu, api); };
        if (commctrl) loader_.RegisterFunction(commctrl, ordinal, name, handler);
        if (core) loader_.RegisterFunction(GuestLoader::kCore, core, name, handler);
    };
    reg(13, "IsCommandBarMessage", [this](U bar, U va) {
        U raw[7]{};
        if (!bar || !mem_.ReadBytes(va, raw, sizeof raw)) return false;
        MSG msg{};
        msg.hwnd = Win(raw[0]);
        msg.message = raw[1];
        msg.wParam = raw[2];
        msg.lParam = int32_t(raw[3]);
        msg.time = raw[4];
        msg.pt = {LONG(raw[5]), LONG(raw[6])};
        return IsDialogMessageW(Win(bar), &msg) != FALSE;
    });
    reg(14, "CreateUpDownControl", [](U style, int x, int y, int cx, int cy, U parent,
                                      int id, U, U buddy, int upper, int lower, int pos) {
        InitClasses(ICC_UPDOWN_CLASS);
        return ToGuestHandle(::CreateUpDownControl(style, x, y, cx, cy, Win(parent), id,
                                                   Instance(), Win(buddy), upper, lower, pos));
    });
    auto toolbar = [this](U parent, U style, U id, int images, U inst, U bitmap, U va,
                          int count, int dx, int dy, int bx, int by, U) -> U {
        InitClasses(ICC_BAR_CLASSES);
        struct Button32 {
            int image, command;
            BYTE state, style, reserved[2];
            U data, string;
        };
        static_assert(sizeof(Button32) == 20);
        if (count < 0 || count > 65536 || va + size_t(count) * 20 > 0x100000000ULL) return 0;
        std::vector<TBBUTTON> buttons(count);
        std::vector<std::wstring> strings(count);
        for (int i = 0; i < count; ++i) {
            Button32 src{};
            if (!mem_.ReadBytes(va + U(i) * 20, &src, sizeof src)) return 0;
            auto& b = buttons[i];
            b.iBitmap = src.image;
            b.idCommand = src.command;
            b.fsState = src.state;
            b.fsStyle = src.style;
            b.bReserved[0] = src.reserved[0];
            b.bReserved[1] = src.reserved[1];
            b.dwData = src.data;
            b.iString = int32_t(src.string);
            if (src.string >= 65536 && src.string != UINT32_MAX) {
                strings[i] = ReadWide(mem_, src.string);
                b.iString = reinterpret_cast<INT_PTR>(strings[i].c_str());
            }
        }
        HBITMAP bmp{};
        UINT_PTR image = bitmap;
        if (inst && inst != UINT32_MAX) {
            bmp = LoadGuestDibResource(mem_, ModuleBase(inst), bitmap, true);
            if (!bmp) return 0;
            image = reinterpret_cast<UINT_PTR>(bmp);
        }
        HWND h = ::CreateToolbarEx(Win(parent), style, id, images,
            inst == UINT32_MAX ? HINST_COMMCTRL : nullptr, image, buttons.data(), count,
            dx, dy, bx, by, sizeof(TBBUTTON));
        if (bmp) {
            if (h) gui_->RetainToolbarBitmap(h, bmp);
            else DeleteObject(bmp);
        }
        return ToGuestHandle(h);
    };
    reg(15, "CreateToolbar", [toolbar](U parent, U style, U id, int images, U inst, U bitmap,
                                      U buttons, int count, U, U, U, U) {
        return toolbar(parent, style, id, images, inst, bitmap, buttons, count, 0, 0, 0, 0, 20);
    });
    reg(16, "CreateToolbarEx", toolbar);

    auto table = std::make_shared<PageTable>();
    auto title = [this](U base, U value) {
        if (!value) return std::wstring{};
        return value < 65536 ? LoadGuestString(mem_, base, value).value_or(L"") : ReadWide(mem_, value);
    };
    auto createPage = [this, title, table](U va, U& size) -> HPROPSHEETPAGE {
        auto data = std::make_unique<PageData>();
        auto& p = data->page;
        if (!va || !mem_.ReadBytes(va, &p, sizeof p) || p.size < sizeof p ||
            p.size > 65536 || !p.resource) return nullptr;
        size = p.size;
        data->va = va;
        U base = ModuleBase(p.instance);
        if (p.flags & PSP_DLGINDIRECT) {
            data->bytes = DialogBytes(mem_, p.resource, UINT32_MAX);
        } else {
            auto res = FindGuestResource(mem_, base, p.resource, 5);
            if (!res) return nullptr;
            data->bytes = DialogBytes(mem_, res->data_va, res->size);
        }
        if (data->bytes.empty()) return nullptr;
        PROPSHEETPAGEW host{};
        host.dwSize = sizeof host;
        host.dwFlags = (p.flags & ~(PSP_USEREFPARENT | PSP_USEICONID | PSP_USEHEADERTITLE |
                                    PSP_USEHEADERSUBTITLE | PSP_USEFUSIONCONTEXT)) |
                       PSP_DLGINDIRECT | PSP_USECALLBACK;
        host.hInstance = Instance();
        host.pResource = reinterpret_cast<LPCDLGTEMPLATE>(data->bytes.data());
        if (p.flags & PSP_USEHICON) host.hIcon = ToHostHandle<HICON>(p.icon);
        else if (p.flags & PSP_USEICONID) {
            host.hIcon = table->SmallIcon(mem_, base, p.icon);
            if (host.hIcon) host.dwFlags |= PSP_USEHICON;
        }
        U ignored{};
        if ((p.flags & PSP_USEREFPARENT) && p.refParent &&
            mem_.Atomic32(p.refParent, GuestMemory::AtomicOp::Increment, 0, 0, ignored))
            data->refMemory = &mem_;
        if (p.flags & PSP_USETITLE) {
            data->title = title(base, p.title);
            host.pszTitle = data->title.c_str();
        }
        host.pfnDlgProc = PageDialog;
        host.pfnCallback = PageEvent;
        host.lParam = reinterpret_cast<LPARAM>(data.get());
        auto page = ::CreatePropertySheetPageW(&host);
        data->creating = false;
        if (page && !data->released) data.release();
        return page;
    };
    reg(19, "CreatePropertySheetPageW", [table, createPage](U va) -> U {
        U size{};
        auto page = createPage(va, size);
        if (!page) return 0;
        {
            std::lock_guard lock(table->mutex);
            if (table->next < 0x740fffff) {
                U key = ++table->next;
                table->pages.emplace(key, page);
                return key;
            }
        }
        DestroyPropertySheetPage(page);
        return 0;
    });
    reg(20, "DestroyPropertySheetPage", [table](U id) {
        HPROPSHEETPAGE page{};
        {
            std::lock_guard lock(table->mutex);
            auto node = table->pages.extract(id);
            if (node.empty()) return false;
            page = node.mapped();
        }
        return ::DestroyPropertySheetPage(page) != FALSE;
    });
    reg(18, "PropertySheetW", [this, table, createPage, title](U va) -> int32_t {
        Sheet32 s{};
        if (!va || !mem_.ReadBytes(va, &s, sizeof s) || s.size < sizeof s ||
            !s.pages || !s.count || s.count > MAXPROPPAGES) return -1;
        std::vector<HPROPSHEETPAGE> pages;
        pages.reserve(s.count);
        if (s.flags & PSH_PROPSHEETPAGE) {
            for (U i = 0; i < s.count; ++i) {
                U size{};
                auto page = createPage(s.pages, size);
                if (!page) {
                    for (auto h : pages) DestroyPropertySheetPage(h);
                    return -1;
                }
                pages.push_back(page);
                s.pages += size;
            }
        } else {
            std::vector<U> keys(s.count);
            if (!mem_.ReadBytes(s.pages, keys.data(), s.count * 4)) return -1;
            std::lock_guard lock(table->mutex);
            for (U key : keys) {
                auto it = table->pages.find(key);
                if (it == table->pages.end() ||
                    std::find(pages.begin(), pages.end(), it->second) != pages.end()) return -1;
                pages.push_back(it->second);
            }
            // The native sheet takes ownership of all supplied page handles.
            for (U key : keys) table->pages.erase(key);
        }
        PROPSHEETHEADERW host{};
        host.dwSize = sizeof host;
        host.dwFlags = s.flags & ~(PSH_PROPSHEETPAGE | PSH_USEICONID | 0x2000u);
        host.hwndParent = Win(s.parent);
        host.hInstance = Instance();
        U base = ModuleBase(s.instance);
        if (s.flags & PSH_USEHICON) host.hIcon = ToHostHandle<HICON>(s.icon);
        else if (s.flags & PSH_USEICONID) {
            host.hIcon = table->SmallIcon(mem_, base, s.icon);
            if (host.hIcon) host.dwFlags |= PSH_USEHICON;
        }
        auto caption = title(base, s.caption);
        host.pszCaption = caption.c_str();
        host.nPages = s.count;
        host.phpage = pages.data();
        std::wstring start;
        if (s.flags & PSH_USEPSTARTPAGE) {
            start = title(base, s.start);
            host.pStartPage = start.c_str();
        } else host.nStartPage = s.start;
        U previous = sheetCallback;
        sheetCallback = s.callback;
        if (s.flags & PSH_USECALLBACK) host.pfnCallback = SheetEvent;
        auto result = ::PropertySheetW(&host);
        sheetCallback = previous;
        return int32_t(result);
    });

    auto draw = [&g](U handle, U va, auto fn) -> int {
        RECT rect{};
        if (!handle || !g.mem.ReadBytes(va, &rect, sizeof rect)) return 0;
        HDC dc = Dc(handle);
        g.SyncDcToHost(dc);
        int result = fn(dc, rect);
        g.SyncDcToGuest(dc);
        return result;
    };
    reg(21, "DrawStatusTextW", [this, draw](U dc, U va, U text, U flags) {
        draw(dc, va, [&](HDC h, RECT& rect) {
            ::DrawStatusTextW(h, &rect, ReadWide(mem_, text).c_str(), flags);
            return 1;
        });
    });
    reg(22, "InvertRect", [draw](U dc, U va) {
        return draw(dc, va, [](HDC h, RECT& rect) { return ::InvertRect(h, &rect); });
    }, 1770);
    reg(33, "Str_SetPtrW", [this](U dest, U src) {
        U old{}, copy{};
        if (!dest || !mem_.ReadBytes(dest, &old, 4)) return false;
        if (src) {
            auto value = ReadWide(mem_, src);
            U bytes = U((value.size() + 1) * 2);
            copy = heap_.Alloc(bytes, false);
            if (!copy) return false;
            if (!mem_.WriteBytes(copy, value.c_str(), bytes)) {
                heap_.Free(copy);
                return false;
            }
        }
        if (!mem_.WriteBytes(dest, &copy, 4)) {
            if (copy) heap_.Free(copy);
            return false;
        }
        if (old) heap_.Free(old);
        return true;
    });
    reg(35, "CenterWindow", [&g](U handle) {
        HWND h = Win(handle), parent = GetParent(h);
        RECT r{}, area{};
        if (!GetWindowRect(h, &r)) return false;
        if (parent && (GetWindowLongW(h, GWL_STYLE) & WS_CHILD)) {
            if (!GetClientRect(parent, &area)) return false;
        } else if (!parent || !GetWindowRect(parent, &area)) {
            int width{}, height{};
            if (g.VirtualScreen(width, height)) area = {0, 0, width, height};
            else if (!SystemParametersInfoW(SPI_GETWORKAREA, 0, &area, 0)) return false;
        }
        int x = area.left + (area.right - area.left - (r.right - r.left)) / 2;
        int y = area.top + (area.bottom - area.top - (r.bottom - r.top)) / 2;
        return SetWindowPos(h, nullptr, x, y, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE) != FALSE;
    });
    reg(76, "ListView_SetItemSpacing", [](U h, int x, int y) {
        return U(SendMessageW(Win(h), LVM_SETICONSPACING, 0, MAKELPARAM(x, y)));
    });
    reg(79, "SHDrawGradient", [draw](U dc, U va, U from, U to, U flags) {
        return draw(dc, va, [&](HDC h, RECT& r) { return Gradient(h, &r, from, to, flags); });
    });
    reg(80, "SHCreateDefaultGradient", [draw](U dc, U va, U flags) {
        return draw(dc, va, [&](HDC h, RECT& r) {
            return Gradient(h, &r, GetSysColor(COLOR_ACTIVECAPTION),
                            GetSysColor(COLOR_GRADIENTACTIVECAPTION), flags);
        });
    });
    reg(81, "SHDrawText", [this, draw](U dc, U text, int count, U va, U flags) {
        return draw(dc, va, [&](HDC h, RECT& rect) {
            if (!text || count < -1 || count > (1 << 22)) return 0;
            std::wstring value;
            if (count == -1) value = ReadWide(mem_, text);
            else {
                value.resize(count);
                if (!mem_.ReadBytes(text, value.data(), size_t(count) * 2)) return 0;
            }
            if (flags & DT_MODIFYSTRING) value.resize(value.size() + 4);
            int result = DrawTextW(h, value.data(), count, &rect, flags);
            if (flags & DT_CALCRECT) mem_.WriteBytes(va, &rect, sizeof rect);
            if (flags & DT_MODIFYSTRING) mem_.WriteBytes(text, value.data(), (wcslen(value.c_str()) + 1) * 2);
            return result;
        });
    });
    reg(82, "SHSetSysColors", [](GuestCpu& cpu, int count, U indices, U colors) {
        if (count >= 0 && (!count || (indices && colors))) return true;
        cpu.SetLastError(ERROR_INVALID_PARAMETER);
        return false;
    });
    reg(83, "SHSetSystemMetrics", [](GuestCpu& cpu, int, int) {
        cpu.SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
        return false;
    });

    auto alias = [](LPCWSTR base, LPCWSTR name) {
        return [base, name]() {
            WNDCLASSW wc{};
            if (GetClassInfoW(Instance(), name, &wc)) return true;
            if (!GetClassInfoW(nullptr, base, &wc)) return false;
            wc.hInstance = Instance();
            wc.lpszClassName = name;
            wc.style |= CS_GLOBALCLASS;
            return RegisterClassW(&wc) != 0 || GetLastError() == ERROR_CLASS_ALREADY_EXISTS;
        };
    };
    auto init = [](U mask) { return [mask]() { return InitClasses(mask); }; };
    reg(34, "Header_Init", init(ICC_LISTVIEW_CLASSES));
    reg(49, "ListView_Init", init(ICC_LISTVIEW_CLASSES));
    reg(55, "IsCapEditAvailable", []() { return 1; });
    reg(63, "TV_Init", init(ICC_TREEVIEW_CLASSES));
    reg(64, "InitCapEdit", alias(L"EDIT", L"CAPEDIT"));
    reg(65, "InitDateClasses", init(ICC_DATE_CLASSES));
    reg(66, "InitProgressClass", init(ICC_PROGRESS_CLASS));
    reg(67, "InitReBarClass", init(ICC_COOL_CLASSES));
    reg(68, "InitSBEdit", alias(L"EDIT", L"SBEDIT"));
    reg(69, "InitStatusClass", init(ICC_BAR_CLASSES));
    reg(70, "InitTTButton", alias(L"BUTTON", L"TTBUTTON"));
    reg(71, "InitTTStatic", alias(L"STATIC", L"TTSTATIC"));
    reg(72, "InitToolTipsClass", init(ICC_BAR_CLASSES));
    reg(73, "InitToolbarClass", init(ICC_BAR_CLASSES));
    reg(74, "InitTrackBar", init(ICC_BAR_CLASSES));
    reg(75, "InitUpDownClass", init(ICC_UPDOWN_CLASS));
    reg(0, "InitAnimateClass", init(ICC_ANIMATE_CLASS));
    reg(0, "InitLabelEditClass", alias(L"EDIT", L"LABELEDIT"));
    reg(0, "Tab_Init", init(ICC_TAB_CLASSES));
    reg(0, "InitBoxSelectClass", alias(L"STATIC", L"BOXSELECT"));
    reg(0, "StrToIntW", [this](U va) { return va ? wcstol(ReadWide(mem_, va).c_str(), nullptr, 10) : 0L; });
    reg(0, "DoReaderMode", [](U) {});

    reg(54, "DPA_Grow", [this](U h, int need) {
        GuestDpaHeader a{};
        if (!h || need < 0 || !mem_.ReadBytes(h, &a, sizeof a) ||
            a.count < 0 || a.alloc < a.count || a.grow <= 0) return false;
        if (need <= a.alloc) return true;
        uint64_t capacity = (uint64_t(need) + a.grow - 1) / a.grow * a.grow;
        if (capacity > UINT32_MAX / 4) return false;
        U bytes = U(capacity * 4);
        a.items_va = a.items_va ? heap_.ReAlloc(a.items_va, bytes, true) : heap_.Alloc(bytes, true);
        if (!a.items_va) return false;
        a.alloc = int(capacity);
        if (a.grow < 256) a.grow = std::min(256, a.grow * 2);
        return mem_.WriteBytes(h, &a, sizeof a);
    }, 1847);

    auto range = [this](U h, int first, int count, U source) {
        ArrayView a;
        if (!a.Load(mem_, h, false) || first < 0 || count < 0 || count > INT_MAX - first) return false;
        if (!count) return true;
        size_t bytes = size_t(count) * a.width;
        if (!source || bytes > (256u << 20) || size_t(first + count) * a.width > UINT32_MAX) return false;
        // Snapshot before growth in case the supplied range aliases the DSA.
        std::vector<BYTE> items(bytes);
        if (!mem_.ReadBytes(source, items.data(), bytes)) return false;
        if (first + count > a.count) {
            // SetItem reserves space and clears the gap before the last item.
            U last = heap_.Alloc(a.width);
            if (!last) return false;
            bool ok = mem_.WriteBytes(last, items.data() + bytes - a.width, a.width) &&
                      GuestDsaSetItem(mem_, heap_, h, first + count - 1, last);
            heap_.Free(last);
            if (!ok) return false;
            if (!a.Load(mem_, h, false)) return false;
        }
        return mem_.WriteBytes(a.base + U(first) * a.width, items.data(), bytes);
    };
    reg(58, "DSA_SetRange", range);
    reg(46, "DSA_Clone", [this, range](U h) -> U {
        ArrayView a;
        if (!a.Load(mem_, h, false)) return 0;
        U copy = GuestDsaCreate(mem_, heap_, int(a.width), ReadGui<GuestDsaHeader>(mem_, h).grow);
        if (copy && !range(copy, 0, a.count, a.base)) {
            GuestDsaDestroy(mem_, heap_, copy);
            return 0;
        }
        return copy;
    }, 1853);

    auto enumerate = [this](bool dpa, bool destroy) {
        return [this, dpa, destroy](GuestCpu& cpu, U h, U callback, U data) {
            ArrayView a;
            if (!a.Load(mem_, h, dpa)) return;
            for (int i = 0; callback && i < a.count; ++i) {
                U result{};
                U item = dpa ? GuestDpaGetPtr(mem_, h, i) : GuestDsaGetItemPtr(mem_, h, i);
                if (cpu.CallGuest(callback, {item, data}, &result) != StopReason::ReturnSentinel ||
                    !result) break;
            }
            if (destroy) {
                if (dpa) GuestDpaDestroy(mem_, heap_, h);
                else GuestDsaDestroy(mem_, heap_, h);
            }
        };
    };
    reg(56, "DPA_DestroyCallback", enumerate(true, true), 1843);
    reg(47, "DSA_DestroyCallback", enumerate(false, true), 1857);
    reg(48, "DSA_EnumCallback", enumerate(false, false), 1858);

    auto search = [this](bool dpa) {
        return [this, dpa](GuestCpu& cpu, U h, U key, int start, U cmp, U param, U flags) {
            ArrayView a;
            if (!cmp || !a.Load(mem_, h, dpa)) return -1;
            auto compare = [&](int i, U& result) {
                return cpu.CallGuest(cmp, {key, a.Item(mem_, i), param}, &result) == StopReason::ReturnSentinel;
            };
            U result{};
            if (!(flags & DPAS_SORTED)) {
                for (int i = std::max(0, start); i < a.count; ++i) {
                    if (!compare(i, result)) return -1;
                    if (!result) return i;
                }
                return -1;
            }
            int lo = 0, hi = a.count;
            bool insert = (flags & (DPAS_INSERTBEFORE | DPAS_INSERTAFTER)) != 0;
            bool after = (flags & DPAS_INSERTAFTER) && !(flags & DPAS_INSERTBEFORE);
            while (lo < hi) {
                int mid = lo + (hi - lo) / 2;
                if (!compare(mid, result)) return -1;
                if (!result && !insert) return mid;
                if (int32_t(result) > 0 || (!result && after)) lo = mid + 1;
                else hi = mid;
            }
            return insert ? lo : -1;
        };
    };
    reg(59, "DPA_Search", search(true), 1849);
    reg(45, "DSA_Search", search(false), 1863);

    auto sort = [this](bool dpa) {
        return [this, dpa](GuestCpu& cpu, U h, U cmp, U param) {
            ArrayView a;
            if (!cmp || !a.Load(mem_, h, dpa)) return false;
            if (a.count < 2) return true;
            size_t n = size_t(a.count), bytes = n * a.width;
            if (bytes > (256u << 20) || n > (1u << 24)) return false;
            // Merge indices so guest comparators always see the original guest addresses.
            // A bounded merge also permits aborting immediately on a failed callback.
            std::vector<int> order(n), next(n);
            std::iota(order.begin(), order.end(), 0);
            for (size_t run = 1; run < n; run *= 2) {
                for (size_t left = 0; left < n; left += 2 * run) {
                    size_t mid = std::min(left + run, n), end = std::min(mid + run, n);
                    size_t i = left, j = mid;
                    for (size_t k = left; k < end; ++k) {
                        U result{};
                        if (i < mid && j < end &&
                            cpu.CallGuest(cmp, {a.Item(mem_, order[i]), a.Item(mem_, order[j]), param},
                                          &result) != StopReason::ReturnSentinel) return false;
                        next[k] = j == end || (i < mid && int32_t(result) <= 0) ? order[i++] : order[j++];
                    }
                }
                order.swap(next);
            }
            ArrayView current;
            if (!current.Load(mem_, h, dpa) || current.base != a.base ||
                current.count != a.count || current.width != a.width) return false;
            std::vector<BYTE> sorted(bytes);
            for (size_t i = 0; i < n; ++i)
                if (!mem_.ReadBytes(a.base + U(order[i]) * a.width, sorted.data() + i * a.width,
                                    a.width)) return false;
            return mem_.WriteBytes(a.base, sorted.data(), bytes);
        };
    };
    reg(52, "DPA_Sort", sort(true), 1851);
    reg(57, "DSA_Sort", sort(false), 1866);

    auto mru = std::make_shared<MruTable>();
    auto createList = [this, mru](U va) -> U {
        // Only the common 16-byte prefix of MRUINFOA/W is required for in-memory lists.
        struct Info { U size, maximum, flags, key; } info{};
        if (!va || !mem_.ReadBytes(va, &info, sizeof info) ||
            info.size < sizeof info || !info.maximum) return 0;
        std::lock_guard lock(mru->mutex);
        U id = ++mru->next;
        mru->lists.emplace(id, MruList{info.maximum, info.flags, {}});
        return id;
    };
    reg(0, "CreateMRUListW", createList);
    reg(0, "CreateMRUListA", createList);
    reg(0, "FreeMRUList", [mru](U id) {
        std::lock_guard lock(mru->mutex);
        return U(mru->lists.erase(id));
    });
    reg(0, "DelMRUString", [mru](U id, U index) {
        std::lock_guard lock(mru->mutex);
        auto it = mru->lists.find(id);
        if (it == mru->lists.end() || index >= it->second.entries.size()) return false;
        auto& entries = it->second.entries;
        entries.erase(entries.begin() + index);
        return true;
    });

    auto update = [this, mru](U id, U va, U bytes, U slot, bool add, bool binary, bool ansi) {
        int result = -1;
        if (!add && slot) mem_.WriteBytes(slot, &result, 4);
        std::lock_guard lock(mru->mutex);
        auto it = mru->lists.find(id);
        if (it == mru->lists.end()) return -1;
        auto& list = it->second;
        Entry item;
        item.binary = binary;
        if (binary) {
            if ((!va && bytes) || bytes > (128u << 20)) return -1;
            item.data.resize(bytes);
            if (bytes && !mem_.ReadBytes(va, item.data.data(), bytes)) return -1;
        } else {
            if (!va) return -1;
            if (!ansi) item.text = ReadWide(mem_, va);
            else if (!ReadAcp(mem_, va, item.text)) return -1;
        }
        auto& entries = list.entries;
        if (!add || !binary) {
            auto found = std::find_if(entries.begin(), entries.end(), [&](const Entry& e) {
                return e.binary == binary && (binary ? e.data == item.data :
                                                !_wcsicmp(e.text.c_str(), item.text.c_str()));
            });
            if (!add) {
                if (found != entries.end()) result = int(found - entries.begin());
                if (slot) mem_.WriteBytes(slot, &result, 4);
                return result;
            }
            if (found != entries.end()) entries.erase(found);
        }
        entries.insert(entries.begin(), std::move(item));
        if (entries.size() > list.maximum) entries.pop_back();
        return 0;
    };
    reg(0, "AddMRUStringW", [update](U id, U p) { return update(id, p, 0, 0, true, false, false); });
    reg(0, "AddMRUStringA", [update](U id, U p) { return update(id, p, 0, 0, true, false, true); });
    reg(0, "AddMRUData", [update](U id, U p, U n) { return update(id, p, n, 0, true, true, false); });
    reg(0, "FindMRUStringW", [update](U id, U p, U slot) {
        return update(id, p, 0, slot, false, false, false);
    });
    reg(0, "FindMRUStringA", [update](U id, U p, U slot) {
        return update(id, p, 0, slot, false, false, true);
    });
    reg(0, "FindMRUData", [update](U id, U p, U n, U slot) {
        return update(id, p, n, slot, false, true, false);
    });

    auto enumList = [this, mru](bool ansi) {
        return [this, mru, ansi](U id, int index, U dest, U capacity) {
            std::lock_guard lock(mru->mutex);
            auto it = mru->lists.find(id);
            if (it == mru->lists.end()) return -1;
            auto& entries = it->second.entries;
            if (index == -1) return int(entries.size());
            if (!dest || U(index) >= entries.size()) return -1;
            const auto& e = entries[index];
            if (e.binary) {
                if (capacity < e.data.size()) return -1;
                if (e.data.empty()) return 0;
                return mem_.WriteBytes(dest, e.data.data(), e.data.size()) ? int(e.data.size()) : -1;
            }
            if (!ansi) {
                size_t chars = e.text.size() + 1;
                return capacity >= chars * 2 && mem_.WriteBytes(dest, e.text.c_str(), chars * 2)
                    ? int(chars) : -1;
            }
            int n = WideCharToMultiByte(CP_ACP, 0, e.text.c_str(), -1, nullptr, 0, nullptr, nullptr);
            if (!n || U(n) > capacity) return -1;
            std::vector<char> buffer(n);
            if (!WideCharToMultiByte(CP_ACP, 0, e.text.c_str(), -1, buffer.data(), n,
                                     nullptr, nullptr)) return -1;
            return mem_.WriteBytes(dest, buffer.data(), n) ? n : -1;
        };
    };
    reg(0, "EnumMRUListW", enumList(false));
    reg(0, "EnumMRUListA", enumList(true));

    // Native controls can re-enter the MRU API while processing a message.
    auto populate = [mru](U id, U target, U pos, U first, bool menu) -> U {
        if (!target) return 0;
        std::vector<std::wstring> strings;
        {
            std::lock_guard lock(mru->mutex);
            auto it = mru->lists.find(id);
            if (it == mru->lists.end()) return 0;
            for (auto& e : it->second.entries)
                if (!e.binary) strings.push_back(e.text);
        }
        U added{};
        for (const auto& s : strings) {
            if (menu) {
                if (InsertMenuW(Menu(target), pos + added, MF_BYPOSITION | MF_STRING,
                                first + added, s.c_str())) ++added;
            } else if (SendMessageW(Win(target), CB_ADDSTRING, 0,
                                    reinterpret_cast<LPARAM>(s.c_str())) >= 0) ++added;
        }
        return added;
    };
    reg(0, "PopulateComboWithMRU", [populate](U id, U combo) {
        return populate(id, combo, 0, 0, false);
    });
    reg(0, "PopulateMenuWithMRU", [populate](U id, U menu, U pos, U first) {
        return populate(id, menu, pos, first, true);
    });
}

} // namespace wcecl
