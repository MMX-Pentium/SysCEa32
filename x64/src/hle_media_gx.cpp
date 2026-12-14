#include "hle_gui_state.h"
#include "hle_handle.h"
#include "guest_rsrc.h"
#include <mmsystem.h>
#include <mmddk.h>
#include <algorithm>
#include <cstring>

namespace wcecl {
namespace {
constexpr U maxSound = 32u << 20;

struct Display {
    HWND target{};
    U fb{}, width{240}, height{320}, top{}, rows{320};
    bool suspended{};

    void Present(GuestMemory& mem) const {
        RECT rc{};
        if (!fb || suspended || !target || !GetClientRect(target, &rc)) return;
        const U pitch = width * 2;
        const U stride = (pitch + 3) & ~3u;
        std::vector<BYTE> bits(size_t(stride) * rows);
        if (!mem.ReadBytes(fb + top * pitch, bits.data(), size_t(pitch) * rows)) return;
        // GDI requires DWORD-aligned scanlines even for odd guest widths.
        if (stride != pitch) {
            for (U i = rows - 1; i; --i)
                std::memmove(bits.data() + size_t(i) * stride, bits.data() + size_t(i) * pitch, pitch);
        }
        struct {
            BITMAPINFOHEADER header;
            DWORD masks[3];
        } info{{}, {0xf800, 0x07e0, 0x001f}};
        info.header.biSize = sizeof(BITMAPINFOHEADER);
        info.header.biWidth = LONG(width);
        info.header.biHeight = -LONG(rows);
        info.header.biPlanes = 1;
        info.header.biBitCount = 16;
        info.header.biCompression = BI_BITFIELDS;
        const int y = MulDiv(int(top), rc.bottom, int(height));
        const int end = MulDiv(int(top + rows), rc.bottom, int(height));
        if (HDC dc = GetDC(target)) {
            StretchDIBits(dc, 0, y, rc.right, end - y, 0, 0, int(width), int(rows), bits.data(),
                          reinterpret_cast<const BITMAPINFO*>(&info), DIB_RGB_COLORS, SRCCOPY);
            ReleaseDC(target, dc);
        }
    }
};

struct Gapi {
    std::mutex mutex;
    Display screen;
    bool input{};
};

struct Sound {
    std::mutex mutex;
    std::vector<BYTE> retained;
    ~Sound() {
        if (!retained.empty()) ::PlaySoundW(nullptr, nullptr, 0);
    }
};

struct Header32 {
    U data, length, recorded, user, flags, loops, next, reserved;
};
static_assert(sizeof(Header32) == 32 && offsetof(Header32, flags) == 16);
static_assert(sizeof(WAVEOUTCAPSW) == 84);
static_assert(sizeof(WAVEFORMATEX) == 18);
static_assert(sizeof(MMTIME) == 12);

struct Shadow {
    WAVEHDR hdr{};
    std::vector<BYTE> pcm;
    bool pending{};

    bool Sync(GuestMemory& mem, U va) const {
        const DWORD flags = hdr.dwFlags;
        return mem.WriteBytes(va + 16, &flags, sizeof flags);
    }
};

struct Device {
    HWAVEOUT out{};
    HWND window{};
    std::shared_ptr<void> eventOwner;
    HANDLE event{};
    std::map<U, Shadow> headers;

    void Notify(UINT msg, U id, U va = 0) const {
        if (event) SetEvent(event);
        if (window) PostMessageW(window, msg, id, va);
    }

    void Complete(GuestMemory& mem, U id) {
        for (auto& [va, s] : headers) {
            if (s.pending && (s.hdr.dwFlags & WHDR_DONE)) {
                s.pending = false;
                s.Sync(mem, va);
                Notify(MM_WOM_DONE, id, va);
            }
        }
    }

    ~Device() {
        if (!out) return;
        waveOutReset(out);
        for (auto& [va, s] : headers)
            waveOutUnprepareHeader(out, &s.hdr, sizeof s.hdr);
        waveOutClose(out);
    }
};

struct Audio {
    GuestMemory& mem;
    std::mutex mutex;
    std::map<U, Device> devices;
    U next{0x75000001};
    HANDLE wake{};
    bool stopping{};
    std::thread worker;

    explicit Audio(GuestMemory& memory) : mem(memory) {}

    // WinMM only signals an auto-reset event. Scan every queue since multiple
    // completions can coalesce, and serialize header lifetime with guest calls.
    bool Start() {
        if (worker.joinable()) return true;
        wake = CreateEventW(nullptr, FALSE, FALSE, nullptr);
        if (!wake) return false;
        try {
            worker = std::thread([this] {
                while (WaitForSingleObject(wake, INFINITE) == WAIT_OBJECT_0) {
                    std::lock_guard lock(mutex);
                    if (stopping) break;
                    for (auto& [id, d] : devices) d.Complete(mem, id);
                }
            });
        } catch (const std::system_error&) {
            CloseHandle(wake);
            wake = nullptr;
            return false;
        }
        return true;
    }

    ~Audio() {
        if (worker.joinable()) {
            {
                std::lock_guard lock(mutex);
                stopping = true;
            }
            SetEvent(wake);
            worker.join();
        }
        devices.clear();
        if (wake) CloseHandle(wake);
    }

    Device* Find(U id) {
        auto it = devices.find(id);
        return it == devices.end() ? nullptr : &it->second;
    }

    HWAVEOUT HandleOrId(U id) {
        if (auto d = Find(id)) return d->out;
        return ToHostHandle<HWAVEOUT>(id);
    }

    U Header(U op, U id, U va, U size) {
        std::lock_guard lock(mutex);
        auto d = Find(id);
        if (!d) return MMSYSERR_INVALHANDLE;
        Header32 h{};
        if (size < sizeof h || !mem.ReadBytes(va, &h, sizeof h)) return MMSYSERR_INVALPARAM;
        d->Complete(mem, id);
        auto& entries = d->headers;
        auto it = entries.find(va);
        if (op == 385 && it == entries.end()) {
            if (!h.data || !h.length || h.length > maxSound) return MMSYSERR_INVALPARAM;
            std::vector<BYTE> pcm(h.length);
            auto& s = entries[va];
            s.pcm = std::move(pcm);
            s.hdr.lpData = reinterpret_cast<LPSTR>(s.pcm.data());
            s.hdr.dwBufferLength = h.length;
            s.hdr.dwUser = h.user;
            s.hdr.dwLoops = h.loops;
            s.hdr.dwFlags = h.flags & (WHDR_BEGINLOOP | WHDR_ENDLOOP);
            U result = waveOutPrepareHeader(d->out, &s.hdr, sizeof s.hdr);
            if (!result && !s.Sync(mem, va)) {
                waveOutUnprepareHeader(d->out, &s.hdr, sizeof s.hdr);
                result = MMSYSERR_INVALPARAM;
            }
            if (result) entries.erase(va);
            return result;
        }
        if (it == entries.end()) return op == 386 ? MMSYSERR_NOERROR : WAVERR_UNPREPARED;
        auto& s = it->second;
        if (op == 386) {
            if (s.pending) return WAVERR_STILLPLAYING;
            U result = waveOutUnprepareHeader(d->out, &s.hdr, sizeof s.hdr);
            s.Sync(mem, va);
            if (!result) entries.erase(it);
            return result;
        }
        if (op == 385) return s.Sync(mem, va) ? MMSYSERR_NOERROR : MMSYSERR_INVALPARAM;
        if (s.pending) return WAVERR_STILLPLAYING;
        if (!h.length || h.length > s.pcm.size() || !mem.ReadBytes(h.data, s.pcm.data(), h.length))
            return MMSYSERR_INVALPARAM;
        s.hdr.dwBufferLength = h.length;
        s.hdr.dwLoops = h.loops;
        s.hdr.dwFlags = WHDR_PREPARED | (h.flags & (WHDR_BEGINLOOP | WHDR_ENDLOOP));
        U result = waveOutWrite(d->out, &s.hdr, sizeof s.hdr);
        s.pending = !result;
        s.Sync(mem, va);
        d->Complete(mem, id);
        return result;
    }
};
} // namespace

void MinimalHle::RegisterMediaGx() {
    const uint32_t gx = loader_.FindModule(L"gx.dll");
    auto g = std::make_shared<Gapi>();
    auto game = [this, gx](uint16_t ord, const char* name, auto fn) {
        loader_.RegisterFunction(gx, ord, name, BindApi(fn));
    };
    game(8, "GXOpenDisplay", [this, g](U hwnd, U) {
        int w{}, h{};
        RECT rc{};
        if (!gui_->VirtualScreen(w, h) && GetClientRect(Win(hwnd), &rc)) {
            w = rc.right;
            h = rc.bottom;
        }
        if (w <= 0 || h <= 0) { w = 240; h = 320; }
        const size_t bytes = size_t(w) * h * 2;
        if (bytes > 0x60000000u) return 0;
        std::lock_guard lock(g->mutex);
        U fb = mem_.Allocate(bytes, kRead | kWrite);
        if (!fb) return 0;
        if (g->screen.fb) mem_.Free(g->screen.fb);
        g->screen = {Win(hwnd), fb, U(w), U(h), 0, U(h)};
        return 1;
    });
    game(2, "GXCloseDisplay", [this, g] {
        std::lock_guard lock(g->mutex);
        if (g->screen.fb) mem_.Free(g->screen.fb);
        g->screen = {};
        return 1;
    });
    game(1, "GXBeginDraw", [g] {
        std::lock_guard lock(g->mutex);
        return g->screen.suspended ? 0u : g->screen.fb;
    });
    game(4, "GXEndDraw", [this, g] {
        Display snapshot;
        {
            std::lock_guard lock(g->mutex);
            snapshot = g->screen;
        }
        snapshot.Present(mem_);
        return 1;
    });
    // CE returns both aggregates through the hidden address in r0.
    loader_.RegisterFunction(gx, 6, "GXGetDisplayProperties", [this, g](GuestCpu& c) {
        std::lock_guard lock(g->mutex);
        const auto& s = g->screen;
        const U props[]{s.width, s.height, 2, s.width * 2, 16, 0xa0};
        mem_.WriteBytes(c.Regs()[0], props, sizeof props);
    });
    loader_.RegisterFunction(gx, 5, "GXGetDefaultKeys", [this](GuestCpu& c) {
        struct Key { SHORT vk; WORD pad; POINT pt; };
        Key keys[8]{};
        static_assert(sizeof keys == 96);
        const bool landscape = c.Regs()[1] == 3;
        keys[0].vk = landscape ? VK_LEFT : VK_UP;
        keys[1].vk = landscape ? VK_RIGHT : VK_DOWN;
        keys[2].vk = landscape ? VK_DOWN : VK_LEFT;
        keys[3].vk = landscape ? VK_UP : VK_RIGHT;
        keys[4].vk = 'Z';
        keys[5].vk = 'X';
        keys[6].vk = 'C';
        keys[7].vk = VK_RETURN;
        mem_.WriteBytes(c.Regs()[0], keys, sizeof keys);
    });
    game(9, "GXOpenInput", [g] { std::lock_guard lock(g->mutex); g->input = true; return 1; });
    game(3, "GXCloseInput", [g] { std::lock_guard lock(g->mutex); g->input = false; return 1; });
    game(12, "GXSuspend", [g] { std::lock_guard lock(g->mutex); g->screen.suspended = true; return 1; });
    game(10, "GXResume", [g] { std::lock_guard lock(g->mutex); g->screen.suspended = false; return 1; });
    game(11, "GXSetViewport", [g](U top, U rows, U, U) {
        std::lock_guard lock(g->mutex);
        auto& s = g->screen;
        s.top = top < s.height ? top : 0;
        s.rows = std::min(rows ? rows : s.height, s.height - s.top);
        return 1;
    });
    game(7, "GXIsDisplayDRAMBuffer", [] { return 1; });

    auto reg = [this](uint16_t ord, const char* name, auto fn) {
        loader_.RegisterFunction(ord, name, BindApi(fn));
    };
    auto sound = std::make_shared<Sound>();
    auto play = [this, sound](U src, U module, U flags) -> BOOL {
        std::vector<BYTE> bytes;
        std::wstring path;
        // SND_RESOURCE includes the SND_MEMORY bit.
        if (src && (flags & SND_RESOURCE) == SND_RESOURCE) {
            constexpr wchar_t type[] = L"WAVE";
            U typeVa = mem_.Allocate(sizeof type, kRead | kWrite);
            if (!typeVa) return FALSE;
            mem_.WriteBytes(typeVa, type, sizeof type);
            auto resource = FindGuestResource(mem_, ModuleBase(module), src, typeVa);
            mem_.Free(typeVa);
            if (!resource || !resource->size || resource->size > maxSound) return FALSE;
            bytes.resize(resource->size);
            if (!mem_.ReadBytes(resource->data_va, bytes.data(), bytes.size())) return FALSE;
            flags = (flags & ~U(SND_RESOURCE)) | SND_MEMORY;
        } else if (src && (flags & SND_MEMORY)) {
            U riff[2]{};
            if (!mem_.ReadBytes(src, riff, sizeof riff) || riff[0] != 0x46464952 ||
                riff[1] > maxSound - 8 || riff[1] < 4) return FALSE;
            bytes.resize(riff[1] + 8);
            if (!mem_.ReadBytes(src, bytes.data(), bytes.size())) return FALSE;
        } else if (src) {
            path = Path(src);
        }
        if (!bytes.empty()) {
            U riff[2]{};
            if (bytes.size() < 12) return FALSE;
            std::memcpy(riff, bytes.data(), sizeof riff);
            if (riff[0] != 0x46464952 || riff[1] > bytes.size() - 8 ||
                std::memcmp(bytes.data() + 8, "WAVE", 4)) return FALSE;
        }
        std::lock_guard lock(sound->mutex);
        LPCWSTR data = bytes.empty() ? path.c_str() : reinterpret_cast<LPCWSTR>(bytes.data());
        BOOL ok = src ? ::PlaySoundW(data, nullptr, flags) : ::PlaySoundW(nullptr, nullptr, 0);
        if (ok) {
            if (flags & SND_ASYNC) sound->retained = std::move(bytes);
            else sound->retained.clear();
        }
        return ok;
    };
    reg(377, "sndPlaySoundW", [play](U src, U flags) { return play(src, 0, flags); });
    reg(378, "PlaySoundW", play);

    auto audio = std::make_shared<Audio>(mem_);
    reg(379, "waveOutGetNumDevs", [] { return waveOutGetNumDevs(); });
    reg(400, "waveInGetNumDevs", [] { return waveInGetNumDevs(); });
    reg(380, "waveOutGetDevCaps", [audio](U id, U dst, U size) -> U {
        std::lock_guard lock(audio->mutex);
        WAVEOUTCAPSW caps{};
        auto d = audio->Find(id);
        UINT_PTR device = d ? reinterpret_cast<UINT_PTR>(d->out) : UINT_PTR(id);
        U result = waveOutGetDevCapsW(device, &caps, sizeof caps);
        if (!result && !audio->mem.WriteBytes(dst, &caps, std::min<size_t>(size, sizeof caps)))
            return MMSYSERR_INVALPARAM;
        return result;
    });
    auto get = [audio](auto fn, bool allowId = false) {
        return [audio, fn, allowId](U id, U dst) -> U {
            std::lock_guard lock(audio->mutex);
            if (!allowId && !audio->Find(id)) return MMSYSERR_INVALHANDLE;
            DWORD value{};
            U result = fn(audio->HandleOrId(id), &value);
            if (!result && !audio->mem.WriteBytes(dst, &value, sizeof value)) return MMSYSERR_INVALPARAM;
            return result;
        };
    };
    auto set = [audio](auto fn, bool allowId = false) {
        return [audio, fn, allowId](U id, U value) -> U {
            std::lock_guard lock(audio->mutex);
            if (!allowId && !audio->Find(id)) return MMSYSERR_INVALHANDLE;
            return fn(audio->HandleOrId(id), value);
        };
    };
    reg(381, "waveOutGetVolume", get(waveOutGetVolume, true));
    reg(382, "waveOutSetVolume", set(waveOutSetVolume, true));
    reg(383, "waveOutGetErrorText", [this](U err, U dst, U chars) -> U {
        if (!chars) return MMSYSERR_INVALPARAM;
        std::vector<wchar_t> buf(std::min<U>(chars, MAXERRORLENGTH));
        U result = waveOutGetErrorTextW(err, buf.data(), U(buf.size()));
        if (!result && !mem_.WriteBytes(dst, buf.data(), (wcslen(buf.data()) + 1) * sizeof(wchar_t)))
            return MMSYSERR_INVALPARAM;
        return result;
    });
    reg(384, "waveOutClose", [audio](U id) -> U {
        std::lock_guard lock(audio->mutex);
        auto d = audio->Find(id);
        if (!d) return MMSYSERR_INVALHANDLE;
        d->Complete(audio->mem, id);
        for (auto& [va, s] : d->headers)
            if (s.pending) return WAVERR_STILLPLAYING;
        while (!d->headers.empty()) {
            auto& [va, s] = *d->headers.begin();
            U result = waveOutUnprepareHeader(d->out, &s.hdr, sizeof s.hdr);
            if (result) return result;
            s.Sync(audio->mem, va);
            d->headers.erase(d->headers.begin());
        }
        U result = waveOutClose(d->out);
        if (!result) {
            d->out = nullptr;
            d->Notify(MM_WOM_CLOSE, id);
            audio->devices.erase(id);
        }
        return result;
    });
    auto header = [audio](U op) {
        return [audio, op](U id, U va, U size) { return audio->Header(op, id, va, size); };
    };
    reg(385, "waveOutPrepareHeader", header(385));
    reg(386, "waveOutUnprepareHeader", header(386));
    reg(387, "waveOutWrite", header(387));
    auto control = [audio](auto fn) {
        return [audio, fn](U id) -> U {
            std::lock_guard lock(audio->mutex);
            auto d = audio->Find(id);
            if (!d) return MMSYSERR_INVALHANDLE;
            U result = fn(d->out);
            d->Complete(audio->mem, id);
            return result;
        };
    };
    reg(388, "waveOutPause", control(waveOutPause));
    reg(389, "waveOutRestart", control(waveOutRestart));
    reg(390, "waveOutReset", control(waveOutReset));
    reg(391, "waveOutBreakLoop", control(waveOutBreakLoop));
    reg(392, "waveOutGetPosition", [audio](U id, U dst, U size) -> U {
        std::lock_guard lock(audio->mutex);
        auto d = audio->Find(id);
        if (!d) return MMSYSERR_INVALHANDLE;
        MMTIME time{};
        if (size < sizeof time || !audio->mem.ReadBytes(dst, &time.wType, sizeof time.wType))
            return MMSYSERR_INVALPARAM;
        U result = waveOutGetPosition(d->out, &time, sizeof time);
        if (!result && !audio->mem.WriteBytes(dst, &time, sizeof time)) return MMSYSERR_INVALPARAM;
        return result;
    });
    reg(393, "waveOutGetPitch", get(waveOutGetPitch));
    reg(394, "waveOutSetPitch", set(waveOutSetPitch));
    reg(395, "waveOutGetPlaybackRate", get(waveOutGetPlaybackRate));
    reg(396, "waveOutSetPlaybackRate", set(waveOutSetPlaybackRate));
    reg(397, "waveOutGetID", get([](HWAVEOUT out, DWORD* value) {
        UINT device{};
        U result = waveOutGetID(out, &device);
        *value = device;
        return result;
    }));
    reg(398, "waveOutMessage", [audio](U id, U msg, U p1, U p2) -> U {
        std::lock_guard lock(audio->mutex);
        // Driver-private parameters may be pointers. Never forward guest VAs.
        auto out = audio->HandleOrId(id);
        if (!p1 && !p2) return waveOutMessage(out, msg, 0, 0);
        U size{};
        switch (msg) {
        case DRV_QUERYDEVICEINTERFACESIZE:
        case DRV_QUERYFUNCTIONINSTANCEIDSIZE:
        case DRV_QUERYSTRINGIDSIZE:
        case DRV_QUERYDEVNODE:
            size = sizeof(DWORD);
            break;
        case DRV_QUERYDEVICEINTERFACE:
        case DRV_QUERYFUNCTIONINSTANCEID:
        case DRV_QUERYSTRINGID:
            if (!p2 || p2 > 65536) return MMSYSERR_INVALPARAM;
            size = p2;
            break;
        default:
            return MMSYSERR_NOTSUPPORTED;
        }
        std::vector<BYTE> buffer(size);
        U result = waveOutMessage(out, msg, reinterpret_cast<DWORD_PTR>(buffer.data()), p2);
        if (!result && !audio->mem.WriteBytes(p1, buffer.data(), size)) return MMSYSERR_INVALPARAM;
        return result;
    });
    reg(399, "waveOutOpen", [this, audio](U dst, U device, U format, U cb, U, U flags) -> U {
        WAVEFORMATEX fmt{};
        constexpr size_t base = offsetof(WAVEFORMATEX, cbSize);
        if (!mem_.ReadBytes(format, &fmt, base)) return MMSYSERR_INVALPARAM;
        if (fmt.wFormatTag != WAVE_FORMAT_PCM && !mem_.ReadBytes(format, &fmt, sizeof fmt))
            return MMSYSERR_INVALPARAM;
        std::vector<BYTE> storage(sizeof fmt + fmt.cbSize);
        std::memcpy(storage.data(), &fmt, sizeof fmt);
        if (fmt.cbSize && !mem_.ReadBytes(format + U(sizeof fmt), storage.data() + sizeof fmt, fmt.cbSize))
            return MMSYSERR_INVALPARAM;
        auto wf = reinterpret_cast<const WAVEFORMATEX*>(storage.data());
        U options = flags & ~U(CALLBACK_TYPEMASK);
        if (flags & WAVE_FORMAT_QUERY) return waveOutOpen(nullptr, device, wf, 0, 0, options);
        if (!dst) return MMSYSERR_INVALPARAM;
        Ref event;
        const U mode = flags & CALLBACK_TYPEMASK;
        if (mode == CALLBACK_EVENT) {
            event = Lookup(cb);
            if (!event || event->kind != Handle::Event) return MMSYSERR_INVALPARAM;
        }
        std::lock_guard lock(audio->mutex);
        if (!audio->Start()) return MMSYSERR_NOMEM;
        const U id = audio->next++;
        auto& d = audio->devices[id];
        if (event) {
            d.eventOwner = event;
            d.event = event->value;
        }
        if (mode == CALLBACK_WINDOW) d.window = Win(cb);
        // Function and thread callbacks still get header completion, without
        // entering a guest CPU or treating a CE thread ID as a desktop ID.
        HWAVEOUT out{};
        U result = waveOutOpen(&out, device, wf, reinterpret_cast<DWORD_PTR>(audio->wake),
                               0, options | CALLBACK_EVENT);
        if (!result) {
            d.out = out;
            if (!mem_.WriteBytes(dst, &id, sizeof id)) result = MMSYSERR_INVALPARAM;
        }
        if (result) audio->devices.erase(id);
        else d.Notify(MM_WOM_OPEN, id);
        return result;
    });
    // Desktop WinMM has no CE wave property interface.
    reg(1813, "waveOutGetProperty", [] { return MMSYSERR_NOTSUPPORTED; });
    reg(1814, "waveOutSetProperty", [] { return MMSYSERR_NOTSUPPORTED; });
}
} // namespace wcecl

