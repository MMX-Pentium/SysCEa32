#pragma once

#include <windows.h>
#include <stdint.h>

// Shared contract between COREDLL.dll (config resolver & exporter),
// aygshell.dll / gx.dll (consumers via WceclGetWindowModeConfig),
// and pelauncher / pelauncher_cli (environment variable writers).
//
// Resolution precedence (matching HighDpi):
//   1. Explicit launcher option (--windowed / --no-windowed, --screen-size WxH)
//   2. WCECL_FORCE_WINDOWED / WCECL_SCREEN_SIZE (or WCECL_SCREEN_WIDTH + WCECL_SCREEN_HEIGHT)
//   3. wcecl.ini ([App:<ExeName>] > [Device]): ForceWindowed, ScreenSize, ScreenWidth, ScreenHeight
//   4. Built-in default: forceWindowed=0, screenWidth=0, screenHeight=0
//      (Option A: ForceWindowed alone does NOT spoof resolution unless ScreenSize is also set.)

#define WCECL_ENV_FORCE_WINDOWED  L"WCECL_FORCE_WINDOWED"
#define WCECL_ENV_SCREEN_SIZE     L"WCECL_SCREEN_SIZE"
#define WCECL_ENV_SCREEN_WIDTH    L"WCECL_SCREEN_WIDTH"
#define WCECL_ENV_SCREEN_HEIGHT   L"WCECL_SCREEN_HEIGHT"

#define WCECL_MIN_VIRTUAL_SCREEN  160
#define WCECL_MAX_VIRTUAL_SCREEN  4096

#ifdef __cplusplus
extern "C" {
#endif

typedef struct WceWindowModeConfig
{
    uint32_t cbSize;        // sizeof(WceWindowModeConfig) == 16
    uint32_t forceWindowed; // 0 = off (default), 1 = force windowed
    int32_t  screenWidth;   // 0 = auto/host (default), else [160..4096]
    int32_t  screenHeight;  // 0 = auto/host (default), else [160..4096]
} WceWindowModeConfig;

typedef BOOL (WINAPI *PFN_WceclGetWindowModeConfig)(WceWindowModeConfig* outCfg);

#ifdef __cplusplus
} // extern "C"
#endif

#ifdef __cplusplus
// Helper to parse WCECL_SCREEN_SIZE / ScreenSize strings (case-insensitive):
//   - "auto", "off", "none", "0", "0x0" -> (0, 0) (disabled)
//   - Presets: "qvga" (240x320), "qvga-land" (320x240), "vga" (480x640),
//              "vga-land" (640x480), "wvga" (800x480), "wvga-port" (480x800),
//              "hvga" (320x480), "svga" (800x600)
//   - Explicit "<W>x<H>" (separator 'x', 'X', or ',') with W,H in [160..4096]
// Returns true on valid syntax (including "auto" -> 0,0), false on invalid input.
inline bool WceParseScreenSizeStringW(const wchar_t* raw, int32_t* outW, int32_t* outH)
{
    if (!raw || !outW || !outH)
        return false;

    auto isWs = [](wchar_t c) {
        return c == L' ' || c == L'\t' || c == L'\r' || c == L'\n';
    };
    while (*raw && isWs(*raw))
        ++raw;

    const wchar_t* end = raw;
    while (*end)
        ++end;
    while (end > raw && isWs(end[-1]))
        --end;

    const size_t len = static_cast<size_t>(end - raw);
    if (len == 0 || len >= 64)
        return false;

    wchar_t buf[64];
    for (size_t i = 0; i < len; ++i)
    {
        wchar_t c = raw[i];
        if (c >= L'A' && c <= L'Z')
            c = static_cast<wchar_t>(c - L'A' + L'a');
        buf[i] = c;
    }
    buf[len] = L'\0';

    auto eq = [&](const wchar_t* lit) -> bool {
        size_t i = 0;
        while (buf[i] && lit[i])
        {
            if (buf[i] != lit[i])
                return false;
            ++i;
        }
        return buf[i] == L'\0' && lit[i] == L'\0';
    };

    if (eq(L"auto") || eq(L"off") || eq(L"none") || eq(L"0") || eq(L"0x0") || eq(L"0,0"))
    {
        *outW = 0;
        *outH = 0;
        return true;
    }
    if (eq(L"qvga"))      { *outW = 240; *outH = 320; return true; }
    if (eq(L"qvga-land")) { *outW = 320; *outH = 240; return true; }
    if (eq(L"hvga"))      { *outW = 320; *outH = 480; return true; }
    if (eq(L"vga"))       { *outW = 480; *outH = 640; return true; }
    if (eq(L"vga-land"))  { *outW = 640; *outH = 480; return true; }
    if (eq(L"wvga"))      { *outW = 800; *outH = 480; return true; }
    if (eq(L"wvga-port")) { *outW = 480; *outH = 800; return true; }
    if (eq(L"svga"))      { *outW = 800; *outH = 600; return true; }

    size_t sep = len;
    for (size_t i = 0; i < len; ++i)
    {
        if (buf[i] == L'x' || buf[i] == L',')
        {
            sep = i;
            break;
        }
    }
    if (sep == 0 || sep + 1 >= len)
        return false;

    auto parseDim = [&isWs](const wchar_t* s, size_t n, int32_t* val) -> bool {
        while (n > 0 && isWs(*s))
        {
            ++s;
            --n;
        }
        while (n > 0 && isWs(s[n - 1]))
            --n;
        if (n == 0)
            return false;
        uint32_t acc = 0;
        for (size_t i = 0; i < n; ++i)
        {
            if (s[i] < L'0' || s[i] > L'9')
                return false;
            acc = acc * 10u + static_cast<uint32_t>(s[i] - L'0');
            if (acc > WCECL_MAX_VIRTUAL_SCREEN)
                return false;
        }
        if (acc < WCECL_MIN_VIRTUAL_SCREEN)
            return false;
        *val = static_cast<int32_t>(acc);
        return true;
    };

    int32_t w = 0, h = 0;
    if (!parseDim(buf, sep, &w) || !parseDim(buf + sep + 1, len - sep - 1, &h))
        return false;

    *outW = w;
    *outH = h;
    return true;
}

// Helper for consumer DLLs (aygshell.dll, gx.dll) to query COREDLL.dll cleanly.
// Uses lock-free InterlockedCompareExchangePointer and pins COREDLL.dll so the
// cached function pointer stays valid without risking loader-lock inversion.
inline bool WceQueryWindowModeConfigFromCoredll(WceWindowModeConfig* outCfg)
{
    if (!outCfg)
        return false;
    outCfg->cbSize = sizeof(WceWindowModeConfig);
    outCfg->forceWindowed = 0;
    outCfg->screenWidth = 0;
    outCfg->screenHeight = 0;

    static void* volatile s_cachedFn = NULL;
    void* const kNotFoundSentinel = reinterpret_cast<void*>(static_cast<uintptr_t>(1));

    void* ptr = InterlockedCompareExchangePointer(&s_cachedFn, NULL, NULL);
    if (!ptr)
    {
        HMODULE hCore = NULL;
        if (GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_PIN, L"COREDLL.dll", &hCore) && hCore)
        {
            FARPROC proc = GetProcAddress(hCore, "WceclGetWindowModeConfig");
            void* desired = proc ? reinterpret_cast<void*>(proc) : kNotFoundSentinel;
            void* prev = InterlockedCompareExchangePointer(&s_cachedFn, desired, NULL);
            ptr = prev ? prev : desired;
        }
    }

    if (!ptr || ptr == kNotFoundSentinel)
        return false;

    PFN_WceclGetWindowModeConfig fn = reinterpret_cast<PFN_WceclGetWindowModeConfig>(ptr);
    return fn(outCfg) != FALSE;
}
#endif
