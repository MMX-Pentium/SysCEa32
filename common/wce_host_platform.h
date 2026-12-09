#pragma once

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#ifdef _WIN32
#include <windows.h>
#endif

// Shared Host Platform Profile & Quirk layer for pelauncher and WCECL.
//
// Design goals:
//   1. Detect the real host Windows environment once (OS version via RtlGetVersion,
//      SKU via GetProductInfo, WOW64 state via IsWow64Process) without relying on
//      manifest-shimmed GetVersionEx or ad-hoc per-file OS checks.
//   2. Map each host environment to a named profile + capability/quirk bitmask so
//      new targets (Windows RT 8.1, Windows 10 Mobile, Windows 10 IoT Core / ARM32,
//      Windows 10/11 ARM64 SysArm32, etc.) can be added in one table.
//   3. Keep classification pure (`WceResolveHostProfile`) so it is directly
//      unit-tested on the host build machine via `make test`.
//   4. Allow runtime overrides via environment variables for testing/bring-up:
//        WCECL_HOST_PROFILE=auto|sysarm32|winrt81|winrt80|win10mobile|win10iot|win10arm32
//        WCECL_HOST_QUIRKS_ADD=0x...
//        WCECL_HOST_QUIRKS_CLEAR=0x...
//   5. Remain loader-lock safe (no LoadLibrary, no Registry, no Shell APIs).

enum class WceHostPlatformId : uint32_t
{
    Unknown = 0,
    Win10_11_SysArm32,   // Windows 10/11 on ARM64 (WOW64 SysArm32)
    WinRT_8_0,           // Windows RT 8.0 (NT 6.2 native ARM32)
    WinRT_8_1,           // Windows RT 8.1 (NT 6.3 native ARM32)
    Win10_Mobile,        // Windows 10 Mobile (NT 10.0 native ARM32 OneCore Mobile)
    Win10_IoT_ARM32,     // Windows 10 IoT Core (NT 10.0 native ARM32 OneCore IoT)
    Win10_ARM32_Native,  // Other native ARM32 Windows 10+ builds
};

// Capability / quirk flags governing environment-specific behavior.
// Call sites should check `profile.HasQuirk(...)` rather than switching on OS version.
enum WceHostQuirkFlags : uint32_t
{
    WCE_HOST_QUIRK_NONE                            = 0u,
    // Child ARM32 process runs under ARM64 WOW64 and has a 64-bit PEB64 to synchronize.
    WCE_HOST_QUIRK_HAS_WOW64_PEB64                 = 1u << 0,
    // Non-coherent ARM32/ARMv7 I/D-cache: CacheSync data writeback/discard flags
    // (e.g. UPX's CacheSync(CACHE_SYNC_WRITEBACK=4)) must invoke FlushInstructionCache
    // because dmb ish alone does not clean dirty L1 D-cache lines to PoU.
    WCE_HOST_QUIRK_FORCE_ICACHE_FLUSH_ON_DCACHE    = 1u << 1,
    // Native 32-bit 2GB VA space where ASLR places heap/stack/ProcessParameters near
    // 0x00030000, making fixed-base 0x00010000 WinCE EXEs more prone to base collisions.
    WCE_HOST_QUIRK_LOW_VA_ASLR_COLLISION_PRONE     = 1u << 2,
    // Host kernel rejects user-mode A32 (CPSR.T=0) unless an external enabler
    // (such as RT81-A32-Enabler) is active.
    WCE_HOST_QUIRK_NEEDS_EXTERNAL_A32_ENABLER      = 1u << 3,
    // NT 6.2 / 6.3 era host API surface (no Win10-only user32/kernel32/comctl32 features).
    WCE_HOST_QUIRK_LEGACY_NT6X_API                 = 1u << 4,
    // OneCore Mobile / IoT shell where desktop-only DLLs/APIs (full shell32/comdlg32/
    // winspool/desktop uxtheme) may be absent and must degrade gracefully.
    WCE_HOST_QUIRK_MINIMAL_ONECORE_SHELL           = 1u << 5,
    // Host runs native 32-bit ARM32 kernel (non-WOW64).
    WCE_HOST_QUIRK_NATIVE_ARM32_KERNEL             = 1u << 6,
};

// Well-known GetProductInfo() SKU constants (defined locally for portability).
static constexpr uint32_t WCE_SKU_CORE_ARM             = 0x00000061u; // PRODUCT_CORE_ARM (Windows RT)
static constexpr uint32_t WCE_SKU_MOBILE_CORE          = 0x00000068u; // PRODUCT_MOBILE_CORE (Win10 Mobile)
static constexpr uint32_t WCE_SKU_IOTUAP               = 0x0000007Bu; // PRODUCT_IOTUAP (Win10 IoT Core)
static constexpr uint32_t WCE_SKU_IOTUAP_COMMERCIAL    = 0x00000083u; // PRODUCT_IOTUAPCOMMERCIAL
static constexpr uint32_t WCE_SKU_MOBILE_ENTERPRISE    = 0x00000085u; // PRODUCT_MOBILE_ENTERPRISE

struct WceHostRawInfo
{
    uint32_t osMajor = 0;
    uint32_t osMinor = 0;
    uint32_t osBuild = 0;
    uint32_t productInfo = 0;
    bool isWow64Known = false;
    bool isWow64 = false;
    char overrideProfile[32] = {};
    uint32_t quirksAdd = 0;
    uint32_t quirksClear = 0;
};

struct WceHostProfile
{
    WceHostPlatformId id = WceHostPlatformId::Unknown;
    const char* name = "Unknown";
    uint32_t osMajor = 0;
    uint32_t osMinor = 0;
    uint32_t osBuild = 0;
    uint32_t productInfo = 0;
    bool isWow64Known = false;
    bool isWow64 = false;
    bool overridden = false;
    uint32_t quirks = 0;
    int fixedBaseMaxLaunchAttempts = 12;

    bool HasQuirk(uint32_t mask) const
    {
        return (quirks & mask) == mask;
    }
};

inline bool WceHostStrEqNoCase(const char* a, const char* b)
{
    if (!a || !b)
        return false;
    while (*a && *b)
    {
        unsigned char ca = static_cast<unsigned char>(*a++);
        unsigned char cb = static_cast<unsigned char>(*b++);
        if (ca >= 'A' && ca <= 'Z') ca = static_cast<unsigned char>(ca - 'A' + 'a');
        if (cb >= 'A' && cb <= 'Z') cb = static_cast<unsigned char>(cb - 'A' + 'a');
        if (ca != cb)
            return false;
    }
    return *a == '\0' && *b == '\0';
}

inline bool WceParseHostPlatformName(const char* name, WceHostPlatformId& outId)
{
    if (!name || !name[0] || WceHostStrEqNoCase(name, "auto"))
        return false;
    if (WceHostStrEqNoCase(name, "sysarm32") || WceHostStrEqNoCase(name, "win11") || WceHostStrEqNoCase(name, "win10arm64"))
    {
        outId = WceHostPlatformId::Win10_11_SysArm32;
        return true;
    }
    if (WceHostStrEqNoCase(name, "winrt81") || WceHostStrEqNoCase(name, "rt81") || WceHostStrEqNoCase(name, "winrt8.1"))
    {
        outId = WceHostPlatformId::WinRT_8_1;
        return true;
    }
    if (WceHostStrEqNoCase(name, "winrt80") || WceHostStrEqNoCase(name, "rt80") || WceHostStrEqNoCase(name, "winrt8.0"))
    {
        outId = WceHostPlatformId::WinRT_8_0;
        return true;
    }
    if (WceHostStrEqNoCase(name, "win10mobile") || WceHostStrEqNoCase(name, "w10m") || WceHostStrEqNoCase(name, "mobile"))
    {
        outId = WceHostPlatformId::Win10_Mobile;
        return true;
    }
    if (WceHostStrEqNoCase(name, "win10iot") || WceHostStrEqNoCase(name, "iot"))
    {
        outId = WceHostPlatformId::Win10_IoT_ARM32;
        return true;
    }
    if (WceHostStrEqNoCase(name, "win10arm32") || WceHostStrEqNoCase(name, "arm32native"))
    {
        outId = WceHostPlatformId::Win10_ARM32_Native;
        return true;
    }
    return false;
}

inline void WceApplyHostPlatformDefaults(WceHostProfile& profile)
{
    switch (profile.id)
    {
    case WceHostPlatformId::Win10_11_SysArm32:
        profile.name = "Win10/11-SysArm32";
        profile.quirks =
            WCE_HOST_QUIRK_HAS_WOW64_PEB64 |
            // Also safe on early ARMv8.0 (IDC=0) SysArm32 devices; CacheSync is rare.
            WCE_HOST_QUIRK_FORCE_ICACHE_FLUSH_ON_DCACHE;
        profile.fixedBaseMaxLaunchAttempts = 12;
        break;

    case WceHostPlatformId::WinRT_8_1:
        profile.name = "WinRT-8.1";
        profile.quirks =
            WCE_HOST_QUIRK_NATIVE_ARM32_KERNEL |
            WCE_HOST_QUIRK_FORCE_ICACHE_FLUSH_ON_DCACHE |
            WCE_HOST_QUIRK_LOW_VA_ASLR_COLLISION_PRONE |
            WCE_HOST_QUIRK_NEEDS_EXTERNAL_A32_ENABLER |
            WCE_HOST_QUIRK_LEGACY_NT6X_API;
        profile.fixedBaseMaxLaunchAttempts = 24;
        break;

    case WceHostPlatformId::WinRT_8_0:
        profile.name = "WinRT-8.0";
        profile.quirks =
            WCE_HOST_QUIRK_NATIVE_ARM32_KERNEL |
            WCE_HOST_QUIRK_FORCE_ICACHE_FLUSH_ON_DCACHE |
            WCE_HOST_QUIRK_LOW_VA_ASLR_COLLISION_PRONE |
            WCE_HOST_QUIRK_NEEDS_EXTERNAL_A32_ENABLER |
            WCE_HOST_QUIRK_LEGACY_NT6X_API;
        profile.fixedBaseMaxLaunchAttempts = 24;
        break;

    case WceHostPlatformId::Win10_Mobile:
        profile.name = "Win10-Mobile";
        profile.quirks =
            WCE_HOST_QUIRK_NATIVE_ARM32_KERNEL |
            WCE_HOST_QUIRK_FORCE_ICACHE_FLUSH_ON_DCACHE |
            WCE_HOST_QUIRK_LOW_VA_ASLR_COLLISION_PRONE |
            WCE_HOST_QUIRK_MINIMAL_ONECORE_SHELL;
        profile.fixedBaseMaxLaunchAttempts = 24;
        break;

    case WceHostPlatformId::Win10_IoT_ARM32:
        profile.name = "Win10-IoT-ARM32";
        profile.quirks =
            WCE_HOST_QUIRK_NATIVE_ARM32_KERNEL |
            WCE_HOST_QUIRK_FORCE_ICACHE_FLUSH_ON_DCACHE |
            WCE_HOST_QUIRK_LOW_VA_ASLR_COLLISION_PRONE |
            WCE_HOST_QUIRK_MINIMAL_ONECORE_SHELL;
        profile.fixedBaseMaxLaunchAttempts = 24;
        break;

    case WceHostPlatformId::Win10_ARM32_Native:
        profile.name = "Win10-ARM32-Native";
        profile.quirks =
            WCE_HOST_QUIRK_NATIVE_ARM32_KERNEL |
            WCE_HOST_QUIRK_FORCE_ICACHE_FLUSH_ON_DCACHE |
            WCE_HOST_QUIRK_LOW_VA_ASLR_COLLISION_PRONE;
        profile.fixedBaseMaxLaunchAttempts = 24;
        break;

    case WceHostPlatformId::Unknown:
    default:
        profile.name = "Unknown-ARMNT";
        profile.quirks = WCE_HOST_QUIRK_FORCE_ICACHE_FLUSH_ON_DCACHE;
        if (!profile.isWow64Known || profile.isWow64)
            profile.quirks |= WCE_HOST_QUIRK_HAS_WOW64_PEB64;
        profile.fixedBaseMaxLaunchAttempts = 12;
        break;
    }
}

inline WceHostProfile WceResolveHostProfile(const WceHostRawInfo& raw)
{
    WceHostProfile profile;
    profile.osMajor = raw.osMajor;
    profile.osMinor = raw.osMinor;
    profile.osBuild = raw.osBuild;
    profile.productInfo = raw.productInfo;
    profile.isWow64Known = raw.isWow64Known;
    profile.isWow64 = raw.isWow64;

    WceHostPlatformId forcedId = WceHostPlatformId::Unknown;
    if (WceParseHostPlatformName(raw.overrideProfile, forcedId))
    {
        profile.id = forcedId;
        profile.overridden = true;
    }
    else if (raw.isWow64Known && raw.isWow64)
    {
        profile.id = WceHostPlatformId::Win10_11_SysArm32;
    }
    else if (raw.isWow64Known && !raw.isWow64)
    {
        if (raw.osMajor == 6 && raw.osMinor == 3)
            profile.id = WceHostPlatformId::WinRT_8_1;
        else if (raw.osMajor == 6 && raw.osMinor == 2)
            profile.id = WceHostPlatformId::WinRT_8_0;
        else if (raw.osMajor >= 10)
        {
            if (raw.productInfo == WCE_SKU_MOBILE_CORE ||
                raw.productInfo == WCE_SKU_MOBILE_ENTERPRISE)
                profile.id = WceHostPlatformId::Win10_Mobile;
            else if (raw.productInfo == WCE_SKU_IOTUAP ||
                     raw.productInfo == WCE_SKU_IOTUAP_COMMERCIAL)
                profile.id = WceHostPlatformId::Win10_IoT_ARM32;
            else
                profile.id = WceHostPlatformId::Win10_ARM32_Native;
        }
        else if (raw.productInfo == WCE_SKU_CORE_ARM)
        {
            profile.id = WceHostPlatformId::WinRT_8_1;
        }
        else
        {
            profile.id = WceHostPlatformId::Unknown;
        }
    }
    else
    {
        // IsWow64Process unavailable: infer conservatively from OS version / SKU.
        if (raw.osMajor == 6 && raw.osMinor == 3)
            profile.id = WceHostPlatformId::WinRT_8_1;
        else if (raw.osMajor == 6 && raw.osMinor == 2)
            profile.id = WceHostPlatformId::WinRT_8_0;
        else if (raw.productInfo == WCE_SKU_MOBILE_CORE ||
                 raw.productInfo == WCE_SKU_MOBILE_ENTERPRISE)
            profile.id = WceHostPlatformId::Win10_Mobile;
        else
            profile.id = WceHostPlatformId::Unknown;
    }

    WceApplyHostPlatformDefaults(profile);
    profile.quirks = (profile.quirks | raw.quirksAdd) & ~raw.quirksClear;
    return profile;
}

#ifdef _WIN32
namespace wce_host_detail {

inline uint32_t ReadEnvHexU32(const char* name)
{
    char buf[32] = {};
    DWORD n = ::GetEnvironmentVariableA(name, buf, static_cast<DWORD>(sizeof(buf)));
    if (n == 0 || n >= sizeof(buf))
        return 0;
    char* end = nullptr;
    unsigned long val = std::strtoul(buf, &end, 0);
    return (end && end != buf) ? static_cast<uint32_t>(val) : 0u;
}

inline WceHostRawInfo ProbeCurrentHostRawInfo()
{
    WceHostRawInfo raw;

    // 1. Real host OS version via ntdll!RtlGetVersion (bypasses manifest version lie).
    HMODULE hNt = ::GetModuleHandleW(L"ntdll.dll");
    if (hNt)
    {
        typedef LONG(WINAPI* RtlGetVersionFn)(PRTL_OSVERSIONINFOW);
        auto pRtlGetVersion = reinterpret_cast<RtlGetVersionFn>(
            ::GetProcAddress(hNt, "RtlGetVersion"));
        if (pRtlGetVersion)
        {
            RTL_OSVERSIONINFOEXW vi = {};
            vi.dwOSVersionInfoSize = sizeof(vi);
            if (pRtlGetVersion(reinterpret_cast<PRTL_OSVERSIONINFOW>(&vi)) == 0)
            {
                raw.osMajor = vi.dwMajorVersion;
                raw.osMinor = vi.dwMinorVersion;
                raw.osBuild = vi.dwBuildNumber;
            }
        }
    }

    // 2. WOW64 check (TRUE on Win10/11 ARM64 SysArm32, FALSE on native ARM32 OSes).
    BOOL wow64 = FALSE;
    if (::IsWow64Process(::GetCurrentProcess(), &wow64))
    {
        raw.isWow64Known = true;
        raw.isWow64 = (wow64 != FALSE);
    }

    // 3. SKU check via kernel32!GetProductInfo (distinguishes Win10 Mobile / IoT / RT).
    HMODULE hK32 = ::GetModuleHandleW(L"kernel32.dll");
    if (hK32 && raw.osMajor >= 6)
    {
        typedef BOOL(WINAPI* GetProductInfoFn)(DWORD, DWORD, DWORD, DWORD, PDWORD);
        auto pGetProductInfo = reinterpret_cast<GetProductInfoFn>(
            ::GetProcAddress(hK32, "GetProductInfo"));
        if (pGetProductInfo)
        {
            DWORD sku = 0;
            if (pGetProductInfo(raw.osMajor, raw.osMinor, 0, 0, &sku))
                raw.productInfo = sku;
        }
    }

    // 4. Optional environment overrides for bring-up / testing.
    DWORD n = ::GetEnvironmentVariableA("WCECL_HOST_PROFILE", raw.overrideProfile,
        static_cast<DWORD>(sizeof(raw.overrideProfile)));
    if (n >= sizeof(raw.overrideProfile))
        raw.overrideProfile[0] = '\0';
    raw.quirksAdd = ReadEnvHexU32("WCECL_HOST_QUIRKS_ADD");
    raw.quirksClear = ReadEnvHexU32("WCECL_HOST_QUIRKS_CLEAR");

    return raw;
}

inline BOOL CALLBACK InitHostProfileOnce(PINIT_ONCE, PVOID, PVOID* context)
{
    static WceHostProfile s_profile;
    s_profile = WceResolveHostProfile(ProbeCurrentHostRawInfo());
    if (context)
        *context = &s_profile;
    return TRUE;
}

} // namespace wce_host_detail

inline const WceHostProfile& WceGetCurrentHostProfile()
{
    static INIT_ONCE s_once = INIT_ONCE_STATIC_INIT;
    PVOID ptr = nullptr;
    ::InitOnceExecuteOnce(&s_once, wce_host_detail::InitHostProfileOnce, nullptr, &ptr);
    return *static_cast<const WceHostProfile*>(ptr);
}
#endif
