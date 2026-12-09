#pragma once

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#ifdef _WIN32
#include <windows.h>
#endif

// Shared Host Platform Profile, Physical Process Facts & Quirk layer for
// pelauncher and WCECL.
//
// Design goals:
//   1. Separate immutable physical facts (`WceProcessArchFacts`: machine pair
//      from dynamic IsWow64Process2 -> GetNativeSystemInfo + IsWow64Process)
//      from overrideable compatibility policy (`WceHostProfile` + `WceHostQuirkFlags`).
//      Physical structures such as child PEB64 presence depend ONLY on physical
//      process facts, never on WCECL_HOST_PROFILE / WCECL_HOST_QUIRKS_* overrides.
//   2. Detect the real host Windows environment once (RtlGetVersion, GetProductInfo,
//      IsWow64Process2 / GetNativeSystemInfo / IsWow64Process) with ZERO static
//      imports of Win10-only APIs so Windows RT 8.1 (_WIN32_WINNT=0x0603) stays clean.
//   3. Keep classification pure (`WceClassifyProcessArch`, `WceResolveHostProfile`)
//      so all edge cases are unit-tested on the host build machine via `make test`.
//   4. Allow runtime policy overrides via environment variables for testing/bring-up:
//        WCECL_HOST_PROFILE=auto|sysarm32|winrt81|winrt80|win10mobile|win10iot|win10arm32
//        WCECL_HOST_QUIRKS_ADD=0x...
//        WCECL_HOST_QUIRKS_CLEAR=0x...
//   5. Remain loader-lock safe (no LoadLibrary, no Registry, no Shell APIs).

// PE/IMAGE_FILE_MACHINE constants (defined locally for Linux host test portability).
static constexpr uint16_t WCE_MACHINE_UNKNOWN = 0x0000u;
static constexpr uint16_t WCE_MACHINE_I386    = 0x014Cu;
static constexpr uint16_t WCE_MACHINE_ARMNT   = 0x01C4u;
static constexpr uint16_t WCE_MACHINE_AMD64   = 0x8664u;
static constexpr uint16_t WCE_MACHINE_ARM64   = 0xAA64u;

// Well-known GetProductInfo() SKU constants (defined locally for portability).
static constexpr uint32_t WCE_SKU_CORE_ARM          = 0x00000061u; // PRODUCT_CORE_ARM (Windows RT)
static constexpr uint32_t WCE_SKU_MOBILE_CORE       = 0x00000068u; // PRODUCT_MOBILE_CORE (Win10 Mobile)
static constexpr uint32_t WCE_SKU_IOTUAP            = 0x0000007Bu; // PRODUCT_IOTUAP (Win10 IoT Core)
static constexpr uint32_t WCE_SKU_IOTUAP_COMMERCIAL = 0x00000083u; // PRODUCT_IOTUAPCOMMERCIAL
static constexpr uint32_t WCE_SKU_MOBILE_ENTERPRISE = 0x00000085u; // PRODUCT_MOBILE_ENTERPRISE

enum class WceProcessArchState : uint32_t
{
    Unknown = 0,
    SysArm32OnArm64,  // ARMNT (0x01C4) process running under ARM64 (0xAA64) WOW64
    NativeArm32,      // Native ARM32 (0x01C4) kernel (non-WOW64)
    OtherWow64,       // Non-ARMNT WOW64 process (e.g. x86 on AMD64/ARM64)
    OtherNative,      // Non-ARM32 native host (e.g. native x86/AMD64/ARM64)
};

inline const char* WceProcessArchStateName(WceProcessArchState s)
{
    switch (s)
    {
    case WceProcessArchState::SysArm32OnArm64: return "SysArm32OnArm64";
    case WceProcessArchState::NativeArm32:     return "NativeArm32";
    case WceProcessArchState::OtherWow64:      return "OtherWow64";
    case WceProcessArchState::OtherNative:     return "OtherNative";
    case WceProcessArchState::Unknown:
    default:                                   return "Unknown";
    }
}

struct WceProcessArchFacts
{
    bool hasWow64Process2 = false;
    uint16_t processMachine = WCE_MACHINE_UNKNOWN; // IsWow64Process2 ProcessMachine (or hint)
    uint16_t nativeMachine = WCE_MACHINE_UNKNOWN;  // IsWow64Process2 NativeMachine / GetNativeSystemInfo
    bool isWow64Known = false;
    bool isWow64 = false;
    WceProcessArchState state = WceProcessArchState::Unknown;

    bool IsConfirmedSysArm32() const
    {
        return state == WceProcessArchState::SysArm32OnArm64;
    }

    bool IsConfirmedNativeArm32() const
    {
        return state == WceProcessArchState::NativeArm32;
    }

    // Physical PEB64 probing eligibility:
    //   - Confirmed native non-WOW64 hosts (NativeArm32 / OtherNative) have no WOW64 PEB64.
    //   - Confirmed WOW64 or Unknown (probe failed/ambiguous) remain eligible for the
    //     existing safe ReadProcessMemory + stubImageBase match check.
    bool ShouldProbePeb64() const
    {
        return state != WceProcessArchState::NativeArm32 &&
               state != WceProcessArchState::OtherNative;
    }
};

enum class WcePeb64Action : uint32_t
{
    NotApplicable = 0, // Confirmed native non-WOW64 process (no PEB64 exists)
    Update,            // PEB64 detected and should be updated
    SkipRequested,     // PEB64 detected but caller requested --skip-peb64
    WarnMissing,       // Confirmed WOW64 process, PEB64 not found, not skipped
    NotDetected,       // Unconfirmed arch or skipped, PEB64 not found
};

// Pure PEB64 update decision based strictly on physical child architecture facts,
// probe verification result, and explicit --skip-peb64 switch (never host profile).
inline WcePeb64Action WceDecidePeb64Action(
    const WceProcessArchFacts& childArch,
    bool peb64Detected,
    bool skipPeb64)
{
    if (!childArch.ShouldProbePeb64())
        return WcePeb64Action::NotApplicable;
    if (peb64Detected)
        return skipPeb64 ? WcePeb64Action::SkipRequested : WcePeb64Action::Update;
    const bool confirmedWow64 =
        childArch.state == WceProcessArchState::SysArm32OnArm64 ||
        childArch.state == WceProcessArchState::OtherWow64;
    if (confirmedWow64 && !skipPeb64)
        return WcePeb64Action::WarnMissing;
    return WcePeb64Action::NotDetected;
}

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

inline const char* WceHostPlatformName(WceHostPlatformId id)
{
    switch (id)
    {
    case WceHostPlatformId::Win10_11_SysArm32:  return "Win10/11-SysArm32";
    case WceHostPlatformId::WinRT_8_0:          return "WinRT-8.0";
    case WceHostPlatformId::WinRT_8_1:          return "WinRT-8.1";
    case WceHostPlatformId::Win10_Mobile:       return "Win10-Mobile";
    case WceHostPlatformId::Win10_IoT_ARM32:    return "Win10-IoT-ARM32";
    case WceHostPlatformId::Win10_ARM32_Native: return "Win10-ARM32-Native";
    case WceHostPlatformId::Unknown:
    default:                                    return "Unknown-ARMNT";
    }
}

// Behavioral compatibility quirk flags (policy layer, distinct from physical arch facts).
// Call sites should check `profile.HasQuirk(...)` rather than switching on OS version.
enum WceHostQuirkFlags : uint32_t
{
    WCE_HOST_QUIRK_NONE                         = 0u,
    // Non-coherent ARM32/ARMv7 I/D-cache: CacheSync data writeback/discard flags
    // (e.g. UPX's CacheSync(CACHE_SYNC_WRITEBACK=4)) must invoke FlushInstructionCache
    // because dmb ish alone does not clean dirty L1 D-cache lines to PoU.
    WCE_HOST_QUIRK_FORCE_ICACHE_FLUSH_ON_DCACHE = 1u << 1,
    // Native 32-bit 2GB VA space where ASLR places heap/stack/ProcessParameters near
    // 0x00030000, making fixed-base 0x00010000 WinCE EXEs more prone to base collisions.
    WCE_HOST_QUIRK_LOW_VA_ASLR_COLLISION_PRONE  = 1u << 2,
    // Host kernel rejects user-mode A32 (CPSR.T=0) unless an external enabler
    // (such as RT81-A32-Enabler) is active.
    WCE_HOST_QUIRK_NEEDS_EXTERNAL_A32_ENABLER   = 1u << 3,
    // NT 6.2 / 6.3 era host API surface (no Win10-only user32/kernel32/comctl32 features).
    WCE_HOST_QUIRK_LEGACY_NT6X_API              = 1u << 4,
    // OneCore Mobile / IoT shell where desktop-only DLLs/APIs (full shell32/comdlg32/
    // winspool/desktop uxtheme) may be absent and must degrade gracefully.
    WCE_HOST_QUIRK_MINIMAL_ONECORE_SHELL        = 1u << 5,
};

struct WceHostRawInfo
{
    uint32_t osMajor = 0;
    uint32_t osMinor = 0;
    uint32_t osBuild = 0;
    uint32_t productInfo = 0;
    WceProcessArchFacts arch;
    char overrideProfile[32] = {};
    uint32_t quirksAdd = 0;
    uint32_t quirksClear = 0;
};

struct WceHostProfile
{
    WceHostPlatformId id = WceHostPlatformId::Unknown;
    WceHostPlatformId detectedId = WceHostPlatformId::Unknown;
    const char* name = "Unknown-ARMNT";
    uint32_t osMajor = 0;
    uint32_t osMinor = 0;
    uint32_t osBuild = 0;
    uint32_t productInfo = 0;
    WceProcessArchFacts arch;
    bool overridden = false;
    uint32_t quirks = 0;
    int fixedBaseMaxLaunchAttempts = 12;

    bool HasQuirk(uint32_t mask) const
    {
        return (quirks & mask) == mask;
    }
};

inline WceProcessArchFacts WceClassifyProcessArch(
    bool hasWow64Process2,
    uint16_t processMachine,
    uint16_t nativeMachine,
    bool isWow64Known,
    bool isWow64,
    bool assumedArmntProcess = true)
{
    WceProcessArchFacts f;
    f.hasWow64Process2 = hasWow64Process2;
    f.processMachine = processMachine;
    f.nativeMachine = nativeMachine;
    f.isWow64Known = isWow64Known;
    f.isWow64 = isWow64;

    // Priority 1: Definitive machine pair from IsWow64Process2 (Win10 1709+).
    if (hasWow64Process2)
    {
        if (processMachine == WCE_MACHINE_ARMNT && nativeMachine == WCE_MACHINE_ARM64)
            f.state = WceProcessArchState::SysArm32OnArm64;
        else if (processMachine == WCE_MACHINE_UNKNOWN && nativeMachine == WCE_MACHINE_ARMNT)
            f.state = WceProcessArchState::NativeArm32;
        else if (processMachine != WCE_MACHINE_UNKNOWN)
            f.state = WceProcessArchState::OtherWow64;
        else if (nativeMachine != WCE_MACHINE_UNKNOWN)
            f.state = WceProcessArchState::OtherNative;
        else
            f.state = WceProcessArchState::Unknown;
        return f;
    }

    // Priority 2: Fallback when IsWow64Process2 is unavailable (e.g. RT 8.0/8.1, Win10 < 1709).
    // Note: Per Microsoft Docs, IsWow64Process() can return FALSE for 32-bit processes on
    // ARM64 Windows 10, so an uncorroborated FALSE must NEVER be treated as confirmed NativeArm32.
    if (nativeMachine == WCE_MACHINE_ARM64)
    {
        if (assumedArmntProcess)
            f.state = WceProcessArchState::SysArm32OnArm64;
        else if (isWow64Known && isWow64)
            f.state = WceProcessArchState::OtherWow64;
        else
            f.state = WceProcessArchState::Unknown;
        return f;
    }
    if (nativeMachine == WCE_MACHINE_ARMNT)
    {
        // Native ARM32 host (e.g. Windows RT 8.0/8.1, Windows 10 Mobile / IoT ARM32).
        if (!isWow64Known || !isWow64)
            f.state = WceProcessArchState::NativeArm32;
        else
            f.state = WceProcessArchState::Unknown; // Contradictory: ARMNT native + WOW64=TRUE
        return f;
    }
    if (nativeMachine == WCE_MACHINE_I386)
    {
        // Native 32-bit x86 host: WOW64 cannot exist.
        if (!isWow64Known || !isWow64)
            f.state = WceProcessArchState::OtherNative;
        else
            f.state = WceProcessArchState::Unknown; // Contradictory: I386 native + WOW64=TRUE
        return f;
    }
    if (nativeMachine != WCE_MACHINE_UNKNOWN)
    {
        // Confirmed non-ARM 64-bit/other host (e.g. AMD64): if IsWow64Process failed,
        // native vs WOW64 is unknown, so stay Unknown rather than suppressing PEB64 probing.
        if (!isWow64Known)
            f.state = WceProcessArchState::Unknown;
        else
            f.state = isWow64
                ? WceProcessArchState::OtherWow64
                : WceProcessArchState::OtherNative;
        return f;
    }

    // Both IsWow64Process2 and GetNativeSystemInfo unavailable:
    // Only IsWow64Process==TRUE is informative; FALSE is ambiguous on ARM64 Win10.
    if (isWow64Known && isWow64)
    {
        f.state = assumedArmntProcess
            ? WceProcessArchState::SysArm32OnArm64
            : WceProcessArchState::OtherWow64;
    }
    else
    {
        f.state = WceProcessArchState::Unknown;
    }
    return f;
}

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

inline bool WceIsMobileSku(uint32_t sku)
{
    return sku == WCE_SKU_MOBILE_CORE || sku == WCE_SKU_MOBILE_ENTERPRISE;
}

inline bool WceIsIoTSku(uint32_t sku)
{
    return sku == WCE_SKU_IOTUAP || sku == WCE_SKU_IOTUAP_COMMERCIAL;
}

// Unified OS-family / SKU classifier for Native ARM32 and unconfirmed-arch fallback.
// Keeps Mobile / Mobile Enterprise / IoT Core / IoT Core Commercial / WinRT 8.x
// completely symmetric regardless of whether arch confirmation succeeded.
inline WceHostPlatformId WceClassifyArm32OsFamily(
    uint32_t osMajor,
    uint32_t osMinor,
    uint32_t productInfo,
    bool archConfirmedNativeArm32)
{
    const bool isMobile = WceIsMobileSku(productInfo);
    const bool isIoT = WceIsIoTSku(productInfo);
    const bool isCoreArm = (productInfo == WCE_SKU_CORE_ARM);

    if (osMajor == 6 && osMinor == 3)
    {
        // Reject contradictory Win10-only SKUs paired with NT 6.3.
        if (isMobile || isIoT)
            return WceHostPlatformId::Unknown;
        if (archConfirmedNativeArm32 || isCoreArm || productInfo == 0)
            return WceHostPlatformId::WinRT_8_1;
        return WceHostPlatformId::Unknown;
    }
    if (osMajor == 6 && osMinor == 2)
    {
        if (isMobile || isIoT)
            return WceHostPlatformId::Unknown;
        if (archConfirmedNativeArm32 || isCoreArm || productInfo == 0)
            return WceHostPlatformId::WinRT_8_0;
        return WceHostPlatformId::Unknown;
    }
    if (osMajor >= 10)
    {
        if (isCoreArm)
            return WceHostPlatformId::Unknown; // Contradictory: RT 8.x SKU on NT 10+
        if (isMobile)
            return WceHostPlatformId::Win10_Mobile;
        if (isIoT)
            return WceHostPlatformId::Win10_IoT_ARM32;
        return archConfirmedNativeArm32
            ? WceHostPlatformId::Win10_ARM32_Native
            : WceHostPlatformId::Unknown;
    }
    if (osMajor == 0)
    {
        // RtlGetVersion unavailable: fall back consistently on unambiguous SKUs only.
        if (isMobile)
            return WceHostPlatformId::Win10_Mobile;
        if (isIoT)
            return WceHostPlatformId::Win10_IoT_ARM32;
        if (isCoreArm)
            return WceHostPlatformId::WinRT_8_1;
    }
    return WceHostPlatformId::Unknown;
}

inline void WceApplyHostPlatformDefaults(WceHostProfile& profile)
{
    profile.name = WceHostPlatformName(profile.id);
    switch (profile.id)
    {
    case WceHostPlatformId::Win10_11_SysArm32:
        profile.quirks =
            // Also safe on early ARMv8.0 (IDC=0) SysArm32 devices; CacheSync is rare.
            WCE_HOST_QUIRK_FORCE_ICACHE_FLUSH_ON_DCACHE;
        profile.fixedBaseMaxLaunchAttempts = 12;
        break;

    case WceHostPlatformId::WinRT_8_1:
        profile.quirks =
            WCE_HOST_QUIRK_FORCE_ICACHE_FLUSH_ON_DCACHE |
            WCE_HOST_QUIRK_LOW_VA_ASLR_COLLISION_PRONE |
            WCE_HOST_QUIRK_NEEDS_EXTERNAL_A32_ENABLER |
            WCE_HOST_QUIRK_LEGACY_NT6X_API;
        profile.fixedBaseMaxLaunchAttempts = 24;
        break;

    case WceHostPlatformId::WinRT_8_0:
        profile.quirks =
            WCE_HOST_QUIRK_FORCE_ICACHE_FLUSH_ON_DCACHE |
            WCE_HOST_QUIRK_LOW_VA_ASLR_COLLISION_PRONE |
            WCE_HOST_QUIRK_NEEDS_EXTERNAL_A32_ENABLER |
            WCE_HOST_QUIRK_LEGACY_NT6X_API;
        profile.fixedBaseMaxLaunchAttempts = 24;
        break;

    case WceHostPlatformId::Win10_Mobile:
        profile.quirks =
            WCE_HOST_QUIRK_FORCE_ICACHE_FLUSH_ON_DCACHE |
            WCE_HOST_QUIRK_LOW_VA_ASLR_COLLISION_PRONE |
            WCE_HOST_QUIRK_MINIMAL_ONECORE_SHELL;
        profile.fixedBaseMaxLaunchAttempts = 24;
        break;

    case WceHostPlatformId::Win10_IoT_ARM32:
        profile.quirks =
            WCE_HOST_QUIRK_FORCE_ICACHE_FLUSH_ON_DCACHE |
            WCE_HOST_QUIRK_LOW_VA_ASLR_COLLISION_PRONE |
            WCE_HOST_QUIRK_MINIMAL_ONECORE_SHELL;
        profile.fixedBaseMaxLaunchAttempts = 24;
        break;

    case WceHostPlatformId::Win10_ARM32_Native:
        profile.quirks =
            WCE_HOST_QUIRK_FORCE_ICACHE_FLUSH_ON_DCACHE |
            WCE_HOST_QUIRK_LOW_VA_ASLR_COLLISION_PRONE;
        profile.fixedBaseMaxLaunchAttempts = 24;
        break;

    case WceHostPlatformId::Unknown:
    default:
        profile.quirks = WCE_HOST_QUIRK_FORCE_ICACHE_FLUSH_ON_DCACHE;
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
    profile.arch = raw.arch;

    // 1. Always determine the real detected platform from physical arch facts + OS/SKU.
    switch (raw.arch.state)
    {
    case WceProcessArchState::SysArm32OnArm64:
        profile.detectedId = WceHostPlatformId::Win10_11_SysArm32;
        break;
    case WceProcessArchState::NativeArm32:
        profile.detectedId = WceClassifyArm32OsFamily(
            raw.osMajor, raw.osMinor, raw.productInfo, /*archConfirmedNativeArm32=*/true);
        break;
    case WceProcessArchState::OtherWow64:
    case WceProcessArchState::OtherNative:
        // Never misclassify non-ARM hosts/processes as SysArm32 or NativeArm32.
        profile.detectedId = WceHostPlatformId::Unknown;
        break;
    case WceProcessArchState::Unknown:
    default:
        profile.detectedId = WceClassifyArm32OsFamily(
            raw.osMajor, raw.osMinor, raw.productInfo, /*archConfirmedNativeArm32=*/false);
        break;
    }

    // 2. Apply optional policy override (does NOT alter profile.arch physical facts).
    WceHostPlatformId forcedId = WceHostPlatformId::Unknown;
    if (WceParseHostPlatformName(raw.overrideProfile, forcedId))
    {
        profile.id = forcedId;
        profile.overridden = true;
    }
    else
    {
        profile.id = profile.detectedId;
    }

    WceApplyHostPlatformDefaults(profile);
    profile.quirks = (profile.quirks | raw.quirksAdd) & ~raw.quirksClear;
    return profile;
}

#ifdef _WIN32
namespace wce_host_detail {

inline uint16_t NativeSystemInfoToMachine()
{
    SYSTEM_INFO si = {};
    ::GetNativeSystemInfo(&si);
    switch (si.wProcessorArchitecture)
    {
    case 5:  return WCE_MACHINE_ARMNT;  // PROCESSOR_ARCHITECTURE_ARM
    case 12: return WCE_MACHINE_ARM64;  // PROCESSOR_ARCHITECTURE_ARM64
    case 9:  return WCE_MACHINE_AMD64;  // PROCESSOR_ARCHITECTURE_AMD64
    case 0:  return WCE_MACHINE_I386;   // PROCESSOR_ARCHITECTURE_INTEL
    default: return WCE_MACHINE_UNKNOWN;
    }
}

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

} // namespace wce_host_detail

// Probe physical architecture facts for `hProcess` (current or child process).
// Dynamically resolves kernel32!IsWow64Process2 (no static import -> RT 8.1 safe)
// and falls back to GetNativeSystemInfo + IsWow64Process on older Windows builds.
inline WceProcessArchFacts WceProbeProcessArch(HANDLE hProcess, bool assumedArmntProcess = true)
{
    bool hasWow64Process2 = false;
    uint16_t processMachine = WCE_MACHINE_UNKNOWN;
    uint16_t nativeMachine = WCE_MACHINE_UNKNOWN;
    bool isWow64Known = false;
    bool isWow64 = false;

    HMODULE hK32 = ::GetModuleHandleW(L"kernel32.dll");
    if (hK32)
    {
        typedef BOOL(WINAPI* IsWow64Process2Fn)(HANDLE, USHORT*, USHORT*);
        auto pIsWow64Process2 = reinterpret_cast<IsWow64Process2Fn>(
            ::GetProcAddress(hK32, "IsWow64Process2"));
        if (pIsWow64Process2)
        {
            USHORT pm = 0, nm = 0;
            if (pIsWow64Process2(hProcess, &pm, &nm))
            {
                hasWow64Process2 = true;
                processMachine = pm;
                nativeMachine = nm;
            }
        }
    }

    BOOL wow64 = FALSE;
    if (::IsWow64Process(hProcess, &wow64))
    {
        isWow64Known = true;
        isWow64 = (wow64 != FALSE);
    }

    if (!hasWow64Process2)
    {
        nativeMachine = wce_host_detail::NativeSystemInfoToMachine();
    }

    return WceClassifyProcessArch(
        hasWow64Process2, processMachine, nativeMachine,
        isWow64Known, isWow64, assumedArmntProcess);
}

namespace wce_host_detail {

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

    // 2. Physical architecture facts via IsWow64Process2 -> GetNativeSystemInfo + IsWow64Process.
#if defined(_M_ARM) || defined(__arm__)
    constexpr bool kSelfIsArmnt = true;
#else
    constexpr bool kSelfIsArmnt = false;
#endif
    raw.arch = WceProbeProcessArch(::GetCurrentProcess(), kSelfIsArmnt);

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

    // 4. Optional environment policy overrides for bring-up / testing.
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
