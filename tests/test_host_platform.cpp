#include <cstdio>
#include <cstring>
#include <initializer_list>

#include "wce_host_platform.h"

static int g_checks = 0;
static int g_failures = 0;

#define CHECK(expr)                                                             \
    do {                                                                        \
        ++g_checks;                                                             \
        if (!(expr)) {                                                          \
            ++g_failures;                                                       \
            std::fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, #expr); \
        }                                                                       \
    } while (0)

int main()
{
    // --- Part A: Process Architecture Classification (Issue #103) ---

    // A1. IsWow64Process2: ARMNT process on ARM64 host (SysArm32)
    {
        WceProcessArchFacts a = WceClassifyProcessArch(
            true, WCE_MACHINE_ARMNT, WCE_MACHINE_ARM64, true, true, true);
        CHECK(a.state == WceProcessArchState::SysArm32OnArm64);
        CHECK(a.IsConfirmedSysArm32());
        CHECK(!a.IsConfirmedNativeArm32());
        CHECK(a.ShouldProbePeb64());
    }

    // A2. IsWow64Process2 overrides ambiguous IsWow64Process==FALSE on ARM64 Win10
    {
        WceProcessArchFacts a = WceClassifyProcessArch(
            true, WCE_MACHINE_ARMNT, WCE_MACHINE_ARM64, true, false, true);
        CHECK(a.state == WceProcessArchState::SysArm32OnArm64);
        CHECK(a.IsConfirmedSysArm32());
        CHECK(a.ShouldProbePeb64());
    }

    // A3. IsWow64Process2: Native ARM32 host (processMachine=UNKNOWN, nativeMachine=ARMNT)
    {
        WceProcessArchFacts a = WceClassifyProcessArch(
            true, WCE_MACHINE_UNKNOWN, WCE_MACHINE_ARMNT, true, false, true);
        CHECK(a.state == WceProcessArchState::NativeArm32);
        CHECK(a.IsConfirmedNativeArm32());
        CHECK(!a.IsConfirmedSysArm32());
        CHECK(!a.ShouldProbePeb64());
    }

    // A4. IsWow64Process2: Non-ARM WOW64 / native hosts must NOT be misclassified
    {
        WceProcessArchFacts x86OnAmd64 = WceClassifyProcessArch(
            true, WCE_MACHINE_I386, WCE_MACHINE_AMD64, true, true, false);
        CHECK(x86OnAmd64.state == WceProcessArchState::OtherWow64);
        CHECK(x86OnAmd64.ShouldProbePeb64());

        WceProcessArchFacts x86OnArm64 = WceClassifyProcessArch(
            true, WCE_MACHINE_I386, WCE_MACHINE_ARM64, true, true, false);
        CHECK(x86OnArm64.state == WceProcessArchState::OtherWow64);
        CHECK(x86OnArm64.ShouldProbePeb64());

        WceProcessArchFacts nativeAmd64 = WceClassifyProcessArch(
            true, WCE_MACHINE_UNKNOWN, WCE_MACHINE_AMD64, true, false, false);
        CHECK(nativeAmd64.state == WceProcessArchState::OtherNative);
        CHECK(!nativeAmd64.ShouldProbePeb64());

        WceProcessArchFacts nativeArm64 = WceClassifyProcessArch(
            true, WCE_MACHINE_UNKNOWN, WCE_MACHINE_ARM64, true, false, false);
        CHECK(nativeArm64.state == WceProcessArchState::OtherNative);
        CHECK(!nativeArm64.ShouldProbePeb64());
    }

    // A5. Legacy fallback (no IsWow64Process2): GetNativeSystemInfo=ARMNT + IsWow64=FALSE -> NativeArm32
    {
        WceProcessArchFacts a = WceClassifyProcessArch(
            false, WCE_MACHINE_UNKNOWN, WCE_MACHINE_ARMNT, true, false, true);
        CHECK(a.state == WceProcessArchState::NativeArm32);
        CHECK(!a.ShouldProbePeb64());
    }

    // A6. Legacy fallback: GetNativeSystemInfo=ARM64 overrides ambiguous IsWow64Process==FALSE
    {
        WceProcessArchFacts a = WceClassifyProcessArch(
            false, WCE_MACHINE_UNKNOWN, WCE_MACHINE_ARM64, true, false, true);
        CHECK(a.state == WceProcessArchState::SysArm32OnArm64);
        CHECK(a.ShouldProbePeb64());
    }

    // A7. Legacy fallback: uncorroborated IsWow64Process==FALSE without machine info is Unknown (NOT NativeArm32)
    {
        WceProcessArchFacts a = WceClassifyProcessArch(
            false, WCE_MACHINE_UNKNOWN, WCE_MACHINE_UNKNOWN, true, false, true);
        CHECK(a.state == WceProcessArchState::Unknown);
        CHECK(!a.IsConfirmedNativeArm32());
        CHECK(a.ShouldProbePeb64());
    }

    // A8. Legacy fallback: contradictory ARMNT native + IsWow64==TRUE -> Unknown
    {
        WceProcessArchFacts a = WceClassifyProcessArch(
            false, WCE_MACHINE_UNKNOWN, WCE_MACHINE_ARMNT, true, true, true);
        CHECK(a.state == WceProcessArchState::Unknown);
        CHECK(a.ShouldProbePeb64());
    }

    // A9. Total probe failure -> Unknown, safe PEB64 probing remains enabled
    {
        WceProcessArchFacts a = WceClassifyProcessArch(
            false, WCE_MACHINE_UNKNOWN, WCE_MACHINE_UNKNOWN, false, false, true);
        CHECK(a.state == WceProcessArchState::Unknown);
        CHECK(a.ShouldProbePeb64());
    }

    // A10. Legacy fallback: non-ARM hosts & unknown nativeMachine with IsWow64=TRUE
    {
        // AMD64 host with failed IsWow64Process -> Unknown (NOT OtherNative, keeps PEB64 probe eligible)
        WceProcessArchFacts amd64Unknown = WceClassifyProcessArch(
            false, WCE_MACHINE_UNKNOWN, WCE_MACHINE_AMD64, false, false, false);
        CHECK(amd64Unknown.state == WceProcessArchState::Unknown);
        CHECK(amd64Unknown.ShouldProbePeb64());

        // AMD64 host with IsWow64=TRUE -> OtherWow64; IsWow64=FALSE -> OtherNative
        WceProcessArchFacts amd64Wow = WceClassifyProcessArch(
            false, WCE_MACHINE_UNKNOWN, WCE_MACHINE_AMD64, true, true, false);
        CHECK(amd64Wow.state == WceProcessArchState::OtherWow64);
        CHECK(amd64Wow.ShouldProbePeb64());

        WceProcessArchFacts amd64Native = WceClassifyProcessArch(
            false, WCE_MACHINE_UNKNOWN, WCE_MACHINE_AMD64, true, false, false);
        CHECK(amd64Native.state == WceProcessArchState::OtherNative);
        CHECK(!amd64Native.ShouldProbePeb64());

        // 32-bit I386 host with failed IsWow64Process -> OtherNative; contradictory WOW64=TRUE -> Unknown
        WceProcessArchFacts i386NoWow = WceClassifyProcessArch(
            false, WCE_MACHINE_UNKNOWN, WCE_MACHINE_I386, false, false, false);
        CHECK(i386NoWow.state == WceProcessArchState::OtherNative);
        CHECK(!i386NoWow.ShouldProbePeb64());

        WceProcessArchFacts i386Bad = WceClassifyProcessArch(
            false, WCE_MACHINE_UNKNOWN, WCE_MACHINE_I386, true, true, false);
        CHECK(i386Bad.state == WceProcessArchState::Unknown);
        CHECK(i386Bad.ShouldProbePeb64());

        // ARMNT native host with failed IsWow64Process -> NativeArm32 (no WOW64 on 32-bit ARMNT)
        WceProcessArchFacts armntNoWow = WceClassifyProcessArch(
            false, WCE_MACHINE_UNKNOWN, WCE_MACHINE_ARMNT, false, false, true);
        CHECK(armntNoWow.state == WceProcessArchState::NativeArm32);
        CHECK(!armntNoWow.ShouldProbePeb64());

        // Unknown nativeMachine + IsWow64=TRUE -> SysArm32OnArm64 (if assumedArmnt) or OtherWow64
        WceProcessArchFacts unkWowArm = WceClassifyProcessArch(
            false, WCE_MACHINE_UNKNOWN, WCE_MACHINE_UNKNOWN, true, true, true);
        CHECK(unkWowArm.state == WceProcessArchState::SysArm32OnArm64);
        CHECK(unkWowArm.ShouldProbePeb64());

        WceProcessArchFacts unkWowOther = WceClassifyProcessArch(
            false, WCE_MACHINE_UNKNOWN, WCE_MACHINE_UNKNOWN, true, true, false);
        CHECK(unkWowOther.state == WceProcessArchState::OtherWow64);
        CHECK(unkWowOther.ShouldProbePeb64());
    }

    // A11. WceParseHostPlatformName aliases & edge cases
    {
        WceHostPlatformId id = WceHostPlatformId::Unknown;
        CHECK(!WceParseHostPlatformName(nullptr, id));
        CHECK(!WceParseHostPlatformName("", id));
        CHECK(!WceParseHostPlatformName("auto", id));
        CHECK(!WceParseHostPlatformName("AUTO", id));
        CHECK(!WceParseHostPlatformName("bogus", id));
        CHECK(WceParseHostPlatformName("RT81", id) && id == WceHostPlatformId::WinRT_8_1);
        CHECK(WceParseHostPlatformName("WinRT8.1", id) && id == WceHostPlatformId::WinRT_8_1);
        CHECK(WceParseHostPlatformName("WinRT8.0", id) && id == WceHostPlatformId::WinRT_8_0);
        CHECK(WceParseHostPlatformName("W10M", id) && id == WceHostPlatformId::Win10_Mobile);
        CHECK(WceParseHostPlatformName("iot", id) && id == WceHostPlatformId::Win10_IoT_ARM32);
        CHECK(WceParseHostPlatformName("Win11", id) && id == WceHostPlatformId::Win10_11_SysArm32);
        CHECK(WceParseHostPlatformName("arm32native", id) && id == WceHostPlatformId::Win10_ARM32_Native);
    }

    // --- Part B: Host Platform Profile Classification ---

    // B1. Windows 11 ARM64 (SysArm32 WOW64 via IsWow64Process2, even with IsWow64=FALSE)
    {
        WceHostRawInfo raw;
        raw.osMajor = 10;
        raw.osMinor = 0;
        raw.osBuild = 26100;
        raw.productInfo = 0x30; // PRODUCT_PROFESSIONAL
        raw.arch = WceClassifyProcessArch(
            true, WCE_MACHINE_ARMNT, WCE_MACHINE_ARM64, true, false, true);
        WceHostProfile p = WceResolveHostProfile(raw);
        CHECK(p.id == WceHostPlatformId::Win10_11_SysArm32);
        CHECK(p.detectedId == WceHostPlatformId::Win10_11_SysArm32);
        CHECK(std::strcmp(p.name, "Win10/11-SysArm32") == 0);
        CHECK(p.arch.ShouldProbePeb64());
        CHECK(p.HasQuirk(WCE_HOST_QUIRK_FORCE_ICACHE_FLUSH_ON_DCACHE));
        CHECK(!p.HasQuirk(WCE_HOST_QUIRK_NEEDS_EXTERNAL_A32_ENABLER));
        CHECK(!p.HasQuirk(WCE_HOST_QUIRK_MINIMAL_ONECORE_SHELL));
        CHECK(p.fixedBaseMaxLaunchAttempts == 12);
        CHECK(!p.overridden);
    }

    // B2. Windows RT 8.1 (6.3.9600 native ARM32, no IsWow64Process2)
    {
        WceHostRawInfo raw;
        raw.osMajor = 6;
        raw.osMinor = 3;
        raw.osBuild = 9600;
        raw.productInfo = WCE_SKU_CORE_ARM;
        raw.arch = WceClassifyProcessArch(
            false, WCE_MACHINE_UNKNOWN, WCE_MACHINE_ARMNT, true, false, true);
        WceHostProfile p = WceResolveHostProfile(raw);
        CHECK(p.id == WceHostPlatformId::WinRT_8_1);
        CHECK(p.detectedId == WceHostPlatformId::WinRT_8_1);
        CHECK(std::strcmp(p.name, "WinRT-8.1") == 0);
        CHECK(!p.arch.ShouldProbePeb64());
        CHECK(p.HasQuirk(WCE_HOST_QUIRK_FORCE_ICACHE_FLUSH_ON_DCACHE));
        CHECK(p.HasQuirk(WCE_HOST_QUIRK_LOW_VA_ASLR_COLLISION_PRONE));
        CHECK(p.HasQuirk(WCE_HOST_QUIRK_NEEDS_EXTERNAL_A32_ENABLER));
        CHECK(p.HasQuirk(WCE_HOST_QUIRK_LEGACY_NT6X_API));
        CHECK(!p.HasQuirk(WCE_HOST_QUIRK_MINIMAL_ONECORE_SHELL));
        CHECK(p.fixedBaseMaxLaunchAttempts == 24);
    }

    // B3. Windows RT 8.0 (6.2.9200 native ARM32)
    {
        WceHostRawInfo raw;
        raw.osMajor = 6;
        raw.osMinor = 2;
        raw.osBuild = 9200;
        raw.productInfo = WCE_SKU_CORE_ARM;
        raw.arch = WceClassifyProcessArch(
            false, WCE_MACHINE_UNKNOWN, WCE_MACHINE_ARMNT, true, false, true);
        WceHostProfile p = WceResolveHostProfile(raw);
        CHECK(p.id == WceHostPlatformId::WinRT_8_0);
        CHECK(p.HasQuirk(WCE_HOST_QUIRK_NEEDS_EXTERNAL_A32_ENABLER));
        CHECK(p.HasQuirk(WCE_HOST_QUIRK_LEGACY_NT6X_API));
        CHECK(!p.arch.ShouldProbePeb64());
    }

    // B4. Windows 10 Mobile (10.0.15254 native ARM32, PRODUCT_MOBILE_CORE / ENTERPRISE)
    for (uint32_t sku : { WCE_SKU_MOBILE_CORE, WCE_SKU_MOBILE_ENTERPRISE })
    {
        WceHostRawInfo raw;
        raw.osMajor = 10;
        raw.osMinor = 0;
        raw.osBuild = 15254;
        raw.productInfo = sku;
        raw.arch = WceClassifyProcessArch(
            false, WCE_MACHINE_UNKNOWN, WCE_MACHINE_ARMNT, true, false, true);
        WceHostProfile p = WceResolveHostProfile(raw);
        CHECK(p.id == WceHostPlatformId::Win10_Mobile);
        CHECK(std::strcmp(p.name, "Win10-Mobile") == 0);
        CHECK(!p.arch.ShouldProbePeb64());
        CHECK(p.HasQuirk(WCE_HOST_QUIRK_FORCE_ICACHE_FLUSH_ON_DCACHE));
        CHECK(p.HasQuirk(WCE_HOST_QUIRK_LOW_VA_ASLR_COLLISION_PRONE));
        CHECK(p.HasQuirk(WCE_HOST_QUIRK_MINIMAL_ONECORE_SHELL));
        CHECK(!p.HasQuirk(WCE_HOST_QUIRK_NEEDS_EXTERNAL_A32_ENABLER));
        CHECK(!p.HasQuirk(WCE_HOST_QUIRK_LEGACY_NT6X_API));
        CHECK(p.fixedBaseMaxLaunchAttempts == 24);
    }

    // B5. Windows 10 IoT Core & Commercial ARM32
    for (uint32_t sku : { WCE_SKU_IOTUAP, WCE_SKU_IOTUAP_COMMERCIAL })
    {
        WceHostRawInfo raw;
        raw.osMajor = 10;
        raw.osMinor = 0;
        raw.osBuild = 17763;
        raw.productInfo = sku;
        raw.arch = WceClassifyProcessArch(
            true, WCE_MACHINE_UNKNOWN, WCE_MACHINE_ARMNT, true, false, true);
        WceHostProfile p = WceResolveHostProfile(raw);
        CHECK(p.id == WceHostPlatformId::Win10_IoT_ARM32);
        CHECK(p.HasQuirk(WCE_HOST_QUIRK_MINIMAL_ONECORE_SHELL));
        CHECK(!p.arch.ShouldProbePeb64());
    }

    // B6. Generic native Windows 10 ARM32 (confirmed NativeArm32 + desktop/unknown SKU)
    {
        WceHostRawInfo raw;
        raw.osMajor = 10;
        raw.osMinor = 0;
        raw.osBuild = 17763;
        raw.productInfo = 0x30;
        raw.arch = WceClassifyProcessArch(
            true, WCE_MACHINE_UNKNOWN, WCE_MACHINE_ARMNT, true, false, true);
        WceHostProfile p = WceResolveHostProfile(raw);
        CHECK(p.id == WceHostPlatformId::Win10_ARM32_Native);
        CHECK(!p.HasQuirk(WCE_HOST_QUIRK_MINIMAL_ONECORE_SHELL));
        CHECK(p.HasQuirk(WCE_HOST_QUIRK_LOW_VA_ASLR_COLLISION_PRONE));
    }

    // B7. Non-ARM host (e.g. x86 on AMD64) must stay Unknown, never SysArm32/NativeArm32
    {
        WceHostRawInfo raw;
        raw.osMajor = 10;
        raw.osMinor = 0;
        raw.osBuild = 26100;
        raw.productInfo = 0x30;
        raw.arch = WceClassifyProcessArch(
            true, WCE_MACHINE_I386, WCE_MACHINE_AMD64, true, true, false);
        WceHostProfile p = WceResolveHostProfile(raw);
        CHECK(p.id == WceHostPlatformId::Unknown);
        CHECK(p.detectedId == WceHostPlatformId::Unknown);
        CHECK(p.arch.ShouldProbePeb64());
    }

    // --- Part C: Policy Override Isolation & PEB64 Decision (Issue #104) ---

    // C1. SysArm32 + WCECL_HOST_PROFILE=winrt81 + quirksClear:
    //     policy switches to WinRT-8.1, but physical arch & PEB64 update stay active!
    {
        WceHostRawInfo raw;
        raw.osMajor = 10;
        raw.osMinor = 0;
        raw.osBuild = 26100;
        raw.arch = WceClassifyProcessArch(
            true, WCE_MACHINE_ARMNT, WCE_MACHINE_ARM64, true, true, true);
        std::strcpy(raw.overrideProfile, "winrt81");
        raw.quirksClear = 0xFFFFFFFFu;
        WceHostProfile p = WceResolveHostProfile(raw);
        CHECK(p.id == WceHostPlatformId::WinRT_8_1);
        CHECK(p.detectedId == WceHostPlatformId::Win10_11_SysArm32);
        CHECK(p.overridden);
        CHECK(p.quirks == 0u);
        CHECK(p.arch.IsConfirmedSysArm32());
        CHECK(p.arch.ShouldProbePeb64());
        CHECK(WceDecidePeb64Action(p.arch, /*peb64Detected=*/true, /*skipPeb64=*/false) ==
              WcePeb64Action::Update);
        CHECK(WceDecidePeb64Action(p.arch, /*peb64Detected=*/true, /*skipPeb64=*/true) ==
              WcePeb64Action::SkipRequested);
        CHECK(WceDecidePeb64Action(p.arch, /*peb64Detected=*/false, /*skipPeb64=*/false) ==
              WcePeb64Action::WarnMissing);
        CHECK(WceDecidePeb64Action(p.arch, /*peb64Detected=*/false, /*skipPeb64=*/true) ==
              WcePeb64Action::NotDetected);
    }

    // C2. Native ARM32 + WCECL_HOST_PROFILE=sysarm32 + quirksAdd:
    //     policy switches to SysArm32, but physical arch stays NativeArm32 -> no PEB64 write!
    {
        WceHostRawInfo raw;
        raw.osMajor = 6;
        raw.osMinor = 3;
        raw.osBuild = 9600;
        raw.productInfo = WCE_SKU_CORE_ARM;
        raw.arch = WceClassifyProcessArch(
            false, WCE_MACHINE_UNKNOWN, WCE_MACHINE_ARMNT, true, false, true);
        std::strcpy(raw.overrideProfile, "sysarm32");
        raw.quirksAdd = 0xFFFFFFFFu;
        WceHostProfile p = WceResolveHostProfile(raw);
        CHECK(p.id == WceHostPlatformId::Win10_11_SysArm32);
        CHECK(p.detectedId == WceHostPlatformId::WinRT_8_1);
        CHECK(p.overridden);
        CHECK(p.arch.IsConfirmedNativeArm32());
        CHECK(!p.arch.ShouldProbePeb64());
        CHECK(WceDecidePeb64Action(p.arch, /*peb64Detected=*/false, /*skipPeb64=*/false) ==
              WcePeb64Action::NotApplicable);
        CHECK(WceDecidePeb64Action(p.arch, /*peb64Detected=*/true, /*skipPeb64=*/false) ==
              WcePeb64Action::NotApplicable);
    }

    // C3. Override profile + quirk add/clear bitmasks
    {
        WceHostRawInfo raw;
        raw.osMajor = 10;
        raw.osMinor = 0;
        raw.osBuild = 26100;
        raw.arch = WceClassifyProcessArch(
            true, WCE_MACHINE_ARMNT, WCE_MACHINE_ARM64, true, true, true);
        std::strcpy(raw.overrideProfile, "win10mobile");
        raw.quirksAdd = WCE_HOST_QUIRK_LEGACY_NT6X_API;
        raw.quirksClear = WCE_HOST_QUIRK_MINIMAL_ONECORE_SHELL;
        WceHostProfile p = WceResolveHostProfile(raw);
        CHECK(p.id == WceHostPlatformId::Win10_Mobile);
        CHECK(p.detectedId == WceHostPlatformId::Win10_11_SysArm32);
        CHECK(p.overridden);
        CHECK(p.HasQuirk(WCE_HOST_QUIRK_LEGACY_NT6X_API));
        CHECK(!p.HasQuirk(WCE_HOST_QUIRK_MINIMAL_ONECORE_SHELL));
        CHECK(p.HasQuirk(WCE_HOST_QUIRK_FORCE_ICACHE_FLUSH_ON_DCACHE));
    }

    // --- Part D: Consistent SKU Fallback & Contradictions (Issue #106) ---

    // D1. Unknown arch (probe failed) + Mobile / Mobile Enterprise -> Win10_Mobile
    //     (physical arch remains Unknown, NOT promoted to NativeArm32!)
    for (uint32_t sku : { WCE_SKU_MOBILE_CORE, WCE_SKU_MOBILE_ENTERPRISE })
    {
        WceHostRawInfo raw;
        raw.osMajor = 10;
        raw.osMinor = 0;
        raw.productInfo = sku;
        WceHostProfile p = WceResolveHostProfile(raw);
        CHECK(p.id == WceHostPlatformId::Win10_Mobile);
        CHECK(p.HasQuirk(WCE_HOST_QUIRK_MINIMAL_ONECORE_SHELL));
        CHECK(p.arch.state == WceProcessArchState::Unknown);
        CHECK(p.arch.ShouldProbePeb64());
    }

    // D2. Unknown arch (probe failed) + IoT Core / IoT Commercial -> Win10_IoT_ARM32
    for (uint32_t sku : { WCE_SKU_IOTUAP, WCE_SKU_IOTUAP_COMMERCIAL })
    {
        WceHostRawInfo raw;
        raw.osMajor = 10;
        raw.osMinor = 0;
        raw.productInfo = sku;
        WceHostProfile p = WceResolveHostProfile(raw);
        CHECK(p.id == WceHostPlatformId::Win10_IoT_ARM32);
        CHECK(p.HasQuirk(WCE_HOST_QUIRK_MINIMAL_ONECORE_SHELL));
        CHECK(p.arch.state == WceProcessArchState::Unknown);
        CHECK(p.arch.ShouldProbePeb64());
    }

    // D3. Unknown arch + OS 10.0 + desktop/unknown SKU -> Unknown (never guesses NativeArm32)
    {
        WceHostRawInfo raw;
        raw.osMajor = 10;
        raw.osMinor = 0;
        raw.productInfo = 0x30;
        raw.arch = WceClassifyProcessArch(
            false, WCE_MACHINE_UNKNOWN, WCE_MACHINE_UNKNOWN, true, false, true);
        WceHostProfile p = WceResolveHostProfile(raw);
        CHECK(p.id == WceHostPlatformId::Unknown);
        CHECK(p.arch.ShouldProbePeb64());
    }

    // D4. Missing OS version (RtlGetVersion failed) + unambiguous SKUs
    {
        WceHostRawInfo m;
        m.productInfo = WCE_SKU_MOBILE_CORE;
        CHECK(WceResolveHostProfile(m).id == WceHostPlatformId::Win10_Mobile);

        WceHostRawInfo iot;
        iot.productInfo = WCE_SKU_IOTUAP_COMMERCIAL;
        CHECK(WceResolveHostProfile(iot).id == WceHostPlatformId::Win10_IoT_ARM32);

        WceHostRawInfo rt;
        rt.productInfo = WCE_SKU_CORE_ARM;
        CHECK(WceResolveHostProfile(rt).id == WceHostPlatformId::WinRT_8_1);
    }

    // D5. Missing SKU (GetProductInfo failed) + RT 8.1 / RT 8.0 version
    {
        WceHostRawInfo rt81;
        rt81.osMajor = 6;
        rt81.osMinor = 3;
        rt81.productInfo = 0;
        CHECK(WceResolveHostProfile(rt81).id == WceHostPlatformId::WinRT_8_1);

        WceHostRawInfo rt80;
        rt80.osMajor = 6;
        rt80.osMinor = 2;
        rt80.productInfo = 0;
        CHECK(WceResolveHostProfile(rt80).id == WceHostPlatformId::WinRT_8_0);
    }

    // D6. Contradictory OS + SKU pairs -> Unknown
    {
        WceHostRawInfo bad1;
        bad1.osMajor = 6;
        bad1.osMinor = 3;
        bad1.productInfo = WCE_SKU_MOBILE_CORE;
        bad1.arch = WceClassifyProcessArch(
            false, WCE_MACHINE_UNKNOWN, WCE_MACHINE_ARMNT, true, false, true);
        CHECK(WceResolveHostProfile(bad1).id == WceHostPlatformId::Unknown);

        WceHostRawInfo bad2;
        bad2.osMajor = 6;
        bad2.osMinor = 2;
        bad2.productInfo = WCE_SKU_IOTUAP;
        CHECK(WceResolveHostProfile(bad2).id == WceHostPlatformId::Unknown);

        WceHostRawInfo bad3;
        bad3.osMajor = 10;
        bad3.osMinor = 0;
        bad3.productInfo = WCE_SKU_CORE_ARM;
        bad3.arch = WceClassifyProcessArch(
            true, WCE_MACHINE_UNKNOWN, WCE_MACHINE_ARMNT, true, false, true);
        CHECK(WceResolveHostProfile(bad3).id == WceHostPlatformId::Unknown);

        // Unconfirmed arch + NT 6.3 + non-ARM desktop Pro SKU -> Unknown
        WceHostRawInfo bad4;
        bad4.osMajor = 6;
        bad4.osMinor = 3;
        bad4.productInfo = 0x30;
        CHECK(WceResolveHostProfile(bad4).id == WceHostPlatformId::Unknown);
    }

    // D7. Definitive SysArm32 machine pair overrides even an unexpected SKU
    {
        WceHostRawInfo raw;
        raw.osMajor = 10;
        raw.osMinor = 0;
        raw.productInfo = WCE_SKU_IOTUAP;
        raw.arch = WceClassifyProcessArch(
            true, WCE_MACHINE_ARMNT, WCE_MACHINE_ARM64, true, false, true);
        WceHostProfile p = WceResolveHostProfile(raw);
        CHECK(p.id == WceHostPlatformId::Win10_11_SysArm32);
        CHECK(p.arch.IsConfirmedSysArm32());
    }

    // D8. Total probe failure -> Unknown fallback with safe PEB64 probing
    {
        WceHostRawInfo raw;
        WceHostProfile p = WceResolveHostProfile(raw);
        CHECK(p.id == WceHostPlatformId::Unknown);
        CHECK(p.HasQuirk(WCE_HOST_QUIRK_FORCE_ICACHE_FLUSH_ON_DCACHE));
        CHECK(p.arch.ShouldProbePeb64());
        CHECK(WceDecidePeb64Action(p.arch, /*peb64Detected=*/true, /*skipPeb64=*/false) ==
              WcePeb64Action::Update);
        CHECK(WceDecidePeb64Action(p.arch, /*peb64Detected=*/false, /*skipPeb64=*/false) ==
              WcePeb64Action::NotDetected);
    }

    std::printf("test_host_platform: %d checks, %d failures\n", g_checks, g_failures);
    return g_failures == 0 ? 0 : 1;
}
