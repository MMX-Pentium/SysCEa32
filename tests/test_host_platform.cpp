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
    // 1. Windows 11 ARM64 (SysArm32 WOW64)
    {
        WceHostRawInfo raw;
        raw.osMajor = 10;
        raw.osMinor = 0;
        raw.osBuild = 26100;
        raw.productInfo = 0x30; // PRODUCT_PROFESSIONAL
        raw.isWow64Known = true;
        raw.isWow64 = true;
        WceHostProfile p = WceResolveHostProfile(raw);
        CHECK(p.id == WceHostPlatformId::Win10_11_SysArm32);
        CHECK(std::strcmp(p.name, "Win10/11-SysArm32") == 0);
        CHECK(p.HasQuirk(WCE_HOST_QUIRK_HAS_WOW64_PEB64));
        CHECK(p.HasQuirk(WCE_HOST_QUIRK_FORCE_ICACHE_FLUSH_ON_DCACHE));
        CHECK(!p.HasQuirk(WCE_HOST_QUIRK_NATIVE_ARM32_KERNEL));
        CHECK(!p.HasQuirk(WCE_HOST_QUIRK_NEEDS_EXTERNAL_A32_ENABLER));
        CHECK(!p.HasQuirk(WCE_HOST_QUIRK_MINIMAL_ONECORE_SHELL));
        CHECK(p.fixedBaseMaxLaunchAttempts == 12);
        CHECK(!p.overridden);
    }

    // 2. Windows RT 8.1 (6.3.9600 native ARM32)
    {
        WceHostRawInfo raw;
        raw.osMajor = 6;
        raw.osMinor = 3;
        raw.osBuild = 9600;
        raw.productInfo = WCE_SKU_CORE_ARM;
        raw.isWow64Known = true;
        raw.isWow64 = false;
        WceHostProfile p = WceResolveHostProfile(raw);
        CHECK(p.id == WceHostPlatformId::WinRT_8_1);
        CHECK(std::strcmp(p.name, "WinRT-8.1") == 0);
        CHECK(!p.HasQuirk(WCE_HOST_QUIRK_HAS_WOW64_PEB64));
        CHECK(p.HasQuirk(WCE_HOST_QUIRK_NATIVE_ARM32_KERNEL));
        CHECK(p.HasQuirk(WCE_HOST_QUIRK_FORCE_ICACHE_FLUSH_ON_DCACHE));
        CHECK(p.HasQuirk(WCE_HOST_QUIRK_LOW_VA_ASLR_COLLISION_PRONE));
        CHECK(p.HasQuirk(WCE_HOST_QUIRK_NEEDS_EXTERNAL_A32_ENABLER));
        CHECK(p.HasQuirk(WCE_HOST_QUIRK_LEGACY_NT6X_API));
        CHECK(!p.HasQuirk(WCE_HOST_QUIRK_MINIMAL_ONECORE_SHELL));
        CHECK(p.fixedBaseMaxLaunchAttempts == 24);
    }

    // 3. Windows RT 8.0 (6.2.9200 native ARM32)
    {
        WceHostRawInfo raw;
        raw.osMajor = 6;
        raw.osMinor = 2;
        raw.osBuild = 9200;
        raw.productInfo = WCE_SKU_CORE_ARM;
        raw.isWow64Known = true;
        raw.isWow64 = false;
        WceHostProfile p = WceResolveHostProfile(raw);
        CHECK(p.id == WceHostPlatformId::WinRT_8_0);
        CHECK(p.HasQuirk(WCE_HOST_QUIRK_NEEDS_EXTERNAL_A32_ENABLER));
        CHECK(p.HasQuirk(WCE_HOST_QUIRK_LEGACY_NT6X_API));
        CHECK(!p.HasQuirk(WCE_HOST_QUIRK_HAS_WOW64_PEB64));
    }

    // 4. Windows 10 Mobile (10.0.15254 native ARM32, PRODUCT_MOBILE_CORE / ENTERPRISE)
    for (uint32_t sku : { WCE_SKU_MOBILE_CORE, WCE_SKU_MOBILE_ENTERPRISE })
    {
        WceHostRawInfo raw;
        raw.osMajor = 10;
        raw.osMinor = 0;
        raw.osBuild = 15254;
        raw.productInfo = sku;
        raw.isWow64Known = true;
        raw.isWow64 = false;
        WceHostProfile p = WceResolveHostProfile(raw);
        CHECK(p.id == WceHostPlatformId::Win10_Mobile);
        CHECK(std::strcmp(p.name, "Win10-Mobile") == 0);
        CHECK(!p.HasQuirk(WCE_HOST_QUIRK_HAS_WOW64_PEB64));
        CHECK(p.HasQuirk(WCE_HOST_QUIRK_NATIVE_ARM32_KERNEL));
        CHECK(p.HasQuirk(WCE_HOST_QUIRK_FORCE_ICACHE_FLUSH_ON_DCACHE));
        CHECK(p.HasQuirk(WCE_HOST_QUIRK_LOW_VA_ASLR_COLLISION_PRONE));
        CHECK(p.HasQuirk(WCE_HOST_QUIRK_MINIMAL_ONECORE_SHELL));
        CHECK(!p.HasQuirk(WCE_HOST_QUIRK_NEEDS_EXTERNAL_A32_ENABLER));
        CHECK(!p.HasQuirk(WCE_HOST_QUIRK_LEGACY_NT6X_API));
        CHECK(p.fixedBaseMaxLaunchAttempts == 24);
    }

    // 5. Windows 10 IoT Core ARM32
    {
        WceHostRawInfo raw;
        raw.osMajor = 10;
        raw.osMinor = 0;
        raw.osBuild = 17763;
        raw.productInfo = WCE_SKU_IOTUAP;
        raw.isWow64Known = true;
        raw.isWow64 = false;
        WceHostProfile p = WceResolveHostProfile(raw);
        CHECK(p.id == WceHostPlatformId::Win10_IoT_ARM32);
        CHECK(p.HasQuirk(WCE_HOST_QUIRK_MINIMAL_ONECORE_SHELL));
        CHECK(!p.HasQuirk(WCE_HOST_QUIRK_HAS_WOW64_PEB64));
    }

    // 6. Generic native Windows 10 ARM32
    {
        WceHostRawInfo raw;
        raw.osMajor = 10;
        raw.osMinor = 0;
        raw.osBuild = 17763;
        raw.productInfo = 0x30;
        raw.isWow64Known = true;
        raw.isWow64 = false;
        WceHostProfile p = WceResolveHostProfile(raw);
        CHECK(p.id == WceHostPlatformId::Win10_ARM32_Native);
        CHECK(!p.HasQuirk(WCE_HOST_QUIRK_MINIMAL_ONECORE_SHELL));
        CHECK(p.HasQuirk(WCE_HOST_QUIRK_LOW_VA_ASLR_COLLISION_PRONE));
    }

    // 7. Override profile + quirk add/clear bitmasks
    {
        WceHostRawInfo raw;
        raw.osMajor = 10;
        raw.osMinor = 0;
        raw.osBuild = 26100;
        raw.isWow64Known = true;
        raw.isWow64 = true;
        std::strcpy(raw.overrideProfile, "win10mobile");
        raw.quirksAdd = WCE_HOST_QUIRK_LEGACY_NT6X_API;
        raw.quirksClear = WCE_HOST_QUIRK_MINIMAL_ONECORE_SHELL;
        WceHostProfile p = WceResolveHostProfile(raw);
        CHECK(p.id == WceHostPlatformId::Win10_Mobile);
        CHECK(p.overridden);
        CHECK(p.HasQuirk(WCE_HOST_QUIRK_LEGACY_NT6X_API));
        CHECK(!p.HasQuirk(WCE_HOST_QUIRK_MINIMAL_ONECORE_SHELL));
        CHECK(p.HasQuirk(WCE_HOST_QUIRK_FORCE_ICACHE_FLUSH_ON_DCACHE));
    }

    // 8. Unknown fallback when probes fail
    {
        WceHostRawInfo raw;
        WceHostProfile p = WceResolveHostProfile(raw);
        CHECK(p.id == WceHostPlatformId::Unknown);
        CHECK(p.HasQuirk(WCE_HOST_QUIRK_FORCE_ICACHE_FLUSH_ON_DCACHE));
        CHECK(p.HasQuirk(WCE_HOST_QUIRK_HAS_WOW64_PEB64));
    }

    std::printf("test_host_platform: %d checks, %d failures\n", g_checks, g_failures);
    return g_failures == 0 ? 0 : 1;
}
