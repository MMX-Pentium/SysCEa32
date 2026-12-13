// Host unit tests for PELauncher fixed-base pre-reservation helpers
// (ComputeFixedBaseReserveRange and AppendMemoryReserveAttribute).

#include "fixed_base_reserve.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <vector>

namespace {

int g_failed = 0;

#define CHECK(cond)                                                            \
    do                                                                         \
    {                                                                          \
        if (!(cond))                                                           \
        {                                                                      \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);    \
            ++g_failed;                                                        \
            return;                                                            \
        }                                                                      \
    } while (0)

void TestComputeRange_ZkBrowser16MiB()
{
    uint64_t base = 0, size = 0;
    CHECK(ComputeFixedBaseReserveRange(0x00010000ULL, 0x00FE4000ULL, 0x7FFF0000ULL, &base, &size));
    CHECK(base == 0x00010000ULL);
    CHECK(size == 0x00FE4000ULL);
}

void TestComputeRange_AlignsBaseDownAndEndUp()
{
    // Base 0x00023000 -> rounds down to 0x00020000.
    // End  0x00023000 + 0x1234 = 0x00024234 -> rounds up to 0x00025000.
    // Size = 0x00005000.
    uint64_t base = 0, size = 0;
    CHECK(ComputeFixedBaseReserveRange(0x00023000ULL, 0x00001234ULL, 0x7FFF0000ULL, &base, &size));
    CHECK(base == 0x00020000ULL);
    CHECK(size == 0x00005000ULL);
}

void TestComputeRange_RejectsInvalidAndOverflow()
{
    uint64_t base = 0, size = 0;
    // Below NULL-page guard 0x10000
    CHECK(!ComputeFixedBaseReserveRange(0x00000000ULL, 0x00010000ULL, 0x7FFF0000ULL, &base, &size));
    CHECK(!ComputeFixedBaseReserveRange(0x0000F000ULL, 0x00010000ULL, 0x7FFF0000ULL, &base, &size));
    // Zero size
    CHECK(!ComputeFixedBaseReserveRange(0x00010000ULL, 0x0ULL, 0x7FFF0000ULL, &base, &size));
    // Exceeds maxUserAddress
    CHECK(!ComputeFixedBaseReserveRange(0x00010000ULL, 0x7FFF0000ULL, 0x7FFF0000ULL, &base, &size));
    CHECK(!ComputeFixedBaseReserveRange(0x7FFE0000ULL, 0x00020000ULL, 0x7FFF0000ULL, &base, &size));
    // Overflow
    CHECK(!ComputeFixedBaseReserveRange(UINT64_MAX - 0x1000ULL, 0x2000ULL, UINT64_MAX, &base, &size));
    // rawEnd in (UINT64_MAX - 0xFFF, UINT64_MAX] page-alignment overflow
    CHECK(!ComputeFixedBaseReserveRange(UINT64_MAX - 0x2000ULL, 0x1800ULL, UINT64_MAX, &base, &size));
    // Exact alignedEnd == maxUserAddress passes; non-page-aligned rawEnd that rounds past maxUserAddress fails
    CHECK(ComputeFixedBaseReserveRange(0x7FFE0000ULL, 0x00010000ULL, 0x7FFF0000ULL, &base, &size));
    CHECK(base == 0x7FFE0000ULL && size == 0x00010000ULL);
    CHECK(!ComputeFixedBaseReserveRange(0x7FFE0000ULL, 0x00010001ULL, 0x7FFF0000ULL, &base, &size));
    CHECK(!ComputeFixedBaseReserveRange(0x7FFE0000ULL, 0x0000FFFFULL, 0x7FFEFFFFULL, &base, &size));
    // 64-bit maxUserAddress boundary
    CHECK(ComputeFixedBaseReserveRange(0x0000000140000000ULL, 0x02000000ULL, 0x00007FFFFFFE0000ULL, &base, &size));
    CHECK(base == 0x0000000140000000ULL && size == 0x02000000ULL);
    CHECK(!ComputeFixedBaseReserveRange(0x00010000ULL, 0x1000ULL, 0x7FFF0000ULL, nullptr, &size));
    CHECK(!ComputeFixedBaseReserveRange(0x00010000ULL, 0x1000ULL, 0x7FFF0000ULL, &base, nullptr));
}

void TestComputeRange_VeryLarge64MiB()
{
    uint64_t base = 0, size = 0;
    CHECK(ComputeFixedBaseReserveRange(0x00010000ULL, 0x04000000ULL, 0x7FFF0000ULL, &base, &size));
    CHECK(base == 0x00010000ULL);
    CHECK(size == 0x04000000ULL);
}

template <typename PtrT>
void TestAppendAttribute_Arch(PtrT fakeReservePtr)
{
    using Attr = WcePsAttributeT<PtrT>;
    using MemRes = WcePsMemoryReserveT<PtrT>;

    // Build an input PS_ATTRIBUTE_LIST with 2 existing attributes.
    const size_t origLen = sizeof(PtrT) + 2 * sizeof(Attr);
    std::vector<uint8_t> orig(origLen, 0);

    const PtrT origLenField = static_cast<PtrT>(origLen);
    memcpy(orig.data(), &origLenField, sizeof(PtrT));

    Attr a0 = {};
    a0.Attribute    = static_cast<PtrT>(0x20005u); // PS_ATTRIBUTE_IMAGE_NAME
    a0.Size         = static_cast<PtrT>(64);
    a0.Value        = static_cast<PtrT>(0x11223344u);
    a0.ReturnLength = 0;

    Attr a1 = {};
    a1.Attribute    = static_cast<PtrT>(0x10003u); // PS_ATTRIBUTE_CLIENT_ID
    a1.Size         = static_cast<PtrT>(2 * sizeof(PtrT));
    a1.Value        = static_cast<PtrT>(0x55667788u);
    a1.ReturnLength = static_cast<PtrT>(0x1000u);

    memcpy(orig.data() + sizeof(PtrT), &a0, sizeof(Attr));
    memcpy(orig.data() + sizeof(PtrT) + sizeof(Attr), &a1, sizeof(Attr));

    std::vector<uint8_t> out(origLen + sizeof(Attr), 0xCC);
    size_t newLen = 0;
    CHECK(AppendMemoryReserveAttribute<PtrT>(orig.data(), out.data(), out.size(), fakeReservePtr, &newLen));
    CHECK(newLen == origLen + sizeof(Attr));

    PtrT outLenField = 0;
    memcpy(&outLenField, out.data(), sizeof(PtrT));
    CHECK(outLenField == static_cast<PtrT>(newLen));

    Attr out0 = {}, out1 = {}, out2 = {};
    memcpy(&out0, out.data() + sizeof(PtrT), sizeof(Attr));
    memcpy(&out1, out.data() + sizeof(PtrT) + sizeof(Attr), sizeof(Attr));
    memcpy(&out2, out.data() + sizeof(PtrT) + 2 * sizeof(Attr), sizeof(Attr));

    CHECK(memcmp(&out0, &a0, sizeof(Attr)) == 0);
    CHECK(memcmp(&out1, &a1, sizeof(Attr)) == 0);
    CHECK(out2.Attribute == static_cast<PtrT>(WCE_PS_ATTRIBUTE_MEMORY_RESERVE));
    CHECK(out2.Size == static_cast<PtrT>(sizeof(MemRes)));
    CHECK(out2.Value == fakeReservePtr);
    CHECK(out2.ReturnLength == 0);

    // Reject duplicate PS_ATTRIBUTE_MEMORY_RESERVE.
    std::vector<uint8_t> outDup(out.size() + sizeof(Attr), 0);
    size_t dupLen = 0;
    CHECK(!AppendMemoryReserveAttribute<PtrT>(out.data(), outDup.data(), outDup.size(), fakeReservePtr, &dupLen));

    // Reject insufficient output buffer capacity.
    std::vector<uint8_t> tooSmall(origLen + sizeof(Attr) - 1, 0);
    CHECK(!AppendMemoryReserveAttribute<PtrT>(orig.data(), tooSmall.data(), tooSmall.size(), fakeReservePtr, &dupLen));

    // Reject unaligned TotalLength.
    std::vector<uint8_t> badLen = orig;
    const PtrT unaligned = static_cast<PtrT>(origLen + 3);
    memcpy(badLen.data(), &unaligned, sizeof(PtrT));
    CHECK(!AppendMemoryReserveAttribute<PtrT>(badLen.data(), out.data(), out.size(), fakeReservePtr, &dupLen));

    // Reject TotalLength < sizeof(PtrT).
    const PtrT tiny = static_cast<PtrT>(sizeof(PtrT) - 1);
    memcpy(badLen.data(), &tiny, sizeof(PtrT));
    CHECK(!AppendMemoryReserveAttribute<PtrT>(badLen.data(), out.data(), out.size(), fakeReservePtr, &dupLen));

    // Reject nullptr args and outBufCapacity < sizeof(Attr).
    CHECK(!AppendMemoryReserveAttribute<PtrT>(nullptr, out.data(), out.size(), fakeReservePtr, &dupLen));
    CHECK(!AppendMemoryReserveAttribute<PtrT>(orig.data(), nullptr, out.size(), fakeReservePtr, &dupLen));
    CHECK(!AppendMemoryReserveAttribute<PtrT>(orig.data(), out.data(), out.size(), fakeReservePtr, nullptr));
    CHECK(!AppendMemoryReserveAttribute<PtrT>(orig.data(), out.data(), sizeof(Attr) - 1, fakeReservePtr, &dupLen));
}

void TestAppendAttribute_Uint64WraparoundRejected()
{
    // Regression: origTotalLen = UINT64_MAX - 23 (0xFFFFFFFFFFFFFFE8) passes
    // (origTotalLen - 8) % 32 == 0 and wraps origTotalLen + 32 to 8.
    uint64_t badOrigTotal = UINT64_MAX - 23ULL;
    uint8_t out[128] = {};
    size_t newLen = 0;
    CHECK(!AppendMemoryReserveAttribute<uint64_t>(&badOrigTotal, out, sizeof(out), 0x10000ULL, &newLen));
}

void TestAppendAttribute_EmptyOrigList()
{
    uint32_t origTotal = sizeof(uint32_t);
    uint8_t out[sizeof(uint32_t) + sizeof(WcePsAttributeT<uint32_t>)] = {};
    size_t newLen = 0;
    CHECK(AppendMemoryReserveAttribute<uint32_t>(&origTotal, out, sizeof(out), 0x12340000u, &newLen));
    CHECK(newLen == sizeof(out));
}

} // namespace

int main()
{
    TestComputeRange_ZkBrowser16MiB();
    TestComputeRange_AlignsBaseDownAndEndUp();
    TestComputeRange_RejectsInvalidAndOverflow();
    TestComputeRange_VeryLarge64MiB();
    TestAppendAttribute_Arch<uint32_t>(0x00AA5500u);
    TestAppendAttribute_Arch<uint64_t>(0x0000000123456780ULL);
    TestAppendAttribute_EmptyOrigList();
    TestAppendAttribute_Uint64WraparoundRejected();

    if (g_failed != 0)
    {
        fprintf(stderr, "test_fixed_base_reserve: %d failure(s)\n", g_failed);
        return 1;
    }

    printf("test_fixed_base_reserve: ALL PASS\n");
    return 0;
}
