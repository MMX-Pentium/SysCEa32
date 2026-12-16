#include "guest_heap.h"

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <set>
#include <thread>
#include <vector>

namespace {
using namespace wcecl;

#define CHECK(expr) do { if (!(expr)) { \
    std::fprintf(stderr, "Line %d failed: %s\n", __LINE__, #expr); \
    std::abort(); \
} } while (false)

constexpr uint8_t kRw = kRead | kWrite;

uint8_t Pattern(uint8_t seed, uint32_t index) {
    return uint8_t(seed + index * 7u + (index >> 3));
}

void Fill(GuestMemory& mem, uint32_t va, uint32_t size, uint8_t seed) {
    std::vector<uint8_t> bytes(size);
    for (uint32_t i = 0; i < size; ++i) bytes[i] = Pattern(seed, i);
    CHECK(mem.WriteBytes(va, bytes.data(), bytes.size()));
}

void Verify(GuestMemory& mem, uint32_t va, uint32_t size, uint8_t seed) {
    std::vector<uint8_t> bytes(size);
    CHECK(mem.ReadBytes(va, bytes.data(), bytes.size()));
    for (uint32_t i = 0; i < size; ++i) CHECK(bytes[i] == Pattern(seed, i));
}

void CheckZero(GuestMemory& mem, uint32_t va, uint32_t size) {
    std::vector<uint8_t> bytes(size);
    CHECK(mem.ReadBytes(va, bytes.data(), bytes.size()));
    for (uint8_t byte : bytes) CHECK(byte == 0);
}

void TestBasics() {
    GuestMemory mem;
    GuestHeap heap(mem);

    CHECK(heap.Free(0));
    CHECK(heap.Size(0) == UINT32_MAX);
    CHECK(!heap.Contains(0));

    const uint32_t zero = heap.Alloc(0);
    CHECK(zero != 0);
    CHECK(zero % 8 == 0);
    CHECK(heap.Contains(zero));
    CHECK(heap.Size(zero) == 0);
    CHECK(heap.Free(zero));
    CHECK(!heap.Contains(zero));
    CHECK(!heap.Free(zero));
    CHECK(!heap.Free(0x12345678u));

    const uint32_t one = heap.Alloc(1, true);
    CHECK(one != 0);
    CHECK(one % 8 == 0);
    CHECK(heap.Size(one) == 1);
    CheckZero(mem, one, 1);
    CHECK(heap.Free(one));

    CHECK(heap.ReAlloc(0, 64) == 0);
    CHECK(heap.ReAlloc(0x22222222u, 64) == 0);
}

void TestSmallReuse() {
    GuestMemory mem;
    GuestHeap heap(mem);

    std::vector<uint32_t> addresses;
    addresses.reserve(1000);
    const uint32_t first = heap.Alloc(64, true);
    CHECK(first != 0);
    CheckZero(mem, first, 64);
    addresses.push_back(first);
    for (uint32_t i = 1; i < 1000; ++i) {
        const uint32_t size = 8 + (i % 64) * 8;
        const uint32_t va = heap.Alloc(size, true);
        CHECK(va != 0);
        CHECK(va % 8 == 0);
        CHECK(heap.Size(va) == size);
        addresses.push_back(va);
    }
    CHECK(std::set<uint32_t>(addresses.begin(), addresses.end()).size() == addresses.size());

    for (uint32_t va : addresses) CHECK(heap.Free(va));
    CHECK(!heap.Contains(first));

    const uint32_t reused = heap.Alloc(32 * 1024, false);
    CHECK(reused == first);
    CHECK(heap.Size(reused) == 32 * 1024);
    CHECK(heap.Free(reused));

    for (int cycle = 0; cycle < 20; ++cycle) {
        std::vector<uint32_t> batch;
        batch.reserve(200);
        for (int i = 0; i < 200; ++i) {
            const uint32_t va = heap.Alloc(uint32_t(96 + i % 64));
            CHECK(va != 0);
            batch.push_back(va);
        }
        for (uint32_t va : batch) CHECK(heap.Free(va));
    }
}

void TestReAlloc() {
    GuestMemory mem;
    GuestHeap heap(mem);

    const uint32_t a = heap.Alloc(64);
    CHECK(a != 0);
    Fill(mem, a, 64, 0x11);
    const uint32_t b = heap.Alloc(64);
    CHECK(b != 0 && b != a);

    CHECK(heap.ReAlloc(a, 4096, false, true) == 0);
    CHECK(heap.Size(a) == 64);
    Verify(mem, a, 64, 0x11);

    CHECK(heap.Free(b));
    CHECK(heap.ReAlloc(a, 4096, false, true) == a);
    CHECK(heap.Size(a) == 4096);
    Verify(mem, a, 64, 0x11);

    CHECK(heap.ReAlloc(a, 16) == a);
    CHECK(heap.Size(a) == 16);
    Verify(mem, a, 16, 0x11);

    const uint32_t c = heap.Alloc(16);
    CHECK(c != 0);
    Fill(mem, c, 16, 0x22);
    const uint32_t grown = heap.ReAlloc(c, 64, true);
    CHECK(grown != 0);
    CHECK(heap.Size(grown) == 64);
    Verify(mem, grown, 16, 0x22);
    CheckZero(mem, grown + 16, 48);
    CHECK(heap.Free(grown));

    const uint32_t moved_src = heap.Alloc(128);
    CHECK(moved_src != 0);
    Fill(mem, moved_src, 128, 0x33);
    const uint32_t moved = heap.ReAlloc(moved_src, 100 * 1024, true);
    CHECK(moved != 0);
    CHECK(moved != moved_src);
    CHECK(heap.Size(moved) == 100 * 1024);
    Verify(mem, moved, 128, 0x33);
    CheckZero(mem, moved + 128, 100 * 1024 - 128);
    CHECK(!heap.Contains(moved_src));
    CHECK(heap.Free(moved));

    const uint32_t shrink = heap.Alloc(100 * 1024);
    CHECK(shrink != 0);
    CHECK(heap.Size(shrink) == 100 * 1024);
    CHECK(heap.ReAlloc(shrink, 1024) == shrink);
    CHECK(heap.Size(shrink) == 1024);
    CHECK(heap.Free(shrink));
}

void TestLarge() {
    GuestMemory mem;
    GuestHeap heap(mem);

    const uint32_t big = heap.Alloc(100 * 1024, true);
    CHECK(big != 0);
    CHECK(big % 8 == 0);
    CheckZero(mem, big, 100 * 1024);
    CHECK(heap.Size(big) == 100 * 1024);
    Fill(mem, big, 100 * 1024, 0x44);

    const uint32_t bigger = heap.ReAlloc(big, 200 * 1024, false);
    CHECK(bigger != 0);
    CHECK(bigger != big);
    CHECK(heap.Size(bigger) == 200 * 1024);
    Verify(mem, bigger, 100 * 1024, 0x44);
    CHECK(!heap.Contains(big));
    CHECK(heap.Free(bigger));
    CHECK(!heap.Contains(bigger));
    CHECK(!heap.Free(bigger));

    const uint32_t page_block = heap.Alloc(33000);
    CHECK(page_block != 0);
    CHECK(heap.ReAlloc(page_block, 36000, false, true) == page_block);
    CHECK(heap.Size(page_block) == 36000);
    CHECK(heap.ReAlloc(page_block, 40000, false, true) == 0);
    CHECK(heap.Size(page_block) == 36000);
    CHECK(heap.Free(page_block));
}

void TestConcurrent() {
    GuestMemory mem;
    GuestHeap heap(mem);
    std::atomic<int> failures{0};

    auto worker = [&](uint8_t seed) {
        std::vector<uint8_t> expected(512);
        for (int iter = 0; iter < 300; ++iter) {
            const uint32_t size = 16 + uint32_t((uint32_t(iter) * 37u + seed) % 480u);
            const uint32_t va = heap.Alloc(size, false);
            if (!va || va % 8 != 0 || heap.Size(va) != size) {
                ++failures;
                continue;
            }
            for (uint32_t i = 0; i < size; ++i) expected[i] = uint8_t(seed + i + uint32_t(iter));
            if (!mem.WriteBytes(va, expected.data(), size)) ++failures;
            std::vector<uint8_t> actual(size);
            if (!mem.ReadBytes(va, actual.data(), size) ||
                std::memcmp(expected.data(), actual.data(), size) != 0)
                ++failures;
            if (!heap.Free(va)) ++failures;
        }
    };

    std::thread first(worker, uint8_t(0x11));
    std::thread second(worker, uint8_t(0x80));
    first.join();
    second.join();
    CHECK(failures.load() == 0);
}

void TestBulkMemoryAndStrings() {
    GuestMemory mem;
    constexpr uint32_t base = 0x10000000;
    constexpr uint32_t page = base + 4096;
    constexpr uint32_t end = page + 4096;
    CHECK(mem.AllocateAt(base, 8192, kRw));
    int cmp = 42;
    CHECK(mem.FillBytes(end, 1, 0));
    CHECK(mem.MoveBytes(end, end, 0));
    CHECK(mem.CompareBytes(end, end, 0, cmp) && cmp == 0);
    CHECK(!mem.FillBytes(UINT32_MAX, 1, 2));
    CHECK(mem.FillBytes(page - 8, 0x77, 16));
    CHECK(mem.CompareBytes(page - 8, page, 8, cmp) && cmp == 0);
    CHECK(mem.CompareBytes(page, base, 1, cmp) && cmp > 0);
    Fill(mem, page - 8, 16, 7);
    CHECK(mem.MoveBytes(page - 4, page - 8, 16));
    Verify(mem, page - 4, 16, 7);
    CHECK(mem.MoveBytes(page - 8, page - 4, 16));
    Verify(mem, page - 8, 16, 7);
    CHECK(!mem.MoveBytes(page - 8, end - 1, 2));
    Verify(mem, page - 8, 16, 7);
    CHECK(!mem.CompareBytes(base, end, 1, cmp));

    std::string text = "old";
    const uint32_t a = page - 2;
    CHECK(mem.WriteBytes(a, "abac", 5));
    CHECK(mem.WriteBytes(base, "abad", 5));
    CHECK(mem.ReadStringA(a, text) && text == "abac");
    CHECK(mem.ReadStringA(a, text, 2) && text == "ab");
    CHECK(mem.StrLenA(a) == 4 && mem.StrLenA(a, 3) == 3);
    CHECK(mem.StrCmpA(a, base) < 0 && mem.StrCmpA(a, base, 3) == 0);
    CHECK(mem.StrChrA(a, 'a', false) == a);
    CHECK(mem.StrChrA(a, 'a', true) == page);
    CHECK(mem.StrChrA(a, 0, true) == a + 4);
    CHECK(mem.StrChrA(a, 'z', false) == 0);
    CHECK(mem.FillBytes(base, 0xff, 1) && mem.StrCmpA(base, a) > 0);

    std::wstring wide = L"old";
    constexpr wchar_t sample[] = L"abac";
    CHECK(mem.WriteBytes(base, sample, sizeof(sample)));
    for (uint32_t w : {page - 4, page - 3, page - 1}) {
        CHECK(mem.WriteBytes(w, sample, sizeof(sample)));
        CHECK(mem.ReadStringW(w, wide) && wide == sample);
        CHECK(!mem.ReadStringW(w, wide, 4));
        CHECK(mem.StrLenW(w) == 4 && mem.StrLenW(w, 4) == 0);
        CHECK(mem.StrCmpW(w, base) == 0);
        CHECK(mem.StrChrW(w, L'a', false) == w);
        CHECK(mem.StrChrW(w, L'a', true) == w + 4);
        CHECK(mem.StrChrW(w, 0, false) == w + 8);
        CHECK(mem.StrChrW(w, L'z', true) == 0);
        CHECK(mem.FillBytes(w + 6, 0xff, 2));
        CHECK(mem.StrCmpW(w, base) > 0 && mem.StrCmpW(w, base, 3) == 0);
    }

    CHECK(mem.FillBytes(page - 4, 'x', 4));
    CHECK(mem.Protect(page, 4096, 0));
    CHECK(!mem.FillBytes(page - 1, 0, 2));
    CHECK(!mem.MoveBytes(page - 1, base, 2));
    CHECK(!mem.ReadStringA(page - 4, text) && text == "xxxx");
    CHECK(mem.StrLenA(page - 4) == 4);
    CHECK(!mem.ReadStringW(page - 3, wide) && mem.StrLenW(page - 3) == 0);
    CHECK(mem.StrChrW(page - 1, 0, false) == 0);
    CHECK(mem.FillBytes(page - 3, 0, 2));
    CHECK(mem.ReadStringW(page - 3, wide) && wide.empty());
}

void TestLargeScalePerf() {
    GuestMemory mem;
    GuestHeap heap(mem);
    constexpr uint32_t count = 24000;
    std::vector<uint32_t> addresses(count);
    auto size = [](uint32_t i) { return 1 + (i * 137u) % 1024; };
    for (uint32_t pass = 0; pass < 2; ++pass) {
        for (uint32_t i = 0; i < count; ++i) {
            const auto va = heap.Alloc(size(i), pass != 0);
            CHECK(va && va % 8 == 0);
            if (pass) CheckZero(mem, va, size(i));
            Fill(mem, va, size(i), uint8_t(i + pass));
            addresses[i] = va;
        }
        for (uint32_t i = 1; i < count; i += 2) {
            Verify(mem, addresses[i], size(i), uint8_t(i + pass));
            CHECK(heap.Free(addresses[i]));
        }
        // Refill fragmented holes while every even block remains live.
        for (uint32_t i = 1; i < count; i += 2) {
            addresses[i] = heap.Alloc(size(i));
            CHECK(addresses[i]);
            Fill(mem, addresses[i], size(i), uint8_t(i + pass));
        }
        for (uint32_t parity : {0u, 1u}) {
            for (uint32_t i = parity; i < count; i += 2) {
                CHECK(heap.Size(addresses[i]) == size(i));
                Verify(mem, addresses[i], size(i), uint8_t(i + pass));
                CHECK(heap.Free(addresses[i]));
            }
        }
    }
}

}  // namespace

int main() {
    TestBasics();
    TestSmallReuse();
    TestReAlloc();
    TestLarge();
    TestConcurrent();
    TestBulkMemoryAndStrings();
    TestLargeScalePerf();
    std::puts("Guest heap passed");
}
