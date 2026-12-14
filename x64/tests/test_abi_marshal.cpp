#include "abi_marshal.h"

#include <cstdio>
#include <cstdlib>

using namespace wcecl;

#define CHECK(expr) do { if (!(expr)) { \
    std::fprintf(stderr, "Line %d failed: %s\n", __LINE__, #expr); \
    std::abort(); \
} } while (false)

int64_t Packed(int32_t first, int64_t middle, int32_t last) {
    CHECK(first == -7 && middle == 0x123456789ABCDEF0LL && last == 11);
    return -middle;
}

int main() {
    GuestMemory mem;
    GuestCpu cpu(mem);
    GuestLoader loader(mem);
    loader.Bind(cpu);
    CHECK(mem.AllocateAt(0x500000, 4096, kRead | kWrite));
    cpu.Regs()[13] = 0x501000;
    uint32_t lo{}, hi{};
    auto call = [&](uint32_t stub, std::vector<uint32_t> words) {
        CHECK(stub && cpu.CallGuest(stub, words, &lo, &hi) == StopReason::ReturnSentinel);
        return lo | (uint64_t(hi) << 32);
    };

    auto packed = loader.RegisterFunction(0, "Packed", BindApi(Packed));
    CHECK(call(packed, {uint32_t(-7), 0x9ABCDEF0, 0x12345678, 11}) == uint64_t(-0x123456789ABCDEF0LL));

    auto split = loader.RegisterFunction(0, "Split", BindApi(
        [](uint32_t a, uint32_t b, uint32_t c, double d, uint32_t e) {
            CHECK(a == 1 && b == 2 && c == 3 && d == 3.14159 && e == 5);
            return -d;
        }));
    const auto bits = std::bit_cast<uint64_t>(3.14159);
    CHECK(call(split, {1, 2, 3, uint32_t(bits & UINT32_MAX), uint32_t(bits >> 32), 5}) ==
          std::bit_cast<uint64_t>(-3.14159));

    auto single = loader.RegisterFunction(0, "Float", BindApi([](float x) { return x * 2; }));
    call(single, {std::bit_cast<uint32_t>(1.25f)});
    CHECK(std::bit_cast<float>(lo) == 2.5f);

    auto context = loader.RegisterFunction(0, "Context", BindApi(
        [&](GuestCpu& c, GuestVa va) {
            CHECK(&c == &cpu);
            c.SetLastError(va.value);
        }));
    call(context, {42});
    CHECK(lo == 42 && cpu.LastError() == 42);

    int calls = 0;
    auto seven = loader.RegisterFunction(0, "Seven", BindApi(
        [&](GuestCpu& c, GuestMemory& m, int8_t a, uint8_t b, int16_t d, uint16_t e,
            bool f, uint64_t g, uint32_t h) {
            ++calls;
            CHECK(&c == &cpu && &m == &mem);
            CHECK(a == -1 && b == 2 && d == -3 && e == 4 && f && g == 0x700000006ULL && h == 8);
            return g;
        }));
    cpu.Regs()[13] = 0;
    CHECK(call(seven, {1, 2, 3, 4}) == 0);
    CHECK(cpu.LastError() == ERROR_NOACCESS && calls == 0);
    cpu.Regs()[13] = 0x501000;
    CHECK(call(seven, {255, 2, 65533, 4, 1, 6, 7, 8}) == 0x700000006ULL && calls == 1);
}
