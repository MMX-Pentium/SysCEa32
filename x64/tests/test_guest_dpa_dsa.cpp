#include "guest_dpa_dsa.h"
#include "guest_heap.h"
#include "guest_memory.h"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <vector>

namespace {
using namespace wcecl;

#define CHECK(expr) do { if (!(expr)) { \
    std::fprintf(stderr, "Line %d failed: %s\n", __LINE__, #expr); \
    std::abort(); \
} } while (false)

struct Pair {
    int32_t a;
    int32_t b;
};
static_assert(sizeof(Pair) == 8, "test item payload");

uint32_t ReadU32(GuestMemory& mem, uint32_t va) {
    uint32_t value = 0;
    CHECK(mem.ReadBytes(va, &value, sizeof value));
    return value;
}

int32_t ReadI32(GuestMemory& mem, uint32_t va) {
    int32_t value = 0;
    CHECK(mem.ReadBytes(va, &value, sizeof value));
    return value;
}

GuestDpaHeader ReadDpa(GuestMemory& mem, uint32_t hdpa) {
    GuestDpaHeader header{};
    CHECK(mem.ReadBytes(hdpa, &header, sizeof header));
    return header;
}

GuestDsaHeader ReadDsa(GuestMemory& mem, uint32_t hdsa) {
    GuestDsaHeader header{};
    CHECK(mem.ReadBytes(hdsa, &header, sizeof header));
    return header;
}

Pair ReadPair(GuestMemory& mem, uint32_t va) {
    Pair pair{};
    CHECK(mem.ReadBytes(va, &pair, sizeof pair));
    return pair;
}

void WritePair(GuestMemory& mem, uint32_t va, int32_t a, int32_t b) {
    const Pair pair{a, b};
    CHECK(mem.WriteBytes(va, &pair, sizeof pair));
}

// Emulates the inline <commctrl.h> macros guest code executes.
int32_t DpaMacroCount(GuestMemory& mem, uint32_t hdpa) {
    return ReadI32(mem, hdpa + 0);
}

uint32_t DpaMacroPtrPtr(GuestMemory& mem, uint32_t hdpa) {
    return ReadU32(mem, hdpa + 4);
}

uint32_t DpaMacroFastGetPtr(GuestMemory& mem, uint32_t hdpa, int32_t index) {
    const uint32_t items = DpaMacroPtrPtr(mem, hdpa);
    return ReadU32(mem, items + uint32_t(index) * uint32_t(sizeof(uint32_t)));
}

int32_t DsaMacroCount(GuestMemory& mem, uint32_t hdsa) {
    return ReadI32(mem, hdsa + 0);
}

uint32_t DsaMacroData(GuestMemory& mem, uint32_t hdsa) {
    return ReadU32(mem, hdsa + 4);
}

void CheckDpaLayout(GuestMemory& mem, uint32_t hdpa) {
    const GuestDpaHeader header = ReadDpa(mem, hdpa);
    CHECK(ReadI32(mem, hdpa + 0) == header.count);
    CHECK(ReadU32(mem, hdpa + 4) == header.items_va);
    CHECK(ReadU32(mem, hdpa + 8) == header.hheap);
    CHECK(ReadI32(mem, hdpa + 12) == header.alloc);
    CHECK(ReadI32(mem, hdpa + 16) == header.grow);
}

void CheckDsaLayout(GuestMemory& mem, uint32_t hdsa) {
    const GuestDsaHeader header = ReadDsa(mem, hdsa);
    CHECK(ReadI32(mem, hdsa + 0) == header.count);
    CHECK(ReadU32(mem, hdsa + 4) == header.data_va);
    CHECK(ReadI32(mem, hdsa + 8) == header.alloc);
    CHECK(ReadI32(mem, hdsa + 12) == header.item_size);
    CHECK(ReadI32(mem, hdsa + 16) == header.grow);
}

void CheckDpaValues(GuestMemory& mem, uint32_t hdpa, const std::vector<uint32_t>& expect) {
    CHECK(DpaMacroCount(mem, hdpa) == int32_t(expect.size()));
    CHECK(DpaMacroPtrPtr(mem, hdpa) == ReadDpa(mem, hdpa).items_va);
    for (size_t i = 0; i < expect.size(); ++i)
        CHECK(DpaMacroFastGetPtr(mem, hdpa, int32_t(i)) == expect[i]);
}

void CheckDsaValues(GuestMemory& mem, uint32_t hdsa, const std::vector<Pair>& expect) {
    CHECK(DsaMacroCount(mem, hdsa) == int32_t(expect.size()));
    const GuestDsaHeader header = ReadDsa(mem, hdsa);
    CHECK(DsaMacroData(mem, hdsa) == header.data_va);
    for (size_t i = 0; i < expect.size(); ++i) {
        const uint32_t ptr = GuestDsaGetItemPtr(mem, hdsa, int32_t(i));
        CHECK(ptr != 0);
        CHECK(ptr == header.data_va + uint32_t(i) * uint32_t(header.item_size));
        const Pair pair = ReadPair(mem, ptr);
        CHECK(pair.a == expect[i].a && pair.b == expect[i].b);
    }
}

void TestDpa() {
    GuestMemory mem;
    GuestHeap heap(mem);

    const uint32_t hdpa = GuestDpaCreate(mem, heap, 2);
    CHECK(hdpa != 0);
    CHECK(heap.Contains(hdpa));
    CheckDpaLayout(mem, hdpa);
    {
        const GuestDpaHeader header = ReadDpa(mem, hdpa);
        CHECK(header.count == 0 && header.items_va == 0 && header.hheap == 0 &&
              header.alloc == 0 && header.grow == 2);
    }
    CHECK(DpaMacroCount(mem, hdpa) == 0);
    CHECK(GuestDpaGetPtr(mem, hdpa, 0) == 0);

    std::vector<uint32_t> values;
    CHECK(GuestDpaInsertPtr(mem, heap, hdpa, 0, 0x11110000u) == 0);
    values.push_back(0x11110000u);
    CHECK(GuestDpaInsertPtr(mem, heap, hdpa, -1, 0x22220000u) == 1);
    values.push_back(0x22220000u);
    CHECK(GuestDpaInsertPtr(mem, heap, hdpa, kGuestDpaLast, 0x33330000u) == 2);
    values.push_back(0x33330000u);
    CHECK(GuestDpaInsertPtr(mem, heap, hdpa, 99, 0x44440000u) == 3);
    values.push_back(0x44440000u);
    CheckDpaValues(mem, hdpa, values);
    CheckDpaLayout(mem, hdpa);

    CHECK(GuestDpaInsertPtr(mem, heap, hdpa, 2, 0x55550000u) == 2);
    values.insert(values.begin() + 2, 0x55550000u);
    CheckDpaValues(mem, hdpa, values);

    CHECK(GuestDpaGetPtrIndex(mem, hdpa, 0x33330000u) == 3);
    CHECK(GuestDpaGetPtrIndex(mem, hdpa, 0xDEADBEEFu) == -1);

    CHECK(GuestDpaSetPtr(mem, heap, hdpa, 0, 0xAAAA0000u));
    values[0] = 0xAAAA0000u;
    CHECK(GuestDpaSetPtr(mem, heap, hdpa, 7, 0xBBBB0000u));
    values.resize(8, 0);
    values[7] = 0xBBBB0000u;
    CheckDpaValues(mem, hdpa, values);
    CHECK(GuestDpaGetPtr(mem, hdpa, 5) == 0);
    CHECK(GuestDpaGetPtr(mem, hdpa, 6) == 0);
    CHECK(GuestDpaSetPtr(mem, heap, hdpa, 7, 0xCCCC0000u));
    values[7] = 0xCCCC0000u;
    CheckDpaValues(mem, hdpa, values);

    CHECK(!GuestDpaSetPtr(mem, heap, hdpa, -1, 1));
    CHECK(!GuestDpaSetPtr(mem, heap, hdpa, kGuestDpaLast, 1));
    CHECK(!GuestDpaSetPtr(mem, heap, 0x12345678u, 0, 1));

    CHECK(GuestDpaInsertPtr(mem, heap, hdpa, 2, 0xDDDD0000u) == 2);
    values.insert(values.begin() + 2, 0xDDDD0000u);
    CheckDpaValues(mem, hdpa, values);
    CheckDpaLayout(mem, hdpa);

    CHECK(GuestDpaDeletePtr(mem, hdpa, 2) == 0xDDDD0000u);
    values.erase(values.begin() + 2);
    CheckDpaValues(mem, hdpa, values);
    CHECK(GuestDpaDeletePtr(mem, hdpa, 0) == 0xAAAA0000u);
    values.erase(values.begin());
    CheckDpaValues(mem, hdpa, values);
    CHECK(GuestDpaDeletePtr(mem, hdpa, int32_t(values.size()) - 1) == 0xCCCC0000u);
    values.pop_back();
    CheckDpaValues(mem, hdpa, values);
    CHECK(GuestDpaDeletePtr(mem, hdpa, int32_t(values.size())) == 0);
    CHECK(GuestDpaDeletePtr(mem, hdpa, -1) == 0);
    CHECK(GuestDpaDeletePtr(mem, 0x12345678u, 0) == 0);

    CHECK(GuestDpaDeleteAllPtrs(mem, hdpa));
    CHECK(DpaMacroCount(mem, hdpa) == 0);
    CHECK(GuestDpaGetPtr(mem, hdpa, 0) == 0);
    CHECK(!GuestDpaDeleteAllPtrs(mem, 0x12345678u));

    CHECK(GuestDpaInsertPtr(mem, heap, hdpa, 3, 0xE0000000u) == 0);
    values.assign(1, 0xE0000000u);
    CheckDpaValues(mem, hdpa, values);

    const uint32_t old_items = DpaMacroPtrPtr(mem, hdpa);
    const int32_t old_alloc = ReadDpa(mem, hdpa).alloc;
    for (int32_t i = 0; i < 32; ++i) {
        const uint32_t value = 0x10000000u + uint32_t(i);
        CHECK(GuestDpaInsertPtr(mem, heap, hdpa, -1, value) == i + 1);
        values.push_back(value);
    }
    CheckDpaValues(mem, hdpa, values);
    CheckDpaLayout(mem, hdpa);
    const GuestDpaHeader grown = ReadDpa(mem, hdpa);
    CHECK(old_items != 0);
    CHECK(grown.items_va != 0);
    CHECK(grown.alloc > old_alloc);
    CHECK(grown.alloc >= int32_t(values.size()));

    CHECK(GuestDpaSetPtr(mem, heap, hdpa, 40, 0xF0000000u));
    values.resize(41, 0);
    values[40] = 0xF0000000u;
    CheckDpaValues(mem, hdpa, values);
    CheckDpaLayout(mem, hdpa);

    CHECK(GuestDpaDestroy(mem, heap, hdpa));
    CHECK(!heap.Contains(hdpa));
    CHECK(GuestDpaDestroy(mem, heap, 0));
    CHECK(!GuestDpaDestroy(mem, heap, hdpa));
    CHECK(!GuestDpaDestroy(mem, heap, 0x12345678u));

    const uint32_t ex = GuestDpaCreateEx(mem, heap, 3, 0x12345678u);
    CHECK(ex != 0);
    const GuestDpaHeader ex_header = ReadDpa(mem, ex);
    CHECK(ex_header.grow == 3);
    CHECK(ex_header.hheap == 0x12345678u);
    CHECK(ReadU32(mem, ex + 8) == 0x12345678u);
    CHECK(GuestDpaDestroy(mem, heap, ex));

    const uint32_t def = GuestDpaCreate(mem, heap, 0);
    CHECK(def != 0);
    CHECK(ReadDpa(mem, def).grow == 8);
    CHECK(GuestDpaDestroy(mem, heap, def));

    const uint32_t neg = GuestDpaCreate(mem, heap, -5);
    CHECK(neg != 0);
    CHECK(ReadDpa(mem, neg).grow == 8);
    CHECK(GuestDpaDestroy(mem, heap, neg));
}

void TestDsa() {
    GuestMemory mem;
    GuestHeap heap(mem);

    CHECK(GuestDsaCreate(mem, heap, 0, 4) == 0);
    CHECK(GuestDsaCreate(mem, heap, -1, 4) == 0);

    const uint32_t hdsa = GuestDsaCreate(mem, heap, int32_t(sizeof(Pair)), 2);
    CHECK(hdsa != 0);
    CHECK(heap.Contains(hdsa));
    CheckDsaLayout(mem, hdsa);
    {
        const GuestDsaHeader header = ReadDsa(mem, hdsa);
        CHECK(header.count == 0 && header.data_va == 0 && header.alloc == 0 &&
              header.item_size == int32_t(sizeof(Pair)) && header.grow == 2);
    }
    CHECK(DsaMacroCount(mem, hdsa) == 0);
    CHECK(GuestDsaGetItemPtr(mem, hdsa, 0) == 0);

    const uint32_t item = heap.Alloc(uint32_t(sizeof(Pair)), true);
    const uint32_t out = heap.Alloc(uint32_t(sizeof(Pair)), true);
    CHECK(item != 0);
    CHECK(out != 0);

    auto insert = [&](int32_t index, int32_t a, int32_t b) -> int32_t {
        WritePair(mem, item, a, b);
        return GuestDsaInsertItem(mem, heap, hdsa, index, item);
    };

    std::vector<Pair> values;
    CHECK(insert(0, 1, 10) == 0);
    values.push_back(Pair{1, 10});
    CHECK(insert(-1, 2, 20) == 1);
    values.push_back(Pair{2, 20});
    CHECK(insert(kGuestDpaLast, 3, 30) == 2);
    values.push_back(Pair{3, 30});
    CHECK(insert(99, 4, 40) == 3);
    values.push_back(Pair{4, 40});
    CheckDsaValues(mem, hdsa, values);
    CheckDsaLayout(mem, hdsa);

    WritePair(mem, item, 99, 99);
    Pair pair = ReadPair(mem, GuestDsaGetItemPtr(mem, hdsa, 0));
    CHECK(pair.a == 1 && pair.b == 10);

    CHECK(insert(2, 5, 50) == 2);
    values.insert(values.begin() + 2, Pair{5, 50});
    CheckDsaValues(mem, hdsa, values);

    CHECK(GuestDsaGetItem(mem, hdsa, 2, out));
    pair = ReadPair(mem, out);
    CHECK(pair.a == 5 && pair.b == 50);
    CHECK(!GuestDsaGetItem(mem, hdsa, -1, out));
    CHECK(!GuestDsaGetItem(mem, hdsa, int32_t(values.size()), out));
    CHECK(!GuestDsaGetItem(mem, hdsa, 0, 0));
    CHECK(GuestDsaGetItemPtr(mem, hdsa, -1) == 0);
    CHECK(GuestDsaGetItemPtr(mem, hdsa, int32_t(values.size())) == 0);

    WritePair(mem, item, 7, 70);
    CHECK(GuestDsaSetItem(mem, heap, hdsa, 0, item));
    values[0] = Pair{7, 70};

    WritePair(mem, item, 8, 80);
    CHECK(GuestDsaSetItem(mem, heap, hdsa, 8, item));
    values.resize(9, Pair{0, 0});
    values[8] = Pair{8, 80};
    CheckDsaValues(mem, hdsa, values);
    for (int32_t i = 5; i < 8; ++i) {
        CHECK(GuestDsaGetItem(mem, hdsa, i, out));
        pair = ReadPair(mem, out);
        CHECK(pair.a == 0 && pair.b == 0);
    }

    WritePair(mem, item, 9, 90);
    CHECK(GuestDsaSetItem(mem, heap, hdsa, 8, item));
    values[8] = Pair{9, 90};
    CHECK(!GuestDsaSetItem(mem, heap, hdsa, -1, item));
    CHECK(!GuestDsaSetItem(mem, heap, hdsa, kGuestDpaLast, item));
    CHECK(!GuestDsaSetItem(mem, heap, hdsa, 0, 0));
    CHECK(!GuestDsaSetItem(mem, heap, 0x12345678u, 0, item));

    const uint32_t slot = GuestDsaGetItemPtr(mem, hdsa, 1);
    CHECK(slot != 0);
    WritePair(mem, slot, 22, 220);
    values[1] = Pair{22, 220};
    CheckDsaValues(mem, hdsa, values);

    CHECK(GuestDsaDeleteItem(mem, hdsa, 2));
    values.erase(values.begin() + 2);
    CheckDsaValues(mem, hdsa, values);
    CHECK(!GuestDsaDeleteItem(mem, hdsa, -1));
    CHECK(!GuestDsaDeleteItem(mem, hdsa, int32_t(values.size())));

    const uint32_t old_data = DsaMacroData(mem, hdsa);
    const int32_t old_alloc = ReadDsa(mem, hdsa).alloc;
    for (int32_t i = 0; i < 24; ++i) {
        CHECK(insert(-1, 100 + i, 200 + i) == int32_t(values.size()));
        values.push_back(Pair{100 + i, 200 + i});
    }
    CheckDsaValues(mem, hdsa, values);
    CheckDsaLayout(mem, hdsa);
    const GuestDsaHeader grown = ReadDsa(mem, hdsa);
    CHECK(old_data != 0);
    CHECK(grown.data_va != 0);
    CHECK(grown.alloc > old_alloc);
    CHECK(grown.alloc >= int32_t(values.size()));

    CHECK(GuestDsaDeleteAllItems(mem, hdsa));
    CHECK(DsaMacroCount(mem, hdsa) == 0);
    CHECK(GuestDsaGetItemPtr(mem, hdsa, 0) == 0);
    CHECK(!GuestDsaDeleteAllItems(mem, 0x12345678u));

    WritePair(mem, item, 42, 43);
    CHECK(GuestDsaSetItem(mem, heap, hdsa, 2, item));
    values.assign(3, Pair{0, 0});
    values[2] = Pair{42, 43};
    CheckDsaValues(mem, hdsa, values);

    CHECK(insert(1, 44, 45) == 1);
    values.insert(values.begin() + 1, Pair{44, 45});
    CheckDsaValues(mem, hdsa, values);

    CHECK(GuestDsaDeleteItem(mem, hdsa, 0));
    values.erase(values.begin());
    CheckDsaValues(mem, hdsa, values);
    CHECK(GuestDsaDeleteItem(mem, hdsa, 1));
    values.erase(values.begin() + 1);
    CheckDsaValues(mem, hdsa, values);

    CHECK(GuestDsaDestroy(mem, heap, hdsa));
    CHECK(!heap.Contains(hdsa));
    CHECK(GuestDsaDestroy(mem, heap, 0));
    CHECK(!GuestDsaDestroy(mem, heap, hdsa));
    CHECK(!GuestDsaDestroy(mem, heap, 0x12345678u));

    const uint32_t def = GuestDsaCreate(mem, heap, 4, 0);
    CHECK(def != 0);
    {
        const GuestDsaHeader header = ReadDsa(mem, def);
        CHECK(header.item_size == 4);
        CHECK(header.grow == 4);
    }
    CHECK(GuestDsaDestroy(mem, heap, def));

    const uint32_t neg = GuestDsaCreate(mem, heap, 1, -3);
    CHECK(neg != 0);
    {
        const GuestDsaHeader header = ReadDsa(mem, neg);
        CHECK(header.item_size == 1);
        CHECK(header.grow == 4);
    }
    CHECK(GuestDsaDestroy(mem, heap, neg));
}

}  // namespace

int main() {
    TestDpa();
    TestDsa();
    std::puts("Guest DPA/DSA passed");
}
