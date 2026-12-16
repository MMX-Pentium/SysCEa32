#pragma once

#include <cstdio>
#include <cstdint>
#include <cwchar>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <utility>
#include <vector>

namespace wcecl {

// Strict UCRT-compatible mode validator for fopen/_wfopen/_wfreopen/_wfdopen.
// Prevents UCRT _VALIDATE_RETURN aborts on malformed combinations like "rw", "rbt", "rx", "r++".
inline bool IsValidCrtOpenMode(const std::wstring& m) {
    size_t i = 0;
    while (i < m.size() && m[i] == L' ') ++i;
    if (i >= m.size()) return false;
    const wchar_t primary = m[i++];
    if (primary != L'r' && primary != L'w' && primary != L'a') return false;

    bool plus = false;
    bool bt = false;
    bool cn = false;
    bool sr = false;
    bool flag_n = false;
    bool flag_t = false;
    bool flag_d = false;
    bool flag_x = false;

    for (; i < m.size(); ++i) {
        switch (m[i]) {
        case L' ':
            break;
        case L'+':
            if (plus) return false;
            plus = true;
            break;
        case L'b':
        case L't':
            if (bt) return false;
            bt = true;
            break;
        case L'c':
        case L'n':
            if (cn) return false;
            cn = true;
            break;
        case L'S':
        case L'R':
            if (sr) return false;
            sr = true;
            break;
        case L'N':
            if (flag_n) return false;
            flag_n = true;
            break;
        case L'T':
            if (flag_t) return false;
            flag_t = true;
            break;
        case L'D':
            if (flag_d) return false;
            flag_d = true;
            break;
        case L'x':
            if (primary != L'w' || flag_x) return false;
            flag_x = true;
            break;
        default:
            return false;
        }
    }
    return true;
}

// Per-stream refcounted slot so callers never hold CrtFileTable::mutex across I/O
// and concurrent fclose/_wfreopen cannot cause UAF or double-close.
struct CrtStreamSlot {
    std::mutex io_mutex;
    FILE* file = nullptr;
    bool is_std = false;

    CrtStreamSlot(FILE* f, bool std_stream) : file(f), is_std(std_stream) {}
    ~CrtStreamSlot() {
        if (file && !is_std) {
            std::fclose(file);
            file = nullptr;
        }
    }
    CrtStreamSlot(const CrtStreamSlot&) = delete;
    CrtStreamSlot& operator=(const CrtStreamSlot&) = delete;
};

// Unified guest CRT FILE* table shared by all coredll stdio HLE modules.
// Standard stream IDs match _getstdfilex(0/1/2); opened streams start at 0x73000001.
struct CrtFileTable {
    static constexpr uint32_t kStdinHandle = 0x7E010000u;
    static constexpr uint32_t kStdoutHandle = 0x7E010001u;
    static constexpr uint32_t kStderrHandle = 0x7E010002u;

    struct Entry {
        std::shared_ptr<CrtStreamSlot> slot;
        uint32_t os_handle_id = 0;
    };

    std::mutex mutex;
    uint32_t next = 0x73000001u;
    std::map<uint32_t, Entry> entries{
        {kStdinHandle, {std::make_shared<CrtStreamSlot>(stdin, true), 0}},
        {kStdoutHandle, {std::make_shared<CrtStreamSlot>(stdout, true), 0}},
        {kStderrHandle, {std::make_shared<CrtStreamSlot>(stderr, true), 0}},
    };
    std::map<uint32_t, uint32_t> os_handle_to_stream;

    ~CrtFileTable() { CloseAll(); }

    static bool IsStdHandle(uint32_t h) {
        return h == kStdinHandle || h == kStdoutHandle || h == kStderrHandle;
    }

    std::shared_ptr<CrtStreamSlot> Lookup(uint32_t h) {
        std::lock_guard lock(mutex);
        auto it = entries.find(h);
        return it == entries.end() ? nullptr : it->second.slot;
    }

    std::shared_ptr<CrtStreamSlot> LookupByOsHandle(uint32_t os_handle_id) {
        std::lock_guard lock(mutex);
        auto it = os_handle_to_stream.find(os_handle_id);
        if (it == os_handle_to_stream.end()) return nullptr;
        auto eit = entries.find(it->second);
        return eit == entries.end() ? nullptr : eit->second.slot;
    }

    uint32_t Insert(FILE* f, uint32_t linked_os_handle_id = 0) {
        std::lock_guard lock(mutex);
        const uint32_t h = next++;
        uint32_t os_id = 0;
        if (linked_os_handle_id && !os_handle_to_stream.contains(linked_os_handle_id)) {
            os_id = linked_os_handle_id;
            os_handle_to_stream[os_id] = h;
        }
        entries[h] = Entry{std::make_shared<CrtStreamSlot>(f, false), os_id};
        return h;
    }

    // Detaches a non-std stream for closing. Returns {slot, os_handle_id}.
    // For std streams, returns {slot, 0} without removing from the table.
    std::pair<std::shared_ptr<CrtStreamSlot>, uint32_t> DetachForClose(uint32_t h, bool& was_std) {
        std::lock_guard lock(mutex);
        was_std = false;
        auto it = entries.find(h);
        if (it == entries.end()) return {nullptr, 0u};
        if (it->second.slot && it->second.slot->is_std) {
            was_std = true;
            return {it->second.slot, 0u};
        }
        auto slot = std::move(it->second.slot);
        uint32_t os_id = it->second.os_handle_id;
        if (os_id) os_handle_to_stream.erase(os_id);
        entries.erase(it);
        return {std::move(slot), os_id};
    }

    // Detaches any cached OS handle for stream h before _wfreopen.
    uint32_t DetachOsHandle(uint32_t h) {
        std::lock_guard lock(mutex);
        auto it = entries.find(h);
        if (it == entries.end()) return 0u;
        uint32_t os_id = it->second.os_handle_id;
        it->second.os_handle_id = 0;
        if (os_id) os_handle_to_stream.erase(os_id);
        return os_id;
    }

    void EraseNonStd(uint32_t h) {
        std::lock_guard lock(mutex);
        auto it = entries.find(h);
        if (it == entries.end()) return;
        if (it->second.slot && it->second.slot->is_std) return;
        if (it->second.os_handle_id) os_handle_to_stream.erase(it->second.os_handle_id);
        entries.erase(it);
    }

    // Detaches all non-std streams and returns {slots_to_close, os_handles_to_release}.
    std::pair<std::vector<std::shared_ptr<CrtStreamSlot>>, std::vector<uint32_t>> DetachAll() {
        std::vector<std::shared_ptr<CrtStreamSlot>> to_close;
        std::vector<uint32_t> os_ids;
        std::lock_guard lock(mutex);
        for (auto it = entries.begin(); it != entries.end();) {
            if (it->second.slot && it->second.slot->is_std) {
                ++it;
                continue;
            }
            if (it->second.os_handle_id) {
                os_handle_to_stream.erase(it->second.os_handle_id);
                os_ids.push_back(it->second.os_handle_id);
            }
            if (it->second.slot) to_close.push_back(std::move(it->second.slot));
            it = entries.erase(it);
        }
        return {std::move(to_close), std::move(os_ids)};
    }

    int CloseAll() {
        auto [to_close, _] = DetachAll();
        int count = 0;
        for (auto& slot : to_close) {
            FILE* f = nullptr;
            {
                std::lock_guard io_lock(slot->io_mutex);
                f = std::exchange(slot->file, nullptr);
            }
            if (f) {
                std::fclose(f);
                ++count;
            }
        }
        return count;
    }

    int FlushAll() {
        std::vector<std::shared_ptr<CrtStreamSlot>> to_flush;
        {
            std::lock_guard lock(mutex);
            to_flush.reserve(entries.size());
            for (const auto& kv : entries) {
                if (kv.second.slot) to_flush.push_back(kv.second.slot);
            }
        }
        int count = 0;
        for (auto& slot : to_flush) {
            std::lock_guard io_lock(slot->io_mutex);
            if (slot->file) {
                std::fflush(slot->file);
                ++count;
            }
        }
        return count;
    }
};

} // namespace wcecl
