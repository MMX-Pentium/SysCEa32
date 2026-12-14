#pragma once
#include "minimal_hle.h"
#include <windows.h>
#undef GetModuleFileName

namespace wcecl {
struct MinimalHle::Handle {
    enum Kind { File, Thread, Event, Mutex, Semaphore, Find, Mapping, Key };
    HANDLE value;
    HANDLE native_thread{};
    Kind kind;
    uint32_t code{STILL_ACTIVE};
    std::shared_ptr<MappingObj> mapping;
    REGSAM rights{KEY_READ | KEY_WRITE};
    bool predefined{};
    bool is_hklm{};
    std::wstring hklm_subkey;
    HKEY overlay{};
    HKEY Native() const { return static_cast<HKEY>(value); }
    explicit Handle(HANDLE h, Kind type = File) : value(h), kind(type) {}
    ~Handle() {
        if (native_thread) CloseHandle(native_thread);
        if (overlay) RegCloseKey(overlay);
        if (!value || predefined) return;
        if (kind == Find)
            FindClose(value);
        else if (kind == Key)
            RegCloseKey(Native());
        else
            CloseHandle(value);
    }
};
} // namespace wcecl
