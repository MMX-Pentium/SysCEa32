#pragma once

#include "guest_memory.h"

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace wcecl {

struct GuestResource {
    uint32_t data_va{};
    uint32_t size{};
};

std::optional<GuestResource> FindGuestResource(GuestMemory& mem, uint32_t module_base,
                                               uint32_t name_or_id, uint32_t type_or_id,
                                               uint16_t lang = 0);
std::optional<GuestResource> FindGuestResource(GuestMemory& mem, uint32_t module_base,
                                               std::wstring_view name, uint32_t type_or_id,
                                               uint16_t lang = 0);
std::optional<std::wstring> LoadGuestString(GuestMemory& mem, uint32_t module_base,
                                            uint32_t string_id, uint16_t lang = 0,
                                            uint32_t* data_va = nullptr);

}  // namespace wcecl
