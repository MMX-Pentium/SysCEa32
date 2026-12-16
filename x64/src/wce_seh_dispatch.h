#pragma once
#include <cstdint>

namespace wcecl {
class GuestCpu;
class GuestLoader;
class GuestHeap;

bool DispatchGuestException(GuestCpu& cpu, GuestLoader& loader, GuestHeap& heap,
                            uint32_t exception_code, uint32_t fault_pc, uint32_t fault_va, bool is_write,
                            uint32_t exception_flags = 0, uint32_t num_args = 0,
                            const uint32_t* args = nullptr);
} // namespace wcecl
