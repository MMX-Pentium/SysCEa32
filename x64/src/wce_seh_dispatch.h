#pragma once
#include <cstdint>

namespace wcecl {
class GuestCpu;
class GuestLoader;
class GuestHeap;

bool DispatchGuestException(GuestCpu& cpu, GuestLoader& loader, GuestHeap& heap,
                            uint32_t exception_code, uint32_t fault_pc, uint32_t fault_va, bool is_write);
} // namespace wcecl
