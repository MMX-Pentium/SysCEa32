#pragma once

#include "guest_loader.h"

#include <bit>
#include <tuple>
#include <type_traits>
#include <winerror.h>

namespace wcecl {

struct GuestVa {
    uint32_t value{};
    explicit constexpr operator uint32_t() const { return value; }
};

class AbiSlotReader {
public:
    explicit AbiSlotReader(GuestCpu& cpu, size_t first = 0) : cpu_(cpu), slot_(first) {}
    bool ok() const { return ok_; }

    uint32_t Next() {
        const auto i = slot_++;
        if (i < 4) return cpu_.Regs()[i];
        const auto addr = cpu_.Regs()[13] + (i - 4) * 4;
        uint32_t value{};
        ok_ = ok_ && addr <= UINT32_MAX && cpu_.Memory().ReadBytes(uint32_t(addr), &value, 4);
        return value;
    }

private:
    GuestCpu& cpu_;
    size_t slot_;
    bool ok_ = true;
};

template<class T>
struct AbiArgTraits {
    static_assert(std::is_integral_v<T> || std::is_same_v<T, GuestVa> ||
                  std::is_same_v<T, float> || std::is_same_v<T, double>);
    static constexpr size_t slots = sizeof(T) > 4 ? 2 : 1;

    static T Read(AbiSlotReader& reader) {
        const auto low = reader.Next();
        // WinCE MSVC uses consecutive words even across the r3/stack boundary.
        if constexpr (slots == 2)
            return std::bit_cast<T>(low | (uint64_t(reader.Next()) << 32));
        else if constexpr (std::is_same_v<T, float>)
            return std::bit_cast<float>(low);
        else
            return static_cast<T>(low);
    }
};

template<class R>
void WriteAbiReturn(GuestCpu& cpu, R value) {
    auto& r = cpu.Regs();
    if constexpr (AbiArgTraits<R>::slots == 2) {
        const auto bits = std::bit_cast<uint64_t>(value);
        r[0] = uint32_t(bits);
        r[1] = uint32_t(bits >> 32);
    } else if constexpr (std::is_same_v<R, float>) {
        r[0] = std::bit_cast<uint32_t>(value);
    } else {
        r[0] = static_cast<uint32_t>(value);
    }
}

namespace abi_detail {
template<class T>
T Argument(GuestCpu& cpu, AbiSlotReader& reader) {
    if constexpr (std::is_same_v<T, GuestCpu&>) return cpu;
    else if constexpr (std::is_same_v<T, GuestMemory&>) return cpu.Memory();
    else return AbiArgTraits<T>::Read(reader);
}

template<class R, class... Args>
GuestLoader::Handler Bind(std::function<R(Args...)> fn) {
    return [fn = std::move(fn)](GuestCpu& cpu) {
        AbiSlotReader reader(cpu);
        // Braced initialization sequences argument reads from left to right.
        std::tuple<Args...> args{Argument<Args>(cpu, reader)...};
        if (!reader.ok()) {
            cpu.SetLastError(ERROR_NOACCESS);
            if constexpr (!std::is_void_v<R>) WriteAbiReturn(cpu, R{});
            return;
        }
        if constexpr (std::is_void_v<R>) std::apply(fn, args);
        else WriteAbiReturn(cpu, std::apply(fn, args));
    };
}
}  // namespace abi_detail

template<class F>
GuestLoader::Handler BindApi(F fn) {
    return abi_detail::Bind(std::function{std::move(fn)});
}

}  // namespace wcecl
