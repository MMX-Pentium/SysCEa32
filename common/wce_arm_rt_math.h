#pragma once

#include <cmath>
#include <cstdint>
#include <cstring>

// Shared ARM compiler-runtime integer helpers and soft-float math primitives
// for WCECL.
//
// Every float/double parameter and return value is passed as a uint32_t /
// uint64_t bit pattern so callers bridge the WinCE ARMv4 soft-float AAPCS ABI
// (float in r0, double in r0:r1) to desktop ARMNT VFP without depending on
// compiler-specific pcs("aapcs") attributes.
//
// Semantics are bit-for-bit identical to the COREDLL.dll implementations in
// wcecl/COREDLL/arm_rt_wcecl.cpp (exports @2000..@2053), including the WinCE
// ARM register order for the packed-divide helpers (r0 = divisor,
// r1 = dividend -> r0 = quotient, r1 = remainder) and the divide-by-zero and
// INT_MIN/-1 behaviour.

namespace wcecl::arm_rt
{

// --- Bit-cast helpers -------------------------------------------------------

inline double BitsToDouble(uint64_t bits)
{
    double d;
    std::memcpy(&d, &bits, sizeof(d));
    return d;
}

inline uint64_t DoubleToBits(double d)
{
    uint64_t bits;
    std::memcpy(&bits, &d, sizeof(bits));
    return bits;
}

inline float BitsToFloat(uint32_t bits)
{
    float f;
    std::memcpy(&f, &bits, sizeof(f));
    return f;
}

inline uint32_t FloatToBits(float f)
{
    uint32_t bits;
    std::memcpy(&bits, &f, sizeof(bits));
    return bits;
}

// --- 64-bit integer compiler helpers (@2000..@2003) -------------------------

inline int64_t Sdiv64by64(int64_t a, int64_t b)
{
    if (b == 0)
        return 0;
    if (b == -1 && a == INT64_MIN)
        return INT64_MIN;
    return a / b;
}

inline int64_t Srem64by64(int64_t a, int64_t b)
{
    if (b == 0)
        return a;
    if (b == -1 && a == INT64_MIN)
        return 0;
    return a % b;
}

inline uint64_t Udiv64by64(uint64_t a, uint64_t b)
{
    if (b == 0)
        return 0;
    return a / b;
}

inline uint64_t Urem64by64(uint64_t a, uint64_t b)
{
    if (b == 0)
        return a;
    return a % b;
}

// --- 32-bit packed divide helpers (@2005, @2006, @2008, @2009) --------------
//
// WinCE ARM __rt_sdiv / __rt_udiv:
//   r0 = divisor, r1 = dividend  ->  r0 = quotient, r1 = remainder
// The returned uint64_t packs the remainder in the high word and the quotient
// in the low word. On divide by zero the quotient is 0 and the remainder is
// the dividend, matching arm_rt_wcecl.cpp exactly.

inline uint64_t Sdiv(int32_t divisor, int32_t dividend)
{
    int32_t quotient = 0;
    int32_t remainder = dividend;

    if (divisor != 0)
    {
        if (divisor == -1 && dividend == INT32_MIN)
        {
            quotient = INT32_MIN;
            remainder = 0;
        }
        else
        {
            quotient = dividend / divisor;
            remainder = dividend % divisor;
        }
    }

    return (static_cast<uint64_t>(static_cast<uint32_t>(remainder)) << 32) |
           static_cast<uint32_t>(quotient);
}

inline uint64_t Sdiv10(int32_t dividend)
{
    const int32_t quotient = dividend / 10;
    const int32_t remainder = dividend % 10;
    return (static_cast<uint64_t>(static_cast<uint32_t>(remainder)) << 32) |
           static_cast<uint32_t>(quotient);
}

inline uint64_t Udiv(uint32_t divisor, uint32_t dividend)
{
    uint32_t quotient = 0;
    uint32_t remainder = dividend;

    if (divisor != 0)
    {
        quotient = dividend / divisor;
        remainder = dividend % divisor;
    }

    return (static_cast<uint64_t>(remainder) << 32) | quotient;
}

inline uint64_t Udiv10(uint32_t dividend)
{
    const uint32_t quotient = dividend / 10u;
    const uint32_t remainder = dividend % 10u;
    return (static_cast<uint64_t>(remainder) << 32) | quotient;
}

// --- Integer shift helpers (@2010..@2011) -----------------------------------

inline int64_t Srsh(int64_t val, int32_t shift)
{
    if (shift <= 0)
        return val;
    if (shift >= 64)
        return val < 0 ? -1 : 0;
    return val >> shift;
}

inline uint64_t Ursh(uint64_t val, int32_t shift)
{
    if (shift <= 0)
        return val;
    if (shift >= 64)
        return 0;
    return val >> shift;
}

// --- ARM soft-float conversions (@2012..@2014, @2017..@2021, @2032..@2035,
//     @2042..@2046, @2052) ---------------------------------------------------

inline uint64_t Utod(uint32_t a)
{
    return DoubleToBits(static_cast<double>(a));
}

inline uint64_t Itod(int32_t a)
{
    return DoubleToBits(static_cast<double>(a));
}

inline uint64_t U64tod(uint64_t a)
{
    return DoubleToBits(static_cast<double>(a));
}

inline uint64_t I64tod(int64_t a)
{
    return DoubleToBits(static_cast<double>(a));
}

inline uint32_t Utos(uint32_t a)
{
    return FloatToBits(static_cast<float>(a));
}

inline uint32_t Itos(int32_t a)
{
    return FloatToBits(static_cast<float>(a));
}

inline uint32_t U64tos(uint64_t a)
{
    return FloatToBits(static_cast<float>(a));
}

inline uint32_t I64tos(int64_t a)
{
    return FloatToBits(static_cast<float>(a));
}

inline uint32_t Dtos(uint64_t a)
{
    return FloatToBits(static_cast<float>(BitsToDouble(a)));
}

inline uint64_t Stod(uint32_t a)
{
    return DoubleToBits(static_cast<double>(BitsToFloat(a)));
}

inline int32_t Dtoi(uint64_t a)
{
    return static_cast<int32_t>(BitsToDouble(a));
}

inline uint32_t Dtou(uint64_t a)
{
    return static_cast<uint32_t>(BitsToDouble(a));
}

inline int64_t Dtoi64(uint64_t a)
{
    return static_cast<int64_t>(BitsToDouble(a));
}

inline uint64_t Dtou64(uint64_t a)
{
    return static_cast<uint64_t>(BitsToDouble(a));
}

inline int32_t Stoi(uint32_t a)
{
    return static_cast<int32_t>(BitsToFloat(a));
}

inline uint32_t Stou(uint32_t a)
{
    return static_cast<uint32_t>(BitsToFloat(a));
}

inline int64_t Stoi64(uint32_t a)
{
    return static_cast<int64_t>(BitsToFloat(a));
}

inline uint64_t Stou64(uint32_t a)
{
    return static_cast<uint64_t>(BitsToFloat(a));
}

// --- Double arithmetic (@2016, @2024, @2027, @2048, @2053) ------------------

inline uint64_t Addd(uint64_t a, uint64_t b)
{
    return DoubleToBits(BitsToDouble(a) + BitsToDouble(b));
}

inline uint64_t Subd(uint64_t a, uint64_t b)
{
    return DoubleToBits(BitsToDouble(a) - BitsToDouble(b));
}

inline uint64_t Muld(uint64_t a, uint64_t b)
{
    return DoubleToBits(BitsToDouble(a) * BitsToDouble(b));
}

inline uint64_t Divd(uint64_t a, uint64_t b)
{
    return DoubleToBits(BitsToDouble(a) / BitsToDouble(b));
}

inline uint64_t Negd(uint64_t a)
{
    return a ^ 0x8000000000000000ull;
}

// --- Float arithmetic (@2015, @2023, @2026, @2047, @2051) -------------------

inline uint32_t Adds(uint32_t a, uint32_t b)
{
    return FloatToBits(BitsToFloat(a) + BitsToFloat(b));
}

inline uint32_t Subs(uint32_t a, uint32_t b)
{
    return FloatToBits(BitsToFloat(a) - BitsToFloat(b));
}

inline uint32_t Muls(uint32_t a, uint32_t b)
{
    return FloatToBits(BitsToFloat(a) * BitsToFloat(b));
}

inline uint32_t Divs(uint32_t a, uint32_t b)
{
    return FloatToBits(BitsToFloat(a) / BitsToFloat(b));
}

inline uint32_t Negs(uint32_t a)
{
    return a ^ 0x80000000u;
}

// --- Comparisons (@2022, @2025, @2028..@2031, @2036..@2041, @2049, @2050) ---
//
// Return exactly 0 or 1; unordered (NaN) operands yield 0 for every ordered
// comparison, and Cmpd/Cmps return 0 when neither operand is less or greater.

inline int32_t Eqd(uint64_t a, uint64_t b)
{
    return (BitsToDouble(a) == BitsToDouble(b)) ? 1 : 0;
}

inline int32_t Ned(uint64_t a, uint64_t b)
{
    return (BitsToDouble(a) != BitsToDouble(b)) ? 1 : 0;
}

inline int32_t Ltd(uint64_t a, uint64_t b)
{
    return (BitsToDouble(a) < BitsToDouble(b)) ? 1 : 0;
}

inline int32_t Led(uint64_t a, uint64_t b)
{
    return (BitsToDouble(a) <= BitsToDouble(b)) ? 1 : 0;
}

inline int32_t Gtd(uint64_t a, uint64_t b)
{
    return (BitsToDouble(a) > BitsToDouble(b)) ? 1 : 0;
}

inline int32_t Ged(uint64_t a, uint64_t b)
{
    return (BitsToDouble(a) >= BitsToDouble(b)) ? 1 : 0;
}

inline int32_t Cmpd(uint64_t a, uint64_t b)
{
    const double da = BitsToDouble(a);
    const double db = BitsToDouble(b);
    if (da < db) return -1;
    if (da > db) return 1;
    return 0;
}

inline int32_t Eqs(uint32_t a, uint32_t b)
{
    return (BitsToFloat(a) == BitsToFloat(b)) ? 1 : 0;
}

inline int32_t Nes(uint32_t a, uint32_t b)
{
    return (BitsToFloat(a) != BitsToFloat(b)) ? 1 : 0;
}

inline int32_t Lts(uint32_t a, uint32_t b)
{
    return (BitsToFloat(a) < BitsToFloat(b)) ? 1 : 0;
}

inline int32_t Les(uint32_t a, uint32_t b)
{
    return (BitsToFloat(a) <= BitsToFloat(b)) ? 1 : 0;
}

inline int32_t Gts(uint32_t a, uint32_t b)
{
    return (BitsToFloat(a) > BitsToFloat(b)) ? 1 : 0;
}

inline int32_t Ges(uint32_t a, uint32_t b)
{
    return (BitsToFloat(a) >= BitsToFloat(b)) ? 1 : 0;
}

inline int32_t Cmps(uint32_t a, uint32_t b)
{
    const float fa = BitsToFloat(a);
    const float fb = BitsToFloat(b);
    if (fa < fb) return -1;
    if (fa > fb) return 1;
    return 0;
}

// --- Soft-float CRT math wrappers -------------------------------------------
//
// These mirror the *_wcecl wrappers in arm_rt_wcecl.cpp: doubles are exchanged
// as uint64_t bit patterns, and Frexp/Modf expose their out-parameters exactly
// like the C library.

inline uint64_t Sin(uint64_t a)
{
    return DoubleToBits(std::sin(BitsToDouble(a)));
}

inline uint64_t Cos(uint64_t a)
{
    return DoubleToBits(std::cos(BitsToDouble(a)));
}

inline uint64_t Tan(uint64_t a)
{
    return DoubleToBits(std::tan(BitsToDouble(a)));
}

inline uint64_t Asin(uint64_t a)
{
    return DoubleToBits(std::asin(BitsToDouble(a)));
}

inline uint64_t Acos(uint64_t a)
{
    return DoubleToBits(std::acos(BitsToDouble(a)));
}

inline uint64_t Atan(uint64_t a)
{
    return DoubleToBits(std::atan(BitsToDouble(a)));
}

inline uint64_t Atan2(uint64_t y, uint64_t x)
{
    return DoubleToBits(std::atan2(BitsToDouble(y), BitsToDouble(x)));
}

inline uint64_t Sinh(uint64_t a)
{
    return DoubleToBits(std::sinh(BitsToDouble(a)));
}

inline uint64_t Cosh(uint64_t a)
{
    return DoubleToBits(std::cosh(BitsToDouble(a)));
}

inline uint64_t Tanh(uint64_t a)
{
    return DoubleToBits(std::tanh(BitsToDouble(a)));
}

inline uint64_t Exp(uint64_t a)
{
    return DoubleToBits(std::exp(BitsToDouble(a)));
}

inline uint64_t Log(uint64_t a)
{
    return DoubleToBits(std::log(BitsToDouble(a)));
}

inline uint64_t Log10(uint64_t a)
{
    return DoubleToBits(std::log10(BitsToDouble(a)));
}

inline uint64_t Pow(uint64_t a, uint64_t b)
{
    return DoubleToBits(std::pow(BitsToDouble(a), BitsToDouble(b)));
}

inline uint64_t Sqrt(uint64_t a)
{
    return DoubleToBits(std::sqrt(BitsToDouble(a)));
}

inline uint64_t Ceil(uint64_t a)
{
    return DoubleToBits(std::ceil(BitsToDouble(a)));
}

inline uint64_t Floor(uint64_t a)
{
    return DoubleToBits(std::floor(BitsToDouble(a)));
}

inline uint64_t Fabs(uint64_t a)
{
    return DoubleToBits(std::fabs(BitsToDouble(a)));
}

inline uint64_t Fmod(uint64_t a, uint64_t b)
{
    return DoubleToBits(std::fmod(BitsToDouble(a), BitsToDouble(b)));
}

inline uint64_t Ldexp(uint64_t a, int expVal)
{
    return DoubleToBits(std::ldexp(BitsToDouble(a), expVal));
}

inline uint64_t Frexp(uint64_t a, int* expPtr)
{
    return DoubleToBits(std::frexp(BitsToDouble(a), expPtr));
}

inline uint64_t Modf(uint64_t a, double* iptr)
{
    return DoubleToBits(std::modf(BitsToDouble(a), iptr));
}

} // namespace wcecl::arm_rt
