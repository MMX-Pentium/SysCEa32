// Standalone tests for common/wce_arm_rt_math.h.
//
// Build (MSVC):
//   cl /nologo /std:c++20 /W4 /permissive- /EHsc /Icommon ^
//      x64/tests/test_arm_rt_math.cpp /Fe:test_arm_rt_math.exe
//
// Exercises every integer division/shift edge case, all soft-float
// conversions/arithmetic/comparisons (including NaN/Inf), and the CRT math
// wrappers against the host C library.

#include "wce_arm_rt_math.h"

#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <limits>
#include <type_traits>

namespace
{

using namespace wcecl::arm_rt;

int g_checks = 0;
int g_failures = 0;

template <typename T>
unsigned long long ToU64(T value)
{
    return static_cast<unsigned long long>(static_cast<std::uint64_t>(value));
}

template <typename A, typename B>
void CheckEqImpl(A actual, B expected, const char* expr, int line)
{
    ++g_checks;
    using Common = std::common_type_t<A, B>;
    if (static_cast<Common>(actual) == static_cast<Common>(expected))
        return;
    ++g_failures;
    std::fprintf(stderr, "FAIL line %d: %s (actual 0x%016llX, expected 0x%016llX)\n",
                 line, expr, ToU64(actual), ToU64(expected));
}

void CheckTrue(bool condition, const char* expr, int line)
{
    ++g_checks;
    if (condition)
        return;
    ++g_failures;
    std::fprintf(stderr, "FAIL line %d: %s\n", line, expr);
}

#define CHECK_EQ(actual, expected) CheckEqImpl((actual), (expected), #actual, __LINE__)
#define CHECK_TRUE(expr) CheckTrue(static_cast<bool>(expr), #expr, __LINE__)

constexpr double kQnanD = std::numeric_limits<double>::quiet_NaN();
constexpr float kQnanF = std::numeric_limits<float>::quiet_NaN();
constexpr double kInfD = std::numeric_limits<double>::infinity();
constexpr float kInfF = std::numeric_limits<float>::infinity();

uint64_t DB(double value)
{
    return DoubleToBits(value);
}

uint32_t FB(float value)
{
    return FloatToBits(value);
}

constexpr int32_t kI32Min = INT32_MIN;
constexpr int64_t kI64Min = INT64_MIN;
constexpr uint32_t kU32Max = UINT32_MAX;
constexpr uint64_t kU64Max = UINT64_MAX;

constexpr uint64_t Pack32(int32_t quotient, int32_t remainder)
{
    return (static_cast<uint64_t>(static_cast<uint32_t>(remainder)) << 32) |
           static_cast<uint32_t>(quotient);
}

void TestBitCasts()
{
    CHECK_EQ(DoubleToBits(3.25), UINT64_C(0x400A000000000000));
    CHECK_EQ(DoubleToBits(BitsToDouble(UINT64_C(0x400A000000000000))), UINT64_C(0x400A000000000000));
    CHECK_EQ(FloatToBits(1.5f), UINT32_C(0x3FC00000));
    CHECK_EQ(FloatToBits(BitsToFloat(UINT32_C(0x3FC00000))), UINT32_C(0x3FC00000));
    CHECK_EQ(DoubleToBits(BitsToDouble(DoubleToBits(-1234.5))), DoubleToBits(-1234.5));
    CHECK_EQ(FloatToBits(BitsToFloat(FB(-0.25f))), FB(-0.25f));
    CHECK_EQ(FloatToBits(BitsToFloat(UINT32_C(0x80000000))), UINT32_C(0x80000000));
}

void TestInteger64()
{
    CHECK_EQ(Sdiv64by64(84, 2), INT64_C(42));
    CHECK_EQ(Sdiv64by64(-84, 2), INT64_C(-42));
    CHECK_EQ(Sdiv64by64(84, -2), INT64_C(-42));
    CHECK_EQ(Sdiv64by64(-84, -2), INT64_C(42));
    CHECK_EQ(Sdiv64by64(42, 0), INT64_C(0));
    CHECK_EQ(Sdiv64by64(kI64Min, -1), kI64Min);
    CHECK_EQ(Sdiv64by64(kI64Min, 1), kI64Min);
    CHECK_EQ(Sdiv64by64(0, -1), INT64_C(0));

    CHECK_EQ(Srem64by64(43, 5), INT64_C(3));
    CHECK_EQ(Srem64by64(-43, 5), INT64_C(-3));
    CHECK_EQ(Srem64by64(43, -5), INT64_C(3));
    CHECK_EQ(Srem64by64(-43, -5), INT64_C(-3));
    CHECK_EQ(Srem64by64(43, 0), INT64_C(43));
    CHECK_EQ(Srem64by64(kI64Min, -1), INT64_C(0));
    CHECK_EQ(Srem64by64(kI64Min, 1), INT64_C(0));

    CHECK_EQ(Udiv64by64(84, 2), UINT64_C(42));
    CHECK_EQ(Udiv64by64(kU64Max, 2), kU64Max / 2);
    CHECK_EQ(Udiv64by64(kU64Max, kU64Max), UINT64_C(1));
    CHECK_EQ(Udiv64by64(kU64Max, 1), kU64Max);
    CHECK_EQ(Udiv64by64(42, 0), UINT64_C(0));
    CHECK_EQ(Udiv64by64(0, 7), UINT64_C(0));

    CHECK_EQ(Urem64by64(43, 5), UINT64_C(3));
    CHECK_EQ(Urem64by64(kU64Max, 10), kU64Max % 10);
    CHECK_EQ(Urem64by64(kU64Max, kU64Max), UINT64_C(0));
    CHECK_EQ(Urem64by64(43, 0), UINT64_C(43));
}

void TestPackedDivision()
{
    CHECK_EQ(Sdiv(3, 10), Pack32(3, 1));
    CHECK_EQ(Sdiv(-3, 10), Pack32(-3, 1));
    CHECK_EQ(Sdiv(3, -10), Pack32(-3, -1));
    CHECK_EQ(Sdiv(-3, -10), Pack32(3, -1));
    CHECK_EQ(Sdiv(7, -10), Pack32(-1, -3));
    CHECK_EQ(Sdiv(-7, 10), Pack32(-1, 3));
    CHECK_EQ(Sdiv(1, kI32Min), Pack32(kI32Min, 0));
    CHECK_EQ(Sdiv(2, kI32Min), Pack32(kI32Min / 2, 0));
    CHECK_EQ(Sdiv(-1, kI32Min), Pack32(kI32Min, 0));
    CHECK_EQ(Sdiv(3, 0), Pack32(0, 0));
    CHECK_EQ(Sdiv(0, 42), Pack32(0, 42));

    CHECK_EQ(Sdiv10(123), Pack32(12, 3));
    CHECK_EQ(Sdiv10(-123), Pack32(-12, -3));
    CHECK_EQ(Sdiv10(9), Pack32(0, 9));
    CHECK_EQ(Sdiv10(-9), Pack32(0, -9));
    CHECK_EQ(Sdiv10(0), Pack32(0, 0));
    CHECK_EQ(Sdiv10(kI32Min), Pack32(kI32Min / 10, kI32Min % 10));
    CHECK_EQ(Sdiv10(INT32_MAX), Pack32(INT32_MAX / 10, INT32_MAX % 10));

    CHECK_EQ(Udiv(3, 10), Pack32(3, 1));
    CHECK_EQ(Udiv(7, 100), Pack32(14, 2));
    CHECK_EQ(Udiv(1, kU32Max), Pack32(static_cast<int32_t>(kU32Max), 0));
    CHECK_EQ(Udiv(kU32Max, kU32Max), Pack32(1, 0));
    CHECK_EQ(Udiv(10, kU32Max), Pack32(static_cast<int32_t>(kU32Max / 10u), 5));
    CHECK_EQ(Udiv(0, 42), Pack32(0, 42));
    CHECK_EQ(Udiv(7, 0), Pack32(0, 0));

    CHECK_EQ(Udiv10(123), Pack32(12, 3));
    CHECK_EQ(Udiv10(9), Pack32(0, 9));
    CHECK_EQ(Udiv10(0), Pack32(0, 0));
    CHECK_EQ(Udiv10(kU32Max),
             Pack32(static_cast<int32_t>(kU32Max / 10u), static_cast<int32_t>(kU32Max % 10u)));
}

void TestShifts()
{
    CHECK_EQ(Srsh(INT64_C(1024), 3), INT64_C(128));
    CHECK_EQ(Srsh(INT64_C(-1024), 3), INT64_C(-128));
    CHECK_EQ(Srsh(INT64_C(-9), 2), INT64_C(-3));
    CHECK_EQ(Srsh(INT64_C(9), 2), INT64_C(2));
    CHECK_EQ(Srsh(INT64_C(-1), 63), INT64_C(-1));
    CHECK_EQ(Srsh(INT64_C(-1), 64), INT64_C(-1));
    CHECK_EQ(Srsh(INT64_C(-1), 1000), INT64_C(-1));
    CHECK_EQ(Srsh(INT64_C(123), 64), INT64_C(0));
    CHECK_EQ(Srsh(INT64_C(123), 1000), INT64_C(0));
    CHECK_EQ(Srsh(kI64Min, 64), INT64_C(-1));
    CHECK_EQ(Srsh(INT64_C(123), 0), INT64_C(123));
    CHECK_EQ(Srsh(INT64_C(123), -3), INT64_C(123));
    CHECK_EQ(Srsh(kI64Min, 63), INT64_C(-1));

    CHECK_EQ(Ursh(UINT64_C(1024), 3), UINT64_C(128));
    CHECK_EQ(Ursh(kU64Max, 1), UINT64_C(0x7FFFFFFFFFFFFFFF));
    CHECK_EQ(Ursh(kU64Max, 63), UINT64_C(1));
    CHECK_EQ(Ursh(kU64Max, 64), UINT64_C(0));
    CHECK_EQ(Ursh(kU64Max, 1000), UINT64_C(0));
    CHECK_EQ(Ursh(UINT64_C(123), 0), UINT64_C(123));
    CHECK_EQ(Ursh(UINT64_C(123), -1), UINT64_C(123));
}

void TestConversions()
{
    CHECK_EQ(Utod(0u), DB(0.0));
    CHECK_EQ(Utod(4000000000u), DB(4000000000.0));
    CHECK_EQ(Utod(kU32Max), DB(static_cast<double>(kU32Max)));

    CHECK_EQ(Itod(-1), DB(-1.0));
    CHECK_EQ(Itod(-2000000000), DB(-2000000000.0));
    CHECK_EQ(Itod(INT32_MAX), DB(static_cast<double>(INT32_MAX)));

    CHECK_EQ(U64tod(kU64Max), DB(static_cast<double>(kU64Max)));
    CHECK_EQ(U64tod(UINT64_C(9007199254740993)), DB(static_cast<double>(UINT64_C(9007199254740993))));

    CHECK_EQ(I64tod(kI64Min), DB(static_cast<double>(kI64Min)));
    CHECK_EQ(I64tod(INT64_C(-1234567890123456789)),
             DB(static_cast<double>(INT64_C(-1234567890123456789))));

    CHECK_EQ(Utos(0u), FB(0.0f));
    CHECK_EQ(Utos(kU32Max), FB(static_cast<float>(kU32Max)));

    CHECK_EQ(Itos(-7), FB(-7.0f));
    CHECK_EQ(Itos(INT32_MIN), FB(static_cast<float>(INT32_MIN)));

    CHECK_EQ(U64tos(kU64Max), FB(static_cast<float>(kU64Max)));
    CHECK_EQ(U64tos(UINT64_C(16777217)), FB(static_cast<float>(UINT64_C(16777217))));

    CHECK_EQ(I64tos(kI64Min), FB(static_cast<float>(kI64Min)));
    CHECK_EQ(I64tos(INT64_C(-16777217)), FB(static_cast<float>(INT64_C(-16777217))));

    CHECK_EQ(Dtos(DB(0.1)), FB(static_cast<float>(0.1)));
    CHECK_EQ(Dtos(DB(-0.1)), FB(static_cast<float>(-0.1)));
    CHECK_EQ(Dtos(DB(1.0e300)), FB(static_cast<float>(1.0e300)));
    CHECK_EQ(Dtos(DB(-1.0e300)), FB(static_cast<float>(-1.0e300)));

    CHECK_EQ(Stod(FB(0.5f)), DB(0.5));
    CHECK_EQ(Stod(FB(-0.25f)), DB(-0.25));
    CHECK_EQ(Stod(FB(1.0e30f)), DB(static_cast<double>(1.0e30f)));

    CHECK_EQ(Dtoi(DB(42.75)), 42);
    CHECK_EQ(Dtoi(DB(-42.75)), -42);
    CHECK_EQ(Dtoi(DB(0.0)), 0);
    CHECK_EQ(Dtoi(DB(static_cast<double>(INT32_MAX))), INT32_MAX);
    CHECK_EQ(Dtoi(DB(static_cast<double>(INT32_MIN))), INT32_MIN);

    CHECK_EQ(Dtou(DB(42.75)), 42u);
    CHECK_EQ(Dtou(DB(4000000000.0)), 4000000000u);

    CHECK_EQ(Dtoi64(DB(-2.0e18)), INT64_C(-2000000000000000000));
    CHECK_EQ(Dtoi64(DB(static_cast<double>(kI64Min))), kI64Min);

    CHECK_EQ(Dtou64(DB(1.0e19)), UINT64_C(10000000000000000000));
    CHECK_EQ(Dtou64(DB(18446744073709549568.0)), UINT64_C(18446744073709549568));

    CHECK_EQ(Stoi(FB(-42.75f)), -42);
    CHECK_EQ(Stoi(FB(42.75f)), 42);

    CHECK_EQ(Stou(FB(3000000000.0f)), 3000000000u);

    CHECK_EQ(Stoi64(FB(-1.0e15f)), static_cast<int64_t>(-1.0e15f));
    CHECK_EQ(Stou64(FB(1.0e15f)), static_cast<uint64_t>(1.0e15f));
    CHECK_EQ(Stou64(FB(1.0e19f)), static_cast<uint64_t>(1.0e19f));
}

void TestArithmetic()
{
    CHECK_EQ(Addd(DB(1.5), DB(2.25)), DB(3.75));
    CHECK_EQ(Addd(DB(-1.5), DB(1.5)), DB(0.0));
    CHECK_EQ(Subd(DB(1.5), DB(2.25)), DB(-0.75));
    CHECK_EQ(Muld(DB(-1.5), DB(4.0)), DB(-6.0));
    CHECK_TRUE(std::isnan(BitsToDouble(Muld(DB(0.0), DB(kInfD)))));
    CHECK_EQ(Divd(DB(1.0), DB(4.0)), DB(0.25));
    CHECK_EQ(Divd(DB(-1.0), DB(4.0)), DB(-0.25));
    CHECK_EQ(Divd(DB(1.0), DB(0.0)), DB(kInfD));
    CHECK_EQ(Divd(DB(-1.0), DB(0.0)), DB(-kInfD));

    CHECK_EQ(Negd(DB(3.5)), DB(-3.5));
    CHECK_EQ(Negd(DB(-3.5)), DB(3.5));
    CHECK_EQ(Negd(DB(0.0)), UINT64_C(0x8000000000000000));
    CHECK_EQ(Negd(UINT64_C(0x8000000000000000)), DB(0.0));
    CHECK_EQ(Negd(DB(kInfD)), DB(-kInfD));

    CHECK_EQ(Adds(FB(1.5f), FB(2.25f)), FB(3.75f));
    CHECK_EQ(Adds(FB(-1.5f), FB(1.5f)), FB(0.0f));
    CHECK_EQ(Subs(FB(1.5f), FB(2.25f)), FB(-0.75f));
    CHECK_EQ(Muls(FB(-1.5f), FB(4.0f)), FB(-6.0f));
    CHECK_EQ(Divs(FB(1.0f), FB(4.0f)), FB(0.25f));
    CHECK_EQ(Divs(FB(1.0f), FB(0.0f)), FB(kInfF));

    CHECK_EQ(Negs(FB(3.5f)), FB(-3.5f));
    CHECK_EQ(Negs(FB(-3.5f)), FB(3.5f));
    CHECK_EQ(Negs(FB(0.0f)), UINT32_C(0x80000000));
    CHECK_EQ(Negs(UINT32_C(0x80000000)), FB(0.0f));
}

void TestComparisons()
{
    CHECK_EQ(Eqd(DB(1.0), DB(1.0)), 1);
    CHECK_EQ(Eqd(DB(1.0), DB(2.0)), 0);
    CHECK_EQ(Eqd(DB(0.0), DB(-0.0)), 1);
    CHECK_EQ(Eqd(DB(kQnanD), DB(kQnanD)), 0);
    CHECK_EQ(Eqd(DB(kInfD), DB(kInfD)), 1);

    CHECK_EQ(Ned(DB(1.0), DB(2.0)), 1);
    CHECK_EQ(Ned(DB(1.0), DB(1.0)), 0);
    CHECK_EQ(Ned(DB(0.0), DB(-0.0)), 0);
    CHECK_EQ(Ned(DB(kQnanD), DB(kQnanD)), 1);

    CHECK_EQ(Ltd(DB(-1.0), DB(1.0)), 1);
    CHECK_EQ(Ltd(DB(1.0), DB(1.0)), 0);
    CHECK_EQ(Ltd(DB(kInfD), DB(kInfD)), 0);
    CHECK_EQ(Ltd(DB(-kInfD), DB(kInfD)), 1);
    CHECK_EQ(Ltd(DB(kQnanD), DB(1.0)), 0);
    CHECK_EQ(Ltd(DB(1.0), DB(kQnanD)), 0);

    CHECK_EQ(Led(DB(1.0), DB(1.0)), 1);
    CHECK_EQ(Led(DB(2.0), DB(1.0)), 0);
    CHECK_EQ(Led(DB(kQnanD), DB(kQnanD)), 0);
    CHECK_EQ(Led(DB(-kInfD), DB(kInfD)), 1);

    CHECK_EQ(Gtd(DB(1.0), DB(-1.0)), 1);
    CHECK_EQ(Gtd(DB(1.0), DB(1.0)), 0);
    CHECK_EQ(Gtd(DB(kInfD), DB(kInfD)), 0);
    CHECK_EQ(Gtd(DB(kQnanD), DB(1.0)), 0);

    CHECK_EQ(Ged(DB(1.0), DB(1.0)), 1);
    CHECK_EQ(Ged(DB(1.0), DB(2.0)), 0);
    CHECK_EQ(Ged(DB(kQnanD), DB(kQnanD)), 0);
    CHECK_EQ(Ged(DB(kInfD), DB(kInfD)), 1);

    CHECK_EQ(Cmpd(DB(1.0), DB(2.0)), -1);
    CHECK_EQ(Cmpd(DB(2.0), DB(1.0)), 1);
    CHECK_EQ(Cmpd(DB(1.0), DB(1.0)), 0);
    CHECK_EQ(Cmpd(DB(0.0), DB(-0.0)), 0);
    CHECK_EQ(Cmpd(DB(kQnanD), DB(1.0)), 0);
    CHECK_EQ(Cmpd(DB(1.0), DB(kQnanD)), 0);

    CHECK_EQ(Eqs(FB(1.0f), FB(1.0f)), 1);
    CHECK_EQ(Eqs(FB(1.0f), FB(2.0f)), 0);
    CHECK_EQ(Eqs(FB(kQnanF), FB(kQnanF)), 0);
    CHECK_EQ(Nes(FB(1.0f), FB(2.0f)), 1);
    CHECK_EQ(Nes(FB(kQnanF), FB(kQnanF)), 1);
    CHECK_EQ(Nes(FB(0.0f), FB(-0.0f)), 0);

    CHECK_EQ(Lts(FB(-1.0f), FB(1.0f)), 1);
    CHECK_EQ(Lts(FB(1.0f), FB(1.0f)), 0);
    CHECK_EQ(Lts(FB(kQnanF), FB(1.0f)), 0);
    CHECK_EQ(Les(FB(1.0f), FB(1.0f)), 1);
    CHECK_EQ(Les(FB(2.0f), FB(1.0f)), 0);
    CHECK_EQ(Les(FB(kQnanF), FB(kQnanF)), 0);
    CHECK_EQ(Gts(FB(1.0f), FB(-1.0f)), 1);
    CHECK_EQ(Gts(FB(1.0f), FB(1.0f)), 0);
    CHECK_EQ(Gts(FB(kQnanF), FB(1.0f)), 0);
    CHECK_EQ(Ges(FB(1.0f), FB(1.0f)), 1);
    CHECK_EQ(Ges(FB(1.0f), FB(2.0f)), 0);
    CHECK_EQ(Ges(FB(kQnanF), FB(kQnanF)), 0);
    CHECK_EQ(Lts(FB(-kInfF), FB(kInfF)), 1);
    CHECK_EQ(Gts(FB(kInfF), FB(kInfF)), 0);

    CHECK_EQ(Cmps(FB(1.0f), FB(2.0f)), -1);
    CHECK_EQ(Cmps(FB(2.0f), FB(1.0f)), 1);
    CHECK_EQ(Cmps(FB(1.0f), FB(1.0f)), 0);
    CHECK_EQ(Cmps(FB(kQnanF), FB(1.0f)), 0);
}

void TestMathWrappers()
{
    CHECK_EQ(Sqrt(DB(16.0)), DB(std::sqrt(16.0)));
    CHECK_EQ(Sqrt(DB(2.0)), DB(std::sqrt(2.0)));
    CHECK_EQ(Sqrt(DB(0.0)), DB(0.0));
    CHECK_TRUE(std::isnan(BitsToDouble(Sqrt(DB(-1.0)))));

    CHECK_EQ(Sin(DB(0.5)), DB(std::sin(0.5)));
    CHECK_EQ(Sin(DB(0.0)), DB(0.0));
    CHECK_EQ(Sin(DB(-1.25)), DB(std::sin(-1.25)));
    CHECK_EQ(Cos(DB(0.0)), DB(std::cos(0.0)));
    CHECK_EQ(Cos(DB(0.5)), DB(std::cos(0.5)));
    CHECK_EQ(Tan(DB(0.5)), DB(std::tan(0.5)));
    CHECK_EQ(Asin(DB(0.5)), DB(std::asin(0.5)));
    CHECK_EQ(Asin(DB(-1.0)), DB(std::asin(-1.0)));
    CHECK_EQ(Acos(DB(0.5)), DB(std::acos(0.5)));
    CHECK_EQ(Atan(DB(0.5)), DB(std::atan(0.5)));
    CHECK_EQ(Atan(DB(-1.0)), DB(std::atan(-1.0)));
    CHECK_EQ(Atan2(DB(1.0), DB(1.0)), DB(std::atan2(1.0, 1.0)));
    CHECK_EQ(Atan2(DB(1.0), DB(-1.0)), DB(std::atan2(1.0, -1.0)));
    CHECK_EQ(Atan2(DB(-0.5), DB(0.5)), DB(std::atan2(-0.5, 0.5)));

    CHECK_EQ(Sinh(DB(0.5)), DB(std::sinh(0.5)));
    CHECK_EQ(Cosh(DB(0.5)), DB(std::cosh(0.5)));
    CHECK_EQ(Tanh(DB(0.5)), DB(std::tanh(0.5)));
    CHECK_EQ(Exp(DB(1.0)), DB(std::exp(1.0)));
    CHECK_EQ(Exp(DB(-2.0)), DB(std::exp(-2.0)));
    CHECK_EQ(Log(DB(2.0)), DB(std::log(2.0)));
    CHECK_EQ(Log(DB(1.0)), DB(0.0));
    CHECK_EQ(Log10(DB(1000.0)), DB(std::log10(1000.0)));
    CHECK_EQ(Log10(DB(0.5)), DB(std::log10(0.5)));

    CHECK_EQ(Pow(DB(2.0), DB(10.0)), DB(1024.0));
    CHECK_EQ(Pow(DB(2.0), DB(-2.0)), DB(0.25));
    CHECK_EQ(Pow(DB(9.0), DB(0.5)), DB(std::pow(9.0, 0.5)));
    CHECK_EQ(Pow(DB(-2.0), DB(3.0)), DB(-8.0));

    CHECK_EQ(Ceil(DB(1.5)), DB(2.0));
    CHECK_EQ(Ceil(DB(-1.5)), DB(-1.0));
    CHECK_EQ(Ceil(DB(2.0)), DB(2.0));
    CHECK_EQ(Floor(DB(1.5)), DB(1.0));
    CHECK_EQ(Floor(DB(-1.5)), DB(-2.0));
    CHECK_EQ(Floor(DB(2.0)), DB(2.0));

    CHECK_EQ(Fabs(DB(-3.25)), DB(3.25));
    CHECK_EQ(Fabs(DB(3.25)), DB(3.25));
    CHECK_EQ(Fabs(DB(-kInfD)), DB(kInfD));

    CHECK_EQ(Fmod(DB(7.5), DB(2.0)), DB(1.5));
    CHECK_EQ(Fmod(DB(-7.5), DB(2.0)), DB(-1.5));
    CHECK_EQ(Fmod(DB(7.5), DB(-2.0)), DB(1.5));
    CHECK_EQ(Fmod(DB(5.0), DB(3.0)), DB(2.0));

    CHECK_EQ(Ldexp(DB(1.5), 4), DB(24.0));
    CHECK_EQ(Ldexp(DB(1.0), -2), DB(0.25));
    CHECK_EQ(Ldexp(DB(-3.0), 3), DB(-24.0));

    int actualExp = 0;
    const uint64_t actualFrac = Frexp(DB(40.0), &actualExp);
    int expectedExp = 0;
    const double expectedFrac = std::frexp(40.0, &expectedExp);
    CHECK_EQ(actualExp, expectedExp);
    CHECK_EQ(actualFrac, DB(expectedFrac));
    CHECK_EQ(actualExp, 6);

    int zeroExp = 123;
    CHECK_EQ(Frexp(DB(0.0), &zeroExp), DB(0.0));
    CHECK_EQ(zeroExp, 0);

    double intPart = 0.0;
    const uint64_t fracPart = Modf(DB(-3.75), &intPart);
    CHECK_EQ(fracPart, DB(-0.75));
    CHECK_EQ(intPart, -3.0);

    double intPart2 = 0.0;
    CHECK_EQ(Modf(DB(2.5), &intPart2), DB(0.5));
    CHECK_EQ(intPart2, 2.0);
}

} // namespace

int main()
{
    TestBitCasts();
    TestInteger64();
    TestPackedDivision();
    TestShifts();
    TestConversions();
    TestArithmetic();
    TestComparisons();
    TestMathWrappers();

    if (g_failures != 0)
    {
        std::fprintf(stderr, "FAILED: %d of %d checks\n", g_failures, g_checks);
        return 1;
    }

    std::printf("PASS: %d checks\n", g_checks);
    return 0;
}
