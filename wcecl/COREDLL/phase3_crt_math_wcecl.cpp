// phase3_crt_math_wcecl.cpp : Phase 3 COREDLL CRT bit-manipulation helpers,
// soft-float math wrappers, and string / memory / stdio compatibility exports.
//
// WinCE ARMv4/ARMv4I uses the soft-float AAPCS ABI:
//   - float  arguments/returns use r0, r1, ... (32-bit integer registers)
//   - double arguments/returns use (r0, r1), (r2, r3) (64-bit register pairs)
// Desktop Windows ARMNT uses hard-float VFP (s0/d0). Exactly as done in
// arm_rt_wcecl.cpp, every float/double parameter and return value below is
// passed as a uint32_t/uint64_t bit pattern and converted with memcpy, so the
// r0 / r0-r1 soft-float ABI is reproduced without relying on pcs("aapcs").
//
// Every entry point is exported from COREDLL with the _WCECL suffix and the
// __cdecl calling convention.

// _wfreopen is annotated as deprecated by the MinGW CRT headers; this source
// only wraps the CRT and must stay warning-free.
#define _CRT_SECURE_NO_WARNINGS

#include "stdafx.h"

#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <float.h>
#include <stdlib.h>
#include <time.h>

// ---------------------------------------------------------------------------
// IEEE-754 bit pattern <-> value helpers (soft-float AAPCS bridge)
// ---------------------------------------------------------------------------

static inline float bits_to_float(uint32_t b)
{
    float f;
    std::memcpy(&f, &b, sizeof(f));
    return f;
}

static inline uint32_t float_to_bits(float f)
{
    uint32_t b;
    std::memcpy(&b, &f, sizeof(b));
    return b;
}

static inline double bits_to_double(uint64_t b)
{
    double d;
    std::memcpy(&d, &b, sizeof(d));
    return d;
}

static inline uint64_t double_to_bits(double d)
{
    uint64_t b;
    std::memcpy(&b, &d, sizeof(b));
    return b;
}

// ---------------------------------------------------------------------------
// Bit counting helpers
// ---------------------------------------------------------------------------

static inline unsigned int count_leading_zeros32(uint32_t v)
{
    return v ? static_cast<unsigned int>(__builtin_clz(v)) : 32u;
}

static inline unsigned int count_leading_zeros64(uint64_t v)
{
    return v ? static_cast<unsigned int>(__builtin_clzll(v)) : 64u;
}

static inline unsigned int count_one_bits32(uint32_t v)
{
    return static_cast<unsigned int>(__builtin_popcount(v));
}

static inline unsigned int count_one_bits64(uint64_t v)
{
    return static_cast<unsigned int>(__builtin_popcountll(v));
}

extern "C" {

// ===========================================================================
// Section 1 - Integer bit operations and rotations (20 functions)
// ===========================================================================

// Number of leading 1 bits in the 32-bit value (== leading zeros of ~x).
extern "C" unsigned int __cdecl _CountLeadingOnes_WCECL(long x)
{
    return count_leading_zeros32(~static_cast<uint32_t>(x));
}

// Number of leading 1 bits in the 64-bit value (== leading zeros of ~x).
extern "C" unsigned int __cdecl _CountLeadingOnes64_WCECL(int64_t x)
{
    return count_leading_zeros64(~static_cast<uint64_t>(x));
}

// Number of consecutive copies of the sign bit after the sign bit (0..31).
extern "C" unsigned int __cdecl _CountLeadingSigns_WCECL(long x)
{
    const uint32_t u = static_cast<uint32_t>(x);
    const uint32_t sign = (u & 0x80000000u) ? 0xFFFFFFFFu : 0x00000000u;
    // Bits equal to the sign bit become 0, so the MSB is always 0 and the
    // leading-zero count is >= 1; subtracting one yields 0..31.
    return count_leading_zeros32(u ^ sign) - 1u;
}

// Number of consecutive copies of the sign bit after the sign bit (0..63).
extern "C" unsigned int __cdecl _CountLeadingSigns64_WCECL(int64_t x)
{
    const uint64_t u = static_cast<uint64_t>(x);
    const uint64_t sign = (u & 0x8000000000000000ULL) ? ~0ULL : 0ULL;
    return count_leading_zeros64(u ^ sign) - 1u;
}

// Number of leading zero bits in the 32-bit value (0..32).
extern "C" unsigned int __cdecl _CountLeadingZeros_WCECL(long x)
{
    return count_leading_zeros32(static_cast<uint32_t>(x));
}

// Number of leading zero bits in the 64-bit value (0..64).
extern "C" unsigned int __cdecl _CountLeadingZeros64_WCECL(int64_t x)
{
    return count_leading_zeros64(static_cast<uint64_t>(x));
}

// Population count of the 32-bit value.
extern "C" unsigned int __cdecl _CountOneBits_WCECL(long x)
{
    return count_one_bits32(static_cast<uint32_t>(x));
}

// Population count of the 64-bit value.
extern "C" unsigned int __cdecl _CountOneBits64_WCECL(int64_t x)
{
    return count_one_bits64(static_cast<uint64_t>(x));
}

// High 32 bits of the signed 32x32 -> 64 bit product.
extern "C" long __cdecl _MulHigh_WCECL(long a, long b)
{
    return static_cast<long>((static_cast<int64_t>(a) * static_cast<int64_t>(b)) >> 32);
}

// High 32 bits of the unsigned 32x32 -> 64 bit product.
extern "C" unsigned long __cdecl _MulUnsignedHigh_WCECL(unsigned long a, unsigned long b)
{
    return static_cast<unsigned long>(
        (static_cast<uint64_t>(a) * static_cast<uint64_t>(b)) >> 32);
}

// Absolute value of a 64-bit integer (INT64_MIN maps to itself).
extern "C" int64_t __cdecl _abs64_WCECL(int64_t x)
{
    uint64_t u = static_cast<uint64_t>(x);
    if (x < 0)
        u = static_cast<uint64_t>(0) - u;
    return static_cast<int64_t>(u);
}

// Byte-reverse a 64-bit value.
extern "C" uint64_t __cdecl _byteswap_uint64_WCECL(uint64_t x)
{
    return static_cast<uint64_t>(__builtin_bswap64(x));
}

// Byte-reverse a 32-bit value (unsigned long is 32 bits on Windows).
extern "C" unsigned long __cdecl _byteswap_ulong_WCECL(unsigned long x)
{
    return static_cast<unsigned long>(__builtin_bswap32(static_cast<uint32_t>(x)));
}

// Byte-reverse a 16-bit value.
extern "C" unsigned short __cdecl _byteswap_ushort_WCECL(unsigned short x)
{
    return static_cast<unsigned short>(__builtin_bswap16(static_cast<uint16_t>(x)));
}

// Rotate left in 32 bits; a negative count rotates right.
extern "C" unsigned long __cdecl _lrotl_WCECL(unsigned long v, int shift)
{
    const uint32_t s = static_cast<uint32_t>(shift) & 31u;
    const uint32_t u = static_cast<uint32_t>(v);
    return static_cast<unsigned long>((u << s) | (u >> ((32u - s) & 31u)));
}

// Rotate right in 32 bits; a negative count rotates left.
extern "C" unsigned long __cdecl _lrotr_WCECL(unsigned long v, int shift)
{
    const uint32_t s = static_cast<uint32_t>(shift) & 31u;
    const uint32_t u = static_cast<uint32_t>(v);
    return static_cast<unsigned long>((u >> s) | (u << ((32u - s) & 31u)));
}

// Rotate left in 32 bits; a negative count rotates right.
extern "C" unsigned int __cdecl _rotl_WCECL(unsigned int v, int shift)
{
    const unsigned int s = static_cast<unsigned int>(shift) & 31u;
    return (v << s) | (v >> ((32u - s) & 31u));
}

// Rotate right in 32 bits; a negative count rotates left.
extern "C" unsigned int __cdecl _rotr_WCECL(unsigned int v, int shift)
{
    const unsigned int s = static_cast<unsigned int>(shift) & 31u;
    return (v >> s) | (v << ((32u - s) & 31u));
}

// Rotate left in 64 bits; a negative count rotates right.
extern "C" uint64_t __cdecl _rotl64_WCECL(uint64_t v, int shift)
{
    const unsigned int s = static_cast<unsigned int>(shift) & 63u;
    return (v << s) | (v >> ((64u - s) & 63u));
}

// Rotate right in 64 bits; a negative count rotates left.
extern "C" uint64_t __cdecl _rotr64_WCECL(uint64_t v, int shift)
{
    const unsigned int s = static_cast<unsigned int>(shift) & 63u;
    return (v >> s) | (v << ((64u - s) & 63u));
}

// ===========================================================================
// Section 2 - Soft-float AAPCS math helpers (10 functions)
// float  values are uint32_t IEEE-754 patterns (r0)
// double values are uint64_t IEEE-754 patterns (r0-r1)
// ===========================================================================

// float ceilf(float)
extern "C" uint32_t __cdecl ceilf_WCECL(uint32_t x)
{
    return float_to_bits(std::ceil(bits_to_float(x)));
}

// float floorf(float)
extern "C" uint32_t __cdecl floorf_WCECL(uint32_t x)
{
    return float_to_bits(std::floor(bits_to_float(x)));
}

// float fmodf(float, float)
extern "C" uint32_t __cdecl fmodf_WCECL(uint32_t x, uint32_t y)
{
    return float_to_bits(std::fmod(bits_to_float(x), bits_to_float(y)));
}

// float sqrtf(float)
extern "C" uint32_t __cdecl sqrtf_WCECL(uint32_t x)
{
    return float_to_bits(std::sqrt(bits_to_float(x)));
}

// double _fsqrt(double).  The helper is spelled _fsqrt in WinCE COREDLL.
extern "C" uint64_t __cdecl _fsqrt_WCECL(uint64_t x)
{
    return double_to_bits(std::sqrt(bits_to_double(x)));
}

// double _frnd(double): round to nearest, ties to even (default FP mode).
extern "C" uint64_t __cdecl _frnd_WCECL(uint64_t x)
{
    return double_to_bits(std::nearbyint(bits_to_double(x)));
}

// double difftime(32-bit WinCE time_t, 32-bit WinCE time_t) as a uint64_t bit pattern.
extern "C" uint64_t __cdecl difftime_WCECL(long t1, long t0)
{
    return double_to_bits(static_cast<double>(t1) - static_cast<double>(t0));
}

// int _isnanf(float): nonzero when the float pattern is NaN.
extern "C" int __cdecl _isnanf_WCECL(uint32_t x)
{
    return std::isnan(bits_to_float(x)) ? 1 : 0;
}

// int _isunordered(double, double): 1 if either operand is NaN.
extern "C" int __cdecl _isunordered_WCECL(uint64_t a, uint64_t b)
{
    const double da = bits_to_double(a);
    const double db = bits_to_double(b);
    return (std::isnan(da) || std::isnan(db)) ? 1 : 0;
}

// int _isunorderedf(float, float): 1 if either operand is NaN.
extern "C" int __cdecl _isunorderedf_WCECL(uint32_t a, uint32_t b)
{
    const float fa = bits_to_float(a);
    const float fb = bits_to_float(b);
    return (std::isnan(fa) || std::isnan(fb)) ? 1 : 0;
}

// ===========================================================================
// Section 3 - String / memory / stdio / FP status (15 functions)
// ===========================================================================

// Fill the first count characters of s with c, stopping at the terminator.
extern "C" wchar_t* __cdecl _wcsnset_WCECL(wchar_t* s, wchar_t c, size_t count)
{
    if (s == NULL)
        return NULL;
    wchar_t* p = s;
    while (count > 0 && *p != L'\0') {
        *p++ = c;
        --count;
    }
    return s;
}

// Fill the whole string s (up to the terminator) with c.
extern "C" wchar_t* __cdecl _wcsset_WCECL(wchar_t* s, wchar_t c)
{
    if (s == NULL)
        return NULL;
    for (wchar_t* p = s; *p != L'\0'; ++p)
        *p = c;
    return s;
}

// Fill the first count characters of s with c, stopping at the terminator.
extern "C" char* __cdecl _strnset_WCECL(char* s, int c, size_t count)
{
    if (s == NULL)
        return NULL;
    char* p = s;
    const char ch = static_cast<char>(c);
    while (count > 0 && *p != '\0') {
        *p++ = ch;
        --count;
    }
    return s;
}

// Fill the whole string s (up to the terminator) with c.
extern "C" char* __cdecl _strset_WCECL(char* s, int c)
{
    if (s == NULL)
        return NULL;
    const char ch = static_cast<char>(c);
    for (char* p = s; *p != '\0'; ++p)
        *p = ch;
    return s;
}

// Swap every pair of adjacent bytes; an odd trailing byte is not copied.
extern "C" void __cdecl _swab_WCECL(char* src, char* dst, int n)
{
    if (src == NULL || dst == NULL || n <= 0)
        return;
    for (int i = 0; i + 1 < n; i += 2) {
        const char t = src[i];
        dst[i] = src[i + 1];
        dst[i + 1] = t;
    }
}

// Byte-wise memory fill.
extern "C" void* __cdecl _mbmemset_WCECL(void* dst, int ch, size_t count)
{
    return std::memset(dst, ch, count);
}

// int getchar(void)
extern "C" int __cdecl getchar_WCECL(void)
{
    return ::getchar();
}

// char* gets(char*): bounded fgets replacement with the newline stripped.
extern "C" char* __cdecl gets_WCECL(char* buf)
{
    if (buf == NULL)
        return NULL;
    if (std::fgets(buf, 4096, stdin) == NULL)
        return NULL;
    size_t len = std::strlen(buf);
    while (len > 0 && (buf[len - 1] == '\n' || buf[len - 1] == '\r'))
        buf[--len] = '\0';
    return buf;
}

// FILE* _wfdopen(int fd, const wchar_t* mode)
extern "C" FILE* __cdecl _wfdopen_WCECL(int fd, const wchar_t* mode)
{
    return ::_wfdopen(fd, mode);
}

// wchar_t* _getws(wchar_t*): bounded fgetws replacement with newline stripped.
extern "C" wchar_t* __cdecl _getws_WCECL(wchar_t* buf)
{
    if (buf == NULL)
        return NULL;
    if (std::fgetws(buf, 4096, stdin) == NULL)
        return NULL;
    size_t len = std::wcslen(buf);
    while (len > 0 && (buf[len - 1] == L'\n' || buf[len - 1] == L'\r'))
        buf[--len] = L'\0';
    return buf;
}

// int _putws(const wchar_t*)
extern "C" int __cdecl _putws_WCECL(const wchar_t* s)
{
    return ::_putws(s);
}

// int _flushall(void)
extern "C" int __cdecl _flushall_WCECL(void)
{
    return ::_flushall();
}

// int setvbuf(FILE*, char*, int, size_t)
extern "C" int __cdecl setvbuf_WCECL(FILE* stream, char* buf, int mode, size_t size)
{
    return ::setvbuf(stream, buf, mode, size);
}

// FILE* _wfreopen(const wchar_t*, const wchar_t*, FILE*)
extern "C" FILE* __cdecl _wfreopen_WCECL(const wchar_t* path, const wchar_t* mode,
                                         FILE* stream)
{
    return ::_wfreopen(path, mode, stream);
}

// unsigned int _statusfp(void)
extern "C" unsigned int __cdecl _statusfp_WCECL(void)
{
    return ::_statusfp();
}

} // extern "C"
