// ARM compiler runtime helpers, soft-float math wrappers, and WinCE COREDLL
// imports that are not provided directly (or have soft-float ABI) on desktop ARMNT.
//
// WinCE ARMv4/ARMv4I uses the soft-float AAPCS ABI:
//   - float  arguments/returns use r0, r1, ... (32-bit integer registers)
//   - double arguments/returns use (r0, r1), (r2, r3) (64-bit register pairs)
// Desktop Windows ARMNT uses hard-float VFP (s0/d0). To bridge cleanly without
// relying on compiler-specific pcs("aapcs") attributes, every float/double
// parameter and return value here is passed as uint32_t/uint64_t bit patterns.

#include "stdafx.h"
extern "C" void WceSync2bppSource(HDC);
extern "C" void WcePack2bppDest(HDC);
#include "wce_path.h"
#include "wce_vfs.h"
#include "wce_host_platform.h"
#include <errno.h>
#include <float.h>
#include <math.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static inline double bits_to_double(uint64_t b)
{
    double d;
    memcpy(&d, &b, sizeof(d));
    return d;
}

static inline uint64_t double_to_bits(double d)
{
    uint64_t b;
    memcpy(&b, &d, sizeof(b));
    return b;
}

static inline float bits_to_float(uint32_t b)
{
    float f;
    memcpy(&f, &b, sizeof(f));
    return f;
}

static inline uint32_t float_to_bits(float f)
{
    uint32_t b;
    memcpy(&b, &f, sizeof(b));
    return b;
}

// --- 32-bit & 64-bit integer compiler helpers (@2000..@2011) ---

extern "C" int64_t __rt_sdiv64by64_wcecl(int64_t a, int64_t b)
{
    if (b == 0)
        return 0;
    if (b == -1 && a == INT64_MIN)
        return INT64_MIN;
    return a / b;
}

extern "C" int64_t __rt_srem64by64_wcecl(int64_t a, int64_t b)
{
    if (b == 0)
        return a;
    if (b == -1 && a == INT64_MIN)
        return 0;
    return a % b;
}

extern "C" uint64_t __rt_udiv64by64_wcecl(uint64_t a, uint64_t b)
{
    if (b == 0)
        return 0;
    return a / b;
}

extern "C" uint64_t __rt_urem64by64_wcecl(uint64_t a, uint64_t b)
{
    if (b == 0)
        return a;
    return a % b;
}

// WinCE ARM __rt_sdiv / __rt_udiv:
//   r0 = divisor, r1 = dividend  ->  r0 = quotient, r1 = remainder
extern "C" uint64_t __rt_sdiv_wcecl(int32_t divisor, int32_t dividend)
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

    return ((uint64_t)(uint32_t)remainder << 32) | (uint32_t)quotient;
}

extern "C" uint64_t __rt_udiv_wcecl(uint32_t divisor, uint32_t dividend)
{
    uint32_t quotient = 0;
    uint32_t remainder = dividend;

    if (divisor != 0)
    {
        quotient = dividend / divisor;
        remainder = dividend % divisor;
    }

    return ((uint64_t)remainder << 32) | quotient;
}

extern "C" uint64_t __rt_udiv10_wcecl(uint32_t dividend)
{
    uint32_t quotient = dividend / 10u;
    uint32_t remainder = dividend % 10u;
    return ((uint64_t)remainder << 32) | quotient;
}

extern "C" int64_t __rt_srsh_wcecl(int64_t val, int32_t shift)
{
    if (shift <= 0)
        return val;
    if (shift >= 64)
        return val < 0 ? -1 : 0;
    return val >> shift;
}

extern "C" uint64_t __rt_ursh_wcecl(uint64_t val, int32_t shift)
{
    if (shift <= 0)
        return val;
    if (shift >= 64)
        return 0;
    return val >> shift;
}

// --- ARM soft-float compiler helpers (@2012..@2053) ---

extern "C" uint64_t __utod_wcecl(uint32_t a)
{
    return double_to_bits((double)a);
}

extern "C" uint32_t __u64tos_wcecl(uint64_t a)
{
    return float_to_bits((float)a);
}

extern "C" uint64_t __u64tod_wcecl(uint64_t a)
{
    return double_to_bits((double)a);
}

extern "C" uint32_t __subs_wcecl(uint32_t a, uint32_t b)
{
    return float_to_bits(bits_to_float(a) - bits_to_float(b));
}

extern "C" uint64_t __subd_wcecl(uint64_t a, uint64_t b)
{
    return double_to_bits(bits_to_double(a) - bits_to_double(b));
}

extern "C" uint64_t __stou64_wcecl(uint32_t a)
{
    return (uint64_t)bits_to_float(a);
}

extern "C" uint32_t __stou_wcecl(uint32_t a)
{
    return (uint32_t)bits_to_float(a);
}

extern "C" int64_t __stoi64_wcecl(uint32_t a)
{
    return (int64_t)bits_to_float(a);
}

extern "C" int32_t __stoi_wcecl(uint32_t a)
{
    return (int32_t)bits_to_float(a);
}

extern "C" uint64_t __stod_wcecl(uint32_t a)
{
    return double_to_bits((double)bits_to_float(a));
}

extern "C" int32_t __nes_wcecl(uint32_t a, uint32_t b)
{
    return (bits_to_float(a) != bits_to_float(b)) ? 1 : 0;
}

extern "C" uint32_t __negs_wcecl(uint32_t a)
{
    return a ^ 0x80000000u;
}

extern "C" uint64_t __negd_wcecl(uint64_t a)
{
    return a ^ 0x8000000000000000ull;
}

extern "C" int32_t __ned_wcecl(uint64_t a, uint64_t b)
{
    return (bits_to_double(a) != bits_to_double(b)) ? 1 : 0;
}

extern "C" uint32_t __muls_wcecl(uint32_t a, uint32_t b)
{
    return float_to_bits(bits_to_float(a) * bits_to_float(b));
}

extern "C" uint64_t __muld_wcecl(uint64_t a, uint64_t b)
{
    return double_to_bits(bits_to_double(a) * bits_to_double(b));
}

extern "C" int32_t __lts_wcecl(uint32_t a, uint32_t b)
{
    return (bits_to_float(a) < bits_to_float(b)) ? 1 : 0;
}

extern "C" int32_t __ltd_wcecl(uint64_t a, uint64_t b)
{
    return (bits_to_double(a) < bits_to_double(b)) ? 1 : 0;
}

extern "C" int32_t __les_wcecl(uint32_t a, uint32_t b)
{
    return (bits_to_float(a) <= bits_to_float(b)) ? 1 : 0;
}

extern "C" int32_t __led_wcecl(uint64_t a, uint64_t b)
{
    return (bits_to_double(a) <= bits_to_double(b)) ? 1 : 0;
}

extern "C" uint32_t __itos_wcecl(int32_t a)
{
    return float_to_bits((float)a);
}

extern "C" uint64_t __itod_wcecl(int32_t a)
{
    return double_to_bits((double)a);
}

extern "C" uint32_t __i64tos_wcecl(int64_t a)
{
    return float_to_bits((float)a);
}

extern "C" uint64_t __i64tod_wcecl(int64_t a)
{
    return double_to_bits((double)a);
}

extern "C" int32_t __gts_wcecl(uint32_t a, uint32_t b)
{
    return (bits_to_float(a) > bits_to_float(b)) ? 1 : 0;
}

extern "C" int32_t __gtd_wcecl(uint64_t a, uint64_t b)
{
    return (bits_to_double(a) > bits_to_double(b)) ? 1 : 0;
}

extern "C" int32_t __ges_wcecl(uint32_t a, uint32_t b)
{
    return (bits_to_float(a) >= bits_to_float(b)) ? 1 : 0;
}

extern "C" int32_t __ged_wcecl(uint64_t a, uint64_t b)
{
    return (bits_to_double(a) >= bits_to_double(b)) ? 1 : 0;
}

extern "C" int32_t __eqs_wcecl(uint32_t a, uint32_t b)
{
    return (bits_to_float(a) == bits_to_float(b)) ? 1 : 0;
}

extern "C" int32_t __eqd_wcecl(uint64_t a, uint64_t b)
{
    return (bits_to_double(a) == bits_to_double(b)) ? 1 : 0;
}

extern "C" uint64_t __dtou64_wcecl(uint64_t a)
{
    return (uint64_t)bits_to_double(a);
}

extern "C" uint32_t __dtou_wcecl(uint64_t a)
{
    return (uint32_t)bits_to_double(a);
}

extern "C" uint32_t __dtos_wcecl(uint64_t a)
{
    return float_to_bits((float)bits_to_double(a));
}

extern "C" int64_t __dtoi64_wcecl(uint64_t a)
{
    return (int64_t)bits_to_double(a);
}

extern "C" int32_t __dtoi_wcecl(uint64_t a)
{
    return (int32_t)bits_to_double(a);
}

extern "C" uint32_t __divs_wcecl(uint32_t a, uint32_t b)
{
    return float_to_bits(bits_to_float(a) / bits_to_float(b));
}

extern "C" uint64_t __divd_wcecl(uint64_t a, uint64_t b)
{
    return double_to_bits(bits_to_double(a) / bits_to_double(b));
}

extern "C" int32_t __cmps_wcecl(uint32_t a, uint32_t b)
{
    float fa = bits_to_float(a);
    float fb = bits_to_float(b);
    if (fa < fb) return -1;
    if (fa > fb) return 1;
    return 0;
}

extern "C" int32_t __cmpd_wcecl(uint64_t a, uint64_t b)
{
    double da = bits_to_double(a);
    double db = bits_to_double(b);
    if (da < db) return -1;
    if (da > db) return 1;
    return 0;
}

extern "C" uint32_t __adds_wcecl(uint32_t a, uint32_t b)
{
    return float_to_bits(bits_to_float(a) + bits_to_float(b));
}

extern "C" uint32_t __utos_wcecl(uint32_t a)
{
    return float_to_bits((float)a);
}

extern "C" uint64_t __addd_wcecl(uint64_t a, uint64_t b)
{
    return double_to_bits(bits_to_double(a) + bits_to_double(b));
}

// --- Soft-float CRT math wrappers (r0:r1 / r2:r3 instead of VFP d0/d1) ---

extern "C" uint64_t floor_wcecl(uint64_t a)
{
    return double_to_bits(floor(bits_to_double(a)));
}

extern "C" char* _gcvt_wcecl(uint64_t a, int ndigits, char* buf)
{
    return _gcvt(bits_to_double(a), ndigits, buf);
}

extern "C" uint64_t log10_wcecl(uint64_t a)
{
    return double_to_bits(log10(bits_to_double(a)));
}

extern "C" uint64_t modf_wcecl(uint64_t a, double* iptr)
{
    return double_to_bits(modf(bits_to_double(a), iptr));
}

extern "C" uint64_t _nextafter_wcecl(uint64_t a, uint64_t b)
{
    return double_to_bits(_nextafter(bits_to_double(a), bits_to_double(b)));
}

extern "C" uint64_t pow_wcecl(uint64_t a, uint64_t b)
{
    return double_to_bits(pow(bits_to_double(a), bits_to_double(b)));
}

extern "C" uint64_t sqrt_wcecl(uint64_t a)
{
    return double_to_bits(sqrt(bits_to_double(a)));
}

extern "C" uint64_t sin_wcecl(uint64_t a) { return double_to_bits(sin(bits_to_double(a))); }
extern "C" uint64_t cos_wcecl(uint64_t a) { return double_to_bits(cos(bits_to_double(a))); }
extern "C" uint64_t tan_wcecl(uint64_t a) { return double_to_bits(tan(bits_to_double(a))); }
extern "C" uint64_t asin_wcecl(uint64_t a) { return double_to_bits(asin(bits_to_double(a))); }
extern "C" uint64_t acos_wcecl(uint64_t a) { return double_to_bits(acos(bits_to_double(a))); }
extern "C" uint64_t atan_wcecl(uint64_t a) { return double_to_bits(atan(bits_to_double(a))); }
extern "C" uint64_t atan2_wcecl(uint64_t y, uint64_t x) { return double_to_bits(atan2(bits_to_double(y), bits_to_double(x))); }
extern "C" uint64_t sinh_wcecl(uint64_t a) { return double_to_bits(sinh(bits_to_double(a))); }
extern "C" uint64_t cosh_wcecl(uint64_t a) { return double_to_bits(cosh(bits_to_double(a))); }
extern "C" uint64_t tanh_wcecl(uint64_t a) { return double_to_bits(tanh(bits_to_double(a))); }
extern "C" uint64_t ceil_wcecl(uint64_t a) { return double_to_bits(ceil(bits_to_double(a))); }
extern "C" uint64_t fabs_wcecl(uint64_t a) { return double_to_bits(fabs(bits_to_double(a))); }
extern "C" uint64_t fmod_wcecl(uint64_t a, uint64_t b) { return double_to_bits(fmod(bits_to_double(a), bits_to_double(b))); }
extern "C" uint64_t exp_wcecl(uint64_t a) { return double_to_bits(exp(bits_to_double(a))); }
extern "C" uint64_t log_wcecl(uint64_t a) { return double_to_bits(log(bits_to_double(a))); }
extern "C" uint64_t frexp_wcecl(uint64_t a, int* expPtr) { return double_to_bits(frexp(bits_to_double(a), expPtr)); }
extern "C" uint64_t ldexp_wcecl(uint64_t a, int expVal) { return double_to_bits(ldexp(bits_to_double(a), expVal)); }
extern "C" int _isnan_wcecl(uint64_t a) { return _isnan(bits_to_double(a)); }
extern "C" int _finite_wcecl(uint64_t a) { return _finite(bits_to_double(a)); }
extern "C" int _fpclass_wcecl(uint64_t a) { return _fpclass(bits_to_double(a)); }
extern "C" uint64_t _copysign_wcecl(uint64_t a, uint64_t b) { return double_to_bits(_copysign(bits_to_double(a), bits_to_double(b))); }
extern "C" uint64_t _scalb_wcecl(uint64_t a, long expVal) { return double_to_bits(_scalb(bits_to_double(a), expVal)); }
extern "C" uint64_t _chgsign_wcecl(uint64_t a) { return double_to_bits(_chgsign(bits_to_double(a))); }
extern "C" uint64_t _logb_wcecl(uint64_t a) { return double_to_bits(_logb(bits_to_double(a))); }
extern "C" uint64_t _hypot_wcecl(uint64_t a, uint64_t b) { return double_to_bits(_hypot(bits_to_double(a), bits_to_double(b))); }
extern "C" uint64_t _j0_wcecl(uint64_t a) { return double_to_bits(_j0(bits_to_double(a))); }
extern "C" uint64_t _j1_wcecl(uint64_t a) { return double_to_bits(_j1(bits_to_double(a))); }
extern "C" uint64_t _jn_wcecl(int n, uint64_t a) { return double_to_bits(_jn(n, bits_to_double(a))); }
extern "C" uint64_t _y0_wcecl(uint64_t a) { return double_to_bits(_y0(bits_to_double(a))); }
extern "C" uint64_t _y1_wcecl(uint64_t a) { return double_to_bits(_y1(bits_to_double(a))); }
extern "C" uint64_t _yn_wcecl(int n, uint64_t a) { return double_to_bits(_yn(n, bits_to_double(a))); }
extern "C" uint64_t atof_wcecl(const char* s) { return double_to_bits(s ? atof(s) : 0.0); }
extern "C" uint64_t strtod_wcecl(const char* s, char** end) { return double_to_bits(strtod(s, end)); }
extern "C" uint64_t wcstod_wcecl(const wchar_t* s, wchar_t** end) { return double_to_bits(wcstod(s, end)); }
extern "C" char* _ecvt_wcecl(uint64_t val, int count, int* dec, int* sign) { return _ecvt(bits_to_double(val), count, dec, sign); }
extern "C" char* _fcvt_wcecl(uint64_t val, int count, int* dec, int* sign) { return _fcvt(bits_to_double(val), count, dec, sign); }

// --- WinCE CRT 12-byte long-double string conversion (@1087 / @1089) ---
// Used by WinCE MSVC's statically linked atof() / _fltin2() in calc.exe.
// MSVC _LDBL12 layout (cv.h): bytes 0..1 = U_XT_12 (low extension,
// zero when converting from double), bytes 2..9 = 64-bit mantissa with
// explicit integer bit, bytes 10..11 = U_EXP_12 (1 sign bit + 15-bit
// exponent biased by 16383).

static void DoubleToLd12(double val, void* pld12)
{
    unsigned char* out = static_cast<unsigned char*>(pld12);
    memset(out, 0, 12);

    uint64_t bits;
    memcpy(&bits, &val, sizeof(bits));
    const int sign = static_cast<int>(bits >> 63);
    const int exp = static_cast<int>((bits >> 52) & 0x7FF);
    const uint64_t frac = bits & 0x000FFFFFFFFFFFFFULL;

    uint64_t mantissa;
    uint16_t expSign;
    if (exp == 0x7FF)
    {
        // Inf / NaN
        expSign = static_cast<uint16_t>((sign << 15) | 0x7FFF);
        mantissa = 0x8000000000000000ULL | (frac << 11);
        if (frac != 0)
            mantissa |= 0x4000000000000000ULL; // quiet NaN
    }
    else if (exp == 0 && frac == 0)
    {
        expSign = static_cast<uint16_t>(sign << 15);
        mantissa = 0;
    }
    else
    {
        int e = exp;
        uint64_t f = frac;
        if (e == 0)
        {
            // Denormal double: normalize.
            e = 1;
            while ((f & 0x0010000000000000ULL) == 0)
            {
                f <<= 1;
                --e;
            }
            f &= 0x000FFFFFFFFFFFFFULL;
        }
        expSign = static_cast<uint16_t>((sign << 15) | (e - 1023 + 16383));
        mantissa = 0x8000000000000000ULL | (f << 11);
    }
    memcpy(out + 2, &mantissa, sizeof(mantissa));
    memcpy(out + 10, &expSign, sizeof(expSign));
}

static double Ld12ToDouble(const void* pld12)
{
    const unsigned char* in = static_cast<const unsigned char*>(pld12);
    uint16_t xt;
    uint64_t mantissa;
    uint16_t expSign;
    memcpy(&xt, in, sizeof(xt));
    memcpy(&mantissa, in + 2, sizeof(mantissa));
    memcpy(&expSign, in + 10, sizeof(expSign));

    const int sign = (expSign >> 15) & 1;
    const int exp = expSign & 0x7FFF;

    uint64_t bits;
    if (exp == 0x7FFF)
    {
        bits = (static_cast<uint64_t>(sign) << 63) | 0x7FF0000000000000ULL |
               ((mantissa >> 11) & 0x000FFFFFFFFFFFFFULL);
        if ((mantissa & 0x7FFFFFFFFFFFFFFFULL) != 0 &&
            (bits & 0x000FFFFFFFFFFFFFULL) == 0)
            bits |= 0x0008000000000000ULL; // keep NaN quiet, not inf
    }
    else if (exp == 0 && mantissa == 0)
    {
        bits = static_cast<uint64_t>(sign) << 63;
    }
    else
    {
        int e = exp - 16383 + 1023;
        uint64_t m = mantissa;
        if (exp == 0)
        {
            // Denormal / pseudo-denormal extended: normalize.
            e = 1 - 16383 + 1023;
            while ((m & 0x8000000000000000ULL) == 0 && m != 0)
            {
                m <<= 1;
                --e;
            }
        }
        if (e >= 0x7FF)
        {
            bits = (static_cast<uint64_t>(sign) << 63) |
                   0x7FF0000000000000ULL; // overflow to inf
        }
        else if (e <= 0)
        {
            // Underflow to denormal double or zero.
            uint64_t f = m >> 11;
            const int shift = 1 - e;
            if (shift >= 64)
                f = 0;
            else
                f >>= shift;
            bits = (static_cast<uint64_t>(sign) << 63) | f;
        }
        else
        {
            // Round to nearest even on the discarded 11 bits, with
            // U_XT_12 as sticky bits below them.
            uint64_t f = (m >> 11) & 0x000FFFFFFFFFFFFFULL;
            const uint64_t rem = m & 0x7FF;
            if (rem > 0x400 ||
                (rem == 0x400 && (xt != 0 || (f & 1) != 0)))
            {
                ++f;
                if (f == 0x0010000000000000ULL)
                {
                    f = 0;
                    ++e;
                }
            }
            if (e >= 0x7FF)
                bits = (static_cast<uint64_t>(sign) << 63) |
                       0x7FF0000000000000ULL;
            else
                bits = (static_cast<uint64_t>(sign) << 63) |
                       (static_cast<uint64_t>(e) << 52) | f;
        }
    }
    double val;
    memcpy(&val, &bits, sizeof(val));
    return val;
}

extern "C" unsigned int __strgtold12_wcecl(
    void* pld12,
    const char** p_end_ptr,
    const char* str,
    int mult12,
    int scale,
    int decpt,
    int implicit_E)
{
    (void)mult12;
    (void)decpt;
    (void)implicit_E;

    double val = 0.0;
    char* end = (char*)str;
    unsigned int flags = 0;

    if (str)
    {
        errno = 0;
        val = strtod(str, &end);
        if (end == str)
        {
            flags = 4; // SLD_NODIGITS
            val = 0.0;
        }
        else
        {
            if (scale != 0)
                val *= pow(10.0, (double)scale);
            if (errno == ERANGE)
            {
                if (val == 0.0)
                    flags |= 1; // SLD_UNDERFLOW
                else
                    flags |= 2; // SLD_OVERFLOW
            }
        }
    }
    else
    {
        flags = 4;
    }

    if (pld12)
        DoubleToLd12(val, pld12);
    if (p_end_ptr)
        *p_end_ptr = end;

    return flags;
}

extern "C" int _ld12tod_wcecl(const void* pld12, double* pd)
{
    double val = 0.0;
    if (pld12)
        val = Ld12ToDouble(pld12);
    if (pd)
        *pd = val;
    return 0; // INTRNCVT_OK
}

// --- WinCE Win32/Shell APIs missing from original wcecl ---

extern "C" BOOL WINAPI SetEndOfFile_WCECL(HANDLE hFile)
{
    return ::SetEndOfFile(hFile);
}

// WinCE passes its own guest paths to SHAddToRecentDocs. A NULL pv is a
// request to clear the Recent Docs list; never forward that, because it would
// wipe the user's real desktop list. Path payloads are resolved through the
// VFS and forwarded as host SHARD_PATHW entries.
extern "C" void WINAPI SHAddToRecentDocs_WCECL(UINT uFlags, LPCVOID pv)
{
    if (!pv)
        return;

    if (uFlags == 0x00000003u) // SHARD_PATHW
    {
        VfsResult resolved = WceVfsResolve(static_cast<LPCWSTR>(pv), VfsIntent::Lookup);
        if (!resolved.hostPath.empty())
            ::SHAddToRecentDocs(0x00000003u, resolved.hostPath.c_str());
        return;
    }

    if (uFlags == 0x00000002u) // SHARD_PATHA
    {
        LPCSTR ansiPath = static_cast<LPCSTR>(pv);
        int wlen = ::MultiByteToWideChar(CP_ACP, 0, ansiPath, -1, NULL, 0);
        if (wlen <= 0)
            return;

        std::wstring widePath(static_cast<size_t>(wlen), L'\0');
        if (::MultiByteToWideChar(CP_ACP, 0, ansiPath, -1, &widePath[0], wlen) <= 0)
            return;

        VfsResult resolved = WceVfsResolve(widePath.c_str(), VfsIntent::Lookup);
        if (!resolved.hostPath.empty())
            ::SHAddToRecentDocs(0x00000003u, resolved.hostPath.c_str());
    }
}

extern "C" BOOL WINAPI UnregisterHotKey_WCECL(HWND hWnd, int id)
{
    return ::UnregisterHotKey(hWnd, id);
}

extern "C" BOOL WINAPI QueryPerformanceCounter_WCECL(LARGE_INTEGER* lpPerformanceCount)
{
    return ::QueryPerformanceCounter(lpPerformanceCount);
}

extern "C" BOOL WINAPI QueryPerformanceFrequency_WCECL(LARGE_INTEGER* lpFrequency)
{
    return ::QueryPerformanceFrequency(lpFrequency);
}

// WinCE GetProcAddressA takes an ANSI procedure name.
extern "C" FARPROC WINAPI GetProcAddressA_WCECL(HMODULE hModule, LPCSTR lpProcName)
{
    if (!lpProcName)
    {
        ::SetLastError(ERROR_INVALID_PARAMETER);
        return NULL;
    }
    FARPROC fp = ::GetProcAddress(hModule, lpProcName);
    if (!fp)
    {
        WCHAR modName[MAX_PATH] = {};
        if (hModule) ::GetModuleFileNameW(hModule, modName, MAX_PATH);
        WCHAR msg[384] = {};
        if (IS_INTRESOURCE(lpProcName))
            _snwprintf_s(msg, _countof(msg), _TRUNCATE, L"[WCE-GPA-A] NULL mod='%s' @%u\n",
                modName, static_cast<unsigned>(reinterpret_cast<ULONG_PTR>(lpProcName) & 0xFFFFu));
        else
            _snwprintf_s(msg, _countof(msg), _TRUNCATE, L"[WCE-GPA-A] NULL mod='%s' proc='%hs'\n",
                modName, lpProcName);
        msg[_countof(msg) - 1] = L'\0';
        ::OutputDebugStringW(msg);
        ::SetLastError(ERROR_INVALID_PARAMETER);
        return NULL;
    }
    return fp;
}

// WinCE CacheSync flushes the caches after self-modifying/generated code.
// Flags (WinCE pkfuncs.h): CACHE_SYNC_DISCARD=0x01, CACHE_SYNC_INSTRUCTIONS=0x02,
// CACHE_SYNC_WRITEBACK=0x04, CACHE_SYNC_L2_WRITEBACK=0x10, CACHE_SYNC_L2_DISCARD=0x20,
// CACHE_SYNC_ALL=0x07F. flags == 0 means "sync everything".
// Host quirk WCE_HOST_QUIRK_FORCE_ICACHE_FLUSH_ON_DCACHE ensures UPX's
// CacheSync(CACHE_SYNC_WRITEBACK=0x04) cleans dirty L1 D-cache lines to PoU and
// invalidates I-cache on non-coherent ARM32/ARMv7 hosts (Windows RT 8.1, Win10 Mobile, etc.).
extern "C" void WINAPI CacheSync_WCECL(int flags)
{
    const unsigned int kDataCacheMask = 0x01u | 0x04u | 0x10u | 0x20u;
    const unsigned int kSyncInstructions = 0x02u;
    const unsigned int uFlags = static_cast<unsigned int>(flags);
    const bool forceIcacheOnDcache =
        WceGetCurrentHostProfile().HasQuirk(WCE_HOST_QUIRK_FORCE_ICACHE_FLUSH_ON_DCACHE);

    if (flags == 0 || (uFlags & kDataCacheMask) != 0)
        MemoryBarrier();
    if (flags == 0 || (uFlags & kSyncInstructions) != 0 ||
        (forceIcacheOnDcache && (uFlags & kDataCacheMask) != 0))
        ::FlushInstructionCache(::GetCurrentProcess(), NULL, 0);
}

// --- Phase B: High-frequency Win32 Kernel / Sync / GDI / User wrappers ---

static inline HANDLE NormProc(HANDLE h)
{
    return (h == (HANDLE)0x42) ? ::GetCurrentProcess() : h;
}

static inline HANDLE NormObj(HANDLE h)
{
    if (h == (HANDLE)0x42) return ::GetCurrentProcess();
    if (h == (HANDLE)0x41) return ::GetCurrentThread();
    return h;
}

extern "C" HANDLE WINAPI CreateSemaphoreW_WCECL(
    LPSECURITY_ATTRIBUTES lpSemaphoreAttributes,
    LONG lInitialCount,
    LONG lMaximumCount,
    LPCWSTR lpName)
{
    return ::CreateSemaphoreW(lpSemaphoreAttributes, lInitialCount, lMaximumCount, lpName);
}

extern "C" BOOL WINAPI ReleaseSemaphore_WCECL(
    HANDLE hSemaphore,
    LONG lReleaseCount,
    LPLONG lpPreviousCount)
{
    return ::ReleaseSemaphore(hSemaphore, lReleaseCount, lpPreviousCount);
}

extern "C" HANDLE WINAPI OpenEventW_WCECL(DWORD dwDesiredAccess, BOOL bInheritHandle, LPCWSTR lpName)
{
    return ::OpenEventW(dwDesiredAccess ? dwDesiredAccess : EVENT_ALL_ACCESS, bInheritHandle, lpName);
}

// TryEnterCriticalSection_WCECL is implemented alongside the 20-byte WinCE
// CRITICAL_SECTION wrappers in winbase_wcecl.cpp.

extern "C" BOOL WINAPI VirtualProtect_WCECL(LPVOID lpAddress, SIZE_T dwSize, DWORD flNewProtect, PDWORD lpflOldProtect)
{
    return ::VirtualProtect(lpAddress, dwSize, flNewProtect, lpflOldProtect);
}

extern "C" SIZE_T WINAPI VirtualQuery_WCECL(LPCVOID lpAddress, PMEMORY_BASIC_INFORMATION lpBuffer, SIZE_T dwLength)
{
    return ::VirtualQuery(lpAddress, lpBuffer, dwLength);
}

extern "C" LONG WINAPI InterlockedIncrement_WCECL(volatile LONG* lpAddend)
{
    return ::InterlockedIncrement(lpAddend);
}

extern "C" LONG WINAPI InterlockedDecrement_WCECL(volatile LONG* lpAddend)
{
    return ::InterlockedDecrement(lpAddend);
}

extern "C" LONG WINAPI InterlockedExchange_WCECL(volatile LONG* target, LONG value)
{
    return ::InterlockedExchange(target, value);
}

extern "C" LONG WINAPI InterlockedCompareExchange_WCECL(volatile LONG* dest, LONG exchange, LONG comparand)
{
    return ::InterlockedCompareExchange(dest, exchange, comparand);
}

extern "C" LONG WINAPI InterlockedExchangeAdd_WCECL(volatile LONG* addend, LONG value)
{
    return ::InterlockedExchangeAdd(addend, value);
}

extern "C" BOOL WINAPI SetSystemTime_WCECL(const SYSTEMTIME* lpSystemTime)
{
    return ::SetSystemTime(lpSystemTime);
}

extern "C" BOOL WINAPI LocalFileTimeToFileTime_WCECL(const FILETIME* lpLocalFileTime, LPFILETIME lpFileTime)
{
    return ::LocalFileTimeToFileTime(lpLocalFileTime, lpFileTime);
}

extern "C" void WINAPI GetCurrentFT_WCECL(LPFILETIME lpFileTime)
{
    ::GetSystemTimeAsFileTime(lpFileTime);
}

extern "C" BOOL WINAPI DuplicateHandle_WCECL(
    HANDLE hSourceProcessHandle,
    HANDLE hSourceHandle,
    HANDLE hTargetProcessHandle,
    LPHANDLE lpTargetHandle,
    DWORD dwDesiredAccess,
    BOOL bInheritHandle,
    DWORD dwOptions)
{
    return ::DuplicateHandle(
        NormProc(hSourceProcessHandle),
        NormObj(hSourceHandle),
        NormProc(hTargetProcessHandle),
        lpTargetHandle,
        dwDesiredAccess,
        bInheritHandle,
        dwOptions);
}

extern "C" HANDLE WINAPI CreateFileForMappingW_WCECL(
    LPCWSTR lpFileName,
    DWORD dwDesiredAccess,
    DWORD dwShareMode,
    LPSECURITY_ATTRIBUTES lpSecurityAttributes,
    DWORD dwCreationDisposition,
    DWORD dwFlagsAndAttributes,
    HANDLE hTemplateFile)
{
    VfsOpenOptions opts = { dwDesiredAccess, dwCreationDisposition, dwFlagsAndAttributes };
    VfsResult r = WceVfsResolveOpen(lpFileName, opts);
    if (r.win32Error != ERROR_SUCCESS)
    {
        SetLastError(r.win32Error);
        return INVALID_HANDLE_VALUE;
    }
    if (r.needMaterializeParents && !WceVfsMaterializeParents(r.hostPath))
        return INVALID_HANDLE_VALUE;
    HANDLE h = ::CreateFileW(
        r.hostPath.empty() ? lpFileName : r.hostPath.c_str(),
        dwDesiredAccess,
        dwShareMode,
        lpSecurityAttributes,
        dwCreationDisposition,
        dwFlagsAndAttributes,
        hTemplateFile);
    if (h != INVALID_HANDLE_VALUE && r.setAlreadyExistsOnSuccess)
        SetLastError(ERROR_ALREADY_EXISTS);
    return h;
}

extern "C" int WINAPI SetStretchBltMode_WCECL(HDC hdc, int mode)
{
    return ::SetStretchBltMode(hdc, mode);
}

extern "C" BOOL WINAPI AlphaBlend_WCECL(
    HDC hdcDest, int xoriginDest, int yoriginDest, int wDest, int hDest,
    HDC hdcSrc, int xoriginSrc, int yoriginSrc, int wSrc, int hSrc,
    BLENDFUNCTION ftn)
{
    WceSync2bppSource(hdcSrc);
    if (hdcDest != hdcSrc)
        WceSync2bppSource(hdcDest);
    BOOL result = ::AlphaBlend(hdcDest, xoriginDest, yoriginDest, wDest, hDest,
        hdcSrc, xoriginSrc, yoriginSrc, wSrc, hSrc, ftn);
    if (result)
        WcePack2bppDest(hdcDest);
    return result;
}

extern "C" int WINAPI SetDIBitsToDevice_WCECL(
    HDC hdc, int xDest, int yDest, DWORD w, DWORD h,
    int xSrc, int ySrc, UINT StartScan, UINT cLines,
    const VOID* lpvBits, const BITMAPINFO* lpbmi, UINT ColorUse)
{
    return ::SetDIBitsToDevice(hdc, xDest, yDest, w, h, xSrc, ySrc, StartScan, cLines, lpvBits, lpbmi, ColorUse);
}

extern "C" UINT WINAPI SetDIBColorTable_WCECL(HDC hdc, UINT iStart, UINT cEntries, const RGBQUAD* prgbq)
{
    return ::SetDIBColorTable(hdc, iStart, cEntries, prgbq);
}

extern "C" HPALETTE WINAPI CreatePalette_WCECL(const LOGPALETTE* plpal)
{
    return ::CreatePalette(plpal);
}

extern "C" int WINAPI SetWindowRgn_WCECL(HWND hWnd, HRGN hRgn, BOOL bRedraw)
{
    return ::SetWindowRgn(hWnd, hRgn, bRedraw);
}

extern "C" BOOL WINAPI SetCaretPos_WCECL(int X, int Y)
{
    return ::SetCaretPos(X, Y);
}

extern "C" UINT WINAPI MapVirtualKeyW_WCECL(UINT uCode, UINT uMapType)
{
    return ::MapVirtualKeyW(uCode, uMapType);
}

extern "C" void WINAPI keybd_event_WCECL(BYTE bVk, BYTE bScan, DWORD dwFlags, ULONG_PTR dwExtraInfo)
{
    ::keybd_event(bVk, bScan, dwFlags, dwExtraInfo);
}

extern "C" void WINAPI mouse_event_WCECL(DWORD dwFlags, DWORD dx, DWORD dy, DWORD dwData, ULONG_PTR dwExtraInfo)
{
    ::mouse_event(dwFlags, dx, dy, dwData, dwExtraInfo);
}

extern "C" BOOL WINAPI GetMonitorInfoW_WCECL(HMONITOR hMonitor, LPMONITORINFO lpmi)
{
    return ::GetMonitorInfoW(hMonitor, lpmi);
}

// ---------------------------------------------------------------------------
// WinCE ARM setjmp (@2054) / longjmp (@1036)
// WinCE ARM jmp_buf is 11 DWORDs (44 bytes), smaller than desktop ARMNT UCRT
// jmp_buf (which saves VFP registers and would overflow WinCE stack frames).
// Store {r4-r11, sp, lr} (10 DWORDs = 40 bytes) with interworking bx lr so
// both A32 (bit0=0) and Thumb-2 (bit0=1) callers work safely (used by mfcce400).
// ---------------------------------------------------------------------------
extern "C" __attribute__((naked)) int setjmp_wcecl(int* env)
{
    __asm__ volatile(
        "stmia r0!, {r4-r11}\n"
        "mov   r1, sp\n"
        "mov   r2, lr\n"
        "stmia r0, {r1, r2}\n"
        "movs  r0, #0\n"
        "bx    lr\n"
    );
}

extern "C" __attribute__((naked)) void longjmp_wcecl(int* env, int val)
{
    __asm__ volatile(
        "ldmia r0!, {r4-r11}\n"
        "ldmia r0, {r2, r3}\n"
        "mov   sp, r2\n"
        "mov   lr, r3\n"
        "movs  r0, r1\n"
        "it    eq\n"
        "moveq r0, #1\n"
        "bx    lr\n"
    );
}

// ---------------------------------------------------------------------------
// Pointer validation APIs (imported by mfcce400.dll)
// ---------------------------------------------------------------------------
extern "C" BOOL WINAPI IsBadCodePtr_WCECL(FARPROC lpfn)
{
    return ::IsBadCodePtr(lpfn);
}

extern "C" BOOL WINAPI IsBadReadPtr_WCECL(const VOID* lp, UINT_PTR ucb)
{
    return ::IsBadReadPtr(lp, ucb);
}

extern "C" BOOL WINAPI IsBadWritePtr_WCECL(LPVOID lp, UINT_PTR ucb)
{
    return ::IsBadWritePtr(lp, ucb);
}

extern "C" BOOL WINAPI IsBadPtr_WCECL(DWORD flags, LPBYTE ptr, UINT length)
{
    // WinCE: flags bit 1 (0x2 = VERIFY_WRITE_FLAG) checks write access; otherwise read access.
    return (flags & 2u) ? ::IsBadWritePtr(ptr, length) : ::IsBadReadPtr(ptr, length);
}

// ---------------------------------------------------------------------------
// WinCE CEDB (Object Store Database) silent stubs
// Statically imported by mfcce400.dll (CCeDBDatabase / CCeDBRecord) even when
// the application never opens a WinCE database.
// ---------------------------------------------------------------------------
typedef DWORD WCE_CEOID;

extern "C" BOOL WINAPI CeOidGetInfo_WCECL(WCE_CEOID oid, LPVOID poidInfo)
{
    (void)oid; (void)poidInfo;
    SetLastError(ERROR_NOT_SUPPORTED);
    return FALSE;
}

extern "C" BOOL WINAPI CeOidGetInfoEx_WCECL(LPVOID pguid, WCE_CEOID oid, LPVOID poidInfo)
{
    (void)pguid; (void)oid; (void)poidInfo;
    SetLastError(ERROR_NOT_SUPPORTED);
    return FALSE;
}

extern "C" BOOL WINAPI CeOidGetInfoEx2_WCECL(LPVOID pguid, WCE_CEOID oid, LPVOID poidInfo)
{
    (void)pguid; (void)oid; (void)poidInfo;
    SetLastError(ERROR_NOT_SUPPORTED);
    return FALSE;
}

extern "C" HANDLE WINAPI CeFindFirstDatabase_WCECL(DWORD dwDbaseType)
{
    (void)dwDbaseType;
    SetLastError(ERROR_NOT_SUPPORTED);
    return INVALID_HANDLE_VALUE;
}

extern "C" HANDLE WINAPI CeFindFirstDatabaseEx_WCECL(LPVOID pguid, DWORD dwDbaseType)
{
    (void)pguid; (void)dwDbaseType;
    SetLastError(ERROR_NOT_SUPPORTED);
    return INVALID_HANDLE_VALUE;
}

extern "C" WCE_CEOID WINAPI CeFindNextDatabase_WCECL(HANDLE hEnum)
{
    (void)hEnum;
    SetLastError(ERROR_NO_MORE_ITEMS);
    return 0;
}

extern "C" WCE_CEOID WINAPI CeFindNextDatabaseEx_WCECL(HANDLE hEnum, LPVOID pguid)
{
    (void)hEnum; (void)pguid;
    SetLastError(ERROR_NO_MORE_ITEMS);
    return 0;
}

extern "C" WCE_CEOID WINAPI CeCreateDatabase_WCECL(LPWSTR lpszName, DWORD dwDbaseType, WORD cNumSortOrder, LPVOID rgSortSpecs)
{
    (void)lpszName; (void)dwDbaseType; (void)cNumSortOrder; (void)rgSortSpecs;
    SetLastError(ERROR_NOT_SUPPORTED);
    return 0;
}

extern "C" WCE_CEOID WINAPI CeCreateDatabaseEx_WCECL(LPVOID pguid, LPVOID lpInfo)
{
    (void)pguid; (void)lpInfo;
    SetLastError(ERROR_NOT_SUPPORTED);
    return 0;
}

extern "C" WCE_CEOID WINAPI CeCreateDatabaseEx2_WCECL(LPVOID pguid, LPVOID lpInfo)
{
    (void)pguid; (void)lpInfo;
    SetLastError(ERROR_NOT_SUPPORTED);
    return 0;
}

extern "C" BOOL WINAPI CeSetDatabaseInfo_WCECL(WCE_CEOID oidDbase, LPVOID pNewInfo)
{
    (void)oidDbase; (void)pNewInfo;
    SetLastError(ERROR_NOT_SUPPORTED);
    return FALSE;
}

extern "C" BOOL WINAPI CeSetDatabaseInfoEx_WCECL(LPVOID pguid, WCE_CEOID oidDbase, LPVOID pNewInfo)
{
    (void)pguid; (void)oidDbase; (void)pNewInfo;
    SetLastError(ERROR_NOT_SUPPORTED);
    return FALSE;
}

extern "C" BOOL WINAPI CeSetDatabaseInfoEx2_WCECL(LPVOID pguid, WCE_CEOID oidDbase, LPVOID pNewInfo)
{
    (void)pguid; (void)oidDbase; (void)pNewInfo;
    SetLastError(ERROR_NOT_SUPPORTED);
    return FALSE;
}

extern "C" HANDLE WINAPI CeOpenDatabase_WCECL(WCE_CEOID* poid, LPWSTR lpszName, DWORD propid, DWORD dwFlags, HWND hwndNotify)
{
    (void)poid; (void)lpszName; (void)propid; (void)dwFlags; (void)hwndNotify;
    SetLastError(ERROR_NOT_SUPPORTED);
    return INVALID_HANDLE_VALUE;
}

extern "C" HANDLE WINAPI CeOpenDatabaseEx_WCECL(LPVOID pguid, WCE_CEOID* poid, LPWSTR lpszName, DWORD propid, DWORD dwFlags, LPVOID pReq)
{
    (void)pguid; (void)poid; (void)lpszName; (void)propid; (void)dwFlags; (void)pReq;
    SetLastError(ERROR_NOT_SUPPORTED);
    return INVALID_HANDLE_VALUE;
}

extern "C" HANDLE WINAPI CeOpenDatabaseEx2_WCECL(LPVOID pguid, WCE_CEOID* poid, LPWSTR lpszName, LPVOID pSort, DWORD dwFlags, LPVOID pReq)
{
    (void)pguid; (void)poid; (void)lpszName; (void)pSort; (void)dwFlags; (void)pReq;
    SetLastError(ERROR_NOT_SUPPORTED);
    return INVALID_HANDLE_VALUE;
}

extern "C" BOOL WINAPI CeDeleteDatabase_WCECL(WCE_CEOID oidDbase)
{
    (void)oidDbase;
    SetLastError(ERROR_NOT_SUPPORTED);
    return FALSE;
}

extern "C" BOOL WINAPI CeDeleteDatabaseEx_WCECL(LPVOID pguid, WCE_CEOID oidDbase)
{
    (void)pguid; (void)oidDbase;
    SetLastError(ERROR_NOT_SUPPORTED);
    return FALSE;
}

extern "C" WCE_CEOID WINAPI CeSeekDatabase_WCECL(HANDLE hDatabase, DWORD dwSeekType, DWORD dwValue, LPDWORD lpdwIndex)
{
    (void)hDatabase; (void)dwSeekType; (void)dwValue; (void)lpdwIndex;
    SetLastError(ERROR_NOT_SUPPORTED);
    return 0;
}

extern "C" WCE_CEOID WINAPI CeSeekDatabaseEx_WCECL(HANDLE hDatabase, DWORD dwSeekType, DWORD dwValue, WORD wNumVals, LPDWORD lpdwIndex)
{
    (void)hDatabase; (void)dwSeekType; (void)dwValue; (void)wNumVals; (void)lpdwIndex;
    SetLastError(ERROR_NOT_SUPPORTED);
    return 0;
}

extern "C" BOOL WINAPI CeDeleteRecord_WCECL(HANDLE hDatabase, WCE_CEOID oidRecord)
{
    (void)hDatabase; (void)oidRecord;
    SetLastError(ERROR_NOT_SUPPORTED);
    return FALSE;
}

extern "C" WCE_CEOID WINAPI CeReadRecordProps_WCECL(HANDLE hDbase, DWORD dwFlags, LPWORD lpcPropID, LPDWORD rgPropID, LPBYTE* lplpBuffer, LPDWORD lpcbBuffer)
{
    (void)hDbase; (void)dwFlags; (void)lpcPropID; (void)rgPropID; (void)lplpBuffer; (void)lpcbBuffer;
    SetLastError(ERROR_NOT_SUPPORTED);
    return 0;
}

extern "C" WCE_CEOID WINAPI CeReadRecordPropsEx_WCECL(HANDLE hDbase, DWORD dwFlags, LPWORD lpcPropID, LPDWORD rgPropID, LPBYTE* lplpBuffer, LPDWORD lpcbBuffer, HANDLE hHeap)
{
    (void)hDbase; (void)dwFlags; (void)lpcPropID; (void)rgPropID; (void)lplpBuffer; (void)lpcbBuffer; (void)hHeap;
    SetLastError(ERROR_NOT_SUPPORTED);
    return 0;
}

extern "C" WCE_CEOID WINAPI CeWriteRecordProps_WCECL(HANDLE hDbase, WCE_CEOID oidRecord, WORD cPropID, LPVOID rgPropVal)
{
    (void)hDbase; (void)oidRecord; (void)cPropID; (void)rgPropVal;
    SetLastError(ERROR_NOT_SUPPORTED);
    return 0;
}

// ---------------------------------------------------------------------------
// WinCE kernel/resource helpers imported by WinCE ole32.dll & OLEAUT32.dll
// ---------------------------------------------------------------------------
extern "C" BOOL WINAPI IsAPIReady_WCECL(DWORD hAPI)
{
    (void)hAPI;
    return TRUE;
}

static volatile LONG g_wceKMode = 0;

extern "C" BOOL WINAPI SetKMode_WCECL(BOOL fMode)
{
    LONG prev = ::InterlockedExchange(&g_wceKMode, fMode ? 1 : 0);
    return prev ? TRUE : FALSE;
}

extern "C" BOOL WceclIsProcessDetaching(void);

extern "C" BOOL WINAPI IsProcessDying_WCECL(void)
{
    if (WceclIsProcessDetaching())
        return TRUE;

    // A guest thread still running during ExitProcess sees the process exit
    // code set to the final value before all threads are torn down.
    DWORD ec = STILL_ACTIVE;
    if (::GetExitCodeProcess(::GetCurrentProcess(), &ec) && ec != STILL_ACTIVE)
        return TRUE;

    return FALSE;
}

extern "C" DWORD WINAPI CeGetCurrentTrust_WCECL(void)
{
    return 2; // OEM_CERTIFY_TRUST
}

extern "C" HGLOBAL WINAPI ExtractResource_WCECL(LPCWSTR lpszFile, LPCWSTR lpszName, LPCWSTR lpszType)
{
    if (!lpszFile || !lpszFile[0])
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return NULL;
    }
    std::wstring resolved = WceResolveExistingFile(lpszFile, NULL);
    LPCWSTR path = resolved.empty() ? lpszFile : resolved.c_str();
    HMODULE hMod = ::LoadLibraryExW(path, NULL, LOAD_LIBRARY_AS_DATAFILE);
    if (!hMod)
        return NULL;
    HGLOBAL hOut = NULL;
    HRSRC hRes = ::FindResourceW(hMod, lpszName, lpszType);
    if (hRes)
    {
        DWORD sz = ::SizeofResource(hMod, hRes);
        HGLOBAL hLoaded = ::LoadResource(hMod, hRes);
        if (hLoaded && sz > 0)
        {
            const void* pData = ::LockResource(hLoaded);
            if (pData)
            {
                hOut = ::LocalAlloc(LMEM_FIXED, sz);
                if (hOut)
                    memcpy(hOut, pData, sz);
            }
        }
    }
    ::FreeLibrary(hMod);
    return hOut;
}
