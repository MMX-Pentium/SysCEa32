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
#include <errno.h>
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

// --- WinCE CRT 12-byte long-double string conversion (@1087 / @1089) ---
// Used by WinCE MSVC's statically linked atof() / _fltin2() in calc.exe.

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
    {
        memset(pld12, 0, 12);
        memcpy(pld12, &val, sizeof(val));
    }
    if (p_end_ptr)
        *p_end_ptr = end;

    return flags;
}

extern "C" int _ld12tod_wcecl(const void* pld12, double* pd)
{
    double val = 0.0;
    if (pld12)
        memcpy(&val, pld12, sizeof(val));
    if (pd)
        *pd = val;
    return 0; // INTRNCVT_OK
}

// --- WinCE Win32/Shell APIs missing from original wcecl ---

extern "C" BOOL WINAPI SetEndOfFile_WCECL(HANDLE hFile)
{
    return ::SetEndOfFile(hFile);
}

extern "C" void WINAPI SHAddToRecentDocs_WCECL(UINT uFlags, LPCVOID pv)
{
    (void)uFlags;
    (void)pv;
    // No-op on desktop Windows to avoid WinCE path/SHARD_PATH flag mismatches.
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
    return GetProcAddress(hModule, lpProcName);
}

// WinCE CacheSync flushes the instruction cache after self-modifying code.
extern "C" void WINAPI CacheSync_WCECL(int flags)
{
    (void)flags;
    FlushInstructionCache(GetCurrentProcess(), NULL, 0);
}
