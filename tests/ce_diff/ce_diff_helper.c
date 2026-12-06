#define WIN32_LEAN_AND_MEAN
#include <windows.h>

BOOL WINAPI WceDllMain(HINSTANCE hinst, DWORD reason, LPVOID reserved)
{
    (void)hinst;
    (void)reason;
    (void)reserved;
    return TRUE;
}

int WINAPI HelperAdd(int a, int b)
{
    return a + b;
}

int WINAPI HelperSub(int a, int b)
{
    return a - b;
}

unsigned long long WINAPI HelperAdd64(unsigned int tag, unsigned long long a, unsigned long long b)
{
    return a + b + (unsigned long long)tag;
}

/* Returns b and writes bit-patterns of a and b into out_bits[0..1] without requiring soft-float helpers. */
double WINAPI HelperPassDouble(double a, double b, unsigned long long* out_bits)
{
    union {
        double d;
        unsigned long long u;
    } ua, ub;
    ua.d = a;
    ub.d = b;
    if (out_bits) {
        out_bits[0] = ua.u;
        out_bits[1] = ub.u;
    }
    return b;
}

int WINAPI HelperSumRect(RECT r)
{
    return (int)(r.left + r.top * 10 + r.right * 100 + r.bottom * 1000);
}

int WINAPI HelperInvokeCb(int (WINAPI *cb)(int, int), int a, int b)
{
    if (!cb)
        return -999;
    return cb(a, b) + 1;
}
