// crt_wcecl.cpp : Standard C CRT wrappers for COREDLL.dll (Phase B)
// Provides explicit symbol exports for functions that UCRT headers may define
// inline (such as printf/fprintf/sscanf/_snprintf/vswprintf) as well as common
// ANSI/wide string, conversion, stdio, and C++ array allocation routines.

#include "stdafx.h"
#include "stdio_wcecl.h"
#include "wce_path.h"
#include "wce_vfs.h"
#include <ctype.h>
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

extern "C" {

// --- String & character ---
char* strcpy_wcecl(char* dst, const char* src) { return strcpy(dst, src); }
char* strncpy_wcecl(char* dst, const char* src, size_t n) { return strncpy(dst, src, n); }
char* strcat_wcecl(char* dst, const char* src) { return strcat(dst, src); }
char* strncat_wcecl(char* dst, const char* src, size_t n) { return strncat(dst, src, n); }
int strcmp_wcecl(const char* a, const char* b) { return strcmp(a, b); }
int _stricmp_wcecl(const char* a, const char* b) { return _stricmp(a, b); }
int _strnicmp_wcecl(const char* a, const char* b, size_t n) { return _strnicmp(a, b, n); }
const char* strrchr_wcecl(const char* s, int c) { return strrchr(s, c); }
const char* strstr_wcecl(const char* h, const char* n) { return strstr(h, n); }
const char* strpbrk_wcecl(const char* s, const char* a) { return strpbrk(s, a); }
size_t strspn_wcecl(const char* s, const char* a) { return strspn(s, a); }
size_t strcspn_wcecl(const char* s, const char* r) { return strcspn(s, r); }
char* strtok_wcecl(char* s, const char* d) { return strtok(s, d); }
char* _strrev_wcecl(char* s) { return _strrev(s); }
char* _strlwr_wcecl(char* s) { return _strlwr(s); }
char* _strupr_wcecl(char* s) { return _strupr(s); }
wchar_t* _wcsrev_wcecl(wchar_t* s) { return _wcsrev(s); }
wchar_t* wcstok_wcecl(wchar_t* s, const wchar_t* d)
{
    // WinCE exports the 2-argument wcstok whose continuation context is kept
    // internally per thread. Desktop UCRT only provides the 3-argument form
    // (the previous direct .def forward made it read an undefined third
    // argument), so keep the context in thread-local storage and forward to
    // wcstok_s, matching WinCE tokenization semantics.
    // Guard the inputs UCRT would reject through its invalid-parameter
    // handler (which terminates the process): a NULL delimiter, and a
    // continuation call (s == NULL) before any tokenization has started.
    if (!d)
        return nullptr;
    static thread_local wchar_t* ctx = nullptr;
    if (!s && !ctx)
        return nullptr;
    return wcstok_s(s, d, &ctx);
}
size_t wcscspn_wcecl(const wchar_t* s, const wchar_t* r) { return wcscspn(s, r); }
size_t wcsspn_wcecl(const wchar_t* s, const wchar_t* a) { return wcsspn(s, a); }
int tolower_wcecl(int c) { return tolower(c); }
int toupper_wcecl(int c) { return toupper(c); }

// --- Numeric conversion & integer math ---
int atoi_wcecl(const char* s) { return atoi(s); }
long atol_wcecl(const char* s) { return atol(s); }
long strtol_wcecl(const char* s, char** end, int base) { return strtol(s, end, base); }
unsigned long strtoul_wcecl(const char* s, char** end, int base) { return strtoul(s, end, base); }
unsigned long wcstoul_wcecl(const wchar_t* s, wchar_t** end, int base) { return wcstoul(s, end, base); }
long long _wtoll_wcecl(const wchar_t* s) { return s ? wcstoll(s, NULL, 10) : 0; }
wchar_t* _ultow_wcecl(unsigned long v, wchar_t* buf, int radix) { return _ultow(v, buf, radix); }
char* _ultoa_wcecl(unsigned long v, char* buf, int radix) { return _ultoa(v, buf, radix); }
char* _ltoa_wcecl(long v, char* buf, int radix) { return _ltoa(v, buf, radix); }
int abs_wcecl(int n) { return abs(n); }
long labs_wcecl(long n) { return labs(n); }
div_t div_wcecl(int numer, int denom) { return div(numer, denom); }
ldiv_t ldiv_wcecl(long numer, long denom) { return ldiv(numer, denom); }

// --- File & formatted stdio (all paths including relative paths routed through VFS) ---
FILE* _wfopen_wcecl(const wchar_t* path, const wchar_t* mode)
{
    if (!path || !mode)
    {
        errno = EINVAL;
        return NULL;
    }
    VfsOpenOptions opts = WceModeToOpenOptions(mode);
    VfsResult r = WceVfsResolveOpen(path, opts);
    if (r.win32Error != ERROR_SUCCESS)
    {
        SetLastError(r.win32Error);
        errno = (r.win32Error == ERROR_ACCESS_DENIED) ? EACCES
              : (r.win32Error == ERROR_FILE_EXISTS)   ? EEXIST
              : ENOENT;
        return NULL;
    }
    if (r.needMaterializeParents && !WceVfsMaterializeParents(r.hostPath))
    {
        errno = EACCES;
        return NULL;
    }
    FILE* result = _wfopen(r.hostPath.empty() ? path : r.hostPath.c_str(), mode);
    WceclTrackStdioFile(result);
    return result;
}

int fclose_wcecl(FILE* stream)
{
    WceclUntrackStdioFile(stream);
    return fclose(stream);
}

FILE* fopen_wcecl(const char* path, const char* mode)
{
    if (!path || !mode)
    {
        errno = EINVAL;
        return NULL;
    }
    int wplen = MultiByteToWideChar(CP_ACP, 0, path, -1, NULL, 0);
    int wmlen = MultiByteToWideChar(CP_ACP, 0, mode, -1, NULL, 0);
    if (wplen <= 0 || wmlen <= 0)
        return fopen(path, mode);
    std::wstring wp(static_cast<size_t>(wplen - 1), L'\0');
    std::wstring wm(static_cast<size_t>(wmlen - 1), L'\0');
    MultiByteToWideChar(CP_ACP, 0, path, -1, &wp[0], wplen);
    MultiByteToWideChar(CP_ACP, 0, mode, -1, &wm[0], wmlen);
    return _wfopen_wcecl(wp.c_str(), wm.c_str());
}
size_t fwrite_wcecl(const void* ptr, size_t size, size_t count, FILE* stream) { return fwrite(ptr, size, count, stream); }
char* fgets_wcecl(char* buf, int maxCount, FILE* stream) { return fgets(buf, maxCount, stream); }
int fputs_wcecl(const char* s, FILE* stream) { return fputs(s, stream); }
int fgetc_wcecl(FILE* stream) { return fgetc(stream); }
int fputc_wcecl(int c, FILE* stream) { return fputc(c, stream); }
int ungetc_wcecl(int c, FILE* stream) { return ungetc(c, stream); }
wint_t fgetwc_wcecl(FILE* stream) { return fgetwc(stream); }
wint_t ungetwc_wcecl(wint_t c, FILE* stream) { return ungetwc(c, stream); }
wint_t getwchar_wcecl(void) { return getwchar(); }
wint_t putwchar_wcecl(wchar_t c) { return putwchar(c); }

// WinCE guest binaries routinely pass NULL format strings, NULL buffers with a
// non-zero count, or (NULL, 0) size-probe pairs. Desktop UCRT treats the first
// two as invalid parameters and calls __fastfail(7) (0xC0000409), which no
// SEH/VEH frame can intercept. Every formatted-I/O wrapper therefore validates
// its arguments first and fails with errno == EINVAL / the documented error
// return instead of entering the UCRT terminate path.

int vfprintf_wcecl(FILE* stream, const char* fmt, va_list ap)
{
    if (!stream || !fmt)
    {
        errno = EINVAL;
        return -1;
    }
    return vfprintf(stream, fmt, ap);
}
int fprintf_wcecl(FILE* stream, const char* fmt, ...)
{
    if (!stream || !fmt)
    {
        errno = EINVAL;
        return -1;
    }
    va_list ap;
    va_start(ap, fmt);
    int r = vfprintf(stream, fmt, ap);
    va_end(ap);
    return r;
}

int printf_wcecl(const char* fmt, ...)
{
    if (!fmt)
    {
        errno = EINVAL;
        return -1;
    }
    va_list ap;
    va_start(ap, fmt);
    int r = vprintf(fmt, ap);
    va_end(ap);
    return r;
}

int vwprintf_wcecl(const wchar_t* fmt, va_list ap)
{
    if (!fmt)
    {
        errno = EINVAL;
        return -1;
    }
    return vwprintf(fmt, ap);
}
int wprintf_wcecl(const wchar_t* fmt, ...)
{
    if (!fmt)
    {
        errno = EINVAL;
        return -1;
    }
    va_list ap;
    va_start(ap, fmt);
    int r = vwprintf(fmt, ap);
    va_end(ap);
    return r;
}

int vsprintf_wcecl(char* buf, const char* fmt, va_list ap)
{
    if (!buf || !fmt)
    {
        errno = EINVAL;
        return -1;
    }
    return vsprintf(buf, fmt, ap);
}

int _vsnprintf_wcecl(char* buf, size_t count, const char* fmt, va_list ap)
{
    if (!fmt)
    {
        errno = EINVAL;
        return -1;
    }
    if (!buf)
    {
        // WinCE callers probe the required length with (NULL, 0).
        if (count == 0)
            return _vscprintf(fmt, ap);
        errno = EINVAL;
        return -1;
    }
    return _vsnprintf(buf, count, fmt, ap);
}
int _snprintf_wcecl(char* buf, size_t count, const char* fmt, ...)
{
    if (!fmt)
    {
        errno = EINVAL;
        return -1;
    }
    va_list ap;
    va_start(ap, fmt);
    int r = _vsnprintf_wcecl(buf, count, fmt, ap);
    va_end(ap);
    return r;
}

int vswprintf_wcecl(wchar_t* buf, const wchar_t* fmt, va_list ap)
{
    if (!buf || !fmt)
    {
        errno = EINVAL;
        return -1;
    }
    return _vswprintf(buf, fmt, ap);
}

int _vsnwprintf_wcecl(wchar_t* buf, size_t count, const wchar_t* fmt, va_list ap)
{
    if (!fmt)
    {
        errno = EINVAL;
        return -1;
    }
    if (!buf)
    {
        // WinCE callers probe the required length with (NULL, 0).
        if (count == 0)
            return _vscwprintf(fmt, ap);
        errno = EINVAL;
        return -1;
    }
    return _vsnwprintf(buf, count, fmt, ap);
}

int sscanf_wcecl(const char* buf, const char* fmt, ...)
{
    if (!buf || !fmt)
    {
        errno = EINVAL;
        return -1;
    }
    va_list ap;
    va_start(ap, fmt);
    int r = vsscanf(buf, fmt, ap);
    va_end(ap);
    return r;
}

int fscanf_wcecl(FILE* stream, const char* fmt, ...)
{
    if (!stream || !fmt)
    {
        errno = EINVAL;
        return EOF;
    }
    va_list ap;
    va_start(ap, fmt);
    int r = vfscanf(stream, fmt, ap);
    va_end(ap);
    return r;
}

int fwscanf_wcecl(FILE* stream, const wchar_t* fmt, ...)
{
    if (!stream || !fmt)
    {
        errno = EINVAL;
        return EOF;
    }
    va_list ap;
    va_start(ap, fmt);
    int r = vfwscanf(stream, fmt, ap);
    va_end(ap);
    return r;
}

// --- C++ array allocation (@1456 operator new[], @1457 operator delete[]) ---
void* new_array_WCECL(size_t size) { return ::calloc(1, size ? size : 1); }
void delete_array_WCECL(void* p) { ::free(p); }

} // extern "C"
