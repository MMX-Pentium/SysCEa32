// strsafe_wcecl.cpp : WinCE StrSafe (strsafe.h) COREDLL exports
#include "stdafx.h"

extern "C" {

// ============================================================================
// Wide (W) StrSafe functions (26 functions)
// ============================================================================

HRESULT WINAPI StringCchCopyW_WCECL(
	STRSAFE_LPWSTR  pszDest,
	size_t          cchDest,
	STRSAFE_LPCWSTR pszSrc)
{
	return ::StringCchCopyW(pszDest, cchDest, pszSrc);
}

HRESULT WINAPI StringCbCopyW_WCECL(
	STRSAFE_LPWSTR  pszDest,
	size_t          cbDest,
	STRSAFE_LPCWSTR pszSrc)
{
	return ::StringCbCopyW(pszDest, cbDest, pszSrc);
}

HRESULT WINAPI StringCchCopyExW_WCECL(
	STRSAFE_LPWSTR  pszDest,
	size_t          cchDest,
	STRSAFE_LPCWSTR pszSrc,
	STRSAFE_LPWSTR* ppszDestEnd,
	size_t*         pcchRemaining,
	DWORD           dwFlags)
{
	return ::StringCchCopyExW(pszDest, cchDest, pszSrc, ppszDestEnd, pcchRemaining, dwFlags);
}

HRESULT WINAPI StringCbCopyExW_WCECL(
	STRSAFE_LPWSTR  pszDest,
	size_t          cbDest,
	STRSAFE_LPCWSTR pszSrc,
	STRSAFE_LPWSTR* ppszDestEnd,
	size_t*         pcbRemaining,
	DWORD           dwFlags)
{
	return ::StringCbCopyExW(pszDest, cbDest, pszSrc, ppszDestEnd, pcbRemaining, dwFlags);
}

HRESULT WINAPI StringCchCatW_WCECL(
	STRSAFE_LPWSTR  pszDest,
	size_t          cchDest,
	STRSAFE_LPCWSTR pszSrc)
{
	return ::StringCchCatW(pszDest, cchDest, pszSrc);
}

HRESULT WINAPI StringCbCatW_WCECL(
	STRSAFE_LPWSTR  pszDest,
	size_t          cbDest,
	STRSAFE_LPCWSTR pszSrc)
{
	return ::StringCbCatW(pszDest, cbDest, pszSrc);
}

HRESULT WINAPI StringCchCatExW_WCECL(
	STRSAFE_LPWSTR  pszDest,
	size_t          cchDest,
	STRSAFE_LPCWSTR pszSrc,
	STRSAFE_LPWSTR* ppszDestEnd,
	size_t*         pcchRemaining,
	DWORD           dwFlags)
{
	return ::StringCchCatExW(pszDest, cchDest, pszSrc, ppszDestEnd, pcchRemaining, dwFlags);
}

HRESULT WINAPI StringCbCatExW_WCECL(
	STRSAFE_LPWSTR  pszDest,
	size_t          cbDest,
	STRSAFE_LPCWSTR pszSrc,
	STRSAFE_LPWSTR* ppszDestEnd,
	size_t*         pcbRemaining,
	DWORD           dwFlags)
{
	return ::StringCbCatExW(pszDest, cbDest, pszSrc, ppszDestEnd, pcbRemaining, dwFlags);
}

HRESULT WINAPI StringCchVPrintfW_WCECL(
	STRSAFE_LPWSTR  pszDest,
	size_t          cchDest,
	STRSAFE_LPCWSTR pszFormat,
	va_list         argList)
{
	return ::StringCchVPrintfW(pszDest, cchDest, pszFormat, argList);
}

HRESULT WINAPI StringCbVPrintfW_WCECL(
	STRSAFE_LPWSTR  pszDest,
	size_t          cbDest,
	STRSAFE_LPCWSTR pszFormat,
	va_list         argList)
{
	return ::StringCbVPrintfW(pszDest, cbDest, pszFormat, argList);
}

HRESULT WINAPI StringCchPrintfW_WCECL(
	STRSAFE_LPWSTR  pszDest,
	size_t          cchDest,
	STRSAFE_LPCWSTR pszFormat,
	...)
{
	va_list args;
	va_start(args, pszFormat);
	HRESULT result = ::StringCchVPrintfW(pszDest, cchDest, pszFormat, args);
	va_end(args);
	return result;
}

HRESULT WINAPI StringCbPrintfW_WCECL(
	STRSAFE_LPWSTR  pszDest,
	size_t          cbDest,
	STRSAFE_LPCWSTR pszFormat,
	...)
{
	va_list args;
	va_start(args, pszFormat);
	HRESULT result = ::StringCbVPrintfW(pszDest, cbDest, pszFormat, args);
	va_end(args);
	return result;
}

HRESULT WINAPI StringCchPrintfExW_WCECL(
	STRSAFE_LPWSTR  pszDest,
	size_t          cchDest,
	STRSAFE_LPWSTR* ppszDestEnd,
	size_t*         pcchRemaining,
	DWORD           dwFlags,
	STRSAFE_LPCWSTR pszFormat,
	...)
{
	va_list args;
	va_start(args, pszFormat);
	HRESULT result = ::StringCchVPrintfExW(pszDest, cchDest, ppszDestEnd, pcchRemaining, dwFlags, pszFormat, args);
	va_end(args);
	return result;
}

HRESULT WINAPI StringCbPrintfExW_WCECL(
	STRSAFE_LPWSTR  pszDest,
	size_t          cbDest,
	STRSAFE_LPWSTR* ppszDestEnd,
	size_t*         pcbRemaining,
	DWORD           dwFlags,
	STRSAFE_LPCWSTR pszFormat,
	...)
{
	va_list args;
	va_start(args, pszFormat);
	HRESULT result = ::StringCbVPrintfExW(pszDest, cbDest, ppszDestEnd, pcbRemaining, dwFlags, pszFormat, args);
	va_end(args);
	return result;
}

HRESULT WINAPI StringCchVPrintfExW_WCECL(
	STRSAFE_LPWSTR  pszDest,
	size_t          cchDest,
	STRSAFE_LPWSTR* ppszDestEnd,
	size_t*         pcchRemaining,
	DWORD           dwFlags,
	STRSAFE_LPCWSTR pszFormat,
	va_list         argList)
{
	return ::StringCchVPrintfExW(pszDest, cchDest, ppszDestEnd, pcchRemaining, dwFlags, pszFormat, argList);
}

HRESULT WINAPI StringCbVPrintfExW_WCECL(
	STRSAFE_LPWSTR  pszDest,
	size_t          cbDest,
	STRSAFE_LPWSTR* ppszDestEnd,
	size_t*         pcbRemaining,
	DWORD           dwFlags,
	STRSAFE_LPCWSTR pszFormat,
	va_list         argList)
{
	return ::StringCbVPrintfExW(pszDest, cbDest, ppszDestEnd, pcbRemaining, dwFlags, pszFormat, argList);
}

HRESULT WINAPI StringCchCopyNW_WCECL(
	STRSAFE_LPWSTR  pszDest,
	size_t          cchDest,
	STRSAFE_LPCWSTR pszSrc,
	size_t          cchToCopy)
{
	return ::StringCchCopyNW(pszDest, cchDest, pszSrc, cchToCopy);
}

HRESULT WINAPI StringCbCopyNW_WCECL(
	STRSAFE_LPWSTR  pszDest,
	size_t          cbDest,
	STRSAFE_LPCWSTR pszSrc,
	size_t          cbToCopy)
{
	return ::StringCbCopyNW(pszDest, cbDest, pszSrc, cbToCopy);
}

HRESULT WINAPI StringCchCatNW_WCECL(
	STRSAFE_LPWSTR  pszDest,
	size_t          cchDest,
	STRSAFE_LPCWSTR pszSrc,
	size_t          cchToAppend)
{
	return ::StringCchCatNW(pszDest, cchDest, pszSrc, cchToAppend);
}

HRESULT WINAPI StringCbCatNW_WCECL(
	STRSAFE_LPWSTR  pszDest,
	size_t          cbDest,
	STRSAFE_LPCWSTR pszSrc,
	size_t          cbToAppend)
{
	return ::StringCbCatNW(pszDest, cbDest, pszSrc, cbToAppend);
}

HRESULT WINAPI StringCchCatNExW_WCECL(
	STRSAFE_LPWSTR  pszDest,
	size_t          cchDest,
	STRSAFE_LPCWSTR pszSrc,
	size_t          cchToAppend,
	STRSAFE_LPWSTR* ppszDestEnd,
	size_t*         pcchRemaining,
	DWORD           dwFlags)
{
	return ::StringCchCatNExW(pszDest, cchDest, pszSrc, cchToAppend, ppszDestEnd, pcchRemaining, dwFlags);
}

HRESULT WINAPI StringCbCatNExW_WCECL(
	STRSAFE_LPWSTR  pszDest,
	size_t          cbDest,
	STRSAFE_LPCWSTR pszSrc,
	size_t          cbToAppend,
	STRSAFE_LPWSTR* ppszDestEnd,
	size_t*         pcbRemaining,
	DWORD           dwFlags)
{
	return ::StringCbCatNExW(pszDest, cbDest, pszSrc, cbToAppend, ppszDestEnd, pcbRemaining, dwFlags);
}

HRESULT WINAPI StringCchLengthW_WCECL(
	STRSAFE_LPCWSTR psz,
	size_t          cchMax,
	size_t*         pcchLength)
{
	return ::StringCchLengthW(psz, cchMax, pcchLength);
}

HRESULT WINAPI StringCbLengthW_WCECL(
	STRSAFE_LPCWSTR psz,
	size_t          cbMax,
	size_t*         pcbLength)
{
	return ::StringCbLengthW(psz, cbMax, pcbLength);
}

HRESULT WINAPI StringCchCopyNExW_WCECL(
	STRSAFE_LPWSTR  pszDest,
	size_t          cchDest,
	STRSAFE_LPCWSTR pszSrc,
	size_t          cchToCopy,
	STRSAFE_LPWSTR* ppszDestEnd,
	size_t*         pcchRemaining,
	DWORD           dwFlags)
{
	return ::StringCchCopyNExW(pszDest, cchDest, pszSrc, cchToCopy, ppszDestEnd, pcchRemaining, dwFlags);
}

HRESULT WINAPI StringCbCopyNExW_WCECL(
	STRSAFE_LPWSTR  pszDest,
	size_t          cbDest,
	STRSAFE_LPCWSTR pszSrc,
	size_t          cbToCopy,
	STRSAFE_LPWSTR* ppszDestEnd,
	size_t*         pcbRemaining,
	DWORD           dwFlags)
{
	return ::StringCbCopyNExW(pszDest, cbDest, pszSrc, cbToCopy, ppszDestEnd, pcbRemaining, dwFlags);
}

// ============================================================================
// ANSI (A) StrSafe functions (24 functions)
// ============================================================================

HRESULT WINAPI StringCchCopyA_WCECL(
	STRSAFE_LPSTR  pszDest,
	size_t         cchDest,
	STRSAFE_LPCSTR pszSrc)
{
	return ::StringCchCopyA(pszDest, cchDest, pszSrc);
}

HRESULT WINAPI StringCbCopyA_WCECL(
	STRSAFE_LPSTR  pszDest,
	size_t         cbDest,
	STRSAFE_LPCSTR pszSrc)
{
	return ::StringCbCopyA(pszDest, cbDest, pszSrc);
}

HRESULT WINAPI StringCchCopyExA_WCECL(
	STRSAFE_LPSTR  pszDest,
	size_t         cchDest,
	STRSAFE_LPCSTR pszSrc,
	STRSAFE_LPSTR* ppszDestEnd,
	size_t*        pcchRemaining,
	DWORD          dwFlags)
{
	return ::StringCchCopyExA(pszDest, cchDest, pszSrc, ppszDestEnd, pcchRemaining, dwFlags);
}

HRESULT WINAPI StringCbCopyExA_WCECL(
	STRSAFE_LPSTR  pszDest,
	size_t         cbDest,
	STRSAFE_LPCSTR pszSrc,
	STRSAFE_LPSTR* ppszDestEnd,
	size_t*        pcbRemaining,
	DWORD          dwFlags)
{
	return ::StringCbCopyExA(pszDest, cbDest, pszSrc, ppszDestEnd, pcbRemaining, dwFlags);
}

HRESULT WINAPI StringCchCatA_WCECL(
	STRSAFE_LPSTR  pszDest,
	size_t         cchDest,
	STRSAFE_LPCSTR pszSrc)
{
	return ::StringCchCatA(pszDest, cchDest, pszSrc);
}

HRESULT WINAPI StringCbCatA_WCECL(
	STRSAFE_LPSTR  pszDest,
	size_t         cbDest,
	STRSAFE_LPCSTR pszSrc)
{
	return ::StringCbCatA(pszDest, cbDest, pszSrc);
}

HRESULT WINAPI StringCchCatExA_WCECL(
	STRSAFE_LPSTR  pszDest,
	size_t         cchDest,
	STRSAFE_LPCSTR pszSrc,
	STRSAFE_LPSTR* ppszDestEnd,
	size_t*        pcchRemaining,
	DWORD          dwFlags)
{
	return ::StringCchCatExA(pszDest, cchDest, pszSrc, ppszDestEnd, pcchRemaining, dwFlags);
}

HRESULT WINAPI StringCbCatExA_WCECL(
	STRSAFE_LPSTR  pszDest,
	size_t         cbDest,
	STRSAFE_LPCSTR pszSrc,
	STRSAFE_LPSTR* ppszDestEnd,
	size_t*        pcbRemaining,
	DWORD          dwFlags)
{
	return ::StringCbCatExA(pszDest, cbDest, pszSrc, ppszDestEnd, pcbRemaining, dwFlags);
}

HRESULT WINAPI StringCchVPrintfA_WCECL(
	STRSAFE_LPSTR  pszDest,
	size_t         cchDest,
	STRSAFE_LPCSTR pszFormat,
	va_list        argList)
{
	return ::StringCchVPrintfA(pszDest, cchDest, pszFormat, argList);
}

HRESULT WINAPI StringCbVPrintfA_WCECL(
	STRSAFE_LPSTR  pszDest,
	size_t         cbDest,
	STRSAFE_LPCSTR pszFormat,
	va_list        argList)
{
	return ::StringCbVPrintfA(pszDest, cbDest, pszFormat, argList);
}

HRESULT WINAPI StringCchPrintfA_WCECL(
	STRSAFE_LPSTR  pszDest,
	size_t         cchDest,
	STRSAFE_LPCSTR pszFormat,
	...)
{
	va_list args;
	va_start(args, pszFormat);
	HRESULT result = ::StringCchVPrintfA(pszDest, cchDest, pszFormat, args);
	va_end(args);
	return result;
}

HRESULT WINAPI StringCbPrintfA_WCECL(
	STRSAFE_LPSTR  pszDest,
	size_t         cbDest,
	STRSAFE_LPCSTR pszFormat,
	...)
{
	va_list args;
	va_start(args, pszFormat);
	HRESULT result = ::StringCbVPrintfA(pszDest, cbDest, pszFormat, args);
	va_end(args);
	return result;
}

HRESULT WINAPI StringCchPrintfExA_WCECL(
	STRSAFE_LPSTR  pszDest,
	size_t         cchDest,
	STRSAFE_LPSTR* ppszDestEnd,
	size_t*        pcchRemaining,
	DWORD          dwFlags,
	STRSAFE_LPCSTR pszFormat,
	...)
{
	va_list args;
	va_start(args, pszFormat);
	HRESULT result = ::StringCchVPrintfExA(pszDest, cchDest, ppszDestEnd, pcchRemaining, dwFlags, pszFormat, args);
	va_end(args);
	return result;
}

HRESULT WINAPI StringCbPrintfExA_WCECL(
	STRSAFE_LPSTR  pszDest,
	size_t         cbDest,
	STRSAFE_LPSTR* ppszDestEnd,
	size_t*        pcbRemaining,
	DWORD          dwFlags,
	STRSAFE_LPCSTR pszFormat,
	...)
{
	va_list args;
	va_start(args, pszFormat);
	HRESULT result = ::StringCbVPrintfExA(pszDest, cbDest, ppszDestEnd, pcbRemaining, dwFlags, pszFormat, args);
	va_end(args);
	return result;
}

HRESULT WINAPI StringCchVPrintfExA_WCECL(
	STRSAFE_LPSTR  pszDest,
	size_t         cchDest,
	STRSAFE_LPSTR* ppszDestEnd,
	size_t*        pcchRemaining,
	DWORD          dwFlags,
	STRSAFE_LPCSTR pszFormat,
	va_list        argList)
{
	return ::StringCchVPrintfExA(pszDest, cchDest, ppszDestEnd, pcchRemaining, dwFlags, pszFormat, argList);
}

HRESULT WINAPI StringCbVPrintfExA_WCECL(
	STRSAFE_LPSTR  pszDest,
	size_t         cbDest,
	STRSAFE_LPSTR* ppszDestEnd,
	size_t*        pcbRemaining,
	DWORD          dwFlags,
	STRSAFE_LPCSTR pszFormat,
	va_list        argList)
{
	return ::StringCbVPrintfExA(pszDest, cbDest, ppszDestEnd, pcbRemaining, dwFlags, pszFormat, argList);
}

HRESULT WINAPI StringCchCopyNA_WCECL(
	STRSAFE_LPSTR  pszDest,
	size_t         cchDest,
	STRSAFE_LPCSTR pszSrc,
	size_t         cchToCopy)
{
	return ::StringCchCopyNA(pszDest, cchDest, pszSrc, cchToCopy);
}

HRESULT WINAPI StringCbCopyNA_WCECL(
	STRSAFE_LPSTR  pszDest,
	size_t         cbDest,
	STRSAFE_LPCSTR pszSrc,
	size_t         cbToCopy)
{
	return ::StringCbCopyNA(pszDest, cbDest, pszSrc, cbToCopy);
}

HRESULT WINAPI StringCchCatNA_WCECL(
	STRSAFE_LPSTR  pszDest,
	size_t         cchDest,
	STRSAFE_LPCSTR pszSrc,
	size_t         cchToAppend)
{
	return ::StringCchCatNA(pszDest, cchDest, pszSrc, cchToAppend);
}

HRESULT WINAPI StringCbCatNA_WCECL(
	STRSAFE_LPSTR  pszDest,
	size_t         cbDest,
	STRSAFE_LPCSTR pszSrc,
	size_t         cbToAppend)
{
	return ::StringCbCatNA(pszDest, cbDest, pszSrc, cbToAppend);
}

HRESULT WINAPI StringCchCatNExA_WCECL(
	STRSAFE_LPSTR  pszDest,
	size_t         cchDest,
	STRSAFE_LPCSTR pszSrc,
	size_t         cchToAppend,
	STRSAFE_LPSTR* ppszDestEnd,
	size_t*        pcchRemaining,
	DWORD          dwFlags)
{
	return ::StringCchCatNExA(pszDest, cchDest, pszSrc, cchToAppend, ppszDestEnd, pcchRemaining, dwFlags);
}

HRESULT WINAPI StringCbCatNExA_WCECL(
	STRSAFE_LPSTR  pszDest,
	size_t         cbDest,
	STRSAFE_LPCSTR pszSrc,
	size_t         cbToAppend,
	STRSAFE_LPSTR* ppszDestEnd,
	size_t*        pcbRemaining,
	DWORD          dwFlags)
{
	return ::StringCbCatNExA(pszDest, cbDest, pszSrc, cbToAppend, ppszDestEnd, pcbRemaining, dwFlags);
}

HRESULT WINAPI StringCchLengthA_WCECL(
	STRSAFE_LPCSTR psz,
	size_t         cchMax,
	size_t*        pcchLength)
{
	return ::StringCchLengthA(psz, cchMax, pcchLength);
}

HRESULT WINAPI StringCbLengthA_WCECL(
	STRSAFE_LPCSTR psz,
	size_t         cbMax,
	size_t*        pcbLength)
{
	return ::StringCbLengthA(psz, cbMax, pcbLength);
}

} // extern "C"
