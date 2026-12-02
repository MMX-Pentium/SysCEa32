#include "stdafx.h"

// Guest user-default LCID state lives in phasef_core_wcecl.cpp (#13).
extern "C" LCID WceGuestUserDefaultLCID();
extern "C" LCID WceResolveGuestLocale(LCID Locale);

int WINAPI LCMapStringW_WCECL(
    LCID Locale,
    DWORD dwMapFlags,
    LPCWSTR lpSrcStr,
    int cchSrc,
    LPWSTR lpDestStr,
    int cchDest)
{
    return LCMapStringW(
        WceResolveGuestLocale(Locale),
        dwMapFlags,
        lpSrcStr,
        cchSrc,
        lpDestStr,
        cchDest);
}

int WINAPI GetNumberFormatW_WCECL(
    LCID Locale,
    DWORD dwFlags,
    LPCWSTR lpValue,
    NUMBERFMTW* lpFormat,
    LPWSTR lpNumberStr,
    int cchNumber)
{
    return GetNumberFormatW(
        WceResolveGuestLocale(Locale),
        dwFlags,
        lpValue,
        lpFormat,
        lpNumberStr,
        cchNumber);
}

LCID WINAPI GetUserDefaultLCID_WCECL()
{
    LCID guest = WceGuestUserDefaultLCID();
    if (guest != 0)
        return guest;
    return GetUserDefaultLCID();
}

LANGID WINAPI GetSystemDefaultLangID_WCECL()
{
    return GetSystemDefaultLangID();
}

LCID WINAPI GetSystemDefaultLCID_WCECL()
{
    return GetSystemDefaultLCID();
}