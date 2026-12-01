// winreg_wcecl.cpp : wce/winreg.h functions
#include "stdafx.h"

// Functions
LSTATUS RegQueryInfoKeyW_WCECL(
	HKEY      hKey,
	LPWSTR    lpClass,
	LPDWORD   lpcchClass,
	LPDWORD   lpReserved,
	LPDWORD   lpcSubKeys,
	LPDWORD   lpcbMaxSubKeyLen,
	LPDWORD   lpcbMaxClassLen,
	LPDWORD   lpcValues,
	LPDWORD   lpcbMaxValueNameLen,
	LPDWORD   lpcbMaxValueLen,
	LPDWORD   lpcbSecurityDescriptor,
	PFILETIME lpftLastWriteTime)
{
	auto result = ::RegQueryInfoKey(hKey, lpClass, lpcchClass, lpReserved, lpcSubKeys, lpcbMaxSubKeyLen, lpcbMaxClassLen, lpcValues, lpcbMaxValueNameLen, lpcbMaxValueLen, lpcbSecurityDescriptor, lpftLastWriteTime);
	return result;
}

LSTATUS RegEnumValueW_WCECL(
	HKEY    hKey,
	DWORD   dwIndex,
	LPWSTR  lpValueName,
	LPDWORD lpcchValueName,
	LPDWORD lpReserved,
	LPDWORD lpType,
	LPBYTE  lpData,
	LPDWORD lpcbData)
{
	auto result = ::RegEnumValueW(hKey, dwIndex, lpValueName, lpcchValueName, lpReserved, lpType, lpData, lpcbData);
	return result;
}

LONG APIENTRY RegOpenKeyExW_WCECL(
	HKEY hKey,
	LPCWSTR lpSubKey,
	DWORD ulOptions,
	REGSAM samDesired,
	PHKEY phkResult)
{
	(void)ulOptions;
	// On WinCE, samDesired is reserved and callers pass 0. On desktop Windows,
	// samDesired == 0 produces a handle that fails subsequent reads/writes with
	// ERROR_ACCESS_DENIED. Request KEY_READ | KEY_WRITE, falling back to KEY_READ.
	if (samDesired == 0)
	{
		LONG result = ::RegOpenKeyExW(hKey, lpSubKey, 0, KEY_READ | KEY_WRITE, phkResult);
		if (result == ERROR_ACCESS_DENIED)
			result = ::RegOpenKeyExW(hKey, lpSubKey, 0, KEY_READ, phkResult);
		return result;
	}
	return ::RegOpenKeyExW(hKey, lpSubKey, 0, samDesired, phkResult);
}

LONG APIENTRY RegSetValueExW_WCECL(
	HKEY hKey,
	LPCWSTR lpValueName,
	DWORD Reserved,
	DWORD dwType,
	CONST BYTE* lpData,
	DWORD cbData)
{
	auto result = RegSetValueExW(hKey, lpValueName, Reserved, dwType, lpData, cbData);
	return result;
}

LONG APIENTRY RegCreateKeyExW_WCECL(
	HKEY hKey,
	LPCWSTR lpSubKey,
	DWORD Reserved,
	LPWSTR lpClass,
	DWORD dwOptions,
	REGSAM samDesired,
	LPSECURITY_ATTRIBUTES lpSecurityAttributes,
	PHKEY phkResult,
	LPDWORD lpdwDisposition)
{
	REGSAM access = samDesired ? samDesired : (KEY_READ | KEY_WRITE);
	LONG result = ::RegCreateKeyExW(
		hKey,
		lpSubKey,
		Reserved,
		lpClass,
		dwOptions,
		access,
		lpSecurityAttributes,
		phkResult,
		lpdwDisposition);
	if (samDesired == 0 && result == ERROR_ACCESS_DENIED)
	{
		result = ::RegCreateKeyExW(
			hKey,
			lpSubKey,
			Reserved,
			lpClass,
			dwOptions,
			KEY_READ,
			lpSecurityAttributes,
			phkResult,
			lpdwDisposition);
	}
	return result;
}

LONG
APIENTRY
RegQueryValueExW_WCECL(
	HKEY hKey,
	LPCWSTR lpValueName,
	LPDWORD lpReserved,
	LPDWORD lpType,
	LPBYTE lpData,
	LPDWORD lpcbData)
{
	auto result = ::RegQueryValueExW(
		hKey,
		lpValueName,
		lpReserved,
		lpType,
		lpData,
		lpcbData);
	return result;
}

LONG APIENTRY RegCloseKey_WCECL(HKEY hKey)
{
	auto result = ::RegCloseKey(hKey);
	return result;
}

// Stubs

