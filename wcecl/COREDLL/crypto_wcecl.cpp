// crypto_wcecl.cpp : Phase F COREDLL implementations:
// - CryptoAPI forwarding wrappers (29 functions -> advapi32.dll)
// - WinCE Credential Manager safe stubs (4 functions)
// - RFC 1321 MD5 (MD5Init / MD5Update / MD5Final, 104-byte WinCE MD5_CTX)
// - CEDB Volume safe stubs (3 functions)

#include "stdafx.h"
#include <wincrypt.h>
#include <cstdint>
#include <cstring>

// ============================================================================
// 1. CryptoAPI (29 functions -> <wincrypt.h> / advapi32.dll)
// ============================================================================

extern "C" {

BOOL WINAPI CryptAcquireContextW_WCECL(
    HCRYPTPROV* phProv,
    LPCWSTR szContainer,
    LPCWSTR szProvider,
    DWORD dwProvType,
    DWORD dwFlags)
{
    return ::CryptAcquireContextW(phProv, szContainer, szProvider, dwProvType, dwFlags);
}

BOOL WINAPI CryptReleaseContext_WCECL(
    HCRYPTPROV hProv,
    DWORD dwFlags)
{
    return ::CryptReleaseContext(hProv, dwFlags);
}

BOOL WINAPI CryptGenKey_WCECL(
    HCRYPTPROV hProv,
    ALG_ID Algid,
    DWORD dwFlags,
    HCRYPTKEY* phKey)
{
    return ::CryptGenKey(hProv, Algid, dwFlags, phKey);
}

BOOL WINAPI CryptDeriveKey_WCECL(
    HCRYPTPROV hProv,
    ALG_ID Algid,
    HCRYPTHASH hBaseData,
    DWORD dwFlags,
    HCRYPTKEY* phKey)
{
    return ::CryptDeriveKey(hProv, Algid, hBaseData, dwFlags, phKey);
}

BOOL WINAPI CryptDestroyKey_WCECL(HCRYPTKEY hKey)
{
    return ::CryptDestroyKey(hKey);
}

BOOL WINAPI CryptSetKeyParam_WCECL(
    HCRYPTKEY hKey,
    DWORD dwParam,
    CONST BYTE* pbData,
    DWORD dwFlags)
{
    return ::CryptSetKeyParam(hKey, dwParam, pbData, dwFlags);
}

BOOL WINAPI CryptGetKeyParam_WCECL(
    HCRYPTKEY hKey,
    DWORD dwParam,
    BYTE* pbData,
    DWORD* pdwDataLen,
    DWORD dwFlags)
{
    return ::CryptGetKeyParam(hKey, dwParam, pbData, pdwDataLen, dwFlags);
}

BOOL WINAPI CryptExportKey_WCECL(
    HCRYPTKEY hKey,
    HCRYPTKEY hExpKey,
    DWORD dwBlobType,
    DWORD dwFlags,
    BYTE* pbData,
    DWORD* pdwDataLen)
{
    return ::CryptExportKey(hKey, hExpKey, dwBlobType, dwFlags, pbData, pdwDataLen);
}

BOOL WINAPI CryptImportKey_WCECL(
    HCRYPTPROV hProv,
    CONST BYTE* pbData,
    DWORD dwDataLen,
    HCRYPTKEY hPubKey,
    DWORD dwFlags,
    HCRYPTKEY* phKey)
{
    return ::CryptImportKey(hProv, pbData, dwDataLen, hPubKey, dwFlags, phKey);
}

BOOL WINAPI CryptEncrypt_WCECL(
    HCRYPTKEY hKey,
    HCRYPTHASH hHash,
    BOOL Final,
    DWORD dwFlags,
    BYTE* pbData,
    DWORD* pdwDataLen,
    DWORD dwBufLen)
{
    return ::CryptEncrypt(hKey, hHash, Final, dwFlags, pbData, pdwDataLen, dwBufLen);
}

BOOL WINAPI CryptDecrypt_WCECL(
    HCRYPTKEY hKey,
    HCRYPTHASH hHash,
    BOOL Final,
    DWORD dwFlags,
    BYTE* pbData,
    DWORD* pdwDataLen)
{
    return ::CryptDecrypt(hKey, hHash, Final, dwFlags, pbData, pdwDataLen);
}

BOOL WINAPI CryptCreateHash_WCECL(
    HCRYPTPROV hProv,
    ALG_ID Algid,
    HCRYPTKEY hKey,
    DWORD dwFlags,
    HCRYPTHASH* phHash)
{
    return ::CryptCreateHash(hProv, Algid, hKey, dwFlags, phHash);
}

BOOL WINAPI CryptHashSessionKey_WCECL(
    HCRYPTHASH hHash,
    HCRYPTKEY hKey,
    DWORD dwFlags)
{
    return ::CryptHashSessionKey(hHash, hKey, dwFlags);
}

BOOL WINAPI CryptHashData_WCECL(
    HCRYPTHASH hHash,
    CONST BYTE* pbData,
    DWORD dwDataLen,
    DWORD dwFlags)
{
    return ::CryptHashData(hHash, pbData, dwDataLen, dwFlags);
}

BOOL WINAPI CryptDestroyHash_WCECL(HCRYPTHASH hHash)
{
    return ::CryptDestroyHash(hHash);
}

BOOL WINAPI CryptSignHashW_WCECL(
    HCRYPTHASH hHash,
    DWORD dwKeySpec,
    LPCWSTR szDescription,
    DWORD dwFlags,
    BYTE* pbSignature,
    DWORD* pdwSigLen)
{
    return ::CryptSignHashW(hHash, dwKeySpec, szDescription, dwFlags, pbSignature, pdwSigLen);
}

BOOL WINAPI CryptVerifySignatureW_WCECL(
    HCRYPTHASH hHash,
    CONST BYTE* pbSignature,
    DWORD dwSigLen,
    HCRYPTKEY hPubKey,
    LPCWSTR szDescription,
    DWORD dwFlags)
{
    return ::CryptVerifySignatureW(hHash, pbSignature, dwSigLen, hPubKey, szDescription, dwFlags);
}

BOOL WINAPI CryptGenRandom_WCECL(
    HCRYPTPROV hProv,
    DWORD dwLen,
    BYTE* pbBuffer)
{
    return ::CryptGenRandom(hProv, dwLen, pbBuffer);
}

BOOL WINAPI CryptGetUserKey_WCECL(
    HCRYPTPROV hProv,
    DWORD dwKeySpec,
    HCRYPTKEY* phUserKey)
{
    return ::CryptGetUserKey(hProv, dwKeySpec, phUserKey);
}

BOOL WINAPI CryptSetProviderW_WCECL(
    LPCWSTR pszProvName,
    DWORD dwProvType)
{
    return ::CryptSetProviderW(pszProvName, dwProvType);
}

BOOL WINAPI CryptGetHashParam_WCECL(
    HCRYPTHASH hHash,
    DWORD dwParam,
    BYTE* pbData,
    DWORD* pdwDataLen,
    DWORD dwFlags)
{
    return ::CryptGetHashParam(hHash, dwParam, pbData, pdwDataLen, dwFlags);
}

BOOL WINAPI CryptSetHashParam_WCECL(
    HCRYPTHASH hHash,
    DWORD dwParam,
    CONST BYTE* pbData,
    DWORD dwFlags)
{
    return ::CryptSetHashParam(hHash, dwParam, pbData, dwFlags);
}

BOOL WINAPI CryptGetProvParam_WCECL(
    HCRYPTPROV hProv,
    DWORD dwParam,
    BYTE* pbData,
    DWORD* pdwDataLen,
    DWORD dwFlags)
{
    return ::CryptGetProvParam(hProv, dwParam, pbData, pdwDataLen, dwFlags);
}

BOOL WINAPI CryptSetProvParam_WCECL(
    HCRYPTPROV hProv,
    DWORD dwParam,
    CONST BYTE* pbData,
    DWORD dwFlags)
{
    return ::CryptSetProvParam(hProv, dwParam, pbData, dwFlags);
}

BOOL WINAPI CryptSetProviderExW_WCECL(
    LPCWSTR pszProvName,
    DWORD dwProvType,
    DWORD* pdwReserved,
    DWORD dwFlags)
{
    return ::CryptSetProviderExW(pszProvName, dwProvType, pdwReserved, dwFlags);
}

BOOL WINAPI CryptGetDefaultProviderW_WCECL(
    DWORD dwProvType,
    DWORD* pdwReserved,
    DWORD dwFlags,
    LPWSTR pszProvName,
    DWORD* pcbProvName)
{
    return ::CryptGetDefaultProviderW(dwProvType, pdwReserved, dwFlags, pszProvName, pcbProvName);
}

BOOL WINAPI CryptEnumProviderTypesW_WCECL(
    DWORD dwIndex,
    DWORD* pdwReserved,
    DWORD dwFlags,
    DWORD* pdwProvType,
    LPWSTR szTypeName,
    DWORD* pcbTypeName)
{
    return ::CryptEnumProviderTypesW(dwIndex, pdwReserved, dwFlags, pdwProvType, szTypeName, pcbTypeName);
}

BOOL WINAPI CryptEnumProvidersW_WCECL(
    DWORD dwIndex,
    DWORD* pdwReserved,
    DWORD dwFlags,
    DWORD* pdwProvType,
    LPWSTR szTypeName,
    DWORD* pcbTypeName)
{
    return ::CryptEnumProvidersW(dwIndex, pdwReserved, dwFlags, pdwProvType, szTypeName, pcbTypeName);
}

BOOL WINAPI CryptContextAddRef_WCECL(
    HCRYPTPROV hProv,
    DWORD* pdwReserved,
    DWORD dwFlags)
{
    return ::CryptContextAddRef(hProv, pdwReserved, dwFlags);
}

} // extern "C"

// ============================================================================
// 2. WinCE Credential Manager safe stubs (4 functions)
//    WinCE CRED struct differs from desktop CREDENTIALW; do not forward raw
//    pointers to desktop advapi32.
// ============================================================================

extern "C" {

DWORD WINAPI CredWrite_WCECL(LPVOID pCred, DWORD dwFlags)
{
    (void)pCred;
    (void)dwFlags;
    ::SetLastError(ERROR_NOT_SUPPORTED);
    return ERROR_NOT_SUPPORTED;
}

DWORD WINAPI CredRead_WCECL(
    LPCWSTR wszTarget,
    DWORD cchTarget,
    DWORD dwType,
    DWORD dwFlags,
    LPVOID pCred,
    DWORD cbCred)
{
    (void)wszTarget;
    (void)cchTarget;
    (void)dwType;
    (void)dwFlags;
    (void)pCred;
    (void)cbCred;
    ::SetLastError(ERROR_NOT_FOUND);
    return ERROR_NOT_FOUND;
}

DWORD WINAPI CredDelete_WCECL(
    LPCWSTR wszTarget,
    DWORD cchTarget,
    DWORD dwType,
    DWORD dwFlags)
{
    (void)wszTarget;
    (void)cchTarget;
    (void)dwType;
    (void)dwFlags;
    ::SetLastError(ERROR_NOT_FOUND);
    return ERROR_NOT_FOUND;
}

DWORD WINAPI CredFree_WCECL(LPVOID pBuf)
{
    if (pBuf)
    {
        ::LocalFree(pBuf);
    }
    return ERROR_SUCCESS;
}

} // extern "C"

// ============================================================================
// 3. RFC 1321 MD5 (3 functions, exact WinCE/Microsoft 104-byte MD5_CTX layout)
// ============================================================================

struct WCE_MD5_CTX
{
    ULONG i[2];               // bit count (low, high)
    ULONG buf[4];             // A, B, C, D
    unsigned char in[64];     // input buffer
    unsigned char digest[16]; // output digest filled by MD5Final
};

static_assert(sizeof(WCE_MD5_CTX) == 104, "WCE_MD5_CTX must be 104 bytes");

namespace {

static inline uint32_t Md5RotL(uint32_t x, unsigned int n)
{
    return (x << n) | (x >> (32u - n));
}

static inline uint32_t Md5LoadLE32(const unsigned char* p)
{
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

static inline void Md5StoreLE32(unsigned char* p, uint32_t v)
{
    p[0] = static_cast<unsigned char>(v & 0xFFu);
    p[1] = static_cast<unsigned char>((v >> 8) & 0xFFu);
    p[2] = static_cast<unsigned char>((v >> 16) & 0xFFu);
    p[3] = static_cast<unsigned char>((v >> 24) & 0xFFu);
}

static void Md5Transform(ULONG state[4], const unsigned char block[64])
{
    static constexpr uint32_t kT[64] = {
        0xd76aa478u, 0xe8c7b756u, 0x242070dbu, 0xc1bdceeeu,
        0xf57c0fafu, 0x4787c62au, 0xa8304613u, 0xfd469501u,
        0x698098d8u, 0x8b44f7afu, 0xffff5bb1u, 0x895cd7beu,
        0x6b901122u, 0xfd987193u, 0xa679438eu, 0x49b40821u,

        0xf61e2562u, 0xc040b340u, 0x265e5a51u, 0xe9b6c7aau,
        0xd62f105du, 0x02441453u, 0xd8a1e681u, 0xe7d3fbc8u,
        0x21e1cde6u, 0xc33707d6u, 0xf4d50d87u, 0x455a14edu,
        0xa9e3e905u, 0xfcefa3f8u, 0x676f02d9u, 0x8d2a4c8au,

        0xfffa3942u, 0x8771f681u, 0x6d9d6122u, 0xfde5380cu,
        0xa4beea44u, 0x4bdecfa9u, 0xf6bb4b60u, 0xbebfbc70u,
        0x289b7ec6u, 0xeaa127fau, 0xd4ef3085u, 0x04881d05u,
        0xd9d4d039u, 0xe6db99e5u, 0x1fa27cf8u, 0xc4ac5665u,

        0xf4292244u, 0x432aff97u, 0xab9423a7u, 0xfc93a039u,
        0x655b59c3u, 0x8f0ccc92u, 0xffeff47du, 0x85845dd1u,
        0x6fa87e4fu, 0xfe2ce6e0u, 0xa3014314u, 0x4e0811a1u,
        0xf7537e82u, 0xbd3af235u, 0x2ad7d2bbu, 0xeb86d391u
    };

    static constexpr unsigned int kS[64] = {
        7, 12, 17, 22,  7, 12, 17, 22,  7, 12, 17, 22,  7, 12, 17, 22,
        5,  9, 14, 20,  5,  9, 14, 20,  5,  9, 14, 20,  5,  9, 14, 20,
        4, 11, 16, 23,  4, 11, 16, 23,  4, 11, 16, 23,  4, 11, 16, 23,
        6, 10, 15, 21,  6, 10, 15, 21,  6, 10, 15, 21,  6, 10, 15, 21
    };

    uint32_t m[16];
    for (unsigned int j = 0; j < 16; ++j)
    {
        m[j] = Md5LoadLE32(block + j * 4);
    }

    uint32_t a = static_cast<uint32_t>(state[0]);
    uint32_t b = static_cast<uint32_t>(state[1]);
    uint32_t c = static_cast<uint32_t>(state[2]);
    uint32_t d = static_cast<uint32_t>(state[3]);

    for (unsigned int j = 0; j < 64; ++j)
    {
        uint32_t f = 0;
        unsigned int g = 0;

        if (j < 16)
        {
            f = (b & c) | ((~b) & d);
            g = j;
        }
        else if (j < 32)
        {
            f = (d & b) | ((~d) & c);
            g = (5u * j + 1u) & 15u;
        }
        else if (j < 48)
        {
            f = b ^ c ^ d;
            g = (3u * j + 5u) & 15u;
        }
        else
        {
            f = c ^ (b | (~d));
            g = (7u * j) & 15u;
        }

        const uint32_t tmp = d;
        d = c;
        c = b;
        b = b + Md5RotL(a + f + kT[j] + m[g], kS[j]);
        a = tmp;
    }

    state[0] = static_cast<ULONG>(static_cast<uint32_t>(state[0]) + a);
    state[1] = static_cast<ULONG>(static_cast<uint32_t>(state[1]) + b);
    state[2] = static_cast<ULONG>(static_cast<uint32_t>(state[2]) + c);
    state[3] = static_cast<ULONG>(static_cast<uint32_t>(state[3]) + d);
}

} // namespace

extern "C" {

void WINAPI MD5Init_WCECL(WCE_MD5_CTX* ctx)
{
    if (!ctx)
    {
        return;
    }
    ctx->i[0] = 0;
    ctx->i[1] = 0;
    ctx->buf[0] = 0x67452301UL;
    ctx->buf[1] = 0xefcdab89UL;
    ctx->buf[2] = 0x98badcfeUL;
    ctx->buf[3] = 0x10325476UL;
    std::memset(ctx->in, 0, sizeof(ctx->in));
    std::memset(ctx->digest, 0, sizeof(ctx->digest));
}

void WINAPI MD5Update_WCECL(WCE_MD5_CTX* ctx, const unsigned char* input, unsigned int inlen)
{
    if (!ctx || inlen == 0 || !input)
    {
        return;
    }

    unsigned int index = static_cast<unsigned int>((ctx->i[0] >> 3) & 0x3Fu);

    const uint32_t oldLow = static_cast<uint32_t>(ctx->i[0]);
    const uint32_t addLow = static_cast<uint32_t>(inlen) << 3;
    const uint32_t newLow = oldLow + addLow;
    if (newLow < oldLow)
    {
        ctx->i[1] = static_cast<ULONG>(static_cast<uint32_t>(ctx->i[1]) + 1u);
    }
    ctx->i[0] = static_cast<ULONG>(newLow);
    ctx->i[1] = static_cast<ULONG>(static_cast<uint32_t>(ctx->i[1]) + (static_cast<uint32_t>(inlen) >> 29));

    const unsigned int partLen = 64u - index;
    unsigned int offset = 0;

    if (inlen >= partLen)
    {
        std::memcpy(ctx->in + index, input, partLen);
        Md5Transform(ctx->buf, ctx->in);

        for (offset = partLen; offset + 64u <= inlen; offset += 64u)
        {
            Md5Transform(ctx->buf, input + offset);
        }
        index = 0;
    }

    if (offset < inlen)
    {
        std::memcpy(ctx->in + index, input + offset, inlen - offset);
    }
}

void WINAPI MD5Final_WCECL(WCE_MD5_CTX* ctx)
{
    if (!ctx)
    {
        return;
    }

    static constexpr unsigned char kPadding[64] = { 0x80 };

    unsigned char bits[8];
    Md5StoreLE32(bits, static_cast<uint32_t>(ctx->i[0]));
    Md5StoreLE32(bits + 4, static_cast<uint32_t>(ctx->i[1]));

    const unsigned int index = static_cast<unsigned int>((ctx->i[0] >> 3) & 0x3Fu);
    const unsigned int padLen = (index < 56u) ? (56u - index) : (120u - index);

    MD5Update_WCECL(ctx, kPadding, padLen);
    MD5Update_WCECL(ctx, bits, 8u);

    for (unsigned int j = 0; j < 4; ++j)
    {
        Md5StoreLE32(ctx->digest + j * 4, static_cast<uint32_t>(ctx->buf[j]));
    }
}

} // extern "C"

// ============================================================================
// 4. CEDB Volume safe stubs (3 functions)
// ============================================================================

extern "C" {

BOOL WINAPI CeMountDBVol_WCECL(LPVOID pguid, LPWSTR lpszDBVol, DWORD dwFlags)
{
    (void)pguid;
    (void)lpszDBVol;
    (void)dwFlags;
    ::SetLastError(ERROR_NOT_SUPPORTED);
    return FALSE;
}

BOOL WINAPI CeUnmountDBVol_WCECL(LPVOID pguid)
{
    (void)pguid;
    ::SetLastError(ERROR_NOT_SUPPORTED);
    return FALSE;
}

BOOL WINAPI CeFlushDBVol_WCECL(LPVOID pguid)
{
    (void)pguid;
    ::SetLastError(ERROR_NOT_SUPPORTED);
    return FALSE;
}

} // extern "C"
