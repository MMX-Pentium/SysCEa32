#include "hle_gui_state.h"
#include "hle_handle.h"
#include <windows.h>
#include <wincrypt.h>
#include <mmsystem.h>
#include <mmreg.h>
#include <msacm.h>
#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <cwchar>
#include <string>
#include <vector>

namespace wcecl {
namespace {

constexpr U MaxCryptoBuffer = 64u << 20;
constexpr U kAcmVersion = 0x04000000u;

bool CryptoFail(GuestCpu& cpu, DWORD error = GetLastError()) {
    cpu.SetLastError(error);
    return false;
}

template <class T> bool Put(GuestMemory& m, U p, const T& v) {
    return p && m.WriteBytes(p, &v, sizeof v);
}

template <class T> bool Get(GuestMemory& m, U p, T& v) {
    return p && m.ReadBytes(p, &v, sizeof v);
}

bool ReadGuestBuffer(GuestMemory& m, U p, U n, std::vector<BYTE>& out) {
    if (n > MaxCryptoBuffer) return false;
    out.assign(static_cast<size_t>(n), 0);
    return n == 0 || (p && m.ReadBytes(p, out.data(), n));
}

struct GuestBlob {
    DWORD cbData;
    U pbData;
};
static_assert(sizeof(GuestBlob) == 8);

// WinCE A_SHA_CTX is 92 bytes: 5 state words, 64-bit bit count, 64-byte input.
struct WceShaCtx {
    uint32_t state[5];
    uint32_t count[2];
    unsigned char buffer[64];
};
static_assert(sizeof(WceShaCtx) == 92);

inline uint32_t RotL32(uint32_t v, unsigned int n) {
    return (v << n) | (v >> (32u - n));
}

void ShaTransform(uint32_t state[5], const unsigned char block[64]) {
    uint32_t w[80];
    for (unsigned int i = 0; i < 16; ++i) {
        w[i] = (static_cast<uint32_t>(block[i * 4]) << 24) |
               (static_cast<uint32_t>(block[i * 4 + 1]) << 16) |
               (static_cast<uint32_t>(block[i * 4 + 2]) << 8) |
               static_cast<uint32_t>(block[i * 4 + 3]);
    }
    for (unsigned int i = 16; i < 80; ++i)
        w[i] = RotL32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);

    uint32_t a = state[0], b = state[1], c = state[2], d = state[3], e = state[4];
    for (unsigned int i = 0; i < 80; ++i) {
        uint32_t f, k;
        if (i < 20) {
            f = (b & c) | ((~b) & d);
            k = 0x5A827999u;
        } else if (i < 40) {
            f = b ^ c ^ d;
            k = 0x6ED9EBA1u;
        } else if (i < 60) {
            f = (b & c) | (b & d) | (c & d);
            k = 0x8F1BBCDCu;
        } else {
            f = b ^ c ^ d;
            k = 0xCA62C1D6u;
        }
        const uint32_t t = RotL32(a, 5) + f + e + k + w[i];
        e = d;
        d = c;
        c = RotL32(b, 30);
        b = a;
        a = t;
    }
    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
    state[4] += e;
}

void ShaInit(WceShaCtx& ctx) {
    ctx.state[0] = 0x67452301u;
    ctx.state[1] = 0xEFCDAB89u;
    ctx.state[2] = 0x98BADCFEu;
    ctx.state[3] = 0x10325476u;
    ctx.state[4] = 0xC3D2E1F0u;
    ctx.count[0] = 0;
    ctx.count[1] = 0;
    std::memset(ctx.buffer, 0, sizeof ctx.buffer);
}

void ShaUpdate(WceShaCtx& ctx, const unsigned char* data, size_t len) {
    if (len == 0) return;
    const size_t index = static_cast<size_t>((ctx.count[0] >> 3) & 63u);
    uint64_t bits = (static_cast<uint64_t>(ctx.count[1]) << 32) | ctx.count[0];
    bits += static_cast<uint64_t>(len) << 3;
    ctx.count[0] = static_cast<uint32_t>(bits);
    ctx.count[1] = static_cast<uint32_t>(bits >> 32);

    const size_t part = 64u - index;
    if (len < part) {
        std::memcpy(ctx.buffer + index, data, len);
        return;
    }
    std::memcpy(ctx.buffer + index, data, part);
    ShaTransform(ctx.state, ctx.buffer);
    size_t off = part;
    while (len - off >= 64u) {
        ShaTransform(ctx.state, data + off);
        off += 64u;
    }
    if (off < len) std::memcpy(ctx.buffer, data + off, len - off);
}

void ShaFinal(WceShaCtx& ctx, unsigned char digest[20]) {
    const uint64_t bitlen = (static_cast<uint64_t>(ctx.count[1]) << 32) | ctx.count[0];
    unsigned char lengthBytes[8];
    for (unsigned int i = 0; i < 8; ++i)
        lengthBytes[i] = static_cast<unsigned char>(bitlen >> (56u - i * 8u));
    const size_t index = static_cast<size_t>((ctx.count[0] >> 3) & 63u);
    const size_t padLen = index < 56u ? (56u - index) : (120u - index);
    unsigned char padding[64]{};
    padding[0] = 0x80u;
    ShaUpdate(ctx, padding, padLen);
    ShaUpdate(ctx, lengthBytes, sizeof lengthBytes);
    for (unsigned int i = 0; i < 5; ++i) {
        digest[i * 4] = static_cast<unsigned char>(ctx.state[i] >> 24);
        digest[i * 4 + 1] = static_cast<unsigned char>(ctx.state[i] >> 16);
        digest[i * 4 + 2] = static_cast<unsigned char>(ctx.state[i] >> 8);
        digest[i * 4 + 3] = static_cast<unsigned char>(ctx.state[i]);
    }
}

// WinCE MD5_CTX layout (104 bytes), matching crypto_wcecl.cpp.
struct WceMd5Ctx {
    uint32_t i[2];
    uint32_t buf[4];
    unsigned char in[64];
    unsigned char digest[16];
};
static_assert(sizeof(WceMd5Ctx) == 104);

inline uint32_t LoadLE32(const unsigned char* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}

inline void StoreLE32(unsigned char* p, uint32_t v) {
    p[0] = static_cast<unsigned char>(v & 0xFFu);
    p[1] = static_cast<unsigned char>((v >> 8) & 0xFFu);
    p[2] = static_cast<unsigned char>((v >> 16) & 0xFFu);
    p[3] = static_cast<unsigned char>((v >> 24) & 0xFFu);
}

void Md5Transform(uint32_t state[4], const unsigned char block[64]) {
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
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
        5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
        4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
        6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21
    };

    uint32_t m[16];
    for (unsigned int j = 0; j < 16; ++j)
        m[j] = LoadLE32(block + j * 4);

    uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    for (unsigned int j = 0; j < 64; ++j) {
        uint32_t f;
        unsigned int g;
        if (j < 16) {
            f = (b & c) | ((~b) & d);
            g = j;
        } else if (j < 32) {
            f = (d & b) | ((~d) & c);
            g = (5u * j + 1u) & 15u;
        } else if (j < 48) {
            f = b ^ c ^ d;
            g = (3u * j + 5u) & 15u;
        } else {
            f = c ^ (b | (~d));
            g = (7u * j) & 15u;
        }
        const uint32_t tmp = d;
        d = c;
        c = b;
        b = b + RotL32(a + f + kT[j] + m[g], kS[j]);
        a = tmp;
    }
    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
}

void Md5Init(WceMd5Ctx& ctx) {
    ctx.i[0] = 0;
    ctx.i[1] = 0;
    ctx.buf[0] = 0x67452301u;
    ctx.buf[1] = 0xEFCDAB89u;
    ctx.buf[2] = 0x98BADCFEu;
    ctx.buf[3] = 0x10325476u;
    std::memset(ctx.in, 0, sizeof ctx.in);
    std::memset(ctx.digest, 0, sizeof ctx.digest);
}

void Md5Update(WceMd5Ctx& ctx, const unsigned char* input, size_t inlen) {
    if (inlen == 0) return;
    unsigned int index = static_cast<unsigned int>((ctx.i[0] >> 3) & 0x3Fu);
    uint64_t bits = (static_cast<uint64_t>(ctx.i[1]) << 32) | ctx.i[0];
    bits += static_cast<uint64_t>(inlen) << 3;
    ctx.i[0] = static_cast<uint32_t>(bits);
    ctx.i[1] = static_cast<uint32_t>(bits >> 32);

    const size_t partLen = 64u - index;
    size_t offset = 0;
    if (inlen >= partLen) {
        std::memcpy(ctx.in + index, input, partLen);
        Md5Transform(ctx.buf, ctx.in);
        for (offset = partLen; offset + 64u <= inlen; offset += 64u)
            Md5Transform(ctx.buf, input + offset);
        index = 0;
    }
    if (offset < inlen)
        std::memcpy(ctx.in + index, input + offset, inlen - offset);
}

void Md5Final(WceMd5Ctx& ctx) {
    unsigned char bits[8];
    StoreLE32(bits, ctx.i[0]);
    StoreLE32(bits + 4, ctx.i[1]);
    const size_t index = static_cast<size_t>((ctx.i[0] >> 3) & 63u);
    const size_t padLen = index < 56u ? (56u - index) : (120u - index);
    unsigned char padding[64]{};
    padding[0] = 0x80u;
    Md5Update(ctx, padding, padLen);
    Md5Update(ctx, bits, 8);
    for (unsigned int j = 0; j < 4; ++j)
        StoreLE32(ctx.digest + j * 4, ctx.buf[j]);
}

} // namespace

void MinimalHle::RegisterCoreDllCryptoMedia() {
    auto reg = [this](uint16_t ord, const char* name, auto fn) {
        loader_.RegisterFunction(ord, name, BindApi(fn));
    };

    // CryptoAPI remaining exports. Handles minted by hle_coredll_ext.cpp live in
    // a private table (guest ids 0x73000000+), so handle-bearing calls fail
    // cleanly with ERROR_INVALID_HANDLE rather than passing guest ids to host.
    reg(131, "CryptSetKeyParam", [](GuestCpu& c, U, U, U, U) -> BOOL {
        return CryptoFail(c, ERROR_INVALID_HANDLE);
    });
    reg(132, "CryptGetKeyParam", [](GuestCpu& c, U, U, U, U, U) -> BOOL {
        return CryptoFail(c, ERROR_INVALID_HANDLE);
    });
    reg(133, "CryptExportKey", [](GuestCpu& c, U, U, U, U, U, U) -> BOOL {
        return CryptoFail(c, ERROR_INVALID_HANDLE);
    });
    reg(134, "CryptImportKey", [](GuestCpu& c, U, U, U, U, U, U) -> BOOL {
        return CryptoFail(c, ERROR_INVALID_HANDLE);
    });
    reg(138, "CryptHashSessionKey", [](GuestCpu& c, U, U, U) -> BOOL {
        return CryptoFail(c, ERROR_INVALID_HANDLE);
    });
    reg(141, "CryptSignHashW", [](GuestCpu& c, U, U, U, U, U, U) -> BOOL {
        return CryptoFail(c, ERROR_INVALID_HANDLE);
    });
    reg(142, "CryptVerifySignatureW", [](GuestCpu& c, U, U, U, U, U, U) -> BOOL {
        return CryptoFail(c, ERROR_INVALID_HANDLE);
    });
    reg(144, "CryptGetUserKey", [](GuestCpu& c, U, U, U) -> BOOL {
        return CryptoFail(c, ERROR_INVALID_HANDLE);
    });
    reg(145, "CryptSetProviderW", [this](GuestCpu& c, U nameVa, U provType) -> BOOL {
        const std::wstring name = nameVa ? ReadWide(mem_, nameVa) : std::wstring();
        if (!::CryptSetProviderW(nameVa ? name.c_str() : nullptr, provType))
            return CryptoFail(c);
        return TRUE;
    });
    reg(147, "CryptSetHashParam", [](GuestCpu& c, U, U, U, U) -> BOOL {
        return CryptoFail(c, ERROR_INVALID_HANDLE);
    });
    reg(148, "CryptGetProvParam", [](GuestCpu& c, U, U, U, U, U) -> BOOL {
        return CryptoFail(c, ERROR_INVALID_HANDLE);
    });
    reg(149, "CryptSetProvParam", [](GuestCpu& c, U, U, U, U) -> BOOL {
        return CryptoFail(c, ERROR_INVALID_HANDLE);
    });
    reg(150, "CryptSetProviderExW", [this](GuestCpu& c, U nameVa, U provType, U, U flags) -> BOOL {
        const std::wstring name = nameVa ? ReadWide(mem_, nameVa) : std::wstring();
        if (!::CryptSetProviderExW(nameVa ? name.c_str() : nullptr, provType, nullptr, flags))
            return CryptoFail(c);
        return TRUE;
    });
    reg(151, "CryptGetDefaultProviderW",
        [this](GuestCpu& c, U provType, U, U flags, U nameVa, U sizeVa) -> BOOL {
            if (!sizeVa) return CryptoFail(c, ERROR_INVALID_PARAMETER);
            DWORD size{};
            if (!Get(mem_, sizeVa, size)) return CryptoFail(c, ERROR_NOACCESS);
            if (size > 65536) return CryptoFail(c, ERROR_INVALID_PARAMETER);
            std::vector<wchar_t> buf(static_cast<size_t>(size) / sizeof(wchar_t) + 1, L'\0');
            DWORD hostSize = size;
            if (!::CryptGetDefaultProviderW(provType, nullptr, flags, nameVa ? buf.data() : nullptr,
                                            &hostSize)) {
                const DWORD err = GetLastError();
                if (err == ERROR_MORE_DATA) Put(mem_, sizeVa, hostSize);
                return CryptoFail(c, err);
            }
            if (!Put(mem_, sizeVa, hostSize)) return CryptoFail(c, ERROR_NOACCESS);
            if (nameVa) {
                const DWORD copy = std::min<DWORD>(hostSize, size);
                if (copy && !mem_.WriteBytes(nameVa, buf.data(), copy))
                    return CryptoFail(c, ERROR_NOACCESS);
            }
            return TRUE;
        });
    reg(152, "CryptEnumProviderTypesW",
        [this](GuestCpu& c, U index, U, U flags, U typeVa, U nameVa, U sizeVa) -> BOOL {
            if (!sizeVa) return CryptoFail(c, ERROR_INVALID_PARAMETER);
            DWORD size{};
            if (!Get(mem_, sizeVa, size)) return CryptoFail(c, ERROR_NOACCESS);
            if (size > 65536) return CryptoFail(c, ERROR_INVALID_PARAMETER);
            std::vector<wchar_t> buf(static_cast<size_t>(size) / sizeof(wchar_t) + 1, L'\0');
            DWORD hostSize = size;
            DWORD provType{};
            if (!::CryptEnumProviderTypesW(index, nullptr, flags, &provType,
                                           nameVa ? buf.data() : nullptr, &hostSize)) {
                const DWORD err = GetLastError();
                if (err == ERROR_MORE_DATA) Put(mem_, sizeVa, hostSize);
                return CryptoFail(c, err);
            }
            if (typeVa && !Put(mem_, typeVa, provType)) return CryptoFail(c, ERROR_NOACCESS);
            if (!Put(mem_, sizeVa, hostSize)) return CryptoFail(c, ERROR_NOACCESS);
            if (nameVa) {
                const DWORD copy = std::min<DWORD>(hostSize, size);
                if (copy && !mem_.WriteBytes(nameVa, buf.data(), copy))
                    return CryptoFail(c, ERROR_NOACCESS);
            }
            return TRUE;
        });
    reg(153, "CryptEnumProvidersW",
        [this](GuestCpu& c, U index, U, U flags, U typeVa, U nameVa, U sizeVa) -> BOOL {
            if (!sizeVa) return CryptoFail(c, ERROR_INVALID_PARAMETER);
            DWORD size{};
            if (!Get(mem_, sizeVa, size)) return CryptoFail(c, ERROR_NOACCESS);
            if (size > 65536) return CryptoFail(c, ERROR_INVALID_PARAMETER);
            std::vector<wchar_t> buf(static_cast<size_t>(size) / sizeof(wchar_t) + 1, L'\0');
            DWORD hostSize = size;
            DWORD provType{};
            if (!::CryptEnumProvidersW(index, nullptr, flags, &provType,
                                       nameVa ? buf.data() : nullptr, &hostSize)) {
                const DWORD err = GetLastError();
                if (err == ERROR_MORE_DATA) Put(mem_, sizeVa, hostSize);
                return CryptoFail(c, err);
            }
            if (typeVa && !Put(mem_, typeVa, provType)) return CryptoFail(c, ERROR_NOACCESS);
            if (!Put(mem_, sizeVa, hostSize)) return CryptoFail(c, ERROR_NOACCESS);
            if (nameVa) {
                const DWORD copy = std::min<DWORD>(hostSize, size);
                if (copy && !mem_.WriteBytes(nameVa, buf.data(), copy))
                    return CryptoFail(c, ERROR_NOACCESS);
            }
            return TRUE;
        });
    reg(154, "CryptContextAddRef", [](GuestCpu& c, U, U, U) -> BOOL {
        return CryptoFail(c, ERROR_INVALID_HANDLE);
    });
    reg(1599, "CryptProtectData",
        [this](GuestCpu& c, U inVa, U descVa, U entropyVa, U, U, U flags, U outVa) -> BOOL {
            GuestBlob inBlob{};
            if (!Get(mem_, inVa, inBlob)) return CryptoFail(c, ERROR_NOACCESS);
            std::vector<BYTE> inData;
            if (!ReadGuestBuffer(mem_, inBlob.pbData, inBlob.cbData, inData))
                return CryptoFail(c, ERROR_NOACCESS);
            DATA_BLOB din{inBlob.cbData, inData.empty() ? nullptr : inData.data()};
            std::vector<BYTE> entropyData;
            DATA_BLOB dent{};
            if (entropyVa) {
                GuestBlob eb{};
                if (!Get(mem_, entropyVa, eb)) return CryptoFail(c, ERROR_NOACCESS);
                if (!ReadGuestBuffer(mem_, eb.pbData, eb.cbData, entropyData))
                    return CryptoFail(c, ERROR_NOACCESS);
                dent.cbData = eb.cbData;
                dent.pbData = entropyData.empty() ? nullptr : entropyData.data();
            }
            const std::wstring desc = descVa ? ReadWide(mem_, descVa) : std::wstring();
            DATA_BLOB dout{};
            if (!::CryptProtectData(&din, descVa ? desc.c_str() : nullptr,
                                    entropyVa ? &dent : nullptr, nullptr, nullptr, flags, &dout))
                return CryptoFail(c);
            U bufVa = 0;
            if (dout.cbData) {
                if (dout.cbData > MaxCryptoBuffer) {
                    ::LocalFree(dout.pbData);
                    return CryptoFail(c, ERROR_INVALID_PARAMETER);
                }
                bufVa = heap_.Alloc(dout.cbData);
                if (!bufVa || !mem_.WriteBytes(bufVa, dout.pbData, dout.cbData)) {
                    if (bufVa) heap_.Free(bufVa);
                    ::LocalFree(dout.pbData);
                    return CryptoFail(c, ERROR_NOT_ENOUGH_MEMORY);
                }
            }
            const GuestBlob outBlob{dout.cbData, bufVa};
            ::LocalFree(dout.pbData);
            if (!Put(mem_, outVa, outBlob)) {
                if (bufVa) heap_.Free(bufVa);
                return CryptoFail(c, ERROR_NOACCESS);
            }
            return TRUE;
        });
    reg(1600, "CryptUnprotectData",
        [this](GuestCpu& c, U inVa, U descOutVa, U entropyVa, U, U, U flags, U outVa) -> BOOL {
            GuestBlob inBlob{};
            if (!Get(mem_, inVa, inBlob)) return CryptoFail(c, ERROR_NOACCESS);
            std::vector<BYTE> inData;
            if (!ReadGuestBuffer(mem_, inBlob.pbData, inBlob.cbData, inData))
                return CryptoFail(c, ERROR_NOACCESS);
            DATA_BLOB din{inBlob.cbData, inData.empty() ? nullptr : inData.data()};
            std::vector<BYTE> entropyData;
            DATA_BLOB dent{};
            if (entropyVa) {
                GuestBlob eb{};
                if (!Get(mem_, entropyVa, eb)) return CryptoFail(c, ERROR_NOACCESS);
                if (!ReadGuestBuffer(mem_, eb.pbData, eb.cbData, entropyData))
                    return CryptoFail(c, ERROR_NOACCESS);
                dent.cbData = eb.cbData;
                dent.pbData = entropyData.empty() ? nullptr : entropyData.data();
            }
            LPWSTR hostDesc = nullptr;
            DATA_BLOB dout{};
            if (!::CryptUnprotectData(&din, descOutVa ? &hostDesc : nullptr,
                                      entropyVa ? &dent : nullptr, nullptr, nullptr, flags, &dout))
                return CryptoFail(c);
            U bufVa = 0;
            if (dout.cbData) {
                if (dout.cbData > MaxCryptoBuffer) {
                    if (hostDesc) ::LocalFree(hostDesc);
                    ::LocalFree(dout.pbData);
                    return CryptoFail(c, ERROR_INVALID_PARAMETER);
                }
                bufVa = heap_.Alloc(dout.cbData);
                if (!bufVa || !mem_.WriteBytes(bufVa, dout.pbData, dout.cbData)) {
                    if (bufVa) heap_.Free(bufVa);
                    if (hostDesc) ::LocalFree(hostDesc);
                    ::LocalFree(dout.pbData);
                    return CryptoFail(c, ERROR_NOT_ENOUGH_MEMORY);
                }
            }
            const GuestBlob outBlob{dout.cbData, bufVa};
            ::LocalFree(dout.pbData);
            U descVa = 0;
            if (hostDesc) {
                const size_t bytes = (wcslen(hostDesc) + 1) * sizeof(wchar_t);
                if (bytes <= MaxCryptoBuffer) {
                    descVa = heap_.Alloc(static_cast<U>(bytes));
                    if (!descVa || !mem_.WriteBytes(descVa, hostDesc, bytes)) {
                        if (descVa) heap_.Free(descVa);
                        descVa = 0;
                    }
                }
                ::LocalFree(hostDesc);
            }
            if (!Put(mem_, outVa, outBlob) || (descOutVa && !Put(mem_, descOutVa, descVa))) {
                if (bufVa) heap_.Free(bufVa);
                if (descVa) heap_.Free(descVa);
                return CryptoFail(c, ERROR_NOACCESS);
            }
            return TRUE;
        });

    // WinCE A_SHA* (SHA-1) with the 92-byte A_SHA_CTX.
    reg(1789, "A_SHAInit", [](GuestMemory& m, U ctxVa) {
        if (!ctxVa) return;
        WceShaCtx ctx{};
        ShaInit(ctx);
        m.WriteBytes(ctxVa, &ctx, sizeof ctx);
    });
    reg(1790, "A_SHAUpdate", [](GuestMemory& m, U ctxVa, U dataVa, U len) {
        if (!ctxVa || len > MaxCryptoBuffer) return;
        WceShaCtx ctx{};
        if (!m.ReadBytes(ctxVa, &ctx, sizeof ctx)) return;
        unsigned char chunk[256];
        U off = 0;
        while (off < len) {
            const U n = std::min<U>(len - off, static_cast<U>(sizeof chunk));
            if (!m.ReadBytes(dataVa + off, chunk, n)) break;
            ShaUpdate(ctx, chunk, n);
            off += n;
        }
        m.WriteBytes(ctxVa, &ctx, sizeof ctx);
    });
    reg(1791, "A_SHAFinal", [](GuestMemory& m, U ctxVa, U digestVa) {
        if (!ctxVa) return;
        WceShaCtx ctx{};
        if (!m.ReadBytes(ctxVa, &ctx, sizeof ctx)) return;
        unsigned char digest[20]{};
        ShaFinal(ctx, digest);
        m.WriteBytes(ctxVa, &ctx, sizeof ctx);
        if (digestVa) m.WriteBytes(digestVa, digest, sizeof digest);
    });

    // WinCE MD5* with the 104-byte MD5_CTX.
    reg(1792, "MD5Init", [](GuestMemory& m, U ctxVa) {
        if (!ctxVa) return;
        WceMd5Ctx ctx{};
        Md5Init(ctx);
        m.WriteBytes(ctxVa, &ctx, sizeof ctx);
    });
    reg(1793, "MD5Update", [](GuestMemory& m, U ctxVa, U dataVa, U len) {
        if (!ctxVa || len > MaxCryptoBuffer) return;
        WceMd5Ctx ctx{};
        if (!m.ReadBytes(ctxVa, &ctx, sizeof ctx)) return;
        unsigned char chunk[256];
        U off = 0;
        while (off < len) {
            const U n = std::min<U>(len - off, static_cast<U>(sizeof chunk));
            if (!m.ReadBytes(dataVa + off, chunk, n)) break;
            Md5Update(ctx, chunk, n);
            off += n;
        }
        m.WriteBytes(ctxVa, &ctx, sizeof ctx);
    });
    reg(1794, "MD5Final", [](GuestMemory& m, U ctxVa) {
        if (!ctxVa) return;
        WceMd5Ctx ctx{};
        if (!m.ReadBytes(ctxVa, &ctx, sizeof ctx)) return;
        Md5Final(ctx);
        m.WriteBytes(ctxVa, &ctx, sizeof ctx);
    });

    // ACM (Audio Compression Manager). The 32-bit reference build forwards to
    // msacm32.dll; desktop and WinCE ACM structures differ in pointer layout, so
    // only handle-free queries are serviced here and everything else reports the
    // documented unsupported/invalid-handle result instead of crashing.
    reg(414, "acmDriverAdd", [](GuestCpu&, U, U, U, U, U) -> U { return MMSYSERR_NOTSUPPORTED; });
    reg(415, "acmDriverClose", [](U, U) -> U { return MMSYSERR_INVALHANDLE; });
    reg(416, "acmDriverDetails", [](U, U, U) -> U { return MMSYSERR_NOTSUPPORTED; });
    reg(417, "acmDriverEnum", [](U, U, U) -> U { return MMSYSERR_NOTSUPPORTED; });
    reg(418, "acmDriverID", [](U, U, U) -> U { return MMSYSERR_NOTSUPPORTED; });
    reg(419, "acmDriverMessage", [](U, U, U, U) -> U { return MMSYSERR_NOTSUPPORTED; });
    reg(420, "acmDriverOpen", [](U, U, U) -> U { return MMSYSERR_NOTSUPPORTED; });
    reg(421, "acmDriverPriority", [](U, U, U) -> U { return MMSYSERR_NOTSUPPORTED; });
    reg(422, "acmDriverRemove", [](U, U) -> U { return MMSYSERR_NOTSUPPORTED; });
    reg(423, "acmFilterChoose", [](U) -> U { return MMSYSERR_NOTSUPPORTED; });
    reg(424, "acmFilterDetails", [](U, U, U) -> U { return MMSYSERR_NOTSUPPORTED; });
    reg(425, "acmFilterEnum", [](U, U, U, U, U) -> U { return MMSYSERR_NOTSUPPORTED; });
    reg(426, "acmFilterTagDetails", [](U, U, U) -> U { return MMSYSERR_NOTSUPPORTED; });
    reg(427, "acmFilterTagEnum", [](U, U, U, U, U) -> U { return MMSYSERR_NOTSUPPORTED; });
    reg(428, "acmFormatChoose", [](U) -> U { return MMSYSERR_NOTSUPPORTED; });
    reg(429, "acmFormatDetails", [](U, U, U) -> U { return MMSYSERR_NOTSUPPORTED; });
    reg(430, "acmFormatEnum", [](U, U, U, U, U) -> U { return MMSYSERR_NOTSUPPORTED; });
    reg(431, "acmFormatSuggest", [](U, U, U, U, U) -> U { return MMSYSERR_NOTSUPPORTED; });
    reg(432, "acmFormatTagDetails", [](U, U, U) -> U { return MMSYSERR_NOTSUPPORTED; });
    reg(433, "acmFormatTagEnum", [](U, U, U, U, U) -> U { return MMSYSERR_NOTSUPPORTED; });
    reg(434, "acmStreamClose", [](U, U) -> U { return MMSYSERR_INVALHANDLE; });
    reg(435, "acmStreamConvert", [](U, U, U) -> U { return MMSYSERR_INVALHANDLE; });
    reg(436, "acmStreamMessage", [](U, U, U, U) -> U { return MMSYSERR_NOTSUPPORTED; });
    reg(437, "acmStreamOpen", [](U, U, U, U, U, U, U, U) -> U { return MMSYSERR_NOTSUPPORTED; });
    reg(438, "acmStreamPrepareHeader", [](U, U, U) -> U { return MMSYSERR_INVALHANDLE; });
    reg(439, "acmStreamReset", [](U, U) -> U { return MMSYSERR_INVALHANDLE; });
    reg(440, "acmStreamSize", [](U, U, U, U) -> U { return MMSYSERR_INVALHANDLE; });
    reg(441, "acmStreamUnprepareHeader", [](U, U, U) -> U { return MMSYSERR_INVALHANDLE; });
    reg(442, "acmGetVersion", []() -> U { return kAcmVersion; });
    reg(443, "acmMetrics", [this](GuestCpu& c, U hao, U metric, U out) -> U {
        if (!out) return MMSYSERR_INVALPARAM;
        if (hao != 0) return MMSYSERR_INVALHANDLE;
        DWORD value{};
        const MMRESULT r = ::acmMetrics(nullptr, metric, &value);
        if (r != MMSYSERR_NOERROR) {
            c.SetLastError(r);
            return static_cast<U>(r);
        }
        if (!mem_.WriteBytes(out, &value, sizeof value)) return MMSYSERR_INVALPARAM;
        return MMSYSERR_NOERROR;
    });

    // WinCE wave input. Device handles are never minted (no microphone is
    // acquired on behalf of the guest), so only the device-independent queries
    // and WAVE_FORMAT_QUERY validation are serviced.
    reg(401, "waveInGetDevCaps", [this](GuestCpu& c, U device, U capsVa, U size) -> U {
        WAVEINCAPSW caps{};
        const MMRESULT r = ::waveInGetDevCapsW(static_cast<UINT_PTR>(device), &caps,
                                               static_cast<UINT>(sizeof caps));
        if (r != MMSYSERR_NOERROR) {
            c.SetLastError(r);
            return static_cast<U>(r);
        }
        const U copy = std::min<U>(size, static_cast<U>(sizeof caps));
        if (capsVa && copy && !mem_.WriteBytes(capsVa, &caps, copy)) return MMSYSERR_INVALPARAM;
        return MMSYSERR_NOERROR;
    });
    reg(402, "waveInGetErrorText", [this](GuestCpu& c, U err, U dstVa, U chars) -> U {
        if (!chars) return MMSYSERR_INVALPARAM;
        std::vector<wchar_t> buf(static_cast<size_t>(std::min<U>(chars, MAXERRORLENGTH)) + 1, L'\0');
        const MMRESULT r = ::waveInGetErrorTextW(err, buf.data(), static_cast<UINT>(buf.size()));
        if (r != MMSYSERR_NOERROR) {
            c.SetLastError(r);
            return static_cast<U>(r);
        }
        const size_t bytes = (wcslen(buf.data()) + 1) * sizeof(wchar_t);
        if (dstVa && !mem_.WriteBytes(dstVa, buf.data(), bytes)) return MMSYSERR_INVALPARAM;
        return MMSYSERR_NOERROR;
    });
    reg(403, "waveInClose", [](U) -> U { return MMSYSERR_INVALHANDLE; });
    reg(404, "waveInPrepareHeader", [](U, U, U) -> U { return MMSYSERR_INVALHANDLE; });
    reg(405, "waveInUnprepareHeader", [](U, U, U) -> U { return MMSYSERR_INVALHANDLE; });
    reg(406, "waveInAddBuffer", [](U, U, U) -> U { return MMSYSERR_INVALHANDLE; });
    reg(407, "waveInStart", [](U) -> U { return MMSYSERR_INVALHANDLE; });
    reg(408, "waveInStop", [](U) -> U { return MMSYSERR_INVALHANDLE; });
    reg(409, "waveInReset", [](U) -> U { return MMSYSERR_INVALHANDLE; });
    reg(410, "waveInGetPosition", [](U, U, U) -> U { return MMSYSERR_INVALHANDLE; });
    reg(411, "waveInGetID", [](U, U) -> U { return MMSYSERR_INVALHANDLE; });
    reg(412, "waveInMessage", [](U, U, U, U) -> U { return MMSYSERR_NOTSUPPORTED; });
    reg(413, "waveInOpen", [this](U, U device, U fmtVa, U, U, U flags) -> U {
        if (!(flags & WAVE_FORMAT_QUERY)) return MMSYSERR_NODRIVER;
        WAVEFORMATEX fmt{};
        constexpr size_t base = offsetof(WAVEFORMATEX, cbSize);
        if (!mem_.ReadBytes(fmtVa, &fmt, base)) return MMSYSERR_INVALPARAM;
        if (fmt.wFormatTag != WAVE_FORMAT_PCM && !mem_.ReadBytes(fmtVa, &fmt, sizeof fmt))
            return MMSYSERR_INVALPARAM;
        std::vector<BYTE> storage(sizeof fmt + fmt.cbSize);
        std::memcpy(storage.data(), &fmt, sizeof fmt);
        if (fmt.cbSize &&
            !mem_.ReadBytes(fmtVa + static_cast<U>(sizeof fmt), storage.data() + sizeof fmt, fmt.cbSize))
            return MMSYSERR_INVALPARAM;
        const auto* wf = reinterpret_cast<const WAVEFORMATEX*>(storage.data());
        const U options = flags & ~static_cast<U>(CALLBACK_TYPEMASK);
        const MMRESULT r =
            ::waveInOpen(nullptr, static_cast<UINT>(device), wf, 0, 0, options);
        return static_cast<U>(r);
    });

    // Mixer. Only the device count and device capabilities can be answered
    // without translating pointer-bearing MIXERLINE/MIXERCONTROL layouts.
    reg(1589, "mixerGetControlDetails", [](U, U, U) -> U { return MMSYSERR_NOTSUPPORTED; });
    reg(1590, "mixerGetID", [](U, U, U) -> U { return MMSYSERR_NOTSUPPORTED; });
    reg(1591, "mixerGetDevCaps", [this](GuestCpu& c, U device, U capsVa, U size) -> U {
        MIXERCAPSW caps{};
        const MMRESULT r = ::mixerGetDevCapsW(static_cast<UINT_PTR>(device), &caps,
                                              static_cast<UINT>(sizeof caps));
        if (r != MMSYSERR_NOERROR) {
            c.SetLastError(r);
            return static_cast<U>(r);
        }
        const U copy = std::min<U>(size, static_cast<U>(sizeof caps));
        if (capsVa && copy && !mem_.WriteBytes(capsVa, &caps, copy)) return MMSYSERR_INVALPARAM;
        return MMSYSERR_NOERROR;
    });
    reg(1592, "mixerGetLineControls", [](U, U, U) -> U { return MMSYSERR_NOTSUPPORTED; });
    reg(1593, "mixerGetLineInfo", [](U, U, U) -> U { return MMSYSERR_NOTSUPPORTED; });
    reg(1594, "mixerGetNumDevs", []() -> U { return static_cast<U>(::mixerGetNumDevs()); });
    reg(1595, "mixerOpen", [](U, U, U, U, U) -> U { return MMSYSERR_NOTSUPPORTED; });
    reg(1596, "mixerMessage", [](U, U, U, U) -> U { return MMSYSERR_NOTSUPPORTED; });
    reg(1597, "mixerSetControlDetails", [](U, U, U) -> U { return MMSYSERR_NOTSUPPORTED; });
    reg(1598, "mixerClose", [](U) -> U { return MMSYSERR_INVALHANDLE; });
}

} // namespace wcecl
