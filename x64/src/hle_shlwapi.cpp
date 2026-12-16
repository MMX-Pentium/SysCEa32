#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include "minimal_hle.h"
#include "abi_marshal.h"
#include "hle_handle.h"
#include "wce_vfs_x64.h"

#include <windows.h>
#include <shlwapi.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cwchar>
#include <cwctype>
#include <memory>
#include <string>
#include <type_traits>
#include <utility>
#include <vector>

namespace wcecl {
namespace {

using U = uint32_t;

constexpr U kS_OK = 0u;
constexpr U kE_NOTIMPL = 0x80004001u;
constexpr U kE_INVALIDARG = 0x80070057u;
constexpr U kE_OUTOFMEMORY = 0x8007000Eu;
constexpr U kE_FAIL = 0x80004005u;

template <class Ch>
std::basic_string<Ch> ReadGuest(GuestMemory& mem, U va, U limit = 0) {
    std::basic_string<Ch> s;
    if (!va) return s;
    if (!limit) limit = 32768;
    for (U i = 0; i < limit; ++i) {
        Ch ch{};
        const U cur = va + U(size_t(i) * sizeof(Ch));
        if (cur < va || !mem.ReadBytes(cur, &ch, sizeof(Ch)) || ch == Ch{}) break;
        s.push_back(ch);
    }
    return s;
}

template <class Ch>
bool WriteGuest(GuestMemory& mem, U va, const std::basic_string<Ch>& s, U cap = 0) {
    if (!va) return false;
    size_t n = s.size();
    if (cap && n >= size_t(cap)) n = size_t(cap) - 1;
    if (n && !mem.WriteBytes(va, s.data(), n * sizeof(Ch))) return false;
    const Ch zero{};
    return mem.WriteBytes(va + U(n * sizeof(Ch)), &zero, sizeof(Ch));
}

std::wstring Widen(const std::string& s, U codePage = CP_ACP) {
    if (s.empty()) return {};
    const int needed = MultiByteToWideChar(codePage, 0, s.data(), int(s.size()), nullptr, 0);
    if (needed <= 0) return {};
    std::wstring out(size_t(needed), L'\0');
    MultiByteToWideChar(codePage, 0, s.data(), int(s.size()), out.data(), needed);
    return out;
}

std::string Narrow(const std::wstring& s, U codePage = CP_ACP) {
    if (s.empty()) return {};
    const int needed = WideCharToMultiByte(codePage, 0, s.data(), int(s.size()), nullptr, 0, nullptr, nullptr);
    if (needed <= 0) return {};
    std::string out(size_t(needed), '\0');
    WideCharToMultiByte(codePage, 0, s.data(), int(s.size()), out.data(), needed, nullptr, nullptr);
    return out;
}

template <class Ch>
U GuestPtr(U base, size_t offset) {
    return base ? base + U(offset * sizeof(Ch)) : 0u;
}

bool IsSep(wchar_t ch) { return ch == L'\\' || ch == L'/'; }

template <class Ch>
int CompareChars(Ch a, Ch b, bool ignoreCase) {
    if (ignoreCase) {
        if constexpr (sizeof(Ch) == 1) {
            a = static_cast<Ch>(tolower(static_cast<unsigned char>(a)));
            b = static_cast<Ch>(tolower(static_cast<unsigned char>(b)));
        } else {
            a = static_cast<Ch>(towlower(static_cast<wint_t>(a)));
            b = static_cast<Ch>(towlower(static_cast<wint_t>(b)));
        }
    }
    using UC = std::conditional_t<sizeof(Ch) == 1, unsigned char, wchar_t>;
    const UC ua = static_cast<UC>(a);
    const UC ub = static_cast<UC>(b);
    return ua < ub ? -1 : ua > ub ? 1 : 0;
}

template <class Ch>
int CompareGuest(GuestMemory& mem, U aVa, U bVa, int count, bool ignoreCase) {
    auto a = ReadGuest<Ch>(mem, aVa);
    auto b = ReadGuest<Ch>(mem, bVa);
    const size_t limit = count < 0 ? size_t(-1) : size_t(count);
    size_t i = 0;
    for (; i < limit; ++i) {
        const Ch ca = i < a.size() ? a[i] : Ch{};
        const Ch cb = i < b.size() ? b[i] : Ch{};
        if (ca == Ch{} && cb == Ch{}) return 0;
        const int d = CompareChars(ca, cb, ignoreCase);
        if (d) return d;
        if (ca == Ch{}) return 0;
    }
    return 0;
}

template <class Ch>
U FindChr(GuestMemory& mem, U va, U match, bool ignoreCase, bool reverse, U endVa) {
    if (!va) return 0;
    auto s = ReadGuest<Ch>(mem, va);
    size_t begin = 0;
    size_t end = s.size();
    if (reverse && endVa) {
        if (endVa < va) return 0;
        const size_t off = size_t(endVa - va) / sizeof(Ch);
        end = std::min(end, off);
    }
    const Ch target = static_cast<Ch>(match);
    if (!reverse) {
        for (size_t i = begin; i <= end; ++i) {
            const Ch c = i < s.size() ? s[i] : Ch{};
            const bool eq = ignoreCase
                ? (c == target || (target == Ch{} && c == Ch{}) ||
                   (c != Ch{} && CompareChars(c, target, true) == 0))
                : c == target;
            if (eq) return GuestPtr<Ch>(va, i);
        }
        return 0;
    }
    for (size_t i = end; i > begin; --i) {
        const size_t idx = i - 1;
        const Ch c = idx < s.size() ? s[idx] : Ch{};
        const bool eq = ignoreCase
            ? (c == target || (c != Ch{} && CompareChars(c, target, true) == 0))
            : c == target;
        if (eq) return GuestPtr<Ch>(va, idx);
    }
    return 0;
}

template <class Ch>
U FindStr(GuestMemory& mem, U firstVa, U searchVa, bool ignoreCase) {
    if (!firstVa || !searchVa) return 0;
    const auto hay = ReadGuest<Ch>(mem, firstVa);
    const auto needle = ReadGuest<Ch>(mem, searchVa);
    if (needle.empty()) return firstVa;
    auto fold = [](const std::basic_string<Ch>& in) {
        std::basic_string<Ch> out;
        out.reserve(in.size());
        for (Ch c : in) {
            if constexpr (sizeof(Ch) == 1)
                out.push_back(static_cast<Ch>(tolower(static_cast<unsigned char>(c))));
            else
                out.push_back(static_cast<Ch>(towlower(static_cast<wint_t>(c))));
        }
        return out;
    };
    if (ignoreCase) {
        const auto h = fold(hay);
        const auto n = fold(needle);
        const size_t pos = h.find(n);
        return pos == std::basic_string<Ch>::npos ? 0u : GuestPtr<Ch>(firstVa, pos);
    }
    const size_t pos = hay.find(needle);
    return pos == std::basic_string<Ch>::npos ? 0u : GuestPtr<Ch>(firstVa, pos);
}

std::wstring JoinRegKey(const std::wstring& parent, const std::wstring& child) {
    if (parent.empty()) return child;
    if (child.empty()) return parent;
    return parent + L"\\" + child;
}

U BoolValue(bool value) { return value ? 1u : 0u; }

template <class Ch>
U TrimImpl(GuestMemory& mem, U va, U trimVa) {
    if (!va) return 0;
    auto s = ReadGuest<Ch>(mem, va);
    std::basic_string<Ch> trim;
    if (trimVa) trim = ReadGuest<Ch>(mem, trimVa);
    auto isTrim = [&](Ch c) {
        if (trim.empty()) {
            if constexpr (sizeof(Ch) == 1)
                return isspace(static_cast<unsigned char>(c)) != 0;
            else
                return iswspace(static_cast<wint_t>(c)) != 0;
        }
        return trim.find(c) != std::basic_string<Ch>::npos;
    };
    const size_t before = s.size();
    while (!s.empty() && isTrim(s.back())) s.pop_back();
    size_t start = 0;
    while (start < s.size() && isTrim(s[start])) ++start;
    s.erase(0, start);
    if (s.size() == before) return 0;
    WriteGuest<Ch>(mem, va, s);
    return 1;
}

template <class Ch, class ParsedHost>
U ParseUrlImpl(GuestMemory& mem, U url, U parsed,
               HRESULT(WINAPI* fn)(const Ch*, ParsedHost*)) {
    constexpr U kParsedUrlBytes = 24;
    if (!url || !parsed) return kE_INVALIDARG;
    U cbSize = 0;
    if (!mem.ReadBytes(parsed, &cbSize, 4)) return kE_INVALIDARG;
    if (cbSize != 0 && cbSize < kParsedUrlBytes) return kE_INVALIDARG;
    auto s = ReadGuest<Ch>(mem, url);
    if (s.empty()) return kE_INVALIDARG;
    ParsedHost host{};
    host.cbSize = static_cast<DWORD>(sizeof(host));
    const HRESULT hr = fn(s.c_str(), &host);
    if (FAILED(hr)) return U(hr);
    size_t suffixOffset = s.size();
    const Ch* base = s.c_str();
    if (host.pszSuffix && host.pszSuffix >= base && host.pszSuffix <= base + s.size())
        suffixOffset = size_t(host.pszSuffix - base);
    const U fields[5] = {
        url,
        U(host.cchProtocol),
        url + U(suffixOffset * sizeof(Ch)),
        U(host.cchSuffix),
        U(host.nScheme),
    };
    for (size_t i = 0; i < 5; ++i) {
        if (!mem.WriteBytes(parsed + 4 + U(i * 4), &fields[i], 4)) return kE_FAIL;
    }
    return U(hr);
}

U StrRetToBufImpl(GuestMemory& mem, U strRet, U pidl, U buf, U cchBuf) {
    if (!strRet || !buf) return kE_INVALIDARG;
    U type = 0;
    if (!mem.ReadBytes(strRet, &type, 4)) return kE_FAIL;
    std::wstring result;
    if (type == 0) {
        U wstr = 0;
        if (!mem.ReadBytes(strRet + 4, &wstr, 4) || !wstr) return kE_FAIL;
        result = ReadGuest<wchar_t>(mem, wstr);
    } else if (type == 1) {
        if (!pidl) return kE_FAIL;
        uint16_t cb = 0;
        U uOffset = 0;
        if (!mem.ReadBytes(pidl, &cb, sizeof(cb)) || !mem.ReadBytes(strRet + 4, &uOffset, 4) ||
            cb < sizeof(cb) || uOffset >= cb)
            return kE_FAIL;
        std::string narrow;
        const U start = pidl + uOffset;
        if (start < pidl) return kE_FAIL;
        const U remaining = U(cb) - uOffset;
        for (U i = 0; i < remaining; ++i) {
            char ch{};
            if (!mem.ReadBytes(start + i, &ch, 1)) return kE_FAIL;
            if (!ch) break;
            narrow.push_back(ch);
        }
        result = Widen(narrow, CP_ACP);
    } else if (type == 2) {
        auto s = ReadGuest<char>(mem, strRet + 4, 260);
        result = Widen(s, CP_ACP);
    } else {
        return kE_FAIL;
    }
    if (result.size() + 1 > size_t(cchBuf)) {
        if (cchBuf > 0 && !WriteGuest<wchar_t>(mem, buf, result, cchBuf)) return kE_FAIL;
        return U(HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER));
    }
    return WriteGuest<wchar_t>(mem, buf, result, cchBuf) ? kS_OK : kE_FAIL;
}

struct GuestVarArgs {
    GuestMemory* mem{};
    AbiSlotReader* slots{};
    U ptr{};
    bool fromMemory{};
    U Next() {
        if (fromMemory) {
            U value{};
            if (!mem || !mem->ReadBytes(ptr, &value, 4)) return 0u;
            ptr += 4;
            return value;
        }
        return slots ? slots->Next() : 0u;
    }
};

template <class Ch>
int FormatGuestArgs(GuestMemory& mem, U outVa, int cap, U fmtVa, GuestVarArgs args) {
    if (!outVa || cap <= 0) return -1;
    auto fmt = ReadGuest<Ch>(mem, fmtVa);
    std::basic_string<Ch> out;
    auto emit = [&](std::basic_string<Ch> piece, int width, bool left, bool zero) {
        if (width > 0 && piece.size() < size_t(width)) {
            const Ch fill = zero ? Ch('0') : Ch(' ');
            if (left)
                piece.append(size_t(width) - piece.size(), fill);
            else
                piece.insert(0, size_t(width) - piece.size(), fill);
        }
        out += piece;
    };
    size_t i = 0;
    while (i < fmt.size()) {
        if (fmt[i] != Ch('%')) {
            out += fmt[i++];
            continue;
        }
        ++i;
        if (i >= fmt.size()) break;
        if (fmt[i] == Ch('%')) {
            out += Ch('%');
            ++i;
            continue;
        }
        std::string flags;
        while (i < fmt.size() && fmt[i] < 128 &&
               strchr("-+ 0#", static_cast<char>(fmt[i])) != nullptr) {
            if (flags.size() < 16) flags += static_cast<char>(fmt[i]);
            ++i;
        }
        int width = 0;
        while (i < fmt.size() && fmt[i] >= Ch('0') && fmt[i] <= Ch('9')) {
            if (width < 100000) width = width * 10 + int(fmt[i] - Ch('0'));
            ++i;
        }
        int precision = -1;
        if (i < fmt.size() && fmt[i] == Ch('.')) {
            ++i;
            precision = 0;
            while (i < fmt.size() && fmt[i] >= Ch('0') && fmt[i] <= Ch('9')) {
                if (precision < 100000) precision = precision * 10 + int(fmt[i] - Ch('0'));
                ++i;
            }
        }
        bool isLong = false;
        bool isLarge = false;
        bool isShort = false;
        if (i < fmt.size() && fmt[i] == Ch('h')) {
            isShort = true;
            ++i;
        } else if (i < fmt.size() && fmt[i] == Ch('l')) {
            isLong = true;
            ++i;
            if (i < fmt.size() && fmt[i] == Ch('l')) {
                isLarge = true;
                ++i;
            }
        } else if (i + 2 < fmt.size() && fmt[i] == Ch('I') && fmt[i + 1] == Ch('6') &&
                   fmt[i + 2] == Ch('4')) {
            isLarge = true;
            i += 3;
        }
        if (i >= fmt.size()) break;
        const Ch spec = fmt[i++];
        if (spec == Ch('s') || spec == Ch('S') || spec == Ch('c') || spec == Ch('C')) {
            const U value = args.Next();
            const bool text = spec == Ch('s') || spec == Ch('S');
            bool wantWide = sizeof(Ch) == 2;
            if (spec == Ch('S') || spec == Ch('C')) wantWide = sizeof(Ch) == 1;
            if (isLong) wantWide = true;
            if (isShort) wantWide = false;
            std::basic_string<Ch> piece;
            if (!value) {
                if (text) {
                    const char* nullText = "(null)";
                    for (size_t k = 0; nullText[k]; ++k) piece += Ch(nullText[k]);
                } else {
                    piece += Ch(' ');
                }
            } else if (text) {
                if (wantWide) {
                    auto s = ReadGuest<wchar_t>(mem, value);
                    if constexpr (sizeof(Ch) == 2)
                        piece = s;
                    else
                        piece = Narrow(s);
                } else {
                    auto s = ReadGuest<char>(mem, value);
                    if constexpr (sizeof(Ch) == 2)
                        piece = Widen(s);
                    else
                        piece = s;
                }
            } else if (wantWide) {
                const wchar_t c = static_cast<wchar_t>(value);
                if constexpr (sizeof(Ch) == 2) {
                    piece += c;
                } else {
                    auto n = Narrow(std::wstring(1, c));
                    if (!n.empty()) piece += n[0];
                }
            } else {
                piece += Ch(static_cast<char>(value));
            }
            if (text && precision >= 0 && piece.size() > size_t(precision))
                piece.resize(size_t(precision));
            emit(std::move(piece), width, flags.find('-') != std::string::npos, false);
            continue;
        }
        if (spec == Ch('n')) {
            (void)args.Next();
            continue;
        }
        if (!(spec == Ch('d') || spec == Ch('i') || spec == Ch('u') || spec == Ch('o') ||
              spec == Ch('x') || spec == Ch('X') || spec == Ch('p') || spec == Ch('f') ||
              spec == Ch('F') || spec == Ch('g') || spec == Ch('G') || spec == Ch('e') ||
              spec == Ch('E'))) {
            out += spec;
            continue;
        }
        Ch conv = spec;
        if (conv == Ch('p')) {
            isLarge = false;
            if (precision < 0) precision = 8;
            conv = Ch('X');
        }
        std::string pattern = "%" + flags;
        if (width > 0) pattern += std::to_string(width);
        if (precision >= 0) pattern += "." + std::to_string(precision);
        const bool floating = conv == Ch('f') || conv == Ch('F') || conv == Ch('g') ||
                              conv == Ch('G') || conv == Ch('e') || conv == Ch('E');
        if (!floating) pattern += "ll";
        pattern += static_cast<char>(conv);
        char hostBuf[512]{};
        int written = -1;
        if (floating) {
            const U lo = args.Next();
            const U hi = args.Next();
            const uint64_t bits = uint64_t(lo) | (uint64_t(hi) << 32);
            double value = 0;
            std::memcpy(&value, &bits, sizeof value);
            written = std::snprintf(hostBuf, sizeof hostBuf, pattern.c_str(), value);
        } else if (conv == Ch('d') || conv == Ch('i')) {
            int64_t value = 0;
            if (isLarge) {
                const U lo = args.Next();
                const U hi = args.Next();
                value = static_cast<int64_t>(uint64_t(lo) | (uint64_t(hi) << 32));
            } else {
                value = static_cast<int32_t>(args.Next());
            }
            written = std::snprintf(hostBuf, sizeof hostBuf, pattern.c_str(),
                                    static_cast<long long>(value));
        } else {
            uint64_t value = 0;
            if (isLarge) {
                const U lo = args.Next();
                const U hi = args.Next();
                value = uint64_t(lo) | (uint64_t(hi) << 32);
            } else {
                value = args.Next();
            }
            written = std::snprintf(hostBuf, sizeof hostBuf, pattern.c_str(),
                                    static_cast<unsigned long long>(value));
        }
        if (written < 0) continue;
        const size_t count = std::min<size_t>(size_t(written), sizeof(hostBuf) - 1);
        for (size_t k = 0; k < count; ++k) out += Ch(hostBuf[k]);
    }
    const size_t maxChars = size_t(cap) - 1;
    const bool truncated = out.size() > maxChars;
    if (truncated) out.resize(maxChars);
    if (!WriteGuest<Ch>(mem, outVa, out, U(cap))) return -1;
    return truncated ? -1 : static_cast<int>(out.size());
}

}  // namespace

void MinimalHle::RegisterShlwapi() {
    const U base = loader_.FindModule(L"shlwapi.dll");
    if (!base) return;
    auto reg = [this, base](uint16_t ordinal, const char* name, auto fn) {
        loader_.RegisterFunction(base, ordinal, name, BindApi(fn));
    };

    reg(29, "IsCharSpaceW", [](U ch) { return BoolValue(iswspace(static_cast<wint_t>(ch)) != 0); });
    reg(30, "IsCharBlankW", [](U ch) { return BoolValue(iswblank(static_cast<wint_t>(ch)) != 0); });
    reg(32, "IsCharCntrlW", [](U ch) { return BoolValue(iswcntrl(static_cast<wint_t>(ch)) != 0); });
    reg(33, "IsCharDigitW", [](U ch) { return BoolValue(iswdigit(static_cast<wint_t>(ch)) != 0); });
    reg(34, "IsCharXDigitW", [](U ch) { return BoolValue(iswxdigit(static_cast<wint_t>(ch)) != 0); });

    reg(59, "StrCatBuffA", [](GuestMemory& mem, U dst, U src, U cch) {
        if (!dst) return 0u;
        auto s = ReadGuest<char>(mem, dst);
        s += ReadGuest<char>(mem, src);
        if (cch > 0 && s.size() >= size_t(cch)) s.resize(size_t(cch) - 1);
        return WriteGuest<char>(mem, dst, s, cch) ? dst : 0u;
    });
    reg(60, "StrCatBuffW", [](GuestMemory& mem, U dst, U src, U cch) {
        if (!dst) return 0u;
        auto s = ReadGuest<wchar_t>(mem, dst);
        s += ReadGuest<wchar_t>(mem, src);
        if (cch > 0 && s.size() >= size_t(cch)) s.resize(size_t(cch) - 1);
        return WriteGuest<wchar_t>(mem, dst, s, cch) ? dst : 0u;
    });
    reg(61, "StrCatW", [](GuestMemory& mem, U dst, U src) {
        if (!dst) return 0u;
        auto s = ReadGuest<wchar_t>(mem, dst);
        s += ReadGuest<wchar_t>(mem, src);
        return WriteGuest<wchar_t>(mem, dst, s) ? dst : 0u;
    });
    reg(62, "StrChrA", [](GuestMemory& mem, U start, U match) {
        return FindChr<char>(mem, start, match, false, false, 0);
    });
    reg(63, "StrChrIW", [](GuestMemory& mem, U start, U match) {
        return FindChr<wchar_t>(mem, start, match, true, false, 0);
    });
    reg(64, "StrChrW", [](GuestMemory& mem, U start, U match) {
        return FindChr<wchar_t>(mem, start, match, false, false, 0);
    });

    reg(65, "StrCmpIW", [](GuestMemory& mem, U a, U b) {
        return CompareGuest<wchar_t>(mem, a, b, -1, true);
    });
    reg(66, "StrCmpNA", [](GuestMemory& mem, U a, U b, U n) {
        return CompareGuest<char>(mem, a, b, n > 0x7fffffffu ? -1 : int(n), false);
    });
    reg(67, "StrCmpNIA", [](GuestMemory& mem, U a, U b, U n) {
        return CompareGuest<char>(mem, a, b, n > 0x7fffffffu ? -1 : int(n), true);
    });
    reg(68, "StrCmpNIW", [](GuestMemory& mem, U a, U b, U n) {
        return CompareGuest<wchar_t>(mem, a, b, n > 0x7fffffffu ? -1 : int(n), false);
    });
    reg(69, "StrCmpNW", [](GuestMemory& mem, U a, U b, U n) {
        return CompareGuest<wchar_t>(mem, a, b, n > 0x7fffffffu ? -1 : int(n), false);
    });
    reg(70, "StrCmpW", [](GuestMemory& mem, U a, U b) {
        return CompareGuest<wchar_t>(mem, a, b, -1, false);
    });
    reg(71, "StrCpyNW", [](GuestMemory& mem, U dst, U src, U cch) {
        if (!dst) return 0u;
        if (cch == 0) return dst;
        auto s = ReadGuest<wchar_t>(mem, src);
        return WriteGuest<wchar_t>(mem, dst, s, cch) ? dst : 0u;
    });
    reg(72, "StrCpyW", [](GuestMemory& mem, U dst, U src) {
        if (!dst) return 0u;
        auto s = ReadGuest<wchar_t>(mem, src);
        return WriteGuest<wchar_t>(mem, dst, s) ? dst : 0u;
    });
    reg(73, "StrDupA", [this](GuestMemory& mem, U src) {
        if (!src) return 0u;
        auto s = ReadGuest<char>(mem, src);
        const U bytes = U((s.size() + 1) * sizeof(char));
        const U va = heap_.Alloc(bytes);
        if (!va) return 0u;
        if (!WriteGuest<char>(mem, va, s)) {
            heap_.Free(va);
            return 0u;
        }
        return va;
    });
    reg(74, "StrDupW", [this](GuestMemory& mem, U src) {
        if (!src) return 0u;
        auto s = ReadGuest<wchar_t>(mem, src);
        const U bytes = U((s.size() + 1) * sizeof(wchar_t));
        const U va = heap_.Alloc(bytes);
        if (!va) return 0u;
        if (!WriteGuest<wchar_t>(mem, va, s)) {
            heap_.Free(va);
            return 0u;
        }
        return va;
    });
    reg(75, "StrFormatByteSizeW", [](GuestMemory& mem, int64_t value, U buf, U cap) {
        if (!buf || cap < 2) return 0u;
        const U bounded = std::min<U>(cap, 4096u);
        std::vector<wchar_t> out(size_t(bounded), L'\0');
        LPWSTR result = ::StrFormatByteSizeW(value, out.data(), bounded);
        if (!result) return 0u;
        std::wstring s(out.data());
        return WriteGuest<wchar_t>(mem, buf, s, bounded) ? buf : 0u;
    });
    reg(76, "StrFromTimeIntervalW", [](GuestMemory& mem, U out, U cch, U ms, int digits) {
        if (!out || cch == 0) return 0;
        const U bounded = std::min<U>(cch, 4096u);
        std::vector<wchar_t> buf(size_t(bounded), L'\0');
        const int result = ::StrFromTimeIntervalW(buf.data(), bounded, ms, digits);
        if (result < 0) return result;
        WriteGuest<wchar_t>(mem, out, std::wstring(buf.data()), bounded);
        return result;
    });
    reg(77, "StrNCatA", [](GuestMemory& mem, U dst, U src, U cchMax) {
        if (!dst) return 0u;
        auto s = ReadGuest<char>(mem, dst);
        auto add = ReadGuest<char>(mem, src);
        if (add.size() > size_t(cchMax)) add.resize(size_t(cchMax));
        s += add;
        return WriteGuest<char>(mem, dst, s) ? dst : 0u;
    });
    reg(78, "StrPBrkW", [](GuestMemory& mem, U str, U set) {
        if (!str) return 0u;
        auto s = ReadGuest<wchar_t>(mem, str);
        auto chars = ReadGuest<wchar_t>(mem, set);
        if (chars.empty()) return 0u;
        for (size_t i = 0; i < s.size(); ++i)
            if (chars.find(s[i]) != std::wstring::npos) return GuestPtr<wchar_t>(str, i);
        return 0u;
    });
    reg(79, "StrRChrA", [](GuestMemory& mem, U start, U end, U match) {
        return FindChr<char>(mem, start, match, false, true, end);
    });
    reg(80, "StrRChrW", [](GuestMemory& mem, U start, U end, U match) {
        return FindChr<wchar_t>(mem, start, match, false, true, end);
    });
    reg(81, "StrRetToBufW", [](GuestMemory& mem, U ret, U pidl, U buf, U cch) {
        return StrRetToBufImpl(mem, ret, pidl, buf, cch);
    });
    reg(82, "StrStrA", [](GuestMemory& mem, U first, U search) {
        return FindStr<char>(mem, first, search, false);
    });
    reg(83, "StrStrIA", [](GuestMemory& mem, U first, U search) {
        return FindStr<char>(mem, first, search, true);
    });
    reg(84, "StrStrIW", [](GuestMemory& mem, U first, U search) {
        return FindStr<wchar_t>(mem, first, search, true);
    });
    reg(85, "StrStrW", [](GuestMemory& mem, U first, U search) {
        return FindStr<wchar_t>(mem, first, search, false);
    });
    reg(86, "StrToIntA", [](GuestMemory& mem, U src) {
        auto s = ReadGuest<char>(mem, src);
        return int(std::strtol(s.c_str(), nullptr, 0));
    });
    reg(87, "StrToIntW", [](GuestMemory& mem, U src) {
        auto s = ReadGuest<wchar_t>(mem, src);
        return int(std::wcstol(s.c_str(), nullptr, 0));
    });
    reg(88, "StrTrimW", [](GuestMemory& mem, U str, U trim) {
        return TrimImpl<wchar_t>(mem, str, trim);
    });
    reg(151, "StrCmpNCA", [](GuestMemory& mem, U a, U b, U n) {
        return CompareGuest<char>(mem, a, b, n > 0x7fffffffu ? -1 : int(n), false);
    });
    reg(153, "StrCmpNICA", [](GuestMemory& mem, U a, U b, U n) {
        return CompareGuest<char>(mem, a, b, n > 0x7fffffffu ? -1 : int(n), true);
    });
    reg(154, "StrCmpNICW", [](GuestMemory& mem, U a, U b, U n) {
        return CompareGuest<wchar_t>(mem, a, b, n > 0x7fffffffu ? -1 : int(n), true);
    });
    reg(155, "StrCmpCA", [](GuestMemory& mem, U a, U b) {
        return CompareGuest<char>(mem, a, b, -1, false);
    });
    reg(156, "StrCmpCW", [](GuestMemory& mem, U a, U b) {
        return CompareGuest<wchar_t>(mem, a, b, -1, false);
    });
    reg(158, "StrCmpICW", [](GuestMemory& mem, U a, U b) {
        return CompareGuest<wchar_t>(mem, a, b, -1, true);
    });
    auto mapHostPtr = [](U va, const void* base, size_t bytes, const void* ret, size_t elemSize) -> U {
        if (!va || !ret || !base) return 0u;
        const uintptr_t b = reinterpret_cast<uintptr_t>(base);
        const uintptr_t e = b + bytes;
        const uintptr_t r = reinterpret_cast<uintptr_t>(ret);
        if (r < b || r > e) return 0u;
        return va + U((r - b) / elemSize * elemSize);
    };

    auto pathPtrW = [mapHostPtr](GuestMemory& mem, U va, auto fn) -> U {
        if (!va) return 0u;
        auto s = ReadGuest<wchar_t>(mem, va);
        const void* ret = reinterpret_cast<const void*>(fn(s.c_str()));
        return mapHostPtr(va, s.c_str(), s.size() * sizeof(wchar_t), ret, sizeof(wchar_t));
    };
    auto pathPtrA = [mapHostPtr](GuestMemory& mem, U va, auto fn) -> U {
        if (!va) return 0u;
        auto s = ReadGuest<char>(mem, va);
        const void* ret = reinterpret_cast<const void*>(fn(s.c_str()));
        return mapHostPtr(va, s.c_str(), s.size(), ret, sizeof(char));
    };

    auto mutatePtrW = [](GuestMemory& mem, U va, auto fn) -> U {
        if (!va) return 0u;
        auto s = ReadGuest<wchar_t>(mem, va);
        std::vector<wchar_t> buf(s.size() + 8, L'\0');
        std::copy(s.begin(), s.end(), buf.begin());
        wchar_t* ret = fn(buf.data());
        if (!ret) return 0u;
        const uintptr_t b = reinterpret_cast<uintptr_t>(buf.data());
        const uintptr_t e = b + (buf.size() - 1) * sizeof(wchar_t);
        const uintptr_t r = reinterpret_cast<uintptr_t>(ret);
        if (r < b || r > e) return 0u;
        WriteGuest<wchar_t>(mem, va, std::wstring(buf.data()));
        return va + U((r - b) / sizeof(wchar_t) * sizeof(wchar_t));
    };
    auto mutatePtrA = [](GuestMemory& mem, U va, auto fn) -> U {
        if (!va) return 0u;
        auto s = ReadGuest<char>(mem, va);
        std::vector<char> buf(s.size() + 8, '\0');
        std::copy(s.begin(), s.end(), buf.begin());
        char* ret = fn(buf.data());
        if (!ret) return 0u;
        const uintptr_t b = reinterpret_cast<uintptr_t>(buf.data());
        const uintptr_t e = b + (buf.size() - 1);
        const uintptr_t r = reinterpret_cast<uintptr_t>(ret);
        if (r < b || r > e) return 0u;
        WriteGuest<char>(mem, va, std::string(buf.data()));
        return va + U(r - b);
    };
    auto mutateBoolW = [](GuestMemory& mem, U va, auto fn) -> U {
        if (!va) return 0u;
        auto s = ReadGuest<wchar_t>(mem, va);
        std::vector<wchar_t> buf(s.size() + 8, L'\0');
        std::copy(s.begin(), s.end(), buf.begin());
        const int result = fn(buf.data());
        WriteGuest<wchar_t>(mem, va, std::wstring(buf.data()));
        return U(result);
    };
    auto mutateBoolA = [](GuestMemory& mem, U va, auto fn) -> U {
        if (!va) return 0u;
        auto s = ReadGuest<char>(mem, va);
        std::vector<char> buf(s.size() + 8, '\0');
        std::copy(s.begin(), s.end(), buf.begin());
        const int result = fn(buf.data());
        WriteGuest<char>(mem, va, std::string(buf.data()));
        return U(result);
    };
    auto mutateVoidW = [](GuestMemory& mem, U va, auto fn) {
        if (!va) return;
        auto s = ReadGuest<wchar_t>(mem, va);
        std::vector<wchar_t> buf(s.size() + 8, L'\0');
        std::copy(s.begin(), s.end(), buf.begin());
        fn(buf.data());
        WriteGuest<wchar_t>(mem, va, std::wstring(buf.data()));
    };

    reg(3, "PathAddBackslashW", [mutatePtrW](GuestMemory& mem, U path) {
        return mutatePtrW(mem, path, [](LPWSTR p) { return ::PathAddBackslashW(p); });
    });
    reg(4, "PathCanonicalizeW", [](GuestMemory& mem, U dst, U src) {
        if (!dst) return 0u;
        auto s = ReadGuest<wchar_t>(mem, src);
        std::vector<wchar_t> out(std::max<size_t>(1024, s.size() + 300), L'\0');
        if (!::PathCanonicalizeW(out.data(), s.c_str())) return 0u;
        return WriteGuest<wchar_t>(mem, dst, std::wstring(out.data())) ? 1u : 0u;
    });
    reg(5, "PathCombineW", [](GuestMemory& mem, U dst, U dir, U file) {
        if (!dst) return 0u;
        auto d = ReadGuest<wchar_t>(mem, dir);
        auto f = ReadGuest<wchar_t>(mem, file);
        std::vector<wchar_t> out(std::max<size_t>(1024, d.size() + f.size() + 8), L'\0');
        LPWSTR result = ::PathCombineW(out.data(), d.empty() ? nullptr : d.c_str(),
                                       f.empty() ? nullptr : f.c_str());
        if (!result) return 0u;
        return WriteGuest<wchar_t>(mem, dst, std::wstring(out.data())) ? dst : 0u;
    });
    reg(6, "PathCommonPrefixW", [](GuestMemory& mem, U f1, U f2, U ach) {
        auto a = ReadGuest<wchar_t>(mem, f1);
        auto b = ReadGuest<wchar_t>(mem, f2);
        std::vector<wchar_t> out(std::max<size_t>(1024, std::max(a.size(), b.size()) + 8), L'\0');
        const int result = ::PathCommonPrefixW(a.c_str(), b.c_str(), out.data());
        if (ach) WriteGuest<wchar_t>(mem, ach, std::wstring(out.data(), size_t(std::max(result, 0))));
        return result;
    });
    reg(7, "PathCreateFromUrlA", [](GuestMemory& mem, U url, U path, U pcch, U flags) {
        if (!pcch) return kE_INVALIDARG;
        U cap{};
        if (!mem.ReadBytes(pcch, &cap, 4)) return kE_INVALIDARG;
        auto s = ReadGuest<char>(mem, url);
        const U bounded = std::min<U>(cap ? cap : 4096u, 32768u);
        std::vector<char> buf(size_t(bounded) + 2, '\0');
        DWORD cch = bounded;
        const HRESULT hr = ::PathCreateFromUrlA(s.c_str(), buf.data(), &cch, flags);
        mem.WriteBytes(pcch, &cch, 4);
        if (hr == S_OK && path && cap > 0) WriteGuest<char>(mem, path, std::string(buf.data()), cap);
        return U(hr);
    });
    reg(8, "PathCreateFromUrlW", [](GuestMemory& mem, U url, U path, U pcch, U flags) {
        if (!pcch) return kE_INVALIDARG;
        U cap{};
        if (!mem.ReadBytes(pcch, &cap, 4)) return kE_INVALIDARG;
        auto s = ReadGuest<wchar_t>(mem, url);
        const U bounded = std::min<U>(cap ? cap : 4096u, 32768u);
        std::vector<wchar_t> buf(size_t(bounded) + 2, L'\0');
        DWORD cch = bounded;
        const HRESULT hr = ::PathCreateFromUrlW(s.c_str(), buf.data(), &cch, flags);
        mem.WriteBytes(pcch, &cch, 4);
        if (hr == S_OK && path && cap > 0) WriteGuest<wchar_t>(mem, path, std::wstring(buf.data()), cap);
        return U(hr);
    });
    reg(9, "PathFileExistsA", [this](GuestMemory& mem, U path) {
        if (!path) return 0u;
        auto s = ReadGuest<char>(mem, path);
        if (s.empty()) return 0u;
        auto w = Widen(s);
        if (w.empty()) return 0u;
        auto resolved = Vfs().Resolve(w, VfsIntent::Lookup);
        auto host = resolved.win32Error == ERROR_SUCCESS ? resolved.hostPath : std::wstring{};
        if (host.empty()) host = w;
        return BoolValue(::GetFileAttributesW(host.c_str()) != INVALID_FILE_ATTRIBUTES);
    });
    reg(10, "PathFileExistsW", [this](GuestMemory& mem, U path) {
        if (!path) return 0u;
        auto s = ReadGuest<wchar_t>(mem, path);
        if (s.empty()) return 0u;
        auto host = Path(path, false);
        if (host.empty()) host = s;
        return BoolValue(::GetFileAttributesW(host.c_str()) != INVALID_FILE_ATTRIBUTES);
    });
    reg(11, "PathFindExtensionA", [pathPtrA](GuestMemory& mem, U path) {
        return pathPtrA(mem, path, [](LPCSTR p) { return ::PathFindExtensionA(p); });
    });
    reg(12, "PathFindExtensionW", [pathPtrW](GuestMemory& mem, U path) {
        return pathPtrW(mem, path, [](LPCWSTR p) { return ::PathFindExtensionW(p); });
    });
    reg(14, "PathFindFileNameW", [pathPtrW](GuestMemory& mem, U path) {
        return pathPtrW(mem, path, [](LPCWSTR p) { return ::PathFindFileNameW(p); });
    });
    reg(16, "PathGetArgsW", [pathPtrW](GuestMemory& mem, U path) {
        return pathPtrW(mem, path, [](LPCWSTR p) { return ::PathGetArgsW(p); });
    });
    reg(17, "PathIsUNCServerA", [](GuestMemory& mem, U path) {
        if (!path) return 0u;
        auto s = Widen(ReadGuest<char>(mem, path));
        if (s.size() < 3 || !IsSep(s[0]) || !IsSep(s[1])) return 0u;
        size_t i = 2;
        while (i < s.size() && !IsSep(s[i])) ++i;
        while (i < s.size() && IsSep(s[i])) ++i;
        return BoolValue(i >= s.size());
    });
    reg(18, "PathIsUNCW", [](GuestMemory& mem, U path) {
        if (!path) return 0u;
        auto s = ReadGuest<wchar_t>(mem, path);
        return BoolValue(s.size() >= 2 && IsSep(s[0]) && IsSep(s[1]));
    });
    reg(19, "PathIsURLW", [](GuestMemory& mem, U path) {
        if (!path) return 0u;
        auto s = ReadGuest<wchar_t>(mem, path);
        return BoolValue(::PathIsURLW(s.c_str()) != FALSE);
    });
    reg(20, "PathQuoteSpacesW", [mutateBoolW](GuestMemory& mem, U path) {
        return mutateBoolW(mem, path, [](LPWSTR p) { return ::PathQuoteSpacesW(p) ? 1 : 0; });
    });
    reg(21, "PathRemoveArgsW", [mutateVoidW](GuestMemory& mem, U path) {
        mutateVoidW(mem, path, [](LPWSTR p) { ::PathRemoveArgsW(p); });
    });
    reg(22, "PathRemoveBackslashA", [mutatePtrA](GuestMemory& mem, U path) {
        return mutatePtrA(mem, path, [](LPSTR p) { return ::PathRemoveBackslashA(p); });
    });
    reg(23, "PathRemoveBackslashW", [mutatePtrW](GuestMemory& mem, U path) {
        return mutatePtrW(mem, path, [](LPWSTR p) { return ::PathRemoveBackslashW(p); });
    });
    reg(25, "PathRemoveExtensionW", [mutateVoidW](GuestMemory& mem, U path) {
        mutateVoidW(mem, path, [](LPWSTR p) { ::PathRemoveExtensionW(p); });
    });
    reg(26, "PathRemoveFileSpecA", [mutateBoolA](GuestMemory& mem, U path) {
        return mutateBoolA(mem, path, [](LPSTR p) { return ::PathRemoveFileSpecA(p) ? 1 : 0; });
    });
    reg(27, "PathRemoveFileSpecW", [mutateBoolW](GuestMemory& mem, U path) {
        return mutateBoolW(mem, path, [](LPWSTR p) { return ::PathRemoveFileSpecW(p) ? 1 : 0; });
    });
    reg(28, "PathRenameExtensionW", [](GuestMemory& mem, U path, U ext) {
        if (!path) return 0u;
        auto s = ReadGuest<wchar_t>(mem, path);
        auto e = ReadGuest<wchar_t>(mem, ext);
        std::vector<wchar_t> buf(s.size() + e.size() + 8, L'\0');
        std::copy(s.begin(), s.end(), buf.begin());
        const BOOL ok = ::PathRenameExtensionW(buf.data(), e.c_str());
        WriteGuest<wchar_t>(mem, path, std::wstring(buf.data()));
        return BoolValue(ok != FALSE);
    });
    reg(31, "PathUndecorateW", [mutateVoidW](GuestMemory& mem, U path) {
        mutateVoidW(mem, path, [](LPWSTR p) { ::PathUndecorateW(p); });
    });
    reg(35, "PathUnquoteSpacesW", [mutateVoidW](GuestMemory& mem, U path) {
        mutateVoidW(mem, path, [](LPWSTR p) { ::PathUnquoteSpacesW(p); });
    });
    reg(1, "ParseURLA", [](GuestMemory& mem, U url, U parsed) {
        return ParseUrlImpl<char>(mem, url, parsed, &::ParseURLA);
    });
    reg(2, "ParseURLW", [](GuestMemory& mem, U url, U parsed) {
        return ParseUrlImpl<wchar_t>(mem, url, parsed, &::ParseURLW);
    });

    reg(90, "UrlApplySchemeW", [](GuestMemory& mem, U in, U out, U pcch, U flags) {
        if (!pcch) return kE_INVALIDARG;
        U cap{};
        if (!mem.ReadBytes(pcch, &cap, 4)) return kE_INVALIDARG;
        auto s = ReadGuest<wchar_t>(mem, in);
        const U bounded = std::min<U>(cap ? cap : 4096u, 32768u);
        std::vector<wchar_t> buf(size_t(bounded) + 2, L'\0');
        DWORD cch = bounded;
        const HRESULT hr = ::UrlApplySchemeW(s.c_str(), buf.data(), &cch, flags);
        mem.WriteBytes(pcch, &cch, 4);
        if (hr == S_OK && out && cap > 0) WriteGuest<wchar_t>(mem, out, std::wstring(buf.data()), cap);
        return U(hr);
    });
    reg(91, "UrlCanonicalizeA", [](GuestMemory& mem, U url, U out, U pcch, U flags) {
        if (!pcch) return kE_INVALIDARG;
        U cap{};
        if (!mem.ReadBytes(pcch, &cap, 4)) return kE_INVALIDARG;
        auto s = ReadGuest<char>(mem, url);
        const U bounded = std::min<U>(cap ? cap : 4096u, 32768u);
        std::vector<char> buf(size_t(bounded) + 2, '\0');
        DWORD cch = bounded;
        const HRESULT hr = ::UrlCanonicalizeA(s.c_str(), buf.data(), &cch, flags);
        mem.WriteBytes(pcch, &cch, 4);
        if (hr == S_OK && out && cap > 0) WriteGuest<char>(mem, out, std::string(buf.data()), cap);
        return U(hr);
    });
    reg(92, "UrlCanonicalizeW", [](GuestMemory& mem, U url, U out, U pcch, U flags) {
        if (!pcch) return kE_INVALIDARG;
        U cap{};
        if (!mem.ReadBytes(pcch, &cap, 4)) return kE_INVALIDARG;
        auto s = ReadGuest<wchar_t>(mem, url);
        const U bounded = std::min<U>(cap ? cap : 4096u, 32768u);
        std::vector<wchar_t> buf(size_t(bounded) + 2, L'\0');
        DWORD cch = bounded;
        const HRESULT hr = ::UrlCanonicalizeW(s.c_str(), buf.data(), &cch, flags);
        mem.WriteBytes(pcch, &cch, 4);
        if (hr == S_OK && out && cap > 0) WriteGuest<wchar_t>(mem, out, std::wstring(buf.data()), cap);
        return U(hr);
    });
    reg(93, "UrlCombineA", [](GuestMemory& mem, U baseVa, U relVa, U out, U pcch, U flags) {
        if (!pcch) return kE_INVALIDARG;
        U cap{};
        if (!mem.ReadBytes(pcch, &cap, 4)) return kE_INVALIDARG;
        auto b = ReadGuest<char>(mem, baseVa);
        auto r = ReadGuest<char>(mem, relVa);
        const U bounded = std::min<U>(cap ? cap : 4096u, 32768u);
        std::vector<char> buf(size_t(bounded) + 2, '\0');
        DWORD cch = bounded;
        const HRESULT hr = ::UrlCombineA(b.c_str(), r.c_str(), buf.data(), &cch, flags);
        mem.WriteBytes(pcch, &cch, 4);
        if (hr == S_OK && out && cap > 0) WriteGuest<char>(mem, out, std::string(buf.data()), cap);
        return U(hr);
    });
    reg(94, "UrlCombineW", [](GuestMemory& mem, U baseVa, U relVa, U out, U pcch, U flags) {
        if (!pcch) return kE_INVALIDARG;
        U cap{};
        if (!mem.ReadBytes(pcch, &cap, 4)) return kE_INVALIDARG;
        auto b = ReadGuest<wchar_t>(mem, baseVa);
        auto r = ReadGuest<wchar_t>(mem, relVa);
        const U bounded = std::min<U>(cap ? cap : 4096u, 32768u);
        std::vector<wchar_t> buf(size_t(bounded) + 2, L'\0');
        DWORD cch = bounded;
        const HRESULT hr = ::UrlCombineW(b.c_str(), r.c_str(), buf.data(), &cch, flags);
        mem.WriteBytes(pcch, &cch, 4);
        if (hr == S_OK && out && cap > 0) WriteGuest<wchar_t>(mem, out, std::wstring(buf.data()), cap);
        return U(hr);
    });
    reg(95, "UrlCompareW", [](GuestMemory& mem, U aVa, U bVa, U ignoreSlash) {
        auto a = ReadGuest<wchar_t>(mem, aVa);
        auto b = ReadGuest<wchar_t>(mem, bVa);
        if (ignoreSlash) {
            while (a.size() > 1 && a.back() == L'/') a.pop_back();
            while (b.size() > 1 && b.back() == L'/') b.pop_back();
        }
        const int r = _wcsicmp(a.c_str(), b.c_str());
        return r < 0 ? -1 : r > 0 ? 1 : 0;
    });
    reg(96, "UrlCreateFromPathW", [](GuestMemory& mem, U path, U url, U pcch, U flags) {
        if (!pcch) return kE_INVALIDARG;
        U cap{};
        if (!mem.ReadBytes(pcch, &cap, 4)) return kE_INVALIDARG;
        auto s = ReadGuest<wchar_t>(mem, path);
        const U bounded = std::min<U>(cap ? cap : 4096u, 32768u);
        std::vector<wchar_t> buf(size_t(bounded) + 2, L'\0');
        DWORD cch = bounded;
        const HRESULT hr = ::UrlCreateFromPathW(s.c_str(), buf.data(), &cch, flags);
        mem.WriteBytes(pcch, &cch, 4);
        if (hr == S_OK && url && cap > 0) WriteGuest<wchar_t>(mem, url, std::wstring(buf.data()), cap);
        return U(hr);
    });
    reg(97, "UrlEscapeW", [](GuestMemory& mem, U url, U out, U pcch, U flags) {
        if (!pcch) return kE_INVALIDARG;
        U cap{};
        if (!mem.ReadBytes(pcch, &cap, 4)) return kE_INVALIDARG;
        auto s = ReadGuest<wchar_t>(mem, url);
        const U bounded = std::min<U>(cap ? cap : 4096u, 32768u);
        std::vector<wchar_t> buf(size_t(bounded) + 2, L'\0');
        DWORD cch = bounded;
        const HRESULT hr = ::UrlEscapeW(s.c_str(), buf.data(), &cch, flags);
        mem.WriteBytes(pcch, &cch, 4);
        if (hr == S_OK && out && cap > 0) WriteGuest<wchar_t>(mem, out, std::wstring(buf.data()), cap);
        return U(hr);
    });
    reg(98, "UrlGetLocationA", [mapHostPtr](GuestMemory& mem, U url) {
        if (!url) return 0u;
        auto s = ReadGuest<char>(mem, url);
        const void* ret = reinterpret_cast<const void*>(::UrlGetLocationA(s.c_str()));
        return mapHostPtr(url, s.c_str(), s.size(), ret, sizeof(char));
    });
    reg(99, "UrlGetLocationW", [mapHostPtr](GuestMemory& mem, U url) {
        if (!url) return 0u;
        auto s = ReadGuest<wchar_t>(mem, url);
        const void* ret = reinterpret_cast<const void*>(::UrlGetLocationW(s.c_str()));
        return mapHostPtr(url, s.c_str(), s.size() * sizeof(wchar_t), ret, sizeof(wchar_t));
    });
    reg(100, "UrlGetPartW", [](GuestMemory& mem, U in, U out, U pcch, U part, U flags) {
        if (!pcch) return kE_INVALIDARG;
        U cap{};
        if (!mem.ReadBytes(pcch, &cap, 4)) return kE_INVALIDARG;
        auto s = ReadGuest<wchar_t>(mem, in);
        const U bounded = std::min<U>(cap ? cap : 4096u, 32768u);
        std::vector<wchar_t> buf(size_t(bounded) + 2, L'\0');
        DWORD cch = bounded;
        const HRESULT hr = ::UrlGetPartW(s.c_str(), buf.data(), &cch, part, flags);
        mem.WriteBytes(pcch, &cch, 4);
        if (hr == S_OK && out && cap > 0) WriteGuest<wchar_t>(mem, out, std::wstring(buf.data()), cap);
        return U(hr);
    });
    reg(101, "UrlIsNoHistoryW", [](GuestMemory& mem, U url) {
        auto s = ReadGuest<wchar_t>(mem, url);
        return BoolValue(::UrlIsW(s.c_str(), URLIS_NOHISTORY) != FALSE);
    });
    reg(102, "UrlIsOpaqueW", [](GuestMemory& mem, U url) {
        auto s = ReadGuest<wchar_t>(mem, url);
        return BoolValue(::UrlIsW(s.c_str(), URLIS_OPAQUE) != FALSE);
    });
    reg(103, "UrlIsW", [](GuestMemory& mem, U url, U kind) {
        auto s = ReadGuest<wchar_t>(mem, url);
        return BoolValue(::UrlIsW(s.c_str(), static_cast<URLIS>(kind)) != FALSE);
    });
    reg(104, "UrlUnescapeA", [](GuestMemory& mem, U url, U out, U pcch, U flags) {
        if (!url) return kE_INVALIDARG;
        auto s = ReadGuest<char>(mem, url);
        std::vector<char> input(s.size() + 2, '\0');
        std::copy(s.begin(), s.end(), input.begin());
        U cap{};
        if (pcch && !mem.ReadBytes(pcch, &cap, 4)) return kE_INVALIDARG;
        if (!out && !pcch) {
            const HRESULT hr = ::UrlUnescapeA(input.data(), nullptr, nullptr, flags);
            if (hr == S_OK) WriteGuest<char>(mem, url, std::string(input.data()));
            return U(hr);
        }
        const U bounded = std::min<U>(cap ? cap : 4096u, 32768u);
        std::vector<char> buf(size_t(bounded) + 2, '\0');
        DWORD cch = bounded;
        const HRESULT hr = ::UrlUnescapeA(input.data(), buf.data(), &cch, flags);
        if (pcch) mem.WriteBytes(pcch, &cch, 4);
        if (hr == S_OK) {
            if (out && cap > 0) WriteGuest<char>(mem, out, std::string(buf.data()), cap);
            else if (!out) WriteGuest<char>(mem, url, std::string(buf.data()));
        }
        return U(hr);
    });
    reg(105, "UrlUnescapeW", [](GuestMemory& mem, U url, U out, U pcch, U flags) {
        if (!url) return kE_INVALIDARG;
        auto s = ReadGuest<wchar_t>(mem, url);
        std::vector<wchar_t> input(s.size() + 2, L'\0');
        std::copy(s.begin(), s.end(), input.begin());
        U cap{};
        if (pcch && !mem.ReadBytes(pcch, &cap, 4)) return kE_INVALIDARG;
        if (!out && !pcch) {
            const HRESULT hr = ::UrlUnescapeW(input.data(), nullptr, nullptr, flags);
            if (hr == S_OK) WriteGuest<wchar_t>(mem, url, std::wstring(input.data()));
            return U(hr);
        }
        const U bounded = std::min<U>(cap ? cap : 4096u, 32768u);
        std::vector<wchar_t> buf(size_t(bounded) + 2, L'\0');
        DWORD cch = bounded;
        const HRESULT hr = ::UrlUnescapeW(input.data(), buf.data(), &cch, flags);
        if (pcch) mem.WriteBytes(pcch, &cch, 4);
        if (hr == S_OK) {
            if (out && cap > 0) WriteGuest<wchar_t>(mem, out, std::wstring(buf.data()), cap);
            else if (!out) WriteGuest<wchar_t>(mem, url, std::wstring(buf.data()));
        }
        return U(hr);
    });
    reg(462, "UrlFixupW", [](GuestMemory& mem, U in, U out, U cchMax) {
        if (!out || cchMax == 0) return kE_INVALIDARG;
        auto s = ReadGuest<wchar_t>(mem, in);
        return WriteGuest<wchar_t>(mem, out, s, cchMax) ? kS_OK : kE_FAIL;
    });
    reg(480, "UrlCrackW", [](GuestCpu& c, U, U, U, U) {
        c.SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
        return 0u;
    });
    const std::wstring store = L"Software\\WCECL\\VirtualStore\\HKLM";
    auto keyRef = [this, store](U id) -> std::shared_ptr<Handle> {
        if (id >= 0x80000000u && id <= 0x80000003u) {
            auto h = std::make_shared<Handle>(
                reinterpret_cast<HANDLE>(static_cast<intptr_t>(static_cast<int32_t>(id))), Handle::Key);
            h->predefined = true;
            h->is_hklm = id == 0x80000002u;
            if (h->is_hklm &&
                ::RegOpenKeyExW(HKEY_CURRENT_USER, store.c_str(), 0, KEY_READ | KEY_WRITE,
                                &h->overlay) == ERROR_ACCESS_DENIED)
                ::RegOpenKeyExW(HKEY_CURRENT_USER, store.c_str(), 0, KEY_READ, &h->overlay);
            return h;
        }
        auto h = Lookup(id);
        if (!h || h->kind != Handle::Key) return {};
        if (h->is_hklm && !h->overlay) {
            auto path = JoinRegKey(store, h->hklm_subkey);
            if (::RegOpenKeyExW(HKEY_CURRENT_USER, path.c_str(), 0, h->rights, &h->overlay) ==
                ERROR_ACCESS_DENIED)
                ::RegOpenKeyExW(HKEY_CURRENT_USER, path.c_str(), 0, KEY_READ, &h->overlay);
        }
        return h;
    };

    auto openSubHost = [this, keyRef, store](U keyId, const std::wstring& sub, REGSAM rights,
                                             bool create, HKEY* outKey, bool* closeOut) -> LSTATUS {
        if (!outKey || !closeOut) return ERROR_INVALID_PARAMETER;
        *outKey = nullptr;
        *closeOut = false;
        auto h = keyRef(keyId);
        if (!h) return ERROR_INVALID_HANDLE;
        HKEY parentKey = nullptr;
        bool closeParent = false;
        if (h->overlay) {
            parentKey = h->overlay;
        } else if (h->is_hklm) {
            const std::wstring path = JoinRegKey(store, h->hklm_subkey);
            if (create) {
                const LSTATUS rc = ::RegCreateKeyExW(HKEY_CURRENT_USER, path.c_str(), 0, nullptr, 0,
                                                     rights, nullptr, &parentKey, nullptr);
                if (rc) return rc;
                closeParent = true;
            } else {
                const LSTATUS rc = ::RegOpenKeyExW(HKEY_CURRENT_USER, path.c_str(), 0, rights, &parentKey);
                if (rc == ERROR_SUCCESS)
                    closeParent = true;
                else {
                    parentKey = h->Native();
                    if (!parentKey) return rc ? rc : ERROR_INVALID_HANDLE;
                }
            }
        } else {
            parentKey = h->Native();
            if (!parentKey) return ERROR_INVALID_HANDLE;
        }
        if (sub.empty()) {
            *outKey = parentKey;
            *closeOut = closeParent;
            return ERROR_SUCCESS;
        }
        HKEY child = nullptr;
        const LSTATUS rc = create
            ? ::RegCreateKeyExW(parentKey, sub.c_str(), 0, nullptr, 0, rights, nullptr, &child, nullptr)
            : ::RegOpenKeyExW(parentKey, sub.c_str(), 0, rights, &child);
        if (closeParent) ::RegCloseKey(parentKey);
        if (rc) return rc;
        *outKey = child;
        *closeOut = true;
        return ERROR_SUCCESS;
    };

    auto openGuestKey = [this, keyRef, store](U id, const std::wstring& sub, REGSAM access, bool create,
                                               U dispVa) -> std::pair<U, LSTATUS> {
        auto parent = keyRef(id);
        if (!parent) return {0u, ERROR_INVALID_HANDLE};
        const REGSAM rights = access ? access : (KEY_READ | KEY_WRITE);
        const bool isHklm = parent->is_hklm;
        const std::wstring fullSub = isHklm ? JoinRegKey(parent->hklm_subkey, sub) : sub;
        HKEY native{};
        HKEY overlay{};
        DWORD disp = REG_OPENED_EXISTING_KEY;
        LSTATUS rc = ERROR_SUCCESS;
        if (sub.empty() && parent->predefined) {
            auto h = std::make_shared<Handle>(parent->Native(), Handle::Key);
            h->predefined = true;
            h->is_hklm = isHklm;
            h->hklm_subkey = parent->hklm_subkey;
            h->rights = rights;
            if (isHklm) {
                const auto path = JoinRegKey(store, fullSub);
                if (::RegOpenKeyExW(HKEY_CURRENT_USER, path.c_str(), 0, rights, &h->overlay) ==
                    ERROR_ACCESS_DENIED)
                    ::RegOpenKeyExW(HKEY_CURRENT_USER, path.c_str(), 0, KEY_READ, &h->overlay);
            }
            const U gid = Insert(h);
            if (dispVa) mem_.WriteBytes(dispVa, &disp, 4);
            return {gid, ERROR_SUCCESS};
        }
        if (isHklm) {
            const std::wstring over = JoinRegKey(store, fullSub);
            if (create) {
                rc = ::RegCreateKeyExW(HKEY_CURRENT_USER, over.c_str(), 0, nullptr, 0, rights, nullptr,
                                       &overlay, &disp);
                if (rc == ERROR_SUCCESS)
                    ::RegOpenKeyExW(HKEY_LOCAL_MACHINE, fullSub.c_str(), 0, KEY_READ, &native);
            } else {
                LSTATUS overlayRc = ::RegOpenKeyExW(HKEY_CURRENT_USER, over.c_str(), 0, rights, &overlay);
                if (overlayRc == ERROR_ACCESS_DENIED)
                    overlayRc = ::RegOpenKeyExW(HKEY_CURRENT_USER, over.c_str(), 0, KEY_READ, &overlay);
                if (overlayRc) overlay = nullptr;
                LSTATUS nativeRc = ::RegOpenKeyExW(HKEY_LOCAL_MACHINE, fullSub.c_str(), 0, rights, &native);
                if (nativeRc == ERROR_ACCESS_DENIED)
                    nativeRc = ::RegOpenKeyExW(HKEY_LOCAL_MACHINE, fullSub.c_str(), 0, KEY_READ, &native);
                if (nativeRc) native = nullptr;
                rc = overlayRc && nativeRc ? nativeRc : ERROR_SUCCESS;
            }
        } else {
            HKEY root = parent->Native();
            if (!root) return {0u, ERROR_INVALID_HANDLE};
            if (sub.empty())
                rc = ::RegOpenKeyExW(root, L"", 0, rights, &native);
            else if (create)
                rc = ::RegCreateKeyExW(root, sub.c_str(), 0, nullptr, 0, rights, nullptr, &native, &disp);
            else
                rc = ::RegOpenKeyExW(root, sub.c_str(), 0, rights, &native);
        }
        if (rc) {
            if (overlay) ::RegCloseKey(overlay);
            if (native) ::RegCloseKey(native);
            return {0u, rc};
        }
        auto h = std::make_shared<Handle>(native, Handle::Key);
        h->is_hklm = isHklm;
        h->hklm_subkey = fullSub;
        h->overlay = overlay;
        h->rights = rights;
        const U gid = Insert(h);
        if (dispVa) mem_.WriteBytes(dispVa, &disp, 4);
        return {gid, ERROR_SUCCESS};
    };

    auto openReadLayers = [keyRef, store](U keyId, const std::wstring& sub, REGSAM rights,
                                          HKEY& overlayOut, bool& closeOverlay, HKEY& nativeOut,
                                          bool& closeNative) -> LSTATUS {
        overlayOut = nullptr;
        closeOverlay = false;
        nativeOut = nullptr;
        closeNative = false;
        auto h = keyRef(keyId);
        if (!h) return ERROR_INVALID_HANDLE;
        if (!h->is_hklm) {
            HKEY root = h->Native();
            if (!root) return ERROR_INVALID_HANDLE;
            if (sub.empty()) {
                nativeOut = root;
                return ERROR_SUCCESS;
            }
            HKEY child = nullptr;
            LSTATUS rc = ::RegOpenKeyExW(root, sub.c_str(), 0, rights, &child);
            if (rc == ERROR_ACCESS_DENIED && rights != KEY_READ)
                rc = ::RegOpenKeyExW(root, sub.c_str(), 0, KEY_READ, &child);
            if (rc) return rc;
            nativeOut = child;
            closeNative = true;
            return ERROR_SUCCESS;
        }
        const std::wstring fullSub = JoinRegKey(h->hklm_subkey, sub);
        const std::wstring overPath = JoinRegKey(store, fullSub);
        HKEY overlay = h->overlay;
        HKEY native = h->Native();
        bool ownOverlay = false;
        bool ownNative = false;
        LSTATUS overlayRc = ERROR_SUCCESS;
        LSTATUS nativeRc = ERROR_SUCCESS;
        if (overlay) {
            if (!sub.empty()) {
                HKEY child = nullptr;
                LSTATUS rc = ::RegOpenKeyExW(overlay, sub.c_str(), 0, rights, &child);
                if (rc == ERROR_ACCESS_DENIED && rights != KEY_READ)
                    rc = ::RegOpenKeyExW(overlay, sub.c_str(), 0, KEY_READ, &child);
                if (rc == ERROR_SUCCESS) {
                    overlay = child;
                    ownOverlay = true;
                } else {
                    overlay = nullptr;
                    overlayRc = rc;
                }
            }
        } else {
            LSTATUS rc = ::RegOpenKeyExW(HKEY_CURRENT_USER, overPath.c_str(), 0, rights, &overlay);
            if (rc == ERROR_ACCESS_DENIED && rights != KEY_READ)
                rc = ::RegOpenKeyExW(HKEY_CURRENT_USER, overPath.c_str(), 0, KEY_READ, &overlay);
            if (rc == ERROR_SUCCESS) {
                ownOverlay = true;
            } else {
                overlay = nullptr;
                overlayRc = rc;
            }
        }
        if (native) {
            if (!sub.empty()) {
                HKEY child = nullptr;
                LSTATUS rc = ::RegOpenKeyExW(native, sub.c_str(), 0, rights, &child);
                if (rc == ERROR_ACCESS_DENIED && rights != KEY_READ)
                    rc = ::RegOpenKeyExW(native, sub.c_str(), 0, KEY_READ, &child);
                if (rc == ERROR_SUCCESS) {
                    native = child;
                    ownNative = true;
                } else {
                    native = nullptr;
                    nativeRc = rc;
                }
            }
        } else {
            LSTATUS rc = ::RegOpenKeyExW(HKEY_LOCAL_MACHINE, fullSub.c_str(), 0, rights, &native);
            if (rc == ERROR_ACCESS_DENIED && rights != KEY_READ)
                rc = ::RegOpenKeyExW(HKEY_LOCAL_MACHINE, fullSub.c_str(), 0, KEY_READ, &native);
            if (rc == ERROR_SUCCESS) {
                ownNative = true;
            } else {
                native = nullptr;
                nativeRc = rc;
            }
        }
        if (!overlay && !native) {
            if (nativeRc && nativeRc != ERROR_FILE_NOT_FOUND && nativeRc != ERROR_PATH_NOT_FOUND)
                return nativeRc;
            if (overlayRc && overlayRc != ERROR_FILE_NOT_FOUND && overlayRc != ERROR_PATH_NOT_FOUND)
                return overlayRc;
            return nativeRc ? nativeRc : (overlayRc ? overlayRc : ERROR_FILE_NOT_FOUND);
        }
        overlayOut = overlay;
        closeOverlay = ownOverlay;
        nativeOut = native;
        closeNative = ownNative;
        return ERROR_SUCCESS;
    };

    auto closeReadLayers = [](HKEY overlay, bool closeOverlay, HKEY native, bool closeNative) {
        if (closeOverlay && overlay) ::RegCloseKey(overlay);
        if (closeNative && native) ::RegCloseKey(native);
    };

    auto queryW = [this, openReadLayers, closeReadLayers](
                      U keyId, const std::wstring& sub, const std::wstring& name, U typeVa,
                      U dataVa, U sizeVa) -> LSTATUS {
        HKEY overlay = nullptr;
        HKEY native = nullptr;
        bool closeOverlay = false;
        bool closeNative = false;
        LSTATUS rc = openReadLayers(keyId, sub, KEY_READ, overlay, closeOverlay, native, closeNative);
        if (rc) return rc;
        DWORD cap = 0;
        bool haveCap = false;
        if (sizeVa) {
            if (!mem_.ReadBytes(sizeVa, &cap, 4)) {
                closeReadLayers(overlay, closeOverlay, native, closeNative);
                return ERROR_NOACCESS;
            }
            haveCap = true;
        }
        const wchar_t* valueName = name.empty() ? nullptr : name.c_str();
        DWORD type = 0;
        DWORD bytes = 0;
        HKEY selected = nullptr;
        rc = ERROR_FILE_NOT_FOUND;
        if (overlay) {
            rc = ::RegQueryValueExW(overlay, valueName, nullptr, &type, nullptr, &bytes);
            if (rc == ERROR_SUCCESS) selected = overlay;
        }
        if (!selected && native && (!overlay || rc == ERROR_FILE_NOT_FOUND)) {
            type = 0;
            bytes = 0;
            rc = ::RegQueryValueExW(native, valueName, nullptr, &type, nullptr, &bytes);
            if (rc == ERROR_SUCCESS) selected = native;
        }
        if (!selected) {
            closeReadLayers(overlay, closeOverlay, native, closeNative);
            return rc;
        }
        if (typeVa) mem_.WriteBytes(typeVa, &type, 4);
        if (!dataVa || !haveCap || cap == 0) {
            if (sizeVa) mem_.WriteBytes(sizeVa, &bytes, 4);
            closeReadLayers(overlay, closeOverlay, native, closeNative);
            return (dataVa && haveCap && cap < bytes) ? ERROR_MORE_DATA : ERROR_SUCCESS;
        }
        if (bytes > cap) {
            if (sizeVa) mem_.WriteBytes(sizeVa, &bytes, 4);
            closeReadLayers(overlay, closeOverlay, native, closeNative);
            return ERROR_MORE_DATA;
        }
        std::vector<BYTE> data(bytes ? bytes : 1);
        DWORD got = bytes;
        rc = ::RegQueryValueExW(selected, valueName, nullptr, &type, data.data(), &got);
        if (sizeVa) mem_.WriteBytes(sizeVa, &got, 4);
        if (rc == ERROR_SUCCESS && got && !mem_.WriteBytes(dataVa, data.data(), got)) rc = ERROR_NOACCESS;
        closeReadLayers(overlay, closeOverlay, native, closeNative);
        return rc;
    };

    auto queryA = [this, openReadLayers, closeReadLayers](
                      U keyId, const std::wstring& sub, const std::string& name, U typeVa,
                      U dataVa, U sizeVa) -> LSTATUS {
        HKEY overlay = nullptr;
        HKEY native = nullptr;
        bool closeOverlay = false;
        bool closeNative = false;
        LSTATUS rc = openReadLayers(keyId, sub, KEY_READ, overlay, closeOverlay, native, closeNative);
        if (rc) return rc;
        DWORD cap = 0;
        bool haveCap = false;
        if (sizeVa) {
            if (!mem_.ReadBytes(sizeVa, &cap, 4)) {
                closeReadLayers(overlay, closeOverlay, native, closeNative);
                return ERROR_NOACCESS;
            }
            haveCap = true;
        }
        const char* valueName = name.empty() ? nullptr : name.c_str();
        DWORD type = 0;
        DWORD bytes = 0;
        HKEY selected = nullptr;
        rc = ERROR_FILE_NOT_FOUND;
        if (overlay) {
            rc = ::RegQueryValueExA(overlay, valueName, nullptr, &type, nullptr, &bytes);
            if (rc == ERROR_SUCCESS) selected = overlay;
        }
        if (!selected && native && (!overlay || rc == ERROR_FILE_NOT_FOUND)) {
            type = 0;
            bytes = 0;
            rc = ::RegQueryValueExA(native, valueName, nullptr, &type, nullptr, &bytes);
            if (rc == ERROR_SUCCESS) selected = native;
        }
        if (!selected) {
            closeReadLayers(overlay, closeOverlay, native, closeNative);
            return rc;
        }
        if (typeVa) mem_.WriteBytes(typeVa, &type, 4);
        if (!dataVa || !haveCap || cap == 0) {
            if (sizeVa) mem_.WriteBytes(sizeVa, &bytes, 4);
            closeReadLayers(overlay, closeOverlay, native, closeNative);
            return (dataVa && haveCap && cap < bytes) ? ERROR_MORE_DATA : ERROR_SUCCESS;
        }
        if (bytes > cap) {
            if (sizeVa) mem_.WriteBytes(sizeVa, &bytes, 4);
            closeReadLayers(overlay, closeOverlay, native, closeNative);
            return ERROR_MORE_DATA;
        }
        std::vector<BYTE> data(bytes ? bytes : 1);
        DWORD got = bytes;
        rc = ::RegQueryValueExA(selected, valueName, nullptr, &type, data.data(), &got);
        if (sizeVa) mem_.WriteBytes(sizeVa, &got, 4);
        if (rc == ERROR_SUCCESS && got && !mem_.WriteBytes(dataVa, data.data(), got)) rc = ERROR_NOACCESS;
        closeReadLayers(overlay, closeOverlay, native, closeNative);
        return rc;
    };

    auto setW = [this, openSubHost](U keyId, const std::wstring& sub, const std::wstring& name, DWORD type,
                                    U dataVa, DWORD bytes, bool create) -> LSTATUS {
        if (bytes > 64u * 1024u * 1024u) return ERROR_NOT_ENOUGH_MEMORY;
        std::vector<BYTE> data(static_cast<size_t>(bytes));
        if (bytes && !mem_.ReadBytes(dataVa, data.data(), bytes)) return ERROR_NOACCESS;
        HKEY hk = nullptr;
        bool close = false;
        LSTATUS rc = openSubHost(keyId, sub, KEY_READ | KEY_WRITE, create, &hk, &close);
        if (rc) return rc;
        rc = ::RegSetValueExW(hk, name.empty() ? nullptr : name.c_str(), 0, type,
                              data.empty() ? nullptr : data.data(), bytes);
        if (close) ::RegCloseKey(hk);
        return rc;
    };

    auto setA = [this, openSubHost](U keyId, const std::wstring& sub, const std::string& name, DWORD type,
                                    U dataVa, DWORD bytes, bool create) -> LSTATUS {
        if (bytes > 64u * 1024u * 1024u) return ERROR_NOT_ENOUGH_MEMORY;
        std::vector<BYTE> data(static_cast<size_t>(bytes));
        if (bytes && !mem_.ReadBytes(dataVa, data.data(), bytes)) return ERROR_NOACCESS;
        HKEY hk = nullptr;
        bool close = false;
        LSTATUS rc = openSubHost(keyId, sub, KEY_READ | KEY_WRITE, create, &hk, &close);
        if (rc) return rc;
        rc = ::RegSetValueExA(hk, name.empty() ? nullptr : name.c_str(), 0, type,
                              data.empty() ? nullptr : data.data(), bytes);
        if (close) ::RegCloseKey(hk);
        return rc;
    };

    auto deleteValueW = [openSubHost](U keyId, const std::wstring& sub, const std::wstring& name) -> LSTATUS {
        HKEY hk = nullptr;
        bool close = false;
        LSTATUS rc = openSubHost(keyId, sub, KEY_SET_VALUE, false, &hk, &close);
        if (rc) return rc;
        rc = ::RegDeleteValueW(hk, name.empty() ? nullptr : name.c_str());
        if (close) ::RegCloseKey(hk);
        return rc;
    };

    reg(13, "RegisterDefaultAcceptHeaders", [](U, U) { return kE_NOTIMPL; });
    reg(15, "GetAcceptLanguagesW", [](U, U) { return kE_NOTIMPL; });
    reg(36, "RegCreateKeyExA",
        [this, openGuestKey](GuestMemory& mem, U id, U subA, U, U, U, U access, U, U phk, U disp) -> LSTATUS {
            auto sub = Widen(ReadGuest<char>(mem, subA));
            auto result = openGuestKey(id, sub, access, true, disp);
            if (phk) {
                U gid = result.second == ERROR_SUCCESS ? result.first : 0u;
                mem.WriteBytes(phk, &gid, 4);
            }
            return result.second;
        });
    reg(37, "RegDeleteKeyA", [keyRef](GuestMemory& mem, U id, U subA) -> LSTATUS {
        auto h = keyRef(id);
        if (!h) return ERROR_INVALID_HANDLE;
        auto sub = Widen(ReadGuest<char>(mem, subA));
        if (sub.empty()) return ERROR_INVALID_PARAMETER;
        LSTATUS rc = ERROR_FILE_NOT_FOUND;
        if (h->overlay) {
            rc = ::RegDeleteKeyW(h->overlay, sub.c_str());
            if (rc == ERROR_SUCCESS) return rc;
        }
        if (h->Native()) rc = ::RegDeleteKeyW(h->Native(), sub.c_str());
        return rc;
    });
    reg(38, "RegDeleteValueA", [keyRef](GuestMemory& mem, U id, U valueA) -> LSTATUS {
        auto h = keyRef(id);
        if (!h) return ERROR_INVALID_HANDLE;
        auto name = Widen(ReadGuest<char>(mem, valueA));
        LSTATUS rc = ERROR_FILE_NOT_FOUND;
        if (h->overlay) {
            rc = ::RegDeleteValueW(h->overlay, name.empty() ? nullptr : name.c_str());
            if (rc != ERROR_FILE_NOT_FOUND) return rc;
        }
        if (h->Native()) rc = ::RegDeleteValueW(h->Native(), name.empty() ? nullptr : name.c_str());
        return rc;
    });
    auto collectMergedNames = [](HKEY overlay, HKEY native, bool values,
                                 std::vector<std::wstring>& out) -> LSTATUS {
        auto collectLayer = [values, &out](HKEY key) -> LSTATUS {
            if (!key) return ERROR_SUCCESS;
            std::vector<wchar_t> buf(260);
            for (DWORD index = 0;; ++index) {
                DWORD len = 0;
                LSTATUS rc = ERROR_MORE_DATA;
                for (int attempt = 0; attempt < 8; ++attempt) {
                    len = DWORD(buf.size());
                    rc = values
                        ? ::RegEnumValueW(key, index, buf.data(), &len, nullptr, nullptr, nullptr,
                                          nullptr)
                        : ::RegEnumKeyExW(key, index, buf.data(), &len, nullptr, nullptr, nullptr,
                                          nullptr);
                    if (rc != ERROR_MORE_DATA || buf.size() >= 65536u) break;
                    buf.resize(buf.size() * 2u);
                }
                if (rc == ERROR_NO_MORE_ITEMS) return ERROR_SUCCESS;
                if (rc) return rc;
                std::wstring name(buf.data(), len);
                bool duplicate = false;
                for (const auto& existing : out) {
                    if (_wcsicmp(existing.c_str(), name.c_str()) == 0) {
                        duplicate = true;
                        break;
                    }
                }
                if (!duplicate) out.push_back(std::move(name));
            }
        };
        LSTATUS rc = collectLayer(overlay);
        if (!rc) rc = collectLayer(native);
        return rc;
    };

    reg(39, "RegEnumKeyA",
        [keyRef, collectMergedNames](GuestMemory& mem, U id, U index, U nameVa, U cchName) -> LSTATUS {
            auto h = keyRef(id);
            if (!h) return ERROR_INVALID_HANDLE;
            const HKEY overlay = h->overlay;
            const HKEY native = h->Native();
            if (!overlay && !native) return ERROR_INVALID_HANDLE;
            if (cchName == 0) return ERROR_MORE_DATA;
            std::vector<std::wstring> names;
            LSTATUS rc = collectMergedNames(overlay, native, false, names);
            if (rc) return rc;
            if (index >= names.size()) return ERROR_NO_MORE_ITEMS;
            auto a = Narrow(names[index]);
            if (!nameVa || a.size() + 1 > cchName) return ERROR_MORE_DATA;
            return WriteGuest<char>(mem, nameVa, a, cchName) ? ERROR_SUCCESS : ERROR_NOACCESS;
        });
    reg(40, "RegEnumKeyExA",
        [keyRef, collectMergedNames](GuestMemory& mem, U id, U index, U nameVa, U lpcch, U, U, U,
                                     U) -> LSTATUS {
            auto h = keyRef(id);
            if (!h) return ERROR_INVALID_HANDLE;
            const HKEY overlay = h->overlay;
            const HKEY native = h->Native();
            if (!overlay && !native) return ERROR_INVALID_HANDLE;
            DWORD cap = 0;
            if (lpcch && !mem.ReadBytes(lpcch, &cap, 4)) return ERROR_NOACCESS;
            std::vector<std::wstring> names;
            LSTATUS rc = collectMergedNames(overlay, native, false, names);
            if (rc) return rc;
            if (index >= names.size()) return ERROR_NO_MORE_ITEMS;
            auto a = Narrow(names[index]);
            if (lpcch) {
                const DWORD needed = DWORD(a.size() + 1);
                mem.WriteBytes(lpcch, &needed, 4);
            }
            if (!nameVa || a.size() + 1 > cap) return ERROR_MORE_DATA;
            return WriteGuest<char>(mem, nameVa, a, cap) ? ERROR_SUCCESS : ERROR_NOACCESS;
        });
    reg(41, "RegEnumKeyW",
        [keyRef, collectMergedNames](GuestMemory& mem, U id, U index, U nameVa, U cchName) -> LSTATUS {
            auto h = keyRef(id);
            if (!h) return ERROR_INVALID_HANDLE;
            const HKEY overlay = h->overlay;
            const HKEY native = h->Native();
            if (!overlay && !native) return ERROR_INVALID_HANDLE;
            if (cchName == 0) return ERROR_MORE_DATA;
            std::vector<std::wstring> names;
            LSTATUS rc = collectMergedNames(overlay, native, false, names);
            if (rc) return rc;
            if (index >= names.size()) return ERROR_NO_MORE_ITEMS;
            const std::wstring& s = names[index];
            if (!nameVa || s.size() + 1 > cchName) return ERROR_MORE_DATA;
            return WriteGuest<wchar_t>(mem, nameVa, s, cchName) ? ERROR_SUCCESS : ERROR_NOACCESS;
        });
    reg(42, "RegEnumValueA",
        [keyRef, collectMergedNames](GuestMemory& mem, U id, U index, U nameVa, U lpcchName, U,
                                     U typeVa, U dataVa, U lpcbData) -> LSTATUS {
            auto h = keyRef(id);
            if (!h) return ERROR_INVALID_HANDLE;
            const HKEY overlay = h->overlay;
            const HKEY native = h->Native();
            if (!overlay && !native) return ERROR_INVALID_HANDLE;
            DWORD capName = 0;
            if (lpcchName && !mem.ReadBytes(lpcchName, &capName, 4)) return ERROR_NOACCESS;
            DWORD capData = 0;
            if (lpcbData && !mem.ReadBytes(lpcbData, &capData, 4)) return ERROR_NOACCESS;
            std::vector<std::wstring> names;
            LSTATUS rc = collectMergedNames(overlay, native, true, names);
            if (rc) return rc;
            if (index >= names.size()) return ERROR_NO_MORE_ITEMS;
            const std::wstring& wname = names[index];
            const wchar_t* valueName = wname.empty() ? nullptr : wname.c_str();
            DWORD type = 0;
            DWORD need = 0;
            HKEY selected = nullptr;
            rc = ERROR_FILE_NOT_FOUND;
            if (overlay) {
                rc = ::RegQueryValueExW(overlay, valueName, nullptr, &type, nullptr, &need);
                if (rc == ERROR_SUCCESS) selected = overlay;
            }
            if (!selected && native && (!overlay || rc == ERROR_FILE_NOT_FOUND)) {
                type = 0;
                need = 0;
                rc = ::RegQueryValueExW(native, valueName, nullptr, &type, nullptr, &need);
                if (rc == ERROR_SUCCESS) selected = native;
            }
            if (!selected) return rc;
            DWORD outBytes = need;
            std::vector<BYTE> raw;
            std::vector<BYTE> outData;
            const BYTE* outPtr = nullptr;
            if (lpcbData) {
                raw.assign(need ? need : 1, 0);
                DWORD got = need;
                if (need) {
                    rc = ::RegQueryValueExW(selected, valueName, nullptr, &type, raw.data(), &got);
                    if (rc == ERROR_MORE_DATA) {
                        raw.assign(got ? got : 1, 0);
                        DWORD retry = got;
                        rc = ::RegQueryValueExW(selected, valueName, nullptr, &type, raw.data(), &retry);
                        got = retry;
                    }
                    if (rc) return rc;
                    raw.resize(got);
                } else {
                    raw.clear();
                    got = 0;
                }
                outBytes = got;
                outPtr = raw.data();
                if ((type == REG_SZ || type == REG_EXPAND_SZ) && got >= 2) {
                    std::wstring ws(reinterpret_cast<const wchar_t*>(raw.data()), size_t(got) / 2);
                    while (!ws.empty() && ws.back() == L'\0') ws.pop_back();
                    auto a = Narrow(ws);
                    outData.assign(a.begin(), a.end());
                    outData.push_back(0);
                    outPtr = outData.data();
                    outBytes = DWORD(outData.size());
                }
            }
            std::string aname = Narrow(wname);
            if (typeVa) mem.WriteBytes(typeVa, &type, 4);
            if (lpcchName) {
                const DWORD needed = DWORD(aname.size());
                mem.WriteBytes(lpcchName, &needed, 4);
            }
            if (nameVa && capName > 0) WriteGuest<char>(mem, nameVa, aname, capName);
            if (lpcbData) {
                mem.WriteBytes(lpcbData, &outBytes, 4);
                if (dataVa) {
                    if (capData >= outBytes && outBytes) mem.WriteBytes(dataVa, outPtr, outBytes);
                    if (capData < outBytes) return ERROR_MORE_DATA;
                }
            }
            if (nameVa && capName > 0 && aname.size() + 1 > capName) return ERROR_MORE_DATA;
            return ERROR_SUCCESS;
        });
    reg(43, "RegOpenKeyExA", [this, openGuestKey](GuestMemory& mem, U id, U subA, U, U access, U phk) -> LSTATUS {
        auto sub = Widen(ReadGuest<char>(mem, subA));
        auto result = openGuestKey(id, sub, access, false, 0);
        if (phk) {
            U gid = result.second == ERROR_SUCCESS ? result.first : 0u;
            mem.WriteBytes(phk, &gid, 4);
        }
        return result.second;
    });
    reg(44, "RegQueryValueA", [this, queryA](GuestMemory& mem, U id, U subA, U data, U size) -> LSTATUS {
        auto sub = Widen(ReadGuest<char>(mem, subA));
        return queryA(id, sub, std::string(), 0, data, size);
    });
    reg(45, "RegQueryValueExA",
        [this, queryA](GuestMemory& mem, U id, U nameA, U, U type, U data, U size) -> LSTATUS {
            auto name = ReadGuest<char>(mem, nameA);
            return queryA(id, std::wstring(), name, type, data, size);
        });
    reg(46, "RegSetValueExA",
        [this, setA](GuestMemory& mem, U id, U nameA, U, U type, U data, U bytes) -> LSTATUS {
            auto name = ReadGuest<char>(mem, nameA);
            return setA(id, std::wstring(), name, type, data, bytes, false);
        });
    reg(47, "SHDeleteValueW", [this, deleteValueW](GuestMemory& mem, U id, U subVa, U valueVa) -> LSTATUS {
        auto sub = ReadGuest<wchar_t>(mem, subVa);
        auto value = ReadGuest<wchar_t>(mem, valueVa);
        return deleteValueW(id, sub, value);
    });
    reg(48, "SHGetInverseCMAP", [](GuestMemory&, U, U) { return kE_NOTIMPL; });
    reg(49, "SHGetValueA",
        [this, queryA](GuestMemory& mem, U id, U subA, U valueA, U type, U data, U size) -> LSTATUS {
            auto sub = Widen(ReadGuest<char>(mem, subA));
            auto value = ReadGuest<char>(mem, valueA);
            return queryA(id, sub, value, type, data, size);
        });
    reg(50, "SHGetValueW",
        [this, queryW](GuestMemory& mem, U id, U subVa, U valueVa, U type, U data, U size) -> LSTATUS {
            auto sub = ReadGuest<wchar_t>(mem, subVa);
            auto value = ReadGuest<wchar_t>(mem, valueVa);
            return queryW(id, sub, value, type, data, size);
        });
    reg(51, "SHQueryValueExA",
        [this, queryA](GuestMemory& mem, U id, U valueA, U, U type, U data, U size) -> LSTATUS {
            auto value = ReadGuest<char>(mem, valueA);
            return queryA(id, std::wstring(), value, type, data, size);
        });
    reg(52, "SHQueryValueExW",
        [this, queryW](GuestMemory& mem, U id, U valueVa, U, U type, U data, U size) -> LSTATUS {
            auto value = ReadGuest<wchar_t>(mem, valueVa);
            return queryW(id, std::wstring(), value, type, data, size);
        });
    reg(53, "SHRegGetUSValueW",
        [this, queryW](GuestMemory& mem, U subVa, U valueVa, U type, U data, U size, U ignoreHkcu,
                       U defaultData, U defaultBytes) -> LSTATUS {
            auto sub = ReadGuest<wchar_t>(mem, subVa);
            auto value = ReadGuest<wchar_t>(mem, valueVa);
            LSTATUS rc;
            if (ignoreHkcu) {
                rc = queryW(0x80000002u, sub, value, type, data, size);
            } else {
                rc = queryW(0x80000001u, sub, value, type, data, size);
                if (rc == ERROR_FILE_NOT_FOUND || rc == ERROR_PATH_NOT_FOUND)
                    rc = queryW(0x80000002u, sub, value, type, data, size);
            }
            if ((rc == ERROR_FILE_NOT_FOUND || rc == ERROR_PATH_NOT_FOUND) && defaultData &&
                defaultBytes) {
                std::vector<BYTE> tmp(static_cast<size_t>(defaultBytes));
                if (!mem.ReadBytes(defaultData, tmp.data(), defaultBytes)) return ERROR_NOACCESS;
                if (!data) {
                    if (size && !mem.WriteBytes(size, &defaultBytes, 4)) return ERROR_NOACCESS;
                    return ERROR_SUCCESS;
                }
                DWORD cap = 0;
                if (!size || !mem.ReadBytes(size, &cap, 4)) return rc;
                if (cap < defaultBytes) {
                    if (!mem.WriteBytes(size, &defaultBytes, 4)) return ERROR_NOACCESS;
                    return ERROR_MORE_DATA;
                }
                if (defaultBytes && !mem.WriteBytes(data, tmp.data(), defaultBytes))
                    return ERROR_NOACCESS;
                if (!mem.WriteBytes(size, &defaultBytes, 4)) return ERROR_NOACCESS;
                return ERROR_SUCCESS;
            }
            return rc;
        });
    reg(54, "SHRegOpenUSKeyW",
        [openGuestKey](GuestMemory& mem, U pathVa, U access, U relative, U phNew, U ignoreHkcu) -> LSTATUS {
            if (!phNew) return ERROR_INVALID_PARAMETER;
            const U keyId = relative ? relative : (ignoreHkcu ? 0x80000002u : 0x80000001u);
            auto path = ReadGuest<wchar_t>(mem, pathVa);
            const REGSAM rights = access ? access : (KEY_READ | KEY_WRITE);
            auto result = openGuestKey(keyId, path, rights, false, 0);
            if (result.second) {
                const U zero = 0;
                mem.WriteBytes(phNew, &zero, 4);
                return result.second;
            }
            return mem.WriteBytes(phNew, &result.first, 4) ? ERROR_SUCCESS : ERROR_NOACCESS;
        });
    reg(55, "SHSetValueA",
        [this, setA](GuestMemory& mem, U id, U subA, U valueA, U type, U data, U bytes) -> LSTATUS {
            auto sub = Widen(ReadGuest<char>(mem, subA));
            auto value = ReadGuest<char>(mem, valueA);
            return setA(id, sub, value, type, data, bytes, true);
        });
    reg(56, "SHSetValueW",
        [this, setW](GuestMemory& mem, U id, U subVa, U valueVa, U type, U data, U bytes) -> LSTATUS {
            auto sub = ReadGuest<wchar_t>(mem, subVa);
            auto value = ReadGuest<wchar_t>(mem, valueVa);
            return setW(id, sub, value, type, data, bytes, true);
        });
    reg(24, "SHStringFromGUIDW", [](GuestMemory& mem, U guidVa, U out, int count) {
        if (!guidVa || !out || count < 39) return 0;
        GUID g{};
        if (!mem.ReadBytes(guidVa, &g, sizeof g)) return 0;
        wchar_t buf[64]{};
        swprintf(buf, 64,
                   L"{%08lX-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}",
                   static_cast<unsigned long>(g.Data1), static_cast<unsigned int>(g.Data2),
                   static_cast<unsigned int>(g.Data3), static_cast<unsigned int>(g.Data4[0]),
                   static_cast<unsigned int>(g.Data4[1]), static_cast<unsigned int>(g.Data4[2]),
                   static_cast<unsigned int>(g.Data4[3]), static_cast<unsigned int>(g.Data4[4]),
                   static_cast<unsigned int>(g.Data4[5]), static_cast<unsigned int>(g.Data4[6]),
                   static_cast<unsigned int>(g.Data4[7]));
        buf[63] = L'\0';
        if (!WriteGuest<wchar_t>(mem, out, std::wstring(buf), U(count))) return 0;
        return 39;
    });
    reg(58, "SHStrDupW", [this](GuestMemory& mem, U src, U outPtr) -> U {
        if (!outPtr || !src) return kE_INVALIDARG;
        auto s = ReadGuest<wchar_t>(mem, src);
        const U bytes = U((s.size() + 1) * sizeof(wchar_t));
        const U va = heap_.Alloc(bytes);
        if (!va) return kE_OUTOFMEMORY;
        if (!WriteGuest<wchar_t>(mem, va, s) || !mem.WriteBytes(outPtr, &va, 4)) {
            heap_.Free(va);
            return kE_FAIL;
        }
        return kS_OK;
    });
    reg(89, "TermPalette", []() {});

    reg(215, "SHAnsiToUnicode", [](GuestMemory& mem, U src, U dst, int cwchBuf) -> int {
        if (!src || !dst || cwchBuf <= 0) return 0;
        auto a = ReadGuest<char>(mem, src);
        auto w = Widen(a);
        if (w.size() + 1 > size_t(cwchBuf)) return 0;
        if (!WriteGuest<wchar_t>(mem, dst, w, U(cwchBuf))) return 0;
        return static_cast<int>(w.size() + 1);
    });
    reg(216, "SHAnsiToUnicodeCP", [](GuestMemory& mem, U cp, U src, U dst, int cwchBuf) -> int {
        if (!src || !dst || cwchBuf <= 0) return 0;
        auto a = ReadGuest<char>(mem, src);
        auto w = Widen(a, cp);
        if (w.size() + 1 > size_t(cwchBuf)) return 0;
        if (!WriteGuest<wchar_t>(mem, dst, w, U(cwchBuf))) return 0;
        return static_cast<int>(w.size() + 1);
    });
    reg(217, "SHUnicodeToAnsi", [](GuestMemory& mem, U src, U dst, int cchBuf) -> int {
        if (!src || !dst || cchBuf <= 0) return 0;
        auto w = ReadGuest<wchar_t>(mem, src);
        auto a = Narrow(w);
        if (a.size() + 1 > size_t(cchBuf)) return 0;
        if (!WriteGuest<char>(mem, dst, a, U(cchBuf))) return 0;
        return static_cast<int>(a.size() + 1);
    });
    reg(218, "SHUnicodeToAnsiCP", [](GuestMemory& mem, U cp, U src, U dst, int cchBuf) -> int {
        if (!src || !dst || cchBuf <= 0) return 0;
        auto w = ReadGuest<wchar_t>(mem, src);
        auto a = Narrow(w, cp);
        if (a.size() + 1 > size_t(cchBuf)) return 0;
        if (!WriteGuest<char>(mem, dst, a, U(cchBuf))) return 0;
        return static_cast<int>(a.size() + 1);
    });
    reg(346, "SHUnicodeToUnicode", [](GuestMemory& mem, U src, U dst, int cwchBuf) -> int {
        if (!src || !dst || cwchBuf <= 0) return 0;
        auto w = ReadGuest<wchar_t>(mem, src);
        if (w.size() + 1 > size_t(cwchBuf)) return 0;
        if (!WriteGuest<wchar_t>(mem, dst, w, U(cwchBuf))) return 0;
        return static_cast<int>(w.size() + 1);
    });

    auto parseGuid = [](const std::wstring& input, GUID& g) -> bool {
        std::wstring hex;
        for (wchar_t c : input) {
            if (c == L'{' || c == L'}' || c == L'-' || c == L' ') continue;
            if (!iswxdigit(static_cast<wint_t>(c))) return false;
            hex.push_back(c);
        }
        if (hex.size() != 32) return false;
        auto val = [&hex](size_t pos, size_t n) -> U {
            U v = 0;
            for (size_t i = 0; i < n; ++i) {
                const wchar_t c = hex[pos + i];
                U d = 0;
                if (c >= L'0' && c <= L'9')
                    d = U(c - L'0');
                else if (c >= L'a' && c <= L'f')
                    d = U(c - L'a') + 10u;
                else
                    d = U(c - L'A') + 10u;
                v = (v << 4) | d;
            }
            return v;
        };
        g.Data1 = val(0, 8);
        g.Data2 = static_cast<WORD>(val(8, 4));
        g.Data3 = static_cast<WORD>(val(12, 4));
        for (size_t i = 0; i < 8; ++i) g.Data4[i] = static_cast<BYTE>(val(16 + i * 2, 2));
        return true;
    };
    reg(269, "GUIDFromStringA", [parseGuid](GuestMemory& mem, U textVa, U clsidVa) -> U {
        if (!clsidVa) return 0u;
        const auto text = Widen(ReadGuest<char>(mem, textVa));
        GUID g{};
        if (!parseGuid(text, g)) return 0u;
        return mem.WriteBytes(clsidVa, &g, sizeof g) ? 1u : 0u;
    });
    reg(270, "GUIDFromStringW", [parseGuid](GuestMemory& mem, U textVa, U clsidVa) -> U {
        if (!clsidVa) return 0u;
        const auto text = ReadGuest<wchar_t>(mem, textVa);
        GUID g{};
        if (!parseGuid(text, g)) return 0u;
        return mem.WriteBytes(clsidVa, &g, sizeof g) ? 1u : 0u;
    });
    reg(198, "SHSearchMapInt", [](GuestMemory& mem, U keys, U values, int count, int key) -> int {
        if (!keys || !values || count <= 0) return -1;
        for (int i = 0; i < count; ++i) {
            int k = 0;
            int v = 0;
            if (!mem.ReadBytes(keys + U(i) * 4, &k, 4)) return -1;
            if (!mem.ReadBytes(values + U(i) * 4, &v, 4)) return -1;
            if (k == key) return v;
        }
        return -1;
    });
    reg(342, "SHInterlockedCompareExchange", [](GuestMemory& mem, U dest, U exchange, U compare) -> U {
        if (!dest) return 0u;
        U old = 0;
        mem.Atomic32(dest, GuestMemory::AtomicOp::CompareExchange, exchange, compare, old);
        return old;
    });

    auto regRaw = [this, base](uint16_t ordinal, const char* name, GuestLoader::Handler handler) {
        loader_.RegisterFunction(base, ordinal, name, std::move(handler));
    };
    regRaw(106, "wnsprintfA", [this](GuestCpu& c) {
        auto& r = c.Regs();
        AbiSlotReader slots(c, 3);
        GuestVarArgs args;
        args.mem = &mem_;
        args.slots = &slots;
        args.fromMemory = false;
        const int cap = static_cast<int>(r[1]);
        const int result = cap > 0 ? FormatGuestArgs<char>(mem_, r[0], cap, r[2], args) : -1;
        r[0] = static_cast<U>(result);
    });
    regRaw(107, "wnsprintfW", [this](GuestCpu& c) {
        auto& r = c.Regs();
        AbiSlotReader slots(c, 3);
        GuestVarArgs args;
        args.mem = &mem_;
        args.slots = &slots;
        args.fromMemory = false;
        const int cap = static_cast<int>(r[1]);
        const int result = cap > 0 ? FormatGuestArgs<wchar_t>(mem_, r[0], cap, r[2], args) : -1;
        r[0] = static_cast<U>(result);
    });
    regRaw(108, "wvnsprintfA", [this](GuestCpu& c) {
        auto& r = c.Regs();
        GuestVarArgs args;
        args.mem = &mem_;
        args.fromMemory = true;
        args.ptr = r[3];
        const int cap = static_cast<int>(r[1]);
        const int result = cap > 0 ? FormatGuestArgs<char>(mem_, r[0], cap, r[2], args) : -1;
        r[0] = static_cast<U>(result);
    });
    reg(57, "SHSkipJunction", [](U, U) { return 0u; });
    reg(163, "IUnknown_QueryStatus", [](U, U, U, U, U) { return kE_NOTIMPL; });
    reg(164, "IUnknown_Exec", [](U, U, U, U, U, U) { return kE_NOTIMPL; });
    reg(167, "SHSetParentHwnd", [](U, U) { return 0u; });
    reg(168, "ConnectToConnectionPoint", [](U, U, U, U, U, U) { return kE_NOTIMPL; });
    reg(169, "IUnknown_AtomicRelease", [](GuestMemory& mem, U ppunk) {
        if (ppunk) {
            const U zero = 0;
            mem.WriteBytes(ppunk, &zero, 4);
        }
    });
    reg(171, "SHIsSameObject", [](U first, U second) {
        return BoolValue(first == second);
    });
    reg(172, "IUnknown_GetWindow", [](U, U) { return kE_NOTIMPL; });
    reg(173, "IUnknown_SetOwner", [](U, U) { return kE_NOTIMPL; });
    reg(174, "IUnknown_SetSite", [](U, U) { return kE_NOTIMPL; });
    reg(175, "IUnknown_GetClassID", [](U, U) { return kE_NOTIMPL; });
    reg(176, "IUnknown_QueryService", [](U, U, U, U) { return kE_NOTIMPL; });
    reg(178, "SHPropagateMessage", [](U, U, U, U, U) {});
    reg(184, "IStream_Read", [](U, U, U) { return kE_NOTIMPL; });
    reg(186, "SHSimulateDrop", [](U, U, U, U, U) { return 0u; });
    reg(188, "IUnknown_TranslateAcceleratorOCS", [](U, U, U) { return kE_NOTIMPL; });
    reg(189, "IUnknown_OnFocusOCS", [](U, U) { return kE_NOTIMPL; });
    reg(199, "IUnknown_Set", [](GuestMemory& mem, U ppunk, U punk) {
        if (ppunk) mem.WriteBytes(ppunk, &punk, 4);
    });
    reg(204, "SHIsChildOrSelf", [](U, U) { return 0u; });
    reg(212, "IStream_Write", [](U, U, U) { return kE_NOTIMPL; });
    reg(219, "QISearch", [](U, U, U, U) { return kE_NOTIMPL; });
    reg(220, "SHSetDefaultDialogFont", [](U, U) {});
    reg(221, "SHRemoveDefaultDialogFont", [](U) { return 0u; });
    reg(231, "ZoneCheckUrlExW", [](U, U, U, U, U, U, U, U) { return kE_NOTIMPL; });
    reg(234, "ZoneCheckHost", [](U, U, U) { return kE_NOTIMPL; });
    reg(237, "SHRegisterClassW", [](U) { return 0u; });
    reg(239, "SHUnregisterClassesW", [](U, U, U) {});
    reg(240, "SHDefWindowProc", [](U, U, U, U) { return 0u; });
    reg(266, "SHRestrictionLookup", [](U, U, U, U) { return 0u; });
    reg(276, "WhichPlatform", []() { return kE_NOTIMPL; });
    reg(281, "SHPackDispParamsV", [](U, U, U, U) { return kE_NOTIMPL; });
    regRaw(282, "SHPackDispParams", [](GuestCpu& c) { c.Regs()[0] = kE_NOTIMPL; });
    reg(283, "IConnectionPoint_InvokeWithCancel", [](U, U, U, U, U) { return kE_NOTIMPL; });
    reg(284, "IConnectionPoint_SimpleInvoke", [](U, U, U) { return kE_NOTIMPL; });
    regRaw(286, "IUnknown_CPContainerInvokeParam", [](GuestCpu& c) { c.Regs()[0] = kE_NOTIMPL; });
    reg(287, "IUnknown_CPContainerOnChanged", [](U, U) { return kE_NOTIMPL; });
    reg(331, "MIME_GetExtensionW", [](U, U, U) { return 0u; });
    reg(334, "SHGetPathFromIDListWrapW", [](U, U) { return 0u; });
    reg(355, "IUnknown_EnableModless", [](U, U) { return kE_NOTIMPL; });
    reg(356, "CreateAllAccessSecurityAttributes", [](U, U, U) { return 0u; });
    reg(378, "MLLoadLibraryW", [](U, U, U, U, U) { return 0u; });
    reg(382, "ZoneComputePaneSize", [](U) { return 0u; });
    reg(383, "ZoneConfigureW", [](U, U) {});
    reg(384, "SHRestrictedMessageBox", [](U) { return 0u; });
    reg(394, "SHChangeNotifyWrap", [](U, U, U, U) {});
    reg(406, "MLBuildResURLW", [](U, U, U, U, U, U) { return kE_NOTIMPL; });
    reg(418, "MLFreeLibrary", [](U) { return 0u; });
    reg(476, "SHGetObjectCompatFlags", [](U, U) { return 0u; });
}

}  // namespace wcecl
