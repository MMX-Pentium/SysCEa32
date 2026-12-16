#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS 1
#endif
#ifndef _CRT_NONSTDC_NO_DEPRECATE
#define _CRT_NONSTDC_NO_DEPRECATE 1
#endif

#include "minimal_hle.h"
#include "abi_marshal.h"
#include "hle_crt_files.h"
#include "hle_handle.h"
#include "wce_vfs_x64.h"
#include <windows.h>
#include <fcntl.h>
#include <io.h>

#include <algorithm>
#include <bit>
#include <cctype>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <cwchar>
#include <cwctype>
#include <float.h>
#include <map>
#include <string>
#include <string_view>
#include <type_traits>
#include <vector>

namespace wcecl {
namespace {
using U = uint32_t;
constexpr U kLimit = 16u * 1024u * 1024u;
constexpr U kOk = 0u;
constexpr U kInvalid = 0x80070057u;
constexpr U kInsuff = 0x8007007Au;
static_assert(sizeof(wchar_t) == 2, "guest wide chars are UTF-16");

template <class T> std::basic_string<T> GRead(GuestMemory& mem, U va, U max = kLimit) {
    std::basic_string<T> s;
    const U cap = std::min<U>(max, kLimit);
    if constexpr (std::is_same_v<T, char>) {
        mem.ReadStringA(va, s, cap);
    } else if constexpr (std::is_same_v<T, wchar_t>) {
        mem.ReadStringW(va, s, cap);
    } else {
        T ch{};
        while (s.size() < cap && mem.ReadBytes(va, &ch, sizeof ch) && ch != T(0)) {
            s += ch;
            va += U(sizeof ch);
        }
    }
    return s;
}
template <class T> bool GWrite(GuestMemory& mem, U dst, const std::basic_string<T>& s) {
    if (!dst) return false;
    return mem.WriteBytes(dst, s.c_str(), (s.size() + 1) * sizeof(T));
}

struct ArgSource {
    GuestMemory* mem;
    AbiSlotReader* slots;
    U va;
    bool indirect;
    bool good = true;
    U Word() {
        if (!indirect) return slots ? slots->Next() : 0u;
        U v = 0;
        if (va == 0 || va > UINT32_MAX - 4 || !mem->ReadBytes(va, &v, 4)) good = false;
        va += 4;
        return v;
    }
    uint64_t Pair() {
        const U lo = Word();
        return uint64_t(lo) | (uint64_t(Word()) << 32);
    }
    bool ok() const { return good && (!slots || slots->ok()); }
};

template <class T> bool FormatText(GuestMemory& mem, const std::basic_string<T>& fmt,
                                   ArgSource& args, std::basic_string<T>& out) {
    constexpr bool wide = std::is_same_v<T, wchar_t>;
    auto asciiChar = [](T ch, char& c) {
        const unsigned int v = static_cast<unsigned int>(ch);
        if (v == 0 || v > 127) return false;
        c = static_cast<char>(v);
        return true;
    };
    size_t i = 0;
    auto number = [&]() {
        if (i < fmt.size() && fmt[i] == T('*')) {
            ++i;
            return static_cast<int>(args.Word());
        }
        int v = 0;
        while (i < fmt.size() && fmt[i] >= T('0') && fmt[i] <= T('9')) {
            v = std::min<int>(static_cast<int>(kLimit) + 1,
                              v * 10 + static_cast<int>(fmt[i++] - T('0')));
        }
        return v;
    };
    while (i < fmt.size() && out.size() < kLimit) {
        if (fmt[i] != T('%')) {
            out += fmt[i++];
            continue;
        }
        ++i;
        if (i < fmt.size() && fmt[i] == T('%')) {
            out += T('%');
            ++i;
            continue;
        }
        std::string flags;
        char ch{};
        while (i < fmt.size() && asciiChar(fmt[i], ch) && std::strchr("-+ 0#", ch)) {
            if (flags.size() > 32) return false;
            flags += ch;
            ++i;
        }
        int width = number();
        if (width > static_cast<int>(kLimit) || width < -static_cast<int>(kLimit)) return false;
        if (width < 0) {
            width = -width;
            flags += '-';
        }
        int precision = -1;
        if (i < fmt.size() && fmt[i] == T('.')) {
            ++i;
            precision = number();
        }
        if (precision > static_cast<int>(kLimit)) return false;
        bool large = false, l = false, h = false, hhalf = false, ll = false;
        if (i < fmt.size() && fmt[i] == T('l')) {
            l = true;
            ++i;
            if (i < fmt.size() && fmt[i] == T('l')) {
                large = true;
                ll = true;
                ++i;
            }
        } else if (i < fmt.size() && fmt[i] == T('h')) {
            h = true;
            ++i;
            if (i < fmt.size() && fmt[i] == T('h')) {
                hhalf = true;
                ++i;
            }
        } else if (i + 2 < fmt.size() && fmt[i] == T('I') && fmt[i + 1] == T('6') &&
                   fmt[i + 2] == T('4')) {
            large = true;
            i += 3;
        }
        (void)ll;
        char spec{};
        if (i >= fmt.size() || !asciiChar(fmt[i], spec)) return false;
        ++i;
        if (std::strchr("cCsS", spec)) {
            const U v = args.Word();
            const bool text = spec == 's' || spec == 'S';
            const bool inputWide = l || (!h && (wide == (spec == 's' || spec == 'c')));
            std::basic_string<T> piece;
            if (text && !v) {
                for (char c : std::string_view("(null)"))
                    piece += T(static_cast<unsigned char>(c));
            } else if (inputWide) {
                const U maxRead = precision >= 0 ? static_cast<U>(precision) : kLimit;
                auto s = text ? GRead<wchar_t>(mem, v, maxRead) : std::wstring(1, wchar_t(v));
                if constexpr (wide) {
                    piece = s;
                } else {
                    int n = WideCharToMultiByte(CP_ACP, 0, s.data(), int(s.size()), nullptr, 0,
                                                nullptr, nullptr);
                    piece.resize(size_t(std::max(n, 0)));
                    if (n > 0)
                        WideCharToMultiByte(CP_ACP, 0, s.data(), int(s.size()), piece.data(), n,
                                            nullptr, nullptr);
                }
            } else {
                const U maxRead = precision >= 0 ? static_cast<U>(precision) : kLimit;
                auto s = text ? GRead<char>(mem, v, maxRead) : std::string(1, char(v));
                if constexpr (wide) {
                    int n = MultiByteToWideChar(CP_ACP, 0, s.data(), int(s.size()), nullptr, 0);
                    piece.resize(size_t(std::max(n, 0)));
                    if (n > 0)
                        MultiByteToWideChar(CP_ACP, 0, s.data(), int(s.size()), piece.data(), n);
                } else {
                    piece = s;
                }
            }
            if (text && precision >= 0 && piece.size() > size_t(precision)) piece.resize(size_t(precision));
            if (size_t(width) > piece.size()) {
                auto pad = size_t(width) - piece.size();
                if (flags.find('-') != flags.npos)
                    piece.append(pad, T(' '));
                else
                    piece.insert(0, pad, T(' '));
            }
            out += piece;
            continue;
        }
        if (spec == 'p') {
            spec = 'X';
            precision = 8;
            large = false;
        }
        if (!std::strchr("diuoxXfFgGeE", spec)) return false;
        const bool floating = std::strchr("fFgGeE", spec) != nullptr;
        std::string pattern = "%" + flags;
        if (width) pattern += std::to_string(width);
        if (precision >= 0) pattern += "." + std::to_string(precision);
        if (!floating) pattern += "ll";
        pattern += spec;
        auto emit = [&](auto value) {
            int n = std::snprintf(nullptr, 0, pattern.c_str(), value);
            if (n < 0 || n > static_cast<int>(kLimit)) return false;
            std::string s(size_t(n), '\0');
            std::snprintf(s.data(), s.size() + 1, pattern.c_str(), value);
            for (char c : s) out += T(static_cast<unsigned char>(c));
            return true;
        };
        if (floating) {
            if (!emit(std::bit_cast<double>(args.Pair()))) return false;
        } else if (spec == 'd' || spec == 'i') {
            int64_t value{};
            if (hhalf)
                value = static_cast<int64_t>(static_cast<int8_t>(args.Word()));
            else if (h)
                value = static_cast<int64_t>(static_cast<int16_t>(args.Word()));
            else if (large)
                value = static_cast<int64_t>(args.Pair());
            else
                value = static_cast<int64_t>(static_cast<int32_t>(args.Word()));
            if (!emit(value)) return false;
        } else {
            uint64_t value{};
            if (hhalf)
                value = static_cast<uint64_t>(static_cast<uint8_t>(args.Word()));
            else if (h)
                value = static_cast<uint64_t>(static_cast<uint16_t>(args.Word()));
            else if (large)
                value = args.Pair();
            else
                value = static_cast<uint64_t>(args.Word());
            if (!emit(value)) return false;
        }
    }
    return args.ok() && out.size() < kLimit;
}

template <class T> bool IsSpaceCh(T ch) {
    if constexpr (std::is_same_v<T, wchar_t>)
        return iswspace(wint_t(ch)) != 0;
    else
        return std::isspace(static_cast<unsigned char>(ch)) != 0;
}
template <class T> bool IsDigitCh(T ch) {
    if constexpr (std::is_same_v<T, wchar_t>)
        return iswdigit(wint_t(ch)) != 0;
    else
        return std::isdigit(static_cast<unsigned char>(ch)) != 0;
}

template <class T>
int ScanText(GuestMemory& mem, const std::basic_string<T>& input,
             const std::basic_string<T>& fmt, ArgSource& args) {
    size_t p = 0;
    int count = 0;
    auto narrow = [](const std::basic_string<T>& s) {
        std::string o;
        o.reserve(s.size());
        for (T c : s) o += char(static_cast<unsigned char>(c));
        return o;
    };
    for (size_t fi = 0; fi < fmt.size(); ++fi) {
        if (IsSpaceCh(fmt[fi])) {
            while (p < input.size() && IsSpaceCh(input[p])) ++p;
            continue;
        }
        if (fmt[fi] != T('%') || (fi + 1 < fmt.size() && fmt[fi + 1] == T('%'))) {
            if (fmt[fi] == T('%')) ++fi;
            if (p >= input.size() || input[p] != fmt[fi]) return count ? count : -1;
            ++p;
            continue;
        }
        ++fi;
        bool suppress = false;
        if (fi < fmt.size() && fmt[fi] == T('*')) {
            suppress = true;
            ++fi;
        }
        U width = 0;
        while (fi < fmt.size() && IsDigitCh(fmt[fi]))
            width = std::min<U>(kLimit, width * 10u + U(fmt[fi++] - T('0')));
        bool l = false, h = false, hh = false, ll = false;
        if (fi < fmt.size() && fmt[fi] == T('l')) {
            l = true;
            ++fi;
            if (fi < fmt.size() && fmt[fi] == T('l')) {
                ll = true;
                ++fi;
            }
        } else if (fi < fmt.size() && fmt[fi] == T('h')) {
            h = true;
            ++fi;
            if (fi < fmt.size() && fmt[fi] == T('h')) {
                hh = true;
                ++fi;
            }
        } else if (fi < fmt.size() && fmt[fi] == T('I')) {
            ++fi;
            if (fi + 1 < fmt.size() && fmt[fi] == T('6') && fmt[fi + 1] == T('4')) {
                ll = true;
                fi += 2;
            } else if (fi + 1 < fmt.size() && fmt[fi] == T('3') && fmt[fi + 1] == T('2')) {
                fi += 2;
            }
        }
        if (fi >= fmt.size()) break;
        const T spec = fmt[fi];
        if (spec == T('n')) {
            if (!suppress) {
                U dst = args.Word();
                if (!dst) break;
                const int64_t pos = static_cast<int64_t>(p);
                if (ll) {
                    if (!mem.WriteBytes(dst, &pos, 8)) break;
                } else if (hh) {
                    const int8_t v8 = static_cast<int8_t>(pos);
                    if (!mem.WriteBytes(dst, &v8, 1)) break;
                } else if (h) {
                    const int16_t v16 = static_cast<int16_t>(pos);
                    if (!mem.WriteBytes(dst, &v16, 2)) break;
                } else {
                    const int32_t v32 = static_cast<int32_t>(pos);
                    if (!mem.WriteBytes(dst, &v32, 4)) break;
                }
            }
            continue;
        }
        if (spec != T('c') && spec != T('['))
            while (p < input.size() && IsSpaceCh(input[p])) ++p;
        if (p >= input.size()) return count ? count : -1;
        U dst = 0;
        if (!suppress) {
            dst = args.Word();
            if (!dst) break;
        }
        if (spec == T('[')) {
            ++fi;
            bool negate = false;
            if (fi < fmt.size() && fmt[fi] == T('^')) {
                negate = true;
                ++fi;
            }
            std::basic_string<T> set;
            if (fi < fmt.size() && fmt[fi] == T(']')) {
                set.push_back(fmt[fi++]);
            }
            while (fi < fmt.size() && fmt[fi] != T(']')) {
                if (fmt[fi] == T('-') && !set.empty() && fi + 1 < fmt.size() && fmt[fi + 1] != T(']')) {
                    using UT = std::make_unsigned_t<T>;
                    const uint32_t lo = static_cast<UT>(set.back());
                    const uint32_t hi = static_cast<UT>(fmt[fi + 1]);
                    for (uint32_t ch = lo + 1; ch <= hi; ++ch)
                        set.push_back(static_cast<T>(ch));
                    fi += 2;
                } else {
                    set.push_back(fmt[fi++]);
                }
            }
            if (fi >= fmt.size()) break;
            const size_t start = p;
            U n = width ? width : kLimit;
            while (n > 0 && p < input.size()) {
                const bool in_set = set.find(input[p]) != std::basic_string<T>::npos;
                if (in_set == negate) break;
                ++p;
                --n;
            }
            if (p == start) break;
            if (!suppress) {
                const auto value = input.substr(start, p - start);
                if (!mem.WriteBytes(dst, value.c_str(), (value.size() + 1) * sizeof(T))) break;
            }
        } else if (spec == T('s') || spec == T('c')) {
            const size_t start = p;
            U n = width ? width : (spec == T('c') ? 1u : kLimit);
            while (n > 0 && p < input.size() &&
                   (spec == T('c') || !IsSpaceCh(input[p]))) {
                ++p;
                --n;
            }
            if (p == start) break;
            if (!suppress) {
                const auto value = input.substr(start, p - start);
                if (!mem.WriteBytes(dst, value.c_str(), (value.size() + (spec == T('s') ? 1 : 0)) * sizeof(T)))
                    break;
            }
        } else {
            const size_t start = p;
            U n = width ? width : kLimit;
            while (n > 0 && p < input.size() && !IsSpaceCh(input[p])) {
                ++p;
                --n;
            }
            const auto token = input.substr(start, p - start);
            const std::string fld = narrow(token);
            char* end = nullptr;
            if (spec == T('f') || spec == T('F') || spec == T('e') || spec == T('E') ||
                spec == T('g') || spec == T('G')) {
                const double d = std::strtod(fld.c_str(), &end);
                if (end == fld.c_str()) break;
                if (!suppress) {
                    if (l) {
                        if (!mem.WriteBytes(dst, &d, 8)) break;
                    } else {
                        const float f = static_cast<float>(d);
                        if (!mem.WriteBytes(dst, &f, 4)) break;
                    }
                }
            } else if (spec == T('d') || spec == T('i') || spec == T('u') ||
                       spec == T('x') || spec == T('X') || spec == T('o') || spec == T('p')) {
                const int base = (spec == T('x') || spec == T('X') || spec == T('p')) ? 16
                               : spec == T('o') ? 8
                               : spec == T('i') ? 0 : 10;
                if (spec == T('d') || spec == T('i')) {
                    const long long v = std::strtoll(fld.c_str(), &end, base);
                    if (end == fld.c_str()) break;
                    if (!suppress) {
                        if (ll) {
                            if (!mem.WriteBytes(dst, &v, 8)) break;
                        } else if (hh) {
                            const int8_t v8 = static_cast<int8_t>(v);
                            if (!mem.WriteBytes(dst, &v8, 1)) break;
                        } else if (h) {
                            const int16_t v16 = static_cast<int16_t>(v);
                            if (!mem.WriteBytes(dst, &v16, 2)) break;
                        } else {
                            const int32_t v32 = static_cast<int32_t>(v);
                            if (!mem.WriteBytes(dst, &v32, 4)) break;
                        }
                    }
                } else {
                    const unsigned long long v = std::strtoull(fld.c_str(), &end, base);
                    if (end == fld.c_str()) break;
                    if (!suppress) {
                        if (ll) {
                            if (!mem.WriteBytes(dst, &v, 8)) break;
                        } else if (hh) {
                            const uint8_t v8 = static_cast<uint8_t>(v);
                            if (!mem.WriteBytes(dst, &v8, 1)) break;
                        } else if (h) {
                            const uint16_t v16 = static_cast<uint16_t>(v);
                            if (!mem.WriteBytes(dst, &v16, 2)) break;
                        } else {
                            const U v32 = static_cast<U>(v);
                            if (!mem.WriteBytes(dst, &v32, 4)) break;
                        }
                    }
                }
            } else {
                break;
            }
            if (end && end != fld.c_str())
                p = start + size_t(end - fld.c_str());
        }
        if (!suppress) ++count;
    }
    return count;
}

} // namespace

namespace {
template <class T>
U SsCopyImpl(GuestMemory& mem, U dst, U cap, U src, U copyN, bool hasN,
             U endPtr, U remPtr, U flags, bool bytesRem) {
    constexpr U esz = U(sizeof(T));
    auto zeroExtra = [&]() {
        if (endPtr) { U z = 0; mem.WriteBytes(endPtr, &z, 4); }
        if (remPtr) { U z = 0; mem.WriteBytes(remPtr, &z, 4); }
    };
    if (!dst || cap == 0 || cap > kLimit || (hasN && copyN > kLimit)) {
        zeroExtra();
        return kInvalid;
    }
    if (!src) {
        GWrite<T>(mem, dst, std::basic_string<T>());
        zeroExtra();
        return kInvalid;
    }
    const U maxRead = hasN ? std::min(copyN, cap) : cap;
    std::basic_string<T> s = GRead<T>(mem, src, maxRead);
    bool truncated = false;
    if (s.size() >= cap) {
        s.resize(cap - 1);
        truncated = true;
    }
    GWrite<T>(mem, dst, s);
    const U written = static_cast<U>(s.size());
    if (endPtr) { U e = dst + (written + 1) * esz; mem.WriteBytes(endPtr, &e, 4); }
    if (remPtr) { U r = (cap - written) * (bytesRem ? esz : 1u); mem.WriteBytes(remPtr, &r, 4); }
    (void)flags;
    return truncated ? kInsuff : kOk;
}

template <class T>
U SsCatImpl(GuestMemory& mem, U dst, U cap, U src, U appendN, bool hasN,
            U endPtr, U remPtr, U flags, bool bytesRem) {
    constexpr U esz = U(sizeof(T));
    auto zeroExtra = [&]() {
        if (endPtr) { U z = 0; mem.WriteBytes(endPtr, &z, 4); }
        if (remPtr) { U z = 0; mem.WriteBytes(remPtr, &z, 4); }
    };
    if (!dst || cap == 0 || cap > kLimit || (hasN && appendN > kLimit)) {
        zeroExtra();
        return kInvalid;
    }
    std::basic_string<T> base = GRead<T>(mem, dst, cap);
    if (base.size() >= cap) {
        zeroExtra();
        return kInvalid;
    }
    if (!src) {
        if (endPtr) { U e = dst + (static_cast<U>(base.size()) + 1) * esz; mem.WriteBytes(endPtr, &e, 4); }
        if (remPtr) { U r = (cap - static_cast<U>(base.size())) * (bytesRem ? esz : 1u); mem.WriteBytes(remPtr, &r, 4); }
        return kInvalid;
    }
    const U space = cap - 1u - static_cast<U>(base.size());
    const U maxRead = hasN ? std::min(appendN, space + 1u) : (space + 1u);
    std::basic_string<T> add = GRead<T>(mem, src, maxRead);
    bool truncated = false;
    if (add.size() >= static_cast<size_t>(space) + 1u) {
        add.resize(space);
        truncated = true;
    }
    base += add;
    GWrite<T>(mem, dst, base);
    const U written = static_cast<U>(base.size());
    if (endPtr) { U e = dst + (written + 1) * esz; mem.WriteBytes(endPtr, &e, 4); }
    if (remPtr) { U r = (cap - written) * (bytesRem ? esz : 1u); mem.WriteBytes(remPtr, &r, 4); }
    (void)flags;
    return truncated ? kInsuff : kOk;
}

template <class T>
U SsLengthImpl(GuestMemory& mem, U psz, U maxChars, U outPtr, bool bytesOut) {
    if (!psz || maxChars == 0 || maxChars > kLimit) return kInvalid;
    auto s = GRead<T>(mem, psz, maxChars);
    if (s.size() >= maxChars) return kInvalid;
    if (outPtr) {
        const U v = bytesOut ? static_cast<U>(s.size() * sizeof(T)) : static_cast<U>(s.size());
        mem.WriteBytes(outPtr, &v, 4);
    }
    return kOk;
}

template <class T>
U SsFormat(GuestMemory& mem, U dst, U cap, const std::basic_string<T>& fmt,
           ArgSource& args, U endPtr, U remPtr, bool bytesRem) {
    constexpr U esz = U(sizeof(T));
    auto zeroExtra = [&]() {
        if (endPtr) { U z = 0; mem.WriteBytes(endPtr, &z, 4); }
        if (remPtr) { U z = 0; mem.WriteBytes(remPtr, &z, 4); }
    };
    if (!dst || cap == 0 || cap > kLimit) {
        zeroExtra();
        return kInvalid;
    }
    std::basic_string<T> out;
    if (!FormatText<T>(mem, fmt, args, out)) {
        GWrite<T>(mem, dst, std::basic_string<T>());
        zeroExtra();
        return kInvalid;
    }
    bool truncated = false;
    if (out.size() >= cap) {
        out.resize(cap - 1);
        truncated = true;
    }
    GWrite<T>(mem, dst, out);
    const U written = static_cast<U>(out.size());
    if (endPtr) { U e = dst + (written + 1) * esz; mem.WriteBytes(endPtr, &e, 4); }
    if (remPtr) { U r = (cap - written) * (bytesRem ? esz : 1u); mem.WriteBytes(remPtr, &r, 4); }
    return truncated ? kInsuff : kOk;
}

template <class T>
U SsVPrintfCall(GuestMemory& mem, U dst, U size, U fmtVa, U va,
                U endPtr, U remPtr, bool bytes) {
    const U cap = bytes ? (size / U(sizeof(T))) : size;
    auto fmt = GRead<T>(mem, fmtVa, kLimit);
    ArgSource args{&mem, nullptr, va, true};
    return SsFormat<T>(mem, dst, cap, fmt, args, endPtr, remPtr, bytes);
}

template <class T>
U SsPrintfDirect(GuestMemory& mem, GuestCpu& cpu, bool bytes, bool ex) {
    AbiSlotReader rd(cpu);
    const U dst = rd.Next();
    const U size = rd.Next();
    U endPtr = 0, remPtr = 0, flags = 0;
    if (ex) {
        endPtr = rd.Next();
        remPtr = rd.Next();
        flags = rd.Next();
    }
    (void)flags;
    const U fmtVa = rd.Next();
    auto fmt = GRead<T>(mem, fmtVa, kLimit);
    ArgSource args{&mem, &rd, 0, false};
    const U cap = bytes ? (size / U(sizeof(T))) : size;
    return SsFormat<T>(mem, dst, cap, fmt, args, endPtr, remPtr, bytes);
}
} // namespace

namespace {
template <class T> std::string NarrowText(const std::basic_string<T>& s) {
    if constexpr (std::is_same_v<T, wchar_t>) {
        int n = WideCharToMultiByte(CP_ACP, 0, s.data(), int(s.size()), nullptr, 0,
                                    nullptr, nullptr);
        std::string out(size_t(std::max(n, 0)), '\0');
        if (n > 0)
            WideCharToMultiByte(CP_ACP, 0, s.data(), int(s.size()), out.data(), n,
                                nullptr, nullptr);
        return out;
    } else {
        return std::string(s.begin(), s.end());
    }
}
template <class T> int EmitFile(FILE* f, const std::basic_string<T>& s) {
    if (!f) return -1;
    const std::string bytes = NarrowText<T>(s);
    if (!bytes.empty()) std::fwrite(bytes.data(), 1, bytes.size(), f);
    return static_cast<int>(s.size());
}
template <class T>
bool FormatViaVa(GuestMemory& mem, U fmtVa, U va, std::basic_string<T>& out) {
    auto fmt = GRead<T>(mem, fmtVa, kLimit);
    ArgSource args{&mem, nullptr, va, true};
    return FormatText<T>(mem, fmt, args, out);
}
template <class T>
bool FormatDirectFixed(GuestMemory& mem, GuestCpu& cpu, size_t fixed,
                       std::basic_string<T>& out) {
    AbiSlotReader rd(cpu);
    U fmtVa = 0;
    for (size_t i = 0; i < fixed; ++i) fmtVa = rd.Next();
    auto fmt = GRead<T>(mem, fmtVa, kLimit);
    ArgSource args{&mem, &rd, 0, false};
    return FormatText<T>(mem, fmt, args, out);
}
template <class T>
int ScanDirectFixed(GuestMemory& mem, GuestCpu& cpu, size_t fixed,
                    const std::basic_string<T>& input) {
    AbiSlotReader rd(cpu);
    U fmtVa = 0;
    for (size_t i = 0; i < fixed; ++i) fmtVa = rd.Next();
    auto fmt = GRead<T>(mem, fmtVa, kLimit);
    ArgSource args{&mem, &rd, 0, false};
    return ScanText<T>(mem, input, fmt, args);
}
bool ReadLineA(FILE* f, std::string& out) {
    char buf[4096];
    if (!f || !std::fgets(buf, sizeof buf, f)) return false;
    out.assign(buf);
    return true;
}
bool ReadLineW(FILE* f, std::wstring& out) {
    wchar_t buf[4096];
    if (!f || !std::fgetws(buf, 4096, f)) return false;
    out.assign(buf);
    return true;
}
int32_t StrCmpNoCase(const std::string& a, const std::string& b, size_t n) {
    for (size_t i = 0; i < n; ++i) {
        const unsigned char ca = i < a.size() ? static_cast<unsigned char>(a[i]) : 0;
        const unsigned char cb = i < b.size() ? static_cast<unsigned char>(b[i]) : 0;
        if (ca == 0 && cb == 0) return 0;
        const int da = std::tolower(ca);
        const int db = std::tolower(cb);
        if (da != db) return da - db;
        if (ca == 0 || cb == 0) return da - db;
    }
    return 0;
}
int32_t IsCtypeImpl(int32_t c, int32_t mask) {
    const unsigned char ch = static_cast<unsigned char>(c);
    int32_t flags = 0;
    if (ch >= 'A' && ch <= 'Z') flags |= 0x001;
    if (ch >= 'a' && ch <= 'z') flags |= 0x002;
    if (ch >= '0' && ch <= '9') flags |= 0x004;
    if (ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' || ch == '\f' || ch == '\v')
        flags |= 0x008;
    if (ch == ' ' || ch == '\t') flags |= 0x040;
    if (ch > 0x20 && ch < 0x7F && !std::isalnum(ch)) flags |= 0x010;
    if (ch < 0x20 || ch == 0x7F) flags |= 0x020;
    if ((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F'))
        flags |= 0x080;
    if ((flags & 0x001) || (flags & 0x002)) flags |= 0x100;
    return flags & mask;
}
template <class T>
bool WriteRadix(GuestMemory& mem, U dst, uint64_t mag, bool neg, int32_t radix) {
    if (!dst || radix < 2 || radix > 36) return false;
    char buf[70];
    int pos = 0;
    if (mag == 0) buf[pos++] = '0';
    while (mag != 0) {
        const unsigned d = static_cast<unsigned>(mag % static_cast<uint64_t>(radix));
        buf[pos++] = static_cast<char>(d < 10 ? '0' + d : 'a' + (d - 10));
        mag /= static_cast<uint64_t>(radix);
    }
    std::basic_string<T> out;
    if (neg) out += T('-');
    while (pos > 0) {
        const char c = buf[--pos];
        out += T(static_cast<unsigned char>(c));
    }
    return GWrite<T>(mem, dst, out);
}
template <class T> U safeDiff(const T* a, const T* b) {
    if (b == nullptr || a == nullptr || a < b) return 0u;
    return static_cast<U>(a - b);
}

double BesselJ0(double x) {
    const double ax = std::fabs(x);
    if (ax < 8.0) {
        const double y = x * x;
        const double a1 = 57568490574.0 + y * (-13362590354.0 + y * (651619640.7 +
                          y * (-11214424.18 + y * (77392.33017 + y * (-184.9052456)))));
        const double a2 = 57568490411.0 + y * (1029532985.0 + y * (9494680.718 +
                          y * (59272.64853 + y * (267.8532712 + y))));
        return a1 / a2;
    }
    const double z = 8.0 / ax;
    const double y = z * z;
    const double xx = ax - 0.785398164;
    const double a1 = 1.0 + y * (-0.1098628627e-2 + y * (0.2734510407e-4 +
                      y * (-0.2073370639e-5 + y * 0.2093887211e-6)));
    const double a2 = -0.1562499995e-1 + y * (0.1430488765e-3 + y * (-0.6911147651e-5 +
                      y * (0.7621095161e-6 - y * 0.934935152e-7)));
    return std::sqrt(0.636619772 / ax) * (std::cos(xx) * a1 - z * std::sin(xx) * a2);
}
double BesselJ1(double x) {
    const double ax = std::fabs(x);
    if (ax < 8.0) {
        const double y = x * x;
        const double a1 = x * (72362614232.0 + y * (-7895059235.0 + y * (242396853.1 +
                          y * (-2972611.439 + y * (15704.48260 + y * (-30.16036606))))));
        const double a2 = 144725228442.0 + y * (2300535178.0 + y * (18583304.74 +
                          y * (99447.43394 + y * (376.9991397 + y))));
        return a1 / a2;
    }
    const double z = 8.0 / ax;
    const double y = z * z;
    const double xx = ax - 2.356194491;
    const double a1 = 1.0 + y * (0.183105e-2 + y * (-0.3516396496e-4 +
                      y * (0.2457520174e-5 + y * (-0.240337019e-6))));
    const double a2 = 0.04687499995 + y * (-0.2002690873e-3 + y * (0.8449199096e-5 +
                      y * (-0.88228987e-6 + y * 0.105787412e-6)));
    double ans = std::sqrt(0.636619772 / ax) * (std::cos(xx) * a1 - z * std::sin(xx) * a2);
    if (x < 0.0) ans = -ans;
    return ans;
}
double BesselY0(double x) {
    if (x < 8.0) {
        const double y = x * x;
        const double a1 = -2957821389.0 + y * (7062834065.0 + y * (-512359803.6 +
                          y * (10879881.29 + y * (-86327.92757 + y * 228.4622733))));
        const double a2 = 40076544269.0 + y * (745249964.8 + y * (7189466.438 +
                          y * (47447.26470 + y * (226.1030244 + y))));
        return a1 / a2 + 0.636619772 * BesselJ0(x) * std::log(x);
    }
    const double z = 8.0 / x;
    const double y = z * z;
    const double xx = x - 0.785398164;
    const double a1 = 1.0 + y * (-0.1098628627e-2 + y * (0.2734510407e-4 +
                      y * (-0.2073370639e-5 + y * 0.2093887211e-6)));
    const double a2 = -0.1562499995e-1 + y * (0.1430488765e-3 + y * (-0.6911147651e-5 +
                      y * (0.7621095161e-6 + y * (-0.934935152e-7))));
    return std::sqrt(0.636619772 / x) * (std::sin(xx) * a1 + z * std::cos(xx) * a2);
}
double BesselY1(double x) {
    if (x < 8.0) {
        const double y = x * x;
        const double a1 = x * (-0.4900604943e13 + y * (0.1275274390e13 + y * (-0.5153438139e11 +
                          y * (0.7349264551e9 + y * (-0.4237922726e7 + y * 0.8511937935e4)))));
        const double a2 = 0.2499580570e14 + y * (0.4244419664e12 + y * (0.3733650367e10 +
                          y * (0.2245904002e8 + y * (0.1020426050e6 + y * (0.3549632885e3 + y)))));
        return a1 / a2 + 0.636619772 * (BesselJ1(x) * std::log(x) - 1.0 / x);
    }
    const double z = 8.0 / x;
    const double y = z * z;
    const double xx = x - 2.356194491;
    const double a1 = 1.0 + y * (0.183105e-2 + y * (-0.3516396496e-4 +
                      y * (0.2457520174e-5 + y * (-0.240337019e-6))));
    const double a2 = 0.04687499995 + y * (-0.2002690873e-3 + y * (0.8449199096e-5 +
                      y * (-0.88228987e-6 + y * 0.105787412e-6)));
    return std::sqrt(0.636619772 / x) * (std::sin(xx) * a1 + z * std::cos(xx) * a2);
}
double BesselJn(int n, double x) {
    if (n == 0) return BesselJ0(x);
    if (n == 1) return BesselJ1(x);
    if (n < 0) {
        const double v = BesselJn(-n, x);
        return (n % 2 == 0) ? v : -v;
    }
    double a = BesselJ0(x), b = BesselJ1(x);
    for (int i = 1; i < n; ++i) {
        const double c = (2.0 * i / x) * b - a;
        a = b;
        b = c;
    }
    return b;
}
double BesselYn(int n, double x) {
    if (n == 0) return BesselY0(x);
    if (n == 1) return BesselY1(x);
    if (n < 0) {
        const double v = BesselYn(-n, x);
        return (n % 2 == 0) ? v : -v;
    }
    double a = BesselY0(x), b = BesselY1(x);
    for (int i = 1; i < n; ++i) {
        const double c = (2.0 * i / x) * b - a;
        a = b;
        b = c;
    }
    return b;
}
} // namespace

void MinimalHle::RegisterCoreDllStrSafeCrt() {
    auto reg = [this](uint16_t ord, const char* name, auto fn) {
        loader_.RegisterFunction(ord, name, BindApi(fn));
    };
    auto regRaw = [this](uint16_t ord, const char* name, GuestLoader::Handler h) {
        loader_.RegisterFunction(ord, name, std::move(h));
    };

    auto wCopy = [this](U dst, U size, U src, U copyN, bool hasN, bool bytes,
                        U endp, U remp, U flags) -> U {
        const U cap = bytes ? (size / 2u) : size;
        return SsCopyImpl<wchar_t>(mem_, dst, cap, src, copyN, hasN, endp, remp, flags, bytes);
    };
    auto aCopy = [this](U dst, U size, U src, U copyN, bool hasN, bool bytes,
                        U endp, U remp, U flags) -> U {
        return SsCopyImpl<char>(mem_, dst, size, src, copyN, hasN, endp, remp, flags, bytes);
    };
    auto wCat = [this](U dst, U size, U src, U addN, bool hasN, bool bytes,
                       U endp, U remp, U flags) -> U {
        const U cap = bytes ? (size / 2u) : size;
        return SsCatImpl<wchar_t>(mem_, dst, cap, src, addN, hasN, endp, remp, flags, bytes);
    };
    auto aCat = [this](U dst, U size, U src, U addN, bool hasN, bool bytes,
                       U endp, U remp, U flags) -> U {
        return SsCatImpl<char>(mem_, dst, size, src, addN, hasN, endp, remp, flags, bytes);
    };
    auto wLen = [this](U p, U maxs, U outp, bool bytes) -> U {
        return SsLengthImpl<wchar_t>(mem_, p, bytes ? (maxs / 2u) : maxs, outp, bytes);
    };
    auto aLen = [this](U p, U maxs, U outp, bool bytes) -> U {
        return SsLengthImpl<char>(mem_, p, maxs, outp, bytes);
    };

    // --- Wide StrSafe (26) ---
    reg(1689, "StringCchCopyW", [wCopy](U d, U n, U s) { return wCopy(d, n, s, 0, false, false, 0, 0, 0); });
    reg(1690, "StringCbCopyW", [wCopy](U d, U n, U s) { return wCopy(d, n, s, 0, false, true, 0, 0, 0); });
    reg(1691, "StringCchCopyExW", [wCopy](U d, U n, U s, U e, U r, U f) { return wCopy(d, n, s, 0, false, false, e, r, f); });
    reg(1692, "StringCbCopyExW", [wCopy](U d, U n, U s, U e, U r, U f) { return wCopy(d, n, s, 0, false, true, e, r, f); });
    reg(1693, "StringCchCatW", [wCat](U d, U n, U s) { return wCat(d, n, s, 0, false, false, 0, 0, 0); });
    reg(1694, "StringCbCatW", [wCat](U d, U n, U s) { return wCat(d, n, s, 0, false, true, 0, 0, 0); });
    reg(1695, "StringCchCatExW", [wCat](U d, U n, U s, U e, U r, U f) { return wCat(d, n, s, 0, false, false, e, r, f); });
    reg(1696, "StringCbCatExW", [wCat](U d, U n, U s, U e, U r, U f) { return wCat(d, n, s, 0, false, true, e, r, f); });
    reg(1697, "StringCchVPrintfW", [this](U d, U n, U fmt, U va) { return SsVPrintfCall<wchar_t>(mem_, d, n, fmt, va, 0, 0, false); });
    reg(1698, "StringCbVPrintfW", [this](U d, U n, U fmt, U va) { return SsVPrintfCall<wchar_t>(mem_, d, n, fmt, va, 0, 0, true); });
    regRaw(1699, "StringCchPrintfW", [this](GuestCpu& c) { c.Regs()[0] = SsPrintfDirect<wchar_t>(mem_, c, false, false); });
    regRaw(1700, "StringCbPrintfW", [this](GuestCpu& c) { c.Regs()[0] = SsPrintfDirect<wchar_t>(mem_, c, true, false); });
    regRaw(1701, "StringCchPrintfExW", [this](GuestCpu& c) { c.Regs()[0] = SsPrintfDirect<wchar_t>(mem_, c, false, true); });
    regRaw(1702, "StringCbPrintfExW", [this](GuestCpu& c) { c.Regs()[0] = SsPrintfDirect<wchar_t>(mem_, c, true, true); });
    reg(1703, "StringCchVPrintfExW", [this](U d, U n, U e, U r, U, U fmt, U va) { return SsVPrintfCall<wchar_t>(mem_, d, n, fmt, va, e, r, false); });
    reg(1704, "StringCbVPrintfExW", [this](U d, U n, U e, U r, U, U fmt, U va) { return SsVPrintfCall<wchar_t>(mem_, d, n, fmt, va, e, r, true); });
    reg(1742, "StringCchCopyNW", [wCopy](U d, U n, U s, U m) { return wCopy(d, n, s, m, true, false, 0, 0, 0); });
    reg(1743, "StringCbCopyNW", [wCopy](U d, U n, U s, U m) { return wCopy(d, n, s, m / 2u, true, true, 0, 0, 0); });
    reg(1744, "StringCchCatNW", [wCat](U d, U n, U s, U m) { return wCat(d, n, s, m, true, false, 0, 0, 0); });
    reg(1745, "StringCbCatNW", [wCat](U d, U n, U s, U m) { return wCat(d, n, s, m / 2u, true, true, 0, 0, 0); });
    reg(1746, "StringCchCatNExW", [wCat](U d, U n, U s, U m, U e, U r, U f) { return wCat(d, n, s, m, true, false, e, r, f); });
    reg(1747, "StringCbCatNExW", [wCat](U d, U n, U s, U m, U e, U r, U f) { return wCat(d, n, s, m / 2u, true, true, e, r, f); });
    reg(1748, "StringCchLengthW", [wLen](U p, U m, U o) { return wLen(p, m, o, false); });
    reg(1749, "StringCbLengthW", [wLen](U p, U m, U o) { return wLen(p, m, o, true); });
    reg(1868, "StringCchCopyNExW", [wCopy](U d, U n, U s, U m, U e, U r, U f) { return wCopy(d, n, s, m, true, false, e, r, f); });
    reg(1869, "StringCbCopyNExW", [wCopy](U d, U n, U s, U m, U e, U r, U f) { return wCopy(d, n, s, m / 2u, true, true, e, r, f); });

    // --- ANSI StrSafe (24) ---
    reg(1705, "StringCchCopyA", [aCopy](U d, U n, U s) { return aCopy(d, n, s, 0, false, false, 0, 0, 0); });
    reg(1706, "StringCbCopyA", [aCopy](U d, U n, U s) { return aCopy(d, n, s, 0, false, true, 0, 0, 0); });
    reg(1707, "StringCchCopyExA", [aCopy](U d, U n, U s, U e, U r, U f) { return aCopy(d, n, s, 0, false, false, e, r, f); });
    reg(1708, "StringCbCopyExA", [aCopy](U d, U n, U s, U e, U r, U f) { return aCopy(d, n, s, 0, false, true, e, r, f); });
    reg(1709, "StringCchCatA", [aCat](U d, U n, U s) { return aCat(d, n, s, 0, false, false, 0, 0, 0); });
    reg(1710, "StringCbCatA", [aCat](U d, U n, U s) { return aCat(d, n, s, 0, false, true, 0, 0, 0); });
    reg(1711, "StringCchCatExA", [aCat](U d, U n, U s, U e, U r, U f) { return aCat(d, n, s, 0, false, false, e, r, f); });
    reg(1712, "StringCbCatExA", [aCat](U d, U n, U s, U e, U r, U f) { return aCat(d, n, s, 0, false, true, e, r, f); });
    reg(1713, "StringCchVPrintfA", [this](U d, U n, U fmt, U va) { return SsVPrintfCall<char>(mem_, d, n, fmt, va, 0, 0, false); });
    reg(1714, "StringCbVPrintfA", [this](U d, U n, U fmt, U va) { return SsVPrintfCall<char>(mem_, d, n, fmt, va, 0, 0, true); });
    regRaw(1715, "StringCchPrintfA", [this](GuestCpu& c) { c.Regs()[0] = SsPrintfDirect<char>(mem_, c, false, false); });
    regRaw(1716, "StringCbPrintfA", [this](GuestCpu& c) { c.Regs()[0] = SsPrintfDirect<char>(mem_, c, true, false); });
    regRaw(1717, "StringCchPrintfExA", [this](GuestCpu& c) { c.Regs()[0] = SsPrintfDirect<char>(mem_, c, false, true); });
    regRaw(1718, "StringCbPrintfExA", [this](GuestCpu& c) { c.Regs()[0] = SsPrintfDirect<char>(mem_, c, true, true); });
    reg(1719, "StringCchVPrintfExA", [this](U d, U n, U e, U r, U, U fmt, U va) { return SsVPrintfCall<char>(mem_, d, n, fmt, va, e, r, false); });
    reg(1720, "StringCbVPrintfExA", [this](U d, U n, U e, U r, U, U fmt, U va) { return SsVPrintfCall<char>(mem_, d, n, fmt, va, e, r, true); });
    reg(1750, "StringCchCopyNA", [aCopy](U d, U n, U s, U m) { return aCopy(d, n, s, m, true, false, 0, 0, 0); });
    reg(1751, "StringCbCopyNA", [aCopy](U d, U n, U s, U m) { return aCopy(d, n, s, m, true, true, 0, 0, 0); });
    reg(1752, "StringCchCatNA", [aCat](U d, U n, U s, U m) { return aCat(d, n, s, m, true, false, 0, 0, 0); });
    reg(1753, "StringCbCatNA", [aCat](U d, U n, U s, U m) { return aCat(d, n, s, m, true, true, 0, 0, 0); });
    reg(1754, "StringCchCatNExA", [aCat](U d, U n, U s, U m, U e, U r, U f) { return aCat(d, n, s, m, true, false, e, r, f); });
    reg(1755, "StringCbCatNExA", [aCat](U d, U n, U s, U m, U e, U r, U f) { return aCat(d, n, s, m, true, true, e, r, f); });
    reg(1756, "StringCchLengthA", [aLen](U p, U m, U o) { return aLen(p, m, o, false); });
    reg(1757, "StringCbLengthA", [aLen](U p, U m, U o) { return aLen(p, m, o, true); });

    auto snBounded = [this](U buf, U count, const std::string& out) -> int32_t {
        if (count == 0) return -1;
        if (out.size() >= count) {
            const std::string t = out.substr(0, static_cast<size_t>(count - 1));
            GWrite<char>(mem_, buf, t);
            return -1;
        }
        if (!GWrite<char>(mem_, buf, out)) return -1;
        return static_cast<int32_t>(out.size());
    };

    // --- String / memory / ctype / conversions ---
    reg(31, "memchr", [this](U p, int32_t c, U n) -> U {
        const unsigned char target = static_cast<unsigned char>(c);
        unsigned char buf[4096];
        U off = 0;
        while (off < n) {
            const U part = std::min<U>(static_cast<U>(sizeof buf), n - off);
            if (!mem_.ReadBytes(p + off, buf, part)) return 0u;
            for (U i = 0; i < part; ++i)
                if (buf[i] == target) return p + off + i;
            off += part;
        }
        return 0u;
    });
    reg(62, "wcscspn", [this](U sva, U rva) -> U {
        auto s = GRead<wchar_t>(mem_, sva);
        auto r = GRead<wchar_t>(mem_, rva);
        const auto pos = s.find_first_of(r);
        return pos == std::wstring::npos ? static_cast<U>(s.size()) : static_cast<U>(pos);
    });
    reg(67, "_wcsnset", [this](U s, U c, U n) -> U {
        if (!s) return 0u;
        const wchar_t ch = static_cast<wchar_t>(c & 0xFFFFu);
        for (U i = 0; i < n; ++i) {
            wchar_t cur{};
            if (!mem_.ReadBytes(s + i * 2u, &cur, 2) || cur == 0) break;
            mem_.WriteBytes(s + i * 2u, &ch, 2);
        }
        return s;
    });
    reg(68, "wcspbrk", [this](U sva, U ava) -> U {
        if (!sva) return 0u;
        auto s = GRead<wchar_t>(mem_, sva);
        auto a = GRead<wchar_t>(mem_, ava);
        const auto pos = s.find_first_of(a);
        return pos == std::wstring::npos ? 0u : sva + 2u * static_cast<U>(pos);
    });
    reg(71, "_wcsset", [this](U s, U c) -> U {
        if (!s) return 0u;
        const wchar_t ch = static_cast<wchar_t>(c & 0xFFFFu);
        for (U i = 0; i < kLimit; ++i) {
            wchar_t cur{};
            if (!mem_.ReadBytes(s + i * 2u, &cur, 2) || cur == 0) break;
            mem_.WriteBytes(s + i * 2u, &ch, 2);
        }
        return s;
    });
    reg(72, "wcsspn", [this](U sva, U ava) -> U {
        auto s = GRead<wchar_t>(mem_, sva);
        auto a = GRead<wchar_t>(mem_, ava);
        size_t i = 0;
        while (i < s.size() && a.find(s[i]) != std::wstring::npos) ++i;
        return static_cast<U>(i);
    });
    reg(75, "wcstombs", [this](U dst, U src, U n) -> U {
        auto w = GRead<wchar_t>(mem_, src);
        const int need = WideCharToMultiByte(CP_ACP, 0, w.data(), int(w.size()), nullptr, 0,
                                             nullptr, nullptr);
        if (need < 0) return static_cast<U>(-1);
        if (!dst) return static_cast<U>(need);
        if (n == 0) return 0u;
        std::string out(size_t(need), '\0');
        if (need > 0)
            WideCharToMultiByte(CP_ACP, 0, w.data(), int(w.size()), out.data(), need,
                                nullptr, nullptr);
        const U copy = std::min<U>(n, static_cast<U>(out.size()));
        if (copy && !mem_.WriteBytes(dst, out.data(), copy)) return static_cast<U>(-1);
        if (out.size() < n) {
            const char z = 0;
            mem_.WriteBytes(dst + copy, &z, 1);
        }
        return copy;
    });
    reg(76, "mbstowcs", [this](U dst, U src, U n) -> U {
        auto s = GRead<char>(mem_, src);
        const int need = MultiByteToWideChar(CP_ACP, 0, s.data(), int(s.size()), nullptr, 0);
        if (need < 0) return static_cast<U>(-1);
        if (!dst) return static_cast<U>(need);
        if (n == 0) return 0u;
        std::wstring out(size_t(need), L'\0');
        if (need > 0)
            MultiByteToWideChar(CP_ACP, 0, s.data(), int(s.size()), out.data(), need);
        const U copy = std::min<U>(n, static_cast<U>(out.size()));
        if (copy && !mem_.WriteBytes(dst, out.data(), copy * 2u)) return static_cast<U>(-1);
        if (out.size() < n) {
            const wchar_t z = 0;
            mem_.WriteBytes(dst + copy * 2u, &z, 2);
        }
        return copy;
    });
    reg(79, "_wtoll", [this](U p) -> int64_t {
        auto s = GRead<wchar_t>(mem_, p);
        return static_cast<int64_t>(std::wcstoll(s.c_str(), nullptr, 10));
    });
    reg(1063, "strcat", [this](U dst, U src) -> U {
        if (!dst) return 0u;
        auto s = GRead<char>(mem_, dst) + GRead<char>(mem_, src);
        return GWrite<char>(mem_, dst, s) ? dst : 0u;
    });
    reg(1067, "strcspn", [this](U sva, U rva) -> U {
        auto s = GRead<char>(mem_, sva);
        auto r = GRead<char>(mem_, rva);
        const auto pos = s.find_first_of(r);
        return pos == std::string::npos ? static_cast<U>(s.size()) : static_cast<U>(pos);
    });
    reg(1070, "strncmp", [this](U a, U b, U n) -> int32_t {
        auto x = GRead<char>(mem_, a, n);
        auto y = GRead<char>(mem_, b, n);
        return static_cast<int32_t>(std::strncmp(x.c_str(), y.c_str(), static_cast<size_t>(n)));
    });
    reg(1071, "strncpy", [this](U dst, U src, U n) -> U {
        if (!dst || n > kLimit) return 0u;
        auto s = GRead<char>(mem_, src, n);
        std::string out = s;
        out.resize(n, '\0');
        if (n == 0) return dst;
        return mem_.WriteBytes(dst, out.data(), n) ? dst : 0u;
    });
    reg(1073, "strtok", [this](GuestCpu& c, U p, U delim) -> U {
        if (!p) p = c.strtok_next;
        c.strtok_next = 0u;
        if (!p) return 0u;
        auto s = GRead<char>(mem_, p);
        auto d = GRead<char>(mem_, delim);
        const size_t first = s.find_first_not_of(d);
        if (first == std::string::npos) return 0u;
        const size_t last = s.find_first_of(d, first);
        if (last != std::string::npos) {
            const char z = 0;
            mem_.WriteBytes(p + static_cast<U>(last), &z, 1);
            c.strtok_next = p + static_cast<U>(last + 1);
        }
        return p + static_cast<U>(first);
    });
    reg(1074, "_swab", [this](U src, U dst, int32_t n) {
        if (!src || !dst || n <= 1) return;
        char a{}, b{};
        for (int32_t i = 0; i + 1 < n; i += 2) {
            if (!mem_.ReadBytes(src + U(i), &a, 1) || !mem_.ReadBytes(src + U(i + 1), &b, 1))
                return;
            mem_.WriteBytes(dst + U(i), &b, 1);
            mem_.WriteBytes(dst + U(i + 1), &a, 1);
        }
    });
    reg(1089, "__strgtold12", [this](U pld, U phend, U pes, int32_t cch) -> int32_t {
        if (pld) {
            const unsigned char z[12]{};
            mem_.WriteBytes(pld, z, 12);
        }
        auto s = GRead<char>(mem_, pes, cch > 0 ? static_cast<U>(cch) : kLimit);
        char* end = nullptr;
        static_cast<void>(std::strtod(s.c_str(), &end));
        if (phend) {
            U eva = pes + safeDiff(static_cast<const char*>(end), s.c_str());
            mem_.WriteBytes(phend, &eva, 4);
        }
        return 0;
    });
    reg(1406, "strpbrk", [this](U sva, U ava) -> U {
        if (!sva) return 0u;
        auto s = GRead<char>(mem_, sva);
        auto a = GRead<char>(mem_, ava);
        const auto pos = s.find_first_of(a);
        return pos == std::string::npos ? 0u : sva + static_cast<U>(pos);
    });
    reg(1408, "strspn", [this](U sva, U ava) -> U {
        auto s = GRead<char>(mem_, sva);
        auto a = GRead<char>(mem_, ava);
        size_t i = 0;
        while (i < s.size() && a.find(s[i]) != std::string::npos) ++i;
        return static_cast<U>(i);
    });
    reg(1410, "_stricmp", [this](U a, U b) -> int32_t {
        auto x = GRead<char>(mem_, a);
        auto y = GRead<char>(mem_, b);
        return StrCmpNoCase(x, y, std::max(x.size(), y.size()) + 1);
    });
    reg(1411, "_strnicmp", [this](U a, U b, U n) -> int32_t {
        auto x = GRead<char>(mem_, a, n);
        auto y = GRead<char>(mem_, b, n);
        return StrCmpNoCase(x, y, static_cast<size_t>(n));
    });
    reg(1412, "_strnset", [this](U s, int32_t c, U n) -> U {
        if (!s) return 0u;
        const char ch = static_cast<char>(c);
        for (U i = 0; i < n; ++i) {
            char cur{};
            if (!mem_.ReadBytes(s + i, &cur, 1) || cur == 0) break;
            mem_.WriteBytes(s + i, &ch, 1);
        }
        return s;
    });
    reg(1413, "_strrev", [this](U s) -> U {
        if (!s) return 0u;
        auto str = GRead<char>(mem_, s);
        std::reverse(str.begin(), str.end());
        return GWrite<char>(mem_, s, str) ? s : 0u;
    });
    reg(1414, "_strset", [this](U s, int32_t c) -> U {
        if (!s) return 0u;
        const char ch = static_cast<char>(c);
        for (U i = 0; i < kLimit; ++i) {
            char cur{};
            if (!mem_.ReadBytes(s + i, &cur, 1) || cur == 0) break;
            mem_.WriteBytes(s + i, &ch, 1);
        }
        return s;
    });
    reg(1415, "_strlwr", [this](U s) -> U {
        if (!s) return 0u;
        auto str = GRead<char>(mem_, s);
        for (char& c : str) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        return GWrite<char>(mem_, s, str) ? s : 0u;
    });
    reg(1416, "_strupr", [this](U s) -> U {
        if (!s) return 0u;
        auto str = GRead<char>(mem_, s);
        for (char& c : str) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
        return GWrite<char>(mem_, s, str) ? s : 0u;
    });
    reg(1417, "_isctype", [](int32_t c, int32_t mask) -> int32_t {
        return IsCtypeImpl(c, mask);
    });
    reg(2055, "_mbmemset", [this](U dst, int32_t ch, U count) -> U {
        if (!dst) return 0u;
        unsigned char buf[4096];
        std::memset(buf, ch, sizeof buf);
        U off = 0;
        while (off < count) {
            const U part = std::min<U>(static_cast<U>(sizeof buf), count - off);
            if (!mem_.WriteBytes(dst + off, buf, part)) return 0u;
            off += part;
        }
        return dst;
    });
    reg(1025, "_itoa", [this](int32_t v, U dst, int32_t radix) -> U {
        const bool neg = v < 0;
        const uint64_t mag = neg ? static_cast<uint64_t>(-static_cast<int64_t>(v))
                                 : static_cast<uint64_t>(v);
        return WriteRadix<char>(mem_, dst, mag, neg, radix) ? dst : 0u;
    });
    reg(1039, "_ltoa", [this](int32_t v, U dst, int32_t radix) -> U {
        const bool neg = v < 0;
        const uint64_t mag = neg ? static_cast<uint64_t>(-static_cast<int64_t>(v))
                                 : static_cast<uint64_t>(v);
        return WriteRadix<char>(mem_, dst, mag, neg, radix) ? dst : 0u;
    });
    reg(1040, "_ltow", [this](int32_t v, U dst, int32_t radix) -> U {
        const bool neg = v < 0;
        const uint64_t mag = neg ? static_cast<uint64_t>(-static_cast<int64_t>(v))
                                 : static_cast<uint64_t>(v);
        return WriteRadix<wchar_t>(mem_, dst, mag, neg, radix) ? dst : 0u;
    });
    reg(1079, "_ultoa", [this](U v, U dst, int32_t radix) -> U {
        return WriteRadix<char>(mem_, dst, static_cast<uint64_t>(v), false, radix) ? dst : 0u;
    });
    reg(1080, "_ultow", [this](U v, U dst, int32_t radix) -> U {
        return WriteRadix<wchar_t>(mem_, dst, static_cast<uint64_t>(v), false, radix) ? dst : 0u;
    });

    // --- Formatted I/O ---
    reg(57, "wvsprintfW", [this](U dst, U fmtVa, U va) -> int32_t {
        std::wstring out;
        if (!FormatViaVa<wchar_t>(mem_, fmtVa, va, out)) return 0;
        if (dst) GWrite<wchar_t>(mem_, dst, out);
        return static_cast<int32_t>(out.size());
    });
    regRaw(653, "sscanf", [this](GuestCpu& c) {
        auto input = GRead<char>(mem_, c.Regs()[0], kLimit);
        c.Regs()[0] = static_cast<U>(ScanDirectFixed<char>(mem_, c, 2, input));
    });
    reg(721, "vfwprintf", [this](U h, U fmtVa, U va) -> int32_t {
        auto slot = CrtFiles().Lookup(h);
        std::wstring out;
        if (!slot || !FormatViaVa<wchar_t>(mem_, fmtVa, va, out)) return -1;
        std::lock_guard io_lock(slot->io_mutex);
        return slot->file ? EmitFile<wchar_t>(slot->file, out) : -1;
    });
    regRaw(729, "_snprintf", [this, snBounded](GuestCpu& c) {
        AbiSlotReader rd(c);
        const U buf = rd.Next();
        const U count = rd.Next();
        const U fmtVa = rd.Next();
        auto fmt = GRead<char>(mem_, fmtVa, kLimit);
        ArgSource args{&mem_, &rd, 0, false};
        std::string out;
        int32_t rc = -1;
        if (FormatText<char>(mem_, fmt, args, out)) rc = snBounded(buf, count, out);
        c.Regs()[0] = static_cast<U>(rc);
    });
    regRaw(735, "fwscanf", [this](GuestCpu& c) {
        auto slot = CrtFiles().Lookup(c.Regs()[0]);
        std::wstring input;
        bool ok = false;
        if (slot) {
            std::lock_guard io_lock(slot->io_mutex);
            ok = slot->file && ReadLineW(slot->file, input);
        }
        const int32_t rc = ok ? ScanDirectFixed<wchar_t>(mem_, c, 2, input) : -1;
        c.Regs()[0] = static_cast<U>(rc);
    });
    regRaw(867, "fwprintf", [this](GuestCpu& c) {
        auto slot = CrtFiles().Lookup(c.Regs()[0]);
        std::wstring out;
        int32_t rc = -1;
        if (slot && FormatDirectFixed<wchar_t>(mem_, c, 2, out)) {
            std::lock_guard io_lock(slot->io_mutex);
            if (slot->file) rc = EmitFile<wchar_t>(slot->file, out);
        }
        c.Regs()[0] = static_cast<U>(rc);
    });
    reg(1100, "_getstdfilex", [](int32_t idx) -> U {
        if (idx == 0) return CrtFileTable::kStdinHandle;
        if (idx == 1) return CrtFileTable::kStdoutHandle;
        if (idx == 2) return CrtFileTable::kStderrHandle;
        return 0u;
    });
    regRaw(1101, "scanf", [this](GuestCpu& c) {
        std::string input;
        int32_t rc;
        if (!ReadLineA(stdin, input))
            rc = -1;
        else
            rc = ScanDirectFixed<char>(mem_, c, 1, input);
        c.Regs()[0] = static_cast<U>(rc);
    });
    regRaw(1102, "printf", [this](GuestCpu& c) {
        std::string out;
        int32_t rc = -1;
        if (FormatDirectFixed<char>(mem_, c, 1, out)) rc = EmitFile<char>(stdout, out);
        c.Regs()[0] = static_cast<U>(rc);
    });
    reg(1103, "vprintf", [this](U fmtVa, U va) -> int32_t {
        std::string out;
        if (!FormatViaVa<char>(mem_, fmtVa, va, out)) return -1;
        return EmitFile<char>(stdout, out);
    });
    reg(1104, "getchar", []() -> int32_t { return std::getchar(); });
    reg(1105, "putchar", [](int32_t ch) -> int32_t { return std::putchar(ch); });
    reg(1106, "gets", [this](U buf) -> U {
        if (!buf) return 0u;
        char tmp[4096];
        if (!std::fgets(tmp, sizeof tmp, stdin)) return 0u;
        std::string s(tmp);
        while (!s.empty() && (s.back() == '\n' || s.back() == '\r')) s.pop_back();
        return GWrite<char>(mem_, buf, s) ? buf : 0u;
    });
    reg(1107, "puts", [this](U p) -> int32_t {
        auto s = GRead<char>(mem_, p);
        if (std::fwrite(s.data(), 1, s.size(), stdout) != s.size()) return -1;
        if (std::fputc('\n', stdout) == EOF) return -1;
        return 0;
    });
    reg(1108, "fgetc", [this](U h) -> int32_t {
        auto slot = CrtFiles().Lookup(h);
        if (!slot) return -1;
        std::lock_guard io_lock(slot->io_mutex);
        return slot->file ? std::fgetc(slot->file) : -1;
    });
    reg(1110, "fputc", [this](int32_t ch, U h) -> int32_t {
        auto slot = CrtFiles().Lookup(h);
        if (!slot) return -1;
        std::lock_guard io_lock(slot->io_mutex);
        return slot->file ? std::fputc(ch, slot->file) : -1;
    });
    reg(1112, "ungetc", [this](int32_t ch, U h) -> int32_t {
        auto slot = CrtFiles().Lookup(h);
        if (!slot) return -1;
        std::lock_guard io_lock(slot->io_mutex);
        return slot->file ? std::ungetc(ch, slot->file) : -1;
    });
    regRaw(1114, "fscanf", [this](GuestCpu& c) {
        auto slot = CrtFiles().Lookup(c.Regs()[0]);
        std::string input;
        bool ok = false;
        if (slot) {
            std::lock_guard io_lock(slot->io_mutex);
            ok = slot->file && ReadLineA(slot->file, input);
        }
        const int32_t rc = ok ? ScanDirectFixed<char>(mem_, c, 2, input) : -1;
        c.Regs()[0] = static_cast<U>(rc);
    });
    regRaw(1115, "fprintf", [this](GuestCpu& c) {
        auto slot = CrtFiles().Lookup(c.Regs()[0]);
        std::string out;
        int32_t rc = -1;
        if (slot && FormatDirectFixed<char>(mem_, c, 2, out)) {
            std::lock_guard io_lock(slot->io_mutex);
            if (slot->file) rc = EmitFile<char>(slot->file, out);
        }
        c.Regs()[0] = static_cast<U>(rc);
    });
    reg(1116, "vfprintf", [this](U h, U fmtVa, U va) -> int32_t {
        auto slot = CrtFiles().Lookup(h);
        std::string out;
        if (!slot || !FormatViaVa<char>(mem_, fmtVa, va, out)) return -1;
        std::lock_guard io_lock(slot->io_mutex);
        return slot->file ? EmitFile<char>(slot->file, out) : -1;
    });
    reg(1117, "_wfdopen", [this](U h, U modeVa) -> U {
        auto mode = GRead<wchar_t>(mem_, modeVa);
        if (!h || !IsValidCrtOpenMode(mode)) return 0u;
        auto fh = Lookup(h);
        if (!fh || fh->kind != Handle::File || !fh->value || fh->value == INVALID_HANDLE_VALUE)
            return 0u;
        HANDLE dup = nullptr;
        if (!::DuplicateHandle(::GetCurrentProcess(), fh->value, ::GetCurrentProcess(), &dup, 0, FALSE,
                               DUPLICATE_SAME_ACCESS) ||
            !dup || dup == INVALID_HANDLE_VALUE) {
            return 0u;
        }
        size_t p = 0;
        while (p < mode.size() && mode[p] == L' ') ++p;
        int flags = 0;
        if (mode.find(L'+') != std::wstring::npos) flags |= _O_RDWR;
        else if (p < mode.size() && mode[p] == L'r') flags |= _O_RDONLY;
        else flags |= _O_WRONLY;
        if (p < mode.size() && mode[p] == L'a') flags |= _O_APPEND;
        if (mode.find(L't') != std::wstring::npos) flags |= _O_TEXT;
        else if (mode.find(L'b') != std::wstring::npos) flags |= _O_BINARY;
        int fd = ::_open_osfhandle(reinterpret_cast<intptr_t>(dup), flags);
        if (fd < 0) {
            ::CloseHandle(dup);
            return 0u;
        }
        FILE* f = ::_wfdopen(fd, mode.c_str());
        if (!f) {
            ::_close(fd);
            return 0u;
        }
        // Associate guest handle h with the new stream so fclose() releases h (WinCE ownership).
        return CrtFiles().Insert(f, h);
    });
    reg(1119, "_fcloseall", [this]() -> int32_t {
        auto [to_close, os_ids] = CrtFiles().DetachAll();
        for (U id : os_ids) ReleaseHandle(id);
        int count = 0;
        for (auto& slot : to_close) {
            FILE* f = nullptr;
            {
                std::lock_guard io_lock(slot->io_mutex);
                f = std::exchange(slot->file, nullptr);
            }
            if (f) {
                std::fclose(f);
                ++count;
            }
        }
        return count;
    });
    reg(1123, "_flushall", [this]() -> int32_t { return CrtFiles().FlushAll(); });
    // WinCE _fileno(FILE*) returns the underlying Win32 HANDLE (void*), not a POSIX int fd.
    reg(1124, "_fileno", [this](U h) -> U { return CrtStreamToOsHandle(h); });
    reg(1127, "clearerr", [this](U h) {
        auto slot = CrtFiles().Lookup(h);
        if (!slot) return;
        std::lock_guard io_lock(slot->io_mutex);
        if (slot->file) std::clearerr(slot->file);
    });
    reg(1128, "fgetpos", [this](U h, U posVa) -> int32_t {
        auto slot = CrtFiles().Lookup(h);
        if (!slot) return -1;
        long p = -1;
        {
            std::lock_guard io_lock(slot->io_mutex);
            if (slot->file) p = std::ftell(slot->file);
        }
        if (p < 0) return -1;
        const int32_t v = static_cast<int32_t>(p);
        return mem_.WriteBytes(posVa, &v, 4) ? 0 : -1;
    });
    reg(1129, "fsetpos", [this](U h, U posVa) -> int32_t {
        auto slot = CrtFiles().Lookup(h);
        if (!slot) return -1;
        int32_t v = 0;
        if (!mem_.ReadBytes(posVa, &v, 4)) return -1;
        std::lock_guard io_lock(slot->io_mutex);
        return slot->file && std::fseek(slot->file, static_cast<long>(v), SEEK_SET) == 0 ? 0 : -1;
    });
    regRaw(1133, "wscanf", [this](GuestCpu& c) {
        std::wstring input;
        int32_t rc;
        if (!ReadLineW(stdin, input))
            rc = -1;
        else
            rc = ScanDirectFixed<wchar_t>(mem_, c, 1, input);
        c.Regs()[0] = static_cast<U>(rc);
    });
    regRaw(1134, "wprintf", [this](GuestCpu& c) {
        std::wstring out;
        int32_t rc = -1;
        if (FormatDirectFixed<wchar_t>(mem_, c, 1, out)) rc = EmitFile<wchar_t>(stdout, out);
        c.Regs()[0] = static_cast<U>(rc);
    });
    reg(1135, "vwprintf", [this](U fmtVa, U va) -> int32_t {
        std::wstring out;
        if (!FormatViaVa<wchar_t>(mem_, fmtVa, va, out)) return -1;
        return EmitFile<wchar_t>(stdout, out);
    });
    reg(1136, "getwchar", []() -> int32_t { return static_cast<int32_t>(std::getwchar()); });
    reg(1137, "putwchar", [](int32_t ch) -> int32_t {
        return static_cast<int32_t>(std::putwchar(static_cast<wchar_t>(ch)));
    });
    reg(1138, "_getws", [this](U buf) -> U {
        if (!buf) return 0u;
        wchar_t tmp[4096];
        if (!std::fgetws(tmp, 4096, stdin)) return 0u;
        std::wstring s(tmp);
        while (!s.empty() && (s.back() == L'\n' || s.back() == L'\r')) s.pop_back();
        return GWrite<wchar_t>(mem_, buf, s) ? buf : 0u;
    });
    reg(1139, "_putws", [this](U p) -> int32_t {
        auto s = GRead<wchar_t>(mem_, p);
        return EmitFile<wchar_t>(stdout, s + L"\n") < 0 ? -1 : 0;
    });
    reg(1141, "fputwc", [this](int32_t ch, U h) -> int32_t {
        auto slot = CrtFiles().Lookup(h);
        if (!slot) return -1;
        std::lock_guard io_lock(slot->io_mutex);
        return slot->file ? static_cast<int32_t>(std::fputwc(static_cast<wchar_t>(ch), slot->file)) : -1;
    });
    reg(1142, "ungetwc", [this](int32_t ch, U h) -> int32_t {
        auto slot = CrtFiles().Lookup(h);
        if (!slot) return -1;
        std::lock_guard io_lock(slot->io_mutex);
        return slot->file ? static_cast<int32_t>(std::ungetwc(static_cast<wint_t>(ch), slot->file)) : -1;
    });
    reg(1143, "fgetws", [this](U buf, int32_t n, U h) -> U {
        if (!buf || n <= 0 || n > static_cast<int32_t>(kLimit)) return 0u;
        auto slot = CrtFiles().Lookup(h);
        if (!slot) return 0u;
        wchar_t stack_buf[1024];
        std::vector<wchar_t> heap_buf;
        wchar_t* tmp = stack_buf;
        if (n > 1024) {
            heap_buf.resize(static_cast<size_t>(n));
            tmp = heap_buf.data();
        }
        {
            std::lock_guard io_lock(slot->io_mutex);
            if (!slot->file || !std::fgetws(tmp, n, slot->file)) return 0u;
        }
        const size_t len = std::wcslen(tmp);
        if (!mem_.WriteBytes(buf, tmp, (len + 1) * 2u)) return 0u;
        return buf;
    });
    reg(1144, "fputws", [this](U p, U h) -> int32_t {
        auto slot = CrtFiles().Lookup(h);
        if (!slot) return -1;
        auto s = GRead<wchar_t>(mem_, p);
        std::lock_guard io_lock(slot->io_mutex);
        return slot->file ? static_cast<int32_t>(std::fputws(s.c_str(), slot->file)) : -1;
    });
    reg(1146, "vsprintf", [this](U dst, U fmtVa, U va) -> int32_t {
        std::string out;
        if (!FormatViaVa<char>(mem_, fmtVa, va, out)) return -1;
        if (dst) GWrite<char>(mem_, dst, out);
        return static_cast<int32_t>(out.size());
    });
    reg(1147, "_vsnprintf", [this, snBounded](U buf, U count, U fmtVa, U va) -> int32_t {
        std::string out;
        if (!FormatViaVa<char>(mem_, fmtVa, va, out)) return -1;
        return snBounded(buf, count, out);
    });
    reg(1149, "GetStdioPathW", [](U, U, U) -> int32_t { return 0; });
    reg(1150, "SetStdioPathW", [](U, U) -> int32_t { return 0; });
    reg(1201, "_wfreopen", [this](U pathVa, U modeVa, U streamHandle) -> U {
        auto raw = GRead<wchar_t>(mem_, pathVa);
        auto mode = GRead<wchar_t>(mem_, modeVa);
        if (raw.empty() || !IsValidCrtOpenMode(mode)) return 0u;
        auto vr = Vfs().ResolveOpen(raw, WceVfsX64::ModeToOpenOptions(mode));
        if (vr.win32Error != ERROR_SUCCESS || vr.hostPath.empty()) return 0u;
        if (vr.needMaterializeParents && !WceVfsX64::MaterializeParents(vr.hostPath)) return 0u;
        auto slot = CrtFiles().Lookup(streamHandle);
        if (!slot) return 0u;
        ReleaseHandle(CrtFiles().DetachOsHandle(streamHandle));
        bool reopened = false;
        {
            std::lock_guard io_lock(slot->io_mutex);
            if (!slot->file) return 0u;
            FILE* nf = nullptr;
            // _wfreopen_s closes slot->file even when opening the new path fails.
            if (::_wfreopen_s(&nf, vr.hostPath.c_str(), mode.c_str(), slot->file) == 0 && nf) {
                slot->file = nf;
                reopened = true;
            } else {
                slot->file = nullptr;
            }
        }
        if (!reopened) {
            CrtFiles().EraseNonStd(streamHandle);
            return 0u;
        }
        return streamHandle;
    });
    reg(1608, "setvbuf", [this](U h, U, int32_t mode, U size) -> int32_t {
        auto slot = CrtFiles().Lookup(h);
        if (!slot) return -1;
        std::lock_guard io_lock(slot->io_mutex);
        return slot->file ? std::setvbuf(slot->file, nullptr, mode, static_cast<size_t>(size)) : -1;
    });

    // --- Math / FP / bit intrinsics ---
    reg(988, "abs", [](int32_t v) -> int32_t {
        return v < 0 ? static_cast<int32_t>(0u - static_cast<U>(v)) : v;
    });
    reg(1030, "labs", [](int32_t v) -> int32_t {
        return v < 0 ? static_cast<int32_t>(0u - static_cast<U>(v)) : v;
    });
    auto divOp = [this](GuestCpu& c) {
        const U out = c.Regs()[0];
        const int64_t a = static_cast<int32_t>(c.Regs()[1]);
        const int64_t b = static_cast<int32_t>(c.Regs()[2]);
        const int32_t q = b ? static_cast<int32_t>(a / b) : 0;
        const int32_t r = b ? static_cast<int32_t>(a % b) : 0;
        if (out != 0) {
            const int32_t pair[2] = {q, r};
            mem_.WriteBytes(out, pair, sizeof(pair));
        }
        c.Regs()[0] = out;
    };
    regRaw(1007, "div", divOp);
    regRaw(1032, "ldiv", divOp);
    reg(1001, "_clearfp", []() -> U { return static_cast<U>(::_clearfp()); });
    reg(1002, "_controlfp", [](U newv, U mask) -> U {
        return static_cast<U>(::_controlfp(newv, mask));
    });
    reg(1062, "_statusfp", []() -> U { return static_cast<U>(::_statusfp()); });
    reg(1020, "_frnd", [](double x) -> double { return std::nearbyint(x); });
    reg(1021, "_fsqrt", [](double x) -> double { return std::sqrt(x); });
    reg(1006, "difftime", [](int32_t t1, int32_t t0) -> double {
        return static_cast<double>(t1) - static_cast<double>(t0);
    });
    reg(1027, "_j0", [](double x) -> double { return BesselJ0(x); });
    reg(1028, "_j1", [](double x) -> double { return BesselJ1(x); });
    reg(1029, "_jn", [](int32_t n, double x) -> double { return BesselJn(n, x); });
    reg(1084, "_y0", [](double x) -> double { return BesselY0(x); });
    reg(1085, "_y1", [](double x) -> double { return BesselY1(x); });
    reg(1086, "_yn", [](int32_t n, double x) -> double { return BesselYn(n, x); });
    reg(1037, "_lrotl", [](U v, int32_t s) -> U {
        const unsigned sh = static_cast<unsigned>(s) & 31u;
        return (v << sh) | (v >> ((32u - sh) & 31u));
    });
    reg(1038, "_lrotr", [](U v, int32_t s) -> U {
        const unsigned sh = static_cast<unsigned>(s) & 31u;
        return (v >> sh) | (v << ((32u - sh) & 31u));
    });
    reg(1055, "_rotl", [](U v, int32_t s) -> U {
        const unsigned sh = static_cast<unsigned>(s) & 31u;
        return (v << sh) | (v >> ((32u - sh) & 31u));
    });
    reg(1056, "_rotr", [](U v, int32_t s) -> U {
        const unsigned sh = static_cast<unsigned>(s) & 31u;
        return (v >> sh) | (v << ((32u - sh) & 31u));
    });
    reg(1638, "_rotl64", [](uint64_t v, int32_t s) -> uint64_t {
        const unsigned sh = static_cast<unsigned>(s) & 63u;
        return (v << sh) | (v >> ((64u - sh) & 63u));
    });
    reg(1639, "_rotr64", [](uint64_t v, int32_t s) -> uint64_t {
        const unsigned sh = static_cast<unsigned>(s) & 63u;
        return (v >> sh) | (v << ((64u - sh) & 63u));
    });
    reg(1625, "_CountLeadingOnes", [](U x) -> U {
        return static_cast<U>(std::countl_one(x));
    });
    reg(1626, "_CountLeadingOnes64", [](uint64_t x) -> U {
        return static_cast<U>(std::countl_one(x));
    });
    reg(1627, "_CountLeadingSigns", [](U x) -> U {
        const U sign = (x & 0x80000000u) ? 0xFFFFFFFFu : 0u;
        return static_cast<U>(std::countl_zero(static_cast<U>(x ^ sign)) - 1);
    });
    reg(1628, "_CountLeadingSigns64", [](uint64_t x) -> U {
        const uint64_t sign = (x & 0x8000000000000000ull) ? ~0ull : 0ull;
        return static_cast<U>(std::countl_zero(static_cast<uint64_t>(x ^ sign)) - 1);
    });
    reg(1629, "_CountLeadingZeros", [](U x) -> U {
        return static_cast<U>(std::countl_zero(x));
    });
    reg(1630, "_CountLeadingZeros64", [](uint64_t x) -> U {
        return static_cast<U>(std::countl_zero(x));
    });
    reg(1631, "_CountOneBits", [](U x) -> U {
        return static_cast<U>(std::popcount(x));
    });
    reg(1632, "_CountOneBits64", [](uint64_t x) -> U {
        return static_cast<U>(std::popcount(x));
    });
    reg(1636, "_MulHigh", [](int32_t a, int32_t b) -> int32_t {
        return static_cast<int32_t>(
            (static_cast<int64_t>(a) * static_cast<int64_t>(b)) >> 32);
    });
    reg(1637, "_MulUnsignedHigh", [](U a, U b) -> U {
        return static_cast<U>((static_cast<uint64_t>(a) * static_cast<uint64_t>(b)) >> 32);
    });

    // --- C++ runtime helpers ---
    reg(1456, "new_array", [this](U size) -> U {
        return size ? heap_.Alloc(size) : 0u;
    });
    reg(1457, "delete_array", [this](U p) {
        if (p) heap_.Free(p);
    });
    reg(1556, "terminate", []() { std::abort(); });
    reg(1658, "?_Xlen@std@@YAXXZ", []() { std::abort(); });
    reg(1659, "?_Xran@std@@YAXXZ", []() { std::abort(); });

    const std::byte nothrowBytes[1] = { std::byte{0} };
    loader_.RegisterData(uint16_t(1647), "?nothrow@std@@3Unothrow_t@1@B@1647",
                         std::span<const std::byte>(nothrowBytes, 1));
}
} // namespace wcecl
