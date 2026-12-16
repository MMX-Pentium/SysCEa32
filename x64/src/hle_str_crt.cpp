#include "minimal_hle.h"
#include "abi_marshal.h"
#include <windows.h>
#include <algorithm>
#include <cstdio>
#include <cwctype>
#include <string_view>

namespace wcecl {
namespace {
using U = uint32_t;
constexpr int limit = 16 * 1024 * 1024;
static_assert(sizeof(SYSTEMTIME) == 16 && sizeof(FILETIME) == 8 && sizeof(TIME_ZONE_INFORMATION) == 172);

template <class T> std::basic_string<T> Read(GuestMemory& mem, U va, U max = limit) {
    std::basic_string<T> s;
    T ch{};
    while (s.size() < std::min<U>(max, limit) && mem.ReadBytes(va, &ch, sizeof ch) && ch) {
        s += ch;
        va += U(sizeof ch);
    }
    return s;
}
template <class T> bool Input(GuestMemory& mem, U addr, int n, std::basic_string<T>& out) {
    if (!addr || n == 0 || n < -1 || n > limit) return false;
    if (n == -1) {
        out = Read<T>(mem, addr);
        return true;
    }
    out.resize(n);
    return mem.ReadBytes(addr, out.data(), n * sizeof(T));
}
template <class T> U Copy(GuestMemory& mem, U dst, const std::basic_string<T>& s) {
    return mem.WriteBytes(dst, s.c_str(), (s.size() + 1) * sizeof(T)) ? dst : 0;
}

struct Arguments {
    AbiSlotReader slots;
    GuestMemory& mem;
    uint64_t va;
    bool indirect;
    bool ok = true;
    U Word() {
        if (!indirect) return slots.Next();
        U v{};
        ok = ok && va <= UINT32_MAX && mem.ReadBytes(U(va), &v, 4);
        va += 4;
        return v;
    }
    uint64_t Pair() {
        uint64_t low = Word();
        return low | (uint64_t(Word()) << 32);
    }
};

std::wstring Widen(const std::string& s) {
    int n = MultiByteToWideChar(CP_ACP, 0, s.data(), int(s.size()), nullptr, 0);
    std::wstring out(n, 0);
    if (n) MultiByteToWideChar(CP_ACP, 0, s.data(), int(s.size()), out.data(), n);
    return out;
}
std::string Narrow(const std::wstring& s) {
    int n = WideCharToMultiByte(CP_ACP, 0, s.data(), int(s.size()), nullptr, 0, nullptr, nullptr);
    std::string out(n, 0);
    if (n) WideCharToMultiByte(CP_ACP, 0, s.data(), int(s.size()), out.data(), n, nullptr, nullptr);
    return out;
}

// Only validated numeric conversions reach the host CRT. Guest pointers and
// length modifiers are interpreted here, including the CE wide %s convention.
template <class T> U Format(GuestCpu& c, bool bounded, bool indirect) {
    constexpr bool wide = std::is_same_v<T, wchar_t>;
    auto& mem = c.Memory();
    auto& r = c.Regs();
    auto fmt = Read<T>(mem, r[bounded ? 2 : 1]);
    Arguments args{AbiSlotReader(c, bounded ? 3 : 2), mem, r[bounded ? 3 : 2], indirect};
    std::basic_string<T> out;
    size_t i = 0;
    auto number = [&]() {
        if (fmt[i] == '*') {
            ++i;
            return int(args.Word());
        }
        int v = 0;
        while (fmt[i] >= '0' && fmt[i] <= '9') {
            v = std::min(limit + 1, v * 10 + int(fmt[i++] - '0'));
        }
        return v;
    };
    while (i < fmt.size() && out.size() < limit) {
        if (fmt[i] != '%') {
            out += fmt[i++];
            continue;
        }
        ++i;
        if (fmt[i] == '%') {
            out += '%';
            ++i;
            continue;
        }
        std::string flags;
        while (fmt[i] && fmt[i] < 128 && strchr("-+ 0#", char(fmt[i]))) {
            if (flags.size() > 32) return UINT32_MAX;
            flags += char(fmt[i++]);
        }
        int width = number();
        if (width > limit || width < -limit) return UINT32_MAX;
        if (width < 0) {
            width = -width;
            flags += '-';
        }
        int precision = -1;
        if (fmt[i] == '.') {
            ++i;
            precision = number();
        }
        if (precision > limit) return UINT32_MAX;
        bool large = false, l = false, h = false, hhalf = false;
        if (fmt[i] == 'l') {
            l = true;
            ++i;
            if (fmt[i] == 'l') {
                large = true;
                ++i;
            }
        } else if (fmt[i] == 'h') {
            h = true;
            ++i;
            if (fmt[i] == 'h') {
                hhalf = true;
                ++i;
            }
        } else if (fmt[i] == 'I' && i + 2 < fmt.size() && fmt[i + 1] == '6' && fmt[i + 2] == '4') {
            large = true;
            i += 3;
        }
        if (!fmt[i] || fmt[i] > 127) return UINT32_MAX;
        char spec = char(fmt[i++]);
        if (strchr("cCsS", spec)) {
            U v = args.Word();
            bool text = spec == 's' || spec == 'S';
            bool inputWide = l || (!h && (wide == (spec == 's' || spec == 'c')));
            std::basic_string<T> piece;
            if (text && !v) {
                for (char ch : std::string_view("(null)"))
                    piece += T(ch);
            } else if (inputWide) {
                auto s = text ? Read<wchar_t>(mem, v, U(precision)) : std::wstring(1, wchar_t(v));
                if constexpr (wide)
                    piece = s;
                else
                    piece = Narrow(s);
            } else {
                auto s = text ? Read<char>(mem, v, U(precision)) : std::string(1, char(v));
                if constexpr (wide)
                    piece = Widen(s);
                else
                    piece = s;
            }
            if (text && precision >= 0 && piece.size() > size_t(precision)) piece.resize(precision);
            if (size_t(width) > piece.size()) {
                auto pad = size_t(width) - piece.size();
                if (flags.find('-') != flags.npos)
                    piece.append(pad, ' ');
                else
                    piece.insert(0, pad, ' ');
            }
            out += piece;
            continue;
        }
        if (spec == 'p') {
            spec = 'X';
            precision = 8;
            large = false;
        }
        if (!strchr("diuoxXfFgGeE", spec)) return UINT32_MAX;
        bool floating = strchr("fFgGeE", spec) != nullptr;
        std::string pattern = "%" + flags;
        if (width) pattern += std::to_string(width);
        if (precision >= 0) pattern += "." + std::to_string(precision);
        if (!floating) pattern += "ll";
        pattern += spec;
        auto emit = [&](auto value) {
            int n = std::snprintf(nullptr, 0, pattern.c_str(), value);
            if (n < 0 || n > limit) return false;
            std::string s(n, 0);
            std::snprintf(s.data(), s.size() + 1, pattern.c_str(), value);
            for (char ch : s)
                out += T(ch);
            return true;
        };
        if (floating) {
            if (!emit(std::bit_cast<double>(args.Pair()))) return UINT32_MAX;
        } else if (spec == 'd' || spec == 'i') {
            int64_t value{};
            if (hhalf)
                value = int64_t(int8_t(args.Word()));
            else if (h)
                value = int64_t(int16_t(args.Word()));
            else if (large)
                value = int64_t(args.Pair());
            else
                value = int64_t(int32_t(args.Word()));
            if (!emit(value)) return UINT32_MAX;
        } else {
            uint64_t value{};
            if (hhalf)
                value = uint64_t(uint8_t(args.Word()));
            else if (h)
                value = uint64_t(uint16_t(args.Word()));
            else if (large)
                value = args.Pair();
            else
                value = uint64_t(args.Word());
            if (!emit(value)) return UINT32_MAX;
        }
    }
    if (!args.ok || !args.slots.ok() || out.size() >= limit) return UINT32_MAX;
    size_t cap = bounded ? r[1] : UINT32_MAX;
    auto n = std::min(cap, out.size() + 1);
    if (n && !mem.WriteBytes(r[0], out.c_str(), n * sizeof(T))) return UINT32_MAX;
    return cap < out.size() ? UINT32_MAX : U(out.size());
}
} // namespace

void MinimalHle::RegisterStrings() {
    auto reg = [this](uint16_t ord, const char* name, auto fn) {
        loader_.RegisterFunction(ord, name, BindApi(fn));
    };

    reg(1132, "_vsnwprintf", [](GuestCpu& c) { return Format<wchar_t>(c, true, true); });
    reg(1098, "swscanf", [this](GuestCpu& c, U input, U format) {
        auto text = ReadWide(mem_, input), fmt = ReadWide(mem_, format);
        AbiSlotReader args(c, 2);
        int count = 0;
        auto p = text.c_str();
        for (auto f = fmt.c_str(); *f; ++f) {
            if (iswspace(*f)) {
                while (iswspace(*p))
                    ++p;
                continue;
            }
            if (*f != '%' || f[1] == '%') {
                if (*f == '%') ++f;
                if (*p != *f) break;
                ++p;
                continue;
            }
            ++f;
            bool suppress = (*f == L'*');
            if (suppress) ++f;
            U width = 0;
            while (iswdigit(*f))
                width = std::min<U>(limit, width * 10 + U(*f++ - L'0'));
            bool large = false, ll = false, half = false, hhalf = false;
            if (*f == L'l') {
                large = true;
                ++f;
                if (*f == L'l') {
                    ll = true;
                    ++f;
                }
            } else if (*f == L'h') {
                half = true;
                ++f;
                if (*f == L'h') {
                    hhalf = true;
                    ++f;
                }
            } else if (*f == L'I') {
                ++f;
                if (f[0] == L'6' && f[1] == L'4') {
                    ll = true;
                    f += 2;
                } else if (f[0] == L'3' && f[1] == L'2') {
                    f += 2;
                }
            }
            if (!*f) break;
            if (*f == L'n') {
                if (!suppress) {
                    U dst = args.Next();
                    if (!args.ok()) break;
                    const int64_t pos = int64_t(p - text.c_str());
                    if (ll) {
                        if (!mem_.WriteBytes(dst, &pos, 8)) break;
                    } else if (hhalf) {
                        const int8_t v8 = int8_t(pos);
                        if (!mem_.WriteBytes(dst, &v8, 1)) break;
                    } else if (half) {
                        const int16_t v16 = int16_t(pos);
                        if (!mem_.WriteBytes(dst, &v16, 2)) break;
                    } else {
                        const int32_t v32 = int32_t(pos);
                        if (!mem_.WriteBytes(dst, &v32, 4)) break;
                    }
                }
                continue;
            }
            if (*f != L'c' && *f != L'C' && *f != L'[')
                while (iswspace(*p))
                    ++p;
            if (!*p) return count ? count : -1;
            U dst = 0;
            if (!suppress) {
                dst = args.Next();
                if (!args.ok()) break;
            }
            if (*f == L's' || *f == L'S' || *f == L'c' || *f == L'C') {
                const bool isString = *f == L's' || *f == L'S';
                const bool narrow = *f == L'S' || *f == L'C' || half || hhalf;
                auto start = p;
                if (!width) width = isString ? U(limit) : 1u;
                while (width-- && *p && (!isString || !iswspace(*p)))
                    ++p;
                std::wstring value(start, p);
                if (!suppress) {
                    if (narrow) {
                        const auto s = Narrow(value);
                        if (!mem_.WriteBytes(dst, s.c_str(), s.size() + (isString ? 1u : 0u))) break;
                    } else if (!mem_.WriteBytes(dst, value.c_str(),
                                                (value.size() + (isString ? 1u : 0u)) * sizeof(wchar_t))) {
                        break;
                    }
                }
            } else if (*f == L'[') {
                const wchar_t* scanset = f + 1;
                bool negate = false;
                if (*scanset == L'^') {
                    negate = true;
                    ++scanset;
                }
                std::wstring set;
                if (*scanset == L']') set.push_back(*scanset++);
                while (*scanset && *scanset != L']') {
                    if (*scanset == L'-' && !set.empty() && scanset[1] && scanset[1] != L']') {
                        using UT = std::make_unsigned_t<wchar_t>;
                        const uint32_t lo = static_cast<UT>(set.back());
                        const uint32_t hi = static_cast<UT>(scanset[1]);
                        for (uint32_t ch = lo + 1; ch <= hi; ++ch)
                            set.push_back(wchar_t(ch));
                        scanset += 2;
                    } else {
                        set.push_back(*scanset++);
                    }
                }
                if (!*scanset) break;
                f = scanset;
                auto start = p;
                U n = width ? width : U(limit);
                while (n > 0 && *p) {
                    const bool in_set = set.find(*p) != std::wstring::npos;
                    if (in_set == negate) break;
                    ++p;
                    --n;
                }
                if (p == start) break;
                if (!suppress) {
                    std::wstring value(start, p);
                    if (half || hhalf) {
                        const auto s = Narrow(value);
                        if (!mem_.WriteBytes(dst, s.c_str(), s.size() + 1)) break;
                    } else if (!mem_.WriteBytes(dst, value.c_str(), (value.size() + 1) * sizeof(wchar_t))) {
                        break;
                    }
                }
            } else {
                std::wstring field;
                if (width) field.assign(p, std::min<size_t>(width, text.c_str() + text.size() - p));
                auto start = width ? field.c_str() : p;
                wchar_t* end{};
                if (*f == 'f' || *f == 'F' || *f == 'e' || *f == 'E' || *f == 'g' || *f == 'G') {
                    double d = wcstod(start, &end);
                    float single = float(d);
                    if (end == start) break;
                    if (!suppress && !(large ? mem_.WriteBytes(dst, &d, 8) : mem_.WriteBytes(dst, &single, 4)))
                        break;
                } else if (*f == 'd' || *f == 'i' || *f == 'u' || *f == 'x' || *f == 'X' || *f == 'o' || *f == 'p') {
                    const int base = (*f == 'x' || *f == 'X' || *f == 'p') ? 16
                                   : *f == 'o' ? 8
                                   : *f == 'i' ? 0 : 10;
                    if (*f == 'd' || *f == 'i') {
                        long long v = wcstoll(start, &end, base);
                        if (end == start) break;
                        if (!suppress) {
                            if (ll) {
                                if (!mem_.WriteBytes(dst, &v, 8)) break;
                            } else if (hhalf) {
                                int8_t v8 = static_cast<int8_t>(v);
                                if (!mem_.WriteBytes(dst, &v8, 1)) break;
                            } else if (half) {
                                int16_t v16 = static_cast<int16_t>(v);
                                if (!mem_.WriteBytes(dst, &v16, 2)) break;
                            } else {
                                int32_t v32 = static_cast<int32_t>(v);
                                if (!mem_.WriteBytes(dst, &v32, 4)) break;
                            }
                        }
                    } else {
                        unsigned long long v = wcstoull(start, &end, base);
                        if (end == start) break;
                        if (!suppress) {
                            if (ll) {
                                if (!mem_.WriteBytes(dst, &v, 8)) break;
                            } else if (hhalf) {
                                uint8_t v8 = static_cast<uint8_t>(v);
                                if (!mem_.WriteBytes(dst, &v8, 1)) break;
                            } else if (half) {
                                uint16_t v16 = static_cast<uint16_t>(v);
                                if (!mem_.WriteBytes(dst, &v16, 2)) break;
                            } else {
                                U v32 = static_cast<U>(v);
                                if (!mem_.WriteBytes(dst, &v32, 4)) break;
                            }
                        }
                    }
                } else
                    break;
                p += end - start;
            }
            if (!suppress) ++count;
        }
        return count;
    });
    auto duplicate = [this](U p, const auto& s) {
        if (!p) return 0u;
        auto dst = heap_.Alloc(U((s.size() + 1) * sizeof(s[0])));
        if (dst && !Copy(mem_, dst, s)) {
            heap_.Free(dst);
            return 0u;
        }
        return dst;
    };
    reg(74, "_wcsdup", [this, duplicate](U p) { return duplicate(p, ReadWide(mem_, p)); });
    reg(70, "_wcsrev", [this](U p) {
        if (!p) return 0u;
        auto s = ReadWide(mem_, p);
        std::reverse(s.begin(), s.end());
        return Copy(mem_, p, s);
    });
    for (bool upper : {false, true}) {
        reg(upper ? 232 : 231, upper ? "_wcsupr" : "_wcslwr", [this, upper](U p) {
            if (!p) return 0u;
            auto s = ReadWide(mem_, p);
            for (wchar_t& ch : s) ch = upper ? towupper(ch) : towlower(ch);
            return Copy(mem_, p, s);
        });
    }
    auto seed = std::make_shared<std::atomic<U>>(1u);
    reg(1061, "srand", [seed](U s) { seed->store(s, std::memory_order_relaxed); });
    reg(1053, "rand", [seed]() {
        U cur = seed->load(std::memory_order_relaxed);
        for (;;) {
            U next = cur * 214013u + 2531011u;
            if (seed->compare_exchange_weak(cur, next, std::memory_order_relaxed))
                return (next >> 16) & 0x7FFFu;
        }
    });
    for (bool unsign : {false, true}) {
        reg(unsign ? 1083 : 1082, unsign ? "wcstoul" : "wcstol", [this, unsign](U p, U endp, int base) -> U {
            auto s = ReadWide(mem_, p);
            wchar_t* end = nullptr;
            U res = unsign ? U(wcstoul(s.c_str(), &end, base)) : U(wcstol(s.c_str(), &end, base));
            if (endp) {
                U end_va = p + U((end - s.c_str()) * 2);
                mem_.WriteBytes(endp, &end_va, 4);
            }
            return res;
        });
    }
    reg(1409, "_strdup", [this, duplicate](U p) { return duplicate(p, Read<char>(mem_, p)); });
    reg(77, "wcstok", [this](GuestCpu& c, U p, U delim) {
        if (!p) p = c.wcstok_next;
        c.wcstok_next = 0;
        if (!p) return 0u;
        auto s = ReadWide(mem_, p), d = ReadWide(mem_, delim);
        auto first = s.find_first_not_of(d);
        if (first == s.npos) return 0u;
        auto last = s.find_first_of(d, first);
        if (last != s.npos) {
            wchar_t zero{};
            if (!mem_.WriteBytes(p + U(last) * 2, &zero, 2)) return 0u;
            c.wcstok_next = p + U(last + 1) * 2;
        }
        return p + 2 * U(first);
    });
    reg(64, "wcsncat", [this](U dst, U src, U n) {
        return Copy(mem_, dst, ReadWide(mem_, dst) + Read<wchar_t>(mem_, src, n));
    });
    reg(1069, "strncat", [this](U dst, U src, U n) {
        return Copy(mem_, dst, Read<char>(mem_, dst) + Read<char>(mem_, src, n));
    });
    for (bool last : {true, false}) {
        reg(last ? 1407 : 1064, last ? "strrchr" : "strchr", [this, last](U p, U ch) {
            auto s = Read<char>(mem_, p);
            auto pos = !char(ch) ? s.size() : last ? s.rfind(char(ch)) : s.find(char(ch));
            return pos == s.npos ? 0 : p + U(pos);
        });
    }
    reg(1072, "strstr", [this](U p, U q) {
        auto pos = Read<char>(mem_, p).find(Read<char>(mem_, q));
        return pos == std::string::npos ? 0 : p + U(pos);
    });
    reg(195, "towupper", [](U ch) { return towupper(wint_t(ch)); });
    reg(194, "towlower", [](U ch) { return towlower(wint_t(ch)); });
    reg(1091, "toupper", [](int ch) { return ch == EOF ? EOF : toupper(uint8_t(ch)); });
    reg(1090, "tolower", [](int ch) { return ch == EOF ? EOF : tolower(uint8_t(ch)); });

    // In-place heapsort keeps every comparator argument inside the guest array.
    reg(1052, "qsort", [this](GuestCpu& c, U base, U n, U size, U cmp) {
        if (!size || !cmp || n < 2 || n > (UINT32_MAX - base) / size) return;
        auto addr = [=](U i) { return base + i * size; };
        auto swap = [&](U i, U j) {
            char a[512], b[512];
            for (U offset = 0; offset < size;) {
                U len = std::min<U>(sizeof a, size - offset);
                U x = addr(i) + offset, y = addr(j) + offset;
                if (!mem_.ReadBytes(x, a, len) || !mem_.ReadBytes(y, b, len) || !mem_.WriteBytes(x, b, len) ||
                    !mem_.WriteBytes(y, a, len))
                    return false;
                offset += len;
            }
            return true;
        };
        U root = n / 2;
        while (n > 1) {
            if (root)
                --root;
            else if (!swap(0, --n))
                return;
            for (U i = root; i < n / 2;) {
                U child = 2 * i + 1, result{};
                if (child + 1 < n) {
                    if (c.CallGuest(cmp, {addr(child), addr(child + 1)}, &result) !=
                        StopReason::ReturnSentinel)
                        return;
                    if (int32_t(result) < 0) ++child;
                }
                if (c.CallGuest(cmp, {addr(i), addr(child)}, &result) != StopReason::ReturnSentinel) return;
                if (int32_t(result) >= 0) break;
                if (!swap(i, child)) return;
                i = child;
            }
        }
    });
    // COREDLL has no bsearch ordinal.
    reg(0, "bsearch", [](GuestCpu& c, U key, U base, U n, U size, U cmp) {
        if (!size || !cmp || n > (UINT32_MAX - base) / size) return 0u;
        U lo = 0;
        while (lo < n) {
            U mid = lo + (n - lo) / 2, p = base + mid * size, result{};
            if (c.CallGuest(cmp, {key, p}, &result) != StopReason::ReturnSentinel) return 0u;
            if (!result) return p;
            if (int32_t(result) < 0)
                n = mid;
            else
                lo = mid + 1;
        }
        return 0u;
    });

    auto wide = [](GuestCpu& c) { return Format<wchar_t>(c, false, false); };
    reg(56, "wsprintfW", wide);
    reg(1097, "swprintf", wide);
    reg(1096, "_snwprintf", [](GuestCpu& c) { return Format<wchar_t>(c, true, false); });
    reg(1099, "vswprintf", [](GuestCpu& c) { return Format<wchar_t>(c, false, true); });
    reg(719, "sprintf", [](GuestCpu& c) { return Format<char>(c, false, false); });
    reg(23, "GetLocalTime", [this](U dst) {
        SYSTEMTIME t{};
        GetLocalTime(&t);
        mem_.WriteBytes(dst, &t, sizeof t);
    });
    reg(25, "GetSystemTime", [this](U dst) {
        SYSTEMTIME t{};
        GetSystemTime(&t);
        mem_.WriteBytes(dst, &t, sizeof t);
    });
    reg(27, "GetTimeZoneInformation", [this](U dst) {
        TIME_ZONE_INFORMATION t{};
        auto id = GetTimeZoneInformation(&t);
        return mem_.WriteBytes(dst, &t, sizeof t) ? id : TIME_ZONE_ID_INVALID;
    });
    for (bool toLocal : {true, false}) {
        reg(toLocal ? 21 : 22, toLocal ? "FileTimeToLocalFileTime" : "LocalFileTimeToFileTime",
            [this, toLocal](GuestCpu& c, U src, U dst) {
                FILETIME in{}, out{};
                bool ok = mem_.ReadBytes(src, &in, sizeof in) &&
                          (toLocal ? FileTimeToLocalFileTime(&in, &out) : LocalFileTimeToFileTime(&in, &out)) &&
                          mem_.WriteBytes(dst, &out, sizeof out);
                if (!ok) c.SetLastError(ERROR_INVALID_PARAMETER);
                return ok;
            });
    }
    for (bool toFile : {true, false}) {
        reg(toFile ? 19 : 20, toFile ? "SystemTimeToFileTime" : "FileTimeToSystemTime",
            [this, toFile](GuestCpu& c, U src, U dst) {
                SYSTEMTIME s{};
                FILETIME f{};
                bool ok = toFile ? mem_.ReadBytes(src, &s, sizeof s) && SystemTimeToFileTime(&s, &f) &&
                                       mem_.WriteBytes(dst, &f, sizeof f)
                                 : mem_.ReadBytes(src, &f, sizeof f) && FileTimeToSystemTime(&f, &s) &&
                                       mem_.WriteBytes(dst, &s, sizeof s);
                if (!ok) c.SetLastError(ERROR_INVALID_PARAMETER);
                return ok;
            });
    }
    auto invalid = [](GuestCpu& c) {
        c.SetLastError(ERROR_INVALID_PARAMETER);
        return 0;
    };
    reg(196, "MultiByteToWideChar",
        [this, invalid](GuestCpu& c, U cp, U flags, U src, int n, U dst, int cap) {
            std::string s;
            if (cap < 0 || cap > limit || !Input(mem_, src, n, s)) return invalid(c);
            std::wstring out(cap, 0);
            auto len = MultiByteToWideChar(cp, flags, s.c_str(), n, cap ? out.data() : nullptr, cap);
            c.SetLastError(len ? 0 : GetLastError());
            if (len && cap && !mem_.WriteBytes(dst, out.data(), 2 * len)) return invalid(c);
            return len;
        });
    reg(197, "WideCharToMultiByte",
        [this, invalid](GuestCpu& c, U cp, U flags, U src, int n, U dst, int cap, U def, U used) {
            std::wstring s;
            char fallback[3]{};
            BOOL replaced{};
            if (cap < 0 || cap > limit || !Input(mem_, src, n, s) ||
                (def && !mem_.ReadBytes(def, fallback, 2)))
                return invalid(c);
            std::string out(cap, 0);
            int len = WideCharToMultiByte(cp, flags, s.c_str(), n, cap ? out.data() : nullptr, cap,
                                          def ? fallback : nullptr, used ? &replaced : nullptr);
            c.SetLastError(len ? 0 : GetLastError());
            if (len && ((cap && !mem_.WriteBytes(dst, out.data(), len)) ||
                        (used && !mem_.WriteBytes(used, &replaced, 4))))
                return invalid(c);
            return len;
        });
    reg(198, "CompareStringW", [this, invalid](GuestCpu& c, U locale, U flags, U a, int n, U b, int m) {
        std::wstring x, y;
        if (!a || !b || (n != 0 && !Input(mem_, a, n, x)) ||
            (m != 0 && !Input(mem_, b, m, y)))
            return invalid(c);
        int rc = CompareStringW(locale, flags, x.c_str(), n, y.c_str(), m);
        if (!rc) c.SetLastError(GetLastError());
        return rc;
    });
    reg(234, "FormatMessageW", [this](GuestCpu& c, U flags, U, U id, U lang, U dst, U cap, U) -> U {
        if (!(flags & FORMAT_MESSAGE_FROM_SYSTEM)) {
            c.SetLastError(ERROR_MR_MID_NOT_FOUND);
            return 0;
        }
        wchar_t buf[32768]{};
        bool alloc = (flags & FORMAT_MESSAGE_ALLOCATE_BUFFER) != 0;
        auto n = FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, nullptr, id, lang,
                                buf, alloc ? 32768 : std::min<U>(cap, 32768), nullptr);
        if (!n) {
            c.SetLastError(GetLastError());
            return 0;
        }
        if (alloc) {
            if (cap > limit) return 0;
            auto p = heap_.Alloc(2 * std::max<U>(cap, n + 1));
            if (!p || !mem_.WriteBytes(dst, &p, 4)) {
                heap_.Free(p);
                return 0;
            }
            dst = p;
        }
        return mem_.WriteBytes(dst, buf, 2 * (n + 1)) ? n : 0;
    });
    reg(226, "CharNextW", [this](U p) {
        wchar_t ch{};
        return mem_.ReadBytes(p, &ch, 2) && ch ? p + 2 : p;
    });
    reg(193, "iswctype", [](U ch, U mask) { return iswctype(wint_t(ch), wctype_t(mask)); });
    auto cmp = [this](U a, U b) { return wcscmp(ReadWide(mem_, a).c_str(), ReadWide(mem_, b).c_str()); };
    auto icmp = [this](U a, U b) { return _wcsicmp(ReadWide(mem_, a).c_str(), ReadWide(mem_, b).c_str()); };
    reg(227, "lstrcmpW", cmp);
    reg(228, "lstrcmpiW", icmp);
    reg(230, "_wcsicmp", icmp);
    reg(60, "wcscmp", cmp);
    for (bool fold : {true, false}) {
        reg(fold ? 229 : 65, fold ? "_wcsnicmp" : "wcsncmp", [this, fold](U a, U b, U n) {
            auto x = Read<wchar_t>(mem_, a, n), y = Read<wchar_t>(mem_, b, n);
            return fold ? _wcsicmp(x.c_str(), y.c_str()) : wcscmp(x.c_str(), y.c_str());
        });
    }
    reg(61, "wcscpy", [this](U dst, U src) { return Copy(mem_, dst, ReadWide(mem_, src)); });
    reg(66, "wcsncpy", [this](U dst, U src, U n) {
        if (n > limit) return 0u;
        auto s = Read<wchar_t>(mem_, src, n);
        s.resize(n);
        return !n || mem_.WriteBytes(dst, s.data(), 2 * n) ? dst : 0;
    });
    reg(58, "wcscat",
        [this](U dst, U src) { return Copy(mem_, dst, ReadWide(mem_, dst) + ReadWide(mem_, src)); });
    for (bool last : {true, false}) {
        reg(last ? 69 : 59, last ? "wcsrchr" : "wcschr", [this, last](U p, U ch) {
            auto s = ReadWide(mem_, p);
            auto pos = !wchar_t(ch) ? s.size() : last ? s.rfind(wchar_t(ch)) : s.find(wchar_t(ch));
            return pos == s.npos ? 0 : p + 2 * U(pos);
        });
    }
    reg(73, "wcsstr", [this](U p, U q) {
        auto pos = ReadWide(mem_, p).find(ReadWide(mem_, q));
        return pos == std::wstring::npos ? 0 : p + 2 * U(pos);
    });
    reg(1026, "_itow", [this](int v, U dst, int radix) {
        wchar_t buf[35]{};
        if (radix < 2 || radix > 36 || _itow_s(v, buf, radix)) return 0u;
        return Copy(mem_, dst, std::wstring(buf));
    });
    reg(78, "_wtol", [this](U p) { return _wtol(ReadWide(mem_, p).c_str()); });
    reg(1065, "strcmp",
        [this](U a, U b) { return strcmp(Read<char>(mem_, a).c_str(), Read<char>(mem_, b).c_str()); });
    reg(1066, "strcpy", [this](U dst, U src) { return Copy(mem_, dst, Read<char>(mem_, src)); });
    reg(1068, "strlen", [this](U p) { return U(Read<char>(mem_, p).size()); });
    reg(1043, "memcmp", [this](U a, U b, U n) {
        BYTE x[4096], y[4096];
        while (n) {
            U part = std::min<U>(n, sizeof x);
            if (!mem_.ReadBytes(a, x, part) || !mem_.ReadBytes(b, y, part)) return 0;
            if (auto result = memcmp(x, y, part)) return result;
            a += part;
            b += part;
            n -= part;
        }
        return 0;
    });
}
} // namespace wcecl
