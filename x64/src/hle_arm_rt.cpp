#include "minimal_hle.h"
#include "abi_marshal.h"
#include "wce_arm_rt_math.h"
#include <algorithm>
#include <float.h>

namespace wcecl {
void MinimalHle::RegisterArmRt() {
    auto reg = [this](uint16_t ord, const char* name, auto fn) {
        loader_.RegisterFunction(ord, name, BindApi(fn));
    };
    reg(989, "acos", arm_rt::Acos);
    reg(990, "asin", arm_rt::Asin);
    reg(991, "atan", arm_rt::Atan);
    reg(992, "atan2", arm_rt::Atan2);
    reg(999, "ceil", arm_rt::Ceil);
    reg(1004, "cos", arm_rt::Cos);
    reg(1005, "cosh", arm_rt::Cosh);
    reg(1009, "exp", arm_rt::Exp);
    reg(1010, "fabs", arm_rt::Fabs);
    reg(1013, "floor", arm_rt::Floor);
    reg(1014, "fmod", arm_rt::Fmod);
    reg(1031, "ldexp", arm_rt::Ldexp);
    reg(1033, "log", arm_rt::Log);
    reg(1034, "log10", arm_rt::Log10);
    reg(1051, "pow", arm_rt::Pow);
    reg(1058, "sin", arm_rt::Sin);
    reg(1059, "sinh", arm_rt::Sinh);
    reg(1060, "sqrt", arm_rt::Sqrt);
    reg(1075, "tan", arm_rt::Tan);
    reg(1076, "tanh", arm_rt::Tanh);
    reg(2000, "__rt_sdiv64by64", arm_rt::Sdiv64by64);
    reg(2001, "__rt_srem64by64", arm_rt::Srem64by64);
    reg(2002, "__rt_udiv64by64", arm_rt::Udiv64by64);
    reg(2003, "__rt_urem64by64", arm_rt::Urem64by64);
    reg(2005, "__rt_sdiv", arm_rt::Sdiv);
    reg(2006, "__rt_sdiv10", arm_rt::Sdiv10);
    reg(2008, "__rt_udiv", arm_rt::Udiv);
    reg(2009, "__rt_udiv10", arm_rt::Udiv10);
    reg(2010, "__rt_srsh", arm_rt::Srsh);
    reg(2011, "__rt_ursh", arm_rt::Ursh);
    reg(2012, "__utod", arm_rt::Utod);
    reg(2013, "__u64tos", arm_rt::U64tos);
    reg(2014, "__u64tod", arm_rt::U64tod);
    reg(2015, "__subs", arm_rt::Subs);
    reg(2016, "__subd", arm_rt::Subd);
    reg(2017, "__stou64", arm_rt::Stou64);
    reg(2018, "__stou", arm_rt::Stou);
    reg(2019, "__stoi64", arm_rt::Stoi64);
    reg(2020, "__stoi", arm_rt::Stoi);
    reg(2021, "__stod", arm_rt::Stod);
    reg(2022, "__nes", arm_rt::Nes);
    reg(2023, "__negs", arm_rt::Negs);
    reg(2024, "__negd", arm_rt::Negd);
    reg(2025, "__ned", arm_rt::Ned);
    reg(2026, "__muls", arm_rt::Muls);
    reg(2027, "__muld", arm_rt::Muld);
    reg(2028, "__lts", arm_rt::Lts);
    reg(2029, "__ltd", arm_rt::Ltd);
    reg(2030, "__les", arm_rt::Les);
    reg(2031, "__led", arm_rt::Led);
    reg(2032, "__itos", arm_rt::Itos);
    reg(2033, "__itod", arm_rt::Itod);
    reg(2034, "__i64tos", arm_rt::I64tos);
    reg(2035, "__i64tod", arm_rt::I64tod);
    reg(2036, "__gts", arm_rt::Gts);
    reg(2037, "__gtd", arm_rt::Gtd);
    reg(2038, "__ges", arm_rt::Ges);
    reg(2039, "__ged", arm_rt::Ged);
    reg(2040, "__eqs", arm_rt::Eqs);
    reg(2041, "__eqd", arm_rt::Eqd);
    reg(2042, "__dtou64", arm_rt::Dtou64);
    reg(2043, "__dtou", arm_rt::Dtou);
    reg(2044, "__dtos", arm_rt::Dtos);
    reg(2045, "__dtoi64", arm_rt::Dtoi64);
    reg(2046, "__dtoi", arm_rt::Dtoi);
    reg(2047, "__divs", arm_rt::Divs);
    reg(2048, "__divd", arm_rt::Divd);
    reg(2049, "__cmps", arm_rt::Cmps);
    reg(2050, "__cmpd", arm_rt::Cmpd);
    reg(2051, "__adds", arm_rt::Adds);
    reg(2052, "__utos", arm_rt::Utos);
    reg(2053, "__addd", arm_rt::Addd);
    reg(1017, "_fpreset", [] { _fpreset(); });
    reg(1019, "frexp", [this](uint64_t x, uint32_t p) {
        int exponent{};
        auto result = arm_rt::Frexp(x, &exponent);
        mem_.WriteBytes(p, &exponent, sizeof exponent);
        return result;
    });
    reg(1048, "modf", [this](uint64_t x, uint32_t p) {
        double integer{};
        auto result = arm_rt::Modf(x, &integer);
        mem_.WriteBytes(p, &integer, sizeof integer);
        return result;
    });
    reg(2054, "setjmp", [this](GuestCpu& cpu, uint32_t p) {
        auto& r = cpu.Regs();
        uint32_t env[]{r[4], r[5], r[6], r[7], r[8], r[9], r[10], r[11], r[13], r[14]};
        return mem_.WriteBytes(p, env, sizeof env) ? 0 : -1;
    });
    reg(1036, "longjmp", [this](GuestCpu& cpu, uint32_t p, uint32_t val) {
        uint32_t env[10];
        if (!mem_.ReadBytes(p, env, sizeof env)) return 0u;
        auto& r = cpu.Regs();
        std::copy_n(env, 8, &r[4]);
        r[13] = env[8];
        r[14] = env[9]; // The SVC thunk ends in bx lr.
        return val ? val : 1u;
    });
}
} // namespace wcecl
