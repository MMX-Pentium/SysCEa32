#include "minimal_hle.h"
#include "abi_marshal.h"
#include "hle_gui_state.h"
#include "wce_vfs_x64.h"
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <algorithm>
#include <cstring>
#include "x64_exports_table.h"

namespace wcecl {
namespace {
using U = uint32_t;
using Q = uint64_t;
using Args = std::array<U, 10>;
Q pair64(U lo, U hi) { return lo | (Q(hi) << 32); }
void check(HRESULT hr) {
    if (FAILED(hr)) throw hr;
}
struct Value {
    VARTYPE vt;
    WORD reserved[3];
    U lo, hi;
};
struct Array {
    WORD dims, features;
    U size, locks, data;
};
static_assert(sizeof(Value) == 16 && sizeof(Array) == 16 && sizeof(SAFEARRAYBOUND) == 8);
struct Native : VARIANT {
    Native() : VARIANT{} {}
    ~Native() { VariantClear(this); }
    Native(const Native&) = delete;
};
U width(U t) {
    switch (t) {
    case VT_I1:
    case VT_UI1:
        return 1;
    case VT_I2:
    case VT_UI2:
    case VT_BOOL:
        return 2;
    case VT_INT:
    case VT_UINT:
    case VT_I4:
    case VT_UI4:
    case VT_R4:
    case VT_ERROR:
    case VT_BSTR:
    case VT_UNKNOWN:
    case VT_DISPATCH:
        return 4;
    case VT_I8:
    case VT_UI8:
    case VT_CY:
    case VT_R8:
    case VT_DATE:
    case VT_FILETIME:
        return 8;
    case VT_VARIANT:
    case VT_DECIMAL:
        return 16;
    default:
        return 0;
    }
}
struct Global {
    GuestHeap& heap;
    U address;
    bool own;
    ~Global() {
        if (own && address) heap.Free(address);
    }
};
struct Object {
    std::shared_ptr<IUnknown> ptr;
    GUID iid;
    U refs = 1;
    std::shared_ptr<Global> global;
};
struct Ole {
    GuestMemory& mem;
    GuestHeap& heap;
    GuestLoader& loader;
    MinimalHle& hle;
    std::recursive_mutex mutex;
    std::unordered_map<U, Object> objects;
    U table{};
    explicit Ole(MinimalHle& h) : mem(h.Memory()), heap(h.Heap()), loader(h.Loader()), hle(h) {}
    template <class T = U> T read(U p) {
        T v{};
        if (!p || !mem.ReadBytes(p, &v, sizeof v)) throw E_POINTER;
        return v;
    }
    template <class T> void put(U p, const T& v) {
        if (!p || !mem.WriteBytes(p, &v, sizeof v)) throw E_POINTER;
    }
    U alloc(U n) {
        U p = heap.Alloc(n, true);
        if (!p) throw E_OUTOFMEMORY;
        return p;
    }
    void copy(U dst, U src, U n) {
        std::array<BYTE, 4096> block;
        while (n) {
            U k = std::min(n, 4096u);
            if (!mem.ReadBytes(src, block.data(), k) || !mem.WriteBytes(dst, block.data(), k))
                throw E_POINTER;
            dst += k;
            src += k;
            n -= k;
        }
    }
    U resize(U p, U n) {
        if (!p) return heap.Alloc(n);
        if (!n) {
            heap.Free(p);
            return 0;
        }
        return heap.ReAlloc(p, n);
    }
    std::wstring str(U p) { return ReadWide(mem, p); }
    std::wstring guestPath(U p, bool forWrite) {
        if (!p) return {};
        std::wstring raw = str(p);
        if (raw.empty()) return {};
        auto r = hle.Vfs().Resolve(raw, forWrite ? VfsIntent::Create : VfsIntent::Lookup);
        if (r.win32Error != ERROR_SUCCESS) return raw;
        if (forWrite && r.needMaterializeParents && !r.hostPath.empty())
            WceVfsX64::MaterializeParents(r.hostPath);
        return r.hostPath.empty() ? raw : r.hostPath;
    }
    U wide(const wchar_t* s) {
        if (!s) return 0;
        U n = U((wcslen(s) + 1) * 2), p = alloc(n);
        mem.WriteBytes(p, s, n);
        return p;
    }
    U length(U p) { return p ? read(p - 4) : 0; }
    U bstr(U src, Q n, const void* host = nullptr) {
        if (n > 0x1ffffff9) return 0;
        U p = heap.Alloc(U(n) + 6, true);
        if (!p) return 0;
        put(p, U(n));
        try {
            if (host)
                mem.WriteBytes(p + 4, host, size_t(n));
            else if (src)
                copy(p + 4, src, U(n));
        } catch (...) {
            heap.Free(p);
            throw;
        }
        return p + 4;
    }
    U duplicate(U p) {
        if (!p) return 0;
        U v = bstr(p, length(p));
        if (!v) throw E_OUTOFMEMORY;
        return v;
    }
    U fromHost(BSTR s) {
        if (!s) return 0;
        U p = bstr(0, SysStringByteLen(s), s);
        if (!p) throw E_OUTOFMEMORY;
        return p;
    }
    BSTR toHost(U p) {
        if (!p) return nullptr;
        U n = length(p);
        if (n > 0x20000000) throw E_INVALIDARG;
        BSTR b = SysAllocStringByteLen(nullptr, n);
        if (!b) throw E_OUTOFMEMORY;
        if (!mem.ReadBytes(p, b, n)) {
            SysFreeString(b);
            throw E_POINTER;
        }
        return b;
    }
    U strings(U op, U a, U b, U c) {
        switch (op) {
        case 42:
            return a ? bstr(a, str(a).size() * 2) : 0;
        case 43:
            return bstr(a, b);
        case 44:
            return bstr(a, Q(b) * 2);
        case 45:
            if (a) heap.Free(a - 4);
            return 0;
        case 46:
        case 47: {
            U old = read(a), p = 0;
            if (op == 47 || b) {
                p = bstr(b, op == 47 ? Q(c) * 2 : str(b).size() * 2);
                if (!p) return 0;
                if (!b && old) copy(p, old, std::min(length(old), length(p)));
            }
            put(a, p);
            if (old) heap.Free(old - 4);
            return 1;
        }
        case 48:
            return length(a);
        case 49:
            return length(a) / 2;
        default:
            return 0;
        }
    }
    template <class T> T* get(U p) {
        auto it = objects.find(p);
        if (it == objects.end() ||
            (!IsEqualGUID(it->second.iid, __uuidof(T)) && !IsEqualGUID(__uuidof(T), __uuidof(IUnknown))))
            throw E_NOINTERFACE;
        return static_cast<T*>(it->second.ptr.get());
    }
    IDispatch* dispatch(U p) {
        auto it = objects.find(p);
        if (it == objects.end()) throw E_NOINTERFACE;
        if (IsEqualGUID(it->second.iid, __uuidof(IDispatch))) {
            auto* disp = static_cast<IDispatch*>(it->second.ptr.get());
            disp->AddRef();
            return disp;
        }
        IDispatch* disp = nullptr;
        check(it->second.ptr->QueryInterface(__uuidof(IDispatch),
                                             reinterpret_cast<void**>(&disp)));
        return disp;
    }
    U release(U p) {
        auto it = objects.find(p);
        if (it == objects.end()) return 0;
        U refs = --it->second.refs;
        if (!refs) {
            objects.erase(it);
            heap.Free(p);
        }
        return refs;
    }
    U wrap(IUnknown* raw, const GUID& iid, std::shared_ptr<Global> global = {}) {
        if (!raw) return 0;
        Object obj{std::shared_ptr<IUnknown>(raw, [](IUnknown* x) { x->Release(); }), iid, 1, global};
        U p = alloc(4);
        put(p, table);
        objects.emplace(p, std::move(obj));
        return p;
    }
    template <class T> HRESULT output(U out, T* raw, HRESULT hr, std::shared_ptr<Global> global = {}) {
        U p = SUCCEEDED(hr) ? wrap(raw, __uuidof(T), global) : 0;
        try {
            put(out, p);
        } catch (...) {
            release(p);
            throw;
        }
        return hr;
    }
    Value indirect(Value v) {
        for (int depth = 0; v.vt & VT_BYREF; ++depth) {
            if (depth >= 16) throw E_INVALIDARG;
            U p = v.lo;
            v.vt = WORD(v.vt & ~VT_BYREF);
            if (v.vt == VT_VARIANT) {
                v = read<Value>(p);
                continue;
            }
            if (v.vt == VT_DECIMAL) {
                v = read<Value>(p);
                v.vt = VT_DECIMAL;
                continue;
            }
            U n = (v.vt & VT_ARRAY) ? 4 : width(v.vt);
            v.lo = v.hi = 0;
            if (!n || n > 8) throw DISP_E_BADVARTYPE;
            if (!mem.ReadBytes(p, &v.lo, n)) throw E_POINTER;
        }
        return v;
    }
    void native(Value v, VARIANT& h) {
        v = indirect(v);
        if (v.vt == VT_DECIMAL) {
            memcpy(&h.decVal, &v, 16);
            return;
        }
        if (v.vt == VT_BSTR)
            h.bstrVal = toHost(v.lo);
        else if (v.vt == VT_DISPATCH || v.vt == VT_UNKNOWN) {
            if (v.vt == VT_DISPATCH)
                h.punkVal = v.lo ? dispatch(v.lo) : nullptr;
            else if (v.lo) {
                h.punkVal = get<IUnknown>(v.lo);
                h.punkVal->AddRef();
            }
        } else if (v.vt <= VT_NULL || (width(v.vt) && width(v.vt) <= 8 && v.vt != VT_FILETIME))
            memcpy(&h.llVal, &v.lo, 8);
        else
            throw DISP_E_BADVARTYPE;
        h.vt = v.vt;
    }
    Value guest(const VARIANT& h) {
        Value v{};
        v.vt = h.vt;
        if (h.vt == VT_DECIMAL)
            memcpy(&v, &h.decVal, 16);
        else if (h.vt == VT_BSTR)
            v.lo = fromHost(h.bstrVal);
        else if (h.vt == VT_UNKNOWN || h.vt == VT_DISPATCH) {
            if (h.punkVal) {
                h.punkVal->AddRef();
                v.lo = wrap(h.punkVal, h.vt == VT_UNKNOWN ? __uuidof(IUnknown) : __uuidof(IDispatch));
            }
        } else if (h.vt <= VT_NULL || (width(h.vt) && width(h.vt) <= 8))
            memcpy(&v.lo, &h.llVal, 8);
        else
            throw DISP_E_BADVARTYPE;
        return v;
    }
    void clear(Value v) {
        if (v.vt & VT_BYREF) return;
        if (v.vt & VT_ARRAY) {
            if (v.lo) destroy(v.lo, true, true);
            return;
        }
        if (v.vt == VT_BSTR) {
            if (v.lo) heap.Free(v.lo - 4);
        } else if (v.vt == VT_UNKNOWN || v.vt == VT_DISPATCH)
            release(v.lo);
        else if (v.vt == VT_LPWSTR || v.vt == VT_LPSTR || v.vt == VT_CLSID)
            heap.Free(v.lo);
        else if (v.vt > VT_NULL && !width(v.vt))
            throw DISP_E_BADVARTYPE;
    }
    Value clone(Value v) {
        if (v.vt & VT_BYREF) return v;
        if (v.vt & VT_ARRAY) {
            if (v.lo) v.lo = arrayCopy(v.lo, 0);
        } else if (v.vt == VT_BSTR)
            v.lo = duplicate(v.lo);
        else if ((v.vt == VT_UNKNOWN || v.vt == VT_DISPATCH) && v.lo) {
            get<IUnknown>(v.lo);
            ++objects.at(v.lo).refs;
        } else if ((v.vt == VT_LPWSTR || v.vt == VT_LPSTR || v.vt == VT_CLSID) && v.lo) {
            U n = 16;
            if (v.vt == VT_LPWSTR) n = U((str(v.lo).size() + 1) * 2);
            if (v.vt == VT_LPSTR) {
                n = 1;
                while (read<BYTE>(v.lo + n - 1))
                    ++n;
            }
            U p = alloc(n);
            copy(p, v.lo, n);
            v.lo = p;
        } else if (v.vt > VT_NULL && !width(v.vt) && v.vt != VT_UNKNOWN && v.vt != VT_DISPATCH)
            throw DISP_E_BADVARTYPE;
        return v;
    }
    void replace(U dst, Value v) {
        try {
            clear(read<Value>(dst));
            put(dst, v);
        } catch (...) {
            clear(v);
            throw;
        }
    }
    // Win32 stores the first bound at +16 (24 bytes total for one dimension).
    SAFEARRAYBOUND bound(U p, U i) { return read<SAFEARRAYBOUND>(p + 16 + i * 8); }
    U bytes(U p, Array h) {
        if (!h.dims || !h.size) throw E_INVALIDARG;
        Q n = h.size;
        for (U i = 0; i < h.dims; i++) {
            n *= bound(p, i).cElements;
            if (n > 0x1fffffff) throw E_OUTOFMEMORY;
        }
        return U(n);
    }
    U type(U p, Array h) {
        if (h.features & FADF_BSTR) return VT_BSTR;
        if (h.features & FADF_VARIANT) return VT_VARIANT;
        if (h.features & FADF_UNKNOWN) return VT_UNKNOWN;
        if (h.features & FADF_DISPATCH) return VT_DISPATCH;
        return (h.features & FADF_HAVEVARTYPE) ? read(p - 4) : 0;
    }
    U descriptor(U dims, U vt) {
        if (!dims || dims > 65535 || (vt && (!width(vt) || vt == VT_FILETIME))) throw E_INVALIDARG;
        U p = alloc(24 + 8 * dims) + 8;
        put(p - 4, vt);
        Array h{WORD(dims), WORD(vt ? FADF_HAVEVARTYPE : 0), width(vt), 0, 0};
        if (vt == VT_VARIANT) h.features |= FADF_VARIANT;
        if (vt == VT_BSTR) h.features |= FADF_BSTR;
        if (vt == VT_UNKNOWN) h.features |= FADF_UNKNOWN;
        if (vt == VT_DISPATCH) h.features |= FADF_DISPATCH;
        put(p, h);
        return p;
    }
    void data(U p) {
        Array h = read<Array>(p);
        if (h.data) throw E_INVALIDARG;
        h.data = alloc(std::max(1u, bytes(p, h)));
        put(p, h);
    }
    U create(U vt, U dims, U bounds, bool vector = false, U count = 0) {
        if (!vt) return 0;
        U p = descriptor(dims, vt);
        try {
            if (vector) {
                put(p + 16, SAFEARRAYBOUND{count, LONG(bounds)});
                put(p + 2, WORD(read<WORD>(p + 2) | FADF_FIXEDSIZE));
            } else
                for (U i = 0; i < dims; i++)
                    put(p + 16 + i * 8, read<SAFEARRAYBOUND>(bounds + 8 * (dims - i - 1)));
            data(p);
            return p;
        } catch (...) {
            heap.Free(p - 8);
            throw;
        }
    }
    void discard(U p, U size, U vt, U n) {
        if (vt != VT_BSTR && vt != VT_VARIANT && vt != VT_UNKNOWN && vt != VT_DISPATCH) return;
        if (width(vt) != size) throw E_INVALIDARG;
        for (U i = 0; i < n; i += size) {
            if (vt == VT_VARIANT)
                clear(read<Value>(p + i));
            else
                clear(Value{WORD(vt), {}, read(p + i), 0});
        }
    }
    void destroy(U p, bool freeData, bool freeDesc) {
        if (!p) return;
        Array h = read<Array>(p);
        if (h.locks) throw DISP_E_ARRAYISLOCKED;
        if (freeData && h.data) {
            discard(h.data, h.size, type(p, h), bytes(p, h));
            if (!(h.features & FADF_STATIC)) heap.Free(h.data);
            h.data = 0;
            put(p, h);
        }
        if (freeDesc && !(h.features & (FADF_STATIC | FADF_AUTO | FADF_EMBEDDED))) heap.Free(p - 8);
    }
    void element(U dst, U src, U vt, U size, bool storing) {
        if (vt == VT_VARIANT) {
            if (storing)
                replace(dst, clone(read<Value>(src)));
            else
                put(dst, clone(read<Value>(src)));
            return;
        }
        if (vt == VT_BSTR || vt == VT_UNKNOWN || vt == VT_DISPATCH) {
            Value v = clone(Value{WORD(vt), {}, storing ? src : read(src), 0});
            if (storing) clear(Value{WORD(vt), {}, read(dst), 0});
            put(dst, v.lo);
            return;
        }
        copy(dst, src, size);
    }
    U arrayCopy(U p, U target) {
        Array h = read<Array>(p);
        U n = bytes(p, h), vt = type(p, h);
        if (target == p) return p;
        bool fresh = !target;
        if (fresh) target = descriptor(h.dims, vt);
        try {
            if (fresh) {
                Array t = h;
                t.data = t.locks = 0;
                t.features = WORD(t.features & ~(FADF_STATIC | FADF_AUTO | FADF_EMBEDDED));
                put(target, t);
                copy(target + 16, p + 16, 8u * h.dims);
                data(target);
            }
            Array t = read<Array>(target);
            if (h.dims != t.dims || h.size != t.size || type(target, t) != vt || bytes(target, t) != n)
                throw E_INVALIDARG;
            for (U i = 0; i < h.dims; i++)
                if (bound(p, i).cElements != bound(target, i).cElements) throw E_INVALIDARG;
            if (vt == VT_VARIANT || vt == VT_BSTR || vt == VT_UNKNOWN || vt == VT_DISPATCH) {
                for (U i = 0; i < n; i += h.size)
                    element(t.data + i, vt == VT_VARIANT ? h.data + i : read(h.data + i), vt, h.size, true);
            } else
                copy(t.data, h.data, n);
            return target;
        } catch (...) {
            if (fresh) destroy(target, true, true);
            throw;
        }
    }
    HRESULT arrays(U op, U p, U b, U c) {
        switch (op) {
        case 1: {
            Array h = read<Array>(p);
            if (h.dims != 1 || h.size != 1) return E_INVALIDARG;
            U s = bstr(h.data, bytes(p, h));
            if (!s) return E_OUTOFMEMORY;
            put(b, s);
            return S_OK;
        }
        case 21:
            data(p);
            return S_OK;
        case 22:
            put(b, descriptor(p, 0));
            return S_OK;
        case 23:
            put(b, arrayCopy(p, 0));
            return S_OK;
        case 24:
            if (!b) return E_INVALIDARG;
            arrayCopy(p, b);
            return S_OK;
        case 25:
        case 26:
        case 232:
        case 233:
            return HRESULT(op == 25 || op == 232 ? create(p, b, c) : create(p, 1, b, true, c));
        case 27:
        case 28:
        case 29:
            destroy(p, op != 29, op != 28);
            return S_OK;
        case 231: {
            U n = length(p), v = create(VT_UI1, 1, 0, true, n);
            copy(read(v + 12), p, n);
            put(b, v);
            return S_OK;
        }
        case 235:
            put(c, descriptor(b, p));
            return S_OK;
        }
        if (!p) return op == 30 || op == 32 ? 0 : E_INVALIDARG;
        Array h = read<Array>(p);
        switch (op) {
        case 20:
        case 35:
            if (h.locks >= 65535) return E_UNEXPECTED;
            if (op == 20) put(b, h.data);
            ++h.locks;
            put(p, h);
            break;
        case 30:
            return h.dims;
        case 32:
            return HRESULT(h.size);
        case 33:
        case 34: {
            if (!b || b > h.dims) return DISP_E_BADINDEX;
            auto k = bound(p, h.dims - b);
            put(c, U(k.lLbound) + (op == 34 ? k.cElements - 1 : 0));
            break;
        }
        case 31:
        case 36:
        case 37: {
            if (!h.data || !h.dims || !h.size) return E_INVALIDARG;
            Q offset = 0;
            for (U i = 0; i < h.dims; i++) {
                auto k = bound(p, i);
                U index = read(b + 4 * (h.dims - i - 1)) - U(k.lLbound);
                if (index >= k.cElements) return DISP_E_BADINDEX;
                offset = offset * k.cElements + index;
                if (offset > UINT32_MAX) return DISP_E_BADINDEX;
            }
            if (offset * h.size + h.data > UINT32_MAX) return DISP_E_BADINDEX;
            U addr = h.data + U(offset) * h.size;
            if (op == 36)
                put(c, addr);
            else if (op == 31)
                element(c, addr, type(p, h), h.size, false);
            else
                element(addr, c, type(p, h), h.size, true);
            break;
        }
        case 38: {
            if (h.locks) return DISP_E_ARRAYISLOCKED;
            if (h.features & FADF_FIXEDSIZE) return E_INVALIDARG;
            auto old = bound(p, 0), next = read<SAFEARRAYBOUND>(b);
            U n = bytes(p, h);
            put(p + 16, next);
            try {
                U m = bytes(p, h);
                if (n != m) {
                    U v = alloc(std::max(m, 1u));
                    copy(v, h.data, std::min(n, m));
                    if (n > m) discard(h.data + m, h.size, type(p, h), n - m);
                    heap.Free(h.data);
                    h.data = v;
                    put(p, h);
                }
            } catch (...) {
                put(p + 16, old);
                throw;
            }
            break;
        }
        case 39:
        case 40:
            if (!h.locks) return E_UNEXPECTED;
            --h.locks;
            put(p, h);
            break;
        case 234: {
            U vt = type(p, h);
            if (!vt) return E_INVALIDARG;
            put(b, WORD(vt));
            break;
        }
        default:
            return E_INVALIDARG;
        }
        return S_OK;
    }
    HRESULT math(U op, const Args& x) {
        auto [a, b, c, d, e, f, g, i, j, k] = x;
        Native l, r, result;
        native(read<Value>(a), l);
        if (op <= 250) native(read<Value>(b), r);
        HRESULT hr;
        switch (op) {
        case 240:
            hr = VarAdd(&l, &r, &result);
            break;
        case 241:
            hr = VarSub(&l, &r, &result);
            break;
        case 242:
            hr = VarMul(&l, &r, &result);
            break;
        case 243:
            hr = VarDiv(&l, &r, &result);
            break;
        case 244:
            hr = VarAnd(&l, &r, &result);
            break;
        case 245:
            hr = VarOr(&l, &r, &result);
            break;
        case 246:
            hr = VarXor(&l, &r, &result);
            break;
        case 247:
            hr = VarCat(&l, &r, &result);
            break;
        case 248:
            hr = VarMod(&l, &r, &result);
            break;
        case 249:
            hr = VarPow(&l, &r, &result);
            break;
        case 250:
            return VarCmp(&l, &r, c, d);
        case 251:
            hr = VarRound(&l, int(b), &result);
            break;
        case 252:
            hr = VarNeg(&l, &result);
            break;
        case 253:
            hr = VarAbs(&l, &result);
            break;
        case 254:
            hr = VarNot(&l, &result);
            break;
        case 255:
            hr = VarInt(&l, &result);
            break;
        case 256:
            hr = VarFix(&l, &result);
            break;
        default:
            return E_INVALIDARG;
        }
        if (SUCCEEDED(hr)) put(op <= 251 ? c : b, guest(result));
        return hr;
    }
    // Deduce the native scalar and output types from the SDK declaration.
    template <class T> T scalar(const Args& x) {
        if constexpr (sizeof(T) == 8)
            return std::bit_cast<T>(pair64(x[0], x[1]));
        else if constexpr (std::is_same_v<T, float>)
            return std::bit_cast<float>(x[0]);
        else
            return static_cast<T>(x[0]);
    }
    template <class T> HRESULT converted(HRESULT hr, U out, T v) {
        if constexpr (std::is_same_v<T, BSTR>) {
            Native owner;
            owner.vt = VT_BSTR;
            owner.bstrVal = v;
            if (SUCCEEDED(hr)) put(out, fromHost(v));
        } else if (SUCCEEDED(hr))
            put(out, v);
        return hr;
    }
    template <class In, class... Rest> HRESULT convert(const Args& x, HRESULT(WINAPI* fn)(In, Rest...)) {
        using Out = std::remove_pointer_t<std::tuple_element_t<sizeof...(Rest) - 1, std::tuple<Rest...>>>;
        Out value{};
        HRESULT hr;
        U slot = 1;
        if constexpr (std::is_same_v<In, IDispatch*>) {
            IDispatch* obj = dispatch(x[0]);
            struct DispatchRelease {
                IDispatch* p;
                ~DispatchRelease() {
                    if (p) p->Release();
                }
            } release{obj};
            if constexpr (sizeof...(Rest) == 3) {
                hr = fn(obj, x[1], x[2], &value);
                slot = 3;
            } else {
                hr = fn(obj, x[1], &value);
                slot = 2;
            }
        } else if constexpr (std::is_pointer_v<In> &&
                             std::is_same_v<std::remove_cv_t<std::remove_pointer_t<In>>, wchar_t>) {
            auto s = str(x[0]);
            hr = fn(s.data(), x[1], x[2], &value);
            slot = 3;
        } else if constexpr (std::is_pointer_v<In>) {
            DECIMAL dec = read<DECIMAL>(x[0]);
            if constexpr (sizeof...(Rest) == 3) {
                hr = fn(&dec, x[1], x[2], &value);
                slot = 3;
            } else
                hr = fn(&dec, &value);
        } else {
            slot = sizeof(In) > 4 ? 2u : 1u;
            if constexpr (sizeof...(Rest) == 3) {
                hr = fn(scalar<In>(x), x[slot], x[slot + 1], &value);
                slot += 2;
            } else
                hr = fn(scalar<In>(x), &value);
        }
        return converted(hr, x[slot], value);
    }
    HRESULT automation(U op, const Args& x, GuestCpu& cpu) {
        auto [a, b, c, d, e, f, g, i, j, k] = x;
        if (op >= 42 && op <= 49) return HRESULT(strings(op, a, b, c));
        if (op == 1 || (op >= 20 && op <= 40) || (op >= 231 && op <= 235)) return arrays(op, a, b, c);
        if (op >= 240 && op <= 256) return math(op, x);
        switch (op) {
        case 12:
            for (U n = 0; n < a; n++) {
                clear(read<Value>(b + 16 * n));
                put(b + 16 * n, Value{});
            }
            return S_OK;
        case 17:
        case 226:
            clear(read<Value>(a));
            [[fallthrough]];
        case 229:
            put(a, Value{});
            return S_OK;
        case 18:
        case 227:
        case 228: {
            Value v = read<Value>(b);
            replace(a, clone(op == 228 ? indirect(v) : v));
            return S_OK;
        }
        case 224:
        case 225: {
            Native src, dst;
            const Value input = indirect(read<Value>(b));
            const WORD target = WORD(op == 224 ? d : e);
            if (input.vt == target && (target & VT_ARRAY)) {
                replace(a, clone(input));
                return S_OK;
            }
            if (input.vt == VT_BSTR && target == (VT_ARRAY | VT_UI1)) {
                const U n = length(input.lo);
                const U vector = create(VT_UI1, 1, 0, true, n);
                copy(read(vector + 12), input.lo, n);
                replace(a, Value{target, {}, vector, 0});
                return S_OK;
            }
            if (input.vt == (VT_ARRAY | VT_UI1) && target == VT_BSTR) {
                const Array h = read<Array>(input.lo);
                if (h.dims != 1 || h.size != 1) return DISP_E_TYPEMISMATCH;
                U text = bstr(h.data, bytes(input.lo, h));
                if (!text) return E_OUTOFMEMORY;
                replace(a, Value{target, {}, text, 0});
                return S_OK;
            }
            native(input, src);
            HRESULT hr = op == 224 ? VariantChangeType(&dst, &src, WORD(c), WORD(d))
                                   : VariantChangeTypeEx(&dst, &src, c, WORD(d), WORD(e));
            if (SUCCEEDED(hr)) replace(a, guest(dst));
            return hr;
        }
        case 50: {
            auto t = read<SYSTEMTIME>(a);
            double date{};
            int ok = SystemTimeToVariantTime(&t, &date);
            if (ok) put(b, date);
            return ok;
        }
        case 230: {
            SYSTEMTIME t{};
            int ok = VariantTimeToSystemTime(scalar<double>(x), &t);
            if (ok) put(c, t);
            return ok;
        }
        case 103: {
            auto t = read<UDATE>(a);
            double date{};
            check(VarDateFromUdate(&t, b, &date));
            put(c, date);
            return S_OK;
        }
        case 223: {
            UDATE t{};
            check(VarUdateFromDate(scalar<double>(x), c, &t));
            put(d, t);
            return S_OK;
        }
        case 156: {
            auto np = read<NUMPARSE>(a);
            if (np.cDig < 0 || np.cDig > 1048576) return E_INVALIDARG;
            std::vector<BYTE> digits(size_t(np.cDig) + 1);
            if (!mem.ReadBytes(b, digits.data(), size_t(np.cDig))) return E_POINTER;
            Native result;
            check(VarNumFromParseNum(&np, digits.data(), c, &result));
            put(d, guest(result));
            return S_OK;
        }
        case 157: {
            auto np = read<NUMPARSE>(d);
            if (np.cDig <= 0 || np.cDig > 1048576) return E_INVALIDARG;
            std::vector<BYTE> digits(size_t(np.cDig), 0);
            auto s = str(a);
            HRESULT hr = VarParseNumFromStr(s.data(), b, c, &np, digits.data());
            put(d, np);
            if (SUCCEEDED(hr) && !mem.WriteBytes(e, digits.data(), std::min(digits.size(), size_t(np.cDig))))
                return E_POINTER;
            return hr;
        }
        case 257:
        case 258: {
            Native l, r, res;
            l.vt = r.vt = res.vt = VT_BSTR;
            l.bstrVal = toHost(a);
            r.bstrVal = toHost(b);
            if (op == 258) return VarBstrCmp(l.bstrVal, r.bstrVal, c, d);
            check(VarBstrCat(l.bstrVal, r.bstrVal, &res.bstrVal));
            put(c, fromHost(res.bstrVal));
            return S_OK;
        }
        case 259: {
            double date{};
            int ok = DosDateTimeToVariantTime(WORD(a), WORD(b), &date);
            if (ok) put(c, date);
            return ok;
        }
        case 260: {
            WORD day{}, time{};
            int ok = VariantTimeToDosDateTime(scalar<double>(x), &day, &time);
            if (ok) {
                put(c, day);
                put(d, time);
            }
            return ok;
        }

        case 51:
            return convert(x, &VarBoolFromCy);
        case 52:
            return convert(x, &VarBoolFromDate);
        case 53:
            return convert(x, &VarBoolFromDec);
        case 54:
            return convert(x, &VarBoolFromDisp);
        case 55:
            return convert(x, &VarBoolFromI1);
        case 56:
            return convert(x, &VarBoolFromI2);
        case 57:
            return convert(x, &VarBoolFromI4);
        case 58:
            return convert(x, &VarBoolFromR4);
        case 59:
            return convert(x, &VarBoolFromR8);
        case 60:
            return convert(x, &VarBoolFromStr);
        case 61:
            return convert(x, &VarBoolFromUI1);
        case 62:
            return convert(x, &VarBoolFromUI2);
        case 63:
            return convert(x, &VarBoolFromUI4);
        case 64:
            return convert(x, &VarBstrFromBool);
        case 65:
            return convert(x, &VarBstrFromCy);
        case 66:
            return convert(x, &VarBstrFromDate);
        case 67:
            return convert(x, &VarBstrFromDec);
        case 68:
            return convert(x, &VarBstrFromDisp);
        case 69:
            return convert(x, &VarBstrFromI1);
        case 70:
            return convert(x, &VarBstrFromI2);
        case 71:
            return convert(x, &VarBstrFromI4);
        case 72:
            return convert(x, &VarBstrFromR4);
        case 73:
            return convert(x, &VarBstrFromR8);
        case 74:
            return convert(x, &VarBstrFromUI1);
        case 75:
            return convert(x, &VarBstrFromUI2);
        case 76:
            return convert(x, &VarBstrFromUI4);
        case 77:
            return convert(x, &VarCyFromBool);
        case 78:
            return convert(x, &VarCyFromDate);
        case 79:
            return convert(x, &VarCyFromDec);
        case 80:
            return convert(x, &VarCyFromDisp);
        case 81:
            return convert(x, &VarCyFromI1);
        case 82:
            return convert(x, &VarCyFromI2);
        case 83:
            return convert(x, &VarCyFromI4);
        case 84:
            return convert(x, &VarCyFromR4);
        case 85:
            return convert(x, &VarCyFromR8);
        case 86:
            return convert(x, &VarCyFromStr);
        case 87:
            return convert(x, &VarCyFromUI1);
        case 88:
            return convert(x, &VarCyFromUI2);
        case 89:
            return convert(x, &VarCyFromUI4);
        case 90:
            return convert(x, &VarDateFromBool);
        case 91:
            return convert(x, &VarDateFromCy);
        case 92:
            return convert(x, &VarDateFromDec);
        case 93:
            return convert(x, &VarDateFromDisp);
        case 94:
            return convert(x, &VarDateFromI1);
        case 95:
            return convert(x, &VarDateFromI2);
        case 96:
            return convert(x, &VarDateFromI4);
        case 97:
            return convert(x, &VarDateFromR4);
        case 98:
            return convert(x, &VarDateFromR8);
        case 99:
            return convert(x, &VarDateFromStr);
        case 100:
            return convert(x, &VarDateFromUI1);
        case 101:
            return convert(x, &VarDateFromUI2);
        case 102:
            return convert(x, &VarDateFromUI4);

        case 104:
            return convert(x, &VarDecFromBool);
        case 105:
            return convert(x, &VarDecFromCy);
        case 106:
            return convert(x, &VarDecFromDate);
        case 107:
            return convert(x, &VarDecFromDisp);
        case 108:
            return convert(x, &VarDecFromI1);
        case 109:
            return convert(x, &VarDecFromI2);
        case 110:
            return convert(x, &VarDecFromI4);
        case 111:
            return convert(x, &VarDecFromR4);
        case 112:
            return convert(x, &VarDecFromR8);
        case 113:
            return convert(x, &VarDecFromStr);
        case 114:
            return convert(x, &VarDecFromUI1);
        case 115:
            return convert(x, &VarDecFromUI2);
        case 116:
            return convert(x, &VarDecFromUI4);
        case 117:
            return convert(x, &VarI1FromBool);
        case 118:
            return convert(x, &VarI1FromCy);
        case 119:
            return convert(x, &VarI1FromDate);
        case 120:
            return convert(x, &VarI1FromDec);
        case 121:
            return convert(x, &VarI1FromDisp);
        case 122:
            return convert(x, &VarI1FromI2);
        case 123:
            return convert(x, &VarI1FromI4);
        case 124:
            return convert(x, &VarI1FromR4);
        case 125:
            return convert(x, &VarI1FromR8);
        case 126:
            return convert(x, &VarI1FromStr);
        case 127:
            return convert(x, &VarI1FromUI1);
        case 128:
            return convert(x, &VarI1FromUI2);
        case 129:
            return convert(x, &VarI1FromUI4);
        case 130:
            return convert(x, &VarI2FromBool);
        case 131:
            return convert(x, &VarI2FromCy);
        case 132:
            return convert(x, &VarI2FromDate);
        case 133:
            return convert(x, &VarI2FromDec);
        case 134:
            return convert(x, &VarI2FromDisp);
        case 135:
            return convert(x, &VarI2FromI1);
        case 136:
            return convert(x, &VarI2FromI4);
        case 137:
            return convert(x, &VarI2FromR4);
        case 138:
            return convert(x, &VarI2FromR8);
        case 139:
            return convert(x, &VarI2FromStr);
        case 140:
            return convert(x, &VarI2FromUI1);
        case 141:
            return convert(x, &VarI2FromUI2);
        case 142:
            return convert(x, &VarI2FromUI4);
        case 143:
            return convert(x, &VarI4FromBool);
        case 144:
            return convert(x, &VarI4FromCy);
        case 145:
            return convert(x, &VarI4FromDate);
        case 146:
            return convert(x, &VarI4FromDec);
        case 147:
            return convert(x, &VarI4FromDisp);
        case 148:
            return convert(x, &VarI4FromI1);
        case 149:
            return convert(x, &VarI4FromI2);
        case 150:
            return convert(x, &VarI4FromR4);
        case 151:
            return convert(x, &VarI4FromR8);
        case 152:
            return convert(x, &VarI4FromStr);
        case 153:
            return convert(x, &VarI4FromUI1);
        case 154:
            return convert(x, &VarI4FromUI2);
        case 155:
            return convert(x, &VarI4FromUI4);

        case 158:
            return convert(x, &VarR4FromBool);
        case 159:
            return convert(x, &VarR4FromCy);
        case 160:
            return convert(x, &VarR4FromDate);
        case 161:
            return convert(x, &VarR4FromDec);
        case 162:
            return convert(x, &VarR4FromDisp);
        case 163:
            return convert(x, &VarR4FromI1);
        case 164:
            return convert(x, &VarR4FromI2);
        case 165:
            return convert(x, &VarR4FromI4);
        case 166:
            return convert(x, &VarR4FromR8);
        case 167:
            return convert(x, &VarR4FromStr);
        case 168:
            return convert(x, &VarR4FromUI1);
        case 169:
            return convert(x, &VarR4FromUI2);
        case 170:
            return convert(x, &VarR4FromUI4);
        case 171:
            return convert(x, &VarR8FromBool);
        case 172:
            return convert(x, &VarR8FromCy);
        case 173:
            return convert(x, &VarR8FromDate);
        case 174:
            return convert(x, &VarR8FromDec);
        case 175:
            return convert(x, &VarR8FromDisp);
        case 176:
            return convert(x, &VarR8FromI1);
        case 177:
            return convert(x, &VarR8FromI2);
        case 178:
            return convert(x, &VarR8FromI4);
        case 179:
            return convert(x, &VarR8FromR4);
        case 180:
            return convert(x, &VarR8FromStr);
        case 181:
            return convert(x, &VarR8FromUI1);
        case 182:
            return convert(x, &VarR8FromUI2);
        case 183:
            return convert(x, &VarR8FromUI4);
        case 184:
            return convert(x, &VarUI1FromBool);
        case 185:
            return convert(x, &VarUI1FromCy);
        case 186:
            return convert(x, &VarUI1FromDate);
        case 187:
            return convert(x, &VarUI1FromDec);
        case 188:
            return convert(x, &VarUI1FromDisp);
        case 189:
            return convert(x, &VarUI1FromI1);
        case 190:
            return convert(x, &VarUI1FromI2);
        case 191:
            return convert(x, &VarUI1FromI4);
        case 192:
            return convert(x, &VarUI1FromR4);
        case 193:
            return convert(x, &VarUI1FromR8);
        case 194:
            return convert(x, &VarUI1FromStr);
        case 195:
            return convert(x, &VarUI1FromUI2);
        case 196:
            return convert(x, &VarUI1FromUI4);
        case 197:
            return convert(x, &VarUI2FromBool);
        case 198:
            return convert(x, &VarUI2FromCy);
        case 199:
            return convert(x, &VarUI2FromDate);
        case 200:
            return convert(x, &VarUI2FromDec);
        case 201:
            return convert(x, &VarUI2FromDisp);
        case 202:
            return convert(x, &VarUI2FromI1);
        case 203:
            return convert(x, &VarUI2FromI2);
        case 204:
            return convert(x, &VarUI2FromI4);
        case 205:
            return convert(x, &VarUI2FromR4);
        case 206:
            return convert(x, &VarUI2FromR8);
        case 207:
            return convert(x, &VarUI2FromStr);
        case 208:
            return convert(x, &VarUI2FromUI1);
        case 209:
            return convert(x, &VarUI2FromUI4);
        case 210:
            return convert(x, &VarUI4FromBool);
        case 211:
            return convert(x, &VarUI4FromCy);
        case 212:
            return convert(x, &VarUI4FromDate);
        case 213:
            return convert(x, &VarUI4FromDec);
        case 214:
            return convert(x, &VarUI4FromDisp);
        case 215:
            return convert(x, &VarUI4FromI1);
        case 216:
            return convert(x, &VarUI4FromI2);
        case 217:
            return convert(x, &VarUI4FromI4);
        case 218:
            return convert(x, &VarUI4FromR4);
        case 219:
            return convert(x, &VarUI4FromR8);
        case 220:
            return convert(x, &VarUI4FromStr);
        case 221:
            return convert(x, &VarUI4FromUI1);
        case 222:
            return convert(x, &VarUI4FromUI2);

        case 261:
            return convert(x, &VarI8FromI1);
        case 262:
            return convert(x, &VarI8FromUI1);
        case 263:
            return convert(x, &VarI8FromI2);
        case 264:
            return convert(x, &VarI8FromUI2);
        case 265:
            put(b, LONGLONG(LONG(a)));
            return S_OK;
        case 266:
            return convert(x, &VarI8FromUI4);
        case 267:
            return convert(x, &VarI8FromR4);
        case 268:
            return convert(x, &VarI8FromR8);
        case 269:
            return convert(x, &VarI8FromCy);
        case 270:
            return convert(x, &VarI8FromDate);
        case 271:
            return convert(x, &VarI8FromStr);
        case 272:
            return convert(x, &VarI8FromDisp);
        case 273:
            return convert(x, &VarI8FromBool);
        case 274:
            return convert(x, &VarI8FromDec);
        case 275:
            return convert(x, &VarI8FromUI8);
        case 276:
            return convert(x, &VarUI8FromI1);
        case 277:
            return convert(x, &VarUI8FromUI1);
        case 278:
            return convert(x, &VarUI8FromI2);
        case 279:
            return convert(x, &VarUI8FromUI2);
        case 280:
            if (LONG(a) < 0) return DISP_E_OVERFLOW;
            put(b, Q(a));
            return S_OK;
        case 281:
            return convert(x, &VarUI8FromUI4);
        case 282:
            return convert(x, &VarUI8FromR4);
        case 283:
            return convert(x, &VarUI8FromR8);
        case 284:
            return convert(x, &VarUI8FromCy);
        case 285:
            return convert(x, &VarUI8FromDate);
        case 286:
            return convert(x, &VarUI8FromStr);
        case 287:
            return convert(x, &VarUI8FromDisp);
        case 288:
            return convert(x, &VarUI8FromBool);
        case 289:
            return convert(x, &VarUI8FromDec);
        case 290:
            return convert(x, &VarUI8FromI8);
        case 291:
            return convert(x, &VarI1FromI8);
        case 292:
            return convert(x, &VarI1FromUI8);
        case 293:
            return convert(x, &VarUI1FromI8);
        case 294:
            return convert(x, &VarUI1FromUI8);
        case 295:
            return convert(x, &VarI2FromI8);
        case 296:
            return convert(x, &VarI2FromUI8);
        case 297:
            return convert(x, &VarUI2FromI8);
        case 298:
            return convert(x, &VarUI2FromUI8);
        case 299:
            return convert(x, &VarI4FromI8);
        case 300:
            return convert(x, &VarI4FromUI8);
        case 301:
            return convert(x, &VarUI4FromI8);
        case 302:
            return convert(x, &VarUI4FromUI8);
        case 303:
            return convert(x, &VarR4FromI8);
        case 304:
            return convert(x, &VarR4FromUI8);
        case 305:
            return convert(x, &VarR8FromI8);
        case 306:
            return convert(x, &VarR8FromUI8);
        case 307:
            return convert(x, &VarCyFromI8);
        case 308:
            return convert(x, &VarCyFromUI8);
        case 309:
            return convert(x, &VarDateFromI8);
        case 310:
            return convert(x, &VarDateFromUI8);
        case 311:
            return convert(x, &VarBstrFromI8);
        case 312:
            return convert(x, &VarBstrFromUI8);
        case 313:
            return convert(x, &VarBoolFromI8);
        case 314:
            return convert(x, &VarBoolFromUI8);
        case 315:
            return convert(x, &VarDecFromI8);
        case 316:
            return convert(x, &VarDecFromUI8);
        case 2: {
            ICreateErrorInfo* o{};
            auto hr = CreateErrorInfo(&o);
            return output(a, o, hr);
        }
        case 3:
        case 16: {
            ICreateTypeLib2* o{};
            auto file = guestPath(b, true);
            auto hr = CreateTypeLib2(SYSKIND(a), file.c_str(), &o);
            return output(c, o, hr);
        }
        case 4:
            return callFunc(x, cpu);
        case 5:
            return ids(get<ITypeInfo>(a), b, c, d);
        case 6:
        case 7:
            return invoke(x, op == 6);
        case 8:
        case 10:
        case 11: {
            using Proc = HRESULT(WINAPI*)();
            auto fn = std::bit_cast<Proc>(
                GetProcAddress(GetModuleHandleW(L"oleaut32.dll"), op == 8    ? "DllCanUnloadNow"
                                                                  : op == 10 ? "DllRegisterServer"
                                                                             : "DllUnregisterServer"));
            return fn ? fn() : E_NOTIMPL;
        }
        case 9: {
            using Proc = HRESULT(WINAPI*)(REFCLSID, REFIID, void**);
            auto fn =
                std::bit_cast<Proc>(GetProcAddress(GetModuleHandleW(L"oleaut32.dll"), "DllGetClassObject"));
            if (!fn) return CLASS_E_CLASSNOTAVAILABLE;
            auto iid = read<GUID>(b);
            void* o{};
            auto hr = fn(read<GUID>(a), iid, &o);
            return unknown(c, o, iid, hr);
        }
        case 13: {
            IErrorInfo* o{};
            auto hr = GetErrorInfo(a, &o);
            return output(b, o, hr);
        }
        case 14: {
            ITypeLib* o{};
            auto hr = LoadRegTypeLib(read<GUID>(a), WORD(b), WORD(c), d, &o);
            return output(e, o, hr);
        }
        case 15: {
            ITypeLib* o{};
            auto file = guestPath(a, false);
            auto hr = LoadTypeLib(file.c_str(), &o);
            return output(b, o, hr);
        }
        case 19: {
            auto file = guestPath(b, false);
            auto help = c ? guestPath(c, false) : std::wstring{};
            return RegisterTypeLib(get<ITypeLib>(a), file.c_str(), c ? help.c_str() : nullptr);
        }
        case 41:
            return SetErrorInfo(a, b ? get<IErrorInfo>(b) : nullptr);
        default:
            return E_INVALIDARG;
        }
    }
    HRESULT unknown(U out, void* raw, const GUID& iid, HRESULT hr) {
        U p = SUCCEEDED(hr) ? wrap(static_cast<IUnknown*>(raw), iid) : 0;
        try {
            put(out, p);
        } catch (...) {
            release(p);
            throw;
        }
        return hr;
    }
    HRESULT ids(ITypeInfo* info, U names, U count, U out, IDispatch* disp = nullptr, LCID locale = 0) {
        if (!count || count > 65535) return E_INVALIDARG;
        std::vector<std::wstring> strings(count);
        std::vector<wchar_t*> list(count);
        std::vector<DISPID> values(count);
        for (U z = 0; z < count; z++) {
            strings[z] = str(read(names + 4 * z));
            list[z] = strings[z].data();
        }
        GUID empty{};
        auto hr = disp ? disp->GetIDsOfNames(empty, list.data(), count, locale, values.data())
                       : DispGetIDsOfNames(info, list.data(), count, values.data());
        if (!mem.WriteBytes(out, values.data(), count * 4)) return E_POINTER;
        return hr;
    }
    struct Params {
        std::vector<VARIANT> args;
        std::vector<DISPID> named;
        DISPPARAMS params{};
        ~Params() {
            for (auto& v : args)
                VariantClear(&v);
        }
    };
    HRESULT invoke(const Args& x, bool param, IDispatch* disp = nullptr) {
        U p = param ? x[0] : disp ? x[5] : x[4];
        auto [args, names, count, n] = read<std::array<U, 4>>(p);
        if (count > 65535 || n > count) return E_INVALIDARG;
        Params list;
        list.args.resize(count);
        list.named.resize(n);
        for (U z = 0; z < count; z++)
            native(read<Value>(args + 16 * z), list.args[z]);
        if (n && !mem.ReadBytes(names, list.named.data(), n * 4)) return E_POINTER;
        list.params = {list.args.data(), list.named.data(), count, n};
        Native result;
        UINT err{};
        HRESULT hr;
        U out = param ? x[3] : disp ? x[6] : x[5], error = param ? x[4] : disp ? x[8] : x[7];
        if (param)
            hr = DispGetParam(&list.params, x[1], WORD(x[2]), &result, &err);
        else {
            EXCEPINFO ex{};
            GUID empty{};
            hr = disp ? disp->Invoke(DISPID(x[1]), empty, x[3], WORD(x[4]), &list.params, &result, &ex, &err)
                      : DispInvoke(get<IUnknown>(x[0]), get<ITypeInfo>(x[1]), DISPID(x[2]), WORD(x[3]),
                                   &list.params, &result, &ex, &err);
            U exception = disp ? x[7] : x[6];
            if (exception && hr == DISP_E_EXCEPTION)
                put(exception,
                    std::array<U, 8>{ex.wCode, fromHost(ex.bstrSource), fromHost(ex.bstrDescription),
                                     fromHost(ex.bstrHelpFile), ex.dwHelpContext, 0, 0, U(ex.scode)});
            SysFreeString(ex.bstrSource);
            SysFreeString(ex.bstrDescription);
            SysFreeString(ex.bstrHelpFile);
        }
        if (error) put(error, err);
        if (out && SUCCEEDED(hr)) put(out, guest(result));
        return hr;
    }
    // DispCallFunc addresses a guest vtable. Never treat its offset as a host code address.
    HRESULT callFunc(const Args& x, GuestCpu& cpu) {
        if ((x[0] && x[1] % 4) || x[4] > 128 || (x[2] != CC_STDCALL && x[2] != CC_CDECL)) return E_INVALIDARG;
        U entry = x[0] ? read(read(x[0]) + x[1]) : x[1];
        if (!entry) return E_POINTER;
        std::vector<U> words;
        if (x[0]) words.push_back(x[0]);
        for (U z = 0; z < x[4]; z++) {
            WORD vt = read<WORD>(x[5] + 2 * z);
            Value v = read<Value>(read(x[6] + 4 * z));
            U n = vt & (VT_BYREF | VT_ARRAY) ? 4 : width(vt);
            if (!n) return E_INVALIDARG;
            if (n == 16) {
                auto packed = std::bit_cast<std::array<U, 4>>(v);
                words.insert(words.end(), packed.begin(), packed.end());
            } else {
                words.push_back(v.lo);
                if (n > 4) words.push_back(v.hi);
            }
        }
        if (width(x[3]) > 8) return DISP_E_BADVARTYPE;
        Value result{WORD(x[3]), {}, 0, 0};
        if (cpu.CallGuest(entry, words, &result.lo, &result.hi) != StopReason::ReturnSentinel)
            return DISP_E_EXCEPTION;
        if (width(x[3]) <= 4) result.hi = 0;
        if (x[7]) put(x[7], result);
        return S_OK;
    }

    HRESULT com(U op, const Args& x, GuestCpu& cpu) {
        auto [a, b, c, d, e, f, g, i, j, k] = x;
        switch (op) {
        case 1:
        case 2:
        case 19:
        case 41:
        case 42: {
            GUID id{};
            auto s = op == 41 ? std::wstring{} : str(a);
            HRESULT hr = op == 1    ? CLSIDFromProgID(s.c_str(), &id)
                         : op == 19 ? GetClassFile(s.c_str(), &id)
                         : op == 41 ? CoCreateGuid(&id)
                         : op == 42 ? IIDFromString(a ? s.data() : nullptr, &id)
                                    : CLSIDFromString(a ? s.data() : nullptr, &id);
            if (SUCCEEDED(hr)) put(op == 41 ? a : b, id);
            return hr;
        }
        case 3:
        case 7: {
            GUID iid = read<GUID>(d);
            void* o{};
            if (op == 7 && c) return E_INVALIDARG;
            HRESULT hr = op == 3 ? CoCreateInstance(read<GUID>(a), b ? get<IUnknown>(b) : nullptr, c, iid, &o)
                                 : CoGetClassObject(read<GUID>(a), b, nullptr, iid, &o);
            return unknown(e, o, iid, hr);
        }
        case 4:
            loader.FreeLibrary(a, cpu);
            return S_OK;
        case 5:
            CoFreeUnusedLibraries();
            return S_OK;
        case 6:
            CoFreeUnusedLibrariesEx(a, b);
            return S_OK;
        case 8:
            return a ? E_INVALIDARG : CoInitializeEx(nullptr, b);
        case 9: {
            U module{};
            loader.LoadDll(str(a), cpu, true, module);
            return HRESULT(module);
        }
        case 10: {
            using SetState = HRESULT(WINAPI*)(IUnknown*);
            auto fn = std::bit_cast<SetState>(GetProcAddress(GetModuleHandleW(L"ole32.dll"), "CoSetState"));
            return fn ? fn(a ? get<IUnknown>(a) : nullptr) : E_NOTIMPL;
        }
        case 11:
            return HRESULT(heap.Alloc(a));
        case 12:
            heap.Free(a);
            return S_OK;
        case 13:
            return HRESULT(resize(a, b));
        case 14:
            return HRESULT(heap.Size(a));
        case 15:
            CoUninitialize();
            return S_OK;
        case 16: {
            IBindCtx* o{};
            auto hr = CreateBindCtx(a, &o);
            return output(b, o, hr);
        }
        case 17: {
            IOleAdviseHolder* o{};
            auto hr = CreateOleAdviseHolder(&o);
            return output(a, o, hr);
        }
        case 18: {
            U n = a ? heap.Size(a) : 0;
            if (n == UINT32_MAX) return E_INVALIDARG;
            HGLOBAL handle = nullptr;
            if (n) {
                handle = GlobalAlloc(GMEM_MOVEABLE, n);
                if (!handle) return E_OUTOFMEMORY;
                void* buf = GlobalLock(handle);
                bool ok = buf && mem.ReadBytes(a, buf, n);
                GlobalUnlock(handle);
                if (!ok) {
                    GlobalFree(handle);
                    return E_POINTER;
                }
            }
            IStream* stream{};
            auto hr = CreateStreamOnHGlobal(handle, TRUE, &stream);
            if (FAILED(hr)) {
                if (handle) GlobalFree(handle);
                return hr;
            }
            auto global = std::shared_ptr<Global>(new Global{heap, a, b != 0});
            return output(c, stream, hr, global);
        }
        case 20: {
            auto s = get<IStream>(a);
            auto global = objects.at(a).global;
            if (!global) return E_INVALIDARG;
            sync(s, *global);
            put(b, global->address);
            return S_OK;
        }
        case 21: {
            void* obj{};
            auto iid = read<GUID>(b);
            FORMATETC fmt{};
            if (d) {
                fmt.cfFormat = read<WORD>(d);
                if (read(d + 4)) return DV_E_DVTARGETDEVICE;
                fmt.dwAspect = read(d + 8);
                fmt.lindex = LONG(read(d + 12));
                fmt.tymed = read(d + 16);
            }
            auto hr = OleCreate(read<GUID>(a), iid, c, d ? &fmt : nullptr,
                                e ? get<IOleClientSite>(e) : nullptr, f ? get<IStorage>(f) : nullptr, &obj);
            return unknown(g, obj, iid, hr);
        }
        case 22: {
            auto rc = read<RECT>(d);
            return OleDraw(get<IUnknown>(a), b, ToHostHandle<HDC>(c), &rc);
        }
        case 23:
            return a ? OleIsRunning(get<IOleObject>(a)) : FALSE;
        case 24:
            return OleRun(get<IUnknown>(a));
        case 25:
            return OleSave(get<IPersistStorage>(a), get<IStorage>(b), BOOL(c));
        case 26:
            return OleSetContainedObject(get<IUnknown>(a), BOOL(b));
        case 27:
            return OleSetMenuDescriptor(
                ToHostHandle<HOLEMENU>(a), ToHostHandle<HWND>(b), ToHostHandle<HWND>(c),
                d ? get<IOleInPlaceFrame>(d) : nullptr,
                e ? get<IOleInPlaceActiveObject>(e) : nullptr);
        case 28:
        case 36:
        case 38: {
            auto id = read<GUID>(a);
            LPOLESTR s{};
            auto hr = op == 28   ? ProgIDFromCLSID(id, &s)
                      : op == 36 ? StringFromCLSID(id, &s)
                                 : StringFromIID(id, &s);
            std::unique_ptr<wchar_t, decltype(&CoTaskMemFree)> owner(s, CoTaskMemFree);
            if (SUCCEEDED(hr)) put(b, wide(s));
            return hr;
        }
        case 29:
        case 30: {
            GUID id{};
            auto hr = op == 29 ? ReadClassStg(get<IStorage>(a), &id) : ReadClassStm(get<IStream>(a), &id);
            if (SUCCEEDED(hr)) put(b, id);
            return hr;
        }
        case 31: {
            U med = read(a), p = read(a + 4), owner = read(a + 8);
            if (owner)
                release(owner);
            else if (p) {
                if (med == TYMED_HGLOBAL || med == TYMED_FILE)
                    heap.Free(p);
                else if (med == TYMED_ISTREAM || med == TYMED_ISTORAGE)
                    release(p);
                else if (med == TYMED_GDI)
                    DeleteObject(ToHostHandle<HGDIOBJ>(p));
                else if (med == TYMED_ENHMF)
                    DeleteEnhMetaFile(ToHostHandle<HENHMETAFILE>(p));
            }
            put(a, std::array<U, 3>{});
            return S_OK;
        }
        case 32:
        case 33:
        case 34:
        case 35: {
            IStorage* obj{};
            bool forWrite = false;
            if (op == 34) forWrite = (c & (STGM_WRITE | STGM_READWRITE)) != 0;
            auto path = (op == 32 || op == 34)
                ? guestPath(a, op == 32 || forWrite)
                : std::wstring{};
            HRESULT hr;
            if (op == 32)
                hr = StgCreateDocfile(a ? path.c_str() : nullptr, b, c, &obj);
            else if (op == 33)
                hr = StgCreateDocfileOnILockBytes(get<ILockBytes>(a), b, c, &obj);
            else {
                if (d) return E_INVALIDARG;
                auto priority = b ? get<IStorage>(b) : nullptr;
                hr = op == 34 ? StgOpenStorage(path.c_str(), priority, c, nullptr, e, &obj)
                              : StgOpenStorageOnILockBytes(get<ILockBytes>(a), priority, c, nullptr, e, &obj);
            }
            return output(op <= 33 ? d : f, obj, hr);
        }
        case 37: {
            if (c < 39 || !b) return 0;
            wchar_t buf[39]{};
            int n = StringFromGUID2(read<GUID>(a), buf, std::min(39, int(c)));
            return n && mem.WriteBytes(b, buf, size_t(n) * 2) ? n : 0;
        }
        case 39:
            return WriteClassStg(get<IStorage>(a), read<GUID>(b));
        case 40:
            return WriteClassStm(get<IStream>(a), read<GUID>(b));
        case 43:
            return IsEqualGUID(read<GUID>(a), read<GUID>(b));
        case 44: {
            IMalloc* obj{};
            auto hr = CoGetMalloc(a, &obj);
            return output(b, obj, hr);
        }
        case 45:
            return a ? E_INVALIDARG : OleInitialize(nullptr);
        case 46:
            OleUninitialize();
            return S_OK;
        case 47:
            return a ? E_INVALIDARG : CoInitialize(nullptr);
        default:
            return E_INVALIDARG;
        }
    }
    // The host stream owns its HGLOBAL. Its guest mirror is shared by all clones.
    void sync(IStream* s, Global& global) {
        HGLOBAL handle{};
        check(GetHGlobalFromStream(s, &handle));
        STATSTG stat{};
        check(s->Stat(&stat, STATFLAG_NONAME));
        if (stat.cbSize.HighPart) throw STG_E_MEDIUMFULL;
        U n = stat.cbSize.LowPart;
        if (!global.address || heap.Size(global.address) != std::max(n, 1u)) {
            U v =
                global.address ? heap.ReAlloc(global.address, std::max(n, 1u)) : heap.Alloc(std::max(n, 1u));
            if (!v) throw E_OUTOFMEMORY;
            global.address = v;
        }
        if (n) {
            auto src = GlobalLock(handle);
            bool ok = src && mem.WriteBytes(global.address, src, n);
            GlobalUnlock(handle);
            if (!ok) throw E_POINTER;
        }
    }
    void statOut(U p, STATSTG& st) {
        std::unique_ptr<wchar_t, decltype(&CoTaskMemFree)> owner(st.pwcsName, CoTaskMemFree);
        put(p, wide(st.pwcsName));
        put(p + 4, st.type);
        put(p + 8, st.cbSize);
        put(p + 16, st.mtime);
        put(p + 24, st.ctime);
        put(p + 32, st.atime);
        put(p + 40, st.grfMode);
        put(p + 44, st.grfLocksSupported);
        put(p + 48, st.clsid);
        put(p + 64, st.grfStateBits);
        put(p + 68, st.reserved);
    }
    HRESULT streamMethod(U slot, const Args& x) {
        auto [a, b, c, d, e, f, g, i, j, k] = x;
        auto s = get<IStream>(a);
        auto global = objects.at(a).global;
        ULARGE_INTEGER size{}, pos{}, written{};
        size.QuadPart = pair64(b, c);
        switch (slot) {
        case 3:
        case 4: {
            ULONG total = 0;
            HRESULT hr = S_OK;
            std::array<BYTE, 16384> buf;
            while (total < c) {
                ULONG chunk = std::min(U(c - total), U(buf.size())), done = 0;
                if (slot == 4) {
                    if (!mem.ReadBytes(b + total, buf.data(), chunk)) return STG_E_INVALIDPOINTER;
                    hr = s->Write(buf.data(), chunk, &done);
                } else {
                    hr = s->Read(buf.data(), chunk, &done);
                    if (done && !mem.WriteBytes(b + total, buf.data(), done)) return STG_E_INVALIDPOINTER;
                }
                total += done;
                if (hr != S_OK || done < chunk) break;
            }
            if (d) put(d, total);
            if (slot == 4 && global && global->address) sync(s, *global);
            return hr;
        }
        case 5: {
            LARGE_INTEGER delta{};
            delta.QuadPart = LONGLONG(size.QuadPart);
            auto hr = s->Seek(delta, d, &pos);
            if (e && SUCCEEDED(hr)) put(e, pos);
            return hr;
        }
        case 6: {
            auto hr = s->SetSize(size);
            if (SUCCEEDED(hr) && global && global->address) sync(s, *global);
            return hr;
        }
        case 7: {
            size.QuadPart = pair64(c, d);
            auto hr = s->CopyTo(get<IStream>(b), size, &pos, &written);
            if (e) put(e, pos);
            if (f) put(f, written);
            return hr;
        }
        case 8:
            return s->Commit(b);
        case 9:
            return s->Revert();
        case 10:
        case 11:
            pos.QuadPart = pair64(d, e);
            return slot == 10 ? s->LockRegion(size, pos, f) : s->UnlockRegion(size, pos, f);
        case 12: {
            STATSTG st{};
            auto hr = s->Stat(&st, c);
            if (SUCCEEDED(hr)) statOut(b, st);
            return hr;
        }
        case 13: {
            IStream* obj{};
            auto hr = s->Clone(&obj);
            return output(b, obj, hr, global);
        }
        default:
            return E_NOTIMPL;
        }
    }
    HRESULT storageMethod(U slot, const Args& x) {
        auto [a, b, c, d, e, f, g, i, j, k] = x;
        auto s = get<IStorage>(a);
        switch (slot) {
        case 3:
        case 4: {
            IStream* obj{};
            auto name = str(b);
            auto hr = slot == 3 ? s->CreateStream(name.c_str(), c, d, e, &obj)
                                : s->OpenStream(name.c_str(), nullptr, d, e, &obj);
            return output(f, obj, hr);
        }
        case 5:
        case 6: {
            IStorage* obj{};
            auto name = str(b);
            auto hr = slot == 5
                          ? s->CreateStorage(name.c_str(), c, d, e, &obj)
                          : s->OpenStorage(name.c_str(), c ? get<IStorage>(c) : nullptr, d, nullptr, f, &obj);
            return output(slot == 5 ? f : g, obj, hr);
        }
        case 7:
            return b || c || d ? E_INVALIDARG : s->CopyTo(0, nullptr, nullptr, get<IStorage>(e));
        case 8:
            return s->MoveElementTo(str(b).c_str(), get<IStorage>(c), str(d).c_str(), e);
        case 9:
            return s->Commit(b);
        case 10:
            return s->Revert();
        case 11: {
            IEnumSTATSTG* obj{};
            auto hr = s->EnumElements(b, nullptr, d, &obj);
            return output(e, obj, hr);
        }
        case 12:
            return s->DestroyElement(str(b).c_str());
        case 13:
            return s->RenameElement(str(b).c_str(), str(c).c_str());
        case 14: {
            FILETIME t1{}, t2{}, t3{};
            if (c) t1 = read<FILETIME>(c);
            if (d) t2 = read<FILETIME>(d);
            if (e) t3 = read<FILETIME>(e);
            return s->SetElementTimes(str(b).c_str(), c ? &t1 : nullptr, d ? &t2 : nullptr,
                                      e ? &t3 : nullptr);
        }
        case 15:
            return s->SetClass(read<GUID>(b));
        case 16:
            return s->SetStateBits(b, c);
        case 17: {
            STATSTG st{};
            auto hr = s->Stat(&st, c);
            if (SUCCEEDED(hr)) statOut(b, st);
            return hr;
        }
        default:
            return E_NOTIMPL;
        }
    }

    HRESULT method(U slot, const Args& x) {
        auto [a, b, c, d, e, f, g, i, j, k] = x;
        auto base = get<IUnknown>(a);
        auto& obj = objects.at(a);
        if (slot == 0) {
            GUID iid = read<GUID>(b);
            if (iid == obj.iid || iid == __uuidof(IUnknown) ||
                (iid == __uuidof(ISequentialStream) && obj.iid == __uuidof(IStream))) {
                put(c, a);
                ++obj.refs;
                return S_OK;
            }
            void* result{};
            auto hr = base->QueryInterface(iid, &result);
            return unknown(c, result, iid, hr);
        }
        if (slot == 1) return HRESULT(++obj.refs);
        if (slot == 2) return HRESULT(release(a));
        if (obj.iid == __uuidof(IStream)) return streamMethod(slot, x);
        if (obj.iid == __uuidof(IStorage)) return storageMethod(slot, x);
        if (obj.iid == __uuidof(IEnumSTATSTG)) {
            auto s = get<IEnumSTATSTG>(a);
            if (slot == 3) {
                if (b > 65535) return E_INVALIDARG;
                std::vector<STATSTG> stats(b);
                ULONG count{};
                auto hr = s->Next(b, stats.data(), &count);
                for (U z = 0; z < count; z++)
                    statOut(c + 72 * z, stats[z]);
                if (d) put(d, count);
                return hr;
            }
            if (slot == 4) return s->Skip(b);
            if (slot == 5) return s->Reset();
            if (slot == 6) {
                IEnumSTATSTG* o{};
                auto hr = s->Clone(&o);
                return output(b, o, hr);
            }
        }
        if (obj.iid == __uuidof(IMalloc)) {
            switch (slot) {
            case 3:
                return HRESULT(heap.Alloc(b));
            case 4:
                return HRESULT(resize(b, c));
            case 5:
                heap.Free(b);
                return S_OK;
            case 6:
                return HRESULT(heap.Size(b));
            case 7:
                return heap.Contains(b);
            case 8:
                return S_OK;
            }
        }
        if (obj.iid == __uuidof(IClassFactory)) {
            auto factory = get<IClassFactory>(a);
            if (slot == 3) {
                void* o{};
                auto iid = read<GUID>(c);
                auto hr = factory->CreateInstance(b ? get<IUnknown>(b) : nullptr, iid, &o);
                return unknown(d, o, iid, hr);
            }
            if (slot == 4) return factory->LockServer(BOOL(b));
        }
        if (obj.iid == __uuidof(ICreateErrorInfo)) {
            auto s = get<ICreateErrorInfo>(a);
            switch (slot) {
            case 3:
                return s->SetGUID(read<GUID>(b));
            case 4:
                return s->SetSource(str(b).data());
            case 5:
                return s->SetDescription(str(b).data());
            case 6:
                return s->SetHelpFile(str(b).data());
            case 7:
                return s->SetHelpContext(b);
            }
        }
        if (obj.iid == __uuidof(IErrorInfo)) {
            auto s = get<IErrorInfo>(a);
            if (slot == 3) {
                GUID id{};
                check(s->GetGUID(&id));
                put(b, id);
                return S_OK;
            }
            if (slot == 7) {
                DWORD ctx{};
                check(s->GetHelpContext(&ctx));
                put(b, ctx);
                return S_OK;
            }
            BSTR text{};
            auto hr = slot == 4   ? s->GetSource(&text)
                      : slot == 5 ? s->GetDescription(&text)
                                  : s->GetHelpFile(&text);
            return converted(hr, b, text);
        }
        if (obj.iid == __uuidof(IDispatch)) {
            auto s = get<IDispatch>(a);
            if (slot == 3) {
                UINT n{};
                check(s->GetTypeInfoCount(&n));
                put(b, n);
                return S_OK;
            }
            if (slot == 4) {
                ITypeInfo* o{};
                auto hr = s->GetTypeInfo(b, c, &o);
                return output(d, o, hr);
            }
            if (slot == 5) return ids(nullptr, c, d, f, s, e);
            if (slot == 6) return invoke(x, false, s);
        }
        if (obj.iid == __uuidof(ITypeLib)) {
            auto t = get<ITypeLib>(a);
            if (slot == 3) return HRESULT(t->GetTypeInfoCount());
            if (slot == 4 || slot == 6) {
                ITypeInfo* o{};
                auto hr = slot == 4 ? t->GetTypeInfo(b, &o) : t->GetTypeInfoOfGuid(read<GUID>(b), &o);
                return output(c, o, hr);
            }
            if (slot == 5) {
                TYPEKIND kind{};
                check(t->GetTypeInfoType(b, &kind));
                put(c, kind);
                return S_OK;
            }
            if (slot == 9) {
                BSTR name{}, doc{}, help{};
                DWORD ctx{};
                auto hr = t->GetDocumentation(int(b), c ? &name : nullptr, d ? &doc : nullptr, &ctx,
                                              f ? &help : nullptr);
                if (c) converted(hr, c, name);
                if (d) converted(hr, d, doc);
                if (e) put(e, ctx);
                if (f) converted(hr, f, help);
                return hr;
            }
        }
        if (obj.iid == __uuidof(ITypeInfo) && slot == 10) return ids(get<ITypeInfo>(a), b, c, d);
        if (obj.iid == __uuidof(ICreateTypeLib2)) {
            auto t = get<ICreateTypeLib2>(a);
            switch (slot) {
            case 3: {
                ICreateTypeInfo* o{};
                auto hr = t->CreateTypeInfo(str(b).data(), TYPEKIND(c), &o);
                return output(d, o, hr);
            }
            case 4:
                return t->SetName(str(b).data());
            case 5:
                return t->SetVersion(WORD(b), WORD(c));
            case 6:
                return t->SetGuid(read<GUID>(b));
            case 7:
                return t->SetDocString(str(b).data());
            case 8:
                return t->SetHelpFileName(str(b).data());
            case 9:
                return t->SetHelpContext(b);
            case 10:
                return t->SetLcid(b);
            case 11:
                return t->SetLibFlags(b);
            case 12:
                return t->SaveAllChanges();
            }
        }
        return E_NOTIMPL;
    }
    enum class Group { Com, Auto, Method };
    void dispatch(GuestCpu& cpu, Group group, U op) {
        std::lock_guard guard(mutex);
        AbiSlotReader reader(cpu);
        Args x{};
        for (auto& word : x)
            word = reader.Next();
        U result{};
        try {
            result = U(group == Group::Com    ? com(op, x, cpu)
                       : group == Group::Auto ? automation(op, x, cpu)
                                              : method(op, x));
        } catch (HRESULT hr) {
            result = U(hr);
        } catch (const std::bad_alloc&) {
            result = U(E_OUTOFMEMORY);
        }
        if (group == Group::Auto && FAILED(HRESULT(result)) &&
            (op == 25 || op == 26 || op == 232 || op == 233 || (op >= 42 && op <= 50) || op == 230 ||
             op == 259 || op == 260))
            result = 0;
        cpu.Regs()[0] = result;
    }
};
// These additional APIs are name-only and do not consume CE ordinals.
constexpr const char* extraCom[] = {
    "IIDFromString",   // 42
    "IsEqualGUID",     // 43
    "CoGetMalloc",     // 44
    "OleInitialize",   // 45
    "OleUninitialize", // 46
    "CoInitialize",    // 47
};
constexpr const char* extraAuto[] = {
    "SafeArrayCreateEx",          // 232
    "SafeArrayCreateVectorEx",    // 233
    "SafeArrayGetVartype",        // 234
    "SafeArrayAllocDescriptorEx", // 235
    nullptr,
    nullptr,
    nullptr,
    nullptr,
    "VarAdd",                   // 240
    "VarSub",                   // 241
    "VarMul",                   // 242
    "VarDiv",                   // 243
    "VarAnd",                   // 244
    "VarOr",                    // 245
    "VarXor",                   // 246
    "VarCat",                   // 247
    "VarMod",                   // 248
    "VarPow",                   // 249
    "VarCmp",                   // 250
    "VarRound",                 // 251
    "VarNeg",                   // 252
    "VarAbs",                   // 253
    "VarNot",                   // 254
    "VarInt",                   // 255
    "VarFix",                   // 256
    "VarBstrCat",               // 257
    "VarBstrCmp",               // 258
    "DosDateTimeToVariantTime", // 259
    "VariantTimeToDosDateTime", // 260
    "VarI8FromI1",              // 261
    "VarI8FromUI1",             // 262
    "VarI8FromI2",              // 263
    "VarI8FromUI2",             // 264
    "VarI8FromI4",              // 265
    "VarI8FromUI4",             // 266
    "VarI8FromR4",              // 267
    "VarI8FromR8",              // 268
    "VarI8FromCy",              // 269
    "VarI8FromDate",            // 270
    "VarI8FromStr",             // 271
    "VarI8FromDisp",            // 272
    "VarI8FromBool",            // 273
    "VarI8FromDec",             // 274
    "VarI8FromUI8",             // 275
    "VarUI8FromI1",             // 276
    "VarUI8FromUI1",            // 277
    "VarUI8FromI2",             // 278
    "VarUI8FromUI2",            // 279
    "VarUI8FromI4",             // 280
    "VarUI8FromUI4",            // 281
    "VarUI8FromR4",             // 282
    "VarUI8FromR8",             // 283
    "VarUI8FromCy",             // 284
    "VarUI8FromDate",           // 285
    "VarUI8FromStr",            // 286
    "VarUI8FromDisp",           // 287
    "VarUI8FromBool",           // 288
    "VarUI8FromDec",            // 289
    "VarUI8FromI8",             // 290
    "VarI1FromI8",              // 291
    "VarI1FromUI8",             // 292
    "VarUI1FromI8",             // 293
    "VarUI1FromUI8",            // 294
    "VarI2FromI8",              // 295
    "VarI2FromUI8",             // 296
    "VarUI2FromI8",             // 297
    "VarUI2FromUI8",            // 298
    "VarI4FromI8",              // 299
    "VarI4FromUI8",             // 300
    "VarUI4FromI8",             // 301
    "VarUI4FromUI8",            // 302
    "VarR4FromI8",              // 303
    "VarR4FromUI8",             // 304
    "VarR8FromI8",              // 305
    "VarR8FromUI8",             // 306
    "VarCyFromI8",              // 307
    "VarCyFromUI8",             // 308
    "VarDateFromI8",            // 309
    "VarDateFromUI8",           // 310
    "VarBstrFromI8",            // 311
    "VarBstrFromUI8",           // 312
    "VarBoolFromI8",            // 313
    "VarBoolFromUI8",           // 314
    "VarDecFromI8",             // 315
    "VarDecFromUI8",            // 316
};
} // namespace
void MinimalHle::RegisterOleCom() {
    auto state = std::make_shared<Ole>(*this);
    U ole = loader_.FindModule(L"ole32.dll"), aut = loader_.FindModule(L"oleaut32.dll");
    auto bind = [&](U module, U ordinal, const char* name, Ole::Group group, U op) {
        return loader_.RegisterFunction(module, uint16_t(ordinal), name, [state, group, op](GuestCpu& cpu) {
            state->dispatch(cpu, group, op);
        });
    };
    state->table = state->alloc(42 * 4);
    for (U slot = 0; slot < 42; slot++)
        state->put(state->table + slot * 4, bind(ole, 0, "", Ole::Group::Method, slot));

    for (const auto& dll : generated::kVirtualDlls) {
        if (dll.base_va != ole && dll.base_va != aut) continue;
        const auto group = dll.base_va == ole ? Ole::Group::Com : Ole::Group::Auto;
        for (U i = 0; i < dll.export_count; i++) {
            const auto& entry = generated::kVirtualExports[dll.export_offset + i];
            // CoCreateGuid is the only name-only CE export and uses internal operation 41.
            bind(dll.base_va, entry.ordinal, entry.name, group, entry.ordinal ? U(entry.ordinal) : 41u);
        }
    }
    for (U i = 0; i < std::size(extraCom); i++)
        bind(ole, 0, extraCom[i], Ole::Group::Com, 42 + i);
    for (U i = 0; i < std::size(extraAuto); i++)
        if (extraAuto[i]) bind(aut, 0, extraAuto[i], Ole::Group::Auto, 232 + i);
}
} // namespace wcecl
