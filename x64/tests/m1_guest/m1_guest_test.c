typedef unsigned char uint8_t;
typedef unsigned short uint16_t;
typedef unsigned int uint32_t;
typedef int int32_t;
typedef long long int64_t;
typedef unsigned long long uint64_t;
typedef uint16_t WCHAR;
typedef uint32_t DWORD;
typedef int32_t BOOL;
typedef void* HANDLE;
typedef void* HMODULE;

struct M1Triple {
    int a;
    int b;
    int c;
};

/* COREDLL imports (resolved by fixed WinCE ordinals) */
extern void OutputDebugStringW(const WCHAR* s);
extern const WCHAR* GetCommandLineW(void);
extern HMODULE LoadLibraryW(const WCHAR* name);
extern BOOL FreeLibrary(HMODULE mod);
extern void* GetProcAddressW(HMODULE mod, const WCHAR* name_or_ord);
extern void* VirtualAlloc(void* addr, DWORD size, DWORD type, DWORD prot);
extern BOOL VirtualFree(void* addr, DWORD size, DWORD type);
extern void* LocalAlloc(DWORD flags, DWORD bytes);
extern void* LocalFree(void* ptr);
extern HANDLE CreateThread(void* sa, DWORD stack, DWORD (*fn)(void*), void* param, DWORD flags, DWORD* tid);
extern DWORD WaitForSingleObject(HANDLE h, DWORD ms);
extern BOOL CloseHandle(HANDLE h);
extern DWORD TlsCall(DWORD func, DWORD slot);
extern void* TlsGetValue(DWORD slot);
extern BOOL TlsSetValue(DWORD slot, void* val);
extern DWORD GetLastError(void);
extern void SetLastError(DWORD err);
extern HANDLE CreateFileW(const WCHAR* path, DWORD access, DWORD share, void* sa, DWORD disp, DWORD flags, HANDLE tmpl);
extern BOOL ReadFile(HANDLE h, void* buf, DWORD len, DWORD* out_read, void* ovl);
extern BOOL WriteFile(HANDLE h, const void* buf, DWORD len, DWORD* out_written, void* ovl);
extern BOOL FlushInstructionCache(HANDLE proc, const void* addr, DWORD size);
extern void* memcpy(void* dst, const void* src, DWORD n);
extern void* memset(void* dst, int v, DWORD n);
extern DWORD wcslen(const WCHAR* s);
extern uint64_t __rt_sdiv(int32_t divisor, int32_t dividend);
extern uint64_t __rt_udiv(uint32_t divisor, uint32_t dividend);

typedef int (*FnThumbAdd)(int, int);
typedef int (*FnInvokeCb)(int (*)(int), int);
typedef int64_t (*FnAbi64)(int, int64_t, int);
typedef struct M1Triple (*FnStructRet)(int, int);

__attribute__((target("thumb"), noinline))
static int LocalThumbCallback(int x) {
    return x + 10;
}

struct SpinTestState {
    volatile uint32_t lock_word;
    volatile uint8_t lock_byte;
    uint8_t pad[3];
    volatile uint32_t counter;
    uint32_t iterations;
    uint32_t use_byte;
};

static inline uint32_t ArmSwp32(volatile uint32_t* addr, uint32_t new_val) {
    uint32_t old_val;
    __asm__ __volatile__(
        "swp %0, %1, [%2]"
        : "=&r"(old_val)
        : "r"(new_val), "r"(addr)
        : "memory"
    );
    return old_val;
}

static inline uint32_t ArmSwp8(volatile uint8_t* addr, uint32_t new_val) {
    uint32_t old_val;
    __asm__ __volatile__(
        "swpb %0, %1, [%2]"
        : "=&r"(old_val)
        : "r"(new_val), "r"(addr)
        : "memory"
    );
    return old_val;
}

static DWORD SpinWorker(void* param) {
    struct SpinTestState* st = (struct SpinTestState*)param;
    for (uint32_t i = 0; i < st->iterations; ++i) {
        if (st->use_byte) {
            while (ArmSwp8(&st->lock_byte, 1u) != 0u) {
            }
            st->counter += 1u;
            st->lock_byte = 0u;
        } else {
            while (ArmSwp32(&st->lock_word, 1u) != 0u) {
            }
            st->counter += 1u;
            st->lock_word = 0u;
        }
    }
    return 0;
}

static int RunSwpContention(uint32_t use_byte) {
    struct SpinTestState st;
    memset(&st, 0, sizeof(st));
    st.iterations = 25000u;
    st.use_byte = use_byte;

    HANDLE t1 = CreateThread(0, 0, SpinWorker, &st, 0, 0);
    HANDLE t2 = CreateThread(0, 0, SpinWorker, &st, 0, 0);
    if (!t1 || !t2) return 0;
    if (WaitForSingleObject(t1, 15000u) != 0u) return 0;
    if (WaitForSingleObject(t2, 15000u) != 0u) return 0;
    CloseHandle(t1);
    CloseHandle(t2);
    return st.counter == 50000u;
}

static uint32_t UnalignedLdr32(const void* ptr) {
    uint32_t val;
    __asm__ __volatile__(
        "ldr %0, [%1]"
        : "=r"(val)
        : "r"(ptr)
        : "memory"
    );
    return val;
}

int WceWinMain(uint32_t hinst, uint32_t hprev, const WCHAR* cmdline, int nshow) {
    (void)hinst;
    (void)hprev;
    (void)nshow;

    /* 1. Command line check */
    const WCHAR* cl = GetCommandLineW();
    if (!cl || cl != cmdline) return 10;
    if (wcslen(cl) < 5u) return 11;
    if (cl[0] != 'M' || cl[1] != '1' || cl[2] != 'A' || cl[3] != 'R' || cl[4] != 'G') return 12;

    /* 2. DLL load (re-entrant DllMain), ARM<->Thumb, callback, 64-bit ABI, struct return */
    HMODULE dll = LoadLibraryW(L"m1_guest_helper.dll");
    if (!dll) return 20;

    FnThumbAdd fn_add_name = (FnThumbAdd)GetProcAddressW(dll, L"HelperThumbAdd");
    FnThumbAdd fn_add_ord = (FnThumbAdd)GetProcAddressW(dll, (const WCHAR*)(uint32_t)10u);
    FnInvokeCb fn_cb = (FnInvokeCb)GetProcAddressW(dll, L"HelperInvokeCallback");
    FnAbi64 fn_abi64 = (FnAbi64)GetProcAddressW(dll, L"HelperAbi64");
    FnStructRet fn_sret = (FnStructRet)GetProcAddressW(dll, L"HelperStructReturn");
    if (!fn_add_name || fn_add_name != fn_add_ord || !fn_cb || !fn_abi64 || !fn_sret) return 21;

    if (fn_add_name(10, 30) != 41) return 22;
    if (fn_cb(LocalThumbCallback, 5) != 32) return 23;

    int64_t r64 = fn_abi64(3, 0x0000000200000005LL, 7);
    if (r64 != 0x000000050000000CLL) return 24;

    struct M1Triple tr = fn_sret(6, 7);
    if (tr.a != 7 || tr.b != 9 || tr.c != 42) return 25;

    if (!FreeLibrary(dll)) return 26;

    /* 3. Two-thread SWP and SWPB spinlock contention */
    if (!RunSwpContention(0u)) return 30;
    if (!RunSwpContention(1u)) return 31;

    /* 4. Unaligned LDR + self-modifying code cache invalidation */
    uint8_t raw[8] = {0xAA, 0x78, 0x56, 0x34, 0x12, 0xBB, 0xCC, 0xDD};
    if (UnalignedLdr32(raw + 1) != 0x12345678u) return 40;

    uint32_t* jit_buf = (uint32_t*)VirtualAlloc(0, 4096u, 0x3000u, 0x40u);
    if (!jit_buf) return 41;
    uint32_t stub1[2] = {0xE3A0000Bu, 0xE12FFF1Eu}; /* mov r0, #11; bx lr */
    uint32_t stub2[2] = {0xE3A00063u, 0xE12FFF1Eu}; /* mov r0, #99; bx lr */
    memcpy(jit_buf, stub1, sizeof(stub1));
    FlushInstructionCache(0, jit_buf, sizeof(stub1));
    typedef uint32_t (*FnU32)(void);
    if (((FnU32)jit_buf)() != 11u) return 42;

    memcpy(jit_buf, stub2, sizeof(stub2));
    FlushInstructionCache(0, jit_buf, sizeof(stub2));
    if (((FnU32)jit_buf)() != 99u) return 43;
    if (!VirtualFree(jit_buf, 0, 0x8000u)) return 44;

    /* 5. LocalAlloc/Free, TLS + KDataStruct, LastError, CRT __rt_sdiv/__rt_udiv, File I/O */
    void* blk = LocalAlloc(0x40u, 64u);
    if (!blk) return 50;
    if (LocalFree(blk) != 0) return 51;

    DWORD slot = TlsCall(0u, 0u);
    if (slot == 0xFFFFFFFFu) return 52;
    if (!TlsSetValue(slot, (void*)0xCAFEBABEu)) return 53;
    if ((uint32_t)TlsGetValue(slot) != 0xCAFEBABEu) return 54;
    volatile uint32_t* const* kdata_tls = (volatile uint32_t* const*)0xFFFFC800u;
    if ((*kdata_tls)[slot] != 0xCAFEBABEu) return 55;
    if (!TlsCall(1u, slot)) return 56;

    SetLastError(1234u);
    if (GetLastError() != 1234u) return 57;

    uint64_t sd = __rt_sdiv(5, -17);
    if ((int32_t)(uint32_t)sd != -3 || (int32_t)(uint32_t)(sd >> 32) != -2) return 58;
    uint64_t ud = __rt_udiv(5u, 17u);
    if ((uint32_t)ud != 3u || (uint32_t)(ud >> 32) != 2u) return 59;

    HANDLE f = CreateFileW(L"m1_io_test.tmp", 0x40000000u /*GENERIC_WRITE*/, 0, 0, 2u /*CREATE_ALWAYS*/, 0, 0);
    if (f == (HANDLE)0xFFFFFFFFu) return 60;
    const char payload[8] = {'W', 'C', 'E', 'C', 'L', '_', 'M', '1'};
    DWORD written = 0;
    if (!WriteFile(f, payload, 8u, &written, 0) || written != 8u) return 61;
    CloseHandle(f);

    f = CreateFileW(L"m1_io_test.tmp", 0x80000000u /*GENERIC_READ*/, 0, 0, 3u /*OPEN_EXISTING*/, 0, 0);
    if (f == (HANDLE)0xFFFFFFFFu) return 62;
    char readback[8] = {0};
    DWORD nread = 0;
    if (!ReadFile(f, readback, 8u, &nread, 0) || nread != 8u) return 63;
    CloseHandle(f);
    for (int i = 0; i < 8; ++i) {
        if (readback[i] != payload[i]) return 64;
    }

    OutputDebugStringW(L"M1_GUEST_PASS\n");
    return 0;
}
