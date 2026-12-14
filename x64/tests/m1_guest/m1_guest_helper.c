typedef unsigned int uint32_t;
typedef long long int64_t;

struct M1Triple {
    int a;
    int b;
    int c;
};

static volatile int g_attach_count = 0;
static volatile int g_detach_count = 0;

int WceDllMain(uint32_t hinst, uint32_t reason, uint32_t reserved) {
    (void)hinst;
    (void)reserved;
    if (reason == 1u) {
        g_attach_count += 1;
    } else if (reason == 0u) {
        g_detach_count += 1;
    }
    return 1;
}

__attribute__((target("thumb"), noinline))
int HelperThumbAdd(int a, int b) {
    return a + b + g_attach_count;
}

__attribute__((target("arm"), noinline))
int HelperInvokeCallback(int (*cb)(int), int x) {
    return cb(x + 1) * 2;
}

__attribute__((target("arm"), noinline))
int64_t HelperAbi64(int a, int64_t b, int c) {
    return b + ((int64_t)a << 32) + (int64_t)c;
}

__attribute__((target("arm"), noinline))
struct M1Triple HelperStructReturn(int x, int y) {
    struct M1Triple out;
    out.a = x + 1;
    out.b = y + 2;
    out.c = x * y;
    return out;
}
