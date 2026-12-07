// Native ARMNT WinCE IP Helper shim, built as wceiphlp.dll.
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <winternl.h>
// winternl.h provides the real APC callback type used by the ICMP APIs.
#define PIO_APC_ROUTINE_DEFINED
#include <icmpapi.h>
#include <string.h>

static HMODULE LoadSystemIphlpapi()
{
    HMODULE module = LoadLibraryExW(L"iphlpapi.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!module)
    {
        WCHAR path[MAX_PATH];
        UINT n = GetSystemDirectoryW(path, MAX_PATH);
        static const WCHAR suffix[] = L"\\iphlpapi.dll";
        if (n && n + sizeof(suffix) / sizeof(WCHAR) <= MAX_PATH)
        {
            memcpy(path + n, suffix, sizeof(suffix));
            module = LoadLibraryExW(path, NULL, 0);
        }
    }
    return module;
}

static BOOL CALLBACK InitSystemIphlpapi(PINIT_ONCE, PVOID, PVOID* context)
{
    *context = LoadSystemIphlpapi();
    return TRUE;
}

static HMODULE SystemIphlpapi()
{
    static INIT_ONCE once = INIT_ONCE_STATIC_INIT;
    PVOID context = NULL;
    InitOnceExecuteOnce(&once, InitSystemIphlpapi, NULL, &context);
    return static_cast<HMODULE>(context);
}

static void* ResolveProc(void* volatile* cache, LPCSTR name)
{
    void* proc = InterlockedCompareExchangePointer(cache, NULL, NULL);
    if (proc)
        return proc;
    HMODULE module = SystemIphlpapi();
    if (!module)
        return NULL;
    proc = reinterpret_cast<void*>(GetProcAddress(module, name));
    if (proc)
    {
        void* prev = InterlockedCompareExchangePointer(cache, proc, NULL);
        if (prev)
            proc = prev;
    }
    return proc;
}

extern "C" {

BOOL APIENTRY DllMain(HMODULE, DWORD, LPVOID) { return TRUE; }
BOOL WINAPI DllEntry(HINSTANCE instance, DWORD reason, LPVOID reserved)
{
    return DllMain(instance, reason, reserved);
}

#define FORWARD(ret, name, params, args, missing) \
    ret WINAPI name##_WCE params \
    { \
        static PVOID s_pfn = NULL; \
        auto fn = reinterpret_cast<ret (WINAPI*) params>(ResolveProc(&s_pfn, #name)); \
        if (fn) return fn args; \
        SetLastError(ERROR_CALL_NOT_IMPLEMENTED); \
        return missing; \
    }

FORWARD(DWORD, AddIPAddress,
    (IPAddr a, IPMask m, DWORD i, PULONG c, PULONG n),
    (a, m, i, c, n), ERROR_CALL_NOT_IMPLEMENTED)

FORWARD(DWORD, AllocateAndGetIfTableFromStack,
    (MIB_IFTABLE** t, BOOL o, HANDLE h, DWORD f),
    (t, o, h, f), ERROR_CALL_NOT_IMPLEMENTED)

FORWARD(DWORD, AllocateAndGetIpAddrTableFromStack,
    (MIB_IPADDRTABLE** t, BOOL o, HANDLE h, DWORD f),
    (t, o, h, f), ERROR_CALL_NOT_IMPLEMENTED)

FORWARD(DWORD, CreateIpForwardEntry,
    (PMIB_IPFORWARDROW r),
    (r), ERROR_CALL_NOT_IMPLEMENTED)

FORWARD(DWORD, CreateIpNetEntry,
    (PMIB_IPNETROW r),
    (r), ERROR_CALL_NOT_IMPLEMENTED)

FORWARD(DWORD, CreateProxyArpEntry,
    (DWORD a, DWORD m, DWORD i),
    (a, m, i), ERROR_CALL_NOT_IMPLEMENTED)

FORWARD(DWORD, DeleteIPAddress,
    (ULONG c),
    (c), ERROR_CALL_NOT_IMPLEMENTED)

FORWARD(DWORD, DeleteIpForwardEntry,
    (PMIB_IPFORWARDROW r),
    (r), ERROR_CALL_NOT_IMPLEMENTED)

FORWARD(DWORD, DeleteIpNetEntry,
    (PMIB_IPNETROW r),
    (r), ERROR_CALL_NOT_IMPLEMENTED)

FORWARD(DWORD, DeleteProxyArpEntry,
    (DWORD a, DWORD m, DWORD i),
    (a, m, i), ERROR_CALL_NOT_IMPLEMENTED)

FORWARD(DWORD, EnableRouter,
    (HANDLE* h, OVERLAPPED* o),
    (h, o), ERROR_CALL_NOT_IMPLEMENTED)

FORWARD(DWORD, FlushIpNetTable,
    (DWORD i),
    (i), ERROR_CALL_NOT_IMPLEMENTED)

FORWARD(DWORD, GetAdapterIndex,
    (LPWSTR n, PULONG i),
    (n, i), ERROR_CALL_NOT_IMPLEMENTED)

FORWARD(PIP_ADAPTER_ORDER_MAP, GetAdapterOrderMap,
    (VOID),
    (), NULL)

FORWARD(ULONG, GetAdaptersAddresses,
    (ULONG f, ULONG g, PVOID r, PIP_ADAPTER_ADDRESSES a, PULONG s),
    (f, g, r, a, s), ERROR_CALL_NOT_IMPLEMENTED)

FORWARD(ULONG, GetAdaptersInfo,
    (PIP_ADAPTER_INFO a, PULONG s),
    (a, s), ERROR_CALL_NOT_IMPLEMENTED)

FORWARD(DWORD, GetBestInterface,
    (IPAddr d, PDWORD i),
    (d, i), ERROR_CALL_NOT_IMPLEMENTED)

FORWARD(DWORD, GetBestInterfaceEx,
    (struct sockaddr* d, PDWORD i),
    (d, i), ERROR_CALL_NOT_IMPLEMENTED)

FORWARD(DWORD, GetBestRoute,
    (DWORD d, DWORD s, PMIB_IPFORWARDROW r),
    (d, s, r), ERROR_CALL_NOT_IMPLEMENTED)

FORWARD(DWORD, GetFriendlyIfIndex,
    (DWORD i),
    (i), ERROR_CALL_NOT_IMPLEMENTED)

FORWARD(ULONG, GetIcmpStatistics,
    (PMIB_ICMP s),
    (s), ERROR_CALL_NOT_IMPLEMENTED)

FORWARD(ULONG, GetIcmpStatisticsEx,
    (PMIB_ICMP_EX s, ULONG f),
    (s, f), ERROR_CALL_NOT_IMPLEMENTED)

FORWARD(DWORD, GetIfEntry,
    (PMIB_IFROW r),
    (r), ERROR_CALL_NOT_IMPLEMENTED)

FORWARD(DWORD, GetIfTable,
    (PMIB_IFTABLE t, PULONG s, BOOL o),
    (t, s, o), ERROR_CALL_NOT_IMPLEMENTED)

FORWARD(DWORD, GetInterfaceInfo,
    (PIP_INTERFACE_INFO t, PULONG s),
    (t, s), ERROR_CALL_NOT_IMPLEMENTED)

FORWARD(DWORD, GetIpAddrTable,
    (PMIB_IPADDRTABLE t, PULONG s, BOOL o),
    (t, s, o), ERROR_CALL_NOT_IMPLEMENTED)

FORWARD(DWORD, GetIpForwardTable,
    (PMIB_IPFORWARDTABLE t, PULONG s, BOOL o),
    (t, s, o), ERROR_CALL_NOT_IMPLEMENTED)

FORWARD(ULONG, GetIpNetTable,
    (PMIB_IPNETTABLE t, PULONG s, BOOL o),
    (t, s, o), ERROR_CALL_NOT_IMPLEMENTED)

FORWARD(ULONG, GetIpStatistics,
    (PMIB_IPSTATS s),
    (s), ERROR_CALL_NOT_IMPLEMENTED)

FORWARD(ULONG, GetIpStatisticsEx,
    (PMIB_IPSTATS s, ULONG f),
    (s, f), ERROR_CALL_NOT_IMPLEMENTED)

FORWARD(DWORD, GetNetworkParams,
    (PFIXED_INFO i, PULONG s),
    (i, s), ERROR_CALL_NOT_IMPLEMENTED)

FORWARD(DWORD, GetNumberOfInterfaces,
    (PDWORD n),
    (n), ERROR_CALL_NOT_IMPLEMENTED)

FORWARD(DWORD, GetPerAdapterInfo,
    (ULONG i, PIP_PER_ADAPTER_INFO p, PULONG s),
    (i, p, s), ERROR_CALL_NOT_IMPLEMENTED)

FORWARD(BOOL, GetRTTAndHopCount,
    (IPAddr d, PULONG h, ULONG m, PULONG r),
    (d, h, m, r), FALSE)

FORWARD(ULONG, GetTcpStatistics,
    (PMIB_TCPSTATS s),
    (s), ERROR_CALL_NOT_IMPLEMENTED)

FORWARD(ULONG, GetTcpStatisticsEx,
    (PMIB_TCPSTATS s, ULONG f),
    (s, f), ERROR_CALL_NOT_IMPLEMENTED)

FORWARD(ULONG, GetTcpTable,
    (PMIB_TCPTABLE t, PULONG s, BOOL o),
    (t, s, o), ERROR_CALL_NOT_IMPLEMENTED)

FORWARD(ULONG, GetUdpStatistics,
    (PMIB_UDPSTATS s),
    (s), ERROR_CALL_NOT_IMPLEMENTED)

FORWARD(ULONG, GetUdpStatisticsEx,
    (PMIB_UDPSTATS s, ULONG f),
    (s, f), ERROR_CALL_NOT_IMPLEMENTED)

FORWARD(ULONG, GetUdpTable,
    (PMIB_UDPTABLE t, PULONG s, BOOL o),
    (t, s, o), ERROR_CALL_NOT_IMPLEMENTED)

FORWARD(DWORD, GetUniDirectionalAdapterInfo,
    (PIP_UNIDIRECTIONAL_ADAPTER_ADDRESS i, PULONG s),
    (i, s), ERROR_CALL_NOT_IMPLEMENTED)

FORWARD(HANDLE, Icmp6CreateFile,
    (VOID),
    (), INVALID_HANDLE_VALUE)

FORWARD(DWORD, Icmp6ParseReplies,
    (LPVOID b, DWORD s),
    (b, s), 0)

FORWARD(DWORD, Icmp6SendEcho2,
    (HANDLE h, HANDLE e, PIO_APC_ROUTINE a, PVOID c, struct sockaddr_in6* src, struct sockaddr_in6* dst, LPVOID d, WORD s, PIP_OPTION_INFORMATION o, LPVOID r, DWORD rs, DWORD t),
    (h, e, a, c, src, dst, d, s, o, r, rs, t), 0)

FORWARD(BOOL, IcmpCloseHandle,
    (HANDLE h),
    (h), FALSE)

FORWARD(HANDLE, IcmpCreateFile,
    (VOID),
    (), INVALID_HANDLE_VALUE)

FORWARD(DWORD, IcmpParseReplies,
    (LPVOID b, DWORD s),
    (b, s), 0)

FORWARD(DWORD, IcmpSendEcho,
    (HANDLE h, IPAddr d, LPVOID q, WORD s, PIP_OPTION_INFORMATION o, LPVOID r, DWORD rs, DWORD t),
    (h, d, q, s, o, r, rs, t), 0)

FORWARD(DWORD, IcmpSendEcho2,
    (HANDLE h, HANDLE e, PIO_APC_ROUTINE a, PVOID c, IPAddr d, LPVOID q, WORD s, PIP_OPTION_INFORMATION o, LPVOID r, DWORD rs, DWORD t),
    (h, e, a, c, d, q, s, o, r, rs, t), 0)

FORWARD(DWORD, IpReleaseAddress,
    (PIP_ADAPTER_INDEX_MAP a),
    (a), ERROR_CALL_NOT_IMPLEMENTED)

FORWARD(DWORD, IpRenewAddress,
    (PIP_ADAPTER_INDEX_MAP a),
    (a), ERROR_CALL_NOT_IMPLEMENTED)

FORWARD(BOOL, IsLocalAddress,
    (IPAddr address),
    (address), FALSE)

FORWARD(DWORD, NotifyAddrChange,
    (PHANDLE h, LPOVERLAPPED o),
    (h, o), ERROR_CALL_NOT_IMPLEMENTED)

FORWARD(DWORD, NotifyRouteChange,
    (PHANDLE h, LPOVERLAPPED o),
    (h, o), ERROR_CALL_NOT_IMPLEMENTED)

FORWARD(DWORD, SendARP,
    (IPAddr d, IPAddr s, PVOID m, PULONG l),
    (d, s, m, l), ERROR_CALL_NOT_IMPLEMENTED)

FORWARD(DWORD, SetIfEntry,
    (PMIB_IFROW r),
    (r), ERROR_CALL_NOT_IMPLEMENTED)

FORWARD(DWORD, SetIpForwardEntry,
    (PMIB_IPFORWARDROW r),
    (r), ERROR_CALL_NOT_IMPLEMENTED)

FORWARD(DWORD, SetIpNetEntry,
    (PMIB_IPNETROW r),
    (r), ERROR_CALL_NOT_IMPLEMENTED)

FORWARD(DWORD, SetIpStatistics,
    (PMIB_IPSTATS s),
    (s), ERROR_CALL_NOT_IMPLEMENTED)

FORWARD(DWORD, SetIpTTL,
    (UINT t),
    (t), ERROR_CALL_NOT_IMPLEMENTED)

FORWARD(DWORD, SetTcpEntry,
    (PMIB_TCPROW r),
    (r), ERROR_CALL_NOT_IMPLEMENTED)

FORWARD(DWORD, UnenableRouter,
    (OVERLAPPED* o, LPDWORD c),
    (o, c), ERROR_CALL_NOT_IMPLEMENTED)

#undef FORWARD

} // extern "C"
