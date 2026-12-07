// Native ARMNT WinCE ws2.dll / winsock.dll compatibility shim.
// Real WinCE ws2.dll / winsock.dll talks to WinCE's afd.dll kernel driver.
// This shim forwards all WinCE Winsock / Winsock2 APIs cleanly to Windows 11
// native ws2_32.dll via A32 interworking veneers.

#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <ws2spi.h>
#include <windows.h>
#include <stdlib.h>
#include <string.h>

// WinCE's winsock headers spell WSAEALREADY as WSAALREADY; mingw-w64 only
// provides the desktop spelling.
#ifndef WSAALREADY
#define WSAALREADY WSAEALREADY
#endif

BOOL APIENTRY DllMain(HMODULE hModule, DWORD reason, LPVOID reserved)
{
    (void)hModule;
    (void)reason;
    (void)reserved;
    // No blocking joins here: the Windows loader lock forbids waiting on
    // threads from DllMain (DLL_PROCESS_DETACH). Pending async tasks simply
    // die with the process.
    return TRUE;
}

// ---------------------------------------------------------------------------
// Emulation of WSAAsyncGetAddrInfo() on top of a worker thread.
//
// WinCE's ws2.dll provided WSAAsyncGetAddrInfo(), which does not exist in
// desktop Windows. It is emulated with the same completion semantics as the
// other WSAAsyncGetXByY() helpers: the worker posts wMsg to hWnd with
// wParam = the request handle, lParam = WSAMAKEASYNCREPLY(buflen, error).
// ---------------------------------------------------------------------------
namespace {

// CE retains Winsock 1.1 option numbers at the IPPROTO_IP level.
static int TranslateIpProtoOpt(int level, int optname)
{
    if (level != IPPROTO_IP)
        return optname;
    switch (optname)
    {
    case 1: return IP_OPTIONS;
    case 2: return IP_MULTICAST_IF;
    case 3: return IP_MULTICAST_TTL;
    case 4: return IP_MULTICAST_LOOP;
    case 5: return IP_ADD_MEMBERSHIP;
    case 6: return IP_DROP_MEMBERSHIP;
    case 7: return IP_TTL;
    case 8: return IP_TOS;
    case 9: return IP_DONTFRAGMENT;
    default: return optname;
    }
}

const ULONG_PTR kWCEAsyncHandleBase = 0x57530001u;
const ULONG_PTR kWCEAsyncHandleMax  = 0x5753FFFFu;

struct WCEAsyncAddrInfoTask
{
    WCEAsyncAddrInfoTask* next;
    HANDLE                handle;
    HWND                  hWnd;
    u_int                 wMsg;
    struct addrinfo**     res;
    char*                 nodename;
    char*                 servname;
    struct addrinfo       hints;
    BOOL                  hasHints;
    LONG                  cancelled;
};

SRWLOCK                 g_asyncTaskLock    = SRWLOCK_INIT;
WCEAsyncAddrInfoTask*   g_asyncTaskHead    = NULL;
volatile LONG           g_asyncHandleSeq   = (LONG)(kWCEAsyncHandleBase - 1u);

bool IsSyntheticAsyncHandle(HANDLE h)
{
    const ULONG_PTR v = reinterpret_cast<ULONG_PTR>(h);
    return v >= kWCEAsyncHandleBase && v <= kWCEAsyncHandleMax;
}

// Monotonic synthetic handle generator, wrapped inside the reserved range.
HANDLE NextSyntheticAsyncHandle(void)
{
    for (;;)
    {
        const LONG cur = g_asyncHandleSeq;
        const LONG next = (cur >= (LONG)kWCEAsyncHandleMax) ? (LONG)kWCEAsyncHandleBase : (cur + 1);
        if (::InterlockedCompareExchange(&g_asyncHandleSeq, next, cur) == cur)
            return reinterpret_cast<HANDLE>(static_cast<ULONG_PTR>(next));
    }
}

// Caller must hold g_asyncTaskLock exclusively.
WCEAsyncAddrInfoTask* FindTaskLocked(HANDLE h)
{
    for (WCEAsyncAddrInfoTask* t = g_asyncTaskHead; t != NULL; t = t->next)
    {
        if (t->handle == h)
            return t;
    }
    return NULL;
}

// Caller must hold g_asyncTaskLock exclusively. Safe to call twice.
void UnlinkTaskLocked(WCEAsyncAddrInfoTask* task)
{
    for (WCEAsyncAddrInfoTask** pp = &g_asyncTaskHead; *pp != NULL; pp = &(*pp)->next)
    {
        if (*pp == task)
        {
            *pp = task->next;
            task->next = NULL;
            return;
        }
    }
}

void FreeTask(WCEAsyncAddrInfoTask* task)
{
    ::free(task->nodename);
    ::free(task->servname);
    ::free(task);
}

DWORD WINAPI AsyncAddrInfoWorker(LPVOID param)
{
    WCEAsyncAddrInfoTask* task = static_cast<WCEAsyncAddrInfoTask*>(param);

    struct addrinfo* outRes = NULL;
    const int rc = ::getaddrinfo(task->nodename,
                                 task->servname,
                                 task->hasHints ? &task->hints : NULL,
                                 &outRes);

    ::AcquireSRWLockExclusive(&g_asyncTaskLock);
    const LONG cancelled = task->cancelled;
    if (!cancelled)
        UnlinkTaskLocked(task);
    ::ReleaseSRWLockExclusive(&g_asyncTaskLock);

    if (cancelled)
    {
        // Request was cancelled: never touch *res and never post a message.
        if (rc == 0 && outRes != NULL)
            ::freeaddrinfo(outRes);
        FreeTask(task);
        return 0;
    }

    LPARAM reply;
    if (rc == 0)
    {
        *task->res = outRes;
        reply = static_cast<LPARAM>(WSAMAKEASYNCREPLY(0, 0));
    }
    else
    {
        *task->res = NULL;
        const WORD errCode = static_cast<WORD>(rc & 0xFFFF);
        reply = static_cast<LPARAM>(WSAMAKEASYNCREPLY(0, errCode));
    }

    ::PostMessageW(task->hWnd, task->wMsg,
                   reinterpret_cast<WPARAM>(task->handle), reply);
    FreeTask(task);
    return 0;
}


// Legacy gethostbyname/gethostbyaddr/WSAAsyncGetHostByName are implemented
// on top of getaddrinfo: the host legacy resolver path fails with
// WSAHOST_NOT_FOUND in this process (NetSurf, which resolves only via
// gethostbyname, cannot connect), while getaddrinfo works.
struct WceHostentStorage
{
    hostent  ent;
    char     name[256];
    char*    aliases[1];
    in_addr  addrs[16];
    char*    addrList[17];
};
thread_local WceHostentStorage g_hostentStorage;

hostent* FillHostent(const char* name, const in_addr* addrs, int count)
{
    WceHostentStorage& st = g_hostentStorage;
    if (count > 16)
        count = 16;
    ::lstrcpynA(st.name, name != NULL ? name : "", sizeof(st.name));
    st.aliases[0] = NULL;
    for (int i = 0; i < count; ++i)
    {
        st.addrs[i] = addrs[i];
        st.addrList[i] = reinterpret_cast<char*>(&st.addrs[i]);
    }
    st.addrList[count] = NULL;
    st.ent.h_name = st.name;
    st.ent.h_aliases = st.aliases;
    st.ent.h_addrtype = AF_INET;
    st.ent.h_length = sizeof(in_addr);
    st.ent.h_addr_list = st.addrList;
    return &st.ent;
}

// Resolve name to up to 16 unique IPv4 addresses. Returns 0 or a WSA error.
int ResolveIPv4(const char* name, in_addr* addrs, int* outCount)
{
    *outCount = 0;
    const unsigned long literal = ::inet_addr(name);
    if (literal != INADDR_NONE)
    {
        addrs[0].s_addr = literal;
        *outCount = 1;
        return 0;
    }
    struct addrinfo hints;
    ::memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    struct addrinfo* res = NULL;
    const int rc = ::getaddrinfo(name, NULL, &hints, &res);
    if (rc != 0 || res == NULL)
    {
        if (res != NULL)
            ::freeaddrinfo(res);
        return rc != 0 ? rc : WSAHOST_NOT_FOUND;
    }
    int count = 0;
    for (struct addrinfo* ai = res; ai != NULL && count < 16; ai = ai->ai_next)
    {
        if (ai->ai_family != AF_INET || ai->ai_addr == NULL ||
            ai->ai_addrlen < sizeof(sockaddr_in))
            continue;
        const in_addr a = reinterpret_cast<sockaddr_in*>(ai->ai_addr)->sin_addr;
        bool dup = false;
        for (int i = 0; i < count; ++i)
            if (addrs[i].s_addr == a.s_addr)
                dup = true;
        if (!dup)
            addrs[count++] = a;
    }
    ::freeaddrinfo(res);
    if (count == 0)
        return WSAHOST_NOT_FOUND;
    *outCount = count;
    return 0;
}

struct WCEAsyncHostTask
{
    WCEAsyncHostTask* next;
    HANDLE            handle;
    HWND              hWnd;
    u_int             wMsg;
    char*             name;
    char*             buf;
    int               buflen;
    LONG              cancelled;
};
WCEAsyncHostTask* g_asyncHostTaskHead = NULL;

// Caller must hold g_asyncTaskLock exclusively.
WCEAsyncHostTask* FindHostTaskLocked(HANDLE h)
{
    for (WCEAsyncHostTask* t = g_asyncHostTaskHead; t != NULL; t = t->next)
    {
        if (t->handle == h)
            return t;
    }
    return NULL;
}

void UnlinkHostTaskLocked(WCEAsyncHostTask* task)
{
    for (WCEAsyncHostTask** pp = &g_asyncHostTaskHead; *pp != NULL; pp = &(*pp)->next)
    {
        if (*pp == task)
        {
            *pp = task->next;
            task->next = NULL;
            return;
        }
    }
}

DWORD WINAPI AsyncHostWorker(LPVOID param)
{
    WCEAsyncHostTask* task = static_cast<WCEAsyncHostTask*>(param);
    in_addr addrs[16];
    int count = 0;
    const int rc = ResolveIPv4(task->name, addrs, &count);

    ::AcquireSRWLockExclusive(&g_asyncTaskLock);
    const LONG cancelled = task->cancelled;
    if (!cancelled)
        UnlinkHostTaskLocked(task);
    ::ReleaseSRWLockExclusive(&g_asyncTaskLock);

    if (!cancelled)
    {
        LPARAM reply;
        if (rc != 0)
        {
            reply = static_cast<LPARAM>(WSAMAKEASYNCREPLY(0, static_cast<WORD>(rc & 0xFFFF)));
        }
        else
        {
            // Pack hostent + name + alias list + address list + addresses
            // into the caller's buffer, pointers aimed inside it.
            const size_t nameLen = ::strlen(task->name) + 1;
            const size_t need = sizeof(hostent) + nameLen + sizeof(char*) +
                                sizeof(char*) * (count + 1) + sizeof(in_addr) * count;
            if (need > static_cast<size_t>(task->buflen))
            {
                reply = static_cast<LPARAM>(WSAMAKEASYNCREPLY(
                    static_cast<WORD>(need), WSAENOBUFS));
            }
            else
            {
                // Aligned fields first, variable-length name last, so
                // aliases/addrList/addrs stay 4-byte aligned for ARMv4
                // callers regardless of the name length.
                char* p = task->buf;
                hostent* ent = reinterpret_cast<hostent*>(p);
                p += sizeof(hostent);
                char** aliases = reinterpret_cast<char**>(p);
                aliases[0] = NULL;
                p += sizeof(char*);
                char** addrList = reinterpret_cast<char**>(p);
                p += sizeof(char*) * (count + 1);
                for (int i = 0; i < count; ++i)
                {
                    ::memcpy(p, &addrs[i], sizeof(in_addr));
                    addrList[i] = p;
                    p += sizeof(in_addr);
                }
                addrList[count] = NULL;
                char* nameCopy = p;
                ::memcpy(p, task->name, nameLen);
                p += nameLen;
                ent->h_name = nameCopy;
                ent->h_aliases = aliases;
                ent->h_addrtype = AF_INET;
                ent->h_length = sizeof(in_addr);
                ent->h_addr_list = addrList;
                reply = static_cast<LPARAM>(WSAMAKEASYNCREPLY(
                    static_cast<WORD>(need), 0));
            }
        }
        ::PostMessageW(task->hWnd, task->wMsg,
                       reinterpret_cast<WPARAM>(task->handle), reply);
    }
    ::free(task->name);
    ::free(task);
    return 0;
}

} // namespace

extern "C" {

// IPv6 constant data exports
extern const struct in6_addr in6addr_any_WCE = IN6ADDR_ANY_INIT;
extern const struct in6_addr in6addr_loopback_WCE = IN6ADDR_LOOPBACK_INIT;

// Core Winsock / Winsock2 functions forwarded to ws2_32.dll
int WINAPI WSAStartup_WCE(WORD wVersionRequested, LPWSADATA lpWSAData)
{
    // CE ws2.dll provides Winsock2 entry points (getaddrinfo, WSAEventSelect,
    // ...) even when the application negotiates Winsock 1.1, as Opera Mini
    // does. Negotiate 2.2 with the host so those entry points are fully
    // available, and report the requested version back to the guest.
    // MAKEWORD packs major in the low byte, so compare major-first.
    const bool upgrade = ((LOBYTE(wVersionRequested) << 8) | HIBYTE(wVersionRequested)) < 0x0202;
    const WORD hostVersion = upgrade ? MAKEWORD(2, 2) : wVersionRequested;
    const int rc = ::WSAStartup(hostVersion, lpWSAData);
    if (rc == 0)
    {
        if (upgrade && lpWSAData != NULL)
        {
            // Report the negotiated version the guest asked for; wHighVersion
            // stays at the host's highest supported version, as on real CE.
            lpWSAData->wVersion = wVersionRequested;
        }
        // Pre-initialize the host Winsock/DNS namespace stack (mswsock + dnsapi
        // Dnscache ALPC RPC binding) on the first WSAStartup call with zero wire
        // traffic. Without this, apps such as Opera Mini that defer the first
        // DNS query until after COM/UI init on a worker thread fail with
        // RPC_S_SERVER_UNAVAILABLE (0x6BA) / DNS_ERROR_NO_DNS_SERVERS (9852).
        static LONG s_dnsWarmed = 0;
        if (::InterlockedExchange(&s_dnsWarmed, 1) == 0)
        {
            const DWORD savedErr = ::GetLastError();
            HMODULE hDns = ::LoadLibraryExW(L"dnsapi.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
            if (hDns != NULL)
            {
                typedef LONG (WINAPI *DnsQueryW_t)(PCWSTR, WORD, DWORD, PVOID, PVOID*, PVOID*);
                typedef VOID (WINAPI *DnsFree_t)(PVOID, int);
                DnsQueryW_t pQuery = reinterpret_cast<DnsQueryW_t>(::GetProcAddress(hDns, "DnsQuery_W"));
                DnsFree_t pFree = reinterpret_cast<DnsFree_t>(::GetProcAddress(hDns, "DnsRecordListFree"));
                if (pQuery != NULL)
                {
                    PVOID rec = NULL;
                    // DNS_TYPE_A (1), DNS_QUERY_NO_WIRE_QUERY / CACHE_ONLY (0x10):
                    // opens the local Dnscache ALPC RPC channel without sending any network packet.
                    if (pQuery(L"wcecl.invalid", 1, 0x10, NULL, &rec, NULL) == 0 && rec != NULL && pFree != NULL)
                        pFree(rec, 1);
                }
            }
            struct addrinfo* res = NULL;
            if (::getaddrinfo("localhost", NULL, NULL, &res) == 0 && res != NULL)
                ::freeaddrinfo(res);
            ::WSASetLastError(0);
            ::SetLastError(savedErr);
        }
    }
    return rc;
}
int WINAPI WSACleanup_WCE(void) { return ::WSACleanup(); }
int WINAPI WSAGetLastError_WCE(void) { return ::WSAGetLastError(); }
void WINAPI WSASetLastError_WCE(int iError) { ::WSASetLastError(iError); }

SOCKET WINAPI socket_WCE(int af, int type, int protocol) { return ::socket(af, type, protocol); }
SOCKET WINAPI WSASocketW_WCE(int af, int type, int protocol, LPWSAPROTOCOL_INFOW lpProtocolInfo, GROUP g, DWORD dwFlags)
{
    return ::WSASocketW(af, type, protocol, lpProtocolInfo, g, dwFlags);
}
int WINAPI closesocket_WCE(SOCKET s) { return ::closesocket(s); }
int WINAPI bind_WCE(SOCKET s, const struct sockaddr* name, int namelen) { return ::bind(s, name, namelen); }
int WINAPI listen_WCE(SOCKET s, int backlog) { return ::listen(s, backlog); }
SOCKET WINAPI accept_WCE(SOCKET s, struct sockaddr* addr, int* addrlen) { return ::accept(s, addr, addrlen); }
SOCKET WINAPI WSAAccept_WCE(SOCKET s, struct sockaddr* addr, LPINT addrlen, LPCONDITIONPROC lpfnCondition, DWORD_PTR dwCallbackData)
{
    return ::WSAAccept(s, addr, addrlen, lpfnCondition, dwCallbackData);
}
int WINAPI connect_WCE(SOCKET s, const struct sockaddr* name, int namelen) { return ::connect(s, name, namelen); }
int WINAPI WSAConnect_WCE(SOCKET s, const struct sockaddr* name, int namelen, LPWSABUF lpCallerData, LPWSABUF lpCalleeData, LPQOS lpSQOS, LPQOS lpGQOS)
{
    return ::WSAConnect(s, name, namelen, lpCallerData, lpCalleeData, lpSQOS, lpGQOS);
}
int WINAPI shutdown_WCE(SOCKET s, int how) { return ::shutdown(s, how); }

int WINAPI send_WCE(SOCKET s, const char* buf, int len, int flags) { return ::send(s, buf, len, flags); }
int WINAPI sendto_WCE(SOCKET s, const char* buf, int len, int flags, const struct sockaddr* to, int tolen)
{
    return ::sendto(s, buf, len, flags, to, tolen);
}
int WINAPI WSASend_WCE(SOCKET s, LPWSABUF lpBuffers, DWORD dwBufferCount, LPDWORD lpNumberOfBytesSent, DWORD dwFlags, LPWSAOVERLAPPED lpOverlapped, LPWSAOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine)
{
    return ::WSASend(s, lpBuffers, dwBufferCount, lpNumberOfBytesSent, dwFlags, lpOverlapped, lpCompletionRoutine);
}
int WINAPI WSASendTo_WCE(SOCKET s, LPWSABUF lpBuffers, DWORD dwBufferCount, LPDWORD lpNumberOfBytesSent, DWORD dwFlags, const struct sockaddr* lpTo, int iTolen, LPWSAOVERLAPPED lpOverlapped, LPWSAOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine)
{
    return ::WSASendTo(s, lpBuffers, dwBufferCount, lpNumberOfBytesSent, dwFlags, lpTo, iTolen, lpOverlapped, lpCompletionRoutine);
}

int WINAPI recv_WCE(SOCKET s, char* buf, int len, int flags) { return ::recv(s, buf, len, flags); }
int WINAPI recvfrom_WCE(SOCKET s, char* buf, int len, int flags, struct sockaddr* from, int* fromlen)
{
    return ::recvfrom(s, buf, len, flags, from, fromlen);
}
int WINAPI WSARecv_WCE(SOCKET s, LPWSABUF lpBuffers, DWORD dwBufferCount, LPDWORD lpNumberOfBytesRecvd, LPDWORD lpFlags, LPWSAOVERLAPPED lpOverlapped, LPWSAOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine)
{
    return ::WSARecv(s, lpBuffers, dwBufferCount, lpNumberOfBytesRecvd, lpFlags, lpOverlapped, lpCompletionRoutine);
}
int WINAPI WSARecvFrom_WCE(SOCKET s, LPWSABUF lpBuffers, DWORD dwBufferCount, LPDWORD lpNumberOfBytesRecvd, LPDWORD lpFlags, struct sockaddr* lpFrom, LPINT lpFromlen, LPWSAOVERLAPPED lpOverlapped, LPWSAOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine)
{
    return ::WSARecvFrom(s, lpBuffers, dwBufferCount, lpNumberOfBytesRecvd, lpFlags, lpFrom, lpFromlen, lpOverlapped, lpCompletionRoutine);
}

int WINAPI select_WCE(int nfds, fd_set* readfds, fd_set* writefds, fd_set* exceptfds, const struct timeval* timeout)
{
    return ::select(nfds, readfds, writefds, exceptfds, timeout);
}
int WINAPI __WSAFDIsSet_WCE(SOCKET fd, fd_set* set) { return ::__WSAFDIsSet(fd, set); }
int WINAPI ioctlsocket_WCE(SOCKET s, long cmd, u_long* argp) { return ::ioctlsocket(s, cmd, argp); }
int WINAPI WSAIoctl_WCE(SOCKET s, DWORD dwIoControlCode, LPVOID lpvInBuffer, DWORD cbInBuffer, LPVOID lpvOutBuffer, DWORD cbOutBuffer, LPDWORD lpcbBytesReturned, LPWSAOVERLAPPED lpOverlapped, LPWSAOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine)
{
    return ::WSAIoctl(s, dwIoControlCode, lpvInBuffer, cbInBuffer, lpvOutBuffer, cbOutBuffer, lpcbBytesReturned, lpOverlapped, lpCompletionRoutine);
}
int WINAPI getsockopt_WCE(SOCKET s, int level, int optname, char* optval, int* optlen) { return ::getsockopt(s, level, TranslateIpProtoOpt(level, optname), optval, optlen); }
int WINAPI setsockopt_WCE(SOCKET s, int level, int optname, const char* optval, int optlen) { return ::setsockopt(s, level, TranslateIpProtoOpt(level, optname), optval, optlen); }
int WINAPI getsockname_WCE(SOCKET s, struct sockaddr* name, int* namelen) { return ::getsockname(s, name, namelen); }
int WINAPI getpeername_WCE(SOCKET s, struct sockaddr* name, int* namelen) { return ::getpeername(s, name, namelen); }

u_long WINAPI htonl_WCE(u_long hostlong) { return ::htonl(hostlong); }
u_short WINAPI htons_WCE(u_short hostshort) { return ::htons(hostshort); }
u_long WINAPI ntohl_WCE(u_long netlong) { return ::ntohl(netlong); }
u_short WINAPI ntohs_WCE(u_short netshort) { return ::ntohs(netshort); }
int WINAPI WSAHtonl_WCE(SOCKET s, u_long hostlong, u_long* lpnetlong) { return ::WSAHtonl(s, hostlong, lpnetlong); }
int WINAPI WSAHtons_WCE(SOCKET s, u_short hostshort, u_short* lpnetshort) { return ::WSAHtons(s, hostshort, lpnetshort); }
int WINAPI WSANtohl_WCE(SOCKET s, u_long netlong, u_long* lphostlong) { return ::WSANtohl(s, netlong, lphostlong); }
int WINAPI WSANtohs_WCE(SOCKET s, u_short netshort, u_short* lphostshort) { return ::WSANtohs(s, netshort, lphostshort); }

unsigned long WINAPI inet_addr_WCE(const char* cp) { return ::inet_addr(cp); }
char* WINAPI inet_ntoa_WCE(struct in_addr in) { return ::inet_ntoa(in); }
int WINAPI gethostname_WCE(char* name, int namelen) { return ::gethostname(name, namelen); }
struct hostent* WINAPI gethostbyname_WCE(const char* name)
{
    // NULL/empty name resolves the local host, per Winsock semantics.
    char localHost[256];
    if (name == NULL || name[0] == '\0')
    {
        if (::gethostname(localHost, sizeof(localHost)) != 0)
            return NULL; // WSAGetLastError already set
        name = localHost;
    }
    in_addr addrs[16];
    int count = 0;
    const int rc = ResolveIPv4(name, addrs, &count);
    if (rc != 0)
    {
        ::WSASetLastError(rc);
        return NULL;
    }
    return FillHostent(name, addrs, count);
}
struct hostent* WINAPI gethostbyaddr_WCE(const char* addr, int len, int type)
{
    if (addr == NULL || len < static_cast<int>(sizeof(in_addr)) || type != AF_INET)
    {
        ::WSASetLastError(WSAEINVAL);
        return NULL;
    }
    in_addr a;
    ::memcpy(&a, addr, sizeof(a));
    char name[256];
    sockaddr_in sin;
    ::memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr = a;
    const int rc = ::getnameinfo(reinterpret_cast<sockaddr*>(&sin), sizeof(sin),
                                 name, sizeof(name), NULL, 0, NI_NAMEREQD);
    if (rc != 0)
    {
        ::WSASetLastError(rc);
        return NULL;
    }
    return FillHostent(name, &a, 1);
}
struct protoent* WINAPI getprotobyname_WCE(const char* name) { return ::getprotobyname(name); }
struct protoent* WINAPI getprotobynumber_WCE(int number) { return ::getprotobynumber(number); }
struct servent* WINAPI getservbyname_WCE(const char* name, const char* proto) { return ::getservbyname(name, proto); }
struct servent* WINAPI getservbyport_WCE(int port, const char* proto) { return ::getservbyport(port, proto); }

int WINAPI getaddrinfo_WCE(const char* nodename, const char* servname, const struct addrinfo* hints, struct addrinfo** res)
{
    return ::getaddrinfo(nodename, servname, hints, res);
}
void WINAPI freeaddrinfo_WCE(struct addrinfo* ai) { ::freeaddrinfo(ai); }
int WINAPI getnameinfo_WCE(const struct sockaddr* sa, socklen_t salen, char* host, DWORD hostlen, char* serv, DWORD servlen, int flags)
{
    return ::getnameinfo(sa, salen, host, hostlen, serv, servlen, flags);
}

INT WINAPI WSAAddressToStringW_WCE(LPSOCKADDR lpsaAddress, DWORD dwAddressLength, LPWSAPROTOCOL_INFOW lpProtocolInfo, LPWSTR lpszAddressString, LPDWORD lpdwAddressStringLength)
{
    return ::WSAAddressToStringW(lpsaAddress, dwAddressLength, lpProtocolInfo, lpszAddressString, lpdwAddressStringLength);
}
INT WINAPI WSAStringToAddressW_WCE(LPWSTR AddressString, INT AddressFamily, LPWSAPROTOCOL_INFOW lpProtocolInfo, LPSOCKADDR lpAddress, LPINT lpAddressLength)
{
    return ::WSAStringToAddressW(AddressString, AddressFamily, lpProtocolInfo, lpAddress, lpAddressLength);
}

WSAEVENT WINAPI WSACreateEvent_WCE(void) { return ::WSACreateEvent(); }
BOOL WINAPI WSACloseEvent_WCE(WSAEVENT hEvent) { return ::WSACloseEvent(hEvent); }
BOOL WINAPI WSASetEvent_WCE(WSAEVENT hEvent) { return ::WSASetEvent(hEvent); }
BOOL WINAPI WSAResetEvent_WCE(WSAEVENT hEvent) { return ::WSAResetEvent(hEvent); }
DWORD WINAPI WSAWaitForMultipleEvents_WCE(DWORD cEvents, const WSAEVENT* lphEvents, BOOL fWaitAll, DWORD dwTimeout, BOOL fAlertable)
{
    return ::WSAWaitForMultipleEvents(cEvents, lphEvents, fWaitAll, dwTimeout, fAlertable);
}
int WINAPI WSAEventSelect_WCE(SOCKET s, WSAEVENT hEventObject, long lNetworkEvents) { return ::WSAEventSelect(s, hEventObject, lNetworkEvents); }
int WINAPI WSAEnumNetworkEvents_WCE(SOCKET s, WSAEVENT hEventObject, LPWSANETWORKEVENTS lpNetworkEvents)
{
    return ::WSAEnumNetworkEvents(s, hEventObject, lpNetworkEvents);
}
int WINAPI WSAAsyncSelect_WCE(SOCKET s, HWND hWnd, u_int wMsg, long lEvent) { return ::WSAAsyncSelect(s, hWnd, wMsg, lEvent); }
BOOL WINAPI WSAGetOverlappedResult_WCE(SOCKET s, LPWSAOVERLAPPED lpOverlapped, LPDWORD lpcbTransfer, BOOL fWait, LPDWORD lpdwFlags)
{
    return ::WSAGetOverlappedResult(s, lpOverlapped, lpcbTransfer, fWait, lpdwFlags);
}
HANDLE WINAPI WSAAsyncGetHostByName_WCE(HWND hWnd, u_int wMsg, const char* name, char* buf, int buflen)
{
    if (!hWnd || !::IsWindow(hWnd) || name == NULL || buf == NULL || buflen <= 0)
    {
        ::WSASetLastError(WSAEINVAL);
        return NULL;
    }
    WCEAsyncHostTask* task = static_cast<WCEAsyncHostTask*>(::calloc(1, sizeof(WCEAsyncHostTask)));
    if (task == NULL)
    {
        ::WSASetLastError(WSAENOBUFS);
        return NULL;
    }
    const size_t n = ::strlen(name) + 1;
    task->name = static_cast<char*>(::malloc(n));
    if (task->name == NULL)
    {
        ::free(task);
        ::WSASetLastError(WSAENOBUFS);
        return NULL;
    }
    ::memcpy(task->name, name, n);
    task->hWnd = hWnd;
    task->wMsg = wMsg;
    task->buf = buf;
    task->buflen = buflen;

    HANDLE handle = NULL;
    ::AcquireSRWLockExclusive(&g_asyncTaskLock);
    for (ULONG_PTR attempt = 0; attempt <= (kWCEAsyncHandleMax - kWCEAsyncHandleBase); ++attempt)
    {
        handle = NextSyntheticAsyncHandle();
        if (FindTaskLocked(handle) == NULL && FindHostTaskLocked(handle) == NULL)
            break;
        handle = NULL;
    }
    if (handle == NULL)
    {
        ::ReleaseSRWLockExclusive(&g_asyncTaskLock);
        ::free(task->name);
        ::free(task);
        ::WSASetLastError(WSAENOBUFS);
        return NULL;
    }
    task->handle = handle;
    task->next = g_asyncHostTaskHead;
    g_asyncHostTaskHead = task;
    ::ReleaseSRWLockExclusive(&g_asyncTaskLock);

    const HANDLE hThread = ::CreateThread(NULL, 0, AsyncHostWorker, task, 0, NULL);
    if (hThread == NULL)
    {
        ::AcquireSRWLockExclusive(&g_asyncTaskLock);
        UnlinkHostTaskLocked(task);
        ::ReleaseSRWLockExclusive(&g_asyncTaskLock);
        ::free(task->name);
        ::free(task);
        ::WSASetLastError(WSAEWOULDBLOCK);
        return NULL;
    }
    ::CloseHandle(hThread);
    return handle;
}
int WINAPI WSACancelAsyncRequest_WCE(HANDLE hAsyncTaskHandle)
{
    ::AcquireSRWLockExclusive(&g_asyncTaskLock);
    WCEAsyncAddrInfoTask* task = FindTaskLocked(hAsyncTaskHandle);
    if (task != NULL)
    {
        task->cancelled = 1;
        UnlinkTaskLocked(task); // worker still owns the memory
        ::ReleaseSRWLockExclusive(&g_asyncTaskLock);
        return 0;
    }
    WCEAsyncHostTask* hostTask = FindHostTaskLocked(hAsyncTaskHandle);
    if (hostTask != NULL)
    {
        hostTask->cancelled = 1;
        UnlinkHostTaskLocked(hostTask); // worker still owns the memory
        ::ReleaseSRWLockExclusive(&g_asyncTaskLock);
        return 0;
    }
    ::ReleaseSRWLockExclusive(&g_asyncTaskLock);

    if (IsSyntheticAsyncHandle(hAsyncTaskHandle))
    {
        // Handle came from WSAAsyncGetAddrInfo_WCE but is no longer pending.
        ::WSASetLastError(WSAALREADY);
        return SOCKET_ERROR;
    }

    return ::WSACancelAsyncRequest(hAsyncTaskHandle);
}
SOCKET WINAPI WSAJoinLeaf_WCE(SOCKET s, const struct sockaddr* name, int namelen, LPWSABUF lpCallerData, LPWSABUF lpCalleeData, LPQOS lpSQOS, LPQOS lpGQOS, DWORD dwFlags)
{
    return ::WSAJoinLeaf(s, name, namelen, lpCallerData, lpCalleeData, lpSQOS, lpGQOS, dwFlags);
}
int WINAPI WSAEnumProtocolsW_WCE(LPINT lpiProtocols, LPWSAPROTOCOL_INFOW lpProtocolBuffer, LPDWORD lpdwBufferLength)
{
    return ::WSAEnumProtocolsW(lpiProtocols, lpProtocolBuffer, lpdwBufferLength);
}
INT WINAPI WSAEnumNameSpaceProvidersW_WCE(LPDWORD lpdwBufferLength, LPWSANAMESPACE_INFOW lpnspBuffer)
{
    return ::WSAEnumNameSpaceProvidersW(lpdwBufferLength, lpnspBuffer);
}
INT WINAPI WSALookupServiceBeginW_WCE(LPWSAQUERYSETW lpqsRestrictions, DWORD dwControlFlags, LPHANDLE lphLookup)
{
    return ::WSALookupServiceBeginW(lpqsRestrictions, dwControlFlags, lphLookup);
}
INT WINAPI WSALookupServiceNextW_WCE(HANDLE hLookup, DWORD dwControlFlags, LPDWORD lpdwBufferLength, LPWSAQUERYSETW lpqsResults)
{
    return ::WSALookupServiceNextW(hLookup, dwControlFlags, lpdwBufferLength, lpqsResults);
}
INT WINAPI WSALookupServiceEnd_WCE(HANDLE hLookup) { return ::WSALookupServiceEnd(hLookup); }
INT WINAPI WSASetServiceW_WCE(LPWSAQUERYSETW lpqsRegInfo, WSAESETSERVICEOP essOperation, DWORD dwControlFlags)
{
    return ::WSASetServiceW(lpqsRegInfo, essOperation, dwControlFlags);
}

// WinCE-specific / administrative Winsock helpers
int WINAPI sethostname_WCE(const char* name, int namelen)
{
    (void)name;
    (void)namelen;
    ::WSASetLastError(WSAEOPNOTSUPP);
    return SOCKET_ERROR;
}

HANDLE WINAPI WSAAsyncGetAddrInfo_WCE(HWND hWnd, u_int wMsg, const char* nodename, const char* servname, const struct addrinfo* hints, struct addrinfo** res)
{
    if (!hWnd || !::IsWindow(hWnd) || !res || (!nodename && !servname))
    {
        ::WSASetLastError(WSAEINVAL);
        return NULL;
    }

    WCEAsyncAddrInfoTask* task = static_cast<WCEAsyncAddrInfoTask*>(::calloc(1, sizeof(WCEAsyncAddrInfoTask)));
    if (task == NULL)
    {
        ::WSASetLastError(WSAENOBUFS);
        return NULL;
    }

    task->hWnd = hWnd;
    task->wMsg = wMsg;
    task->res  = res;

    if (nodename != NULL)
    {
        const size_t n = ::strlen(nodename) + 1;
        task->nodename = static_cast<char*>(::malloc(n));
        if (task->nodename == NULL)
        {
            FreeTask(task);
            ::WSASetLastError(WSAENOBUFS);
            return NULL;
        }
        ::memcpy(task->nodename, nodename, n);
    }

    if (servname != NULL)
    {
        const size_t n = ::strlen(servname) + 1;
        task->servname = static_cast<char*>(::malloc(n));
        if (task->servname == NULL)
        {
            FreeTask(task);
            ::WSASetLastError(WSAENOBUFS);
            return NULL;
        }
        ::memcpy(task->servname, servname, n);
    }

    if (hints != NULL)
    {
        task->hints = *hints;
        task->hints.ai_canonname = NULL;
        task->hints.ai_addr      = NULL;
        task->hints.ai_next      = NULL;
        task->hasHints = TRUE;
    }

    // Hand the task its synthetic handle and publish it atomically, retrying
    // if the counter wrapped onto a handle that is still pending.
    HANDLE handle = NULL;
    ::AcquireSRWLockExclusive(&g_asyncTaskLock);
    for (ULONG_PTR attempt = 0; attempt <= (kWCEAsyncHandleMax - kWCEAsyncHandleBase); ++attempt)
    {
        handle = NextSyntheticAsyncHandle();
        if (FindTaskLocked(handle) == NULL && FindHostTaskLocked(handle) == NULL)
            break;
        handle = NULL;
    }
    if (handle == NULL)
    {
        ::ReleaseSRWLockExclusive(&g_asyncTaskLock);
        FreeTask(task);
        ::WSASetLastError(WSAENOBUFS);
        return NULL;
    }
    task->handle    = handle;
    task->next      = g_asyncTaskHead;
    g_asyncTaskHead = task;
    ::ReleaseSRWLockExclusive(&g_asyncTaskLock);

    const HANDLE hThread = ::CreateThread(NULL, 0, AsyncAddrInfoWorker, task, 0, NULL);
    if (hThread == NULL)
    {
        ::AcquireSRWLockExclusive(&g_asyncTaskLock);
        UnlinkTaskLocked(task);
        ::ReleaseSRWLockExclusive(&g_asyncTaskLock);
        FreeTask(task);
        ::WSASetLastError(WSAEWOULDBLOCK);
        return NULL;
    }
    ::CloseHandle(hThread);

    return handle;
}

DWORD WINAPI WsControl_WCE(DWORD proto, DWORD action, LPVOID pReqInfo, LPDWORD pcbReqInfoLen, LPVOID pRespInfo, LPDWORD pcbRespInfoLen)
{
    (void)proto; (void)action; (void)pReqInfo; (void)pcbReqInfoLen; (void)pRespInfo; (void)pcbRespInfoLen;
    return WSAEOPNOTSUPP;
}

int WINAPI EnumProtocolsW_WCE(LPINT lpiProtocols, LPVOID lpProtocolBuffer, LPDWORD lpdwBufferLength)
{
    return ::WSAEnumProtocolsW(lpiProtocols, reinterpret_cast<LPWSAPROTOCOL_INFOW>(lpProtocolBuffer), lpdwBufferLength);
}

int WINAPI WSCDeinstallProvider_WCE(LPGUID lpProviderId, LPINT lpErrno)
{
    (void)lpProviderId;
    if (lpErrno) *lpErrno = WSAEOPNOTSUPP;
    return SOCKET_ERROR;
}

// SPI variant: forwards to the host provider-enumeration entry point and
// reports failures through the WinCE-style lpErrno out-parameter.
int WINAPI WSCEnumProtocols_WCE(LPINT lpiProtocols, LPWSAPROTOCOL_INFOW lpProtocolBuffer, LPDWORD lpdwBufferLength, LPINT lpErrno)
{
    int localErr = 0;
    const int r = ::WSCEnumProtocols(lpiProtocols, lpProtocolBuffer, lpdwBufferLength, &localErr);
    if (r == SOCKET_ERROR && localErr == 0)
        localErr = ::WSAGetLastError();
    if (lpErrno != NULL)
        *lpErrno = localErr;
    return r;
}

int WINAPI WSCInstallNameSpace_WCE(LPWSTR lpszIdentifier, LPWSTR lpszPathName, DWORD dwNameSpace, DWORD dwVersion, LPGUID lpProviderId)
{
    (void)lpszIdentifier; (void)lpszPathName; (void)dwNameSpace; (void)dwVersion; (void)lpProviderId;
    ::WSASetLastError(WSAEOPNOTSUPP);
    return SOCKET_ERROR;
}

int WINAPI WSCInstallProvider_WCE(LPGUID lpProviderId, const WCHAR* lpszProviderDllPath, const LPWSAPROTOCOL_INFOW lpProtocolInfoList, DWORD dwNumberOfEntries, LPINT lpErrno)
{
    (void)lpProviderId; (void)lpszProviderDllPath; (void)lpProtocolInfoList; (void)dwNumberOfEntries;
    if (lpErrno) *lpErrno = WSAEOPNOTSUPP;
    return SOCKET_ERROR;
}

int WINAPI WSCUnInstallNameSpace_WCE(LPGUID lpProviderId)
{
    (void)lpProviderId;
    ::WSASetLastError(WSAEOPNOTSUPP);
    return SOCKET_ERROR;
}

int WINAPI WPUCompleteOverlappedRequest_WCE(
    SOCKET s,
    LPWSAOVERLAPPED lpOverlapped,
    DWORD dwError,
    DWORD cbTransferred,
    LPINT lpErrno)
{
    (void)s; (void)lpOverlapped; (void)dwError; (void)cbTransferred;
    if (lpErrno) *lpErrno = WSAEOPNOTSUPP;
    return SOCKET_ERROR;
}

DWORD WINAPI WSAControl_WCE(
    DWORD proto,
    DWORD action,
    LPVOID pReqInfo,
    LPDWORD pcbReqInfoLen,
    LPVOID pRespInfo,
    LPDWORD pcbRespInfoLen)
{
    (void)proto; (void)action; (void)pReqInfo; (void)pcbReqInfoLen; (void)pRespInfo; (void)pcbRespInfoLen;
    return WSAEOPNOTSUPP;
}

int WINAPI WSANSPIoctl_WCE(
    HANDLE hLookup,
    DWORD dwControlCode,
    LPVOID lpvInBuffer,
    DWORD cbInBuffer,
    LPVOID lpvOutBuffer,
    DWORD cbOutBuffer,
    LPDWORD lpcbBytesReturned,
    LPWSACOMPLETION lpCompletion)
{
    return ::WSANSPIoctl(
        hLookup,
        dwControlCode,
        lpvInBuffer,
        cbInBuffer,
        lpvOutBuffer,
        cbOutBuffer,
        lpcbBytesReturned,
        lpCompletion);
}

} // extern "C"
