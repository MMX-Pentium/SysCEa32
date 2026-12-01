// Native ARMNT WinCE ws2.dll / winsock.dll compatibility shim.
// Real WinCE ws2.dll / winsock.dll talks to WinCE's afd.dll kernel driver.
// This shim forwards all WinCE Winsock / Winsock2 APIs cleanly to Windows 11
// native ws2_32.dll via A32 interworking veneers.

#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

BOOL APIENTRY DllMain(HMODULE hModule, DWORD reason, LPVOID reserved)
{
    (void)hModule;
    (void)reason;
    (void)reserved;
    return TRUE;
}

extern "C" {

// IPv6 constant data exports
extern const struct in6_addr in6addr_any_WCE = IN6ADDR_ANY_INIT;
extern const struct in6_addr in6addr_loopback_WCE = IN6ADDR_LOOPBACK_INIT;

// Core Winsock / Winsock2 functions forwarded to ws2_32.dll
int WINAPI WSAStartup_WCE(WORD wVersionRequested, LPWSADATA lpWSAData) { return ::WSAStartup(wVersionRequested, lpWSAData); }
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
int WINAPI getsockopt_WCE(SOCKET s, int level, int optname, char* optval, int* optlen) { return ::getsockopt(s, level, optname, optval, optlen); }
int WINAPI setsockopt_WCE(SOCKET s, int level, int optname, const char* optval, int optlen) { return ::setsockopt(s, level, optname, optval, optlen); }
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
struct hostent* WINAPI gethostbyname_WCE(const char* name) { return ::gethostbyname(name); }
struct hostent* WINAPI gethostbyaddr_WCE(const char* addr, int len, int type) { return ::gethostbyaddr(addr, len, type); }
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
    return ::WSAAsyncGetHostByName(hWnd, wMsg, name, buf, buflen);
}
int WINAPI WSACancelAsyncRequest_WCE(HANDLE hAsyncTaskHandle) { return ::WSACancelAsyncRequest(hAsyncTaskHandle); }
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
    (void)hWnd; (void)wMsg; (void)nodename; (void)servname; (void)hints; (void)res;
    ::WSASetLastError(WSAEOPNOTSUPP);
    return NULL;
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

int WINAPI WSCEnumProtocols_WCE(LPINT lpiProtocols, LPWSAPROTOCOL_INFOW lpProtocolBuffer, LPDWORD lpdwBufferLength, LPINT lpErrno)
{
    int r = ::WSAEnumProtocolsW(lpiProtocols, lpProtocolBuffer, lpdwBufferLength);
    if (r == SOCKET_ERROR && lpErrno)
        *lpErrno = ::WSAGetLastError();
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

} // extern "C"
