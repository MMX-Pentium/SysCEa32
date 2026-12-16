#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <icmpapi.h>
#include <objbase.h>
#include <urlmon.h>
#include <commdlg.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cwchar>
#include <cstring>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#include "minimal_hle.h"
#include "abi_marshal.h"
#include "hle_handle.h"
#include "wce_vfs_x64.h"

namespace wcecl {
namespace {

using U = uint32_t;

constexpr U kNoOffset = UINT32_MAX;

static_assert(sizeof(IP_ADAPTER_INDEX_MAP) == 260, "unexpected host IP_ADAPTER_INDEX_MAP layout");
static_assert(sizeof(MIB_IFROW) == 860, "unexpected host MIB_IFROW layout");
static_assert(sizeof(MIB_IPADDRROW) == 24, "unexpected host MIB_IPADDRROW layout");
static_assert(sizeof(MIB_TCPROW) == 20, "unexpected host MIB_TCPROW layout");
static_assert(sizeof(MIB_UDPROW) == 8, "unexpected host MIB_UDPROW layout");
static_assert(sizeof(MIB_IPFORWARDROW) == 56, "unexpected host MIB_IPFORWARDROW layout");
static_assert(sizeof(MIB_IPNETROW) == 24, "unexpected host MIB_IPNETROW layout");

std::string ReadAnsi(GuestMemory& mem, U va) {
    std::string s;
    char ch{};
    for (size_t i = 0; i < 65536 && va; ++i) {
        if (!mem.ReadBytes(va + static_cast<U>(i), &ch, 1)) break;
        if (!ch) break;
        s.push_back(ch);
    }
    return s;
}

std::wstring WidenAnsi(const std::string& s) {
    if (s.empty()) return {};
    const int n = MultiByteToWideChar(CP_ACP, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (n <= 0) return {};
    std::wstring out(static_cast<size_t>(n), L'\0');
    if (MultiByteToWideChar(CP_ACP, 0, s.data(), static_cast<int>(s.size()), out.data(), n) <= 0)
        return {};
    return out;
}

struct ImageBuilder {
    std::vector<BYTE> bytes;
    std::vector<std::pair<U, U>> pointers;

    U Add(size_t n, size_t align = 4) {
        while (align > 1 && (bytes.size() % align) != 0) bytes.push_back(0);
        U off = static_cast<U>(bytes.size());
        bytes.resize(bytes.size() + n, 0);
        return off;
    }
    U AddString(const char* s) {
        size_t n = s ? std::strlen(s) + 1 : 1;
        U off = Add(n, 1);
        if (s && *s) std::memcpy(bytes.data() + off, s, n - 1);
        return off;
    }
    U AddWide(const wchar_t* s) {
        size_t n = s ? std::wcslen(s) : 0;
        U off = Add((n + 1) * 2, 2);
        if (n) std::memcpy(bytes.data() + off, s, n * 2);
        return off;
    }
    void SetU32(U off, U value) {
        if (static_cast<size_t>(off) + 4 <= bytes.size())
            std::memcpy(bytes.data() + off, &value, 4);
    }
    void WriteAt(U off, const void* src, size_t n) {
        if (src && static_cast<size_t>(off) + n <= bytes.size())
            std::memcpy(bytes.data() + off, src, n);
    }
    void SetPtr(U fieldOff, U targetOff) {
        if (targetOff != kNoOffset) pointers.emplace_back(fieldOff, targetOff);
    }
    bool Write(GuestMemory& mem, U base) const {
        std::vector<BYTE> out = bytes;
        for (const auto& p : pointers) {
            if (static_cast<size_t>(p.first) + 4 > out.size()) continue;
            U va = base + p.second;
            std::memcpy(out.data() + p.first, &va, 4);
        }
        return out.empty() || mem.WriteBytes(base, out.data(), out.size());
    }
};

struct AddrChainBuilder {
    ImageBuilder& image;
    std::unordered_map<const IP_ADDR_STRING*, U> offsets;
    std::unordered_set<const IP_ADDR_STRING*> filled;

    explicit AddrChainBuilder(ImageBuilder& b) : image(b) {}

    void PreRegister(const IP_ADDR_STRING* node, U off) {
        if (node) offsets.emplace(node, off);
    }
    U Ensure(const IP_ADDR_STRING* node) {
        if (!node) return kNoOffset;
        auto it = offsets.find(node);
        if (it != offsets.end()) {
            if (!filled.count(node)) Emit(node, it->second);
            return it->second;
        }
        U off = image.Add(40, 4);
        offsets.emplace(node, off);
        Emit(node, off);
        return off;
    }
    void Emit(const IP_ADDR_STRING* node, U off) {
        if (!node || filled.count(node)) return;
        filled.insert(node);
        image.WriteAt(off + 4, node->IpAddress.String, 16);
        image.WriteAt(off + 20, node->IpMask.String, 16);
        image.SetU32(off + 36, static_cast<U>(node->Context));
        if (node->Next) {
            U next = Ensure(node->Next);
            image.SetPtr(off, next);
        }
    }
};

struct AdapterInfoSerializer {
    static constexpr U kSize = 640;
    ImageBuilder image;
    AddrChainBuilder addrs{image};

    U Emit(const IP_ADAPTER_INFO* a) {
        if (!a) return kNoOffset;
        U off = image.Add(kSize, 4);
        image.SetU32(off + 4, static_cast<U>(a->ComboIndex));
        image.WriteAt(off + 8, a->AdapterName, 260);
        image.WriteAt(off + 268, a->Description, 132);
        image.SetU32(off + 400, static_cast<U>(a->AddressLength));
        image.WriteAt(off + 404, a->Address,
                      std::min<size_t>(static_cast<size_t>(a->AddressLength), 8));
        image.SetU32(off + 412, static_cast<U>(a->Index));
        image.SetU32(off + 416, static_cast<U>(a->Type));
        image.SetU32(off + 420, static_cast<U>(a->DhcpEnabled));
        const IP_ADDR_STRING* lists[] = {
            &a->IpAddressList, &a->GatewayList, &a->DhcpServer,
            &a->PrimaryWinsServer, &a->SecondaryWinsServer};
        const U listOffs[] = {428, 468, 508, 552, 592};
        for (size_t i = 0; i < 5; ++i) addrs.PreRegister(lists[i], off + listOffs[i]);
        for (size_t i = 0; i < 5; ++i) addrs.Emit(lists[i], off + listOffs[i]);
        if (a->CurrentIpAddress) {
            U target = addrs.Ensure(a->CurrentIpAddress);
            image.SetPtr(off + 424, target);
        }
        image.SetU32(off + 548, a->HaveWins ? 1u : 0u);
        image.SetU32(off + 632, static_cast<U>(a->LeaseObtained));
        image.SetU32(off + 636, static_cast<U>(a->LeaseExpires));
        if (a->Next) {
            U next = Emit(a->Next);
            image.SetPtr(off, next);
        }
        return off;
    }
};

struct FixedInfoSerializer {
    static constexpr U kSize = 584;
    ImageBuilder image;
    AddrChainBuilder addrs{image};

    void Build(const FIXED_INFO& h) {
        U off = image.Add(kSize, 4);
        image.WriteAt(off + 0, h.HostName, 132);
        image.WriteAt(off + 132, h.DomainName, 132);
        addrs.PreRegister(&h.DnsServerList, off + 268);
        addrs.Emit(&h.DnsServerList, off + 268);
        if (h.CurrentDnsServer) {
            U target = addrs.Ensure(h.CurrentDnsServer);
            image.SetPtr(off + 264, target);
        }
        image.SetU32(off + 308, static_cast<U>(h.NodeType));
        image.WriteAt(off + 312, h.ScopeId, 260);
        image.SetU32(off + 572, static_cast<U>(h.EnableRouting));
        image.SetU32(off + 576, static_cast<U>(h.EnableProxy));
        image.SetU32(off + 580, static_cast<U>(h.EnableDns));
    }
};

struct PerAdapterSerializer {
    static constexpr U kSize = 52;
    ImageBuilder image;
    AddrChainBuilder addrs{image};

    void Build(const IP_PER_ADAPTER_INFO& h) {
        U off = image.Add(kSize, 4);
        image.SetU32(off + 0, static_cast<U>(h.AutoconfigEnabled));
        image.SetU32(off + 4, static_cast<U>(h.AutoconfigActive));
        addrs.PreRegister(&h.DnsServerList, off + 12);
        addrs.Emit(&h.DnsServerList, off + 12);
        if (h.CurrentDnsServer) {
            U target = addrs.Ensure(h.CurrentDnsServer);
            image.SetPtr(off + 8, target);
        }
    }
};

struct AdapterAddressesSerializer {
    static constexpr U kAdapterSize = 144;
    static constexpr U kUnicastSize = 48;
    ImageBuilder image;

    U SerializeUnicast(const IP_ADAPTER_UNICAST_ADDRESS* head) {
        U first = kNoOffset, prev = kNoOffset;
        for (const IP_ADAPTER_UNICAST_ADDRESS* u = head; u; u = u->Next) {
            U off = image.Add(kUnicastSize, 4);
            if (first == kNoOffset) first = off;
            else image.SetPtr(prev + 8, off);
            image.SetU32(off + 0, kUnicastSize);
            image.SetU32(off + 4, static_cast<U>(u->Flags));
            if (u->Address.lpSockaddr && u->Address.iSockaddrLength > 0) {
                size_t len = std::min<size_t>(
                    static_cast<size_t>(u->Address.iSockaddrLength), 128);
                U sa = image.Add(len, 4);
                image.WriteAt(sa, u->Address.lpSockaddr, len);
                image.SetPtr(off + 12, sa);
                image.SetU32(off + 16, static_cast<U>(u->Address.iSockaddrLength));
            }
            image.SetU32(off + 20, static_cast<U>(u->PrefixOrigin));
            image.SetU32(off + 24, static_cast<U>(u->SuffixOrigin));
            image.SetU32(off + 28, static_cast<U>(u->DadState));
            image.SetU32(off + 32, static_cast<U>(u->ValidLifetime));
            image.SetU32(off + 36, static_cast<U>(u->PreferredLifetime));
            image.SetU32(off + 40, static_cast<U>(u->LeaseLifetime));
            prev = off;
        }
        return first;
    }

    U Emit(const IP_ADAPTER_ADDRESSES* a) {
        if (!a) return kNoOffset;
        U off = image.Add(kAdapterSize, 4);
        image.SetU32(off + 0, kAdapterSize);
        image.SetU32(off + 4, static_cast<U>(a->IfIndex));
        if (a->AdapterName) image.SetPtr(off + 12, image.AddString(a->AdapterName));
        if (a->FirstUnicastAddress) {
            image.SetPtr(off + 16, SerializeUnicast(a->FirstUnicastAddress));
        }
        if (a->DnsSuffix) image.SetPtr(off + 32, image.AddWide(a->DnsSuffix));
        if (a->Description) image.SetPtr(off + 36, image.AddWide(a->Description));
        if (a->FriendlyName) image.SetPtr(off + 40, image.AddWide(a->FriendlyName));
        image.WriteAt(off + 44, a->PhysicalAddress,
                      std::min<size_t>(static_cast<size_t>(a->PhysicalAddressLength), 8));
        image.SetU32(off + 52, static_cast<U>(a->PhysicalAddressLength));
        image.SetU32(off + 56, static_cast<U>(a->Flags));
        image.SetU32(off + 60, static_cast<U>(a->Mtu));
        image.SetU32(off + 64, static_cast<U>(a->IfType));
        image.SetU32(off + 68, static_cast<U>(a->OperStatus));
        image.SetU32(off + 72, static_cast<U>(a->Ipv6IfIndex));
        image.WriteAt(off + 76, a->ZoneIndices, 64);
        if (a->Next) image.SetPtr(off + 8, Emit(a->Next));
        return off;
    }
};

template<class Table, class Fn>
U GuestTable(GuestMemory& mem, U guestBuf, U sizePtr, BOOL order, Fn&& call) {
    U cap{};
    if (!sizePtr || !mem.ReadBytes(sizePtr, &cap, 4)) return ERROR_INVALID_PARAMETER;
    ULONG need{};
    U rc = static_cast<U>(call(nullptr, &need, order));
    if (rc != NO_ERROR && rc != ERROR_INSUFFICIENT_BUFFER && rc != ERROR_MORE_DATA) {
        mem.WriteBytes(sizePtr, &need, 4);
        return rc;
    }
    if (!guestBuf || cap < need) {
        if (!mem.WriteBytes(sizePtr, &need, 4)) return ERROR_NOACCESS;
        return ERROR_INSUFFICIENT_BUFFER;
    }
    std::vector<BYTE> temp(need ? need : 1);
    ULONG used = need;
    rc = static_cast<U>(call(reinterpret_cast<Table*>(temp.data()), &used, order));
    if (rc == NO_ERROR) {
        U outSize = used ? used : need;
        if (!mem.WriteBytes(guestBuf, temp.data(), std::min<size_t>(temp.size(), outSize)))
            return ERROR_NOACCESS;
        if (!mem.WriteBytes(sizePtr, &outSize, 4)) return ERROR_NOACCESS;
        return NO_ERROR;
    }
    if (rc == ERROR_INSUFFICIENT_BUFFER || rc == ERROR_MORE_DATA)
        mem.WriteBytes(sizePtr, &used, 4);
    return rc;
}

template<class HostT>
U WriteHostStats(GuestMemory& mem, U guestOut, U guestBytes, const HostT& host) {
    if (!guestOut) return ERROR_INVALID_PARAMETER;
    return mem.WriteBytes(guestOut, &host,
                          std::min<size_t>(sizeof(HostT), static_cast<size_t>(guestBytes)))
        ? NO_ERROR
        : ERROR_NOACCESS;
}

struct IcmpState {
    std::mutex mutex;
    U next = 0x78000000;
    std::unordered_map<U, HANDLE> handles;

    ~IcmpState() {
        for (const auto& item : handles) ::IcmpCloseHandle(item.second);
    }
    U Add(HANDLE handle) {
        if (!handle || handle == INVALID_HANDLE_VALUE) return UINT32_MAX;
        std::lock_guard lock(mutex);
        U id = next++;
        handles.emplace(id, handle);
        return id;
    }
    HANDLE Get(U id) {
        std::lock_guard lock(mutex);
        auto it = handles.find(id);
        return it == handles.end() ? nullptr : it->second;
    }
    bool Close(U id) {
        std::lock_guard lock(mutex);
        auto it = handles.find(id);
        if (it == handles.end()) return false;
        HANDLE h = it->second;
        handles.erase(it);
        return ::IcmpCloseHandle(h) != FALSE;
    }
};

struct IcmpOptions32 {
    BYTE ttl, tos, flags, optionsSize;
    U optionsData;
};
static_assert(sizeof(IcmpOptions32) == 8);

struct IcmpReply32 {
    U address;
    U status;
    U roundTripTime;
    WORD dataSize;
    WORD reserved;
    U data;
};
static_assert(sizeof(IcmpReply32) == 20);

U IcmpSendEchoImpl(GuestMemory& mem, IcmpState& state, GuestCpu& cpu, U handle,
                   U dest, U request, U requestSize, U options, U reply,
                   U replySize, U timeout) {
    HANDLE h = state.Get(handle);
    if (!h) {
        cpu.SetLastError(ERROR_INVALID_HANDLE);
        return 0;
    }
    std::vector<BYTE> requestBuf(requestSize);
    if (requestSize && (!request ||
        !mem.ReadBytes(request, requestBuf.data(), requestSize))) {
        cpu.SetLastError(ERROR_NOACCESS);
        return 0;
    }
    IP_OPTION_INFORMATION hostOpt{};
    IP_OPTION_INFORMATION* hostOptPtr = nullptr;
    std::vector<BYTE> optionData;
    if (options) {
        IcmpOptions32 o{};
        if (!mem.ReadBytes(options, &o, sizeof o)) {
            cpu.SetLastError(ERROR_NOACCESS);
            return 0;
        }
        hostOpt.Ttl = o.ttl;
        hostOpt.Tos = o.tos;
        hostOpt.Flags = o.flags;
        hostOpt.OptionsSize = o.optionsSize;
        if (o.optionsSize && o.optionsData) {
            optionData.resize(o.optionsSize);
            if (!mem.ReadBytes(o.optionsData, optionData.data(), o.optionsSize)) {
                cpu.SetLastError(ERROR_NOACCESS);
                return 0;
            }
            hostOpt.OptionsData = optionData.data();
        }
        hostOptPtr = &hostOpt;
    }
    constexpr U kGuestHeader = 20;
    const size_t hostHeader = sizeof(::ICMP_ECHO_REPLY);
    const size_t extra = hostHeader > kGuestHeader ? hostHeader - kGuestHeader : 0;
    U hostReplySize = replySize;
    if (extra <= UINT32_MAX - hostReplySize)
        hostReplySize += static_cast<U>(extra);
    size_t safeHostSize = std::max<size_t>(hostReplySize, hostHeader);
    std::vector<BYTE> hostReply(safeHostSize, 0);
    DWORD rc = ::IcmpSendEcho(h, dest, requestSize ? requestBuf.data() : nullptr,
                              static_cast<WORD>(requestSize), hostOptPtr,
                              hostReply.data(), static_cast<DWORD>(safeHostSize), timeout);
    if (!rc) {
        cpu.SetLastError(::GetLastError());
        return 0;
    }
    if (!reply || replySize < kGuestHeader) {
        cpu.SetLastError(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }
    const auto* hr = reinterpret_cast<const ::ICMP_ECHO_REPLY*>(hostReply.data());
    std::vector<BYTE> data;
    const U dataSize = static_cast<U>(hr->DataSize);
    if (dataSize) {
        const BYTE* p = static_cast<const BYTE*>(hr->Data);
        if (p && p >= hostReply.data() && p < hostReply.data() + hostReply.size() &&
            static_cast<size_t>(p - hostReply.data()) + dataSize <= hostReply.size()) {
            data.assign(p, p + dataSize);
        } else {
            size_t begin = std::min<size_t>(hostHeader, hostReply.size());
            size_t end = std::min<size_t>(hostHeader + dataSize, hostReply.size());
            data.assign(hostReply.begin() + static_cast<ptrdiff_t>(begin),
                        hostReply.begin() + static_cast<ptrdiff_t>(end));
        }
    }
    IcmpReply32 gr{};
    gr.address = static_cast<U>(hr->Address);
    gr.status = static_cast<U>(hr->Status);
    gr.roundTripTime = static_cast<U>(hr->RoundTripTime);
    gr.dataSize = hr->DataSize;
    gr.reserved = hr->Reserved;
    if (!data.empty() && replySize >= kGuestHeader + static_cast<U>(data.size())) {
        gr.data = reply + kGuestHeader;
        if (!mem.WriteBytes(reply + kGuestHeader, data.data(), data.size())) {
            cpu.SetLastError(ERROR_NOACCESS);
            return 0;
        }
    }
    if (!mem.WriteBytes(reply, &gr, sizeof gr)) {
        cpu.SetLastError(ERROR_NOACCESS);
        return 0;
    }
    return static_cast<U>(rc);
}

U RejectCall() { return ERROR_CALL_NOT_IMPLEMENTED; }

} // namespace

void MinimalHle::RegisterIpHlpUrl() {
    const U ip = loader_.FindModule(L"iphlpapi.dll");
    const U url = loader_.FindModule(L"urlmon.dll");
    const U commdlg = loader_.FindModule(L"commdlg.dll");
    auto regIp = [this, ip](uint16_t ord, const char* name, auto fn) {
        if (ip) loader_.RegisterFunction(ip, ord, name, BindApi(std::move(fn)));
    };
    auto icmp = std::make_shared<IcmpState>();

    auto get_adapters_info = [this](U guestBuf, U sizePtr) -> U {
        U cap{};
        if (!sizePtr || !mem_.ReadBytes(sizePtr, &cap, 4)) return ERROR_INVALID_PARAMETER;
        ULONG hostSize{};
        U rc = static_cast<U>(::GetAdaptersInfo(nullptr, &hostSize));
        if (rc == ERROR_NO_DATA) {
            mem_.WriteBytes(sizePtr, &hostSize, 4);
            return rc;
        }
        std::vector<BYTE> hostBuf;
        for (int attempt = 0; attempt < 3; ++attempt) {
            hostSize = std::max<ULONG>(hostSize, 1UL);
            hostBuf.assign(hostSize, 0);
            ULONG actual = hostSize;
            rc = static_cast<U>(::GetAdaptersInfo(
                reinterpret_cast<PIP_ADAPTER_INFO>(hostBuf.data()), &actual));
            if (rc != ERROR_INSUFFICIENT_BUFFER && rc != ERROR_MORE_DATA) break;
            hostSize = actual;
        }
        if (rc != NO_ERROR) {
            if (rc == ERROR_INSUFFICIENT_BUFFER || rc == ERROR_MORE_DATA)
                mem_.WriteBytes(sizePtr, &hostSize, 4);
            return rc;
        }
        AdapterInfoSerializer ser;
        if (!hostBuf.empty())
            ser.Emit(reinterpret_cast<const IP_ADAPTER_INFO*>(hostBuf.data()));
        U need = static_cast<U>(ser.image.bytes.size());
        if (!guestBuf || cap < need) {
            if (!mem_.WriteBytes(sizePtr, &need, 4)) return ERROR_NOACCESS;
            return ERROR_BUFFER_OVERFLOW;
        }
        if (!ser.image.Write(mem_, guestBuf)) return ERROR_NOACCESS;
        if (!mem_.WriteBytes(sizePtr, &need, 4)) return ERROR_NOACCESS;
        return NO_ERROR;
    };

    auto get_network_params = [this](U guestBuf, U sizePtr) -> U {
        U cap{};
        if (!sizePtr || !mem_.ReadBytes(sizePtr, &cap, 4)) return ERROR_INVALID_PARAMETER;
        ULONG hostSize{};
        U rc = static_cast<U>(::GetNetworkParams(nullptr, &hostSize));
        if (rc == ERROR_NO_DATA) {
            mem_.WriteBytes(sizePtr, &hostSize, 4);
            return rc;
        }
        std::vector<BYTE> hostBuf;
        for (int attempt = 0; attempt < 3; ++attempt) {
            hostSize = std::max<ULONG>(hostSize, 1UL);
            hostBuf.assign(hostSize, 0);
            ULONG actual = hostSize;
            rc = static_cast<U>(::GetNetworkParams(
                reinterpret_cast<PFIXED_INFO>(hostBuf.data()), &actual));
            if (rc != ERROR_INSUFFICIENT_BUFFER && rc != ERROR_MORE_DATA) break;
            hostSize = actual;
        }
        if (rc != NO_ERROR) {
            if (rc == ERROR_INSUFFICIENT_BUFFER || rc == ERROR_MORE_DATA)
                mem_.WriteBytes(sizePtr, &hostSize, 4);
            return rc;
        }
        FixedInfoSerializer ser;
        ser.Build(*reinterpret_cast<const FIXED_INFO*>(hostBuf.data()));
        U need = static_cast<U>(ser.image.bytes.size());
        if (!guestBuf || cap < need) {
            if (!mem_.WriteBytes(sizePtr, &need, 4)) return ERROR_NOACCESS;
            return ERROR_BUFFER_OVERFLOW;
        }
        if (!ser.image.Write(mem_, guestBuf)) return ERROR_NOACCESS;
        if (!mem_.WriteBytes(sizePtr, &need, 4)) return ERROR_NOACCESS;
        return NO_ERROR;
    };

    auto get_per_adapter_info = [this](U ifIndex, U guestBuf, U sizePtr) -> U {
        U cap{};
        if (!sizePtr || !mem_.ReadBytes(sizePtr, &cap, 4)) return ERROR_INVALID_PARAMETER;
        ULONG hostSize{};
        U rc = static_cast<U>(::GetPerAdapterInfo(ifIndex, nullptr, &hostSize));
        if (rc == ERROR_NO_DATA) {
            mem_.WriteBytes(sizePtr, &hostSize, 4);
            return rc;
        }
        std::vector<BYTE> hostBuf;
        for (int attempt = 0; attempt < 3; ++attempt) {
            hostSize = std::max<ULONG>(hostSize, 1UL);
            hostBuf.assign(hostSize, 0);
            ULONG actual = hostSize;
            rc = static_cast<U>(::GetPerAdapterInfo(
                ifIndex, reinterpret_cast<PIP_PER_ADAPTER_INFO>(hostBuf.data()), &actual));
            if (rc != ERROR_INSUFFICIENT_BUFFER && rc != ERROR_MORE_DATA) break;
            hostSize = actual;
        }
        if (rc != NO_ERROR) {
            if (rc == ERROR_INSUFFICIENT_BUFFER || rc == ERROR_MORE_DATA)
                mem_.WriteBytes(sizePtr, &hostSize, 4);
            return rc;
        }
        PerAdapterSerializer ser;
        ser.Build(*reinterpret_cast<const IP_PER_ADAPTER_INFO*>(hostBuf.data()));
        U need = static_cast<U>(ser.image.bytes.size());
        if (!guestBuf || cap < need) {
            if (!mem_.WriteBytes(sizePtr, &need, 4)) return ERROR_NOACCESS;
            return ERROR_BUFFER_OVERFLOW;
        }
        if (!ser.image.Write(mem_, guestBuf)) return ERROR_NOACCESS;
        if (!mem_.WriteBytes(sizePtr, &need, 4)) return ERROR_NOACCESS;
        return NO_ERROR;
    };

    auto get_adapters_addresses = [this](U family, U flags, U reserved,
                                         U guestBuf, U sizePtr) -> U {
        if (reserved) return ERROR_INVALID_PARAMETER;
        U cap{};
        if (!sizePtr || !mem_.ReadBytes(sizePtr, &cap, 4)) return ERROR_INVALID_PARAMETER;
        ULONG hostSize{};
        U rc = static_cast<U>(::GetAdaptersAddresses(
            static_cast<ULONG>(family), static_cast<ULONG>(flags), nullptr,
            nullptr, &hostSize));
        if (rc == ERROR_NO_DATA) {
            mem_.WriteBytes(sizePtr, &hostSize, 4);
            return rc;
        }
        if (rc != NO_ERROR && rc != ERROR_BUFFER_OVERFLOW) {
            if (hostSize) mem_.WriteBytes(sizePtr, &hostSize, 4);
            return rc;
        }
        if (!guestBuf || cap < hostSize) {
            if (!mem_.WriteBytes(sizePtr, &hostSize, 4)) return ERROR_NOACCESS;
            return ERROR_BUFFER_OVERFLOW;
        }
        std::vector<BYTE> hostBuf(std::max<ULONG>(hostSize, 1UL), 0);
        ULONG actual = static_cast<ULONG>(hostBuf.size());
        rc = static_cast<U>(::GetAdaptersAddresses(
            static_cast<ULONG>(family), static_cast<ULONG>(flags), nullptr,
            reinterpret_cast<PIP_ADAPTER_ADDRESSES>(hostBuf.data()), &actual));
        if (rc != NO_ERROR) {
            if (rc == ERROR_BUFFER_OVERFLOW)
                mem_.WriteBytes(sizePtr, &actual, 4);
            return rc;
        }
        AdapterAddressesSerializer ser;
        if (actual) ser.Emit(reinterpret_cast<const IP_ADAPTER_ADDRESSES*>(hostBuf.data()));
        U need = static_cast<U>(ser.image.bytes.size());
        if (!guestBuf || cap < need) {
            if (!mem_.WriteBytes(sizePtr, &need, 4)) return ERROR_NOACCESS;
            return ERROR_BUFFER_OVERFLOW;
        }
        if (!ser.image.Write(mem_, guestBuf)) return ERROR_NOACCESS;
        if (!mem_.WriteBytes(sizePtr, &need, 4)) return ERROR_NOACCESS;
        return NO_ERROR;
    };

    auto get_interface_common = [this](U guestBuf, U sizePtr, bool unidirectional) -> U {
        U cap{};
        if (!sizePtr || !mem_.ReadBytes(sizePtr, &cap, 4)) return ERROR_INVALID_PARAMETER;
        auto query = [unidirectional](void* ptr, ULONG* len) -> U {
            if (unidirectional) {
                return static_cast<U>(::GetUniDirectionalAdapterInfo(
                    reinterpret_cast<PIP_UNIDIRECTIONAL_ADAPTER_ADDRESS>(ptr), len));
            }
            return static_cast<U>(::GetInterfaceInfo(
                reinterpret_cast<PIP_INTERFACE_INFO>(ptr), len));
        };
        ULONG hostSize{};
        U rc = query(nullptr, &hostSize);
        if (rc != NO_ERROR && rc != ERROR_INSUFFICIENT_BUFFER && rc != ERROR_MORE_DATA) {
            mem_.WriteBytes(sizePtr, &hostSize, 4);
            return rc;
        }
        std::vector<BYTE> hostBuf;
        for (int attempt = 0; attempt < 3; ++attempt) {
            hostSize = std::max<ULONG>(hostSize, 1UL);
            hostBuf.assign(hostSize, 0);
            ULONG actual = hostSize;
            rc = query(hostBuf.data(), &actual);
            if (rc != ERROR_INSUFFICIENT_BUFFER && rc != ERROR_MORE_DATA) break;
            hostSize = actual;
        }
        if (rc != NO_ERROR) {
            if (rc == ERROR_INSUFFICIENT_BUFFER || rc == ERROR_MORE_DATA)
                mem_.WriteBytes(sizePtr, &hostSize, 4);
            return rc;
        }
        auto* info = reinterpret_cast<const IP_INTERFACE_INFO*>(hostBuf.data());
        U count = static_cast<U>(info->NumAdapters);
        U need = 4 + count * 260;
        if (!guestBuf || cap < need) {
            if (!mem_.WriteBytes(sizePtr, &need, 4)) return ERROR_NOACCESS;
            return ERROR_INSUFFICIENT_BUFFER;
        }
        std::vector<BYTE> out(need, 0);
        std::memcpy(out.data(), &count, 4);
        for (U i = 0; i < count; ++i) {
            size_t at = static_cast<size_t>(i) * 260;
            if (4 + at + 260 > hostBuf.size()) break;
            std::memcpy(out.data() + 4 + at, &info->Adapter[i], 260);
        }
        if (!mem_.WriteBytes(guestBuf, out.data(), out.size())) return ERROR_NOACCESS;
        if (!mem_.WriteBytes(sizePtr, &need, 4)) return ERROR_NOACCESS;
        return NO_ERROR;
    };

    auto alloc_table = [this](U outPtr, auto query, U rowBytes) -> U {
        (void)rowBytes;
        if (!outPtr) return ERROR_INVALID_PARAMETER;
        ULONG hostSize{};
        U rc = static_cast<U>(query(nullptr, &hostSize));
        if (rc != NO_ERROR && rc != ERROR_INSUFFICIENT_BUFFER && rc != ERROR_MORE_DATA)
            return rc;
        std::vector<BYTE> hostBuf(std::max<ULONG>(hostSize, 1UL), 0);
        ULONG actual = static_cast<ULONG>(hostBuf.size());
        rc = static_cast<U>(query(hostBuf.data(), &actual));
        if (rc != NO_ERROR) return rc;
        U guestSize = actual ? static_cast<U>(actual) : 1u;
        U va = heap_.Alloc(guestSize);
        if (!va) return ERROR_NOT_ENOUGH_MEMORY;
        if (!mem_.WriteBytes(va, hostBuf.data(), std::min<size_t>(actual, hostBuf.size()))) {
            heap_.Free(va);
            return ERROR_NOACCESS;
        }
        if (!mem_.WriteBytes(outPtr, &va, 4)) {
            heap_.Free(va);
            return ERROR_NOACCESS;
        }
        return NO_ERROR;
    };

    auto send_echo = [this, icmp](GuestCpu& cpu, U handle, U dest, U request,
                                  U requestSize, U options, U reply,
                                  U replySize, U timeout) -> U {
        return IcmpSendEchoImpl(mem_, *icmp, cpu, handle, dest, request, requestSize,
                                options, reply, replySize, timeout);
    };

    regIp(1, "AddIPAddress", [this](U a, U m, U i, U ctxPtr, U instPtr) -> U {
        ULONG ctx = 0, inst = 0;
        DWORD rc = ::AddIPAddress(a, m, i, ctxPtr ? &ctx : nullptr,
                                  instPtr ? &inst : nullptr);
        if (rc == NO_ERROR) {
            if (ctxPtr) mem_.WriteBytes(ctxPtr, &ctx, 4);
            if (instPtr) mem_.WriteBytes(instPtr, &inst, 4);
        }
        return static_cast<U>(rc);
    });
    regIp(2, "AllocateAndGetIfTableFromStack", [alloc_table](U out, U order, U, U) -> U {
        return alloc_table(out, [order](void* p, ULONG* len) -> U {
            return static_cast<U>(::GetIfTable(
                static_cast<PMIB_IFTABLE>(p), len, order ? TRUE : FALSE));
        }, 860);
    });
    regIp(3, "AllocateAndGetIpAddrTableFromStack",
          [alloc_table](U out, U order, U, U) -> U {
        return alloc_table(out, [order](void* p, ULONG* len) -> U {
            return static_cast<U>(::GetIpAddrTable(
                static_cast<PMIB_IPADDRTABLE>(p), len, order ? TRUE : FALSE));
        }, 24);
    });
    regIp(4, "CreateIpForwardEntry", [this](U r) -> U {
        if (!r) return ERROR_INVALID_PARAMETER;
        MIB_IPFORWARDROW row{};
        if (!mem_.ReadBytes(r, &row, sizeof row)) return ERROR_NOACCESS;
        return static_cast<U>(::CreateIpForwardEntry(&row));
    });
    regIp(5, "CreateIpNetEntry", [this](U r) -> U {
        if (!r) return ERROR_INVALID_PARAMETER;
        MIB_IPNETROW row{};
        if (!mem_.ReadBytes(r, &row, sizeof row)) return ERROR_NOACCESS;
        return static_cast<U>(::CreateIpNetEntry(&row));
    });
    regIp(6, "CreateProxyArpEntry", [](U a, U m, U i) -> U {
        return static_cast<U>(::CreateProxyArpEntry(a, m, i));
    });
    regIp(7, "DeleteIPAddress", [](U c) -> U {
        return static_cast<U>(::DeleteIPAddress(c));
    });
    regIp(8, "DeleteIpForwardEntry", [this](U r) -> U {
        if (!r) return ERROR_INVALID_PARAMETER;
        MIB_IPFORWARDROW row{};
        if (!mem_.ReadBytes(r, &row, sizeof row)) return ERROR_NOACCESS;
        return static_cast<U>(::DeleteIpForwardEntry(&row));
    });
    regIp(9, "DeleteIpNetEntry", [this](U r) -> U {
        if (!r) return ERROR_INVALID_PARAMETER;
        MIB_IPNETROW row{};
        if (!mem_.ReadBytes(r, &row, sizeof row)) return ERROR_NOACCESS;
        return static_cast<U>(::DeleteIpNetEntry(&row));
    });
    regIp(10, "DeleteProxyArpEntry", [](U a, U m, U i) -> U {
        return static_cast<U>(::DeleteProxyArpEntry(a, m, i));
    });
    regIp(11, "EnableRouter", [](U, U) -> U { return RejectCall(); });
    regIp(12, "FlushIpNetTable", [](U i) -> U {
        return static_cast<U>(::FlushIpNetTable(i));
    });
    regIp(13, "GetAdapterIndex", [this](U name, U idxPtr) -> U {
        if (!name) return ERROR_INVALID_PARAMETER;
        std::wstring nameStr = ReadWide(mem_, name);
        std::vector<wchar_t> buf(nameStr.begin(), nameStr.end());
        buf.push_back(L'\0');
        ULONG idx = 0;
        DWORD rc = ::GetAdapterIndex(buf.data(), &idx);
        if (rc == NO_ERROR && idxPtr) mem_.WriteBytes(idxPtr, &idx, 4);
        return static_cast<U>(rc);
    });
    regIp(14, "GetAdapterOrderMap", [this]() -> U {
        U data[2] = {1, 1};
        U va = heap_.Alloc(sizeof data);
        if (!va || !mem_.WriteBytes(va, data, sizeof data)) return 0;
        return va;
    });
    regIp(15, "GetAdaptersAddresses",
          [get_adapters_addresses](U f, U g, U r, U a, U s) -> U {
        return get_adapters_addresses(f, g, r, a, s);
    });
    regIp(16, "GetAdaptersInfo", [get_adapters_info](U a, U s) -> U {
        return get_adapters_info(a, s);
    });
    regIp(17, "GetBestInterface", [this](U dest, U idxPtr) -> U {
        ULONG idx = 0;
        DWORD rc = ::GetBestInterface(dest, &idx);
        if (rc == NO_ERROR && idxPtr) mem_.WriteBytes(idxPtr, &idx, 4);
        return static_cast<U>(rc);
    });
    regIp(18, "GetBestInterfaceEx", [this](U addr, U idxPtr) -> U {
        if (!addr) return ERROR_INVALID_PARAMETER;
        WORD family{};
        if (!mem_.ReadBytes(addr, &family, 2)) return ERROR_NOACCESS;
        sockaddr_storage ss{};
        size_t len = family == AF_INET6 ? sizeof(sockaddr_in6) : sizeof(sockaddr_in);
        if (len > sizeof ss) len = sizeof ss;
        if (!mem_.ReadBytes(addr, &ss, len)) return ERROR_NOACCESS;
        ULONG idx = 0;
        DWORD rc = ::GetBestInterfaceEx(reinterpret_cast<sockaddr*>(&ss), &idx);
        if (rc == NO_ERROR && idxPtr) mem_.WriteBytes(idxPtr, &idx, 4);
        return static_cast<U>(rc);
    });
    regIp(19, "GetBestRoute", [this](U dest, U src, U rowPtr) -> U {
        if (!rowPtr) return ERROR_INVALID_PARAMETER;
        MIB_IPFORWARDROW row{};
        DWORD rc = ::GetBestRoute(dest, src, &row);
        if (rc == NO_ERROR && !mem_.WriteBytes(rowPtr, &row, sizeof row))
            return ERROR_NOACCESS;
        return static_cast<U>(rc);
    });
    regIp(20, "GetFriendlyIfIndex", [](U i) -> U {
        return static_cast<U>(::GetFriendlyIfIndex(i));
    });
    regIp(21, "GetIcmpStatistics", [this](U out) -> U {
        if (!out) return ERROR_INVALID_PARAMETER;
        MIB_ICMP host{};
        DWORD rc = ::GetIcmpStatistics(&host);
        if (rc != NO_ERROR) return static_cast<U>(rc);
        return WriteHostStats(mem_, out, 104, host);
    });
    regIp(22, "GetIcmpStatisticsEx", [this](U out, U family) -> U {
        if (!out) return ERROR_INVALID_PARAMETER;
        MIB_ICMP_EX host{};
        DWORD rc = ::GetIcmpStatisticsEx(&host, static_cast<ULONG>(family));
        if (rc != NO_ERROR) return static_cast<U>(rc);
        return WriteHostStats(mem_, out, 2064, host);
    });
    regIp(23, "GetIfEntry", [this](U rowPtr) -> U {
        if (!rowPtr) return ERROR_INVALID_PARAMETER;
        MIB_IFROW row{};
        if (!mem_.ReadBytes(rowPtr, &row, sizeof row)) return ERROR_NOACCESS;
        DWORD rc = ::GetIfEntry(&row);
        if (rc != NO_ERROR) return static_cast<U>(rc);
        return mem_.WriteBytes(rowPtr, &row, sizeof row) ? NO_ERROR : ERROR_NOACCESS;
    });
    regIp(24, "GetIfTable", [this](U t, U s, U o) -> U {
        return GuestTable<MIB_IFTABLE>(mem_, t, s, o ? TRUE : FALSE,
            [](PMIB_IFTABLE p, PULONG l, BOOL ord) { return ::GetIfTable(p, l, ord); });
    });
    regIp(25, "GetInterfaceInfo", [get_interface_common](U t, U s) -> U {
        return get_interface_common(t, s, false);
    });
    regIp(26, "GetIpAddrTable", [this](U t, U s, U o) -> U {
        return GuestTable<MIB_IPADDRTABLE>(mem_, t, s, o ? TRUE : FALSE,
            [](PMIB_IPADDRTABLE p, PULONG l, BOOL ord) {
                return ::GetIpAddrTable(p, l, ord);
            });
    });
    regIp(27, "GetIpForwardTable", [this](U t, U s, U o) -> U {
        return GuestTable<MIB_IPFORWARDTABLE>(mem_, t, s, o ? TRUE : FALSE,
            [](PMIB_IPFORWARDTABLE p, PULONG l, BOOL ord) {
                return ::GetIpForwardTable(p, l, ord);
            });
    });
    regIp(28, "GetIpNetTable", [this](U t, U s, U o) -> U {
        return GuestTable<MIB_IPNETTABLE>(mem_, t, s, o ? TRUE : FALSE,
            [](PMIB_IPNETTABLE p, PULONG l, BOOL ord) {
                return ::GetIpNetTable(p, l, ord);
            });
    });
    regIp(29, "GetIpStatistics", [this](U out) -> U {
        if (!out) return ERROR_INVALID_PARAMETER;
        MIB_IPSTATS host{};
        DWORD rc = ::GetIpStatistics(&host);
        if (rc != NO_ERROR) return static_cast<U>(rc);
        return WriteHostStats(mem_, out, 92, host);
    });
    regIp(30, "GetIpStatisticsEx", [this](U out, U family) -> U {
        if (!out) return ERROR_INVALID_PARAMETER;
        MIB_IPSTATS host{};
        DWORD rc = ::GetIpStatisticsEx(&host, static_cast<ULONG>(family));
        if (rc != NO_ERROR) return static_cast<U>(rc);
        return WriteHostStats(mem_, out, 92, host);
    });
    regIp(31, "GetNetworkParams", [get_network_params](U i, U s) -> U {
        return get_network_params(i, s);
    });
    regIp(32, "GetNumberOfInterfaces", [this](U out) -> U {
        if (!out) return ERROR_INVALID_PARAMETER;
        DWORD count = 0;
        DWORD rc = ::GetNumberOfInterfaces(&count);
        if (rc != NO_ERROR) return static_cast<U>(rc);
        return mem_.WriteBytes(out, &count, 4) ? NO_ERROR : ERROR_NOACCESS;
    });
    regIp(33, "GetPerAdapterInfo",
          [get_per_adapter_info](U i, U p, U s) -> U {
        return get_per_adapter_info(i, p, s);
    });
    regIp(34, "GetRTTAndHopCount",
          [this](U dest, U hopPtr, U maxHops, U rttPtr) -> U {
        ULONG hops = 0, rtt = 0;
        BOOL ok = ::GetRTTAndHopCount(dest, &hops, static_cast<ULONG>(maxHops), &rtt);
        if (!ok) return 0;
        if (hopPtr) mem_.WriteBytes(hopPtr, &hops, 4);
        if (rttPtr) mem_.WriteBytes(rttPtr, &rtt, 4);
        return 1;
    });
    regIp(35, "GetTcpStatistics", [this](U out) -> U {
        if (!out) return ERROR_INVALID_PARAMETER;
        MIB_TCPSTATS host{};
        DWORD rc = ::GetTcpStatistics(&host);
        if (rc != NO_ERROR) return static_cast<U>(rc);
        return WriteHostStats(mem_, out, 60, host);
    });
    regIp(36, "GetTcpStatisticsEx", [this](U out, U family) -> U {
        if (!out) return ERROR_INVALID_PARAMETER;
        MIB_TCPSTATS host{};
        DWORD rc = ::GetTcpStatisticsEx(&host, static_cast<ULONG>(family));
        if (rc != NO_ERROR) return static_cast<U>(rc);
        return WriteHostStats(mem_, out, 60, host);
    });
    regIp(37, "GetTcpTable", [this](U t, U s, U o) -> U {
        return GuestTable<MIB_TCPTABLE>(mem_, t, s, o ? TRUE : FALSE,
            [](PMIB_TCPTABLE p, PULONG l, BOOL ord) { return ::GetTcpTable(p, l, ord); });
    });
    regIp(38, "GetUdpStatistics", [this](U out) -> U {
        if (!out) return ERROR_INVALID_PARAMETER;
        MIB_UDPSTATS host{};
        DWORD rc = ::GetUdpStatistics(&host);
        if (rc != NO_ERROR) return static_cast<U>(rc);
        return WriteHostStats(mem_, out, 20, host);
    });
    regIp(39, "GetUdpStatisticsEx", [this](U out, U family) -> U {
        if (!out) return ERROR_INVALID_PARAMETER;
        MIB_UDPSTATS host{};
        DWORD rc = ::GetUdpStatisticsEx(&host, static_cast<ULONG>(family));
        if (rc != NO_ERROR) return static_cast<U>(rc);
        return WriteHostStats(mem_, out, 20, host);
    });
    regIp(40, "GetUdpTable", [this](U t, U s, U o) -> U {
        return GuestTable<MIB_UDPTABLE>(mem_, t, s, o ? TRUE : FALSE,
            [](PMIB_UDPTABLE p, PULONG l, BOOL ord) { return ::GetUdpTable(p, l, ord); });
    });
    regIp(41, "GetUniDirectionalAdapterInfo",
          [get_interface_common](U t, U s) -> U {
        return get_interface_common(t, s, true);
    });
    regIp(42, "Icmp6CreateFile", [icmp]() -> U {
        return icmp->Add(::Icmp6CreateFile());
    });
    regIp(43, "Icmp6ParseReplies", [](U, U) -> U { return 0; });
    regIp(44, "Icmp6SendEcho2",
          [](U, U, U, U, U, U, U, U, U, U, U, U) -> U { return 0; });
    regIp(45, "IcmpCloseHandle", [icmp](U h) -> U {
        return icmp->Close(h) ? 1u : 0u;
    });
    regIp(46, "IcmpCreateFile", [icmp]() -> U {
        return icmp->Add(::IcmpCreateFile());
    });
    regIp(47, "IcmpParseReplies", [](U, U) -> U { return 0; });
    regIp(48, "IcmpSendEcho",
          [send_echo](GuestCpu& c, U h, U d, U q, U s, U o, U r, U rs, U t) -> U {
        return send_echo(c, h, d, q, s, o, r, rs, t);
    });
    regIp(49, "IcmpSendEcho2",
          [this, send_echo](GuestCpu& c, U h, U eventId, U, U, U d, U q, U s, U o,
                            U r, U rs, U t) -> U {
        const U rc = send_echo(c, h, d, q, s, o, r, rs, t);
        if (eventId) {
            auto ev = Lookup(eventId);
            if (ev && ev->kind == MinimalHle::Handle::Event && ev->value)
                ::SetEvent(ev->value);
        }
        return rc;
    });
    regIp(50, "IpReleaseAddress", [this](U mapPtr) -> U {
        if (!mapPtr) return ERROR_INVALID_PARAMETER;
        IP_ADAPTER_INDEX_MAP map{};
        if (!mem_.ReadBytes(mapPtr, &map, sizeof map)) return ERROR_NOACCESS;
        return static_cast<U>(::IpReleaseAddress(&map));
    });
    regIp(51, "IpRenewAddress", [this](U mapPtr) -> U {
        if (!mapPtr) return ERROR_INVALID_PARAMETER;
        IP_ADAPTER_INDEX_MAP map{};
        if (!mem_.ReadBytes(mapPtr, &map, sizeof map)) return ERROR_NOACCESS;
        return static_cast<U>(::IpRenewAddress(&map));
    });
    regIp(52, "IsLocalAddress", [](U address) -> U {
        if ((address & 0xFFu) == 127u) return 1;
        ULONG need = 0;
        U rc = static_cast<U>(::GetIpAddrTable(nullptr, &need, FALSE));
        if (rc != NO_ERROR && rc != ERROR_INSUFFICIENT_BUFFER && rc != ERROR_MORE_DATA)
            return 0;
        if (need < sizeof(DWORD)) return 0;
        std::vector<BYTE> buf(need);
        ULONG used = need;
        rc = static_cast<U>(::GetIpAddrTable(
            reinterpret_cast<PMIB_IPADDRTABLE>(buf.data()), &used, FALSE));
        if (rc != NO_ERROR) return 0;
        auto* table = reinterpret_cast<const MIB_IPADDRTABLE*>(buf.data());
        U count = static_cast<U>(table->dwNumEntries);
        for (U i = 0; i < count; ++i) {
            if (table->table[i].dwAddr == address) return 1;
        }
        return 0;
    });
    regIp(53, "NotifyAddrChange", [](U, U) -> U { return RejectCall(); });
    regIp(54, "NotifyRouteChange", [](U, U) -> U { return RejectCall(); });
    regIp(55, "SendARP", [this](U dest, U src, U macPtr, U lenPtr) -> U {
        ULONG len = 0;
        if (!lenPtr || !mem_.ReadBytes(lenPtr, &len, 4)) return ERROR_INVALID_PARAMETER;
        if (!macPtr) return ERROR_INVALID_PARAMETER;
        BYTE mac[64]{};
        ULONG copyLen = std::min<ULONG>(len, static_cast<ULONG>(sizeof mac));
        ULONG hostLen = copyLen;
        DWORD rc = ::SendARP(dest, src, mac, &hostLen);
        if (rc == NO_ERROR) {
            if (!mem_.WriteBytes(macPtr, mac, std::min<ULONG>(copyLen, hostLen)))
                return ERROR_NOACCESS;
        }
        mem_.WriteBytes(lenPtr, &hostLen, 4);
        return static_cast<U>(rc);
    });
    regIp(56, "SetIfEntry", [this](U rowPtr) -> U {
        if (!rowPtr) return ERROR_INVALID_PARAMETER;
        MIB_IFROW row{};
        if (!mem_.ReadBytes(rowPtr, &row, sizeof row)) return ERROR_NOACCESS;
        return static_cast<U>(::SetIfEntry(&row));
    });
    regIp(57, "SetIpForwardEntry", [this](U rowPtr) -> U {
        if (!rowPtr) return ERROR_INVALID_PARAMETER;
        MIB_IPFORWARDROW row{};
        if (!mem_.ReadBytes(rowPtr, &row, sizeof row)) return ERROR_NOACCESS;
        return static_cast<U>(::SetIpForwardEntry(&row));
    });
    regIp(58, "SetIpNetEntry", [this](U rowPtr) -> U {
        if (!rowPtr) return ERROR_INVALID_PARAMETER;
        MIB_IPNETROW row{};
        if (!mem_.ReadBytes(rowPtr, &row, sizeof row)) return ERROR_NOACCESS;
        return static_cast<U>(::SetIpNetEntry(&row));
    });
    regIp(59, "SetIpStatistics", [this](U statsPtr) -> U {
        if (!statsPtr) return ERROR_INVALID_PARAMETER;
        MIB_IPSTATS stats{};
        if (!mem_.ReadBytes(statsPtr, &stats, sizeof stats)) return ERROR_NOACCESS;
        return static_cast<U>(::SetIpStatistics(&stats));
    });
    regIp(60, "SetIpTTL", [](U ttl) -> U {
        return static_cast<U>(::SetIpTTL(static_cast<UINT>(ttl)));
    });
    regIp(61, "SetTcpEntry", [this](U rowPtr) -> U {
        if (!rowPtr) return ERROR_INVALID_PARAMETER;
        MIB_TCPROW row{};
        if (!mem_.ReadBytes(rowPtr, &row, sizeof row)) return ERROR_NOACCESS;
        return static_cast<U>(::SetTcpEntry(&row));
    });
    regIp(62, "UnenableRouter", [](U, U) -> U { return RejectCall(); });
    regIp(0, "DllEntry", [](U, U, U) -> U { return 1; });

    auto regUrl = [this, url](uint16_t ord, const char* name, auto fn) {
        if (url) loader_.RegisterFunction(url, ord, name, BindApi(std::move(fn)));
    };
    auto ni1 = [](U) -> HRESULT { return E_NOTIMPL; };
    auto ni2 = [](U, U) -> HRESULT { return E_NOTIMPL; };
    auto ni3 = [](U, U, U) -> HRESULT { return E_NOTIMPL; };
    auto ni4 = [](U, U, U, U) -> HRESULT { return E_NOTIMPL; };
    auto ni5 = [](U, U, U, U, U) -> HRESULT { return E_NOTIMPL; };
    auto ni6 = [](U, U, U, U, U, U) -> HRESULT { return E_NOTIMPL; };
    auto ni9 = [](U, U, U, U, U, U, U, U, U) -> HRESULT { return E_NOTIMPL; };
    auto ni10 = [](U, U, U, U, U, U, U, U, U, U) -> HRESULT { return E_NOTIMPL; };

    auto combine_url = [this](U basePtr, U relPtr, U flags, U resultPtr,
                              U capacity, U lengthPtr, U reserved) -> HRESULT {
        if (!basePtr || !relPtr) return E_INVALIDARG;
        std::wstring baseUrl = ReadWide(mem_, basePtr);
        std::wstring relUrl = ReadWide(mem_, relPtr);
        size_t cap = std::min<size_t>(capacity, 65536);
        std::vector<wchar_t> out(cap ? cap : 1, L'\0');
        DWORD outLen = 0;
        HRESULT hr = ::CoInternetCombineUrl(baseUrl.c_str(), relUrl.c_str(),
            static_cast<DWORD>(flags), out.data(), static_cast<DWORD>(cap),
            &outLen, static_cast<DWORD>(reserved));
        if (SUCCEEDED(hr)) {
            if (resultPtr && cap)
                mem_.WriteBytes(resultPtr, out.data(), cap * sizeof(wchar_t));
            if (lengthPtr) mem_.WriteBytes(lengthPtr, &outLen, 4);
        }
        return hr;
    };
    auto parse_url = [this](U urlPtr, U action, U flags, U resultPtr,
                            U capacity, U lengthPtr, U reserved) -> HRESULT {
        if (!urlPtr) return E_INVALIDARG;
        std::wstring u = ReadWide(mem_, urlPtr);
        size_t cap = std::min<size_t>(capacity, 65536);
        std::vector<wchar_t> out(cap ? cap : 1, L'\0');
        DWORD outLen = 0;
        HRESULT hr = ::CoInternetParseUrl(u.c_str(), static_cast<PARSEACTION>(action),
            static_cast<DWORD>(flags), out.data(), static_cast<DWORD>(cap),
            &outLen, static_cast<DWORD>(reserved));
        if (SUCCEEDED(hr)) {
            if (resultPtr && cap)
                mem_.WriteBytes(resultPtr, out.data(), cap * sizeof(wchar_t));
            if (lengthPtr) mem_.WriteBytes(lengthPtr, &outLen, 4);
        }
        return hr;
    };
    auto query_info = [this](U urlPtr, U option, U flags, U bufferPtr,
                             U capacity, U lengthPtr, U reserved) -> HRESULT {
        if (!urlPtr) return E_INVALIDARG;
        std::wstring u = ReadWide(mem_, urlPtr);
        size_t cap = std::min<size_t>(capacity, 1u << 20);
        std::vector<BYTE> out(cap ? cap : 1, 0);
        DWORD outLen = 0;
        HRESULT hr = ::CoInternetQueryInfo(u.c_str(), static_cast<QUERYOPTION>(option),
            static_cast<DWORD>(flags), out.data(), static_cast<DWORD>(cap),
            &outLen, static_cast<DWORD>(reserved));
        if (SUCCEEDED(hr)) {
            if (bufferPtr && cap)
                mem_.WriteBytes(bufferPtr, out.data(), std::min<size_t>(cap, outLen ? outLen : cap));
            if (lengthPtr) mem_.WriteBytes(lengthPtr, &outLen, 4);
        }
        return hr;
    };
    auto register_media_types = [this](bool wide) {
        return [this, wide](U count, U typesPtr, U formatsPtr) -> HRESULT {
            if (!count) return ::RegisterMediaTypes(0, nullptr, nullptr);
            if (!typesPtr || count > 65536) return E_INVALIDARG;
            std::vector<std::string> strings(count);
            std::vector<const char*> ptrs(count, nullptr);
            for (U i = 0; i < count; ++i) {
                U strVa{};
                if (!mem_.ReadBytes(typesPtr + i * 4, &strVa, 4)) return E_INVALIDARG;
                if (!strVa) return E_INVALIDARG;
                if (wide) {
                    std::wstring ws = ReadWide(mem_, strVa);
                    int n = WideCharToMultiByte(CP_ACP, 0, ws.c_str(), -1,
                                                nullptr, 0, nullptr, nullptr);
                    if (!n) return E_INVALIDARG;
                    strings[i].resize(static_cast<size_t>(n));
                    WideCharToMultiByte(CP_ACP, 0, ws.c_str(), -1,
                                        strings[i].data(), n, nullptr, nullptr);
                    strings[i].resize(static_cast<size_t>(n - 1));
                } else {
                    strings[i] = ReadAnsi(mem_, strVa);
                }
                ptrs[i] = strings[i].c_str();
            }
            std::vector<CLIPFORMAT> formats(count, 0);
            HRESULT hr = ::RegisterMediaTypes(count, ptrs.data(),
                formatsPtr ? formats.data() : nullptr);
            if (SUCCEEDED(hr) && formatsPtr) {
                for (U i = 0; i < count; ++i) {
                    WORD value = static_cast<WORD>(formats[i]);
                    if (!mem_.WriteBytes(formatsPtr + i * 2, &value, 2))
                        return E_FAIL;
                }
            }
            return hr;
        };
    };
    auto download_to_file = [this](bool wide) {
        return [this, wide](U caller, U urlPtr, U filePtr, U reserved, U callback) -> HRESULT {
            (void)caller;
            (void)callback;
            if (!urlPtr || !filePtr) return E_INVALIDARG;
            if (wide) {
                std::wstring u = ReadWide(mem_, urlPtr);
                std::wstring f = Path(filePtr, true);
                if (f.empty()) return E_INVALIDARG;
                return ::URLDownloadToFileW(nullptr, u.c_str(), f.c_str(),
                                            static_cast<DWORD>(reserved), nullptr);
            }
            std::string u = ReadAnsi(mem_, urlPtr);
            std::string fA = ReadAnsi(mem_, filePtr);
            if (fA.empty()) return E_INVALIDARG;
            std::wstring fW = WidenAnsi(fA);
            if (fW.empty()) return E_INVALIDARG;
            VfsResult r = Vfs().Resolve(fW, VfsIntent::Create);
            if (r.win32Error != ERROR_SUCCESS || r.hostPath.empty()) return E_INVALIDARG;
            if (r.needMaterializeParents && !WceVfsX64::MaterializeParents(r.hostPath))
                return E_INVALIDARG;
            std::wstring uW = WidenAnsi(u);
            if (!u.empty() && uW.empty()) return E_INVALIDARG;
            return ::URLDownloadToFileW(nullptr, uW.c_str(), r.hostPath.c_str(),
                                        static_cast<DWORD>(reserved), nullptr);
        };
    };
    auto download_cache = [this](bool wide) {
        return [this, wide](U caller, U urlPtr, U filePtr, U capacity,
                            U reserved, U callback) -> HRESULT {
            (void)caller;
            (void)callback;
            if (!urlPtr || !filePtr) return E_INVALIDARG;
            size_t cap = std::min<size_t>(capacity, 65536);
            if (wide) {
                std::wstring u = ReadWide(mem_, urlPtr);
                std::vector<wchar_t> out(cap ? cap : 1, L'\0');
                HRESULT hr = ::URLDownloadToCacheFileW(nullptr, u.c_str(), out.data(),
                    static_cast<DWORD>(cap), static_cast<DWORD>(reserved), nullptr);
                if (SUCCEEDED(hr) && cap)
                    mem_.WriteBytes(filePtr, out.data(), cap * sizeof(wchar_t));
                return hr;
            }
            std::string u = ReadAnsi(mem_, urlPtr);
            std::vector<char> out(cap ? cap : 1, '\0');
            HRESULT hr = ::URLDownloadToCacheFileA(nullptr, u.c_str(), out.data(),
                static_cast<DWORD>(cap), static_cast<DWORD>(reserved), nullptr);
            if (SUCCEEDED(hr) && cap) mem_.WriteBytes(filePtr, out.data(), cap);
            return hr;
        };
    };

    regUrl(1, "AsyncGetClassBits", ni10);
    regUrl(2, "AsyncInstallDistributionUnit", ni9);
    regUrl(3, "BindAsyncMoniker", ni5);
    regUrl(4, "CoGetClassObjectFromURL", ni10);
    regUrl(5, "CoInternetCombineUrl", combine_url);
    regUrl(6, "CoInternetCompareUrl", [this](U firstPtr, U secondPtr, U flags) -> HRESULT {
        if (!firstPtr || !secondPtr) return E_INVALIDARG;
        std::wstring a = ReadWide(mem_, firstPtr);
        std::wstring b = ReadWide(mem_, secondPtr);
        return ::CoInternetCompareUrl(a.c_str(), b.c_str(), static_cast<DWORD>(flags));
    });
    regUrl(7, "CoInternetCreateSecurityManager", ni3);
    regUrl(8, "CoInternetCreateZoneManager", ni3);
    regUrl(9, "CoInternetGetProtocolFlags",
           [this](U urlPtr, U flagsPtr, U reserved) -> HRESULT {
        if (!urlPtr || !flagsPtr) return E_INVALIDARG;
        std::wstring u = ReadWide(mem_, urlPtr);
        DWORD flags = 0;
        HRESULT hr = ::CoInternetGetProtocolFlags(u.c_str(), &flags,
                                                  static_cast<DWORD>(reserved));
        if (SUCCEEDED(hr)) mem_.WriteBytes(flagsPtr, &flags, 4);
        return hr;
    });
    regUrl(10, "CoInternetGetSecurityUrl",
           [this](U urlPtr, U resultPtr, U action, U reserved) -> HRESULT {
        if (!urlPtr || !resultPtr) return E_INVALIDARG;
        std::wstring u = ReadWide(mem_, urlPtr);
        LPWSTR hostOut = nullptr;
        HRESULT hr = ::CoInternetGetSecurityUrl(u.c_str(), &hostOut,
            static_cast<PSUACTION>(action), static_cast<DWORD>(reserved));
        if (FAILED(hr) || !hostOut) {
            if (hostOut) CoTaskMemFree(hostOut);
            return FAILED(hr) ? hr : E_FAIL;
        }
        U bytes = static_cast<U>((std::wcslen(hostOut) + 1) * sizeof(wchar_t));
        U guestStr = heap_.Alloc(bytes);
        if (!guestStr || !mem_.WriteBytes(guestStr, hostOut, bytes) ||
            !mem_.WriteBytes(resultPtr, &guestStr, 4)) {
            if (guestStr) heap_.Free(guestStr);
            CoTaskMemFree(hostOut);
            return E_OUTOFMEMORY;
        }
        CoTaskMemFree(hostOut);
        return S_OK;
    });
    regUrl(11, "CoInternetGetSession", ni3);
    regUrl(12, "CoInternetParseUrl", parse_url);
    regUrl(13, "CoInternetQueryInfo", query_info);
    regUrl(14, "CompareSecurityIds",
           [this](U firstPtr, U firstLen, U secondPtr, U secondLen, U reserved) -> HRESULT {
        (void)reserved;
        if (firstLen > (1u << 20) || secondLen > (1u << 20)) return E_INVALIDARG;
        if (firstLen != secondLen) return S_FALSE;
        std::vector<BYTE> a(firstLen), b(secondLen);
        if (firstLen && (!firstPtr || !secondPtr)) return E_INVALIDARG;
        if (firstLen && (!mem_.ReadBytes(firstPtr, a.data(), firstLen) ||
                         !mem_.ReadBytes(secondPtr, b.data(), secondLen)))
            return E_INVALIDARG;
        return a == b ? S_OK : S_FALSE;
    });
    regUrl(15, "CopyBindInfo", ni2);
    regUrl(16, "CopyStgMedium", ni2);
    regUrl(17, "CreateAsyncBindCtx", ni4);
    regUrl(18, "CreateAsyncBindCtxEx", ni6);
    regUrl(19, "CreateFormatEnumerator", ni3);
    regUrl(20, "CreateURLMoniker", ni3);
    regUrl(21, "CreateURLMonikerEx", ni4);
    regUrl(22, "DllCanUnloadNow", []() -> HRESULT { return S_FALSE; });
    regUrl(23, "DllGetClassObject", ni3);
    regUrl(24, "FindMediaType", [this](U typePtr, U formatPtr) -> HRESULT {
        if (!typePtr || !formatPtr) return E_INVALIDARG;
        std::string type = ReadAnsi(mem_, typePtr);
        CLIPFORMAT format = 0;
        HRESULT hr = ::FindMediaType(type.c_str(), &format);
        if (SUCCEEDED(hr)) {
            WORD value = static_cast<WORD>(format);
            if (!mem_.WriteBytes(formatPtr, &value, 2)) return E_FAIL;
        }
        return hr;
    });
    regUrl(25, "FindMediaTypeClass",
           [this](U, U typePtr, U clsidPtr, U reserved) -> HRESULT {
        if (!typePtr || !clsidPtr) return E_INVALIDARG;
        std::string type = ReadAnsi(mem_, typePtr);
        CLSID clsid{};
        HRESULT hr = ::FindMediaTypeClass(nullptr, type.c_str(), &clsid,
                                          static_cast<DWORD>(reserved));
        if (SUCCEEDED(hr) && !mem_.WriteBytes(clsidPtr, &clsid, sizeof clsid))
            return E_FAIL;
        return hr;
    });
    regUrl(26, "FindMimeFromData",
           [this](U, U urlPtr, U bufferPtr, U size, U proposedPtr,
                  U flags, U mimePtr, U reserved) -> HRESULT {
        if (!mimePtr) return E_INVALIDARG;
        if (size > (1u << 20)) return E_INVALIDARG;
        std::wstring urlStr = urlPtr ? ReadWide(mem_, urlPtr) : std::wstring();
        std::wstring proposed = proposedPtr ? ReadWide(mem_, proposedPtr) : std::wstring();
        std::vector<BYTE> data(size);
        if (size && (!bufferPtr || !mem_.ReadBytes(bufferPtr, data.data(), size)))
            return E_INVALIDARG;
        LPWSTR hostMime = nullptr;
        HRESULT hr = ::FindMimeFromData(nullptr,
            urlPtr ? urlStr.c_str() : nullptr, size ? data.data() : nullptr,
            static_cast<DWORD>(size), proposedPtr ? proposed.c_str() : nullptr,
            static_cast<DWORD>(flags), &hostMime, static_cast<DWORD>(reserved));
        if (FAILED(hr)) {
            if (hostMime) CoTaskMemFree(hostMime);
            return hr;
        }
        if (!hostMime) return E_FAIL;
        U bytes = static_cast<U>((std::wcslen(hostMime) + 1) * sizeof(wchar_t));
        U guestStr = heap_.Alloc(bytes);
        if (!guestStr || !mem_.WriteBytes(guestStr, hostMime, bytes) ||
            !mem_.WriteBytes(mimePtr, &guestStr, 4)) {
            if (guestStr) heap_.Free(guestStr);
            CoTaskMemFree(hostMime);
            return E_OUTOFMEMORY;
        }
        CoTaskMemFree(hostMime);
        return S_OK;
    });
    regUrl(27, "GetClassFileOrMime",
           [this](U, U filenamePtr, U bufferPtr, U size, U mimePtr,
                  U reserved, U clsidPtr) -> HRESULT {
        if (!clsidPtr) return E_INVALIDARG;
        if (size > (1u << 20)) return E_INVALIDARG;
        std::wstring filename = filenamePtr ? ReadWide(mem_, filenamePtr) : std::wstring();
        std::wstring mime = mimePtr ? ReadWide(mem_, mimePtr) : std::wstring();
        std::vector<BYTE> data(size);
        if (size && (!bufferPtr || !mem_.ReadBytes(bufferPtr, data.data(), size)))
            return E_INVALIDARG;
        CLSID clsid{};
        HRESULT hr = ::GetClassFileOrMime(nullptr,
            filenamePtr ? filename.c_str() : nullptr,
            size ? data.data() : nullptr, static_cast<DWORD>(size),
            mimePtr ? mime.c_str() : nullptr, static_cast<DWORD>(reserved), &clsid);
        if (SUCCEEDED(hr) && !mem_.WriteBytes(clsidPtr, &clsid, sizeof clsid))
            return E_FAIL;
        return hr;
    });
    regUrl(28, "GetClassURL", [this](U urlPtr, U clsidPtr) -> HRESULT {
        if (!urlPtr || !clsidPtr) return E_INVALIDARG;
        std::wstring u = ReadWide(mem_, urlPtr);
        CLSID clsid{};
        HRESULT hr = ::GetClassURL(u.c_str(), &clsid);
        if (SUCCEEDED(hr) && !mem_.WriteBytes(clsidPtr, &clsid, sizeof clsid))
            return E_FAIL;
        return hr;
    });
    regUrl(29, "GetMarkOfTheWeb", ni4);
    regUrl(30, "IsAsyncMoniker", ni1);
    regUrl(31, "IsValidURL", [this](U, U urlPtr, U reserved) -> HRESULT {
        if (!urlPtr) return E_INVALIDARG;
        std::wstring u = ReadWide(mem_, urlPtr);
        return ::IsValidURL(nullptr, u.c_str(), static_cast<DWORD>(reserved));
    });
    regUrl(32, "MkParseDisplayNameEx", ni4);
    regUrl(33, "ObtainUserAgentString",
           [this](U option, U bufferPtr, U sizePtr) -> HRESULT {
        if (!sizePtr) return E_INVALIDARG;
        DWORD size = 0;
        if (!mem_.ReadBytes(sizePtr, &size, 4)) return E_INVALIDARG;
        if (!size) size = 1;
        std::vector<char> buf(size, 0);
        DWORD actual = size;
        HRESULT hr = ::ObtainUserAgentString(static_cast<DWORD>(option),
                                             bufferPtr ? buf.data() : nullptr, &actual);
        if (SUCCEEDED(hr)) {
            if (bufferPtr)
                mem_.WriteBytes(bufferPtr, buf.data(), std::min<size_t>(size, actual));
            mem_.WriteBytes(sizePtr, &actual, 4);
        }
        return hr;
    });
    regUrl(34, "RegisterBindStatusCallback", ni4);
    regUrl(35, "RegisterFormatEnumerator", ni3);
    regUrl(36, "RegisterMediaTypeClass", ni5);
    regUrl(37, "RegisterMediaTypes", register_media_types(false));
    regUrl(38, "ReleaseBindInfo", [](U) {});
    regUrl(39, "RevokeBindStatusCallback", ni2);
    regUrl(40, "RevokeFormatEnumerator", ni2);
    regUrl(41, "URLDownloadToCacheFileA", download_cache(false));
    regUrl(42, "URLDownloadToCacheFileW", download_cache(true));
    regUrl(43, "URLDownloadToFileA", download_to_file(false));
    regUrl(44, "URLDownloadToFileW", download_to_file(true));
    regUrl(45, "URLOpenBlockingStreamA", ni5);
    regUrl(46, "URLOpenBlockingStreamW", ni5);
    regUrl(47, "URLOpenPullStreamA", ni4);
    regUrl(48, "URLOpenPullStreamW", ni4);
    regUrl(49, "URLOpenStreamA", ni4);
    regUrl(50, "URLOpenStreamW", ni4);
    regUrl(51, "UrlMkBuildVersion", []() -> U { return 6u; });
    regUrl(52, "UrlMkGetSessionOption",
           [this](U option, U bufferPtr, U size, U lengthPtr, U reserved) -> HRESULT {
        size_t cap = std::min<size_t>(size, 65536);
        std::vector<BYTE> buf(cap ? cap : 1, 0);
        DWORD length = 0;
        HRESULT hr = ::UrlMkGetSessionOption(static_cast<DWORD>(option),
            buf.data(), static_cast<DWORD>(cap), &length, static_cast<DWORD>(reserved));
        if (SUCCEEDED(hr)) {
            if (bufferPtr && cap)
                mem_.WriteBytes(bufferPtr, buf.data(), std::min<size_t>(cap, length ? length : cap));
            if (lengthPtr) mem_.WriteBytes(lengthPtr, &length, 4);
        }
        return hr;
    });
    regUrl(53, "UrlMkSetSessionOption",
           [this](U option, U bufferPtr, U size, U reserved) -> HRESULT {
        if (size > (1u << 20)) return E_INVALIDARG;
        std::vector<BYTE> buf(size);
        if (size && (!bufferPtr || !mem_.ReadBytes(bufferPtr, buf.data(), size)))
            return E_INVALIDARG;
        return ::UrlMkSetSessionOption(static_cast<DWORD>(option),
            size ? buf.data() : nullptr, static_cast<DWORD>(size),
            static_cast<DWORD>(reserved));
    });
    regUrl(0, "RegisterMediaTypesW", register_media_types(true));

    auto regComm = [this, commdlg](uint16_t ord, const char* name, auto fn) {
        if (commdlg) loader_.RegisterFunction(commdlg, ord, name, BindApi(std::move(fn)));
    };

    auto choose_color = [this](U ccPtr) -> U {
        if (!ccPtr) return 0;
        struct ChooseColor32 {
            U lStructSize, hwndOwner, hInstance, rgbResult, lpCustColors;
            U Flags, lCustData, lpfnHook, lpTemplateName;
        };
        static_assert(sizeof(ChooseColor32) == 36);
        ChooseColor32 cc{};
        if (!mem_.ReadBytes(ccPtr, &cc, sizeof cc)) return 0;
        if (cc.lStructSize < sizeof(ChooseColor32)) return 0;
        COLORREF custom[16]{};
        if (cc.lpCustColors &&
            !mem_.ReadBytes(cc.lpCustColors, custom, sizeof custom)) return 0;
        CHOOSECOLORW hostCc{};
        hostCc.lStructSize = sizeof(hostCc);
        hostCc.hwndOwner = nullptr;
        hostCc.hInstance = nullptr;
        hostCc.rgbResult = cc.rgbResult;
        hostCc.lpCustColors = custom;
        hostCc.Flags = cc.Flags &
            ~(CC_ENABLEHOOK | CC_ENABLETEMPLATE | CC_ENABLETEMPLATEHANDLE);
        hostCc.lCustData = cc.lCustData;
        hostCc.lpfnHook = nullptr;
        hostCc.lpTemplateName = nullptr;
        BOOL ok = ::ChooseColorW(&hostCc);
        if (ok) {
            cc.rgbResult = hostCc.rgbResult;
            if (!mem_.WriteBytes(ccPtr, &cc, sizeof cc)) return 0;
            if (cc.lpCustColors)
                mem_.WriteBytes(cc.lpCustColors, custom, sizeof custom);
        }
        return ok ? 1u : 0u;
    };
    regComm(1, "ChooseColor", choose_color);
    regComm(0, "ChooseColorW", choose_color);

    auto choose_font = [this](U cfPtr) -> U {
        if (!cfPtr) return 0;
        struct ChooseFont32 {
            U lStructSize, hwndOwner, hDC, lpLogFont;
            int32_t iPointSize;
            U Flags, rgbColors, lCustData, lpfnHook, lpTemplateName;
            U hInstance, lpszStyle;
            WORD nFontType;
            WORD missingAlignment;
            int32_t nSizeMin, nSizeMax;
        };
        static_assert(sizeof(ChooseFont32) == 60);
        ChooseFont32 cf{};
        if (!mem_.ReadBytes(cfPtr, &cf, sizeof cf)) return 0;
        if (cf.lStructSize < sizeof(ChooseFont32)) return 0;
        LOGFONTW logFont{};
        bool hasLogFont = false;
        if (cf.lpLogFont) {
            if (!mem_.ReadBytes(cf.lpLogFont, &logFont, sizeof logFont)) return 0;
            hasLogFont = true;
        }
        CHOOSEFONTW hostCf{};
        hostCf.lStructSize = sizeof(hostCf);
        hostCf.hwndOwner = nullptr;
        hostCf.hDC = nullptr;
        hostCf.lpLogFont = hasLogFont ? &logFont : nullptr;
        hostCf.iPointSize = cf.iPointSize;
        hostCf.Flags = cf.Flags &
            ~(CF_ENABLEHOOK | CF_ENABLETEMPLATE | CF_ENABLETEMPLATEHANDLE);
        if ((hostCf.Flags & (CF_SCREENFONTS | CF_PRINTERFONTS)) == 0)
            hostCf.Flags |= CF_SCREENFONTS;
        hostCf.rgbColors = cf.rgbColors;
        hostCf.lCustData = cf.lCustData;
        hostCf.lpfnHook = nullptr;
        hostCf.lpTemplateName = nullptr;
        hostCf.hInstance = nullptr;
        hostCf.lpszStyle = nullptr;
        hostCf.nFontType = cf.nFontType;
        hostCf.nSizeMin = cf.nSizeMin;
        hostCf.nSizeMax = cf.nSizeMax;
        BOOL ok = ::ChooseFontW(&hostCf);
        if (ok) {
            cf.iPointSize = hostCf.iPointSize;
            cf.rgbColors = hostCf.rgbColors;
            cf.nFontType = hostCf.nFontType;
            cf.nSizeMin = hostCf.nSizeMin;
            cf.nSizeMax = hostCf.nSizeMax;
            constexpr DWORD kOutputFlags = CF_NOFACESEL | CF_NOSTYLESEL | CF_NOSIZESEL;
            cf.Flags = (cf.Flags & ~static_cast<U>(kOutputFlags)) |
                       (hostCf.Flags & static_cast<U>(kOutputFlags));
            if (!mem_.WriteBytes(cfPtr, &cf, sizeof cf)) return 0;
            if (hasLogFont && !mem_.WriteBytes(cf.lpLogFont, &logFont, sizeof logFont))
                return 0;
        }
        return ok ? 1u : 0u;
    };
    regComm(2, "ChooseFontW", choose_font);

    auto page_setup = [this](U psdPtr) -> U {
        if (!psdPtr) return 0;
        struct PageSetup32 {
            U lStructSize, hwndOwner, hDevMode, hDevNames, Flags;
            POINT ptPaperSize;
            RECT rtMinMargin;
            RECT rtMargin;
            U hInstance, lCustData, lpfnPageSetupHook, lpfnPagePaintHook;
            U lpPageSetupTemplateName, hPageSetupTemplate;
        };
        static_assert(sizeof(PageSetup32) == 84);
        PageSetup32 g{};
        if (!mem_.ReadBytes(psdPtr, &g, sizeof g)) return 0;
        if (g.lStructSize < offsetof(PageSetup32, hInstance)) return 0;
        PAGESETUPDLGW hostPs{};
        hostPs.lStructSize = sizeof(hostPs);
        hostPs.hwndOwner = nullptr;
        hostPs.hDevMode = reinterpret_cast<HGLOBAL>(static_cast<uintptr_t>(g.hDevMode));
        hostPs.hDevNames = reinterpret_cast<HGLOBAL>(static_cast<uintptr_t>(g.hDevNames));
        hostPs.Flags = g.Flags & ~(
            PSD_ENABLEPAGESETUPHOOK | PSD_ENABLEPAGEPAINTHOOK |
            PSD_ENABLEPAGESETUPTEMPLATE | PSD_ENABLEPAGESETUPTEMPLATEHANDLE);
        hostPs.ptPaperSize = g.ptPaperSize;
        hostPs.rtMinMargin = g.rtMinMargin;
        hostPs.rtMargin = g.rtMargin;
        hostPs.hInstance = nullptr;
        hostPs.lCustData = g.lCustData;
        hostPs.lpfnPageSetupHook = nullptr;
        hostPs.lpfnPagePaintHook = nullptr;
        hostPs.lpPageSetupTemplateName = nullptr;
        hostPs.hPageSetupTemplate = nullptr;
        BOOL ok = ::PageSetupDlgW(&hostPs);
        g.hDevMode = static_cast<U>(reinterpret_cast<uintptr_t>(hostPs.hDevMode));
        g.hDevNames = static_cast<U>(reinterpret_cast<uintptr_t>(hostPs.hDevNames));
        if (ok) {
            g.Flags = hostPs.Flags;
            g.ptPaperSize = hostPs.ptPaperSize;
            g.rtMinMargin = hostPs.rtMinMargin;
            g.rtMargin = hostPs.rtMargin;
        }
        if (!mem_.WriteBytes(psdPtr, &g, sizeof g)) return 0;
        return ok ? 1u : 0u;
    };
    regComm(4, "PageSetupDlgW", page_setup);

    auto print_dlg = [this](U pdPtr) -> U {
        if (!pdPtr) return 0;
        U cb = 0;
        if (!mem_.ReadBytes(pdPtr, &cb, 4)) return 0;
        auto getU = [](const std::vector<BYTE>& b, size_t off) {
            U v = 0;
            if (off + 4 <= b.size()) std::memcpy(&v, b.data() + off, 4);
            return v;
        };
        auto putU = [](std::vector<BYTE>& b, size_t off, U v) {
            if (off + 4 <= b.size()) std::memcpy(b.data() + off, &v, 4);
        };
        auto getW = [](const std::vector<BYTE>& b, size_t off) {
            WORD v = 0;
            if (off + 2 <= b.size()) std::memcpy(&v, b.data() + off, 2);
            return v;
        };
        auto putW = [](std::vector<BYTE>& b, size_t off, WORD v) {
            if (off + 2 <= b.size()) std::memcpy(b.data() + off, &v, 2);
        };
        if (cb == 68) {
            struct WcePrint32 {
                U cbStruct, hwndOwner, hdc, dwFlags;
                RECT rcMinMargin;
                RECT rcMargin;
                U hinst, lCustData, pfnPrintHook, pszPrintTemplateName;
                U hglbPrintTemplateResource;
            };
            static_assert(sizeof(WcePrint32) == 68);
            WcePrint32 g{};
            if (!mem_.ReadBytes(pdPtr, &g, sizeof g)) return 0;
            PRINTDLGW hostPd{};
            hostPd.lStructSize = sizeof(hostPd);
            hostPd.hwndOwner = nullptr;
            hostPd.Flags = PD_RETURNDC | PD_NOPAGENUMS;
            if ((g.dwFlags & 0x00000002u) != 0) hostPd.Flags |= PD_SELECTION;
            else hostPd.Flags |= PD_NOSELECTION;
            hostPd.nMinPage = 1;
            hostPd.nMaxPage = 0xFFFF;
            hostPd.nCopies = 1;
            BOOL ok = ::PrintDlgW(&hostPd);
            if (hostPd.hDevMode) GlobalFree(hostPd.hDevMode);
            if (hostPd.hDevNames) GlobalFree(hostPd.hDevNames);
            if (ok) {
                g.hdc = static_cast<U>(reinterpret_cast<uintptr_t>(hostPd.hDC));
                if (!mem_.WriteBytes(pdPtr, &g, sizeof g)) return 0;
            }
            return ok ? 1u : 0u;
        }
        if (cb == 66) {
            std::vector<BYTE> b(66);
            if (!mem_.ReadBytes(pdPtr, b.data(), b.size())) return 0;
            PRINTDLGW hostPd{};
            hostPd.lStructSize = sizeof(hostPd);
            hostPd.hwndOwner = nullptr;
            hostPd.hDevMode = reinterpret_cast<HGLOBAL>(static_cast<uintptr_t>(getU(b, 8)));
            hostPd.hDevNames = reinterpret_cast<HGLOBAL>(static_cast<uintptr_t>(getU(b, 12)));
            hostPd.hDC = reinterpret_cast<HDC>(static_cast<uintptr_t>(getU(b, 16)));
            hostPd.Flags = getU(b, 20) & ~static_cast<U>(
                PD_ENABLEPRINTHOOK | PD_ENABLESETUPHOOK |
                PD_ENABLEPRINTTEMPLATE | PD_ENABLESETUPTEMPLATE |
                PD_ENABLEPRINTTEMPLATEHANDLE | PD_ENABLESETUPTEMPLATEHANDLE);
            hostPd.nFromPage = getW(b, 24);
            hostPd.nToPage = getW(b, 26);
            hostPd.nMinPage = getW(b, 28);
            hostPd.nMaxPage = getW(b, 30);
            hostPd.nCopies = getW(b, 32);
            hostPd.hInstance = nullptr;
            hostPd.lCustData = getU(b, 38);
            hostPd.lpfnPrintHook = nullptr;
            hostPd.lpfnSetupHook = nullptr;
            hostPd.lpPrintTemplateName = nullptr;
            hostPd.lpSetupTemplateName = nullptr;
            hostPd.hPrintTemplate = nullptr;
            hostPd.hSetupTemplate = nullptr;
            BOOL ok = ::PrintDlgW(&hostPd);
            putU(b, 8, static_cast<U>(reinterpret_cast<uintptr_t>(hostPd.hDevMode)));
            putU(b, 12, static_cast<U>(reinterpret_cast<uintptr_t>(hostPd.hDevNames)));
            if (ok) {
                putU(b, 16, static_cast<U>(reinterpret_cast<uintptr_t>(hostPd.hDC)));
                putU(b, 20, hostPd.Flags);
                putW(b, 24, hostPd.nFromPage);
                putW(b, 26, hostPd.nToPage);
                putW(b, 28, hostPd.nMinPage);
                putW(b, 30, hostPd.nMaxPage);
                putW(b, 32, hostPd.nCopies);
            }
            if (!mem_.WriteBytes(pdPtr, b.data(), b.size())) return 0;
            return ok ? 1u : 0u;
        }
        return 0;
    };
    regComm(5, "PrintDlg", print_dlg);
    regComm(0, "PrintDlgW", print_dlg);
}

} // namespace wcecl
