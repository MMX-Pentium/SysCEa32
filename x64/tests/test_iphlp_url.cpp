#include "minimal_hle.h"
#include <windows.h>
#include <urlmon.h>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cwchar>
#include <vector>

using namespace wcecl;
using U = uint32_t;

#define CHECK(expr)                                                                                          \
    do {                                                                                                     \
        if (!(expr)) {                                                                                       \
            std::fprintf(stderr, "line %d: %s\n", __LINE__, #expr);                                          \
            std::abort();                                                                                    \
        }                                                                                                    \
    } while (false)

int main() {
    MinimalHle hle;
    hle.SetWindowMode(true, std::make_pair(320, 240));
    auto& mem = hle.Memory();
    auto& loader = hle.Loader();
    GuestCpu cpu(mem);
    loader.Bind(cpu);
    const U base = mem.Allocate(0x400000, kRead | kWrite | kExec);
    CHECK(base);
    cpu.SetTlsBase(base + 0x1000);
    cpu.Regs()[13] = base + 0x400000;
    loader.EnableTrace();

    const U ip = loader.FindModule(L"iphlpapi.dll");
    const U url = loader.FindModule(L"urlmon.dll");
    const U commdlg = loader.FindModule(L"commdlg.dll");
    CHECK(ip && url && commdlg);
    CHECK(loader.GetProcAddress(ip, 1) && loader.GetProcAddress(ip, 16) &&
          loader.GetProcAddress(ip, 62));
    CHECK(loader.GetProcAddress(url, 1) && loader.GetProcAddress(url, 53));

    const U work = base + 0x10000;
    const U nameVa = base + 0xF000;
    auto resolve = [&](U mod, const char* name) {
        CHECK(mem.WriteBytes(nameVa, name, std::strlen(name) + 1));
        U entry = loader.GetProcAddressA(mod, nameVa);
        CHECK(entry != 0);
        return entry;
    };
    auto call = [&](U entry, std::vector<U> args) {
        U lo = 0, hi = 0;
        CHECK(entry != 0);
        CHECK(cpu.CallGuest(entry, args, &lo, &hi) == StopReason::ReturnSentinel);
        return lo;
    };
    auto readU = [&](U addr) {
        U value = 0;
        CHECK(mem.ReadBytes(addr, &value, 4));
        return value;
    };
    auto writeU = [&](U addr, U value) { CHECK(mem.WriteBytes(addr, &value, 4)); };
    auto writeWide = [&](U addr, const wchar_t* text) {
        CHECK(mem.WriteBytes(addr, text, (std::wcslen(text) + 1) * sizeof(wchar_t)));
    };
    auto writeAnsi = [&](U addr, const char* text) {
        CHECK(mem.WriteBytes(addr, text, std::strlen(text) + 1));
    };
    auto succeeded = [](U value) { return static_cast<int32_t>(value) >= 0; };

    const char* ip_names[] = {
        "AddIPAddress", "AllocateAndGetIfTableFromStack",
        "AllocateAndGetIpAddrTableFromStack", "CreateIpForwardEntry", "CreateIpNetEntry",
        "CreateProxyArpEntry", "DeleteIPAddress", "DeleteIpForwardEntry",
        "DeleteIpNetEntry", "DeleteProxyArpEntry", "EnableRouter", "FlushIpNetTable",
        "GetAdapterIndex", "GetAdapterOrderMap", "GetAdaptersAddresses", "GetAdaptersInfo",
        "GetBestInterface", "GetBestInterfaceEx", "GetBestRoute", "GetFriendlyIfIndex",
        "GetIcmpStatistics", "GetIcmpStatisticsEx", "GetIfEntry", "GetIfTable",
        "GetInterfaceInfo", "GetIpAddrTable", "GetIpForwardTable", "GetIpNetTable",
        "GetIpStatistics", "GetIpStatisticsEx", "GetNetworkParams", "GetNumberOfInterfaces",
        "GetPerAdapterInfo", "GetRTTAndHopCount", "GetTcpStatistics",
        "GetTcpStatisticsEx", "GetTcpTable", "GetUdpStatistics", "GetUdpStatisticsEx",
        "GetUdpTable", "GetUniDirectionalAdapterInfo", "Icmp6CreateFile",
        "Icmp6ParseReplies", "Icmp6SendEcho2", "IcmpCloseHandle", "IcmpCreateFile",
        "IcmpParseReplies", "IcmpSendEcho", "IcmpSendEcho2", "IpReleaseAddress",
        "IpRenewAddress", "IsLocalAddress", "NotifyAddrChange", "NotifyRouteChange",
        "SendARP", "SetIfEntry", "SetIpForwardEntry", "SetIpNetEntry", "SetIpStatistics",
        "SetIpTTL", "SetTcpEntry", "UnenableRouter", "DllEntry"};
    for (const char* name : ip_names) (void)resolve(ip, name);

    const char* url_names[] = {
        "AsyncGetClassBits", "AsyncInstallDistributionUnit", "BindAsyncMoniker",
        "CoGetClassObjectFromURL", "CoInternetCombineUrl", "CoInternetCompareUrl",
        "CoInternetCreateSecurityManager", "CoInternetCreateZoneManager",
        "CoInternetGetProtocolFlags", "CoInternetGetSecurityUrl",
        "CoInternetGetSession", "CoInternetParseUrl", "CoInternetQueryInfo",
        "CompareSecurityIds", "CopyBindInfo", "CopyStgMedium", "CreateAsyncBindCtx",
        "CreateAsyncBindCtxEx", "CreateFormatEnumerator", "CreateURLMoniker",
        "CreateURLMonikerEx", "DllCanUnloadNow", "DllGetClassObject", "FindMediaType",
        "FindMediaTypeClass", "FindMimeFromData", "GetClassFileOrMime", "GetClassURL",
        "GetMarkOfTheWeb", "IsAsyncMoniker", "IsValidURL", "MkParseDisplayNameEx",
        "ObtainUserAgentString", "RegisterBindStatusCallback", "RegisterFormatEnumerator",
        "RegisterMediaTypeClass", "RegisterMediaTypes", "ReleaseBindInfo",
        "RevokeBindStatusCallback", "RevokeFormatEnumerator", "URLDownloadToCacheFileA",
        "URLDownloadToCacheFileW", "URLDownloadToFileA", "URLDownloadToFileW",
        "URLOpenBlockingStreamA", "URLOpenBlockingStreamW", "URLOpenPullStreamA",
        "URLOpenPullStreamW", "URLOpenStreamA", "URLOpenStreamW", "UrlMkBuildVersion",
        "UrlMkGetSessionOption", "UrlMkSetSessionOption", "RegisterMediaTypesW"};
    for (const char* name : url_names) (void)resolve(url, name);

    const char* commdlg_names[] = {
        "ChooseColor", "ChooseColorW", "ChooseFontW", "PageSetupDlgW", "PrintDlg", "PrintDlgW"};
    for (const char* name : commdlg_names) (void)resolve(commdlg, name);

    // iphlpapi.dll: FIXED_INFO, IP_ADAPTER_INFO, tables, stats, ICMP handles.
    U sizePtr = work + 0x10;
    const U entryNumberOfIf = resolve(ip, "GetNumberOfInterfaces");
    writeU(sizePtr, 0);
    CHECK(call(entryNumberOfIf, {sizePtr}) == NO_ERROR);
    CHECK(readU(sizePtr) > 0);

    const U entryNet = resolve(ip, "GetNetworkParams");
    writeU(sizePtr, 0);
    U rc = call(entryNet, {0, sizePtr});
    CHECK(rc == ERROR_BUFFER_OVERFLOW);
    U need = readU(sizePtr);
    CHECK(need >= 584 && need < 0x10000);
    const U netBuf = work + 0x100;
    writeU(sizePtr, need);
    CHECK(call(entryNet, {netBuf, sizePtr}) == NO_ERROR);
    U fixedDns = readU(netBuf + 264);
    U fixedEmbeddedNext = readU(netBuf + 268);
    CHECK(fixedDns == 0 || (fixedDns >= netBuf && fixedDns < netBuf + need));
    CHECK(fixedEmbeddedNext == 0 ||
          (fixedEmbeddedNext >= netBuf && fixedEmbeddedNext < netBuf + need));

    const U entryAdapters = resolve(ip, "GetAdaptersInfo");
    writeU(sizePtr, 0);
    rc = call(entryAdapters, {0, sizePtr});
    if (rc == ERROR_BUFFER_OVERFLOW) {
        U adapterNeed = readU(sizePtr);
        CHECK(adapterNeed >= 640 && adapterNeed < 0x100000);
        const U adapterBuf = work + 0x1000;
        writeU(sizePtr, adapterNeed);
        rc = call(entryAdapters, {adapterBuf, sizePtr});
        CHECK(rc == NO_ERROR || rc == ERROR_NO_DATA);
        if (rc == NO_ERROR) {
            U next = readU(adapterBuf);
            CHECK(next == 0 || (next >= adapterBuf && next < adapterBuf + adapterNeed));
            U cur = readU(adapterBuf + 424);
            CHECK(cur == 0 || (cur >= adapterBuf && cur < adapterBuf + adapterNeed));
        }
    } else {
        CHECK(rc == ERROR_NO_DATA);
    }

    auto testTable = [&](const char* name, U rowSize) {
        U entry = resolve(ip, name);
        U tableBuf = work + 0x2000;
        writeU(sizePtr, 0);
        U tableRc = call(entry, {0, sizePtr, 0});
        if (tableRc == ERROR_NO_DATA) return;
        CHECK(tableRc == ERROR_INSUFFICIENT_BUFFER || tableRc == ERROR_MORE_DATA);
        U tableNeed = readU(sizePtr);
        CHECK(tableNeed >= 4 && tableNeed < 0x200000);
        writeU(sizePtr, tableNeed);
        tableRc = call(entry, {tableBuf, sizePtr, 0});
        CHECK(tableRc == NO_ERROR || tableRc == ERROR_NO_DATA);
        if (tableRc == NO_ERROR) {
            U count = readU(tableBuf);
            CHECK(static_cast<uint64_t>(4) + static_cast<uint64_t>(count) * rowSize <= tableNeed);
        }
    };
    testTable("GetIfTable", 860);
    testTable("GetIpAddrTable", 24);
    testTable("GetIpForwardTable", 56);
    testTable("GetIpNetTable", 24);
    testTable("GetTcpTable", 20);
    testTable("GetUdpTable", 8);

    const U ifEntry = resolve(ip, "GetIfTable");
    writeU(sizePtr, 0);
    CHECK(call(ifEntry, {0, sizePtr, 0}) == ERROR_INSUFFICIENT_BUFFER);
    U ifNeed = readU(sizePtr);
    const U ifBuf = work + 0x2000;
    writeU(sizePtr, ifNeed);
    CHECK(call(ifEntry, {ifBuf, sizePtr, 0}) == NO_ERROR);
    if (readU(ifBuf) > 0) {
        U ifIndex = readU(ifBuf + 4 + 512);
        const U rowBuf = work + 0x4000;
        std::vector<BYTE> zeroRow(860, 0);
        CHECK(mem.WriteBytes(rowBuf, zeroRow.data(), zeroRow.size()));
        writeU(rowBuf + 512, ifIndex);
        CHECK(call(resolve(ip, "GetIfEntry"), {rowBuf}) == NO_ERROR);
        (void)call(resolve(ip, "GetFriendlyIfIndex"), {ifIndex});
    }

    const U statsBuf = work + 0x5000;
    CHECK(call(resolve(ip, "GetIpStatistics"), {statsBuf}) == NO_ERROR);
    CHECK(call(resolve(ip, "GetIpStatisticsEx"), {statsBuf, 2}) == NO_ERROR);
    CHECK(call(resolve(ip, "GetTcpStatistics"), {statsBuf}) == NO_ERROR);
    CHECK(call(resolve(ip, "GetTcpStatisticsEx"), {statsBuf, 2}) == NO_ERROR);
    CHECK(call(resolve(ip, "GetUdpStatistics"), {statsBuf}) == NO_ERROR);
    CHECK(call(resolve(ip, "GetUdpStatisticsEx"), {statsBuf, 2}) == NO_ERROR);
    CHECK(call(resolve(ip, "GetIcmpStatistics"), {statsBuf}) == NO_ERROR);
    CHECK(call(resolve(ip, "GetIcmpStatisticsEx"), {statsBuf, 2}) == NO_ERROR);

    writeU(sizePtr, 0);
    rc = call(resolve(ip, "GetInterfaceInfo"), {0, sizePtr});
    CHECK(rc == ERROR_INSUFFICIENT_BUFFER);
    U ifInfoNeed = readU(sizePtr);
    CHECK(ifInfoNeed >= 4);
    const U ifInfoBuf = work + 0x6000;
    writeU(sizePtr, ifInfoNeed);
    CHECK(call(resolve(ip, "GetInterfaceInfo"), {ifInfoBuf, sizePtr}) == NO_ERROR);
    U ifCount = readU(ifInfoBuf);
    CHECK(static_cast<uint64_t>(4) + static_cast<uint64_t>(ifCount) * 260 <= ifInfoNeed);

    writeU(sizePtr, 0);
    rc = call(resolve(ip, "GetAdaptersAddresses"), {0, 0, 0, 0, sizePtr});
    if (rc == ERROR_BUFFER_OVERFLOW) {
        U aaNeed = readU(sizePtr);
        CHECK(aaNeed >= 144 && aaNeed < 0x200000);
        const U aaBuf = work + 0x8000;
        writeU(sizePtr, aaNeed);
        rc = call(resolve(ip, "GetAdaptersAddresses"), {0, 0, 0, aaBuf, sizePtr});
        CHECK(rc == NO_ERROR || rc == ERROR_NO_DATA);
        if (rc == NO_ERROR) {
            U aaNext = readU(aaBuf + 8);
            CHECK(aaNext == 0 || (aaNext >= aaBuf && aaNext < aaBuf + aaNeed));
        }
    } else {
        CHECK(rc == ERROR_NO_DATA);
    }

    CHECK(call(resolve(ip, "GetAdapterOrderMap"), {}) != 0);
    writeU(work + 0x9000, 0);
    rc = call(resolve(ip, "GetBestInterface"), {0x0100007Fu, work + 0x9000});
    (void)rc;
    CHECK(call(resolve(ip, "IsLocalAddress"), {0x0100007Fu}) == 1);

    const U icmpHandle = call(resolve(ip, "IcmpCreateFile"), {});
    CHECK(icmpHandle != 0 && icmpHandle != UINT32_MAX);
    CHECK(call(resolve(ip, "IcmpSendEcho"),
              {0, 0x0100007Fu, 0, 0, 0, 0, 0, 0}) == 0);
    CHECK(call(resolve(ip, "IcmpCloseHandle"), {icmpHandle}) == 1);
    const U icmp6Handle = call(resolve(ip, "Icmp6CreateFile"), {});
    if (icmp6Handle != UINT32_MAX)
        CHECK(call(resolve(ip, "IcmpCloseHandle"), {icmp6Handle}) == 1);

    // urlmon.dll: offline string, MIME, media type, and option APIs.
    const U uaBuf = work + 0xA000;
    const U uaSize = work + 0xA400;
    writeU(uaSize, 256);
    U hr = call(resolve(url, "ObtainUserAgentString"), {0, uaBuf, uaSize});
    CHECK(succeeded(hr));
    char uaFirst = 0;
    CHECK(mem.ReadBytes(uaBuf, &uaFirst, 1) && uaFirst != 0);

    const U urlA = work + 0xA800;
    const U urlB = work + 0xAC00;
    writeWide(urlA, L"http://example.com/a/");
    writeWide(urlB, L"b");
    const U urlOut = work + 0xB000;
    const U urlLen = work + 0xB800;
    writeU(urlLen, 0);
    hr = call(resolve(url, "CoInternetCombineUrl"),
              {urlA, urlB, 0, urlOut, 256, urlLen, 0});
    CHECK(succeeded(hr));
    wchar_t combined[256]{};
    CHECK(mem.ReadBytes(urlOut, combined, sizeof combined));
    CHECK(combined[0] != 0);

    writeWide(urlB, L"http://example.com/a/");
    hr = call(resolve(url, "CoInternetCompareUrl"), {urlA, urlB, 0});
    CHECK(succeeded(hr));

    writeWide(urlA, L"http://example.com/");
    const U protoFlags = work + 0xC000;
    writeU(protoFlags, 0);
    hr = call(resolve(url, "CoInternetGetProtocolFlags"), {urlA, protoFlags, 0});
    CHECK(succeeded(hr) || hr == static_cast<U>(E_NOTIMPL));

    hr = call(resolve(url, "CoInternetParseUrl"),
              {urlA, static_cast<U>(PARSE_SCHEMA), 0, urlOut, 256, urlLen, 0});
    CHECK(succeeded(hr));
    writeWide(urlA, L"http://example.com/");
    hr = call(resolve(url, "IsValidURL"), {0, urlA, 0});
    CHECK(succeeded(hr));

    writeWide(urlA, L"text/html");
    const U mimeBuf = work + 0xC400;
    const U mimeOut = work + 0xD000;
    writeAnsi(mimeBuf, "<html><body>test</body></html>");
    writeU(mimeOut, 0);
    hr = call(resolve(url, "FindMimeFromData"),
              {0, 0, mimeBuf, 31, urlA, 0, mimeOut, 0});
    CHECK(succeeded(hr));
    U mimeGuest = readU(mimeOut);
    CHECK(mimeGuest != 0 && mimeGuest < 0x80000000u);
    wchar_t mimeText[64]{};
    CHECK(mem.ReadBytes(mimeGuest, mimeText, sizeof mimeText));
    CHECK(mimeText[0] != 0);

    const U typeArray = work + 0xD800;
    const U type1 = work + 0xD840;
    const U type2 = work + 0xD880;
    const U formats = work + 0xDA00;
    writeAnsi(type1, "application/x-wcecl-test");
    writeAnsi(type2, "text/x-wcecl-test");
    writeU(typeArray, type1);
    writeU(typeArray + 4, type2);
    hr = call(resolve(url, "RegisterMediaTypes"), {2, typeArray, formats});
    CHECK(succeeded(hr));

    const U wideArray = work + 0xDA40;
    const U wide1 = work + 0xDA80;
    const U wide2 = work + 0xDB00;
    writeWide(wide1, L"application/x-wcecl-wide");
    writeWide(wide2, L"text/x-wcecl-wide");
    writeU(wideArray, wide1);
    writeU(wideArray + 4, wide2);
    hr = call(resolve(url, "RegisterMediaTypesW"), {2, wideArray, formats});
    CHECK(succeeded(hr));
    CHECK(call(resolve(url, "UrlMkBuildVersion"), {}) != 0);
    CHECK(call(resolve(url, "DllCanUnloadNow"), {}) == static_cast<U>(S_FALSE));
    CHECK(call(resolve(url, "CreateURLMoniker"), {0, 0, 0}) == static_cast<U>(E_NOTIMPL));
    CHECK(call(resolve(url, "BindAsyncMoniker"), {0, 0, 0, 0, 0}) == static_cast<U>(E_NOTIMPL));

    // commdlg.dll: invalid/null dialog descriptors fail without opening UI.
    const U badColor = work + 0xE000;
    writeU(badColor, 0);
    CHECK(call(resolve(commdlg, "ChooseColor"), {0}) == 0);
    CHECK(call(resolve(commdlg, "ChooseColor"), {badColor}) == 0);
    CHECK(call(resolve(commdlg, "ChooseColorW"), {badColor}) == 0);
    CHECK(call(resolve(commdlg, "ChooseFontW"), {0}) == 0);
    CHECK(call(resolve(commdlg, "PageSetupDlgW"), {0}) == 0);
    const U badSetup = work + 0xE100;
    writeU(badSetup, 0);
    CHECK(call(resolve(commdlg, "PageSetupDlgW"), {badSetup}) == 0);
    CHECK(call(resolve(commdlg, "PrintDlg"), {0}) == 0);
    CHECK(call(resolve(commdlg, "PrintDlgW"), {0}) == 0);
    const U badPrint = work + 0xE200;
    writeU(badPrint, 0);
    CHECK(call(resolve(commdlg, "PrintDlg"), {badPrint}) == 0);

    CHECK(loader.UnimplSummary().empty());
    std::puts("test_iphlp_url: PASS");
    return 0;
}
