#include "minimal_hle.h"
#include "wce_vfs_x64.h"

#include <windows.h>
#include <commctrl.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cwchar>
#include <string>
#include <utility>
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

namespace {

struct TestDocListDesc {
    U dwStructSize;
    U hwndParent;
    U pszFolder;
    U pstrFilter;
    uint16_t wFilterIndex;
    uint16_t wId;
    U dwFlags;
};
static_assert(sizeof(TestDocListDesc) == 24);

struct TestConnInfo {
    U cbSize;
    U dwParams;
    U dwFlags;
    U dwPriority;
    U bExclusive;
    U bDisabled;
    GUID guidDestNet;
    U hWnd;
    U uMsg;
    U lParam;
    U ulMaxCost;
    U ulMinRcvBw;
    U ulMaxConnLatency;
};
static_assert(sizeof(TestConnInfo) == 64);

const char* const kShcoreNames[] = {
    "PathCompactPathW", "PathCompactSlashes", "PathFileExistsW", "PathFindExtensionW",
    "PathFindFileNameW", "PathFindRootDevice", "PathGetArgsW", "PathGetAssociation",
    "PathIsDatabase", "PathIsDirectoryW", "PathIsExe", "PathIsExtension", "PathIsGUID",
    "PathIsLink", "PathIsRemovableDevice", "PathIsSameDevice", "PathIsURLW",
    "PathIsValidFileName", "PathIsValidPath", "PathMakePrettyW", "PathMakeUniqueName",
    "PathMakeUniqueNameEx", "PathMatchSpecW", "PathRemoveArgsW", "PathRemoveBlanksW",
    "PathRemoveExtensionW", "PathRemoveFileSpecW", "PathRemoveQuotes",
    "PathRemoveQuotesAndArgs", "PathRemoveTrailingSlashes", "PathStripPathW",
    "PathCompactPath", "PathFileExists", "PathFindExtension", "PathFindFileName",
    "PathGetArgs", "PathIsDirectory", "PathIsURL", "PathMakePretty", "PathMatchSpec",
    "PathRemoveArgs", "PathRemoveBlanks", "PathRemoveExtension", "PathRemoveFileSpec",
    "PathStripPath",
};

struct ExportCheck {
    uint16_t ordinal;
    const char* name;
};
const ExportCheck kCellcoreExports[] = {
    {1, "SimInitialize"}, {2, "SimDeinitialize"}, {3, "SimGetDevCaps"},
    {4, "SimReadPhonebookEntry"}, {5, "SimGetPhonebookStatus"}, {6, "SimWritePhonebookEntry"},
    {7, "SimDeletePhonebookEntry"}, {8, "SimGetPhoneLockedState"}, {9, "SimUnlockPhone"},
    {10, "SimGetLockingStatus"}, {11, "SimSetLockingStatus"}, {12, "SimChangeLockingPassword"},
    {13, "SimGetSmsStorageStatus"}, {14, "SimReadMessage"}, {15, "SimWriteMessage"},
    {16, "SimDeleteMessage"}, {17, "SimReadRecord"}, {18, "SimWriteRecord"},
    {19, "SimGetRecordInfo"}, {20, "SimReadRILMessage"}, {21, "SimGetIMSI"},
    {40, "lineGetCallBarringCaps"}, {41, "lineGetCallBarringState"},
    {42, "lineGetCallWaitingCaps"}, {43, "lineGetCallWaitingState"},
    {44, "lineGetCurrentHSCSDStatus"}, {45, "lineGetCurrentOperator"},
    {46, "lineGetEquipmentState"}, {47, "lineGetGeneralInfo"}, {48, "lineGetGPRSClass"},
    {49, "lineGetHSCSDCaps"}, {50, "lineGetHSCSDState"}, {51, "lineGetMuteState"},
    {52, "lineGetNumberCalls"}, {53, "lineGetOperatorStatus"}, {54, "lineGetRadioPresence"},
    {55, "lineGetRegisterStatus"}, {56, "lineGetSendCallerIDState"}, {57, "lineGetUSSD"},
    {58, "lineRegister"}, {59, "lineSendUSSD"}, {60, "lineSetCallBarringPassword"},
    {61, "lineSetCallBarringState"}, {62, "lineSetCallWaitingState"},
    {63, "lineSetEquipmentState"}, {64, "lineSetGPRSClass"}, {65, "lineSetHSCSDState"},
    {66, "lineSetMuteState"}, {67, "lineSetPreferredOperator"},
    {68, "lineSetSendCallerIDState"}, {69, "lineUnregister"}, {70, "lineGetCurrentAddressID"},
    {71, "lineSetCurrentAddressID"}, {75, "lineGetCurrentSystemType"}, {100, "lineManageCalls"},
    {110, "tapiRequestMakeCallW"}, {120, "ConnMgrEstablishConnection"},
    {121, "ConnMgrConnectionStatus"}, {122, "ConnMgrReleaseConnection"},
    {123, "ConnMgrSetConnectionPriority"}, {124, "ConnMgrProviderMessage"},
    {125, "ConnMgrEnumDestinations"}, {126, "ConnMgrRegisterScheduledConnection"},
    {127, "ConnMgrUnregisterScheduledConnection"}, {128, "ConnMgrMapURL"},
    {129, "ConnMgrApiReadyEvent"}, {130, "ConnMgrEstablishConnectionSync"},
    {131, "ConnMgrQueryDetailedStatus"}, {132, "ConnMgrRegisterForStatusChangeNotification"},
    {133, "ConnMgrMapConRef"}, {150, "SetRadioState"}, {160, "ExecuteDialString"},
    {161, "ValidateAPIPermission"}, {162, "CfgUtilCreateCharacteristic"},
    {163, "CfgUtilCreateParm"}, {164, "XMLHGetBstrVarFromAttr"},
    {165, "XMLHGetStringAttributeVal"}, {166, "XMLHGetIntAttributeVal"},
    {167, "XMLHGetBooleanAttributeVal"}, {168, "XMLHGetTranslatedAttributeVal"},
    {169, "XMLHGetCommaSeperatedIntAttributeVal"}, {170, "XMLHGetRectAttributeVal"},
    {171, "XMLHGetCOLORREFAttributeVal"}, {172, "XMLHGetElementText"},
    {173, "XMLHGetSearchElementText"}, {174, "XMLHSkipXMLProlog"},
    {175, "XMLHGetCLSIDAttributeVal"}, {176, "XMLHGetIDValueList"},
    {177, "XMLHChangeTagName"}, {178, "XMLHDeleteNodeListFromDoc"},
    {179, "XMLHDeleteNodeFromDoc"}, {180, "XMLHDeleteAttributesWithExclusions"},
    {183, "XMLHGetOwnerDoc"}, {184, "XMLHCreateChildElement"}, {185, "XMLHSetTextAttribute"},
    {186, "XMLHInsertChildNodeByPosition"}, {187, "XMLHGetParentPosition"},
    {188, "XMLHPrintNode"}, {189, "XMLHChangeTagNameEx"}, {190, "IsAlwaysOnConnection"},
    {191, "IsSuspendResumeConnection"},
};

}  // namespace

int main() {
    MinimalHle hle;
    hle.SetWindowMode(true, std::make_pair(320, 240));

    auto& mem = hle.Memory();
    auto& loader = hle.Loader();
    GuestCpu cpu(mem);
    loader.Bind(cpu);
    const U base = mem.Allocate(0x20000, kRead | kWrite | kExec);
    CHECK(base);
    cpu.SetTlsBase(base + 4096);
    cpu.Regs()[13] = base + 0x20000;
    loader.EnableTrace();

    const U shcore = loader.FindModule(L"shcore.dll");
    const U doclist = loader.FindModule(L"doclist.dll");
    const U cellcore = loader.FindModule(L"cellcore.dll");
    CHECK(shcore && doclist && cellcore);

    auto run = [&](U entry, std::vector<U> args) {
        CHECK(entry != 0);
        U lo{}, hi{};
        CHECK(cpu.CallGuest(entry, args, &lo, &hi) == StopReason::ReturnSentinel);
        return lo;
    };
    auto write = [&](U p, const auto& data) { CHECK(mem.WriteBytes(p, &data, sizeof data)); };
    auto wput = [&](U p, const wchar_t* s) {
        CHECK(mem.WriteBytes(p, s, (std::wcslen(s) + 1) * sizeof(wchar_t)));
    };
    auto read32 = [&](U p) {
        U v{};
        CHECK(mem.ReadBytes(p, &v, sizeof v));
        return v;
    };
    auto sh = [&](U ord, std::vector<U> args) {
        return run(loader.GetProcAddress(shcore, ord), args);
    };
    auto nameCall = [&](U module, const char* name, std::vector<U> args) {
        const U nva = base + 0xF000;
        CHECK(mem.WriteBytes(nva, name, std::strlen(name) + 1));
        return run(loader.GetProcAddressA(module, nva), args);
    };
    auto cc = [&](U ord, std::vector<U> args) {
        return run(loader.GetProcAddress(cellcore, ord), args);
    };

    const U buf = base + 0x2000;
    const U out = base + 0x5000;

    // Export table presence.
    for (const char* name : kShcoreNames) {
        const U nva = base + 0xF000;
        CHECK(mem.WriteBytes(nva, name, std::strlen(name) + 1));
        CHECK(loader.GetProcAddressA(shcore, nva) != 0);
    }
    for (U ord = 1; ord <= 45; ++ord) CHECK(loader.GetProcAddress(shcore, ord) != 0);
    CHECK(loader.GetProcAddress(doclist, 1) != 0);
    for (const auto& e : kCellcoreExports) {
        CHECK(loader.GetProcAddress(cellcore, e.ordinal) != 0);
        const U nva = base + 0xF100;
        CHECK(mem.WriteBytes(nva, e.name, std::strlen(e.name) + 1));
        CHECK(loader.GetProcAddressA(cellcore, nva) != 0);
    }

    // shcore.dll path helpers.
    wput(buf, L"C:\\Windows\\System32\\notepad.exe");
    U p = sh(4, {buf});
    CHECK(p == buf + 27 * 2 && ReadWide(mem, p) == L".exe");
    p = nameCall(shcore, "PathFindFileNameW", {buf});
    CHECK(p == buf + 20 * 2 && ReadWide(mem, p) == L"notepad.exe");
    CHECK(sh(11, {buf}) == 1);
    wput(base + 0x3000, L".exe");
    CHECK(sh(12, {buf, base + 0x3000}) == 1);

    wput(buf, L"C:\\a.txt");
    CHECK(sh(1, {0, buf, 1000}) == 1);
    CHECK(nameCall(shcore, "PathCompactPath", {0, buf, 1000}) == 1);

    wput(buf, L"/a///b\\c");
    CHECK(sh(2, {buf}) == 1 && ReadWide(mem, buf) == L"\\a\\b\\c");

    wput(buf, L"C:\\Dir\\file.txt");
    sh(26, {buf});
    CHECK(ReadWide(mem, buf) == L"C:\\Dir\\file");
    wput(buf, L"C:\\Dir\\file.txt");
    CHECK(sh(27, {buf}) == 1 && ReadWide(mem, buf) == L"C:\\Dir");
    wput(buf, L"C:\\Dir\\file.txt");
    sh(31, {buf});
    CHECK(ReadWide(mem, buf) == L"file.txt");

    wput(buf, L"  spaced path  ");
    sh(25, {buf});
    CHECK(ReadWide(mem, buf) == L"spaced path");
    wput(buf, L"\"quoted arg\" tail");
    sh(29, {buf});
    CHECK(ReadWide(mem, buf) == L"quoted arg");
    wput(buf, L"abc.exe arg1");
    sh(24, {buf});
    CHECK(ReadWide(mem, buf) == L"abc.exe");
    wput(buf, L"\"quoted path\"");
    CHECK(sh(28, {buf}) == 1 && ReadWide(mem, buf) == L"quoted path");

    wput(buf, L"HELLO\\WORLD");
    CHECK(sh(20, {buf}) == 1 && ReadWide(mem, buf) == L"Hello\\world");
    wput(buf, L"HELLO\\WORLD");
    CHECK(nameCall(shcore, "PathIsURLW", {buf}) == 0);
    wput(buf, L"http://example.com");
    CHECK(sh(17, {buf}) == 1);
    wput(buf, L"*.exe;*.dll");
    wput(base + 0x2040, L"bar.txt");
    CHECK(sh(23, {base + 0x2040, buf}) == 0);
    wput(base + 0x2040, L"foo.exe");
    CHECK(sh(23, {base + 0x2040, buf}) == 1);
    wput(buf, L"{01234567-89AB-CDEF-0123-456789ABCDEF}");
    CHECK(sh(13, {buf}) == 1);
    wput(buf, L"C:\\a");
    wput(base + 0x2040, L"C:\\b");
    CHECK(sh(16, {buf, base + 0x2040}) == 1);
    wput(buf, L"\\Storage Card\\a");
    CHECK(sh(15, {buf}) == 1);
    wput(buf, L"bad:name");
    CHECK(sh(18, {buf}) == 0);
    CHECK(sh(19, {buf}) == 0);
    wput(buf, L"\\Temp\\wcecl_no_such_file_9381.dat");
    CHECK(sh(3, {base + 0x2000}) == 0);
    CHECK(sh(9, {buf}) == 0);
    wput(buf, L"noext");
    CHECK(sh(8, {buf, out}) == 0);
    CHECK(ReadWide(mem, out).empty());

    wput(buf, L"\\Temp");
    wput(base + 0x2040, L"wcecl_unique_shcore_cell_9381");
    CHECK(sh(21, {buf, base + 0x2040, 0, 0, out}) == 1);
    CHECK(ReadWide(mem, out) == L"\\Temp\\wcecl_unique_shcore_cell_9381");
    CHECK(sh(22, {buf, base + 0x2040, 0, 0, out, 5}) == 0);
    wput(out, L"x");
    CHECK(sh(22, {buf, base + 0x2040, 0, 0, out, 64}) == 1);

    // doclist.dll DocList_Create.
    const std::wstring docListHostPath =
        hle.Vfs().TempDir() + L"\\wcecl_shcore_doclist_9381.dat";
    HANDLE docListFile = ::CreateFileW(docListHostPath.c_str(), GENERIC_WRITE, 0, nullptr,
                                       CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    CHECK(docListFile != INVALID_HANDLE_VALUE);
    ::CloseHandle(docListFile);
    HWND parent = CreateWindowExW(0, L"STATIC", L"ShcoreCellTest", WS_POPUP, 0, 0, 200, 200,
                                  nullptr, nullptr, GetModuleHandleW(nullptr), nullptr);
    CHECK(parent);
    wput(base + 0x3040, L"\\Temp");
    TestDocListDesc desc{};
    desc.dwStructSize = static_cast<U>(sizeof(desc));
    desc.hwndParent = static_cast<U>(reinterpret_cast<uintptr_t>(parent));
    desc.pszFolder = base + 0x3040;
    desc.wId = 42;
    desc.dwFlags = 1;
    write(base + 0x3100, desc);
    const U child = run(loader.GetProcAddress(doclist, 1), {base + 0x3100});
    CHECK(child != 0);
    HWND childHwnd = reinterpret_cast<HWND>(static_cast<intptr_t>(static_cast<int32_t>(child)));
    CHECK(IsWindow(childHwnd));
    CHECK(SendMessageW(childHwnd, WM_USER + 0x26D, 0, 0) >= 1);
    wput(base + 0x3080, L"\\Temp");
    CHECK(SendMessageW(childHwnd, WM_USER + 0x264, 0,
                       static_cast<LPARAM>(static_cast<INT_PTR>(base + 0x3080))) != 0);
    wput(base + 0x30C0, L"\\Temp\\wcecl_shcore_doclist_9381.dat");
    CHECK(SendMessageW(childHwnd, WM_USER + 0x25F, 1,
                       static_cast<LPARAM>(static_cast<INT_PTR>(base + 0x30C0))) != 0);
    CHECK(SendMessageW(childHwnd, WM_USER + 0x25E, 260,
                       static_cast<LPARAM>(static_cast<INT_PTR>(out))) != 0);
    CHECK(ReadWide(mem, out) == L"\\Temp\\wcecl_shcore_doclist_9381.dat");
    DestroyWindow(childHwnd);
    DestroyWindow(parent);
    ::DeleteFileW(docListHostPath.c_str());

    // cellcore.dll stubs and Connection Manager.
    constexpr U kNotImpl = 0x80004001u;
    constexpr U kLineErr = 0x80000049u;
    CHECK(cc(1, {}) == kNotImpl);
    CHECK(cc(21, {}) == kNotImpl);
    CHECK(cc(40, {}) == kLineErr);
    CHECK(cc(100, {}) == kLineErr);
    CHECK(cc(110, {}) == kLineErr);
    CHECK(cc(126, {}) == kNotImpl);
    CHECK(cc(161, {}) == 0);
    CHECK(cc(191, {}) == 0);
    CHECK(cc(190, {}) == 1);

    const U ready = cc(129, {});
    CHECK(ready != 0);
    const U waitEntry = loader.GetProcAddress(GuestLoader::kCore, 497);
    CHECK(run(waitEntry, {ready, 0}) == 0);

    TestConnInfo info{};
    info.cbSize = static_cast<U>(sizeof(info));
    write(out, info);
    const U ph = out + 100;
    const U status = out + 104;
    write(ph, 0u);
    write(status, 0u);
    CHECK(cc(130, {out, ph, 1000, status}) == 0);
    CHECK(read32(ph) != 0);
    CHECK(read32(status) == 0x10);
    CHECK(cc(121, {read32(ph), out + 108}) == 0);
    CHECK(read32(out + 108) == 0x10);
    CHECK(cc(123, {read32(ph), 1}) == 0);
    CHECK(cc(122, {read32(ph), 0}) == 0);
    CHECK(cc(121, {read32(ph), out + 108}) != 0);

    write(out + 200, 0u);
    CHECK(cc(120, {out, ph}) == 0);
    CHECK(read32(ph) != 0);
    CHECK(cc(122, {read32(ph), 0}) == 0);

    wput(out + 300, L"http://example.com");
    CHECK(cc(128, {out + 300, out + 360, out + 380}) == 0);
    CHECK(read32(out + 360) == 0x436EF144u && read32(out + 380) == 0);
    wput(out + 300, L"conref");
    CHECK(cc(133, {0, out + 300, out + 360, out + 380}) == 0);
    CHECK(read32(out + 360) == 0x436EF144u && read32(out + 380) == 0);

    CHECK(cc(125, {0, out + 400}) == 0);
    CHECK(read32(out + 400) == 0x436EF144u);
    CHECK(ReadWide(mem, out + 400 + 16) == L"Internet");
    CHECK(cc(125, {1, out + 400}) != 0);
    CHECK(cc(125, {0xFFFFFFFFu, out + 400}) == 0x80070057u);
    CHECK(cc(125, {0, 0}) == 0x80070057u);

    write(out + 500, 4u);
    CHECK(cc(131, {out + 600, out + 500}) == 0x8007007au);
    CHECK(read32(out + 500) == 128u);
    write(out + 500, 256u);
    CHECK(cc(131, {out + 600, out + 500}) == 0);
    CHECK(read32(out + 500) == 128u);
    CHECK(read32(out + 600 + 4) == 1);
    CHECK(read32(out + 600 + 8) == 0x7F7);
    CHECK(read32(out + 600 + 12) == 2);
    CHECK(read32(out + 600 + 68) == 0x10);
    CHECK(read32(out + 600 + 88) == 255);
    CHECK(read32(out + 600 + 60) == out + 600 + 96);
    CHECK(read32(out + 600 + 64) == out + 600 + 96 + 18);
    CHECK(ReadWide(mem, out + 600 + 96) == L"Internet");
    CHECK(ReadWide(mem, out + 600 + 96 + 18) == L"WCECL0");

    const GUID proxy = {0xAF96B0BD, 0xA481, 0x482C,
                        {0xA0, 0x94, 0xA8, 0x44, 0x87, 0x67, 0xA0, 0xC0}};
    write(out + 800, proxy);
    write(out + 820, 0xFFFFFFFFu);
    CHECK(cc(124, {0, out + 800, 0, 0, 0, out + 820, 8}) == 0x80004002u);
    CHECK(read32(out + 820) == 0);

    CHECK(cc(132, {1, 1}) == 0);
    CHECK(cc(132, {1, 0}) == 0x80070057u);

    CHECK(loader.UnimplSummary().empty());
    std::puts("test_shcore_cell: PASS");
    return 0;
}
