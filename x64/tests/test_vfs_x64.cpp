#include "minimal_hle.h"
#include "wce_vfs_x64.h"

#include <shlobj.h>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <set>
#include <string>
#include <vector>

namespace fs = std::filesystem;
using namespace wcecl;
using U = uint32_t;

#define CHECK(cond)                                                                      \
    do {                                                                                 \
        if (!(cond)) {                                                                   \
            std::fprintf(stderr, "test_vfs_x64 FAIL line %d: %s\n", __LINE__, #cond);   \
            std::abort();                                                                \
        }                                                                                \
    } while (0)

namespace {

struct EnvGuard {
    std::wstring name;
    bool had_old = false;
    std::wstring old_val;

    EnvGuard(const wchar_t* n, const wchar_t* val) : name(n) {
        wchar_t buf[4096]{};
        DWORD len = GetEnvironmentVariableW(n, buf, DWORD(std::size(buf)));
        if (len > 0 && len < std::size(buf)) {
            had_old = true;
            old_val.assign(buf, len);
        }
        SetEnvironmentVariableW(n, val);
    }
    ~EnvGuard() { SetEnvironmentVariableW(name.c_str(), had_old ? old_val.c_str() : nullptr); }
};

void WriteHostFile(const fs::path& p, const std::string& content) {
    fs::create_directories(p.parent_path());
    std::ofstream f(p, std::ios::binary | std::ios::trunc);
    CHECK(f.good());
    f.write(content.data(), std::streamsize(content.size()));
    CHECK(f.good());
}

std::string ReadHostFile(const fs::path& p) {
    std::ifstream f(p, std::ios::binary);
    CHECK(f.good());
    return std::string((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
}

} // namespace

int main() {
    const fs::path base = fs::temp_directory_path() /
                          (L"syscea32_vfs_x64_test_" + std::to_wstring(GetCurrentProcessId()));
    std::error_code ec;
    fs::remove_all(base, ec);
    const fs::path upper = base / L"upper_root";
    const fs::path lower = base / L"lower_app";
    const fs::path storage = base / L"my_sd";
    fs::create_directories(upper);
    fs::create_directories(lower / L"sub");
    fs::create_directories(storage);

    WriteHostFile(lower / L"readonly.txt", "lower-data");
    WriteHostFile(lower / L"sub" / L"nested.txt", "nested-lower");
    WriteHostFile(lower / L"shared.txt", "from-lower");
    WriteHostFile(upper / L"shared.txt", "from-upper");
    WriteHostFile(upper / L"upper_only.txt", "upper-data");
    WriteHostFile(storage / L"card.txt", "sd-data");
    WriteHostFile(lower / L"shadow_dir" / L"hidden.txt", "hidden");
    WriteHostFile(upper / L"shadow_dir", "i-am-a-file");

    EnvGuard g_root(L"WCECL_ROOT", upper.c_str());
    EnvGuard g_sd(L"WCECL_STORAGE_CARD", storage.c_str());
    EnvGuard g_hp(L"WCECL_HOST_PATHS", nullptr);

    MinimalHle hle;
    hle.Vfs().SetTargetExeDir(lower.wstring());
    auto& mem = hle.Memory();
    auto& loader = hle.Loader();
    GuestCpu cpu(mem);
    loader.Bind(cpu);

    const U buf_va = mem.Allocate(0x20000, kRead | kWrite, 0x10000000, 0x3FFFFFFF);
    const U stack_va = mem.Allocate(0x10000, kRead | kWrite, 0x40000000, 0x6EFFFFFF);
    CHECK(buf_va && stack_va);
    cpu.SetTlsBase(stack_va);
    cpu.Regs()[13] = stack_va + 0xF000;

    auto writeW = [&](U va, const std::wstring& s) {
        CHECK(mem.WriteBytes(va, s.c_str(), (s.size() + 1) * sizeof(wchar_t)));
        return va;
    };
    auto readW = [&](U va) {
        std::wstring s;
        for (U i = 0; i < 4096; ++i) {
            wchar_t ch = 0;
            if (!mem.ReadBytes(va + i * 2, &ch, 2) || !ch) break;
            s.push_back(ch);
        }
        return s;
    };
    auto api = [&](uint16_t ord, std::initializer_list<U> args) {
        const U va = loader.GetProcAddress(GuestLoader::kCore, ord);
        CHECK(va);
        U out{};
        CHECK(cpu.CallGuest(va, args, &out) == StopReason::ReturnSentinel);
        return out;
    };

    const U p1 = buf_va + 0x0000;
    const U p2 = buf_va + 0x0800;
    const U out_va = buf_va + 0x1000;

    // 1. Mount point attributes: \, \Host, \Storage Card (TEMPORARY only on mount, not children)
    {
        DWORD a_root = api(166, {writeW(p1, L"\\")});
        CHECK(a_root != INVALID_FILE_ATTRIBUTES && (a_root & FILE_ATTRIBUTE_DIRECTORY) != 0);

        DWORD a_host = api(166, {writeW(p1, L"\\Host")});
        CHECK(a_host != INVALID_FILE_ATTRIBUTES && (a_host & FILE_ATTRIBUTE_DIRECTORY) != 0);

        DWORD a_sd = api(166, {writeW(p1, L"\\Storage Card")});
        CHECK(a_sd != INVALID_FILE_ATTRIBUTES &&
              (a_sd & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
              (a_sd & FILE_ATTRIBUTE_TEMPORARY) != 0);

        DWORD a_sd_child = api(166, {writeW(p1, L"\\Storage Card\\card.txt")});
        CHECK(a_sd_child != INVALID_FILE_ATTRIBUTES &&
              (a_sd_child & FILE_ATTRIBUTE_DIRECTORY) == 0 &&
              (a_sd_child & FILE_ATTRIBUTE_TEMPORARY) == 0);

        // Unmaterialized Direct mount (\Program Files) still reports DIRECTORY
        DWORD a_pf = api(166, {writeW(p1, L"\\Program Files")});
        CHECK(a_pf != INVALID_FILE_ATTRIBUTES && (a_pf & FILE_ATTRIBUTE_DIRECTORY) != 0);

        // Invalid child under synthetic \Host
        CHECK(api(166, {writeW(p1, L"\\Host\\notadrive")}) == INVALID_FILE_ATTRIBUTES);
        CHECK(cpu.LastError() == ERROR_FILE_NOT_FOUND);
    }

    // 2. Root "\*" enumeration merges 6 reserved mounts + Host + Upper + Lower (deduped, no '.'/'..', dwOID==0)
    {
        std::set<std::wstring> names;
        bool saw_sd_temp = false;
        U h = api(167, {writeW(p1, L"\\*"), out_va});
        CHECK(h != UINT32_MAX);
        do {
            CeFindData32 fd{};
            CHECK(mem.ReadBytes(out_va, &fd, sizeof(fd)));
            CHECK(fd.oid == 0);
            std::wstring n(fd.name);
            CHECK(n != L"." && n != L"..");
            CHECK(names.insert(n).second); // no duplicates!
            if (_wcsicmp(n.c_str(), L"Storage Card") == 0) {
                saw_sd_temp = (fd.data.dwFileAttributes & FILE_ATTRIBUTE_TEMPORARY) != 0;
            }
        } while (api(181, {h, out_va}) != 0);
        CHECK(cpu.LastError() == ERROR_NO_MORE_FILES);
        CHECK(api(180, {h}) != 0);

        CHECK(saw_sd_temp);
        for (const wchar_t* req : {L"My Documents", L"Temp", L"Windows", L"Program Files",
                                   L"Application Data", L"Storage Card", L"Host",
                                   L"readonly.txt", L"shared.txt", L"upper_only.txt", L"sub"}) {
            CHECK(names.count(req) == 1);
        }
    }

    // 3. Synthetic "\Host\*" lists active host drive letters & FindFirstFileExW LimitToDirectories works
    {
        std::set<std::wstring> drives;
        U h = api(1235, {writeW(p1, L"\\Host\\*"), 0u, out_va, 1u /*FindExSearchLimitToDirectories*/});
        CHECK(h != UINT32_MAX);
        do {
            CeFindData32 fd{};
            CHECK(mem.ReadBytes(out_va, &fd, sizeof(fd)));
            CHECK((fd.data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0);
            drives.insert(fd.name);
        } while (api(181, {h, out_va}) != 0);
        CHECK(api(180, {h}) != 0);
        CHECK(!drives.empty());
        const wchar_t cur_drive[2] = {towupper(base.wstring()[0]), L'\0'};
        CHECK(drives.count(cur_drive) == 1);

        // Unmaterialized Direct mount (\Program Files\*) returns ERROR_NO_MORE_FILES (not PATH_NOT_FOUND)
        CHECK(api(167, {writeW(p1, L"\\Program Files\\*"), out_va}) == UINT32_MAX);
        CHECK(cpu.LastError() == ERROR_NO_MORE_FILES);
    }

    // 4. Overlay disposition matrix, Lower read-only protection, Upper shadowing, parent materialization
    {
        // Upper shadows Lower for shared.txt
        U hf = api(168, {writeW(p1, L"\\shared.txt"), GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, 0, 0});
        CHECK(hf != UINT32_MAX);
        U got_va = out_va + 0x400;
        CHECK(api(170, {hf, out_va, 64, got_va, 0}) != 0);
        DWORD got = 0;
        CHECK(mem.ReadBytes(got_va, &got, 4));
        std::string txt(got, '\0');
        CHECK(mem.ReadBytes(out_va, txt.data(), got) && txt == "from-upper");
        CHECK(api(553, {hf}) != 0);

        // Lower-only file: OPEN_EXISTING read succeeds, write fails with ERROR_ACCESS_DENIED
        U hro = api(168, {writeW(p1, L"\\readonly.txt"), GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, 0, 0});
        CHECK(hro != UINT32_MAX);
        CHECK(api(553, {hro}) != 0);

        CHECK(api(168, {writeW(p1, L"\\readonly.txt"), GENERIC_WRITE, 0, 0, OPEN_EXISTING, 0, 0}) == UINT32_MAX);
        CHECK(cpu.LastError() == ERROR_ACCESS_DENIED);

        // Lower-only file: CREATE_NEW fails with ERROR_FILE_EXISTS
        CHECK(api(168, {writeW(p1, L"\\readonly.txt"), GENERIC_WRITE, 0, 0, CREATE_NEW, 0, 0}) == UINT32_MAX);
        CHECK(cpu.LastError() == ERROR_FILE_EXISTS);

        // Lower-only file: DeleteFileW and SetFileAttributesW fail with ERROR_ACCESS_DENIED
        CHECK(api(165, {writeW(p1, L"\\readonly.txt")}) == 0);
        CHECK(cpu.LastError() == ERROR_ACCESS_DENIED);
        CHECK(api(169, {writeW(p1, L"\\readonly.txt"), FILE_ATTRIBUTE_NORMAL}) == 0);
        CHECK(cpu.LastError() == ERROR_ACCESS_DENIED);

        // Lower-only nested file: CREATE_ALWAYS writes into Upper, materializes parents, sets ERROR_ALREADY_EXISTS
        U hca = api(168, {writeW(p1, L"\\sub\\nested.txt"), GENERIC_WRITE, 0, 0, CREATE_ALWAYS, 0, 0});
        CHECK(hca != UINT32_MAX && cpu.LastError() == ERROR_ALREADY_EXISTS);
        const char new_data[] = "upper-override";
        CHECK(mem.WriteBytes(out_va, new_data, sizeof(new_data) - 1));
        CHECK(api(171, {hca, out_va, DWORD(sizeof(new_data) - 1), got_va, 0}) != 0);
        CHECK(api(553, {hca}) != 0);
        CHECK(ReadHostFile(upper / L"sub" / L"nested.txt") == "upper-override");
        CHECK(ReadHostFile(lower / L"sub" / L"nested.txt") == "nested-lower"); // Lower untouched!

        // RemoveDirectoryW on merged dir \sub fails with ERROR_DIR_NOT_EMPTY
        CHECK(api(161, {writeW(p1, L"\\sub")}) == 0);
        CHECK(cpu.LastError() == ERROR_DIR_NOT_EMPTY);

        // Upper regular file shadows Lower directory (\shadow_dir\hidden.txt -> ERROR_PATH_NOT_FOUND)
        CHECK(api(166, {writeW(p1, L"\\shadow_dir\\hidden.txt")}) == INVALID_FILE_ATTRIBUTES);
        CHECK(cpu.LastError() == ERROR_PATH_NOT_FOUND);
    }

    // 5. Path-returning APIs & WCECL_HOST_PATHS toggle
    {
        // GetTempPathW -> \Temp\ by default
        U len = api(162, {MAX_PATH, out_va});
        CHECK(len == 6 && readW(out_va) == L"\\Temp\\");

        // GetTempFileNameW -> \Temp\...
        CHECK(api(1234, {writeW(p1, L"\\Temp"), writeW(p2, L"wce"), 0, out_va}) != 0);
        std::wstring tf = readW(out_va);
        CHECK(tf.starts_with(L"\\Temp\\"));
        CHECK(api(165, {writeW(p1, tf)}) != 0);

        // SHGetSpecialFolderPath -> WinCE VFS paths
        CHECK(api(295, {0, out_va, CSIDL_PERSONAL, 0}) != 0 && readW(out_va) == L"\\My Documents");
        CHECK(api(295, {0, out_va, CSIDL_WINDOWS, 0}) != 0 && readW(out_va) == L"\\Windows");
        CHECK(api(295, {0, out_va, CSIDL_PROGRAM_FILES, 0}) != 0 && readW(out_va) == L"\\Program Files");
        CHECK(api(295, {0, out_va, CSIDL_APPDATA, 0}) != 0 && readW(out_va) == L"\\Application Data");
        CHECK(api(295, {0, out_va, CSIDL_PROGRAMS, 0}) != 0 && readW(out_va) == L"\\Windows\\Start Menu\\Programs");

        // HostToVfs maps Storage Card, %TEMP% -> \Temp, and non-mount host paths -> \Host\<Drive>\...
        CHECK(hle.Vfs().HostToVfs((storage / L"card.txt").wstring()) == L"\\Storage Card\\card.txt");
        CHECK(hle.Vfs().HostToVfs((lower / L"readonly.txt").wstring()).starts_with(L"\\Temp\\"));
        CHECK(hle.Vfs().HostToVfs(L"C:\\Windows\\System32\\kernel32.dll") == L"\\Host\\C\\Windows\\System32\\kernel32.dll");

        // WCECL_HOST_PATHS=1 switches path-returning APIs to host format
        EnvGuard host_on(L"WCECL_HOST_PATHS", L"1");
        CHECK(api(162, {MAX_PATH, out_va}) > 0);
        std::wstring host_tmp = readW(out_va);
        CHECK(host_tmp.size() >= 3 && host_tmp[1] == L':');
        CHECK(api(295, {0, out_va, CSIDL_WINDOWS, 0}) != 0);
        CHECK(_wcsicmp(readW(out_va).c_str(), (upper / L"Windows").c_str()) == 0);
    }

    // 6. GetDiskFreeSpaceExW on \, \Program Files (unmaterialized), and synthetic \Host
    {
        CHECK(api(184, {0, out_va, out_va + 8, out_va + 16}) != 0);
        CHECK(api(184, {writeW(p1, L"\\Program Files"), out_va, out_va + 8, out_va + 16}) != 0);
        CHECK(api(184, {writeW(p1, L"\\Host"), out_va, out_va + 8, out_va + 16}) == 0);
        CHECK(cpu.LastError() == ERROR_PATH_NOT_FOUND);
    }

    // 7. WildcardMatchWin32 DOS semantics
    {
        CHECK(WceVfsX64::WildcardMatchWin32(L"*", L"anything.txt"));
        CHECK(WceVfsX64::WildcardMatchWin32(L"*.*", L"noext"));
        CHECK(WceVfsX64::WildcardMatchWin32(L"foo.*", L"foo"));
        CHECK(WceVfsX64::WildcardMatchWin32(L"foo.?", L"foo"));
        CHECK(WceVfsX64::WildcardMatchWin32(L"*.", L"noext"));
        CHECK(!WceVfsX64::WildcardMatchWin32(L"*.", L"has.ext"));
        CHECK(WceVfsX64::WildcardMatchWin32(L"A?C.txt", L"abc.TXT"));
    }

    // 8. CRT _wfopen respects Overlay Lower read-only protection & parent materialization
    {
        // "r" on Lower-only succeeds
        U f_ro = api(1145, {writeW(p1, L"\\readonly.txt"), writeW(p2, L"rb")});
        CHECK(f_ro != 0);
        CHECK(api(1118, {f_ro}) == 0);

        // "r+" on Lower-only fails
        CHECK(api(1145, {writeW(p1, L"\\readonly.txt"), writeW(p2, L"r+b")}) == 0);

        // "w" into new file under Lower-only subdir materializes Upper parent
        fs::create_directories(lower / L"crt_sub");
        U f_w = api(1145, {writeW(p1, L"\\crt_sub\\out.txt"), writeW(p2, L"wb")});
        CHECK(f_w != 0);
        CHECK(api(1118, {f_w}) == 0);
        CHECK(fs::exists(upper / L"crt_sub" / L"out.txt"));
    }

    fs::remove_all(base, ec);
    return 0;
}
