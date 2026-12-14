#include "wce_vfs_rules.h"

#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>

namespace {
using namespace wcecl::vfs;

#define CHECK(expr)                                                           \
    do {                                                                      \
        if (!(expr)) {                                                        \
            std::fprintf(stderr, "Line %d failed: %s\n", __LINE__, #expr);    \
            std::abort();                                                     \
        }                                                                     \
    } while (false)

void TestNormalize() {
    CHECK(NormalizeVfsPath(L"/") == L"\\");
    CHECK(NormalizeVfsPath(L"\\Windows//foo\\..\\bar\\") == L"\\Windows\\bar");
    CHECK(NormalizeVfsPath(L"\\..\\..\\Temp\\.\\a.txt") == L"\\Temp\\a.txt");
    CHECK(NormalizeVfsPath(L"sub/dir/file.dat") == L"\\sub\\dir\\file.dat");
}

void TestMounts() {
    VfsRoots roots{};
    roots.wcecl_root = L"C:\\VfsRoot";
    roots.exe_dir = L"D:\\AppDir";
    roots.temp_dir = L"C:\\HostTemp";
    roots.documents_dir = L"C:\\Users\\Test\\Documents";
    roots.storage_card_dir = L"E:\\Card";

    {
        auto r = ResolvePath(roots, L"\\Temp\\log.txt");
        CHECK(r.kind == MountKind::Direct);
        CHECK(r.primary == L"C:\\HostTemp\\log.txt");
    }
    {
        auto r = ResolvePath(roots, L"\\windows\\system.ini");
        CHECK(r.kind == MountKind::Direct);
        CHECK(r.primary == L"C:\\VfsRoot\\windows\\system.ini");
    }
    {
        auto r = ResolvePath(roots, L"\\Program Files\\App\\cfg.ini");
        CHECK(r.kind == MountKind::Direct);
        CHECK(r.primary == L"C:\\VfsRoot\\Program Files\\App\\cfg.ini");
    }
    {
        auto r = ResolvePath(roots, L"\\My Documents\\note.txt");
        CHECK(r.kind == MountKind::Direct);
        CHECK(r.primary == L"C:\\Users\\Test\\Documents\\note.txt");
    }
    {
        auto r = ResolvePath(roots, L"\\Storage Card\\maps\\jp.dat");
        CHECK(r.kind == MountKind::Direct);
        CHECK(r.primary == L"E:\\Card\\maps\\jp.dat");
    }
    {
        auto r = ResolvePath(roots, L"\\Host\\c\\foo\\bar.bin");
        CHECK(r.kind == MountKind::HostPassthrough);
        CHECK(r.primary == L"C:\\foo\\bar.bin");
    }
    {
        auto r = ResolvePath(roots, L"COM1:");
        CHECK(r.kind == MountKind::DeviceName);
        CHECK(r.primary == L"COM1:");
    }
    {
        auto r = ResolvePath(roots, L"C:/already/host.txt");
        CHECK(r.kind == MountKind::HostPassthrough);
        CHECK(r.primary == L"C:\\already\\host.txt");
    }
    {
        auto r = ResolvePath(roots, L"\\custom.dat");
        CHECK(r.kind == MountKind::Overlay);
        CHECK(r.primary == L"C:\\VfsRoot\\custom.dat");
        CHECK(r.fallback == L"D:\\AppDir\\custom.dat");
    }
}

void TestOverlaySelect() {
    auto base = std::filesystem::temp_directory_path() / L"wcecl_test_vfs_rules";
    std::error_code ec;
    std::filesystem::remove_all(base, ec);
    auto upper = base / L"upper";
    auto lower = base / L"lower";
    std::filesystem::create_directories(upper, ec);
    std::filesystem::create_directories(lower, ec);

    { std::ofstream f(lower / L"only_lower.txt"); f << "lower"; }
    { std::ofstream f(lower / L"both.txt"); f << "lower"; }
    { std::ofstream f(upper / L"both.txt"); f << "upper"; }

    VfsRoots roots{};
    roots.wcecl_root = upper.wstring();
    roots.exe_dir = lower.wstring();
    roots.temp_dir = upper.wstring();
    roots.documents_dir = upper.wstring();
    roots.storage_card_dir = upper.wstring();

    auto r1 = ResolvePath(roots, L"\\only_lower.txt");
    CHECK(SelectForRead(r1) == (lower / L"only_lower.txt").wstring());
    CHECK(SelectForWrite(r1) == (upper / L"only_lower.txt").wstring());

    auto r2 = ResolvePath(roots, L"\\both.txt");
    CHECK(SelectForRead(r2) == (upper / L"both.txt").wstring());

    auto r3 = ResolvePath(roots, L"\\Windows\\newsub\\a.ini");
    auto dst = SelectForWrite(r3, true);
    CHECK(std::filesystem::is_directory(upper / L"Windows" / L"newsub"));
    CHECK(dst == (upper / L"Windows" / L"newsub" / L"a.ini").wstring());

    std::filesystem::remove_all(base, ec);
}

}  // namespace

int main() {
    TestNormalize();
    TestMounts();
    TestOverlaySelect();
    std::puts("VFS rules passed");
    return 0;
}
