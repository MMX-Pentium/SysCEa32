cmake_minimum_required(VERSION 3.24)

# Link the MSVC CRT statically (/MT, /MTd in Debug) across this project and
# FetchContent dependencies so SysCEa32.exe / wcecl_x64.exe run standalone
# without requiring the Visual C++ Redistributable.
cmake_policy(SET CMP0091 NEW)
set(CMAKE_POLICY_DEFAULT_CMP0091 NEW)
if(NOT DEFINED CMAKE_MSVC_RUNTIME_LIBRARY)
    set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
endif()

# Allow bundled dynarmic externals with older cmake_minimum_required() under CMake 4.x.
if(NOT DEFINED CMAKE_POLICY_VERSION_MINIMUM OR CMAKE_POLICY_VERSION_MINIMUM VERSION_LESS 3.10)
    set(CMAKE_POLICY_VERSION_MINIMUM 3.10)
endif()

project(SysCEa32 LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

include(CTest)
include(FetchContent)
include("${CMAKE_CURRENT_SOURCE_DIR}/cmake/FetchBoost.cmake")

wcecl_x64_ensure_boost()

# Configure Dynarmic: pinned commit, A32 frontend only, bundled externals, no tests.
set(DYNARMIC_FRONTENDS "A32" CACHE STRING "" FORCE)
set(DYNARMIC_USE_BUNDLED_EXTERNALS ON CACHE BOOL "" FORCE)
set(DYNARMIC_TESTS OFF CACHE BOOL "" FORCE)
set(DYNARMIC_WARNINGS_AS_ERRORS OFF CACHE BOOL "" FORCE)
set(DYNARMIC_USE_PRECOMPILED_HEADERS ON CACHE BOOL "" FORCE)

FetchContent_Declare(
    dynarmic
    GIT_REPOSITORY https://github.com/azahar-emu/dynarmic.git
    GIT_TAG a46601580d5512d324104f985b5f0209dc980ddc
    GIT_PROGRESS TRUE
    GIT_SUBMODULES
        externals/fmt
        externals/mcl
        externals/robin-map
        externals/xbyak
        externals/zycore
        externals/zydis
)
# Dynarmic uses the Boost config package provided above. Its bundled mcl
# still sets the legacy CMake deprecation variables.
set(CMAKE_POLICY_DEFAULT_CMP0167 NEW)
set(CMAKE_POLICY_DEFAULT_CMP0218 NEW)
FetchContent_MakeAvailable(dynarmic)

# Run at configure time even when FetchContent has already populated the tree.
find_package(Git REQUIRED)
set(swp_patch "${CMAKE_CURRENT_BINARY_DIR}/dynarmic_swp_atomic.patch")
configure_file(patches/dynarmic_swp_atomic.patch "${swp_patch}" @ONLY NEWLINE_STYLE LF)
set(apply_patch "${GIT_EXECUTABLE}" -C "${dynarmic_SOURCE_DIR}" apply --ignore-space-change)
execute_process(COMMAND ${apply_patch} --reverse --check "${swp_patch}"
                RESULT_VARIABLE needs_patch ERROR_QUIET)
if(needs_patch)
    execute_process(COMMAND ${apply_patch} "${swp_patch}" COMMAND_ERROR_IS_FATAL ANY)
endif()

find_package(Python3 REQUIRED COMPONENTS Interpreter)
file(GLOB_RECURSE export_defs CONFIGURE_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/../wcecl/*.def")
set(export_table "${CMAKE_CURRENT_BINARY_DIR}/generated/x64_exports_table.h")
add_custom_command(
    OUTPUT "${export_table}"
    COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/../scripts/gen_x64_exports.py"
            --out "${export_table}"
    DEPENDS ../scripts/gen_x64_exports.py ../common/wce_pe_patcher.h ${export_defs}
    VERBATIM
)

add_library(wcecl_x64_core STATIC
    "${export_table}"
    src/guest_memory.cpp
    src/guest_cpu.cpp
    src/minimal_hle.cpp
    src/wce_vfs_x64.cpp
    src/guest_loader.cpp
    src/wce_seh_dispatch.cpp
    src/guest_heap.cpp
    src/guest_dpa_dsa.cpp
    src/guest_rsrc.cpp
    src/hle_arm_rt.cpp
    src/hle_system.cpp
    src/hle_window.cpp
    src/hle_rsrc_image.cpp
    src/hle_msg_forward.cpp
    src/hle_gdi.cpp
    src/hle_shell_ctl.cpp
    src/hle_commctrl_ext.cpp
    src/hle_media_gx.cpp
    src/hle_net_sys_ext.cpp
    src/hle_fs_reg.cpp
    src/hle_str_crt.cpp
    src/hle_shlwapi.cpp
    src/hle_shcore_cell.cpp
    src/hle_iphlp_url.cpp
    src/hle_wininet.cpp
    src/hle_ceshell_net_ext.cpp
    src/hle_ole_com.cpp
    src/hle_aygshell_ext.cpp
    src/hle_coredll_ext.cpp
    src/hle_coredll_kern.cpp
    src/hle_coredll_shell_dpa.cpp
    src/hle_coredll_ui_gdi.cpp
    src/hle_coredll_strsafe_crt.cpp
    src/hle_coredll_crypto_media.cpp
    src/hle_coredll_comm_nls_net.cpp
    ../pelauncher/pelauncher/pe_image.cpp
)
target_include_directories(wcecl_x64_core PUBLIC src "${CMAKE_CURRENT_BINARY_DIR}/generated" ../common PRIVATE ../pelauncher/pelauncher)
target_compile_definitions(wcecl_x64_core PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
target_link_libraries(wcecl_x64_core PUBLIC dynarmic advapi32 gdi32 user32 imm32 msimg32 comctl32 comdlg32 shell32 winmm ws2_32 shlwapi wininet iphlpapi urlmon ole32 oleaut32 windowscodecs crypt32 bcrypt version secur32 msacm32 mpr)

add_executable(wcecl_x64
    src/main.cpp
)
target_include_directories(wcecl_x64 PRIVATE ../common)
target_link_libraries(wcecl_x64 PRIVATE wcecl_x64_core)

add_executable(SysCEa32 WIN32
    src/gui_launcher.cpp
)
target_include_directories(SysCEa32 PRIVATE src ../common)
target_compile_definitions(SysCEa32 PRIVATE UNICODE _UNICODE NOMINMAX WIN32_LEAN_AND_MEAN)
target_link_libraries(SysCEa32 PRIVATE user32 gdi32 comdlg32 shell32 comctl32 ole32)

if(MSVC)
    target_compile_options(wcecl_x64_core PRIVATE /W4 /permissive- /EHsc)
    target_compile_options(wcecl_x64 PRIVATE /W4 /permissive- /EHsc /DNOMINMAX /DWIN32_LEAN_AND_MEAN)
    target_compile_options(SysCEa32 PRIVATE /W4 /permissive- /EHsc)
endif()

if(BUILD_TESTING)
    add_executable(test_loader_hle tests/test_loader_hle.cpp)
    target_include_directories(test_loader_hle PRIVATE ../pelauncher/pelauncher ../common)
    target_link_libraries(test_loader_hle PRIVATE wcecl_x64_core)
    add_test(NAME loader_hle COMMAND test_loader_hle)
    set_tests_properties(loader_hle PROPERTIES TIMEOUT 60)

    add_executable(test_sync_core tests/test_sync_core.cpp)
    target_link_libraries(test_sync_core PRIVATE wcecl_x64_core)
    add_test(NAME sync_core COMMAND test_sync_core)
    set_tests_properties(sync_core PROPERTIES TIMEOUT 60)

    add_executable(test_runtime_core tests/test_runtime_core.cpp)
    target_link_libraries(test_runtime_core PRIVATE wcecl_x64_core)
    add_test(NAME runtime_core COMMAND test_runtime_core)
    set_tests_properties(runtime_core PROPERTIES TIMEOUT 60)

    add_executable(test_abi_marshal tests/test_abi_marshal.cpp)
    target_link_libraries(test_abi_marshal PRIVATE wcecl_x64_core)
    add_test(NAME abi_marshal COMMAND test_abi_marshal)
    set_tests_properties(abi_marshal PROPERTIES TIMEOUT 60)

    foreach(name m4_wave1 m4_wave2 commctrl_ext wave3_media_net seh_pdata seh_dispatch app_compat_fixes launcher_cmd ini_config gui_reentry gdi_ce_compat guest_dpa_dsa guest_heap guest_rsrc vfs_rules vfs_x64 arm_rt_math shlwapi shcore_cell iphlp_url wininet ceshell_net_ext ole_com aygshell_ext coredll_ext coredll_kern coredll_shell_dpa coredll_ui_gdi coredll_strsafe_crt coredll_crypto_media coredll_comm_nls_net)
        add_executable(test_${name} tests/test_${name}.cpp)
        target_include_directories(test_${name} PRIVATE ../common)
        target_link_libraries(test_${name} PRIVATE wcecl_x64_core)
        if(MSVC)
            target_compile_options(test_${name} PRIVATE /W4 /permissive- /EHsc /DNOMINMAX /DWIN32_LEAN_AND_MEAN)
        endif()
        add_test(NAME ${name} COMMAND test_${name})
    endforeach()

    set_tests_properties(m4_wave1 m4_wave2 commctrl_ext wave3_media_net gui_reentry PROPERTIES TIMEOUT 30)
    set_tests_properties(shlwapi shcore_cell iphlp_url wininet ceshell_net_ext ole_com aygshell_ext coredll_ext coredll_kern coredll_shell_dpa coredll_ui_gdi coredll_strsafe_crt coredll_crypto_media coredll_comm_nls_net PROPERTIES TIMEOUT 60)

    add_executable(test_dynarmic_smoke
        tests/test_dynarmic_smoke.cpp
    )
    target_link_libraries(test_dynarmic_smoke PRIVATE dynarmic)
    if(MSVC)
        target_compile_options(test_sync_core PRIVATE /W4 /permissive- /EHsc /DNOMINMAX /DWIN32_LEAN_AND_MEAN)
        target_compile_options(test_loader_hle PRIVATE /W4 /permissive- /EHsc /DNOMINMAX /DWIN32_LEAN_AND_MEAN)
        target_compile_options(test_abi_marshal PRIVATE /W4 /permissive- /EHsc)
        target_compile_options(test_runtime_core PRIVATE /W4 /permissive- /EHsc)
        target_compile_options(test_dynarmic_smoke PRIVATE /W4 /permissive- /EHsc /DNOMINMAX /DWIN32_LEAN_AND_MEAN)
    endif()
    add_test(NAME dynarmic_smoke COMMAND test_dynarmic_smoke)

    find_program(WCECL_CLANG_EXE clang)
    find_program(WCECL_LLD_EXE ld.lld)
    if(Python3_FOUND AND WCECL_CLANG_EXE AND WCECL_LLD_EXE)
        add_test(
            NAME m1_guest_e2e
            COMMAND "${Python3_EXECUTABLE}"
                "${CMAKE_CURRENT_SOURCE_DIR}/tests/m1_guest/build_and_run.py"
                --out-dir "${CMAKE_CURRENT_BINARY_DIR}/m1_guest"
                --run "$<TARGET_FILE:wcecl_x64>"
        )
        set_tests_properties(m1_guest_e2e PROPERTIES TIMEOUT 120)
    endif()

    if(Python3_FOUND)
        add_test(
            NAME gen_x64_exports
            COMMAND "${Python3_EXECUTABLE}" -m unittest x64/tests/test_gen_x64_exports.py
            WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/.."
        )
        set_tests_properties(gen_x64_exports PROPERTIES TIMEOUT 60)
    endif()

    set(ce_diff_probe_exe "${CMAKE_CURRENT_SOURCE_DIR}/../tests/ce_diff/dist/ce_diff_probe.exe")
    if(Python3_FOUND AND EXISTS "${ce_diff_probe_exe}")
        add_test(
            NAME ce_diff_all
            COMMAND "${Python3_EXECUTABLE}"
                "${CMAKE_CURRENT_SOURCE_DIR}/tests/run_ce_diff_x64.py"
                --wcecl "$<TARGET_FILE:wcecl_x64>"
                --probe "${ce_diff_probe_exe}"
                --out-dir "${CMAKE_CURRENT_BINARY_DIR}/ce_diff_x64"
        )
        set_tests_properties(ce_diff_all PROPERTIES TIMEOUT 120)
    endif()
endif()
