cmake_minimum_required(VERSION 3.24)

# Allow bundled dynarmic externals with older cmake_minimum_required() under CMake 4.x.
if(NOT DEFINED CMAKE_POLICY_VERSION_MINIMUM)
    set(CMAKE_POLICY_VERSION_MINIMUM 3.5 CACHE STRING "" FORCE)
endif()

project(wcecl_x64 LANGUAGES C CXX)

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

add_library(wcecl_x64_core STATIC
    src/guest_memory.cpp
    src/guest_cpu.cpp
    src/minimal_hle.cpp
    src/guest_loader.cpp
    ../pelauncher/pelauncher/pe_image.cpp
)
target_include_directories(wcecl_x64_core PUBLIC src PRIVATE ../pelauncher/pelauncher ../common)
target_compile_definitions(wcecl_x64_core PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
target_link_libraries(wcecl_x64_core PUBLIC dynarmic)

add_executable(wcecl_x64
    src/main.cpp
)
target_link_libraries(wcecl_x64 PRIVATE wcecl_x64_core)
if(MSVC)
    target_compile_options(wcecl_x64_core PRIVATE /W4 /permissive- /EHsc)
    target_compile_options(wcecl_x64 PRIVATE /W4 /permissive- /EHsc /DNOMINMAX /DWIN32_LEAN_AND_MEAN)
endif()

if(BUILD_TESTING)
    add_executable(test_loader_hle tests/test_loader_hle.cpp)
    target_include_directories(test_loader_hle PRIVATE ../pelauncher/pelauncher ../common)
    target_link_libraries(test_loader_hle PRIVATE wcecl_x64_core)
    add_test(NAME loader_hle COMMAND test_loader_hle)
    set_tests_properties(loader_hle PROPERTIES TIMEOUT 60)

    add_executable(test_runtime_core tests/test_runtime_core.cpp)
    target_link_libraries(test_runtime_core PRIVATE wcecl_x64_core)
    add_test(NAME runtime_core COMMAND test_runtime_core)
    set_tests_properties(runtime_core PROPERTIES TIMEOUT 60)

    add_executable(test_dynarmic_smoke
        tests/test_dynarmic_smoke.cpp
    )
    target_link_libraries(test_dynarmic_smoke PRIVATE dynarmic)
    if(MSVC)
        target_compile_options(test_loader_hle PRIVATE /W4 /permissive- /EHsc /DNOMINMAX /DWIN32_LEAN_AND_MEAN)
        target_compile_options(test_runtime_core PRIVATE /W4 /permissive- /EHsc)
        target_compile_options(test_dynarmic_smoke PRIVATE /W4 /permissive- /EHsc /DNOMINMAX /DWIN32_LEAN_AND_MEAN)
    endif()
    add_test(NAME dynarmic_smoke COMMAND test_dynarmic_smoke)

    find_package(Python3 COMPONENTS Interpreter QUIET)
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
        set_tests_properties(m1_guest_e2e PROPERTIES TIMEOUT 60)
    endif()
endif()
