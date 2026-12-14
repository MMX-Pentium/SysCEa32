# Provide header-only Boost::boost for Dynarmic when system/vcpkg Boost is not installed.
include(FetchContent)

function(wcecl_x64_ensure_boost)
    # Prefer an already-installed Boost (e.g. via vcpkg or Boost_ROOT) if available.
    find_package(Boost 1.57 QUIET CONFIG)
    if(Boost_FOUND AND TARGET Boost::boost)
        message(STATUS "WCECL x64: using preinstalled Boost ${Boost_VERSION}")
        return()
    endif()

    set(WCECL_BOOST_VERSION "1.87.0")
    set(WCECL_BOOST_URL
        "https://github.com/boostorg/boost/releases/download/boost-${WCECL_BOOST_VERSION}/boost-${WCECL_BOOST_VERSION}-b2-nodocs.tar.xz")
    set(WCECL_BOOST_SHA256
        "3abd7a51118a5dd74673b25e0a3f0a4ab1752d8d618f4b8cea84a603aeecc680")

    message(STATUS "WCECL x64: fetching header-only Boost ${WCECL_BOOST_VERSION} via FetchContent...")
    FetchContent_Declare(
        boost_headers
        URL "${WCECL_BOOST_URL}"
        URL_HASH "SHA256=${WCECL_BOOST_SHA256}"
        DOWNLOAD_EXTRACT_TIMESTAMP TRUE
    )
    FetchContent_MakeAvailable(boost_headers)

    set(_boost_inc "${boost_headers_SOURCE_DIR}")
    if(NOT EXISTS "${_boost_inc}/boost/version.hpp")
        message(FATAL_ERROR "Fetched Boost archive does not contain boost/version.hpp under ${_boost_inc}")
    endif()

    set(_shim_dir "${CMAKE_BINARY_DIR}/cmake_shims/Boost")
    file(MAKE_DIRECTORY "${_shim_dir}")

    file(WRITE "${_shim_dir}/BoostConfig.cmake"
"if(NOT TARGET Boost::boost)
    add_library(Boost::boost INTERFACE IMPORTED)
    set_target_properties(Boost::boost PROPERTIES
        INTERFACE_INCLUDE_DIRECTORIES \"${_boost_inc}\"
    )
endif()
set(Boost_FOUND TRUE)
set(Boost_VERSION \"${WCECL_BOOST_VERSION}\")
set(Boost_INCLUDE_DIRS \"${_boost_inc}\")
")

    file(WRITE "${_shim_dir}/BoostConfigVersion.cmake"
"set(PACKAGE_VERSION \"${WCECL_BOOST_VERSION}\")
if(PACKAGE_FIND_VERSION VERSION_GREATER PACKAGE_VERSION)
    set(PACKAGE_VERSION_COMPATIBLE FALSE)
else()
    set(PACKAGE_VERSION_COMPATIBLE TRUE)
    if(PACKAGE_FIND_VERSION VERSION_EQUAL PACKAGE_VERSION)
        set(PACKAGE_VERSION_EXACT TRUE)
    endif()
endif()
")

    set(Boost_DIR "${_shim_dir}" CACHE PATH "Generated Boost header-only config directory" FORCE)
    list(PREPEND CMAKE_PREFIX_PATH "${_shim_dir}")
    set(CMAKE_PREFIX_PATH "${CMAKE_PREFIX_PATH}" PARENT_SCOPE)
endfunction()
