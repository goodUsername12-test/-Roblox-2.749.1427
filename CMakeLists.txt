cmake_minimum_required(VERSION 3.22.1)
project(ephs_mobile_executor VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(EPHS_CORE_SOURCES
    native/src/arm64_hook.cpp
    native/src/stealth_guard.cpp
    native/src/drawing_renderer.cpp
    native/src/unc_runtime.cpp
    native/src/delta_ui.cpp
    native/src/android_storage.cpp
    native/src/device_compat.cpp
    native/src/luau_vm.cpp
)

if(ANDROID)
    add_library(ephs SHARED
        ${EPHS_CORE_SOURCES}
        native/src/main.cpp
    )
    target_include_directories(ephs PRIVATE native/include)
    target_compile_options(ephs PRIVATE
        -O2
        -fvisibility=hidden
        -ffunction-sections
        -fdata-sections
        -Wall
        -Wextra
        -Wpedantic
        -Werror
        -Wshadow
    )
    target_link_options(ephs PRIVATE
        -Wl,--gc-sections
        -Wl,--exclude-libs,ALL
    )
    target_link_libraries(ephs PRIVATE log android EGL GLESv2)
else()
    add_executable(ephs_host_tests
        ${EPHS_CORE_SOURCES}
        tests/test_ephs.cpp
    )
    target_include_directories(ephs_host_tests PRIVATE native/include)
    target_compile_options(ephs_host_tests PRIVATE
        -O2
        -Wall
        -Wextra
        -Wpedantic
        -Werror
        -Wshadow
    )
    enable_testing()
    add_test(NAME ephs_host_tests COMMAND ephs_host_tests)
endif()
