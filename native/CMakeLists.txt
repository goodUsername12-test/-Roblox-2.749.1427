cmake_minimum_required(VERSION 3.22.1)
project(ephs LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_library(ephs SHARED
    src/arm64_hook.cpp
    src/stealth_guard.cpp
    src/drawing_renderer.cpp
    src/unc_runtime.cpp
    src/delta_ui.cpp
    src/android_storage.cpp
    src/device_compat.cpp
    src/luau_vm.cpp
    src/main.cpp
)

target_include_directories(ephs PRIVATE include)
target_compile_options(ephs PRIVATE
    -O2
    -fvisibility=hidden
    -ffunction-sections
    -fdata-sections
    -fno-rtti
    -Wall
    -Wextra
    -Wpedantic
    -Werror
    -Wshadow
)
target_link_options(ephs PRIVATE
    -Wl,--gc-sections
    -Wl,--exclude-libs,ALL
    -Wl,-z,max-page-size=16384
    -Wl,--strip-all
)
target_link_libraries(ephs PRIVATE log android EGL GLESv2)
