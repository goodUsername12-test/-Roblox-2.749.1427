cmake_minimum_required(VERSION 3.22.1)
project(ephs LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(LUAU_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../third_party/luau")

add_library(luau_compiler_ephs STATIC
    "${LUAU_ROOT}/Common/src/BytecodeWire.cpp"
    "${LUAU_ROOT}/Common/src/StringUtils.cpp"
    "${LUAU_ROOT}/Common/src/TimeTrace.cpp"
    "${LUAU_ROOT}/Ast/src/Allocator.cpp"
    "${LUAU_ROOT}/Ast/src/Ast.cpp"
    "${LUAU_ROOT}/Ast/src/Confusables.cpp"
    "${LUAU_ROOT}/Ast/src/Cst.cpp"
    "${LUAU_ROOT}/Ast/src/Lexer.cpp"
    "${LUAU_ROOT}/Ast/src/Location.cpp"
    "${LUAU_ROOT}/Ast/src/Parser.cpp"
    "${LUAU_ROOT}/Ast/src/PrettyPrinter.cpp"
    "${LUAU_ROOT}/Bytecode/src/BytecodeBuilder.cpp"
    "${LUAU_ROOT}/Compiler/src/BuiltinFolding.cpp"
    "${LUAU_ROOT}/Compiler/src/Builtins.cpp"
    "${LUAU_ROOT}/Compiler/src/Compiler.cpp"
    "${LUAU_ROOT}/Compiler/src/ConstantFolding.cpp"
    "${LUAU_ROOT}/Compiler/src/CostModel.cpp"
    "${LUAU_ROOT}/Compiler/src/TableShape.cpp"
    "${LUAU_ROOT}/Compiler/src/Types.cpp"
    "${LUAU_ROOT}/Compiler/src/ValueTracking.cpp"
    "${LUAU_ROOT}/Compiler/src/lcode.cpp"
)
target_compile_features(luau_compiler_ephs PRIVATE cxx_std_17)
target_include_directories(luau_compiler_ephs SYSTEM PUBLIC
    "${LUAU_ROOT}/Common/include"
    "${LUAU_ROOT}/Ast/include"
    "${LUAU_ROOT}/Bytecode/include"
    "${LUAU_ROOT}/Compiler/include"
)
target_compile_options(luau_compiler_ephs PRIVATE
    -O2
    -fvisibility=hidden
    -ffunction-sections
    -fdata-sections
    -fexceptions
    -fno-rtti
)

add_library(ephs SHARED
    src/arm64_hook.cpp
    src/stealth_guard.cpp
    src/drawing_renderer.cpp
    src/unc_runtime.cpp
    src/delta_ui.cpp
    src/android_storage.cpp
    src/device_compat.cpp
    src/luau_bytecode_codec.cpp
    src/luau_vm.cpp
    src/main.cpp
)

target_include_directories(ephs PRIVATE include)
target_compile_options(ephs PRIVATE
    -O2
    -fvisibility=hidden
    -ffunction-sections
    -fdata-sections
    -fexceptions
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
target_link_libraries(ephs PRIVATE luau_compiler_ephs log android EGL GLESv2)
