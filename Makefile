CXX ?= g++
CXXFLAGS := -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -Wshadow -Inative/include -isystem third_party/luau/Common/include -isystem third_party/luau/Ast/include -isystem third_party/luau/Compiler/include -isystem third_party/luau/Bytecode/include
LUAU_CXXFLAGS := -std=c++17 -O2 -Ithird_party/luau/Common/include -Ithird_party/luau/Ast/include -Ithird_party/luau/Bytecode/include -Ithird_party/luau/Compiler/include
ASAN_FLAGS := -fsanitize=address,undefined -fno-omit-frame-pointer -g

LUAU_SRCS := \
	third_party/luau/Common/src/BytecodeWire.cpp \
	third_party/luau/Common/src/StringUtils.cpp \
	third_party/luau/Common/src/TimeTrace.cpp \
	third_party/luau/Ast/src/Allocator.cpp \
	third_party/luau/Ast/src/Ast.cpp \
	third_party/luau/Ast/src/Confusables.cpp \
	third_party/luau/Ast/src/Cst.cpp \
	third_party/luau/Ast/src/Lexer.cpp \
	third_party/luau/Ast/src/Location.cpp \
	third_party/luau/Ast/src/Parser.cpp \
	third_party/luau/Ast/src/PrettyPrinter.cpp \
	third_party/luau/Bytecode/src/BytecodeBuilder.cpp \
	third_party/luau/Compiler/src/BuiltinFolding.cpp \
	third_party/luau/Compiler/src/Builtins.cpp \
	third_party/luau/Compiler/src/Compiler.cpp \
	third_party/luau/Compiler/src/ConstantFolding.cpp \
	third_party/luau/Compiler/src/CostModel.cpp \
	third_party/luau/Compiler/src/TableShape.cpp \
	third_party/luau/Compiler/src/Types.cpp \
	third_party/luau/Compiler/src/ValueTracking.cpp \
	third_party/luau/Compiler/src/lcode.cpp

SRCS := \
	native/src/arm64_hook.cpp \
	native/src/stealth_guard.cpp \
	native/src/drawing_renderer.cpp \
	native/src/unc_runtime.cpp \
	native/src/delta_ui.cpp \
	native/src/android_storage.cpp \
	native/src/device_compat.cpp \
	native/src/luau_bytecode_codec.cpp \
	native/src/luau_vm.cpp \
	tests/test_ephs.cpp

LUAU_OBJS := $(patsubst %.cpp,build_host/luau_rel/%.o,$(notdir $(LUAU_SRCS)))
LUAU_ASAN_OBJS := $(patsubst %.cpp,build_host/luau_asan/%.o,$(notdir $(LUAU_SRCS)))

all: ephs_host_tests

build_host/luau_rel/libluau.a: $(LUAU_SRCS)
	mkdir -p build_host/luau_rel
	printf '%s\n' $(LUAU_SRCS) | xargs -P $$(nproc 2>/dev/null || echo 4) -I{} sh -c 'obj="build_host/luau_rel/$$(basename "$$1" .cpp).o"; if [ "$$1" -nt "$$obj" ] || [ ! -f "$$obj" ]; then '"$(CXX)"' '"$(LUAU_CXXFLAGS)"' -c "$$1" -o "$$obj"; fi' _ {}
	ar rcs $@ build_host/luau_rel/*.o

build_host/luau_asan/libluau.a: $(LUAU_SRCS)
	mkdir -p build_host/luau_asan
	printf '%s\n' $(LUAU_SRCS) | xargs -P $$(nproc 2>/dev/null || echo 4) -I{} sh -c 'obj="build_host/luau_asan/$$(basename "$$1" .cpp).o"; if [ "$$1" -nt "$$obj" ] || [ ! -f "$$obj" ]; then '"$(CXX)"' '"$(LUAU_CXXFLAGS)"' '"$(ASAN_FLAGS)"' -c "$$1" -o "$$obj"; fi' _ {}
	ar rcs $@ build_host/luau_asan/*.o

ephs_host_tests: $(SRCS) build_host/luau_rel/libluau.a
	mkdir -p build_host
	$(CXX) $(CXXFLAGS) $(SRCS) build_host/luau_rel/libluau.a -pthread -o build_host/ephs_host_tests

test: build_host/luau_rel/libluau.a
	mkdir -p build_host
	$(CXX) $(CXXFLAGS) $(SRCS) build_host/luau_rel/libluau.a -pthread -o build_host/ephs_host_tests
	./build_host/ephs_host_tests

asan-test: build_host/luau_asan/libluau.a
	mkdir -p build_host
	$(CXX) $(CXXFLAGS) $(ASAN_FLAGS) $(SRCS) build_host/luau_asan/libluau.a -pthread -o build_host/ephs_host_tests_asan
	./build_host/ephs_host_tests_asan

clean:
	rm -rf build build_host
