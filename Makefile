CXX ?= g++
CXXFLAGS := -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -Wshadow -Inative/include
ASAN_FLAGS := -fsanitize=address,undefined -fno-omit-frame-pointer -g

SRCS := \
	native/src/arm64_hook.cpp \
	native/src/stealth_guard.cpp \
	native/src/drawing_renderer.cpp \
	native/src/unc_runtime.cpp \
	native/src/delta_ui.cpp \
	native/src/android_storage.cpp \
	native/src/device_compat.cpp \
	native/src/luau_vm.cpp \
	tests/test_ephs.cpp

all: ephs_host_tests

ephs_host_tests: $(SRCS)
	$(CXX) $(CXXFLAGS) $(SRCS) -pthread -o build_host/ephs_host_tests

test:
	mkdir -p build_host
	$(CXX) $(CXXFLAGS) $(SRCS) -pthread -o build_host/ephs_host_tests
	./build_host/ephs_host_tests

asan-test:
	mkdir -p build_host
	$(CXX) $(CXXFLAGS) $(ASAN_FLAGS) $(SRCS) -pthread -o build_host/ephs_host_tests_asan
	./build_host/ephs_host_tests_asan

clean:
	rm -rf build build_host
