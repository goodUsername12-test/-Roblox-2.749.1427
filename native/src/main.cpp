#include "offsets_2_749_1427.hpp"
#include <android/log.h>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <link.h>
#include <sys/mman.h>
#include <thread>
#include <unistd.h>

#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, "EPHS", __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, "EPHS", __VA_ARGS__)

namespace {
    struct ModuleInfo {
        std::uintptr_t base = 0;
        bool found = false;
    };

    std::atomic<std::uintptr_t> g_captured_state{0};
    std::uintptr_t g_hook_addr = 0;
    uint8_t g_orig_bytes[16]{};

    int find_libroblox_cb(struct dl_phdr_info* info, size_t, void* data) {
        if (!info->dlpi_name) return 0;
        if (std::strstr(info->dlpi_name, "libroblox.so") != nullptr) {
            auto* out = static_cast<ModuleInfo*>(data);
            out->base = static_cast<std::uintptr_t>(info->dlpi_addr);
            out->found = (out->base != 0);
            return 1;
        }
        return 0;
    }

    bool write_code(std::uintptr_t addr, const void* src, size_t len) {
        long page_size = sysconf(_SC_PAGESIZE);
        if (page_size <= 0) return false;
        std::uintptr_t page_start = addr & ~(static_cast<std::uintptr_t>(page_size) - 1);
        std::uintptr_t page_end = (addr + len + page_size - 1) & ~(static_cast<std::uintptr_t>(page_size) - 1);
        if (mprotect(reinterpret_cast<void*>(page_start), page_end - page_start, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
            return false;
        }
        std::memcpy(reinterpret_cast<void*>(addr), src, len);
        __builtin___clear_cache(reinterpret_cast<char*>(addr), reinterpret_cast<char*>(addr + len));
        mprotect(reinterpret_cast<void*>(page_start), page_end - page_start, PROT_READ | PROT_EXEC);
        return true;
    }

    int64_t hooked_task_spawn(void* L) {
        if (L != nullptr) {
            g_captured_state.store(reinterpret_cast<std::uintptr_t>(L), std::memory_order_release);
            LOGI("Captured lua_State* = %p", L);
        }
        if (g_hook_addr != 0) {
            write_code(g_hook_addr, g_orig_bytes, sizeof(g_orig_bytes));
        }
        using Fn = int64_t(*)(void*);
        return reinterpret_cast<Fn>(g_hook_addr)(L);
    }

    bool install_one_shot_hook(std::uintptr_t target, void* detour) {
        std::memcpy(g_orig_bytes, reinterpret_cast<const void*>(target), sizeof(g_orig_bytes));
        uint32_t stub[4]{};
        stub[0] = 0x58000050;
        stub[1] = 0xd61f0200;
        std::uintptr_t dst = reinterpret_cast<std::uintptr_t>(detour);
        stub[2] = static_cast<uint32_t>(dst & 0xffffffffu);
        stub[3] = static_cast<uint32_t>((dst >> 32) & 0xffffffffu);
        g_hook_addr = target;
        return write_code(target, stub, sizeof(stub));
    }

    void init_thread() {
        ModuleInfo mod{};
        for (int i = 0; i < 50 && !mod.found; ++i) {
            dl_iterate_phdr(find_libroblox_cb, &mod);
            if (!mod.found) {
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
            }
        }

        if (!mod.found) {
            LOGE("libroblox.so not found");
            return;
        }

        LOGI("libroblox.so base=0x%llx (version=%s)",
             static_cast<unsigned long long>(mod.base),
             ephs::offsets::kRobloxVersion);

        std::uintptr_t target = mod.base + ephs::offsets::kFnTaskSpawnWrapper;
        if (!install_one_shot_hook(target, reinterpret_cast<void*>(&hooked_task_spawn))) {
            LOGE("Failed to install one-shot hook at 0x%llx", static_cast<unsigned long long>(target));
            return;
        }
        LOGI("One-shot hook armed at 0x%llx", static_cast<unsigned long long>(target));
    }
}

__attribute__((constructor))
void ephs_entry() {
    std::thread(init_thread).detach();
}
