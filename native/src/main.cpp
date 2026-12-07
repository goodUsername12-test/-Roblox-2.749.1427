#include "offsets_2_749_1427.hpp"
#include <android/log.h>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <link.h>
#include <thread>

#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, "EPHS", __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, "EPHS", __VA_ARGS__)

namespace {
    struct ModuleInfo {
        std::uintptr_t base = 0;
        bool found = false;
    };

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

    void init_thread() {
        ModuleInfo mod{};
        for (int i = 0; i < 50 && !mod.found; ++i) {
            dl_iterate_phdr(find_libroblox_cb, &mod);
            if (!mod.found) {
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
            }
        }

        if (!mod.found) {
            LOGE("libroblox.so not found in process");
            return;
        }

        LOGI("libroblox.so base=0x%llx (target=%s)",
             static_cast<unsigned long long>(mod.base),
             ephs::offsets::kRobloxVersion);

        if (ephs::offsets::kFnLuauLoad == 0 || ephs::offsets::kFnLuaPcall == 0) {
            LOGI("Luau VM function RVAs are unset (0); waiting for prologue verification");
            return;
        }
    }
}

__attribute__((constructor))
void ephs_entry() {
    std::thread(init_thread).detach();
}
