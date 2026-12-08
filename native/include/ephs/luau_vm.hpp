#pragma once

#include "ephs/config_2_749_1427.hpp"
#include "ephs/unc_runtime.hpp"

#include <atomic>
#include <cstdint>
#include <string>

namespace ephs::vm {

struct VmHookStatus {
    bool libroblox_found = false;
    std::uintptr_t libroblox_base = 0;
    bool egl_hook_installed = false;
    bool vulkan_hook_installed = false;
    bool input_hook_installed = false;
    bool task_spawn_hook_installed = false;
    bool lua_state_captured = false;
    std::uintptr_t captured_lua_state = 0;
    bool live_exec_ready = false;
    std::string gate_reason;
};

class ExecutorEngine {
public:
    explicit ExecutorEngine(unc::RuntimeBroker& broker);

    // Initializes module validation and installs safe hooks on Android.
    bool start();
    void stop();

    // Called on the Luau thread whenever task_spawn hook captures L.
    void on_luau_thread_tick(void* lua_state);

    VmHookStatus status() const;

private:
    bool g_ui_autoexec_disabled() const noexcept;
    unc::RuntimeBroker& broker_;
    std::atomic<bool> running_{false};
    std::atomic<std::uintptr_t> captured_state_{0};
    std::atomic<bool> autoexec_ran_{false};
    VmHookStatus status_;
};

}  // namespace ephs::vm
