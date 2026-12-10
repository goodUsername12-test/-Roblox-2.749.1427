#include "ephs/android_storage.hpp"
#include "ephs/device_compat.hpp"
#include "ephs/luau_vm.hpp"
#include "ephs/unc_runtime.hpp"

#include <chrono>
#include <memory>
#include <mutex>
#include <thread>

#ifdef __ANDROID__
#include <dlfcn.h>
#include <jni.h>
#endif

namespace {

std::unique_ptr<ephs::unc::RuntimeBroker> g_broker_ptr;
std::unique_ptr<ephs::vm::ExecutorEngine> g_engine_ptr;
std::once_flag g_boot_once;

#ifdef __ANDROID__
JavaVM* discover_java_vm() noexcept {
    using FnGetVMs = jint (*)(JavaVM**, jsize, jsize*);
    auto try_handle = [](void* handle) -> JavaVM* {
        if (!handle) return nullptr;
        auto* fn = reinterpret_cast<FnGetVMs>(dlsym(handle, "JNI_GetCreatedJavaVMs"));
        if (!fn) return nullptr;
        JavaVM* vms[2]{};
        jsize count = 0;
        if (fn(vms, 2, &count) == JNI_OK && count > 0 && vms[0]) {
            return vms[0];
        }
        return nullptr;
    };

    if (JavaVM* vm = try_handle(RTLD_DEFAULT)) return vm;
    if (void* nh = dlopen("libnativehelper.so", RTLD_NOW | RTLD_NOLOAD)) {
        JavaVM* vm = try_handle(nh);
        dlclose(nh);
        if (vm) return vm;
    }
    if (void* art = dlopen("libart.so", RTLD_NOW | RTLD_NOLOAD)) {
        JavaVM* vm = try_handle(art);
        dlclose(art);
        if (vm) return vm;
    }
    return nullptr;
}
#endif

void bootstrap_thread() {
    const auto prof = ephs::compat::probe_current_device();
    if (prof.compile_abi != ephs::compat::CpuAbi::Arm64V8a ||
        prof.translation != ephs::compat::BinaryTranslation::None) {
        return;
    }
#ifdef __ANDROID__
    if (!ephs::android::get_java_vm()) {
        for (int i = 0; i < 100; ++i) {
            if (JavaVM* vm = ephs::android::get_java_vm()) {
                (void)vm;
                break;
            }
            if (JavaVM* vm = discover_java_vm()) {
                ephs::android::set_java_vm(vm);
                break;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
#endif
    ephs::android::StorageInitResult init_st{};
    for (int attempt = 0; attempt < 40; ++attempt) {
        init_st = ephs::android::initialize_storage_paths(false);
        if (init_st.resolved_root_dir.find("/data/") != std::string::npos ||
            init_st.resolved_root_dir.find("/storage/") != std::string::npos) {
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
    g_broker_ptr = std::make_unique<ephs::unc::RuntimeBroker>(init_st.resolved_root_dir);
    g_engine_ptr = std::make_unique<ephs::vm::ExecutorEngine>(*g_broker_ptr);
    g_engine_ptr->start();
}

void ensure_bootstrap_started() {
    std::call_once(g_boot_once, []() {
        std::thread(bootstrap_thread).detach();
    });
}

}  // namespace

#ifdef __ANDROID__
extern "C" __attribute__((visibility("default")))
int ephs_check_device_compat() {
    const auto prof = ephs::compat::probe_current_device();
    if (prof.compile_abi != ephs::compat::CpuAbi::Arm64V8a) return 0;
    if (prof.translation != ephs::compat::BinaryTranslation::None) return 0;
    if (prof.android_sdk > 0 && prof.android_sdk < 26) return 0;
    return 1;
}

extern "C" __attribute__((visibility("default")))
void ephs_bootstrap_with_jvm(JavaVM* vm) {
    if (vm) {
        ephs::android::set_java_vm(vm);
    }
    if (ephs_check_device_compat() == 0) {
        return;
    }
    ensure_bootstrap_started();
}

__attribute__((constructor, visibility("hidden")))
void ephs_module_init() {
    if (ephs_check_device_compat() != 0) {
        ensure_bootstrap_started();
    }
}
#endif
