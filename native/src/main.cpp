#include "ephs/android_storage.hpp"
#include "ephs/luau_vm.hpp"
#include "ephs/unc_runtime.hpp"

#include <chrono>
#include <memory>
#include <thread>

#ifdef __ANDROID__
#include <dlfcn.h>
#include <jni.h>
#include <android/log.h>
#endif

namespace {

std::unique_ptr<ephs::unc::RuntimeBroker> g_broker_ptr;
std::unique_ptr<ephs::vm::ExecutorEngine> g_engine_ptr;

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
#ifdef __ANDROID__
    // Wait briefly so libroblox.so finishes dlopen/RELRO and Application/ART initialization
    for (int i = 0; i < 100; ++i) {
        if (JavaVM* vm = discover_java_vm()) {
            ephs::android::set_java_vm(vm);
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(300));
#endif
    __android_log_print(ANDROID_LOG_INFO, "EPHS", "bootstrap_thread: jvm=%p", (void*)ephs::android::get_java_vm());
    auto init_st = ephs::android::initialize_storage_paths(false);
    __android_log_print(ANDROID_LOG_INFO, "EPHS", "storage=%s", init_st.resolved_root_dir.c_str());
    g_broker_ptr = std::make_unique<ephs::unc::RuntimeBroker>(init_st.resolved_root_dir);
    g_engine_ptr = std::make_unique<ephs::vm::ExecutorEngine>(*g_broker_ptr);
    g_engine_ptr->start();
}

}  // namespace

#ifdef __ANDROID__
__attribute__((constructor, visibility("hidden")))
void ephs_module_init() {
#ifdef EPHS_DEBUG_LOG
    __android_log_print(ANDROID_LOG_INFO, "EPHS", "ephs_module_init entered");
#endif
    std::thread(bootstrap_thread).detach();
}
#endif
