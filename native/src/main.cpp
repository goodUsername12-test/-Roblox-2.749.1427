#include "ephs/android_storage.hpp"
#include "ephs/luau_vm.hpp"
#include "ephs/unc_runtime.hpp"

#include <memory>
#include <thread>

#ifdef __ANDROID__
#include <dlfcn.h>
#include <jni.h>
#endif

namespace {

std::unique_ptr<ephs::unc::RuntimeBroker> g_broker_ptr;
std::unique_ptr<ephs::vm::ExecutorEngine> g_engine_ptr;

void bootstrap_thread() {
#ifdef __ANDROID__
    // Obtain JavaVM* from libart / JNI_GetCreatedJavaVMs without exporting symbols
    using FnGetVMs = jint (*)(JavaVM**, jsize, jsize*);
    if (auto* fn = reinterpret_cast<FnGetVMs>(dlsym(RTLD_DEFAULT, "JNI_GetCreatedJavaVMs"))) {
        JavaVM* vms[2]{};
        jsize count = 0;
        if (fn(vms, 2, &count) == JNI_OK && count > 0 && vms[0]) {
            ephs::android::set_java_vm(vms[0]);
        }
    }
#endif
    auto init_st = ephs::android::initialize_storage_paths(false);
    g_broker_ptr = std::make_unique<ephs::unc::RuntimeBroker>(init_st.resolved_root_dir);
    g_engine_ptr = std::make_unique<ephs::vm::ExecutorEngine>(*g_broker_ptr);
    g_engine_ptr->start();
}

}  // namespace

#ifdef __ANDROID__
__attribute__((constructor, visibility("hidden")))
void ephs_module_init() {
    std::thread(bootstrap_thread).detach();
}
#endif
