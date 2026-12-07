#pragma once

#include <string>
#include <string_view>

#ifdef __ANDROID__
#include <jni.h>
#endif

namespace ephs::android {

struct StorageInitResult {
    bool has_all_files_permission = false;
    std::string resolved_root_dir;
    std::string status_detail;
};

#ifdef __ANDROID__
void set_java_vm(JavaVM* vm) noexcept;
JavaVM* get_java_vm() noexcept;
jclass find_app_class(JNIEnv* env, const char* dot_class_name);
StorageInitResult initialize_storage_paths(bool prompt_if_missing);
bool request_all_files_access_popup();
std::string get_clipboard_text();
bool set_clipboard_text(std::string_view text);
#else
StorageInitResult initialize_storage_paths(bool prompt_if_missing);
bool request_all_files_access_popup();
std::string get_clipboard_text();
bool set_clipboard_text(std::string_view text);
#endif

}  // namespace ephs::android
