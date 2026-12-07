#pragma once

#include <string>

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
// Captures JavaVM* from JNI_OnLoad or JNIEnv* and checks/requests Android storage access:
// - Android 11+ (API 30+): checks Environment.isExternalStorageManager(); if missing, can launch
//   ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION popup as requested.
// - Always resolves a writable fallback (getExternalFilesDir / filesDir) so EPHS never fails to store scripts.
void set_java_vm(JavaVM* vm) noexcept;
StorageInitResult initialize_storage_paths(bool prompt_if_missing);
bool request_all_files_access_popup();
#else
StorageInitResult initialize_storage_paths(bool prompt_if_missing);
bool request_all_files_access_popup();
#endif

}  // namespace ephs::android
