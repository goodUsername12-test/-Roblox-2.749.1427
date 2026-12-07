#include "ephs/android_storage.hpp"

#include <atomic>

namespace ephs::android {

#ifdef __ANDROID__
namespace {
std::atomic<JavaVM*> g_jvm{nullptr};

jobject get_current_application(JNIEnv* env) {
    jclass at_cls = env->FindClass("android/app/ActivityThread");
    if (!at_cls) {
        env->ExceptionClear();
        return nullptr;
    }
    jmethodID cur_app_mid = env->GetStaticMethodID(at_cls, "currentApplication", "()Landroid/app/Application;");
    if (!cur_app_mid) {
        env->ExceptionClear();
        env->DeleteLocalRef(at_cls);
        return nullptr;
    }
    jobject app = env->CallStaticObjectMethod(at_cls, cur_app_mid);
    if (env->ExceptionCheck()) {
        env->ExceptionClear();
        app = nullptr;
    }
    env->DeleteLocalRef(at_cls);
    return app;
}

int get_android_sdk_int(JNIEnv* env) {
    jclass ver_cls = env->FindClass("android/os/Build$VERSION");
    if (!ver_cls) {
        env->ExceptionClear();
        return 0;
    }
    jfieldID sdk_fid = env->GetStaticFieldID(ver_cls, "SDK_INT", "I");
    int sdk = sdk_fid ? static_cast<int>(env->GetStaticIntField(ver_cls, sdk_fid)) : 0;
    if (env->ExceptionCheck()) env->ExceptionClear();
    env->DeleteLocalRef(ver_cls);
    return sdk;
}

void ensure_thread_looper(JNIEnv* env) {
    jclass looper_cls = env->FindClass("android/os/Looper");
    if (!looper_cls) {
        env->ExceptionClear();
        return;
    }
    jmethodID my_looper = env->GetStaticMethodID(looper_cls, "myLooper", "()Landroid/os/Looper;");
    jmethodID prepare = env->GetStaticMethodID(looper_cls, "prepare", "()V");
    if (my_looper && prepare) {
        jobject cur = env->CallStaticObjectMethod(looper_cls, my_looper);
        if (env->ExceptionCheck()) {
            env->ExceptionClear();
        } else if (!cur) {
            env->CallStaticVoidMethod(looper_cls, prepare);
            if (env->ExceptionCheck()) env->ExceptionClear();
        }
        if (cur) env->DeleteLocalRef(cur);
    }
    env->DeleteLocalRef(looper_cls);
}
}  // namespace

void set_java_vm(JavaVM* vm) noexcept {
    g_jvm.store(vm, std::memory_order_release);
}

JavaVM* get_java_vm() noexcept {
    return g_jvm.load(std::memory_order_acquire);
}

jclass find_app_class(JNIEnv* env, const char* dot_class_name) {
    if (!env || !dot_class_name) return nullptr;
    jobject app = get_current_application(env);
    if (!app) return nullptr;

    jclass ctx_cls = env->GetObjectClass(app);
    jmethodID get_cl = ctx_cls ? env->GetMethodID(ctx_cls, "getClassLoader", "()Ljava/lang/ClassLoader;") : nullptr;
    jobject cl = get_cl ? env->CallObjectMethod(app, get_cl) : nullptr;
    if (env->ExceptionCheck()) {
        env->ExceptionClear();
        cl = nullptr;
    }

    jclass loaded = nullptr;
    if (cl) {
        jclass cl_cls = env->GetObjectClass(cl);
        jmethodID load_cls = cl_cls ? env->GetMethodID(cl_cls, "loadClass", "(Ljava/lang/String;)Ljava/lang/Class;") : nullptr;
        jstring name_j = env->NewStringUTF(dot_class_name);
        if (load_cls && name_j) {
            loaded = static_cast<jclass>(env->CallObjectMethod(cl, load_cls, name_j));
            if (env->ExceptionCheck()) {
                env->ExceptionClear();
                loaded = nullptr;
            }
        }
        if (name_j) env->DeleteLocalRef(name_j);
        if (cl_cls) env->DeleteLocalRef(cl_cls);
        env->DeleteLocalRef(cl);
    }
    if (ctx_cls) env->DeleteLocalRef(ctx_cls);
    env->DeleteLocalRef(app);
    return loaded;
}

bool request_all_files_access_popup() {
    JavaVM* jvm = g_jvm.load(std::memory_order_acquire);
    if (!jvm) return false;
    JNIEnv* env = nullptr;
    bool attached = false;
    if (jvm->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_6) != JNI_OK) {
        if (jvm->AttachCurrentThread(&env, nullptr) != JNI_OK || !env) return false;
        attached = true;
    }

    bool launched = false;
    jobject app = get_current_application(env);
    const int sdk = get_android_sdk_int(env);
    if (app && sdk >= 30) {
        jclass env_cls = env->FindClass("android/os/Environment");
        jmethodID is_mgr = env_cls ? env->GetStaticMethodID(env_cls, "isExternalStorageManager", "()Z") : nullptr;
        jboolean already = (env_cls && is_mgr) ? env->CallStaticBooleanMethod(env_cls, is_mgr) : JNI_FALSE;
        if (env->ExceptionCheck()) {
            env->ExceptionClear();
            already = JNI_FALSE;
        }
        if (env_cls) env->DeleteLocalRef(env_cls);

        if (!already) {
            jclass ctx_cls = env->GetObjectClass(app);
            jmethodID get_pkg = env->GetMethodID(ctx_cls, "getPackageName", "()Ljava/lang/String;");
            jstring pkg_j = static_cast<jstring>(env->CallObjectMethod(app, get_pkg));
            const char* pkg_c = pkg_j ? env->GetStringUTFChars(pkg_j, nullptr) : nullptr;
            std::string pkg_uri = pkg_c ? (std::string("package:") + pkg_c) : "package:com.roblox.client";
            if (pkg_j && pkg_c) env->ReleaseStringUTFChars(pkg_j, pkg_c);
            if (pkg_j) env->DeleteLocalRef(pkg_j);

            jclass uri_cls = env->FindClass("android/net/Uri");
            jmethodID parse_mid = uri_cls ? env->GetStaticMethodID(uri_cls, "parse", "(Ljava/lang/String;)Landroid/net/Uri;") : nullptr;
            jstring uri_s = env->NewStringUTF(pkg_uri.c_str());
            jobject uri = (uri_cls && parse_mid) ? env->CallStaticObjectMethod(uri_cls, parse_mid, uri_s) : nullptr;

            jclass intent_cls = env->FindClass("android/content/Intent");
            jmethodID intent_ctor = intent_cls ? env->GetMethodID(intent_cls, "<init>", "(Ljava/lang/String;Landroid/net/Uri;)V") : nullptr;
            jmethodID add_flags = intent_cls ? env->GetMethodID(intent_cls, "addFlags", "(I)Landroid/content/Intent;") : nullptr;
            jstring action_s = env->NewStringUTF("android.settings.MANAGE_APP_ALL_FILES_ACCESS_PERMISSION");
            jobject intent = (intent_cls && intent_ctor && uri) ? env->NewObject(intent_cls, intent_ctor, action_s, uri) : nullptr;
            if (intent && add_flags) {
                env->CallObjectMethod(intent, add_flags, 0x10000000);
                jmethodID start_act = env->GetMethodID(ctx_cls, "startActivity", "(Landroid/content/Intent;)V");
                if (start_act) {
                    env->CallVoidMethod(app, start_act, intent);
                    if (!env->ExceptionCheck()) launched = true;
                    else env->ExceptionClear();
                }
            }
            if (intent) env->DeleteLocalRef(intent);
            if (action_s) env->DeleteLocalRef(action_s);
            if (intent_cls) env->DeleteLocalRef(intent_cls);
            if (uri) env->DeleteLocalRef(uri);
            if (uri_s) env->DeleteLocalRef(uri_s);
            if (uri_cls) env->DeleteLocalRef(uri_cls);
            env->DeleteLocalRef(ctx_cls);
        }
    }
    if (app) env->DeleteLocalRef(app);
    if (attached) jvm->DetachCurrentThread();
    return launched;
}

std::string get_clipboard_text() {
    JavaVM* jvm = g_jvm.load(std::memory_order_acquire);
    if (!jvm) return {};
    JNIEnv* env = nullptr;
    bool attached = false;
    if (jvm->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_6) != JNI_OK) {
        if (jvm->AttachCurrentThread(&env, nullptr) != JNI_OK || !env) return {};
        attached = true;
    }
    ensure_thread_looper(env);
    std::string result;
    jobject app = get_current_application(env);
    if (app) {
        jclass ctx_cls = env->GetObjectClass(app);
        jmethodID get_svc = ctx_cls ? env->GetMethodID(ctx_cls, "getSystemService", "(Ljava/lang/String;)Ljava/lang/Object;") : nullptr;
        jstring svc_name = env->NewStringUTF("clipboard");
        jobject cm = (get_svc && svc_name) ? env->CallObjectMethod(app, get_svc, svc_name) : nullptr;
        if (env->ExceptionCheck()) {
            env->ExceptionClear();
            cm = nullptr;
        }
        if (cm) {
            jclass cm_cls = env->GetObjectClass(cm);
            jmethodID has_prim = cm_cls ? env->GetMethodID(cm_cls, "hasPrimaryClip", "()Z") : nullptr;
            jmethodID get_prim = cm_cls ? env->GetMethodID(cm_cls, "getPrimaryClip", "()Landroid/content/ClipData;") : nullptr;
            jboolean has = (has_prim && env->CallBooleanMethod(cm, has_prim));
            if (env->ExceptionCheck()) { env->ExceptionClear(); has = JNI_FALSE; }
            if (has && get_prim) {
                jobject clip = env->CallObjectMethod(cm, get_prim);
                if (env->ExceptionCheck()) { env->ExceptionClear(); clip = nullptr; }
                if (clip) {
                    jclass clip_cls = env->GetObjectClass(clip);
                    jmethodID get_cnt = env->GetMethodID(clip_cls, "getItemCount", "()I");
                    jmethodID get_item = env->GetMethodID(clip_cls, "getItemAt", "(I)Landroid/content/ClipData$Item;");
                    if (get_cnt && get_item && env->CallIntMethod(clip, get_cnt) > 0) {
                        jobject item = env->CallObjectMethod(clip, get_item, 0);
                        if (item) {
                            jclass item_cls = env->GetObjectClass(item);
                            jmethodID coerce = env->GetMethodID(item_cls, "coerceToText", "(Landroid/content/Context;)Ljava/lang/CharSequence;");
                            jobject cs = coerce ? env->CallObjectMethod(item, coerce, app) : nullptr;
                            if (env->ExceptionCheck()) { env->ExceptionClear(); cs = nullptr; }
                            if (cs) {
                                jclass cs_cls = env->GetObjectClass(cs);
                                jmethodID to_str = env->GetMethodID(cs_cls, "toString", "()Ljava/lang/String;");
                                jstring js = to_str ? static_cast<jstring>(env->CallObjectMethod(cs, to_str)) : nullptr;
                                if (js) {
                                    const char* utf = env->GetStringUTFChars(js, nullptr);
                                    if (utf) {
                                        result = utf;
                                        env->ReleaseStringUTFChars(js, utf);
                                    }
                                    env->DeleteLocalRef(js);
                                }
                                env->DeleteLocalRef(cs_cls);
                                env->DeleteLocalRef(cs);
                            }
                            env->DeleteLocalRef(item_cls);
                            env->DeleteLocalRef(item);
                        }
                    }
                    env->DeleteLocalRef(clip_cls);
                    env->DeleteLocalRef(clip);
                }
            }
            if (cm_cls) env->DeleteLocalRef(cm_cls);
            env->DeleteLocalRef(cm);
        }
        if (svc_name) env->DeleteLocalRef(svc_name);
        if (ctx_cls) env->DeleteLocalRef(ctx_cls);
        env->DeleteLocalRef(app);
    }
    if (attached) jvm->DetachCurrentThread();
    return result;
}

bool set_clipboard_text(std::string_view text) {
    JavaVM* jvm = g_jvm.load(std::memory_order_acquire);
    if (!jvm) return false;
    JNIEnv* env = nullptr;
    bool attached = false;
    if (jvm->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_6) != JNI_OK) {
        if (jvm->AttachCurrentThread(&env, nullptr) != JNI_OK || !env) return false;
        attached = true;
    }
    ensure_thread_looper(env);
    bool ok = false;
    jobject app = get_current_application(env);
    if (app) {
        jclass ctx_cls = env->GetObjectClass(app);
        jmethodID get_svc = ctx_cls ? env->GetMethodID(ctx_cls, "getSystemService", "(Ljava/lang/String;)Ljava/lang/Object;") : nullptr;
        jstring svc_name = env->NewStringUTF("clipboard");
        jobject cm = (get_svc && svc_name) ? env->CallObjectMethod(app, get_svc, svc_name) : nullptr;
        if (env->ExceptionCheck()) { env->ExceptionClear(); cm = nullptr; }
        if (cm) {
            jclass clip_cls = env->FindClass("android/content/ClipData");
            jmethodID new_plain = clip_cls ? env->GetStaticMethodID(clip_cls, "newPlainText", "(Ljava/lang/CharSequence;Ljava/lang/CharSequence;)Landroid/content/ClipData;") : nullptr;
            jclass cm_cls = env->GetObjectClass(cm);
            jmethodID set_prim = cm_cls ? env->GetMethodID(cm_cls, "setPrimaryClip", "(Landroid/content/ClipData;)V") : nullptr;
            std::string tmp(text);
            jstring label_j = env->NewStringUTF("text");
            jstring text_j = env->NewStringUTF(tmp.c_str());
            if (new_plain && set_prim && label_j && text_j) {
                jobject cd = env->CallStaticObjectMethod(clip_cls, new_plain, label_j, text_j);
                if (cd) {
                    env->CallVoidMethod(cm, set_prim, cd);
                    if (!env->ExceptionCheck()) ok = true;
                    else env->ExceptionClear();
                    env->DeleteLocalRef(cd);
                }
            }
            if (text_j) env->DeleteLocalRef(text_j);
            if (label_j) env->DeleteLocalRef(label_j);
            if (cm_cls) env->DeleteLocalRef(cm_cls);
            if (clip_cls) env->DeleteLocalRef(clip_cls);
            env->DeleteLocalRef(cm);
        }
        if (svc_name) env->DeleteLocalRef(svc_name);
        if (ctx_cls) env->DeleteLocalRef(ctx_cls);
        env->DeleteLocalRef(app);
    }
    if (attached) jvm->DetachCurrentThread();
    return ok;
}

StorageInitResult initialize_storage_paths(bool prompt_if_missing) {
    StorageInitResult res;
    res.resolved_root_dir = "/sdcard/Android/data/com.roblox.client/files/EPHS";
    res.status_detail = "Default Android scoped fallback";

    JavaVM* jvm = g_jvm.load(std::memory_order_acquire);
    if (!jvm) return res;
    JNIEnv* env = nullptr;
    bool attached = false;
    if (jvm->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_6) != JNI_OK) {
        if (jvm->AttachCurrentThread(&env, nullptr) != JNI_OK || !env) return res;
        attached = true;
    }

    const int sdk = get_android_sdk_int(env);
    bool all_files = false;
    if (sdk >= 30) {
        jclass env_cls = env->FindClass("android/os/Environment");
        jmethodID is_mgr = env_cls ? env->GetStaticMethodID(env_cls, "isExternalStorageManager", "()Z") : nullptr;
        if (env_cls && is_mgr) {
            all_files = (env->CallStaticBooleanMethod(env_cls, is_mgr) == JNI_TRUE);
            if (env->ExceptionCheck()) { env->ExceptionClear(); all_files = false; }
        }
        if (env_cls) env->DeleteLocalRef(env_cls);
    }

    jobject app = get_current_application(env);
    if (all_files) {
        res.has_all_files_permission = true;
        res.resolved_root_dir = "/sdcard/EPHS";
        res.status_detail = "All-files access granted (/sdcard/EPHS)";
    } else if (app) {
        jclass ctx_cls = env->GetObjectClass(app);
        jmethodID get_ext = env->GetMethodID(ctx_cls, "getExternalFilesDir", "(Ljava/lang/String;)Ljava/io/File;");
        jobject file_obj = get_ext ? env->CallObjectMethod(app, get_ext, static_cast<jobject>(nullptr)) : nullptr;
        if (!file_obj) {
            jmethodID get_files = env->GetMethodID(ctx_cls, "getFilesDir", "()Ljava/io/File;");
            file_obj = get_files ? env->CallObjectMethod(app, get_files) : nullptr;
        }
        if (file_obj) {
            jclass f_cls = env->GetObjectClass(file_obj);
            jmethodID get_abs = env->GetMethodID(f_cls, "getAbsolutePath", "()Ljava/lang/String;");
            jstring path_j = get_abs ? static_cast<jstring>(env->CallObjectMethod(file_obj, get_abs)) : nullptr;
            if (path_j) {
                const char* c = env->GetStringUTFChars(path_j, nullptr);
                if (c) {
                    res.resolved_root_dir = std::string(c) + "/EPHS";
                    env->ReleaseStringUTFChars(path_j, c);
                }
                env->DeleteLocalRef(path_j);
            }
            env->DeleteLocalRef(f_cls);
            env->DeleteLocalRef(file_obj);
        }
        env->DeleteLocalRef(ctx_cls);
        res.status_detail = "Using scoped app storage (" + res.resolved_root_dir + ")";
        if (prompt_if_missing && sdk >= 30) {
            request_all_files_access_popup();
        }
    }
    if (app) env->DeleteLocalRef(app);
    if (attached) jvm->DetachCurrentThread();
    return res;
}
#else
StorageInitResult initialize_storage_paths(bool) {
    StorageInitResult res;
    res.has_all_files_permission = false;
    res.resolved_root_dir = "./EPHS_host";
    res.status_detail = "Host test storage";
    return res;
}

bool request_all_files_access_popup() {
    return false;
}

std::string get_clipboard_text() {
    return {};
}

bool set_clipboard_text(std::string_view) {
    return false;
}
#endif

}  // namespace ephs::android
