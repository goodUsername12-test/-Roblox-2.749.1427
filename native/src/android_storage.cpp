#include "ephs/android_storage.hpp"

#include <atomic>

namespace ephs::android {

#ifdef __ANDROID__
namespace {
std::atomic<JavaVM*> g_jvm{nullptr};

bool clear_if_exception(JNIEnv* env) noexcept {
    if (env && env->ExceptionCheck()) {
        env->ExceptionClear();
        return true;
    }
    return false;
}

jobject get_current_application(JNIEnv* env) {
    if (!env) return nullptr;
    jclass at_cls = env->FindClass("android/app/ActivityThread");
    if (clear_if_exception(env) || !at_cls) {
        if (at_cls) env->DeleteLocalRef(at_cls);
        return nullptr;
    }
    jmethodID cur_app_mid = env->GetStaticMethodID(at_cls, "currentApplication", "()Landroid/app/Application;");
    if (clear_if_exception(env) || !cur_app_mid) {
        env->DeleteLocalRef(at_cls);
        return nullptr;
    }
    jobject app = env->CallStaticObjectMethod(at_cls, cur_app_mid);
    if (clear_if_exception(env)) {
        if (app) env->DeleteLocalRef(app);
        app = nullptr;
    }
    env->DeleteLocalRef(at_cls);
    return app;
}

int get_android_sdk_int(JNIEnv* env) {
    if (!env) return 0;
    jclass ver_cls = env->FindClass("android/os/Build$VERSION");
    if (clear_if_exception(env) || !ver_cls) {
        if (ver_cls) env->DeleteLocalRef(ver_cls);
        return 0;
    }
    jfieldID sdk_fid = env->GetStaticFieldID(ver_cls, "SDK_INT", "I");
    int sdk = 0;
    if (!clear_if_exception(env) && sdk_fid) {
        sdk = static_cast<int>(env->GetStaticIntField(ver_cls, sdk_fid));
        if (clear_if_exception(env)) sdk = 0;
    }
    env->DeleteLocalRef(ver_cls);
    return sdk;
}

void ensure_thread_looper(JNIEnv* env) {
    if (!env) return;
    jclass looper_cls = env->FindClass("android/os/Looper");
    if (clear_if_exception(env) || !looper_cls) {
        if (looper_cls) env->DeleteLocalRef(looper_cls);
        return;
    }
    jmethodID my_looper = env->GetStaticMethodID(looper_cls, "myLooper", "()Landroid/os/Looper;");
    if (clear_if_exception(env)) my_looper = nullptr;
    jmethodID prepare = env->GetStaticMethodID(looper_cls, "prepare", "()V");
    if (clear_if_exception(env)) prepare = nullptr;
    if (my_looper && prepare) {
        jobject cur = env->CallStaticObjectMethod(looper_cls, my_looper);
        if (clear_if_exception(env)) {
            if (cur) env->DeleteLocalRef(cur);
            cur = nullptr;
        } else if (!cur) {
            env->CallStaticVoidMethod(looper_cls, prepare);
            clear_if_exception(env);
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
    jmethodID get_cl = (!clear_if_exception(env) && ctx_cls)
                           ? env->GetMethodID(ctx_cls, "getClassLoader", "()Ljava/lang/ClassLoader;")
                           : nullptr;
    if (clear_if_exception(env)) get_cl = nullptr;

    jobject cl = (get_cl) ? env->CallObjectMethod(app, get_cl) : nullptr;
    if (clear_if_exception(env)) {
        if (cl) env->DeleteLocalRef(cl);
        cl = nullptr;
    }

    jclass loaded = nullptr;
    if (cl) {
        jclass cl_cls = env->GetObjectClass(cl);
        jmethodID load_cls = (!clear_if_exception(env) && cl_cls)
                                 ? env->GetMethodID(cl_cls, "loadClass", "(Ljava/lang/String;)Ljava/lang/Class;")
                                 : nullptr;
        if (clear_if_exception(env)) load_cls = nullptr;
        jstring name_j = env->NewStringUTF(dot_class_name);
        if (!clear_if_exception(env) && load_cls && name_j) {
            loaded = static_cast<jclass>(env->CallObjectMethod(cl, load_cls, name_j));
            if (clear_if_exception(env)) {
                if (loaded) env->DeleteLocalRef(loaded);
                loaded = nullptr;
            }
        } else {
            clear_if_exception(env);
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
        jmethodID is_mgr = (!clear_if_exception(env) && env_cls)
                               ? env->GetStaticMethodID(env_cls, "isExternalStorageManager", "()Z")
                               : nullptr;
        if (clear_if_exception(env)) is_mgr = nullptr;
        jboolean already = (env_cls && is_mgr) ? env->CallStaticBooleanMethod(env_cls, is_mgr) : JNI_FALSE;
        if (clear_if_exception(env)) already = JNI_FALSE;
        if (env_cls) env->DeleteLocalRef(env_cls);

        if (!already) {
            jclass ctx_cls = env->GetObjectClass(app);
            jmethodID get_pkg = (!clear_if_exception(env) && ctx_cls)
                                    ? env->GetMethodID(ctx_cls, "getPackageName", "()Ljava/lang/String;")
                                    : nullptr;
            if (clear_if_exception(env)) get_pkg = nullptr;
            jstring pkg_j = get_pkg ? static_cast<jstring>(env->CallObjectMethod(app, get_pkg)) : nullptr;
            if (clear_if_exception(env)) {
                if (pkg_j) env->DeleteLocalRef(pkg_j);
                pkg_j = nullptr;
            }
            std::string pkg_uri = "package:com.roblox.client";
            if (pkg_j) {
                const char* pkg_c = env->GetStringUTFChars(pkg_j, nullptr);
                if (!clear_if_exception(env) && pkg_c) {
                    pkg_uri = std::string("package:") + pkg_c;
                    env->ReleaseStringUTFChars(pkg_j, pkg_c);
                }
                env->DeleteLocalRef(pkg_j);
            }

            jclass uri_cls = env->FindClass("android/net/Uri");
            jmethodID parse_mid = (!clear_if_exception(env) && uri_cls)
                                      ? env->GetStaticMethodID(uri_cls, "parse", "(Ljava/lang/String;)Landroid/net/Uri;")
                                      : nullptr;
            if (clear_if_exception(env)) parse_mid = nullptr;
            jstring uri_s = env->NewStringUTF(pkg_uri.c_str());
            jobject uri = (!clear_if_exception(env) && uri_cls && parse_mid && uri_s)
                              ? env->CallStaticObjectMethod(uri_cls, parse_mid, uri_s)
                              : nullptr;
            if (clear_if_exception(env)) {
                if (uri) env->DeleteLocalRef(uri);
                uri = nullptr;
            }

            jclass intent_cls = env->FindClass("android/content/Intent");
            jmethodID intent_ctor = (!clear_if_exception(env) && intent_cls)
                                        ? env->GetMethodID(intent_cls, "<init>", "(Ljava/lang/String;Landroid/net/Uri;)V")
                                        : nullptr;
            jmethodID add_flags = (!clear_if_exception(env) && intent_cls)
                                      ? env->GetMethodID(intent_cls, "addFlags", "(I)Landroid/content/Intent;")
                                      : nullptr;
            if (clear_if_exception(env)) {
                intent_ctor = nullptr;
                add_flags = nullptr;
            }
            jstring action_s = env->NewStringUTF("android.settings.MANAGE_APP_ALL_FILES_ACCESS_PERMISSION");
            jobject intent = (!clear_if_exception(env) && intent_cls && intent_ctor && uri && action_s)
                                 ? env->NewObject(intent_cls, intent_ctor, action_s, uri)
                                 : nullptr;
            if (clear_if_exception(env)) {
                if (intent) env->DeleteLocalRef(intent);
                intent = nullptr;
            }
            if (intent && add_flags && ctx_cls) {
                jobject ret_intent = env->CallObjectMethod(intent, add_flags, 0x10000000);
                if (ret_intent) env->DeleteLocalRef(ret_intent);
                if (!clear_if_exception(env)) {
                    jmethodID start_act = env->GetMethodID(ctx_cls, "startActivity", "(Landroid/content/Intent;)V");
                    if (!clear_if_exception(env) && start_act) {
                        env->CallVoidMethod(app, start_act, intent);
                        if (!clear_if_exception(env)) launched = true;
                    }
                }
            }
            if (intent) env->DeleteLocalRef(intent);
            if (action_s) env->DeleteLocalRef(action_s);
            if (intent_cls) env->DeleteLocalRef(intent_cls);
            if (uri) env->DeleteLocalRef(uri);
            if (uri_s) env->DeleteLocalRef(uri_s);
            if (uri_cls) env->DeleteLocalRef(uri_cls);
            if (ctx_cls) env->DeleteLocalRef(ctx_cls);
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
        jmethodID get_svc = (!clear_if_exception(env) && ctx_cls)
                                ? env->GetMethodID(ctx_cls, "getSystemService", "(Ljava/lang/String;)Ljava/lang/Object;")
                                : nullptr;
        if (clear_if_exception(env)) get_svc = nullptr;
        jstring svc_name = env->NewStringUTF("clipboard");
        jobject cm = (!clear_if_exception(env) && get_svc && svc_name)
                         ? env->CallObjectMethod(app, get_svc, svc_name)
                         : nullptr;
        if (clear_if_exception(env)) {
            if (cm) env->DeleteLocalRef(cm);
            cm = nullptr;
        }
        if (cm) {
            jclass cm_cls = env->GetObjectClass(cm);
            jmethodID has_prim = (!clear_if_exception(env) && cm_cls) ? env->GetMethodID(cm_cls, "hasPrimaryClip", "()Z") : nullptr;
            jmethodID get_prim = (!clear_if_exception(env) && cm_cls) ? env->GetMethodID(cm_cls, "getPrimaryClip", "()Landroid/content/ClipData;") : nullptr;
            if (clear_if_exception(env)) {
                has_prim = nullptr;
                get_prim = nullptr;
            }
            jboolean has = has_prim ? env->CallBooleanMethod(cm, has_prim) : JNI_FALSE;
            if (clear_if_exception(env)) has = JNI_FALSE;
            if (has && get_prim) {
                jobject clip = env->CallObjectMethod(cm, get_prim);
                if (clear_if_exception(env)) {
                    if (clip) env->DeleteLocalRef(clip);
                    clip = nullptr;
                }
                if (clip) {
                    jclass clip_cls = env->GetObjectClass(clip);
                    jmethodID get_cnt = (!clear_if_exception(env) && clip_cls) ? env->GetMethodID(clip_cls, "getItemCount", "()I") : nullptr;
                    jmethodID get_item = (!clear_if_exception(env) && clip_cls) ? env->GetMethodID(clip_cls, "getItemAt", "(I)Landroid/content/ClipData$Item;") : nullptr;
                    if (clear_if_exception(env)) {
                        get_cnt = nullptr;
                        get_item = nullptr;
                    }
                    jint cnt = get_cnt ? env->CallIntMethod(clip, get_cnt) : 0;
                    if (clear_if_exception(env)) cnt = 0;
                    if (cnt > 0 && get_item) {
                        jobject item = env->CallObjectMethod(clip, get_item, 0);
                        if (clear_if_exception(env)) {
                            if (item) env->DeleteLocalRef(item);
                            item = nullptr;
                        }
                        if (item) {
                            jclass item_cls = env->GetObjectClass(item);
                            jmethodID coerce = (!clear_if_exception(env) && item_cls)
                                                   ? env->GetMethodID(item_cls, "coerceToText", "(Landroid/content/Context;)Ljava/lang/CharSequence;")
                                                   : nullptr;
                            if (clear_if_exception(env)) coerce = nullptr;
                            jobject cs = coerce ? env->CallObjectMethod(item, coerce, app) : nullptr;
                            if (clear_if_exception(env)) {
                                if (cs) env->DeleteLocalRef(cs);
                                cs = nullptr;
                            }
                            if (cs) {
                                jclass cs_cls = env->GetObjectClass(cs);
                                jmethodID to_str = (!clear_if_exception(env) && cs_cls)
                                                       ? env->GetMethodID(cs_cls, "toString", "()Ljava/lang/String;")
                                                       : nullptr;
                                if (clear_if_exception(env)) to_str = nullptr;
                                jstring js = to_str ? static_cast<jstring>(env->CallObjectMethod(cs, to_str)) : nullptr;
                                if (clear_if_exception(env)) {
                                    if (js) env->DeleteLocalRef(js);
                                    js = nullptr;
                                }
                                if (js) {
                                    const char* utf = env->GetStringUTFChars(js, nullptr);
                                    if (!clear_if_exception(env) && utf) {
                                        result = utf;
                                        env->ReleaseStringUTFChars(js, utf);
                                    }
                                    env->DeleteLocalRef(js);
                                }
                                if (cs_cls) env->DeleteLocalRef(cs_cls);
                                env->DeleteLocalRef(cs);
                            }
                            if (item_cls) env->DeleteLocalRef(item_cls);
                            env->DeleteLocalRef(item);
                        }
                    }
                    if (clip_cls) env->DeleteLocalRef(clip_cls);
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
        jmethodID get_svc = (!clear_if_exception(env) && ctx_cls)
                                ? env->GetMethodID(ctx_cls, "getSystemService", "(Ljava/lang/String;)Ljava/lang/Object;")
                                : nullptr;
        if (clear_if_exception(env)) get_svc = nullptr;
        jstring svc_name = env->NewStringUTF("clipboard");
        jobject cm = (!clear_if_exception(env) && get_svc && svc_name)
                         ? env->CallObjectMethod(app, get_svc, svc_name)
                         : nullptr;
        if (clear_if_exception(env)) {
            if (cm) env->DeleteLocalRef(cm);
            cm = nullptr;
        }
        if (cm) {
            jclass clip_cls = env->FindClass("android/content/ClipData");
            jmethodID new_plain = (!clear_if_exception(env) && clip_cls)
                                      ? env->GetStaticMethodID(clip_cls, "newPlainText", "(Ljava/lang/CharSequence;Ljava/lang/CharSequence;)Landroid/content/ClipData;")
                                      : nullptr;
            if (clear_if_exception(env)) new_plain = nullptr;
            jclass cm_cls = env->GetObjectClass(cm);
            jmethodID set_prim = (!clear_if_exception(env) && cm_cls)
                                     ? env->GetMethodID(cm_cls, "setPrimaryClip", "(Landroid/content/ClipData;)V")
                                     : nullptr;
            if (clear_if_exception(env)) set_prim = nullptr;
            std::string tmp(text);
            jstring label_j = env->NewStringUTF("text");
            jstring text_j = env->NewStringUTF(tmp.c_str());
            if (!clear_if_exception(env) && new_plain && set_prim && label_j && text_j) {
                jobject cd = env->CallStaticObjectMethod(clip_cls, new_plain, label_j, text_j);
                if (clear_if_exception(env)) {
                    if (cd) env->DeleteLocalRef(cd);
                    cd = nullptr;
                }
                if (cd) {
                    env->CallVoidMethod(cm, set_prim, cd);
                    if (!clear_if_exception(env)) ok = true;
                    env->DeleteLocalRef(cd);
                }
            } else {
                clear_if_exception(env);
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
        jmethodID is_mgr = (!clear_if_exception(env) && env_cls)
                               ? env->GetStaticMethodID(env_cls, "isExternalStorageManager", "()Z")
                               : nullptr;
        if (clear_if_exception(env)) is_mgr = nullptr;
        if (env_cls && is_mgr) {
            all_files = (env->CallStaticBooleanMethod(env_cls, is_mgr) == JNI_TRUE);
            if (clear_if_exception(env)) all_files = false;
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
        jmethodID get_ext = (!clear_if_exception(env) && ctx_cls)
                                ? env->GetMethodID(ctx_cls, "getExternalFilesDir", "(Ljava/lang/String;)Ljava/io/File;")
                                : nullptr;
        if (clear_if_exception(env)) get_ext = nullptr;
        jobject file_obj = get_ext ? env->CallObjectMethod(app, get_ext, static_cast<jobject>(nullptr)) : nullptr;
        if (clear_if_exception(env)) {
            if (file_obj) env->DeleteLocalRef(file_obj);
            file_obj = nullptr;
        }
        if (!file_obj && ctx_cls) {
            jmethodID get_files = env->GetMethodID(ctx_cls, "getFilesDir", "()Ljava/io/File;");
            if (!clear_if_exception(env) && get_files) {
                file_obj = env->CallObjectMethod(app, get_files);
                if (clear_if_exception(env)) {
                    if (file_obj) env->DeleteLocalRef(file_obj);
                    file_obj = nullptr;
                }
            }
        }
        if (file_obj) {
            jclass f_cls = env->GetObjectClass(file_obj);
            jmethodID get_abs = (!clear_if_exception(env) && f_cls)
                                    ? env->GetMethodID(f_cls, "getAbsolutePath", "()Ljava/lang/String;")
                                    : nullptr;
            if (clear_if_exception(env)) get_abs = nullptr;
            jstring path_j = get_abs ? static_cast<jstring>(env->CallObjectMethod(file_obj, get_abs)) : nullptr;
            if (clear_if_exception(env)) {
                if (path_j) env->DeleteLocalRef(path_j);
                path_j = nullptr;
            }
            if (path_j) {
                const char* c = env->GetStringUTFChars(path_j, nullptr);
                if (!clear_if_exception(env) && c) {
                    res.resolved_root_dir = std::string(c) + "/EPHS";
                    env->ReleaseStringUTFChars(path_j, c);
                }
                env->DeleteLocalRef(path_j);
            }
            if (f_cls) env->DeleteLocalRef(f_cls);
            env->DeleteLocalRef(file_obj);
        }
        if (ctx_cls) env->DeleteLocalRef(ctx_cls);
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
