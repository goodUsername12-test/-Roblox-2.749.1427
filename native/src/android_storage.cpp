#include "ephs/android_storage.hpp"

#include <atomic>
#include <algorithm>
#include <cctype>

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

HttpResponse http_request_sync(
    std::string_view method,
    std::string_view url,
    const std::vector<std::pair<std::string, std::string>>& headers,
    std::string_view body) {
    HttpResponse res{};
    JavaVM* jvm = g_jvm.load(std::memory_order_acquire);
    if (!jvm || url.empty()) return res;
    JNIEnv* env = nullptr;
    bool attached = false;
    if (jvm->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_6) != JNI_OK) {
        if (jvm->AttachCurrentThread(&env, nullptr) != JNI_OK || !env) return res;
        attached = true;
    }

    std::string cur_url(url);
    std::string cur_method(method.empty() ? "GET" : std::string(method));
    for (char& ch : cur_method) ch = static_cast<char>(std::toupper(static_cast<unsigned char>(ch)));
    std::string cur_body(body);

    jclass url_cls = env->FindClass("java/net/URL");
    jmethodID url_ctor = (!clear_if_exception(env) && url_cls)
                             ? env->GetMethodID(url_cls, "<init>", "(Ljava/lang/String;)V")
                             : nullptr;
    jmethodID url_open = (!clear_if_exception(env) && url_cls)
                             ? env->GetMethodID(url_cls, "openConnection", "()Ljava/net/URLConnection;")
                             : nullptr;
    jclass http_cls = env->FindClass("java/net/HttpURLConnection");
    jclass map_cls = env->FindClass("java/util/Map");
    jclass set_cls = env->FindClass("java/util/Set");
    jclass iter_cls = env->FindClass("java/util/Iterator");
    jclass entry_cls = env->FindClass("java/util/Map$Entry");
    jclass list_cls = env->FindClass("java/util/List");
    jclass is_cls = env->FindClass("java/io/InputStream");
    jclass os_cls = env->FindClass("java/io/OutputStream");
    clear_if_exception(env);

    if (url_cls && url_ctor && url_open && http_cls && is_cls) {
        jmethodID set_method = env->GetMethodID(http_cls, "setRequestMethod", "(Ljava/lang/String;)V");
        jmethodID set_cto = env->GetMethodID(http_cls, "setConnectTimeout", "(I)V");
        jmethodID set_rto = env->GetMethodID(http_cls, "setReadTimeout", "(I)V");
        jmethodID set_follow = env->GetMethodID(http_cls, "setInstanceFollowRedirects", "(Z)V");
        jmethodID set_req_prop = env->GetMethodID(http_cls, "setRequestProperty", "(Ljava/lang/String;Ljava/lang/String;)V");
        jmethodID set_do_out = env->GetMethodID(http_cls, "setDoOutput", "(Z)V");
        jmethodID get_os = os_cls ? env->GetMethodID(http_cls, "getOutputStream", "()Ljava/io/OutputStream;") : nullptr;
        jmethodID get_code = env->GetMethodID(http_cls, "getResponseCode", "()I");
        jmethodID get_msg = env->GetMethodID(http_cls, "getResponseMessage", "()Ljava/lang/String;");
        jmethodID get_hdr_f = env->GetMethodID(http_cls, "getHeaderField", "(Ljava/lang/String;)Ljava/lang/String;");
        jmethodID get_hdrs = env->GetMethodID(http_cls, "getHeaderFields", "()Ljava/util/Map;");
        jmethodID get_is = env->GetMethodID(http_cls, "getInputStream", "()Ljava/io/InputStream;");
        jmethodID get_es = env->GetMethodID(http_cls, "getErrorStream", "()Ljava/io/InputStream;");
        jmethodID disconnect = env->GetMethodID(http_cls, "disconnect", "()V");
        jmethodID is_read = env->GetMethodID(is_cls, "read", "([B)I");
        jmethodID is_close = env->GetMethodID(is_cls, "close", "()V");
        jmethodID os_write = os_cls ? env->GetMethodID(os_cls, "write", "([B)V") : nullptr;
        jmethodID os_close = os_cls ? env->GetMethodID(os_cls, "close", "()V") : nullptr;
        clear_if_exception(env);

        for (int redir = 0; redir < 6; ++redir) {
            jstring u_j = env->NewStringUTF(cur_url.c_str());
            jobject url_obj = (u_j && !clear_if_exception(env)) ? env->NewObject(url_cls, url_ctor, u_j) : nullptr;
            if (u_j) env->DeleteLocalRef(u_j);
            if (clear_if_exception(env) || !url_obj) {
                if (url_obj) env->DeleteLocalRef(url_obj);
                break;
            }
            jobject conn = env->CallObjectMethod(url_obj, url_open);
            env->DeleteLocalRef(url_obj);
            if (clear_if_exception(env) || !conn) {
                if (conn) env->DeleteLocalRef(conn);
                break;
            }
            if (env->IsInstanceOf(conn, http_cls) != JNI_TRUE) {
                env->DeleteLocalRef(conn);
                break;
            }

            if (set_cto) env->CallVoidMethod(conn, set_cto, 12000);
            if (set_rto) env->CallVoidMethod(conn, set_rto, 15000);
            if (set_follow) env->CallVoidMethod(conn, set_follow, JNI_FALSE);
            if (set_method) {
                jstring m_j = env->NewStringUTF(cur_method.c_str());
                if (m_j) {
                    env->CallVoidMethod(conn, set_method, m_j);
                    env->DeleteLocalRef(m_j);
                }
            }
            clear_if_exception(env);

            bool has_ua = false;
            if (set_req_prop) {
                for (const auto& kv : headers) {
                    std::string kl = kv.first;
                    for (char& ch : kl) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
                    if (kl == "user-agent") has_ua = true;
                    jstring kj = env->NewStringUTF(kv.first.c_str());
                    jstring vj = env->NewStringUTF(kv.second.c_str());
                    if (kj && vj && !clear_if_exception(env)) {
                        env->CallVoidMethod(conn, set_req_prop, kj, vj);
                    }
                    clear_if_exception(env);
                    if (kj) env->DeleteLocalRef(kj);
                    if (vj) env->DeleteLocalRef(vj);
                }
                if (!has_ua) {
                    jstring kj = env->NewStringUTF("User-Agent");
                    jstring vj = env->NewStringUTF("Roblox/Android");
                    if (kj && vj && !clear_if_exception(env)) {
                        env->CallVoidMethod(conn, set_req_prop, kj, vj);
                    }
                    clear_if_exception(env);
                    if (kj) env->DeleteLocalRef(kj);
                    if (vj) env->DeleteLocalRef(vj);
                }
            }

            if (!cur_body.empty() && set_do_out && get_os && os_write && os_close) {
                env->CallVoidMethod(conn, set_do_out, JNI_TRUE);
                jobject os = !clear_if_exception(env) ? env->CallObjectMethod(conn, get_os) : nullptr;
                if (!clear_if_exception(env) && os) {
                    jbyteArray ba = env->NewByteArray(static_cast<jsize>(cur_body.size()));
                    if (ba && !clear_if_exception(env)) {
                        env->SetByteArrayRegion(ba, 0, static_cast<jsize>(cur_body.size()),
                                                reinterpret_cast<const jbyte*>(cur_body.data()));
                        env->CallVoidMethod(os, os_write, ba);
                        env->DeleteLocalRef(ba);
                    }
                    env->CallVoidMethod(os, os_close);
                    clear_if_exception(env);
                    env->DeleteLocalRef(os);
                }
                clear_if_exception(env);
            }

            jint code = get_code ? env->CallIntMethod(conn, get_code) : 0;
            if (clear_if_exception(env)) code = 0;

            if ((code == 301 || code == 302 || code == 303 || code == 307 || code == 308) && get_hdr_f) {
                jstring loc_k = env->NewStringUTF("Location");
                jstring loc_v = (loc_k && !clear_if_exception(env))
                                    ? static_cast<jstring>(env->CallObjectMethod(conn, get_hdr_f, loc_k))
                                    : nullptr;
                if (loc_k) env->DeleteLocalRef(loc_k);
                clear_if_exception(env);
                if (loc_v) {
                    const char* lc = env->GetStringUTFChars(loc_v, nullptr);
                    std::string next_url = (!clear_if_exception(env) && lc) ? std::string(lc) : std::string();
                    if (lc) env->ReleaseStringUTFChars(loc_v, lc);
                    env->DeleteLocalRef(loc_v);
                    if (!next_url.empty()) {
                        if (next_url.rfind("//", 0) == 0) {
                            const auto colon = cur_url.find("://");
                            next_url = (colon != std::string::npos ? cur_url.substr(0, colon + 1) : "https:") + next_url;
                        } else if (next_url.front() == '/') {
                            const auto p1 = cur_url.find("://");
                            const auto p2 = (p1 != std::string::npos) ? cur_url.find('/', p1 + 3) : std::string::npos;
                            const std::string origin = (p2 != std::string::npos) ? cur_url.substr(0, p2) : cur_url;
                            next_url = origin + next_url;
                        }
                        cur_url = std::move(next_url);
                        if (code == 301 || code == 302 || code == 303) {
                            cur_method = "GET";
                            cur_body.clear();
                        }
                        if (disconnect) env->CallVoidMethod(conn, disconnect);
                        clear_if_exception(env);
                        env->DeleteLocalRef(conn);
                        continue;
                    }
                }
            }

            res.status_code = static_cast<int>(code);
            res.success = (code >= 200 && code < 400);
            if (get_msg) {
                jstring mj = static_cast<jstring>(env->CallObjectMethod(conn, get_msg));
                if (!clear_if_exception(env) && mj) {
                    const char* mc = env->GetStringUTFChars(mj, nullptr);
                    if (!clear_if_exception(env) && mc) {
                        res.status_message = mc;
                        env->ReleaseStringUTFChars(mj, mc);
                    }
                    env->DeleteLocalRef(mj);
                }
                clear_if_exception(env);
            }

            if (get_hdrs && map_cls && set_cls && iter_cls && entry_cls && list_cls) {
                jobject hmap = env->CallObjectMethod(conn, get_hdrs);
                if (!clear_if_exception(env) && hmap) {
                    jmethodID entry_set = env->GetMethodID(map_cls, "entrySet", "()Ljava/util/Set;");
                    jmethodID set_iter = env->GetMethodID(set_cls, "iterator", "()Ljava/util/Iterator;");
                    jmethodID has_next = env->GetMethodID(iter_cls, "hasNext", "()Z");
                    jmethodID next_m = env->GetMethodID(iter_cls, "next", "()Ljava/lang/Object;");
                    jmethodID get_key = env->GetMethodID(entry_cls, "getKey", "()Ljava/lang/Object;");
                    jmethodID get_val = env->GetMethodID(entry_cls, "getValue", "()Ljava/lang/Object;");
                    jmethodID list_size = env->GetMethodID(list_cls, "size", "()I");
                    jmethodID list_get = env->GetMethodID(list_cls, "get", "(I)Ljava/lang/Object;");
                    if (!clear_if_exception(env) && entry_set && set_iter && has_next && next_m && get_key && get_val && list_size && list_get) {
                        jobject eset = env->CallObjectMethod(hmap, entry_set);
                        jobject it = (!clear_if_exception(env) && eset) ? env->CallObjectMethod(eset, set_iter) : nullptr;
                        while (!clear_if_exception(env) && it && env->CallBooleanMethod(it, has_next) == JNI_TRUE) {
                            jobject ent = env->CallObjectMethod(it, next_m);
                            if (clear_if_exception(env) || !ent) {
                                if (ent) env->DeleteLocalRef(ent);
                                break;
                            }
                            jstring kj = static_cast<jstring>(env->CallObjectMethod(ent, get_key));
                            jobject vl = env->CallObjectMethod(ent, get_val);
                            if (!clear_if_exception(env) && kj && vl) {
                                const char* kc = env->GetStringUTFChars(kj, nullptr);
                                std::string k_str = (!clear_if_exception(env) && kc) ? std::string(kc) : std::string();
                                if (kc) env->ReleaseStringUTFChars(kj, kc);
                                jint vsz = env->CallIntMethod(vl, list_size);
                                if (!clear_if_exception(env) && !k_str.empty() && vsz > 0) {
                                    jstring vj = static_cast<jstring>(env->CallObjectMethod(vl, list_get, 0));
                                    if (!clear_if_exception(env) && vj) {
                                        const char* vc = env->GetStringUTFChars(vj, nullptr);
                                        if (!clear_if_exception(env) && vc) {
                                            res.headers.emplace_back(std::move(k_str), std::string(vc));
                                            env->ReleaseStringUTFChars(vj, vc);
                                        }
                                        env->DeleteLocalRef(vj);
                                    }
                                }
                            }
                            clear_if_exception(env);
                            if (kj) env->DeleteLocalRef(kj);
                            if (vl) env->DeleteLocalRef(vl);
                            env->DeleteLocalRef(ent);
                        }
                        if (it) env->DeleteLocalRef(it);
                        if (eset) env->DeleteLocalRef(eset);
                    }
                    clear_if_exception(env);
                    env->DeleteLocalRef(hmap);
                }
                clear_if_exception(env);
            }

            jobject stream = get_is ? env->CallObjectMethod(conn, get_is) : nullptr;
            if (clear_if_exception(env) || !stream) {
                if (stream) env->DeleteLocalRef(stream);
                stream = get_es ? env->CallObjectMethod(conn, get_es) : nullptr;
                clear_if_exception(env);
            }
            if (stream && is_read) {
                jbyteArray buf = env->NewByteArray(16384);
                if (buf && !clear_if_exception(env)) {
                    for (;;) {
                        jint n = env->CallIntMethod(stream, is_read, buf);
                        if (clear_if_exception(env) || n <= 0) break;
                        const std::size_t cur_sz = res.body.size();
                        if (cur_sz + static_cast<std::size_t>(n) > (16u * 1024u * 1024u)) break;
                        res.body.resize(cur_sz + static_cast<std::size_t>(n));
                        env->GetByteArrayRegion(buf, 0, n, reinterpret_cast<jbyte*>(res.body.data() + cur_sz));
                        if (clear_if_exception(env)) break;
                    }
                    env->DeleteLocalRef(buf);
                }
                if (is_close) env->CallVoidMethod(stream, is_close);
                clear_if_exception(env);
                env->DeleteLocalRef(stream);
            }
            if (disconnect) env->CallVoidMethod(conn, disconnect);
            clear_if_exception(env);
            env->DeleteLocalRef(conn);
            break;
        }
    }

    if (url_cls) env->DeleteLocalRef(url_cls);
    if (http_cls) env->DeleteLocalRef(http_cls);
    if (map_cls) env->DeleteLocalRef(map_cls);
    if (set_cls) env->DeleteLocalRef(set_cls);
    if (iter_cls) env->DeleteLocalRef(iter_cls);
    if (entry_cls) env->DeleteLocalRef(entry_cls);
    if (list_cls) env->DeleteLocalRef(list_cls);
    if (is_cls) env->DeleteLocalRef(is_cls);
    if (os_cls) env->DeleteLocalRef(os_cls);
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

HttpResponse http_request_sync(
    std::string_view,
    std::string_view,
    const std::vector<std::pair<std::string, std::string>>&,
    std::string_view) {
    return {};
}
#endif

}  // namespace ephs::android
