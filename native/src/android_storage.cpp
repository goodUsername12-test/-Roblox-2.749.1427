#include "ephs/android_storage.hpp"

#include <atomic>
#include <algorithm>
#include <array>
#include <cctype>
#include <cstring>
#include <memory>
#include <mutex>
#include <random>
#include <cmath>
#include <sstream>
#include <thread>
#include "ephs/unc_runtime.hpp" 

namespace ephs::android {

ParsedWsUrl parse_ws_url(std::string_view url) {
    ParsedWsUrl out{};
    if (url.rfind("wss://", 0) == 0) {
        out.tls = true;
        url.remove_prefix(6);
        out.port = 443;
    } else if (url.rfind("ws://", 0) == 0) {
        out.tls = false;
        url.remove_prefix(5);
        out.port = 80;
    } else {
        return out;
    }
    const size_t slash = url.find('/');
    const std::string_view authority = (slash == std::string_view::npos) ? url : url.substr(0, slash);
    out.path = (slash == std::string_view::npos) ? "/" : std::string(url.substr(slash));
    if (authority.empty()) return out;
    const size_t colon = authority.rfind(':');
    if (colon != std::string_view::npos && authority.find(']') == std::string_view::npos) {
        out.host = std::string(authority.substr(0, colon));
        std::string_view port_sv = authority.substr(colon + 1);
        if (port_sv.empty()) return out;
        int port_val = 0;
        for (char c : port_sv) {
            if (c < '0' || c > '9') return ParsedWsUrl{};
            port_val = port_val * 10 + (c - '0');
            if (port_val > 65535) return ParsedWsUrl{};
        }
        if (port_val <= 0) return ParsedWsUrl{};
        out.port = port_val;
    } else {
        out.host = std::string(authority);
    }
    out.valid = !out.host.empty();
    return out;
}

std::string compute_ws_accept_key(std::string_view sec_key_b64) {
    const std::string concat = std::string(sec_key_b64) + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    std::uint32_t h0 = 0x67452301u, h1 = 0xEFCDAB89u, h2 = 0x98BADCFEu, h3 = 0x10325476u, h4 = 0xC3D2E1F0u;
    std::vector<std::uint8_t> msg(concat.begin(), concat.end());
    const std::uint64_t bit_len = static_cast<std::uint64_t>(msg.size()) * 8ULL;
    msg.push_back(0x80u);
    while ((msg.size() % 64u) != 56u) msg.push_back(0u);
    for (int i = 7; i >= 0; --i) msg.push_back(static_cast<std::uint8_t>((bit_len >> (i * 8)) & 0xFFu));
    auto rotl = [](std::uint32_t x, std::uint32_t n) noexcept { return (x << n) | (x >> (32u - n)); };
    for (size_t off = 0; off < msg.size(); off += 64u) {
        std::uint32_t w[80]{};
        for (int i = 0; i < 16; ++i) {
            w[i] = (static_cast<std::uint32_t>(msg[off + i * 4]) << 24) |
                   (static_cast<std::uint32_t>(msg[off + i * 4 + 1]) << 16) |
                   (static_cast<std::uint32_t>(msg[off + i * 4 + 2]) << 8) |
                   static_cast<std::uint32_t>(msg[off + i * 4 + 3]);
        }
        for (int i = 16; i < 80; ++i) w[i] = rotl(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
        std::uint32_t a = h0, b = h1, c = h2, d = h3, e = h4;
        for (int i = 0; i < 80; ++i) {
            std::uint32_t f = 0, k = 0;
            if (i < 20) { f = (b & c) | ((~b) & d); k = 0x5A827999u; }
            else if (i < 40) { f = b ^ c ^ d; k = 0x6ED9EBA1u; }
            else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8F1BBCDCu; }
            else { f = b ^ c ^ d; k = 0xCA62C1D6u; }
            std::uint32_t temp = rotl(a, 5) + f + e + k + w[i];
            e = d; d = c; c = rotl(b, 30); b = a; a = temp;
        }
        h0 += a; h1 += b; h2 += c; h3 += d; h4 += e;
    }
    std::uint8_t digest[20]{};
    const std::uint32_t hs[5] = {h0, h1, h2, h3, h4};
    for (int i = 0; i < 5; ++i) {
        digest[i * 4 + 0] = static_cast<std::uint8_t>((hs[i] >> 24) & 0xFFu);
        digest[i * 4 + 1] = static_cast<std::uint8_t>((hs[i] >> 16) & 0xFFu);
        digest[i * 4 + 2] = static_cast<std::uint8_t>((hs[i] >> 8) & 0xFFu);
        digest[i * 4 + 3] = static_cast<std::uint8_t>(hs[i] & 0xFFu);
    }
    return ephs::unc::base64_encode(std::string_view(reinterpret_cast<const char*>(digest), sizeof(digest)));
}

std::string build_ws_client_frame(std::uint8_t opcode, std::string_view payload, std::uint32_t mask_key) {
    std::string out;
    out.reserve(14 + payload.size());
    out.push_back(static_cast<char>(0x80u | (opcode & 0x0Fu)));
    const std::size_t len = payload.size();
    if (len < 126u) {
        out.push_back(static_cast<char>(0x80u | static_cast<std::uint8_t>(len)));
    } else if (len <= 0xFFFFu) {
        out.push_back(static_cast<char>(0x80u | 126u));
        out.push_back(static_cast<char>((len >> 8) & 0xFFu));
        out.push_back(static_cast<char>(len & 0xFFu));
    } else {
        out.push_back(static_cast<char>(0x80u | 127u));
        const std::uint64_t len64 = static_cast<std::uint64_t>(len);
        for (int i = 7; i >= 0; --i) {
            out.push_back(static_cast<char>((len64 >> (i * 8)) & 0xFFu));
        }
    }
    const std::uint8_t m[4] = {
        static_cast<std::uint8_t>((mask_key >> 24) & 0xFFu),
        static_cast<std::uint8_t>((mask_key >> 16) & 0xFFu),
        static_cast<std::uint8_t>((mask_key >> 8) & 0xFFu),
        static_cast<std::uint8_t>(mask_key & 0xFFu)
    };
    for (int i = 0; i < 4; ++i) out.push_back(static_cast<char>(m[i]));
    for (std::size_t i = 0; i < len; ++i) {
        out.push_back(static_cast<char>(static_cast<std::uint8_t>(payload[i]) ^ m[i & 3u]));
    }
    return out;
}

bool try_parse_ws_frame(std::string& rx_buf, std::uint8_t& out_opcode, std::string& out_payload) {
    if (rx_buf.size() < 2u) return false;
    const auto* b = reinterpret_cast<const std::uint8_t*>(rx_buf.data());
    out_opcode = static_cast<std::uint8_t>(b[0] & 0x0Fu);
    const bool masked = (b[1] & 0x80u) != 0u;
    std::uint64_t plen = static_cast<std::uint64_t>(b[1] & 0x7Fu);
    std::size_t hdr_len = 2u;
    if (plen == 126u) {
        if (rx_buf.size() < 4u) return false;
        plen = (static_cast<std::uint64_t>(b[2]) << 8) | static_cast<std::uint64_t>(b[3]);
        hdr_len = 4u;
    } else if (plen == 127u) {
        if (rx_buf.size() < 10u) return false;
        plen = 0;
        for (int i = 0; i < 8; ++i) plen = (plen << 8) | static_cast<std::uint64_t>(b[2 + i]);
        hdr_len = 10u;
    }
    if (plen > (16ULL * 1024ULL * 1024ULL)) {
        rx_buf.clear();
        out_opcode = 0x8u;
        out_payload.clear();
        return true;
    }
    const std::size_t mask_bytes = masked ? 4u : 0u;
    const std::size_t total = hdr_len + mask_bytes + static_cast<std::size_t>(plen);
    if (rx_buf.size() < total) return false;
    out_payload.resize(static_cast<std::size_t>(plen));
    const std::size_t data_off = hdr_len + mask_bytes;
    if (masked) {
        const std::uint8_t* m = b + hdr_len;
        for (std::size_t i = 0; i < static_cast<std::size_t>(plen); ++i) {
            out_payload[i] = static_cast<char>(b[data_off + i] ^ m[i & 3u]);
        }
    } else if (plen > 0u) {
        std::memcpy(out_payload.data(), b + data_off, static_cast<std::size_t>(plen));
    }
    rx_buf.erase(0, total);
    return true;
}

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

bool try_writable_root(const std::string& cand) {
    if (cand.empty()) return false;
    ephs::unc::SandboxedFileSystem probe_fs(cand);
    if (!probe_fs.ensure_initialized()) return false;
    if (!probe_fs.write_file(".ephs_rw_probe", "1")) return false;
    probe_fs.delete_file(".ephs_rw_probe");
    return true;
}

std::string read_java_file_abs_path(JNIEnv* env, jobject fobj) {
    if (!env || !fobj) return {};
    std::string out;
    jclass f_cls = env->GetObjectClass(fobj);
    jmethodID get_abs = (!clear_if_exception(env) && f_cls)
                            ? env->GetMethodID(f_cls, "getAbsolutePath", "()Ljava/lang/String;")
                            : nullptr;
    if (clear_if_exception(env)) get_abs = nullptr;
    jstring path_j = get_abs ? static_cast<jstring>(env->CallObjectMethod(fobj, get_abs)) : nullptr;
    if (clear_if_exception(env)) {
        if (path_j) env->DeleteLocalRef(path_j);
        path_j = nullptr;
    }
    if (path_j) {
        const char* utf = env->GetStringUTFChars(path_j, nullptr);
        if (!clear_if_exception(env) && utf) {
            out = std::string(utf) + "/EPHS";
            env->ReleaseStringUTFChars(path_j, utf);
        }
        env->DeleteLocalRef(path_j);
    }
    if (f_cls) env->DeleteLocalRef(f_cls);
    return out;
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
    if (all_files && try_writable_root("/sdcard/EPHS")) {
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
        std::string ext_cand = read_java_file_abs_path(env, file_obj);
        if (file_obj) env->DeleteLocalRef(file_obj);
        if (try_writable_root(ext_cand)) {
            res.resolved_root_dir = ext_cand;
        } else if (ctx_cls) {
            jmethodID get_files_mid = env->GetMethodID(ctx_cls, "getFilesDir", "()Ljava/io/File;");
            jobject priv_obj = (!clear_if_exception(env) && get_files_mid) ? env->CallObjectMethod(app, get_files_mid) : nullptr;
            if (clear_if_exception(env)) {
                if (priv_obj) env->DeleteLocalRef(priv_obj);
                priv_obj = nullptr;
            }
            std::string priv_cand = read_java_file_abs_path(env, priv_obj);
            if (priv_obj) env->DeleteLocalRef(priv_obj);
            if (try_writable_root(priv_cand)) {
                res.resolved_root_dir = priv_cand;
            } else if (!ext_cand.empty()) {
                res.resolved_root_dir = ext_cand;
            }
        }
        if (ctx_cls) env->DeleteLocalRef(ctx_cls);
        res.status_detail = "Using app storage (" + res.resolved_root_dir + ")";
        if (prompt_if_missing && sdk >= 30) {
            request_all_files_access_popup();
        }
    } else if (try_writable_root("/data/user/0/com.roblox.client/files/EPHS")) {
        res.resolved_root_dir = "/data/user/0/com.roblox.client/files/EPHS";
        res.status_detail = "Using fallback private app storage (" + res.resolved_root_dir + ")";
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

namespace {
struct WsSession {
    std::uint64_t id = 0;
    std::mutex mu;
    std::mutex tx_mu;
    jobject socket_ref = nullptr;
    jobject is_ref = nullptr;
    jobject os_ref = nullptr;
    std::vector<std::string> rx_messages;
    bool closed = false;
    bool stop_requested = false;
    std::thread reader;
};
std::mutex g_ws_mu;
std::vector<std::shared_ptr<WsSession>> g_ws_sessions;
std::atomic<std::uint64_t> g_ws_next_id{1};

bool write_socket_bytes(JNIEnv* env, jobject os_obj, jmethodID os_write, jmethodID os_flush, std::string_view data) {
    if (!env || !os_obj || !os_write || data.empty()) return false;
    jbyteArray arr = env->NewByteArray(static_cast<jsize>(data.size()));
    if (!arr || clear_if_exception(env)) return false;
    env->SetByteArrayRegion(arr, 0, static_cast<jsize>(data.size()), reinterpret_cast<const jbyte*>(data.data()));
    bool ok = !clear_if_exception(env);
    if (ok) {
        env->CallVoidMethod(os_obj, os_write, arr);
        if (clear_if_exception(env)) ok = false;
        if (ok && os_flush) {
            env->CallVoidMethod(os_obj, os_flush);
            if (clear_if_exception(env)) ok = false;
        }
    }
    env->DeleteLocalRef(arr);
    return ok;
}

void ws_reader_loop(std::shared_ptr<WsSession> sess) {
    JavaVM* jvm = g_jvm.load(std::memory_order_acquire);
    if (!jvm) {
        std::lock_guard<std::mutex> lk(sess->mu);
        sess->closed = true;
        return;
    }
    JNIEnv* env = nullptr;
    bool attached = false;
    if (jvm->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_6) != JNI_OK) {
        if (jvm->AttachCurrentThread(&env, nullptr) != JNI_OK || !env) {
            std::lock_guard<std::mutex> lk(sess->mu);
            sess->closed = true;
            return;
        }
        attached = true;
    }

    jclass is_cls = env->FindClass("java/io/InputStream");
    jclass os_cls = env->FindClass("java/io/OutputStream");
    jmethodID is_read = is_cls ? env->GetMethodID(is_cls, "read", "([B)I") : nullptr;
    jmethodID os_write = os_cls ? env->GetMethodID(os_cls, "write", "([B)V") : nullptr;
    jmethodID os_flush = os_cls ? env->GetMethodID(os_cls, "flush", "()V") : nullptr;
    clear_if_exception(env);

    jbyteArray buf = (env && is_read) ? env->NewByteArray(8192) : nullptr;
    std::string rx_buf;
    if (buf && !clear_if_exception(env)) {
        for (;;) {
            jobject is_obj = nullptr;
            jobject os_obj = nullptr;
            {
                std::lock_guard<std::mutex> lk(sess->mu);
                if (sess->stop_requested || sess->closed || !sess->is_ref) break;
                is_obj = sess->is_ref;
                os_obj = sess->os_ref;
            }
            jint n = env->CallIntMethod(is_obj, is_read, buf);
            if (clear_if_exception(env) || n <= 0) break;
            const std::size_t old_sz = rx_buf.size();
            rx_buf.resize(old_sz + static_cast<std::size_t>(n));
            env->GetByteArrayRegion(buf, 0, n, reinterpret_cast<jbyte*>(rx_buf.data() + old_sz));
            if (clear_if_exception(env)) break;

            std::uint8_t op = 0;
            std::string payload;
            while (try_parse_ws_frame(rx_buf, op, payload)) {
                if (op == 0x8u) {
                    std::lock_guard<std::mutex> lk(sess->mu);
                    sess->closed = true;
                    break;
                } else if (op == 0x9u) {
                    if (os_obj && os_write) {
                        std::random_device rd;
                        std::string pong = build_ws_client_frame(0xAu, payload, rd());
                        std::lock_guard<std::mutex> tlk(sess->tx_mu);
                        write_socket_bytes(env, os_obj, os_write, os_flush, pong);
                    }
                } else if (op == 0x1u || op == 0x2u || op == 0x0u) {
                    std::lock_guard<std::mutex> lk(sess->mu);
                    if (sess->rx_messages.size() < 256u) {
                        sess->rx_messages.push_back(std::move(payload));
                    }
                }
            }
            {
                std::lock_guard<std::mutex> lk(sess->mu);
                if (sess->closed) break;
            }
        }
        env->DeleteLocalRef(buf);
    }

    jobject g_sock = nullptr, g_is = nullptr, g_os = nullptr;
    {
        std::lock_guard<std::mutex> lk(sess->mu);
        sess->closed = true;
        g_sock = sess->socket_ref; sess->socket_ref = nullptr;
        g_is = sess->is_ref; sess->is_ref = nullptr;
        g_os = sess->os_ref; sess->os_ref = nullptr;
    }
    if (g_is) env->DeleteGlobalRef(g_is);
    if (g_os) env->DeleteGlobalRef(g_os);
    if (g_sock) env->DeleteGlobalRef(g_sock);
    if (is_cls) env->DeleteLocalRef(is_cls);
    if (os_cls) env->DeleteLocalRef(os_cls);
    if (attached) jvm->DetachCurrentThread();
}
}  // namespace

std::uint64_t ws_connect(std::string_view url, std::string* err) {
    ParsedWsUrl parsed = parse_ws_url(url);
    if (!parsed.valid) {
        if (err) *err = "Invalid WebSocket URL";
        return 0;
    }
    JavaVM* jvm = g_jvm.load(std::memory_order_acquire);
    if (!jvm) {
        if (err) *err = "JavaVM unavailable";
        return 0;
    }
    JNIEnv* env = nullptr;
    bool attached = false;
    if (jvm->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_6) != JNI_OK) {
        if (jvm->AttachCurrentThread(&env, nullptr) != JNI_OK || !env) {
            if (err) *err = "JNI AttachCurrentThread failed";
            return 0;
        }
        attached = true;
    }

    jobject sock_obj = nullptr;
    if (parsed.tls) {
        jclass sf_cls = env->FindClass("javax/net/ssl/SSLSocketFactory");
        jmethodID get_def = (!clear_if_exception(env) && sf_cls)
                                ? env->GetStaticMethodID(sf_cls, "getDefault", "()Ljavax/net/SocketFactory;")
                                : nullptr;
        jobject sf = (!clear_if_exception(env) && sf_cls && get_def)
                         ? env->CallStaticObjectMethod(sf_cls, get_def)
                         : nullptr;
        if (!clear_if_exception(env) && sf) {
            jclass f_cls = env->GetObjectClass(sf);
            jmethodID create_s = f_cls ? env->GetMethodID(f_cls, "createSocket", "(Ljava/lang/String;I)Ljava/net/Socket;") : nullptr;
            jstring h_j = env->NewStringUTF(parsed.host.c_str());
            if (!clear_if_exception(env) && create_s && h_j) {
                sock_obj = env->CallObjectMethod(sf, create_s, h_j, static_cast<jint>(parsed.port));
                if (clear_if_exception(env)) {
                    if (sock_obj) env->DeleteLocalRef(sock_obj);
                    sock_obj = nullptr;
                }
            }
            if (h_j) env->DeleteLocalRef(h_j);
            if (f_cls) env->DeleteLocalRef(f_cls);
            env->DeleteLocalRef(sf);
        }
        if (sf_cls) env->DeleteLocalRef(sf_cls);
    } else {
        jclass sock_cls = env->FindClass("java/net/Socket");
        jmethodID sock_ctor = (!clear_if_exception(env) && sock_cls)
                                  ? env->GetMethodID(sock_cls, "<init>", "(Ljava/lang/String;I)V")
                                  : nullptr;
        jstring h_j = env->NewStringUTF(parsed.host.c_str());
        if (!clear_if_exception(env) && sock_cls && sock_ctor && h_j) {
            sock_obj = env->NewObject(sock_cls, sock_ctor, h_j, static_cast<jint>(parsed.port));
            if (clear_if_exception(env)) {
                if (sock_obj) env->DeleteLocalRef(sock_obj);
                sock_obj = nullptr;
            }
        }
        if (h_j) env->DeleteLocalRef(h_j);
        if (sock_cls) env->DeleteLocalRef(sock_cls);
    }

    if (!sock_obj) {
        if (err) *err = "Socket connect failed";
        if (attached) jvm->DetachCurrentThread();
        return 0;
    }

    jclass s_cls = env->GetObjectClass(sock_obj);
    jmethodID set_to = s_cls ? env->GetMethodID(s_cls, "setSoTimeout", "(I)V") : nullptr;
    jmethodID get_is = s_cls ? env->GetMethodID(s_cls, "getInputStream", "()Ljava/io/InputStream;") : nullptr;
    jmethodID get_os = s_cls ? env->GetMethodID(s_cls, "getOutputStream", "()Ljava/io/OutputStream;") : nullptr;
    jmethodID s_close = s_cls ? env->GetMethodID(s_cls, "close", "()V") : nullptr;
    if (set_to) env->CallVoidMethod(sock_obj, set_to, 15000);
    clear_if_exception(env);

    jobject is_obj = get_is ? env->CallObjectMethod(sock_obj, get_is) : nullptr;
    if (clear_if_exception(env)) { if (is_obj) env->DeleteLocalRef(is_obj); is_obj = nullptr; }
    jobject os_obj = get_os ? env->CallObjectMethod(sock_obj, get_os) : nullptr;
    if (clear_if_exception(env)) { if (os_obj) env->DeleteLocalRef(os_obj); os_obj = nullptr; }

    jclass is_cls = env->FindClass("java/io/InputStream");
    jclass os_cls = env->FindClass("java/io/OutputStream");
    jmethodID is_read_byte = is_cls ? env->GetMethodID(is_cls, "read", "()I") : nullptr;
    jmethodID os_write = os_cls ? env->GetMethodID(os_cls, "write", "([B)V") : nullptr;
    jmethodID os_flush = os_cls ? env->GetMethodID(os_cls, "flush", "()V") : nullptr;
    clear_if_exception(env);

    bool handshake_ok = false;
    if (is_obj && os_obj && is_read_byte && os_write) {
        std::string key_b64 = ephs::unc::base64_encode(ephs::unc::random_bytes(16u));
        std::string req = "GET " + parsed.path + " HTTP/1.1\r\n"
                          "Host: " + parsed.host + ":" + std::to_string(parsed.port) + "\r\n"
                          "Upgrade: websocket\r\n"
                          "Connection: Upgrade\r\n"
                          "Sec-WebSocket-Key: " + key_b64 + "\r\n"
                          "Sec-WebSocket-Version: 13\r\n\r\n";
        if (write_socket_bytes(env, os_obj, os_write, os_flush, req)) {
            std::string hdrs;
            while (hdrs.size() < 16384u) {
                jint ch = env->CallIntMethod(is_obj, is_read_byte);
                if (clear_if_exception(env) || ch < 0) break;
                hdrs.push_back(static_cast<char>(ch & 0xFF));
                if (hdrs.size() >= 4u && hdrs.compare(hdrs.size() - 4u, 4u, "\r\n\r\n") == 0) {
                    break;
                }
            }
            if (hdrs.find(" 101 ") != std::string::npos) {
                const std::string expected_accept = compute_ws_accept_key(key_b64);
                if (hdrs.find(expected_accept) != std::string::npos) {
                    handshake_ok = true;
                }
            }
        }
    }

    if (is_cls) env->DeleteLocalRef(is_cls);
    if (os_cls) env->DeleteLocalRef(os_cls);

    if (!handshake_ok) {
        if (s_close) env->CallVoidMethod(sock_obj, s_close);
        clear_if_exception(env);
        if (is_obj) env->DeleteLocalRef(is_obj);
        if (os_obj) env->DeleteLocalRef(os_obj);
        if (s_cls) env->DeleteLocalRef(s_cls);
        env->DeleteLocalRef(sock_obj);
        if (err) *err = "WebSocket handshake failed";
        if (attached) jvm->DetachCurrentThread();
        return 0;
    }

    if (set_to) env->CallVoidMethod(sock_obj, set_to, 0);
    clear_if_exception(env);

    auto sess = std::make_shared<WsSession>();
    sess->id = g_ws_next_id.fetch_add(1, std::memory_order_relaxed);
    sess->socket_ref = env->NewGlobalRef(sock_obj);
    sess->is_ref = env->NewGlobalRef(is_obj);
    sess->os_ref = env->NewGlobalRef(os_obj);
    if (is_obj) env->DeleteLocalRef(is_obj);
    if (os_obj) env->DeleteLocalRef(os_obj);
    if (s_cls) env->DeleteLocalRef(s_cls);
    env->DeleteLocalRef(sock_obj);

    {
        std::lock_guard<std::mutex> lk(g_ws_mu);
        g_ws_sessions.push_back(sess);
    }
    sess->reader = std::thread(ws_reader_loop, sess);
    sess->reader.detach();

    if (attached) jvm->DetachCurrentThread();
    return sess->id;
}

bool ws_send(std::uint64_t id, std::string_view message, bool binary) {
    std::shared_ptr<WsSession> sess;
    {
        std::lock_guard<std::mutex> lk(g_ws_mu);
        for (const auto& s : g_ws_sessions) {
            if (s->id == id) { sess = s; break; }
        }
    }
    if (!sess) return false;
    {
        std::lock_guard<std::mutex> lk(sess->mu);
        if (sess->closed || !sess->os_ref) return false;
    }
    JavaVM* jvm = g_jvm.load(std::memory_order_acquire);
    if (!jvm) return false;
    JNIEnv* env = nullptr;
    bool attached = false;
    if (jvm->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_6) != JNI_OK) {
        if (jvm->AttachCurrentThread(&env, nullptr) != JNI_OK || !env) return false;
        attached = true;
    }
    jclass os_cls = env->FindClass("java/io/OutputStream");
    jmethodID os_write = os_cls ? env->GetMethodID(os_cls, "write", "([B)V") : nullptr;
    jmethodID os_flush = os_cls ? env->GetMethodID(os_cls, "flush", "()V") : nullptr;
    clear_if_exception(env);

    std::random_device rd;
    std::string frame = build_ws_client_frame(binary ? 0x2u : 0x1u, message, rd());
    bool ok = false;
    {
        std::lock_guard<std::mutex> tlk(sess->tx_mu);
        if (sess->os_ref && os_write) {
            ok = write_socket_bytes(env, sess->os_ref, os_write, os_flush, frame);
        }
    }
    if (os_cls) env->DeleteLocalRef(os_cls);
    if (attached) jvm->DetachCurrentThread();
    return ok;
}

bool ws_poll(std::uint64_t id, std::vector<std::string>& out_messages, bool& out_closed) {
    out_messages.clear();
    out_closed = true;
    std::shared_ptr<WsSession> sess;
    {
        std::lock_guard<std::mutex> lk(g_ws_mu);
        for (const auto& s : g_ws_sessions) {
            if (s->id == id) { sess = s; break; }
        }
    }
    if (!sess) return false;
    std::lock_guard<std::mutex> lk(sess->mu);
    out_messages.swap(sess->rx_messages);
    out_closed = sess->closed;
    return true;
}


namespace {
std::mutex g_editor_mu;
jobject g_editor_edittext = nullptr;
jobject g_editor_parent = nullptr;
bool g_editor_visible = false;
std::uint64_t g_editor_last_rev = 0;
int g_editor_last_l = -1;
int g_editor_last_t = -1;
int g_editor_last_w = -1;
int g_editor_last_h = -1;

jobject find_foreground_activity(JNIEnv* env) {
    if (!env) return nullptr;
    jclass at_cls = env->FindClass("android/app/ActivityThread");
    if (clear_if_exception(env) || !at_cls) {
        if (at_cls) env->DeleteLocalRef(at_cls);
        return nullptr;
    }
    jmethodID cur_at = env->GetStaticMethodID(at_cls, "currentActivityThread", "()Landroid/app/ActivityThread;");
    if (clear_if_exception(env) || !cur_at) {
        env->DeleteLocalRef(at_cls);
        return nullptr;
    }
    jobject at = env->CallStaticObjectMethod(at_cls, cur_at);
    if (clear_if_exception(env) || !at) {
        if (at) env->DeleteLocalRef(at);
        env->DeleteLocalRef(at_cls);
        return nullptr;
    }
    jfieldID acts_fid = env->GetFieldID(at_cls, "mActivities", "Landroid/util/ArrayMap;");
    if (clear_if_exception(env) || !acts_fid) {
        acts_fid = env->GetFieldID(at_cls, "mActivities", "Ljava/util/Map;");
        clear_if_exception(env);
    }
    jobject acts_map = acts_fid ? env->GetObjectField(at, acts_fid) : nullptr;
    if (clear_if_exception(env)) {
        if (acts_map) env->DeleteLocalRef(acts_map);
        acts_map = nullptr;
    }

    jobject chosen = nullptr;
    jobject fallback = nullptr;
    if (acts_map) {
        jclass map_cls = env->FindClass("java/util/Map");
        jclass col_cls = env->FindClass("java/util/Collection");
        jclass it_cls = env->FindClass("java/util/Iterator");
        jclass act_cls = env->FindClass("android/app/Activity");
        clear_if_exception(env);
        jmethodID values_mid = map_cls ? env->GetMethodID(map_cls, "values", "()Ljava/util/Collection;") : nullptr;
        jmethodID iter_mid = col_cls ? env->GetMethodID(col_cls, "iterator", "()Ljava/util/Iterator;") : nullptr;
        jmethodID has_next_mid = it_cls ? env->GetMethodID(it_cls, "hasNext", "()Z") : nullptr;
        jmethodID next_mid = it_cls ? env->GetMethodID(it_cls, "next", "()Ljava/lang/Object;") : nullptr;
        jmethodID is_fin_mid = act_cls ? env->GetMethodID(act_cls, "isFinishing", "()Z") : nullptr;
        clear_if_exception(env);

        jobject vals = (values_mid && iter_mid && has_next_mid && next_mid) ? env->CallObjectMethod(acts_map, values_mid) : nullptr;
        if (clear_if_exception(env)) { if (vals) env->DeleteLocalRef(vals); vals = nullptr; }
        jobject it = vals ? env->CallObjectMethod(vals, iter_mid) : nullptr;
        if (clear_if_exception(env)) { if (it) env->DeleteLocalRef(it); it = nullptr; }
        while (it && env->CallBooleanMethod(it, has_next_mid) == JNI_TRUE) {
            if (clear_if_exception(env)) break;
            jobject rec = env->CallObjectMethod(it, next_mid);
            if (clear_if_exception(env) || !rec) {
                if (rec) env->DeleteLocalRef(rec);
                break;
            }
            jclass rec_cls = env->GetObjectClass(rec);
            jfieldID act_fid = rec_cls ? env->GetFieldID(rec_cls, "activity", "Landroid/app/Activity;") : nullptr;
            jfieldID paused_fid = rec_cls ? env->GetFieldID(rec_cls, "paused", "Z") : nullptr;
            clear_if_exception(env);
            jobject act = act_fid ? env->GetObjectField(rec, act_fid) : nullptr;
            if (clear_if_exception(env)) { if (act) env->DeleteLocalRef(act); act = nullptr; }
            jboolean paused = paused_fid ? env->GetBooleanField(rec, paused_fid) : JNI_FALSE;
            clear_if_exception(env);
            if (act) {
                jboolean fin = is_fin_mid ? env->CallBooleanMethod(act, is_fin_mid) : JNI_FALSE;
                clear_if_exception(env);
                if (!fin) {
                    if (!paused && !chosen) {
                        chosen = env->NewLocalRef(act);
                    } else if (!fallback) {
                        fallback = env->NewLocalRef(act);
                    }
                }
                env->DeleteLocalRef(act);
            }
            if (rec_cls) env->DeleteLocalRef(rec_cls);
            env->DeleteLocalRef(rec);
            if (chosen) break;
        }
        if (it) env->DeleteLocalRef(it);
        if (vals) env->DeleteLocalRef(vals);
        if (act_cls) env->DeleteLocalRef(act_cls);
        if (it_cls) env->DeleteLocalRef(it_cls);
        if (col_cls) env->DeleteLocalRef(col_cls);
        if (map_cls) env->DeleteLocalRef(map_cls);
        env->DeleteLocalRef(acts_map);
    }
    env->DeleteLocalRef(at);
    env->DeleteLocalRef(at_cls);
    if (chosen) {
        if (fallback) env->DeleteLocalRef(fallback);
        return chosen;
    }
    return fallback;
}

void toggle_soft_keyboard(JNIEnv* env, jobject activity, jobject view, bool show) {
    if (!env || !activity || !view) return;
    jclass ctx_cls = env->GetObjectClass(activity);
    jmethodID get_svc = ctx_cls ? env->GetMethodID(ctx_cls, "getSystemService", "(Ljava/lang/String;)Ljava/lang/Object;") : nullptr;
    clear_if_exception(env);
    jstring svc_s = env->NewStringUTF("input_method");
    jobject imm = (get_svc && svc_s) ? env->CallObjectMethod(activity, get_svc, svc_s) : nullptr;
    clear_if_exception(env);
    if (imm) {
        jclass imm_cls = env->GetObjectClass(imm);
        if (show) {
            jmethodID show_mid = imm_cls ? env->GetMethodID(imm_cls, "showSoftInput", "(Landroid/view/View;I)Z") : nullptr;
            clear_if_exception(env);
            if (show_mid) {
                env->CallBooleanMethod(imm, show_mid, view, 1);
                clear_if_exception(env);
            }
        } else {
            jclass view_cls = env->GetObjectClass(view);
            jmethodID tok_mid = view_cls ? env->GetMethodID(view_cls, "getWindowToken", "()Landroid/os/IBinder;") : nullptr;
            clear_if_exception(env);
            jobject tok = tok_mid ? env->CallObjectMethod(view, tok_mid) : nullptr;
            clear_if_exception(env);
            jmethodID hide_mid = imm_cls ? env->GetMethodID(imm_cls, "hideSoftInputFromWindow", "(Landroid/os/IBinder;I)Z") : nullptr;
            clear_if_exception(env);
            if (hide_mid && tok) {
                env->CallBooleanMethod(imm, hide_mid, tok, 0);
                clear_if_exception(env);
            }
            if (tok) env->DeleteLocalRef(tok);
            if (view_cls) env->DeleteLocalRef(view_cls);
        }
        if (imm_cls) env->DeleteLocalRef(imm_cls);
        env->DeleteLocalRef(imm);
    }
    if (svc_s) env->DeleteLocalRef(svc_s);
    if (ctx_cls) env->DeleteLocalRef(ctx_cls);
}
}  // namespace

bool read_android_editor_text(JNIEnv* env, std::string& out_text) {
    if (!env) return false;
    std::lock_guard<std::mutex> lk(g_editor_mu);
    if (!g_editor_edittext || !g_editor_visible) return false;
    jclass et_cls = env->GetObjectClass(g_editor_edittext);
    jmethodID get_text = et_cls ? env->GetMethodID(et_cls, "getText", "()Landroid/text/Editable;") : nullptr;
    clear_if_exception(env);
    jobject ed = get_text ? env->CallObjectMethod(g_editor_edittext, get_text) : nullptr;
    if (clear_if_exception(env)) { if (ed) env->DeleteLocalRef(ed); ed = nullptr; }
    bool ok = false;
    if (ed) {
        jclass cs_cls = env->GetObjectClass(ed);
        jmethodID to_str = cs_cls ? env->GetMethodID(cs_cls, "toString", "()Ljava/lang/String;") : nullptr;
        clear_if_exception(env);
        jstring js = to_str ? static_cast<jstring>(env->CallObjectMethod(ed, to_str)) : nullptr;
        if (clear_if_exception(env)) { if (js) env->DeleteLocalRef(js); js = nullptr; }
        if (js) {
            const char* utf = env->GetStringUTFChars(js, nullptr);
            if (!clear_if_exception(env) && utf) {
                out_text = utf;
                env->ReleaseStringUTFChars(js, utf);
                ok = true;
            }
            env->DeleteLocalRef(js);
        }
        if (cs_cls) env->DeleteLocalRef(cs_cls);
        env->DeleteLocalRef(ed);
    }
    if (et_cls) env->DeleteLocalRef(et_cls);
    return ok;
}

void sync_android_editor_overlay(JNIEnv* env,
                                 bool visible,
                                 float vp_x, float vp_y, float vp_w, float vp_h,
                                 float total_vp_w, float total_vp_h,
                                 float ui_scale,
                                 std::uint64_t revision,
                                 const std::string& text,
                                 bool request_focus) {
    if (!env) return;
    std::lock_guard<std::mutex> lk(g_editor_mu);
    if (!visible && !g_editor_edittext) return;

    jobject activity = find_foreground_activity(env);
    if (!activity) return;

    jclass act_cls = env->GetObjectClass(activity);
    jmethodID get_win = act_cls ? env->GetMethodID(act_cls, "getWindow", "()Landroid/view/Window;") : nullptr;
    clear_if_exception(env);
    jobject win = get_win ? env->CallObjectMethod(activity, get_win) : nullptr;
    if (clear_if_exception(env)) { if (win) env->DeleteLocalRef(win); win = nullptr; }
    jobject content = nullptr;
    if (win) {
        jclass win_cls = env->GetObjectClass(win);
        jmethodID find_id = win_cls ? env->GetMethodID(win_cls, "findViewById", "(I)Landroid/view/View;") : nullptr;
        clear_if_exception(env);
        content = find_id ? env->CallObjectMethod(win, find_id, static_cast<jint>(0x01020002)) : nullptr;
        if (clear_if_exception(env)) { if (content) env->DeleteLocalRef(content); content = nullptr; }
        if (win_cls) env->DeleteLocalRef(win_cls);
        env->DeleteLocalRef(win);
    }
    if (act_cls) env->DeleteLocalRef(act_cls);

    if (!content) {
        env->DeleteLocalRef(activity);
        return;
    }

    if (!visible) {
        if (g_editor_edittext && g_editor_visible) {
            jclass et_cls = env->GetObjectClass(g_editor_edittext);
            jmethodID clear_foc = et_cls ? env->GetMethodID(et_cls, "clearFocus", "()V") : nullptr;
            jmethodID set_vis = et_cls ? env->GetMethodID(et_cls, "setVisibility", "(I)V") : nullptr;
            clear_if_exception(env);
            if (clear_foc) { env->CallVoidMethod(g_editor_edittext, clear_foc); clear_if_exception(env); }
            if (set_vis) { env->CallVoidMethod(g_editor_edittext, set_vis, 8); clear_if_exception(env); }
            if (et_cls) env->DeleteLocalRef(et_cls);
            toggle_soft_keyboard(env, activity, g_editor_edittext, false);
            g_editor_visible = false;
        }
        env->DeleteLocalRef(content);
        env->DeleteLocalRef(activity);
        return;
    }

    jclass view_cls = env->GetObjectClass(content);
    jmethodID get_w = view_cls ? env->GetMethodID(view_cls, "getWidth", "()I") : nullptr;
    jmethodID get_h = view_cls ? env->GetMethodID(view_cls, "getHeight", "()I") : nullptr;
    clear_if_exception(env);
    const jint cw = get_w ? env->CallIntMethod(content, get_w) : 0;
    const jint ch = get_h ? env->CallIntMethod(content, get_h) : 0;
    clear_if_exception(env);
    if (view_cls) env->DeleteLocalRef(view_cls);
    if (cw <= 0 || ch <= 0 || total_vp_w <= 1.0f || total_vp_h <= 1.0f) {
        env->DeleteLocalRef(content);
        env->DeleteLocalRef(activity);
        return;
    }

    const float sx = static_cast<float>(cw) / total_vp_w;
    const float sy = static_cast<float>(ch) / total_vp_h;
    const int left = std::max(0, static_cast<int>(std::lround(vp_x * sx)));
    const int top = std::max(0, static_cast<int>(std::lround(vp_y * sy)));
    const int width = std::max(40, static_cast<int>(std::lround(vp_w * sx)));
    const int height = std::max(40, static_cast<int>(std::lround(vp_h * sy)));

    if (g_editor_parent && env->IsSameObject(g_editor_parent, content) != JNI_TRUE) {
        if (g_editor_edittext) {
            env->DeleteGlobalRef(g_editor_edittext);
            g_editor_edittext = nullptr;
        }
        env->DeleteGlobalRef(g_editor_parent);
        g_editor_parent = nullptr;
        g_editor_visible = false;
        g_editor_last_rev = 0;
    }

    jclass lp_cls = env->FindClass("android/widget/FrameLayout$LayoutParams");
    jmethodID lp_ctor = lp_cls ? env->GetMethodID(lp_cls, "<init>", "(II)V") : nullptr;
    jfieldID lm_fid = lp_cls ? env->GetFieldID(lp_cls, "leftMargin", "I") : nullptr;
    jfieldID tm_fid = lp_cls ? env->GetFieldID(lp_cls, "topMargin", "I") : nullptr;
    clear_if_exception(env);

    bool created = false;
    if (!g_editor_edittext && lp_cls && lp_ctor && lm_fid && tm_fid) {
        jclass et_cls = env->FindClass("android/widget/EditText");
        jmethodID et_ctor = et_cls ? env->GetMethodID(et_cls, "<init>", "(Landroid/content/Context;)V") : nullptr;
        clear_if_exception(env);
        jobject et = et_ctor ? env->NewObject(et_cls, et_ctor, activity) : nullptr;
        if (clear_if_exception(env)) { if (et) env->DeleteLocalRef(et); et = nullptr; }
        if (et) {
            auto call_v_i = [&](const char* nm, jint arg) {
                jmethodID m = env->GetMethodID(et_cls, nm, "(I)V");
                if (!clear_if_exception(env) && m) { env->CallVoidMethod(et, m, arg); clear_if_exception(env); }
            };
            auto call_v_z = [&](const char* nm, jboolean arg) {
                jmethodID m = env->GetMethodID(et_cls, nm, "(Z)V");
                if (!clear_if_exception(env) && m) { env->CallVoidMethod(et, m, arg); clear_if_exception(env); }
            };
            call_v_z("setSingleLine", JNI_FALSE);
            call_v_i("setInputType", static_cast<jint>(0x000A0001));
            call_v_i("setImeOptions", static_cast<jint>(0x12000000));
            call_v_z("setHorizontallyScrolling", JNI_FALSE);
            call_v_i("setGravity", static_cast<jint>(0x33));
            call_v_i("setBackgroundColor", static_cast<jint>(0xFF192338));
            call_v_i("setTextColor", static_cast<jint>(0xFFF2F7FF));
            call_v_i("setHintTextColor", static_cast<jint>(0xFF8A99B3));
            call_v_z("setFocusable", JNI_TRUE);
            call_v_z("setFocusableInTouchMode", JNI_TRUE);

            jmethodID set_hint = env->GetMethodID(et_cls, "setHint", "(Ljava/lang/CharSequence;)V");
            jstring hint_j = env->NewStringUTF("Type or paste Luau script here...");
            if (!clear_if_exception(env) && set_hint && hint_j) {
                env->CallVoidMethod(et, set_hint, hint_j);
                clear_if_exception(env);
            }
            if (hint_j) env->DeleteLocalRef(hint_j);

            jclass tf_cls = env->FindClass("android/graphics/Typeface");
            jfieldID mono_fid = tf_cls ? env->GetStaticFieldID(tf_cls, "MONOSPACE", "Landroid/graphics/Typeface;") : nullptr;
            clear_if_exception(env);
            jobject mono = mono_fid ? env->GetStaticObjectField(tf_cls, mono_fid) : nullptr;
            clear_if_exception(env);
            if (mono) {
                jmethodID set_tf = env->GetMethodID(et_cls, "setTypeface", "(Landroid/graphics/Typeface;)V");
                if (!clear_if_exception(env) && set_tf) { env->CallVoidMethod(et, set_tf, mono); clear_if_exception(env); }
                env->DeleteLocalRef(mono);
            }
            if (tf_cls) env->DeleteLocalRef(tf_cls);

            const float text_px = std::max(14.0f, 13.5f * ui_scale * sy);
            jmethodID set_ts = env->GetMethodID(et_cls, "setTextSize", "(IF)V");
            if (!clear_if_exception(env) && set_ts) { env->CallVoidMethod(et, set_ts, 0, text_px); clear_if_exception(env); }

            const int pad = std::max(8, static_cast<int>(std::lround(10.0f * ui_scale * sy)));
            jmethodID set_pad = env->GetMethodID(et_cls, "setPadding", "(IIII)V");
            if (!clear_if_exception(env) && set_pad) { env->CallVoidMethod(et, set_pad, pad, pad, pad, pad); clear_if_exception(env); }

            jobject lp = env->NewObject(lp_cls, lp_ctor, width, height);
            if (!clear_if_exception(env) && lp) {
                env->SetIntField(lp, lm_fid, left);
                env->SetIntField(lp, tm_fid, top);
                jclass vg_cls = env->GetObjectClass(content);
                jmethodID add_v = vg_cls ? env->GetMethodID(vg_cls, "addView", "(Landroid/view/View;Landroid/view/ViewGroup$LayoutParams;)V") : nullptr;
                clear_if_exception(env);
                if (add_v) {
                    env->CallVoidMethod(content, add_v, et, lp);
                    if (!clear_if_exception(env)) {
                        g_editor_edittext = env->NewGlobalRef(et);
                        g_editor_parent = env->NewGlobalRef(content);
                        g_editor_last_l = left;
                        g_editor_last_t = top;
                        g_editor_last_w = width;
                        g_editor_last_h = height;
                        created = true;
                    }
                }
                if (vg_cls) env->DeleteLocalRef(vg_cls);
                env->DeleteLocalRef(lp);
            }
            env->DeleteLocalRef(et);
        }
        if (et_cls) env->DeleteLocalRef(et_cls);
    }

    if (g_editor_edittext) {
        jclass et_cls = env->GetObjectClass(g_editor_edittext);
        if (!created && lp_cls && lp_ctor && lm_fid && tm_fid &&
            (left != g_editor_last_l || top != g_editor_last_t || width != g_editor_last_w || height != g_editor_last_h)) {
            jobject lp = env->NewObject(lp_cls, lp_ctor, width, height);
            if (!clear_if_exception(env) && lp) {
                env->SetIntField(lp, lm_fid, left);
                env->SetIntField(lp, tm_fid, top);
                jmethodID set_lp = env->GetMethodID(et_cls, "setLayoutParams", "(Landroid/view/ViewGroup$LayoutParams;)V");
                if (!clear_if_exception(env) && set_lp) {
                    env->CallVoidMethod(g_editor_edittext, set_lp, lp);
                    clear_if_exception(env);
                    g_editor_last_l = left;
                    g_editor_last_t = top;
                    g_editor_last_w = width;
                    g_editor_last_h = height;
                }
                env->DeleteLocalRef(lp);
            }
        }
        if (!g_editor_visible) {
            jmethodID set_vis = env->GetMethodID(et_cls, "setVisibility", "(I)V");
            if (!clear_if_exception(env) && set_vis) {
                env->CallVoidMethod(g_editor_edittext, set_vis, 0);
                clear_if_exception(env);
            }
            jmethodID bring_front = env->GetMethodID(et_cls, "bringToFront", "()V");
            if (!clear_if_exception(env) && bring_front) {
                env->CallVoidMethod(g_editor_edittext, bring_front);
                clear_if_exception(env);
            }
            g_editor_visible = true;
        }
        if (created || g_editor_last_rev != revision) {
            jmethodID set_text = env->GetMethodID(et_cls, "setText", "(Ljava/lang/CharSequence;)V");
            jstring txt_j = env->NewStringUTF(text.c_str());
            if (!clear_if_exception(env) && set_text && txt_j) {
                env->CallVoidMethod(g_editor_edittext, set_text, txt_j);
                clear_if_exception(env);
                jmethodID len_mid = env->GetMethodID(et_cls, "length", "()I");
                jmethodID set_sel = env->GetMethodID(et_cls, "setSelection", "(I)V");
                clear_if_exception(env);
                if (len_mid && set_sel) {
                    const jint len_val = env->CallIntMethod(g_editor_edittext, len_mid);
                    if (!clear_if_exception(env) && len_val >= 0) {
                        env->CallVoidMethod(g_editor_edittext, set_sel, len_val);
                        clear_if_exception(env);
                    }
                }
                g_editor_last_rev = revision;
            }
            if (txt_j) env->DeleteLocalRef(txt_j);
        }
        if (request_focus) {
            jmethodID req_foc = env->GetMethodID(et_cls, "requestFocus", "()Z");
            if (!clear_if_exception(env) && req_foc) {
                env->CallBooleanMethod(g_editor_edittext, req_foc);
                clear_if_exception(env);
            }
            toggle_soft_keyboard(env, activity, g_editor_edittext, true);
        }
        if (et_cls) env->DeleteLocalRef(et_cls);
    }

    if (lp_cls) env->DeleteLocalRef(lp_cls);
    env->DeleteLocalRef(content);
    env->DeleteLocalRef(activity);
}

void ws_close(std::uint64_t id) {
    std::shared_ptr<WsSession> sess;
    {
        std::lock_guard<std::mutex> lk(g_ws_mu);
        for (auto it = g_ws_sessions.begin(); it != g_ws_sessions.end(); ++it) {
            if ((*it)->id == id) {
                sess = *it;
                g_ws_sessions.erase(it);
                break;
            }
        }
    }
    if (!sess) return;
    {
        std::lock_guard<std::mutex> lk(sess->mu);
        sess->stop_requested = true;
        sess->closed = true;
    }
    JavaVM* jvm = g_jvm.load(std::memory_order_acquire);
    if (!jvm) return;
    JNIEnv* env = nullptr;
    bool attached = false;
    if (jvm->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_6) != JNI_OK) {
        if (jvm->AttachCurrentThread(&env, nullptr) != JNI_OK || !env) return;
        attached = true;
    }
    if (sess->os_ref) {
        jclass os_cls = env->FindClass("java/io/OutputStream");
        jmethodID os_write = os_cls ? env->GetMethodID(os_cls, "write", "([B)V") : nullptr;
        jmethodID os_flush = os_cls ? env->GetMethodID(os_cls, "flush", "()V") : nullptr;
        if (os_write) {
            std::random_device rd;
            std::string cf = build_ws_client_frame(0x8u, "", rd());
            std::lock_guard<std::mutex> tlk(sess->tx_mu);
            write_socket_bytes(env, sess->os_ref, os_write, os_flush, cf);
        }
        if (os_cls) env->DeleteLocalRef(os_cls);
    }
    if (sess->socket_ref) {
        jclass s_cls = env->GetObjectClass(sess->socket_ref);
        jmethodID s_close = s_cls ? env->GetMethodID(s_cls, "close", "()V") : nullptr;
        if (s_close) env->CallVoidMethod(sess->socket_ref, s_close);
        clear_if_exception(env);
        if (s_cls) env->DeleteLocalRef(s_cls);
    }
    if (attached) jvm->DetachCurrentThread();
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

std::uint64_t ws_connect(std::string_view, std::string* err) {
    if (err) *err = "WebSocket requires Android runtime";
    return 0;
}

bool ws_send(std::uint64_t, std::string_view, bool) {
    return false;
}

bool ws_poll(std::uint64_t, std::vector<std::string>& out_messages, bool& out_closed) {
    out_messages.clear();
    out_closed = true;
    return false;
}

void ws_close(std::uint64_t) {}
#endif

}  // namespace ephs::android
