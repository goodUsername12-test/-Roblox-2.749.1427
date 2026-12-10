#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#ifdef __ANDROID__
#include <jni.h>
#endif

namespace ephs::android {

struct StorageInitResult {
    bool has_all_files_permission = false;
    std::string resolved_root_dir;
    std::string status_detail;
};

struct HttpResponse {
    bool success = false;
    int status_code = 0;
    std::string status_message;
    std::vector<std::pair<std::string, std::string>> headers;
    std::string body;
};

struct ParsedWsUrl {
    bool valid = false;
    bool tls = false;
    std::string host;
    int port = 0;
    std::string path;
};

ParsedWsUrl parse_ws_url(std::string_view url);
std::string compute_ws_accept_key(std::string_view sec_key_b64);
std::string build_ws_client_frame(std::uint8_t opcode, std::string_view payload, std::uint32_t mask_key);
bool try_parse_ws_frame(std::string& rx_buf, std::uint8_t& out_opcode, std::string& out_payload);

#ifdef __ANDROID__
void set_java_vm(JavaVM* vm) noexcept;
JavaVM* get_java_vm() noexcept;
jclass find_app_class(JNIEnv* env, const char* dot_class_name);
bool read_android_editor_text(JNIEnv* env, std::string& out_text);
void sync_android_editor_overlay(JNIEnv* env,
                                 bool visible,
                                 float vp_x, float vp_y, float vp_w, float vp_h,
                                 float total_vp_w, float total_vp_h,
                                 float ui_scale,
                                 std::uint64_t revision,
                                 const std::string& text,
                                 bool request_focus);
#endif

StorageInitResult initialize_storage_paths(bool prompt_if_missing);
bool request_all_files_access_popup();
std::string get_clipboard_text();
bool set_clipboard_text(std::string_view text);
HttpResponse http_request_sync(
    std::string_view method,
    std::string_view url,
    const std::vector<std::pair<std::string, std::string>>& headers,
    std::string_view body);

std::uint64_t ws_connect(std::string_view url, std::string* err = nullptr);
bool ws_send(std::uint64_t id, std::string_view message, bool binary = false);
bool ws_poll(std::uint64_t id, std::vector<std::string>& out_messages, bool& out_closed);
void ws_close(std::uint64_t id);

}  // namespace ephs::android
