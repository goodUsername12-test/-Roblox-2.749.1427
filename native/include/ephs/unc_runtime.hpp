#pragma once

#include "ephs/drawing_renderer.hpp"

#include <cstdint>
#include <filesystem>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace ephs::unc {

struct UncCapabilityReport {
    int total_defined = 0;
    int wired_live_luau = 0;
    int wired_sandbox_fs_crypto_drawing = 0;
    int gated_missing_offsets = 0;
};

// Path-safe virtual filesystem for UNC (isfile, readfile, writefile, appendfile, listfiles, etc.).
// Enforces root containment: rejects "..", absolute paths outside root, and symlink escapes.
class SandboxedFileSystem {
public:
    explicit SandboxedFileSystem(std::filesystem::path root_dir);

    bool ensure_initialized(std::string* err = nullptr);
    void set_root(std::filesystem::path root_dir) { root_ = std::move(root_dir); }
    const std::filesystem::path& root() const noexcept { return root_; }
    std::filesystem::path workspace_dir() const { return root_ / "workspace"; }
    std::filesystem::path autoexec_dir() const { return root_ / "autoexec"; }
    std::filesystem::path configs_dir() const { return root_ / "configs"; }

    bool resolve_safe(std::string_view rel_path, std::filesystem::path& out, std::string* err = nullptr) const;
    bool is_file(std::string_view rel_path) const;
    bool is_folder(std::string_view rel_path) const;
    bool make_folder(std::string_view rel_path, std::string* err = nullptr);
    bool write_file(std::string_view rel_path, std::string_view content, std::string* err = nullptr);
    bool append_file(std::string_view rel_path, std::string_view content, std::string* err = nullptr);
    bool read_file(std::string_view rel_path, std::string& out_content, std::string* err = nullptr) const;
    bool delete_file(std::string_view rel_path, std::string* err = nullptr);
    bool delete_folder(std::string_view rel_path, std::string* err = nullptr);
    std::vector<std::string> list_files(std::string_view rel_folder) const;
    std::vector<std::string> list_autoexec_scripts() const;

private:
    std::filesystem::path root_;
};

// Pure UNC crypto & compression helpers.
std::string base64_encode(std::string_view bytes);
std::optional<std::string> base64_decode(std::string_view b64);
std::string sha256_hex(std::string_view bytes);
std::string md5_hex(std::string_view bytes);
std::string sha1_hex(std::string_view bytes);
std::string sha384_hex(std::string_view bytes);
std::string sha512_hex(std::string_view bytes);
std::string hash_hex(std::string_view bytes, std::string_view algorithm);
std::string xor_stream_cipher(std::string_view data, std::string_view key);
std::string random_bytes(size_t count);
std::string hmac_b64(std::string_view key, std::string_view data, std::string_view algorithm);
struct AesResult {
    bool ok = false;
    std::string data;
    std::string iv_b64;
    std::string error;
};
AesResult aes_encrypt(std::string_view plain, std::string_view key_b64, std::string_view iv_b64, std::string_view mode);
AesResult aes_decrypt(std::string_view cipher_b64, std::string_view key_b64, std::string_view iv_b64, std::string_view mode);
std::string regex_escape(std::string_view pattern);
std::optional<std::string> regex_match_first(std::string_view pattern, std::string_view text, std::string* err = nullptr);
std::vector<std::string> regex_match_many(std::string_view pattern, std::string_view text, std::string* err = nullptr);
std::optional<std::string> regex_replace(std::string_view pattern, std::string_view text, std::string_view replacement, std::string* err = nullptr);
std::string lz4_block_compress(std::string_view input);
std::optional<std::string> lz4_block_decompress(std::string_view compressed, size_t expected_size);

// Luau bytecode container / header check (validates Luau magic version byte 3..6 before loading).
bool is_plausible_luau_bytecode(std::string_view bytes) noexcept;

// Thread-safe script execution & console log broker between Delta UI and Luau VM thread.
struct ConsoleLogLine {
    std::string level; // INFO | WARN | ERR | EXEC
    std::string text;
};

struct QueuedScript {
    std::string name;
    std::string source;
    bool from_autoexec = false;
};

class RuntimeBroker {
public:
    explicit RuntimeBroker(std::filesystem::path storage_root);

    SandboxedFileSystem& fs() noexcept { return fs_; }
    const SandboxedFileSystem& fs() const noexcept { return fs_; }
    drawing::DrawingRegistry& drawings() noexcept { return drawings_; }

    void enqueue_script(std::string name, std::string source, bool from_autoexec = false);
    std::vector<QueuedScript> drain_scripts();
    size_t pending_script_count() const;

    void queue_on_teleport(std::string source);
    std::vector<std::string> drain_teleport_scripts();
    size_t teleport_queue_count() const;
    void clear_teleport_queue();

    void log(std::string level, std::string text);
    std::vector<ConsoleLogLine> snapshot_logs(size_t max_lines = 200) const;
    void clear_logs();

    void set_storage_root(std::filesystem::path root_dir);
    void set_storage_permission_granted(bool granted) noexcept;
    bool storage_permission_granted() const noexcept;

    UncCapabilityReport capability_report(bool live_offsets_ready) const noexcept;
    static const std::vector<std::string_view>& full_unc_manifest();

private:
    SandboxedFileSystem fs_;
    drawing::DrawingRegistry drawings_;
    mutable std::mutex mu_;
    std::vector<QueuedScript> script_queue_;
    std::vector<std::string> teleport_queue_;
    std::vector<ConsoleLogLine> logs_;
    bool storage_granted_ = false;
    std::size_t log_file_bytes_ = 0;
};

}  // namespace ephs::unc