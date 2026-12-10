#include "ephs/unc_runtime.hpp"

#include <algorithm>
#include <array>
#include <fstream>
#include <iomanip>
#include <cstring>
#include <sstream>
#include <cctype>
#include <cctype>
#include <random>

namespace ephs::unc {

// ============================================================
// Sandboxed FileSystem (UNC file operations)
// ============================================================

SandboxedFileSystem::SandboxedFileSystem(std::filesystem::path root_dir)
    : root_(std::move(root_dir)) {}

bool SandboxedFileSystem::ensure_initialized(std::string* err) {
    std::error_code ec;
    std::filesystem::create_directories(workspace_dir(), ec);
    if (ec) {
        if (err) *err = ec.message();
        return false;
    }
    std::filesystem::create_directories(autoexec_dir(), ec);
    if (ec) {
        if (err) *err = ec.message();
        return false;
    }
    std::filesystem::create_directories(configs_dir(), ec);
    if (ec) {
        if (err) *err = ec.message();
        return false;
    }
    return true;
}

bool SandboxedFileSystem::resolve_safe(std::string_view rel_path,
                                       std::filesystem::path& out,
                                       std::string* err) const {
    if (rel_path.empty()) {
        out = workspace_dir();
        return true;
    }
    std::string clean(rel_path);
    for (char& ch : clean) {
        if (ch == '\\') ch = '/';
    }
    if (clean.front() == '/' || (clean.size() >= 2 && clean[1] == ':')) {
        if (err) *err = "Absolute paths are blocked inside UNC workspace sandbox";
        return false;
    }

    std::filesystem::path rel_p(clean);
    for (const auto& part : rel_p) {
        if (part == "..") {
            if (err) *err = "Path traversal ('..') is blocked inside UNC workspace sandbox";
            return false;
        }
    }

    std::error_code ec;
    std::filesystem::path base = std::filesystem::weakly_canonical(workspace_dir(), ec);
    if (ec) base = workspace_dir().lexically_normal();

    std::filesystem::path cand = (base / rel_p).lexically_normal();
    std::string base_s = base.generic_string();
    std::string cand_s = cand.generic_string();
    if (cand_s != base_s && cand_s.rfind(base_s + "/", 0) != 0) {
        if (err) *err = "Resolved path escapes UNC workspace root";
        return false;
    }
    out = std::move(cand);
    return true;
}

bool SandboxedFileSystem::is_file(std::string_view rel_path) const {
    std::filesystem::path p;
    if (!resolve_safe(rel_path, p)) return false;
    std::error_code ec;
    return std::filesystem::exists(p, ec) && std::filesystem::is_regular_file(p, ec);
}

bool SandboxedFileSystem::is_folder(std::string_view rel_path) const {
    std::filesystem::path p;
    if (!resolve_safe(rel_path, p)) return false;
    std::error_code ec;
    return std::filesystem::exists(p, ec) && std::filesystem::is_directory(p, ec);
}

bool SandboxedFileSystem::make_folder(std::string_view rel_path, std::string* err) {
    std::filesystem::path p;
    if (!resolve_safe(rel_path, p, err)) return false;
    std::error_code ec;
    std::filesystem::create_directories(p, ec);
    if (ec) {
        if (err) *err = ec.message();
        return false;
    }
    return true;
}

bool SandboxedFileSystem::write_file(std::string_view rel_path, std::string_view content, std::string* err) {
    std::filesystem::path p;
    if (!resolve_safe(rel_path, p, err)) return false;
    std::error_code ec;
    if (p.has_parent_path()) std::filesystem::create_directories(p.parent_path(), ec);
    std::ofstream ofs(p, std::ios::binary | std::ios::trunc);
    if (!ofs) {
        if (err) *err = "Failed opening file for write";
        return false;
    }
    ofs.write(content.data(), static_cast<std::streamsize>(content.size()));
    if (!ofs) {
        if (err) *err = "Failed writing file bytes";
        return false;
    }
    return true;
}

bool SandboxedFileSystem::append_file(std::string_view rel_path, std::string_view content, std::string* err) {
    std::filesystem::path p;
    if (!resolve_safe(rel_path, p, err)) return false;
    std::error_code ec;
    if (p.has_parent_path()) std::filesystem::create_directories(p.parent_path(), ec);
    std::ofstream ofs(p, std::ios::binary | std::ios::app);
    if (!ofs) {
        if (err) *err = "Failed opening file for append";
        return false;
    }
    ofs.write(content.data(), static_cast<std::streamsize>(content.size()));
    return static_cast<bool>(ofs);
}

bool SandboxedFileSystem::read_file(std::string_view rel_path, std::string& out_content, std::string* err) const {
    std::filesystem::path p;
    if (!resolve_safe(rel_path, p, err)) return false;
    std::ifstream ifs(p, std::ios::binary);
    if (!ifs) {
        if (err) *err = "File not found";
        return false;
    }
    out_content.assign((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
    return true;
}

bool SandboxedFileSystem::delete_file(std::string_view rel_path, std::string* err) {
    std::filesystem::path p;
    if (!resolve_safe(rel_path, p, err)) return false;
    std::error_code ec;
    if (!std::filesystem::is_regular_file(p, ec)) {
        if (err) *err = "Target is not a regular file";
        return false;
    }
    return std::filesystem::remove(p, ec);
}

bool SandboxedFileSystem::delete_folder(std::string_view rel_path, std::string* err) {
    std::filesystem::path p;
    if (!resolve_safe(rel_path, p, err)) return false;
    if (p == workspace_dir().lexically_normal()) {
        if (err) *err = "Cannot delete workspace root folder";
        return false;
    }
    std::error_code ec;
    if (!std::filesystem::is_directory(p, ec)) {
        if (err) *err = "Target is not a directory";
        return false;
    }
    std::filesystem::remove_all(p, ec);
    return !ec;
}

std::vector<std::string> SandboxedFileSystem::list_files(std::string_view rel_folder) const {
    std::vector<std::string> out;
    std::filesystem::path p;
    if (!resolve_safe(rel_folder, p)) return out;
    std::error_code ec;
    if (!std::filesystem::is_directory(p, ec)) return out;
    std::filesystem::path base = std::filesystem::weakly_canonical(workspace_dir(), ec);
    if (ec) base = workspace_dir().lexically_normal();

    for (const auto& e : std::filesystem::directory_iterator(p, ec)) {
        std::error_code e2;
        auto rel = std::filesystem::relative(e.path(), base, e2);
        if (!e2) out.push_back(rel.generic_string());
    }
    std::sort(out.begin(), out.end());
    return out;
}

std::vector<std::string> SandboxedFileSystem::list_autoexec_scripts() const {
    std::vector<std::string> out;
    std::error_code ec;
    if (!std::filesystem::is_directory(autoexec_dir(), ec)) return out;
    for (const auto& e : std::filesystem::directory_iterator(autoexec_dir(), ec)) {
        if (!e.is_regular_file(ec)) continue;
        std::string ext = e.path().extension().string();
        if (ext == ".lua" || ext == ".luau" || ext == ".txt") {
            out.push_back(e.path().string());
        }
    }
    std::sort(out.begin(), out.end());
    return out;
}

// ============================================================
// Pure Crypto & Bytecode Validation
// ============================================================

std::string base64_encode(std::string_view bytes) {
    static constexpr char kTab[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve(((bytes.size() + 2) / 3) * 4);
    size_t i = 0;
    while (i + 2 < bytes.size()) {
        std::uint32_t v = (static_cast<std::uint32_t>(static_cast<std::uint8_t>(bytes[i])) << 16) |
                          (static_cast<std::uint32_t>(static_cast<std::uint8_t>(bytes[i + 1])) << 8) |
                          static_cast<std::uint32_t>(static_cast<std::uint8_t>(bytes[i + 2]));
        out.push_back(kTab[(v >> 18) & 0x3F]);
        out.push_back(kTab[(v >> 12) & 0x3F]);
        out.push_back(kTab[(v >> 6) & 0x3F]);
        out.push_back(kTab[v & 0x3F]);
        i += 3;
    }
    size_t rem = bytes.size() - i;
    if (rem == 1) {
        std::uint32_t v = static_cast<std::uint32_t>(static_cast<std::uint8_t>(bytes[i])) << 16;
        out.push_back(kTab[(v >> 18) & 0x3F]);
        out.push_back(kTab[(v >> 12) & 0x3F]);
        out.push_back('=');
        out.push_back('=');
    } else if (rem == 2) {
        std::uint32_t v = (static_cast<std::uint32_t>(static_cast<std::uint8_t>(bytes[i])) << 16) |
                          (static_cast<std::uint32_t>(static_cast<std::uint8_t>(bytes[i + 1])) << 8);
        out.push_back(kTab[(v >> 18) & 0x3F]);
        out.push_back(kTab[(v >> 12) & 0x3F]);
        out.push_back(kTab[(v >> 6) & 0x3F]);
        out.push_back('=');
    }
    return out;
}

std::optional<std::string> base64_decode(std::string_view b64) {
    auto val = [](unsigned char c) -> int {
        if (c >= 'A' && c <= 'Z') return c - 'A';
        if (c >= 'a' && c <= 'z') return c - 'a' + 26;
        if (c >= '0' && c <= '9') return c - '0' + 52;
        if (c == '+') return 62;
        if (c == '/') return 63;
        return -1;
    };
    if (b64.empty()) return std::string{};
    if (b64.size() % 4 != 0) return std::nullopt;

    std::string out;
    out.reserve((b64.size() / 4) * 3);
    for (size_t i = 0; i < b64.size(); i += 4) {
        int a = val(static_cast<unsigned char>(b64[i]));
        int b = val(static_cast<unsigned char>(b64[i + 1]));
        if (a < 0 || b < 0) return std::nullopt;
        out.push_back(static_cast<char>((a << 2) | (b >> 4)));

        if (b64[i + 2] != '=') {
            int c = val(static_cast<unsigned char>(b64[i + 2]));
            if (c < 0) return std::nullopt;
            out.push_back(static_cast<char>(((b & 0x0F) << 4) | (c >> 2)));
            if (b64[i + 3] != '=') {
                int d = val(static_cast<unsigned char>(b64[i + 3]));
                if (d < 0) return std::nullopt;
                out.push_back(static_cast<char>(((c & 0x03) << 6) | d));
            }
        } else if (b64[i + 3] != '=') {
            return std::nullopt;
        }
    }
    return out;
}

std::string sha256_hex(std::string_view bytes) {
    static constexpr std::array<std::uint32_t, 64> kK = {
        0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
        0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
        0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
        0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
        0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
        0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
        0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
        0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
    };
    auto rotr = [](std::uint32_t x, std::uint32_t n) noexcept { return (x >> n) | (x << (32u - n)); };

    std::uint32_t h[8] = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
    };

    std::vector<std::uint8_t> msg(bytes.begin(), bytes.end());
    const std::uint64_t bit_len = static_cast<std::uint64_t>(bytes.size()) * 8ULL;
    msg.push_back(0x80u);
    while ((msg.size() % 64) != 56) msg.push_back(0x00u);
    for (int i = 7; i >= 0; --i) msg.push_back(static_cast<std::uint8_t>((bit_len >> (i * 8)) & 0xFFu));

    for (size_t off = 0; off < msg.size(); off += 64) {
        std::uint32_t w[64]{};
        for (int i = 0; i < 16; ++i) {
            w[i] = (static_cast<std::uint32_t>(msg[off + i * 4]) << 24) |
                   (static_cast<std::uint32_t>(msg[off + i * 4 + 1]) << 16) |
                   (static_cast<std::uint32_t>(msg[off + i * 4 + 2]) << 8) |
                   static_cast<std::uint32_t>(msg[off + i * 4 + 3]);
        }
        for (int i = 16; i < 64; ++i) {
            std::uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
            std::uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        std::uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
        std::uint32_t e = h[4], f = h[5], g = h[6], hh = h[7];
        for (int i = 0; i < 64; ++i) {
            std::uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
            std::uint32_t ch = (e & f) ^ ((~e) & g);
            std::uint32_t t1 = hh + S1 + ch + kK[i] + w[i];
            std::uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
            std::uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            std::uint32_t t2 = S0 + maj;
            hh = g; g = f; f = e; e = d + t1;
            d = c; c = b; b = a; a = t1 + t2;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d;
        h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    }

    std::ostringstream oss;
    oss << std::hex << std::setfill('0');
    for (int i = 0; i < 8; ++i) oss << std::setw(8) << h[i];
    return oss.str();
}

std::string md5_hex(std::string_view bytes) {
    static constexpr std::array<std::uint32_t, 64> kT = {
        0xd76aa478u,0xe8c7b756u,0x242070dbu,0xc1bdceeeu,0xf57c0fafu,0x4787c62au,0xa8304613u,0xfd469501u,
        0x698098d8u,0x8b44f7afu,0xffff5bb1u,0x895cd7beu,0x6b901122u,0xfd987193u,0xa679438eu,0x49b40821u,
        0xf61e2562u,0xc040b340u,0x265e5a51u,0xe9b6c7aau,0xd62f105du,0x02441453u,0xd8a1e681u,0xe7d3fbc8u,
        0x21e1cde6u,0xc33707d6u,0xf4d50d87u,0x455a14edu,0xa9e3e905u,0xfcefa3f8u,0x676f02d9u,0x8d2a4c8au,
        0xfffa3942u,0x8771f681u,0x6d9d6122u,0xfde5380cu,0xa4beea44u,0x4bdecfa9u,0xf6bb4b60u,0xbebfbc70u,
        0x289b7ec6u,0xeaa127fau,0xd4ef3085u,0x04881d05u,0xd9d4d039u,0xe6db99e5u,0x1fa27cf8u,0xc4ac5665u,
        0xf4292244u,0x432aff97u,0xab9423a7u,0xfc93a039u,0x655b59c3u,0x8f0ccc92u,0xffeff47du,0x85845dd1u,
        0x6fa87e4fu,0xfe2ce6e0u,0xa3014314u,0x4e0811a1u,0xf7537e82u,0xbd3af235u,0x2ad7d2bbu,0xeb86d391u
    };
    static constexpr std::array<int, 64> kS = {
        7,12,17,22,7,12,17,22,7,12,17,22,7,12,17,22,
        5,9,14,20,5,9,14,20,5,9,14,20,5,9,14,20,
        4,11,16,23,4,11,16,23,4,11,16,23,4,11,16,23,
        6,10,15,21,6,10,15,21,6,10,15,21,6,10,15,21
    };
    auto rotl = [](std::uint32_t x, int n) noexcept { return (x << n) | (x >> (32 - n)); };
    std::vector<std::uint8_t> msg(bytes.begin(), bytes.end());
    const std::uint64_t bit_len = static_cast<std::uint64_t>(bytes.size()) * 8ULL;
    msg.push_back(0x80u);
    while ((msg.size() % 64) != 56) msg.push_back(0x00u);
    for (int i = 0; i < 8; ++i) msg.push_back(static_cast<std::uint8_t>((bit_len >> (i * 8)) & 0xFFu));

    std::uint32_t a0 = 0x67452301u, b0 = 0xefcdab89u, c0 = 0x98badcfeu, d0 = 0x10325476u;
    for (size_t off = 0; off < msg.size(); off += 64) {
        std::uint32_t m[16]{};
        for (int i = 0; i < 16; ++i) {
            m[i] = static_cast<std::uint32_t>(msg[off + i * 4]) |
                   (static_cast<std::uint32_t>(msg[off + i * 4 + 1]) << 8) |
                   (static_cast<std::uint32_t>(msg[off + i * 4 + 2]) << 16) |
                   (static_cast<std::uint32_t>(msg[off + i * 4 + 3]) << 24);
        }
        std::uint32_t a = a0, b = b0, c = c0, d = d0;
        for (int i = 0; i < 64; ++i) {
            std::uint32_t f = 0;
            int g = 0;
            if (i < 16) { f = (b & c) | ((~b) & d); g = i; }
            else if (i < 32) { f = (d & b) | ((~d) & c); g = (5 * i + 1) % 16; }
            else if (i < 48) { f = b ^ c ^ d; g = (3 * i + 5) % 16; }
            else { f = c ^ (b | (~d)); g = (7 * i) % 16; }
            std::uint32_t tmp = d;
            d = c; c = b;
            b = b + rotl(a + f + kT[i] + m[g], kS[i]);
            a = tmp;
        }
        a0 += a; b0 += b; c0 += c; d0 += d;
    }
    std::ostringstream oss;
    oss << std::hex << std::setfill('0');
    for (std::uint32_t v : {a0, b0, c0, d0}) {
        for (int i = 0; i < 4; ++i) oss << std::setw(2) << ((v >> (i * 8)) & 0xFFu);
    }
    return oss.str();
}

std::string sha1_hex(std::string_view bytes) {
    auto rotl = [](std::uint32_t x, int n) noexcept { return (x << n) | (x >> (32 - n)); };
    std::vector<std::uint8_t> msg(bytes.begin(), bytes.end());
    const std::uint64_t bit_len = static_cast<std::uint64_t>(bytes.size()) * 8ULL;
    msg.push_back(0x80u);
    while ((msg.size() % 64) != 56) msg.push_back(0x00u);
    for (int i = 7; i >= 0; --i) msg.push_back(static_cast<std::uint8_t>((bit_len >> (i * 8)) & 0xFFu));

    std::uint32_t h0 = 0x67452301u, h1 = 0xefcdab89u, h2 = 0x98badcfeu, h3 = 0x10325476u, h4 = 0xc3d2e1f0u;
    for (size_t off = 0; off < msg.size(); off += 64) {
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
            if (i < 20) { f = (b & c) | ((~b) & d); k = 0x5a827999u; }
            else if (i < 40) { f = b ^ c ^ d; k = 0x6ed9eba1u; }
            else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8f1bbcdcu; }
            else { f = b ^ c ^ d; k = 0xca62c1d6u; }
            std::uint32_t tmp = rotl(a, 5) + f + e + k + w[i];
            e = d; d = c; c = rotl(b, 30); b = a; a = tmp;
        }
        h0 += a; h1 += b; h2 += c; h3 += d; h4 += e;
    }
    std::ostringstream oss;
    oss << std::hex << std::setfill('0');
    for (std::uint32_t v : {h0, h1, h2, h3, h4}) oss << std::setw(8) << v;
    return oss.str();
}

namespace {
std::string sha512_family_hex(std::string_view bytes, bool is_384) {
    static constexpr std::array<std::uint64_t, 80> kK = {
        0x428a2f98d728ae22ULL,0x7137449123ef65cdULL,0xb5c0fbcfec4d3b2fULL,0xe9b5dba58189dbbcULL,
        0x3956c25bf348b538ULL,0x59f111f1b605d019ULL,0x923f82a4af194f9bULL,0xab1c5ed5da6d8118ULL,
        0xd807aa98a3030242ULL,0x12835b0145706fbeULL,0x243185be4ee4b28cULL,0x550c7dc3d5ffb4e2ULL,
        0x72be5d74f27b896fULL,0x80deb1fe3b1696b1ULL,0x9bdc06a725c71235ULL,0xc19bf174cf692694ULL,
        0xe49b69c19ef14ad2ULL,0xefbe4786384f25e3ULL,0x0fc19dc68b8cd5b5ULL,0x240ca1cc77ac9c65ULL,
        0x2de92c6f592b0275ULL,0x4a7484aa6ea6e483ULL,0x5cb0a9dcbd41fbd4ULL,0x76f988da831153b5ULL,
        0x983e5152ee66dfabULL,0xa831c66d2db43210ULL,0xb00327c898fb213fULL,0xbf597fc7beef0ee4ULL,
        0xc6e00bf33da88fc2ULL,0xd5a79147930aa725ULL,0x06ca6351e003826fULL,0x142929670a0e6e70ULL,
        0x27b70a8546d22ffcULL,0x2e1b21385c26c926ULL,0x4d2c6dfc5ac42aedULL,0x53380d139d95b3dfULL,
        0x650a73548baf63deULL,0x766a0abb3c77b2a8ULL,0x81c2c92e47edaee6ULL,0x92722c851482353bULL,
        0xa2bfe8a14cf10364ULL,0xa81a664bbc423001ULL,0xc24b8b70d0f89791ULL,0xc76c51a30654be30ULL,
        0xd192e819d6ef5218ULL,0xd69906245565a910ULL,0xf40e35855771202aULL,0x106aa07032bbd1b8ULL,
        0x19a4c116b8d2d0c8ULL,0x1e376c085141ab53ULL,0x2748774cdf8eeb99ULL,0x34b0bcb5e19b48a8ULL,
        0x391c0cb3c5c95a63ULL,0x4ed8aa4ae3418acbULL,0x5b9cca4f7763e373ULL,0x682e6ff3d6b2b8a3ULL,
        0x748f82ee5defb2fcULL,0x78a5636f43172f60ULL,0x84c87814a1f0ab72ULL,0x8cc702081a6439ecULL,
        0x90befffa23631e28ULL,0xa4506cebde82bde9ULL,0xbef9a3f7b2c67915ULL,0xc67178f2e372532bULL,
        0xca273eceea26619cULL,0xd186b8c721c0c207ULL,0xeada7dd6cde0eb1eULL,0xf57d4f7fee6ed178ULL,
        0x06f067aa72176fbaULL,0x0a637dc5a2c898a6ULL,0x113f9804bef90daeULL,0x1b710b35131c471bULL,
        0x28db77f523047d84ULL,0x32caab7b40c72493ULL,0x3c9ebe0a15c9bebcULL,0x431d67c49c100d4cULL,
        0x4cc5d4becb3e42b6ULL,0x597f299cfc657e2aULL,0x5fcb6fab3ad6faecULL,0x6c44198c4a475817ULL
    };
    auto rotr = [](std::uint64_t x, int n) noexcept { return (x >> n) | (x << (64 - n)); };
    std::array<std::uint64_t, 8> h = is_384
        ? std::array<std::uint64_t, 8>{
            0xcbbb9d5dc1059ed8ULL,0x629a292a367cd507ULL,0x9159015a3070dd17ULL,0x152fecd8f70e5939ULL,
            0x67332667ffc00b31ULL,0x8eb44a8768581511ULL,0xdb0c2e0d64f98fa7ULL,0x47b5481dbefa4fa4ULL}
        : std::array<std::uint64_t, 8>{
            0x6a09e667f3bcc908ULL,0xbb67ae8584caa73bULL,0x3c6ef372fe94f82bULL,0xa54ff53a5f1d36f1ULL,
            0x510e527fade682d1ULL,0x9b05688c2b3e6c1fULL,0x1f83d9abfb41bd6bULL,0x5be0cd19137e2179ULL};
    std::vector<std::uint8_t> msg(bytes.begin(), bytes.end());
    const std::uint64_t bit_len = static_cast<std::uint64_t>(bytes.size()) * 8ULL;
    msg.push_back(0x80u);
    while ((msg.size() % 128) != 112) msg.push_back(0x00u);
    for (int i = 0; i < 8; ++i) msg.push_back(0x00u);
    for (int i = 7; i >= 0; --i) msg.push_back(static_cast<std::uint8_t>((bit_len >> (i * 8)) & 0xFFu));

    for (size_t off = 0; off < msg.size(); off += 128) {
        std::uint64_t w[80]{};
        for (int i = 0; i < 16; ++i) {
            std::uint64_t v = 0;
            for (int j = 0; j < 8; ++j) v = (v << 8) | msg[off + i * 8 + j];
            w[i] = v;
        }
        for (int i = 16; i < 80; ++i) {
            std::uint64_t s0 = rotr(w[i - 15], 1) ^ rotr(w[i - 15], 8) ^ (w[i - 15] >> 7);
            std::uint64_t s1 = rotr(w[i - 2], 19) ^ rotr(w[i - 2], 61) ^ (w[i - 2] >> 6);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        std::uint64_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
        for (int i = 0; i < 80; ++i) {
            std::uint64_t S1 = rotr(e, 14) ^ rotr(e, 18) ^ rotr(e, 41);
            std::uint64_t ch = (e & f) ^ ((~e) & g);
            std::uint64_t t1 = hh + S1 + ch + kK[i] + w[i];
            std::uint64_t S0 = rotr(a, 28) ^ rotr(a, 34) ^ rotr(a, 39);
            std::uint64_t maj = (a & b) ^ (a & c) ^ (b & c);
            std::uint64_t t2 = S0 + maj;
            hh = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d;
        h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    }
    std::ostringstream oss;
    oss << std::hex << std::setfill('0');
    const int words = is_384 ? 6 : 8;
    for (int i = 0; i < words; ++i) oss << std::setw(16) << h[i];
    return oss.str();
}
}  // namespace

std::string sha384_hex(std::string_view bytes) {
    return sha512_family_hex(bytes, true);
}

std::string sha512_hex(std::string_view bytes) {
    return sha512_family_hex(bytes, false);
}

std::string hash_hex(std::string_view bytes, std::string_view algorithm) {
    std::string alg;
    alg.reserve(algorithm.size());
    for (char ch : algorithm) {
        if (ch != '-' && ch != '_') alg.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(ch))));
    }
    if (alg == "md5") return md5_hex(bytes);
    if (alg == "sha1") return sha1_hex(bytes);
    if (alg == "sha384") return sha384_hex(bytes);
    if (alg == "sha512") return sha512_hex(bytes);
    return sha256_hex(bytes);
}

std::string xor_stream_cipher(std::string_view data, std::string_view key) {
    if (key.empty()) return std::string(data);
    std::string out(data);
    for (size_t i = 0; i < out.size(); ++i) {
        out[i] = static_cast<char>(static_cast<std::uint8_t>(out[i]) ^
                                   static_cast<std::uint8_t>(key[i % key.size()]));
    }
    return out;
}


std::string random_bytes(size_t count) {
    const size_t n = std::min<size_t>(count, 4096u);
    std::string out(n, '\0');
    std::random_device rd;
    for (size_t i = 0; i < n; ++i) {
        out[i] = static_cast<char>(rd() & 0xFFu);
    }
    return out;
}

std::string lz4_block_compress(std::string_view input) {
    std::string out;
    if (input.empty()) return out;
    const size_t n = input.size();
    std::array<int, 4096> hash_tab{};
    hash_tab.fill(-1);

    size_t anchor = 0;
    size_t i = 0;
    auto write_len = [&](size_t len) {
        while (len >= 255) {
            out.push_back(static_cast<char>(0xFF));
            len -= 255;
        }
        out.push_back(static_cast<char>(len));
    };

    while (i + 12 < n) {
        const std::uint32_t v =
            static_cast<std::uint32_t>(static_cast<std::uint8_t>(input[i])) |
            (static_cast<std::uint32_t>(static_cast<std::uint8_t>(input[i + 1])) << 8) |
            (static_cast<std::uint32_t>(static_cast<std::uint8_t>(input[i + 2])) << 16) |
            (static_cast<std::uint32_t>(static_cast<std::uint8_t>(input[i + 3])) << 24);
        const std::uint32_t h = ((v * 2654435761u) >> 20) & 0xFFFu;
        const int ref_idx = hash_tab[h];
        hash_tab[h] = static_cast<int>(i);

        if (ref_idx >= 0 && (i - static_cast<size_t>(ref_idx)) <= 65535u &&
            (i - static_cast<size_t>(ref_idx)) >= 1u &&
            std::memcmp(input.data() + ref_idx, input.data() + i, 4) == 0) {
            size_t match_len = 4;
            while (i + match_len + 5 < n && input[static_cast<size_t>(ref_idx) + match_len] == input[i + match_len]) {
                ++match_len;
            }
            const size_t lit_len = i - anchor;
            const size_t ml_code = match_len - 4;
            const std::uint8_t tok = static_cast<std::uint8_t>(
                (std::min<size_t>(lit_len, 15) << 4) | std::min<size_t>(ml_code, 15));
            out.push_back(static_cast<char>(tok));
            if (lit_len >= 15) write_len(lit_len - 15);
            out.append(input.data() + anchor, lit_len);
            const std::uint16_t off = static_cast<std::uint16_t>(i - static_cast<size_t>(ref_idx));
            out.push_back(static_cast<char>(off & 0xFFu));
            out.push_back(static_cast<char>((off >> 8) & 0xFFu));
            if (ml_code >= 15) write_len(ml_code - 15);
            i += match_len;
            anchor = i;
            continue;
        }
        ++i;
    }

    const size_t last_lit = n - anchor;
    const std::uint8_t tok = static_cast<std::uint8_t>(std::min<size_t>(last_lit, 15) << 4);
    out.push_back(static_cast<char>(tok));
    if (last_lit >= 15) write_len(last_lit - 15);
    out.append(input.data() + anchor, last_lit);
    return out;
}

std::optional<std::string> lz4_block_decompress(std::string_view compressed, size_t expected_size) {
    if (expected_size == 0) return std::string{};
    if (expected_size > (32u * 1024u * 1024u) || compressed.empty()) return std::nullopt;
    std::string out;
    out.reserve(expected_size);
    size_t pos = 0;
    const size_t n = compressed.size();
    while (pos < n) {
        const std::uint8_t tok = static_cast<std::uint8_t>(compressed[pos++]);
        size_t lit_len = tok >> 4;
        if (lit_len == 15) {
            while (pos < n) {
                const std::uint8_t s = static_cast<std::uint8_t>(compressed[pos++]);
                lit_len += s;
                if (s != 255) break;
                if (lit_len > expected_size) return std::nullopt;
            }
        }
        if (pos + lit_len > n || out.size() + lit_len > expected_size) return std::nullopt;
        out.append(compressed.data() + pos, lit_len);
        pos += lit_len;
        if (pos >= n) break;
        if (pos + 2 > n) return std::nullopt;
        const std::uint16_t off =
            static_cast<std::uint16_t>(static_cast<std::uint8_t>(compressed[pos])) |
            (static_cast<std::uint16_t>(static_cast<std::uint8_t>(compressed[pos + 1])) << 8);
        pos += 2;
        if (off == 0 || off > out.size()) return std::nullopt;
        size_t match_len = (tok & 0x0Fu) + 4u;
        if ((tok & 0x0Fu) == 15u) {
            while (pos < n) {
                const std::uint8_t s = static_cast<std::uint8_t>(compressed[pos++]);
                match_len += s;
                if (s != 255) break;
                if (out.size() + match_len > expected_size) return std::nullopt;
            }
        }
        if (out.size() + match_len > expected_size) return std::nullopt;
        size_t ref = out.size() - off;
        for (size_t k = 0; k < match_len; ++k) {
            out.push_back(out[ref + k]);
        }
    }
    return out;
}

bool is_plausible_luau_bytecode(std::string_view bytes) noexcept {
    if (bytes.size() < 4) return false;
    const std::uint8_t ver = static_cast<std::uint8_t>(bytes[0]);
    // Luau bytecode versions 3..6 are standard non-error payloads (0 = error string marker)
    return ver >= 3 && ver <= 14;
}

// ============================================================
// RuntimeBroker & Full UNC Manifest
// ============================================================

RuntimeBroker::RuntimeBroker(std::filesystem::path storage_root)
    : fs_(std::move(storage_root)) {
    fs_.ensure_initialized(nullptr);
    log("INFO", "EPHS Runtime initialized (target: Roblox 2.749.1427 arm64-v8a)");
}

void RuntimeBroker::enqueue_script(std::string name, std::string source, bool from_autoexec) {
    std::lock_guard<std::mutex> lk(mu_);
    script_queue_.push_back({std::move(name), std::move(source), from_autoexec});
}

std::vector<QueuedScript> RuntimeBroker::drain_scripts() {
    std::lock_guard<std::mutex> lk(mu_);
    std::vector<QueuedScript> out;
    out.swap(script_queue_);
    return out;
}

size_t RuntimeBroker::pending_script_count() const {
    std::lock_guard<std::mutex> lk(mu_);
    return script_queue_.size();
}

void RuntimeBroker::queue_on_teleport(std::string source) {
    if (source.empty()) return;
    std::lock_guard<std::mutex> lk(mu_);
    if (teleport_queue_.size() >= 32) teleport_queue_.erase(teleport_queue_.begin());
    teleport_queue_.push_back(std::move(source));
}

std::vector<std::string> RuntimeBroker::drain_teleport_scripts() {
    std::lock_guard<std::mutex> lk(mu_);
    std::vector<std::string> out;
    out.swap(teleport_queue_);
    return out;
}

size_t RuntimeBroker::teleport_queue_count() const {
    std::lock_guard<std::mutex> lk(mu_);
    return teleport_queue_.size();
}

void RuntimeBroker::log(std::string level, std::string text) {
    std::lock_guard<std::mutex> lk(mu_);
    const std::string line = "[" + level + "] " + text + "\n";
    logs_.push_back({std::move(level), std::move(text)});
    if (logs_.size() > 500) {
        logs_.erase(logs_.begin(), logs_.begin() + static_cast<std::ptrdiff_t>(logs_.size() - 500));
    }
    const auto log_path = fs_.workspace_dir() / "ephs_console.log";
    std::ios::openmode mode = std::ios::binary | std::ios::app;
    if (log_file_bytes_ > 256u * 1024u) {
        mode = std::ios::binary | std::ios::trunc;
        log_file_bytes_ = 0;
    }
    std::ofstream ofs(log_path, mode);
    if (ofs) {
        ofs.write(line.data(), static_cast<std::streamsize>(line.size()));
        log_file_bytes_ += line.size();
    }
}

std::vector<ConsoleLogLine> RuntimeBroker::snapshot_logs(size_t max_lines) const {
    std::lock_guard<std::mutex> lk(mu_);
    if (logs_.size() <= max_lines) return logs_;
    return std::vector<ConsoleLogLine>(logs_.end() - static_cast<std::ptrdiff_t>(max_lines), logs_.end());
}

void RuntimeBroker::clear_logs() {
    std::lock_guard<std::mutex> lk(mu_);
    logs_.clear();
    log_file_bytes_ = 0;
    std::ofstream ofs(fs_.workspace_dir() / "ephs_console.log", std::ios::binary | std::ios::trunc);
}

void RuntimeBroker::set_storage_root(std::filesystem::path root_dir) {
    std::lock_guard<std::mutex> lk(mu_);
    fs_.set_root(std::move(root_dir));
    fs_.ensure_initialized(nullptr);
}

void RuntimeBroker::set_storage_permission_granted(bool granted) noexcept {
    std::lock_guard<std::mutex> lk(mu_);
    storage_granted_ = granted;
}

bool RuntimeBroker::storage_permission_granted() const noexcept {
    std::lock_guard<std::mutex> lk(mu_);
    return storage_granted_;
}

const std::vector<std::string_view>& RuntimeBroker::full_unc_manifest() {
    static const std::vector<std::string_view> kManifest = {
        // Closures & Environments
        "getgenv", "getrenv", "getreg", "getgc", "getinstances", "getnilinstances",
        "getscripts", "getrunningscripts", "getloadedmodules", "getsenv", "getmenv",
        "checkcaller", "islclosure", "iscclosure", "isexecutorclosure", "newcclosure",
        "clonefunction", "hookfunction", "hookmetamethod", "getrawmetatable",
        "setrawmetatable", "setreadonly", "isreadonly", "make_writeable", "make_readonly",
        "identifyexecutor", "getexecutorname", "setthreadidentity", "getthreadidentity",
        // Instances & Signals
        "cloneref", "compareinstances", "fireclickdetector", "firetouchinterest",
        "fireproximityprompt", "gethiddenproperty", "sethiddenproperty",
        "setsimulationradius", "getconnections",
        // Debug / Upvalues / Constants / Protos
        "debug.getconstant", "debug.getconstants", "debug.setconstant",
        "debug.getupvalue", "debug.getupvalues", "debug.setupvalue",
        "debug.getproto", "debug.getprotos", "debug.getstack", "debug.setstack",
        "debug.getinfo",
        // Sandboxed Filesystem
        "readfile", "writefile", "appendfile", "loadfile", "dofile",
        "isfile", "isfolder", "makefolder", "delfolder", "delfile", "listfiles",
        "getcustomasset",
        // Drawing API
        "Drawing.new", "Drawing.Fonts", "cleardrawcache", "isrenderobj",
        "getrenderproperty", "setrenderproperty",
        // Crypto, Compression, Network, Console
        "crypt.base64encode", "crypt.base64decode", "crypt.hash", "crypt.encrypt",
        "crypt.decrypt", "lz4compress", "lz4decompress", "request", "http_request",
        "setclipboard", "getclipboard", "rconsoleprint", "rconsoleclear", "rconsoleinfo",
        "rconsolewarn", "rconsoleerr", "loadstring", "restorefunction", "isfunctionhooked",
        "queue_on_teleport", "firesignal", "getscriptbytecode", "getscripthash",
        "getscriptclosure", "getcallingscript", "WebSocket.connect", "filtergc", "getthread"
    };
    return kManifest;
}

UncCapabilityReport RuntimeBroker::capability_report(bool live_offsets_ready) const noexcept {
    UncCapabilityReport r;
    const auto& m = full_unc_manifest();
    r.total_defined = static_cast<int>(m.size());
    // 25 functions are pure C++ filesystem, Drawing, crypto, console, identity/manifest helpers
    r.wired_sandbox_fs_crypto_drawing = 25;
    if (live_offsets_ready) {
        r.wired_live_luau = r.total_defined - r.wired_sandbox_fs_crypto_drawing;
        r.gated_missing_offsets = 0;
    } else {
        r.wired_live_luau = 0;
        r.gated_missing_offsets = r.total_defined - r.wired_sandbox_fs_crypto_drawing;
    }
    return r;
}

}  // namespace ephs::unc
