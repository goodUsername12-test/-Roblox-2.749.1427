#include "ephs/luau_bytecode_codec.hpp"

#include "Luau/Bytecode.h"
#include "Luau/Compiler.h"

#include <cstring>

namespace ephs::luau_bc {

namespace {

bool read_u8(std::string_view buf, std::size_t& off, std::uint8_t& out) noexcept {
    if (off >= buf.size()) return false;
    out = static_cast<std::uint8_t>(buf[off++]);
    return true;
}

bool read_varint(std::string_view buf, std::size_t& off, std::uint32_t& out) noexcept {
    std::uint32_t result = 0;
    std::uint32_t shift = 0;
    for (int i = 0; i < 5; ++i) {
        std::uint8_t b = 0;
        if (!read_u8(buf, off, b)) return false;
        result |= static_cast<std::uint32_t>(b & 0x7Fu) << shift;
        if ((b & 0x80u) == 0u) {
            out = result;
            return true;
        }
        shift += 7;
    }
    return false;
}

bool skip_bytes(std::string_view buf, std::size_t& off, std::size_t count) noexcept {
    if (count > buf.size() - off) return false;
    off += count;
    return true;
}

}  // namespace

int std_opcode_length(std::uint8_t std_op) noexcept {
    // Exact bitmasks decoded from libroblox.so 2.749.1427 getOpLength (0x02307604):
    //   range1: op in [7..66] -> bit (op - 7) in 0x0829400003f02323ULL
    //   range2: op in [74..94] -> bit (op - 74) in 0x001b7e7bu
    if (std_op >= 7u && std_op <= 66u) {
        constexpr std::uint64_t kMask1 = 0x0829400003F02323ULL;
        if (((kMask1 >> (std_op - 7u)) & 1ULL) != 0ULL) return 2;
    }
    if (std_op >= 74u && std_op <= 94u) {
        constexpr std::uint32_t kMask2 = 0x001B7E7Bu;
        if (((kMask2 >> (std_op - 74u)) & 1u) != 0u) return 2;
    }
    return 1;
}

bool encode_roblox_opcodes(std::string_view std_bytecode,
                           std::string& out_rb_bytecode,
                           std::string* err) {
    if (std_bytecode.empty()) {
        if (err) *err = "empty bytecode";
        return false;
    }
    const std::uint8_t version = static_cast<std::uint8_t>(std_bytecode[0]);
    if (version == 0u) {
        if (err) *err = std::string(std_bytecode.substr(1));
        return false;
    }
    if (version < LBC_VERSION_MIN || version > LBC_VERSION_MAX) {
        if (err) *err = "unsupported Luau bytecode version " + std::to_string(version);
        return false;
    }

    std::size_t off = 1;
    std::uint8_t types_ver = 0;
    if (version >= 4u) {
        if (!read_u8(std_bytecode, off, types_ver) ||
            types_ver < LBC_TYPE_VERSION_MIN || types_ver > LBC_TYPE_VERSION_MAX) {
            if (err) *err = "invalid Luau typeinfo version";
            return false;
        }
    }

    // String table
    std::uint32_t string_count = 0;
    if (!read_varint(std_bytecode, off, string_count) || string_count > 1000000u) {
        if (err) *err = "corrupt string table count";
        return false;
    }
    for (std::uint32_t i = 0; i < string_count; ++i) {
        std::uint32_t slen = 0;
        if (!read_varint(std_bytecode, off, slen) || !skip_bytes(std_bytecode, off, slen)) {
            if (err) *err = "corrupt string table entry";
            return false;
        }
    }

    // Userdata type remapping table (typesversion == 3)
    if (types_ver == 3u) {
        for (;;) {
            std::uint8_t idx = 0;
            if (!read_u8(std_bytecode, off, idx)) {
                if (err) *err = "corrupt userdata type table";
                return false;
            }
            if (idx == 0u) break;
            std::uint32_t name_ref = 0;
            if (!read_varint(std_bytecode, off, name_ref)) {
                if (err) *err = "corrupt userdata type ref";
                return false;
            }
        }
    }

    std::uint32_t proto_count = 0;
    if (!read_varint(std_bytecode, off, proto_count) || proto_count == 0u || proto_count > 500000u) {
        if (err) *err = "corrupt proto count";
        return false;
    }

    out_rb_bytecode.assign(std_bytecode.data(), std_bytecode.size());

    for (std::uint32_t p = 0; p < proto_count; ++p) {
        std::uint32_t proto_size = 0;
        if (version >= 12u) {
            if (!read_varint(std_bytecode, off, proto_size)) {
                if (err) *err = "corrupt proto size";
                return false;
            }
            if (proto_size > std_bytecode.size() - off) {
                if (err) *err = "truncated proto payload";
                return false;
            }
        }
        const std::size_t proto_start = off;

        // maxstacksize, numparams, numupvalues, isvararg
        if (!skip_bytes(std_bytecode, off, 4u)) {
            if (err) *err = "truncated proto header";
            return false;
        }
        if (version >= 4u) {
            std::uint8_t flags = 0;
            if (!read_u8(std_bytecode, off, flags)) {
                if (err) *err = "truncated proto flags";
                return false;
            }
            (void)flags;
            std::uint32_t typeinfo_sz = 0;
            if (!read_varint(std_bytecode, off, typeinfo_sz) ||
                !skip_bytes(std_bytecode, off, typeinfo_sz)) {
                if (err) *err = "truncated proto typeinfo";
                return false;
            }
        }

        std::uint32_t sizecode = 0;
        if (!read_varint(std_bytecode, off, sizecode) ||
            sizecode > (std_bytecode.size() - off) / 4u) {
            if (err) *err = "corrupt proto instruction count";
            return false;
        }

        const std::size_t code_off = off;
        for (std::uint32_t i = 0; i < sizecode;) {
            const std::size_t word_off = code_off + static_cast<std::size_t>(i) * 4u;
            std::uint32_t insn = 0;
            std::memcpy(&insn, std_bytecode.data() + word_off, sizeof(insn));
            const std::uint8_t std_op = static_cast<std::uint8_t>(insn & 0xFFu);
            if (std_op >= LOP__COUNT) {
                if (err) *err = "unknown Luau opcode " + std::to_string(std_op);
                return false;
            }
            const int len = std_opcode_length(std_op);
            if (i + static_cast<std::uint32_t>(len) > sizecode) {
                if (err) *err = "truncated two-word Luau instruction";
                return false;
            }
            const std::uint32_t encoded =
                (insn & 0xFFFFFF00u) | static_cast<std::uint32_t>(encode_roblox_opcode(std_op));
            std::memcpy(out_rb_bytecode.data() + word_off, &encoded, sizeof(encoded));
            i += static_cast<std::uint32_t>(len);
        }
        off += static_cast<std::size_t>(sizecode) * 4u;

        if (version >= 12u) {
            off = proto_start + proto_size;
        } else {
            if (err) *err = "expected bytecode version >= 12 from Luau 0.749";
            return false;
        }
    }

    std::uint32_t main_id = 0;
    if (!read_varint(std_bytecode, off, main_id) || main_id >= proto_count || off != std_bytecode.size()) {
        if (err) *err = "corrupt main proto index or trailing bytecode bytes";
        return false;
    }
    return true;
}

bool compile_for_roblox_2_749_1427(std::string_view source,
                                   std::string& out_rb_bytecode,
                                   std::string* err,
                                   int optimization_level,
                                   int debug_level) {
    if (source.empty()) {
        if (err) *err = "empty source";
        return false;
    }
    Luau::CompileOptions opts{};
    opts.optimizationLevel = optimization_level;
    opts.debugLevel = debug_level;
    opts.typeInfoLevel = 0;
    std::string std_bc = Luau::compile(std::string(source), opts);
    return encode_roblox_opcodes(std_bc, out_rb_bytecode, err);
}

}  // namespace ephs::luau_bc
