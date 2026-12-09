#pragma once

#include <cstdint>
#include <string>
#include <string_view>

namespace ephs::luau_bc {

// Returns 2 for the 33 two-word (AUX-bearing) Luau 0.749 opcodes verified in
// libroblox.so 2.749.1427 getOpLength (0x02307604), and 1 for all others.
int std_opcode_length(std::uint8_t std_op) noexcept;

// Encodes a standard Luau 0.749 bytecode opcode byte to the raw byte expected
// by libroblox.so 2.749.1427 loadProto (0x030dced0):
//   OP_LEN_811B70[OP_MAP_811A70[raw]] == (raw * 203) & 0xff
//   => raw = (std_op * 227) & 0xff  (since 203 * 227 == 1 mod 256)
constexpr std::uint8_t encode_roblox_opcode(std::uint8_t std_op) noexcept {
    return static_cast<std::uint8_t>((static_cast<unsigned>(std_op) * 227u) & 0xFFu);
}

// Re-encodes instruction opcodes in a standard Luau 0.749 serialized bytecode blob
// into the Roblox 2.749.1427 opcode space and validates container boundaries.
bool encode_roblox_opcodes(std::string_view std_bytecode,
                           std::string& out_rb_bytecode,
                           std::string* err = nullptr);

// Compiles Luau source text with the pinned Luau 0.749 compiler and encodes
// instruction opcodes for libroblox.so 2.749.1427.
bool compile_for_roblox_2_749_1427(std::string_view source,
                                   std::string& out_rb_bytecode,
                                   std::string* err = nullptr,
                                   int optimization_level = 1,
                                   int debug_level = 1);

}  // namespace ephs::luau_bc
