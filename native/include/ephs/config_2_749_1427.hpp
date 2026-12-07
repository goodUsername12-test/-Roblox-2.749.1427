#pragma once

#include <cstdint>
#include <optional>
#include <string_view>

namespace ephs::config {

inline constexpr std::string_view kExecutorName = "EPHS";
inline constexpr std::string_view kExecutorVersion = "1.0.0";
inline constexpr std::string_view kTargetPackage = "com.roblox.client";
inline constexpr std::string_view kTargetVersion = "2.749.1427";
inline constexpr std::string_view kTargetAbi = "arm64-v8a";

// ELF bounds observed in dumps/elf_headers.txt for libroblox.so (2.749.1427)
inline constexpr std::uintptr_t kElfTextStartRva = 0x01b7a000;
inline constexpr std::uintptr_t kElfTextEndRva   = 0x01b7a000 + 0x04727f14;

struct ResolvedRva {
    std::optional<std::uintptr_t> rva;
    std::string_view provenance;
    bool verified = false;

    constexpr bool is_ready() const noexcept {
        return verified && rva.has_value() && *rva >= kElfTextStartRva && *rva < kElfTextEndRva;
    }
};

// Build-verified RVAs from dumps/ of libroblox.so 2.749.1427
inline constexpr ResolvedRva kFnTaskSpawnWrapper{
    std::nullopt, "GATED: 0x023aac00 is mid-prologue (stp x22,x21,[sp,#0x80]); inspect 0x023aab80..0x023aac00 on full libroblox.so for true entry", false
};
inline constexpr ResolvedRva kFnLoadstring{
    std::nullopt, "GATED: 0x040e4fb0 xref inside loadstring; verify true prologue entry above 0x040e4f00 on full libroblox.so", false
};
inline constexpr ResolvedRva kFnLuaLCheckLString{
    0x0230c860, "dumps/disasm_pcall.txt (0x40e4fc4 call from loadstring)", true
};
inline constexpr ResolvedRva kFnLuaLOptLString{
    0x02382578, "dumps/disasm_pcall.txt (0x40e4fe8 call from loadstring)", true
};
inline constexpr ResolvedRva kFnLuauCompile{
    0x01d023f4, "dumps/disasm_pcall.txt (0x40e500c call from loadstring)", true
};
inline constexpr ResolvedRva kFnLuauLoadWrapper{
    0x02305ef8, "dumps/disasm_pcall.txt (0x40e5034 call from loadstring)", true
};
inline constexpr ResolvedRva kFnLuaPushNil{
    0x02227cc4, "dumps/disasm_pcall.txt (0x40e5064 error path)", true
};
inline constexpr ResolvedRva kFnLuaInsert{
    0x023a8fc0, "dumps/disasm_pcall.txt (0x40e5070 error path)", true
};
inline constexpr ResolvedRva kFnGetExtraSpace{
    0x01f678e4, "dumps/disasm_pcall.txt (0x40e507c) & disasm_luau.txt (0x23aac38)", true
};
inline constexpr ResolvedRva kFnScriptContextFromState{
    0x02305970, "dumps/disasm_pcall.txt (0x40e4eb4) & disasm_luau.txt (0x23aada8)", true
};
inline constexpr ResolvedRva kFnScriptContextSpawn{
    0x04089348, "dumps/disasm_luau.txt (0x23aacfc call from task.spawn)", true
};
inline constexpr ResolvedRva kFnLuaToThread{
    0x023aaf1c, "dumps/disasm_luau.txt (checks TValue::tt == 9 at +0xc)", true
};
inline constexpr ResolvedRva kFnNativePassInputBatch{
    0x02a0d228, "dumps/dynsym.txt (Java_com_roblox_engine_jni_NativeInputInterface_nativePassInputBatch)", true
};

// Unverified RVAs / struct offsets NOT present in the current partial dumps/
// Kept explicitly unset (std::nullopt) and gated so unsafe calls never execute blindly.
inline constexpr ResolvedRva kFnTaskSchedulerStep{
    std::nullopt, "UNSET: xref 'TaskSchedulerJobInGameThreads' (0x30dce0) or 'TaskSchedulerRun' (0x38331c) in full libroblox.so", false
};
inline constexpr ResolvedRva kFnLuaPCall{
    std::nullopt, "UNSET: locate lua_pcall / luaD_rawrunprotected callers near ScriptContext::runScript (0x2301c1c)", false
};
inline constexpr ResolvedRva kFnLuaPushCClosureK{
    std::nullopt, "UNSET: locate lua_pushcclosurek via registered C-API tables (task/debug/os libraries)", false
};
inline constexpr ResolvedRva kFnLuaSetField{
    std::nullopt, "UNSET: locate lua_setfield via global library registration in ScriptContext::openState", false
};
inline constexpr ResolvedRva kFnLuaGetField{
    std::nullopt, "UNSET: verify 0x02305394 signature in disasm_pcall.txt (0x40e4ffc)", false
};

struct ExtraSpaceOffsets {
    std::optional<std::uintptr_t> identity;     // UNSET: confirm exact byte/dword offset inside 0x1f678e4 / ExtraSpace
    std::optional<std::uintptr_t> capabilities; // UNSET: confirm capabilities bitmask offset inside ExtraSpace
    std::optional<std::uintptr_t> script_ptr = 0x38; // Observed ldr x1, [x0, #0x38] at 0x40e5080 (verify on live build)
};

inline constexpr ExtraSpaceOffsets kExtraSpaceOffsets{};

inline bool all_live_exec_hooks_verified() noexcept {
    return kFnTaskSpawnWrapper.is_ready() &&
           kFnLuauCompile.is_ready() &&
           kFnLuauLoadWrapper.is_ready() &&
           kFnScriptContextSpawn.is_ready() &&
           kFnLuaPCall.is_ready() &&
           kFnLuaPushCClosureK.is_ready() &&
           kFnLuaSetField.is_ready() &&
           kExtraSpaceOffsets.identity.has_value() &&
           kExtraSpaceOffsets.capabilities.has_value();
}

}  // namespace ephs::config
