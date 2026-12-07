#pragma once
#include <cstdint>

namespace ephs::offsets {
    inline constexpr const char* kRobloxVersion = "2.749.1427";

    // Verified .text xrefs from libroblox.so (ELF64 AArch64, build 2.749.1427)
    inline constexpr std::uintptr_t kXrefRunningScript        = 0x2301c1c; // -> "Running Script \"{}\""
    inline constexpr std::uintptr_t kXrefScriptContextUnavail = 0x40adee0; // -> "ScriptContext is no longer available"
    inline constexpr std::uintptr_t kXrefTaskSpawn            = 0x23aae70; // -> "task.spawn"
    inline constexpr std::uintptr_t kXrefLoadstring1          = 0x40e4fb0; // -> "loadstring"
    inline constexpr std::uintptr_t kXrefLoadstring2          = 0x40e59f4; // -> "loadstring"

    // Unset (0) until function prologues & calling conventions are verified from disassembly
    inline constexpr std::uintptr_t kFnScriptContextResume    = 0;
    inline constexpr std::uintptr_t kFnLuauLoad               = 0;
    inline constexpr std::uintptr_t kFnLuaPcall               = 0;
}
