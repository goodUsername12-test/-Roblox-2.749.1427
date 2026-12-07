#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace ephs::hook {

struct AArch64BranchStub {
    std::array<std::uint8_t, 16> bytes{};
};

// Encodes:
//   LDR X16, #8   (0x58000050)
//   BR  X16       (0xD61F0200)
//   .quad target  (8-byte little-endian address)
AArch64BranchStub encode_aarch64_abs_jump(std::uintptr_t target) noexcept;

// Decodes the 64-bit target from an encoded 16-byte AArch64 abs jump stub.
bool decode_aarch64_abs_jump(const std::uint8_t* bytes, size_t len, std::uintptr_t& out_target) noexcept;

struct PatchRecord {
    std::uintptr_t address = 0;
    std::array<std::uint8_t, 16> original_bytes{};
    std::array<std::uint8_t, 16> patched_bytes{};
    bool active = false;
    std::string label;
};

class HookManager {
public:
    HookManager() = default;
    ~HookManager();

    HookManager(const HookManager&) = delete;
    HookManager& operator=(const HookManager&) = delete;

    // Installs an inline 16-byte AArch64 absolute branch hook (live Android only; returns false in host tests).
    // Transitions RW -> RX cleanly without simultaneous RWX pages.
    bool install_inline(std::uintptr_t target, std::uintptr_t detour, const std::string& label);

    bool restore_one(std::uintptr_t target);
    bool rearm_one(std::uintptr_t target);
    void restore_all();

    // GOT/PLT or vtable pointer slot patching (modifies data pointer only, zero .text modification).
    bool install_got_slot(std::uintptr_t* slot_addr, std::uintptr_t detour, std::uintptr_t* out_orig, const std::string& label);
    bool install_vtable_slot(std::uintptr_t* slot_addr, std::uintptr_t detour, std::uintptr_t* out_orig, const std::string& label);

    const std::vector<PatchRecord>& records() const noexcept { return records_; }
    size_t active_count() const noexcept;

private:
    struct SlotRecord {
        std::uintptr_t* slot = nullptr;
        std::uintptr_t original = 0;
        std::uintptr_t detour = 0;
        int orig_prot = 0;
        bool active = false;
        std::string label;
    };

    std::vector<PatchRecord> records_;
    std::vector<SlotRecord> slot_records_;
};

}  // namespace ephs::hook
