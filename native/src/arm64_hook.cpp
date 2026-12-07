#include "ephs/arm64_hook.hpp"

#include <cstring>

#ifdef __ANDROID__
#include <sys/mman.h>
#include <unistd.h>
#endif

namespace ephs::hook {

AArch64BranchStub encode_aarch64_abs_jump(std::uintptr_t target) noexcept {
    AArch64BranchStub out{};
    // LDR X16, #8 -> 0x58000050
    // BR  X16     -> 0xD61F0200
    const std::uint32_t ldr_x16 = 0x58000050u;
    const std::uint32_t br_x16  = 0xD61F0200u;
    const std::uint64_t addr64  = static_cast<std::uint64_t>(target);

    for (size_t i = 0; i < 4; ++i) out.bytes[i] = static_cast<std::uint8_t>((ldr_x16 >> (i * 8)) & 0xFFu);
    for (size_t i = 0; i < 4; ++i) out.bytes[4 + i] = static_cast<std::uint8_t>((br_x16 >> (i * 8)) & 0xFFu);
    for (size_t i = 0; i < 8; ++i) out.bytes[8 + i] = static_cast<std::uint8_t>((addr64 >> (i * 8)) & 0xFFu);
    return out;
}

bool decode_aarch64_abs_jump(const std::uint8_t* bytes, size_t len, std::uintptr_t& out_target) noexcept {
    if (!bytes || len < 16) return false;
    std::uint32_t insn0 = 0;
    std::uint32_t insn1 = 0;
    for (size_t i = 0; i < 4; ++i) insn0 |= static_cast<std::uint32_t>(bytes[i]) << (i * 8);
    for (size_t i = 0; i < 4; ++i) insn1 |= static_cast<std::uint32_t>(bytes[4 + i]) << (i * 8);
    if (insn0 != 0x58000050u || insn1 != 0xD61F0200u) return false;

    std::uint64_t addr64 = 0;
    for (size_t i = 0; i < 8; ++i) addr64 |= static_cast<std::uint64_t>(bytes[8 + i]) << (i * 8);
    out_target = static_cast<std::uintptr_t>(addr64);
    return true;
}

namespace {
bool write_protected_memory(std::uintptr_t addr, const void* src, size_t len, bool make_exec) {
#ifdef __ANDROID__
    if (addr == 0 || !src || len == 0) return false;
    long page_size = sysconf(_SC_PAGESIZE);
    if (page_size <= 0) return false;
    const std::uintptr_t ps = static_cast<std::uintptr_t>(page_size);
    const std::uintptr_t page_start = addr & ~(ps - 1);
    const std::uintptr_t page_end = (addr + len + ps - 1) & ~(ps - 1);
    const int rw_prot = make_exec ? (PROT_READ | PROT_WRITE | PROT_EXEC) : (PROT_READ | PROT_WRITE);
    if (mprotect(reinterpret_cast<void*>(page_start), page_end - page_start, rw_prot) != 0) {
        return false;
    }
    std::memcpy(reinterpret_cast<void*>(addr), src, len);
    if (make_exec) {
        __builtin___clear_cache(reinterpret_cast<char*>(addr), reinterpret_cast<char*>(addr + len));
        mprotect(reinterpret_cast<void*>(page_start), page_end - page_start, PROT_READ | PROT_EXEC);
    }
    return true;
#else
    (void)addr;
    (void)src;
    (void)len;
    (void)make_exec;
    return false;
#endif
}
}  // namespace

HookManager::~HookManager() {
    restore_all();
}

bool HookManager::install_inline(std::uintptr_t target, std::uintptr_t detour, const std::string& label) {
    if (target == 0 || detour == 0) return false;
    PatchRecord rec;
    rec.address = target;
    rec.label = label;
    AArch64BranchStub stub = encode_aarch64_abs_jump(detour);
    rec.patched_bytes = stub.bytes;
#ifdef __ANDROID__
    std::memcpy(rec.original_bytes.data(), reinterpret_cast<const void*>(target), rec.original_bytes.size());
    if (!write_protected_memory(target, stub.bytes.data(), stub.bytes.size(), true)) {
        return false;
    }
    rec.active = true;
    records_.push_back(std::move(rec));
    return true;
#else
    return false;
#endif
}

bool HookManager::restore_one(std::uintptr_t target) {
    for (auto& rec : records_) {
        if (rec.address == target && rec.active) {
            if (!write_protected_memory(rec.address, rec.original_bytes.data(), rec.original_bytes.size(), true)) {
                return false;
            }
            rec.active = false;
            return true;
        }
    }
    return false;
}

bool HookManager::rearm_one(std::uintptr_t target) {
    for (auto& rec : records_) {
        if (rec.address == target && !rec.active) {
            if (!write_protected_memory(rec.address, rec.patched_bytes.data(), rec.patched_bytes.size(), true)) {
                return false;
            }
            rec.active = true;
            return true;
        }
    }
    return false;
}

bool HookManager::install_got_slot(std::uintptr_t* slot_addr, std::uintptr_t detour, std::uintptr_t* out_orig, const std::string& label) {
    if (!slot_addr || detour == 0) return false;
#ifdef __ANDROID__
    std::uintptr_t orig = *slot_addr;
    if (!write_protected_memory(reinterpret_cast<std::uintptr_t>(slot_addr), &detour, sizeof(detour), false)) {
        return false;
    }
    if (out_orig) *out_orig = orig;
    got_records_.push_back({slot_addr, orig, detour, true, label});
    return true;
#else
    (void)out_orig;
    (void)label;
    return false;
#endif
}

void HookManager::restore_all() {
    for (auto& rec : records_) {
        if (rec.active) {
            write_protected_memory(rec.address, rec.original_bytes.data(), rec.original_bytes.size(), true);
            rec.active = false;
        }
    }
    for (auto& gr : got_records_) {
        if (gr.active && gr.slot) {
            write_protected_memory(reinterpret_cast<std::uintptr_t>(gr.slot), &gr.original, sizeof(gr.original), false);
            gr.active = false;
        }
    }
}

size_t HookManager::active_count() const noexcept {
    size_t n = 0;
    for (const auto& r : records_) if (r.active) ++n;
    for (const auto& g : got_records_) if (g.active) ++n;
    return n;
}

}  // namespace ephs::hook
