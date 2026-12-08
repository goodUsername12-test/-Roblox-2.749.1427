#pragma once

#include <cstdint>
#include <string>
#include <string_view>

namespace ephs::stealth {

struct ModuleLayout {
    std::uintptr_t base = 0;
    std::uintptr_t size = 0;
    std::uintptr_t text_start = 0;
    std::uintptr_t text_end = 0;
    bool valid_elf_header = false;
    std::string path;
};

// Pure ELF64 AArch64 header validation (testable on host without dl_iterate_phdr).
bool validate_elf64_aarch64_header(const std::uint8_t* data, size_t len) noexcept;

// Checks whether an RVA falls strictly inside the verified .text segment bounds.
bool is_rva_in_text(std::uintptr_t rva, std::uintptr_t text_start, std::uintptr_t text_end) noexcept;

// Safely resolves an ELF PT_DYNAMIC pointer that may be either an unrelocated RVA or an already-relocated VA.
std::uintptr_t resolve_elf_dyn_ptr(std::uintptr_t module_base, std::uintptr_t module_size, std::uintptr_t raw_val) noexcept;

// Discovers libroblox.so via dl_iterate_phdr on Android and validates its ELF64 AArch64 header.
bool find_and_validate_libroblox(ModuleLayout& out);

// Scans loaded ELF headers / GOT (.rela.plt and .rela.dyn) for a symbol slot inside a named module.
bool is_plausible_arm64_user_ptr(std::uintptr_t addr) noexcept;
bool is_readable_memory(const void* addr, std::size_t len) noexcept;
bool is_readable_range(const void* addr, std::size_t len) noexcept;
std::uintptr_t* find_got_slot_in_module(std::uintptr_t module_base, std::uintptr_t module_size, std::string_view symbol_name);

}  // namespace ephs::stealth
