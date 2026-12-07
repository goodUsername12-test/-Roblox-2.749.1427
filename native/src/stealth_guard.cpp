#include "ephs/stealth_guard.hpp"
#include "ephs/config_2_749_1427.hpp"

#include <cstring>

#ifdef __ANDROID__
#include <elf.h>
#include <link.h>
#endif

namespace ephs::stealth {

bool validate_elf64_aarch64_header(const std::uint8_t* data, size_t len) noexcept {
    if (!data || len < 64) return false;
    // EI_MAG0..3 = 0x7F 'E' 'L' 'F', EI_CLASS = 2 (ELFCLASS64), EI_DATA = 1 (little-endian)
    if (data[0] != 0x7Fu || data[1] != 'E' || data[2] != 'L' || data[3] != 'F') return false;
    if (data[4] != 2 || data[5] != 1) return false;
    // e_type (offset 16, uint16) == ET_DYN (3)
    const std::uint16_t e_type = static_cast<std::uint16_t>(data[16]) |
                                 (static_cast<std::uint16_t>(data[17]) << 8);
    if (e_type != 3) return false;
    // e_machine (offset 18, uint16) == EM_AARCH64 (183 = 0xB7)
    const std::uint16_t e_machine = static_cast<std::uint16_t>(data[18]) |
                                    (static_cast<std::uint16_t>(data[19]) << 8);
    return e_machine == 183;
}

bool is_rva_in_text(std::uintptr_t rva, std::uintptr_t text_start, std::uintptr_t text_end) noexcept {
    return text_end > text_start && rva >= text_start && rva < text_end;
}

#ifdef __ANDROID__
namespace {
int phdr_callback(struct dl_phdr_info* info, size_t, void* user_data) {
    if (!info || !info->dlpi_name) return 0;
    if (std::strstr(info->dlpi_name, "libroblox.so") == nullptr) return 0;

    auto* out = static_cast<ModuleLayout*>(user_data);
    out->base = static_cast<std::uintptr_t>(info->dlpi_addr);
    out->path = info->dlpi_name;

    std::uintptr_t max_end = 0;
    for (ElfW(Half) i = 0; i < info->dlpi_phnum; ++i) {
        const ElfW(Phdr)& ph = info->dlpi_phdr[i];
        if (ph.p_type == PT_LOAD) {
            std::uintptr_t seg_end = static_cast<std::uintptr_t>(ph.p_vaddr + ph.p_memsz);
            if (seg_end > max_end) max_end = seg_end;
            if ((ph.p_flags & PF_X) != 0 && out->text_start == 0) {
                out->text_start = static_cast<std::uintptr_t>(ph.p_vaddr);
                out->text_end = seg_end;
            }
        }
    }
    out->size = max_end;
    if (out->base != 0) {
        out->valid_elf_header = validate_elf64_aarch64_header(
            reinterpret_cast<const std::uint8_t*>(out->base), 64);
    }
    return 1;
}
}  // namespace

bool find_and_validate_libroblox(ModuleLayout& out) {
    out = ModuleLayout{};
    dl_iterate_phdr(phdr_callback, &out);
    if (!out.valid_elf_header || out.base == 0) return false;
    // Prefer tighter verified .text bounds when matching 2.749.1427
    if (out.text_start <= config::kElfTextStartRva && out.text_end >= config::kElfTextEndRva) {
        out.text_start = config::kElfTextStartRva;
        out.text_end = config::kElfTextEndRva;
    }
    return true;
}

std::uintptr_t* find_got_slot_in_module(std::uintptr_t module_base, std::string_view symbol_name) {
    if (module_base == 0 || symbol_name.empty()) return nullptr;
    const auto* ehdr = reinterpret_cast<const Elf64_Ehdr*>(module_base);
    if (!validate_elf64_aarch64_header(reinterpret_cast<const std::uint8_t*>(ehdr), sizeof(Elf64_Ehdr))) {
        return nullptr;
    }
    const auto* phdrs = reinterpret_cast<const Elf64_Phdr*>(module_base + ehdr->e_phoff);
    const Elf64_Dyn* dyn = nullptr;
    for (Elf64_Half i = 0; i < ehdr->e_phnum; ++i) {
        if (phdrs[i].p_type == PT_DYNAMIC) {
            dyn = reinterpret_cast<const Elf64_Dyn*>(module_base + phdrs[i].p_vaddr);
            break;
        }
    }
    if (!dyn) return nullptr;

    const Elf64_Sym* dynsym = nullptr;
    const char* dynstr = nullptr;
    const Elf64_Rela* jmprel = nullptr;
    std::size_t jmprel_sz = 0;
    for (; dyn->d_tag != DT_NULL; ++dyn) {
        switch (dyn->d_tag) {
            case DT_SYMTAB: dynsym = reinterpret_cast<const Elf64_Sym*>(module_base + dyn->d_un.d_ptr); break;
            case DT_STRTAB: dynstr = reinterpret_cast<const char*>(module_base + dyn->d_un.d_ptr); break;
            case DT_JMPREL: jmprel = reinterpret_cast<const Elf64_Rela*>(module_base + dyn->d_un.d_ptr); break;
            case DT_PLTRELSZ: jmprel_sz = static_cast<std::size_t>(dyn->d_un.d_val); break;
            default: break;
        }
    }
    if (!dynsym || !dynstr || !jmprel || jmprel_sz == 0) return nullptr;

    const std::size_t count = jmprel_sz / sizeof(Elf64_Rela);
    for (std::size_t i = 0; i < count; ++i) {
        const std::uint32_t sym_idx = ELF64_R_SYM(jmprel[i].r_info);
        const char* name = dynstr + dynsym[sym_idx].st_name;
        if (name && symbol_name == name) {
            return reinterpret_cast<std::uintptr_t*>(module_base + jmprel[i].r_offset);
        }
    }
    return nullptr;
}
#else
bool find_and_validate_libroblox(ModuleLayout& out) {
    out = ModuleLayout{};
    return false;
}

std::uintptr_t* find_got_slot_in_module(std::uintptr_t, std::string_view) {
    return nullptr;
}
#endif

}  // namespace ephs::stealth
