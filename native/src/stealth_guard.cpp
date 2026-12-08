#include "ephs/stealth_guard.hpp"
#include "ephs/config_2_749_1427.hpp"

#include <cstring>
#include <mutex>
#ifdef __ANDROID__
#include <fcntl.h>
#include <unistd.h>
#endif

#ifdef __ANDROID__
#include <elf.h>
#include <link.h>
#endif

namespace ephs::stealth {

bool validate_elf64_aarch64_header(const std::uint8_t* data, size_t len) noexcept {
    if (!data || len < 64) return false;
    if (data[0] != 0x7Fu || data[1] != 'E' || data[2] != 'L' || data[3] != 'F') return false;
    if (data[4] != 2 || data[5] != 1) return false;
    const std::uint16_t e_type = static_cast<std::uint16_t>(data[16]) |
                                 (static_cast<std::uint16_t>(data[17]) << 8);
    if (e_type != 3) return false;
    const std::uint16_t e_machine = static_cast<std::uint16_t>(data[18]) |
                                    (static_cast<std::uint16_t>(data[19]) << 8);
    return e_machine == 183;
}

bool is_rva_in_text(std::uintptr_t rva, std::uintptr_t text_start, std::uintptr_t text_end) noexcept {
    return text_end > text_start && rva >= text_start && rva < text_end;
}


namespace {
bool is_valid_arm64_user_addr_unaligned(std::uintptr_t addr) noexcept {
    // ARM64 userspace VAs use 48 bits [0..47]; bits [48..55] must be zero,
    // while bits [56..63] may carry an Android 12+ Scudo/TBI pointer tag (e.g. 0xb4).
    if ((addr & 0x00FF000000000000ULL) != 0ULL) return false;
    const std::uintptr_t va = addr & 0x0000FFFFFFFFFFFFULL;
    if (va < 0x10000ULL) return false;
    // Reject Roblox obfuscated-null pattern (0 - slot_lo in both low32 and high32 halves)
    const std::uint64_t lo = static_cast<std::uint64_t>(addr) & 0xFFFFFFFFULL;
    const std::uint64_t hi = static_cast<std::uint64_t>(addr) >> 32;
    if (hi != 0ULL && lo == hi) return false;
    const std::uint64_t va_hi = static_cast<std::uint64_t>(va) >> 32;
    if (va_hi != 0ULL && lo == va_hi) return false;
    return true;
}
}  // namespace

bool is_plausible_arm64_user_ptr(std::uintptr_t addr) noexcept {
    if (!is_valid_arm64_user_addr_unaligned(addr)) return false;
    return (addr & 0x7ULL) == 0ULL;
}

bool is_readable_memory(const void* addr, std::size_t len) noexcept {
    if (!addr || len == 0 || len > 4096) return false;
    if (!is_valid_arm64_user_addr_unaligned(reinterpret_cast<std::uintptr_t>(addr))) return false;
#ifdef __ANDROID__
    static std::mutex probe_mu;
    static int pfd[2] = {-1, -1};
    std::lock_guard<std::mutex> lk(probe_mu);
    if (pfd[0] < 0) {
        if (pipe2(pfd, O_NONBLOCK | O_CLOEXEC) != 0) {
            pfd[0] = pfd[1] = -1;
            return false;
        }
    }
    const ssize_t wr = write(pfd[1], addr, len);
    if (wr <= 0) return false;
    char drain[256];
    std::size_t rem = static_cast<std::size_t>(wr);
    while (rem > 0) {
        const std::size_t chunk = rem < sizeof(drain) ? rem : sizeof(drain);
        const ssize_t rd = read(pfd[0], drain, chunk);
        if (rd <= 0) break;
        rem -= static_cast<std::size_t>(rd);
    }
    return static_cast<std::size_t>(wr) == len;
#else
    return true;
#endif
}

bool is_readable_range(const void* addr, std::size_t len) noexcept {
    if (!addr || len == 0 || len > (16u * 1024u * 1024u)) return false;
    const auto* p = static_cast<const std::uint8_t*>(addr);
    std::size_t off = 0;
    while (off < len) {
        const std::size_t chunk = (len - off) < 4096u ? (len - off) : 4096u;
        if (!is_readable_memory(p + off, chunk)) return false;
        off += chunk;
    }
    return true;
}

std::uintptr_t resolve_elf_dyn_ptr(std::uintptr_t module_base, std::uintptr_t module_size, std::uintptr_t raw_val) noexcept {
    if (module_base == 0 || raw_val == 0) return 0;
    const std::uintptr_t addr = (raw_val >= module_base) ? raw_val : (module_base + raw_val);
    if (module_size > 0 && (addr < module_base || addr >= module_base + module_size)) {
        return 0;
    }
    return addr;
}

#ifdef __ANDROID__
namespace {
struct DynSearchCtx {
    std::uintptr_t base = 0;
    std::uintptr_t size = 0;
    const Elf64_Dyn* dyn = nullptr;
};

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

int find_dyn_callback(struct dl_phdr_info* info, size_t, void* user_data) {
    if (!info || !info->dlpi_name) return 0;
    auto* ctx = static_cast<DynSearchCtx*>(user_data);
    if (static_cast<std::uintptr_t>(info->dlpi_addr) != ctx->base) return 0;
    for (ElfW(Half) i = 0; i < info->dlpi_phnum; ++i) {
        if (info->dlpi_phdr[i].p_type == PT_DYNAMIC) {
            ctx->dyn = reinterpret_cast<const Elf64_Dyn*>(ctx->base + info->dlpi_phdr[i].p_vaddr);
            return 1;
        }
    }
    return 0;
}

std::uintptr_t* scan_rela_table(std::uintptr_t module_base,
                                  std::uintptr_t module_size,
                                  const Elf64_Rela* relas,
                                  std::size_t rela_bytes,
                                  const Elf64_Sym* dynsym,
                                  const char* dynstr,
                                  std::size_t dynstr_sz,
                                  std::string_view symbol_name) noexcept {
    if (!relas || rela_bytes == 0 || !dynsym || !dynstr) return nullptr;
    const std::size_t count = rela_bytes / sizeof(Elf64_Rela);
    for (std::size_t i = 0; i < count; ++i) {
        const std::uint32_t sym_idx = ELF64_R_SYM(relas[i].r_info);
        if (sym_idx == 0) continue;
        const std::uint32_t name_off = dynsym[sym_idx].st_name;
        if (dynstr_sz > 0 && name_off >= dynstr_sz) continue;
        const char* name = dynstr + name_off;
        if (name && symbol_name == name) {
            std::uintptr_t slot = resolve_elf_dyn_ptr(module_base, module_size, static_cast<std::uintptr_t>(relas[i].r_offset));
            if (slot != 0 && (slot % sizeof(std::uintptr_t)) == 0) {
                return reinterpret_cast<std::uintptr_t*>(slot);
            }
        }
    }
    return nullptr;
}
}  // namespace

bool find_and_validate_libroblox(ModuleLayout& out) {
    out = ModuleLayout{};
    dl_iterate_phdr(phdr_callback, &out);
    if (!out.valid_elf_header || out.base == 0) return false;
    if (out.text_start <= config::kElfTextStartRva && out.text_end >= config::kElfTextEndRva) {
        out.text_start = config::kElfTextStartRva;
        out.text_end = config::kElfTextEndRva;
    }
    return true;
}

std::uintptr_t* find_got_slot_in_module(std::uintptr_t module_base, std::uintptr_t module_size, std::string_view symbol_name) {
    if (module_base == 0 || symbol_name.empty()) return nullptr;
    const auto* ehdr = reinterpret_cast<const Elf64_Ehdr*>(module_base);
    if (!validate_elf64_aarch64_header(reinterpret_cast<const std::uint8_t*>(ehdr), sizeof(Elf64_Ehdr))) {
        return nullptr;
    }

    DynSearchCtx ctx{module_base, module_size, nullptr};
    dl_iterate_phdr(find_dyn_callback, &ctx);
    const Elf64_Dyn* dyn = ctx.dyn;
    if (!dyn && ehdr->e_phoff < module_size) {
        const auto* phdrs = reinterpret_cast<const Elf64_Phdr*>(module_base + ehdr->e_phoff);
        for (Elf64_Half i = 0; i < ehdr->e_phnum; ++i) {
            if (phdrs[i].p_type == PT_DYNAMIC) {
                dyn = reinterpret_cast<const Elf64_Dyn*>(
                    resolve_elf_dyn_ptr(module_base, module_size, static_cast<std::uintptr_t>(phdrs[i].p_vaddr)));
                break;
            }
        }
    }
    if (!dyn) return nullptr;

    const Elf64_Sym* dynsym = nullptr;
    const char* dynstr = nullptr;
    std::size_t dynstr_sz = 0;
    const Elf64_Rela* jmprel = nullptr;
    std::size_t jmprel_sz = 0;
    std::uintptr_t pltrel_type = DT_RELA;
    const Elf64_Rela* rela = nullptr;
    std::size_t rela_sz = 0;

    for (; dyn->d_tag != DT_NULL; ++dyn) {
        switch (dyn->d_tag) {
            case DT_SYMTAB:
                dynsym = reinterpret_cast<const Elf64_Sym*>(
                    resolve_elf_dyn_ptr(module_base, module_size, static_cast<std::uintptr_t>(dyn->d_un.d_ptr)));
                break;
            case DT_STRTAB:
                dynstr = reinterpret_cast<const char*>(
                    resolve_elf_dyn_ptr(module_base, module_size, static_cast<std::uintptr_t>(dyn->d_un.d_ptr)));
                break;
            case DT_STRSZ:
                dynstr_sz = static_cast<std::size_t>(dyn->d_un.d_val);
                break;
            case DT_JMPREL:
                jmprel = reinterpret_cast<const Elf64_Rela*>(
                    resolve_elf_dyn_ptr(module_base, module_size, static_cast<std::uintptr_t>(dyn->d_un.d_ptr)));
                break;
            case DT_PLTRELSZ:
                jmprel_sz = static_cast<std::size_t>(dyn->d_un.d_val);
                break;
            case DT_PLTREL:
                pltrel_type = static_cast<std::uintptr_t>(dyn->d_un.d_val);
                break;
            case DT_RELA:
                rela = reinterpret_cast<const Elf64_Rela*>(
                    resolve_elf_dyn_ptr(module_base, module_size, static_cast<std::uintptr_t>(dyn->d_un.d_ptr)));
                break;
            case DT_RELASZ:
                rela_sz = static_cast<std::size_t>(dyn->d_un.d_val);
                break;
            default:
                break;
        }
    }
    if (!dynsym || !dynstr) return nullptr;

    if (pltrel_type == DT_RELA) {
        if (auto* slot = scan_rela_table(module_base, module_size, jmprel, jmprel_sz, dynsym, dynstr, dynstr_sz, symbol_name)) {
            return slot;
        }
    }
    return scan_rela_table(module_base, module_size, rela, rela_sz, dynsym, dynstr, dynstr_sz, symbol_name);
}
#else
bool find_and_validate_libroblox(ModuleLayout& out) {
    out = ModuleLayout{};
    return false;
}

std::uintptr_t* find_got_slot_in_module(std::uintptr_t, std::uintptr_t, std::string_view) {
    return nullptr;
}
#endif

}  // namespace ephs::stealth
