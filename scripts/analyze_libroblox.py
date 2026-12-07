#!/usr/bin/env python3
"""Targeted ELF64 AArch64 extractor for Luau APIs, ExtraSpace, and WaitingHybridScriptsJob vtable."""

import struct
import subprocess
import sys


def find_elf_sections(data: bytes):
    e_shoff = struct.unpack_from("<Q", data, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 58)
    sections = {}
    shstr_off = struct.unpack_from("<Q", data, e_shoff + e_shstrndx * e_shentsize + 24)[0]
    shstr_sz = struct.unpack_from("<Q", data, e_shoff + e_shstrndx * e_shentsize + 32)[0]
    shstr = data[shstr_off : shstr_off + shstr_sz]
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size = struct.unpack_from(
            "<IIQQQQ", data, off
        )
        end = shstr.find(b"\x00", sh_name)
        name = shstr[sh_name:end].decode("ascii", errors="replace")
        sections[name] = (sh_addr, sh_offset, sh_size)
    return sections


def decode_rela_for_range(data: bytes, sections: dict, start_va: int, count: int):
    out = {}
    if ".rela.dyn" not in sections:
        return out
    _, foff, sz = sections[".rela.dyn"]
    end_va = start_va + count * 8
    for off in range(foff, foff + sz, 24):
        r_offset, r_info, r_addend = struct.unpack_from("<QQq", data, off)
        if start_va <= r_offset < end_va:
            out[(r_offset - start_va) // 8] = r_addend
    return out


def objdump_range(objdump_bin: str, so_path: str, start: int, stop: int, max_lines: int = 60) -> str:
    try:
        out = subprocess.check_output(
            [
                objdump_bin,
                "-d",
                f"--start-address=0x{start:x}",
                f"--stop-address=0x{stop:x}",
                so_path,
            ],
            stderr=subprocess.STDOUT,
            text=True,
        )
        lines = [ln for ln in out.splitlines() if ln.startswith(" ")]
        return "\n".join(lines[:max_lines])
    except Exception as exc:
        return f"<objdump error: {exc}>"


def main():
    so_path = sys.argv[1]
    objdump_bin = sys.argv[2]
    with open(so_path, "rb") as f:
        data = f.read()

    sections = find_elf_sections(data)
    text_vaddr, _, text_sz = sections[".text"]

    targets = [
        ("luaB_pcall_0x040a1744", 0x040a1744, 0x040a18d0, 70),
        ("get_thread_ctx_0x02313b30", 0x02313b30, 0x02313bc0, 35),
        ("task_spawn_body_0x023aabf8", 0x023aabf8, 0x023aad60, 85),
        ("lua_settop_0x02226330", 0x022262c8, 0x022263d4, 55),
        ("lua_pushstring_family_0x02224f0c", 0x02224f0c, 0x02225020, 55),
        ("lua_tolstring_cand_0x02227570", 0x022274a0, 0x022276a0, 75),
        ("lua_pcall_direct_0x02227000", 0x02226d80, 0x022272f0, 95),
    ]
    for title, s, e, ml in targets:
        print(f"=== {title} ===")
        print(objdump_range(objdump_bin, so_path, s, e, ml))

    print("=== WaitingHybridScriptsJob vtable .rela.dyn @ 0x64c59c0 ===")
    vt = decode_rela_for_range(data, sections, 0x64c59c0, 12)
    for slot in range(12):
        val = vt.get(slot, 0)
        print(f"  vtable[{slot}] (+0x{slot*8:02x}) -> 0x{val:x}")
    for slot in sorted(vt):
        val = vt[slot]
        if text_vaddr <= val < text_vaddr + text_sz and slot >= 2:
            print(f"=== vtable[{slot}] 0x{val:x} ===")
            print(objdump_range(objdump_bin, so_path, val, val + 0x90, 30))


if __name__ == "__main__":
    main()
