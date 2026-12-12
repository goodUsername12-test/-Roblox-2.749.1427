#!/usr/bin/env python3
import re
import struct
import subprocess
import sys

def check_first_insn(objdump_bin: str, so_path: str, va: int, expected_sub: str) -> bool:
    out = subprocess.check_output(
        [objdump_bin, "-d", f"--start-address=0x{va:x}", f"--stop-address=0x{va + 16:x}", so_path],
        stderr=subprocess.STDOUT, text=True)
    ok = expected_sub in out
    print(f"CHECK 0x{va:08x} ({expected_sub}): {'OK' if ok else 'FAIL'}")
    return ok

def dump_range(objdump_bin: str, so_path: str, title: str, start: int, stop: int, max_lines: int = 75) -> None:
    print(f"=== {title} (0x{start:x}..0x{stop:x}) ===")
    out = subprocess.check_output(
        [objdump_bin, "-d", f"--start-address=0x{start:x}", f"--stop-address=0x{stop:x}", so_path],
        stderr=subprocess.STDOUT, text=True)
    lines = [ln for ln in out.splitlines() if ln.startswith(" ")]
    for ln in lines[:max_lines]:
        print(ln)

def dump_vtable(raw: bytes, va_base: int, count: int, title: str) -> list[int]:
    # Map VA -> file offset using ELF PT_LOAD
    e_phoff = struct.unpack_from("<Q", raw, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", raw, 54)
    def va_to_off(va: int) -> int | None:
        for i in range(e_phnum):
            o = e_phoff + i * e_phentsize
            p_type, _, p_offset, p_vaddr, _, p_filesz, p_memsz, _ = struct.unpack_from("<IIQQQQQQ", raw, o)
            if p_type == 1 and p_vaddr <= va < p_vaddr + p_filesz:
                return p_offset + (va - p_vaddr)
        return None
    # Also parse .rela.dyn and .relr.dyn for relocated pointers
    e_shoff = struct.unpack_from("<Q", raw, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", raw, 58)
    shstr_off = struct.unpack_from("<Q", raw, e_shoff + e_shstrndx * e_shentsize + 24)[0]
    shstr_sz = struct.unpack_from("<Q", raw, e_shoff + e_shstrndx * e_shentsize + 32)[0]
    shstr = raw[shstr_off:shstr_off + shstr_sz]
    reloc_map: dict[int, int] = {}
    for i in range(e_shnum):
        so = e_shoff + i * e_shentsize
        sh_name, sh_type, _, _, sh_offset, sh_size, _, _, _, _ = struct.unpack_from("<IIQQQQIIQQ", raw, so)
        name = shstr[sh_name:shstr.find(b"\x00", sh_name)].decode("ascii", "replace")
        if name == ".rela.dyn":
            for pos in range(sh_offset, sh_offset + sh_size, 24):
                r_off, r_info, r_add = struct.unpack_from("<QQq", raw, pos)
                if (r_info & 0xffffffff) == 1027:  # R_AARCH64_RELATIVE
                    reloc_map[r_off] = r_add
        elif name == ".relr.dyn" or sh_type == 19:
            where = 0
            for pos in range(sh_offset, sh_offset + sh_size, 8):
                entry = struct.unpack_from("<Q", raw, pos)[0]
                if (entry & 1) == 0:
                    where = entry
                    fo = va_to_off(where)
                    if fo is not None:
                        reloc_map[where] = struct.unpack_from("<Q", raw, fo)[0]
                    where += 8
                else:
                    bits = entry >> 1
                    for b in range(63):
                        if bits & (1 << b):
                            addr = where + b * 8
                            fo = va_to_off(addr)
                            if fo is not None:
                                reloc_map[addr] = struct.unpack_from("<Q", raw, fo)[0]
                    where += 63 * 8
    print(f"=== {title} @ 0x{va_base:x} ===")
    ptrs = []
    for i in range(count):
        va = va_base + i * 8
        val = reloc_map.get(va)
        if val is None:
            fo = va_to_off(va)
            val = struct.unpack_from("<Q", raw, fo)[0] if fo is not None else 0
        ptrs.append(val)
        print(f"  [{i:2d} +0x{i*8:02x}]: 0x{val:08x}")
    return ptrs

def main():
    so_path, objdump_bin = sys.argv[1], sys.argv[2]
    checks = [
        (0x02426768, "str\td10"),
        (0x023035c4, "stp\tx29, x30"),
        (0x02313b30, "stp\tx29, x30"),
        (0x01d023f4, "stp\tx29, x30"),
        (0x022672e0, "sub\tsp, sp"),
        (0x02159aa0, "stp\tx29, x30"),
        (0x02305ef8, "sub\tsp, sp"),
        (0x022247bc, "stp\tx29, x30"),
        (0x02224f0c, "stp\tx29, x30"),
        (0x02307574, "stp\tx29, x30"),
        (0x02307a90, "stp\tx29, x30"),
        (0x030dcdc4, "and\tw8, w1"),
        (0x030dced0, "sub\tsp, sp"),
        (0x030d79f8, "stp\tx29, x30"),
        (0x023248d4, "stp\tx29, x30"),
        (0x030d9c80, "stp\tx29, x30"),
        (0x01f46914, "stp\tx29, x30"),
        (0x021af3d0, "sub\tsp, sp"),
    ]
    if not all(check_first_insn(objdump_bin, so_path, va, sub) for va, sub in checks):
        sys.exit(1)

    if "--find-compiler" in sys.argv[3:]:
        raw = open(so_path, "rb").read()
        jt = dump_vtable(raw, 0x0638c3d0, 83, "Luau_opcode_table")
        if len(jt) > 16:
            dump_range(objdump_bin, so_path, f"OP_GETTABLEKS_op15_0x{jt[15]:x}", jt[15], jt[15] + 0x160, 75)
            dump_range(objdump_bin, so_path, f"OP_SETTABLEKS_op16_0x{jt[16]:x}", jt[16], jt[16] + 0x160, 75)
        dump_range(objdump_bin, so_path, "OP_YIELD_30e6c00", 0x030e6c00, 0x030e6dc0, 75)
        dump_range(objdump_bin, so_path, "luaM_newgco_2224ac8", 0x02224ac8, 0x02224ba0, 45)
        cb_vt = dump_vtable(raw, 0x06626fc0, 12, "OnInvoke_CallbackDesc_vtable")
        dump_range(objdump_bin, so_path, "OnInvoke_init_1ca782c", 0x01ca782c, 0x01ca7960, 55)
        if len(cb_vt) > 6 and cb_vt[5]:
            dump_range(objdump_bin, so_path, f"cb_vt5_0x{cb_vt[5]:x}", cb_vt[5], cb_vt[5] + 0xc0, 35)
        dump_range(objdump_bin, so_path, "LocalScript_Source_1cb8e80", 0x01cb8e80, 0x01cb8fa0, 50)
        dump_range(objdump_bin, so_path, "Script_Bytecode_1cdaa80", 0x01cdaa80, 0x01cdaba0, 50)
        dump_range(objdump_bin, so_path, "Flag_set_1f47324", 0x01f47324, 0x01f47480, 50)

if __name__ == "__main__":
    main()
