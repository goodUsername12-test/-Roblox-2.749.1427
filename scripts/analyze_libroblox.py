#!/usr/bin/env python3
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

def dump_range(objdump_bin: str, so_path: str, title: str, start: int, stop: int, max_lines: int = 250) -> None:
    print(f"=== {title} (0x{start:x}..0x{stop:x}) ===")
    out = subprocess.check_output(
        [objdump_bin, "-d", f"--start-address=0x{start:x}", f"--stop-address=0x{stop:x}", so_path],
        stderr=subprocess.STDOUT, text=True)
    lines = [ln for ln in out.splitlines() if ln.startswith(" ")]
    for ln in lines[:max_lines]:
        print(ln)

def scan_relro_strings(so_path: str) -> None:
    with open(so_path, "rb") as f:
        data = f.read()
    e_shoff = struct.unpack_from("<Q", data, 0x28)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 0x3a)
    shstr_off = struct.unpack_from("<Q", data, e_shoff + e_shstrndx * e_shentsize + 0x18)[0]
    shstr_sz = struct.unpack_from("<Q", data, e_shoff + e_shstrndx * e_shentsize + 0x20)[0]
    shstr = data[shstr_off:shstr_off + shstr_sz]
    sections = []
    relro = None
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh_name, _, _, sh_addr, sh_offset, sh_size = struct.unpack_from("<IIQQQQ", data, off)
        name = shstr[sh_name:].split(b"\x00", 1)[0].decode("ascii", "replace")
        if sh_addr and sh_size:
            sections.append((sh_offset, sh_offset + sh_size, sh_addr - sh_offset))
        if name == ".data.rel.ro":
            relro = (sh_addr, sh_offset, sh_size)

    def off_to_va(foff: int) -> int:
        for s, e, delta in sections:
            if s <= foff < e:
                return foff + delta
        return foff

    targets = [
        b"getmetatable\x00", b"setmetatable\x00", b"rawget\x00", b"rawset\x00",
        b"rawequal\x00", b"next\x00", b"xpcall\x00", b"getinfo\x00",
        b"RBXScriptConnection\x00", b"RBXScriptSignal\x00",
        b"gethiddenproperty\x00", b"sethiddenproperty\x00", b"collectgarbage\x00",
    ]
    va_map = {}
    for t in targets:
        pos = 0
        while True:
            idx = data.find(t, pos)
            if idx < 0:
                break
            if idx == 0 or data[idx - 1] == 0:
                va_map[off_to_va(idx)] = t[:-1].decode("ascii")
            pos = idx + 1

    found_fns = []
    # Also check ELF Rela for R_AARCH64_RELATIVE addends pointing to these VAs
    print("=== RELRO / RELA hits ===")
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh_name, sh_type, _, sh_addr, sh_offset, sh_size = struct.unpack_from("<IIQQQQ", data, off)
        if sh_type == 4:  # SHT_RELA
            cnt = sh_size // 24
            for r in range(cnt):
                r_off, r_info, r_add = struct.unpack_from("<QQq", data, sh_offset + r * 24)
                if (r_info & 0xffffffff) == 1027 and r_add in va_map:  # R_AARCH64_RELATIVE
                    # peek next qword in file (often fn ptr in luaL_Reg)
                    fn_add = None
                    for r2 in range(max(0, r - 1), min(cnt, r + 2)):
                        r2_off, r2_info, r2_add = struct.unpack_from("<QQq", data, sh_offset + r2 * 24)
                        if r2_off == r_off + 8:
                            fn_add = r2_add
                    print(f"  {va_map[r_add]} @ 0x{r_add:x}: reloc@0x{r_off:x} -> next_ptr={hex(fn_add) if fn_add else None}")
                    if fn_add and va_map[r_add] in ("getmetatable", "setmetatable", "collectgarbage"):
                        found_fns.append((va_map[r_add], fn_add))
    return found_fns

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
    ]
    if not all(check_first_insn(objdump_bin, so_path, va, sub) for va, sub in checks):
        sys.exit(1)

    if "--find-compiler" in sys.argv[3:]:
        dump_range(objdump_bin, so_path, "luaD_call_0x023248d4", 0x023248d4, 0x02324a60, 90)
        dump_range(objdump_bin, so_path, "yieldcheck_0x023700a0", 0x023700a0, 0x02370140, 45)
        dump_range(objdump_bin, so_path, "resume_entry_0x0230c3b0", 0x0230c3b0, 0x0230c540, 80)
        dump_range(objdump_bin, so_path, "luaD_pcall_0x023077ac", 0x023077ac, 0x023078e0, 80)
        dump_range(objdump_bin, so_path, "f_call_0x030d812c", 0x030d812c, 0x030d81a0, 40)
        dump_range(objdump_bin, so_path, "lua_error_0x030d79f8", 0x030d79f8, 0x030d7aa0, 45)
        dump_range(objdump_bin, so_path, "lua_pushvalue_0x022256ec", 0x022256ec, 0x022257c8, 60)
        dump_range(objdump_bin, so_path, "index2addr_pseudo_0x030d8e80", 0x030d8e80, 0x030d8fb0, 80)
        for nm, fva in scan_relro_strings(so_path):
            dump_range(objdump_bin, so_path, f"relro_{nm}_{hex(fva)}", fva, fva + 0x160, 85)

if __name__ == "__main__":
    main()
