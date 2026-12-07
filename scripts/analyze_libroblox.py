#!/usr/bin/env python3
import struct
import subprocess
import sys

def objdump_range(objdump_bin: str, so_path: str, start: int, stop: int, max_lines: int = 90) -> str:
    out = subprocess.check_output(
        [objdump_bin, "-d", f"--start-address=0x{start:x}", f"--stop-address=0x{stop:x}", so_path],
        stderr=subprocess.STDOUT, text=True)
    lines = [ln for ln in out.splitlines() if ln.startswith(" ")]
    return "\n".join(lines[:max_lines])

def main():
    so_path, objdump_bin = sys.argv[1], sys.argv[2]
    for name, s, e, ml in [
        ("ScriptContext_getGlobalState_0x02303668", 0x02303668, 0x023038c0, 95),
        ("lua_pushbool_area_0x02227d20", 0x02227d20, 0x02228400, 60),
        ("lua_newthread_area_0x02226b00", 0x02226680, 0x02226908, 70),
    ]:
        print(f"=== {name} ===")
        print(objdump_range(objdump_bin, so_path, s, e, ml))

    # Scan 0x02224000..0x0222b000 for small functions storing tag=1 (LUA_TBOOLEAN) at [reg, #0xc]
    with open(so_path, "rb") as f:
        data = f.read()
    e_shoff = struct.unpack_from("<Q", data, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 58)
    shstr_off = struct.unpack_from("<Q", data, e_shoff + e_shstrndx * e_shentsize + 24)[0]
    shstr_sz = struct.unpack_from("<Q", data, e_shoff + e_shstrndx * e_shentsize + 32)[0]
    shstr = data[shstr_off:shstr_off+shstr_sz]
    tx_va = tx_off = 0
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh_name, _, _, sh_addr, sh_offset, sh_size = struct.unpack_from("<IIQQQQ", data, off)
        end = shstr.find(b"\x00", sh_name)
        if shstr[sh_name:end] == b".text":
            tx_va, tx_off = sh_addr, sh_offset
            break

    # Find "mov w*, #0x1" (0x52800020..0x5280003e) followed within 6 insns by "str w*, [x*, #0xc]" (0xb9000c00 mask 0xfffffc00)
    print("=== LUA_TBOOLEAN (tag=1) push candidates in 0x02224000..0x02230000 ===")
    start, stop = 0x02224000, 0x02230000
    base_off = tx_off + (start - tx_va)
    insns = [struct.unpack_from("<I", data, base_off + i * 4)[0] for i in range((stop - start) // 4)]
    hits = []
    for i, insn in enumerate(insns):
        if (insn & 0xFFFFFFE0) == 0x52800020:
            reg = insn & 0x1F
            for j in range(1, 6):
                if i + j < len(insns):
                    ins2 = insns[i + j]
                    if (ins2 & 0xFFFFFC1F) == (0xB9000C00 | reg):
                        pc = start + i * 4
                        hits.append(pc)
                        break
    print("Hits:", [hex(h) for h in hits[:10]])
    for h in hits[:3]:
        print(f"--- disasm near 0x{h:x} ---")
        print(objdump_range(objdump_bin, so_path, h - 0x38, h + 0x28, 25))

if __name__ == "__main__":
    main()
