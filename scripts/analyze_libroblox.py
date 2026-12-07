#!/usr/bin/env python3
import struct
import subprocess
import sys

def objdump_range(objdump_bin: str, so_path: str, start: int, stop: int, max_lines: int = 85) -> str:
    out = subprocess.check_output(
        [objdump_bin, "-d", f"--start-address=0x{start:x}", f"--stop-address=0x{stop:x}", so_path],
        stderr=subprocess.STDOUT, text=True)
    lines = [ln for ln in out.splitlines() if ln.startswith(" ")]
    return "\n".join(lines[:max_lines])

def main():
    so_path, objdump_bin = sys.argv[1], sys.argv[2]
    for name, s, e, ml in [
        ("ScriptContext_open_0x023037e0", 0x023037e0, 0x02303980, 90),
        ("WaitingHybrid_step_0x024269a0", 0x024269a0, 0x02426c20, 90),
        ("lua_gettable_0x02226528", 0x02226528, 0x022265b8, 40),
        ("lua_metatable_area_0x02226700", 0x02226b00, 0x02226d80, 75),
    ]:
        print(f"=== {name} ===")
        print(objdump_range(objdump_bin, so_path, s, e, ml))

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
        sh_name, _, _, sh_addr, sh_offset, _ = struct.unpack_from("<IIQQQQ", data, off)
        end = shstr.find(b"\x00", sh_name)
        if shstr[sh_name:end] == b".text":
            tx_va, tx_off = sh_addr, sh_offset
            break

    start, stop = 0x02220000, 0x023c0000
    base_off = tx_off + (start - tx_va)
    insns = [struct.unpack_from("<I", data, base_off + i * 4)[0] for i in range((stop - start) // 4)]
    hits = []
    for i, insn in enumerate(insns):
        if (insn & 0xFFFFFFE0) == 0x52800020:
            reg = insn & 0x1F
            for j in range(1, 5):
                if i + j < len(insns):
                    ins2 = insns[i + j]
                    if (ins2 & 0xFFFFFC1F) == (0xB9000C00 | reg):
                        hits.append(start + i * 4)
                        break
    print("=== LUA_TBOOLEAN (tag=1) hits in 0x02220000..0x023c0000 ===", [hex(h) for h in hits[:12]])
    for h in hits[:3]:
        print(f"--- disasm near 0x{h:x} ---")
        print(objdump_range(objdump_bin, so_path, h - 0x38, h + 0x24, 24))

if __name__ == "__main__":
    main()
