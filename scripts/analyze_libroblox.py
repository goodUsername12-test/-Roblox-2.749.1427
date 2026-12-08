#!/usr/bin/env python3
import subprocess
import sys

def dump_range(objdump_bin: str, so_path: str, s: int, e: int) -> str:
    return subprocess.check_output(
        [objdump_bin, "-d", f"--start-address=0x{s:x}", f"--stop-address=0x{e:x}", so_path],
        stderr=subprocess.STDOUT, text=True)

def main():
    so_path, objdump_bin = sys.argv[1], sys.argv[2]
    lines_out = []
    # 1. Dump 0x022256ec (lua_pushvalue candidate)
    lines_out.append("=== 0x022256ec ===")
    lines_out.extend(dump_range(objdump_bin, so_path, 0x022256ec, 0x022257c8).splitlines()[:60])

    # 2. Dump all function prologues in 0x02227000..0x02228400 (tolstring/tonumber/toboolean/remove/replace)
    lines_out.append("=== PROLOGUES 0x02227000..0x02228400 ===")
    raw = dump_range(objdump_bin, so_path, 0x02227000, 0x02228400).splitlines()
    for i, ln in enumerate(raw):
        if "\tret" in ln and i + 1 < len(raw):
            lines_out.append("--- fn ---")
            lines_out.extend(raw[i+1:min(len(raw), i+28)])

    # 3. Also scan 0x02224f00..0x022256ec and 0x02228400..0x02229600 for lua_remove/lua_tolstring/lua_tonumberx/lua_toboolean
    lines_out.append("=== PROLOGUES 0x02228400..0x02229600 ===")
    raw2 = dump_range(objdump_bin, so_path, 0x02228400, 0x02229600).splitlines()
    for i, ln in enumerate(raw2):
        if "\tret" in ln and i + 1 < len(raw2):
            lines_out.append("--- fn ---")
            lines_out.extend(raw2[i+1:min(len(raw2), i+24)])

    with open("/tmp/luau_verify.txt", "w") as f:
        f.write("\n".join(lines_out))

if __name__ == "__main__":
    main()
