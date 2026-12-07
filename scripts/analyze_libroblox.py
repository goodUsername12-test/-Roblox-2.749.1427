#!/usr/bin/env python3
import subprocess
import sys

def objdump_range(objdump_bin: str, so_path: str, start: int, stop: int, max_lines: int = 60) -> str:
    out = subprocess.check_output(
        [objdump_bin, "-d", f"--start-address=0x{start:x}", f"--stop-address=0x{stop:x}", so_path],
        stderr=subprocess.STDOUT, text=True)
    lines = [ln for ln in out.splitlines() if ln.startswith(" ")]
    return "\n".join(lines[:max_lines])

def main():
    so_path, objdump_bin = sys.argv[1], sys.argv[2]
    for name, s, e, ml in [
        ("vm_idx_0x022d1924", 0x022d1924, 0x022d1980, 25),
        ("lua_rawget_mt_0x02228200", 0x02228100, 0x02228630, 80),
        ("ScriptContext_spawn_0x04089348", 0x04089348, 0x040894c0, 65),
        ("luaB_getmetatable_area", 0x02227400, 0x022275b8, 55),
    ]:
        print(f"=== {name} ===")
        print(objdump_range(objdump_bin, so_path, s, e, ml))

if __name__ == "__main__":
    main()
