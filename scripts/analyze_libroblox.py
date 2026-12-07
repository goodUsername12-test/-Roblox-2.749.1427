#!/usr/bin/env python3
import subprocess
import sys

def objdump_range(objdump_bin: str, so_path: str, start: int, stop: int) -> str:
    out = subprocess.check_output(
        [objdump_bin, "-d", f"--start-address=0x{start:x}", f"--stop-address=0x{stop:x}", so_path],
        stderr=subprocess.STDOUT, text=True)
    return "\n".join(ln for ln in out.splitlines() if ln.startswith(" "))

def main():
    so_path, objdump_bin = sys.argv[1], sys.argv[2]
    for name, s, e in [
        ("printidentity_top_0x040e5200", 0x040e5200, 0x040e5290),
        ("lua_pushbool_area_0x02227b80", 0x02227b60, 0x02227cc4),
        ("ScriptContext_step_0x02300874", 0x02300874, 0x023009c0),
    ]:
        print(f"=== {name} ===")
        print(objdump_range(objdump_bin, so_path, s, e))

if __name__ == "__main__":
    main()
