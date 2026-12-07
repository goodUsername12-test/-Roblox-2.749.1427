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
        ("lua_pushboolean_prologue", 0x0230ef30, 0x0230ef54),
        ("GlobalStateSlot_to_L", 0x02303bc0, 0x02303c60),
        ("lua_rawgeti_metatable_0x02226700", 0x02226450, 0x022264a0),
    ]:
        print(f"=== {name} ===")
        print(objdump_range(objdump_bin, so_path, s, e))

if __name__ == "__main__":
    main()
