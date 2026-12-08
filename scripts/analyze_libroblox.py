#!/usr/bin/env python3
import subprocess
import sys

def dump_range(objdump_bin: str, so_path: str, label: str, s: int, e: int, max_lines: int = 110) -> str:
    out = subprocess.check_output(
        [objdump_bin, "-d", f"--start-address=0x{s:x}", f"--stop-address=0x{e:x}", so_path],
        stderr=subprocess.STDOUT, text=True)
    lines = [ln for ln in out.splitlines() if ln.startswith(" ") or ln.strip().startswith("0")]
    return f"=== {label} ===\n" + "\n".join(lines[:max_lines])

def main():
    so_path, objdump_bin = sys.argv[1], sys.argv[2]
    blocks = [
        dump_range(objdump_bin, so_path, "luaS_newlstr_0x02224f0c", 0x02224f0c, 0x02225020, 75),
        dump_range(objdump_bin, so_path, "luaB_type_tostring_tonumber_0x040a1850", 0x040a1850, 0x040a1c00, 140),
        dump_range(objdump_bin, so_path, "lua_tolstring_cand_0x02307000_0x02307600", 0x02227e00, 0x02228600, 120),
    ]
    with open("/tmp/luau_verify.txt", "w") as f:
        f.write("\n".join(blocks))

if __name__ == "__main__":
    main()
