#!/usr/bin/env python3
import subprocess
import sys

def dump_range(objdump_bin: str, so_path: str, label: str, s: int, e: int, max_lines: int = 80) -> str:
    out = subprocess.check_output(
        [objdump_bin, "-d", f"--start-address=0x{s:x}", f"--stop-address=0x{e:x}", so_path],
        stderr=subprocess.STDOUT, text=True)
    lines = [ln for ln in out.splitlines() if ln.startswith(" ") or ln.strip().startswith("0")]
    return f"=== {label} ===\n" + "\n".join(lines[:max_lines])

def main():
    so_path, objdump_bin = sys.argv[1], sys.argv[2]
    blocks = [
        dump_range(objdump_bin, so_path, "fn_0x02226154 (pushlstring?)", 0x02226154, 0x02226220, 60),
        dump_range(objdump_bin, so_path, "fn_0x02226220 (index2addr?)", 0x02226220, 0x022262c8, 50),
        dump_range(objdump_bin, so_path, "fn_0x022262c8 (type?)", 0x022262c8, 0x02226330, 35),
        dump_range(objdump_bin, so_path, "fn_0x02226908..0x02226a78 (pushcclosurek + next)", 0x02226908, 0x02226a78, 95),
        dump_range(objdump_bin, so_path, "fn_0x02226a78 (tolstring?)", 0x02226a78, 0x02226c28, 110),
        dump_range(objdump_bin, so_path, "fn_0x02226e80_to_0x02227000", 0x02226e80, 0x02227000, 100),
        dump_range(objdump_bin, so_path, "fn_0x040a1680_to_0x040a1880 (luaB_pcall etc)", 0x040a1680, 0x040a1880, 120),
    ]
    with open("/tmp/luau_verify.txt", "w") as f:
        f.write("\n".join(blocks))

if __name__ == "__main__":
    main()
