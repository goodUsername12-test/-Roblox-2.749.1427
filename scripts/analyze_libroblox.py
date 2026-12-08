#!/usr/bin/env python3
import subprocess
import sys

def dump_range(objdump_bin: str, so_path: str, start: int, stop: int) -> str:
    out = subprocess.check_output(
        [objdump_bin, "-d", f"--start-address=0x{start:x}", f"--stop-address=0x{stop:x}", so_path],
        stderr=subprocess.STDOUT, text=True)
    return out

def main():
    so_path, objdump_bin = sys.argv[1], sys.argv[2]
    # Scan for all function boundaries and bl 0x2226220 (lua_index2addr) in Luau API ranges
    lines_out = []
    for label, s, e in [
        ("RANGE_2225a00_2227500", 0x02225a00, 0x02227500),
        ("RANGE_230dc00_230e400", 0x0230dc00, 0x0230e400),
        ("RANGE_40a1500_40a1b00", 0x040a1500, 0x040a1b00),
    ]:
        lines_out.append(f"=== {label} ===")
        out = dump_range(objdump_bin, so_path, s, e)
        raw_lines = out.splitlines()
        for idx, ln in enumerate(raw_lines):
            # Print lines around prologues (stp x29, x30 / sub sp, sp), ret, or bl 0x2226220
            if ("bl\t0x2226220" in ln or "stp\tx29, x30, [sp, #" in ln or
                "sub\tsp, sp, #" in ln or "\tret" in ln or "ldp\tx9, x8, [x0, #0x58]" in ln):
                lo = max(0, idx - 1)
                hi = min(len(raw_lines), idx + 12)
                lines_out.append("--- match ---")
                lines_out.extend(raw_lines[lo:hi])

    with open("/tmp/luau_verify.txt", "w") as f:
        f.write("\n".join(lines_out))

if __name__ == "__main__":
    main()
