#!/usr/bin/env python3
import re
import subprocess
import sys

def check_first_insn(objdump_bin: str, so_path: str, va: int, expected_sub: str) -> bool:
    out = subprocess.check_output(
        [objdump_bin, "-d", f"--start-address=0x{va:x}", f"--stop-address=0x{va + 16:x}", so_path],
        stderr=subprocess.STDOUT, text=True)
    ok = expected_sub in out
    print(f"CHECK 0x{va:08x} ({expected_sub}): {'OK' if ok else 'FAIL'}")
    return ok

def dump_range(objdump_bin: str, so_path: str, title: str, start: int, stop: int, max_lines: int = 140) -> list[str]:
    print(f"=== {title} (0x{start:x}..0x{stop:x}) ===")
    out = subprocess.check_output(
        [objdump_bin, "-d", f"--start-address=0x{start:x}", f"--stop-address=0x{stop:x}", so_path],
        stderr=subprocess.STDOUT, text=True)
    lines = [ln for ln in out.splitlines() if ln.startswith(" ")]
    for ln in lines[:max_lines]:
        print(ln)
    return lines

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
    ]
    if not all(check_first_insn(objdump_bin, so_path, va, sub) for va, sub in checks):
        sys.exit(1)

    if "--find-compiler" in sys.argv[3:]:
        lines = dump_range(objdump_bin, so_path, "worker_0x030dc03c", 0x030dc03c, 0x030dc400, 140)
        bls = []
        for ln in lines:
            m = re.search(r'\bbl\s+0x([0-9a-f]+)', ln)
            if m:
                t = int(m.group(1), 16)
                if t not in (0x2306618, 0x2227570, 0x62a40d0) and t not in bls:
                    bls.append(t)
        print("Callees of 0x030dc03c:", [hex(x) for x in bls])
        for t in bls[:3]:
            dump_range(objdump_bin, so_path, f"callee_0x{t:x}", t, t + 0x380, 140)

if __name__ == "__main__":
    main()
