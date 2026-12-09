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

def dump_range(objdump_bin: str, so_path: str, title: str, start: int, stop: int, max_lines: int = 160) -> list[str]:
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
        lines = dump_range(objdump_bin, so_path, "luau_load_bypass_0x02306dc4", 0x02306dc4, 0x02306e94, 80)
        # Follow any bl target inside 0x02306dc4..0x02306e94 that is not stack_chk/mem/free
        bls = []
        for ln in lines:
            m = re.search(r'\bbl\s+0x([0-9a-f]+)', ln)
            if m:
                t = int(m.group(1), 16)
                if t not in (0x1b83df8, 0x62a40d0, 0x20ccfb4, 0x1bb6734, 0x29fcf1c) and t not in bls:
                    bls.append(t)
        print("Call targets in 0x02306dc4:", [hex(x) for x in bls])
        for t in bls[:3]:
            dump_range(objdump_bin, so_path, f"target_0x{t:x}", t, t + 0x280, 120)

if __name__ == "__main__":
    main()
