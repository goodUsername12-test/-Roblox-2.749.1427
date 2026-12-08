#!/usr/bin/env python3
import subprocess
import sys

def check_first_insn(objdump_bin: str, so_path: str, va: int, expected_sub: str) -> bool:
    out = subprocess.check_output(
        [objdump_bin, "-d", f"--start-address=0x{va:x}", f"--stop-address=0x{va + 16:x}", so_path],
        stderr=subprocess.STDOUT, text=True)
    ok = expected_sub in out
    print(f"CHECK 0x{va:08x} ({expected_sub}): {'OK' if ok else 'FAIL'}")
    return ok

def main():
    so_path, objdump_bin = sys.argv[1], sys.argv[2]
    checks = [
        (0x02426768, "str\td10"),
        (0x023035c4, "stp\tx29, x30"),
        (0x02313b30, "stp\tx29, x30"),
        (0x022257c8, "sub\tsp, sp"),
        (0x022256ec, "stp\tx29, x30"),
        (0x02226154, "stp\tx29, x30"),
        (0x022262c8, "stp\tx29, x30"),
        (0x02226e80, "stp\tx29, x30"),
        (0x02226330, "stp\tx29, x30"),
        (0x022263d4, "stp\tx29, x30"),
        (0x022264a0, "stp\tx29, x30"),
        (0x022265b8, "sub\tsp, sp"),
        (0x02226908, "stp\tx29, x30"),
        (0x02303cd4, "stp\tx29, x30"),
        (0x023077ac, "stp\tx29, x30"),
        (0x030d812c, "stp\tx29, x30"),
        (0x02a0d138, "sub\tsp, sp"),
        (0x02a0d228, "sub\tsp, sp"),
    ]
    if not all(check_first_insn(objdump_bin, so_path, va, sub) for va, sub in checks):
        sys.exit(1)

if __name__ == "__main__":
    main()
