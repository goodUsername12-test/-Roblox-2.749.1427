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
        (0x0236ff84, "sub\tsp, sp"),
        (0x02a0d228, "sub\tsp, sp"),
    ]
    all_ok = all(check_first_insn(objdump_bin, so_path, va, sub) for va, sub in checks)
    if not all_ok:
        sys.exit(1)

if __name__ == "__main__":
    main()
