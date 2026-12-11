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

def dump_range(objdump_bin: str, so_path: str, title: str, start: int, stop: int, max_lines: int = 100) -> None:
    print(f"=== {title} (0x{start:x}..0x{stop:x}) ===")
    out = subprocess.check_output(
        [objdump_bin, "-d", f"--start-address=0x{start:x}", f"--stop-address=0x{stop:x}", so_path],
        stderr=subprocess.STDOUT, text=True)
    lines = [ln for ln in out.splitlines() if ln.startswith(" ")]
    for ln in lines[:max_lines]:
        print(ln)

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
        (0x022247bc, "stp\tx29, x30"),
        (0x02224f0c, "stp\tx29, x30"),
        (0x02307574, "stp\tx29, x30"),
        (0x02307a90, "stp\tx29, x30"),
        (0x030dcdc4, "and\tw8, w1"),
        (0x030dced0, "sub\tsp, sp"),
        (0x030d79f8, "stp\tx29, x30"),
        (0x023248d4, "stp\tx29, x30"),
        (0x030d9c80, "stp\tx29, x30"),
        (0x01f46914, "stp\tx29, x30"),
    ]
    if not all(check_first_insn(objdump_bin, so_path, va, sub) for va, sub in checks):
        sys.exit(1)

    if "--find-compiler" in sys.argv[3:]:
        dump_range(objdump_bin, so_path, "OP_NAMECALL_top", 0x030e2320, 0x030e2450, 80)
        dump_range(objdump_bin, so_path, "debug_info_body", 0x040a4ec0, 0x040a5180, 140)
        out = subprocess.check_output(
            [objdump_bin, "-d", "--start-address=0x02000000", "--stop-address=0x02600000", so_path],
            stderr=subprocess.STDOUT, text=True)
        print("=== #0xb1 / #0xb2 xrefs in 0x2000000..0x2600000 ===")
        cnt = 0
        for ln in out.splitlines():
            if "#0xb1]" in ln or "#0xb2]" in ln:
                print(ln)
                cnt += 1
                if cnt >= 40:
                    break
        print("=== setFlag candidates (1f46914 in 0x2010000..0x2030000) ===")
        cnt2 = 0
        for ln in out.splitlines():
            if "0x1f46914" in ln or "1f46914" in ln:
                print(ln)
                cnt2 += 1
                if cnt2 >= 30:
                    break

if __name__ == "__main__":
    main()
