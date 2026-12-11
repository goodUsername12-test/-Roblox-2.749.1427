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

def dump_range(objdump_bin: str, so_path: str, title: str, start: int, stop: int, max_lines: int = 80) -> None:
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
    ]
    if not all(check_first_insn(objdump_bin, so_path, va, sub) for va, sub in checks):
        sys.exit(1)

    if "--find-compiler" in sys.argv[3:]:
        dump_range(objdump_bin, so_path, "allgcopages_30d9c80", 0x030d9c80, 0x030d9e00, 90)
        dump_range(objdump_bin, so_path, "allgcopages_30db4c0", 0x030db4c0, 0x030db640, 90)
        dump_range(objdump_bin, so_path, "OP_NAMECALL_slow", 0x030e2660, 0x030e27c0, 80)
        dump_range(objdump_bin, so_path, "nativeGetFFlag", 0x02023f48, 0x02024050, 65)
        dump_range(objdump_bin, so_path, "nativeGetFInt", 0x0202415c, 0x02024240, 60)
        dump_range(objdump_bin, so_path, "nativeGetFString", 0x02a18ed4, 0x02a19010, 80)
        dump_range(objdump_bin, so_path, "setFlag_area", 0x02017860, 0x02017b00, 120)
        out = subprocess.check_output(
            [objdump_bin, "-d", "--start-address=0x01ba0000", "--stop-address=0x01d20000", so_path],
            stderr=subprocess.STDOUT, text=True)
        print("=== #0xb1 xrefs (0x1ba0000..0x1d20000) ===")
        cnt = 0
        for ln in out.splitlines():
            if "#0xb1" in ln:
                print(ln)
                cnt += 1
                if cnt >= 40:
                    break

if __name__ == "__main__":
    main()
