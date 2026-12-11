#!/usr/bin/env python3
import re
import struct
import subprocess
import sys

def check_first_insn(objdump_bin: str, so_path: str, va: int, expected_sub: str) -> bool:
    out = subprocess.check_output(
        [objdump_bin, "-d", f"--start-address=0x{va:x}", f"--stop-address=0x{va + 16:x}", so_path],
        stderr=subprocess.STDOUT, text=True)
    ok = expected_sub in out
    print(f"CHECK 0x{va:08x} ({expected_sub}): {'OK' if ok else 'FAIL'}")
    return ok

def dump_range(objdump_bin: str, so_path: str, title: str, start: int, stop: int, max_lines: int = 85) -> None:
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
        (0x021af3d0, "sub\tsp, sp"),
    ]
    if not all(check_first_insn(objdump_bin, so_path, va, sub) for va, sub in checks):
        sys.exit(1)

    if "--find-compiler" in sys.argv[3:]:
        # Read relocated/virtual jump table at 0x0638c3d0 using objdump -s
        jt = subprocess.check_output(
            [objdump_bin, "-s", "--start-address=0x0638c3d0", "--stop-address=0x0638c550", so_path],
            stderr=subprocess.STDOUT, text=True)
        print("=== Jump table 0x0638c3d0 ===")
        vals = []
        for ln in jt.splitlines():
            m = re.match(r"^\s*[0-9a-f]+\s+([0-9a-f ]{35})", ln)
            if m:
                hx = bytes.fromhex(m.group(1).replace(" ", ""))
                for off in range(0, len(hx), 8):
                    if off + 8 <= len(hx):
                        vals.append(struct.unpack_from("<Q", hx, off)[0])
        for i, v in enumerate(vals[:30]):
            print(f"  op {i:2d}: 0x{v:08x}")
        # Dump OP_GETTABLEKS (15), OP_SETTABLEKS (16), OP_CALL (21? let's inspect vals[15..24])
        dump_range(objdump_bin, so_path, "OP_NAMECALL_slow_30e26b0", 0x030e26b0, 0x030e27e0, 80)
        dump_range(objdump_bin, so_path, "luaV_exec_wrap_230c680", 0x0230c680, 0x0230c760, 60)
        if len(vals) > 16 and vals[15] > 0x1000000:
            dump_range(objdump_bin, so_path, f"op15_0x{vals[15]:x}", vals[15], vals[15] + 0x200, 95)
        if len(vals) > 17 and vals[16] > 0x1000000:
            dump_range(objdump_bin, so_path, f"op16_0x{vals[16]:x}", vals[16], vals[16] + 0x200, 95)
        # Find Script / LocalScript / Bytecode string xrefs
        raw = open(so_path, "rb").read()
        for needle in [b"OnInvoke\x00", b"Source\x00", b"Bytecode\x00", b"LocalScript\x00"]:
            idx = raw.find(needle)
            print(f"STR {needle!r}: {hex(idx) if idx >= 0 else None}")

if __name__ == "__main__":
    main()
