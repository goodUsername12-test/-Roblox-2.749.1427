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
        readelf_bin = objdump_bin.replace("llvm-objdump", "llvm-readelf")
        rel_out = subprocess.check_output([readelf_bin, "-r", so_path], stderr=subprocess.STDOUT, text=True)
        print("=== Raw relocs 0638c3d0..0638c670 (first 90) ===")
        cnt = 0
        for ln in rel_out.splitlines():
            if "0638c" in ln or "638c" in ln:
                print(ln.strip())
                cnt += 1
                if cnt >= 90: break
        print("=== Raw relocs 06626f..066270 & 06635b..06635e ===")
        cnt = 0
        for ln in rel_out.splitlines():
            if any(p in ln for p in ("06626f", "066270", "06635b", "06635c", "06635d", "06474e")):
                print(ln.strip())
                cnt += 1
                if cnt >= 60: break

        # Dump OP_GETTABLEKS / OP_SETTABLEKS area (0x30e1c68..0x30e21bc)
        dump_range(objdump_bin, so_path, "luaV_exec_1c68_1f00", 0x030e1c68, 0x030e1f00, 120)
        dump_range(objdump_bin, so_path, "luaV_exec_1f00_21bc", 0x030e1f00, 0x030e21bc, 120)
        # Also dump CallbackDesc vtable methods & ProtectedString / Source getters
        dump_range(objdump_bin, so_path, "prop_1ba2e50", 0x01ba2e50, 0x01ba2fb0, 60)
        dump_range(objdump_bin, so_path, "OnClientInvoke_1d2da40", 0x01d2da40, 0x01d2dbb0, 70)
        # Check FlagDescriptor::set methods around 0x202c5a0 and 0x202a590
        dump_range(objdump_bin, so_path, "setFlag_202a590", 0x0202a590, 0x0202a6a0, 50)
        dump_range(objdump_bin, so_path, "setFlag_202c5a0", 0x0202c5a0, 0x0202c700, 70)

if __name__ == "__main__":
    main()
