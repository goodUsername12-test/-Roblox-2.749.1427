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

def dump_range(objdump_bin: str, so_path: str, title: str, start: int, stop: int) -> None:
    print(f"=== {title} (0x{start:x}..0x{stop:x}) ===")
    out = subprocess.check_output(
        [objdump_bin, "-d", f"--start-address=0x{start:x}", f"--stop-address=0x{stop:x}", so_path],
        stderr=subprocess.STDOUT, text=True)
    for ln in out.splitlines():
        if ln.startswith(" "):
            print(ln)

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

    if "--dump-compile" in sys.argv[3:]:
        dump_range(objdump_bin, so_path, "compile_0x022672e0", 0x022672e0, 0x022674e0)
        dump_range(objdump_bin, so_path, "ps_dtor_get_0x02159aa0", 0x02159aa0, 0x02159b60)
        dump_range(objdump_bin, so_path, "luau_load_wrap_tail_0x023060a0", 0x023060a0, 0x023062d0)
        dump_range(objdump_bin, so_path, "luau_load_raw_0x023064a4", 0x023064a4, 0x02306560)
        dump_range(objdump_bin, so_path, "sc_openState_inner_0x02303668", 0x02303668, 0x02303860)
        dump_range(objdump_bin, so_path, "waiting_hybrid_step_0x02426768", 0x02426768, 0x024268a0)

if __name__ == "__main__":
    main()
