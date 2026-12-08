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

def dump_fn(objdump_bin: str, so_path: str, label: str, va: int, size: int = 0x70) -> str:
    out = subprocess.check_output(
        [objdump_bin, "-d", f"--start-address=0x{va:x}", f"--stop-address=0x{va + size:x}", so_path],
        stderr=subprocess.STDOUT, text=True)
    lines = [ln for ln in out.splitlines() if ln.startswith(" ") or ln.strip().startswith("0")]
    return f"=== {label} @ 0x{va:08x} ===\n" + "\n".join(lines[:28])

def main():
    so_path, objdump_bin = sys.argv[1], sys.argv[2]
    checks = [
        (0x02426768, "str\td10"),
        (0x023035c4, "stp\tx29, x30"),
        (0x02313b30, "stp\tx29, x30"),
        (0x022257c8, "sub\tsp, sp"),
        (0x0236ff84, "sub\tsp, sp"),
        (0x023077ac, "sub\tsp, sp"),
        (0x030d812c, "ldp\tx"),
        (0x02a0d228, "sub\tsp, sp"),
    ]
    all_ok = all(check_first_insn(objdump_bin, so_path, va, sub) for va, sub in checks)

    luau_fns = [
        ("caller_0x0220a7c4", 0x0220a760, 0x90),
        ("luau_compile", 0x01d023f4, 0x60),
        ("lua_gettop", 0x0230dca4, 0x40),
        ("lua_settop", 0x02226330, 0x60),
        ("lua_type", 0x0230e040, 0x50),
        ("lua_tolstring", 0x02226ab8, 0x70),
        ("lua_tonumberx", 0x0230e0c0, 0x60),
        ("lua_toboolean", 0x02226a9c, 0x40),
        ("lua_pushvalue", 0x022269f8, 0x60),
        ("lua_pushlstring", 0x02226c0c, 0x70),
        ("lua_pushcclosurek", 0x02226908, 0x80),
        ("lua_createtable", 0x022263d4, 0x70),
        ("lua_setfield", 0x022257c8, 0x70),
        ("lua_getfield", 0x022265b8, 0x70),
        ("lua_settable", 0x022264a0, 0x70),
        ("lua_remove", 0x0230dd10, 0x50),
        ("lua_index2addr", 0x022261e4, 0x60),
        ("lua_newthread", 0x02303cd4, 0x70),
        ("luaD_pcall", 0x023077ac, 0x70),
        ("f_call", 0x030d812c, 0x40),
        ("get_extraspace", 0x01f678e4, 0x30),
    ]
    report = [dump_fn(objdump_bin, so_path, lbl, va, sz) for lbl, va, sz in luau_fns]
    with open("/tmp/luau_verify.txt", "w") as f:
        f.write("\n".join(report))

    if not all_ok:
        sys.exit(1)

if __name__ == "__main__":
    main()
