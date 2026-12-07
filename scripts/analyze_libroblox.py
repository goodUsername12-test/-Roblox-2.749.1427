#!/usr/bin/env python3
"""Extract exact ExtraSpace identity/capabilities offsets, raw luau_load, lua_tolstring/pushboolean, and RELR vtable."""

import subprocess
import sys


def objdump_range(objdump_bin: str, so_path: str, start: int, stop: int, max_lines: int = 65) -> str:
    try:
        out = subprocess.check_output(
            [
                objdump_bin,
                "-d",
                f"--start-address=0x{start:x}",
                f"--stop-address=0x{stop:x}",
                so_path,
            ],
            stderr=subprocess.STDOUT,
            text=True,
        )
        lines = [ln for ln in out.splitlines() if ln.startswith(" ")]
        return "\n".join(lines[:max_lines])
    except Exception as exc:
        return f"<objdump error: {exc}>"


def main():
    so_path = sys.argv[1]
    objdump_bin = sys.argv[2]

    targets = [
        ("cap_compute_0x040aaa0c", 0x040aaa0c, 0x040aaad0, 50),
        ("closure_sec_0x040aa9b0", 0x040aa9b0, 0x040aaa0c, 30),
        ("luau_load_inner_0x02305fa4", 0x02305fa4, 0x02306120, 65),
        ("luaL_checklstring_0x0230c860", 0x0230c860, 0x0230c8e0, 35),
        ("lua_pushnumber_and_bool_0x022277a8", 0x022277a8, 0x02227900, 65),
        ("lua_tolstring_area_0x02227900", 0x02227900, 0x02227d20, 95),
        ("ScriptContext_runScript_0x02301c1c", 0x02301c1c, 0x02301de0, 70),
    ]
    for title, s, e, ml in targets:
        print(f"=== {title} ===")
        print(objdump_range(objdump_bin, so_path, s, e, ml))

    # Decode RELR/RELA for WaitingHybridScriptsJob vtable 0x64c59c0 using llvm-readelf
    llvm_readelf = objdump_bin.replace("llvm-objdump", "llvm-readelf")
    try:
        out = subprocess.check_output([llvm_readelf, "-r", so_path], text=True, stderr=subprocess.STDOUT)
        hits = [ln for ln in out.splitlines() if "064c59" in ln or "064c5a" in ln]
        print("=== llvm-readelf -r 0x64c59xx ===")
        for ln in hits[:20]:
            print(ln)
    except Exception as exc:
        print("llvm-readelf error:", exc)


if __name__ == "__main__":
    main()
