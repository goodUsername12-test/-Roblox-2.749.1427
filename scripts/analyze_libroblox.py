#!/usr/bin/env python3
"""Final targeted extractor for ExtraSpace/identity, lua_pcall, Luau stack helpers, and RELR vtable."""

import struct
import subprocess
import sys


def objdump_range(objdump_bin: str, so_path: str, start: int, stop: int, max_lines: int = 60) -> str:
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
        ("get_sec_ctx_0x021b6380", 0x021b6360, 0x021b63b0, 25),
        ("cap_fail_0x03095148", 0x03095148, 0x03095240, 50),
        ("lua_pcall_0x0236ff84", 0x0236ff84, 0x023700b0, 65),
        ("lua_gettop_0x0230dca4", 0x0230dca4, 0x0230dce0, 20),
        ("lua_pushlstring_0x02226154", 0x02226154, 0x02226250, 50),
        ("lua_stack_helpers_0x022275b8", 0x022275b8, 0x02227820, 95),
        ("loadstring_tail_0x040e4fc0", 0x040e4fc0, 0x040e50e0, 75),
        ("scriptctx_extraspace_0x02305970", 0x02305970, 0x02305a50, 50),
        ("extraspace_bind_0x02308c30", 0x02308c30, 0x02308d40, 55),
    ]
    for title, s, e, ml in targets:
        print(f"=== {title} ===")
        print(objdump_range(objdump_bin, so_path, s, e, ml))

    # Check WaitingHybridScriptsJob vtable relocations via readelf -rW
    try:
        out = subprocess.check_output(["readelf", "-rW", so_path], text=True, stderr=subprocess.STDOUT)
        hits = [ln for ln in out.splitlines() if "00000000064c59" in ln or "064c59" in ln]
        print("=== readelf -rW 0x64c59xx ===")
        for ln in hits[:20]:
            print(ln)
    except Exception as exc:
        print("readelf error:", exc)


if __name__ == "__main__":
    main()
