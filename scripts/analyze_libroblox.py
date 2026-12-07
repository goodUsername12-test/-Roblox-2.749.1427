#!/usr/bin/env python3
"""Final verification pass: WaitingHybridScriptsJob::step, lua_pushboolean, ExtraSpace identity/capabilities."""

import subprocess
import sys


def objdump_range(objdump_bin: str, so_path: str, start: int, stop: int, max_lines: int = 75) -> str:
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
        ("WaitingHybrid_v7_0x040e7614", 0x040e75a0, 0x040e7820, 95),
        ("WaitingHybrid_v9_0x02426768", 0x02426768, 0x02426880, 50),
        ("ExtraSpace_script_0x0222f2a0", 0x0222f2a0, 0x0222f350, 40),
        ("lua_pushbool_nil_0x02227c40", 0x02227c00, 0x02227d40, 65),
        ("lua_rawget_set_0x022264a0", 0x022264a0, 0x022265b8, 55),
        ("ScriptContext_openState_0x023035c4", 0x023035c4, 0x02303780, 65),
        ("Identity_check_0x040aaa54", 0x040aaa54, 0x040aac40, 80),
    ]
    for title, s, e, ml in targets:
        print(f"=== {title} ===")
        print(objdump_range(objdump_bin, so_path, s, e, ml))


if __name__ == "__main__":
    main()
