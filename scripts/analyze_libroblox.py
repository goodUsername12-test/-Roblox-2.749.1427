#!/usr/bin/env python3
import subprocess
import sys

def objdump_range(objdump_bin: str, so_path: str, start: int, stop: int, max_lines: int = 140) -> str:
    try:
        out = subprocess.check_output(
            [objdump_bin, "-d", f"--start-address=0x{start:x}", f"--stop-address=0x{stop:x}", so_path],
            stderr=subprocess.STDOUT, text=True)
        lines = [ln for ln in out.splitlines() if ln.startswith(" ") or ln.strip().startswith("0")]
        return "\n".join(lines[:max_lines])
    except Exception as e:
        return f"ERROR: {e}"

def find_string_and_xrefs(so_path: str, needle: bytes) -> str:
    data = open(so_path, "rb").read()
    pos = data.find(needle)
    return f"{needle!r} -> file_off=0x{pos:x}" if pos >= 0 else f"{needle!r} -> NOT FOUND"

def main():
    so_path, objdump_bin = sys.argv[1], sys.argv[2]
    print("=== String checks ===")
    for s in [b"attempt to modify a readonly table", b"Attempt to modify a readonly table", b"SecurityContext", b"WaitingHybridScriptsJob"]:
        print(find_string_and_xrefs(so_path, s))

    targets = [
        ("WaitingHybridScriptsJob_step_tail_0x02427100", 0x02427100, 0x02427340, 120),
        ("WaitingHybridScriptsJob_step_mid_0x02426ce0", 0x02426ce0, 0x02426e20, 80),
        ("IdentityCtor_0x03094d98", 0x03094d98, 0x03094e80, 50),
        ("IdentityIdx_0x022d1924", 0x022d1924, 0x022d19e0, 40),
        ("GetSecCtxTLS_0x021b63a0", 0x021b63a0, 0x021b64c0, 60),
        ("CapMaskFromL_0x0222f2a0", 0x0222f2a0, 0x0222f360, 40),
        ("luaV_settable_0x022258b0", 0x022258b0, 0x02225ad0, 100),
        ("luaH_setstr_0x02224f0c", 0x02224f0c, 0x02225020, 60),
        ("ScriptContext_openState_inner_0x0230378c", 0x0230378c, 0x02303920, 90),
    ]
    for name, s, e, ml in targets:
        print(f"=== {name} ===")
        print(objdump_range(objdump_bin, so_path, s, e, ml))

if __name__ == "__main__":
    main()
