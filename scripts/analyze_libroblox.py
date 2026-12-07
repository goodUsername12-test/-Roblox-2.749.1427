#!/usr/bin/env python3
import struct
import subprocess
import sys

def objdump_range(objdump_bin: str, so_path: str, start: int, stop: int, max_lines: int = 120) -> str:
    try:
        out = subprocess.check_output(
            [objdump_bin, "-d", f"--start-address=0x{start:x}", f"--stop-address=0x{stop:x}", so_path],
            stderr=subprocess.STDOUT, text=True)
        lines = [ln for ln in out.splitlines() if ln.startswith(" ") or ln.strip().startswith("0")]
        return "\n".join(lines[:max_lines])
    except Exception as e:
        return f"ERROR: {e}"

def dump_vtable(so_path: str, vaddr_start: int, count: int) -> str:
    # Map vaddr via readelf PT_LOAD or fallback to offset == vaddr for .data.rel.ro check via llvm-readelf
    # For libroblox.so: .data.rel.ro VA=0x62a8740, Off=0x62a4740 (delta = 0x4000)
    off = vaddr_start - 0x4000
    out = []
    with open(so_path, "rb") as f:
        f.seek(off)
        data = f.read(count * 8)
    for i in range(0, len(data), 8):
        if i + 8 > len(data):
            break
        val = struct.unpack("<Q", data[i:i+8])[0]
        out.append(f"  +0x{i:02x} (VA 0x{vaddr_start + i:08x}): 0x{val:016x}")
    return "\n".join(out)

def main():
    so_path, objdump_bin = sys.argv[1], sys.argv[2]
    print("=== VTABLE 0x064c59c0 (16 qwords) ===")
    print(dump_vtable(so_path, 0x064c59c0, 16))
    targets = [
        ("WaitingHybridScriptsJob_step_0x02426768", 0x02426768, 0x02426b00, 110),
        ("ScriptContext_openState_0x023035c4", 0x023035c4, 0x02303920, 110),
        ("get_sec_ctx_0x02313b30", 0x02313b30, 0x02313c40, 70),
        ("cap_compute_0x040aaa0c", 0x040aaa0c, 0x040aac00, 80),
        ("fn_0x0230598c", 0x0230598c, 0x02305b00, 50),
        ("fn_0x02308c40", 0x02308c40, 0x02308d40, 40),
        ("ScriptContextFromState_0x02305970", 0x02305970, 0x02305990, 15),
        ("lua_newthread_0x02303cd4", 0x02303cd4, 0x02303da0, 40),
        ("luau_load_raw_0x023064a4", 0x023064a4, 0x02306560, 40),
        ("lua_pcall_0x0236ff84", 0x0236ff84, 0x02370080, 50),
        ("lua_setfield_0x022257c8", 0x022257c8, 0x022258b0, 40),
        ("nativePassInputBatch_0x02a0d228", 0x02a0d228, 0x02a0d380, 75),
    ]
    for name, s, e, ml in targets:
        print(f"=== {name} ===")
        print(objdump_range(objdump_bin, so_path, s, e, ml))

if __name__ == "__main__":
    main()
