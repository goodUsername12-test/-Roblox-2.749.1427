#!/usr/bin/env python3
import struct
import subprocess
import sys

def objdump_range(objdump_bin: str, so_path: str, start: int, stop: int, max_lines: int = 50) -> str:
    out = subprocess.check_output(
        [objdump_bin, "-d", f"--start-address=0x{start:x}", f"--stop-address=0x{stop:x}", so_path],
        stderr=subprocess.STDOUT, text=True)
    lines = [ln for ln in out.splitlines() if ln.startswith(" ")]
    return "\n".join(lines[:max_lines])

def main():
    so_path, objdump_bin = sys.argv[1], sys.argv[2]
    for name, s, e, ml in [
        ("GlobalStateSlot_getL_0x02303cd4", 0x02303cd4, 0x02303d60, 35),
        ("lua_tonumber_bool_0x02226ef0", 0x02227100, 0x022274a0, 95),
        ("lua_rawgeti_mt_0x02226680", 0x022258a0, 0x02225d00, 95),
        ("lua_setreadonly_area_0x0236f000", 0x0236fc00, 0x0236ff84, 70),
    ]:
        print(f"=== {name} ===")
        print(objdump_range(objdump_bin, so_path, s, e, ml))

    # Find "setreadonly" or "getrawmetatable" or "readonly" error strings if any
    with open(so_path, "rb") as f:
        data = f.read()
    e_shoff = struct.unpack_from("<Q", data, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 58)
    shstr_off = struct.unpack_from("<Q", data, e_shoff + e_shstrndx * e_shentsize + 24)[0]
    shstr_sz = struct.unpack_from("<Q", data, e_shoff + e_shstrndx * e_shentsize + 32)[0]
    shstr = data[shstr_off:shstr_off+shstr_sz]
    secs = {}
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh_name, _, _, sh_addr, sh_offset, sh_size = struct.unpack_from("<IIQQQQ", data, off)
        end = shstr.find(b"\x00", sh_name)
        secs[shstr[sh_name:end].decode("ascii", errors="replace")] = (sh_addr, sh_offset, sh_size)
    ro_va, ro_off, ro_sz = secs[".rodata"]
    ro = data[ro_off:ro_off+ro_sz]
    for s in (b"getmetatable\x00", b"setmetatable\x00", b"setreadonly\x00", b"isfrozen\x00"):
        pos = ro.find(s)
        print("STR", s, hex(ro_va + pos) if pos >= 0 else None)

if __name__ == "__main__":
    main()
