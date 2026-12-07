#!/usr/bin/env python3
import struct
import subprocess
import sys

def find_adrp_add_xrefs(so_path: str, target_va: int):
    # Scan .text (file offset 0x1b7a000..0x62a1f14, VA == file_offset)
    data = open(so_path, "rb").read()
    text_start = 0x1b7a000
    text_end = 0x1b7a000 + 0x4727f14
    hits = []
    # Also check .rodata VA == file_offset (0x23f000..0xc2f8ba)
    target_page = target_va & ~0xFFF
    target_off = target_va & 0xFFF
    words = memoryview(data[text_start:text_end]).cast('I')
    for i in range(len(words) - 1):
        insn = words[i]
        # ADRP: op=1 (bit31=1), bits[28:24]=10000 -> (insn & 0x9F000000) == 0x90000000
        if (insn & 0x9F000000) != 0x90000000:
            continue
        pc = text_start + i * 4
        immhi = (insn >> 5) & 0x7FFFF
        immlo = (insn >> 29) & 0x3
        imm = (immhi << 2) | immlo
        if imm & (1 << 20):
            imm -= (1 << 21)
        page = (pc & ~0xFFF) + (imm << 12)
        if page != target_page:
            continue
        rd = insn & 0x1F
        # Check next 4 insns for ADD Xd, Xn, #imm12
        for k in range(1, 5):
            if i + k >= len(words):
                break
            nxt = words[i + k]
            if (nxt & 0xFFC00000) == 0x91000000:
                rn = (nxt >> 5) & 0x1F
                imm12 = (nxt >> 10) & 0xFFF
                if rn == rd and imm12 == target_off:
                    hits.append(pc)
                    break
    return hits

def objdump_range(objdump_bin: str, so_path: str, start: int, stop: int, max_lines: int = 80) -> str:
    try:
        out = subprocess.check_output(
            [objdump_bin, "-d", f"--start-address=0x{start:x}", f"--stop-address=0x{stop:x}", so_path],
            stderr=subprocess.STDOUT, text=True)
        lines = [ln for ln in out.splitlines() if ln.startswith(" ") or ln.strip().startswith("0")]
        return "\n".join(lines[:max_lines])
    except Exception as e:
        return f"ERROR: {e}"

def main():
    so_path, objdump_bin = sys.argv[1], sys.argv[2]
    data = open(so_path, "rb").read()
    for s in [b"printidentity", b"Current identity is %d", b"attempt to modify a readonly table"]:
        pos = 0
        while True:
            idx = data.find(s, pos)
            if idx < 0:
                break
            if idx < 0x1000000:
                xrefs = find_adrp_add_xrefs(so_path, idx)
                print(f"STR {s!r} @ 0x{idx:x} -> xrefs {[hex(x) for x in xrefs[:5]]}")
                for xr in xrefs[:2]:
                    print(objdump_range(objdump_bin, so_path, max(0x1b7a000, xr - 0x40), xr + 0x90, 50))
            pos = idx + 1

    print("=== fn_0x0207f8d0 ===")
    print(objdump_range(objdump_bin, so_path, 0x0207f8d0, 0x0207fa40, 80))

if __name__ == "__main__":
    main()
