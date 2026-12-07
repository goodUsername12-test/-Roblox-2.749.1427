#!/usr/bin/env python3
"""Extract lua_pushboolean, WaitingHybridScriptsJob::step ScriptContext->lua_State chain, and printidentity."""

import struct
import subprocess
import sys


def objdump_range(objdump_bin: str, so_path: str, start: int, stop: int, max_lines: int = 80) -> str:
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
        ("lua_pushnil_bool_0x02227cc4", 0x02227cc4, 0x02227dc0, 50),
        ("WaitingHybrid_step_body_0x02426830", 0x02426830, 0x02426b20, 95),
        ("ScriptContext_getState_0x02303600", 0x023035a0, 0x02303668, 35),
    ]
    for title, s, e, ml in targets:
        print(f"=== {title} ===")
        print(objdump_range(objdump_bin, so_path, s, e, ml))

    with open(so_path, "rb") as f:
        data = f.read()

    # Find "Current identity is" or "printidentity" in binary and scan ADRP+ADD up to 32 insns
    e_shoff = struct.unpack_from("<Q", data, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 58)
    shstr_off = struct.unpack_from("<Q", data, e_shoff + e_shstrndx * e_shentsize + 24)[0]
    shstr_sz = struct.unpack_from("<Q", data, e_shoff + e_shstrndx * e_shentsize + 32)[0]
    shstr = data[shstr_off : shstr_off + shstr_sz]
    secs = {}
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh_name, _, _, sh_addr, sh_offset, sh_size = struct.unpack_from("<IIQQQQ", data, off)
        end = shstr.find(b"\x00", sh_name)
        secs[shstr[sh_name:end].decode("ascii", errors="replace")] = (sh_addr, sh_offset, sh_size)

    ro_va, ro_off, ro_sz = secs[".rodata"]
    ro = data[ro_off : ro_off + ro_sz]
    needles = [b"Current identity is", b"printidentity\x00"]
    vas = {}
    for nd in needles:
        pos = 0
        hits = []
        while True:
            idx = ro.find(nd, pos)
            if idx < 0:
                break
            hits.append(ro_va + idx)
            pos = idx + 1
        vas[nd.decode("ascii", errors="replace")] = hits[:4]
        print("RODATA", nd, [hex(x) for x in hits[:4]])

    # Also scan .text for ADRP+ADD to any hit
    tx_va, tx_off, tx_sz = secs[".text"]
    tx = data[tx_off : tx_off + tx_sz]
    target_set = {v for lst in vas.values() for v in lst}
    pages = {v & ~0xFFF for v in target_set}
    adrp_map = {}
    for idx in range(len(tx) // 4):
        insn = struct.unpack_from("<I", tx, idx * 4)[0]
        pc = tx_va + idx * 4
        if (insn & 0x9F000000) == 0x90000000:
            rd = insn & 0x1F
            imm = (((insn >> 5) & 0x7FFFF) << 2) | ((insn >> 29) & 3)
            if imm & (1 << 20):
                imm -= 1 << 21
            page = (pc & ~0xFFF) + (imm << 12)
            if page in pages:
                adrp_map[rd] = (idx, page)
        elif (insn & 0xFF800000) == 0x91000000:
            rn = (insn >> 5) & 0x1F
            if rn in adrp_map:
                a_idx, page = adrp_map[rn]
                if idx - a_idx <= 32:
                    sh = (insn >> 22) & 1
                    imm12 = (insn >> 10) & 0xFFF
                    val = page + (imm12 << (12 if sh else 0))
                    if val in target_set:
                        print(f"=== XREF 0x{val:x} @ 0x{pc:x} ===")
                        print(objdump_range(objdump_bin, so_path, max(tx_va, pc - 0x40), pc + 0x90, 45))


if __name__ == "__main__":
    main()
