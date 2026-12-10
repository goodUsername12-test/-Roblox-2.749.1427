#!/usr/bin/env python3
import struct
import subprocess
import sys

def check_first_insn(objdump_bin: str, so_path: str, va: int, expected_sub: str) -> bool:
    out = subprocess.check_output(
        [objdump_bin, "-d", f"--start-address=0x{va:x}", f"--stop-address=0x{va + 16:x}", so_path],
        stderr=subprocess.STDOUT, text=True)
    ok = expected_sub in out
    print(f"CHECK 0x{va:08x} ({expected_sub}): {'OK' if ok else 'FAIL'}")
    return ok

def dump_range(objdump_bin: str, so_path: str, title: str, start: int, stop: int, max_lines: int = 120) -> None:
    print(f"=== {title} (0x{start:x}..0x{stop:x}) ===")
    out = subprocess.check_output(
        [objdump_bin, "-d", f"--start-address=0x{start:x}", f"--stop-address=0x{stop:x}", so_path],
        stderr=subprocess.STDOUT, text=True)
    lines = [ln for ln in out.splitlines() if ln.startswith(" ")]
    for ln in lines[:max_lines]:
        print(ln)

def find_adrp_add_xrefs(so_path: str, target_strings: list[bytes]) -> dict[str, list[int]]:
    with open(so_path, "rb") as f:
        data = f.read()
    e_shoff = struct.unpack_from("<Q", data, 0x28)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 0x3a)
    shstr_off = struct.unpack_from("<Q", data, e_shoff + e_shstrndx * e_shentsize + 0x18)[0]
    shstr_sz = struct.unpack_from("<Q", data, e_shoff + e_shstrndx * e_shentsize + 0x20)[0]
    shstr = data[shstr_off:shstr_off + shstr_sz]
    sections = []
    text_sec = None
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh_name, _, _, sh_addr, sh_offset, sh_size = struct.unpack_from("<IIQQQQ", data, off)
        name = shstr[sh_name:].split(b"\x00", 1)[0].decode("ascii", "replace")
        if sh_addr and sh_size:
            sections.append((sh_offset, sh_offset + sh_size, sh_addr - sh_offset))
        if name == ".text":
            text_sec = (sh_addr, sh_offset, sh_size)

    def off_to_va(foff: int) -> int:
        for s, e, delta in sections:
            if s <= foff < e:
                return foff + delta
        return foff

    # Map string VAs
    str_vas: dict[int, str] = {}
    page_to_targets: dict[int, list[tuple[int, str]]] = {}
    for t in target_strings:
        pos = 0
        while True:
            idx = data.find(t, pos)
            if idx < 0:
                break
            if idx == 0 or data[idx - 1] == 0:
                va = off_to_va(idx)
                lbl = t[:-1].decode("ascii", "replace")
                str_vas[va] = lbl
                page_to_targets.setdefault(va & ~0xFFF, []).append((va & 0xFFF, lbl))
            pos = idx + 1

    hits: dict[str, list[int]] = {}
    if not text_sec or not page_to_targets:
        return hits

    text_va, text_off, text_sz = text_sec
    text_bytes = data[text_off:text_off + text_sz]
    n_insns = len(text_bytes) // 4
    # Scan for ADRP xd, page followed within 4 insns by ADD xd_or_xm, xd, #imm12
    for idx in range(n_insns - 1):
        insn = struct.unpack_from("<I", text_bytes, idx * 4)[0]
        if (insn & 0x9F000000) != 0x90000000:  # ADRP
            continue
        pc = text_va + idx * 4
        rd = insn & 0x1F
        immlo = (insn >> 29) & 0x3
        immhi = (insn >> 5) & 0x7FFFF
        imm = (immhi << 2) | immlo
        if imm & (1 << 20):
            imm -= (1 << 21)
        page = (pc & ~0xFFF) + (imm << 12)
        cands = page_to_targets.get(page)
        if not cands:
            continue
        for k in range(1, min(6, n_insns - idx)):
            insn2 = struct.unpack_from("<I", text_bytes, (idx + k) * 4)[0]
            if (insn2 & 0xFFC00000) == 0x91000000:  # ADD Xd, Xn, #imm12
                rn = (insn2 >> 5) & 0x1F
                if rn == rd:
                    imm12 = (insn2 >> 10) & 0xFFF
                    for off12, lbl in cands:
                        if imm12 == off12:
                            hits.setdefault(lbl, []).append(pc)
                    break
    return hits

def main():
    so_path, objdump_bin = sys.argv[1], sys.argv[2]
    checks = [
        (0x02426768, "str\td10"),
        (0x023035c4, "stp\tx29, x30"),
        (0x02313b30, "stp\tx29, x30"),
        (0x01d023f4, "stp\tx29, x30"),
        (0x022672e0, "sub\tsp, sp"),
        (0x02159aa0, "stp\tx29, x30"),
        (0x02305ef8, "sub\tsp, sp"),
        (0x022247bc, "stp\tx29, x30"),
        (0x02224f0c, "stp\tx29, x30"),
        (0x02307574, "stp\tx29, x30"),
        (0x02307a90, "stp\tx29, x30"),
        (0x030dcdc4, "and\tw8, w1"),
        (0x030dced0, "sub\tsp, sp"),
        (0x030d79f8, "stp\tx29, x30"),
    ]
    if not all(check_first_insn(objdump_bin, so_path, va, sub) for va, sub in checks):
        sys.exit(1)

    if "--find-compiler" in sys.argv[3:]:
        dump_range(objdump_bin, so_path, "call_inner_0x030e0440", 0x030e0440, 0x030e0660, 120)
        dump_range(objdump_bin, so_path, "growstack_0x0237c0b8", 0x0237c0b8, 0x0237c180, 50)
        dump_range(objdump_bin, so_path, "checkstack_0x02370dc0", 0x02370dc0, 0x02370e80, 50)
        dump_range(objdump_bin, so_path, "printidentity_0x040e526c", 0x040e526c, 0x040e5390, 75)
        dump_range(objdump_bin, so_path, "cap_compute_0x040aaa0c", 0x040aaa0c, 0x040aaae0, 55)
        dump_range(objdump_bin, so_path, "spawn_helper_0x023ab054", 0x023ab054, 0x023ab1c0, 80)
        dump_range(objdump_bin, so_path, "lua_settop_0x02226330", 0x02226330, 0x022263d4, 45)
        hits = find_adrp_add_xrefs(so_path, [
            b"cannot change a protected metatable\x00",
            b"__metatable\x00",
            b"collectgarbage\x00",
            b"invalid option\x00",
            b"Current identity is %d\x00",
        ])
        print("=== ADRP+ADD XREF HITS ===")
        for lbl, pcs in sorted(hits.items()):
            print(f"  {lbl}: {[hex(x) for x in pcs[:6]]}")
            for pc in pcs[:2]:
                start = max(0x01b7a000, pc - 0x60)
                dump_range(objdump_bin, so_path, f"xref_{lbl}_{hex(pc)}", start, pc + 0x100, 90)

if __name__ == "__main__":
    main()
