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

def find_string_xrefs(so_bytes: bytes, text_start: int, text_end: int, needles: list[bytes]) -> None:
    targets = {}
    for s in needles:
        pos = 0
        hits = []
        while len(hits) < 4:
            idx = so_bytes.find(s, pos)
            if idx < 0:
                break
            hits.append(idx)
            pos = idx + 1
        targets[s.decode('ascii', 'replace')] = hits
    print("=== String offsets ===", {k: [hex(x) for x in v] for k, v in targets.items()})

    page_map = {}
    for name, offs in targets.items():
        for off in offs:
            page_map.setdefault(off & ~0xFFF, []).append((name, off))

    found = {k: [] for k in targets}
    # Scan .text in 4-byte steps for ADRP + ADD/LDR referencing target pages
    for pc in range(text_start, text_end - 8, 4):
        insn = struct.unpack_from("<I", so_bytes, pc)[0]
        if (insn & 0x9F000000) == 0x90000000:  # ADRP
            rd = insn & 0x1F
            immlo = (insn >> 29) & 0x3
            immhi = (insn >> 5) & 0x7FFFF
            imm = (immhi << 2) | immlo
            if imm & 0x100000:
                imm -= 0x200000
            page = (pc & ~0xFFF) + (imm << 12)
            if page in page_map:
                nxt = struct.unpack_from("<I", so_bytes, pc + 4)[0]
                if (nxt & 0xFFC00000) == 0x91000000 and ((nxt >> 5) & 0x1F) == rd:  # ADD imm12
                    addr = page + ((nxt >> 10) & 0xFFF)
                    for name, off in page_map[page]:
                        if addr == off and len(found[name]) < 6:
                            found[name].append(hex(pc))
    for k, v in found.items():
        print(f"XREF {k!r}: {v}")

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
        (0x023248d4, "stp\tx29, x30"),
        (0x030d9c80, "stp\tx29, x30"),
        (0x01f46914, "stp\tx29, x30"),
    ]
    if not all(check_first_insn(objdump_bin, so_path, va, sub) for va, sub in checks):
        sys.exit(1)

    if "--find-compiler" in sys.argv[3:]:
        raw = open(so_path, "rb").read()
        find_string_xrefs(raw, 0x01b7a000, 0x062a0000, [
            b"is not a valid member of",
            b"SimulationRadius",
            b"size_xml",
            b"TaskSchedulerTargetFps",
            b"AddClassFullName",
            b"attempt to yield across",
            b"invalid option",
            b"Scriptable",
            b"setFFlag",
        ])

if __name__ == "__main__":
    main()
