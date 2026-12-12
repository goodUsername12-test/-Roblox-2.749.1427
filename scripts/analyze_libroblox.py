#!/usr/bin/env python3
import re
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

def dump_range(objdump_bin: str, so_path: str, title: str, start: int, stop: int, max_lines: int = 65) -> None:
    print(f"=== {title} (0x{start:x}..0x{stop:x}) ===")
    out = subprocess.check_output(
        [objdump_bin, "-d", f"--start-address=0x{start:x}", f"--stop-address=0x{stop:x}", so_path],
        stderr=subprocess.STDOUT, text=True)
    lines = [ln for ln in out.splitlines() if ln.startswith(" ")]
    for ln in lines[:max_lines]:
        print(ln)

def find_xrefs(raw: bytes, text_start: int, text_end: int, needles: list[bytes]) -> None:
    targets = {}
    for s in needles:
        pos, hits = 0, []
        while len(hits) < 3:
            idx = raw.find(s, pos)
            if idx < 0: break
            hits.append(idx); pos = idx + 1
        targets[s.decode('ascii', 'replace')] = hits
    page_map = {}
    for name, offs in targets.items():
        for off in offs:
            page_map.setdefault(off & ~0xFFF, []).append((name, off))
    found = {k: [] for k in targets}
    for pc in range(text_start, text_end - 8, 4):
        insn = struct.unpack_from("<I", raw, pc)[0]
        if (insn & 0x9F000000) == 0x90000000:
            rd = insn & 0x1F
            imm = (((insn >> 5) & 0x7FFFF) << 2) | ((insn >> 29) & 0x3)
            if imm & 0x100000: imm -= 0x200000
            page = (pc & ~0xFFF) + (imm << 12)
            if page in page_map:
                nxt = struct.unpack_from("<I", raw, pc + 4)[0]
                if (nxt & 0xFFC00000) == 0x91000000 and ((nxt >> 5) & 0x1F) == rd:
                    addr = page + ((nxt >> 10) & 0xFFF)
                    for name, off in page_map[page]:
                        if addr == off and len(found[name]) < 8:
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
        (0x021af3d0, "sub\tsp, sp"),
    ]
    if not all(check_first_insn(objdump_bin, so_path, va, sub) for va, sub in checks):
        sys.exit(1)

    if "--find-compiler" in sys.argv[3:]:
        raw = open(so_path, "rb").read()
        # 1. RELA relocations for Luau VM jump table 0x0638c3d0..0x0638c670
        readelf_bin = objdump_bin.replace("llvm-objdump", "llvm-readelf")
        rel_out = subprocess.check_output([readelf_bin, "-r", so_path], stderr=subprocess.STDOUT, text=True)
        jt = {}
        for ln in rel_out.splitlines():
            m = re.match(r"^\s*([0-9a-fA-F]+)\s+\S+\s+\S+\s+([0-9a-fA-F]+)?\s*(?:\+\s*)?(0x[0-9a-fA-F]+|[0-9a-fA-F]+)?", ln)
            if not m:
                continue
            off = int(m.group(1), 16)
            if 0x0638c3d0 <= off < 0x0638c670 and (off - 0x0638c3d0) % 8 == 0:
                idx = (off - 0x0638c3d0) // 8
                # R_AARCH64_RELATIVE addend at end of line
                m2 = re.search(r"(?:^|\s)([0-9a-fA-F]{6,10})\s*$", ln)
                if m2:
                    jt[idx] = int(m2.group(1), 16)
        print("=== Luau opcode jump table (RELA) ===")
        for idx in sorted(jt):
            if idx <= 30 or idx >= 60:
                print(f"  op {idx:2d}: 0x{jt[idx]:08x}")

        dump_range(objdump_bin, so_path, "OP_CALL_cont_30e27c0", 0x030e27c0, 0x030e2920, 75)
        if 15 in jt:
            dump_range(objdump_bin, so_path, f"op15_0x{jt[15]:x}", jt[15], jt[15] + 0x160, 65)
        if 16 in jt:
            dump_range(objdump_bin, so_path, f"op16_0x{jt[16]:x}", jt[16], jt[16] + 0x160, 65)
        dump_range(objdump_bin, so_path, "luaE_newthread_2303cd4", 0x02303cd4, 0x02303ea0, 85)
        dump_range(objdump_bin, so_path, "safeenv_230def8", 0x0230def8, 0x0230df80, 35)
        dump_range(objdump_bin, so_path, "setinfo_2397864", 0x02397864, 0x02397a00, 60)
        dump_range(objdump_bin, so_path, "Source_2318580", 0x02318580, 0x02318700, 65)
        dump_range(objdump_bin, so_path, "OnInvoke_1ca3110", 0x01ca3110, 0x01ca3250, 55)
        dump_range(objdump_bin, so_path, "OnInvoke_1cc4f30", 0x01cc4f30, 0x01cc5070, 55)
        find_xrefs(raw, 0x01b7a000, 0x03200000, [
            b"OnClientInvoke\x00", b"OnServerInvoke\x00", b"ProtectedString\x00",
            b"safeenv\x00", b"SetFFlag\x00", b"setfflag\x00",
        ])

if __name__ == "__main__":
    main()
