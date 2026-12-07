#!/usr/bin/env python3
"""Offline ELF64 AArch64 string-xref and disassembly extractor for libroblox.so (2.749.1427)."""

import os
import re
import struct
import subprocess
import sys


def find_elf_sections(data: bytes):
    if len(data) < 64 or data[:4] != b"\x7fELF":
        raise ValueError("Not an ELF file")
    e_shoff = struct.unpack_from("<Q", data, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 58)
    sections = {}
    shstr_off = struct.unpack_from("<Q", data, e_shoff + e_shstrndx * e_shentsize + 24)[0]
    shstr_sz = struct.unpack_from("<Q", data, e_shoff + e_shstrndx * e_shentsize + 32)[0]
    shstr = data[shstr_off : shstr_off + shstr_sz]
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size = struct.unpack_from(
            "<IIQQQQ", data, off
        )
        end = shstr.find(b"\x00", sh_name)
        name = shstr[sh_name:end].decode("ascii", errors="replace")
        sections[name] = (sh_addr, sh_offset, sh_size)
    return sections


def find_string_vaddr(data: bytes, sections: dict, needle: bytes):
    hits = []
    for sname in (".rodata", ".data.rel.ro", ".data"):
        if sname not in sections:
            continue
        vaddr, foff, sz = sections[sname]
        chunk = data[foff : foff + sz]
        start = 0
        while True:
            idx = chunk.find(needle, start)
            if idx < 0:
                break
            # Require NUL-terminated match or exact prefix
            if idx + len(needle) <= len(chunk):
                hits.append(vaddr + idx)
            start = idx + 1
    return hits


def scan_adrp_add_xrefs(data: bytes, text_vaddr: int, text_off: int, text_sz: int, targets: set):
    """Find ADRP+ADD pairs in AArch64 .text pointing to exact target VAs."""
    results = {t: [] for t in targets}
    if not targets:
        return results
    target_pages = {t & ~0xFFF for t in targets}
    chunk = data[text_off : text_off + text_sz]
    n = len(chunk) // 4
    # Track last ADRP per register (0..30) within a 12-instruction window
    last_adrp = {}
    for idx in range(n):
        insn = struct.unpack_from("<I", chunk, idx * 4)[0]
        pc = text_vaddr + idx * 4
        # ADRP: op=1 (bit31), bits[28:24]=10000 -> mask 0x9F000000 == 0x90000000
        if (insn & 0x9F000000) == 0x90000000:
            rd = insn & 0x1F
            immlo = (insn >> 29) & 0x3
            immhi = (insn >> 5) & 0x7FFFF
            imm = (immhi << 2) | immlo
            if imm & (1 << 20):
                imm -= 1 << 21
            page = (pc & ~0xFFF) + (imm << 12)
            if page in target_pages:
                last_adrp[rd] = (idx, page)
        # ADD (immediate, 64-bit, no shift or lsl #12=0): bits[31:22]=1001000100 -> mask 0xFFC00000 == 0x91000000
        elif (insn & 0xFF800000) == 0x91000000:
            rd = insn & 0x1F
            rn = (insn >> 5) & 0x1F
            sh = (insn >> 22) & 0x1
            imm12 = (insn >> 10) & 0xFFF
            if rn in last_adrp:
                a_idx, page = last_adrp[rn]
                if idx - a_idx <= 12:
                    val = page + (imm12 << (12 if sh else 0))
                    if val in results:
                        results[val].append(pc)
                if rd == rn:
                    del last_adrp[rn]
        # ADR: bits[31:24] op=0, 10000 -> mask 0x9F000000 == 0x10000000
        elif (insn & 0x9F000000) == 0x10000000:
            immlo = (insn >> 29) & 0x3
            immhi = (insn >> 5) & 0x7FFFF
            imm = (immhi << 2) | immlo
            if imm & (1 << 20):
                imm -= 1 << 21
            val = pc + imm
            if val in results:
                results[val].append(pc)
    return results


def objdump_range(objdump_bin: str, so_path: str, start: int, stop: int) -> str:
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
        lines = [ln for ln in out.splitlines() if ":" in ln]
        return "\n".join(lines[-80:])
    except Exception as exc:
        return f"<objdump error: {exc}>"


def main():
    if len(sys.argv) < 3:
        print("Usage: analyze_libroblox.py <libroblox.so> <llvm-objdump>", file=sys.stderr)
        sys.exit(1)
    so_path = sys.argv[1]
    objdump_bin = sys.argv[2]

    with open(so_path, "rb") as f:
        data = f.read()

    sections = find_elf_sections(data)
    text_vaddr, text_off, text_sz = sections[".text"]
    print(f"ELF .text=0x{text_vaddr:x}..0x{text_vaddr + text_sz:x} size=0x{text_sz:x}")

    needles = [
        b"printidentity\x00",
        b"Execute script in new thread, name: %s, identity: %u\x00",
        b"TaskSchedulerJobInGameThreads\x00",
        b"WaitingHybridScriptsJob\x00",
        b"newcclosure\x00",
        b"xpcall\x00",
        b"pcall\x00",
        b"getfenv\x00",
        b"setfenv\x00",
        b"loadstring\x00",
    ]
    str_map = {}
    targets = set()
    for nd in needles:
        hits = find_string_vaddr(data, sections, nd)
        label = nd[:-1].decode("ascii", errors="replace")
        str_map[label] = hits[:4]
        for h in hits[:4]:
            targets.add(h)
        print(f"STR '{label}': {[hex(x) for x in hits[:4]]}")

    xrefs = scan_adrp_add_xrefs(data, text_vaddr, text_off, text_sz, targets)
    for label, addrs in str_map.items():
        for a in addrs:
            xs = xrefs.get(a, [])
            if xs:
                print(f"XREF '{label}' (0x{a:x}): {[hex(x) for x in xs[:6]]}")
                for x in xs[:2]:
                    print(f"--- disasm around xref 0x{x:x} ({label}) ---")
                    print(objdump_range(objdump_bin, so_path, max(text_vaddr, x - 0x60), x + 0xC0))

    fixed_funcs = [
        ("cap_check_0x021b63ac", 0x021b63a0, 0x021b64c0),
        ("luau_load_wrap_0x02305ef8", 0x02305ef0, 0x02306060),
        ("lua_getfield_cand_0x02305394", 0x02305390, 0x02305470),
        ("loadstring_helper_0x0230598c", 0x02305970, 0x02305a80),
        ("loadstring_helper_0x02308c40", 0x02308c30, 0x02308d40),
    ]
    for title, s, e in fixed_funcs:
        print(f"--- {title} ---")
        print(objdump_range(objdump_bin, so_path, s, e))


if __name__ == "__main__":
    main()
