#!/usr/bin/env python3
"""Targeted ELF64 AArch64 extractor for remaining Roblox 2.749.1427 Luau/ExtraSpace/TaskScheduler offsets."""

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


def vaddr_to_offset(sections: dict, vaddr: int):
    for _, (sa, fo, sz) in sections.items():
        if sa != 0 and sa <= vaddr < sa + sz:
            return fo + (vaddr - sa)
    return None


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
            hits.append(vaddr + idx)
            start = idx + 1
    return hits


def scan_adrp_add_xrefs(data: bytes, text_vaddr: int, text_off: int, text_sz: int, targets: set):
    results = {t: [] for t in targets}
    if not targets:
        return results
    target_pages = {t & ~0xFFF for t in targets}
    chunk = data[text_off : text_off + text_sz]
    n = len(chunk) // 4
    last_adrp = {}
    for idx in range(n):
        insn = struct.unpack_from("<I", chunk, idx * 4)[0]
        pc = text_vaddr + idx * 4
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


def objdump_range(objdump_bin: str, so_path: str, start: int, stop: int, max_lines: int = 55) -> str:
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
    if len(sys.argv) < 3:
        print("Usage: analyze_libroblox.py <libroblox.so> <llvm-objdump>", file=sys.stderr)
        sys.exit(1)
    so_path = sys.argv[1]
    objdump_bin = sys.argv[2]

    with open(so_path, "rb") as f:
        data = f.read()

    sections = find_elf_sections(data)
    text_vaddr, text_off, text_sz = sections[".text"]
    print(f"ELF .text=0x{text_vaddr:x}..0x{text_vaddr + text_sz:x}")

    needles = [
        b"printidentity\x00",
        b"Execute script in new thread, name: %s, identity: %u\x00",
        b"error in error handling\x00",
        b"TaskSchedulerJobInGameThreads\x00",
    ]
    str_map = {}
    targets = set()
    for nd in needles:
        hits = find_string_vaddr(data, sections, nd)
        label = nd[:-1].decode("ascii", errors="replace")
        str_map[label] = hits[:3]
        for h in hits[:3]:
            targets.add(h)
        print(f"STR '{label}': {[hex(x) for x in hits[:3]]}")

    xrefs = scan_adrp_add_xrefs(data, text_vaddr, text_off, text_sz, targets)
    for label, addrs in str_map.items():
        for a in addrs:
            xs = xrefs.get(a, [])
            if xs:
                print(f"XREF '{label}' (0x{a:x}): {[hex(x) for x in xs[:4]]}")
                for x in xs[:2]:
                    print(f"--- disasm xref 0x{x:x} ({label}) ---")
                    print(objdump_range(objdump_bin, so_path, max(text_vaddr, x - 0x50), x + 0xA0, 50))

    fixed_funcs = [
        ("cap_check_0x021b63ac", 0x021b63ac, 0x021b6480, 40),
        ("luau_load_wrap_0x02305ef8", 0x02305ef8, 0x02306020, 45),
        ("lua_pushcclosurek_0x02226908", 0x02226908, 0x02226a20, 45),
        ("lua_setfield_0x022257c8", 0x022257c8, 0x022258a0, 40),
        ("lua_getfield_0x022265b8", 0x022265b8, 0x02226680, 40),
        ("lua_settop_0x022263d4", 0x022263d4, 0x02226490, 35),
        ("lua_pushstring_0x0222e4e0", 0x0222e4e0, 0x0222e580, 35),
        ("lua_pcall_0x02225f00", 0x02225ef0, 0x02226140, 55),
    ]
    for title, s, e, ml in fixed_funcs:
        print(f"--- {title} ---")
        print(objdump_range(objdump_bin, so_path, s, e, ml))

    # Dump WaitingHybridScriptsJob vtable (0x64c59c0)
    vt_off = vaddr_to_offset(sections, 0x64c59c0)
    if vt_off is not None:
        print("--- WaitingHybridScriptsJob vtable @ 0x64c59c0 ---")
        for slot in range(12):
            ptr = struct.unpack_from("<Q", data, vt_off + slot * 8)[0]
            print(f"  vtable[{slot}] (+0x{slot*8:02x}) = 0x{ptr:x}")
        # Disassemble slot 4 and slot 5 (typical TaskScheduler Job::step)
        for slot in (4, 5, 6):
            ptr = struct.unpack_from("<Q", data, vt_off + slot * 8)[0]
            if text_vaddr <= ptr < text_vaddr + text_sz:
                print(f"--- vtable[{slot}] 0x{ptr:x} ---")
                print(objdump_range(objdump_bin, so_path, ptr, ptr + 0x90, 28))


if __name__ == "__main__":
    main()
