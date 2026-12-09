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

def dump_range(objdump_bin: str, so_path: str, title: str, start: int, stop: int, max_lines: int = 550) -> None:
    print(f"=== {title} (0x{start:x}..0x{stop:x}) ===")
    out = subprocess.check_output(
        [objdump_bin, "-d", f"--start-address=0x{start:x}", f"--stop-address=0x{stop:x}", so_path],
        stderr=subprocess.STDOUT, text=True)
    lines = [ln for ln in out.splitlines() if ln.startswith(" ")]
    for ln in lines[:max_lines]:
        print(ln)

def scan_strings_and_xrefs(so_path: str) -> None:
    with open(so_path, "rb") as f:
        data = f.read()
    e_shoff = struct.unpack_from("<Q", data, 0x28)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 0x3a)
    shstr_off = struct.unpack_from("<Q", data, e_shoff + e_shstrndx * e_shentsize + 0x18)[0]
    shstr_sz = struct.unpack_from("<Q", data, e_shoff + e_shstrndx * e_shentsize + 0x20)[0]
    shstr = data[shstr_off:shstr_off + shstr_sz]
    sections = []
    text_va = text_off = text_sz = 0
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh_name, _, _, sh_addr, sh_offset, sh_size = struct.unpack_from("<IIQQQQ", data, off)
        name = shstr[sh_name:].split(b"\x00", 1)[0].decode("ascii", "replace")
        if sh_addr and sh_size:
            sections.append((sh_offset, sh_offset + sh_size, sh_addr - sh_offset))
        if name == ".text":
            text_va, text_off, text_sz = sh_addr, sh_offset, sh_size

    def off_to_va(foff: int) -> int:
        for s, e, delta in sections:
            if s <= foff < e:
                return foff + delta
        return foff

    targets = [
        b"getupvalue\x00", b"setupvalue\x00", b"getlocal\x00", b"setlocal\x00",
        b"getinfo\x00", b"traceback\x00", b"getfenv\x00", b"setfenv\x00",
        b"getmetatable\x00", b"setmetatable\x00", b"rawget\x00", b"rawset\x00",
        b"xpcall\x00", b"collectgarbage\x00", b"RBXScriptConnection\x00",
        b"RBXScriptSignal\x00", b"GetScriptBytecode\x00",
    ]
    need_vas = {}
    print("=== String VAs ===")
    for t in targets:
        pos = 0
        hits = []
        while True:
            idx = data.find(t, pos)
            if idx < 0:
                break
            if idx == 0 or data[idx - 1] == 0:
                hits.append(off_to_va(idx))
            pos = idx + 1
        label = t[:-1].decode("ascii")
        print(f"  {label}: {[hex(x) for x in hits[:4]]}")
        for h in hits[:3]:
            need_vas.setdefault(h, label)

    if not text_sz:
        return
    by_page = {}
    for va, label in need_vas.items():
        by_page.setdefault(va & ~0xfff, []).append((va, label))

    print("=== ADRP+ADD XREFs ===")
    insns = memoryview(data)[text_off:text_off + text_sz].cast("I")
    shown = 0
    for idx in range(len(insns) - 1):
        w0 = insns[idx]
        if (w0 & 0x9f000000) != 0x90000000:
            continue
        rd = w0 & 0x1f
        immhi = (w0 >> 5) & 0x7ffff
        immlo = (w0 >> 29) & 0x3
        imm = (immhi << 2) | immlo
        if imm & 0x100000:
            imm -= 0x200000
        pc = text_va + idx * 4
        page = (pc & ~0xfff) + (imm << 12)
        if page not in by_page:
            continue
        for k in range(1, 5):
            if idx + k >= len(insns):
                break
            w1 = insns[idx + k]
            if (w1 & 0xffc00000) == 0x91000000 and ((w1 >> 5) & 0x1f) == rd:
                imm12 = (w1 >> 10) & 0xfff
                target = page + imm12
                for va, label in by_page[page]:
                    if va == target:
                        print(f"  {label} @ 0x{va:x} <- xref 0x{pc:x}")
                        shown += 1
                        if shown >= 120:
                            return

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
    ]
    if not all(check_first_insn(objdump_bin, so_path, va, sub) for va, sub in checks):
        sys.exit(1)

    if "--find-compiler" in sys.argv[3:]:
        dump_range(objdump_bin, so_path, "worker_proto_alloc_0x030dc210", 0x030dc210, 0x030dc268, 40)
        dump_range(objdump_bin, so_path, "proto_body_rest_0x030dd3e4", 0x030dd3e4, 0x030ddb94, 520)
        scan_strings_and_xrefs(so_path)

if __name__ == "__main__":
    main()
