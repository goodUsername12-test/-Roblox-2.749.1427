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

def dump_range(objdump_bin: str, so_path: str, title: str, start: int, stop: int, max_lines: int = 80) -> None:
    print(f"=== {title} (0x{start:x}..0x{stop:x}) ===")
    out = subprocess.check_output(
        [objdump_bin, "-d", f"--start-address=0x{start:x}", f"--stop-address=0x{stop:x}", so_path],
        stderr=subprocess.STDOUT, text=True)
    lines = [ln for ln in out.splitlines() if ln.startswith(" ")]
    for ln in lines[:max_lines]:
        print(ln)

def find_elf_sections(data: bytes):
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
    return secs

def scan_xrefs(data: bytes, secs: dict, needles: list[bytes]):
    ro_va, ro_off, ro_sz = secs[".rodata"]
    ro = data[ro_off : ro_off + ro_sz]
    tx_va, tx_off, tx_sz = secs[".text"]
    tx = data[tx_off : tx_off + tx_sz]
    str_hits = {}
    targets = set()
    for nd in needles:
        hits = []
        pos = 0
        while True:
            idx = ro.find(nd, pos)
            if idx < 0:
                break
            hits.append(ro_va + idx)
            pos = idx + 1
        str_hits[nd] = hits[:3]
        for h in hits[:3]:
            targets.add(h)
    pages = {t & ~0xFFF for t in targets}
    res = {t: [] for t in targets}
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
                if idx - a_idx <= 24:
                    sh = (insn >> 22) & 1
                    imm12 = (insn >> 10) & 0xFFF
                    val = page + (imm12 << (12 if sh else 0))
                    if val in res and len(res[val]) < 3:
                        res[val].append(pc)
    return str_hits, res

def read_ro_str(data: bytes, secs: dict, va: int) -> str:
    ro_va, ro_off, ro_sz = secs[".rodata"]
    if ro_va <= va < ro_va + ro_sz:
        o = ro_off + (va - ro_va)
        end = data.find(b"\x00", o, o + 120)
        return data[o:end].decode("utf-8", errors="replace")
    return "<out>"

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
        data = open(so_path, "rb").read()
        secs = find_elf_sections(data)
        print("0x030dc03c:", repr(read_ro_str(data, secs, 0x030dc03c)))
        print("0x0029e276:", repr(read_ro_str(data, secs, 0x0029e276)))
        needles = [
            b"Expected 'end'\x00",
            b"unfinished string\x00",
            b"Expected identifier",
            b"bytecode version",
            b"Bytecode version mismatch",
            b"RSB1",
            b"loadstring() is not available",
            b"nSluf\x00",
            b"getinfo\x00",
            b"getupvalue\x00",
        ]
        shits, xrefs = scan_xrefs(data, secs, needles)
        for nd, addrs in shits.items():
            lbl = nd.decode("ascii", errors="replace").rstrip("\x00")
            print(f"STR '{lbl}': {[hex(a) for a in addrs]} -> xrefs={[ [hex(x) for x in xrefs.get(a,[])] for a in addrs ]}")
        dump_range(objdump_bin, so_path, "loadstring_2_0x040e5980", 0x040e5980, 0x040e5b40, 65)
        dump_range(objdump_bin, so_path, "luau_load_raw_2_0x02306680", 0x02306680, 0x02306b20, 120)
        dump_range(objdump_bin, so_path, "luau_load_raw_3_0x02306b20", 0x02306b20, 0x02306f00, 100)

if __name__ == "__main__":
    main()
