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

def dump_range(objdump_bin: str, so_path: str, title: str, start: int, stop: int, max_lines: int = 100) -> None:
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

def scan_all_xrefs(data: bytes, secs: dict, targets: list[int]):
    tx_va, tx_off, tx_sz = secs[".text"]
    tx = data[tx_off : tx_off + tx_sz]
    pages = {t & ~0xFFF for t in targets}
    tset = set(targets)
    res = {t: [] for t in targets}
    adrp_map = {}
    for idx in range(len(tx) // 4):
        insn = struct.unpack_from("<I", tx, idx * 4)[0]
        pc = tx_va + idx * 4
        # ADR
        if (insn & 0x9F000000) == 0x10000000:
            imm = (((insn >> 5) & 0x7FFFF) << 2) | ((insn >> 29) & 3)
            if imm & (1 << 20):
                imm -= 1 << 21
            val = pc + imm
            if val in tset and len(res[val]) < 5:
                res[val].append(pc)
        # ADRP
        elif (insn & 0x9F000000) == 0x90000000:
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
                if idx - a_idx <= 64:
                    sh = (insn >> 22) & 1
                    imm12 = (insn >> 10) & 0xFFF
                    val = page + (imm12 << (12 if sh else 0))
                    if val in tset and len(res[val]) < 5:
                        res[val].append(pc)
    return res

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
        dump_range(objdump_bin, so_path, "luau_load_outer_0x023064a4", 0x023064a4, 0x02306560, 50)
        dump_range(objdump_bin, so_path, "luau_load_0x023070a8", 0x023070a8, 0x0230711c, 35)
        dump_range(objdump_bin, so_path, "luau_load_callsite_0x02306824", 0x02306824, 0x02306b20, 120)
        # Also find xrefs to 0x4edd7e ('bytecode version mismatch'), 0x3c0934 ('unable to load'), 0x311789 ('getinfo')
        ro_va, ro_off, ro_sz = secs[".rodata"]
        ro = data[ro_off : ro_off + ro_sz]
        extra = []
        for nd in [b"bytecode version mismatch", b"bytecode version", b":bytecode", b"version mismatch"]:
            pos = 0
            while True:
                idx = ro.find(nd, pos)
                if idx < 0: break
                extra.append((nd.decode("ascii", "replace"), ro_va + idx))
                pos = idx + 1
        tlist = [0x4edd7e, 0x3c0934, 0x47314c, 0x57eb5c, 0x311789] + [va for _, va in extra[:6]]
        xr = scan_all_xrefs(data, secs, tlist)
        print("Extra hits:", [(n, hex(v)) for n, v in extra[:6]])
        for t in tlist:
            print(f"XREF {hex(t)}: {[hex(x) for x in xr.get(t, [])]}")
            for x in xr.get(t, [])[:1]:
                dump_range(objdump_bin, so_path, f"xref_{hex(t)}", max(0x01b7a000, x - 0x70), x + 0x70, 55)

if __name__ == "__main__":
    main()
