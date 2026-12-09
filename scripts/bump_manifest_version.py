#!/usr/bin/env python3
"""Patch android:versionCode in a binary AndroidManifest.xml inside an APK."""
from __future__ import annotations
import struct
import sys
import tempfile
import zipfile
from pathlib import Path

TYPE_STRING_POOL = 0x0001
TYPE_XML = 0x0003
TYPE_RESOURCE_MAP = 0x0180
TYPE_START_ELEMENT = 0x0102
UTF8_FLAG = 0x00000100

def u16(b: bytearray, off: int) -> int:
    return struct.unpack_from("<H", b, off)[0]

def u32(b: bytearray, off: int) -> int:
    return struct.unpack_from("<I", b, off)[0]

def string_pool(blob: bytearray, pos: int):
    if pos + 28 > len(blob) or u16(blob, pos) != TYPE_STRING_POOL:
        raise ValueError("manifest string pool is missing")
    header_size = u16(blob, pos + 2)
    chunk_size = u32(blob, pos + 4)
    count = u32(blob, pos + 8)
    flags = u32(blob, pos + 16)
    strings_off = u32(blob, pos + 20)
    offsets = [u32(blob, pos + header_size + i * 4) for i in range(count)]
    out = []
    for rel in offsets:
        p = pos + strings_off + rel
        if flags & UTF8_FLAG:
            n1 = blob[p]
            p += 1 + (1 if n1 & 0x80 else 0)
            n2 = blob[p]
            p += 1 + (1 if n2 & 0x80 else 0)
            raw = bytearray()
            while p < len(blob) and blob[p] != 0:
                raw.append(blob[p])
                p += 1
            out.append(raw.decode("utf-8", errors="replace"))
        else:
            n = u16(blob, p)
            p += 2 + (2 if n & 0x8000 else 0)
            raw = bytes(blob[p:p + n * 2])
            out.append(raw.decode("utf-16le", errors="replace"))
    return out, pos + chunk_size

def patch_manifest(blob: bytearray, version: int) -> bool:
    pos = 0
    if len(blob) >= 8 and u16(blob, 0) == TYPE_XML:
        pos = u16(blob, 2)
    strings, pos = string_pool(blob, pos)
    resource_ids = {}
    while pos + 8 <= len(blob):
        typ = u16(blob, pos)
        header = u16(blob, pos + 2)
        size = u32(blob, pos + 4)
        if size < header or pos + size > len(blob):
            raise ValueError(f"invalid manifest chunk at 0x{pos:x}")
        if typ == TYPE_RESOURCE_MAP:
            for i in range((size - header) // 4):
                resource_ids[i] = u32(blob, pos + header + i * 4)
        elif typ == TYPE_START_ELEMENT:
            attr_start = u16(blob, pos + 24)
            attr_size = u16(blob, pos + 26)
            attr_count = u16(blob, pos + 28)
            attrs = pos + header + attr_start
            if attr_size < 20:
                raise ValueError("invalid attribute size")
            for i in range(attr_count):
                a = attrs + i * attr_size
                if a + 20 > pos + size:
                    raise ValueError("truncated manifest attribute")
                name_idx = u32(blob, a + 4)
                name = strings[name_idx] if name_idx < len(strings) else ""
                if name == "versionCode" or resource_ids.get(name_idx) == 0x0101021B:
                    struct.pack_into("<I", blob, a + 8, 0xFFFFFFFF)
                    struct.pack_into("<HBBI", blob, a + 12, 8, 0, 0x10, version)
                    return True
        pos += size
    return False

def main() -> int:
    if len(sys.argv) != 3:
        print(f"usage: {sys.argv[0]} APK VERSION_CODE", file=sys.stderr)
        return 2
    apk = Path(sys.argv[1])
    version = int(sys.argv[2])
    if version <= 0 or version > 0x7FFFFFFF:
        raise ValueError("version code out of range")
    with zipfile.ZipFile(apk, "r") as zin:
        items = [(i, zin.read(i.filename)) for i in zin.infolist()]
    found = False
    output = []
    for info, data in items:
        if info.filename == "AndroidManifest.xml":
            buf = bytearray(data)
            found = patch_manifest(buf, version)
            if not found:
                raise ValueError("android:versionCode attribute not found")
            data = bytes(buf)
        output.append((info, data))
    if not found:
        raise ValueError("AndroidManifest.xml not found")
    with tempfile.NamedTemporaryFile(dir=apk.parent, suffix=".apk", delete=False) as tmp:
        tmp_path = Path(tmp.name)
    try:
        with zipfile.ZipFile(tmp_path, "w") as zout:
            for info, data in output:
                zout.writestr(info, data)
        tmp_path.replace(apk)
    finally:
        tmp_path.unlink(missing_ok=True)
    print(f"patched AndroidManifest.xml versionCode={version}")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
