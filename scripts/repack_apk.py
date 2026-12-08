#!/usr/bin/env python3
"""
Repack an extracted Android APK directory into an unsigned APK while:
1. Verifying that required Roblox shader packs are present in assets/.
2. Preserving all ZIP_STORED (uncompressed) entries from the source archive and
   storing resources.arsc, *.so, *.pack, *.zst, *.zip, and media uncompressed so
   Android AssetManager.openFd() and mmap() do not fail.
"""
import os
import sys
import zipfile

FORCE_STORED_EXTS = (
    ".so", ".pack", ".pak", ".zst", ".zip", ".obb",
    ".png", ".jpg", ".jpeg", ".webp", ".gif",
    ".ogg", ".mp3", ".wav", ".aac", ".m4a", ".mp4",
    ".ttf", ".otf", ".woff2",
)


def should_store(rel_path: str, orig_stored: set[str]) -> bool:
    if rel_path == "resources.arsc":
        return True
    if rel_path in orig_stored:
        return True
    if rel_path.startswith("assets/shaders/"):
        return True
    lower = rel_path.lower()
    return lower.endswith(FORCE_STORED_EXTS)


def verify_shader_assets(work_dir: str) -> list[str]:
    shader_hits: list[str] = []
    found_vulkan = False
    found_glsles3 = False
    for dirpath, _, filenames in os.walk(work_dir):
        for fn in filenames:
            full = os.path.join(dirpath, fn)
            rel = os.path.relpath(full, work_dir).replace("\\", "/")
            lower = rel.lower()
            if "shader" in lower or lower.endswith(".pack"):
                shader_hits.append(rel)
            if fn == "shaders_vulkan_mobile.pack":
                found_vulkan = True
            elif fn == "shaders_glsles3.pack":
                found_glsles3 = True
            elif rel.startswith("assets/") and lower.endswith(".zip"):
                try:
                    with zipfile.ZipFile(full, "r") as azf:
                        for name in azf.namelist():
                            if "shaders_vulkan_mobile.pack" in name:
                                found_vulkan = True
                                shader_hits.append(f"{rel}!/{name}")
                            if "shaders_glsles3.pack" in name:
                                found_glsles3 = True
                                shader_hits.append(f"{rel}!/{name}")
                except zipfile.BadZipFile:
                    pass

    print(f"Shader/pack entries found ({len(shader_hits)}):")
    for hit in sorted(shader_hits)[:30]:
        print("  ", hit)

    if not (found_vulkan and found_glsles3):
        assets_dir = os.path.join(work_dir, "assets")
        top_assets = sorted(os.listdir(assets_dir)) if os.path.isdir(assets_dir) else []
        all_assets = []
        if os.path.isdir(assets_dir):
            for dp, _, fns in os.walk(assets_dir):
                for fn in fns:
                    all_assets.append(os.path.relpath(os.path.join(dp, fn), work_dir).replace("\\", "/"))
        all_assets.sort()
        raise RuntimeError(
            "Missing required Roblox shader packs in APK work dir "
            f"(vulkan_mobile={found_vulkan}, glsles3={found_glsles3}). "
            f"Top-level assets/: {top_assets}; sample assets ({len(all_assets)} total): {all_assets[:60]}"
        )
    return sorted(shader_hits)


def repack_apk(source_zip_path: str, work_dir: str, out_apk_path: str, verify_shaders: bool = True) -> None:
    orig_stored: set[str] = set()
    if source_zip_path and os.path.isfile(source_zip_path):
        with zipfile.ZipFile(source_zip_path, "r") as zf:
            for info in zf.infolist():
                if info.compress_type == zipfile.ZIP_STORED:
                    orig_stored.add(info.filename)

    if verify_shaders:
        verify_shader_assets(work_dir)

    entries: list[tuple[str, str]] = []
    for dirpath, _, filenames in os.walk(work_dir):
        for fn in filenames:
            full = os.path.join(dirpath, fn)
            rel = os.path.relpath(full, work_dir).replace("\\", "/")
            entries.append((rel, full))
    entries.sort(key=lambda item: (item[0] != "resources.arsc", item[0]))

    stored_count = 0
    deflated_count = 0
    with zipfile.ZipFile(out_apk_path, "w") as out_zf:
        for rel, full in entries:
            ctype = zipfile.ZIP_STORED if should_store(rel, orig_stored) else zipfile.ZIP_DEFLATED
            zinfo = zipfile.ZipInfo(rel)
            zinfo.compress_type = ctype
            st = os.stat(full)
            zinfo.external_attr = (st.st_mode & 0xFFFF) << 16
            with open(full, "rb") as f:
                data = f.read()
            out_zf.writestr(zinfo, data, compress_type=ctype)
            if ctype == zipfile.ZIP_STORED:
                stored_count += 1
            else:
                deflated_count += 1

    with zipfile.ZipFile(out_apk_path, "r") as chk_zf:
        for info in chk_zf.infolist():
            if info.filename == "resources.arsc" or info.filename.endswith((".so", ".pack")):
                if info.compress_type != zipfile.ZIP_STORED:
                    raise RuntimeError(f"Expected ZIP_STORED for {info.filename}, got {info.compress_type}")

    print(f"Repacked {out_apk_path}: {stored_count} stored, {deflated_count} deflated")


def main() -> None:
    if len(sys.argv) != 4:
        print("Usage: repack_apk.py <source_apk_or_zip> <work_dir> <out_unsigned_apk>", file=sys.stderr)
        sys.exit(2)
    repack_apk(sys.argv[1], sys.argv[2], sys.argv[3], verify_shaders=True)


if __name__ == "__main__":
    main()
