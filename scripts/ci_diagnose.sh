#!/usr/bin/env bash
set -uo pipefail

export BUILD_TOOLS=$(ls -d "$ANDROID_HOME/build-tools/"* | sort -V | tail -n 1)
LLVM_BIN="$ANDROID_NDK_LATEST_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin"

{
  echo "EPHS-DELTA-DEEP run=$GITHUB_RUN_ID"
  echo '```'
  mkdir -p /tmp/delta_work/unzipped
  curl -fL -o /tmp/delta_work/delta.zip \
    "https://github.com/goodUsername12-test/-Roblox-2.749.1427/releases/download/Roblox/Delta-2.748.1526.zip"
  unzip -q /tmp/delta_work/delta.zip -d /tmp/delta_work/unzipped

  echo "=== Delta all lib/ dirs & sizes ==="
  find /tmp/delta_work/unzipped/lib -type f -exec ls -lh {} + 2>/dev/null || true

  echo "=== Stock all lib/ dirs & sizes ==="
  find apk_work/unzipped/lib -type f -exec ls -lh {} + 2>/dev/null || true

  echo "=== Delta vs Stock DEX count & sizes ==="
  ls -lh /tmp/delta_work/unzipped/classes*.dex apk_work/unzipped/classes*.dex 2>/dev/null || true

  echo "=== Delta DEX loader / System.loadLibrary search ==="
  python3 - <<'PY'
import glob, os, subprocess
dexdump = os.path.join(os.environ["BUILD_TOOLS"], "dexdump")
for label, root in [("DELTA", "/tmp/delta_work/unzipped"), ("STOCK", "apk_work/unzipped")]:
    print(f"--- {label} ---")
    for dex in sorted(glob.glob(f"{root}/classes*.dex")):
        data = open(dex, "rb").read()
        hits = []
        for kw in [b"zstd-jni", b"libephs", b"libdelta", b"delta", b"Delta", b"RobloxApplication", b"trampoline"]:
            if kw in data:
                hits.append(kw.decode(errors="ignore"))
        if hits:
            print(os.path.basename(dex), hits)
PY

  echo "=== dexdump on Delta extra classes.dex (if > stock) or zstd Native.load ==="
  for dex in /tmp/delta_work/unzipped/classes*.dex; do
    if python3 -c 'import sys; d=open(sys.argv[1],"rb").read(); sys.exit(0 if (b"zstd-jni" in d or b"Delta" in d or b"loadLibrary" in d) else 1)' "$dex"; then
      echo "--- $(basename "$dex") ---"
      "$BUILD_TOOLS/dexdump" -d "$dex" 2>/dev/null | grep -B 2 -A 12 -E "Class descriptor.*(zstd|Delta|RobloxApplication|MainActivity)" | head -n 90 || true
    fi
  done

  echo "=== Stock vs Delta Manifest diff ==="
  "$BUILD_TOOLS/aapt2" dump xmltree apk_work/unzipped/AndroidManifest.xml --file AndroidManifest.xml 2>/dev/null > /tmp/m_stock.txt || true
  python3 - <<'PY'
import glob, subprocess, os
bt = os.environ["BUILD_TOOLS"]
# Dump manifest from unzipped binary AndroidManifest via aapt2? aapt2 dump xmltree needs an apk!
PY
  (cd /tmp/delta_work/unzipped && zip -0 -q /tmp/delta_tmp.apk AndroidManifest.xml)
  (cd apk_work/unzipped && zip -0 -q /tmp/stock_tmp.apk AndroidManifest.xml)
  "$BUILD_TOOLS/aapt2" dump xmltree /tmp/stock_tmp.apk --file AndroidManifest.xml > /tmp/m_stock.txt 2>&1 || true
  "$BUILD_TOOLS/aapt2" dump xmltree /tmp/delta_tmp.apk --file AndroidManifest.xml > /tmp/m_delta.txt 2>&1 || true
  diff -u /tmp/m_stock.txt /tmp/m_delta.txt | head -n 90 || true

  echo "=== libroblox.so relocs check for 0x64c5a08 and eglSwapBuffers ==="
  "$LLVM_BIN/llvm-readelf" --relocs apk_work/unzipped/lib/arm64-v8a/libroblox.so 2>/dev/null | grep -E "64c5a08|67fc338|eglSwapBuffers" | head -n 30 || true
  echo "=== libephs.so readelf -l -d ==="
  "$LLVM_BIN/llvm-readelf" -l -d build/libephs.so 2>/dev/null | head -n 60 || true
  echo '```'
} > /tmp/ci_delta_deep.txt
head -c 58000 /tmp/ci_delta_deep.txt > /tmp/ci_delta_deep_post.txt
gh issue comment 1 --body-file /tmp/ci_delta_deep_post.txt || true
