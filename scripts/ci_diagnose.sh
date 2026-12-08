#!/usr/bin/env bash
set -uo pipefail

export BUILD_TOOLS=$(ls -d "$ANDROID_HOME/build-tools/"* | sort -V | tail -n 1)
LLVM_BIN="$ANDROID_NDK_LATEST_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin"

{
  echo "EPHS-DELTA-DEX4 run=$GITHUB_RUN_ID"
  echo '```'
  mkdir -p /tmp/delta_work/unzipped
  curl -fL -o /tmp/delta_work/delta.zip \
    "https://github.com/goodUsername12-test/-Roblox-2.749.1427/releases/download/Roblox/Delta-2.748.1526.zip"
  unzip -q /tmp/delta_work/delta.zip -d /tmp/delta_work/unzipped

  echo "=== Delta classes4.dex full dexdump ==="
  "$BUILD_TOOLS/dexdump" -d /tmp/delta_work/unzipped/classes4.dex 2>&1 | head -n 220 || true

  echo "=== Stock classes*.dex references to zstd-jni ==="
  for dex in apk_work/unzipped/classes*.dex; do
    if grep -q "zstd-jni" "$dex"; then
      echo "--- $(basename "$dex") ---"
      "$BUILD_TOOLS/dexdump" -d "$dex" 2>/dev/null | grep -B 4 -A 12 "zstd-jni" | head -n 80 || true
    fi
  done

  echo "=== Delta libzstd-jni-1.5.7-6.so ELF & init_array ==="
  "$LLVM_BIN/llvm-readelf" -l -d /tmp/delta_work/unzipped/lib/arm64-v8a/libzstd-jni-1.5.7-6.so 2>/dev/null | head -n 65 || true
  echo '```'
} > /tmp/ci_delta4.txt
head -c 58000 /tmp/ci_delta4.txt > /tmp/ci_delta4_post.txt
gh issue comment 1 --body-file /tmp/ci_delta4_post.txt || true
