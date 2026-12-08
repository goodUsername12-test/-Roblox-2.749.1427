#!/usr/bin/env bash
set -uo pipefail

BUILD_TOOLS=$(ls -d "$ANDROID_HOME/build-tools/"* | sort -V | tail -n 1)
LLVM_BIN="$ANDROID_NDK_LATEST_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin"

{
  echo "EPHS-FORENSIC-2 run=$GITHUB_RUN_ID"
  echo '```'
  echo "=== Disasm around 0x062282c0 in original libroblox.so ==="
  "$LLVM_BIN/llvm-objdump" -d --start-address=0x06228100 --stop-address=0x06228450 apk_work/unzipped/lib/arm64-v8a/libroblox.so 2>&1 | head -n 140 || true
  echo "=== Original libroblox.so JNI_OnLoad ==="
  JNI_ONLOAD_VA=$("$LLVM_BIN/llvm-readelf" --dyn-syms apk_work/unzipped/lib/arm64-v8a/libroblox.so 2>/dev/null | awk '/JNI_OnLoad/{print $2; exit}')
  echo "JNI_OnLoad VA=0x$JNI_ONLOAD_VA"
  if [ -n "$JNI_ONLOAD_VA" ]; then
    START=$((16#$JNI_ONLOAD_VA))
    STOP=$((START + 256))
    "$LLVM_BIN/llvm-objdump" -d --start-address="$START" --stop-address="$STOP" apk_work/unzipped/lib/arm64-v8a/libroblox.so 2>&1 | head -n 70 || true
  fi
  echo "=== Original libzstd-jni-1.5.7-6.so dyn-syms (first 40) ==="
  "$LLVM_BIN/llvm-readelf" --dyn-syms apk_work/unzipped/lib/arm64-v8a/libzstd-jni-1.5.7-6.so 2>/dev/null | head -n 45 || true
  echo "=== Original libtrampoline.so disasm ==="
  "$LLVM_BIN/llvm-objdump" -d apk_work/unzipped/lib/arm64-v8a/libtrampoline.so 2>&1 | head -n 70 || true
  echo '```'
} > /tmp/ci_forensic2.txt
head -c 58000 /tmp/ci_forensic2.txt > /tmp/ci_forensic2_post.txt
gh issue comment 1 --body-file /tmp/ci_forensic2_post.txt || true

# Build an unmodified re-signed stock APK (no patchelf, no libephs.so) for A/B comparison on emulator
{
  echo "EPHS-EMU-AB run=$GITHUB_RUN_ID"
  echo '```'
  rm -rf /tmp/stock_dir && cp -a apk_work/unzipped /tmp/stock_dir
  rm -f /tmp/stock_dir/lib/arm64-v8a/libephs.so
  # Re-extract original libroblox.so from base.zip so it has NO patchelf
  unzip -oq apk_work/base.zip "lib/arm64-v8a/libroblox.so" -d /tmp/stock_dir
  rm -f /tmp/stock_dir/META-INF/*.SF /tmp/stock_dir/META-INF/*.RSA /tmp/stock_dir/META-INF/*.DSA /tmp/stock_dir/META-INF/*.EC /tmp/stock_dir/META-INF/MANIFEST.MF
  (
    cd /tmp/stock_dir
    rm -f /tmp/stock_unsigned.apk
    UNCOMP_LIST=()
    [ -f resources.arsc ] && UNCOMP_LIST+=(resources.arsc)
    while IFS= read -r -d '' f; do
      UNCOMP_LIST+=("${f#./}")
    done < <(find . -type f -name "*.so" -print0)
    zip -0 -q /tmp/stock_unsigned.apk "${UNCOMP_LIST[@]}"
    zip -qr /tmp/stock_unsigned.apk . -x "resources.arsc" "*.so"
  )
  "$BUILD_TOOLS/zipalign" -f -P 16 4 /tmp/stock_unsigned.apk /tmp/stock_aligned.apk 2>/dev/null || "$BUILD_TOOLS/zipalign" -f -p 4 /tmp/stock_unsigned.apk /tmp/stock_aligned.apk
  "$BUILD_TOOLS/apksigner" sign --ks apk_work/debug.keystore --ks-pass pass:android --key-pass pass:android --v2-signing-enabled true --v3-signing-enabled true --out /tmp/stock_resigned.apk /tmp/stock_aligned.apk

  sudo chmod 666 /dev/kvm 2>/dev/null || true
  SDKMANAGER=$(find "$ANDROID_HOME" -name sdkmanager 2>/dev/null | head -n 1)
  AVDMANAGER=$(find "$ANDROID_HOME" -name avdmanager 2>/dev/null | head -n 1)
  export ANDROID_AVD_HOME="/tmp/ephs_avd"
  mkdir -p "$ANDROID_AVD_HOME" "$HOME/.android"

  echo "Available arm64 images:"
  "$SDKMANAGER" --list 2>/dev/null | grep -E "system-images;android-(31|32|33|34).*arm64-v8a" | head -n 10 || true

  yes | "$SDKMANAGER" --licenses >/dev/null 2>&1 || true
  timeout 300 "$SDKMANAGER" "platform-tools" "emulator" "system-images;android-31;google_apis;x86_64" >/dev/null 2>&1
  EMULATOR_BIN="$ANDROID_HOME/emulator/emulator"
  ADB_BIN="$ANDROID_HOME/platform-tools/adb"
  "$ADB_BIN" kill-server >/dev/null 2>&1 || true
  "$ADB_BIN" start-server 2>&1 || true
  echo "no" | "$AVDMANAGER" create avd -n ephs31 -k "system-images;android-31;google_apis;x86_64" -p "$ANDROID_AVD_HOME/ephs31.avd" --force >/dev/null 2>&1

  nohup "$EMULATOR_BIN" -avd ephs31 -no-window -no-audio -no-boot-anim -gpu swiftshader_indirect -memory 3072 -cores 4 -no-snapshot >/tmp/emu.log 2>&1 &
  EMU_PID=$!

  BOOTED=""
  for i in $(seq 1 90); do
    STATE=$("$ADB_BIN" -s emulator-5554 get-state 2>/dev/null | tr -d '\r')
    if [ "$STATE" = "device" ] && [ "$("$ADB_BIN" -s emulator-5554 shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" = "1" ]; then
      BOOTED=1
      break
    fi
    sleep 2
  done
  echo "BOOTED=$BOOTED"

  if [ "$BOOTED" = "1" ]; then
    echo "=== TEST A: Stock resigned 2.749.1427 (--abi arm64-v8a) ==="
    "$ADB_BIN" -s emulator-5554 install --abi arm64-v8a -r -g /tmp/stock_resigned.apk 2>&1 || true
    "$ADB_BIN" -s emulator-5554 logcat -c || true
    "$ADB_BIN" -s emulator-5554 shell monkey -p com.roblox.client -c android.intent.category.LAUNCHER 1 >/dev/null 2>&1 || true
    for t in 3 6 9 12; do
      sleep 3
      echo "stock pid@${t}s=$("$ADB_BIN" -s emulator-5554 shell pidof com.roblox.client 2>/dev/null | tr -d '\r')"
    done
    "$ADB_BIN" -s emulator-5554 logcat -b crash -d -v time | tail -n 50 || true

    echo "=== TEST B: EPHS 2.749.1427 (--abi arm64-v8a) ==="
    "$ADB_BIN" -s emulator-5554 uninstall com.roblox.client >/dev/null 2>&1 || true
    "$ADB_BIN" -s emulator-5554 install --abi arm64-v8a -r -g ephs-roblox-2.749.1427.apk 2>&1 || true
    "$ADB_BIN" -s emulator-5554 logcat -c || true
    "$ADB_BIN" -s emulator-5554 shell monkey -p com.roblox.client -c android.intent.category.LAUNCHER 1 >/dev/null 2>&1 || true
    for t in 3 6 9 12; do
      sleep 3
      echo "ephs pid@${t}s=$("$ADB_BIN" -s emulator-5554 shell pidof com.roblox.client 2>/dev/null | tr -d '\r')"
    done
    "$ADB_BIN" -s emulator-5554 logcat -d -v time | grep -iE "EPHS|SIGSEGV|SIGABRT|DEBUG|linker|libephs|06228" | tail -n 80 || true
  fi
  kill "$EMU_PID" 2>/dev/null || true
  echo '```'
} > /tmp/ci_emu_ab.txt
head -c 58000 /tmp/ci_emu_ab.txt > /tmp/ci_emu_ab_post.txt
gh issue comment 1 --body-file /tmp/ci_emu_ab_post.txt || true
