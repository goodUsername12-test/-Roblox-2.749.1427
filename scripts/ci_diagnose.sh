#!/usr/bin/env bash
set -uo pipefail

BUILD_TOOLS=$(ls -d "$ANDROID_HOME/build-tools/"* | sort -V | tail -n 1)

{
  echo "EPHS-ARM64-EMU run=$GITHUB_RUN_ID"
  echo '```'
  SDKMANAGER=$(find "$ANDROID_HOME" -name sdkmanager 2>/dev/null | head -n 1)
  AVDMANAGER=$(find "$ANDROID_HOME" -name avdmanager 2>/dev/null | head -n 1)
  export ANDROID_AVD_HOME="/tmp/ephs_avd"
  mkdir -p "$ANDROID_AVD_HOME" "$HOME/.android"

  yes | "$SDKMANAGER" --licenses >/dev/null 2>&1 || true
  timeout 360 "$SDKMANAGER" "platform-tools" "emulator" "system-images;android-31;default;arm64-v8a" > /tmp/sdk_arm64.log 2>&1
  echo "sdkmanager exit=$?"
  tail -n 10 /tmp/sdk_arm64.log

  EMULATOR_BIN="$ANDROID_HOME/emulator/emulator"
  ADB_BIN="$ANDROID_HOME/platform-tools/adb"
  "$ADB_BIN" kill-server >/dev/null 2>&1 || true
  "$ADB_BIN" start-server 2>&1 || true

  echo "no" | "$AVDMANAGER" create avd -n ephs_arm64 -k "system-images;android-31;default;arm64-v8a" -p "$ANDROID_AVD_HOME/ephs_arm64.avd" --force > /tmp/avd_arm64.log 2>&1
  echo "avdmanager exit=$?"
  cat /tmp/avd_arm64.log

  nohup "$EMULATOR_BIN" -avd ephs_arm64 -no-window -no-audio -no-boot-anim -gpu swiftshader_indirect -memory 3072 -cores 4 -no-snapshot -accel off > /tmp/emu_arm64.log 2>&1 &
  EMU_PID=$!

  BOOTED=""
  for i in $(seq 1 210); do
    STATE=$("$ADB_BIN" -s emulator-5554 get-state 2>/dev/null | tr -d '\r')
    if [ "$STATE" = "device" ]; then
      if [ "$("$ADB_BIN" -s emulator-5554 shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" = "1" ]; then
        BOOTED=1
        break
      fi
    fi
    sleep 2
  done
  echo "BOOTED=$BOOTED (waited $((i * 2))s)"

  if [ "$BOOTED" = "1" ]; then
    echo "ABILIST=$("$ADB_BIN" -s emulator-5554 shell getprop ro.product.cpu.abilist 2>/dev/null | tr -d '\r')"
    "$ADB_BIN" -s emulator-5554 shell df -h /data 2>/dev/null || true

    echo "=== TEST 1: EPHS 2.749.1427 on REAL arm64-v8a Android 12 ==="
    "$ADB_BIN" -s emulator-5554 install -r -g ephs-roblox-2.749.1427.apk 2>&1 || true
    "$ADB_BIN" -s emulator-5554 shell dumpsys package com.roblox.client | grep -iE "primaryCpuAbi|nativeLibraryDir|versionName" || true
    "$ADB_BIN" -s emulator-5554 logcat -c || true
    "$ADB_BIN" -s emulator-5554 shell monkey -p com.roblox.client -c android.intent.category.LAUNCHER 1 2>&1 || true
    for t in 5 10 15 20 25 30; do
      sleep 5
      echo "ephs pid@${t}s=$("$ADB_BIN" -s emulator-5554 shell pidof com.roblox.client 2>/dev/null | tr -d '\r')"
    done
    echo "=== EPHS logcat crash buffer ==="
    "$ADB_BIN" -s emulator-5554 logcat -b crash -d -v time | tail -n 120 || true
    echo "=== EPHS logcat filtered ==="
    "$ADB_BIN" -s emulator-5554 logcat -d -v time | grep -iE "EPHS|AndroidRuntime|FATAL|SIGSEGV|SIGABRT|DEBUG|linker|libephs|libroblox|com\.roblox\.client|ANR|ActivityManager.*roblox|crash" | tail -n 180 || true

    # Compare against Stock resigned APK on the same arm64-v8a emulator
    rm -rf /tmp/stock_dir && cp -a apk_work/unzipped /tmp/stock_dir
    rm -f /tmp/stock_dir/lib/arm64-v8a/libephs.so
    unzip -oq apk_work/base.zip "lib/arm64-v8a/libroblox.so" -d /tmp/stock_dir
    rm -f /tmp/stock_dir/META-INF/*.SF /tmp/stock_dir/META-INF/*.RSA /tmp/stock_dir/META-INF/*.DSA /tmp/stock_dir/META-INF/*.EC /tmp/stock_dir/META-INF/MANIFEST.MF
    (
      cd /tmp/stock_dir
      UNCOMP_LIST=()
      [ -f resources.arsc ] && UNCOMP_LIST+=(resources.arsc)
      while IFS= read -r -d '' f; do UNCOMP_LIST+=("${f#./}"); done < <(find . -type f -name "*.so" -print0)
      zip -0 -q /tmp/stock_unsigned.apk "${UNCOMP_LIST[@]}"
      zip -qr /tmp/stock_unsigned.apk . -x "resources.arsc" "*.so"
    )
    "$BUILD_TOOLS/zipalign" -f -P 16 4 /tmp/stock_unsigned.apk /tmp/stock_aligned.apk 2>/dev/null || "$BUILD_TOOLS/zipalign" -f -p 4 /tmp/stock_unsigned.apk /tmp/stock_aligned.apk
    "$BUILD_TOOLS/apksigner" sign --ks apk_work/debug.keystore --ks-pass pass:android --key-pass pass:android --v2-signing-enabled true --v3-signing-enabled true --out /tmp/stock_resigned.apk /tmp/stock_aligned.apk

    echo "=== TEST 2: Stock resigned 2.749.1427 on REAL arm64-v8a Android 12 ==="
    "$ADB_BIN" -s emulator-5554 uninstall com.roblox.client >/dev/null 2>&1 || true
    "$ADB_BIN" -s emulator-5554 install -r -g /tmp/stock_resigned.apk 2>&1 || true
    "$ADB_BIN" -s emulator-5554 logcat -c || true
    "$ADB_BIN" -s emulator-5554 shell monkey -p com.roblox.client -c android.intent.category.LAUNCHER 1 2>&1 || true
    for t in 5 10 15 20; do
      sleep 5
      echo "stock pid@${t}s=$("$ADB_BIN" -s emulator-5554 shell pidof com.roblox.client 2>/dev/null | tr -d '\r')"
    done
    echo "=== Stock logcat crash buffer ==="
    "$ADB_BIN" -s emulator-5554 logcat -b crash -d -v time | tail -n 80 || true
  else
    echo "=== emu_arm64.log tail ==="
    tail -n 60 /tmp/emu_arm64.log || true
  fi
  kill "$EMU_PID" 2>/dev/null || true
  echo '```'
} > /tmp/ci_arm64.txt
head -c 58000 /tmp/ci_arm64.txt > /tmp/ci_arm64_post.txt
gh issue comment 1 --body-file /tmp/ci_arm64_post.txt || true
