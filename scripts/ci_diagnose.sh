#!/usr/bin/env bash
set -uo pipefail

{
  echo "EPHS-EMU-TEST run=$GITHUB_RUN_ID"
  echo '```'
  sudo chmod 666 /dev/kvm 2>/dev/null || true
  SDKMANAGER=$(find "$ANDROID_HOME" -name sdkmanager 2>/dev/null | head -n 1)
  AVDMANAGER=$(find "$ANDROID_HOME" -name avdmanager 2>/dev/null | head -n 1)
  export ANDROID_AVD_HOME="/tmp/ephs_avd"
  mkdir -p "$ANDROID_AVD_HOME" "$HOME/.android"

  if [ -n "$SDKMANAGER" ] && [ -r /dev/kvm ] && [ -w /dev/kvm ]; then
    yes | "$SDKMANAGER" --licenses >/dev/null 2>&1 || true
    timeout 300 "$SDKMANAGER" "platform-tools" "emulator" "system-images;android-31;google_apis;x86_64" > /tmp/sdk_inst.log 2>&1
    echo "sdkmanager exit=$?"

    EMULATOR_BIN="$ANDROID_HOME/emulator/emulator"
    ADB_BIN="$ANDROID_HOME/platform-tools/adb"
    "$ADB_BIN" kill-server >/dev/null 2>&1 || true
    "$ADB_BIN" start-server 2>&1 || true

    echo "no" | "$AVDMANAGER" create avd -n ephs31 -k "system-images;android-31;google_apis;x86_64" -p "$ANDROID_AVD_HOME/ephs31.avd" --force > /tmp/avd_create.log 2>&1
    echo "avdmanager exit=$?"

    nohup "$EMULATOR_BIN" -avd ephs31 -no-window -no-audio -no-boot-anim -gpu swiftshader_indirect -memory 3072 -cores 4 -no-snapshot > /tmp/emu.log 2>&1 &
    EMU_PID=$!

    BOOTED=""
    for i in $(seq 1 90); do
      STATE=$("$ADB_BIN" -s emulator-5554 get-state 2>/dev/null | tr -d '\r')
      if [ "$STATE" = "device" ]; then
        if [ "$("$ADB_BIN" -s emulator-5554 shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" = "1" ]; then
          BOOTED=1
          break
        fi
      fi
      sleep 2
    done
    echo "BOOTED=$BOOTED"
    "$ADB_BIN" devices 2>&1 || true

    if [ "$BOOTED" = "1" ]; then
      echo "ABILIST=$("$ADB_BIN" -s emulator-5554 shell getprop ro.product.cpu.abilist 2>/dev/null | tr -d '\r')"
      "$ADB_BIN" -s emulator-5554 shell df -h /data 2>/dev/null || true

      echo "=== Installing ephs-roblox-2.749.1427.apk (--abi arm64-v8a) ==="
      "$ADB_BIN" -s emulator-5554 install --abi arm64-v8a -r -g ephs-roblox-2.749.1427.apk 2>&1 || \
      "$ADB_BIN" -s emulator-5554 install -r -g ephs-roblox-2.749.1427.apk 2>&1 || true

      "$ADB_BIN" -s emulator-5554 shell dumpsys package com.roblox.client | grep -iE "primaryCpuAbi|secondaryCpuAbi|nativeLibraryDir|versionName" || true
      "$ADB_BIN" -s emulator-5554 logcat -c || true
      echo "=== Launching com.roblox.client ==="
      "$ADB_BIN" -s emulator-5554 shell monkey -p com.roblox.client -c android.intent.category.LAUNCHER 1 2>&1 || true
      for t in 3 6 9 12 15; do
        sleep 3
        echo "pid@${t}s=$("$ADB_BIN" -s emulator-5554 shell pidof com.roblox.client 2>/dev/null | tr -d '\r')"
      done
      echo "=== logcat crash buffer ==="
      "$ADB_BIN" -s emulator-5554 logcat -b crash -d -v time | tail -n 140 || true
      echo "=== logcat EPHS/Roblox ==="
      "$ADB_BIN" -s emulator-5554 logcat -d -v time | grep -iE "EPHS|AndroidRuntime|FATAL|SIGSEGV|SIGABRT|DEBUG|linker|libephs|libroblox|com\.roblox\.client|ANR|ActivityManager.*roblox|crash" | tail -n 180 || true
    else
      echo "=== emu.log tail ==="
      tail -n 60 /tmp/emu.log || true
    fi
    kill "$EMU_PID" 2>/dev/null || true
  else
    echo "KVM or sdkmanager unavailable."
  fi
  echo '```'
} > /tmp/ci_emu.txt
head -c 58000 /tmp/ci_emu.txt > /tmp/ci_emu_post.txt
gh issue comment 1 --body-file /tmp/ci_emu_post.txt || true
