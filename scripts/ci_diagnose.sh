#!/usr/bin/env bash
set -uo pipefail

{
  echo "EPHS-EMU-TEST run=$GITHUB_RUN_ID"
  echo '```'
  sudo chmod 666 /dev/kvm 2>/dev/null || true
  SDKMANAGER=$(find "$ANDROID_HOME" -name sdkmanager 2>/dev/null | head -n 1)
  AVDMANAGER=$(find "$ANDROID_HOME" -name avdmanager 2>/dev/null | head -n 1)
  export ANDROID_AVD_HOME="/tmp/ephs_avd"
  export ANDROID_USER_HOME="/tmp/ephs_android_user"
  mkdir -p "$ANDROID_AVD_HOME" "$ANDROID_USER_HOME"

  if [ -n "$SDKMANAGER" ] && [ -r /dev/kvm ] && [ -w /dev/kvm ]; then
    yes | "$SDKMANAGER" --licenses >/dev/null 2>&1 || true
    timeout 300 "$SDKMANAGER" "platform-tools" "emulator" "system-images;android-31;google_apis;x86_64" > /tmp/sdk_inst.log 2>&1
    echo "sdkmanager exit=$?"

    EMULATOR_BIN="$ANDROID_HOME/emulator/emulator"
    echo "no" | "$AVDMANAGER" create avd -n ephs31 -k "system-images;android-31;google_apis;x86_64" --device "pixel_5" -p "$ANDROID_AVD_HOME/ephs31.avd" --force > /tmp/avd_create.log 2>&1 || \
    echo "no" | "$AVDMANAGER" create avd -n ephs31 -k "system-images;android-31;google_apis;x86_64" -p "$ANDROID_AVD_HOME/ephs31.avd" --force > /tmp/avd_create.log 2>&1
    echo "avdmanager exit=$?"
    cat /tmp/avd_create.log
    ls -la "$ANDROID_AVD_HOME" 2>&1 || true
    "$EMULATOR_BIN" -list-avds 2>&1 || true

    nohup "$EMULATOR_BIN" -avd ephs31 -no-window -no-audio -no-boot-anim -gpu swiftshader_indirect -memory 3072 -cores 4 -no-snapshot > /tmp/emu.log 2>&1 &
    EMU_PID=$!

    timeout 180 adb wait-for-device || true
    BOOTED=""
    for i in $(seq 1 60); do
      if [ "$(adb shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" = "1" ]; then
        BOOTED=1
        break
      fi
      sleep 2
    done
    echo "BOOTED=$BOOTED"
    echo "ABILIST=$(adb shell getprop ro.product.cpu.abilist 2>/dev/null | tr -d '\r')"
    adb shell df -h /data 2>/dev/null || true

    if [ "$BOOTED" = "1" ]; then
      echo "=== Installing ephs-roblox-2.749.1427.apk (--abi arm64-v8a) ==="
      adb install --abi arm64-v8a -r -g ephs-roblox-2.749.1427.apk 2>&1 || adb install -r -g ephs-roblox-2.749.1427.apk 2>&1 || true
      echo "=== Installed ABI & native libs ==="
      adb shell pm path com.roblox.client 2>&1 || true
      adb shell dumpsys package com.roblox.client | grep -iE "primaryCpuAbi|secondaryCpuAbi|nativeLibraryDir|versionName" || true
      adb logcat -c || true
      echo "=== Launching com.roblox.client ==="
      adb shell monkey -p com.roblox.client -c android.intent.category.LAUNCHER 1 2>&1 || true
      for t in 3 6 9 12 15; do
        sleep 3
        echo "pid@${t}s=$(adb shell pidof com.roblox.client 2>/dev/null | tr -d '\r')"
      done
      echo "=== logcat crash buffer ==="
      adb logcat -b crash -d -v time | tail -n 120 || true
      echo "=== logcat EPHS/Roblox ==="
      adb logcat -d -v time | grep -iE "EPHS|AndroidRuntime|FATAL|SIGSEGV|SIGABRT|DEBUG|linker|libephs|libroblox|com\.roblox\.client|ANR|ActivityManager.*roblox|crash" | tail -n 160 || true
    else
      echo "=== emu.log tail ==="
      tail -n 50 /tmp/emu.log || true
    fi
    kill "$EMU_PID" 2>/dev/null || true
  else
    echo "KVM or sdkmanager unavailable."
  fi
  echo '```'
} > /tmp/ci_emu.txt
head -c 58000 /tmp/ci_emu.txt > /tmp/ci_emu_post.txt
gh issue comment 1 --body-file /tmp/ci_emu_post.txt || true
