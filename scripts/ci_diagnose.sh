#!/usr/bin/env bash
set -uo pipefail

BUILD_TOOLS=$(ls -d "$ANDROID_HOME/build-tools/"* | sort -V | tail -n 1)
LLVM_BIN="$ANDROID_NDK_LATEST_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin"

{
  echo "EPHS-DELTA-INSPECT run=$GITHUB_RUN_ID"
  echo '```'
  mkdir -p /tmp/delta_work/unzipped
  if curl -fL -o /tmp/delta_work/delta.zip \
    "https://github.com/goodUsername12-test/-Roblox-2.749.1427/releases/download/Roblox/Delta-2.748.1526.zip"; then
    unzip -l /tmp/delta_work/delta.zip | head -n 60
    unzip -q /tmp/delta_work/delta.zip -d /tmp/delta_work/unzipped
    DELTA_APKS=$(find /tmp/delta_work/unzipped -type f -name "*.apk" | sort)
    echo "=== Delta APKs ==="
    echo "$DELTA_APKS"
    DELTA_DIR="/tmp/delta_work/apk_dir"
    mkdir -p "$DELTA_DIR"
    if [ -n "$DELTA_APKS" ]; then
      FIRST_APK=$(echo "$DELTA_APKS" | head -n 1)
      "$BUILD_TOOLS/aapt2" dump badging "$FIRST_APK" 2>&1 | head -n 25
      for apk in $DELTA_APKS; do
        echo "--- APK: $apk ---"
        unzip -l "$apk" | grep -E "lib/.*\.so|classes.*\.dex|AndroidManifest\.xml" || true
      done
      for apk in $DELTA_APKS; do
        unzip -oq "$apk" -d "$DELTA_DIR"
      done
    else
      DELTA_DIR="/tmp/delta_work/unzipped"
    fi

    echo "=== Delta SO files ==="
    find "$DELTA_DIR" -type f -name "*.so" -exec ls -lh {} + 2>/dev/null || true

    for so in "$DELTA_DIR"/lib/arm64-v8a/*.so; do
      [ -f "$so" ] || continue
      echo "=== readelf -d $(basename "$so") ==="
      "$LLVM_BIN/llvm-readelf" -d "$so" 2>/dev/null | head -n 45 || true
    done

    for so in "$DELTA_DIR"/lib/arm64-v8a/*.so; do
      [ -f "$so" ] || continue
      bname=$(basename "$so")
      if [ "$bname" != "libroblox.so" ] && [ "$bname" != "libbacktrace-native.so" ] && [ "$bname" != "libtrampoline.so" ]; then
        echo "=== Delta custom SO exports/imports ($bname) ==="
        "$LLVM_BIN/llvm-readelf" --dyn-syms "$so" 2>/dev/null | head -n 80 || true
      fi
    done

    echo "=== Delta DEX loader strings ==="
    python3 - <<'PY'
import glob, os, re
for dex in sorted(glob.glob("/tmp/delta_work/apk_dir/classes*.dex")):
    data = open(dex, "rb").read()
    hits = []
    for kw in [b"delta", b"Delta", b"loadLibrary", b"libroblox", b"RobloxApplication", b"NativeInputInterface"]:
        if kw in data:
            hits.append(kw.decode())
    # Look for custom class names referencing delta/executor/loader
    custom = sorted(set(re.findall(rb"Lcom/[^;\x00]{3,80};", data)))
    interesting = [c.decode(errors="ignore") for c in custom if any(w in c.lower() for w in [b"delta", b"exec", b"inject", b"float", b"overlay", b"bypass"])]
    print(os.path.basename(dex), "hits=", hits, "interesting=", interesting[:25])
PY
    echo "=== Delta Manifest XML excerpt ==="
    if [ -n "$DELTA_APKS" ]; then
      "$BUILD_TOOLS/aapt2" dump xmltree "$(echo "$DELTA_APKS" | head -n 1)" --file AndroidManifest.xml 2>/dev/null | grep -iE "package=|extractNativeLibs|application|activity|service|provider|permission" | head -n 40 || true
    fi
  else
    echo "Failed to download Delta-2.748.1526.zip"
  fi
  echo '```'
} > /tmp/ci_delta.txt
head -c 58000 /tmp/ci_delta.txt > /tmp/ci_delta_post.txt
gh issue comment 1 --body-file /tmp/ci_delta_post.txt || true

# Emulator runtime test (Android 12 x86_64 with libndk_translation for arm64-v8a)
{
  echo "EPHS-EMU-TEST run=$GITHUB_RUN_ID"
  echo '```'
  echo "KVM: $(ls -la /dev/kvm 2>&1 || true)"
  SDKMANAGER=$(find "$ANDROID_HOME" -name sdkmanager 2>/dev/null | head -n 1)
  EMULATOR_BIN="$ANDROID_HOME/emulator/emulator"
  echo "SDKMANAGER=$SDKMANAGER EMULATOR_BIN=$EMULATOR_BIN"

  if [ -n "$SDKMANAGER" ] && [ -e /dev/kvm ]; then
    yes | "$SDKMANAGER" --licenses >/dev/null 2>&1 || true
    echo "Installing emulator and android-31 google_apis x86_64 image..."
    timeout 240 "$SDKMANAGER" "platform-tools" "emulator" "system-images;android-31;google_apis;x86_64" >/tmp/sdk_inst.log 2>&1 || tail -n 30 /tmp/sdk_inst.log
    EMULATOR_BIN="$ANDROID_HOME/emulator/emulator"
    AVDMANAGER=$(find "$ANDROID_HOME" -name avdmanager 2>/dev/null | head -n 1)
    if [ -x "$EMULATOR_BIN" ] && [ -n "$AVDMANAGER" ]; then
      echo "no" | "$AVDMANAGER" create avd -n ephs31 -k "system-images;android-31;google_apis;x86_64" --force >/dev/null 2>&1 || true
      nohup "$EMULATOR_BIN" -avd ephs31 -no-window -no-audio -no-boot-anim -gpu swiftshader_indirect -memory 3072 -cores 4 >/tmp/emu.log 2>&1 &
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
      echo "DF_DATA:"
      adb shell df -h /data 2>/dev/null || true

      if [ "$BOOTED" = "1" ]; then
        echo "=== Installing ephs-roblox-2.749.1427.apk (--abi arm64-v8a) ==="
        adb install --abi arm64-v8a -r -g ephs-roblox-2.749.1427.apk 2>&1 || adb install -r -g ephs-roblox-2.749.1427.apk 2>&1 || true
        adb logcat -c || true
        echo "=== Launching com.roblox.client ==="
        adb shell monkey -p com.roblox.client -c android.intent.category.LAUNCHER 1 2>&1 || true
        for t in 3 6 10 15; do
          sleep 3
          echo "pid@${t}s=$(adb shell pidof com.roblox.client 2>/dev/null | tr -d '\r')"
        done
        echo "=== logcat crash buffer ==="
        adb logcat -b crash -d -v time | tail -n 120 || true
        echo "=== logcat filtered ==="
        adb logcat -d -v time | grep -iE "EPHS|AndroidRuntime|FATAL|SIGSEGV|SIGABRT|DEBUG|linker|libephs|libroblox|com\.roblox\.client|ANR|ActivityManager.*roblox|crash" | tail -n 180 || true
      else
        tail -n 40 /tmp/emu.log || true
      fi
      kill "$EMU_PID" 2>/dev/null || true
    fi
  else
    echo "Emulator or /dev/kvm unavailable."
  fi
  echo '```'
} > /tmp/ci_emu.txt
head -c 58000 /tmp/ci_emu.txt > /tmp/ci_emu_post.txt
gh issue comment 1 --body-file /tmp/ci_emu_post.txt || true
