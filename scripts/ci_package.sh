#!/usr/bin/env bash
set -euo pipefail

exec > >(tee /tmp/ci_package.log) 2>&1
on_err() {
  local rc=$?
  {
    echo "EPHS-CI-ERROR run=${GITHUB_RUN_ID:-unknown} rc=$rc"
    echo '```'
    tail -n 120 /tmp/ci_package.log || true
    echo '```'
  } > /tmp/ci_err.txt
  gh issue comment 1 --body-file /tmp/ci_err.txt || true
  exit "$rc"
}
trap on_err ERR

sudo apt-get update && sudo apt-get install -y patchelf unzip zip python3
mkdir -p apk_work/unzipped apk_work/signed_out

curl -fL -o apk_work/base.zip \
  "https://github.com/goodUsername12-test/-Roblox-2.749.1427/releases/download/Roblox/com.roblox.client_2.749.1427-24086_minAPI26.arm64m.zip"

unzip -q apk_work/base.zip -d apk_work/unzipped

BUILD_TOOLS=$(ls -d "$ANDROID_HOME/build-tools/"* | sort -V | tail -n 1)
LLVM_BIN="$ANDROID_NDK_LATEST_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin"
echo "Using Android build-tools: $BUILD_TOOLS"

APKS=$(find apk_work/unzipped -type f \( -name "*.apk" -o -name "*.apks" \) | sort)
WORK_DIR=""
SOURCE_ARCHIVE=""

if [ -z "$APKS" ] && [ -f apk_work/unzipped/lib/arm64-v8a/libroblox.so ]; then
  WORK_DIR="apk_work/unzipped"
  SOURCE_ARCHIVE="apk_work/base.zip"
elif [ -n "$APKS" ]; then
  COUNT=$(echo "$APKS" | wc -l)
  if [ "$COUNT" -gt 1 ]; then
    curl -fL -o apk_work/APKEditor.jar \
      "https://github.com/REAndroid/APKEditor/releases/download/V1.4.9/APKEditor-1.4.9.jar"
    java -jar apk_work/APKEditor.jar m -i apk_work/unzipped -o apk_work/merged.apk
    mkdir -p apk_work/merged_dir
    unzip -q apk_work/merged.apk -d apk_work/merged_dir
    WORK_DIR="apk_work/merged_dir"
    SOURCE_ARCHIVE="apk_work/merged.apk"
  else
    SINGLE_APK=$(echo "$APKS" | head -n 1)
    mkdir -p apk_work/single_dir
    unzip -q "$SINGLE_APK" -d apk_work/single_dir
    WORK_DIR="apk_work/single_dir"
    SOURCE_ARCHIVE="$SINGLE_APK"
  fi
else
  echo "ERROR: Unrecognized archive layout in base.zip"
  exit 1
fi

LIBROBLOX_PATH="$WORK_DIR/lib/arm64-v8a/libroblox.so"
LIBZSTD_PATH="$WORK_DIR/lib/arm64-v8a/libzstd-jni-1.5.7-6.so"
if [ ! -f "$LIBROBLOX_PATH" ] || [ ! -f "$LIBZSTD_PATH" ]; then
  echo "ERROR: Missing lib/arm64-v8a/libroblox.so or libzstd-jni-1.5.7-6.so"
  exit 1
fi

# Verify stock libroblox.so prologues and record SHA-256 (must remain 100% unmodified)
python3 scripts/analyze_libroblox.py "$LIBROBLOX_PATH" "$LLVM_BIN/llvm-objdump"
STOCK_ROBLOX_SHA256=$(sha256sum "$LIBROBLOX_PATH" | awk '{print $1}')
echo "Stock libroblox.so SHA-256: $STOCK_ROBLOX_SHA256"

rm -f "$WORK_DIR"/META-INF/*.SF "$WORK_DIR"/META-INF/*.RSA "$WORK_DIR"/META-INF/*.DSA \
      "$WORK_DIR"/META-INF/*.EC "$WORK_DIR"/META-INF/MANIFEST.MF

# Inventory ABIs inside source archive before pruning unsupported ABIs
echo "ABIs present in base archive:"
ls -1 "$WORK_DIR/lib" || true
# Ship arm64-v8a only (matches Delta packaging, cuts APK size ~50%, prevents non-arm64 ABI selection)
rm -rf "$WORK_DIR/lib/armeabi-v7a" "$WORK_DIR/lib/x86_64" "$WORK_DIR/lib/x86"

# Install libephs.so and replace libzstd-jni-1.5.7-6.so with a full-forwarding proxy -> libzstd_orig.so
cp build/libephs.so "$WORK_DIR/lib/arm64-v8a/libephs.so"
mv "$LIBZSTD_PATH" "$WORK_DIR/lib/arm64-v8a/libzstd_orig.so"
patchelf --set-soname libzstd_orig.so "$WORK_DIR/lib/arm64-v8a/libzstd_orig.so"

python3 scripts/build_zstd_proxy.py \
  "$WORK_DIR/lib/arm64-v8a/libzstd_orig.so" \
  "$LIBZSTD_PATH" \
  "$LLVM_BIN/aarch64-linux-android26-clang" \
  "$LLVM_BIN/llvm-readelf"

# Assert libroblox.so on disk is 100% bit-for-bit unmodified
FINAL_ROBLOX_SHA256=$(sha256sum "$LIBROBLOX_PATH" | awk '{print $1}')
if [ "$STOCK_ROBLOX_SHA256" != "$FINAL_ROBLOX_SHA256" ]; then
  echo "ERROR: libroblox.so SHA-256 changed!"
  exit 1
fi
echo "Confirmed libroblox.so SHA-256 unchanged: $FINAL_ROBLOX_SHA256"

rm -f apk_work/unsigned.apk
python3 scripts/repack_apk.py "$SOURCE_ARCHIVE" "$WORK_DIR" apk_work/unsigned.apk

# Every published build must be a real Android update: same package, a higher versionCode,
# and the exact persistent EPHS signing certificate.
BASE_BADGING=$("$BUILD_TOOLS/aapt2" dump badging apk_work/unsigned.apk)
BASE_PACKAGE=$(printf '%s\n' "$BASE_BADGING" | awk -F"'" '/^package:/ {print $2; exit}')
BASE_VERSION_CODE=$(printf '%s\n' "$BASE_BADGING" | awk -F"versionCode='" '/^package:/ {split($2,a,"\x27"); print a[1]; exit}')
if [ "$BASE_PACKAGE" != "com.roblox.client" ] || ! [[ "$BASE_VERSION_CODE" =~ ^[0-9]+$ ]]; then
  echo "ERROR: unexpected base package/version: package=$BASE_PACKAGE versionCode=$BASE_VERSION_CODE"
  exit 1
fi
EPHS_VERSION_CODE=${EPHS_VERSION_CODE:-$((BASE_VERSION_CODE + ${GITHUB_RUN_NUMBER:-1}))}
if [ "$EPHS_VERSION_CODE" -le "$BASE_VERSION_CODE" ]; then
  echo "ERROR: EPHS_VERSION_CODE=$EPHS_VERSION_CODE is not greater than base=$BASE_VERSION_CODE"
  exit 1
fi
python3 scripts/bump_manifest_version.py apk_work/unsigned.apk "$EPHS_VERSION_CODE"


ZIPALIGN_CHECK_ARGS=(-c 4)
if "$BUILD_TOOLS/zipalign" --help 2>&1 | grep -q -- "-P "; then
  "$BUILD_TOOLS/zipalign" -f -P 16 4 apk_work/unsigned.apk apk_work/aligned.apk && ZIPALIGN_CHECK_ARGS=(-c -P 16 4) || \
  "$BUILD_TOOLS/zipalign" -f -p 4 apk_work/unsigned.apk apk_work/aligned.apk
else
  "$BUILD_TOOLS/zipalign" -f -p 4 apk_work/unsigned.apk apk_work/aligned.apk
fi

if [ -f scripts/ephs_debug.keystore ]; then
  cp scripts/ephs_debug.keystore apk_work/debug.keystore
else
  keytool -genkey -v -keystore apk_work/debug.keystore \
    -storepass android -alias androiddebugkey -keypass android \
    -keyalg RSA -keysize 2048 -validity 10000 -dname "CN=Android Debug,O=Android,C=US"
fi

"$BUILD_TOOLS/apksigner" sign \
  --ks apk_work/debug.keystore \
  --ks-pass pass:android --key-pass pass:android \
  --v1-signing-enabled true \
  --v2-signing-enabled true \
  --v3-signing-enabled true \
  --out ephs-roblox-2.749.1427.apk \
  apk_work/aligned.apk

EXPECTED_CERT_SHA256=$(tr -d ':\r\n ' < scripts/ephs_debug_cert.sha256 | tr '[:upper:]' '[:lower:]')
CERT_SHA256=$("$BUILD_TOOLS/apksigner" verify --print-certs ephs-roblox-2.749.1427.apk 2>/dev/null | awk '/SHA-256 digest/ {gsub(/[: \r\n]/,"",$NF); print tolower($NF); exit}')
if [ -z "$CERT_SHA256" ] || [ "$CERT_SHA256" != "$EXPECTED_CERT_SHA256" ]; then
  echo "ERROR: signing certificate changed: expected=$EXPECTED_CERT_SHA256 actual=$CERT_SHA256"
  false
fi
"$BUILD_TOOLS/apksigner" verify --verbose ephs-roblox-2.749.1427.apk
"$BUILD_TOOLS/zipalign" "${ZIPALIGN_CHECK_ARGS[@]}" ephs-roblox-2.749.1427.apk
"$BUILD_TOOLS/aapt2" dump badging ephs-roblox-2.749.1427.apk | head -n 15

{
  echo "EPHS-CI-REPORT run=$GITHUB_RUN_ID apk=ephs-roblox-2.749.1427.apk status=VERIFIED"
  echo '```'
  ls -lh build/libephs.so "$LIBZSTD_PATH" "$WORK_DIR/lib/arm64-v8a/libzstd_orig.so" ephs-roblox-2.749.1427.apk
  echo "libroblox.so SHA-256 (UNMODIFIED): $FINAL_ROBLOX_SHA256"
  "$BUILD_TOOLS/aapt2" dump badging ephs-roblox-2.749.1427.apk | head -n 8
  echo "EPHS update contract: package=$BASE_PACKAGE base_versionCode=$BASE_VERSION_CODE published_versionCode=$EPHS_VERSION_CODE cert_sha256=$CERT_SHA256"
  unzip -lv ephs-roblox-2.749.1427.apk | grep -E "resources\.arsc|shaders.*\.pack|lib/arm64-v8a/(libroblox|libephs|libzstd).*\.so"
  echo "=== libroblox.so NEEDED (untouched) ==="
  "$LLVM_BIN/llvm-readelf" -d "$LIBROBLOX_PATH" | grep -E "NEEDED|SONAME"
  echo "=== libzstd-jni-1.5.7-6.so proxy NEEDED/SONAME ==="
  "$LLVM_BIN/llvm-readelf" -d "$LIBZSTD_PATH" | grep -E "NEEDED|SONAME"
  echo "=== libzstd_orig.so SONAME ==="
  "$LLVM_BIN/llvm-readelf" -d "$WORK_DIR/lib/arm64-v8a/libzstd_orig.so" | grep -E "NEEDED|SONAME"
  echo "=== libephs.so exported entry ==="
  "$LLVM_BIN/llvm-readelf" --dyn-syms build/libephs.so | grep -E "ephs_bootstrap_with_jvm|ephs_check_device_compat"
  python3 scripts/analyze_libroblox.py "$LIBROBLOX_PATH" "$LLVM_BIN/llvm-objdump" --find-compiler | head -n 1100
  APK_SHA256=$(sha256sum ephs-roblox-2.749.1427.apk | awk '{print $1}')
  echo "APK SHA-256: $APK_SHA256"
  APK_PUBLIC_URL=""
  verify_pk_url() {
    local u="$1"
    [ -n "$u" ] || return 1
    local hdr
    hdr=$(curl -sSL --max-time 25 "$u" 2>/dev/null | head -c 2 | od -An -tx1 | tr -d ' \n' || true)
    [ "$hdr" = "504b" ]
  }
  GOFILE_RES=$(curl -sS --max-time 240 -F "file=@ephs-roblox-2.749.1427.apk" "https://upload.gofile.io/uploadfile" 2>/dev/null || true)
  echo "GOFILE_RES=$GOFILE_RES"
  GOFILE_URL=$(printf '%s' "$GOFILE_RES" | python3 -c "import sys,json; d=json.load(sys.stdin); print(d.get('data',{}).get('downloadPage',''))" 2>/dev/null || true)
  if [ -z "$GOFILE_URL" ]; then
    GOFILE_RES2=$(curl -sS --max-time 240 -F "file=@ephs-roblox-2.749.1427.apk" "https://upload-eu-par.gofile.io/uploadfile" 2>/dev/null || true)
    echo "GOFILE_RES2=$GOFILE_RES2"
    GOFILE_URL=$(printf '%s' "$GOFILE_RES2" | python3 -c "import sys,json; d=json.load(sys.stdin); print(d.get('data',{}).get('downloadPage',''))" 2>/dev/null || true)
  fi
  echo "GOFILE_URL=$GOFILE_URL"
  BASHUP_RES=$(curl -sS --max-time 240 -T "ephs-roblox-2.749.1427.apk" "https://bashupload.com/ephs-roblox-2.749.1427.apk" 2>/dev/null || true)
  echo "BASHUP_RES=$BASHUP_RES"
  BASHUP_URL=$(printf '%s' "$BASHUP_RES" | grep -Eo 'https://bashupload\.com/[A-Za-z0-9_/-]+\.apk' | head -n 1 || true)
  echo "BASHUP_URL=$BASHUP_URL"
  echo "APK_PUBLIC_URL=$APK_PUBLIC_URL"
  echo "=== apksigner verify ===" 
  "$BUILD_TOOLS/apksigner" verify --verbose ephs-roblox-2.749.1427.apk | head -n 10
  echo '```'
} > /tmp/ci_rep.txt
gh issue comment 1 --body-file /tmp/ci_rep.txt || true
