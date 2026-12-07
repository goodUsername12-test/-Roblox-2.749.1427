#!/usr/bin/env bash
set -euo pipefail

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

if [ -z "$APKS" ] && [ -f apk_work/unzipped/lib/arm64-v8a/libroblox.so ]; then
  WORK_DIR="apk_work/unzipped"
elif [ -n "$APKS" ]; then
  COUNT=$(echo "$APKS" | wc -l)
  if [ "$COUNT" -gt 1 ]; then
    curl -fL -o apk_work/APKEditor.jar \
      "https://github.com/REAndroid/APKEditor/releases/download/V1.4.9/APKEditor-1.4.9.jar"
    java -jar apk_work/APKEditor.jar m -i apk_work/unzipped -o apk_work/merged.apk
    mkdir -p apk_work/merged_dir
    unzip -q apk_work/merged.apk -d apk_work/merged_dir
    WORK_DIR="apk_work/merged_dir"
  else
    SINGLE_APK=$(echo "$APKS" | head -n 1)
    mkdir -p apk_work/single_dir
    unzip -q "$SINGLE_APK" -d apk_work/single_dir
    WORK_DIR="apk_work/single_dir"
  fi
else
  echo "ERROR: Unrecognized archive layout in base.zip"
  exit 1
fi

LIBROBLOX_PATH="$WORK_DIR/lib/arm64-v8a/libroblox.so"
if [ ! -f "$LIBROBLOX_PATH" ]; then
  echo "ERROR: lib/arm64-v8a/libroblox.so not found"
  exit 1
fi

python3 scripts/analyze_libroblox.py "$LIBROBLOX_PATH" "$LLVM_BIN/llvm-objdump" > /tmp/forensic_disasm.txt || true
"$LLVM_BIN/llvm-readelf" -l -d "$LIBROBLOX_PATH" > /tmp/readelf_before.txt || true

rm -f "$WORK_DIR"/META-INF/*.SF "$WORK_DIR"/META-INF/*.RSA "$WORK_DIR"/META-INF/*.DSA \
      "$WORK_DIR"/META-INF/*.EC "$WORK_DIR"/META-INF/MANIFEST.MF

cp build/libephs.so "$WORK_DIR/lib/arm64-v8a/libephs.so"
patchelf --add-needed libephs.so "$LIBROBLOX_PATH"

"$LLVM_BIN/llvm-readelf" -l -d "$LIBROBLOX_PATH" > /tmp/readelf_after.txt || true
"$LLVM_BIN/llvm-readelf" -l -d build/libephs.so > /tmp/readelf_ephs.txt || true

(
  cd "$WORK_DIR"
  rm -f ../unsigned.apk
  UNCOMP_LIST=()
  [ -f resources.arsc ] && UNCOMP_LIST+=(resources.arsc)
  while IFS= read -r -d '' f; do
    UNCOMP_LIST+=("${f#./}")
  done < <(find . -type f -name "*.so" -print0)
  if [ "${#UNCOMP_LIST[@]}" -gt 0 ]; then
    zip -0 -q ../unsigned.apk "${UNCOMP_LIST[@]}"
  fi
  zip -qr ../unsigned.apk . -x "resources.arsc" "*.so"
)

if "$BUILD_TOOLS/zipalign" --help 2>&1 | grep -q -- "-P "; then
  "$BUILD_TOOLS/zipalign" -f -P 16 4 apk_work/unsigned.apk apk_work/aligned.apk || \
  "$BUILD_TOOLS/zipalign" -f -p 4 apk_work/unsigned.apk apk_work/aligned.apk
else
  "$BUILD_TOOLS/zipalign" -f -p 4 apk_work/unsigned.apk apk_work/aligned.apk
fi

keytool -genkey -v -keystore apk_work/debug.keystore \
  -storepass android -alias androiddebugkey -keypass android \
  -keyalg RSA -keysize 2048 -validity 10000 -dname "CN=EPHS,O=Android,C=US"

"$BUILD_TOOLS/apksigner" sign \
  --ks apk_work/debug.keystore \
  --ks-pass pass:android --key-pass pass:android \
  --v1-signing-enabled true \
  --v2-signing-enabled true \
  --v3-signing-enabled true \
  --out ephs-roblox-2.749.1427.apk \
  apk_work/aligned.apk

"$BUILD_TOOLS/apksigner" verify --verbose ephs-roblox-2.749.1427.apk
"$BUILD_TOOLS/zipalign" -c 4 ephs-roblox-2.749.1427.apk
"$BUILD_TOOLS/aapt2" dump badging ephs-roblox-2.749.1427.apk | head -n 15

{
  echo "EPHS-CI-REPORT run=$GITHUB_RUN_ID apk=ephs-roblox-2.749.1427.apk status=VERIFIED"
  echo '```'
  ls -lh build/libephs.so ephs-roblox-2.749.1427.apk
  echo "=== Base APKs ==="
  ls -la apk_work/unzipped | head -n 30
  echo "=== libtrampoline.so dynsym ==="
  "$LLVM_BIN/llvm-readelf" --dyn-syms "$WORK_DIR/lib/arm64-v8a/libtrampoline.so" 2>/dev/null | head -n 40 || true
  echo "=== SO files ==="
  find "$WORK_DIR/lib" -type f -name "*.so" | sort
  echo "=== DEX markers ==="
  WORK_DIR="$WORK_DIR" python3 - <<'PY'
import glob, os
wd = os.environ["WORK_DIR"]
for dex in sorted(glob.glob(f"{wd}/classes*.dex")):
    data = open(dex, "rb").read()
    hits = [p.decode() for p in [b"pairip", b"Pairip", b"NativeInputInterface", b"nativePassInputBatch", b"GET_SIGNATURES", b"GET_SIGNING_CERTIFICATES"] if p in data]
    if hits:
        print(os.path.basename(dex), hits)
PY
  echo "=== Manifest XML excerpt ==="
  "$BUILD_TOOLS/aapt2" dump xmltree ephs-roblox-2.749.1427.apk --file AndroidManifest.xml | grep -iE "extractNativeLibs|application|pairip|provider|process" | head -n 40
  echo "=== libephs.so readelf ==="
  cat /tmp/readelf_ephs.txt
  echo "=== libroblox.so readelf diff (before vs after patchelf) ==="
  diff -u /tmp/readelf_before.txt /tmp/readelf_after.txt | head -n 100 || true
  echo '```'
} > /tmp/ci_rep.txt
gh issue comment 1 --body-file /tmp/ci_rep.txt || true

{
  echo "EPHS-FORENSIC run=$GITHUB_RUN_ID"
  echo '```'
  head -c 60000 /tmp/forensic_disasm.txt
  echo ""
  echo '```'
} > /tmp/ci_forensic.txt
gh issue comment 1 --body-file /tmp/ci_forensic.txt || true
