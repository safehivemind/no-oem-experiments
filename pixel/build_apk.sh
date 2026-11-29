#!/bin/bash
# Generic manual APK build (javac -> d8 -> aapt2 -> canon -> zipalign -> apksigner).
#   ./build_apk.sh <dir> <java-package-path> <out-name>
set -euo pipefail
cd "$(dirname "$0")"
ROOT="$(pwd)"
DIR="$1"; PKGPATH="$2"; OUT="$3"

SDK=${ANDROID_SDK_ROOT:?Set ANDROID_SDK_ROOT}
PLATFORM="$SDK/platforms/android-34/android.jar"
BT="$SDK/build-tools/34.0.0"
[ -f "$PLATFORM" ] || { echo "missing $PLATFORM"; exit 1; }

cd "$DIR"
rm -rf build/apk && mkdir -p build/apk/classes build/apk/dex

# Optional: Chicory wasm interpreter + engine/module assets (the bootstrapper needs both).
JARS=""
AAPT_ASSETS=""
if [ -d assets ]; then AAPT_ASSETS="-A assets"; fi
AAPT_RES=""
if [ -d res ]; then
  "$BT/aapt2" compile --dir res -o build/apk/res.zip
  AAPT_RES="-R build/apk/res.zip"
fi
if [ -f USES_WASM ]; then
  LIBS=${CHICORY_LIBS:?Set CHICORY_LIBS to Chicory 1.7.5 jars}; V=1.7.5
  for m in runtime wasm wasi log; do
    [ -f "$LIBS/$m-$V.jar" ] || { echo "missing $LIBS/$m-$V.jar"; exit 1; }
  done
  JARS="$LIBS/runtime-$V.jar:$LIBS/wasm-$V.jar:$LIBS/wasi-$V.jar:$LIBS/log-$V.jar"
fi
if [ -n "${NO_OEM_NATIVE_LIB:-}" ]; then
  for support in rustls-platform-verifier-android-0.1.1.jar kotlin-stdlib-2.0.21.jar; do
    support_path="$ROOT/light-client/android/vendor/$support"
    [ -f "$support_path" ] || { echo "missing $support_path"; exit 1; }
    JARS="${JARS:+$JARS:}$support_path"
  done
fi

javac -source 11 -target 11 -nowarn -d build/apk/classes \
      -cp "$PLATFORM${JARS:+:$JARS}" src/$PKGPATH/*.java
"$BT/d8" --lib "$PLATFORM" --min-api 28 --output build/apk/dex \
    $(find build/apk/classes -name '*.class') ${JARS:+$(echo "$JARS" | tr ':' ' ')}
"$BT/aapt2" link -o build/apk/unsigned.apk -I "$PLATFORM" \
    --manifest AndroidManifest.xml $AAPT_ASSETS $AAPT_RES --target-sdk-version 34 --min-sdk-version 28
( cd build/apk/dex && zip -qjX ../unsigned.apk classes*.dex )
if [ -n "${NO_OEM_NATIVE_LIB:-}" ]; then
  [ -f "$NO_OEM_NATIVE_LIB" ] || { echo "missing native library $NO_OEM_NATIVE_LIB"; exit 1; }
  mkdir -p build/apk/native/lib/arm64-v8a
  cp "$NO_OEM_NATIVE_LIB" build/apk/native/lib/arm64-v8a/libno_oem_light_client.so
  ( cd build/apk/native && zip -q0X ../unsigned.apk lib/arm64-v8a/libno_oem_light_client.so )
elif [ "${NO_OEM_REQUIRE_NATIVE:-0}" = 1 ]; then
  echo "NO_OEM_REQUIRE_NATIVE=1 but NO_OEM_NATIVE_LIB is unset"
  exit 1
fi
python3 "$ROOT/app/canon_zip.py" build/apk/unsigned.apk build/apk/canon.apk
"$BT/zipalign" -f -p 4 build/apk/canon.apk build/apk/aligned.apk

KS=${APK_KEYSTORE:?Set APK_KEYSTORE to a private development keystore}
"$BT/apksigner" sign --ks "$KS" --ks-pass env:APK_STORE_PASSWORD --key-pass env:APK_KEY_PASSWORD \
    --ks-key-alias "${APK_KEY_ALIAS:-androiddebugkey}" --out "build/$OUT.apk" build/apk/aligned.apk
echo "OK: $DIR/build/$OUT.apk ($(stat -c%s build/$OUT.apk) bytes)"
