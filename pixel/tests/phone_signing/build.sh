#!/usr/bin/env bash
# Build the disposable ordinary-app Binder probe on the configured build host.
set -euo pipefail
cd "$(dirname "$0")"
SDK=${ANDROID_SDK_ROOT:?Set ANDROID_SDK_ROOT}
KS=${APK_KEYSTORE:?Set APK_KEYSTORE}
BT="$SDK/build-tools/34.0.0"
rm -rf build
mkdir -p build/classes build/dex
javac -source 11 -target 11 -nowarn -cp "$SDK/platforms/android-34/android.jar" \
  -d build/classes src/com/nooem/signprobe/*.java
"$BT/d8" --lib "$SDK/platforms/android-34/android.jar" --min-api 28 \
  --output build/dex build/classes/com/nooem/signprobe/*.class
"$BT/aapt2" link -o build/unsigned.apk -I "$SDK/platforms/android-34/android.jar" \
  --manifest AndroidManifest.xml --target-sdk-version 34 --min-sdk-version 28
(cd build/dex && zip -qjX ../unsigned.apk classes*.dex)
"$BT/zipalign" -f -p 4 build/unsigned.apk build/aligned.apk
"$BT/apksigner" sign --ks "$KS" --ks-pass env:APK_STORE_PASSWORD \
  --key-pass env:APK_KEY_PASSWORD --ks-key-alias androiddebugkey \
  --out build/signprobe.apk build/aligned.apk
echo "built $PWD/build/signprobe.apk"
