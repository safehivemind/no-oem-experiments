#!/bin/bash
# Reproduce the unlocked Pixel Helios JNI test over ADB reverse, with no phone setup.
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
PIXEL=$(cd "$HERE/../.." && pwd)
SDK=${ANDROID_SDK_ROOT:?set ANDROID_SDK_ROOT to the Android SDK directory}
HOST=${NO_OEM_PHONE_HOST:?set NO_OEM_PHONE_HOST to the SSH host with the phone attached}
ADB=${NO_OEM_PHONE_ADB:?set NO_OEM_PHONE_ADB to the absolute adb path on the phone host}
SERIAL=${NO_OEM_PHONE_SERIAL:?set NO_OEM_PHONE_SERIAL to the adb serial}
LIB=${1:?usage: run.sh /path/to/libno_oem_light_client.so [0x32-byte-app-hash]}
APP_HASH=${2:-}

[[ -f "$LIB" ]] || { echo "missing $LIB" >&2; exit 1; }
[[ "$SERIAL" =~ ^[A-Za-z0-9]+$ ]] || { echo "invalid serial" >&2; exit 1; }
[[ -z "$APP_HASH" || "$APP_HASH" =~ ^0x[0-9a-fA-F]{64}$ ]] || {
  echo "app hash must be 0x plus 64 hex digits" >&2; exit 1;
}
[[ "$ADB" =~ ^/[A-Za-z0-9_./-]+$ ]] || { echo "invalid ADB path" >&2; exit 1; }

WORK=$(mktemp -d /tmp/no-oem-phone-light-client.XXXXXX)
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/classes" "$WORK/dex"
javac -source 11 -target 11 -nowarn -cp "$SDK/platforms/android-34/android.jar" \
  -d "$WORK/classes" "$HERE/LightClientBridge.java"
"$SDK/build-tools/34.0.0/d8" --lib "$SDK/platforms/android-34/android.jar" \
  --min-api 28 --output "$WORK/dex" \
  "$WORK/classes/com/edgetee/supervisor/LightClientBridge.class" \
  "$PIXEL/light-client/android/vendor/rustls-platform-verifier-android-0.1.1.jar" \
  "$PIXEL/light-client/android/vendor/kotlin-stdlib-2.0.21.jar"
zip -q0Xj "$WORK/harness.jar" "$WORK"/dex/classes*.dex
"$SDK/build-tools/34.0.0/zipalign" -f 4 "$WORK/harness.jar" "$WORK/harness-aligned.jar"

bash "$HERE/start_relays.sh"
scp "$WORK/harness-aligned.jar" "$LIB" "$HOST:/tmp/"
ssh "$HOST" "
  $ADB -s $SERIAL push /tmp/$(basename "$LIB") /data/local/tmp/libno_oem_light_client.so >/dev/null
  $ADB -s $SERIAL push /tmp/harness-aligned.jar /data/local/tmp/no-oem-harness.jar >/dev/null
  $ADB -s $SERIAL shell 'CLASSPATH=/data/local/tmp/no-oem-harness.jar app_process / com.edgetee.supervisor.LightClientBridge $APP_HASH'
"
