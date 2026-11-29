#!/usr/bin/env bash
# AOSP emulator UI/install rehearsal. StrongBox and AVB claims require the Pixel.
set -euo pipefail

ADB=${ADB:-adb}
SERIAL=${SERIAL:-emulator-5554}
run() { "$ADB" -s "$SERIAL" "$@"; }
prop() { run shell getprop "$1" | tr -d '\r'; }

if [ "$(prop ro.kernel.qemu)" != 1 ]; then
  echo "refusing to provision device owner on a non-emulator" >&2
  exit 1
fi
if [ "$(prop sys.boot_completed)" != 1 ]; then
  echo "emulator has not completed boot" >&2
  exit 1
fi

package_path=$(run shell pm path com.edgetee.supervisor | tr -d '\r')
if [ "$package_path" != 'package:/system/priv-app/com.edgetee.supervisor/base.apk' ]; then
  echo "unexpected supervisor code path: $package_path" >&2
  exit 1
fi
echo "PASS measured-install path: $package_path"

owners=$(run shell dpm list-owners)
if ! printf '%s' "$owners" | grep -q 'com.edgetee.supervisor/.DemoAdminReceiver'; then
  run shell dpm set-device-owner com.edgetee.supervisor/.DemoAdminReceiver
fi
run shell am start -S -n com.edgetee.supervisor/.MainActivity >/dev/null
run shell input keyevent 3
run shell am start -n com.edgetee.supervisor/.MainActivity >/dev/null

mode=$(run shell dumpsys activity activities | sed -n '/LockTaskController:/,+1p' | tail -1 | tr -d '\r')
if ! printf '%s' "$mode" | grep -q 'mLockTaskModeState=LOCKED'; then
  echo "kiosk did not enter lock task: $mode" >&2
  exit 1
fi
echo 'PASS device-owner lock task'

run shell uiautomator dump /sdcard/no-oem-window.xml >/dev/null
ui=$(run shell cat /sdcard/no-oem-window.xml)
for expected in 'No-OEM' 'Kiosk active (lock task)' 'GENERATE PHONE EVIDENCE AND CID'; do
  if ! printf '%s' "$ui" | grep -q "$expected"; then
    echo "missing UI text: $expected" >&2
    exit 1
  fi
done
echo 'PASS visible No-OEM kiosk status and evidence action'

# AOSP emulator has no StrongBox; this must be an explicit error, not a fake cert.
if ! run shell pm list features | grep -q 'android.hardware.strongbox_keystore'; then
  read -r tap_x tap_y < <(printf '%s' "$ui" | python3 -c '
import re, sys, xml.etree.ElementTree as ET
root = ET.fromstring(sys.stdin.read())
button = next(n for n in root.iter("node") if n.get("text") == "GENERATE PHONE EVIDENCE AND CID")
x1, y1, x2, y2 = map(int, re.findall(r"\d+", button.get("bounds")))
print((x1 + x2) // 2, (y1 + y2) // 2)
')
  failed=false
  for attempt in 1 2 3; do
    run shell input tap "$tap_x" "$tap_y"
    sleep 2
    run shell uiautomator dump /sdcard/no-oem-window.xml >/dev/null
    ui=$(run shell cat /sdcard/no-oem-window.xml)
    if printf '%s' "$ui" | grep -q 'Evidence generation failed: android.security.keystore.StrongBoxUnavailableException'; then
      failed=true
      break
    fi
  done
  if [ "$failed" != true ]; then
    echo 'missing explicit StrongBox-unavailable error' >&2
    exit 1
  fi
  echo 'PASS no-StrongBox emulator fails evidence generation visibly'
fi
