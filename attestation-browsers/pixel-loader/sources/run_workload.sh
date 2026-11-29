#!/bin/bash
# End-to-end: build loader -> install -> push workload.js -> run -> pull -> verify.
# Proves the base/workload split: swap the .js, get a new workload id, no reflash.
set -euo pipefail
cd "$(dirname "$0")/.."

PKG=com.edgetee.loader
REMOTE=/sdcard/Android/data/$PKG/files
WORKLOAD="${1:-workloads/sum/sum.js}"
INPUT="${2:-{\"nums\":[1,2,3,4]}}"
NONCE="${3:-00}"
LOADER_HASH="${LOADER_HASH:-}"          # optional: pin the expected verifiedBootHash

echo "=== build ==="
( cd app && bash build.sh )

echo "=== install ==="
adb install -r app/build/edgetee-loader.apk

echo "=== push workload ($WORKLOAD) ==="
adb shell "mkdir -p $REMOTE" 2>/dev/null || true
adb shell "rm -f $REMOTE/workload.pem $REMOTE/workload.json $REMOTE/workload.err" 2>/dev/null || true
adb push "$WORKLOAD" "$REMOTE/workload.js"

echo "=== run loader (input=$INPUT nonce=$NONCE) ==="
adb shell "am start -W -n $PKG/.LoaderActivity \
    -e input '$INPUT' -e nonce $NONCE -e strongbox true" >/dev/null
sleep 2

if adb shell "ls $REMOTE/workload.err" >/dev/null 2>&1; then
    echo "--- device error ---"; adb shell "cat $REMOTE/workload.err"; exit 1
fi

echo "=== pull results ==="
adb pull "$REMOTE/workload.pem"  /tmp/workload.pem
adb pull "$REMOTE/workload.json" /tmp/workload.json
cat /tmp/workload.json

echo "=== verify (cert chain + transcript signature) ==="
ARGS=(/tmp/workload.pem "$WORKLOAD" --nonce "$NONCE" --record /tmp/workload.json)
[ -n "$LOADER_HASH" ] && ARGS+=(--loader-hash "$LOADER_HASH")
python3 verifier/verify_workload.py "${ARGS[@]}"
