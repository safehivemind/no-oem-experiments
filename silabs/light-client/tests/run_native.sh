#!/usr/bin/env bash
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
: "${BLST_ROOT:?Set BLST_ROOT to the blst 0.3.16 source directory}"
OUT=$ROOT/build/native
EVIDENCE_DIR=${EVIDENCE_DIR:-$ROOT/evidence/local-sprint}
mkdir -p "$OUT" "$EVIDENCE_DIR"
cc -shared -fPIC -O2 -DLC_HOST -D__BLST_PORTABLE__ -I"$BLST_ROOT/bindings" \
  "$ROOT/fw/bls_verify.c" "$ROOT/fw/consensus.c" "$BLST_ROOT/src/server.c" \
  "$BLST_ROOT/build/assembly.S" -lcrypto -o "$OUT/consensus.so"
python3 "$ROOT/tests/test_consensus.py" --library "$OUT/consensus.so" \
  --data "$ROOT/build/live" --output "$EVIDENCE_DIR/consensus-native.json"
cc -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer \
  -DLC_HOST -D__BLST_PORTABLE__ -I"$ROOT/fw" -I"$BLST_ROOT/bindings" \
  "$ROOT/tests/fuzz_consensus.c" "$ROOT/fw/consensus.c" "$ROOT/fw/bls_verify.c" \
  "$BLST_ROOT/src/server.c" "$BLST_ROOT/build/assembly.S" -lcrypto -o "$OUT/fuzz"
# LeakSanitizer is unavailable under the sandbox's tracing; verifier has no malloc.
ASAN_OPTIONS=detect_leaks=0 "$OUT/fuzz" > "$EVIDENCE_DIR/sanitizer.txt"
