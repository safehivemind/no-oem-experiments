#!/usr/bin/env bash
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
BLST_TAG=v0.3.16
BLST_COMMIT=e7f90de551e8df682f3cc99067d204d8b90d27ad
export BLST_ROOT=$ROOT/.local/blst-$BLST_TAG
[ -d "$BLST_ROOT" ] || git -c advice.detachedHead=false clone --quiet --depth 1 --branch "$BLST_TAG" https://github.com/supranational/blst "$BLST_ROOT"
[ "$(git -C "$BLST_ROOT" rev-parse HEAD)" = "$BLST_COMMIT" ] || { echo "blst checkout is not $BLST_TAG ($BLST_COMMIT)" >&2; exit 1; }
[ -z "$(git -C "$BLST_ROOT" status --porcelain)" ] || { echo "blst checkout has local changes" >&2; exit 1; }
OUT=$ROOT/silabs/light-client/build/live
mkdir -p "$OUT"
cp "$ROOT"/fixtures/sepolia/* "$OUT/"
export EVIDENCE_DIR=$ROOT/silabs/light-client/evidence/consensus-blst-$BLST_TAG
mkdir -p "$EVIDENCE_DIR"
bash "$ROOT/silabs/light-client/tests/run_native.sh" 2>&1 | tee "$EVIDENCE_DIR/run.log"
