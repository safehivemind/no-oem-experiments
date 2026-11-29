#!/bin/bash
# Build the fixed QuickJS WASI engine (no SIMD) -> ../runtime/engine.wasm.
# No -msimd128: must run on the non-SIMD Chicory interpreter (and later wasm3),
# the only wasm runtimes that work on a locked GrapheneOS device (no JIT/execmem).
set -euo pipefail
cd "$(dirname "$0")"

CC=${WASI_SDK:?Set WASI_SDK}/bin/clang
SYSROOT=$WASI_SDK/share/wasi-sysroot
[ -x "$CC" ] || { echo "missing wasi-sdk in tools/ (download wasi-sdk-33)"; exit 1; }
[ -d "${QUICKJS_ROOT:?Set QUICKJS_ROOT}" ] || { echo "missing tools/quickjs-ng source"; exit 1; }

mkdir -p ../runtime
"$CC" --target=wasm32-wasip1 --sysroot="$SYSROOT" \
  -O2 -DQJS_BUILD_LIBC=0 -D_GNU_SOURCE -I "$QUICKJS_ROOT" \
  engine.c "$QUICKJS_ROOT/dtoa.c" "$QUICKJS_ROOT/libregexp.c" \
  "$QUICKJS_ROOT/libunicode.c" "$QUICKJS_ROOT/quickjs.c" \
  -lm -o ../runtime/engine.wasm

echo "engine.wasm: $(stat -c%s ../runtime/engine.wasm) bytes"
echo "sha256: $(sha256sum ../runtime/engine.wasm | cut -d' ' -f1)"
