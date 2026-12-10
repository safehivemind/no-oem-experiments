#!/usr/bin/env bash
# Usage: build.sh writer|reader. Generates, builds and signs one variant. Never flashes.
set -euo pipefail
V=${1:?writer|reader}
HERE=$(cd "$(dirname "$0")" && pwd)
HW=$HERE/../hw
SDK=$HW/simplicity_sdk
SLC=$HW/slc_cli/slc
COMMANDER=$HW/commander/commander
KEY=$HW/keys/secureboot_20a716fffeb31dae_priv.pem
SRC=$HERE/build/src_$V
GEN=$HERE/build/gen_$V
rm -rf "$SRC" "$GEN"; mkdir -p "$SRC"
cp "$HERE"/fw/common/*.[ch] "$HERE/fw/$V/app_process.c" "$SRC/"
sed "s/VARIANT/$V/g" "$HERE/fw/common/custody.slcp.in" > "$SRC/custody_$V.slcp"
"$SLC" configuration --sdk "$SDK" >/dev/null
"$SLC" configuration --gcc-toolchain "$HW/arm-gnu-toolchain-12.2.rel1-x86_64-arm-none-eabi" >/dev/null
"$SLC" signature trust --sdk "$SDK" >/dev/null
"$SLC" generate "$SRC/custody_$V.slcp" -d "$GEN" -np -o makefile --sdk "$SDK" --toolchain gcc \
    --with brd2719a -name=custody_$V
sed -i '/^INCLUDES += \\$/a\ -I$(SDK_PATH)/platform/bootloader \\' "$GEN/custody_$V.project.mak"
make -C "$GEN" -f custody_$V.Makefile -j8
"$COMMANDER" convert "$GEN/build/debug/custody_$V.s37" --secureboot --keyfile "$KEY" \
    -o "$HERE/images/custody_${V}_signed.s37"
