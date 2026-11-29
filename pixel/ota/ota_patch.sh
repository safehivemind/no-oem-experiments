#!/bin/bash
# Turn a published GrapheneOS OTA into OUR OTA:
#   upstream OTA -> unpack system -> inject the supervisor -> repack -> avbroot re-sign -> VERIFY
#
# WHY unpack/pack instead of editing the extracted system.img in place:
# the extracted image is filesystem + dm-verity hashtree + FEC + AVB footer. Writing into
# the filesystem with debugfs leaves the hashtree and footer describing the OLD data, and
# `ota patch --replace` does NOT validate that -- it emits an OTA whose vbmeta descriptor
# disagrees with the shipped image. Every fastboot step then reports OKAY and the device
# silently refuses to boot. `avb unpack` gives the bare filesystem; `avb pack` recomputes
# the hashtree, FEC and footer over our modified data.
#
# The verify gate at the end is not optional. It is the only cheap way to catch this.
set -euo pipefail

PIXEL_ROOT=$(cd "$(dirname "$0")/.." && pwd)
STAGING=${PIXEL_STAGING:?Set PIXEL_STAGING to private OTA keys and working area}
W=${W:-$STAGING/ota-work}
# avbroot's verify step extracts full partition images. Keep its scratch on
# the selected build volume, even when the host's root /tmp is nearly full.
export TMPDIR=${TMPDIR:-$W/tmp}
mkdir -p "$TMPDIR"
AVBROOT=${AVBROOT:-$STAGING/avbroot}
SUP=$PIXEL_ROOT/supervisor/build/supervisor.apk
PERMS=$PIXEL_ROOT/repro/privapp-permissions-edgetee.xml
IN="$1"
OUT="${2:-$W/patched-ota.zip}"
FIXED_TIME=202001010000
# The supervisor's codePath mtime must move with every release. PackageManager only
# re-collects a system package's certificates when the codePath mtime differs from the
# one it stored (ScanPackageUtils.collectCertificatesLI) or the partitions fingerprint
# changed (isDeviceUpgrading); we keep upstream's fingerprint, so a pinned mtime meant
# v6's one-shot signer was never adopted (ota/evidence/c1-device-2026-09-19.md).
BUILD_TIME=$(date -u +%Y%m%d%H%M)
WORK="$W/pk"

[ -f "$SUP" ] || { echo "missing $SUP"; exit 1; }
[ -x "$AVBROOT" ] || { echo "missing avbroot at $AVBROOT"; exit 1; }
rm -rf "$WORK" && mkdir -p "$WORK"

echo "=== 0. re-sign the supervisor with a one-shot key, then destroy the key ==="
# A same-signer APK installed to /data replaces the /system copy without changing the boot
# digest (tee-interop issue #3). With no live signer there can be no same-signer APK, and
# Android refuses the update: INSTALL_FAILED_UPDATE_INCOMPATIBLE. Across our own OTAs the
# /system copy's new signer is adopted ("System package ... signature changed; retaining
# data", ReconcilePackageUtils.java), so the UID and its keystore entries persist.
BT=${ANDROID_SDK_ROOT:?Set ANDROID_SDK_ROOT}/build-tools/34.0.0
KS="$WORK/oneshot.jks"
keytool -genkeypair -keystore "$KS" -storepass oneshot -keypass oneshot -alias oneshot \
  -keyalg EC -groupname secp256r1 -sigalg SHA256withECDSA -validity 10000 \
  -dname "CN=edge-tee supervisor $(date -u +%Y%m%dT%H%M%SZ)" 2>/dev/null
SIGNED="$WORK/supervisor.apk"
"$BT/apksigner" sign --ks "$KS" --ks-pass pass:oneshot --key-pass pass:oneshot \
  --ks-key-alias oneshot --out "$SIGNED" "$SUP"
SIGNER=$("$BT/apksigner" verify --print-certs "$SIGNED" | sed -n 's/.*SHA-256 digest: //p')
[ ${#SIGNER} -eq 64 ] || { echo "could not read signer digest"; exit 1; }
shred -u "$KS"
SIGNERFILE="$WORK/edgetee-signer.txt"
printf '%s\n' "$SIGNER" > "$SIGNERFILE"
echo "  signer sha256 $SIGNER — key destroyed"

# A visible marker for the supervisor layer's version, so an OTA-delivered update to the
# privileged layer can be observed on the device without trusting the flashing process.
EDGETEE_VERSION="${EDGETEE_VERSION:-$(sha256sum "$SIGNED" | cut -c1-12)}"
VERFILE="$WORK/edgetee-version.txt"
printf '%s\n' "$EDGETEE_VERSION" > "$VERFILE"
echo "supervisor layer version: $EDGETEE_VERSION"

echo "=== 1. extract the pristine system image ==="
"$AVBROOT" ota extract --input "$IN" --directory "$WORK" -p system

echo "=== 2. unpack it into a bare filesystem + AVB info ==="
"$AVBROOT" avb unpack --input "$WORK/system.img" \
  --output-info "$WORK/sys.toml" --output-raw "$WORK/sys_raw.img"

# The historical system filesystem has under 4 MiB free. Grow the ext4 raw
# image by a fixed 64 MiB so the ARM64 Helios library fits; avb pack below
# regenerates its hashtree/footer over this exact resized filesystem.
truncate -s +64M "$WORK/sys_raw.img"
resize2fs "$WORK/sys_raw.img"
# avbroot retains the old total appended-image limit in sys.toml. Reserve 80
# MiB more overall for the larger filesystem, tree, FEC and footer.
python3 - "$WORK/sys.toml" <<'PY'
from pathlib import Path
import re
import sys

path = Path(sys.argv[1])
source = path.read_text()
match = re.match(r"image_size = (\d+)\n", source)
if match is None:
    raise SystemExit("missing top-level AVB image_size")
size = int(match.group(1)) + 80 * 1024 * 1024
path.write_text(f"image_size = {size}\n" + source[match.end():])
PY

echo "=== 3. inject the supervisor into the filesystem ==="
# Historical v7 images place the same package under EdgeteeSupervisor. Remove
# that copy before adding the No-OEM path so PackageManager sees one system APK.
debugfs -w "$WORK/sys_raw.img" >/dev/null 2>&1 <<DEOF
rm /system/priv-app/EdgeteeSupervisor/EdgeteeSupervisor.apk
rm /system/priv-app/com.edgetee.supervisor/base.apk
mkdir /system/priv-app/com.edgetee.supervisor
write $SIGNED /system/priv-app/com.edgetee.supervisor/base.apk
set_inode_field /system/priv-app/com.edgetee.supervisor/base.apk mode 0100644
write $PERMS /system/etc/permissions/privapp-permissions-edgetee.xml
set_inode_field /system/etc/permissions/privapp-permissions-edgetee.xml mode 0100644
write $VERFILE /system/etc/edgetee-version.txt
set_inode_field /system/etc/edgetee-version.txt mode 0100644
write $SIGNERFILE /system/etc/edgetee-signer.txt
set_inode_field /system/etc/edgetee-signer.txt mode 0100644
set_inode_field /system/etc/edgetee-version.txt mtime $FIXED_TIME
set_inode_field /system/etc/edgetee-version.txt atime $FIXED_TIME
set_inode_field /system/etc/edgetee-version.txt ctime $FIXED_TIME
set_inode_field /system/etc/edgetee-version.txt crtime $FIXED_TIME
ea_set /system/etc/edgetee-version.txt security.selinux u:object_r:system_file:s0\\000
set_inode_field /system/etc/edgetee-signer.txt mtime $FIXED_TIME
set_inode_field /system/etc/edgetee-signer.txt atime $FIXED_TIME
set_inode_field /system/etc/edgetee-signer.txt ctime $FIXED_TIME
set_inode_field /system/etc/edgetee-signer.txt crtime $FIXED_TIME
ea_set /system/etc/edgetee-signer.txt security.selinux u:object_r:system_file:s0\\000
set_inode_field /system/priv-app/com.edgetee.supervisor/base.apk mtime $BUILD_TIME
set_inode_field /system/priv-app/com.edgetee.supervisor/base.apk atime $FIXED_TIME
set_inode_field /system/priv-app/com.edgetee.supervisor/base.apk ctime $BUILD_TIME
set_inode_field /system/priv-app/com.edgetee.supervisor/base.apk crtime $BUILD_TIME
set_inode_field /system/priv-app/com.edgetee.supervisor mtime $BUILD_TIME
set_inode_field /system/priv-app/com.edgetee.supervisor atime $FIXED_TIME
set_inode_field /system/priv-app/com.edgetee.supervisor ctime $BUILD_TIME
set_inode_field /system/priv-app/com.edgetee.supervisor crtime $BUILD_TIME
set_inode_field /system/etc/permissions/privapp-permissions-edgetee.xml mtime $FIXED_TIME
set_inode_field /system/etc/permissions/privapp-permissions-edgetee.xml atime $FIXED_TIME
set_inode_field /system/etc/permissions/privapp-permissions-edgetee.xml ctime $FIXED_TIME
set_inode_field /system/etc/permissions/privapp-permissions-edgetee.xml crtime $FIXED_TIME
ea_set /system/priv-app/com.edgetee.supervisor/base.apk security.selinux u:object_r:system_file:s0\000
ea_set /system/priv-app/com.edgetee.supervisor security.selinux u:object_r:system_file:s0\000
ea_set /system/etc/permissions/privapp-permissions-edgetee.xml security.selinux u:object_r:system_file:s0\000
DEOF
if debugfs -R "stat /system/priv-app/EdgeteeSupervisor/EdgeteeSupervisor.apk" \
    "$WORK/sys_raw.img" 2>/dev/null | grep -q 'Inode:'; then
  echo "historical duplicate supervisor APK remains in system image"
  exit 1
fi
debugfs -R "stat /system/priv-app/com.edgetee.supervisor/base.apk" "$WORK/sys_raw.img" 2>/dev/null \
  | grep -q "Size: $(stat -c%s "$SIGNED")" || { echo "injection did not land"; exit 1; }
echo "  injected $(stat -c%s "$SIGNED") byte APK"

echo "=== 4. repack: recompute hashtree + FEC + footer over our data ==="
"$AVBROOT" avb pack --output "$WORK/system_signed.img" \
  --input-info "$WORK/sys.toml" --input-raw "$WORK/sys_raw.img" \
  --key "$STAGING/our_avb_key.pem"

echo "=== 5. re-sign the OTA with our keys (avbroot also swaps in our OTA cert) ==="
"$AVBROOT" ota patch \
  --input "$IN" --output "$OUT" \
  --replace system "$WORK/system_signed.img" \
  --key-avb  "$STAGING/our_avb_key.pem" \
  --key-ota  "$STAGING/ota-keys/ota_signing_key.pem" \
  --cert-ota "$STAGING/ota-keys/ota_signing_cert.x509.pem" \
  --rootless

echo "=== 6. VERIFY before this goes anywhere near a phone ==="
"$AVBROOT" ota verify \
  --input "$OUT" \
  --cert-ota "$STAGING/ota-keys/ota_signing_cert.x509.pem" \
  --public-key-avb "$STAGING/our_avb_pkmd.bin"

echo
echo "=== done and verified: $OUT ==="
ls -la "$OUT"
