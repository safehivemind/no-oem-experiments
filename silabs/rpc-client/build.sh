#!/usr/bin/env bash
# Build isolated chip client. No device writes. SDK cache/config may be updated.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")" && pwd)
HERE=$ROOT/fw
SDK=${SILABS_SDK:?Set SILABS_SDK to the installed SDK 2025.6.3}
GCC=${ARM_GCC_DIR:?Set ARM_GCC_DIR to ARM GCC 12.2}
SLC=${SILABS_SLC:-slc}
COMMANDER=${SILABS_COMMANDER:-commander}
OUT=$ROOT/build
GEN=$OUT/generated
mkdir -p "$OUT"
# 2. slc config (idempotent).
"$SLC" configuration --sdk "$SDK" >/dev/null
"$SLC" configuration --gcc-toolchain "$GCC" >/dev/null
"$SLC" signature trust --sdk "$SDK" >/dev/null

# 3. Generate the makefile project.
mkdir -p "$GEN"
"$SLC" generate "$HERE/rpc_client.slcp" \
    -d "$GEN" -np -o makefile --sdk "$SDK" --toolchain gcc \
    --with brd2719a -name=rpc_client

# SLC preserves existing generated copies on repeated generation. Sync our
# authored sources so an incremental build cannot link stale firmware code.
for source in app_process.c app_process.h protocol.c protocol.h graffiti.c graffiti.h \
              application_sign.c application_sign.h application_v1.c application_v1.h \
              admission_v1.c admission_v1.h \
              peer_v1.c peer_v1.h \
              chain_view_v1.c chain_view_v1.h policy_reader.h \
              peer_exchange_v1.c peer_exchange_v1.h tls_pin.c tls_pin.h \
              scope_seed_v1.c scope_seed_v1.h \
              scope_custody_v1.c scope_custody_v1.h \
              scope_keys.c scope_keys.h \
              scope_transfer.c scope_transfer.h scope_session.c scope_session.h \
              scope_seed_transfer.c scope_seed_transfer.h \
              scope_selftest.c scope_selftest.h \
              policy.h rpc_root.h \
              app_se_manager_attestation.c app_se_manager_attestation.h \
              app_se_manager_macro.h app_init.c app_init.h; do
  cp "$HERE/$source" "$GEN/$source"
done

# 4. Patch the dropped bootloader include (R1 §1b gotcha).
sed -i '/^INCLUDES += \\$/a\ -I$(SDK_PATH)/platform/bootloader \\' "$GEN/rpc_client.project.mak"

# 5. mbedTLS config for public-server interop (R1 §2f/§2g).
CFG="$GEN/config/sl_mbedtls_config.h"
sed -i 's/^#define SL_MBEDTLS_SSL_IN_CONTENT_LEN.*/#define SL_MBEDTLS_SSL_IN_CONTENT_LEN  16384/' "$CFG"
sed -i 's/^#define SL_MBEDTLS_SSL_OUT_CONTENT_LEN.*/#define SL_MBEDTLS_SSL_OUT_CONTENT_LEN  4096/' "$CFG"
sed -i 's/^#define SL_MBEDTLS_SSL_MAX_FRAGMENT_LENGTH.*/#define SL_MBEDTLS_SSL_MAX_FRAGMENT_LENGTH  0/' "$CFG"
sed -i 's/^#define SL_MBEDTLS_KEY_EXCHANGE_ECDHE_ECDSA_ENABLED.*/#define SL_MBEDTLS_KEY_EXCHANGE_ECDHE_ECDSA_ENABLED  1/' "$CFG"
sed -i 's/^#define SL_MBEDTLS_KEY_EXCHANGE_ECDHE_RSA_ENABLED.*/#define SL_MBEDTLS_KEY_EXCHANGE_ECDHE_RSA_ENABLED  1/' "$CFG"
grep -q SLI_MBEDTLS_AUTODETECT_CIPHERSUITES "$CFG" || \
  sed -i '/^#define SL_MBEDTLS_CONFIG_H/a #define SLI_MBEDTLS_AUTODETECT_CIPHERSUITES' "$CFG"
# SNI: set_hostname alone only drives cert verify; without this define the ext is
# never sent and Google-fronted hosts reject the hello (alert 40).
grep -q MBEDTLS_SSL_SERVER_NAME_INDICATION "$CFG" || \
  sed -i '/^#define SL_MBEDTLS_CONFIG_H/a #define MBEDTLS_SSL_SERVER_NAME_INDICATION' "$CFG"

# 5b. VCOM baud. The whole proxy is UART-bound (measured: 11 KB/s marginal at
# 115200 == line rate), so the link speed is the throughput knob.
sed -i "s/^#define SL_IOSTREAM_EUSART_VCOM_BAUDRATE .*/#define SL_IOSTREAM_EUSART_VCOM_BAUDRATE              ${VCOM_BAUD:-921600}/" \
    "$GEN/config/sl_iostream_eusart_vcom_config.h"
# RX buffer size. 8192 produced an image that never emits READY (does not boot),
# so this stays at the generated default until that is understood. Raising it was
# an attempt to hold a whole TLS handshake flight across the multi-second pause
# when the firmware stops reading to verify certificates.
sed -i "s/^#define SL_IOSTREAM_EUSART_VCOM_RX_BUFFER_SIZE .*/#define SL_IOSTREAM_EUSART_VCOM_RX_BUFFER_SIZE    ${VCOM_RX_BUF:-2048}/" \
    "$GEN/config/sl_iostream_eusart_vcom_config.h"

# 5c. Stack. The generated default is 4096 total, and do_request alone takes 816
# of it, leaving ~3.2 KB for the TLS handshake. A P-384 certificate chain
# verification does not fit: it wedges mid-verify with no error (github/anthropic
# roots are P-384; httpbin's RSA chain fits and hid this). RAM is not scarce here
# — 350 KB+ stays free — so give it real headroom.
sed -i "s/^#define SL_STACK_SIZE .*/#define SL_STACK_SIZE ${SL_STACK:-16384}/" \
    "$GEN/config/sl_memory_manager_region_config.h"

# 6. Build.
make -C "$GEN" -f rpc_client.Makefile -j"${JOBS:-8}"

# 7. Optional signing, separate from compilation. Never flashes.
if [ "${SIGN_FIRMWARE:-0}" != 1 ]; then exit 0; fi
# A signed live image must not bake zero adapter or registry addresses.
python3 "$ROOT/tests/validate_live_policy.py"
: "${SIGNING_KEY:?Set SIGNING_KEY to the already-provisioned board signing key}"
KEY=$SIGNING_KEY
"$COMMANDER" convert "$GEN/build/debug/rpc_client.s37" \
    --secureboot --keyfile "$KEY" -o "$OUT/rpc_client_signed.s37"

echo "OK -> $OUT/rpc_client_signed.s37"
