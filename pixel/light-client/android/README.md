# No-OEM Android Helios bridge

This crate pins Helios at commit `89ac422fdf989ac9637bfa646f258316c06fb17d`
and builds an ARM64 JNI library for the Pixel supervisor. `Cargo.lock` pins the
Rust dependency graph. The checkpoint and execution transport are compile-time
inputs and become part of the measured library. There is no runtime checkpoint
fallback. The code verifies Sepolia finalized block metadata and exact
DemoV1 category, member, session-key and scope-key storage proofs at a single
verified state root. It reports `pixel_category_verified`,
`peer_policy_verified`, or `scope_keys_verified` only after the corresponding
proof and semantic checks pass. The general application-signing
`policy_verified` result remains false; the source does not yet establish a
live admitted member, peer decision, or claim.

Build with Android NDK 27.2.12479018 or a reviewed replacement:

```sh
export ANDROID_NDK_HOME=/path/to/android-ndk/27.2.12479018
export NO_OEM_CHECKPOINT=0x... # Beacon finalized block root, not execution block hash
export NO_OEM_CONSENSUS_RPC=https://... # untrusted consensus-byte source
export NO_OEM_EXECUTION_RPC=https://... # untrusted proof-byte source
python3 ../../tools/verify_beacon_checkpoint.py "$NO_OEM_CHECKPOINT" \
  --consensus-url "$NO_OEM_CONSENSUS_RPC"
export CC_aarch64_linux_android="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android35-clang"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$CC_aarch64_linux_android"
cargo build --locked --target aarch64-linux-android
"$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-strip" \
  --strip-unneeded -o /tmp/libno_oem_light_client.so \
  target/aarch64-linux-android/debug/libno_oem_light_client.so
```

Treat the checkpoint preflight as a build gate. It requires a canonical Beacon
header whose root matches the pin and a light-client bootstrap for the same
slot. An execution RPC's `eth_getBlockByNumber("finalized").hash` is the wrong
type of hash; it caused the locked V2 image to display HTTP 502 on Sepolia.

Set `NO_OEM_NATIVE_LIB=/tmp/libno_oem_light_client.so` and
`NO_OEM_REQUIRE_NATIVE=1` when running `pixel/build_apk.sh`. That build
automatically DEXes the matching Android TLS verifier and Kotlin runtime in
`vendor/`; their origins and hashes are recorded there. A different
checkpoint, endpoint, JAR or library produces a different APK and requires a
new measured image.

For the 2026-09-23 unlocked phone **development test**, the execution URL was
`http://127.0.0.1:18889`. The consensus URL was
`http://127.0.0.1:18887`. The phone's ADB reverse tunnel routed both to a host
that fetched public archive proofs. The host is only an untrusted source of
bytes: a changed storage value was rejected on the Pixel. Android rejected
the archive provider's direct TLS certificate as revoked, so do not assume
that URL is a working direct phone transport. The consensus relay fetches
`https://lodestar-sepolia.chainsafe.io`; direct shell-harness bootstrap failed
even after the phone joined Wi-Fi. A direct network transport can be selected
for a later image only after it succeeds on the phone.

With the unlocked phone connected to `build host A`, run the repeatable JNI test
without configuring phone networking:

```sh
bash pixel/tests/phone_light_client/run.sh \
  /path/to/libno_oem_light_client.so \
  0x0000000000000000000000000000000000000000000000000000000000000000
```

The test runner builds its own shell harness, starts two host-side relay
processes, sets ADB reverse ports and prints the Pixel's JSON result. It does
not install the supervisor or modify a boot image. The full successful proof
and tampered-proof rejection are under `pixel/tests/evidence/`.
After an OTA reboot, `bash pixel/tests/phone_light_client/start_relays.sh`
restores the two ADB reverse ports for the installed app without rebuilding
or changing the APK.
