# External inputs

Keep large upstream tools outside this repository. Their versions and hashes
belong in each run's dependency manifest, alongside the source revision.

- SiLabs SDK 2025.6.3 / SLC 5.11 / ARM GCC 12.2: `SILABS_SDK`, `SILABS_SLC`,
  `ARM_GCC_DIR`, `SILABS_COMMANDER`. Obtain from Silicon Labs / Arm and retain
  vendor license notices. No SDK or proprietary provisioning material is copied.
- blst 0.3.16: `BLST_ROOT`, pointing at its `blst/` directory with `src/` and
  `bindings/`. Source: https://github.com/supranational/blst .
- Desktop Helios 0.11.0 checkout: `HELIOS_ROOT`; used only for independent
  reference verification, not compiled into the chip. Pin the exact revision.
- Android platform/build-tools 34: `ANDROID_SDK_ROOT`; Chicory 1.7.5 runtime,
  wasm, wasi and log jars: `CHICORY_LIBS`. Obtain from Android SDK Manager and
  Maven Central (`com.dylibso.chicory`).
- WASI SDK 33 and QuickJS-ng 0.15.1: `WASI_SDK`, `QUICKJS_ROOT`. Our small
  `pixel/loader/tools/engine.c` wrapper is included. Build the engine and
  copy `loader/runtime/engine.wasm` to `supervisor/assets/engine.wasm` before APK
  construction. That asset's digest is a measured input, not an assumed constant.
- APK/OTA/AVB signing keys are private external inputs. `APK_KEYSTORE`,
  `APK_STORE_PASSWORD`, `APK_KEY_PASSWORD`, `APK_KEY_ALIAS` select the APK key.
  `PIXEL_STAGING` points to the operator's private OTA/AVB key workspace; `AVBROOT`
  selects the OTA tool. No credentials are generated or published by basic tests.
- Python verifier dependencies: `requirements.txt`; JVM and OpenSSL headers for
  native tests; Foundry with solc 0.8.21 for contracts.

Build scripts do not make historical images bit-identical by assertion. Record
actual output digests and attest the new builds. Dependency closure/pinning and a
clean-machine build remain release gates until exercised for the chosen run.

Reviewer-only dependencies are in `tools/requirements-verify.txt`; historical
data replay dependencies are in `tools/requirements-data.txt`. Those paths do
not require the firmware, Android or Foundry toolchains. Android certificate
parsing uses packaged root material under `data/pixel/roots.json`.
