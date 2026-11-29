# Pixel participant

The system-installed supervisor hashes the calling APK/splits, reads contract
policy and executes the selected policy module before signing with its StrongBox
node key. The OTA wrapper puts that supervisor inside the measured boot image.
This folder contains the small added code and image-construction wrapper; the
published upstream OS and Android tools are external inputs.

Start with `../docs/VERIFY.md` and `../data/pixel/`, not a phone flash. The capture
verifier under `supervisor/tools/` checks the existing node/image transcript
format; `verifier/verify.py` supplies the Android chain/extension parser using
packaged published roots. It does not yet implement the common peer-exchange
receipt. Fresh image measurements and enrollment remain pending.
The current emulator and physical-device observations, plus the exact limits
of build reproducibility, are in `../docs/PIXEL-BUILD-AND-REHEARSAL.md`.

## No-OEM rehearsal component

The supervisor signing path calls the on-device Helios proof bridge and
requires a verified peer-policy decision before it signs. The JNI source now
pins and proves the deployed DemoV1 account/runtime and pause slot, as well as
the separate AppRegistry workload policy. It still reports
`peer_policy_verified=false` and `policy_verified=false`, so signing fails
closed in every boot mode. DemoV1 is currently paused with no categories.
The source change has not been installed on the Pixel. The older `ChainClient`
RPC helper remains in source for historical comparison but is not called by
the signing service.

`PixelProtocolV1` implements the frozen 520-byte peer transcript, P-256 and
secp256k1 identity signature math, 32-byte scope-seed parcel, independent
custody/application key derivation, exact
DemoV1 graffiti digest and possession message. `DemoV1RequestCodec` computes
the contract's ABI/Keccak request context. The application signer now emits
low-S raw P-256 signatures over the v1 digest for category and overall scopes.
The obsolete PKCS8 private-key parcel was removed. The shared peer and
application fixtures pass locally. These primitives are not yet connected to
production key custody, a verified peer admission decision or a live transfer.

`PeerTranscriptGate` now checks a directed peer transcript against the deployed
application address, its intended local member/category/challenge, expiry,
authenticated sender identity and signature, a finalized-policy callback and
an atomic replay-store callback. The callback implementations are deliberately
absent until the device can verify the platform evidence and finalized DemoV1
member/category/commitment slots. A mock callback passing host tests does not
make a live peer decision. `PixelProtocolV1` also emits raw P-256 custody proof
and prefixed application-key possession proof signatures for `DemoV1.execute`.

The launcher is a No-OEM preflight screen. On a measured `/system` install,
"Generate phone evidence and CID" writes a signed, self-contained HTML file
under `/sdcard/Android/data/com.edgetee.supervisor/files/no-oem/`, computes a
CIDv1 raw/SHA-256 address from those exact bytes, and shows its QR. It labels
the file `preflight_only`, `policy_authority=none`, and `online_action=not_performed`.
The QR address may exist before the block is pinned; it will not resolve until
the same raw block is published. During the unlocked rehearsal, pull the file
with ADB and run:

```sh
python3 pixel/verifier/verify_preflight.py /path/to/baf...html
```

For a locked candidate, use `--require-locked --expected-vbmeta-digest HEX`
and `--expected-apk-sha256 HEX` with the reviewed build values. The expected
image digest is mandatory with `--require-locked`; a self-signed custom OS
image needs that independent pin.
The verifier checks the CID, signed canonical fields, both Google-rooted
StrongBox chains, package identity, image-link signature and, for locked mode,
the image digest and verified-boot posture. It intentionally cannot certify
policy admission or the online peer action. Subsequent unlocked Pixel OTAs
exercised the phone-produced page and QR; exact image and evidence hashes are
in `../docs/PIXEL-BUILD-AND-REHEARSAL.md`.

The APK also contains a device-admin receiver and a Home activity. On a fresh
test setup, after this APK is in `/system`, the provisioning command to rehearse
is:

```sh
adb shell dpm set-device-owner com.edgetee.supervisor/.DemoAdminReceiver
```

Provisioning was tested on the unlocked Pixel. Once the
app is device owner, its visible activity allowlists only itself for Android
lock-task mode and becomes the persistent Home activity. The signed document
records both `device_owner` and `lock_task_active` as app observations,
separately from bootloader lock. They are not hardware-attested. This is a
dedicated user interface, not a claim that Android stops all other apps or
system processes; an ordinary background probe app could be installed while
lock task was active. The kiosk retry build reentered lock task automatically
after reboot. Confirm OEM unlocking remains available before making
the kiosk hard to leave; bootloader unlock still wipes app data and StrongBox
keys. Locking the bootloader wipes this device-owner provisioning, so repeat it
after each lock transition.

For the development USB transport, run
`bash pixel/tests/phone_light_client/start_relays.sh`. It starts the two
untrusted byte relays on `build host A` and a watcher that restores the Pixel's ADB
reverse rules after a phone reboot or USB reconnect. Removing both rules in a
test caused restoration within eight seconds. The watcher runs only while the
build-host-A-side process remains alive; rerun the command after a build host A restart.
The phone still verifies finalized data and proofs itself.

`supervisor/assets/module.js` is the single policy-module source. Module delivery
through MainActivity grants no authority: the signing gate checks the module hash
against the contract. The earlier signed local-allowlist path has been removed.

For optional builds see `../docs/DEPENDENCIES.md`. `supervisor/run_host_tests.sh`
needs only a JVM. Building an APK is not evidence that it ran from a locked,
accepted boot image.
