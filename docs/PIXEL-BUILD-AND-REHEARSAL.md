# Pixel build provenance and rehearsal log

Status: working record for the next No-OEM paper image, **not** a claim that
the final three-participant run has passed. The fresh peer and measured-code
gates are summarized in [the experiment report](REPORT.md); this file records
Pixel-specific build and rehearsal observations.

## What is reproducible today

There are three different objects to keep distinct:

1. **APK sources and unsigned package.** `pixel/build_apk.sh` compiles Java,
   DEX, resources and assets with Android SDK platform/build tools 34.0.0,
   Chicory 1.7.5 jars, `javac`, then canonicalizes and aligns the APK. In a
   two-run local check on 2026-09-22, the aligned unsigned APK was byte
   identical (`sha256 cadddcafebeafb50f62bbfb04f17b4aa7a8a5d6b41c7610122711f7a607eda98`)
   for the then-current source. The source has since changed; this hash is a
   test observation, not the final paper artifact.
2. **Signed APK.** Signing the same unsigned package twice with the disposable
   P-256 ECDSA test key produced different signed APK hashes, as expected for
   randomized ECDSA signatures. The test key is not a release key. A reader can
   rebuild and compare the unsigned package, then verify the *published* signed
   APK's certificate and digest. We have **not** shown bit-for-bit signed-APK
   reproducibility or source-to-release-signer reproducibility.
3. **Boot image and OTA.** The older `pixel-workspace/repro/build_image.sh` path
   fixes inode times and dm-verity salt; `pixel-workspace/repro/MANIFEST.md`
   records 15/15 identical rebakes for a pinned 2026-07 image and APK binary.
   That result does not transfer automatically to the next No-OEM OTA. The
   current `pixel-workspace/ota/ota_patch.sh` uses a fresh one-shot APK signer and
   wall-clock inode times to force Android package rescanning. It verifies the
   patched OTA with `avbroot ota verify`, but its output is not bit-for-bit
   reproducible from source without changing that signing/time policy.

For the paper, describe this as a **documented, independently checkable build
with a published exact binary and measurement**, and state the deterministic
substeps precisely. Do not call the entire signed OTA a reproducible build.
The signed OTA, extracted `vbmeta.img`, signed supervisor APK, APK signer
certificate, unsigned aligned APK, exact upstream GrapheneOS OTA, build-tool
versions, dependency hashes, source commit and build transcript must be retained.
Release them as downloadable artifacts with SHA-256 and size; GitHub source alone
cannot reconstruct the exact randomized signatures. Preserve the private AVB
and OTA signing keys off-repo. Reviewers can verify OTA signatures, AVB digest,
that `/system/priv-app/com.edgetee.supervisor/base.apk` hashes to the published
APK, and that the Pixel attests the same verified-boot digest.

## Measured resources and historical artifact

These are scoped measurements on 2026-09-22, not an estimate of a full AOSP or
GrapheneOS source build:

| Item | Observation |
| --- | --- |
| Working filesystem | 468 GiB total, 418 GiB used, 27 GiB free at audit time |
| Existing `~/pixel-staging` including two OTA files and scratch | 9.6 GiB |
| Existing `~/pixel-staging/ota-work` | 3.0 GiB |
| Existing local Android SDK | 693 MiB |
| Existing `pixel-workspace` experiment tree | 1.6 GiB |
| Historical v7 OTA | 1,568,227,467 bytes; SHA-256 `e185aeb1217eb284122961d818945e5fedd75414881c667c3c309b5d86ac1438` |
| Existing `avbroot` | 3.33.0 |
| Emulator test APK | 737,944 bytes; SHA-256 `287605da30d1fb3b2a562796fffa5b5f58c883cebf98db39cdf99c5e4532a577`, disposable signer; hash changes per signing |
| Current APK compile/sign time | about 11–20 seconds in observed local runs; no fresh OTA timing measured |
| Helios/No-OEM host and Android check cache | 6.0 GiB in `/tmp/no-oem-helios-target` after host tests and ARM64 `cargo check` |
| Temporary Android NDK r27c | 2.0 GiB in `/tmp/no-oem-android-sdk` |
| Native Helios test APK, disposable signer | 42,242,798 bytes; SHA-256 `35f391d6fbe4f8d511b7c3a1aea1c283216556ed683c8240c82dd1055ded5c06` |
| Native ARM64 library, stripped test build | 40,811,376 bytes; SHA-256 `99f28c34bcbc6b3bcab6580beff8aeaef309d77c9f20e1cb8fb83ea10bc865f0` |

The historical v7 OTA has vbmeta digest
`a51e0cd9c73722412cd1b69854f9b1273ed9407e10711744d425f7fb1c33f122`.
It is the **prior** image installed on the locked Pixel 6a
`<pixel-6a-A>`, not a No-OEM final image.
The image-patching workflow consumes a published GrapheneOS OTA and does not
compile all of GrapheneOS from source, so a claimed 500 GiB source-build cache
would need a separate measured build log.

## Emulator rehearsal, 2026-09-22

The `build host B` AOSP Android 14 x86_64 emulator (`headless` AVD, KVM) was started
without a saved snapshot. The disposable No-OEM APK was pushed to
`/system/priv-app/com.edgetee.supervisor/base.apk` after `adb root` and
`adb remount`, then the emulator rebooted. `pixel/tests/emulator_smoke.sh`
verified all of the following:

- PackageManager loads the app from `/system`, with no `/data` update path.
- `dpm set-device-owner` succeeds, the app enters `LOCKED` lock-task mode,
  and the screen reports “Kiosk active (lock task).”
- The visible app says “No-OEM” and presents evidence generation.
- Because the AOSP emulator has no StrongBox feature, evidence generation
  fails visibly with `StrongBoxUnavailableException`; it never fabricates a
  certificate or CID.

The installed `/system` APK SHA-256 matched the test APK digest in the table;
Android still reported `mLockTaskModeState=LOCKED` after the smoke run.

The screen from that passing smoke run is
`pixel/tests/evidence/emulator-no-oem-2026-09-22.png` (SHA-256
`128303940fdf1b531e508455bfc80164adae5fdad95f4586149b0e1658498cd3`).

The emulator checks UI, provisioning and fail-closed behavior. It cannot test
Pixel StrongBox, Android verified boot, the QR from a successful phone-produced
file, Helios native execution or any live peer acceptance. The current Pixel
phone tests below are read-only and do not install this APK.

## Pixel state observed, 2026-09-22

The Pixel 6a `<pixel-6a-A>` on `build host A` reported
`ro.boot.flash.locked=1`, `ro.boot.verifiedbootstate=yellow`, the historical
v7 digest above, and a system-installed supervisor. A second reachable Pixel
6a `<pixel-6a-B>` reported locked (`1`) and green verified boot, with a
`/data` supervisor.

The newly connected USB Pixel 6a `<pixel-6a-C>` is the available unlocked
rehearsal phone: `ro.boot.flash.locked=0`, orange verified boot, 91% battery,
roughly 108 GiB available in `/data`, and GrapheneOS build
`google/bluejay/bluejay:17/CP2A.260705.006/2026081300:user/release-keys`.
Its current vbmeta digest is
`5b2e25d84d68164453f214219e4ac5d80d3c8746ec6d0d17e81e8da5ce11c5ac`.
It currently has the older supervisor in
`/system/priv-app/EdgeteeSupervisor/EdgeteeSupervisor.apk` (SHA-256
`085b104856adec61c0dcc42d0800d9f20c855f74ca67fc6ba8d7054d6b148b3a`).
The next OTA patch must replace this package, or use a clean base, to avoid a
duplicate package at `/system/priv-app/com.edgetee.supervisor/base.apk`.
No bootloader transition, image flash, APK install or policy transaction was
performed in this check. A later JNI harness was pushed to `/data/local/tmp`
on this unlocked phone for the Helios tests below; it is not the new `/system`
supervisor APK.

## Same-image unlocked-to-locked gate

The intended sequence is: freeze one source revision and signed OTA; verify its
hashes and extracted AVB digest; install those *same bytes* on an unlocked
rehearsal phone; run the full online peer flow, negative controls, phone-generated
file, CID and external fetch; then lock the bootloader and repeat the same
functional flow from fresh device-owner/StrongBox state. Bootloader locking
wipes `/data`, so keys, provisioning and captures must be regenerated. The
attested `deviceLocked` and verified-boot state change; a test in unlocked mode
cannot guarantee a locked result. The final locked pass must independently
confirm the frozen image digest, verified-boot posture and the peer receipts.

Before either phone run, the Android Helios adapter, finalized account/storage
proofs for both contracts, common peer protocol, and receipt verifier remain
to be implemented. Authorized ADB
can export the exact file in the final run only after the candidate image
passes the hostile-ADB canary and peer-policy tests.
The pinned Helios host account and storage proof tests passed, and
`pixel/light-client/proof-gate/` adds six passing exact-slot host fixtures
with negative cases. Public-RPC proofs for deployed Sepolia AppRegistry and
TEEBridge at the same block `0xb37491` authenticate their recorded empty
policies against the fixture's common state root. This does not authenticate
the RPC's finalized label. The native library now links for ARM64 Android with
NDK 27.2.12479018 and is bundled into a signed test APK with Android TLS
verifier classes. The APK passes `apksigner verify` and `zipalign -c -p 4`.
The APK uses a disposable test signer; the OTA wrapper re-signs it with a
one-shot signer before placing it in `/system`. The first development OTA
passed offline verification but did not boot on the differently provisioned
unlocked Pixel. The full matching factory base was subsequently restored.
The proof path also ran on the unlocked Pixel through a shell JNI harness, as
recorded below. TEEBridge membership, peer-key evidence, application signing
and the shared protocol are still absent from the locked signer route.
The current `preflight_only` QR is a useful presentation rehearsal and must not
be used as the paper's completed acceptance receipt.

On 2026-09-22 at about 23:44 UTC, the Sepolia finalized-checkpoint APIs at
`checkpoint-sync.sepolia.ethpandaops.io` and
`beaconstate-sepolia.chainsafe.io` agreed on epoch `349964`, root
`0x0da4347ed32be19f24bfda8515fca56df08218b2da679a7a7e2b630fca70b80c`.
The `lodestar-sepolia.chainsafe.io` Beacon API returned HTTP 200 for the
light-client bootstrap at that root and for a finality update. This is a
**candidate input and transport availability check**, not a consensus-verified
Pixel result. It will age out under strict checkpoint freshness rules and must
be refreshed, reviewed and baked only when the actual image is frozen. The
phone must verify the bootstrap and subsequent updates; agreement between two
checkpoint services cannot replace that verification.

`pixel/light-client/consensus-probe/` is a pinned, host-only Helios client with
an explicit checkpoint, strict checkpoint age, in-memory state, no fallback,
and a 30-minute finalized execution-block age check. Its offline locked build
passed on 2026-09-23. In a live Sepolia run at about 00:20 UTC, it verified
finalized execution block `11761253`, hash
`0x14eaa063f95b5a5f18e9de97ec4320c29a8e767a8cefd42a219db2c14dc0ca3f`,
timestamp `1790121696` (00:01:36 UTC), state root
`0x973ddc67a400e49f846522f76dc69caf2246e993425850d825650aaef5d13454`,
and measured its age as 1129 seconds. The first probe exposed a race between
Helios's synced status and its finalized-block cache; the bounded cache wait
now succeeds without switching to `latest`. This was host consensus progress.
The 30-minute age bound is a probe parameter; the final participant freshness
rule still needs to be frozen with the shared protocol and protected against
an ADB-controlled wall clock.

## Unlocked Pixel JNI rehearsal, 2026-09-23 UTC

The unlocked Pixel 6a `<pixel-6a-C>` initially had no Wi-Fi route. A
temporary ADB reverse tunnel supplied HTTPS connectivity to the Lodestar
Sepolia consensus API and untrusted JSON-RPC proof bytes from the BlockReq
public archive endpoint. Android rejected BlockReq's direct TLS certificate
as revoked, so the execution RPC was compiled as
`http://127.0.0.1:18889` for this **development** library. The host relay
does not supply a trusted verdict: Helios authenticates the finalized root
and verifies the EIP-1186 proof against it. The relay and shell harness are
not a production transport or a claim that hostile ADB is safe.

The Pixel ran pinned Helios through the ARM64 JNI library and reported
finalized Sepolia block `11761596`, hash
`0xdcdda6364bcedb77f92556ed18c9b15255a540df318a8c6ec0e2311c636c7f5c`,
and state root
`0xd8911dae773a2d5bc156168d65b7607720da5518e8f61dce3c4ef8e4b748c27d`.
It verified the deployed AppRegistry account, runtime code hash and three
exact slots for an all-zero test app hash. The returned empty policy was
`allowed=false`, `module_id=0`, `epoch=0`, as expected. The full phone output
is `pixel/tests/evidence/pixel-helios-appregistry-proof-2026-09-22.json`
(SHA-256 `5e9f516defe44e26cdc9fdf3408c51fd2bc705a8ca0d275c725cf8f6e1bed801`).
The JSON explicitly reports `app_registry_proof_verified=true`, while
`peer_policy_verified=false` and `policy_verified=false`.

For a negative control, the same relay changed one `eth_getProof`
`storageProof.value` from zero to one. The Pixel returned `ok=false` with
`invalid storage proof` for the altered slot. That output is
`pixel/tests/evidence/pixel-helios-appregistry-tampered-proof-2026-09-22.json`.
The relay was restored immediately afterward. As of this capture, the phone
had not run the new app UI or peer protocol from a freshly flashed OTA, and
its bootloader remained unlocked. The user has since connected it to Wi-Fi; IPv4 and DNS
work, but a direct shell-harness Helios bootstrap still failed without the
USB HTTPS relay. The next candidate needs a stable app network route,
TEEBridge member-policy proof and application/peer receipt gate before the
same-image unlocked-to-locked rehearsal.

## Unlocked packaged-app rehearsal, 2026-09-23 UTC

The first development OTA passed offline AVB/payload verification but recovery
rejected it because the phone trusted a different OTA certificate. Fastboot
flashed only the four partitions in that OTA's fastboot layout; both it and a
v7 control returned to bootloader on this phone. A complete matching
GrapheneOS 2026081300 factory flash restored a coherent base and booted. The
subsequent `no-oem-peer-gate-dev-20260923.zip` fastboot flash booted with
`ro.boot.flash.locked=0`, `sys.boot_completed=1`, vbmeta digest
`3ba8e819c9473de62ee3ffd3f585763f1ece5b2928b6c27db8f10a8587f89f01`,
and APK path `/system/priv-app/com.edgetee.supervisor/base.apk`. The OTA SHA-256
is `f59e21a50c3dc746c833c24e75bfdfc86302d85126bc66678048c66d7686db84`.
It carries the Android Helios JNI library and a signing gate that requires a
peer proof; current JNI reports that proof absent, so it refuses signing.

The packaged app displayed No-OEM and Helios-verified Sepolia finalized block
11761969 at 2026-09-23 02:28:48 UTC when the USB consensus/execution relays
were active. The host relays supply untrusted bytes over ADB reverse; they do
not supply the proof verdict. The phone generated a 13,471-byte self-contained
HTML file with CID
`bafkreidvc7pyrvkbftn6qncnltn43ktjtzf5amus4njzowgcuxiwtomfki`.
`python3 pixel/verifier/verify_preflight.py
pixel/tests/evidence/pixel-preflight-unlocked-2026-09-23.html` verified its CID,
StrongBox chains and image link, returning `PREFLIGHT_ONLY`, unlocked posture,
the vbmeta digest above and APK SHA-256
`15fb947f9e705166cebb56907b4252738c26120bc8917238abb84bc1435bcae8`.
This is a phone-generated preflight certificate, not a fresh peer decision or
online claim.

The first UI's QR was clipped below the screen; the captured screenshot at
`pixel/tests/evidence/pixel-ui-before-qr-fix-2026-09-23.png` could not be
decoded by OpenCV's `QRCodeDetector`. A first compact layout still clipped the
QR because the WebView height was specified in physical pixels. The corrected
layout uses a density-scaled 290 dp height and a 220 CSS-pixel QR.

On 2026-09-23, `no-oem-qr-dp-dev-20260923.zip` passed `avbroot ota verify`,
was 1,576,671,733 bytes, and had SHA-256
`7c135f79088e6538bcdd32bc12e37ab3d1a11e0eb18d754b6caaf4c42f50f00d`.
The recovery sideload completed with `Total xfer: 2.00x`. After reboot the
unlocked Pixel reported `sys.boot_completed=1`, `ro.boot.flash.locked=0`, and
vbmeta digest
`0044496ba36ab80c50272402cb813ac5f1f2ec92a8e0cf2967bccfe67fedf735`,
matching the digest extracted from the OTA. The supervisor remained installed
at `/system/priv-app/com.edgetee.supervisor/base.apk`. With USB consensus and
execution relays restored, its screen showed Helios-verified Sepolia finalized
block 11762216 (2026-09-23 03:20:00 UTC). The policy proof remained pending.

The phone generated the local HTML file at
`pixel/tests/evidence/pixel-preflight-unlocked-qr-dp-2026-09-23.html`.
`verify_preflight.py` returned `PREFLIGHT_ONLY`, unlocked posture, matching
image digest and APK SHA-256
`3f1845ead058e7673a7a477db6c52d9e930193fa5d102c6b232061d5d8dadece`.
OpenCV decoded the QR in the actual Pixel screenshot
`pixel/tests/evidence/pixel-ui-qr-decoded-2026-09-23.png` as
`https://bafkreigfyib2rvddk555de5gugu4mpw4rwpn4hzv7pascpex6c46qpi3fq.ipfs.dweb.link/`,
exactly matching the displayed CID. This is a computed address; the file has
not been published or pinned on IPFS.

The same still-unlocked Pixel then accepted `dpm set-device-owner` for the
supervisor. Android reported `mLockTaskModeState=LOCKED`, and the screen said
`Kiosk active (lock task)`. A second phone-generated file and screenshot are
`pixel/tests/evidence/pixel-preflight-unlocked-kiosk-2026-09-23.html` and
`pixel/tests/evidence/pixel-ui-qr-kiosk-2026-09-23.png`. The verifier returned
`PREFLIGHT_ONLY`, `locked=false`, `device_owner=true`,
`lock_task_active=true`, and the same image/APK digests. OpenCV decoded its
visible QR as
`https://bafkreic4coz2osnw4fkactu3ac5nemja3yipcedb7if6rgwccsmswsksn4.ipfs.dweb.link/`.
The kiosk is a UI rehearsal, not evidence of bootloader lock or peer admission.

This development OTA was built on the interactive laptop, although Build host B was
the intended build host. After copying the verified OTA to `build host A` and
matching its SHA-256 there, the 4.5 GiB patch scratch and 1.5 GiB local OTA
copy were removed; laptop free space rose from 5.8 GiB to 12 GiB. Further
Pixel compilation should use a remote build host. Build host B has the earlier Pixel
staging area; the needed No-OEM source was staged there for the next build.

## Additional unlocked checks, 2026-09-23

With device ownership active, ADB Home and a direct Settings activity launch
left No-OEM foreground with `mLockTaskModeState=LOCKED`; Settings launch
returned error 101. A differently signed attempt to update
`com.edgetee.supervisor` under `/data` failed with
`INSTALL_FAILED_UPDATE_INCOMPATIBLE`, and PackageManager still reported its
`/system/priv-app/com.edgetee.supervisor/base.apk` path. These checks do not
prove a one-process OS: an ordinary probe APK could still be installed under
`/data` and run a background broadcast while lock task was active. It was
uninstalled after the test.
An ADB `am force-stop` of No-OEM followed by a direct Settings launch also
failed to escape: Settings returned error 101 and No-OEM remained foreground
with lock task `LOCKED`. The app was relaunched after this control and a fresh
phone file was generated. That currently displayed page is
`pixel/tests/evidence/pixel-preflight-unlocked-after-adb-control-2026-09-23.html`;
its screenshot is `pixel/tests/evidence/pixel-ui-after-adb-control-2026-09-23.png`.
The verifier accepted its image/APK pins and unlocked kiosk status, and OpenCV
decoded the QR to CID
`bafkreigw44457r6hkh464xsse7lrt4lnxrqk4pzvmhglxd2uljtqseqvdi`.

The first reboot exposed a kiosk startup bug: the device owner and No-OEM Home
activity persisted, but `mLockTaskModeState=NONE` until the activity was
relaunched. `MainActivity` now retries `KioskPolicy.configure` while visible.
The source was built on build host A's secondary drive as
`no-oem-kiosk-retry-hostA-dev-20260923.zip`, 1,576,671,865 bytes, SHA-256
`b7af1b37fdd06c06fac4549cc6fc6f803a1a44a32917bbd7139cebbb63ace155`.
Offline OTA verification passed after directing `avbroot` scratch to that
drive. The first recovery transfer aborted around 49% after a USB disconnect;
the same package succeeded on retry (`Total xfer: 2.00x`). After reboot, the
Pixel reported expected/measured vbmeta digest
`be896f435ff0125f55924f806657e1094c7aea8d332e495521cf0440a05022ef`,
`ro.boot.flash.locked=0`, No-OEM foreground, and lock task `LOCKED` **without
an ADB relaunch**. USB reverse rules were lost at reboot; the UI failed closed
with finality unavailable until the two host relays were restored, then it
returned to a Helios-verified finalized block on its own refresh cycle.
`start_relays.sh` now starts a build-host-A-side reverse-rule watcher. Removing both
No-OEM rules on the running phone caused the watcher to restore them within
eight seconds. This covers phone USB reconnects while that host process is
alive; it is not a phone-owned network path or a service that survives a
build host A reboot.

On that image the phone generated
`pixel/tests/evidence/pixel-preflight-unlocked-kiosk-retry-2026-09-23.html`.
`verify_preflight.py` returned `PREFLIGHT_ONLY`, unlocked bootloader,
`device_owner=true`, `lock_task_active=true`, the vbmeta digest above and APK
SHA-256 `3a7af53fb574f9d7f07840c39446e3789974b47381364f3385d17487eac67d7f`.
OpenCV decoded its actual screen capture
`pixel/tests/evidence/pixel-ui-qr-kiosk-retry-2026-09-23.png` as
`https://bafkreihbrjx5vpu37cj7tkkpks67l3zryase5s24lksxks4q4kadei7gfy.ipfs.dweb.link/`,
matching the displayed CID. The HTML is still local, not pinned to IPFS.
The verifier rejected a locked-posture requirement, wrong image digest, wrong
APK hash and changed document bytes.

An ordinary-app Binder probe on this phone reached `SupervisorService` but
found a source integration bug: its bare `AppHash.hex` was passed to
`LightClientBridge.verifiedAppRegistry`, which requires a `0x`-prefixed
bytes32. The phone log is
`pixel/tests/evidence/pixel-sign-probe-unlocked-2026-09-23.txt`; the measured
phone image therefore rejects signing before the peer-policy gate. The source
now adds that prefix and returns structured fail-closed Binder errors. The
updated APK was installed on Build host B's x86_64 emulator, which returned
`{"ok":false,"reason":"internal_error"}` to the same probe when its absent
native library caused `UnsatisfiedLinkError`; No-OEM stayed in lock task.
The initial emulator result is in
`pixel/tests/evidence/emulator-sign-probe-2026-09-23.txt`. It verifies Binder
error handling, but native loading occurred before hash validation, so that
result alone did not prove the hash format. The bridge now validates the hash
before native loading, and `AppHash.ethereumBytes32` enforces the 32-byte
digest at the caller. The pure-Java suite passes 37/37, including the new
bytes32 positive and short-hash rejection checks. A rebuilt system APK on
Build host B's emulator passed the Binder input gate and then failed closed at the
expected missing x86 native library; its log is
`pixel/tests/evidence/emulator-sign-probe-format-gate-2026-09-23.txt`.
Device ownership and `LOCKED` lock task survived that emulator reboot. This
still cannot exercise the ARM64 Helios proof or peer gate. The correction is
**not in the current phone image**.

Build host A was the fastest host for this iteration: it had the phone and the base
OTA locally and 342 GiB free on its secondary drive. Build host B built the OTA in
about a minute, but streaming the 1.5 GiB result through the laptop was only
about 0.6 MiB/s. The build host A root filesystem had only 2.8 GiB free, so
`pixel/ota/ota_patch.sh` now sends `avbroot` temporary extraction to the
selected staging volume. The remaining morning work is to freeze the shared
contract/peer/application-key protocol, build one final measured image with
the source correction, then repeat the live policy and peer checks before a
bootloader lock.
