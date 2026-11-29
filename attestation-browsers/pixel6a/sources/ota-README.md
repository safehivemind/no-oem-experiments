# Updating the supervisor layer by OTA, not by flashing

Take a published GrapheneOS release, inject our privileged supervisor into it, re-sign it with
our own keys, and install it on a **locked** phone over the ordinary Android update path. No
fastboot, no wipe, no bootloader unlock. Each build's boot measurement is computed offline and
authorized on-chain before the package reaches any device.

Demonstrated end-to-end 2026-08-31 on Pixel 6a `<pixel-6a-A>` (bluejay), GrapheneOS
2026081300, avbroot 3.33.0.

## Why it works

Android's recovery decides whether to install an update by checking the package signature
against exactly one file in the system image:

    /system/etc/security/otacerts.zip        # 1955 bytes

Replace that file and you replace the authority governing the device's future updates. That is
the entire mechanism. There is no AOSP source tree anywhere in this pipeline — `avbroot` does
the re-signing, and `debugfs` does the injection.

Two consequences, both real:

- We can update the phone. The vendor cannot: GrapheneOS's own auto-updater now downloads a
  package, fails to verify it against our certificate, and stops ("Failed to verify update").
  This *removes* the old risk of the updater writing a vendor-signed image to the inactive slot
  and bricking it under our AVB key.
- These phones therefore receive **no automatic GrapheneOS security updates**. Whoever holds the
  OTA signing key owes their users a rebase onto each new GrapheneOS release. This is an
  operational obligation, not a footnote.

Investigation notes for both failures, and the control-experiment method that found them:
`DEBUGGING-NOTES.md`. Evidence: `evidence/`.

## The scripts

| script | where it runs | what it does |
| --- | --- | --- |
| `ota_patch.sh` | laptop (holds the keys) | upstream OTA → patched, re-signed, **verified** OTA |
| `restore_stock.sh` | machine with the phone | factory `flash-all.sh`; the known-good baseline |
| `fastboot_bootstrap.sh` | machine with the phone | first install of a patched OTA via fastboot |
| `capture_state.sh` | machine with the phone | records boot state / version / no-wipe marker |

Only `ota_patch.sh` needs the private keys, and they never leave the laptop.

    EDGETEE_VERSION=v5-something ./ota_patch.sh <upstream-ota.zip> <out.zip>

## Build the OTA

`ota_patch.sh` does: **re-sign the supervisor with a one-shot key and destroy the key** →
extract system → **`avb unpack`** to a bare filesystem → `debugfs` inject the supervisor APK,
its privapp-permissions XML, `/system/etc/edgetee-version.txt` and
`/system/etc/edgetee-signer.txt` (the one-shot signer's cert SHA-256) → **`avb pack`**
(recomputes dm-verity hashtree, FEC and AVB footer over the modified data) →
`ota patch --replace system` → **`ota verify`**.

Why the one-shot signer (added 2026-09-12, interop-repo issue #3):
Android runs a `/data` copy of a system package in place of the `/system` copy when the
signatures match, and the boot digest does not change — so the measured image proved which
APK was *shipped*, not which one *runs*. A signer that no longer exists cannot sign a
shadow; Android refuses one with `INSTALL_FAILED_UPDATE_INCOMPATIBLE`. Across our own OTAs
the new signer is adopted for a system package ("signature changed; retaining data"), so
the UID and its StrongBox keys persist. **Device test of that adoption on GrapheneOS is
pending** — the first OTA built this way is the test.

The unpack/pack pair is not optional and neither is the verify gate. See "The trap" below.

## Authorize the build on-chain, before it ships

The vbmeta digest is derivable from the OTA and equals what the phone will report:

    avbroot avb digest --input vbmeta.img     # == ro.boot.vbmeta.digest, byte for byte

So authorization happens in advance:

    cast send $VERIFIER "addAllowedBootHash(bytes32)" 0x<digest> --rpc-url https://sepolia.base.org

`AndroidKeyAttestationVerifier` `0x8627818C94A6a5E792dAF9142F7fF36fA858459e` on Base Sepolia,
owner `0x97883cb4B2f21530277F86490d8881654E36E6aA`.

## Install it

On a device already running a build signed by our AVB key:

    adb reboot sideload
    adb sideload <patched-ota.zip>          # Total xfer: 2.00x, exit=0

Works with the bootloader **locked**. The A/B slot flips, `/data` is untouched.

Bootstrapping a device that is *not* yet on our key needs one fastboot pass
(`fastboot_bootstrap.sh`) and one bootloader unlock. That is a one-time cost per phone.

## The trap that cost a day

An extracted Android partition image is **filesystem + dm-verity hashtree + FEC + AVB footer**.
Editing the filesystem with `debugfs` leaves the latter three describing the data as it *was*,
and `avbroot ota patch --replace` neither validates nor recomputes them. The result is an OTA
whose vbmeta descriptor disagrees with the image it ships. Every `fastboot` step prints `OKAY`
and the device then silently refuses to boot, bouncing to the bootloader with
`slot-retry-count` ticking down.

The signature of this failure: `ota verify` reports a **constant** "Expected root digest" across
rebuilds while "but have" tracks the injected content. A constant expected value was never
derived from your data. `--re-sign <part>` does **not** fix it.

Fastest control to isolate a bad replacement image — patch with **no** `--replace` at all and
verify. If that says `OK!`, the keys and the tool are fine and the fault is your image.

## Other things that bite

- `fastboot flashall` never flashes `bootloader` or `radio`. Flashing a newer OS onto an older
  bootloader gives "device is corrupt". Check `fastboot getvar version-bootloader` against
  `android-info.txt` in the factory image; run the factory `flash-all.sh` first.
- fastboot must be **≥ 35**. Debian ships 28.0.2. Use `~/platform-tools/fastboot`.
- After `adb reboot` out of recovery the phone **powers off** instead of rebooting. Reproduced
  on every sideload. It needs a physical power press; it is not a boot failure.
- `fastboot flashing lock` wipes userdata (a property of locking, not of the update path), so
  USB debugging must be re-enabled by hand afterwards.
- Locking requires physical confirmation on the device with the volume and power keys.

## Boot measurements so far

| build | vbmeta digest | delivered by | on-chain |
| --- | --- | --- | --- |
| v2 | `dae68ae8…eeabb` | fastboot bootstrap | not allowed (deliberate) |
| v3 `v3-ota-no-flash` | `7862363d…6a80` | sideload, unlocked | allowed |
| v4 `v4-locked-ota` | `485bd440…9856` | sideload, **locked** | allowed |
| v6 `v6-oneshot-signer` | `3c8ebcde…9e4f` | built 2026-09-12, not yet installed; supervisor signer `19f2598d…f143` (one-shot, destroyed) | tx `0xae74101a…8260` |
