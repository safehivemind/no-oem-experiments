# Pixel image rebuild status

The paper's system is the measured No-OEM code, its on-device proof and signing
rules, and the independent verifier. OTA is one delivery format for that code;
a factory image built from source could serve the same experiment if its exact
measured bytes and trust policy are recorded. The current Pixel image is a
transformation of a published GrapheneOS OTA. It is not built from the complete
GrapheneOS source tree. The current artifact claim is
**input-pinned, verifiable OTA patching**, once the input and tool hashes are
recorded. An independently matched rebuild has not happened, and the signed
OTA is not currently reproducible byte for byte.

The patcher is an offline build-host program and is absent from the installed
phone. Bootloader lock does not turn it on or off. Keep using it for quick
unlocked rehearsals and for a final locked candidate if that same signed image
passes all paper gates. Locking prevents ordinary partition flashing without
unlocking and wiping the device; it does not by itself forbid Android's app
update mechanism. The current one-shot signer is an independent control for
that update path, including when the bootloader is locked.

GrapheneOS's [official build instructions](https://grapheneos.org/build#reproducible-builds)
call out `BUILD_DATETIME` and `BUILD_NUMBER` among the inputs needed to
reproduce its releases. Those values alone cannot make this patch deterministic:
`pixel/ota/ota_patch.sh` uses the wall clock for the injected APK inode time,
generates a fresh EC APK signer and certificate for every image, and destroys
that key after signing. This is a prototyping control for the present
architecture, where the measured `/system` APK owns application keys. [Android's
release-signing guide](https://source.android.com/docs/core/ota/sign_builds)
explains that a newer same-signer APK in `/data` can override a system app; that
code can run under the app's identity while verified boot still measures the
old `/system` image. [Android Keystore](https://source.android.com/docs/security/features/keystore)
authorizes app keys by UID, so replacement code under that identity can use
the existing keys. Publishing a fixed APK signing seed would let anyone make
that replacement. A fixed **private** signing key would be normal release-key
management, but only its holders could reproduce the exact signed APK. A future
source-built reference image could instead enforce an OS-level ban on `/data`
replacement of the measured supervisor, or put the protected signing gate in a
separate measured service. Neither defense has been implemented or tested here.
The patch also rebuilds ext4/verity/AVB and signs the OTA with private release
keys; tool versions, source order, signing behavior and ZIP metadata can affect
the output. A signature or Sigstore provenance statement authenticates an
artifact and its claimed build inputs; neither establishes an independent
matching rebuild.

## Evidence to publish for each measured candidate

1. Upstream GrapheneOS release identifier, source URL, exact OTA SHA-256 and
   upstream signature verification result.
2. Pixel source revision and dirty-tree diff digest; all vendored or pinned
   Java, Rust, Android SDK/NDK, Chicory, Helios, `avbroot`, `e2fsprogs`,
   `debugfs`, `zip`, Python and JDK version/digests; fixed checkpoint and relay
   configuration. Record the host/container image and command environment.
3. Unsigned canonical APK, signed one-shot APK, replaced `system` partition,
   final OTA and vbmeta SHA-256; APK signer certificate fingerprint and OTA/AVB
   *public* key fingerprints. Keep all private signing material out of the
   public repository.
4. Command log, elapsed time, peak scratch and output size, OTA/AVB verification
   result, and phone-observed vbmeta/APK hashes. Publish the exact signed OTA as
   an artifact so a reviewer can install the bytes that were measured.

## Independent rebuild gate

Start from a clean clone and the recorded upstream OTA and tools on an
independent host. First compare canonical unsigned APK bytes and patch inputs.
Then exercise the filesystem/AVB/OTA pipeline with controlled time and signing
inputs, compare partition contents and signed bytes at each stage, and record
the first differing layer. A signer with the same protected release keys can
test byte-for-byte final OTA reproducibility; a third party without those keys
can compare only an explicitly defined unsigned or signature-normalized
artifact. A new protected deterministic signer design would be needed before
claiming the complete signed OTA is reproducible across independent builds.
The current one-shot APK key also means a second run is expected to produce a
different signed APK and OTA, even if the source and build clock match. The
paper should describe that as a property of this artifact pipeline, not as a
necessary property of the No-OEM protocol.

Mark the reviewer fields separately: `input_integrity`, `author_build`, and
`independent_match`. For the current development OTAs, the first two have
partial recorded evidence in `PIXEL-BUILD-AND-REHEARSAL.md`; `independent_match`
is **MISSING**. Do not turn a successful `avbroot ota verify` into a
reproducible-build claim: it verifies signatures and image structure for one
artifact.
