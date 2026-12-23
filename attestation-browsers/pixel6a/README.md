# Pixel 6a key attestation

`index.html` shows the Android Key Attestation certificate chain of the
supervisor app's StrongBox key on our Pixel 6a, exported on 2026-09-03 while
the phone ran the v4 image: GrapheneOS 2026081300 with the supervisor built
into `/system`, re-signed with our own AVB key and installed on a locked
bootloader. Below the paper's Pixel figure (the left panel is this path; the
Play Integrity panel has its own page, ../play-integrity/) come the chain with the attestation
extension decoded in its schema's names, the v4 vbmeta image that yields
verifiedBootHash, the owner's AVB public key that yields verifiedBootKey, the
on-chain allowlist record, and the signed capture head that supplies freshness.

The authorities are separate. Google's chain endorses the StrongBox key; this
chain has the factory-provisioned shape, so no Google renewal service is
involved. The owner's AVB key decides what can boot, and its hash is
verifiedBootKey. verifiedBootHash is the SHA-256 of the owner-signed vbmeta
struct, recomputed from the retained file; the partition images it names were
not retained. The owner's contract lists authorized digests but does not
verify the chain. The application is identified only by package name and the
hash of its signing certificate; the APK counts because it sits in `/system`,
and `attestationApplicationId` is written by Android, so it is only as good as
the OS the digest names.

## Sample

| Item | Value |
| --- | --- |
| Device | Pixel 6a (bluejay), the yellow demo unit; serial deliberately not recorded |
| Image | v4-locked-ota: GrapheneOS 2026081300 rebased, supervisor in `/system/priv-app`, re-signed with the owner AVB key by avbroot 3.33.0, sideloaded while locked on 2026-08-31 |
| Session | cap-1788463415503, start 2026-09-03T19:23:35.503Z, last entry 19:23:51.946Z; node key creationDateTime 19:23:51.967Z |
| Challenge | `secrets.token_hex(32)` on the laptop at 2026-09-03T19:22:57Z (session-log excerpt) |

Why this capture: the node key was generated during it (creationDateTime is
21 ms after the last transcript entry), so rootOfTrust describes the boot that
ran it, and `getprop ro.boot.vbmeta.digest` read the same digest 485bd440…
seven minutes later with no reboot or install in between; v5 (9b87343e…) was
built after 20:03Z. The same certificate (byte-identical `chain.pem`) reappears
in the 2026-09-20 v7 capture (`pixel-workspace/ota/evidence/v7-capture-cap-1789936300869/`)
while the phone ran a51e0cd9…, because rootOfTrust is fixed at key generation;
that is why the v7 capture was not chosen. The paper quotes 485bd440….

## Files

| Path | Origin in the research repository |
| --- | --- |
| `../../data/pixel/measured-supervisor/chain.pem` | session scratch `cap-session/chain.pem` (byte-identical to the v7 capture's chain) |
| `../../data/pixel/roots.json` | `pixel-workspace/refs/android-keyattestation/roots.json` (Google's published roots) |
| `evidence/attestation.json`, `head.signed`, `head.sig`, `head.txt`, `transcript.json` | session scratch `cap-session/`, staged in `tools/paper_review/attestation_browsers/pixel6a/evidence/capture/` |
| `evidence/vbmeta-v4.img` | `~/pixel-staging/ota-work/v4b/vbmeta.img` (extracted from `edgetee-ota-v4.zip`) |
| `evidence/avb_pkmd.bin` | `~/pixel-staging/our_avb_pkmd.bin` (owner AVB public key) |
| `evidence/SB_EC_RKP.pem`, `evidence/SB_RSA_NONE.pem` | Google sample chains from `pixel-workspace/refs/android-keyattestation/testdata/{caiman/sdk36,blueline/sdk28}/` (chain-shape controls) |
| `sources/verify.py` | `pixel-workspace/verifier/verify.py`, unchanged; run by `check.py --crypto` |
| `sources/avbtool.py` | AOSP avbtool 1.3.0 as vendored at `pixel-workspace/avbtool.py`, unchanged (Apache 2.0 header in the file); run by both checks |

`sources/` holds the other hash-pinned documentation and code excerpts
(`sources.json`), including `session-2026-09-03-excerpt.txt`, a short excerpt
of the private 2026-09-03 session log (challenge generation, the getprop
read-back, the allowlist read-back). In that excerpt two lines naming local
home-directory paths (the log path and the `cast` binary path) were replaced
with "withheld" notes on 2026-09-23; its pin in `sources.json` is of the
redacted text. `decoded/` holds the decoder output the page displays.

Naming note: `c1-device-2026-09-19.md` calls the node key "born under the July
image 485bd440…"; the certificate's creationDateTime is 2026-09-03 and
485bd440… was installed 2026-08-31.

Excluded: the capture's screen frames `frame-000.png` … `frame-016.png`
(screens of a logged-in banking session); the owner AVB private key (never read
or copied); OTA signing keys and the one-shot supervisor signer (never read);
the other 2026-09-03 captures (cap-native-session, cap-v5, cap-zelle) and the
v7 capture, which are separate runs; `edgetee-ota-v4.zip` (no longer retained);
the private session log beyond the excerpt.

The capture transcript is not shown as a page object (audit material);
`check.py --crypto` still recomputes its links, and `transcript.json` is among
the capture head's raw downloads.

## Checks

```sh
python3 check.py            # stdlib only
python3 check.py --crypto   # needs cryptography, pyasn1 (for verify.py) and openssl
```

The baseline checks the page against its files (embedded model, figure,
decoder-output and evidence hashes, annotation paths, pinned source excerpts),
re-decodes the chain, KeyDescription, owner key, capture head and allowlist
record into the displayed trees, and reruns `sources/avbtool.py` on the vbmeta
image to reproduce its decoder output.

`--crypto` executes:

- the chain: four certificates, issuer links and signatures, root key = the
  published Google root (`roots.json[0]` SPKI), leaf and intermediates valid
  at 2026-09-03T19:23Z (the embedded root certificate expired 2026-05-24 and is
  anchored by its published key, not its validity);
- the unchanged `sources/verify.py` (loaded by a one-line wrapper that points its
  hard-coded roots path at `../../data/pixel/roots.json`) with `--require-strongbox
  --require-verified-boot --expect-package --expect-vbhash`, and agreement of
  its JSON with `decode.py` on challenge, verifiedBootHash and signer digest;
- SHA-256(`avb_pkmd.bin`) = verifiedBootKey = SHA-256 of the key embedded in
  `vbmeta-v4.img`; the vbmeta signature (`avbtool.verify_vbmeta_signature`);
- SHA-256 of the vbmeta struct (6208 bytes) = `avbtool calculate_vbmeta_digest`
  = verifiedBootHash, with no chained partitions;
- the capture head: `head.signed` = canon(domain, session, challenge, head),
  signed by the node leaf key (ECDSA P-256), challenge = the verifier-chosen
  value in the session excerpt;
- the transcript hash chain: 6 of 23 links recomputed (the 17 frame links need
  the withheld PNGs);
- creationDateTime inside the capture window;
- chain shape: factory-shaped for the capture, RKP-shaped for Google's RKP
  sample, factory-shaped for Google's factory sample.

Negative controls (each must be rejected): leaf verifiedBootHash byte flipped,
leaf signature byte flipped, the other published Google root as anchor,
`verify.py` on an altered leaf, `verify.py` expecting the v5 image digest, the
v5 digest as the expected vbmeta digest, a vbmeta descriptor byte flipped, an
owner pkmd byte flipped, a capture-head message byte flipped, a head signature
byte flipped, the head checked with the attestation-key certificate, a
different verifier challenge, an altered transcript action field, and Google's
RKP sample classified as factory (14 controls).

Build-time at the original bundle build (not rerunnable here): all 23
transcript links, including the 17 frame links over the PNG bytes, were
recomputed on 2026-09-23 from the original capture directory (recomputed final
head fcd18ba0cd512594b3b08a0e4d14e89c25d0ac9e60536d93e80aff35ac1466c6 = `head.txt`).

Source-level only: the on-chain AndroidKeyAttestationVerifier (its allowlist
state is a recorded 2026-09-03 read-back, not read here).

Not checked: Google's revocation status list (not fetched); the on-chain
allowlist state; the partition images named by the vbmeta descriptors (not
retained); a rebuild of the OS image or supervisor APK from source; the
supervisor APK signing certificate behind `signature_digests` (not retained);
ID attestation (serial/IMEI).

`decode.py` is a repository decoder, not a Google tool.

## Rebuild

```sh
python3 build.py                              # regenerate index.html and decoded/ from these files
python3 build.py --paper ../../../paper       # also re-resolve the figure from the manuscript
```
