# iPhone App Attest captures (§4.2)

Two iPhone captures behind the paper's App Attest claims, added after
submission. They were not in the submitted artifact (tag
`submitted-2026-09-25`); the Mac capture in
[`attestation-browsers/macos-app-attest/`](../../attestation-browsers/macos-app-attest/README.md)
was.

| Directory | Device and OS (from the leaf certificate) | What it shows |
| --- | --- | --- |
| `iphone-20260923/` | iPhone, iOS 27.2 beta, build 24B5089g | With the CDhash opt-in, enrollment and every assertion carry the SHA-256 CodeDirectory hash of the running executable inside the signed authenticator data. A modified build installed over the honest one reuses the honest build's key; its assertion verifies under that key, reports the modified hash, and is rejected by an approved-hash policy. [RESULTS.md](iphone-20260923/RESULTS.md) |
| `iphone-20261005-xs18/` | iPhone XS, iOS 18.5, build 22F75 | The same opt-in yields a 20-byte `cdHash` map at the top level of the attestation object and the assertion, outside both signatures. Flipping a byte of it leaves both objects valid. [RESULTS.md](iphone-20261005-xs18/RESULTS.md) |

## Replay

Python 3.10 with `cryptography` and `cbor2` (the pins in
`attestation-browsers/requirements.txt` work) and `openssl` on the path. Both
replays use the repository's copies of the verifier the captures were taken
with: `data/macos/custody/sources/verifier-core.py` and
`attestation-browsers/macos-app-attest/evidence/macos/check_evidence.py`,
under the Apple App Attestation root in `data/macos/`.

```sh
python3 data/ios/iphone-20260923/replay.py --at-time 1790209000
python3 data/ios/iphone-20261005-xs18/replay.py --at-time 1791227400
python3 data/ios/os_version.py data/ios/*/captures/*-snapshot.sqlite
```

`iphone-20260923/replay.py` recomputes each build's CodeDirectory hash from
the main executable in its IPA, checking every code-page hash against the
file, then verifies all twelve evidence rows under an identity-only policy
and under an approved-hash policy that allows only the honest build. It
asserts that each row's attested hash is the hash of the build running at
that row, and that the approved-hash policy accepts exactly the honest rows.
Row 12 is the substitution: key E, enrolled by the honest build, asserted by
the modified build at counter 2, rejected with `cdhash_policy_failed`. The
leaf certificates expired on 2026-09-25, so the replay needs `--at-time`
(2026-09-24 00:16 UTC). Output, 2026-11-29:
[replay-output-at-1790209000.json](iphone-20260923/replay-output-at-1790209000.json).
It equals the output recorded on 2026-09-23
([replay-expected.json](iphone-20260923/replay-expected.json)) except
`verification_time`. Without `--at-time` it now stops with
`certificate_chain_failed`.

`iphone-20261005-xs18/replay.py` was written for this release. It verifies
the attestation (chain, nonce, key) and the assertion (signature, counter)
with the same verifier, checks that neither authenticator data sets the
extension flag (flags `0x40`), that the verifier finds no signed extensions,
and that both objects still verify after one byte of the top-level `cdHash`
is flipped. Output:
[replay-output-at-1791227400.json](iphone-20261005-xs18/replay-output-at-1791227400.json)
(2026-10-05 19:10 UTC). This leaf is valid until 2027-06-24, so the replay
also passes without `--at-time` until then. The 20 bytes were not compared
with a computed hash: the TestFlight build Apple re-signed was not retrieved.

`os_version.py` decodes extension 1.2.840.113635.100.8.7 of each enrollment
leaf. It reads the certificate without verifying it; the replays verify the
chains. Output: [os_version-output.jsonl](os_version-output.jsonl). All five
iOS 27 enrollments read `27.2`, build `24B5089g`, release type `Beta`; the
XS reads `18.5`, build `22F75`.

## Changes from the captured files

The iOS 27 builds were signed with the team's Apple Distribution
certificate under an ad hoc profile that lists the team's registered
devices; the XS ran a TestFlight build. This release removes the device
identifiers and the team's legal name and keeps every byte the replays
check.

Left out:

- the provisioning profiles (`honest/prof.plist`, `modified/prof.plist`) and
  each IPA's `embedded.mobileprovision`. A profile lists the UDID of every
  device it admits and embeds the developer certificate;
- the build and packaging logs (`build-*.log`, `export/Packaging.log`,
  `export/DistributionSummary.plist`), which name the signing certificate,
  the profile and local paths;
- the install pages and their copies of the IPAs (`install/`), the duplicate
  `AppAttestLab.v1.ipa`, the verifier host's TLS and ACME account material
  (`tls/`), the XS verifier log (it records a LAN address), and the live
  databases, which kept receiving rows after the snapshots were taken.

Renamed: the iOS 27 snapshot is `captures/iphone-20260923-snapshot.sqlite`
here; its file name as captured carried the phone user's nickname. Its bytes
are unchanged; both snapshots match the hashes
the RESULTS files record (`bd2f6186…da51f4c7`, `7ea0443a…`). Neither database
contains a UDID, serial number or name.

Changed, with the SHA-256 of the file as captured and as released:

| File | Change | Original SHA-256 | Released SHA-256 |
| --- | --- | --- | --- |
| `iphone-20260923/honest/export/AppAttestLab.ipa` | see below | `d5b92f8cf11f0d3b280ada2de106487400a81ad833c564838f01552a1a2eb55b` | `890d6b40b3c7a0d1a79cdf2b2d20a1a6047cacb52c53cf54c2c7df942a74b82e` |
| `iphone-20260923/modified/export/AppAttestLab.ipa` | see below | `a123059fb8b624657c8a4830ec5799c824e3d4f1d3b1bf37b43695dc732d0262` | `0cb9d4f52fcf0c0b0875e2ae641695d9a37f6bc27792ebf979f49a359728bc2b` |
| `iphone-20260923/digests.json` | key naming the phone user renamed `test_iphone_udid_included`, UDID value replaced by `<redacted>`. The `ipa_sha256` values are the original IPAs' | `e558ab28f1fdccaa04a7295db380a85cea5092f5b779f99d3d35437e309b70f5` | `88049d2d450cbd6ae94b995af1c245d9ac28bde38ae40862cf47a7efe5ad0e27` |
| `iphone-20260923/RESULTS.md` | UDID, the phone user's nickname and the team name removed; links and replay command point to this repository; the iOS build corrected from "unconfirmed" to the certificate's 27.2 beta, 24B5089g | `bc1f5a9d48c8b839b3b012effcc920f8d05b9b1dbfbc1e6811d92ba58d78fd69` | `ca4ac7fb046f646da0e3e1354b6d67c030129e91818bfbe8e384604e40d65f66` |
| `iphone-20260923/BUILD.md` | home-directory path and UDID removed | `6c67ac3ce6a2a3de787c9b0db609653124f511f9cc94301c6ac6f1b3202e2222` | `f58a47a2f7e9c1ae69c95463db6a48abb4437be4b337a49d1686e1944001fffa` |
| `iphone-20260923/DOCS.md` | link to the Mac results; iOS build corrected as in RESULTS.md | `4cde1de0b11d7405b24b11760c206292fe1254aa108fe8e1031fda9881188cf1` | `89d49ad042ef64d3705bdbdcf3dc4a8268e0fa176af820d8025665b1c7cbfcf0` |
| `iphone-20260923/replay.py` | import paths, the default database name, and no `.pyc` writing (so `data/` stays as indexed); the checks are unchanged | `550374f261fd3b838847997d371e8967980dbf2b271000bd56ef34268d609824` | `3fe5ed67f70cccb57e3d5317c5dd468e37ce1652815be2f77b1dc4a1bcd74d41` |
| `iphone-20261005-xs18/RESULTS.md` | UDID removed | `e68f4a156e6e19f772407081c829196585bcce0c6b11024c8526fde2b571c847` | `efcc30b386b07e2b9a7cb0e8de42ee8564c6568924ea2b81acf248b8fa89401b` |

The other files (`replay-expected.json`, `codedirectory.json`, `ent.plist`,
`export.plist`, `ExportOptions.plist`) are byte-identical to the captured
ones.

### What changed inside the IPAs

Each IPA was rewritten with the same entries, names and timestamps, minus
`Payload/AppAttestLab.app/embedded.mobileprovision` (14,554 bytes, SHA-256
`f4d3723d…`, the same file in both). In the main executable
`Payload/AppAttestLab.app/AppAttestLab` (182,208 bytes in both builds) the
28-byte team name was overwritten with `X` bytes at three offsets:

| Offset | Blob in the embedded signature | What the bytes were |
| --- | --- | --- |
| 165243 | Requirements (special slot -2) | the designated requirement `certificate leaf[subject.CN] = "Apple Distribution: … (DC9JH5DRMY)"` |
| 166511 | CMS signature (slot 0x10000) | Apple Distribution certificate, subject CN |
| 166584 | CMS signature (slot 0x10000) | Apple Distribution certificate, subject O |

All three lie inside the embedded signature (offset 164368, length 17840),
after the last byte the code pages cover (`code_limit` 164368) and outside
the CodeDirectory blob. The code pages and the CodeDirectory are therefore
unchanged, and so is the CDHash `replay.py` recomputes (`5395bf39…` honest,
`85678f24…` modified). Two things no longer hold for the released bytes:
special slot -2 in the CodeDirectory (`db8bd126…`) is the hash of the
original requirements blob, and the released blob hashes to `2e044d61…`; and
the developer certificate inside the CMS blob no longer verifies under Apple's
WWDR intermediate, whose signature covered the original subject. The CMS
signer signature over the CodeDirectory still verifies under that
certificate's key (`openssl cms -verify -noverify` with the CodeDirectory as
content). `codesign --verify` will reject the released bundles. Team ID `DC9JH5DRMY` is unchanged;
it is part of the App ID the evidence carries. The executables as captured
hash to `7fcc0b96…` (honest) and `e72c8afe…` (modified); after redaction,
`8d5900a8…` and `94064709…`.
