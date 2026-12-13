# iPhone App Attest: enrollment, assertions, CDHash

`index.html` shows App Attest evidence from one iPhone running the iOS 27.2
beta (build 24B5089g), captured 2026-09-23/24 UTC, and from an iPhone XS
running iOS 18.5 (22F75), captured 2026-10-05. It opens with Fig. 3c of the
full version and then shows ten objects: the row-10 enrollment (honest build,
key E); its authenticator data with the opt-in CDHash; the certificate chain;
the OS fields in the credential certificate; the honest build's
CodeDirectory, which supplies the expected CDHash; the row-11 assertion
(honest build, key E); the row-12 assertion (modified build installed over
the honest one, same key E); the replay of all twelve rows; and the XS
enrollment and assertion.

On iOS 27.2 beta the CDHash sits in the authenticator data's extensions map,
so Apple's certificate binds it through the nonce at enrollment and key E's
signature covers it in every assertion. On iOS 18.5 the opt-in yields a
20-byte `cdHash` beside the signed data; flipping a byte of it leaves both
objects valid. Paper: Section 4.2, Fig. 3c, Table 1 row "iOS 27 App Attest".

## Sample

| Item | Value |
| --- | --- |
| iOS 27 phone | one iPhone; model not in the evidence. iOS 27.2 beta, build 24B5089g, from extension 1.2.840.113635.100.8.7 of each enrollment leaf |
| iOS 27 session | 12 evidence rows, 2026-09-23 23:57 to 2026-09-24 00:15 UTC, `data/ios/iphone-20260923/captures/iphone-20260923-snapshot.sqlite` |
| iOS 27 app | AppAttestLab, App ID `DC9JH5DRMY.dev.dsmack.provider`, ad hoc export (validation category 5), CDhash opt-in; honest and modified builds differ only in code pages |
| iOS 18.5 phone | iPhone XS (iPhone11,2 per RESULTS.md, not in the certificate), TestFlight build, `data/ios/iphone-20261005-xs18/captures/xs18-snapshot.sqlite` |
| Historical check times | 1790209000 (2026-09-24 00:16:40 UTC) for iOS 27; the five leaves expired between 2026-09-25 23:57 and 2026-09-26 00:03 UTC. 1791227400 for the XS (leaf valid until 2027-06-24) |

Not shown: iOS 26 or a release build of iOS 27; a second developer team; a
match between the XS's 20 bytes and a computed hash (the TestFlight binary
Apple re-signed was not retrieved); the meaning of extension 8.6 on the iOS
27 leaf.

## Files

| Path | Origin |
| --- | --- |
| `evidence/objects/{enroll,assertion,modified}.cbor` | base64-decoded `attestation`/`assertion` of rows 10, 11, 12 of the iOS 27 snapshot |
| `evidence/objects/{xs,xsassert}.cbor` | rows 1 and 2 of the XS snapshot |
| `evidence/certs/{credCert-row10,apple-app-attestation-ca-1}.pem` | PEM of `x5c[0]` and `x5c[1]` of row 10 |
| `figure/apple-app-attest-iphone.svg` | `pdftocairo -svg` of the full version's `figures/attestation-schematics/apple-app-attest-iphone.pdf` |
| `sources/` | hash-pinned excerpts: Apple's validation article, WWDC26 session 201, TN3126, Apple's `codedirectory.h`/`.cpp`, WebAuthn Level 2 §6.1, Hellas `apple.rs` at 6d2ef383, the repository verifier and `check_evidence.py`, and the `data/ios/` records |

`build.py` writes `evidence/` and `decoded/` from the snapshots; `check.py`
requires them to equal the snapshot rows. The decoders are the macOS page's
`decode.py`, loaded unchanged.

The released IPAs are redacted (team legal name overwritten, profiles
removed; see `../../data/ios/README.md`). Digests of the signing
certificate and the profile UUID remain in `digests.json` and are not shown
on the page.

## Checks

```sh
python3 check.py            # needs cbor2, cryptography, openssl
python3 check.py --crypto
```

Baseline: page consistency (model, hashes, annotation paths, pinned
excerpts), every displayed tree re-decoded from the snapshot rows, the
CodeDirectory view re-parsed from the released honest executable, and the
certificate chain re-printed with openssl.

`--crypto` executes:

- `data/ios/iphone-20260923/replay.py` at 1790209000; its output must equal
  `replay-output-at-1790209000.json`; approved-hash accepts rows 1, 2, 5, 6,
  7, 10, 11 and rejects row 12 with `cdhash_policy_failed`. The replay
  recomputes both CDHashes from the IPAs with every code-page hash checked.
  Without `--at-time` that replay now stops with `certificate_chain_failed`.
- `data/ios/iphone-20261005-xs18/replay.py` at 1791227400; output must equal
  `replay-output-at-1791227400.json` (flags 0x40, no signed extensions, both
  objects verify with one `cdHash` byte flipped).
- `os_version.py` on every enrollment; output must equal
  `os_version-output.jsonl`.
- independent checks of row 10 (nonce, flags 0xc0, CDHash = honest IPA,
  category 5, App ID hash, root pin) and of rows 11/12 and the XS objects.
- negative controls, each rejected: row-10 CDHash byte flipped with a policy
  that allows the altered value; row-11 CDHash byte flipped under a
  permissive policy; row 11 checked with key A; row 10 with row 1's
  challenge; a category-4 policy; row 10 at the current time.
- the redaction: in both released executables the CDHash is unchanged, slot
  -2 (`db8bd126…`) differs from SHA-256 of the released requirements blob
  (`2e044d61…`), the CMS signer signature over the CodeDirectory verifies
  (`openssl cms -verify -noverify`), and the developer certificate in the
  CMS blob fails under Apple WWDR G3 (`certificate signature failure`).

Not checked: the receipt; revocation; freshness today; extension 8.6 on the
iOS 27 leaf; a rebuild of the app from source.

## Rebuild

```sh
python3 build.py
```
