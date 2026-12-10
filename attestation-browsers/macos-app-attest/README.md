# macOS App Attest: enrollment, assertions, CDHash

`index.html` shows App Attest evidence captured on an M4 Pro Mac mini running
macOS 27.0 on 2026-09-16. The paper has no Mac figure, so the page opens with
the iPhone App Attest figure (Fig. 3c of the full version), labelled as such,
and marks where the Mac path differs. The iPhone captures have their own page,
[`../ios-app-attest/`](../ios-app-attest/index.html). Then come seven objects: the enrollment attestation object (honest
code, key A); its authenticator data with the opt-in CDHash; the certificate
chain (credCert, Apple App Attestation CA 1, pinned root); the CodeDirectory
of the honest executable, which supplies the expected CDHash; a fresh
assertion from the honest code with key A; an assertion from modified code
that reused key A; and a comparison of the two assertions with the rerun
predicates kept apart from the archived verdict.

Apple issues the enrollment certificate online, and the app needs a Team ID
and entitlements to ask for it. Checking the issued chain and later
assertions needs no Apple call. The CDHash is authenticated by Apple's chain
at enrollment and by the Secure Enclave key in each assertion; the value it
must equal comes from the executable we kept. Modified code signed under the
same Team ID and bundle ID reused key A; its assertion verified under key A,
carried a different CDHash, and failed only the approved-code predicate.

## Sample

| Item | Value |
| --- | --- |
| Device | M4 Pro Mac mini, macOS 27.0 (26A428) |
| Date | 2026-09-16 |
| App | CodeBindingProbe.app, bundle `dev.dsmack.provider`, Team ID DC9JH5DRMY, Apple Development signing, Hardened Runtime, CDhash opt-in entitlement |
| Steps | a-enroll, a-assert, b-old-key, b-enroll, b-assert, a-restored (`run_step.sh`); key A enrolled by honest code, key B by modified code |
| Historical check time | 2026-09-16T14:00Z (credCert expired 2026-09-18) |

What the capture does not show: iPhone behaviour (on the iPhone page); that a rejected
CDHash revokes a secret already released to an earlier approved process or
stored under the same app identity (the custody page,
[`../macos-custody/`](../macos-custody/index.html), shows modified
same-identity code reading the old Keychain item). An App Attest key
identifies an app installation, not a unique Mac.

## Files

| Path | Origin in the research repository |
| --- | --- |
| `../../data/macos/code-substitution/captures/<step>/{attestation,assertion}.cbor, keyId.txt, clientData.bin, entitlements.plist, Info.plist` | `apple-workspace/macos/evidence-20260916/captures/<step>/` |
| `../../data/macos/code-substitution/<step>.challenge` | `apple-workspace/macos/evidence-20260916/` |
| `../../data/macos/apple-app-attestation-root.pem` | `apple-workspace/trust/apple-app-attestation-root.pem` |
| `../../data/macos/custody/sources/verifier-core.py` | byte-identical to `apple-workspace/verifier/core.py` as used here |
| `evidence/codedirectory/<step>.bin` | derived: the CodeDirectory blob (slot 0 of the embedded signature) cut from `captures/<step>/probe`; its SHA-256 equalled `check_evidence.code_directory_hash(probe)` for all six steps when extracted |
| `evidence/certs/credCert.pem`, `apple-app-attestation-ca-1.pem` | derived: x5c[0] and x5c[1] of `a-enroll/attestation.cbor`, PEM-encoded |
| `evidence/macos/check_evidence.py`, `replay_matrix.py` | `apple-workspace/macos/`, unchanged |
| `evidence/{matrix-verdict,historical-matrix-verdict,manifest}.json` | `apple-workspace/macos/evidence-20260916/` |
| `evidence/trust-README.md` | `apple-workspace/trust/README.md` (root provenance note) |
| `decoded/codedirectory.json` | unchanged output of `check_evidence.py --dump-codedirectory --binary captures/a-enroll/probe`, recorded at the original bundle build |

The CodeDirectory blob holds the signing identifier `dev.dsmack.provider`,
the Team ID `DC9JH5DRMY` (also in the App ID the evidence carries), flags,
and the special-slot and code-page hashes. It holds no certificate or name.

`sources/` holds hash-pinned documentation and code excerpts (`sources.json`
gives origin, URL and revision); `decoded/` holds the decoder output the page
displays.

Naming notes: the evidence `manifest.json` also lists `original/` files, an
earlier capture from a separate audit, not used here. `check_evidence.py
--dump-codedirectory` labels magic 0xfade0b01 "RequirementSet"; in these
binaries that blob sits at slot 0x10000, which Apple's `codedirectory.h` names
cdSignatureSlot (CMS signature).

Excluded:

- the six `probe` executables, `codesign.txt` and `build.sh`: the embedded CMS
  signature carries the Apple Development certificate, and the designated
  requirement (slot -2 blob) and codesign output name the author;
- `runtime.json` per step: it records a home-directory path;
- `evidence-20260916/original/` (earlier capture, different key and CDHash);
- the provisioning profile and signing keychain (never read);
- `data/macos/provider2-20260922/` (a separate later run).

The executables, `codesign.txt` and `runtime.json` are not in this
repository; `../../data/macos/code-substitution/` holds only the attestation
objects, challenges, key IDs, client data, entitlements and Info.plist.

## Checks

```sh
python3 check.py            # needs cbor2 and cryptography
python3 check.py --crypto   # also needs openssl (verifier/core.py calls openssl verify)
```

The baseline checks the page against its files (embedded model, figure,
decoder-output and evidence hashes, annotation paths, pinned source excerpts)
and re-decodes the enrollment, authenticator data, both assertions and the
chain into the displayed trees. It re-derives every field of the recorded
CodeDirectory output except `superblob` from `evidence/codedirectory/a-enroll.bin`.

`--crypto` executes, at 2026-09-16T14:00Z:

- an independent chain check: credCert → CA 1 → pinned root (signatures,
  issuer links, CA flags, validity, root SHA-256 pin); certificate PEMs = x5c;
- key identity: SHA-256(credCert key) = keyId.txt = credentialId = credCert CN;
  COSE key = credCert key;
- nonce binding (extension 1.2.840.113635.100.8.2), the saved challenge, App ID
  binding, and the Mac key ACL (1.2.840.113635.100.8.6) against Apple's article;
- attested CDHash = SHA-256 of the extracted CodeDirectory; CodeDirectory
  identifier and Team ID; slot -1 = SHA-256(Info.plist); slot -5 = SHA-256 of
  the entitlements blob rebuilt from `entitlements.plist`;
- the first assertion's signature, independently of `verifier/core.py`;
- `check_evidence.py`'s verification of a-enroll (its functions, with the
  CDHash taken from the CodeDirectory blob);
- `replay_matrix.replay()` unchanged, over a temporary evidence tree whose
  `probe` files hold the extracted CodeDirectories and with
  `code_directory_hash` bound to SHA-256 of that blob. Its output must equal
  `historical-matrix-verdict.json`;
- the pair predicates (identity-only, approved-code {A}, CDHash B only), and
  the comparison object rebuilt from them, which must equal the page;
- the same verification at the current time, which is rejected
  (`certificate_chain_failed`, expected).

Negative controls (18, each must be rejected): enrollment authData CDHash byte
(policy allowing the altered value), credCert signature byte, credCert App ID
extension byte, intermediate as trust anchor, root byte against its pin, a
different root pin, a challenge from another step, wrong App ID policy, altered
expected CDHash, App-Store-only category policy, a CodeDirectory byte against
the attested CDHash, assertion signature byte, assertion CDHash byte (policy
allowing the altered value), assertion counter replay, assertion checked with
key B, assertion with other clientData, `check_evidence` with the modified
CodeDirectory, and `replay_matrix` with a b-old-key signature byte flipped.

Build-time at the original bundle build (not rerunnable here, because the
executables are withheld): code-page hashes of all six executables against
their CodeDirectories (`check_evidence.code_directory_hash`), CandidateCDHashFull
in each `codesign -d` output, the requirements (-2) and DER-entitlements (-7)
slots, the CMS wrapper at slot 0x10000, the `--dump-codedirectory` output
itself, and the negative control "probe code-page byte flipped". At migration
the six CodeDirectory blobs were cut from those executables and their SHA-256
compared with `code_directory_hash` of each.

Source-level only: Apple's receipt and fraud-metric service.

Not checked: receipt validity, revocation, freshness today, the CMS signature
and developer certificate inside the probe, the resource-directory slot -3
(CodeResources not retained), a rebuild of `Probe.swift` to the same
CodeDirectory, strict bundle codesign verification (performed on the Mac only),
iOS behaviour (on the iPhone page), and a second, independent developer team.

`decode.py` (with `../common/tree.py`) is a repository decoder, not an Apple
tool.

## Rebuild

```sh
python3 build.py                              # regenerate index.html and decoded/
python3 build.py --paper ../../../paper       # also re-resolve the figure from the manuscript
```
