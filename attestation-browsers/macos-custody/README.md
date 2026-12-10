# Mac custody: a fresh code check before each secret release

`index.html` shows one run of the custody experiment,
`custody-20260916T173508Z`, on an M4 Pro Mac mini running macOS 27.0. It is a
companion to the native macOS App Attest page
([`../macos-app-attest/`](../macos-app-attest/index.html)) and is **not the
same run**: that page uses `evidence-20260916`, with other App Attest keys, a
different probe program (`Probe.swift`, not `Custody.swift`) and different
CDHashes. Both runs share the Mac, OS build (26A428), App ID and day; no key
or CDHash is shared (compared at the original bundle build).

No paper figure shows this run, and the full version comments out the custody
result. The page opens with Fig. 2 of the 2026-09-22 manuscript (proposed
on-chain key delivery, absent from the full version), cropped from the typeset
paper, and says which steps the
prototype implements and which it collapses into one coordinator.

Objects on the page: the first memory-only process's attestation; its
authenticator data with the attested CDHash; its credential certificate with
the nonce binding authData and clientData; clientData carrying the fresh
receiver key; the coordinator's record (`summary.json`); the release result,
whose category-key signature covers the process nonce; the Keychain
comparison (modified code is rejected but still uses the stored key); and the
memory-only lifecycle (first release, stale parcel after restart, fresh
release, replay to modified code).

## Who decided, and what the run does not show

One Python process (`run_experiment.py`) on the lab controller released
secrets, reaching the Mac over SSH. It generated and held the category key and
the parcel-signing key, chose the approved build, built and launched the
probes, decided admission, encrypted and signed parcels, and killed processes.
It was not attested, not a contract and not a group of holders. Because it
held the category key, a category-key signature alone does not prove that the
Mac process made it.

A rejected CDHash stops new releases. It does not retract a key already
released to a live process or stored under the app identity; the Keychain half
of the run shows this. Kernel, debugger, swap, hibernation and core-dump
attacks were not tested. Checks run at 2026-09-16T18:00Z; today the credential
certificates have expired.

## Sample

| Item | Value |
| --- | --- |
| Device | M4 Pro Mac mini, macOS 27.0 (26A428) |
| Run | `custody-20260916T173508Z`, 2026-09-16 |
| Coordinator | `apple-workspace/macos/custody/run_experiment.py` on the lab controller; SSH to the Mac |
| App | CodeBindingProbe.app, bundle `dev.dsmack.provider`, Team ID DC9JH5DRMY, Apple Development signing, Hardened Runtime, CDhash opt-in; four variants (persistent/volatile × honest/modified) |
| Steps | persist-store, persist-replaced, volatile-first, volatile-restart, volatile-modified |
| Other runs | T172648Z, T173234Z (incomplete diagnostics) and T173339Z (earlier complete run) are not used |

## Files

| Path | Origin in the research repository |
| --- | --- |
| `../../data/macos/custody/{summary.json, manifest.json, NetworkKey.swift}` | `apple-workspace/macos/custody/custody-20260916T173508Z/` (`manifest.json` is the run manifest) |
| `../../data/macos/custody/<step>/{attestation.cbor, clientData.bin, keyId.txt, runtime.json, custody.json, publicKey.bin, signature.der, result-*.json}` | same run directory |
| `../../data/macos/custody/sources/{verifier-core.py, check_evidence.py}` | run-time snapshots of the verifier (imported unchanged by `check.py`) |
| `../../data/macos/apple-app-attestation-root.pem` | `apple-workspace/trust/apple-app-attestation-root.pem` |
| `evidence/volatile-first-credCert.pem` | derived: x5c[0] of `volatile-first/attestation.cbor`, PEM-encoded |
| `evidence/public-parcels.json` | derived at the original bundle build from the four parcel files: per parcel its file SHA-256, sender key, authorization, ciphertext length and SHA-256, the one volatile session under which the authorization verifies, and SHA-256 of the signed message |
| `evidence/trust-README.md` | `apple-workspace/trust/README.md` |

`decode.py` is the native page's repository decoder,
`../macos-app-attest/decode.py`, imported from there; `check.json_tree`
(the shared `json_tree`, also folding long base64) prints JSON with lists
nested. Neither is an Apple tool. `sources/` holds hash-pinned excerpts;
`run_experiment.py` and `Custody.swift` are line-preserving excerpts that omit
the signing-keychain unlock program and the synthetic payload constants.

Naming notes: `clientData.bin` escapes `/` as `\/`; the displayed tree shows
the parsed JSON strings. The run snapshot of `check_evidence.py` is older than
the one on the native page: its `policy()` has no validation-category
requirement.

Moved off the page: the public parcel record (`evidence/public-parcels.json`)
is linked from the lifecycle object and the file list, and checked by
`check.py --crypto`, but is not displayed as its own decoded object.

Excluded (not used or linked by this page): the parcel files (ciphertext is
the category private key wrapped to a receiver key), `stored-ciphertext.bin`
and `sealed.bin` (encrypted synthetic payloads), the probe executables and
`codesign.txt` (they embed or print the author's Apple Development identity),
`*.config.json` (home-directory paths), `sources/build.sh` (signing identity),
marker files, and the Keychain items, signing keychain and provisioning
profile (never read). These files are not in this repository:
`../../data/macos/custody/` holds only the public run files listed above,
the run manifest (which still lists their hashes) and the verifier snapshots.

## Checks

```sh
python3 check.py            # needs cbor2 and cryptography
python3 check.py --crypto   # also needs openssl (verifier/core.py calls openssl verify)
```

The baseline checks the page against its files and re-decodes the check-in,
authenticator data, credCert (from the recorded openssl text), clientData,
`summary.json` and the release result into the displayed trees.

`--crypto` executes, at 2026-09-16T18:00Z:

- every run file used here against the run manifest's SHA-256;
- the run-time `verifier/core.py` on all five check-ins, under the approved-code
  and identity-only policies; the approved-code decisions must equal the
  coordinator's recorded admissions, and identity-only accepts all five;
- independently of `core.py`: nonce binding, key identity and the attested
  CDHash (= `summary.json` decisions) for all five; session and protocol
  fields; three distinct receiver keys;
- the Keychain key: both `signature.der` files verify under
  `clientData.public_key` over their own nonce;
- the parcel authority: `NetworkKey.swift` constant = `summary.authority_public_key`;
  all four parcel authorizations verify over their committed digests; parcel
  file hashes match the run manifest;
- the category key: both accepted releases' signatures verify over their
  process nonce; rejected releases hold no key; the replayed-ciphertext
  commitments;
- the two comparison objects, rebuilt from these reruns, must equal the page;
- the same verification at the current time, which is rejected
  (`certificate_chain_failed`, expected).

Negative controls (13, each must be rejected): receiver key substituted in
clientData, clientData from volatile-restart, authData CDHash byte (policy
allowing the altered value), altered expected CDHash, credCert signature byte,
intermediate as trust anchor, root byte against its pin, category signature
against the restart nonce, category signature under the authority key, parcel
signed-digest byte, parcel authorization claimed by the category key,
persistent signature across sessions, and an attestation byte against the run
manifest.

Build-time at the original bundle build (not rerunnable here, because the
inputs are withheld): the unchanged `verify_evidence.py` on the full run
directory; CDHash extraction from each probe executable (all code-page hashes
checked) equal to `summary.json` decisions; the digest-to-session link of each
parcel (needs the ciphertext); the authority key inside each volatile
executable; clientData nonce/session equality with the config files; the
byte-identity of the full `experiment-workspace/data/macos/custody/` copy with the
run directory (the withheld files have since been removed from it); the run-coherence comparison with the native page; and three
negative controls through `verify_evidence.py` (parcel authorization byte,
modified probe in place of the restart probe, authority key replaced by the
category key).

Source-level only: the coordinator's release order (`parcel()` only after
admission) and the probe's handling of parcels, from the pinned excerpts.

Not checked: receipt validity, revocation, freshness today; that the process,
not the coordinator, produced the category signatures; process termination
(SIGKILL) and the absence of other copies, which are lab observations only.

## Rebuild

```sh
python3 build.py                              # regenerate index.html and decoded/
python3 build.py --paper ../../../paper       # also re-render Fig. 2 from the typeset manuscript
```
