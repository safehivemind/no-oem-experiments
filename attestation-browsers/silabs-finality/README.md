# SiMG301 finality receipt

A companion to the native SiMG301 page, [`../silabs-simg301/`](../silabs-simg301/index.html),
which shows the device certificate chain and a 2026-06-12 token in full; this
page does not repeat them.

On 2026-09-22 a light-client prototype on the same SiMG301 accepted a live
Sepolia finality update, built a 168-byte `chip-final-v1` receipt of its
accepted state and a caller challenge, and asked the Secure Engine for a PSA
token whose nonce is SHA-256 of that receipt. `index.html` decodes the
receipt, the token, the Beacon API update the chip verified, the build-time
checkpoint configuration, the signed light-client image, and the device-key
link to the native page.

Row colors follow the other pages. Purple: Silicon Labs endorses the SE key.
Amber: the operator chose the checkpoint (fetched over HTTPS and compiled into
the image), the build clock, and to accept a debug lifecycle. Green: the ARoT
reference recomputed from the image. Grey: format, Merkle branches, the
sync-committee signature, and bindings. Ethereum's sync committee is not one of
the page's authority categories; its fields are grey with the label
`sync committee`, and the annotations explain it.

What this receipt is not:

- Not an onboarding path. No account or storage proof ties a registry decision
  to the attested state root, no recipient key is read, and nothing is
  encrypted. The L1 Sepolia TEEBridge registry prepared for this prototype was
  not deployed, and its `onboard()` stores ciphertext without authenticating
  the sender.
- Not an embedded IAT claim. The token carries only SHA-256(receipt) as its
  nonce; a verifier needs the receipt bytes to learn the state.
- Not fresh. The host that relayed the chain data also chose the challenge,
  and this is an archived receipt.
- Not a check of the checkpoint. The checkpoint came from an operator-selected
  HTTPS endpoint. The ARoT covers it because it is compiled into the image,
  but nothing here shows it is on the canonical chain.

Paper location (full version, camera-ready b5386e5): Section 7.1 and Appendix
G, "Chip-side finality verification". The pinned manuscript excerpts are from
the 2026-09-23 working tree (Section 5.1 and Section 9 then), which the full
version does not match. No figure depicts it; the page shows the microcontroller figure for the
attestation path the receipt reuses.

## Sample

| Item | Value |
| --- | --- |
| Board | SiXG301 Explorer Kit BRD2719A, SiMG301M104LIL rev B0 (same SE key as the native page) |
| Run | 2026-09-22 light-client follow run: bootstrap, two committee updates, captured finality, one live finality update (three code-3 future-slot rejections first: one unretained input, then this input twice), then command 47 |
| Image | `build/light_client_signed.s37` from the ignored light-client build tree, ARoT 6a0fcb9b…; its ARoT equals the token ARoT and the Commander "Image SHA256" line in `final-build.log` |
| Checkpoint | fetched by `host/pack.py` from the endpoint in `consensus-config.json` and compiled via `network.h` |

The native page's token is from a different image, boot and date; only the
SE key and chain are shared.

## Files

| Path | Origin in the research repository |
| --- | --- |
| `../../data/silabs/finality/follow/receipt.json` | `silabs-secure-vault/light-client/evidence/local-sprint/follow/receipt.json` |
| `../../data/silabs/finality/{receipt-verified.json,receipt-negative.json,helios-live-reference.json}` | same directory (archived verifier result, archived negative controls, Helios 0.11.0 output) |
| `../../data/silabs/identity/{se,batch,factory-prod,device-root-prod}.pem`, `token-iat-AROT.hex` | `silabs-secure-vault/hw/evidence/` (chain and the native page's 2026-06-12 token) |
| `evidence/run/{updates.json,feb21060….json,feb21060….bin,SHA256.json,summary.json,PROVENANCE.md}` | `local-sprint/follow/` and `local-sprint/` |
| `evidence/checkpoint/{consensus-config.json,consensus-bootstrap.json,network.h}` | `local-sprint/inputs/` |
| `evidence/image/light_client_signed.s37` | `silabs-secure-vault/light-client/build/` |
| `evidence/host/verify_receipt.py`, `evidence/tests/test_receipt.py` | `silabs-secure-vault/light-client/`, unchanged |
| `evidence/secureboot_20a716fffeb31dae_pub.pem` | `silabs-secure-vault/hw/keys/` (owner public key) |

`decode.py` is a repository decoder. It reuses the native page's decoder,
`../silabs-simg301/decode.py`, for the COSE token and the signed image.
`sources/` holds hash-pinned documentation, code and manuscript excerpts
(`sources.json`); `decoded/` holds the decoder output the page displays.

The `data/silabs/finality` copies equal the run's `SHA256.json`; `check.py
--crypto` re-checks every run file against it. Per `PROVENANCE.md`, the
initial future-slot input (28367eb1…) was overwritten on resume and is
excluded from acceptance claims.

Excluded: the owner private signing key (never read or copied);
`local-sprint/sepolia-deployment.json` (deployer address and RPC plan; no
deployment happened); `final-build.log`, `final-flash.log` (absolute local
paths; the image hash line is quoted above); committee update inputs, BLS and
hardware test suites (separate evidence).

Moved off the page into this README or the files list: the host record
`receipt.json` decode, the archived verifier result, and the archived
negative-control list (all still checked by `check.py --crypto`).

## Checks

```sh
python3 check.py            # needs cbor2 and cryptography
python3 check.py --crypto
```

The baseline checks the page against its files (embedded model, figure,
decoder-output and evidence hashes, annotation paths, pinned source excerpts)
and re-decodes every displayed object.

`--crypto` executes:

- the unchanged `verify_receipt.py`, with the expected ARoT taken from the
  image and `--allow-debug`; its output must equal `receipt-verified.json`;
- the unchanged `test_receipt.py` (8 mutations); its output must be
  byte-identical to `receipt-negative.json`;
- the device-key binding: the token and the native page's token both verify
  under `se.pem`, with UEID = 0x01‖SHA-256(X‖Y) and identical PRoT;
- ARoT = SHA-256 of the image up to its signature, the owner's image
  signature, and the checkpoint‖genesis pair inside the measured range;
- checkpoint coherence: receipt bytes 24–56 = `network.h` =
  `consensus-config.json` = `receipt.json` = SSZ root of the bootstrap header =
  the firmware's bootstrap log root;
- accepted-state coherence: `receipt.json` accepted record = last firmware log
  entry (code 0); packed input SHA-256 = `input_sha256`; packed headers = the
  Beacon API JSON;
- SSZ replay without BLS: finalized root = receipt root, finality branch
  (gindex 169), execution branch (gindex 25), state root, block and slot equal
  the receipt, and at least 342 of 512 participation bits;
- the archived Helios header against the receipt (Helios not re-run);
- every retained run file against the run's `SHA256.json`;
- a SECURED-lifecycle policy, which rejects this token (debug lifecycle).

Negative controls (12, each rejected): token checked with the Batch key, token
signature byte, the native page's ARoT as reference, an image byte against
ARoT, the image signature checked with the SE key, receipt checkpoint and
record altered together, an altered checkpoint absent from the image, bootstrap
header altered against the checkpoint, a finality-branch node flipped, the
execution state root flipped in the update, a packed-update byte against
`input_sha256`, and the receipt state root against the update after a flip.
The rerun `test_receipt.py` adds its own 8 archived mutations (wrong image,
debug policy, chain order, challenge, checkpoint, altered root with a
consistent receipt, IAT signature, block).

Build-time at the original bundle build (not rerunnable here): comparing the
`data/silabs/finality` copies with the research repository's run manifest;
the manuscript section-number lookup.

Source-level only: `TEEBridge.onboard()` and the firmware's BLS and committee
logic (quoted, not run).

Not checked: BLS aggregate signatures and the committee chain from checkpoint
to this update (the MCU result is an unsigned serial log line; Helios output is
archived); checkpoint authenticity against Sepolia consensus; freshness;
certificate calendar validity and revocation; an image rebuild from source;
any account/storage proof, registry decision, recipient key or encryption (no
such code or evidence exists); L1 Sepolia TEEBridge deployment or `onboard()`
execution (prepared, not broadcast).

## Rebuild

```sh
python3 build.py                              # regenerate index.html and decoded/ from these files
python3 build.py --paper ../../../paper       # also re-resolve the figure from the manuscript
```
