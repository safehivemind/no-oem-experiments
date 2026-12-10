# No-OEM experiments

Artifact for *No-OEM: Decentralized Confidential Computing with Commodity
Devices*. It holds the evidence behind the paper's device survey and the
recorded three-device faucet run (§7.1), and one command that checks that
evidence offline.

## Paper

Andrew Miller and Xyn Sun. *No-OEM: Decentralized Confidential Computing with
Commodity Devices.* Financial Cryptography and Data Security (FC 2027), short
paper. A full version is forthcoming.

The first commit of this repository is the artifact as submitted: its tree
(`3e8fa09c91ce70b70a1696dd5b2a7321e6e8f852`) is identical to that of the
private tag `submitted-2026-09-25` (commit `ee3c03b`). Later commits add
material, listed in their messages; `git diff` against the first commit shows
every change.

## The claim

The paper asks whether strangers can form a TEE network on hardware they
already own, without asking the chip maker or OEM for permission. The
answer it proposes is the No-OEM paradigm (§3, Figure 1): trust the
manufacturer to make the chip, provision its attestation root, and publish
endorsements and security status; do not let it approve the program, run the
only verifier, or pick node operators. An anonymous author publishes code and
disappears; anyone with an acceptable device builds it and joins under public
rules.

That allocation of trust is only interesting if some commodity hardware
supports it. The survey (§4–6, Table 1) finds two paths that do: supported
Pixel phones, where the owner installs an image under an owner-chosen boot key
and relocks, and Silicon Labs Secure Vault microcontrollers, where the owner
burns a boot key and the chip reports the SHA-256 of whatever it booted. A
dstack TDX virtual machine serves as the server-class baseline. §7.1 puts all
three into one Sepolia contract and has them authenticate each other. This
repository is where the bytes from that run live.

Who is trusted for what, in the run:

| Party | Relied on for |
| --- | --- |
| Google, Silicon Labs, Intel | Hardware, attestation roots, security firmware, published endorsements |
| dstack KMS | The binding from KMS to app to the derived member key; KMS governance is not audited here |
| Pixel OS image | Locked verified boot under the owner's key; the supervisor built into that image enforces which code runs |
| Silicon Labs Secure Engine | Device certificate chain and the boot-time application measurement (ARoT); lifecycle and debug state as recorded |
| Registry owner | Chooses verifier adapters and approved code. Public checking does not remove this authority |
| Sepolia chain view | Baseline members read the chain over TLS RPC; the chip-side and Pixel light clients are separate experiments |
| Relay host | Untrusted. Moves evidence and ciphertext, pays gas, sees no plaintext key |

The full table is in [docs/REPORT.md](docs/REPORT.md).

## The protocol

Appendix G specifies the application. What happens, in order:

1. **Policy.** The registry owner publishes versioned *categories*. A
   category names an attestation family and its exact policy: verifier adapter,
   trust roots, approved workload measurement, security-state requirements. The
   run has three: dstack, Pixel, Silicon Labs.
2. **Admission.** A device submits fresh evidence binding its approved
   workload to a member key and a session key for this request. The category's
   adapter checks it on chain. A first member uses the same rule as later ones.
3. **First holder.** The first admitted member of a scope generates a P-256
   key inside the approved workload and commits its public point with a
   possession signature. One commitment wins per scope and epoch. Each category
   has its own scope; an *overall* scope spans categories.
4. **Delivery.** A later member binds a fresh ECDH key to an attested
   check-in. A current holder checks the recipient's eligibility, scope and
   epoch against the registry, encrypts the key to that ECDH key with the
   context as authenticated data, and signs a parcel receipt. The recipient
   decrypts, verifies against the public commitment, and signs possession.
5. **Claim.** Each admitted member claims once: a finite ERC-20 credit and a
   non-transferable ERC-721 receipt carrying its category and identity scope.
6. **Canary.** The approved program signs only messages it prefixes with the
   ASCII bytes `No-OEM Graffiti: `, under both its category key and the overall
   key. A valid signature on unprefixed bytes, submitted to the contract, logs a
   canary: some holder is running something other than the approved code.

Byte layouts for the transcripts, parcels and digests are in
[docs/PROTOCOL.md](docs/PROTOCOL.md).

## What the recorded run shows

Run `0xb009f601…` on Sepolia (chain 11155111), 24 September 2026, application
contract `DemoV1` (addresses in [docs/REPORT.md](docs/REPORT.md), pins in
[config/experiment.json](config/experiment.json)). The run record is
[data/run/live-v4-20260924.json](data/run/live-v4-20260924.json); the chain
reads it depends on are recorded in `data/run/live-v4-chain-archive-*.json`.

| Participant | Admitted by | Claim tx | Scope actions |
| --- | --- | --- | --- |
| dstack TDX VM | Intel TDX quote with captured collateral, KMS-derived app key, Base KMS policy locked | `0x58cc990e…` | Bootstrapped its category key and the overall key |
| Pixel phone | StrongBox key attestation: locked, owner-signed boot image, pinned boot hash and Google root | `0x0dc546f0…` | Bootstrapped its category key; received the overall key |
| Silicon Labs SiMG301 | Entity Attestation Token under the device certificate chain, pinned ARoT and lifecycle | `0xd0ef1a3f…` | Bootstrapped its category key; received the overall key |

Between the three members, all six directed peer checks were signed and
accepted (each pair, both directions). Each member then signed the same
prefixed graffiti message under its category key and the overall key. The
Pixel's ERC-721 receipt was captured as rendered by Blockscout
([data/run/nft-display-pixel-v4.png](data/run/nft-display-pixel-v4.png)).

## Check it

Python 3 (tested with 3.10), no wallet, no device, no Foundry:

```sh
python3 -m venv .local/reviewer-venv
. .local/reviewer-venv/bin/activate
python3 -m pip install -r tools/requirements-verify.txt
python3 tools/verify.py --json .local/verification.json
```

Each line is `[STATUS] check.name: what was checked and under what
assumption`. The last lines are `RESULT:` and the trust statement. Expect:

```
RESULT: INCOMPLETE
```

with exit status 2, 108 PASS, 35 MISSING, 0 FAIL. The three statuses mean:

- **PASS**: the named check held. Read its detail; a chain-state PASS means
  the recorded RPC answers are consistent with the run, not that a third party
  observed Sepolia.
- **MISSING**: the input the check needs is not in this artifact. The strict
  gate also demands a source-to-binary reconciliation for each measured
  workload, a contemporaneous Pixel light-client capture, eight negative
  controls and a restart-recovery run. None was captured, so the aggregate is
  INCOMPLETE by construction. The next section lists them.
- **FAIL** (exit 1): evidence is inconsistent or a signature did not verify.
  This artifact should produce none.

Optional: `--live --rpc https://YOUR-SEPOLIA-RPC` re-reads the recorded blocks
through your own provider; `--base-rpc https://YOUR-BASE-RPC` walks the dstack
KMS history on Base; `--canary-controls` runs the DemoV1 canary fixture and
needs Foundry (adds one PASS). Details in [docs/VERIFY.md](docs/VERIFY.md).

## Paper claim to evidence

| Paper | Claim | Bytes | Check |
| --- | --- | --- | --- |
| §7.1, App. H | Three devices join one registry; three Claims, six peer checks, key bootstrap and two overall-key transfers, graffiti under both keys | `data/run/live-v4-20260924.json`, `data/run/*-measured-*.json`, `data/run/live-v4-chain-archive-*.json` | `tools/verify.py`: `participants.*.admission`, `run.peer[*]_*`, `run.claim[*]`, `run.scope_action[*]`, `run.graffiti[*]_*` |
| §7.1, App. G | Non-transferable ERC-721 receipt, displayed in an explorer | `data/run/nft-display-pixel-v4*.{png,json}` | `run.nft_metadata`, `run.nft_display` |
| §7.1 | Vulnerability canary on the prefixed-message rule | `contracts/application/DemoV1.sol`, `tools/capture_canary_controls.py` | `tools/verify.py --canary-controls` (Forge, fixture key) |
| Table 1, §7.1 | dstack TDX quote verified with Intel collateral against a boot baseline | `data/dstack/live-20260924/attestation.json`, `data/dstack/live-20260923/{intel-collateral,boot-baseline}.json` | `participants.dstack.quote`; standalone `tools/verify_dstack_quote.py` (args in VERIFY.md §2) |
| §4.1, Table 1 | Pixel 6a: owner-signed relocked image; attestation reports StrongBox, locked, yellow, VBMeta digest `485bd440…`, four-cert chain to a Google root | `attestation-browsers/pixel6a/` (`evidence/vbmeta-v4.img`), `data/pixel/measured-supervisor/chain.pem` | `attestation-browsers/pixel6a/check.py --crypto` (recomputes the digest with avbtool) |
| §4.2, §6 | App Attest reports the running build's CDHash; a replacement build reusing the key is rejected | `attestation-browsers/macos-app-attest/`, `data/macos/` | `macos-app-attest/check.py --crypto` |
| §4.2 | iPhone, iOS 27.2 beta: the same, on an ad hoc build; on iOS 18.5 the hash is reported outside the signed data (added after submission) | `attestation-browsers/ios-app-attest/`, `data/ios/` | `ios-app-attest/check.py --crypto`; `data/ios/*/replay.py`, `data/ios/os_version.py` ([data/ios/README.md](data/ios/README.md)) |
| §5.1, Table 1 | SiXG301: owner boot key, secure boot, ARoT equals SHA-256 of the image, chain to the published root | `attestation-browsers/silabs-simg301/` (`evidence/se_manager_attestation-signed.s37`), `data/silabs/identity/` | `silabs-simg301/check.py --crypto` |
| Deployment scenarios (full) | SiMG301 zkTLS attester: 48 ms token issuance timed at the host; the ~50 ms row is TCP connect plus ClientHello, not a full handshake | `data/silabs/zktls-bench/` (transcript excerpt) | `tools/verify_data.py`: `silabs.zktls-bench-log` |
| §7.1, App. G | Chip consensus verifier: 113,800 B flash, 231,828 B static, 10,740 B stack, ~27 s / ~1.4 s, matches Helios 0.11.0 | `attestation-browsers/silabs-finality/evidence/run/summary.json`, `data/silabs/finality/` | `silabs-finality/check.py --crypto`; `silabs/light-client/`, `fixtures/sepolia/`; `tools/recompute/light_client.py` (also the 0.39% duty cycle) |
| §7.1 | Pixel light client: Helios consensus core, registry storage proofs | `pixel/light-client/`, `pixel/tests/evidence/` | Rust `replay_capture` example (VERIFY.md §3); `run.pixel_consensus` is MISSING for the run |
| §7.1 | The locked run Pixel refused Bootstrap with a failed membership proof until finality covered its Claim | `data/pixel/helios-gate-v4-run/` (transcript excerpt, not a signed capture) | `tools/verify_data.py`: `pixel.helios-gate-log` |
| §4.1 (full) | Pixel 9 Pro protected VM runs DICE-measured; its attestation call returns unsupported (-10003) | `data/pixel/pvm-pixel9pro/` | `tools/verify_data.py`: `pixel.pvm-log` |
| §7.1, App. H | Mac–dstack precursor on Base Sepolia: shared key transferred and recovered after a Mac restart | `attestation-browsers/mac-dstack-transfer/` | `mac-dstack-transfer/check.py --crypto` |
| §5.2 | NXP: signer key recovered from two captures per board; no NXP certificate | `attestation-browsers/nxp-ele/`, `data/nxp/` | `nxp-ele/check.py --crypto` (recovery is from the same signatures it verifies) |
| §5.2 | NXP: public-key export tried on both RT1180 boards; no probed key ID returns the report signer | `data/nxp/key-export/` | `tools/verify_data.py`: `nxp.key-export-logs` |
| §5.3, App. D | STM32U385 token and public chain; STM32H573 measured image, issuer key recovered | `attestation-browsers/stm32u385/`, `stm32h573/`, `data/stm32u3/`, `data/stm32h573/` | `stm32u385/check.py --crypto`, `stm32h573/check.py --crypto` |
| App. E | GitHub Actions provenance: three runs, DSSE + Rekor, `github-hosted` | `attestation-browsers/github-actions/` | `github-actions/check.py --crypto` |
| App. I | AI-use figures | `ai-usage/` | `tools/recompute/ai_usage.py` |
| §7.1 (full version) | Software MEE cost on a Pixel 6a (added after submission; recorded 2026-12-10, not the June figures in the text) | `pixel/mee/`, `data/pixel/mee-bench2/` | `pixel/mee/bench2/summarize.py`; [pixel/mee/README.md](pixel/mee/README.md) |

All `attestation-browsers/*` checks run at once with
`attestation-browsers/verify_all.py` (own venv, own `requirements.txt`; its
pins conflict with the verifier's). Each `--crypto` run prints a `not_checked`
list; that list is part of the result.

## What this artifact does not show

- **One member per category.** Category-key bootstrap and cross-category
  transfer of the overall key are recorded. Replication between two members of
  the same category is not.
- **No recovery or timeout run.** The restart-recovery rule (App. G) is
  exercised only in the Mac–dstack precursor. `run.recovery` is MISSING.
- **Chain state is recorded-RPC consistency.** `tools/verify.py` replays a
  SHA-256-pinned tape of the RPC answers the run depended on. It does not
  recompute headers, tries or transaction senders. Canonical inclusion comes
  from your own `--rpc`, and then only within that provider's view.
- **Measured binaries are pins, not builds.** The Pixel boot hash
  `d22a2cf7…`, the SiMG301 ARoT `dedb3511…` and the dstack image digest are
  the values the evidence is compared against; no file here hashes to them.
  `builds.measured_binary_reconciliation` is MISSING. [docs/BUILDS.md](docs/BUILDS.md)
  separates input integrity, the author's build logs and an independent rebuild.
- **Withheld inputs.** The Pixel OTA (1,578,175,609 bytes, SHA-256
  `9099ae5d…`) sits in a private GitHub Release, not in this tree. The dstack
  compose text names the author's registry account; it was omitted from the
  submitted artifact and is not restored here. Its hash is
  what the quote carries ([data/README.md](data/README.md)).
- **No negative-control run.** The eight baseline-linked rejection cases the
  checker names were not submitted from the devices; `run.negative_controls` is MISSING. The Forge fixture
  covers the canary contract's rejections with a test key.
- **Sample and run images differ.** The §4.1 Pixel capture (`485bd440…`) and
  the §5.1 SiXG301 sample (debug-unlocked) are earlier captures, not the
  images the run admitted.
- **Not in the submitted tree.** The iPhone App Attest captures (§4.2) were
  added after submission, with device identifiers and the signing team's name
  removed, in [data/ios/](data/ios/README.md); their browser page is
  [attestation-browsers/ios-app-attest/](attestation-browsers/ios-app-attest/README.md).
  The Pixel 9 Pro pVM log (§4.1), the MEE benchmark (§7.1), the SiMG301 TLS
  and token timings (§7.2), and the daemon-side substitution (App. E) have no
  files here.

## Supporting material

- [attestation-browsers/](attestation-browsers/README.md): one page per
  platform, the retained attestation object decoded field by field, with the
  source of each expected value. Open `index.html` in a browser.
- [data/README.md](data/README.md): 227 hash-indexed historical captures
  (Silicon Labs, NXP, ST, Pixel, Mac, iPhone, dstack, SGX; 189 as submitted). `python3
  tools/verify_data.py` (with `tools/requirements-data.txt`) checks them.
- Source: [dstack/](dstack/), [pixel/](pixel/), [silabs/](silabs/),
  [contracts/](contracts/). Not needed to run the verifier.
- Tests, in a separate venv with `tests/requirements.txt`: `python3 -m unittest
  discover -s DIR -p 'test_*.py'` for `tests`, `tests/dstack`, `tests/pixel`,
  `tests/silabs`, `pixel/tests`, `pixel/light-client`; `forge test` for the
  contracts.
- [ai-usage/](ai-usage/README.md): App. I disclosure.
- [NOTICE.md](NOTICE.md): upstream licenses and provenance.
