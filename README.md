# No-OEM experiments

Artifact for *No-OEM: Decentralized Confidential Computing with Commodity
Devices*. It holds the evidence behind the paper's device survey and the
recorded three-device faucet run (§7.1), and one command that checks that
evidence offline.

## Paper

Andrew Miller and Xyn Sun. *No-OEM: Decentralized Confidential Computing with
Commodity Devices.* Financial Cryptography and Data Security (FC 2027), short
paper. A full version is forthcoming. Section numbers in this repository refer to
the full version.

The first commit of this repository is the artifact as submitted: its tree
(`3e8fa09c91ce70b70a1696dd5b2a7321e6e8f852`) is identical to that of the
private tag `submitted-2026-09-25` (commit `ee3c03b`). Later commits add
material, listed in their messages; `git diff` against the first commit shows
every change.

Claim by claim, with the devices behind each: [CLAIMS.md](CLAIMS.md).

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
prefixed graffiti message under its category key and the overall key (the
paper calls it the network key; category keys are its family keys). The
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

[CLAIMS.md](CLAIMS.md) maps each claim of the paper (quote, file and line in
the paper source, short or full version) to the devices it was captured from,
its evidence in this repository and the command that checks it, with a status
for each. It opens with a table of the devices we held. The machine-readable
form, with a falsification condition per claim, is [claims.json](claims.json);
`tests/test_claims.py` checks that every path and check id it names exists.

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
- **Pixel and dstack measured binaries are pins, not builds; the SiMG301 image
  has a recorded rebuild.** The Pixel boot hash `d22a2cf7…` and the dstack image
  digest are the values the evidence is compared against; no file here hashes
  to them, and `builds.measured_binary_reconciliation` is MISSING. The SiMG301
  ARoT `dedb3511…` was reproduced on 2026-12-10 by `silabs/rpc-client/build.sh`
  (SDK 2025.6.3, SLC 5.11, ARM GCC 12.2.rel1) on the author's machine; the image
  embeds the absolute SDK path, so a rebuild matches only with the SDK at that
  path. `tools/verify.py --silabs-image <s37> [--silabs-unsigned]
  [--silabs-elf <out>]` reports `builds.silabs.admitted_image` PASS for a
  matching image, such as the author's signed S37 (762,386 bytes, `53db29ce…`,
  external, listed under `external_pending_archive` in `data/index.json`), and
  MISSING when no image is given.
  [docs/BUILDS.md](docs/BUILDS.md) separates input integrity, the author's build
  logs and an independent rebuild.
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
  The Pixel 9 Pro pVM log (§4.1), the MEE benchmark (§7.1) and the SiMG301 TLS
  and token timings (§7.2) were added after submission as logs and transcript
  excerpts; the daemon-side substitution (App. E) has no bundle here.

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
- [safehivemind/app-attest-onchain](https://github.com/safehivemind/app-attest-onchain): added after the paper, in its own repository: an App Attest verifier and open build registry on Base Sepolia that admit keys from any re-signed copy of one approved build, with an example Mac check-in app.
- [ai-usage/](ai-usage/README.md): App. I disclosure.
- [NOTICE.md](NOTICE.md): upstream licenses and provenance.
