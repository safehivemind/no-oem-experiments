# The fresh Sepolia experiment

This report describes the instance identified by `config/experiment.json`.
The intended experiment has one dstack CVM, one Pixel and one Silicon Labs chip
recognize approved peers under a common smart-contract policy. Each participant
must verify its own peer decision; the machine relaying traffic is untrusted.
This repository is the reviewer interface for our implementation and firsthand
experimental evidence, delivered through a GitHub anonymization tool. No custom
ZIP is required. Third-party reference collection belongs to the paper's separate
bibliography workflow.

## What is deployed

| Component | Instance / current state |
| --- | --- |
| Chain | Ethereum L1 Sepolia, chain ID 11155111 |
| Fresh application | `0x6aA1136a52EC5f556834e35Bf8B558a53a0581a4`; unpaused with dstack V3, Pixel V4 and Silicon Labs V2 categories enabled |
| Archival membership registry | `0x8627818C94A6a5E792dAF9142F7fF36fA858459e` |
| Workload policy | `0xe16d3ae695D23E4B06C76B075a70dF6d0aAa2F39` |
| dstack CVM | V3 launched, quote checked, Base application policy locked, finalized Sepolia Claim |
| Pixel | Locked V4 image, raw StrongBox admission replayed against finalized Claim |
| Silicon Labs | V2 measured admission and later time-ordered renewals replayed against finalized Join/Claim records |
| Reciprocal exchange | Six directed peer checks captured and independently replayed under the then-active Silicon Labs renewal |
| Category/shared-key bootstrap | Category and overall commitments, exact-parcel transfers and possession receipts captured |
| Public signing canary | Same-message graffiti signatures captured; fresh local canary fixture passes, without a live compromise claim |
| Public faucet / membership NFT | Three finalized Claims and distinct ERC-721 receipts; Pixel receipt explorer display captured |

The new `contracts/application/DemoV1.sol` is the sole fresh admission
authority for this run. Its epoch is fixed at 1; total scope seed loss would
require an explicit new deployment. [PROTOCOL.md](PROTOCOL.md) specifies peer
transcripts, seed transfer and distinct custody/application keys. The selected
run is `data/run/live-v4-20260924.json`, with category and adapter selections
in `config/experiment.json`.

The selected dstack V3 Base app has a raw creation-to-checkpoint
event archive and exact policy pins in `data/dstack/base-history-*.json`.
`tools/verify.py` replays that supplied archive offline and reports a separate
MISSING live-history check until a reviewer supplies `--base-rpc`. A TLS Base
RPC check can establish complete canonical event coverage and historical
getters within that provider's view; it does not prove KMS manager governance.

The two archived contracts were created from source revision
`26f37e9f3958e1cc2c16ec8f1a2b24fa27372499` with solc 0.8.21 and empty
policies. Their compiled runtime bytes and owner were checked after deployment;
the supplied receipts and artifact hashes are in `config/deployments/`. The
creation transactions are
`0x28f3e770587e1b5edd603218258235824e0c8216fcc3a4df7b93e2ae891f0de8`
(TEEBridge) and
`0xbfc009a7498d5dc09983890405c8e1918966b39490f8bdf25b1768e7677878ae`
(AppRegistry). `verification-current.json` is a historical reviewer-check
snapshot; run the checker again for a current RPC observation. The latest
offline reviewer report is `data/run/reviewer-offline-v4-display-20260925.json`:
109 PASS, 34 MISSING and 0 FAIL. Its strict completion gate remains MISSING
for measured source/build profiles, Pixel consensus proof, eight negative
controls and restart/stale-parcel recovery. The supplied RPC tape proves
replay consistency, not independent canonical inclusion. The Pixel explorer
display is in `data/run/nft-display-pixel-v4.png`; its image is generic, while
the receipt `tokenURI` includes member and category hashes. No new NFT
deployment is part of this selected run.

## Design goal and trust model

The paper's goal is for an independent operator to launch an approved program
and prove eligibility under a public policy without its author appointing each
operator. Authentic device identity, approved running code and protection of
released secrets are separate requirements. A category means an attestation
family **and its exact code/configuration policy**, not simply a vendor name.

| Authority or boundary | What the experiment relies on |
| --- | --- |
| Platform roots and enforcement | Valid manufacturer attestations and the stated protection of each accepted hardware/software configuration; no universal physical-attack or hostile-OS guarantee |
| Registry/workload-policy administration | The owner selects verifiers and allowed code/workloads; public checking does not remove this policy authority or imply it has been frozen |
| dstack | KMS-to-application-to-derived-key binding, KMS/manager governance and an independently checked workload/update policy; an app ID alone is not a measured-image proof |
| Pixel | Android/StrongBox attestation, an accepted locked boot image and supervisor/caller/module enforcement; a valid app signer alone does not establish code identity |
| Silicon Labs | Device endorsement chain, authenticated firmware measurement/key binding and the actual debug/lifecycle configuration recorded for the run |
| Chain state | Each participant's declared verification mode: selected TLS RPC for the baseline clients; the planned final Pixel requires checkpoint-based consensus and account/storage proofs |
| Relay/operator | May carry evidence/ciphertext, delay or replay traffic and pay gas; its claimed identity, code hash or accept/reject verdict is not trusted |

The developer's update/signing powers are part of this model. New code must pass
the selected policy even if the original developer signed it. Revoking admission
does not erase a secret already released. A complete secret replicated across
eligible categories inherits the confidentiality limits of every holder; this
is not threshold sharing. Availability is not guaranteed by attestation.

## Protocol model and scope of this run

1. **Publish policy.** Select the attestation roots, accepted code/configuration,
   adapters, chain context and permitted secret scopes. Pin these inputs in the
   participant and reviewer policies. This governance step precedes the first
   member; it is not an assertion by an untrusted device that it should be trusted.
2. **Admit a device.** Obtain evidence binding its identity key to accepted code
   and configuration, validate it through the selected adapter/policy, and
   register the resulting member key. A first member uses the same admission
   rule as later members; it needs no preexisting member of its own category.
3. **Create the first category key.** Once admitted, the first authorized holder
   generates the shared category key inside the accepted program and publishes
   its public commitment through an authenticated, single-winner initialization
   operation. A competing initializer must not overwrite it. This shared key is
   distinct from a device's attestation/identity key. An overall key, if enabled,
   has its own commitment and explicitly eligible categories.
4. **Admit and provision a later holder.** Each endpoint checks current peer
   eligibility and a fresh challenge-bound operation. The recipient binds a new
   transport key to that evidence. A donor releases only an allowed key scope,
   encrypted and authenticated for that recipient, scope and chain/session
   context. The recipient checks the donor's release and verifies possession
   against the existing public commitment; the relay receives no plaintext key.
5. **Restart or change policy.** A restarted instance must reestablish eligibility.
   If it lost its scope keys, it must recover from an eligible surviving holder;
   an old delivery is not a reusable recovery credential. The Silicon Labs
   source stores scope seeds and derived signing keys in persistent wrapped PSA
   slots, while its identity key, parcel caches and import digests are volatile.
   Reboot retention of those scope keys still requires a hardware test; retained
   custody does not establish a fresh admission or a new parcel import. Loss of
   every copy cannot be repaired from a
   public commitment. Replacement of a lost scope requires an explicit new
   initialization/epoch policy, never a silent key change.
6. **Review the run.** Replay attestation, registration/policy state, commitment,
   transfer/possession and negative controls against the exact measured builds.
   One member per category can demonstrate initial category-key creation and
   permitted cross-category overall-key transfer. It does not by itself show
   replication/recovery between two members of the same category.

The archival TEEBridge implements member registration under owner-selected
verifiers/code, not category-key commitments or steps 3–5. Its `onboard` call
stores opaque payloads and does not authenticate the alleged sender. The V4 run
uses DemoV1 commitments and selected signed peer-transfer records instead.
The selected run demonstrates bootstrap and cross-category overall-key transfer;
it does not demonstrate same-category replication or restart recovery.
[VERIFY.md](VERIFY.md) describes the checks and their limits.

## Falsifiable signing policy: required target

The accepted application rule is byte-exact: the user supplies a UTF-8 suffix;
the approved program prepends the ASCII bytes `No-OEM Graffiti: `, including
the trailing space. Both overall and category application keys sign the **same
resulting raw message bytes**. Those keys are distinct from identity,
bootstrap and transfer keys. Any optional device metadata is secondary; the
user's text is not attested device metadata, and a shared key alone does not
identify which device signed. Context and hashing choices for the signatures
must be frozen separately without changing the raw prefix predicate.

The target `provideBug` verifies a submitted signature against the registered
application key for its scope/policy epoch, then tests whether the raw message
starts with those exact ASCII prefix bytes. Emit a canary only when a valid
signature by **either** application key lacks the prefix. Do the signature
check before parsing the message: malformed, empty and arbitrary non-UTF-8 raw
bytes must remain submitable counterexamples. Invalid signatures and prefixed
messages cannot trigger the canary. A historical key/epoch must be identified
as such; a signed epoch cannot prove when a signature was actually made, and
later revocation alone is not a counterexample.

A category-key violation identifies a compromised signing invariant for that
category, not a particular physical device or proof of a manufacturer defect.
An overall-key violation alone cannot localize the category. The cause could be
key disclosure, admitted-code behavior, admission or governance failure. A quiet
canary is not proof that no compromise occurred. Tests of this contract path
must use clearly labeled disposable fixture keys; a fixture canary transaction
must never be described as a break of an attested device. The new application implements the canary locally, but neither local contract
tests nor the historical Mac/dstack demonstration establish the fresh devices
enforce the two-key signing invariant.

## What the result can and cannot mean

### Public claim and reviewer-visible receipt

The application must offer at least one public claim outcome: a faucet payout
or a membership NFT. An independent operator can obtain a supported device, run
the accepted program, satisfy the category policy and submit a claim without
the author approving that individual operator. Published category governance
and platform provisioning requirements remain explicit.

The claim must bind the recipient wallet and action to the authenticated request
and define duplicate-claim eligibility. Its authorization must be checked
separately from the graffiti signing rule. A claim using overall/category keys
follows their bootstrap; initial device registration cannot depend circularly
on already holding those keys.
Retain each device's claim transaction, receipt, payout or token ID, owner and
admission evidence. Test an independent wallet, changed recipient, invalid proof
and duplicate claim. An admitted identity is not necessarily a unique physical
device; the duplicate policy must state its unit.

For an NFT, require ERC-721 metadata and decodable `tokenURI` JSON with a useful
name, description and image. Link the public evidence and identify category,
code and admission epoch. Label it a historical admission receipt, not evidence
of current eligibility. Verify metadata/image bytes independently and record an
actual display in a selected public explorer or wallet; metadata compatibility
does not establish that a service indexed or rendered it.

Historical result only: the older Base Sepolia application minted two TEEM
receipts and paid one TEED each for Mac and dstack. Successful claim transactions:
`0xb2a04888340125a031d648b50f4629a3c441fb934aa464b4f1300aa6e69a8e7a`
and `0x0236da62034a571f2d99d09335e03aa4d3d794b8940dedf9d8a4c94c01252ff0`,
respectively. Its NFT contract is
`0x54aAF03b0d97D3e11568B68c6dad765940CcE3AB` on chain 84532. Metadata contains
name/description/member/category but no image; both claims used the laboratory
wallet. No visual wallet/explorer rendering check is recorded. These are not
Pixel or Silicon Labs claims and do not belong to the fresh L1 run. The external
ETH faucet used to fund deployment gas is also separate from this application.

### Execution and chain-state limits

The baseline dstack/chip path accepts trust in selected HTTPS RPC. The locked
Pixel V4 run produced a finalized Claim and six-way peer evidence; raw StrongBox
admission replays, but the strict reviewer has no selected contemporaneous
Beacon/EIP-1186 capture for the peer decisions. The earlier unlocked-phone JNI
result was development evidence, not the selected locked run. Dstack retains
KMS/governance assumptions; Pixel relies on its accepted locked boot image and
OS enforcement; the chip's lifecycle and debug posture must be disclosed.
Attestation of chosen code does not automatically establish operator-resistant
secret custody on every platform.

The native chip finality implementation is a separate experiment. It verifies
Fulu sync-committee signatures, finality and execution-root proofs under a trusted
checkpoint. Persistent rollback protection and registry storage-proof integration
remain open. Do not describe the API-trusting main run as using a complete Helios
client merely because both implementations live in this repository.

## Relationship to the paper and collected data

The September 20 working network section describes the earlier Mac/dstack run on
Base Sepolia. That is a different experiment. This report follows the author's
new three-platform/L1 scope and supplies the structure for updating that section,
without rewriting or silently reinterpreting the older results.

`data/` carries local collection experiments beyond this demonstration, including
NXP boards that are not network participants. Manufacturer certificates, recovered
public keys, signed tokens, observations and synthetic fixtures have different
roles and are labeled separately. For the paper's questions, the evidence paths
are:

| Claim area | Source and evidence | Present check or remaining gate |
| --- | --- | --- |
| Fresh peer admission | `dstack/`, `pixel/`, `silabs/`, `contracts/`, `config/`, `data/run/` | Three finalized Claims and six directed checks are captured; strict local-decision replay still needs measured source/build profiles. |
| Platform code identity | `data/silabs/`, `data/pixel/`, `dstack/`, `data/run/` | Raw dstack, Pixel and Silicon Labs admissions replay; authored source-to-image profile selection remains incomplete. |
| Supporting Mac and other devices | `data/macos/`, `data/nxp/`, `data/stm32h573/`, `data/stm32u3/` | The indexed bounded checks in `data/README.md` cover their own claims and limits, not the three-member Sepolia run. |
| Chip finality study | `silabs/light-client/`, `fixtures/sepolia/` | Fixture consensus checks are separate from an attested chip run and registry storage proof. |

The optional build paths and dated author checks are indexed in
[BUILDS.md](BUILDS.md); [VERIFY.md](VERIFY.md) describes the current offline and
live checks.
