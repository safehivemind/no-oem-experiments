# Verify the experiment

The basic reviewer journey needs Python and the packaged data, not a Pixel,
a chip, a vendor SDK, a wallet or a firmware build. Run the commands in the root
README first. The selected run is V4; some detailed examples below document
earlier measurements or optional evidence collection. `tools/verify.py --rpc https://YOUR-CHOSEN-RPC` selects another provider;
`--base-rpc https://YOUR-CHOSEN-BASE-RPC` separately checks Base KMS history;
`--json .local/verification.json` saves the result and observation block.

## 1. Establish which instance is being checked

`config/experiment.json` identifies L1 Sepolia (11155111), the contracts and
the intended three participants. `config/deployments/` includes creation receipts,
source hashes and supplied compiler bytecode. Offline checking recomputes source
and bytecode hashes and compares the supplied receipt/manifest fields. It does
not compile the source or prove the supplied bytecode came from it, nor does it
prove historical chain inclusion. Optional rebuilding with Foundry provides a
separate source-to-bytecode comparison; the reviewer checker does not run a build.
[BUILDS.md](BUILDS.md) indexes authored build checks and optional source paths,
with input integrity, author build and independent rebuild kept distinct.

With `--live`, the checker queries the selected RPC for chain ID, the deployment
transaction and receipt in the RPC's block view, then compares runtime bytes and owner at one
recorded observation block. The dstack adapter check also reconstructs constructor
input and immutable runtime bytes from the pinned compiler artifact, checks its
source hashes, and replays deployment, category registration and enable
transactions and events. It checks adapter getters, DemoV1 category, runtime and
pause state at recorded finalized block 11772294 using canonical block-hash-bound
reads. A provider without that historical state reports MISSING for
`contracts.dstack_adapter.live`; latest state is not substituted. The checker
rejects changed source, creation data, runtime, chain, transaction, owner or
block identity within the provider's view. This is an API-trusting check. Use
an independently selected provider if desired; agreement is still not an Ethereum
consensus proof. Inspect the recorded block/time instead of treating a saved PASS
as an observation of the present.

## 2. Ask the same questions of every participant

| Question | dstack CVM | Pixel | Silicon Labs |
| --- | --- | --- | --- |
| Who endorses this identity? | Pinned KMS → app → derived-key signature chain; KMS governance remains trusted | Hardware key-attestation certificate chain under a selected Android root | Device SE → batch → factory → pinned device-root chain |
| Which code/configuration gets authority? | Fresh app identity, measured image/configuration and upgrade policy | Locked boot state and pinned boot digest covering the supervisor; caller/module code hashes | Secure-boot ARoT matched to the selected signed firmware; lifecycle/debug posture recorded |
| How will contract policy be checked? | Registry member/key/code/adapter and revocation rules | Same membership rules, plus workload/module policy | Membership/key/code/adapter checks executed on chip over TLS RPC |
| What proves this particular exchange? | Signature over a fresh shared-session challenge and peer acceptance | Fresh signed challenge bound to the node/image identity and peer acceptance | Hardware-token commitment to the accepted peer/session/action receipt |
| Is the complete fresh evidence here? | **No** | **No** | **No** |

Certificate validation, code identity, contract authorization and session
freshness are distinct checks. A parsed token or a registered public key alone
cannot stand in for the other three. Trust roots, expected measurements and the
reviewer's challenge must be selected independently of the claimant's assertions.
The shared application is unpaused with dstack V3, Pixel V4 and Silicon Labs V2
categories enabled. The three selected admissions and Claims are recorded in
`data/run/`; the strict completion gate has additional missing checks.

The main `tools/verify.py` command checks the selected V3 dstack quote, Base
history, admission and peer records separately. The following command inspects
an earlier V1 quote capture alone; it does not select or verify the V4 run.
`tools/verify_dstack_quote.py` checks Intel's
TDX quote and captured collateral at the stated historical time, the event log,
the compose hash in MRCONFIGID and RTMR3, and a separately computed boot
baseline. The compose text is omitted from this repository because its image
reference names the author (`data/README.md`). Compose text → compose hash is
therefore not re-runnable here. The measured image is
`<image-repo>@sha256:1e85fe8abcbebf0f506ac637cbcf43b86fc1096f0fc92a8a87562d8dc8e3ae23`;
the digest pins its content, but pulling it needs the withheld repository name.
Run the check with the reviewer Python environment:

```sh
python3 tools/verify_dstack_quote.py \
  --attestation data/dstack/live-20260923/attestation.json \
  --collateral data/dstack/live-20260923/intel-collateral.json \
  --boot-baseline data/dstack/live-20260923/boot-baseline.json \
  --verified-at 1790188675 \
  --expect-app-id 0xca96fdf762a59636d47928541d97802a789623b2 \
  --expect-compose-hash df0bb8db595769d4ec9c0d6bb073e968133575184b62da5fd35022ca26d6c00f \
  --expect-os-image-hash 6427f4f5ded88b72d326bd973e581c1689c5080c6444a0cf90fec7d9e4c8b92a
```

The V3 quote selected by `config/dstack_measurement_v3.json` is checked the same
way. It reuses the V1 collateral and boot baseline. Both quotes carry PCK
certificates with FMSPC `20A06F000000`, the FMSPC of the captured TCB info. That
TCB info and the QE identity were issued 2026-09-23 with next update
2026-10-23, so they are within their validity at the V3 verification time
(2026-09-24 12:12 UTC). No collateral was fetched after the V3 quote, so a TCB
change Intel published between the V1 fetch and the V3 capture would not show
here. Both quotes name the same OS image hash, so the same boot baseline applies.

```sh
python3 tools/verify_dstack_quote.py \
  --attestation data/dstack/live-20260924/attestation.json \
  --collateral data/dstack/live-20260923/intel-collateral.json \
  --boot-baseline data/dstack/live-20260923/boot-baseline.json \
  --verified-at 1790251964 \
  --expect-app-id 0x5d539872804f477585a6d5dfc6d3b86df1f04ebb \
  --expect-compose-hash 1b23967f841609f223445d07da7876bc4137f1cf4c74f804353198c53cc34429 \
  --expect-os-image-hash 6427f4f5ded88b72d326bd973e581c1689c5080c6444a0cf90fec7d9e4c8b92a \
  --expect-device-id 0x2a956c8638b89eb161b879ba9ff7b2a76d5bf19b1a40fddda74201be771cf19f
```

It prints `"status": "PASS"` with `"tcb_status": "UpToDate"` and quote SHA-256
`a4db44df626f7218…`.

The baseline must come from the published non-development `dstack-0.5.8` OS
archive, whose `sha256sum.txt` hashes to the independently expected OS hash
above. Its listed image files must pass `sha256sum -c sha256sum.txt`. Build
`dstack-mr` from `Dstack-TEE/dstack` commit
`368c62e7de5d4016bd75332824aa7f2ef1d7d19e` (`rust-sdk-v0.5.8`), with
the ACPI helper from pinned public
`dstacktee/dstack-kms@sha256:11ac59f524a22462ccd2152219b0bec48a28ceb734e32500152d4abefab7a62a`
(helper SHA-256 `b32e114c4ee78bec98b6242732d907bbefa4b498f233c92308186475f0118030`).
The measurement command is `dstack-mr measure metadata.json --cpu 1 --memory 2G
--pic true --two-pass-add-pages true --hotplug-off false --root-verity true
--json`; its MRTD and RTMR0–2 must match `boot-baseline.json` and the quote.
The helper is a pinned published binary, not an independent source rebuild.
This historical quote check does not prove that the application ran successfully
or that the live KMS enabled its optional image-verification setting. The
selected V3 Base KMS policy and lock are recorded in
`data/dstack/base-history-v3-pins-20260924.json`. The selected raw Base archive
and pins are in `data/dstack/base-history-v3-archive-20260924.json` and
`data/dstack/base-history-v3-pins-20260924.json`. The reviewer reports
`participants.dstack.base_history.archive` PASS when supplied creation calldata,
runtime, receipts and all supplied app events replay consistently. Offline
`participants.dstack.base_history.live` remains MISSING because an archive can
omit events. With `--base-rpc`, that live check queries the complete app address
log range from the proven creation block to the pinned finalized checkpoint and
compares each log, transaction and receipt. It also checks historical code and
the exact owner, compose and device getters. A Base RPC without the required
historical state reports MISSING. A live PASS trusts the selected HTTPS RPC; it
is not a receipt inclusion proof or independent KMS manager-governance review.
Run the Base-only replay separately with:

```sh
python3 -m common.dstack_base_history \
  data/dstack/base-history-v3-pins-20260924.json \
  data/dstack/base-history-v3-archive-20260924.json \
  --rpc https://YOUR-CHOSEN-BASE-RPC
```

The September 23 V1 Base archive is historical and is not selected by the V4
manifest. The main `tools/verify.py` front door requires the selected V3 locked
policy; a separate prelock selector cannot satisfy that check.

## 3. Replay the selected V4 session

The reviewer can replay a supplied raw historical Sepolia RPC tape offline when
the manifest selects both `run_evidence` and a `run_chain_archive` object with
exact fields `path` and `sha256`. The tape is bounded, SHA-256 pinned, and every
recorded method/parameter/result is replayed through the same historical view;
unknown, missing, conflicting, or unused calls fail. `run.archive.*` shows each
replayed check and `run.archive_consistency` summarizes the chain and NFT
metadata bindings within that supplied tape. This is consistency of provider
answers, not independent canonical-chain proof. A complete selected tape also
lets `run.evidence`, role admission/profile, Claim metadata and independent
claimant gates replay signed evidence against those supplied chain records,
with archive provenance stated in each result. The named `run.tls_historical_*`
and `run.tls_canonical_observation` checks require separately selected HTTPS
RPC. Pixel consensus/device checks remain separate. A collector can capture only
the run's historical calls without overwriting an existing file:

```sh
python3 tools/verify.py --rpc https://YOUR-CHOSEN-SEPOLIA-RPC \
  --record-run-archive .local/run-rpc-archive.json
```

Review and SHA-256 pin the output before selecting it in the manifest. The
capture CLI never treats a provider's own completeness claim as evidence.

`python3 tools/verify.py --canary-controls` runs the selected DemoV1 Forge
fixture during that invocation. Its named `run.canary_controls` PASS requires
the fresh valid-unprefixed event, duplicate rejection, invalid-signature
rejection, prefixed-message rejection, source/artifact hash checks and runtime
comparison performed by `tools/capture_canary_controls.py`. A saved success
report alone is never accepted. This is a local fixture-key detector control;
it does not report a live device compromise or Sepolia transaction.

For a captured Pixel account/storage proof, the optional Rust entry point
reuses the phone's proof-gate library:

```sh
cargo run --offline --locked \
  --manifest-path pixel/light-client/proof-gate/Cargo.toml \
  --example replay_capture -- --capture CAPTURE.json --pins SELECTED_PINS.json
```

This requires the locked Cargo dependencies to be cached. `CAPTURE.json` has a
`proof` field containing an EIP-1186 response. For `mode: "exact_slots"`, the
separate pins file supplies `state_root`, `address`, `runtime_code_hash` and
`slots: [{"key": "0x...", "value": "0x..."}]`; selected slot keys must be
unique. The example also exposes the library's category, member and scope
policy modes, with an `adapter_proof` where required. Its source documents the
corresponding pin fields. Files are bounded to 4 MiB for captures and 64 KiB
for pins.

The state root must be authenticated separately and tied to the selected run
and block. Copying a root from the same RPC response does not establish that
trust. This command checks proof mathematics and policy against its selected
root; it does **not** satisfy `run.pixel_consensus` or prove a phone ran the
check. The bundled test proofs are fixtures, not this experiment's admission.

The reviewer CLI can consume contemporaneous public relay tapes through
`pixel_consensus_replay: {"path": "...", "sha256": "..."}` in the selected
manifest. The SHA-selected index has schema
`no-oem-pixel-consensus-replay-v1` and one `operations` entry for every
Pixel-involved peer transcript and parcel transfer transcript. For every
Pixel donor release it also needs separate `release_policy` and `release_scope`
lookups; for every Pixel recipient import it needs separate `import_scope` and
`import_policy` lookups, since the measured code can read distinct finalized
blocks in those calls. Each entry names its `kind`, its `run_index`, the
recorder `session`/`operation`/`courier_call_index`, a SHA-selected `tape`,
`sequences` listing the exact recorder rows for one native query, a separately
SHA-selected `checkpoint_selection`, and the expected finalized
`target_block_number`, `target_block_hash`, and `target_state_root`. Recorder
requests receive sequence numbers before transport and can finish out of order;
the reviewer requires a unique contiguous full tape, sorts it by request
sequence, and selects only the explicit bounded rows. One courier interval can
contain multiple native queries, so their selected row sets must be disjoint.
The checkpoint selection contains schema `no-oem-pixel-checkpoint-selection-v1`,
`checkpoint_root`, `observed_unix`, and a nonempty human-readable `provenance`.
The reviewer derives member/category/key-hash, adapter, scope, and storage-slot
pins from the run and selected deployment/admission inputs. It calls the two
existing Rust examples offline against the raw Beacon and EIP-1186 response
bytes. Missing captures remain MISSING; malformed or inconsistent selected
bytes FAIL. A successful replay proves the supplied consensus and storage
objects against the selected checkpoint, with host association and checkpoint
provenance stated as assumptions. `peer` and `transfer` targets must equal
their signed transcript policy block; the four fresh lookup targets remain
separately selected host observations, since the frozen phone protocol
does not sign each lookup block. Even a PASS does not independently observe
the phone invoking its measured verifier or prove canonical archive inclusion.

The run must package the exact challenge, peer identities/keys, chain/registry
context, accepted measurements and policy blocks, signatures/tokens, decoded
fields and verifier outputs. Show each required direction of peer acceptance,
then changed-code, wrong-key, revoked-policy and replay failures. A pass in one
direction is not mutual attestation. The untrusted serial/HTTP relay is transport,
not a source of peer authorization.

For `run.independent_claimant`, select a SHA-256-pinned JSON file through the
manifest's `independent_claimant: {"path": "...", "sha256": "..."}`. Its exact
fields are `schema: "no-oem-independent-claimant-v1"`, `role`, `member_id`,
`transaction_hash`, `wallet`, and `governance_admin`. The wallet and governance
addresses must be independently selected from the run record. Replay against
the supplied archive or live HTTPS provider requires the selected role's raw
platform admission to match the recorded action-1 execute Request/proof/context,
the Claim transaction sender and
recipient to match the selected wallet, and the Claim/NFT/token results and
historical `owner()` to match the selected member and admin. The admin must
also match the checked deployment record. This establishes distinct addresses
within the supplied archive or selected HTTPS RPC view; it does not establish
different people or exclude undisclosed common control. Archived replay does
not prove the Claim was canonically finalized. Without a selected Claim and
admission, the gate remains MISSING.

For each `scope_actions` entry in the run record, supply `participant`, `action`
(`bootstrap` or `receipt`), lowercase `0x` `scope`, integer `epoch: 1`, and the
uncompressed 65-byte P-256 `custody_public_key` and `application_public_key`.
`chain_evidence.transaction_hash` names the DemoV1 `execute` transaction. A
receipt also needs its exact 60-byte encrypted `envelope` and 32-byte
`envelope_digest` (SHA-256 of that envelope); a bootstrap has neither field.
With `--live`, the TLS-RPC scope gate checks finalized transaction calldata,
member/context and action logs, both possession signatures, category policy and
historical scope commitments. The digest ties the submitted envelope bytes to
the chain action. It does not by itself prove which measured device sent or
accepted the parcel; the reviewer checks separate signed `transfer_evidence`
against admitted keys and selected measured profiles. Missing donor/recipient
evidence remains MISSING. Pixel's consensus and storage-proof gate remains
separate.

Each `graffiti` result needs one explicit historical
`chain_evidence.block_number` and `chain_evidence.block_hash` for both its
category and overall application keys. The TLS-RPC key check requires a
finalized canonical block, pinned DemoV1 runtime, selected category policy and
committed P-256 keys at epoch 1. A valid signature under a historical shared
key does not establish its signing time or which participant held that key;
member attribution needs its separate authenticated device receipt. Later
revocation does not erase historical signature or canary evidence.

The common entry point implements selected raw dstack, Pixel and Silicon Labs
admission replay, exact execute Request/context binding, signed peer decisions,
historical chain checks and exact-parcel verification under explicit build and
RPC trust assumptions. It never accepts an operator's `status: verified` field.
The V4 run is selected, and its signed peer and parcel records replay against
the supplied chain archive. Pixel's contemporaneous consensus gate,
baseline-linked device rejection controls and restart/recovery checks remain
open; the Pixel explorer display is separately captured.

The optional `recovery_evidence` selector is a repository-relative `{path,
sha256}` pair for a separate `no-oem-overall-recovery-v1` record. Offline
replay also needs `recovery_chain_archive`, another `{path, sha256}` pair for
the later historical RPC tape, in addition to the baseline `run_chain_archive`
and measured Pixel pins. The entry point now invokes the recovery replay as
`run.recovery`; malformed selected evidence is FAIL and absent inputs stay
MISSING. A supplied archive establishes internal record consistency, with
canonical inclusion and phone invocation left as explicit assumptions.

The `negative_controls` selector names a SHA-256-pinned
`no-oem-negative-controls-v1` JSON record with exactly the eight named cases.
`negative_controls_chain_archive` can select a separate raw historical RPC
tape for offline policy and duplicate-claim checks, and
`negative_controls_proof_pins` independently selects pins for the Rust
consensus/storage-proof mutation check. The reviewer binds selected peer,
parcel and duplicate-Claim baselines to the run before any named gate can PASS.
Each gate reports PASS/FAIL/MISSING; the aggregate stays MISSING until all
eight pass under a complete measured baseline. A fixture-only rejection or an
RPC error cannot satisfy the live experiment's negative-control requirement.

Historical captures under `data/` are labeled by their original experiment. They
may support a platform result without establishing enrollment in this deployment.
Negative observations and missing manufacturer endorsements are useful results;
they must not be converted into a success just to give every platform the same label.

## 4. Interpret the result

- **PASS** applies only to the named check and its printed scope.
- **MISSING/PENDING** means the run/evidence/verifier is incomplete (exit 2).
  An RPC that explicitly lacks the recorded historical state leaves the dstack
  adapter live check MISSING; it does not authorize a read at the latest block.
- **FAIL** means inconsistent evidence, a rejected check or a malformed RPC
  response (exit 1). Resolve the failure before accepting the corresponding claim.
- The selected live interaction is recorded. The strict aggregate checker remains
  INCOMPLETE because it also requires the additional controls named above.

The separate `silabs/light-client/` experiment needs its own checkpoint, consensus
updates, image pin, fresh hardware receipt and independent reference check. Its
finalized state root is not connected to registry authorization yet.
