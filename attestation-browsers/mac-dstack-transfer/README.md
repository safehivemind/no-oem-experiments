# Mac–dstack key transfer and recovery (companion)

`index.html` decodes one run from 16 September 2026 (20:34–22:08 UTC). A macOS
App Attest process and a dstack TDX workload joined the Base Sepolia registry
`DemoV1` at `0xCea3a2E7…`. Each claimed one TEED token. They then shared an
overall P-256 signing key. After the Mac holder was killed, a fresh Mac process
recovered the key from the dstack holder.

The full version describes this run as the Base Sepolia precursor in Section
7.1 ("Experiments on macOS attestation") and Appendix H; Appendix G gives the
faucet design. The page's figure, `fig:faucet-overview`, shows the intended
faucet; the full version does not include it, so the page shows it from
`paper/figures/faucet-overview.tex`, labelled "not in the full version".
`build.py --paper` fails if the label returns to the manuscript. Only the Mac
and TDX columns apply to this run.

## What the page shows

| Object | File(s) | Point |
| --- | --- | --- |
| Export | `interop-mac-export-overall.response.json` | Mac run-a seals the overall key to the dstack member's fresh session key |
| Import | `interop-dstack-import-overall.response.json` | The dstack peer checks the release, decrypts it and proves possession |
| Receipts | 14 selected `*.receipt.json` | Registry events, claims, category additions, Base-mainnet app-policy lock |
| Mac enrollment | `run-a/attestation.cbor` | Approved build; its CDHash extension is the Mac admission reference |
| Policy records | `mac-policy.json`, `dstack-policy.json`, category and lock files | Expected values recorded at setup |
| Contract code | retained runtimes and artifacts | Immutables: who can change each input |
| dstack launch | `dstack-platform-attestation.json` (compose text omitted) | Compose hash, RTMR3 events, quote body fields (quote signature not checked) |

Moved off the page (still decoded and checked by `check.py`): the driver run
records (`interop-live-flow.json`, `restart-recovery.json`, `interop-state.json`,
`validation-summary.json`; every transaction hash they name is checked against
a receipt), the modified-build enrollment `run-modified/attestation.cbor` (same
Team/bundle identity and Apple CA, changed CDHash, never admitted; the native
[macOS App Attest page](../macos-app-attest/index.html) shows this comparison),
and three refusal records (modified build, cross-category release, stale
envelope).

Row color marks where the expected value comes from. Purple is Apple (CA 1
key) or Intel. Amber is the deployer or the registry owner: CDHash, App ID, app
policy, categories. Blue is the Phala KMS root. Grey marks bindings with no
separate reference.

## Where each check runs

- **Registry (`DemoV1.execute`)** checks the context, the 60-second deadline,
  the owner nonce, the adapter's code hash and verdict, and a P-256 group-key
  signature through RIP-7212. For a key release it records
  `KeyReceipt(scope, member, envelopeDigest, context)`. It never receives the
  ciphertext and does not know the recipient.
- **Holder code** (`main.swift`/`Chain.swift`, `agent.py`) checks the recipient
  before sealing: fresh check-in, active member, category eligible for the
  scope. On import, holder code checks the donor's release record. Both read
  chain state over HTTPS from `sepolia.base.org`, without a light client.
- **`MacAppAttestV1`** verifies Apple evidence on chain: the leaf certificate
  under a hard-coded CA 1 P-384 key, the nonce, the Mac ACL, the App ID and the
  exact CDHash at enrollment. Each assertion is checked again for CDHash,
  counter, context and signature. CA 1 → Apple root is checked only offline.
- **`DstackAdmissionV1`** checks a signature chain: KMS root → app key →
  derived key → context, for a fixed app ID and purpose. It sees no TDX quote.
  The compose hash is enforced by Phala's KMS through the Base-mainnet app
  policy. That policy was locked before activation: owner renounced, upgrades
  disabled, one compose hash allowed.
- **TCB status was not gated.** The locked app policy had
  `requireTcbUpToDate = false` (the dstack default: `kms/auth-eth/script/README.md`
  lines 154–156 at dstack `5fb52549`). dstack's verifier surfaces the TCB status
  and leaves gating to this policy (`docs/security/security-model.md`, "TCB
  status is surfaced, not gated"), so an out-of-date host with the same compose
  hash and device would also have been admitted. The retained bytes do not
  show the flag: `DstackApp.initialize` sets it without an event. The value is
  recorded in the run's handoff notes (not included) and
  by a later read-only call of `requireTcbUpToDate()` in the research
  repository; neither is a check executed here.

Caller-supplied checks: neither adapter has a stub, and every policy input is a
constructor immutable with no proxy or setter. Three caller-supplied fields
matter: `memberSigner` in a Mac request is the owner wallet, so
`memberSignature` authenticates the relay, not the device;
`MacAppAttestV1.enroll` is permissionless and accepts any `clientData`, so
admission comes from later assertions over registry contexts; and
`envelopeDigest` is an opaque non-zero value to the registry. The registry
owner can add a category with any adapter and mark it eligible for the overall
key; that is the governance trust the paper names.

## Sample

| Item | Value |
| --- | --- |
| Date | 2026-09-16, block timestamps 1789590882–1789596508 (UTC 20:34–22:08) |
| Chains | Base Sepolia 84532 (registry, adapters); Base mainnet 8453 (dstack app policy) |
| Registry | `0xCea3a2E7cBec98d0f2672E1b885f72B2705a24F6` |
| Mac | one Mac mini, processes run-a/run-b/run-c and run-modified (macOS 27) |
| dstack | CVM `04b39402-4f56-4f63-845d-a13ceee31234`, app `0x2A45F45C…`, Phala dstack-base-prod7 |
| Authoritative archive | interop-repo `8b5afc2` `docs/paper-demo/deployments/interop-live-20260916`; its `FILES.sha256.json` is in `evidence/interop-repo/` |

This run had one Mac with several processes, one CVM and one owner wallet that
also sponsored every transaction. It did not test a third platform, a quorum or
threshold, an on-chain timeout, or an epoch reset. The one-hour recovery rule
in the faucet section is a proposal (interop-repo `RECOVERY-POLICY-V2.md`, not included).

## Files

| Path | Origin in the research repository |
| --- | --- |
| `evidence/interop/evidence/*` | `demo-integration/evidence/` (selected public files) |
| `../../data/dstack/historical-20260916/{dstack-platform-attestation,dstack-live-admission-check,dstack-join.receipt,dstack-policy-locked,dstack-peer-info,dstack-policy}.json` | the same `demo-integration/evidence/` files, referenced instead of copied; byte-identical except the platform attestation (below) |
| `evidence/interop/{replay.py,replay_dstack.py}` | `demo-integration/`, unchanged |
| `evidence/interop/apple-verifier/verifier/__init__.py` | `apple-workspace/verifier/` |
| `../../data/macos/apple-app-attestation-root.pem`, `../../data/macos/custody/sources/verifier-core.py` | `apple-workspace/trust/`, `apple-workspace/verifier/core.py` (byte-identical) |
| `evidence/interop-repo/*` | interop-repo `8b5afc2`: `DemoV1.artifact.json`, `DemoV1.runtime.hex`, `manifest.json`, `FILES.sha256.json` |
| `evidence/redactions.json` | the original SHA-256 of each redacted response (below) |
| `macos_decode.py` | unchanged copy of the macOS App Attest page decoder |

`check.py --crypto` rebuilds the archived `interop/` layout (evidence plus the
`data/` files) in a temporary directory and runs the replays there unchanged.
`sources/` holds hash-pinned contract, app and driver sources and notes
(`sources.json`); the contract sources are from interop-repo `8b5afc2`, a local
commit not on origin. `sources/dstack-security-model.md` and
`sources/dstack-auth-eth-script-README.md` are from Dstack-TEE/dstack
`5fb52549`.

Redacted: in seven responses the field `parcel` (254 bytes) is replaced by
`parcelHeader`: bytes 0–193 split into sender/recipient session keys,
recipient member and scope; bytes 194–253 (the sealed group key: AES-GCM nonce,
ciphertext, tag) are omitted.

Omitted from the reviewed copy and still omitted here (the image reference
names the author's container-registry account):

- `dstack-platform-attestation.json`: the fields `tcb_info.app_compose` and
  `compose_file` (the same app-compose text). That text is measured: its
  SHA-256 is the compose hash
  `4c9af7aa2ff6eecbcaec4f7476e46fc672c38bc62893c918a62bca28d582c7fa`, the
  RTMR3 `compose-hash` event payload and part of the quote's `mr_config_id`.
  It is removed, not edited. The quote, registers and event log are unchanged;
  no event payload contains the name. The original record's SHA-256
  (`8af44a93…`) is in `evidence/redactions.json`, and the inventory match uses it.
- `sources/compose.yaml` (SHA-256 `c42279d6…`, the `docker_compose_file` field
  of that text).
- `evidence/interop/evidence/docker-public.json` (SHA-256 `d26c95d4…` in
  `FILES.sha256.json`): an unsigned note that the image repository was public
  and its digest `sha256:7117b370…` could be fetched anonymously.

A reviewer given the original text can check that its SHA-256 equals the
compose hash. From this copy, compose text → compose hash is not re-runnable,
nor which image digest and pre-launch script it names; `sources/pre-launch.sh`
is the archived source, not checked against the record.

Excluded: the signed Mac app (`PaperDemo-honest-macos.tar.gz`) and its
`codesign` output, which carry the author's developer identity; CVM deployment
logs, provider API dumps and explorer logs; the deployment `.env` and any wallet
key (never read); `data/dstack/live-20260923/` (a different, later CVM).

## Checks

```sh
python3 check.py            # needs cryptography, cbor2, eth-abi, eth-utils, eth-keys
python3 check.py --crypto   # also needs openssl on PATH
```

The baseline checks the page against its files, re-decodes all ten objects
(including the three moved off the page), and runs the coherence check over all
30 retained response/receipt pairs: every context and session hash is
recomputed; the Checked, Asserted, Claimed, Bootstrapped and KeyReceipt logs are
matched; deadlines against block timestamps; member ids against run keys and the
dstack subject. Registry nonces run 0–30 in block order; nonce 4 has no
retained record. It follows three transfers from parcel header to recipient
check-in to envelope digest, and checks the driver summaries, enrollments,
category additions and lock order. It also matches 138 files against the
interop-repo `FILES.sha256.json` inventory (redacted files by their original
hash) and confirms no response carries a parcel.

`--crypto` executes: the unchanged `replay.py` and `replay_dstack.py`; the
Apple chain and CDHash decisions for run-a (accepted) and run-modified
(rejected with `cdhash_policy_failed`, accepted under a policy naming its own
CDHash); the CA 1 key pinned in `MacAppAttestV1` against the enrollment
certificate; the three retained runtimes against their compiled artifacts
outside immutable slots, their immutables against the policy values, and the
compiler-metadata source keccaks against the pinned sources; each category
`policyHash` against its policy JSON; the RTMR3 replay, the compose-hash event
and quote `mr_config_id` against the policy compose hash (not the omitted
compose text); the export assertion and both group-key
possession signatures.

Negative controls (21, each must be rejected): replay.py with the export
deadline changed by 1 s; replay_dstack.py with the import nonce changed and
with a KMS signature byte flipped; the original attestation under a CDHash
with one bit changed, under another App ID, and with one authData CDHash byte
flipped; the pinned CA 1 x-coordinate changed; the MacAppAttestV1 runtime
changed; its expected CDHash immutable altered; the DstackAdmissionV1 KMS root
substituted; `AppleAuthData.sol` changed against compiler metadata;
`mac-policy.json` changed against its policyHash; the
RTMR3 compose-hash payload changed; the export assertion with an altered context
and under the run-c key; the import possession proof under the dstack category
key; and five coherence mutations (parcel recipient replaced, flow record
pointing at the wrong transaction, recipient session hash altered, run-c
context from run-a, one response dropped).

Build-time at the original bundle build (not rerunnable here, inputs not
included): SHA-256(CodeDirectory) of the retained signed app
`PaperDemo.app/Contents/MacOS/demo` = `632f97d7…` = the mac-policy CDHash = the
codesign `CandidateCDHashFull`; keccak256 of every unredacted parcel = its
request `envelopeDigest`; the six `data/dstack/historical-20260916/` copies
equal the run's evidence (the platform attestation before its compose text was omitted).

Source-level only: what Phala's KMS checks before issuing the app key; the
`DstackApp` TCB gate (`requireTcbUpToDate`, see above); the holder-side
recipient checks in `main.swift`/`Chain.swift` and `agent.py`.

Not checked: the TDX quote signature, Intel collateral and TCB status (see the
[Intel TDX page](../intel-tdx/index.html) for a different CVM); receipt
inclusion or finality (receipts are retained RPC observations); current
contract state; reproducible builds of the Mac app or the container image;
OpenZeppelin sources named in the compiler metadata.

Gaps: the final faucet run does not exist; this run has two categories and no
quorum.

## Rebuild

```sh
python3 build.py                              # regenerate index.html and decoded/ from these files
python3 build.py --paper ../../../paper       # also re-render the figure (pdftocairo) and paper locations
```
