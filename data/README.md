# Collected experimental data

This is an index of supporting historical platform collections. The selected
three-participant V4 evidence is separately selected by `config/experiment.json`
and stored under `data/run/`; it is not inventoried by this `index.json`.
This collection is not a bibliography or a mirror of vendor manuals. Published
roots and the ST manual's reference leaf are included only where a recorded
verification experiment needs those exact bytes.

`index.json` records each file's SHA-256, byte length, experiment, material type
and origin. Original captures are copied byte-for-byte. Recovered public keys
are labeled derived and name their input captures. Private source locations are
kept in an ignored import map, not required to verify the packaged bytes.
The `dstack/live-20260923/` capture is an earlier L1 demo CVM. It proves a
bounded historical launch measurement, not admission or a completed peer run.
Repeated static Mac payloads have been materialized at each indexed path so
anonymous ZIP downloads retain the checked bytes; each logical path retains
its own indexed hash and provenance.

| Data directory | Collected experiment and scope |
| --- | --- |
| `silabs/identity/` | SiMG301 device/batch certificates, published upper chain, two post-provisioning PSA IATs (`token-iat-AROT.hex`, `token-iat-AROT-2.hex`) and lab observations |
| `silabs/finality/` | Historical on-chip finalized-state receipt and benchmark/negative-test records; separate from contract authorization |
| `silabs/custody-test-2026-12-10/` | Added after submission: 2026-12-10 test on the debug-unlocked identity board in which a second image signed with the same boot key opened and exported persistent SE-wrapped keys made with the run firmware's import attributes; writer/reader sources, scripts, console logs, two SE-signed IATs. Limits in its [README](silabs/custody-test-2026-12-10/README.md); the signed images are under `external_pending_archive` in `index.json` |
| `silabs/zktls-bench/` | Transcript excerpt of the 2026-08-09 zkTLS bench rows (host-timed `t_handshake`, `t_attest`) and the revision-1 timing definitions |
| `nxp/evk/` | Two real MIMXRT1180-EVK ELE captures and their recovered P-384 public key |
| `nxp/frdm-rt1186/` | Two real FRDM-IMXRT1186 ELE captures and their recovered P-384 public key |
| `nxp/imx93/` | Two real FRDM-IMX93 (i.MX 93) ELE captures (U-Boot `ele_attest`, arguments deadbeef and cafe1234) and their recovered P-384 public key |
| `nxp/key-export/` | RT1180 EVK and FRDM-RT1186 UART logs of `ELE_GeneratePubKey` over 26 key IDs plus two same-boot reports each, the stock-example control and the patched SDK source |
| `stm32h573/` | Reconstructed device leaves, factory packs, three Secure Manager tokens, recovered issuer key, reference leaf and author-supplied board photo |
| `stm32u3/` | U385/U3C5 reconstructed leaves, published roots, factory packs and U385 token/identity bundles |
| `pixel/certificates/` | Locally captured Android attestation chains, including the same-signer changed-code pair |
| `pixel/measured-supervisor/` | Historical signed transcript, node/image chains, image link and build observation; this recording contains blind/gap entries, not visible frame images |
| `pixel/runtime-v4/` | Runtime bytecode of the Sepolia Pixel verifier, adapter and issuer cache, the Google status list fetched 2026-09-24 00:22:32 UTC, and `factory-root.der`, the 2016 Google root certificate (valid 2016-05-26 to 2026-05-24) that ends the phone's chains. Its key equals `roots.json[0]`, Google's reissue valid to 2042. Following Google's guidance to trust factory chains under root serialNumber `f92009e853b6b045` regardless of validity period, provided revocation is checked, the cache pins this certificate's hash and skips time checks for its chains; the leaf (1970 to 2048) and both intermediates (2020-09-11 to 2030-09-09) were within their validity periods at the 2026-09-24 claim |
| `pixel/mee-bench2/` | Added after submission: 2026-12-10 userspace memory-encryption benchmark on a stock Android 16 Pixel 6a (environment, adversary self-test, run log, per-configuration medians). Source and limits in [../pixel/mee/README.md](../pixel/mee/README.md); the raw per-rep `results.csv` and the device binaries are listed under `external_pending_archive` in `index.json` |
| `pixel/helios-gate-v4-run/` | Transcript excerpt (not a signed capture) of the V4 run: the locked run Pixel refused Bootstrap with `peer membership proof failed` until Beacon finality covered its Claim |
| `pixel/pvm-pixel9pro/` | Pixel 9 Pro protected-VM console (`requestAttestation` returns -10003), payload source and a transcript excerpt naming the device; instance-secret prefix redacted |
| `macos/code-substitution/` | Six real enrollment/assertion steps and challenges; the probe executables are not published, so CDHashes come from the retained CodeDirectory blobs in `attestation-browsers/macos-app-attest/evidence/codedirectory/` |
| `macos/custody/` | Persistent-versus-memory-only custody run: public transcripts and its original inventory; probe executables, codesign output, launch configs, parcel/data ciphertexts and build/coordinator scripts are not published |
| `macos/provider2-20260922/` | Second-bundle-ID enrollment/assertion under the same team; executables and codesign output are not published |
| `ios/` | Added after submission: two iPhone App Attest captures (iOS 27.2 beta ad hoc build with honest/modified substitution; iOS 18.5 TestFlight build with an unsigned `cdHash`), their replays, and the redaction record for the UDIDs, team name and provisioning profiles removed ([ios/README.md](ios/README.md)) |
| `dstack/historical-20260916/` | Selected attestation/policy/admission records from the previous Base-Sepolia run; not the new L1 instance |
| `dstack/live-20260923/` | Earlier V1 TDX quote, Intel collateral, independent OS boot baseline and pre-launch script; compose text omitted below |
| `dstack/live-20260924/` | Selected V3 TDX quote; its compose fields are omitted below, while the quote and event log are retained |
| `dstack/tdx-sample-20260923/` | One Phala Cloud attestation record (Phala KMS, official busybox image), its launch files and capture log; the CVM was deleted after capture. Sample for the Intel TDX attestation browser |
| `sgx/gramine-rsademo-2024/` | One server SGX DCAP quote from the author's 2024 Gramine demo and Intel collateral fetched 2026-09-24; `python3 tools/verify_sgx_quote.py --verified-at 1790267200` (2026-09-24 16:26:40 UTC) decodes and verifies it, reporting `ConfigurationAndSWHardeningNeeded`; the collateral was issued 2026-09-24 16:15:25 and 16:25:27 UTC (next update 2026-10-24 16:15:25 UTC), and at 1790267100 (16:25:00 UTC) the check fails with "QE Identity issue date is in the future". SGX is deprecated; context only |

## Omitted from the submitted artifact and not restored: dstack compose text

The measured dstack app-compose text names the author's container-registry
account in its image reference. Its SHA-256 is the `compose-hash` event in RTMR3
and is carried in the quote's MRCONFIGID, so it cannot be edited. It is omitted
instead. The records are Phala API responses, not signed objects; removing the
two text fields leaves the quote, `tcb_info` registers and the full event log
byte-for-byte as captured. No RTMR3 event payload contains the account name.

| Record | Omitted | SHA-256 of omitted text (= compose hash) | Original record SHA-256 |
| --- | --- | --- | --- |
| `dstack/live-20260923/attestation.json` | `tcb_info.app_compose`, `compose_file` (identical copies) | `df0bb8db595769d4ec9c0d6bb073e968133575184b62da5fd35022ca26d6c00f` | `14ff0eb0f3b923af019eba3fcbb8ba2f99c2265b7999e1ca082574980b79d424` |
| `dstack/live-20260924/attestation.json` | `tcb_info.app_compose`, `compose_file` (identical copies) | `1b23967f841609f223445d07da7876bc4137f1cf4c74f804353198c53cc34429` | `6d070649d0f45aa8b1439a6a9e71146e8001338b2873409d068b08ecf80cdd56` |
| `dstack/live-20260923/compose.yaml` | whole file (the `docker_compose_file` field of that text) | file SHA-256 `4f310e0ad1b8a8a379e641a72248a88db4fa1b285ddee559f6960dc29ab242a9`, 470 bytes | — |
| `dstack/historical-20260916/dstack-platform-attestation.json` | `tcb_info.app_compose`, `compose_file` | `4c9af7aa2ff6eecbcaec4f7476e46fc672c38bc62893c918a62bca28d582c7fa` | `8af44a9319d2ff2acec0fc79a92c9bd85545e7dffd6ba519b013f7d4a80b6e69` |

`index.json` records historical-collection changes under `redaction`; the
selected V3 omission is recorded in this table. The V3 pin files retain the
image digest while withholding the registry account name. A reviewer given the
original text can check that its SHA-256 equals the compose hash above. From
this repository alone, compose text → compose hash is not re-runnable: the
checks confirm that the quote and RTMR3 replay carry the selected compose hash,
not which image or pre-launch script that hash names. The retained
`pre-launch.sh` is the script from that text but is no longer bound offline.
The image is referenced by digest (`sha256:1e85fe8a…` for the fresh CVM); pulling
it needs the repository name, which is withheld.

## Check the data

```sh
python3 -m pip install -r tools/requirements-data.txt
python3 tools/verify_data.py --json .local/data-check.json
```

The Mac certificate replay also requires the `openssl` command on `PATH`.
The checker verifies the inventory and runs selected offline cryptographic checks.
`verification.json` is the saved result; regenerate it instead of trusting its
labels. PASS always names a bounded check. PARTIAL / exit 2 means coverage remains
incomplete; FAIL / exit 1 means an included check failed. No captured executable
is run: the Mac checker reads its CodeDirectory and code-page bytes.

For NXP, the three observed signers differ. Each key is recovered from the same
signatures it then verifies, so that check is tautological. Neither recovery nor
the difference establishes manufacturer endorsement, a global per-die uniqueness rule, or what
arbitrary application code ran. These are public keys, not NXP-issued certificates.
Likewise ST's recovered issuer key is not a replacement for a CA certificate and
its constraints. The photograph records a board label, not a cryptographic link
to a particular attestation leaf. The Mac review is in `docs/MAC-REVIEW.md`.

A certificate-chain signature check alone is not a full current PKI appraisal.
Historical tokens/challenges do not authorize a new request. Existing logs may
contain earlier interpretations; the scoped replay and experiment explanation
state the claim used here. Synthetic test vectors and public beacon fixtures
remain outside this local-device-data catalogue.

## Remaining collection and release work

This first curated intake is **not yet an exhaustive inventory of every local
experiment in the wider workspace** (`collection_complete` remains false).
The prior Mac/dstack peer-transfer run is packaged in
`attestation-browsers/mac-dstack-transfer/`. Additional Pixel build/update
controls, other hardware/service observations and their replay dependencies need
claim-by-claim intake against the final manuscript. Do not import entire working
folders: some also contain provisioning secrets, unrelated logs or SDK fixtures.
Documentary-only cases do not acquire a fabricated device capture.

Each file in `index.json` carries `release`: `submitted-2026-09-25` if it was in the artifact as submitted, `added-after-submission` otherwise. Device serials,
certificate subjects, developer identities, transaction links and photo labels
can identify the experiments. Signed bytes are preserved unchanged, so
identifiers inside them remain. Packaging a subset must preserve the selected
check's complete input set.
