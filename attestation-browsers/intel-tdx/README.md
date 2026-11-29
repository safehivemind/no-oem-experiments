# Intel TDX quote

`index.html` shows an Intel TDX version-4 quote from a dstack CVM that ran for
about a minute on Phala Cloud in September 2026, with no TEE-daemon layer.
Below the paper's Intel figure come the quote as printed by `dcap-qvl-cli
0.6.3` (unchanged JSON names, order and nesting), the RTMR3 event sequence
from the event log paired with the quote, and the PCK certificate chain
carried in the quote's certification data.

Row colour names where each field's expected value or authority comes from:
Intel-signed collateral (purple), boot measurements that an OS-image rebuild
would supply (green), the KMS authorization policy (amber), and neutral rules
(quote format, event replay, key binding, dstack profile rules, no reference).
The badge says how the inspected verifier path uses the field. Neither is a
live admission result. The policy analysis uses dstack `3e4e462c`, the
dcap-qvl 0.3.0 crate that revision locks, and Trust Center `b2cf9eff`; the
record does not show that those revisions ran at capture time.

## Sample

| Item | Value |
| --- | --- |
| Record | `../../data/dstack/tdx-sample-20260923/attestation.json` (SHA-256 `8a593003…`), unchanged stdout of `phala cvms attestation <vm_uuid> --json` |
| Capture | `capture.json` beside the record: phala CLI v1.1.19, commands, CVM `f8d607e9-853b-40a9-8b74-eb5c2b5c6666`, app ID `ce04369e…`, node prod7 (US-WEST-1), tdx.small, OS image dstack-0.5.8; deployed 2026-09-24 02:25 UTC, attested 02:26:30, deleted 02:26:45 and confirmed absent |
| Workload | one service, `busybox@sha256:bdf57e52…` (Docker library `busybox:1.37.0` index), read-only, no capabilities; the measured pre-launch script masks SSH and getty units. No environment variables. |
| KMS | Phala Cloud's default KMS (`--kms phala`); no KMS or app contract |
| Selection | `app_certificates[0].quote`, `tcb_info.event_log`, `compose_file` |
| Quote | 5006 bytes, SHA-256 `b2ae4cdafc1055d0ca5d36f8a690d7d54440d20285b57c224f8816ba9facfa1b` |
| Decoder | `dcap-qvl decode` from dcap-qvl-cli 0.6.3 (no `--version` flag; the binary embeds the 0.6.3 source path; binary SHA-256 `c44d346f…`) |

The capture has 70 zero bytes after the quote's declared length. They are
preserved, outside the signed body; strict DCAP parser acceptance is untested.
REPORTDATA is nonzero, but no RA-TLS certificate key is paired with it here, so
its binding is not established.

The earlier sample on this page, the platform record from the 16 September
Mac–dstack run, used an on-chain KMS with DstackKms and DstackApp contracts.
This sample uses Phala's default KMS so that no contract had to be registered.
The KMS still sends the app ID, compose hash, OS image hash and device ID to its
auth API before releasing keys (`kms/src/main_service.rs`), but that service's
policy is not public, so the field notes say what is passed and that the
decision is not visible, instead of quoting DstackKms/DstackApp predicates.
Phala Cloud's runtime configuration listed four account SSH keys for the CVM;
that configuration is outside `app_compose` and RTMR3.

## Files

| Path | What it is |
| --- | --- |
| `evidence/raw/tdx-quote.bin` | the quote bytes, re-derived from the record by `build.py` and `check.py` |
| `evidence/raw/boot-digests.json` | the RTMR0–2 event digests from the record, for `verify.py` |
| `evidence/compose.json` | the record's `compose_file`; its SHA-256 is the `compose-hash` event payload |
| `evidence/dcap-qvl-decode.json` | unchanged stdout of `dcap-qvl decode evidence/raw/tdx-quote.bin`, run once for this sample |
| `evidence/verify.py` | the research repository's `tools/paper_review/sok/verify.py`, unchanged (as packaged in v6/v7) |
| `evidence/manifest.json`, `claims.json`, `sources.json` | the input files `verify.py` requires (its own file hashes; empty claim and source lists) |
| `decoded/rtmr3-event-digests.json` | RTMR3 events in log order, digests recomputed; payloads kept only for app-id, compose-hash, instance-id, os-image-hash |
| `decoded/pck-certificates.json` | `decode.py` output for the nested PCK chain |
| `sources/` | hash-pinned source snapshots (`sources.json`: origin, URL, revision) |

Pinned sources: dstack `3e4e462c` (`ra-tls/src/attestation.rs`,
`kms/src/main_service.rs`, `kms/kms.toml`, `DstackKms.sol`, `DstackApp.sol`,
`cc-eventlog/src/lib.rs`); dcap-qvl 0.3.0 `src/verify.rs` and
`src/collateral.rs` (same crate; `collateral.rs` sets `PCS_URL` to
`https://api.trustedservices.intel.com` and uses it when `pccs_url` is empty);
Trust Center `b2cf9eff` (hardware, OS, compose and event-log verification);
the later upstream `dstack-verifier` at `174d8581`, which illustrates that
service's algorithm, not the deployment that served this CVM; the Intel quote
specification Appendix A.3 excerpt; and this repository's
`contracts/dstack/DstackAdmissionV1.sol`. The two dstack contracts and
DstackAdmissionV1 describe the on-chain KMS path, for contrast; this sample
does not use them.

Excluded: all other event payloads in the record (only digests enter the
replay), the saved v6/v7 bundle files (manifest, model, ZIP, screenshots), and
the older Intel prototypes.

## Checks

```sh
python3 check.py            # Python 3.10+, stdlib only
python3 check.py --crypto   # needs cryptography
```

The baseline checks the page against its files (embedded model, figure,
hashes, annotation paths, pinned source excerpts) and then:

- re-derives the quote, boot digests, compose document and RTMR3 events from
  the dstack record and compares them with the files;
- compares the dcap-qvl decode with the raw bytes (header, 15 TD report fields,
  signature, attestation key, certification body, 70-byte suffix);
- recomputes each kept payload digest, replays all ten RTMR3 digests to the
  signed RTMR3, and confirms SHA-256(`compose.json`) = the compose-hash payload;
- compares every displayed tree with its decoder output.

`--crypto` executes:

- `decode.py` on the quote, compared with `decoded/pck-certificates.json`;
- the unchanged `evidence/verify.py --crypto`: its input hashes, RTMR0–2 replay
  of the boot digests (each with a changed-digest control), and the quote
  signature under its embedded P-256 key (with a changed-body control);
- the embedded-key signature again, for the negative controls below.

Negative controls (each must be rejected): an RTMR3 event digest byte, two
events reordered, the last event omitted, a compose-hash payload byte, a
compose document byte, a quote RTMR3 byte and a quote REPORTDATA byte against
the signature, an altered MRTD in the dcap-qvl decode, and a changed base64
character in the PCK chain. `verify.py` adds three changed boot digests and a
changed quote body.

Build-time only (not rerun by `check.py`): producing `dcap-qvl-decode.json`
with the local dcap-qvl CLI.

Source-level only: the dcap-qvl collateral check (PCK chain to the
compiled-in Intel root, CRLs, QE identity, TCBInfo, FMSPC match, TCB status,
TD attribute rules), the dstack RA-TLS REPORTDATA binding and MRSIGNERSEAM
rule, KMS image verification (`image.verify`, MRTD and RTMR0–2 from
`dstack-mr`), and the KMS call to its auth API.

## Gaps

- **No Intel collateral.** None was captured: dstack fetches TCBInfo, QE
  identity and CRLs for each verification and discards them. At the pinned
  dcap-qvl 0.3.0 the source is Intel PCS when `pccs_url` (and the `PCCS_URL`
  environment variable read by dstack) is unset. The local replay therefore
  excludes Intel endorsement of the attestation key, collateral freshness and
  TCB status.
- No rebuilt OS image or VM configuration, so MRTD and RTMR0–2 have no
  independent expected value here; the RTMR0–2 replay only shows the boot event
  digests are consistent with the quote.
- No KMS policy. Phala's KMS has no contract for this app; its auth
  service's decision on the app ID, OS image, compose hash and device ID was
  not captured.
- No RA-TLS certificate paired with REPORTDATA.

## Rebuild

```sh
dcap-qvl decode evidence/raw/tdx-quote.bin > evidence/dcap-qvl-decode.json   # only if the quote changes
python3 build.py                              # regenerate evidence/raw, decoded/, index.html from the record
python3 build.py --paper ../../../paper       # also re-resolve the figure from the manuscript
```
