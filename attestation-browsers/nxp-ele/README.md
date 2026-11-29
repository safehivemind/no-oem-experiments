# NXP ELE device attestation

`index.html` shows DEVICE ATTESTATION reports from the EdgeLock Secure Enclave
(ELE) of NXP chips. Below the paper's microcontroller figure (NXP ELE panel
outlined) come the i.MX 93 report, the three recovered signer keys, the i.MX 93
firmware-container record, and the RT1189 report. The RT1186 report is checked
but not displayed.

The page is about one broken link. Each report verifies under a P-384 key that
we recovered from two of that device's own signatures. That shows the two
reports came from one key holder. It does not show the holder is an NXP ELE:
the response carries no certificate, and no NXP-authenticated record binding a
UID to a key was obtained. The recovery check is tautological: each key is
computed from the same two signatures it then verifies, so it passes for any
two reports signed by one key. `check.py --crypto` makes the point concrete by
signing two reports with a key it generates itself; the same recovery and
verification accept them.

`sha_fw` is the ELE's own firmware. On the i.MX 93 it equals the
plaintext-digest field of NXP's ELE firmware container, per a 2026-09-17
record; the container is not included. On the RT boards it matches none of the
four ELE firmware hashes NXP publishes for firmware 1.1.0: the RT1189 `sha_fw` is
all zeros and the RT1186 reports an unlisted value. `oem_srkh` would name an OEM
signing authority, not image bytes; it is all zeros on all three boards, and all
three report lifecycle `lmda_val` 0x0010 (`HSM_LMDA_OEM_OPEN`). No field
measures host application code.

## Sample

| Device | Capture |
| --- | --- |
| i.MX 93 on FRDM-IMX93 (rev A1) | 2026-08-26, U-Boot `ele_attest` (imx93-ele commit dbdf178), arguments deadbeef and cafe1234. Harness log not retained |
| RT1189 on MIMXRT1180-EVK | 2026-05-17, tlock_demo build 7794609e0807 RAM-loaded with gdb, nonce 0x…01. RT1189 per the firmware's chip string. The `ele_attest_nonceFF.hex` listed in first-light.md is not present |
| RT1186 on FRDM-IMXRT1186 (file only) | 2026-09-13, NXP SDK `ele_crypto_baseline_api` RAM-loaded via LinkServer. Who chose its nounce is not recorded |

Two captures per device; within a device they differ only in nounce and
signature. The two RT boards are different part numbers, so their different
keys do not show whether keys are per die or per part.

## Files

| Path | Origin in the research repository |
| --- | --- |
| `../../data/nxp/imx93/imx93_{deadbeef,cafe1234}.hex`, `imx93_ele_signer_p384.pem` | `imx93-ele/` |
| `../../data/nxp/evk/{a,b}.hex`, `recovered-public-key.pem` | = `rt1180-se051/refs/scratch/ele_attest_nonce01_{a,b}.hex` (identical copies) |
| `../../data/nxp/frdm-rt1186/{a,b}.hex`, `recovered-public-key.pem` | = `rt1180-se051/refs/scratch/board2_{a,b}.hex` |
| `evidence/rt1189/board1_evk_signing_key.txt`, `evidence/rt1186/board2_frdm1186_signing_key.txt` | `rt1180-se051/refs/scratch/` key records |
| `evidence/imx93-firmware-hash-comparison.json` | `paper/supplement/completion-2026-09-17/hardware/`; the two container paths were rewritten from an absolute home path on build host A to `<build-dir>/…` |
| `evidence/imx93-offline-reproduction.json`, `evidence/compare-imx93-firmware.py` | same directory |
| `evidence/rt1189-rt1186-signature-check.json` | `tasks/writing-outline-2026-09-22/nxp-alternatives-01/` |
| `evidence/nxp.py` | `experiment-workspace/tools/data/nxp.py`, unchanged copy |
| `evidence/recover_verify.py` | `imx93-ele/recover_verify.py`, unchanged |

`sources/` holds hash-pinned excerpts (`sources.json`): the RT1180 and i.MX 93
SESIP security targets, NXP imx-secure-enclave headers, RM00284 pages, the
repository evidence ledger `EVIDENCE-nxp.md` (local paths rewritten to
`<workspace>/`, re-pinned), the local audit, and tlock_demo sources. `decoded/` holds the
decoder output the page shows.

Naming notes: `imx93-ele/README.md` cites
`rt1180-se051/refs/ca-roots/nxp_ele_attest_root_p384.pem`, which does not exist,
and its "chain depth ≥ 2" conclusion is superseded by
`NXP-LOCAL-AUDIT.md`. The `RT1180` constant in `recover_verify.py` is the RT1189
EVK key (checked).

Excluded: the ELE firmware container (NXP binary, not redistributed, not on this
machine); `rt1180-se051/host/attest_tls/ele_attest_parse.py` (a pre-capture
parser superseded by the header layout); `imx93-ele/chain-shape.md` and
`matter-trace/` (reconstructions, not evidence about this signer). No private
key exists for any recovered signer.

## Checks

```sh
python3 check.py            # needs openssl
python3 check.py --crypto   # needs cryptography and ecdsa
```

The baseline checks the page against its files and re-derives the report,
signer-key and container-record trees.

`--crypto` executes:

- signer recovery with the unchanged `evidence/nxp.py` for each device; each
  equals the retained PEM;
- all six signatures with `cryptography` (ECDSA P-384, SHA-384 over bytes
  [0,176), raw r‖s);
- the unchanged `recover_verify.py` on a log rebuilt from the two i.MX 93
  captures (writes the same PEM; its embedded RT1180 key is the RT1189 key);
- within each device, bytes [0,160) identical and signatures different; three
  different UIDs and keys;
- the board1/board2 key records and the 2026-09-22 signature-check record name
  the same keys and UIDs;
- both RT reports against Table 10 of the RT1180 Security Target (soc_id,
  soc_rev, ROM-patch hash; sha_fw matches none of the four firmware hashes);
- both i.MX 93 sha_fw fields against the container record;
- nounces against the requested values (i.MX 93 and RT1189);
- a self-generated P-384 key signing two reports with the i.MX 93 UID: recovery
  and verification accept them (the gap demonstration).

Negative controls (14, each must be rejected): i.MX 93 nounce, sha_fw and
signature bytes; RT1189 UID byte; RT1186 oem_srkh byte; each report under
another device's key (three); nxp.py on a duplicate capture, on mixed devices
and on one altered capture; an altered expected sha_fw, Table 10 ROM-patch hash
and nounce.

Build-time at the original bundle build (not rerunnable here): the container
comparison itself (`compare-imx93-firmware.py` on the NXP container), recorded
in `evidence/imx93-firmware-hash-comparison.json`.

Source-level only: the tlock_demo `TimelockRelease.sol` path through
`IELEVerifier.verifyCertChain`, implemented only by `MockELEVerifier`.

Not checked: any NXP binding between a UID and a signer key; per-die versus
per-part key scope; the container's descriptor, NXP signature and plaintext;
which ELE firmware the RT1186 ran and why the RT1189 sha_fw is zero; who chose
the RT1186 nounce; harness logs for the i.MX 93 and RT1189 captures.

## Gaps

No NXP endorsement of any key. The container image is not included, so the
sha_fw comparison is read from a record rather than rerun.

## Rebuild

```sh
python3 build.py                              # regenerate index.html and decoded/ from these files
python3 build.py --paper ../../../paper       # also re-resolve the figure from the manuscript
```
