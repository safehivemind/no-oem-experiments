# Ethereum finality verification on the SiMG301

**Native, hardware-tested Sepolia Fulu consensus prototype.** The Cortex-M33
verifies Ethereum BLS signatures, authenticated sync-committee transitions,
finality branches and execution-state-root inclusion. The serial host transports
untrusted inputs. This is a small implementation of the finalized-only sync
protocol path, checked against the existing Helios consensus core; it is not the
entire Helios application ported to the MCU.

The separate [TLS client](../rpc-client/README.md) remains the working contract
policy implementation. The [L1 Sepolia deployment preparation](sepolia/README.md)
reuses the established TEE Interop deployer. Its L1 balance was zero, so no
deployment transaction was sent.

## Hardware results — 2026-09-22

SiMG301M104LIL rev B0: 4 MiB flash / 512 KiB RAM, configured HFRCO 38 MHz.

| Operation | MCU result |
| --- | --- |
| Validate/decode all 512 compressed committee keys | 26.97 s |
| Verify real Sepolia aggregate signature, 498 participants | 1.377 s after committee loading |
| Authenticate bootstrap and load current committee | 27.33 s |
| Full update, including loading a new next committee | 28.71 s |
| Finality update using retained committee | 1.38–1.39 s |
| Largest observed consensus stack use, final image | 10,740 bytes; guard intact |
| Final unsigned binary / signed flash payload | 113,736 / 113,800 bytes |
| Final static BSS / initialized data | 231,828 / 160 bytes |
| Additional code copied to RAM | 10,884 bytes |
| Reserved stack / remaining SDK heap capacity | 65,536 / 215,500 bytes |

Heap capacity is not measured live heap consumption. The verification core uses
static buffers and no dynamic allocation. Static storage currently retains the
standalone benchmark's extra committee cache as well as the two client committees
and a staging committee; removing that benchmark cache would save 49,152 bytes.
Stack watermarking covers measured operations and includes a conservative 512-byte
painting margin; it is not a formal worst-case stack bound. MCU timers were not
externally calibrated; host wall times are retained beside them.

Validation includes:

- Eight initial hardware BLS scenarios plus an on-curve, non-subgroup key rejection
  on the final image. Altered message/signature/participants, malformed keys,
  infinity and insufficient participation reject.
- 24 consensus hardware cases, repeated on the final receipt-capable image.
  These include authenticated bootstrap, a **real captured committee rotation**,
  subsequent finality, corrupted proofs/signatures, skipped periods and replay.
- A subsequently fetched live finalized update, followed by a challenge-bound
  SiLabs IAT receipt for the accepted state.
- Independent desktop Helios 0.11.0 (`89ac422`) verification of both the captured
  sequence and later live finalized header, with identical finalized beacon root,
  execution block and execution state root.
- 40 native C checks, including every truncated prefix of a finality message;
  50,000 malformed inputs under ASan/UBSan with unchanged state on rejection.
- Offline certificate-chain/root-pin, IAT signature, firmware measurement and
  receipt-commitment verification, plus eight receipt negative controls.

The later live receipt covers finalized beacon slot **11,197,728** and execution
block **11,760,007**, state root
`c21abec4982406b21586d7acb8a67fc0b70ccf8a2298ab1fa38e7dc1a35adc02`.
Final image ARoT:
`6a0fcb9bd20ece8888186ad00f34fee56ad0308c416d829b8c4f9a589c03940f`.

## Exactly what is verified

The build pins a recent trusted beacon checkpoint and Sepolia's genesis root.
Bootstrap recomputes the beacon-header and committee SSZ roots and checks the
current-committee branch against that checkpoint. Updates require at least
342/512 participants, valid BLS12-381 points/subgroups, Ethereum's proof-of-
possession signature suite/domain, bounded slot/period relations, finality proof,
and any supplied next-committee proof. State changes commit only after validation.
There is no optimistic promotion or force-update fallback.

The chip derives the signing root itself. The host cannot supply a replacement
aggregate key, message digest, committee root or finalized root as an authority.
Public keys are validated when installed and retained in decoded form for later
updates. The implementation follows the
[Ethereum sync protocol](https://github.com/ethereum/consensus-specs/blob/master/specs/altair/light-client/sync-protocol.md)
with [Electra branch indices](https://github.com/ethereum/consensus-specs/blob/master/specs/electra/light-client/sync-protocol.md).
The present firmware deliberately supports **Sepolia Fulu only**, with fork
version `0x90000075`; broader fork support is not claimed.

For finalized execution state, the host prepares compact SSZ branches for the
payload root, state root and block number. The chip checks these against the
finalized beacon body. It consumes those selected fields, not an unchecked
`eth_call` result. It does not yet check Ethereum account/storage trie proofs.

The [blst 0.3.16](https://github.com/supranational/blst) portable C backend runs on
the MCU. Native tests use its x86 backend; the Helios reference uses its own
Rust BLS implementation. SHA-256 on the chip uses the existing SiLabs mbedTLS
integration. Browser WASM, a WASM interpreter and an EVM are not embedded.

## Explicit prototype limits

- The checkpoint was obtained from an operator-selected HTTPS beacon source and
  pinned at build. That initial checkpoint is a trust assumption. Boot does not
  fetch a replacement checkpoint from the untrusted host.
- Accepted committees/finalized state currently live in **RAM**. Reset returns
  to the pinned checkpoint. There is no durable rollback protection or automated
  weak-subjectivity recovery. Do not claim safe unattended restart/catch-up.
- Time starts at an operator-controlled build slot and advances with the MCU
  timer. Build/flash/reset delays make it conservative. The live test initially
  rejected a future signature slot; holding the same update until eligible
  succeeded. The host cannot set time. This is not a durable trusted wall clock;
  the checkpoint-age check is only relative to that provisional clock.
- A relay can withhold data. A fresh IAT challenge proves current chip execution
  over its accepted state, not that it has seen the newest chain state. Freshness
  policy and persistent time must be completed before using this as a live
  authorization service.
- Board debug remains unlocked, lifecycle `0x4001`; secure boot is enabled. No
  fuses, key provisioning or debug policy were changed. Physical debugger
  resistance is not established. Offline evidence verification requires explicit
  acceptance of the development lifecycle.
- No contract storage proofs, peer admission, transaction signing or full
  Pixel+dstack+SiLabs reciprocal operation are performed by this firmware.
  Consensus correctness does not repair legacy attestation-adapter weaknesses.
- Finalized-only operation is intentionally less live than the full sync
  protocol during missing finality. This is unaudited prototype code, with a
  finite tested capture and mutation suite, not a general equivalence proof.

## Reproduction

Dependencies: the existing SiLabs SDK 2025.6.3 / SLC 5.11 generated RPC project,
ARM GCC 12.2, blst 0.3.16 source tree, Python requests/pyserial/cryptography/cbor2,
and host OpenSSL development files for native tests. The board needs its own
existing secure-boot signing key; keys are never release inputs.

```sh
# If not already generated, first run rpc-client/build.sh.
export BLST_ROOT=/path/to/blst-0.3.16/blst
python3 silabs-secure-vault/light-client/host/fetch.py \
  --out silabs-secure-vault/light-client/build/live
python3 silabs-secure-vault/light-client/host/pack.py --fetch \
  --endpoint https://lodestar-sepolia.chainsafe.io \
  --directory silabs-secure-vault/light-client/build/live
bash silabs-secure-vault/light-client/tests/run_native.sh
HELIOS_ROOT=/path/to/helios bash silabs-secure-vault/light-client/tests/run_reference.sh
SIGN_FIRMWARE=1 SIGNING_KEY=/private/path/to/existing-key.pem \
  bash silabs-secure-vault/light-client/build.sh
```

The build makes an isolated copy of the existing generated SDK project and adds
the native verifier. It never flashes. After signing, record Commander's image
SHA256 and flash `build/light_client_signed.s37` using the existing board workflow.
Use `host/consensus_test.py --data build/live --output PATH` for the hardware
mutation suite. Use `host/follow.py --data build/live --output DIRECTORY --count 1`
for catch-up, a later live update and an IAT receipt. These paths are relative to
this directory when abbreviated. Board serial defaults are local test settings.

`host/follow.py --resume` continues the same uninterrupted board session using
its previous output directory. It must not be used after a reset. For a fresh
run, omit it. `--count` controls subsequent finalized updates; acquisition can
wait until finality advances. The transport may be replaced independently of
verification. The present message cap is 28,000 bytes with acknowledged 1,024-byte
chunks at 921600 baud.

Receipt verification uses `host/verify_receipt.py RECORD --chain SE BATCH FACTORY
ROOT --expected-arot IMAGE_SHA256 --allow-debug`. The IAT commits to a 168-byte
transcript: domain, chain ID, pinned checkpoint, finalized slot/root, execution
block/state root, and caller's 32-byte challenge. All integers are big-endian.
Certificate signature links and the SiLabs root pin are checked; calendar-time
validity and revocation checking are outside this historical evidence checker.

Raw records are under ignored `evidence/local-sprint/`. They contain device-
linkable attestations and author-linked deployment information and are **not an
anonymous submission package**. Build trees, private signing keys and vendor SDK
sources are not exported. Original SDK source license notices are retained.

## Next implementation gates

1. Durable finalized-state/checkpoint advancement, restart rollback controls and
   a specified trusted-time/freshness policy.
2. Account/storage proofs tied to the verified execution root, integrated with
   the existing peer challenge and policy gate.
3. Broader fork/boundary vectors and long-running catch-up tests; review before
   generalizing the prototype's assurance claims.
4. Fund/deploy the L1 registry, configure actual verifier adapters, and finish the
   TLS-backed full-cohort demonstration separately.
