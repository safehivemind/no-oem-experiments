# First-light ELE_Attest capture — MIMXRT1180-EVK

Date: 2026-05-17
Firmware: `tlock_demo` cm7, RAM-loaded via gdb, build_tag `7794609e0807`
Method: UART `ELE_ATTEST <nonce_hex>` command (wraps SDK `ELE_Attest`).

## Confirmed via real silicon

The public-source byte layout from `github.com/nxp-imx/imx-secure-enclave`
matches the live response **exactly**. No NXP DocStore docs needed for parsing.

### Field-by-field on this chip

| Offset | Bytes | Field | Value (one capture, nonce=…0001) |
|---|---|---|---|
| 0 | 1 | `cmd` | `0xdb` (attest response code) |
| 1 | 1 | `ver` | `0x02` (V2 layout — has dev_addn_info) |
| 2 | 2 | `length` (LE) | `0x0110` = 272 |
| 4 | 2 | `soc_id` (LE) | **`0x1180`** ← confirms RT1180 silicon |
| 6 | 2 | `soc_rev` (LE) | `0xc000` |
| 8 | 2 | `lmda_val` (LE) | `0x0010` (lifecycle state) |
| 10 | 1 | `ssm_state` | `0x04` |
| 11 | 1 | reserved | `0x00` |
| 12 | 16 | `uid` | `94af1285c2a64c379c0a9b2f24111780` |
| 28 | 32 | `sha_rom_patch` | `2a2fb57ebe246cf9e388346f320b3c55a127b38350a7c0bb9d1a449350af0372` |
| 60 | 32 | `sha_fw` | all-zeros — see "sha_fw caveat" below |
| 92 | 64 | `oem_srkh` | all-zeros (open chip, no OEM provisioning) |
| 156 | 1 | `trng_state` | `0x03` |
| 157 | 1 | `csal_state` | `0x02` |
| 158 | 1 | `imem_state` | `0xfe` |
| 159 | 1 | reserved | `0x00` |
| 160 | 16 | `rsp_nonce` | exactly the nonce we sent (`…0001`) |
| 176 | 96 | `signature` | **ECDSA P-384 raw r‖s** (48+48 bytes) |

### UID encoding gotcha

The 16-byte UID in the attestation blob is the same 16 bytes as `blhost
get-property 18` returns, but with the four 32-bit words in **reverse
order**:

```
blhost UID :  24111780 9c0a9b2f c2a64c37 94af1285
ELE blob   :  94af1285 c2a64c37 9c0a9b2f 24111780  (= same words, reversed)
```

Use this as a parser sanity check.

### sha_fw caveat

`sha_fw` came back zero because our firmware was loaded into RAM by gdb,
which bypasses the measured-boot path. The ELE only records firmware
hashes for images that went through the proper signed-boot flow. This is
honest behavior — ELE refuses to lie about a measurement it never took.

For real attestation of OUR firmware, we'd need to either:
- Flash a signed image to OSPI flash and boot from there (SW5 = 0,1,0,0),
- Or find an ELE runtime-measure command (likely in
  `hsm_pub_key_attest` / similar) that hashes a region on demand.

### Signature properties (confirmed)

Two consecutive captures with **identical** nonce produced **byte-identical
bytes 0–175** and **different bytes 176–271** (90 of 96 bytes differ).
So:
- Signed payload is deterministic → message hash is stable → on-chain
  verifier can reconstruct what was signed.
- Signature is randomized ECDSA-P384 (not RFC 6979 deterministic). Normal.

## Raw captures

| File | Nonce |
|---|---|
| `ele_attest_nonce01_a.hex` | `…0001` (run 1) |
| `ele_attest_nonce01_b.hex` | `…0001` (run 2 — diff vs A only in sig region) |
| `ele_attest_nonceFF.hex` | `…00FF` |

## What this changes for the Solidity verifier

The placeholder offsets in `EdgeTeeEleVerifier.sol` should be replaced
with the verified ones above. Remaining unknowns shrink to:

1. **NXP attestation root pubkey** — the 96-byte signature is P-384 r‖s.
   Verifier needs the P-384 pubkey that signs ELE attestations. Sources:
   - `nxpele export-nxp-prod-ka-puk` — but that's a P-256 KA key, not P-384
     attestation key. Different purpose.
   - simw-top SDK ca-roots (gated)
   - NXP support/FAE
2. **Signed-payload extent** — almost certainly bytes 0..175 (everything
   before the signature). Confirmable once we have the pubkey.

Nothing else is unknown.
