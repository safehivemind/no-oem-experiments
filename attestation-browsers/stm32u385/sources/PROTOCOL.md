# Wire contract — U385 DUA attestation demo

Shared spec for firmware ↔ host ↔ website ↔ on-chain. Do not diverge from this.

## 1. UART framing (host ⇄ chip, USART1 PA9/PA10 → /dev/ttyACM0, 115200 8N1)

Line-oriented ASCII commands, binary payloads hex-encoded. One request → one response line.

| host → chip        | chip → host                                              |
|--------------------|----------------------------------------------------------|
| `HELLO\n`          | `HELLO <instance_id_hex>\n` (UEID / device serial)       |
| `LEAF\n`           | `LEAF <pack2_512B_hex>\n` (raw PACK2 region; host reconstructs leaf) |
| `ATTEST <nonce_hex>\n` (32B nonce) | `ATTEST <eat_cose_hex>\n` (COSE_Sign1 bytes) |
| `ERR ...`          | any malformed/failed request → `ERR <reason>\n` (propagate, do not retry) |

## 2. PSA EAT (what the chip signs)

COSE_Sign1 (CBOR), `alg = ES256 (-7)`, signed by the DUA_USER_FU P-256 key.
Protected header: alg. Payload = CBOR map of claims:

| claim key | name              | value                                              |
|-----------|-------------------|----------------------------------------------------|
| 10        | EAT nonce         | the 32B challenge from `ATTEST`                     |
| 256       | UEID / instance   | device serial (matches HELLO)                       |
| 396       | SW components     | array; element `{1: type, 2: measurement_32B}` — measurement = SHA-256 of running firmware |
| -75000    | PSA profile       | "PSA_IOT_PROFILE_1" (string)                        |

Signature = COSE_Sign1 over the Sig_structure (`"Signature1"` context). ST emits the
ECDSA as raw `r‖s` (64B) inside the COSE sig slot — verifiers consume it directly (COSE
already uses raw r‖s, unlike the DER in the X.509 leaf cert).

## 3. proof_bundle.json (host-produced, canonical; consumed by website + on-chain)

```json
{
  "instance_id_hex":  "0119...",            // UEID
  "device_pubkey_xy": "04<32B X><32B Y>",   // P-256 DUA pubkey, from reconstructed leaf
  "dua_leaf_der_hex": "30...",              // reconstructed X.509 leaf (DER)
  "st_root_fingerprint": "<sha256 of ST published root cert DER>",
  "nonce_hex":        "<32B challenge>",
  "measurement_hex":  "<32B firmware SHA-256>",   // from SW-components claim
  "eat_cose_hex":     "d2845...",           // full COSE_Sign1
  "cose_sig_rs_hex":  "<64B r‖s>",          // extracted COSE signature
  "cose_tbs_hex":     "<Sig_structure bytes>",    // exact bytes the sig covers
  "verified": { "chain": true, "cose": true, "nonce": true }
}
```

## 4. On-chain proof (IVerifier.verify input — ABI-encoded)

`abi.encode(bytes devicePubkeyXY, bytes32 cosePayloadDigest, bytes32 r, bytes32 s,
            bytes32 measurement, bytes32 nonce, bytes32 stRootFingerprint)`

`Stm32DuaVerifier.verify` returns:
- `codeId`   = `measurement` (the firmware SHA-256 → checked against TEEBridge.allowedCode)
- `pubkey`   = `devicePubkeyXY` (member key)
- `userData` = `abi.encode(nonce)` (freshness / attested challenge)

Verifier MUST: (a) secp256r1-verify (r,s) over `cosePayloadDigest` with `devicePubkeyXY`
using the 0x100 precompile; (b) require `stRootFingerprint` ∈ allowed roots. Leaf→root
ECDSA chain check is done off-chain by the host verifier (the on-chain side trusts the
pinned root fingerprint + the device-key signature, like the Android verifier's model).

## 5. ST published root (the trust anchor)
`Utilities/Certificates/stm32u375xx-u385xx_st_ca_01_dua_user_FU_certificate.pem`
(local: `host/st_ca_01_root.pem`). `st_root_fingerprint` = SHA-256 of its DER.
