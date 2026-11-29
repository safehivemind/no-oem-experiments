# Apple App Attest certificate chain

Field-by-field structure of the certificates behind a macOS App Attest attestation,
and — the point of this document — exactly which fields the verifier **pins** versus
which it **lets vary** per device, per key, and per enrollment. All values are from the
real `DC9JH5DRMY.dev.dsmack.provider2` enrollment captured 2026-09-22 (macOS 27.0), in
`data/macos/provider2-20260922/enroll-out/`. Contrast with the four-certificate Silicon
Labs chain in `silabs/`; Apple's is three deep.

## The chain

```
Leaf  (per App Attest key, ~3-day validity)
  │  subject CN = 485b2b66…392f88   (per-key)   key: EC P-256
  │  signed with ecdsa-with-SHA256
  ▼  issuer = "Apple App Attestation CA 1"
Apple App Attestation CA 1  (intermediate, 2020–2030)   key: EC P-384
  │  signed with ecdsa-with-SHA384
  ▼  issuer = "Apple App Attestation Root CA"
Apple App Attestation Root CA  (self-signed, 2020–2045)  key: EC P-384
     SHA-256(DER) = 1cb9823ba28ba6ad2d33a006941de2ae4f513ef1d4e831b9f7e0fa7b6242c932
```

The attestation carries only the first two (`attStmt.x5c` = [leaf, CA 1]). The root is
never transmitted; it is the trust anchor the verifier already holds.

## On-chain vs off-chain: two ways to reach the root

This is the crucial asymmetry.

- **Off-chain** (`tools/data/apple/check_evidence.py` → `core.verify_chain`): submits
  [leaf, CA 1] to `openssl verify` against the **pinned root PEM** (fingerprint checked
  to the SHA-256 above). It walks the whole chain leaf → CA 1 → root every time.
- **On-chain** (`contracts/MacAppAttestV1.sol` → `AppleLeaf`): does **not** accept CA 1
  or the root as input. It **hardcodes CA 1's P-384 public key** and verifies the leaf's
  signature directly against it (`P384.verify`, `MacAppAttestV1.sol:28`), and pins CA 1's
  name via `issuerHash = keccak(issuer DN) = 0x7d3811d0…c61dd`. The root → CA 1 link is
  **not re-checked per call**; it is asserted once in the deployment manifest that endorses
  the pinned root. This trades a generic PKIX walk for one P-384 verification (gas), at the
  cost of a redeploy if Apple ever rotates CA 1.

So on-chain the trust anchor is effectively **CA 1's key, frozen in the bytecode**; off-chain
it is **the root, pinned by fingerprint**, with CA 1 verified beneath it.

## Certificate 1 — Leaf (per-key, ephemeral)

The only certificate whose contents change between enrollments; it is minted fresh by the
Secure Enclave for each attested key.

| Field | Value (this capture) | Verifier treatment |
|---|---|---|
| Subject CN | `485b2b66…392f88` (64 hex) | **free** — per-key |
| Serial | `01A0CB6E7270` | **free** |
| Validity | Sep 21 – Sep 24 2026 (**~3 days**) | **pinned**: `block.timestamp` must fall inside; short window ⇒ old captures need `--at-time` off-chain |
| Subject key | EC **P-256** point (x,y) | **free value, pinned type**: becomes the enrolled key; `credentialId == SHA256(0x04‖x‖y)` |
| Signature | ecdsa-with-SHA256 by CA 1 | **pinned**: verified against CA 1's key |

Extensions present on the leaf:

| OID | Name | Verifier treatment |
|---|---|---|
| 2.5.29.19 | BasicConstraints | **pinned**: critical, `CA:FALSE` |
| 2.5.29.15 | KeyUsage | **pinned**: critical, `digitalSignature` |
| 2.5.29.37 | ExtendedKeyUsage | **pinned**: Apple EKU `1.2.840.113635.100.4.24` |
| 1.2.840.113635.100.8.2 | **App Attest nonce** | **pinned to value**: DER `30 24 a1 22 04 20 ‖ SHA256(authData‖SHA256(clientData))` — binds the cert to this challenge |
| 1.2.840.113635.100.8.6 | **Mac key ACL** | **pinned to value**: exact documented octets for a SIP + Full-Security Mac key (macOS-only; absent on iOS) |
| 1.2.840.113635.100.8.5 | (Apple App Attest) | **allowed**: present, non-critical, not interpreted |
| 1.2.840.113635.100.8.7 | (Apple App Attest) | **allowed**: present, non-critical, not interpreted |

Both verifiers require the five pinned items to be present (on-chain: `required==31`) and
**reject any unknown *critical* extension**; unknown non-critical ones (`.8.5`, `.8.7`) are
ignored rather than trusted. Nothing in the leaf is taken as a policy fact on its own — the
app identity, CDHash and category come from the authenticatorData, not the certificate (see
`attestation-and-codedirectory-structure.md`).

## Certificate 2 — Apple App Attestation CA 1 (intermediate)

| Field | Value | Verifier treatment |
|---|---|---|
| Subject / Issuer | CN "Apple App Attestation CA 1" / issued by Root CA | **pinned**: on-chain via `issuerHash`; off-chain via chain build |
| Serial | `09BAC5E1BC401AD9D45395BC381A0854` | fixed (this CA) |
| Validity | Mar 18 2020 – Mar 13 2030 | off-chain: checked in chain; on-chain: not re-checked (key hardcoded) |
| Public key | EC **P-384** | **on-chain: hardcoded** as four uint256 (`MacAppAttestV1.sol:30-33`) |
| Signature | ecdsa-with-SHA384 by Root | off-chain: verified to root; **on-chain: not verified** (trusted via manifest) |
| BasicConstraints | critical, `CA:TRUE` | off-chain only |

This certificate is **fixed infrastructure**, not per-device. On-chain it exists only as its
embedded public key; changing it means redeploying the contract.

## Certificate 3 — Apple App Attestation Root CA (anchor)

| Field | Value | Verifier treatment |
|---|---|---|
| Subject = Issuer | CN "Apple App Attestation Root CA" (self-signed) | the anchor |
| Serial | `0BF3BE0EF1CDD2E0FB8C6E721F621798` | fixed |
| Validity | Mar 18 2020 – Mar 15 2045 | off-chain: chain validity |
| Public key | EC **P-384** | off-chain root of trust |
| SHA-256(DER) | `1cb9823ba28ba6ad2d33a006941de2ae4f513ef1d4e831b9f7e0fa7b6242c932` | **pinned by fingerprint** (`check_evidence.py`), never taken from the evidence bundle |

Used only off-chain. On-chain its role is discharged in advance by hardcoding CA 1's key and
recording the root's endorsement of CA 1 in the deployment manifest.

## Summary: what an attacker cannot change

Across the chain, a party who controls a device and its enrolled app **can** freely vary the
leaf subject, serial, validity dates, the attested P-256 key, and the nonce (by choosing a
different challenge). They **cannot** change: the signer (leaf must chain to CA 1 / the pinned
CA 1 key), the leaf's CA:FALSE / digitalSignature / Apple-EKU constraints, the nonce binding
to the verifier's challenge, the Mac ACL octets, or — established separately in the
authenticatorData and pinned by the contract — the app identity (RP ID), the CDHash, the
AAGUID/environment, and the validation category. See the companion
`attestation-and-codedirectory-structure.md` for those authenticatorData bindings.
