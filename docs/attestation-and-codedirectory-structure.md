# macOS App Attest: certificate, authenticator, and CodeDirectory structure

What every byte we rely on is, where it lives, and which fields the smart contract
pins versus accepts as free per-call input. Values below are from the real
`dev.dsmack.provider2` capture on 2026-09-22 (macOS 27.0, M4 Pro mini).

## The binding chain

Each link is checked; break any one and admission fails.

```
Secure Enclave P256 key
  └─ Apple attestation (leaf cert), chained to Apple App Attestation CA 1 (P384),
     chained to the pinned Apple root (SHA-256 1cb9823b…)
       └─ leaf nonce extension  = SHA256(authData ‖ SHA256(clientData))   ← freshness
       └─ authenticatorData extension apple_cd_hash_hash_01 = CDHash       ← code identity
            └─ CDHash = SHA256(CodeDirectory)
                 └─ CodeDirectory commits to identifier + entitlements + every code page
```

The one field that separates the honest build from a modified one is the **CDHash**;
everything else (team, RP ID, key curve, chain, AAGUID, ACL) is identical between them.

## 1. Apple leaf certificate (`contracts/AppleLeaf.sol`, `tools/data/apple/core.py:227`)

X.509 cert, ECDSA-P256 subject key = the attested App Attest key. TBS signed with
ECDSA-SHA256, verified against the hardcoded Apple App Attestation CA 1 P384 key.

Fields pinned:
- **Issuer** = Apple App Attestation CA 1 (`issuerHash`).
- **Validity window** — leaf certs are short-lived; replay of an old capture needs `--at-time`.
- **Subject public key** — P256 point (x,y); `credentialId == SHA256(0x04‖x‖y)` ties it to the key id.
- **Five required extensions** (`AppleLeaf.extensions`, `required==31`):

| OID | Name | Pinned to |
|---|---|---|
| 2.5.29.19 | BasicConstraints | critical, CA:FALSE |
| 2.5.29.15 | KeyUsage | critical, digitalSignature |
| 2.5.29.37 | ExtendedKeyUsage | Apple EKU 1.2.840.113635.100.4.24 |
| 1.2.840.113635.100.8.2 | **App Attest nonce** | `30 24 a1 22 04 20 ‖ SHA256(authData ‖ SHA256(clientData))` |
| 1.2.840.113635.100.8.6 | **Mac key ACL** | exact documented octets for a SIP + Full-Security Mac key |

The nonce extension is what makes the certificate answer *this* challenge. The Mac ACL
extension is macOS-specific and asserts the key was created under SIP + Full Security;
it is absent on iOS.

## 2. authenticatorData (`tools/data/apple/core.py:143`, `contracts/AppleAuthData.sol`)

```
[0:32]   rpIdHash   = SHA256(app_id), app_id = TeamID.signingIdentifier
                       (macOS uses the signing identifier, not the bundle id)
[32]     flags      bit6 (0x40) AT = attested-cred-data present (enrollment only)
                    bit7 (0x80) ED = extension-data present (always)
[33:37]  signCount  big-endian; 0 at enrollment, strictly increasing per assertion
--- enrollment only: attested credential data ---
[37:53]  aaguid     'appattest\0\0\0\0\0\0\0' (production) | 'appattestdevelop'
[53:55]  credIdLen  0x0020
[55:87]  credId     32 bytes = SHA256(0x04‖x‖y)
[87:..]  COSE_Key   EC2/P256: a5 01 02 03 26 20 01 21 5820 <x> 22 5820 <y>
--- extensions (CBOR map, exactly 3 entries) ---
apple_cd_hash_hash_01    32-byte CDHash of the running binary
apple_cd_hash_type_01    0x02  (SHA-256 selector)
apple_validation_category_01   4-byte little-endian; = 3 on macOS, absent on iOS
```

An assertion carries the same three extensions with the **current** binary's CDHash — so
a modified app reusing an enrolled key still reports its own hash, and the CDHash pin rejects it.

## 3. CodeDirectory — the object hashed to make the CDHash (`tools/data/apple/check_evidence.py`)

`CDHash = SHA256(CodeDirectory blob)`. The CodeDirectory is the signed program's manifest.
Reproduce with `python3 tools/data/apple/check_evidence.py --binary <probe> --dump-codedirectory`
(the probe executables are not published in this repository).

Header (real `provider2` honest build):

| Field | Value | Meaning |
|---|---|---|
| magic | 0xfade0c02 | CodeDirectory |
| version | 0x20500 | supports execSeg fields |
| flags | 0x10000 | runtime (hardened) |
| identifier | `dev.dsmack.provider2` | signing identifier = macOS RP ID |
| hashType / hashSize | 2 / 32 | SHA-256 |
| pageSize | 16384 | code hashed one 16 KiB page at a time |
| codeLimit | 93008 | bytes of the file hashed as code |
| nCodeSlots | 6 | code page hashes |
| nSpecialSlots | 7 | negative-index slots below |

Special slots (hashes of the rest of the signed bundle; `null` = slot absent):

| Slot | Name | Commits to |
|---|---|---|
| -1 | Info.plist | `c382b754…` — CFBundleIdentifier etc. |
| -2 | Requirements | `331d8773…` |
| -3 | ResourceDir | `740a2327…` — CodeResources (bundle files) |
| -4 | Application | null |
| -5 | Entitlements | `275b0fb4…` — includes `app-attest-opt-in=[CDhash]` |
| -6 | RepSpecific | null |
| -7 | DER-Entitlements | `615fb1c9…` — DER form of the entitlements |

Code slots: 6 × `SHA256(page)` over `__TEXT`/code up to codeLimit.
`CDHash = d0057cbe6a5a4c507d7a488ff523afb4963bd865b7f3221bd1d20b42ab787d9e`
(codesign shows the truncated 20-byte `d0057cbe…6a5a4c50…`).

So one CDHash transitively fixes the **identifier**, the **entitlements** (incl. the App
Attest opt-in), the **Info.plist**, bundle resources, and **every code page**. Flipping the
honest→modified constant changes a code-slot hash → changes the CodeDirectory → changes the
CDHash. This is why the code-substitution attack is caught.

## 4. Contract: constrained vs. free (`contracts/MacAppAttestV1.sol`)

Constrained — set once at deploy (immutable) or hardcoded:

| Field | Where | Note |
|---|---|---|
| `appHash` = SHA256(TeamID.signingIdentifier) | immutable | differs per app → separate deployment (provider vs provider2) |
| `approvedCDHash` | immutable | the only field distinguishing honest vs modified |
| `aaguid` (environment) | immutable | production / development |
| `validationCategory` | immutable | **added 2026-09-22**; pins `apple_validation_category_01` (=3), parity with off-chain |
| Apple CA 1 P384 key | hardcoded | trust anchor |
| leaf nonce, chain, validity | enforced | binds cert to this challenge |
| structural invariants | enforced | flags, counter==0 at enroll, credId, exact COSE key, CDHash type 0x02, exactly 3 extensions, no trailing data |
| counter monotonic; assertion signature | enforced | replay + authenticity |
| anchor/key expiry | enforced | `block.timestamp ≤ 1899590400`, `≤ key.expires` |

Free — supplied per call, not pinned:
- `context` / clientData — the fresh 32-byte challenge (bound into the signature, chosen each interaction).
- `cert`, `auth`, `(r,s)`, `keyId` — the evidence, validated against the constraints above.
- `bundle_version` (absent on macOS), `receipt` (not on-chain).

Before 2026-09-22 the category was required present but its value was free on-chain
(`value.length==4` only); `AppleAuthData.check` now pins it to `validationCategory`, and
`check_evidence.py`'s Mac policy enforces the same value. On-chain: `forge test`
(the `MacAppAttestV1Test` suite, incl. `test_WrongValidationCategoryRejected`). Off-chain:
`tools/data/apple/check_evidence.py` on the `data/macos/provider2-20260922` capture
(`required_validation_category: 3`), including the category-rejection case on both sides.
That run needs the provider2 `probe` executable, which is not published here.
