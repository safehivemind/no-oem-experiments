# No-OEM peer protocol v1

This is the frozen binary codec and cryptographic test vector for a planned
three-participant Sepolia run. It is not evidence that a device has enrolled or
accepted a peer. The current contracts and devices do not yet produce this
complete exchange. `common/protocol.py` is the Python reference and
`fixtures/protocol-v1.json` contains **test-only deterministic secrets** for
cross-language implementations. Never use fixture keys, seed or nonce live.

## Canonical peer transcript

Concatenate the following fields without separators or optional fields. The
result is **520 bytes**. Integers are unsigned big-endian; byte arrays are exact
length. Reject any other length, unknown action, malformed P-256 point or epoch
other than 1. A new key epoch/reset requires an explicitly new deployment and
protocol version, not silent reuse of v1.

| Order | Field | Width / rule |
| --- | --- | --- |
| 1 | Domain | 25 ASCII bytes `No-OEM peer transcript v1` |
| 2 | Chain ID | uint256, exactly 11155111 |
| 3 | Application authority | 20-byte address of the selected new application, not the archived TEEBridge |
| 4 | Run ID | 32 nonzero bytes |
| 5–6 | Sender and recipient member IDs | 32 bytes each, distinct |
| 7–8 | Sender and recipient category IDs | 32 bytes each |
| 9–10 | Sender and recipient challenges | 32 nonzero bytes each, freshly chosen by the named endpoint |
| 11–12 | Sender and recipient ephemeral transport keys | Uncompressed P-256 SEC1 points, 65 bytes each (`0x04 || X32 || Y32`) |
| 13–14 | Finalized policy block hash and number | 32 bytes (nonzero) then uint64 |
| 15 | Scope | 32 bytes: all-zero means overall; otherwise the category ID |
| 16–17 | Scope epoch and expiry | uint64 epoch exactly 1, then uint64 expiry time |
| 18 | Action | uint8: 1 peer check, 2 scope transfer, 3 possession |

`transcriptHash = SHA256(all 520 bytes)`. Both members sign/verify the exact
canonical bytes for an accepted peer operation. The v1 identity-signature
profile is ECDSA with SHA-256 over those bytes, with P-256 or secp256k1 public
keys and DER or raw `r32||s32` encoding explicitly identified by the member's
attestation family. `verify_identity_signature` verifies that math only. Each
platform verifier must separately authenticate the signing key, measured code,
category, registration, current policy and exact intended recipient/action;
no self-reported family or key gets admission authority. The recipient must
check its own challenge, sender's fresh challenge, expiry under an appropriate
time source, replay state and the finalized policy block. The codec cannot
establish freshness or finality from supplied bytes alone. A signature by one
endpoint is one directed decision, not mutual acceptance.

## Scope-key transfer and possession

The first admitted holder generates a fresh random **32-byte scope seed** inside
approved code. The seed is not used directly as an EC private scalar. For a
scope context `(chain uint256BE || application20 || scope32 || epoch uint64BE)`,
derive two independent P-256 scalars by HKDF-SHA256 with
`salt = SHA256(scope context)` and info
`No-OEM scope seed derive v1/<purpose><counter-byte>`, where purpose is ASCII
`custody` or `application`, counter starts at zero, and candidates outside
`1..P256_ORDER-1` are rejected. Publish/check the derived custody and
application public keys against authenticated scope commitments. `ScopeContext`
permits this derivation for the first holder before a peer transcript exists.

For action 2, the sender encrypts the raw seed to the recipient's transcript
ephemeral key. Both ephemeral public keys are signed in the transcript. Compute
P-256 ECDH from the sender ephemeral private key and recipient ephemeral public
key. Derive AES-256-GCM key via HKDF-SHA256 with salt exactly
`transcriptHash` (32 bytes) and info ASCII `No-OEM scope-key transfer v1`.
Envelope is `nonce12 || ciphertext32 || tag16`; AES-GCM AAD is exactly
`transcriptHash`. Use a fresh unpredictable nonce. For category scope, both
transcript categories must equal that scope; all-zero overall scope may cross
categories only when the separate policy permits it. Decrypting a parcel does
not prove the sender was admitted or authorized to release that scope; verify
both family evidence and signed transcript first. The recipient checks the
derived public commitments and proves possession. No private seed belongs in
chain state or reviewer evidence.

For an application-key possession receipt, let `contextHash` be the authenticated
32-byte request context hash. Construct the **raw** bytes
`No-OEM Graffiti: key possession ` followed by its 64 lowercase ASCII hex
digits. The application key signs the normal graffiti digest below; the custody
key separately signs the raw `contextHash` for bootstrap/receipt operations.
Do not expose an arbitrary request-hash signing path on the application key.

## Public graffiti digest and canary

The approved program receives a UTF-8 suffix and constructs raw bytes by
prepending exact ASCII `No-OEM Graffiti: `, including the trailing space. Both
category and overall application keys sign that same raw message under their
own scopes. Their 32-byte signature digest is exactly:

```
SHA256("No-OEM Graffiti v1" || chainId:uint256BE || application:20 ||
       scope:32 || epoch:uint64BE || SHA256(rawMessage))
```

ECDSA signs this digest as a **prehash**; it must not hash the digest again.
An implementation may equivalently sign the displayed preimage with an ECDSA
SHA-256 API, but must not feed the digest to a `SHA256withECDSA` API. The
public canary first verifies either registered application-key signature for
its scope and epoch, then checks the raw bytes for the exact prefix. Any valid
signature on unprefixed bytes is a counterexample, including empty, malformed
or non-UTF-8 bytes; parsing text before signature verification would hide such
evidence. An identity or custody signature is not an application-key signature.

The deterministic fixture includes encoded bytes, transcript hash, P-256 and
secp256k1 identity signatures, one seed parcel, derived public keys, graffiti
digest and possession message/digest. Run `python3 -m unittest discover -s tests -p 'test_protocol_v1.py' -v` to replay it and wrong-recipient, changed-challenge,
wrong-epoch/key and tamper rejection cases. Platform implementations should
compare exact bytes and public points with this fixture before any measured
image or firmware is frozen.


## Deployed application and storage proofs

`config/experiment.json` selects the sole application authority; its deployment
record supplies address, runtime hash and source revision. It is initially paused
with no categories. Regenerate the ABI and full storage layout from that source
using `forge inspect DemoV1 abi` and `forge inspect DemoV1 storageLayout`.
With the pinned compiler configuration, top-level slots are: reentrancy status 0,
paused 1, categories 2, members 3, nonces 4, claimed 5, custody commitments 6,
application commitments 7, used public keys 8, reported canaries 9, claim count 10, admitted peer-key hashes 11.
Mapping entries and packed struct fields must follow the compiler's full layout;
these slot numbers alone are not a storage-proof verifier. Owner and asset
addresses are immutable runtime values. Pin the deployed runtime including those
values, not the compiler's unpatched immutable placeholders.

The peer-key mapping is `memberSessionKeyHash[memberId]`; its entry is at
`keccak256(abi.encode(memberId, uint256(11)))`. Every successful admission action
updates it. Accepted device code must bind it to its retained signing key, never
a caller-selected key. Family identifiers are Keccak-256 of ASCII
`NO_OEM_DSTACK_KMS_FAMILY_V1`, `NO_OEM_PIXEL_STRONGBOX_FAMILY_V1`, and
`NO_OEM_SILABS_SE_FAMILY_V1`. Peer keys are compressed SEC1 secp256k1 (33 bytes)
for dstack and uncompressed SEC1 P-256 (65 bytes) for Pixel/Silicon Labs.
Transcript signatures are DER for dstack and raw r32||s32 for Pixel/Silicon Labs.
Authenticated category state selects the algorithm; a supplied family label is
not authority. See `common/peer.py` for the signature/chain-view boundary.

## Acceptance receipt

A proposal signature does not establish that its signer verified the other
endpoint. After verifying the peer signature and consuming its own challenge,
the accepting endpoint signs the following **121 bytes** with ECDSA/SHA-256
using its admitted identity key:

```
"No-OEM peer acceptance v1" || SHA256(transcript520) || acceptingMember32 ||
SHA256(exactPeerProposalSignature)
```

The accepting member may be either endpoint. A directed sender-to-recipient
reviewer record requires the recipient's receipt. A sender releases a seed only
after verifying the recipient's receipt over its exact proposal signature.
Signature encoding follows the identity profile above. This leaves the 520-byte
transcript unchanged. Peer identity keys remain available while their admission
is active; they are separate from the short-lived P-256 transport keys and the
60-second transaction deadline. `common/protocol.py` implements both receipt
encoding and signature verification.

## Exact encrypted-parcel receipt

For an action-2 transfer, the donor signs the following **126 bytes** with its
admitted identity key after verifying the recipient acceptance and sealing the
actual 60-byte envelope:

```
"No-OEM donor parcel receipt v1" || SHA256(transcript520) ||
SHA256(envelope60) || SHA256(exactRecipientAcceptanceSignature)
```

The domain is 30 ASCII bytes. ECDSA/SHA-256 hashes this preimage exactly once:
message-signing APIs take the preimage; prehashed APIs take its SHA-256 digest.
Dstack uses secp256k1/DER; Pixel and Silicon Labs use P-256/low-S raw64. The
520-byte transcript and 121-byte acceptance format remain unchanged.
[The codec](../common/parcel_receipt.py) and
[cross-platform vectors](../fixtures/parcel-receipt-v1.json) define the bytes.

The recipient verifies this signature against the admitted donor key and its
own retained acceptance signature before decrypting or importing. It records
SHA-256 of the actual imported envelope. An action-3 on-chain Receipt must use
that recorded digest; a caller-selected digest is insufficient. Signing a
Receipt does not discard the digest, because an expired or failed transaction
may require a fresh authorized Request.

Each endpoint keeps at most two exact public response cache entries. An
identical transfer retry returns the same envelope, digest and donor signature;
an identical receive retry returns the same imported digest. Changed inputs
fail. Cached responses may resolve a lost response after expiry, but cannot
cause a new release or import. Identity renewal/reset must clear this receipt
state; scope-key persistence is a separate platform property.

A reviewer checks the admitted keys and selected measured-code profiles,
transcript signatures, recipient acceptance, donor parcel signature, exact
envelope digest and matching finalized action-3 Receipt with proofs of key
possession. Signature math alone does not prove that measured code imported a
seed. Source tests and synthetic vectors do not establish a live transfer.
