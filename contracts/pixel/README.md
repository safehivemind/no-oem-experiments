# Pixel admission verifier work

Pixel owns the real Android evidence verifier. The coordinator reviews its
source, measurements and gas evidence and deploys it. `PixelAdmissionV1` is
only the application adapter; it cannot be deployed against a mock for the
paper run. `PixelEvidenceVerifierV1` now implements `IPixelEvidenceVerifier`,
but it is an unreviewed candidate and has not passed a full locked-image proof.

## Provisional proof v2

The measured Pixel starts one random P-256 peer signer in process memory. It
sets `Request.sessionKeyHash = keccak256(peerPoint65)` and creates a disposable
StrongBox P-256 image key **after** the complete request and peer point are
fixed. Its certificate challenge is Keccak-256 of:

```
"No-OEM Pixel image attest v2" || uint256(11155111) ||
application20 || adapter20 || context32 || peerPoint65
```

The persistent StrongBox `img_*` node key, disposable image key and RAM peer
key all sign the following bytes with SHA-256/ECDSA; signatures are DER:

```
"No-OEM Pixel node image peer link v2" || uint256(11155111) ||
application20 || adapter20 || context32 || nodePoint65 || imagePoint65 ||
peerPoint65 || verifiedBootHash32
```

The node point supplies the adapter subject and stable member ID. The RAM
peer point supplies the session-key hash; a process restart generates a new
hash and requires another finalized Join before peer signing. The verifier
re-encodes the complete Request carried in the proof, checks its context
against `expectedContext`, and checks the peer point against its session hash.
It checks the node/image chains and all three link signatures. The fresh
image alias is deleted in `finally`; no peer or scope private key is persisted.

`PixelProofV1` now rejects v1 and decodes only a bounded `u8 version=2`
envelope: `u16 length || canonical 448-byte Request ABI`, `u16 length ||
peerPoint65`, node and image chains (`u8 count`, repeated `u16 length || DER`),
then three `u16 length || DER` signatures in node, image, peer order. Integers
are big endian; no trailing bytes are allowed. The supervisor implements the
matching encoder. The format remains **provisional** until a real complete
two-chain proof, gas test, and final policy review pass.

## What is implemented

`PixelDerV1` rejects noncanonical lengths and out-of-bounds DER. `PixelX509LeafV1`
extracts the signed leaf TBS, P-256 SPKI, signature and unique Android
extension. `PixelAndroidAttestV1` extracts StrongBox levels, package signer,
challenge, locked posture, boot state and boot hash from that extension.
`PixelP256V1` decodes canonical ECDSA DER and calls the Sepolia RIP-7212
precompile. `PixelAttestationPolicyV1` checks the context-bound fresh image
certificate fields and all three link signatures **after** chain authentication.
`PixelRequestV2` checks the complete Request/context/peer-key binding.
`PixelX509CaV1`, `PixelRsaSha256V1`, `PixelP384V1`, and `PixelIssuerCacheV1`
verify and cache issuer tiers against immutable reviewed Google root DER
hashes. `PixelEvidenceVerifierV1` checks both leaf signatures against cached
P-256 issuers, all four proof-chain certificate hashes, leaf revocation and
the fresh context policy. The cache splits RSA and P-384 registration into
separate transactions. The unchanged historical Pixel chain parsed and its
RSA and P-384 links verified in local differential tests. The two cache
registration calls used about 1.74 million and 12.41 million gas locally.
The registered issuer became unusable after its serial was revoked.
The root candidates and source are in [GOOGLE-ROOTS.md](GOOGLE-ROOTS.md).
The public Sepolia precompile accepted its valid signature; local Foundry's
EVM did not emulate address `0x100` in that test.

## Required before deployment

Generate fresh evidence on the actual Pixel, verify the final four-certificate
chain profile and one-shot APK signer digest, and run complete valid/tampered
proof tests. Prove stable subject over two distinct process peer keys and
measure `PixelIssuerCacheV1` registration and the complete `DemoV1.execute`
transaction on Sepolia against the gas cap. Review deployment bytecode and
the chosen root hashes, signer, boot digest, cache snapshot and revocation
operator. The cache cannot cryptographically prove absence from Google's
changing HTTPS revocation list; a current official snapshot is an explicit
reviewer input and on-chain revocations only make eligibility stricter.
The locked custom-AVB image must attest SelfSigned state and the exact
reviewed digest. No Pixel eligibility or onboarding claim is valid yet.

## Temporal boot-state limit

The fresh image certificate authenticates the boot state **when StrongBox
generated that key**. The three signatures authenticate possession of the
node, image and process keys at request time. Android attestation does not thereby prove
that the device has not rebooted into different software between those events.
Even a context containing an unpredictable recent block hash would bound the
age of key generation only; it would not close that gap. The current DemoV1
request nonce and expiry can be chosen ahead of time, so they are not an
independent freshness challenge either. Deleting the fresh key alias is an
honest-client behavior, not an on-chain property.

Therefore this verifier is a candidate for **context-bound attestation of
boot state at key generation**, not a proof of uninterrupted approved boot at
`DemoV1.execute`. The honest app limits `validUntil` to the next 60 seconds
and deletes the disposable key in `finally`; this narrows but does not erase
the asynchronous interval before transaction inclusion.

The persistent `img_*` key remains only the stable hardware subject. Its
alias includes vbmeta digest, lock state and boot state, but that is not a
KeyMint use restriction. A later hostile image may be able to use that old
hardware key under the same AVB key. It cannot use the previous process's RAM
peer private key after reboot under the stated process-memory and no-exfiltration
assumptions. A receiver checks a fresh transcript signature against the exact
peer point in finalized `memberSessionKeyHash`; no new hardware quote is
required for each peer decision. A process restart loses both the peer key and
scope seeds, so it cannot sign until a new Join and authorized seed recovery.
Whether an old `img_*` key can sign after a different vbmeta remains an
unmeasured Pixel 6a negative control, not a claimed exploit.

## Unlocked Join/Claim rehearsal

The phone's `PixelAdmissionFlow` is entered by launching `MainActivity` with
`admission_mode=prepare` and an owner address, member signer address, current
DemoV1 owner nonce, and `admission_action=0` (Join) or `1` (Claim). It obtains
the adapter from a finalized category proof, then starts the 60-second clock,
mints the fresh attestation, and writes a public-only JSON export under the
app's external files directory. The on-screen status shows the exact path.
The corresponding launch shape is:

```sh
adb shell am start -n com.edgetee.supervisor/.MainActivity \
  --es admission_mode prepare \
  --es admission_owner 0xOWNER_ADDRESS \
  --es admission_signer 0xMEMBER_SIGNER_ADDRESS \
  --es admission_nonce 0 \
  --ei admission_action 0
```

Pull the shown `pixel-admission-v2-<context>.json` path promptly. The owner
wallet signs the exported 32-byte `context` as an EIP-191 message with the
specified member signer and sends `DemoV1.execute` from `admission_owner`.
`pixel/tools/build_admission_calldata.py` checks the export, signature,
deadline, session key hash, and complete Request context before emitting
unsigned calldata. The contract repeats the signature and proof checks.
The owner nonce must equal `DemoV1.nonces(owner)` when the transaction lands.
The deployed application must be enabled and unpaused; at present it is not.
For the first real Pixel Join and Claim, the selected owner and transaction
sender is `0x694F0eC048A40DF1e377ef828e04Fa9b8dDaddB3`. The host admission
and calldata CLIs reject another owner for these two actions. The coordinator
holds that wallet key and must sign/send within the fresh 60-second proof
window; an exact Request and transaction cannot be prepared before the phone
generates the proof.

After finality, launch `MainActivity` with `--es admission_mode confirm`.
Only a finalized membership proof with the current process peer hash enables
peer signing. A process restart changes that hash and requires a new Join.
The proof expires within 60 seconds, so a human-paced pull/sign/send sequence
is only a protocol inspection path; live submission needs a low-latency owner
relay. Do not store wallet secrets on the Pixel or include them in the paper
image.

For the timed transaction path, `pixel/tools/run_admission.py` gets the current
owner nonce, asks the phone's loopback service for a fresh proof, signs the
context with the host member key, checks the export, and broadcasts from the
host owner wallet before expiry. It requires a reviewed `--gas-limit` and
stores the phone export, calldata and transaction hash under `--out`. The
private keys are read only from the named host environment variables
`NO_OEM_OWNER_KEY` and optionally `NO_OEM_MEMBER_KEY`; neither goes to the
phone or the saved record. It waits for a successful canonical receipt at a
finalized block. For Bootstrap it then confirms the exact exported scope and
context into RAM custody and records that result. This route has not submitted
a live transaction.

Bootstrap and Receipt use the same `admission_mode=prepare` launch with
`--ei admission_action 2` or `3` and `--es admission_scope 0x<32-byte scope>`.
The scope is either the Pixel category or all zeroes for overall. The phone
derives custody/application keys from a RAM-only seed, signs the exact
DemoV1 possession context, and exports `group_signature` and `app_signature`
with the v2 proof. The host calldata builder checks those fields and encodes
them into `execute`. Bootstrap generates a new seed; after its transaction is
finalized, `run_admission.py` calls `bootstrap_confirm` with the scope and
exported context. The phone compares derived points to finalized
commitments before retaining the seed for signing. Receipt uses only a seed
accepted through the peer transfer path and its recorded envelope digest.

## Peer byte relay

`PeerTransportService` listens only on phone loopback port 18741. With an
authorized USB relay, run `adb forward tcp:18741 tcp:18741` and pass one JSON
request to `pixel/tools/peer_relay.py REQUEST.json --out RESPONSE.json`.
The relay accepts no plaintext seed, arbitrary private-key signing command,
or caller-supplied policy verdict. Operations are:

- `peer/prepare`: returns `session_id` (opaque 32-byte local handle),
  `challenge` (32 bytes), `ephemeral` (P-256 raw65), and admitted `member`.
- `peer/propose`: takes `session_id`, canonical `transcript` (520 bytes), and
  `peer_public_key` (33/65 bytes). It returns `transcript_hash` and the local
  `signature`. The handle must identify the challenge in the transcript.
- `peer/accept`: takes `session_id`, `transcript`, `peer_public_key`, and
  `peer_signature`. It returns `transcript_hash`, the local transcript
  `signature`, and `acceptance_signature` over the exact sender signature.
- `scope/transfer`: takes the accepted `transcript` and recipient
  `acceptance_signature`. The donor uses its process-held proposal signature
  and peer key, rechecks policy and commitments, consumes its challenge, and
  returns the 60-byte `envelope`, its SHA-256 `digest`, and a low-S raw P-256
  `parcel_signature` over the 126-byte exact-parcel receipt preimage. An exact
  duplicate returns the same cached public tuple without releasing again.
- `scope/receive`: takes `transcript`, `envelope`, and `parcel_signature`;
  it verifies the admitted donor's parcel signature against the retained
  recipient acceptance before decrypting. It rechecks current
  sender/recipient policy, transcript expiry, and finalized scope commitments
  immediately before RAM import, then returns `envelope_digest` (SHA-256).
  The accepted session also has a process-local monotonic deadline capped at
  two minutes, so setting the wall clock back cannot extend it. An exact
  duplicate returns the cached digest without importing again; changed bytes
  fail. The action-3 builder uses this process-held digest.

The short operation names (`prepare`, `propose`, `accept`, `release`, `receive`)
remain aliases. The `session_id` is a local handle; it is not serialized into
the unchanged 520-byte transcript. No request supplies `local_member` or a
policy verdict; the measured process reads those from current admission.

Every binary input/output in this JSON is `0x`-prefixed hex. The host constructs
the shared unchanged transcript and routes responses between peers. The sender
must first have a finalized Join and a retained scope seed; the recipient must
have a finalized Join. A process restart drops all peer sessions and seeds.
The loopback service is an implementation path, not live peer evidence yet.
