# dstack CVM participant candidate

`agent.create_app(identity, chain_policy, store)` exposes structured admission,
peer, bootstrap, transfer and graffiti endpoints. It accepts a dependency-injected
KMS identity and a chain-policy client. There is no fixed `/proof` endpoint,
arbitrary digest signer, or plaintext scope-seed endpoint. `python -m dstack.agent`
uses the live loader in `dstack/live.py`. `GET /health` reports a fixed startup
stage and reason while the SDK, Base and Sepolia checks retry. Every other route
returns 503 until all checks pass. A successful participant and its RAM-only
scope store are created once per process. Missing config fails closed.

The image must contain `/app/dstack/live-policy.json` (not a host bind mount).
Its exact schema is `schema: 1`, HTTPS `sepolia_rpc` and `base_rpc`, and
0x-prefixed `application`, `application_runtime_keccak`, `owner`, `run_id`,
`kms_root`, `kms_manager`, `kms_manager_runtime_keccak`,
`kms_app_implementation_runtime_keccak`, plus boolean `overall_eligible`.
The first three addresses/hashes come from the fresh Sepolia deployment; the
KMS manager/root and implementation policy are independently reviewed Base
anchors. The run ID is a fresh 32-byte precommitted run label. No app ID,
compose hash or adapter address goes in this image: they arise only after
launch and would make its own measurement circular. The SDK supplies app ID
and compose hash; the finalized DemoV1 category must resolve an adapter whose
immutable getters match them and whose every non-immutable runtime byte matches
the packaged compiler template. The semantic family, policy and category are:

```text
family   0xa9372b482a593d12e2e8f2b5b78641238e2a0f64f863a0b9273e843e8b59cad6
policy   0x173f224dd479af3ae6f1e0729fdabf1139f50458e0b55e8f0d33ea7f18b0fe7d
category 0x81b607d58232295ac16895bd3c93e0bc26e6078de06856e35693be7cc26f2640
```

`family` and `policy` are keccak256 of `NO_OEM_DSTACK_KMS_FAMILY_V1` and
`NO_OEM_DSTACK_KMS_MEASURED_LOCKED_V2`; category is
`keccak256(abi.encode(uint256(1), family, policy))`. This semantic policy
requires a locked KMS app that allows the measured compose on an allowed
device, the reviewed adapter template, and separate evidence that the CVM is
not using a development OS. The runtime checks Base KMS manager code/root,
the app implementation code, zero owner, allowed compose, device restriction,
and the selected device. A separate signed/replayed policy review must show
the complete compose allowlist, image/config measurement, OS state and update
rights before claiming this semantic policy is met. The loader alone does not
prove those historical facts.

This source is a candidate for a new measured image and category. The earlier
V1 CVM and category remain separate. Startup validates the SDK key chain in
local RAM before the Base owner-zero gate so `/health` can expose a GetKey
failure; it cannot serve `/info`, admit members or sign protocol messages until
the full Base and Sepolia gates pass. Health reason codes are fixed values, not
exception text or raw provider responses.

`DstackIdentity.from_sdk(client, expected_app_id, expected_kms_root)` reads the
derived secp256k1 key and two-link signature chain inside the CVM and checks
them against independent pins. `Web3ChainPolicy` is a TLS-RPC trust baseline:
it checks chain ID, finalized block age, application runtime hash, request
context/nonce/category, peer eligibility and custody/application commitments.
For peer transfer, the supplied SEC1 key must match DemoV1's finalized
`memberSessionKeyHash` for an active member at the selected and latest finalized
blocks. Category family fixes its curve/encoding; the transcript signature
and both fresh challenges are checked. This admits new members through the
on-chain registry without a static peer list, under the explicitly trusted
HTTPS RPC. Other platforms still need their own admission adapters to ensure
`sessionKeyHash` actually names a key held by measured code. This is not a
consensus/storage proof. Neither the KMS signature chain nor the contract
adapter proves the compose image from app ID alone.

The contract adapter at `contracts/dstack/DstackAdmissionV1.sol` verifies the
KMS-rooted app/derived-key chain and a fresh signature over DemoV1's exact
`expectedContext`. Its immutable `approvedComposeHash` is a published
**assumption**, not evidence derived from that signature chain. Before enabling
the category, record and replay the dstack manager's allowed compose hashes,
remove the old image, pin runtime/implementation and update rights, and establish
who can alter that KMS policy. The historical Base-Sepolia policy lock shows the
method but is not fresh L1 evidence.

The shared `common/protocol.py` defines a fixed peer transcript with both
challenges and P-256 ephemeral keys. Each side first signs a bounded proposal,
then accepts only after checking the other side's authenticated signature. Seed
release and receipt recheck chain eligibility. A random 32-byte scope seed
derives distinct P-256 custody and application keys; AES-GCM transfers only to
an authenticated recipient session. `/scope/transfer` adds a donor identity
signature over the fixed parcel receipt (the transcript hash, exact encrypted
envelope hash and exact recipient acceptance-signature hash). `/scope/receive`
requires that signature under the admitted donor key before importing the
envelope. The recipient retains the SHA-256 digest of the envelope it actually
imported in process memory; Receipt action 3 signs only when the request's
digest matches it. Exact repeat calls return cached public results without a
second seal or import, including after the transcript expires. A normal
graffiti command accepts a UTF-8 suffix, prepends exact `No-OEM Graffiti: `
and signs scope-specific application
digests for both category and overall keys. `action_signatures` proves custody
and application-key possession for the exact authorized DemoV1 request.

The default `MemoryScopeStore` keeps seeds inside the CVM process only. Restart
loses a sole holder's category seed; recovery requires an eligible surviving
holder and a new authenticated transfer. No disk persistence or private-key
export API is assumed. The two-party local smoke uses fixture KMS keys and a
fixture chain policy; it is not live authorization:

```sh
python3 -m unittest discover -s tests/dstack -p 'test_*.py' -v
FOUNDRY_TEST=tests/dstack forge test --match-path 'tests/dstack/*.t.sol' -vv
```

Build from the repository root with `docker build -f dstack/Dockerfile .` after
packaging `live-policy.json`. The selected image digest, exact compose bytes,
dependency lock, KMS policy evidence, adapter/runtime pins, signed peer captures
and fresh application transaction receipts are still release gates.
