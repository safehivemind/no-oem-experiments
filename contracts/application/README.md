# Fresh application contract candidate

This adapts the historical Base Sepolia Mac/dstack application for a proposed
fresh L1 dstack/Pixel/SiLabs deployment. It is **deployed paused with no categories; device integration is pending**.
The previously deployed `../TEEBridge.sol` has a different member model and
remains archival; this application is the selected single admission
authority. `../AppRegistry.sol` can separately authorize Pixel workload code;
it does not replace membership or application state.

`DemoV1.sol` has an owner-controlled, initially paused category registry. Each
category pins an immutable adapter's runtime code hash and policy digest. Every
member action requires a bounded request, its member signature, and an adapter
proof bound to the exact request context. The public one-time claim transfers one
finite demo ERC-20 credit and mints a non-transferable ERC-721 receipt. The
member/token ID is derived from category and the adapter's authenticated
subject; it is **not a physical-device uniqueness proof**. The receipt's JSON
data URI includes name, description, category/member IDs and a small inline SVG
image, but does not assert current eligibility.

`memberSessionKeyHash(memberId)` stores the latest session-key commitment from a
successful adapter-verified action, including renewal. It can be checked with a
finalized storage proof when binding a peer session to a member. The adapter and
attested code must validate that `sessionKeyHash` commits to the peer's actual
retained session key; this contract cannot infer that from an arbitrary request
field. A failed action leaves the previous commitment unchanged.

For each category or overall scope, the first eligible holder atomically commits
two **distinct** P-256 public keys: a custody/transfer key and an application
signing key. It proves possession of both. Later recipients prove possession of
both under the unchanged commitments and record a ciphertext digest. Keys are
single-winner and cannot rotate or reset in this first-run contract. Epoch is
fixed to 1; total key loss needs a new deployment. The contract does not store
secrets or implement authenticated encrypted delivery. `isActive` reports
registry eligibility (policy enabled, member not revoked, adapter code intact),
not a fresh attestation; `lastChecked` is observation metadata. Peer actions
must separately validate current evidence, signed challenges, chain view and
recipient-bound transfer.

The application key signs only the graffiti digest: SHA-256 of ASCII
`No-OEM Graffiti v1`, 32-byte big-endian chain ID, 20-byte contract address,
32-byte scope, 8-byte big-endian epoch, and SHA-256 of the exact raw message.
Its bootstrap/receipt possession message is the valid raw graffiti
`No-OEM Graffiti: key possession ` followed by 64 lowercase hex characters of
the request context hash. The custody key signs the context hash directly.
`provideBug` verifies either registered application scope key's P-256 signature
before checking the raw `No-OEM Graffiti: ` prefix. A valid signature on any
unprefixed raw bytes emits one canary event per scope/epoch/message, even after
the category is later disabled. It proves a signature exists, not when it was
made. Honest signers should output low-S signatures; the detector also accepts
mathematically valid high-S twins.

The request context is `keccak256(abi.encode("NO_OEM_APPLICATION_V1", chainId,
contractAddress, Request))`. `Request` adds `uint64 epoch` immediately after
`scope` and `appKeyX/appKeyY` after `envelopeDigest`; `execute` adds the fifth
`appSignature` argument. `IAdmissionV1.verify(expectedContext, proof)` is
unchanged. The unit-test adapter is synthetic and establishes only this state
machine, not hardware attestation or a live three-device run. The independent
ABI/digest vector is in `fixtures/application-v1.json`.

## Provenance and dependencies

Copied from the sibling `interop-repo` working tree, with source SHA-256 values:

| Original | SHA-256 | Local change |
| --- | --- | --- |
| `contracts/demo/DemoV1.sol` | `8daea8a1b6eb4160197ac584d554a622a7e18f2d71abdf2712cfb8609c8c5213` | Local imports and fresh application/key/canary adaptation |
| `contracts/demo/DemoAssetsV1.sol` | `3d8cde54cd574851666ac288613a74f1516fc713312298a5ba6899f0550fd86a` | Local imports, names and SVG metadata |
| `contracts/demo/IAdmissionV1.sol` | `7095429dd5ca5de2ff2db66c35b8c15c622c21e0298489dc91979650ab57aa72` | Unchanged |

`vendor/openzeppelin-contracts-4.9.6/` is the exact 16-file dependency closure
used by this application, copied with its license and `PIN.md`. Solidity
0.8.21 is selected by the root Foundry config. The adapted tests use the
vendored forge-std closure and install a test-only P-256 verifier at `0x100`.
The native RIP-7212 verifier at that address was checked separately on Sepolia;
the local tests are not a fresh deployment or gas validation.

Run the focused tests with the repository's vendored dependencies:

```sh
FOUNDRY_FUZZ_RUNS=16 FOUNDRY_INVARIANT_RUNS=4 FOUNDRY_INVARIANT_DEPTH=8 \
  forge test --match-path 'tests/application/DemoV1.t.sol'
```

The original `DemoV1.t.sol` SHA-256 is
`18b6ebe7f2c9167387b489ea1918dfbbff222ea743f9619cbfed88d90310bc8c`;
the current test extends that baseline. Its test-only P-256 verifier has
original SHA-256
`c41fdba04fd32da215386b980456ab17d570226f9d63160e701e1027db9f8040`.
