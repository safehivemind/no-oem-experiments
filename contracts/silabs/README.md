# Silicon Labs admission adapter (candidate for fresh Sepolia)

`SilabsVerifier.sol` is the Silicon Labs lane's strict evidence parser. Its
`IVerifier` entry point is historical and is not the fresh-run authority. It implements `IVerifier`
and returns the P-256 attestation key from the SE leaf as `pubkey`, the signed
`ARoT` application hash as `codeId`, and the signed token nonce and lifecycle in
`userData`.
`SilabsAdmissionV1.sol` is the candidate adapter for the deployed `DemoV1`
application at `0x6aA1136a52EC5f556834e35Bf8B558a53a0581a4` (a constructor
argument). It accepts calls only from its immutable application address and requires the signed token nonce
to equal that application's 32-byte request context. Its root fingerprint,
lifecycle allowance, and exact ARoT firmware measurement are fixed in the
constructor; policy changes require a new adapter deployment. The constructor
accepts only an exact lifecycle in PSA's SECURED `0x30xx` band and rejects the
board's former `0x4001` debug lifecycle. It returns the hash of the certified
SE public key as the subject. A 2026-09-23 locked-board rehearsal IAT with
`0x3001` passes under matching context and ARoT; a captured `0x4001` token
fails. The adapter has not been deployed or added to `DemoV1`.
The code-signing key is a different, owner-provisioned secure-boot key and is not
an admission reference value. The new adapter pins the exact `ARoT` expected
for the selected measured firmware.

`SilabsPolicyReaderV1.sol` is never deployed. The chip sends its creation
code to the pinned TLS RPC as a `to`-less `eth_call`, and the constructor
returns one fixed 47-word view of `DemoV1` at the named block: chain ID, block
number and time, application codehash, paused flag, both members and their
categories, and the scope and overall key commitments.
`silabs/rpc-client/gen_policy_reader.py` embeds these bytes in
`fw/policy_reader.h`, and `--check` detects a stale header.

Proof ABI: `abi.encode(bytes leafDER, bytes batchDER, bytes factoryDER,
bytes rootDER, bytes eatPayloadCBOR, bytes coseSignatureRS)`. The protected COSE
header is fixed to `{1: -7}` (ES256); the contract reconstructs the
`Sig_structure` before checking the token signature. It computes the root DER
fingerprint itself, checks each certificate signature, derives the SE public key
from the leaf, and parses `-75006` and `-75008` from the signed CBOR payload.
A token without `ARoT` is rejected. Claim `-75002` supplies the signed lifecycle;
the adapter pins one exact `0x30xx` value. The board reported `0x4001` with debug
unlocked and `0x3001` after applying the standard debug lock. Device erase
remains enabled; erasing would unlock the debug port and wipe the flash. The
proof builder only serializes raw inputs; it is not a trusted admission service.

This is a candidate, not a full PKIX verifier. It does not check certificate
validity dates, the Silicon Labs CRL, or key-usage/CA extensions. `DemoV1`
computes a request context and checks the owner, nonce, expiry, category,
member signature, and adapter result at `execute()`. The chip's new Join/Claim
path first verifies the member signature and binds that request to a
device-generated session public key; raw-context attestation is disabled in
the rehearsal image. The captured Join used synthetic category and owner data
while the application was paused, so it is not a live on-chain enrollment.

Focused check:

```sh
FOUNDRY_TEST=tests/silabs forge test --match-path 'tests/silabs/SilabsVerifier.t.sol' -vv
```

The tests install a Solidity P-256 verifier at address `0x100` because local
Foundry does not provide the chain precompile. Ethereum's Fusaka EIP-7951 uses
the same address and input/output interface at 6900 gas per call. A Sepolia
transaction/gas rehearsal against the final adapter and final proof remains
required before authorization.
