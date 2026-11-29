# No-OEM exact-slot proof gate

This host Rust library pins Helios revision
`89ac422fdf989ac9637bfa646f258316c06fb17d`. Given a **trusted finalized
execution state root**, it verifies an EIP-1186 account proof and all its
storage proofs, then checks the exact contract address, runtime code hash,
slot count, slot keys and values. This is the account/storage half of the
Pixel light-client gate. It does not obtain or authenticate a consensus root,
check checkpoint age or run on Android yet.

The fixture in `testdata/proof.json` is copied from Helios
`tests/testdata/rpc/proof.json` at the pinned revision (MIT license, SHA-256
`89fcac6cd3284c12bf509fc6e97780e1f5d73a6796cb74e6c4cc8b2bd0b287ed`).
Its matching state root is from Helios `tests/testdata/rpc/block.json`.
It is an Ethereum proof fixture for host correctness, not a Sepolia or
finality fixture. The tests reject wrong root, account, code hash, missing,
wrong, duplicate and extra slots, and altered proof/value.
`testdata/sepolia_app_registry.json` is a separate, RPC-supplied proof of the
deployed Sepolia AppRegistry at block `0xb37491` and state root
`0xa67013e5e0f9b9bcfa1847892934fa29ef8a3e0d26e4d0cf2c9335c35196aa4c`.
The fixture test authenticates its exact three storage values against that
recorded root and confirms the empty app/module policy. The TEEBridge fixture
at the same block/root checks owner, empty verifier/code allowlists and an
absent member's code ID, verifier and registration time. The RPC's finalized
label is **not** consensus proof. The capture script can refresh either fixture,
but the final Pixel run must authenticate a fresh finalized root itself.

Run after fetching the pinned Cargo dependencies:

```sh
cargo test --locked --manifest-path pixel/light-client/proof-gate/Cargo.toml
```

An ARM64 Android `cargo check --target aarch64-linux-android` passed with
Rust 1.99.0-nightly and Android NDK 27.2.12479018 on 2026-09-22. This checks
target compatibility; it does not link a JNI library or run on the phone.

The next gate is to feed the state root from an Android Helios instance that
starts from a baked, age-limited Sepolia checkpoint, verifies consensus to a
finalized execution block, and obtains proofs at that block hash. Only then
may the measured supervisor use this result for a locked-device signature.

`examples/replay_consensus.rs` is a separate offline reviewer bridge. Its
input JSON has exactly `bootstrap`, `updates` (ordered array), and `finality`,
each holding the raw Beacon API `{ "version": ..., "data": ... }` response.
Invoke it with the capture path, independently selected checkpoint beacon
root, observation Unix time, and expected finalized execution block number,
block hash and state root. It uses pinned Helios bootstrap/update/finality
verification, Sepolia fork settings, a 14-day checkpoint age bound and a
30-minute finalized target freshness bound. The printed PASS means those
captured consensus objects authenticate the selected finalized execution
header relative to the **selected checkpoint**. The checkpoint provenance,
observation time and target pins remain external trust inputs; the example
does not establish a live Pixel result or link itself to a run.

The test-only Sepolia Fulu capture in `testdata/sepolia_consensus_20260923.json`
contains raw Beacon API wrappers obtained on 2026-09-23 from the public
`lodestar-sepolia.chainsafe.io` bootstrap and finality endpoints. The selected
checkpoint `0x0da4347ed32be19f24bfda8515fca56df08218b2da679a7a7e2b630fca70b80c`
was recorded from two checkpoint services on 2026-09-22 in
`docs/PIXEL-BUILD-AND-REHEARSAL.md`. Bootstrap and finality raw-response
SHA-256 values are respectively
`a52ab4acfdc374890e2a12087d4838db4cdfce1d6c4a285db08583f38b80aead`
and `2902a815ec69487132329f870dec35d8f1e5876ee3e3a6594df09b86f60d94df`.
The combined 59,509-byte fixture SHA-256 is
`c007b6e1a3a6869bf6dc31e5b9fa950db74daa028c3e8d07e5d4adfa78089c58`.
Observation time `1790205529` and target block `11768012` are fixture inputs;
the tests exercise genuine Sepolia bootstrap and sync-committee finality
signature verification plus wrong-pin, mutated-signature, branch, freshness
and wrapper rejections. Bootstrap and finality are in the same sync-committee
period, so this fixture has `updates: []` and does not exercise a committee
transition. This public capture is not evidence from the final Pixel run.

For a final run, capture the raw bootstrap at a separately pinned recent
checkpoint, every ordered light-client update needed to reach the target, and
the finality update contemporaneously with the run. Also capture EIP-1186
account/storage proofs for the **same authenticated finalized execution block
hash and state root**, plus the phone decision's exact block binding. A later
Beacon API `finality_update` response may have advanced and cannot be assumed
to reconstruct the older run. `run.pixel_consensus` remains MISSING until the
selected capture, checkpoint provenance, proofs and measured decision are
bound together by the reviewer.
