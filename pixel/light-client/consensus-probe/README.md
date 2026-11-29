# Sepolia consensus probe

This host-only probe pins Helios commit
`89ac422fdf989ac9637bfa646f258316c06fb17d`. It takes an explicit,
reviewed Sepolia checkpoint, enables strict checkpoint age, uses an in-memory
database, and never enables runtime checkpoint fallback. It prints a
consensus-verified finalized execution block and state root, enforcing a
30-minute probe freshness bound using the host wall clock. An adversary who
controls that clock can defeat the age check; the final phone and peer protocol
must establish and test a freshness source under its ADB-capable adversary
model. It does **not**
check AppRegistry or TEEBridge state, run on Android, or authorize signing.

Set `NO_OEM_CHECKPOINT`, `NO_OEM_CONSENSUS_RPC`, and `NO_OEM_EXECUTION_RPC`, then
run `cargo run --locked --release` from this directory. Refresh and review the
checkpoint before each run; the 2026-09-22 candidate in
`docs/PIXEL-BUILD-AND-REHEARSAL.md` will age out. Never replace it at runtime
with a fallback or RPC-reported finalized root in the measured phone image.
