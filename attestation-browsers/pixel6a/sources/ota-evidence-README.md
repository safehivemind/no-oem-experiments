# Evidence, 2026-08-31

Captured from Pixel 6a `<pixel-6a-A>` (bluejay), GrapheneOS 2026081300.

| file | what it shows |
| --- | --- |
| `sideload_v3_unlocked.log` | first OTA install, bootloader unlocked — `exit=0` |
| `sideload_v4_locked.log` | second OTA install with `locked=1 bootstate=yellow` — `exit=0` |
| `locked_before.txt` | locked device before the v4 update: `v3-ota-no-flash`, slot `_b`, `7862363d…` |
| `locked_after.txt` | locked device after: `v4-locked-ota`, slot `_a`, `485bd440…`, marker unchanged |
| `shot_before.png` | phone screen, unlocked/orange, running v3 |
| `shot_locked_before.png` | phone screen, `LOCKED=1` / yellow — and GrapheneOS's updater failing to verify its own package |
| `shot_locked_after.png` | phone screen after the locked OTA: `v4-locked-ota`, slot `_a` |

The `nowipe marker` line is the no-wipe proof: `edgetee-nowipe-locked-1788200668` was written to
`/data` before the update and is byte-identical after it.

On-chain authorization (Base Sepolia, `AndroidKeyAttestationVerifier`
`0x78c8c36EbAC7E2c46aF788558141d050Fb823bE8`):

- v3 `7862363d…` — tx `0x2a26f2abe46939950876c6df6e86ea9037656a18506a31ae2c3b954e43a273d2`, block 46214782
- v4 `485bd440…` — tx `0x676e2552494800013f4d2da14576611b486e192edb99ebbfaa74aa5ac695c4e3`, block 46215667

Both authorized *before* the corresponding package was installed. v2 `dae68ae8…` was installed
by fastboot and is deliberately left off the allowlist.

**Read the allowlist for what it is.** The deployed verifier's `_verifyChain` and
`_challengeMatchesLeaf` are stubbed to `return true`, and the boot hash it tests comes from the
caller-supplied struct. The contract is therefore an authoritative record of *which builds are
legitimate*; it cannot yet verify that a device is running one. Closing that gap is on-chain
P-256/RSA chain verification.
