# A second image signed with the same boot key opened and exported the first image's persistent SE-wrapped keys

On 2026-12-10 (20:42–20:46 UTC) a SiMG301M104LIL on a BRD2719A kit (J-Link
440360992, device EUI `20a716fffeb31dae`, the same board as
`data/silabs/identity/`) ran two images signed with its boot key. The writer
imported two 256-bit HMAC keys at IDs 0x7120 and 0x7121 with the
`import_seed` function copied verbatim from
`silabs/rpc-client/fw/scope_custody_v1.c` (persistent, `SL_PSA_KEY_LOCATION_WRAPPED`,
usage `SIGN_MESSAGE|EXPORT`). The reader, a different image with a different
ARoT that links no `psa_import_key`, was then flashed without erasing the
device. It read both keys with the writer's attributes, computed the same HMACs
and exported seeds whose SHA-256 equals the writer's value at import.

| | writer, after import and `commander device reset` | reader, after no-erase flash |
|---|---|---|
| ARoT (SE-signed IAT) | `14e17e1e…5e18` | `e5ef4f72…9c4f` |
| 0x7120 / 0x7121 attributes | lifetime `0x101`, type `0x1100`, 256 bits, usage `0x401`, alg `0x03800009` | same |
| 0x7120 HMAC("custody-test-2026-12-10") | `3819bbed…5e22` | `3819bbed…5e22` |
| 0x7120 SHA-256(export) | `1a4b4ee3…a4bb` (= `seed_sha256` at import) | `1a4b4ee3…a4bb` |
| 0x7121 HMAC | `9b54d060…e612` | `9b54d060…e612` |
| 0x7121 SHA-256(export) | `bada4106…65a4` (= `seed_sha256` at import) | `bada4106…65a4` |

`python3 tools/verify_data.py` (`silabs.custody-test`) verifies both IATs
(ES256) against `data/silabs/identity/se.pem`, checks that the two ARoTs differ
and that the lifecycle claim is `0x4001`, and compares the console lines above,
the NVM3 hashes and the reader's symbol list.

## Files

- `fw/writer/app_process.c`: command `W` destroys 0x7120/0x7121, generates 32
  random bytes per ID, prints their SHA-256 and imports them; `R` reads.
- `fw/reader/app_process.c`: commands `R` and `V` only.
- `fw/common/`: shared read path (`psa_get_key_attributes`, `psa_mac_compute`
  HMAC-SHA256, `psa_export_key` then SHA-256 of the export), `I` prints a PSA
  IAT with a zero nonce, and the slcp template. Both images use the same
  `psa_crypto_config.h` (`SL_PSA_ITS_USER_MAX_FILES` 128) and the NVM3 region
  `0x01385000–0x0138f000`, which is the admitted rpc_client image's region.
  No command prints a seed; the logs hold only hashes and HMACs of fresh random
  test values that were never committed anywhere.
- `build.sh`: generates, builds and signs one variant (SDK 2025.6.3, SLC 5.11,
  ARM GCC 12.2.rel1); paths are relative to the author's workspace, where `../hw`
  holds the SDK, toolchain, Commander and the board's secure-boot key. It never
  flashes.
- `console.py`: resets the board, waits for `READY`, sends command characters.
- `nvmhash.sh`: dumps the NVM3 region to a temporary file, prints its SHA-256
  and non-0xFF count, deletes the dump. The dumps were not kept.
- `logs/`, in run order:
  1. `01` NVM3 before erase.
  2. `02` `commander security erasedevice`, after which NVM3 reads all 0xFF.
  3. `03` writer flashed. Commander mass-erased first, because secure boot had
     failed on the empty flash.
  4. `04a` adapter VCOM set to 115200 without `--store`.
  5. `04` writer `I`, `W`, with its IAT in `04-writer-IW.iat.hex`.
  6. `05` reset, then writer `R`.
  7. `06` reader flashed with no erase option; Commander erased only
     `0x01000000–0x0101FFFF`, and the NVM3 hash is unchanged.
  8. `07` reader `I`, `V`, `R`, with its IAT in `07-reader-IVR.iat.hex`.
  9. `08` final security status.
  10. `09` the author's IAT decode.
  11. `10` the `nm` symbols of both ELFs.
  12. `11` image and ELF hashes.
  13. `verifysign` `commander util verifysign` against the boot public key.

  Commander version 1v24p1b1980. The two 27 KB slc/make build logs are omitted;
  they list SDK source files and add no version beyond the above.

The signed images `custody_writer_signed.s37` (333,098 bytes, SHA-256
`2951cfb330d82be700a0b9f8c5a3b452f02d8716e7ff7f471e76d211e3bc555a`) and
`custody_reader_signed.s37` (322,650 bytes, SHA-256
`f8246265c27320d95b9596b591fa9ab9c41a5d76a43ae6440112f01076968363`) are not in
the repository; `data/index.json` lists them under `external_pending_archive`.

Provenance: copied from the author's test directory on 2026-12-10. Redactions:
the Commander install path in `nvmhash.sh` (now `${SILABS_COMMANDER:-commander}`)
and the home-directory prefix of one `ls` line in `08-final-state.log`. The
board serial and EUI were already published in this repository.

## What this does and does not show

It shows that the wrapping of a persistent PSA key on this part is not bound to
the application: a different image signed with the same boot key opened and
exported keys made with the run firmware's import attributes, after a debugger
reset and a no-erase reflash. It bears on the paper's App. G statement that an
operator holding the boot-signing key could read the Silicon Labs category and
overall keys.

It does not show:
- a no-erase reflash under standard debug lock. This board reports lifecycle
  `0x4001` (debug unlocked); the run board reported `0x3001`. There the
  debug-port route to a new image is Erase Device, which step `02` shows clears
  NVM3. An update path that avoids the erase (a bootloader or in-application
  update) was not tested, and the admitted image has none;
- persistence across power removal; only `commander device reset` was used;
- anything about the run board's own keys, which were erased on 2026-09-27;
- device authentication of the console lines: only the IATs are SE-signed, and
  their nonce is zero, so they bind the ARoT and device but not the time or the
  HMAC values.
