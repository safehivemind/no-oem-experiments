# Build inputs and recorded checks

## Selected V4 run

The selected dstack V3, Pixel V4 and Silicon Labs V2 measurements are pinned in
`config/dstack_measurement_v3.json`, `config/experiment.json` and the measured
admission records under `data/run/`. These establish which identities were
accepted and which authored artifacts were selected. The repository does not
yet provide a complete independent source-to-running-binary reconciliation for
all three participants; `tools/verify.py` reports
`builds.measured_binary_reconciliation` as MISSING. Do not treat the older
build checks below as that result.

## The SiMG301 image rebuilds to the admitted ARoT when the SDK sits at the author's path

The Silicon Labs pin is the only one of the three with a recorded rebuild.
On 2026-12-10, `silabs/rpc-client/build.sh` from a fresh copy of this tree, with
SDK 2025.6.3, SLC 5.11 and ARM GCC 12.2.rel1, produced an unsigned S37
(762,192 bytes, SHA-256
`297f4be381124110f3274ed98a7ce52b8aca85ad0bd26df23e0a597fe596026c`,
byte-identical to the unsigned output of the author's 2026-09-23 build). With
the two ApplicationProperties fields that `commander convert --secureboot`
writes filled in, its ARoT is the admitted
`dedb3511e0736a81277cec03530735d6eb07fd119a465b4da1762cd0da1ea2af`. The ARoT is
SHA-256 from the flash base to `signatureLocation`, so it excludes the 64-byte
signature, and a signature by any key leaves it unchanged.

That rebuild ran on the author's machine with the SDK at the same absolute path
as the 2026-09-23 build. The image embeds that path: 26 SDK source file names
used by assertions appear in flash as absolute paths (a 76-byte SDK prefix), so
an SDK installed elsewhere changes the bytes and the ARoT. The path is not
published here; a reviewer rebuild elsewhere is expected to fail the ARoT
comparison and has not been tried. `build.sh` also writes slc's user
configuration (`slc configuration`, `slc signature trust`) outside the tree.

```sh
SILABS_SDK=… ARM_GCC_DIR=… silabs/rpc-client/build.sh
python3 tools/verify.py --silabs-unsigned \
  --silabs-image silabs/rpc-client/build/generated/build/debug/rpc_client.s37 \
  --silabs-elf   silabs/rpc-client/build/generated/build/debug/rpc_client.out
```

`tools/check_silabs_custody.py` takes the same inputs as `--image`, `--unsigned`
and `--elf`. `tools/verify.py` reports `builds.silabs.custody_source` (the PSA
attributes of the scope keys in `scope_custody_v1.c`, always run) and
`builds.silabs.admitted_image` (PASS when a supplied image has the admitted ARoT
and the scope-key slot tables, MISSING when none is supplied; `--silabs-elf`
adds a byte comparison of the ELF and its `scope_custody_v1_*` symbols, which
needs arm-none-eabi binutils). The author's signed image from 2026-09-23
(762,386 bytes, SHA-256
`53db29ce0519f67a25d1974389e3e41606052c03cc0634b3100854a3787aacdd`) is listed
under `external_pending_archive` in `data/index.json`; it passes, with and
without the ELF of the same build (that ELF is not archived; its debug
information carries further build-host paths). The check covers image bytes. The link from these bytes to the board in the run
is the ARoT in the board's attestation token. `builds.measured_binary_reconciliation`
stays MISSING because the Pixel and dstack measurements are not rebuilt.

## Earlier author build checks

This section indexes authored build and test records from earlier stages, not a claim that a reviewer
reproduced a measured binary. Source and supplied artifact hashes establish input
integrity; build logs record what the author ran; an independently matching build
requires its own result. None of the checks below proves that the fresh dstack,
Pixel or Silicon Labs participant ran the resulting bytes.

| Area | Recorded local result | Reviewer path and limit |
| --- | --- | --- |
| Contracts | Foundry/solc 0.8.21 compiled the four initial contracts. The deployed TEEBridge and AppRegistry runtime bytes and owner were checked after deployment. | `contracts/`, `config/deployments/`, `tools/verify.py`; its offline mode compares supplied source/bytecode hashes but does not compile. |
| Pixel supervisor | A disposable-key APK built; after the initial extraction, 13 retained JVM checks passed. Later local Pixel work records an unsigned APK match in two local builds and a separate ARM64 JNI/test APK; that ongoing platform work is not included in this cleanup commit. | `pixel/build_apk.sh`, `pixel/ota/`, [Pixel source guide](../pixel/README.md). Signing changes APK bytes; final measured-image and fresh-attestation evidence remain pending. |
| Silicon Labs RPC firmware | Extracted project generated/linked and 6 native protocol checks passed. | `silabs/rpc-client/`; a fixture build is not a fresh flashed-chip run. |
| Silicon Labs finality prototype | Extracted firmware linked against external blst 0.3.16; 40 native checks passed on public Sepolia fixtures and an ASan/UBSan test rejected 50,000 malformed messages without state mutation. | `silabs/light-client/`, `fixtures/sepolia/`, `tools/test_consensus.sh` (clones blst v0.3.16 into `.local/`, requires commit `e7f90de551e8df682f3cc99067d204d8b90d27ad` and a clean tree; needs git, a C compiler, OpenSSL `libcrypto` headers and network for the first clone); last run log in `silabs/light-client/evidence/consensus-blst-v0.3.16/`; this is separate from registry storage authorization. |
| Pixel policy engine | The included wrapper built QuickJS-ng to WASM using external upstream source. | `pixel/loader/tools/build_engine.sh`; the output must be matched to the selected image before claiming code identity. |
| dstack CVM | The extracted service passed a syntax check. | `dstack/`; a fresh measured launch and independent image/configuration check are pending. |

The repository-layout and data-intake pass also ran 19 shared reviewer/data/release
tests, the chip fixture tests above, and a fresh read-only contract check. The
three-party result remained **INCOMPLETE**, and selected historical-data replay
was **PARTIAL**. These dated counts are provenance for that pass, not current test
coverage or a final run verdict. Captured Mach-O binaries in the historical
corpus are hashed/parsed for code-page checks; they are not executed.

For optional rebuilds, [DEPENDENCIES.md](DEPENDENCIES.md) lists external inputs.
The source entry points are `silabs/rpc-client/build.sh`,
`silabs/light-client/build.sh`, `pixel/loader/tools/build_engine.sh`, and
`pixel/build_apk.sh`; the consensus fixture wrapper is `tools/test_consensus.sh`.
The Pixel engine output must be copied into `pixel/supervisor/assets/engine.wasm`
before its APK build. Pixel APK signing needs a local signing environment. None
of these build steps is required for the default offline reviewer check. Do not
describe a signed APK/OTA or firmware as reproducible until its exact inputs,
output digest, measured identity and independent comparison are recorded.
