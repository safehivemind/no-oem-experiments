# MEE benchmark v2

Each run pins the current thread to one CPU and benchmarks sequential and
pseudo-random accesses. Sequential runs start at block zero and wrap at the end
of the region. Random runs use a fixed 64-bit LCG seed and select blocks with
replacement from the entire region. Every implementation receives the same
sequence for a given pattern and iteration count.

## Geometry

Each configuration creates one arity-8 tree with a single trusted root.
The region matrix uses the minimum supported height whose capacity
`8^H` covers `region_bytes / block` active blocks. Both access patterns
are confined to that prefix. The engine initializes the entire tree,
including any unused capacity.

| Region | 64 B | 1024 B | 4096 B |
| --- | ---: | ---: | ---: |
| 8 KiB | 3 | 1 | 1 |
| 256 KiB | 4 | 3 | 2 |
| 4 MiB | 6 | 4 | 4 |
| 64 MiB | skipped | 6 | 5 |

The cells give the effective height recorded as `height` in the CSV.
64 MiB with 64-byte blocks requires height 7 and exceeds the engine's
height-6 limit of 262,144 blocks. The fixed-working-set depth comparison
requests heights 2 through 6 at 256 KiB with 1024-byte blocks. Height 2
holds only 64 blocks, so the script logs and skips it. Heights 3 through 6
each access the same first 256 blocks. Height 3 comes from the region matrix.

The largest ciphertext allocation is 256 MiB (`8^6 * 1024` bytes).
The tree allocation also includes block tags and counter-tree metadata.
Each invocation logs active blocks, tree capacity, ciphertext bytes, total
tree DRAM bytes, and the combined size of the two baseline buffers.
The harness rejects configurations with ciphertext allocations of 512 MiB
or more.

## Measurements

| Implementation | Work per access |
| --- | --- |
| `mee` | Full engine access. Reads verify the tree path and data CMAC before CTR decryption. Writes verify old state, encrypt the replacement, and update data and tree authentication. |
| `plain` | Copy one block between an ordinary region-sized buffer and a hot block-sized buffer. Read and write reverse the copy direction. |
| `memcpy` | Copy between two ordinary region-sized buffers at the selected block offset. Read and write reverse the copy direction. |
| `ctr_only` | CTR transform of one block with a block-index IV and pre-expanded key. Reads transform region data into a hot block buffer. Writes transform hot block data into the region. |
| `cmac_only` | CMAC of one region block using precomputed subkeys, with a 16-byte result. Both op labels time the same primitive on separate input buffers. |

The engine's path verification and counter updates are internal and coupled
with authentication. Its public API has no standalone tree operation, so
`tree_only` is omitted.

The timed loop includes index generation, access dispatch and sampling a byte
of the result. The accumulated sample is folded into a volatile checksum after
timing. Both copy baselines call libc through a volatile function pointer so
the compiler must issue the full copy. Each implementation and pattern gets
one untimed warmup of `I` accesses. Timings use `CLOCK_MONOTONIC`.
Throughput counts payload bytes once per access in decimal MB/s.

## Build and run

From this directory, build on a Linux host with `make` and run `./test_mee`.
A short software-mode example for a host allowed to use CPU 0 follows.

```sh
./bench2 --region-bytes 262144 --block 64 --arity 8 --height auto \
    --mode sw --op read --reps 3 --iters 4096 --cpu 0
```

All flags are required. `--region-bytes` is a positive multiple of `--block`,
which is a multiple of 8 up to 4096 bytes for tree alignment and the engine's
fixed block buffers. Use `--arity 8` and `--height auto` for minimum
height. An explicit height from 1 through 6 must cover the active blocks
and satisfy the allocation limit.
`--mode` selects `sw` software AES or `ce` AArch64 AES instructions.
`--op` selects `read` or `write`. `--reps` and `--iters` are positive
counts. `--cpu` names a logical CPU available to the process. Affinity
failure or unavailable CE yields an error. Direct invocation prints CSV
rows without a header.

Build for Android with `make android NDK=/path/to/ndk`. Copy `bench2`,
`test_mee`, and `run.sh` into one executable directory on the device. Run
`sh run.sh OUTPUT_DIR BIG_CPU LITTLE_CPU` there, substituting distinct
logical CPU IDs. The output directory must have unused output filenames.
The script records device facts and binary hashes in `env.txt`, runs the
original software-mode adversary suite into `test_mee.txt`, and saves CSV
and diagnostics in `results.csv` and `run.log`. The matrix and the
fixed-working-set depth comparison each run both operations on both CPUs
in CE mode with 10 reps and at least one sequential pass or 20,000 accesses,
whichever is greater. The software reference is an 8 KiB, 1024-byte,
height-1 read on the big CPU. Geometry rejections are logged and skipped.
Other errors terminate the sweep.

Run `python3 summarize.py OUTPUT_DIR/results.csv` on the host to generate
`summary.csv` and `summary.md` beside the input. The summaries report
median and IQR (75th minus 25th percentile, linear interpolation) for
latency and throughput, alongside the active block count, tree capacity,
and ciphertext allocation. The MEE rows include the ratio of median MEE
latency to median baseline latency, matched on geometry, pattern, op,
mode, CPU and iterations.

## Success criteria and limitations

A successful sweep passes the original suite and each invocation's
round-trip, ciphertext tamper, and old ciphertext/tag replay checks. Replay
leaves the current root and intermediate counters intact. The first and
last active blocks are checked before benchmark rows are written. The log
ends with `sweep complete`, and each completed invocation contributes
100 rows with positive timings.

Keys, roots and plaintext remain in ordinary RAM. The harness measures
software primitive and engine access costs. It provides no hardware isolation.
Region size controls the address range, while actual DRAM traffic depends on
cache capacity, cache reuse, the access pattern and the platform. The harness
uses warm steady-state timings and does not measure cache misses or DRAM
transactions. Baseline timing includes libc call overhead and the checksum
sample, which matter most for small blocks.
