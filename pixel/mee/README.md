# Software memory-encryption engine (MEE) and its Pixel 6a benchmark

`mee.c`/`mee.h` implement a userspace memory-encryption engine: each block is
encrypted with AES-128-CTR and carries a 16-byte AES-CMAC tag, and a counter
tree of 64-bit versions, MAC'd per node, detects tampering and replay. The
trusted state is the two keys and the root counters. `crypto.c` has a software
AES and an ARMv8 AES-instruction path; `test_mee.c` is the adversary self-test
(tamper, replay, round-trip). These files are copied unchanged from the
authors' workspace (`pixel-attest/loader/mee/`, commit `d5a5ec4`). The June
2026 in-kernel driver and harness are not included.

`bench2/` is the benchmark (see its README for flags and method). Build with
`make` on Linux or `make android NDK=...` for the phone; summaries come from
`python3 -I bench2/summarize.py OUT/results.csv`.

## The recorded run: 2026-12-10 on a stock Pixel 6a

Output is in `../../data/pixel/mee-bench2/2026-12-10-pixel6a/`; provenance and
hashes are in the `data/index.json` entries for that directory.

- Device: Pixel 6a (bluejay), stock Android 16 user build `CP1A.260305.018`.
  Big core cpu7 is a Cortex-X1, little core cpu0 a Cortex-A55; governor `sched_pixel`.
- Geometry: one arity-8 tree per configuration at the minimum height covering
  the region (H <= 6, so 64 MiB with 64-byte blocks is skipped), plus a
  fixed-working-set depth sweep at 256 KiB / 1 KiB, H = 3..6.
- Compared work per access: full MEE access against `plain` (block copy),
  `memcpy`, `ctr_only` and `cmac_only`; sequential and random patterns, read
  and write, ARMv8 AES instructions, 10 repetitions; one software-AES reference.
- The self-test passed 10056/0 and the log ends `sweep complete`.

Random-read medians on the Cortex-X1, from `summary.csv`:

| Region / block / height | MEE MB/s | memcpy MB/s | MEE latency / memcpy |
| --- | ---: | ---: | ---: |
| 8 KiB / 1 KiB / 1 | 1,082 | 58,995 | 54.5x |
| 64 MiB / 1 KiB / 6 | 635 | 4,572 | 7.2x |
| 64 MiB / 4 KiB / 5 | 914 | 7,575 | 8.3x |
| 4 MiB / 64 B / 6 | 107 | 5,950 | 55.5x |

On the Cortex-A55 the 64 MiB / 1 KiB / H=6 random read is 203 MB/s (3.6x).
Software AES at 8 KiB / 1 KiB / H=1 reads at 57 MB/s.

## What it does not show

Keys, roots and plaintext sit in ordinary process RAM, so the run measures the
cost of the primitive, with no hardware isolation and no resistance to
physical attack. Timings are warm steady state; cache misses and DRAM traffic
are not measured. It is one run on one phone, in userspace. The paper's
earlier figures (about 1.1 GB/s userspace and 47 MB/s from the in-kernel
driver, June 2026, on a different Pixel 6a) were printed to a terminal and
have no saved output; this run does not reproduce the in-kernel figure.
