# Recompute paper numbers from repository data

Standard-library scripts, run from anywhere with `python3 -I`. They were
written on 2026-12-10 for this release from the paper audit's inline
recomputations; the audit itself saved no scripts.

| Script | Input | Paper claim | Output today |
| --- | --- | --- | --- |
| `light_client.py` | `attestation-browsers/silabs-finality/evidence/run/summary.json`, `data/silabs/finality/{consensus-final-image,bls-hardware}.json` | §7.1 and App. G: 113,800 B flash, 231,828 B static, 10,740 B stack, 512-key committee in about 27 s, finality in about 1.4 s, 38 MHz, rotation updates 28.7 s, "well under 1%" | bootstrap 27,326 ms; rotations 28,705 / 28,707 ms; finality 1,386 ms; 49,152 = 512 x 96 committee bytes; duty cycle 0.39% (28.707 s per 27.3 h + 1.386 s per 6.4 min) |
| `run_facts.py` | `data/run/live-v4-20260924.json`, `data/run/live-v4-chain-archive-20260924.json`, `data/run/*-measured-pins-v4.json` | §7.1 (full): application, run id, blocks 11,772,460-11,775,234, claim gas and its share of the block gas limit, admitted pins | gas 387,669 / 1,043,234 / 3,471,639 = 0.65% / 1.74% / 5.79% of 60,000,000; pins as in the text |
| `ai_usage.py` | `ai-usage/usage.json` | App. I: 36.9M output tokens (9.1M writing, 27.8M evidence), 3,037 prompts, tone 6% / 19% / 9%, asks 6% / 5%, writing vs evidence 8% vs 5% shouting and 12% vs 3% brainstorming | all reproduce; the tone labels sum to 3,039 and the ask labels to 3,038, not 3,037 |
| `../../pixel/mee/bench2/summarize.py` | `results.csv` (external, see `data/index.json` `external_pending_archive`) | §7.1 (full) MEE paragraph; see `pixel/mee/README.md` | regenerates `data/pixel/mee-bench2/2026-12-10-pixel6a/summary.csv` byte for byte |

Other paper numbers are recomputed by the existing checkers: the page checks
(`attestation-browsers/verify_all.py`), `tools/verify_data.py`,
`tools/verify.py`, `tools/verify_sgx_quote.py` and the iOS replays under
`data/ios/`.
