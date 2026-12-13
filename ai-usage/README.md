# AI assistance used for this paper

The paper's writing and the experiments in this repository used AI coding
agents (Claude Code and Codex). This directory reports how much, from
the agents' own transcripts, through 2026-09-24. It contains aggregates only:
no prompts, transcripts, session identifiers or machine names.

The full report is [`index.html`](index.html), a single page that works offline.

![Output tokens per week](weekly.svg)

| | writing the paper | evidence and experiments |
|---|--:|--:|
| sessions | 62 | 100 |
| output tokens | 9.1M | 27.8M |
| fresh input tokens | 78.0M | 164.8M |

Across both: 3,037 prompts typed by the author and 1,053 delegated subagent
runs. Cache reads (9.5G tokens) are excluded from every figure, so no context is
counted twice. Two sessions were split between the two scopes, so the session
counts sum to 162 rather than 160.

[`tables.md`](tables.md) breaks the totals down by month, activity, model
family and tool, and counts prompts by task, tone and what was asked for.
[`usage.json`](usage.json) has the same data plus weekly series.

## How it was counted

**Sources.** Every Claude Code transcript (including subagent and workflow
runs) and Codex rollout on the author's three machines, about 55,000 turns.
Claude usage is de-duplicated by message id. Codex usage is the per-turn
difference of its cumulative token counter.

**Scope.** A regular expression over each transcript (paper paths, the
artifact repository, chip and platform names) selected 631 candidate sessions.
Language-model agents labelled each one as writing the paper, producing its
evidence, adjacent or unrelated; the author then corrected edge cases. Only the
first two labels are counted.

**Activity.** Each turn is tagged by the tools it used, not by its topic:
*writing* edits `.tex`/`.md` files, *references* fetches or searches sources,
*prototype* builds, flashes or edits code, *delegation* launches subagents,
*discussion* uses two tool calls or fewer, and *other-tooling* is the rest.

**Prompt labels.** Opus agents read each author prompt (up to 1,500
characters) with the first commands and files the agent touched, and labelled
three things under one written rubric: the task (experiment coding, hardware
bring-up, paper drafting, datasheets, literature search, and so on), the tone
(shouting, correcting, praising, neutral) and what was asked for (instruct,
question, critique, brainstorm, continue). 695 prompts the author did not type
(tool notifications, injected goal context, bare slash commands) were excluded.
Many prompts were dictated, so tone reflects wording, not voice. Across writing
prompts, 8% were shouting, 12% asked for brainstorming and 8% for critique;
across evidence prompts the figures were 5%, 3% and 4%.

**Output vs fresh input.** Output tokens are the closest measure of what the
models wrote. Fresh input is uncached input plus cache writes. "codex
auto-review" is the safety check Codex runs before risky commands; it is
counted but did no work for the paper.

**Not counted.** Direct API calls from drafting-experiment tooling (about 160
requests) and local-model dictation cleanup. The last week in the chart covers
four days.

Note on label counts: `human_prompts` is 3,037, but the tone table sums to
3,039 rows and the ask table to 3,038 (the labeller emitted two and one extra
rows). Every percentage reported in the paper's Appendix I rounds to the same
whole percent with either denominator (`tools/recompute/ai_usage.py`).
