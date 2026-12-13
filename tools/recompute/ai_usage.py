"""App. I figures recomputed from ai-usage/usage.json."""
import json
from pathlib import Path

u = json.loads((Path(__file__).resolve().parents[2] / 'ai-usage/usage.json').read_text())
W, X = 'core-writing', 'core-evidence'
out = {c: u['totals'][c]['out'] for c in (W, X)}
print(f"output tokens: writing {out[W]:,} ({out[W]/1e6:.1f}M), evidence {out[X]:,} ({out[X]/1e6:.1f}M), "
      f"total {sum(out.values()):,} ({sum(out.values())/1e6:.1f}M)")
print(f"human prompts: {u['human_prompts']:,}")

def shares(table, keys, cats=(W, X)):
    n = sum(table[k][f'{c}_prompts'] for k in table for c in cats)
    return n, {k: sum(table[k][f'{c}_prompts'] for c in cats) / n for k in keys}

for name, table, keys in (('tone', u['by_tone'], ('shouting', 'correcting', 'praising')),
                          ('ask', u['by_ask'], ('brainstorm', 'critique'))):
    n, s = shares(table, keys)
    print(f"{name}: {n:,} labelled prompts; " + ', '.join(f'{k} {v:.1%}' for k, v in s.items()))
    for c in (W, X):
        n, s = shares(table, keys, (c,))
        print(f"  {c}: {n:,} prompts; " + ', '.join(f'{k} {v:.1%}' for k, v in s.items()))
