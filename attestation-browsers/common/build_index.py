#!/usr/bin/env python3
"""Write ../index.html (the landing page) from ../catalog.json and each page's figure/figure.json."""
import json
from html import escape as e
from pathlib import Path

HERE = Path(__file__).resolve().parent
AB = HERE.parent
LABEL = {'native': 'native sample', 'companion': 'companion — separate run'}


def card(p):
    d = AB / p['id']
    for f in ('index.html', 'README.md', 'check.py', 'figure/figure.json'):
        if not (d / f).is_file():
            raise FileNotFoundError(f"{p['id']}/{f}")
    fig = json.loads((d / 'figure/figure.json').read_text())
    num = fig['number'] if fig['number'][:1].isdigit() else None
    cls = 'incomplete' if 'incomplete' in p.get('label', '') else p['kind']
    return (f'<div class="card {cls}"><span class="status {cls}">{e(p.get("label", LABEL[p["kind"]]))}</span>'
            f'<h3><a href="{p["id"]}/index.html">{e(p["title"])}</a></h3><p>{e(p["summary"])}</p>'
            f'<p class="links"><a href="{p["id"]}/README.md">README</a> · {e(p["paper"])}'
            f'{f" · Fig. {e(num)}" if num else " · figure: " + e(fig["number"])}</p>'
            f'<span class="path">{p["id"]}/</span></div>')


def gap(g):
    return (f'<div class="card gap"><span class="status gap">gap — {e(g["status"])}</span><h3>{e(g["title"])}</h3>'
            f'<p class="missing"><strong>Missing input:</strong> {e(g["missing"])}</p><p>{e(g["held"])}</p></div>')


cat = json.loads((AB / 'catalog.json').read_text())
groups = {}
for p in cat['pages']:
    groups.setdefault(p['group'], []).append(card(p))
for g in cat['gaps']:
    groups.setdefault(g['group'], []).append(gap(g))
body = ''.join(f'<h2>{e(name)}</h2><div class="cards">{"".join(cards)}</div>' for name, cards in groups.items())
(AB / 'index.html').write_text((HERE / 'index_template.html').read_text().replace('<!--CARDS-->', body))
print(AB / 'index.html')
