#!/usr/bin/env python3
"""Render CLAIMS.md from claims.json: python3 -I tools/claims_md.py > CLAIMS.md"""
import json
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def cell(s): return str(s).replace('|', '\\|').replace('\n', ' ')


def short(q, n=140): return q if len(q) <= n else q[:n].rsplit(' ', 1)[0] + ' …'


def check(c):
    ids = ', '.join(f'`{i}`' for i in c.get('ids', [])) or f'`{c["id"]}`'
    return f'`{c["command"]}`' + (f' ({ids})' if c['tool'] in ('verify', 'verify_data') else '')


def render(doc):
    p, out = doc['paper'], []
    out += ['# Paper claims and their evidence', '',
            f'Generated from [claims.json](claims.json) by `tools/claims_md.py`; edit the JSON, not this file. '
            f'Claims of *{p["title"]}* ({p["venue"]}); source: {p["source"]}. Section numbers: {p["section_numbers"]}.', '',
            f'## The {len(doc["devices"])} devices and instances our captures come from, with their recorded versions', '',
            'Every value below is read from the file named in the last column; a blank cell means the repository records no value. '
            'Serial numbers are omitted.', '',
            '| Device | Model | Silicon | Firmware / OS | Captured | Data | Recorded in |', '|---|---|---|---|---|---|---|']
    for d in doc['devices']:
        ev = '; '.join(f'`{e["path"]}` ({e["where"]})' for e in d['evidence'])
        out.append('| ' + ' | '.join(cell(x) for x in (d['device'], d['model'] or '', d['silicon'] or '', d['firmware'],
                   ', '.join(d['dates']), ' '.join(f'`{x}`' for x in d['data']), ev)) + ' |')
    st, bk = Counter(c['status'] for c in doc['claims']), Counter(c['basis']['kind'] for c in doc['claims'])
    n = len(doc['claims'])
    out += ['', f'## {st["checked-by-script"]} of {n} claims are checked by a script; {st["reported-without-artifact"]} rest on observations with no file here', '',
            '| Status | Claims | Meaning |', '|---|---|---|']
    out += [f'| {k} | {st[k]} | {cell(v)} |' for k, v in doc['vocabulary']['status'].items()]
    out += ['', '| Basis | Claims | Meaning |', '|---|---|---|']
    out += [f'| {k} | {bk[k]} | {cell(v)} |' for k, v in doc['vocabulary']['basis'].items()]
    out += ['', 'Check commands run from the repository root in the venvs of README.md (`tools/requirements-verify.txt`, '
            '`tools/requirements-data.txt`, `attestation-browsers/requirements.txt`). `verify.py` exits 2 (INCOMPLETE) and '
            '`verify_data.py` exits 2 (PARTIAL) by design; read the named check lines.']
    out += ['', '## Observations that would refute the headline claims', '']
    out += [f'- **{c["id"]}** ({c["status"]}): {cell(c["falsify"])}' for c in doc['claims'] if c['group'].startswith('Headline')]
    for group in dict.fromkeys(c['group'] for c in doc['claims']):
        out += ['', f'## {group}', '', '| Id | Where | Claim (verbatim, first location) | Status | Basis | Check |', '|---|---|---|---|---|---|']
        for c in (c for c in doc['claims'] if c['group'] == group):
            loc = '<br>'.join(f'{l["version"]}: `{l["file"]}:{l["lines"]}`' for l in c['locations'])
            basis = c['basis']['kind'] + (': ' + ', '.join(c['basis']['devices']) if c['basis']['devices'] else '') + \
                (' · ' + ', '.join(c['basis']['docs']) if c['basis']['docs'] else '')
            chk = '<br>'.join(check(x) for x in c['checks']) or ', '.join(f'`{e}`' for e in c['evidence']) or '—'
            out.append('| ' + ' | '.join(cell(x) for x in (c['id'], loc, ('Artifact finding, not paper text: ' + c['claim']) if 'claim' in c else short(c['locations'][0]['quote']), c['status'], basis, chk)) + ' |')
    out += ['', 'Falsification conditions, notes and full evidence lists are in claims.json.', '']
    return '\n'.join(out)


if __name__ == '__main__':
    print(render(json.loads((ROOT / 'claims.json').read_text())), end='')
