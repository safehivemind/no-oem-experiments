"""Build helpers shared by the attestation-browser pages (no platform semantics).

Every page lives in attestation-browsers/<platform>/ and is generated in place by its build.py:
index.html embeds the model; evidence/, decoded/, sources/ and figure/ sit beside it and are
linked by relative path. Nothing here fetches from the network.
"""
import hashlib
import html
import json
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
AB = HERE.parent
REPO = AB.parent
AUX = 'reference-scaffold-2026-09-22.aux'
FORMAT = 'attestation-browser/2'


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def write_json(path, obj):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=2) + '\n')


def raw(d, rel, label):
    """Record for a raw download: a file in the platform dir or a ../../data/ file."""
    return {'label': label, 'path': rel, 'sha256': sha256((d / rel).read_bytes())}


def decoder(d, rel, name, command, **extra):
    return {'name': name, 'command': command, 'output': rel, 'sha256': sha256((d / rel).read_bytes()), **extra}


def sources(d):
    """Verify every sources/<name> against its pin in sources.json and write a line-anchored view."""
    records = json.loads((d / 'sources.json').read_text())
    for name, rec in records.items():
        data = (d / 'sources' / name).read_bytes()
        if sha256(data) != rec['sha256']:
            raise ValueError(f'Pinned source changed: sources/{name}')
        lines = '\n'.join(f'<span id="L{i}"><a href="#L{i}">{i:5}</a> {html.escape(line)}</span>'
                          for i, line in enumerate(data.decode().splitlines(), 1))
        (d / 'sources' / (name + '.html')).write_text(
            '<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width">'
            f'<title>{html.escape(name)}</title><style>body{{margin:1.5em;font:15px Georgia,serif;background:#faf9f5}}'
            'pre{overflow:auto;font:12px/1.55 ui-monospace,monospace}span:target{background:#fff0bd}a{color:#225d78}</style>'
            f'<p><a href="../index.html">Back to the page</a> · <a href="{html.escape(name)}">raw file</a></p>'
            f'<h1>{html.escape(name)}</h1><p>{html.escape(rec["revision"])}</p>'
            + (f'<p><a href="{html.escape(rec["url"])}">Original location</a></p>' if rec['url'] else
               f'<p>No public URL. Origin: {html.escape(rec["origin"])}</p>') + f'<pre>{lines}</pre>')
    return records


def excerpt(records, d, name, needle):
    """Pinned locator for an exact substring of sources/<name>; a missing quote is an error."""
    text = (d / 'sources' / name).read_text()
    if needle not in text:
        raise ValueError(f'Excerpt not found in {name}: {needle[:60]}')
    before = text[:text.index(needle)]
    line = before.count('\n') + 1
    rec = records[name]
    loc = f'{name}:L{line}' + (f' (PDF page {before.count(chr(12)) + 1})' if rec.get('pdf_pages') else '')
    url = rec['url'] and rec['url'] + (f'#L{line}' if rec.get('line_anchors') else '')
    return {'quote': needle, 'locator': loc, 'local': f'sources/{name}.html#L{line}', 'url': url,
            'origin': rec['origin'], 'revision': rec['revision']}


def annotations(d, records, facts=None):
    """annotations.json with {{name}} filled from facts, source references resolved to pinned excerpts."""
    text = (d / 'annotations.json').read_text()
    if facts is not None:
        text = re.sub(r'\{\{(\w+)\}\}', lambda m: facts[m.group(1)], text)
    return {obj: {path: {**ann, 'sources': [excerpt(records, d, s['source'], s['quote']) for s in ann.get('sources', [])]}
                  for path, ann in paths.items()} for obj, paths in json.loads(text).items()}


def aux_labels(paper, *labels):
    """{label: (number, page)} from the manuscript .aux. A missing label is an error, never retried:
    if LaTeX is rewriting the .aux, let it finish and rerun the build."""
    text = (paper / AUX).read_text()
    found = {l: re.search(r'\\newlabel\{' + re.escape(l) + r'\}\{\{([^}]*)\}\{(\d+)\}', text) for l in labels}
    missing = [l for l, m in found.items() if not m]
    if missing:
        raise ValueError(f'{AUX} lacks {missing}. If LaTeX is running, let it finish and rerun the build.')
    return {l: m.groups() for l, m in found.items()}


def tex_caption(tex, label):
    """Caption text of the figure environment carrying \\label{label}, citations removed."""
    env = next(e for e in tex.split('\\begin{figure') if '\\label{' + label + '}' in e)
    caption = re.search(r'\\caption\{(.*)\}\s*\\label', env, re.S).group(1)
    return re.sub(r'~?\\cite\{[^}]*\}', '', caption).strip()


def figure(d, paper, resolve):
    """With paper (the manuscript directory), resolve(paper, d / 'figure') writes the figure image there and
    returns its record; figure/figure.json is rewritten. Without it, the committed figure/figure.json is used."""
    path = d / 'figure' / 'figure.json'
    if paper:
        (d / 'figure').mkdir(exist_ok=True)
        fig = resolve(Path(paper).resolve(), d / 'figure')
        fig['sha256'] = sha256((d / fig['src']).read_bytes())
        write_json(path, fig)
    fig = json.loads(path.read_text())
    if sha256((d / fig['src']).read_bytes()) != fig['sha256']:
        raise ValueError('figure image differs from figure.json; rerun build.py --paper')
    return fig


def render(model, d):
    model = {'format': FORMAT, **model}
    payload = json.dumps(model).replace('<', '\\u003c')
    page = (HERE / 'page.html').read_text()
    (d / 'index.html').write_text(page.replace('__TITLE__', html.escape(model['title'])).replace('__MODEL__', payload))
    return model
