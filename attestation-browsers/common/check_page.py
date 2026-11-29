"""Platform-neutral consistency checks for one generated page, run in place by each check.py.

Checks the embedded model, figure hash, decoder-output and raw-evidence hashes, annotation
paths/categories, source excerpts and pins, local and sibling links, that the page loads
nothing external, and that no private key sits in the platform dir. No cryptography here.
"""
import hashlib
import json
from pathlib import Path
import re

AUTHORITIES = {'manufacturer', 'reconstructed', 'application', 'provider', 'neutral'}
ROLES = {'anchor', 'compared', 'authenticated', 'unchecked'}
EVIDENCE = {'observed', 'executed', 'source-level', 'documented', 'unresolved'}
PRIVATE_KEY = re.compile(rb'-----BEGIN [A-Z ]*PRIVATE KEY-----')
REQUIRED_NOTE = ('name', 'authority', 'authority_label', 'role', 'meaning', 'producer',
                 'reference', 'consumer', 'evidence', 'sources')


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def local(d, name):
    """A relative link target inside the repository (the platform dir, a sibling page, or ../../data/)."""
    if not isinstance(name, str) or not name or name.startswith('/') or '\\' in name or re.match(r'^[a-z]+:', name):
        raise ValueError('Invalid local path: ' + repr(name))
    path = (d / name.split('#', 1)[0]).resolve()
    if not path.is_relative_to(d.parents[1]) or not path.is_file():
        raise ValueError('Missing or out-of-repository file: ' + name)
    return path


def embedded_model(text):
    m = re.search(r'<script\b[^>]*\bid="model"[^>]*>(.*?)</script>', text, re.S)
    if not m:
        raise ValueError('Missing embedded model')
    return json.loads(m.group(1))


def tree_paths(node, seen):
    if node['p'] in seen:
        raise ValueError('Duplicate tree path: ' + node['p'])
    seen[node['p']] = node
    for child in node.get('c', []):
        tree_paths(child, seen)
    return seen


def check_annotation(d, obj, path, ann, paths_by_obj):
    missing = [k for k in REQUIRED_NOTE if not ann.get(k)]
    if missing:
        raise ValueError(f'Incomplete annotation {obj}:{path}: {missing}')
    if ann['authority'] not in AUTHORITIES or ann['role'] not in ROLES or ann['evidence'] not in EVIDENCE:
        raise ValueError(f'Invalid authority/role/evidence at {obj}:{path}')
    for s in ann['sources']:
        view = local(d, s['local']).read_text()
        if s['quote'] not in local(d, s['local'].split('#')[0].removesuffix('.html')).read_text() or not s.get('locator'):
            raise ValueError(f'Source excerpt not in pinned source at {obj}:{path}')
        if f'id="{s["local"].split("#", 1)[1]}"' not in view:
            raise ValueError(f'Missing source line anchor at {obj}:{path}')
    for link in ann.get('links', []):
        if link['object'] not in paths_by_obj or ('path' in link and link['path'] not in paths_by_obj[link['object']]):
            raise ValueError(f'Broken related-object link at {obj}:{path}')


def check_sources(d):
    records = json.loads((d / 'sources.json').read_text())
    for name, rec in records.items():
        if sha256(local(d, 'sources/' + name).read_bytes()) != rec['sha256']:
            raise ValueError('Source differs from its pin: ' + name)
        local(d, f'sources/{name}.html')
    return len(records)


def check_private_keys(d):
    for p in d.rglob('*'):
        if p.is_file() and PRIVATE_KEY.search(p.read_bytes()):
            raise ValueError('Private key material in page dir: ' + str(p.relative_to(d)))


def check_figure(d, fig):
    src = local(d, fig['src'])
    if sha256(src.read_bytes()) != fig['sha256']:
        raise ValueError('Figure hash mismatch')
    if src.suffix == '.svg':
        if re.search(r'<script\b|<foreignObject\b|(?:href|src)=["\']https?://', src.read_text(), re.I):
            raise ValueError('Active or external SVG content')
    elif src.suffix != '.png' or not src.read_bytes().startswith(b'\x89PNG\r\n\x1a\n'):
        raise ValueError('Figure must be an .svg or a .png: ' + fig['src'])


def validate(d):
    d = Path(d).resolve()
    text = (d / 'index.html').read_text()
    model = embedded_model(text)
    if model.get('format') != 'attestation-browser/2':
        raise ValueError('Unsupported model format')
    if re.search(r'<(?:script|link|img|iframe)\b[^>]*(?:src|href)=["\'](?:https?:)?//', text, re.I):
        raise ValueError('Page loads an external resource')
    check_figure(d, model['figure'])
    for r in model.get('related', []):
        if not re.match(r'^\.\./[a-z0-9-]+/index\.html$', r['path']) or not r.get('label') or not r.get('text'):
            raise ValueError('Related page must be ../<platform>/index.html with a label and text: ' + repr(r))
        local(d, r['path'])
    paths_by_obj = {o['id']: tree_paths(o['tree'], {}) for o in model['objects']}
    if len(paths_by_obj) != len(model['objects']):
        raise ValueError('Duplicate object id')
    annotated = 0
    for obj in model['objects']:
        dec = obj['decoder']
        if sha256(local(d, dec['output']).read_bytes()) != dec['sha256']:
            raise ValueError('Decoder output hash mismatch: ' + obj['id'])
        for r in obj['raw']:
            if sha256(local(d, r['path']).read_bytes()) != r['sha256']:
                raise ValueError('Raw evidence hash mismatch: ' + r['path'])
        if obj['select'] not in paths_by_obj[obj['id']]:
            raise ValueError('Default selection absent: ' + obj['id'])
        for path, ann in obj['annotations'].items():
            if path not in paths_by_obj[obj['id']]:
                raise ValueError(f'Annotation path absent from decoder tree: {obj["id"]}:{path}')
            check_annotation(d, obj['id'], path, ann, paths_by_obj)
            annotated += 1
    for f in model.get('files', []):
        local(d, f['path'])
    count = check_sources(d)
    check_private_keys(d)
    return model, {'page': 'pass', 'objects': len(paths_by_obj), 'annotations': annotated, 'sources': count,
                   'related_pages': len(model.get('related', []))}
