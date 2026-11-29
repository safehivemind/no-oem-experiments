"""Shared node-tree helpers for attestation-browser decoders (packaged beside decode.py).

A node is {p, k?, v | c, o?, e?, m?, n?}; see ADAPTER-GUIDE.md.
"""
import json
import re

HEX_LINE = re.compile(r'^(?:[0-9A-Fa-f]{2}:)+[0-9A-Fa-f]{0,2}$')
DUMP_LINE = re.compile(r'^[0-9a-f]{4} - ((?:[0-9a-f]{2}[ -])*[0-9a-f]{2})')
LABEL = re.compile(r'^([^:]+?):(?: (.*)|$)')
HEX_VALUE = re.compile(r'^(?:0x)?((?:[0-9a-fA-F]{2}){25,})$')


def seg(key):
    """JSON-pointer escaping for one path segment."""
    return str(key).replace('~', '~0').replace('/', '~1')


def diag_text(node, depth=0, sep=''):
    """Serialize a node tree as indented text; the browser renders the same lines.

    Commas separate items only inside bracketed containers (nodes with a closing token).
    """
    pad = '  ' * depth
    key = f"{node['k']}: " if node.get('k') is not None else ''
    note = f"  / {node['m']} /" if 'm' in node else ''
    if 'c' in node:
        lines = [f"{pad}{key}{node['o']}{note}".rstrip()]
        for i, child in enumerate(node['c']):
            lines += diag_text(child, depth + 1, ',' if 'e' in node and i < len(node['c']) - 1 else '')
        return lines + ([f"{pad}{node['e']}{sep}"] if 'e' in node else [])
    return [f"{pad}{key}{node['v']}{sep}{note}".rstrip()]


def hex_bytes(value):
    """Byte length of a hex string over 48 digits (optional 0x), else None: the default fold rule."""
    m = HEX_VALUE.match(value) if isinstance(value, str) else None
    return len(m.group(1)) // 2 if m else None


def json_tree(value, path='', key=None, fold=hex_bytes):
    """JSON value -> node tree. Object members keep their JSON-quoted names; list items are keyless.

    fold(value) returns a byte length for scalars that should fold, else None.
    """
    node = {'p': path}
    if key is not None:
        node['k'] = json.dumps(key) if isinstance(key, str) else str(key)
    if isinstance(value, dict):
        node.update(o='{', e='}', c=[json_tree(v, f'{path}/{seg(k)}', k, fold) for k, v in value.items()])
    elif isinstance(value, list):
        node.update(o='[', e=']', c=[json_tree(v, f'{path}/{i}', None, fold) for i, v in enumerate(value)])
    else:
        node['v'] = json.dumps(value, ensure_ascii=False)
        n = fold(value) if fold else None
        if n:
            node['n'] = n
    return node


def openssl_tree(text, path):
    """Nest `openssl x509 -text` lines by indentation, keeping labels and values verbatim.

    A line is a label when it is not a hex dump and either has `Label:`/`Label: value`
    form or has more-indented lines beneath it; every other line is a value line.
    Colon-separated hex lines are joined as printed. `-certopt ext_dump` lines
    ("0000 - 30 24 ...  0$..") become their hex bytes only (offsets and the ASCII
    column, which may contain ':', are dropped) and fold by byte length.
    """
    rows = [(len(l) - len(l.lstrip(' ')), l.strip()) for l in text.splitlines() if l.strip()]
    root = {'p': path, 'c': []}
    stack = [(-1, root)]
    for i, (indent, line) in enumerate(rows):
        while stack[-1][0] >= indent:
            stack.pop()
        parent = stack[-1][1]
        dump = DUMP_LINE.match(line)
        m = LABEL.match(line)
        has_kids = i + 1 < len(rows) and rows[i + 1][0] > indent
        if dump or HEX_LINE.match(line) or not (m or has_kids):
            parent.setdefault('values', []).append(re.sub('[ -]', '', dump.group(1)) if dump else line)
            parent['dump'] = bool(dump)
            continue
        key = m.group(1).strip() if m else line
        names = [c.get('k') for c in parent['c']]
        node = {'p': f"{parent['p']}/{seg(key)}" + (f'#{names.count(key) + 1}' if key in names else ''), 'k': key, 'c': []}
        if m and m.group(2):
            node['v'] = m.group(2)
        parent['c'].append(node)
        stack.append((indent, node))
    _finish(root)
    return root['c']


def _finish(node):
    """A label holding only value lines becomes a scalar; otherwise values become a keyless child."""
    values, dump = node.pop('values', None), node.pop('dump', False)
    for child in node['c']:
        _finish(child)
    if values:
        joined = ''.join(values) if dump or all(HEX_LINE.match(v) for v in values) else ' '.join(values)
        if 'v' not in node and not node['c']:
            node['v'] = joined
            if dump:
                node['n'] = len(joined) // 2
        else:
            node['c'].insert(0, {'p': node['p'] + '/value', 'v': joined})
    if node['c']:
        node['o'] = node.pop('v', '')
    else:
        del node['c']
        node.setdefault('v', '')
