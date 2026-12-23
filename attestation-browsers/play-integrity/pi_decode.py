"""Repository decoders for the Play Integrity page: the JSON objects, and the TDX quote header and TD report.

Key Attestation chains are decoded by ../pixel6a/decode.py (imported as decode by check.py and build.py).
"""
import base64
import json
import re

from tree import diag_text, json_tree  # noqa: F401  (diag_text re-exported for build.py)

B64 = re.compile(r'^[A-Za-z0-9+/_-]{200,}={0,2}$')
QUOTE_FIELDS = [  # (name, offset, length) in a TDX v4 quote: 48-byte header, then the 584-byte TD report body
    ('header/version', 0, 2), ('header/attestation_key_type', 2, 2), ('header/tee_type', 4, 4),
    ('header/qe_vendor_id', 12, 16), ('td_report/tee_tcb_svn', 48, 16), ('td_report/mr_seam', 64, 48),
    ('td_report/td_attributes', 168, 8), ('td_report/xfam', 176, 8), ('td_report/mr_td', 184, 48),
    ('td_report/mr_config_id', 232, 48), ('td_report/mr_owner', 280, 48), ('td_report/mr_owner_config', 328, 48),
    ('td_report/rtmr0', 376, 48), ('td_report/rtmr1', 424, 48), ('td_report/rtmr2', 472, 48), ('td_report/rtmr3', 520, 48),
    ('td_report/report_data', 568, 64), ('signature_data_len', 632, 4), ('signature/ecdsa_p256_r_s', 636, 64),
    ('signature/attestation_key_x_y', 700, 64)]


def b64_len(value):
    """Byte length of a long base64/base64url string, so it folds; hex follows the common rule."""
    if isinstance(value, str) and B64.match(value) and not re.fullmatch(r'[0-9a-f]+', value):
        return len(base64.urlsafe_b64decode(value.replace('+', '-').replace('/', '_') + '=' * (-len(value) % 4)))
    if isinstance(value, str) and re.fullmatch(r'(?:[0-9a-f]{2}){25,}', value):
        return len(value) // 2
    return None


def tree(value):
    return json_tree(value, fold=b64_len)


def quote_tree(raw):
    """Fixed-offset fields of the quote (little-endian integers shown as hex bytes, as stored)."""
    if raw[:2] != b'\x04\x00' or raw[4:8] != b'\x81\x00\x00\x00':
        raise ValueError('Not a TDX v4 quote')
    kids, groups = [], {}
    for name, off, n in QUOTE_FIELDS:
        head, _, leaf = name.rpartition('/')
        node = {'p': f'/{name}', 'k': leaf, 'v': raw[off:off + n].hex(), 'm': f'bytes [{off}, {off + n})'}
        if n > 24:
            node['n'] = n
        if not head:
            kids.append(node)
            continue
        if head not in groups:
            groups[head] = {'p': '/' + head, 'k': head, 'o': '', 'c': []}
            kids.append(groups[head])
        groups[head]['c'].append(node)
    kids.append({'p': '/certification_data', 'k': 'certification_data (QE report, PCK chain)',
                 'v': raw[764:].hex(), 'n': len(raw) - 764, 'm': f'bytes [764, {len(raw)})'})
    return {'p': '', 'o': '', 'm': f'TDX quote v4, {len(raw)} bytes', 'c': kids}


def text(node):
    return '\n'.join(diag_text(node)) + '\n'


def load(path):
    return json.loads(path.read_text())
