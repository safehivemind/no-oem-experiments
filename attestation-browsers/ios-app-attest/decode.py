"""Repository decoders for the iPhone App Attest browser (not Apple tools).

The CBOR, authenticator-data and certificate decoders are the macOS page's decode.py, loaded
unchanged from ../macos-app-attest/. An iOS 18.5 object carries an extra top-level cdHash map,
which cbor_tree shows like any other key. matrix_tree renders the replay output rows.
"""
import importlib.util
from pathlib import Path

_spec = importlib.util.spec_from_file_location('macos_decode', Path(__file__).resolve().parent.parent / 'macos-app-attest/decode.py')
_macos = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_macos)
cbor_tree, authdata_tree, read_cbor = _macos.cbor_tree, _macos.authdata_tree, _macos.read_cbor
json_tree, openssl_tree, diag_text, seg = _macos.json_tree, _macos.openssl_tree, _macos.diag_text, _macos.seg


def matrix_tree(replay):
    """One line per evidence row of iphone-20260923/replay.py output."""
    rows = [{'p': f'/row/{r["row"]}', 'k': f'row {r["row"]}',
             'v': (f'{r["evidence"]} · key {r["key"]} · {r["running_build"]} build · counter '
                   f'{"–" if r["counter"] is None else r["counter"]} · CDHash {r["cdhash"][:8]}… · '
                   f'identity-only {r["identity_only"]} · approved-hash {r["approved_cdhash"]}')} for r in replay['results']]
    refs = [{'p': f'/reference_cdhashes/{k}', 'k': k, 'v': v} for k, v in replay['reference_cdhashes'].items()]
    return {'p': '', 'k': 'replay.py', 'o': '', 'm': f'verification_time {replay["verification_time"]}', 'c': [
        {'p': '/reference_cdhashes', 'k': 'reference_cdhashes', 'o': '', 'm': 'recomputed from the IPAs', 'c': refs},
        {'p': '/row', 'k': 'rows', 'o': '', 'm': 'evidence table, in capture order', 'c': rows}]}
