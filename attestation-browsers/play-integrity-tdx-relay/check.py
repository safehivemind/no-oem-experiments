#!/usr/bin/env python3
"""Check the Play Integrity TDX relay page and its evidence in place.

python3 check.py           page consistency and re-decoding of the sealed result and the quote (standard library only).
python3 check.py --crypto  also: report_data = SHA-256(result) || 0^32 and the quote signature under its embedded key,
                           the same for the release quote over the release statement, result.release_sha256,
                           MRTD and RTMR0-2 vs the recorded DCAP appraisal, the recorded verdict vs the sealed one;
                           negative controls.
"""
import argparse
import hashlib
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / 'common'), str(HERE.parent / 'play-integrity')]
import check_page  # noqa: E402
import pi_decode  # noqa: E402

E = '../play-integrity/evidence/'
FILES = {'capture': E + 'capture-e93114ac.json', 'recorded': E + 'independent-verification.json'}


def load(root):
    import importlib.util
    spec = importlib.util.spec_from_file_location('pi_check', HERE.parent / 'play-integrity' / 'check.py')
    native = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(native)
    return native.load(root.parent / 'play-integrity')


def validate(root):
    model, summary = check_page.validate(root)
    objs = {o['id']: o for o in model['objects']}
    ev = load(root)
    for k, t in {'result': pi_decode.tree(json.loads(ev['result'])), 'seal': pi_decode.quote_tree(ev['quote'])}.items():
        if t != objs[k]['tree'] or (root / objs[k]['decoder']['output']).read_text() != pi_decode.text(t):
            raise ValueError('Displayed tree or decoder output differs from re-decoded object: ' + k)
    return model, summary


def crypto(root):
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, utils

    def require(ok, msg):
        if not ok:
            raise ValueError(msg)

    def rejects(fn):
        try:
            fn()
        except (ValueError, InvalidSignature) as exc:
            return f'rejected: {type(exc).__name__} {exc}'.strip()
        raise ValueError('Negative control was accepted')

    def flip(b, i):
        b = bytearray(b)
        b[i] ^= 1
        return bytes(b)

    def quote_signature(q):
        pub = ec.EllipticCurvePublicNumbers(int.from_bytes(q[700:732], 'big'), int.from_bytes(q[732:764], 'big'), ec.SECP256R1()).public_key()
        pub.verify(utils.encode_dss_signature(int.from_bytes(q[636:668], 'big'), int.from_bytes(q[668:700], 'big')), q[:632], ec.ECDSA(hashes.SHA256()))

    def sealed(data, q):
        require(q[568:632] == hashlib.sha256(data).digest() + bytes(32), 'report_data is not SHA-256(sealed bytes) || 32 zero bytes')
        quote_signature(q)

    ev = load(root)
    result, q = ev['result'], ev['quote']
    sealed(result, q)
    sealed(ev['statement'], ev['release_quote'])
    require(json.loads(result)['release_sha256'] == hashlib.sha256(ev['statement']).hexdigest(), 'result does not name the sealed release')
    require(ev['sr']['seal']['report_data_sha256'] == hashlib.sha256(result).hexdigest(), 'recorded report_data_sha256 differs')
    recorded = json.loads((root / FILES['recorded']).read_bytes())
    m = recorded['capture_tdx_seal']['measurements']
    require(q[184:232].hex() == m['mrtd'] and [q[376 + 48 * i:424 + 48 * i].hex() for i in range(3)] == [m['rtmr0'], m['rtmr1'], m['rtmr2']],
            'quote measurements differ from the recorded DCAP appraisal')
    require(recorded['play_integrity'] == json.loads(result)['play_integrity'], 'recorded verdict differs from the sealed one')
    return {
        'tdx_seal': ('pass: quote report_data = SHA-256(result bytes) || 0^32 and quote bytes [0, 632) verify under the embedded attestation key; '
                     'release quote likewise over the release statement; result.release_sha256 = SHA-256(statement); '
                     'MRTD and RTMR0-2 equal the recorded DCAP appraisal; recorded verdict = sealed verdict'),
        'negative_controls': {
            'sealed_result_byte_flipped': rejects(lambda: sealed(flip(result, 100), q)),
            'release_statement_sealed_by_result_quote': rejects(lambda: sealed(ev['statement'], q)),
            'quote_report_data_byte_flipped_vs_signature': rejects(lambda: quote_signature(flip(q, 600))),
        },
        'not_checked': ['Intel endorsement of the quote key (QE report, PCK chain, Intel root, CRLs, TCB status): recorded as verified with '
                        'UpToDate in independent-verification.json on 2026-09-27, not rerun; no collateral is packaged',
                        'RTMR3 and the compose hash: not pinned to a published backend source, so which code relayed Google’s reply is unverified '
                        '(event log not packaged)',
                        'that sources/server-excerpt.ts is the code that ran: the local file was changed 16 minutes after the capture',
                        'that Google produced the verdict JSON: the decode response carries no signature',
                        'custody of the Cloud credential: it sits in the workload environment'],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--crypto', action='store_true')
    args = parser.parse_args()
    _, result = validate(HERE)
    if args.crypto:
        result['crypto'] = crypto(HERE)
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
