"""Offline replay of the iPhone XS (iOS 18.5) App Attest capture: the cdHash map sits outside both signatures."""
import argparse
import importlib.util
import json
import sqlite3
import sys
import types
from pathlib import Path

import cbor2

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    sys.modules[name] = module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


sys.dont_write_bytecode = True  # keep data/ free of .pyc files (tools/verify_data.py inventories it)
sys.modules['verifier'] = types.ModuleType('verifier')
core = sys.modules['verifier'].core = load('verifier.core', REPO / 'data/macos/custody/sources/verifier-core.py')
ROOT = REPO / 'data/macos/apple-app-attestation-root.pem'
POLICY = core.Policy('DC9JH5DRMY.dev.dsmack.provider', environment='production')


def tampered(obj):
    """The same object with one byte of the reported cdHash flipped."""
    value = bytearray(obj['cdHash']['hash'])
    value[0] ^= 1
    return cbor2.dumps({**obj, 'cdHash': {**obj['cdHash'], 'hash': bytes(value)}})


def replay(database, at_time):
    con = sqlite3.connect(database)
    nonces = dict(con.execute('SELECT id, nonce FROM challenges'))
    (_, attestation), (_, assertion) = [(e, json.loads(r)) for e, r in con.execute(
        'SELECT endpoint, request_json FROM evidence ORDER BY id')]
    raw = core.unb64(attestation['attestation'])
    obj = cbor2.loads(raw)
    args = (attestation['key_id'], core.unb64(nonces[attestation['challenge_id']]), POLICY, ROOT.read_bytes(), at_time)
    verified = core.verify_attestation(raw, *args)
    assert sorted(obj) == ['attStmt', 'authData', 'cdHash', 'fmt'] and not obj['authData'][32] & 0x80
    assert verified['signals']['cdhash'] is None and verified['signals']['extension_names'] == []
    core.verify_attestation(tampered(obj), *args)

    raw_assertion, client_data = core.unb64(assertion['assertion']), core.unb64(assertion['client_data'])
    obj_assertion = cbor2.loads(raw_assertion)
    signed = core.verify_assertion(raw_assertion, client_data, verified['public_key'], 0, POLICY)
    assert sorted(obj_assertion) == ['authenticatorData', 'cdHash', 'signature']
    assert not obj_assertion['authenticatorData'][32] & 0x80 and signed['signals']['cdhash'] is None
    core.verify_assertion(tampered(obj_assertion), client_data, verified['public_key'], 0, POLICY)
    assert obj['cdHash'] == obj_assertion['cdHash']
    return dict(status='cdhash_reported_unsigned', verification_time=at_time or 'current',
                cdhash=dict(hash=obj['cdHash']['hash'].hex(), length=len(obj['cdHash']['hash']),
                            type=obj['cdHash']['type'].hex()),
                attestation=dict(keys=sorted(obj), authdata_flags=hex(obj['authData'][32]),
                                 signed_extensions=verified['signals']['extension_names'],
                                 accepted_with_cdhash_byte_flipped=True),
                assertion=dict(keys=sorted(obj_assertion), counter=signed['counter'],
                               authdata_flags=hex(obj_assertion['authenticatorData'][32]),
                               accepted_with_cdhash_byte_flipped=True))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--database', type=Path, default=HERE / 'captures/xs18-snapshot.sqlite')
    parser.add_argument('--at-time', type=int, help='Explicit historical replay time; not fresh admission')
    args = parser.parse_args()
    print(json.dumps(replay(args.database, args.at_time), indent=2))
