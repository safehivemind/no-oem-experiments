#!/usr/bin/env python3
"""Check the iPhone App Attest page and its evidence in place.

python3 check.py           page consistency: embedded model, hashes, annotations, source excerpts, the
                           displayed objects against the evidence rows in the two snapshots, re-decoding of
                           every object, and the CodeDirectory view against the released IPA.
python3 check.py --crypto  also: the two unchanged replays in ../../data/ios/ at their historical times
                           (output must equal the recorded files), os_version.py, an independent nonce and
                           CDHash check, negative controls that must be rejected, and the effect of the
                           released IPA's redaction on slot -2 and the CMS blob.
The iOS 27 leaf certificates expired on 2026-09-25, so that replay runs at 1790209000 (2026-09-24 00:16 UTC).
Needs cbor2, cryptography and openssl.
"""
import argparse
import base64
from dataclasses import replace
import hashlib
import importlib.util
import json
from pathlib import Path
import sqlite3
import struct
import subprocess
import sys
import tempfile
import zipfile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / 'common')]
import check_page  # noqa: E402
import decode  # noqa: E402

IOS = '../../data/ios/'
D27 = IOS + 'iphone-20260923/'
DXS = IOS + 'iphone-20261005-xs18/'
DB27 = D27 + 'captures/iphone-20260923-snapshot.sqlite'
DBXS = DXS + 'captures/xs18-snapshot.sqlite'
ROOT_PEM = '../../data/macos/apple-app-attestation-root.pem'
AT27, ATXS = 1790209000, 1791227400
APP_ID = 'DC9JH5DRMY.dev.dsmack.provider'
ROOT_PIN = '1cb9823ba28ba6ad2d33a006941de2ae4f513ef1d4e831b9f7e0fa7b6242c932'
EXE = 'Payload/AppAttestLab.app/AppAttestLab'
# displayed object -> (database, evidence row, field in request_json)
OBJECTS = {'enroll': (DB27, 10, 'attestation'), 'assertion': (DB27, 11, 'assertion'), 'modified': (DB27, 12, 'assertion'),
           'xs': (DBXS, 1, 'attestation'), 'xsassert': (DBXS, 2, 'assertion')}
CERTS = ['evidence/certs/credCert-row10.pem', 'evidence/certs/apple-app-attestation-ca-1.pem', ROOT_PEM]


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    sys.modules[name] = module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def row(db, n):
    endpoint, request = sqlite3.connect(HERE / db).execute('SELECT endpoint, request_json FROM evidence WHERE id = ?', (n,)).fetchone()
    return endpoint, json.loads(request)


def raw(name):
    db, n, field = OBJECTS[name]
    return base64.b64decode(row(db, n)[1][field])


def ipa_executable(variant):
    with zipfile.ZipFile(HERE / D27 / variant / 'export/AppAttestLab.ipa') as z:
        return z.read(EXE)


def signature_blobs(binary):
    """{slot type: blob} from the embedded signature SuperBlob (LC_CODE_SIGNATURE)."""
    offset = 32
    for _ in range(struct.unpack_from('<I', binary, 16)[0]):
        command, size = struct.unpack_from('<II', binary, offset)
        if command == 0x1d:
            start, length = struct.unpack_from('<II', binary, offset + 8)
            break
        offset += size
    sig = binary[start:start + length]
    blobs = {}
    for i in range(struct.unpack_from('>I', sig, 8)[0]):
        kind, at = struct.unpack_from('>II', sig, 12 + 8 * i)
        blobs[kind] = sig[at:at + struct.unpack_from('>I', sig, at + 4)[0]]
    return blobs


def check_evidence():
    """The Mac page's check_evidence.py (CodeDirectory parsing) with the verifier core it imports."""
    if 'check_evidence' not in sys.modules:
        sys.modules['verifier'] = type(sys)('verifier')
        sys.modules['verifier'].core = load_module('verifier.core', HERE / '../../data/macos/custody/sources/verifier-core.py')
        load_module('check_evidence', HERE / '../macos-app-attest/evidence/macos/check_evidence.py').ROOT = HERE / ROOT_PEM
    return sys.modules['check_evidence']


def recorded_codedirectory():
    return json.loads((HERE / D27 / 'honest/codedirectory.json').read_text())


def recorded_replay():
    return json.loads((HERE / D27 / 'replay-output-at-1790209000.json').read_text())


def os_fields():
    """os_version.py's decode of extension 1.2.840.113635.100.8.7, for the enrollment shown and the XS enrollment."""
    from cryptography import x509
    import cbor2
    argv, sys.argv = sys.argv, [sys.argv[0]]  # os_version.py decodes the databases named in sys.argv when loaded
    try:
        osv = load_module('os_version', HERE / IOS / 'os_version.py')
    finally:
        sys.argv = argv
    leaf = lambda name: x509.load_der_x509_certificate(cbor2.loads(raw(name))['attStmt']['x5c'][0])
    return {'iOS 27.2 beta, row 10 (key E)': osv.os_fields(leaf('enroll')), 'iOS 18.5 XS, row 1': osv.os_fields(leaf('xs'))}


def openssl_text(rels):
    return '\f\n'.join(subprocess.run(['openssl', 'x509', '-in', str(HERE / r), '-text', '-noout', '-certopt', 'ext_dump'],
                                      capture_output=True, text=True, check=True).stdout for r in rels)


def trees():
    import cbor2
    return {'enroll': decode.cbor_tree(raw('enroll'), 'attestation'),
            'authdata': decode.authdata_tree(cbor2.loads(raw('enroll'))['authData']),
            'osversion': decode.json_tree(os_fields()),
            'codedir': decode.json_tree(recorded_codedirectory()),
            'assertion': decode.cbor_tree(raw('assertion'), 'assertion'),
            'modified': decode.cbor_tree(raw('modified'), 'assertion'),
            'matrix': decode.matrix_tree(recorded_replay()),
            'xs': decode.cbor_tree(raw('xs'), 'attestation'),
            'xsassert': decode.cbor_tree(raw('xsassert'), 'assertion')}


def validate(root):
    model, summary = check_page.validate(root)
    objs = {o['id']: o for o in model['objects']}
    for key, tree in trees().items():
        if tree != objs[key]['tree']:
            raise ValueError('Displayed tree differs from re-decoded evidence: ' + key)
        if (root / objs[key]['decoder']['output']).read_text() != '\n'.join(decode.diag_text(tree)) + '\n':
            raise ValueError('Decoder output differs from re-decoded evidence: ' + key)
    for name in OBJECTS:
        if (root / f'evidence/objects/{name}.cbor').read_bytes() != raw(name):
            raise ValueError('Extracted object differs from its snapshot row: ' + name)
    if check_evidence().describe_code_directory(ipa_executable('honest')) != recorded_codedirectory():
        raise ValueError('Released honest executable does not parse to the recorded codedirectory.json')
    parts = (root / objs['chain']['decoder']['output']).read_text().split('\f\n')
    certs = objs['chain']['tree']['c']
    if parts != openssl_text(CERTS).split('\f\n') or any(n['c'] != decode.openssl_tree(t, n['p']) for n, t in zip(certs, parts)):
        raise ValueError('Displayed certificate tree differs from openssl output')
    return model, summary


def crypto(root):
    import cbor2
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    sha = lambda b: hashlib.sha256(b).digest()
    ce = check_evidence()
    core = sys.modules['verifier.core']

    def require(ok, msg):
        if not ok:
            raise ValueError(msg)

    def rejects(fn):
        try:
            fn()
        except (core.Reject, ValueError) as exc:
            return f'rejected: {exc}'
        raise ValueError('Negative control was accepted')

    def flip(b, i):
        b = bytearray(b)
        b[i] ^= 1
        return bytes(b)

    # 1. The two replays as released, at their historical times, against their recorded output.
    r27 = json.loads(json.dumps(load_module('replay27', HERE / D27 / 'replay.py').replay(HERE / DB27, AT27)))
    require(r27 == recorded_replay(), 'iOS 27 replay differs from replay-output-at-1790209000.json')
    approved = sorted(r['row'] for r in r27['results'] if r['approved_cdhash'] == 'accept')
    require(approved == [1, 2, 5, 6, 7, 10, 11] and r27['results'][11]['approved_cdhash'] == 'cdhash_policy_failed', 'approved-hash rows')
    rxs = json.loads(json.dumps(load_module('replayxs', HERE / DXS / 'replay.py').replay(HERE / DBXS, ATXS)))
    require(rxs == json.loads((HERE / DXS / 'replay-output-at-1791227400.json').read_text()), 'XS replay differs from its recorded output')
    lines = [json.loads(l) for l in (HERE / IOS / 'os_version-output.jsonl').read_text().splitlines()]
    osv = sys.modules['os_version']
    for line in lines:
        db = D27 + 'captures/' + line['database'] if line['database'].startswith('iphone') else DXS + 'captures/' + line['database']
        statement = cbor2.loads(base64.b64decode(row(db, line['row'])[1]['attestation']))['attStmt']
        require(dict(database=line['database'], row=line['row'], **osv.os_fields(x509.load_der_x509_certificate(statement['x5c'][0]))) == line,
                'os_version.py output differs from os_version-output.jsonl')

    # 2. Independent checks on the objects shown.
    honest, modified = (ce.code_directory_hash(ipa_executable(v)) for v in ('honest', 'modified'))
    att = cbor2.loads(raw('enroll'))
    auth = att['authData']
    _, body = row(DB27, 10)
    nonce = base64.b64decode(dict(sqlite3.connect(HERE / DB27).execute('SELECT id, nonce FROM challenges'))[body['challenge_id']])
    leaf = x509.load_der_x509_certificate(att['attStmt']['x5c'][0])
    ext = lambda c, oid: c.extensions.get_extension_for_oid(x509.ObjectIdentifier('1.2.840.113635.100.8.' + oid)).value.value
    require(ext(leaf, '2') == bytes.fromhex('3024a1220420') + sha(auth + sha(nonce)), 'nonce extension')
    _, cose_end = decode.read_cbor(auth, 55 + int.from_bytes(auth[53:55], 'big'))
    extensions = decode.read_cbor(auth, cose_end)[0]
    require(auth[32] == 0xc0 and extensions['apple_cd_hash_hash_01'] == honest and extensions['apple_cd_hash_type_01'] == b'\x02'
            and extensions['apple_validation_category_01'] == b'\x05\0\0\0' and auth[:32] == sha(APP_ID.encode()), 'row 10 authData')
    for name in CERTS[:2]:
        require(x509.load_pem_x509_certificate((root / name).read_bytes()).public_bytes(serialization.Encoding.DER)
                in att['attStmt']['x5c'], name + ' is not in x5c')
    require(hashlib.sha256(x509.load_pem_x509_certificate((root / ROOT_PEM).read_bytes()).public_bytes(serialization.Encoding.DER)).hexdigest()
            == ROOT_PIN, 'root pin')
    for name, cd in (('assertion', honest), ('modified', modified)):
        a = cbor2.loads(raw(name))['authenticatorData']
        require(a[32] == 0xc0 and decode.read_cbor(a, 37)[0]['apple_cd_hash_hash_01'] == cd, name + ' CDHash')
    xs = cbor2.loads(raw('xs'))
    require(xs['authData'][32] == 0x40 and len(xs['cdHash']['hash']) == 20 and xs['cdHash'] == cbor2.loads(raw('xsassert'))['cdHash'], 'XS cdHash')

    # 3. Negative controls on the iOS 27 objects (the XS replay already shows the iOS 18.5 cdHash is unsigned).
    identity = core.Policy(APP_ID, environment='production', categories=(5,))
    pem = (root / ROOT_PEM).read_bytes()
    alt = flip(auth, auth.index(honest))
    key_e = core.verify_attestation(raw('enroll'), body['key_id'], nonce, identity, pem, AT27)['public_key']
    _, b11 = row(DB27, 11)
    a11 = cbor2.loads(raw('assertion'))
    alt11 = flip(a11['authenticatorData'], a11['authenticatorData'].index(honest))
    _, b1 = row(DB27, 1)
    n1 = base64.b64decode(dict(sqlite3.connect(HERE / DB27).execute('SELECT id, nonce FROM challenges'))[b1['challenge_id']])
    key_a = core.verify_attestation(base64.b64decode(b1['attestation']), b1['key_id'], n1, identity, pem, AT27)['public_key']
    client11 = base64.b64decode(b11['client_data'])
    negative = {
        'row10_authdata_cdhash_byte_flipped (policy allows the altered value)': rejects(lambda: core.verify_attestation(
            cbor2.dumps(dict(att, authData=alt)), body['key_id'], nonce, replace(identity, cdhashes=(flip(honest, 0),)),
            pem, AT27)),
        'row11_assertion_cdhash_byte_flipped (policy allows the altered value)': rejects(lambda: core.verify_assertion(
            cbor2.dumps(dict(a11, authenticatorData=alt11)), client11, key_e, 0, replace(identity, cdhashes=(honest, flip(honest, 0))))),
        'row11_assertion_checked_with_key_a': rejects(lambda: core.verify_assertion(raw('assertion'), client11, key_a, 0, identity)),
        'row10_attestation_with_row1_challenge': rejects(lambda: core.verify_attestation(raw('enroll'), body['key_id'], n1, identity, pem, AT27)),
        'row10_attestation_category_4_policy': rejects(lambda: core.verify_attestation(
            raw('enroll'), body['key_id'], nonce, replace(identity, categories=(4,)), pem, AT27)),
        'row10_attestation_at_current_time': rejects(lambda: core.verify_attestation(raw('enroll'), body['key_id'], nonce, identity, pem, None)),
    }

    # 4. The release redaction (data/ios/README.md): CDHash unchanged, slot -2 and the developer certificate broken.
    facts = {}
    for variant, cdhash in (('honest', honest), ('modified', modified)):
        blobs = signature_blobs(ipa_executable(variant))
        cd = blobs[0]
        hash_offset = struct.unpack_from('>I', cd, 16)[0]
        slot2, requirements = cd[hash_offset - 64:hash_offset - 32], blobs[2]
        require(sha(cd) == cdhash and slot2.hex().startswith('db8bd126') and sha(requirements).hex().startswith('2e044d61')
                and sha(requirements) != slot2, variant + ' slot -2')
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            (t / 'cd').write_bytes(cd)
            (t / 'cms').write_bytes(blobs[0x10000][8:])
            signer = subprocess.run(['openssl', 'cms', '-verify', '-inform', 'DER', '-in', t / 'cms', '-content', t / 'cd', '-binary',
                                     '-noverify', '-certsout', t / 'certs.pem', '-out', t / 'out'], capture_output=True, text=True)
            require(signer.returncode == 0 and (t / 'out').read_bytes() == cd, variant + ': CMS signer signature over the CodeDirectory')
            pems = ['-----BEGIN' + p for p in (t / 'certs.pem').read_text().split('-----BEGIN')[1:]]
            for i, p in enumerate(pems):
                (t / f'c{i}.pem').write_text(p)
            subjects = [x509.load_pem_x509_certificate(p.encode()).subject.rfc4514_string() for p in pems]
            dev = next(i for i, s in enumerate(subjects) if 'Apple Distribution' in s)
            wwdr = next(i for i, s in enumerate(subjects) if 'Worldwide Developer Relations' in s)
            require('X' * 28 in subjects[dev], 'developer certificate subject is not the X-filled form')
            cert = subprocess.run(['openssl', 'verify', '-no-CAstore', '-no-CApath', '-partial_chain', '-CAfile', t / f'c{wwdr}.pem',
                                   t / f'c{dev}.pem'], capture_output=True, text=True)
            require(cert.returncode != 0 and 'certificate signature failure' in cert.stdout + cert.stderr, variant + ': developer certificate')
        facts[variant] = (f'CDHash {cdhash.hex()[:16]}… unchanged; slot -2 {slot2.hex()[:8]}… ≠ SHA-256(released requirements blob) '
                          f'{sha(requirements).hex()[:8]}…; CMS signer signature over the CodeDirectory verifies; developer certificate '
                          'signature under Apple WWDR G3 fails (certificate signature failure)')
    return {
        'replay_iphone_20260923': f'pass: output at {AT27} equals replay-output-at-1790209000.json; approved-hash accepts rows {approved}; row 12 cdhash_policy_failed',
        'replay_iphone_20261005_xs18': f'pass: output at {ATXS} equals replay-output-at-1791227400.json (cdHash byte flipped, both objects still verify)',
        'os_version': f'pass: {len(lines)} lines equal os_version-output.jsonl',
        'independent_row10': 'pass: 8.2 = SHA-256(authData ‖ SHA-256(challenge)); flags 0xc0; apple_cd_hash_hash_01 = honest CDHash recomputed from the IPA; category 05000000; rpIdHash = SHA-256(App ID); x5c PEMs; root pin',
        'independent_assertions': 'pass: rows 11 and 12 flags 0xc0, CDHash honest and modified',
        'xs_cdhash': 'pass: XS flags 0x40, cdHash 20 bytes, the same map in attestation and assertion',
        'negative_controls': negative,
        'release_redaction': facts,
        'not_checked': ['receipt (retained, not validated)', 'certificate revocation', 'freshness today: archived challenges show transcript binding only',
                        'extension 1.2.840.113635.100.8.6 on the iOS 27 leaf (undecoded)', 'the 20-byte XS cdHash against a computed hash (TestFlight build not retrieved)',
                        'rebuild of the app from source', 'iOS 26 and any release (non-beta) iOS 27 build', 'a second developer team'],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--crypto', action='store_true')
    args = parser.parse_args()
    model, result = validate(HERE)
    if args.crypto:
        result['crypto'] = crypto(HERE)
    print(json.dumps(result, indent=2, ensure_ascii=False))


if __name__ == '__main__':
    main()
