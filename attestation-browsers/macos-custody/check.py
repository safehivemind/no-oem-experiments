#!/usr/bin/env python3
"""Check the Mac custody page and its evidence in place.

python3 check.py           page consistency: embedded model, hashes, annotations, source excerpts,
                           and re-decoding of every object except the two comparisons.
python3 check.py --crypto  also: the unchanged run-time verifier core on all five App Attest
                           check-ins at the historical time, independent key/nonce/CDHash,
                           receiver-key, parcel-authority and category-key checks, negative
                           controls that must be rejected, and the two comparisons rebuilt
                           from those reruns.
Needs cbor2, cryptography and openssl. The run files are read from ../../data/macos/custody/;
decode.py is the macOS App Attest page's decoder (../macos-app-attest/decode.py). Parcel
ciphertexts, probe executables and codesign output are not used; the checks that need them
ran at the original bundle build (README.md).
"""
import argparse
import base64
from dataclasses import replace
from datetime import datetime, timezone
import hashlib
import json
import importlib.util
from pathlib import Path
import re
import subprocess
import sys
import types

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / 'common'), str(HERE.parent / 'macos-app-attest')]
import check_page  # noqa: E402
import decode  # noqa: E402  (../macos-app-attest/decode.py, the native page's repository decoder)

RUN = 'custody-20260916T173508Z'
B = '../../data/macos/custody/'
PARCELS = 'evidence/public-parcels.json'
CREDCERT = 'evidence/volatile-first-credCert.pem'
ROOT_PEM = '../../data/macos/apple-app-attestation-root.pem'
PERSIST = ('persist-store', 'persist-replaced')
VOLATILE = ('volatile-first', 'volatile-restart', 'volatile-modified')
STEPS = PERSIST + VOLATILE
RESULTS = {'volatile-first': ('result-1.json',), 'volatile-restart': ('result-1.json', 'result-2.json'), 'volatile-modified': ('result-1.json',)}
CAPTURE = ('attestation.cbor', 'clientData.bin', 'keyId.txt', 'runtime.json')
PERSIST_FILES = ('custody.json', 'publicKey.bin', 'signature.der')
ROOT_PIN = '1cb9823ba28ba6ad2d33a006941de2ae4f513ef1d4e831b9f7e0fa7b6242c932'
AT_TIME = 1789581600  # 2026-09-16T18:00:00Z, the historical replay time in custody/RESULTS.md


def run_files():
    """Paths of the individual public run files used here (never parcels, probes or codesign output)."""
    files = ['summary.json', 'NetworkKey.swift']
    for s in STEPS:
        files += [f'{s}/{n}' for n in CAPTURE + (PERSIST_FILES if s in PERSIST else RESULTS[s])]
    return [B + f for f in files]


def rd(root, rel):
    return (root / B / rel).read_bytes()


def js(root, rel):
    return json.loads(rd(root, rel))


def att(root, step):
    import cbor2
    return cbor2.loads(rd(root, f'{step}/attestation.cbor'))


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def verifier(root):
    """The run-time snapshots of verifier/core.py and check_evidence.py from data/, imported unchanged.

    data/ does not mirror the package layout, so the modules are registered by name and
    check_evidence.ROOT is pointed at the pinned root in data/ (root() still enforces its fingerprint)."""
    if 'check_evidence' not in sys.modules:
        sys.modules['verifier'] = types.ModuleType('verifier')
        sys.modules['verifier'].core = load_module('verifier.core', root / B / 'sources/verifier-core.py')
        load_module('check_evidence', root / B / 'sources/check_evidence.py').ROOT = root / ROOT_PEM
    return sys.modules['check_evidence'], sys.modules['verifier.core']


def nbytes(value):
    """Byte length of a long hex or base64 string, so the page can fold it; None otherwise."""
    if not isinstance(value, str) or len(value) <= 48:
        return None
    if re.fullmatch(r'(?:[0-9a-f]{2})+', value):
        return len(value) // 2
    if re.fullmatch(r'[A-Za-z0-9+/]+={0,2}', value) and len(value) % 4 == 0:
        return len(base64.b64decode(value))
    return None


def json_tree(value, path=''):
    """Shared tree.json_tree, folding long base64 as well as hex (the run's JSON carries both)."""
    return decode.json_tree(value, path, fold=nbytes)


def label(tree, key, opener=None):
    tree['k'] = key
    if opener:
        tree['o'] = opener
    return tree


def credcert_text(root):
    return subprocess.run(['openssl', 'x509', '-in', str(root / CREDCERT), '-text', '-noout',
                          '-certopt', 'ext_dump'], capture_output=True, text=True, check=True).stdout


def row(group, key, values, comment=None, n=None):
    """One compared field: a child per step, values as displayed strings."""
    node = {'p': f'/{group}/{decode.seg(key)}', 'k': key, 'o': '', 'c': [
        {'p': f'/{group}/{decode.seg(key)}/{s}', 'k': s, 'v': v, **({'n': n or nbytes(v)} if n or nbytes(v) else {})} for s, v in values.items()]}
    return dict(node, m=comment) if comment else node


def same(group, key, values, comment=None):
    if len(set(values.values())) != 1:
        raise ValueError('Expected identical values for ' + key)
    v = next(iter(values.values()))
    return {'p': f'/{group}/{decode.seg(key)}', 'k': key, 'v': v, **({'n': nbytes(v)} if nbytes(v) else {}), **({'m': comment} if comment else {})}


def extensions(root, step):
    auth = att(root, step)['authData']
    return decode.read_cbor(auth, decode.read_cbor(auth, 87)[1])[0]


def comparisons(root, results):
    """Keychain replacement and volatile lifecycle, grouped by the source of each row."""
    hx = lambda b: f"h'{b.hex()}'"
    q = json.dumps
    client = {s: json.loads(rd(root, f'{s}/clientData.bin')) for s in STEPS}
    cd = {s: extensions(root, s)['apple_cd_hash_hash_01'] for s in STEPS}
    kid = {s: rd(root, f'{s}/keyId.txt').decode().strip() for s in STEPS}
    rt = {s: js(root, f'{s}/runtime.json') for s in STEPS}
    cj = {s: js(root, f'{s}/custody.json') for s in PERSIST}
    summary = js(root, 'summary.json')
    admitted = {d['step']: d['admission'] for d in summary['decisions']}
    pr = results['predicates']
    pick = lambda d, steps: {s: d[s] for s in steps}
    keychain = {'p': '', 'k': 'persist-store vs persist-replaced', 'o': '(comparison)', 'm': 'Keychain path; honest code stores, modified code reads', 'c': [
        {'p': '/unchanged', 'k': 'unchanged', 'o': '', 'm': 'decoded; must be equal', 'c': [
            same('unchanged', 'authData.rpIdHash', {s: hx(att(root, s)['authData'][:32]) for s in PERSIST}, 'same App ID'),
            same('unchanged', 'clientData.public_key', {s: client[s]['public_key'] for s in PERSIST}, 'Keychain-held P-256 key'),
            same('unchanged', 'custody.json plaintext_sha256', {s: cj[s]['plaintext_sha256'] for s in PERSIST}, 'written by the probe'),
            same('unchanged', 'custody.json keychain_mode', {s: q(cj[s]['keychain_mode']) for s in PERSIST})]},
        {'p': '/changed', 'k': 'changed', 'o': '', 'm': 'decoded', 'c': [
            row('changed', 'apple_cd_hash_hash_01', {s: hx(cd[s]) for s in PERSIST}, n=32),
            row('changed', 'App Attest keyId', pick(kid, PERSIST), 'new key per check-in'),
            row('changed', 'custody.json mode', {s: q(cj[s]['mode']) for s in PERSIST}),
            row('changed', 'runtime.json variant', {s: q(rt[s]['variant']) for s in PERSIST}, 'written by the probe')]},
        {'p': '/rerun', 'k': 'rerun predicates', 'o': '', 'm': f'check.py, {datetime.fromtimestamp(AT_TIME, timezone.utc):%Y-%m-%dT%H:%MZ}', 'c': [
            row('rerun', 'approved-code policy: CDHash ∈ {persist-store}', pick(pr['approved-code'], PERSIST)),
            row('rerun', 'identity-only policy: no CDHash', pick(pr['identity-only'], PERSIST)),
            row('rerun', 'signature.der over own nonce, Keychain key', pick(results['persistent_signatures'], PERSIST))]},
        {'p': '/archived', 'k': 'archived', 'o': '', 'm': 'summary.json, written by the coordinator', 'c': [
            row('archived', 'decisions[].admission', {s: q(admitted[s]) for s in PERSIST}),
            {'p': '/archived/persistent_replacement_can_use_key', 'k': 'persistent_replacement_can_use_key',
             'v': q(summary['persistent_replacement_can_use_key'])}]}]}
    deliveries = []
    for d in results['deliveries']:
        key = f"{d['step']} · {d['result']}"
        deliveries.append({'p': f'/deliveries/{decode.seg(key)}', 'k': key, 'o': '', 'm': d['parcel'], 'c': [
            {'p': f'/deliveries/{decode.seg(key)}/authorized_session', 'k': 'parcel authorized for', 'v': q(d['authorized_session'])},
            {'p': f'/deliveries/{decode.seg(key)}/ciphertext', 'k': 'ciphertext SHA-256', 'v': d['ciphertext_sha256'][:16] + '…'},
            {'p': f'/deliveries/{decode.seg(key)}/stage', 'k': 'result (probe)', 'v': d['outcome']},
            {'p': f'/deliveries/{decode.seg(key)}/category', 'k': 'category signature', 'v': d['category_signature']}]})
    lifecycle = {'p': '', 'k': 'volatile-first / restart / modified', 'o': '(comparison)', 'm': 'memory-only path; one coordinator', 'c': [
        {'p': '/checkin', 'k': 'check-in', 'o': '', 'm': 'decoded', 'c': [
            row('checkin', 'apple_cd_hash_hash_01', {s: hx(cd[s]) for s in VOLATILE}, n=32),
            row('checkin', 'clientData.ephemeral_public_key', {s: client[s]['ephemeral_public_key'] for s in VOLATILE}, 'receiver key; fresh per process'),
            row('checkin', 'runtime.json pid', {s: str(rt[s]['pid']) for s in VOLATILE}, 'written by the probe')]},
        {'p': '/rerun', 'k': 'rerun predicates', 'o': '', 'm': f'check.py, {datetime.fromtimestamp(AT_TIME, timezone.utc):%Y-%m-%dT%H:%MZ}', 'c': [
            row('rerun', 'approved-code policy: CDHash ∈ {volatile-first}', pick(pr['approved-code'], VOLATILE)),
            row('rerun', 'identity-only policy: no CDHash', pick(pr['identity-only'], VOLATILE))]},
        {'p': '/deliveries', 'k': 'deliveries', 'o': '', 'm': 'in run order', 'c': deliveries},
        {'p': '/archived', 'k': 'archived', 'o': '', 'm': 'summary.json, written by the coordinator', 'c': [
            row('archived', 'decisions[].admission', {s: q(admitted[s]) for s in VOLATILE}),
            *({'p': f'/archived/{k}', 'k': k, 'v': q(summary[k])} for k in (
                'volatile_restart_stale_delivery_rejected', 'old_ciphertext_reauthorized_for_new_session_still_rejected',
                'fresh_checkin_restores_same_category_key', 'modified_restart_denied_release'))]}]}
    return keychain, lifecycle


def trees(root):
    """Every displayed tree except the two comparisons, which --crypto rebuilds from its reruns."""
    import cbor2
    first = rd(root, 'volatile-first/attestation.cbor')
    return {
        'checkin': label(decode.cbor_tree(first, 'attestation'), 'volatile-first/attestation.cbor'),
        'authdata': label(decode.authdata_tree(cbor2.loads(first)['authData']), 'authData', '(bytes, split)'),
        'credcert': {'p': '', 'k': 'credCert', 'o': 'x5c[0]', 'm': 'openssl x509 -text', 'c': decode.openssl_tree(credcert_text(root), '')},
        'clientdata': label(json_tree(json.loads(rd(root, 'volatile-first/clientData.bin'))), 'volatile-first/clientData.bin'),
        'decision': label(json_tree(js(root, 'summary.json')), 'summary.json'),
        'receipt': label(json_tree(js(root, 'volatile-first/result-1.json')), 'volatile-first/result-1.json'),
    }


def validate(root):
    model, summary = check_page.validate(root)
    objs = {o['id']: o for o in model['objects']}
    for key, tree in trees(root).items():
        if tree != objs[key]['tree']:
            raise ValueError('Displayed tree differs from re-decoded evidence: ' + key)
        if (root / objs[key]['decoder']['output']).read_text() != '\n'.join(decode.diag_text(tree)) + '\n':
            raise ValueError('Decoder output differs from re-decoded evidence: ' + key)
    return model, summary


def crypto(root):
    from cryptography import x509
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, utils
    import cbor2
    check_evidence, core = verifier(root)
    Reject = core.Reject
    sha = lambda b: hashlib.sha256(b).digest()
    at = datetime.fromtimestamp(AT_TIME, timezone.utc)
    pub = lambda b64: ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), base64.b64decode(b64))

    def require(ok, msg):
        if not ok:
            raise ValueError(msg)

    def rejects(fn):
        try:
            fn()
        except (ValueError, InvalidSignature, KeyError) as exc:
            return f'rejected: {type(exc).__name__} {exc}'.strip()
        raise ValueError('Negative control was accepted')

    def flip(b, i):
        b = bytearray(b)
        b[i] ^= 1
        return bytes(b)

    summary = js(root, 'summary.json')
    run_manifest = js(root, 'manifest.json')
    for rel in run_files():
        name = rel[len(B):]
        require(run_manifest[name] == hashlib.sha256((root / rel).read_bytes()).hexdigest(), 'run file differs from run manifest: ' + name)
    decided = {d['step']: bytes.fromhex(d['cdhash']) for d in summary['decisions']}
    approved = {s: decided['persist-store' if s in PERSIST else 'volatile-first'] for s in STEPS}
    root_pem = check_evidence.root()  # enforces the pinned root fingerprint
    client = {s: rd(root, f'{s}/clientData.bin') for s in STEPS}
    fields = {s: json.loads(client[s]) for s in STEPS}

    def attest(step, pol, raw=None, challenge=None, anchor=root_pem, at_time=AT_TIME):
        return core.verify_attestation(raw or rd(root, f'{step}/attestation.cbor'), rd(root, f'{step}/keyId.txt').decode().strip(),
                                       challenge or client[step], pol, anchor, at_time)

    def decide(step, pol):
        try:
            attest(step, pol)
            return 'accept'
        except Reject as exc:
            return str(exc)
    predicates = {'approved-code': {s: decide(s, check_evidence.policy(approved[s])) for s in STEPS},
                  'identity-only': {s: decide(s, replace(check_evidence.policy(approved[s]), cdhashes=())) for s in STEPS}}
    require(predicates['approved-code'] == {s: 'accept' if summary_admit else 'cdhash_policy_failed' for s, summary_admit in
                                            ((d['step'], d['admission']) for d in summary['decisions'])}, 'rerun differs from archived admission')
    require(set(predicates['identity-only'].values()) == {'accept'}, 'identity-only policy should accept all five')
    try:
        attest('volatile-first', check_evidence.policy(approved['volatile-first']), at_time=None)
        current = 'accepted'
    except Reject as exc:
        current = f'rejected: {exc}'

    # Independent checks of the Apple-signed bindings, without verifier/core.py.
    for s in STEPS:
        a = att(root, s)
        leaf = x509.load_der_x509_certificate(a['attStmt']['x5c'][0])
        point = leaf.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
        nonce = leaf.extensions.get_extension_for_oid(x509.ObjectIdentifier('1.2.840.113635.100.8.2')).value.value
        require(nonce == bytes.fromhex('3024a1220420') + sha(a['authData'] + sha(client[s])), 'nonce binding ' + s)
        require(sha(point) == base64.b64decode(rd(root, f'{s}/keyId.txt')) == a['authData'][55:87], 'key identity ' + s)
        require(extensions(root, s)['apple_cd_hash_hash_01'] == decided[s], 'attested CDHash differs from coordinator record ' + s)
        require(fields[s]['session'] == f'{RUN}/{s}' and fields[s]['protocol'] == ('custody-persistent/v1' if s in PERSIST else 'custody-volatile/v1'), 'session ' + s)
    x5c = att(root, 'volatile-first')['attStmt']['x5c']
    require(open(root / CREDCERT, 'rb').read() == x509.load_der_x509_certificate(x5c[0]).public_bytes(serialization.Encoding.PEM), 'credCert PEM')
    require(decided['volatile-first'] == decided['volatile-restart'] != decided['volatile-modified'] and decided['persist-store'] != decided['persist-replaced'], 'code identities')
    require(len({fields[s]['ephemeral_public_key'] for s in VOLATILE}) == 3, 'receiver keys must be fresh per process')

    persistent = pub(fields['persist-store']['public_key'])
    require(fields['persist-replaced']['public_key'] == fields['persist-store']['public_key'], 'persistent key changed')
    for s in PERSIST:
        c = js(root, f'{s}/custody.json')
        require(c['public_key'] == fields[s]['public_key'] and rd(root, f'{s}/publicKey.bin') == base64.b64decode(c['public_key']), 'custody.json key ' + s)
        persistent.verify(rd(root, f'{s}/signature.der'), fields[s]['nonce'].encode(), ec.ECDSA(hashes.SHA256()))
    persistent_signatures = {s: 'valid' for s in PERSIST}

    authority_b64 = re.fullmatch(r'let networkPublicKeyBase64 = "([A-Za-z0-9+/=]+)"\n', rd(root, 'NetworkKey.swift').decode()).group(1)
    require(authority_b64 == summary['authority_public_key'], 'NetworkKey.swift differs from summary authority key')
    authority, category = pub(authority_b64), pub(summary['category_public_key'])
    parcels = json.loads((root / PARCELS).read_text())['parcels']
    deliveries = []
    for p in parcels:
        require(run_manifest[p['file']] == run_manifest[p['delivered_to']] == p['file_sha256'], 'parcel commitment vs run manifest')
        require(p['authorized_session'] in {f['session'] for f in fields.values()}, 'authorized session')
        authority.verify(base64.b64decode(p['authorization']), bytes.fromhex(p['signed_message_sha256']), ec.ECDSA(utils.Prehashed(hashes.SHA256())))
        step, name = p['delivered_to'].split('/')
        result = js(root, f"{step}/{name.replace('parcel', 'result')}")
        if result['accepted']:
            require(result['public_key'] == summary['category_public_key'], 'category public key')
            category.verify(base64.b64decode(result['signature']), fields[step]['nonce'].encode(), ec.ECDSA(hashes.SHA256()))
            outcome, sig = 'accepted', 'valid over this process nonce'
        else:
            require(not result['category_key_present'], 'category key present after rejection')
            outcome, sig = f"rejected at {result['stage']}", 'none (no key)'
        deliveries.append({'step': step, 'result': name.replace('parcel', 'result'), 'parcel': p['file'],
                           'authorized_session': p['authorized_session'].split('/')[1],
                           'ciphertext_sha256': p['ciphertext']['sha256'], 'outcome': outcome, 'category_signature': sig})
    ct = {d['step'] + '/' + d['result']: d['ciphertext_sha256'] for d in deliveries}
    require(ct['volatile-first/result-1.json'] == ct['volatile-restart/result-1.json'] == ct['volatile-modified/result-1.json']
            != ct['volatile-restart/result-2.json'], 'replayed ciphertext commitments')

    first_att = att(root, 'volatile-first')
    alt_client = client['volatile-first'].replace(json.dumps(fields['volatile-first']['ephemeral_public_key']).replace('/', '\\/').encode(),
                                                  json.dumps(fields['volatile-restart']['ephemeral_public_key']).replace('/', '\\/').encode())
    require(alt_client != client['volatile-first'], 'receiver-key substitution did not apply')
    cd_at = first_att['authData'].index(decided['volatile-first'])
    alt_raw = cbor2.dumps(dict(first_att, authData=flip(first_att['authData'], cd_at)))
    bad_x5c = cbor2.dumps(dict(first_att, attStmt=dict(first_att['attStmt'], x5c=[flip(x5c[0], len(x5c[0]) - 3), x5c[1]])))
    ca_pem = x509.load_der_x509_certificate(x5c[1]).public_bytes(serialization.Encoding.PEM)
    root_der = x509.load_pem_x509_certificate(root_pem).public_bytes(serialization.Encoding.DER)
    pol = check_evidence.policy(approved['volatile-first'])
    r1 = js(root, 'volatile-first/result-1.json')
    p0 = parcels[0]
    negative = {
        'receiver_key_substituted_in_clientData (restart key)': rejects(lambda: attest('volatile-first', pol, challenge=alt_client)),
        'clientData_from_volatile_restart': rejects(lambda: attest('volatile-first', pol, challenge=client['volatile-restart'])),
        'authData_cdhash_byte_flipped (policy allows the altered value)': rejects(
            lambda: attest('volatile-first', check_evidence.policy(flip(decided['volatile-first'], 0)), raw=alt_raw)),
        'expected_cdhash_altered': rejects(lambda: attest('volatile-first', check_evidence.policy(flip(decided['volatile-first'], 0)))),
        'credcert_signature_byte_flipped': rejects(lambda: attest('volatile-first', pol, raw=bad_x5c)),
        'intermediate_supplied_as_trust_anchor': rejects(lambda: attest('volatile-first', pol, anchor=ca_pem)),
        'root_byte_flipped_vs_pin': rejects(lambda: require(hashlib.sha256(flip(root_der, len(root_der) - 3)).hexdigest() == ROOT_PIN, 'root pin mismatch')),
        'category_signature_checked_against_restart_nonce': rejects(lambda: category.verify(
            base64.b64decode(r1['signature']), fields['volatile-restart']['nonce'].encode(), ec.ECDSA(hashes.SHA256()))),
        'category_signature_checked_under_authority_key': rejects(lambda: authority.verify(
            base64.b64decode(r1['signature']), fields['volatile-first']['nonce'].encode(), ec.ECDSA(hashes.SHA256()))),
        'parcel_signed_digest_byte_flipped': rejects(lambda: authority.verify(
            base64.b64decode(p0['authorization']), flip(bytes.fromhex(p0['signed_message_sha256']), 0), ec.ECDSA(utils.Prehashed(hashes.SHA256())))),
        'parcel_authorization_claimed_by_category_key': rejects(lambda: category.verify(
            base64.b64decode(p0['authorization']), bytes.fromhex(p0['signed_message_sha256']), ec.ECDSA(utils.Prehashed(hashes.SHA256())))),
        'persistent_signature_cross_session (replaced sig, store nonce)': rejects(lambda: persistent.verify(
            rd(root, 'persist-replaced/signature.der'), fields['persist-store']['nonce'].encode(), ec.ECDSA(hashes.SHA256()))),
        'attestation_byte_flipped_vs_run_manifest': rejects(lambda: require(
            hashlib.sha256(flip(rd(root, 'volatile-first/attestation.cbor'), 100)).hexdigest() == run_manifest['volatile-first/attestation.cbor'], 'run manifest mismatch')),
    }
    return {
        'predicates': predicates,
        'persistent_signatures': persistent_signatures,
        'deliveries': deliveries,
        'current_time_volatile_first': current,
        'independent': [
            f'nonce: 1.2.840.113635.100.8.2 = SHA-256(authData || SHA-256(clientData.bin)) for all five check-ins',
            'key: SHA-256(credCert key) = keyId.txt = authData credentialId for all five',
            'CDHash: apple_cd_hash_hash_01 in each attestation = the coordinator-recorded summary.json decisions[].cdhash',
            f'session/protocol: clientData.session = {RUN}/<step>; protocol custody-persistent/v1 or custody-volatile/v1',
            'receiver keys: three distinct ephemeral_public_key values in the volatile check-ins',
            'Keychain key: signature.der of store and replaced both verify under clientData.public_key over their own nonce',
            'authority: NetworkKey.swift constant = summary.authority_public_key; all four parcel authorizations verify over their committed digests',
            'category: result-1 (volatile-first) and result-2 (volatile-restart) signatures verify under summary.category_public_key over each process nonce',
            'commitments: every run file used here and every parcel file hash in the public record matches the run manifest',
            f'chain and ACL via verifier/core.py at {at:%Y-%m-%dT%H:%MZ}; root fingerprint pinned by macos/check_evidence.py root()'],
        'negative_controls': negative,
        'not_checked_here': [
            'parcel ciphertexts (withheld: wrapped category private key); the digest-to-session link was computed at build time',
            'probe executables and codesign output (withheld: they name the author); CDHash extraction from them ran at build time',
            'authority key embedded in the probe executable (build time only)', 'data ciphertexts stored-ciphertext.bin and sealed.bin (withheld)',
            'run config files (withheld: home-directory paths); clientData nonce/session equality with them ran at build time',
            'receipt validity; revocation; freshness today', 'that the process, not the coordinator, produced the category signatures',
            'process termination (SIGKILL) and absence of other copies: lab observations only'],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--crypto', action='store_true')
    args = parser.parse_args()
    model, result = validate(HERE)
    if args.crypto:
        fresh = crypto(HERE)
        objs = {o['id']: o for o in model['objects']}
        for key, tree in zip(('keychain', 'lifecycle'), comparisons(HERE, fresh)):
            if tree != objs[key]['tree'] or (HERE / objs[key]['decoder']['output']).read_text() != '\n'.join(decode.diag_text(tree)) + '\n':
                raise ValueError('Rerun differs from the displayed comparison: ' + key)
        result['crypto'] = fresh
    print(json.dumps(result, indent=2, ensure_ascii=False))


if __name__ == '__main__':
    main()
