#!/usr/bin/env python3
"""Check the macOS App Attest page and its evidence in place.

python3 check.py           page consistency: embedded model, hashes, annotations, source excerpts,
                           and re-decoding of every object except the comparison into the displayed tree.
python3 check.py --crypto  also: the unchanged repository verifier functions (check_evidence.py,
                           replay_matrix.py, verifier/core.py) at the historical time, an independent
                           second implementation of the chain, nonce, key, CDHash and assertion checks,
                           negative controls that must be rejected, and the comparison object rebuilt
                           from those reruns.
The probe executables are withheld (their signature names the author). The CDHash here is SHA-256
of evidence/codedirectory/<step>.bin, the CodeDirectory blob cut from each executable; the check of
code-page hashes against the executables ran at the original bundle build only.
Needs cbor2, cryptography and openssl.
"""
import argparse
import base64
from dataclasses import replace
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import types

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / 'common')]
import check_page  # noqa: E402
import decode  # noqa: E402

DATA = '../../data/macos/'
CAPTURES = DATA + 'code-substitution/'
ROOT_PEM = DATA + 'apple-app-attestation-root.pem'
CORE = DATA + 'custody/sources/verifier-core.py'  # byte-identical to apple-workspace/verifier/core.py as run
E = 'evidence/'
STEPS = ('a-enroll', 'a-assert', 'b-old-key', 'b-enroll', 'b-assert', 'a-restored')
PAIR = ('a-assert', 'b-old-key')
APP_ID = 'DC9JH5DRMY.dev.dsmack.provider'
TEAM_ID = 'DC9JH5DRMY'
ROOT_PIN = '1cb9823ba28ba6ad2d33a006941de2ae4f513ef1d4e831b9f7e0fa7b6242c932'
AT_TIME = 1789567200  # 2026-09-16T14:00:00Z, the historical replay time in apple-workspace/macos/RESULTS.md
ACL_B64 = 'MEAMAjExMDowCQwCb2uhAwEB/zAJDAJvYaEDAQH/MAsMBG9kZWyhAwEB/zAVDARvc2duoAYMBHJzZWMwBaYDAgEB'
CERTS = [E + 'certs/credCert.pem', E + 'certs/apple-app-attestation-ca-1.pem', ROOT_PEM]


def cap(step, name):
    return HERE / CAPTURES / 'captures' / step / name


def challenge(step):
    return HERE / CAPTURES / (step + '.challenge')


def cd_blob(step):
    return (HERE / E / 'codedirectory' / (step + '.bin')).read_bytes()


def evidence_object(step):
    return 'attestation.cbor' if step.endswith('enroll') else 'assertion.cbor'


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def verifier():
    """The unchanged verifier/core.py (from data/), check_evidence.py and replay_matrix.py, imported as run.

    data/ does not mirror the apple-workspace package layout, so the modules are registered by name and
    check_evidence.ROOT is pointed at the pinned root in data/ (root() still enforces its fingerprint)."""
    if 'replay_matrix' not in sys.modules:
        sys.modules['verifier'] = types.ModuleType('verifier')
        sys.modules['verifier'].core = load_module('verifier.core', HERE / CORE)
        ce = load_module('check_evidence', HERE / E / 'macos/check_evidence.py')
        ce.ROOT = HERE / ROOT_PEM
        load_module('replay_matrix', HERE / E / 'macos/replay_matrix.py')
    return sys.modules['check_evidence'], sys.modules['verifier.core'], sys.modules['replay_matrix']


def cd_facts(cd):
    hash_offset, ident_offset, n_special, n_code = struct.unpack_from('>IIII', cd, 16)
    team_offset = struct.unpack_from('>I', cd, 48)[0]
    return {'special': {i: cd[hash_offset - 32 * i:hash_offset - 32 * (i - 1)] for i in range(1, n_special + 1)},
            'identifier': cd[ident_offset:cd.index(b'\0', ident_offset)].decode(),
            'team': cd[team_offset:cd.index(b'\0', team_offset)].decode(),
            'pages': [cd[hash_offset + 32 * i:hash_offset + 32 * (i + 1)] for i in range(n_code)]}


def describe_cd(cd):
    """check_evidence.describe_code_directory's fields that the CodeDirectory itself holds (all but superblob)."""
    if struct.unpack_from('>II', cd) != (0xfade0c02, len(cd)):
        raise ValueError('not a CodeDirectory blob')
    length, version, flags, hash_offset, ident_offset, n_special, n_code, code_limit = struct.unpack_from('>8I', cd, 4)
    hash_size, hash_type, page_log = cd[36], cd[37], cd[39]
    special = {}
    for i in range(1, n_special + 1):
        h = cd[hash_offset - i * hash_size:hash_offset - (i - 1) * hash_size]
        special[f'-{i} {sys.modules["check_evidence"].SPECIAL_SLOTS.get(i, "?")}'] = None if h == b'\0' * hash_size else h.hex()
    return {'identifier': cd[ident_offset:cd.index(b'\0', ident_offset)].decode(), 'version': hex(version), 'flags': hex(flags),
            'hash_type': hash_type, 'hash_size': hash_size, 'page_size': 1 << page_log, 'code_limit': code_limit,
            'n_code_slots': n_code, 'n_special_slots': n_special, 'special_slots': special,
            'code_slots': {'count': n_code, 'first': cd[hash_offset:hash_offset + hash_size].hex(),
                           'last': cd[hash_offset + (n_code - 1) * hash_size:hash_offset + n_code * hash_size].hex()},
            'cdhash': hashlib.sha256(cd).hexdigest()}


def load(step):
    import cbor2
    return cbor2.loads(cap(step, evidence_object(step)).read_bytes())


def comparison(results):
    """Honest assertion vs modified-code assertion under the same key, plus the six-step replay.

    Decoded rows come from the capture bytes and extracted CodeDirectories; predicate rows from
    check.py --crypto results; archived rows verbatim from matrix-verdict.json.
    """
    verifier()
    auth = {s: load(s)['authenticatorData'] for s in PAIR}
    ext = {s: decode.read_cbor(auth[s], 37)[0] for s in PAIR}
    cd = {s: describe_cd(cd_blob(s)) for s in PAIR}
    facts = {s: cd_facts(cd_blob(s)) for s in PAIR}
    client = {s: json.loads(cap(s, 'clientData.bin').read_bytes()) for s in PAIR}

    def same(key, values, comment=None):
        if len(set(values.values())) != 1:
            raise ValueError('Expected identical values for ' + key)
        return {'p': f'/unchanged/{decode.seg(key)}', 'k': key, 'v': next(iter(values.values())), **({'m': comment} if comment else {})}

    def pair(group, key, values, comment=None, n=None):
        node = {'p': f'/{group}/{decode.seg(key)}', 'k': key, 'o': '', 'c': [
            {'p': f'/{group}/{decode.seg(key)}/{s}', 'k': s, 'v': values[s], **({'n': n} if n else {})} for s in PAIR]}
        return dict(node, m=comment) if comment else node

    hx = lambda b: f"h'{b.hex()}'"
    changed_pages = [str(i) for i, (x, y) in enumerate(zip(*(facts[s]['pages'] for s in PAIR))) if x != y]
    archived = {r['step']: r for r in json.loads((HERE / E / 'matrix-verdict.json').read_text())['results']}
    pred = results['pair_predicates']
    return {'p': '', 'k': 'a-assert vs b-old-key', 'o': '', 'm': 'honest vs modified code, both key A', 'c': [
        {'p': '/unchanged', 'k': 'unchanged', 'o': '', 'm': 'decoded; must be equal', 'c': [
            same('authenticatorData.rpIdHash', {s: hx(auth[s][:32]) for s in PAIR}),
            same('App Attest key (keyId.txt)', {s: cap(s, 'keyId.txt').read_text().strip() for s in PAIR}, 'key A'),
            same('authenticatorData.flags', {s: f'0x{auth[s][32]:02x}' for s in PAIR}),
            same('extensions.apple_validation_category_01', {s: hx(ext[s]['apple_validation_category_01']) for s in PAIR}),
            same('extensions.apple_cd_hash_type_01', {s: hx(ext[s]['apple_cd_hash_type_01']) for s in PAIR}),
            same('CodeDirectory identifier, teamID', {s: f"{facts[s]['identifier']}, {facts[s]['team']}" for s in PAIR}),
            same('CodeDirectory slot -5 Entitlements', {s: cd[s]['special_slots']['-5 Entitlements'] for s in PAIR}, 'CDhash opt-in'),
            same('CodeDirectory slots -1…-7 (all)', {s: 'identical' if cd[PAIR[0]]['special_slots'] == cd[s]['special_slots'] else 'differ' for s in PAIR})]},
        {'p': '/changed', 'k': 'changed', 'o': '', 'm': 'decoded', 'c': [
            pair('changed', 'extensions.apple_cd_hash_hash_01', {s: hx(ext[s]['apple_cd_hash_hash_01']) for s in PAIR}, n=32),
            pair('changed', 'SHA-256(CodeDirectory) of retained probe', {s: cd[s]['cdhash'] for s in PAIR}),
            {'p': '/changed/code-pages', 'k': 'code-page hash slots that differ', 'v': 'slot ' + ', '.join(changed_pages) + f" of {cd[PAIR[0]]['n_code_slots']} code-page slots",
             'm': 'page 0 = first 16 KiB'},
            pair('changed', 'authenticatorData.signCount', {s: str(int.from_bytes(auth[s][33:37], 'big')) for s in PAIR}),
            pair('changed', 'clientData.step', {s: json.dumps(client[s]['step']) for s in PAIR}, 'one challenge per step'),
            pair('changed', 'clientData.nonce', {s: json.dumps(client[s]['nonce']) for s in PAIR})]},
        {'p': '/rerun', 'k': 'rerun predicates', 'o': '', 'm': f'check.py, {datetime.fromtimestamp(AT_TIME, timezone.utc):%Y-%m-%dT%H:%MZ}', 'c': [
            pair('rerun', name, pred[name]) for name in pred]},
        {'p': '/archived', 'k': 'archived verdict', 'o': '', 'm': 'matrix-verdict.json, 2026-09-16', 'c': [
            pair('archived', key, {s: json.dumps(archived[s][key]) for s in PAIR}) for key in ('signature', 'counter', 'decision', 'identity_only_policy')]},
        {'p': '/six-step', 'k': 'six-step replay', 'o': '', 'm': 'replay_matrix.py rerun', 'c': [
            {'p': f'/six-step/{r["step"]}', 'k': r['step'], 'v': f"{'key A' if r['step'] in ('a-enroll', 'a-assert', 'b-old-key', 'a-restored') else 'key B'} · "
             f"CDHash {r['cdhash'][:8]}… · counter {r.get('counter', 0)} · {r['decision']}"} for r in results['replay_matrix_rerun']]}]}


def openssl_text(rels):
    return '\f\n'.join(subprocess.run(['openssl', 'x509', '-in', str(HERE / r), '-text', '-noout', '-certopt', 'ext_dump'],
                                      capture_output=True, text=True, check=True).stdout for r in rels)


def recorded_codedirectory():
    return json.loads((HERE / 'decoded/codedirectory.json').read_text())


def trees():
    """Every displayed tree except the comparison, which --crypto rebuilds from its reruns."""
    import cbor2
    enroll = cap('a-enroll', 'attestation.cbor').read_bytes()
    return {'enroll': decode.cbor_tree(enroll, 'attestation'),
            'authdata': decode.authdata_tree(cbor2.loads(enroll)['authData']),
            'codedir': decode.json_tree(recorded_codedirectory()),
            'assertion': decode.cbor_tree(cap('a-assert', 'assertion.cbor').read_bytes(), 'assertion'),
            'modified': decode.cbor_tree(cap('b-old-key', 'assertion.cbor').read_bytes(), 'assertion')}


def validate(root):
    model, summary = check_page.validate(root)
    objs = {o['id']: o for o in model['objects']}
    verifier()
    for key, tree in trees().items():
        if tree != objs[key]['tree']:
            raise ValueError('Displayed tree differs from re-decoded evidence: ' + key)
        if (root / objs[key]['decoder']['output']).read_text() != '\n'.join(decode.diag_text(tree)) + '\n':
            raise ValueError('Decoder output differs from re-decoded evidence: ' + key)
    recorded = recorded_codedirectory()
    if describe_cd(cd_blob('a-enroll')) != {k: v for k, v in recorded.items() if k != 'superblob'}:
        raise ValueError('Extracted CodeDirectory differs from the recorded check_evidence.py --dump-codedirectory output')
    parts = (root / objs['chain']['decoder']['output']).read_text().split('\f\n')
    certs = objs['chain']['tree']['c']
    if len(parts) != len(certs) or any(n['c'] != decode.openssl_tree(t, n['p']) for n, t in zip(certs, parts)):
        raise ValueError('Displayed certificate tree differs from the recorded openssl output')
    return model, summary


def crypto(root):
    import cbor2
    from cryptography import x509
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    check_evidence, core, replay_matrix = verifier()
    Reject = core.Reject
    at = datetime.fromtimestamp(AT_TIME, timezone.utc)
    sha = lambda b: hashlib.sha256(b).digest()

    def rejects(fn):
        try:
            fn()
        except (ValueError, InvalidSignature, KeyError, IndexError, AssertionError) as exc:
            return f'rejected: {type(exc).__name__} {exc}'.strip()
        raise ValueError('Negative control was accepted')

    def require(ok, msg):
        if not ok:
            raise ValueError(msg)

    def flip(b, i):
        b = bytearray(b)
        b[i] ^= 1
        return bytes(b)

    def check_evidence_run(step, digest, at_time=AT_TIME):
        """check_evidence.py main() for a capture, with the CDHash taken from the extracted CodeDirectory."""
        result = core.verify_attestation(cap(step, 'attestation.cbor').read_bytes(), cap(step, 'keyId.txt').read_text().strip(),
                                         cap(step, 'clientData.bin').read_bytes(), check_evidence.policy(digest), check_evidence.root(), at_time)
        result.pop('receipt')
        return dict(result, expected_cdhash=digest.hex(), status='verified_capture_not_membership_admission')

    def replay(edit=None):
        """replay_matrix.replay() unchanged, over a temporary evidence tree whose captures/<step>/probe holds the
        extracted CodeDirectory, with code_directory_hash bound to SHA-256 of that blob."""
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            for s in STEPS:
                (base / 'captures' / s).mkdir(parents=True)
                for n in ('keyId.txt', 'clientData.bin', evidence_object(s)):
                    shutil.copyfile(cap(s, n), base / 'captures' / s / n)
                (base / 'captures' / s / 'probe').write_bytes(cd_blob(s))
                shutil.copyfile(challenge(s), base / (s + '.challenge'))
            if edit:
                edit(base)
            replay_matrix.code_directory_hash = sha
            return json.loads(json.dumps(replay_matrix.replay(base, AT_TIME), sort_keys=True))

    # Independent second implementation of the Apple-rooted enrollment checks.
    def chain_check(ders, root_der, pin):
        certs = [x509.load_der_x509_certificate(d) for d in ders + [root_der]]
        for child, parent in zip(certs, certs[1:] + certs[-1:]):
            require(child.issuer == parent.subject, 'issuer/subject link broken')
            parent.public_key().verify(child.signature, child.tbs_certificate_bytes, ec.ECDSA(child.signature_hash_algorithm))
            require(child.not_valid_before_utc <= at <= child.not_valid_after_utc, 'certificate not valid at replay time')
        require([c.extensions.get_extension_for_class(x509.BasicConstraints).value.ca for c in certs] == [False, True, True], 'CA flags')
        require(hashlib.sha256(root_der).hexdigest() == pin, 'root is not the pinned Apple App Attestation Root CA')
        return certs[0]

    def ext(cert, oid):
        return cert.extensions.get_extension_for_oid(x509.ObjectIdentifier('1.2.840.113635.100.8.' + oid)).value.value

    root_der = x509.load_pem_x509_certificate((root / ROOT_PEM).read_bytes()).public_bytes(serialization.Encoding.DER)
    att = load('a-enroll')
    auth, x5c = att['authData'], att['attStmt']['x5c']
    for rel, der in zip(CERTS, x5c):
        require(x509.load_pem_x509_certificate((root / rel).read_bytes()).public_bytes(serialization.Encoding.DER) == der, 'certificate PEM differs from x5c')
    client = cap('a-enroll', 'clientData.bin').read_bytes()
    require(client == challenge('a-enroll').read_bytes(), 'clientData differs from the saved verifier challenge')
    leaf = chain_check(x5c, root_der, ROOT_PIN)
    point = leaf.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    key_id = base64.b64decode(cap('a-enroll', 'keyId.txt').read_text().strip())
    cn = leaf.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value
    cose, cose_end = decode.read_cbor(auth, 87)
    extensions = decode.read_cbor(auth, cose_end)[0]
    require(sha(point) == key_id == auth[55:87] == bytes.fromhex(cn), 'key identity mismatch')
    require(cose == {1: 2, 3: -7, -1: 1, -2: point[1:33], -3: point[33:]}, 'COSE key differs from credCert key')
    require(ext(leaf, '2') == bytes.fromhex('3024a1220420') + sha(auth + sha(client)), 'nonce extension mismatch')
    require(ext(leaf, '6') == bytes.fromhex('3046a3440442') + base64.b64decode(ACL_B64), 'Mac ACL differs from Apple documentation')
    require(auth[:32] == sha(APP_ID.encode()) and APP_ID.encode() in ext(leaf, '5'), 'App ID binding')
    require(auth[37:53] == b'appattest' + b'\0' * 7 and auth[33:37] == b'\0' * 4, 'aaguid/counter')
    cd = cd_blob('a-enroll')
    cdhash = sha(cd)
    f = cd_facts(cd)
    require(extensions['apple_cd_hash_hash_01'] == cdhash, 'CDHash differs from the extracted CodeDirectory')
    require(extensions['apple_cd_hash_type_01'] == b'\x02' and extensions['apple_validation_category_01'] == b'\x03\0\0\0', 'type/category')
    require(f['team'] == TEAM_ID and f['identifier'] == 'dev.dsmack.provider', 'CodeDirectory team/identifier')
    ent = cap('a-enroll', 'entitlements.plist').read_bytes()
    require(f['special'][1] == sha(cap('a-enroll', 'Info.plist').read_bytes()), 'Info.plist slot')
    require(f['special'][5] == sha(bytes.fromhex('fade7171') + (8 + len(ent)).to_bytes(4, 'big') + ent) and b'<string>CDhash</string>' in ent,
            'entitlements slot')
    public_key = base64.b64encode(point).decode()
    first = cbor2.loads(cap('a-assert', 'assertion.cbor').read_bytes())
    leaf.public_key().verify(first['signature'], sha(first['authenticatorData'] + sha(cap('a-assert', 'clientData.bin').read_bytes())),
                             ec.ECDSA(hashes.SHA256()))

    # The unchanged repository verifier functions.
    existing = check_evidence_run('a-enroll', cdhash)
    require(existing['expected_cdhash'] == cdhash.hex(), 'check_evidence')
    rerun = replay()
    require(rerun == json.loads((root / E / 'historical-matrix-verdict.json').read_text()), 'replay differs from archived historical verdict')
    try:
        check_evidence_run('a-enroll', cdhash, at_time=None)
        current_time = 'accepted'
    except Reject as exc:
        current_time = f'rejected: {exc}'

    enrolled = {s: sha(cd_blob(s)) for s in STEPS}
    approved = check_evidence.policy(enrolled['a-enroll'])

    def decision(step, pol):
        try:
            core.verify_assertion(cap(step, 'assertion.cbor').read_bytes(), cap(step, 'clientData.bin').read_bytes(), public_key,
                                  {'a-assert': 0, 'b-old-key': 1}[step], pol)
            return 'accept'
        except Reject as exc:
            return str(exc)
    pair_predicates = {
        'identity-only policy: App ID, key A, counter; no CDHash': {s: decision(s, replace(approved, cdhashes=())) for s in PAIR},
        'approved-code policy: CDHash ∈ {A}': {s: decision(s, approved) for s in PAIR},
        'policy with CDHash B only': {s: decision(s, check_evidence.policy(enrolled['b-old-key'])) for s in PAIR}}

    raw_att = cap('a-enroll', 'attestation.cbor').read_bytes()
    key_text = cap('a-enroll', 'keyId.txt').read_text().strip()
    root_pem = check_evidence.root()

    def attest(raw=raw_att, challenge_bytes=client, pol=approved, anchor=root_pem):
        return core.verify_attestation(raw, key_text, challenge_bytes, pol, anchor, AT_TIME)

    def attest_with(new_auth=None, new_x5c=None, pol=approved):
        obj = dict(att, attStmt=dict(att['attStmt'], x5c=new_x5c or x5c), authData=new_auth or auth)
        return attest(cbor2.dumps(obj), pol=pol)

    ca_pem = x509.load_der_x509_certificate(x5c[1]).public_bytes(serialization.Encoding.PEM)
    alt_auth = flip(auth, auth.index(cdhash))
    ext_at = x5c[0].index(APP_ID.encode())
    sig_raw = cap('a-assert', 'assertion.cbor').read_bytes()
    sig_obj = cbor2.loads(sig_raw)
    alt_assert_auth = flip(sig_obj['authenticatorData'], sig_obj['authenticatorData'].index(cdhash))
    b_public = core.verify_attestation(
        cap('b-enroll', 'attestation.cbor').read_bytes(), cap('b-enroll', 'keyId.txt').read_text().strip(),
        cap('b-enroll', 'clientData.bin').read_bytes(), check_evidence.policy(enrolled['b-enroll']), root_pem, AT_TIME)['public_key']
    a_client = cap('a-assert', 'clientData.bin').read_bytes()

    def flip_b_old_key_signature(base):
        target = base / 'captures/b-old-key/assertion.cbor'
        data = target.read_bytes()
        sig = cbor2.loads(data)['signature']
        target.write_bytes(flip(data, data.index(sig) + len(sig) - 1))

    negative = {
        'enrollment_authdata_cdhash_byte_flipped (policy allows the altered value)': rejects(
            lambda: attest_with(new_auth=alt_auth, pol=check_evidence.policy(flip(cdhash, 0)))),
        'credcert_signature_byte_flipped': rejects(lambda: attest_with(new_x5c=[flip(x5c[0], len(x5c[0]) - 3), x5c[1]])),
        'credcert_app_id_extension_byte_flipped': rejects(lambda: attest_with(new_x5c=[flip(x5c[0], ext_at), x5c[1]])),
        'intermediate_supplied_as_trust_anchor': rejects(lambda: attest(anchor=ca_pem)),
        'root_certificate_byte_flipped_vs_pin': rejects(lambda: chain_check(x5c, flip(root_der, len(root_der) - 3), ROOT_PIN)),
        'different_root_pin': rejects(lambda: chain_check(x5c, root_der, hashlib.sha256(b'other root').hexdigest())),
        'challenge_from_another_step': rejects(lambda: attest(challenge_bytes=challenge('b-enroll').read_bytes())),
        'wrong_app_id_policy': rejects(lambda: attest(pol=check_evidence.policy(cdhash, 'DC9JH5DRMY.dev.dsmack.other'))),
        'expected_cdhash_altered': rejects(lambda: attest(pol=check_evidence.policy(flip(cdhash, 0)))),
        'app_store_only_category_policy': rejects(lambda: attest(pol=replace(approved, categories=(4,)))),
        'codedirectory_byte_flipped_vs_attested_cdhash': rejects(lambda: attest(pol=check_evidence.policy(sha(flip(cd, 100))))),
        'assertion_signature_byte_flipped': rejects(lambda: core.verify_assertion(
            cbor2.dumps(dict(sig_obj, signature=flip(sig_obj['signature'], 20))), a_client, public_key, 0, approved)),
        'assertion_cdhash_byte_flipped (policy allows the altered value)': rejects(lambda: core.verify_assertion(
            cbor2.dumps(dict(sig_obj, authenticatorData=alt_assert_auth)), a_client, public_key, 0,
            replace(approved, cdhashes=(cdhash, flip(cdhash, 0))))),
        'assertion_counter_replay': rejects(lambda: core.verify_assertion(sig_raw, a_client, public_key, 1, approved)),
        'assertion_checked_with_key_b': rejects(lambda: core.verify_assertion(sig_raw, a_client, b_public, 0, replace(approved, cdhashes=()))),
        'assertion_with_other_client_data': rejects(lambda: core.verify_assertion(sig_raw, client, public_key, 0, approved)),
        'check_evidence_with_modified_codedirectory': rejects(lambda: check_evidence_run('a-enroll', enrolled['b-enroll'])),
        'replay_matrix_b_old_key_signature_byte_flipped': rejects(lambda: replay(flip_b_old_key_signature)),
    }
    return {
        'apple_chain_independent': f'pass: credCert -> Apple App Attestation CA 1 -> pinned root (SHA-256 {ROOT_PIN[:16]}…), signatures, issuer links, CA flags, validity at {at:%Y-%m-%dT%H:%MZ}',
        'key_identity': 'pass: SHA-256(credCert key) = keyId.txt = authData credentialId = credCert subject CN; COSE key = credCert key',
        'nonce_binding': 'pass: extension 1.2.840.113635.100.8.2 = SHA-256(authData || SHA-256(clientData)); clientData = saved a-enroll.challenge',
        'app_id_binding': f'pass: rpIdHash = SHA-256("{APP_ID}"); the App ID string also appears in 1.2.840.113635.100.8.5',
        'mac_acl': 'pass: 1.2.840.113635.100.8.6 equals the aclBlob string in Apple\'s validation article',
        'cdhash_vs_extracted_codedirectory': f'pass: apple_cd_hash_hash_01 = SHA-256(evidence/codedirectory/a-enroll.bin) = {cdhash.hex()}',
        'codedirectory_contents': f'pass: identifier dev.dsmack.provider, teamID {TEAM_ID}; slot -1 = SHA-256(Info.plist), slot -5 = SHA-256(entitlements blob rebuilt from entitlements.plist, which holds the CDhash opt-in)',
        'first_assertion_signature': 'pass: a-assert signature verifies under the credCert key (independent of verifier/core.py)',
        'existing_check_evidence': f"pass: status {existing['status']}, expected_cdhash {existing['expected_cdhash'][:16]}…, at {at:%Y-%m-%dT%H:%MZ}",
        'existing_replay_matrix': 'pass: replay() output at the historical time equals the archived historical-matrix-verdict.json',
        'replay_matrix_rerun': rerun['results'],
        'current_time_check_evidence': current_time,
        'pair_predicates': pair_predicates,
        'negative_controls': negative,
        'build_time_only': ['code-page hashes of all six probe executables against their CodeDirectories (check_evidence.code_directory_hash)',
                            'CandidateCDHashFull in each codesign -d output', 'CodeDirectory cut from each executable = evidence/codedirectory/<step>.bin',
                            'slots -2 Requirements and -7 DER entitlements; CMS wrapper at slot 0x10000',
                            'negative control: probe code-page byte flipped'],
        'not_checked': ['receipt (retained, not validated; Apple fraud-metric call not made)', 'certificate revocation',
                        'freshness today: archived challenges show transcript binding only', 'CMS signature and developer certificate inside the probe',
                        'resource-directory slot -3 (CodeResources not retained)', 'rebuild of Probe.swift to the same CodeDirectory',
                        'strict bundle codesign verification (performed on the Mac only)',
                        'iOS behaviour (separate page)', 'a second, independent developer team', 'Keychain custody (separate page)'],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--crypto', action='store_true')
    args = parser.parse_args()
    model, result = validate(HERE)
    if args.crypto:
        fresh = crypto(HERE)
        tree = comparison(fresh)
        obj = next(o for o in model['objects'] if o['id'] == 'compare')
        if tree != obj['tree'] or (HERE / obj['decoder']['output']).read_text() != '\n'.join(decode.diag_text(tree)) + '\n':
            raise ValueError('Rerun differs from the displayed comparison')
        result['crypto'] = fresh
    print(json.dumps(result, indent=2, ensure_ascii=False))


if __name__ == '__main__':
    main()
