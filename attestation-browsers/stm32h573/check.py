#!/usr/bin/env python3
"""Check the STM32H573 page and its evidence in place.

python3 check.py           page consistency: embedded model, hashes, annotations, source excerpts,
                           and re-decoding of every displayed object into its tree.
python3 check.py --crypto  also: token signatures, leaf <- recovered issuer key, issuer-key
                           recovery and its positive control, pack/leaf binding, NSPE measurement
                           versus the retained image, lifecycle and challenge predicates, the
                           existing research tools, and negative controls that must be rejected.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / 'common')]
import check_page  # noqa: E402
import decode  # noqa: E402

CAPTURE_DATE = datetime(2026, 8, 23, tzinfo=timezone.utc)
SECURED, ZERO = 0x3000, bytes(32)
E, DATA = 'evidence/', '../../data/stm32h573/'
TOKENS = {'nonced': DATA + 'eat_nonced_20260823.hex', 'closed': DATA + 'eat_closed_20260823.hex',
          'live': DATA + 'eat_live_20260823.hex'}
FILES = {'leaf': DATA + 'h573_dua_initattest_leaf.pem', 'fig7_leaf': DATA + 'manual-reference-leaf.pem',
         'issuer': DATA + 'recovered-issuer.pem', 'user_leaf': DATA + 'h573_dua_user_leaf.pem',
         'user_ca': E + 'st_ca_01_dua_user_certificate.pem', 'pack1': DATA + 'h573_pack1_initattest.bin',
         'pack2': DATA + 'h573_pack2_user.bin', 'image': E + 'appli_enc_sign.header-and-tlvs.bin',
         'measurement': E + 'plaintext-measurement.json', 'fig7': E + 'um3254-rev8-fig7.png',
         'findings': 'sources/FINDINGS.md'}
TOOLS = 'sources/'
IMAGE_NAME = 'appli_enc_sign.bin'
IMAGE_SHA256 = '6ce4dc7b3bd83cd24e448ff86e238552cfad0cffc72c2977e3041976beffcc99'  # full file incl. encrypted payload; not included here
# CERT_ST_DUA_*_OFFSET (stm32h573xx.h) as used by stm32h5-stirot/host/reconstruct_h5_cert.py: pubkey, signature, serial.
PACK_OFFSETS = {'pack1': (152, 216, 484), 'pack2': (12, 76, 140)}


def read(root, key):
    return (root / FILES[key]).read_bytes()


def image(root):
    return decode.expand(read(root, 'image'))


def dump(root, key):
    return (root / TOKENS[key]).read_text()


def certs(root):
    from cryptography import x509
    return {k: x509.load_pem_x509_certificate(read(root, k)) for k in ('leaf', 'fig7_leaf', 'user_leaf', 'user_ca')}


def recover_fn(root):
    sys.path.insert(0, str(root / TOOLS))
    import recover_issuer
    return recover_issuer.recover


def validate(root):
    from cryptography.hazmat.primitives import serialization
    model, summary = check_page.validate(root)
    objs = {o['id']: o for o in model['objects']}
    for key in ('nonced',):
        tree = decode.token_tree(dump(root, key), Path(TOKENS[key]).name)
        if tree != objs[key]['tree']:
            raise ValueError('Displayed tree differs from re-decoded token: ' + key)
        if (root / objs[key]['decoder']['output']).read_text() != '\n'.join(decode.diag_text(tree)) + '\n':
            raise ValueError('Decoder output differs from re-decoded token: ' + key)
    parts = (root / objs['certs']['decoder']['output']).read_text().split('\f\n')
    nodes = objs['certs']['tree']['c']
    if len(parts) != len(nodes) or any(n['c'] != decode.openssl_tree(t, n['p']) for n, t in zip(nodes, parts)):
        raise ValueError('Displayed certificate tree differs from the decoded/ openssl output')
    plain = json.loads(read(root, 'measurement'))['measure']
    if objs['image']['tree'] != decode.image_tree(image(root), IMAGE_NAME, plain, IMAGE_SHA256):
        raise ValueError('Displayed image tree differs from re-decoded image')
    c = certs(root)
    tree = decode.issuer_tree(recover_fn(root), [('this board', c['leaf']), ('UM3254 Rev 8 Figure 7', c['fig7_leaf'])],
                              serialization.load_pem_public_key(read(root, 'issuer')), c['user_leaf'], c['user_ca'])
    if tree != objs['issuer']['tree']:
        raise ValueError('Displayed recovery tree differs from recomputation')
    return model, summary


def crypto(root):
    import cbor2
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, utils

    def es256(pub, message, rs):
        pub.verify(utils.encode_dss_signature(int.from_bytes(rs[:32], 'big'), int.from_bytes(rs[32:], 'big')),
                   message, ec.ECDSA(hashes.SHA256()))

    def cose(raw, pub):
        tag = cbor2.loads(raw)
        protected, _, payload, sig = tag.value
        if tag.tag != 18 or protected != bytes.fromhex('a10126'):
            raise ValueError('Not an ES256 COSE_Sign1')
        es256(pub, cbor2.dumps(['Signature1', protected, b'', payload]), sig)
        return cbor2.loads(payload)

    def issued(leaf, issuer_pub):
        issuer_pub.verify(leaf.signature, leaf.tbs_certificate_bytes, ec.ECDSA(hashes.SHA256()))
        if not leaf.not_valid_before_utc <= CAPTURE_DATE <= leaf.not_valid_after_utc:
            raise ValueError('Leaf not valid at capture date')

    def pack_binding(pack, leaf, offsets):
        pub, sig, serial = offsets
        r, s = utils.decode_dss_signature(leaf.signature)
        if (pack[pub:pub + 64] != xy(leaf.public_key())[1:] or pack[sig:sig + 64] != r.to_bytes(32, 'big') + s.to_bytes(32, 'big')
                or int.from_bytes(pack[serial:serial + 10], 'big') != leaf.serial_number):
            raise ValueError('Pack bytes differ from the leaf public key, signature, or serial')

    def xy(pub):
        return pub.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)

    def nspe(claims):
        found = [c for c in claims[-75006] if c[1] == 'NSPE']
        if len(found) != 1:
            raise ValueError('NSPE component absent')
        return found[0]

    def require(ok, msg):
        if not ok:
            raise ValueError(msg)

    def rejects(fn):
        try:
            fn()
        except (ValueError, InvalidSignature, KeyError, IndexError) as exc:
            return f'rejected: {type(exc).__name__} {exc}'.strip()
        raise ValueError('Negative control was accepted')

    def flip(b, i):
        b = bytearray(b)
        b[i] ^= 1
        return bytes(b)

    def tool(name, *args):
        return subprocess.run([sys.executable, str(root / TOOLS / name), *map(str, args)], capture_output=True, text=True)

    c = certs(root)
    leaf, fig7, issuer = c['leaf'], c['fig7_leaf'], serialization.load_pem_public_key(read(root, 'issuer'))
    iak = leaf.public_key()
    raws = {k: decode.split_dump(dump(root, k))[0] for k in TOKENS}
    claims = {k: cose(r, iak) for k, r in raws.items()}
    issued(leaf, issuer)
    issued(fig7, issuer)
    pack_binding(read(root, 'pack1'), leaf, PACK_OFFSETS['pack1'])
    pack_binding(read(root, 'pack2'), c['user_leaf'], PACK_OFFSETS['pack2'])
    recover = recover_fn(root)
    board_set, fig7_set = recover(leaf), recover(fig7)
    require(len(board_set) == 2 and len(fig7_set) == 2, 'Expected two recovery candidates per leaf')
    require(board_set & fig7_set == {xy(issuer).hex()}, 'Candidate intersection is not the pinned recovered key')
    issued(c['user_leaf'], c['user_ca'].public_key())
    require(xy(c['user_ca'].public_key()).hex() in recover(c['user_leaf']), 'Positive control: user CA key not recovered')
    ueid = b'\x01' + hashlib.sha256(xy(iak)).digest()
    require(all(cl[-75009] == ueid for cl in claims.values()), 'INSTANCE_ID is not 0x01 || SHA-256(IAK 04||X||Y)')

    image_bytes, record_at_build = image(root), json.loads(read(root, 'measurement'))
    f = dict(decode.image_facts(image_bytes), digest=record_at_build['measure']['digest'])
    n = nspe(claims['nonced'])
    require(f['digest'] == f['sha_tlv'] == n[2].hex(), 'NSPE measurement differs from the retained image')
    record = dict(f['boot_record'])
    require(record.pop(2) == ZERO and {k: v for k, v in n.items() if k != 2} == record,
            'Boot record TLV differs from the token NSPE entry')
    require(f['signer_id'] == n[5].hex(), 'SIGNER_ID is not SHA-256 of IMAGE_TLV_PUBKEY')
    image_key = serialization.load_der_public_key(f['pubkey'])
    image_key.verify(f['signature'], bytes.fromhex(f['digest']), ec.ECDSA(utils.Prehashed(hashes.SHA256())))
    require(len({nspe(cl)[5] for cl in claims.values()}) == 1, 'NSPE signer differs across tokens')
    old = nspe(claims['closed'])[2]
    require(old == nspe(claims['live'])[2] != n[2], 'Unexpected NSPE pairing across tokens')
    diff = sorted(str(k) for k in claims['live'] if claims['live'][k] != claims['closed'][k])
    require(diff == ['-75002', '-75004'], 'Live and closed tokens differ beyond lifecycle and boot seed: ' + repr(diff))
    host_nonce = re.search(r'host nonce\s+([0-9a-f]{64})', read(root, 'findings').decode()).group(1)
    require(claims['nonced'][-75008].hex() == host_nonce, 'Nonced token challenge differs from the recorded host nonce')
    require(claims['closed'][-75008] == claims['live'][-75008] == ZERO, 'Expected the all-zero SMAK_Appli challenge')

    def secured(cl):
        require(cl[-75002] == SECURED, f'lifecycle 0x{cl[-75002]:04x} is not SECURED 0x3000')

    def fresh(cl):
        require(cl[-75008].hex() == host_nonce, 'challenge differs from the issued host nonce')

    def admit(cl, expected):
        secured(cl)
        require(nspe(cl)[2].hex() == expected, 'NSPE measurement differs from the expected reference')
    admit(claims['nonced'], f['digest'])
    fresh(claims['nonced'])

    st = {}
    for k in TOKENS:
        out = (root / E / f'{k}.st-iat-verifier.txt').read_text()
        tok = json.loads(out[out.index('Token:') + 6:])
        comp = {x['SW_COMPONENT_TYPE']: x for x in tok['SW_COMPONENTS']}
        cl = claims[k]
        bhex = lambda v: "b'" + v.hex().upper() + "'"
        require(tok['CHALLENGE'] == bhex(cl[-75008]) and tok['INSTANCE_ID'] == bhex(cl[-75009])
                and tok['IMPLEMENTATION_ID'] == bhex(cl[-75003]) and tok['BOOT_SEED'] == bhex(cl[-75004])
                and tok['CLIENT_ID'] == cl[-75001] and tok['HARDWARE_ID'] == cl[-75005]
                and all(comp[x[1]]['MEASUREMENT_VALUE'] == bhex(x[2]) and comp[x[1]]['SIGNER_ID'] == bhex(x[5])
                        and comp[x[1]]['SW_COMPONENT_VERSION'] == x[4] for x in cl[-75006]),
                'ST IAT_Verifier output differs from this decoder: ' + k)
        st[k] = tok['SECURITY_LIFECYCLE']

    existing = {}
    for k in TOKENS:
        proc = tool('verify_chain.py', root / TOKENS[k], root / FILES['leaf'], '--ca', root / FILES['issuer'])
        require(proc.returncode == 0 and 'chain OK' in proc.stdout, 'verify_chain.py did not accept ' + k)
        existing[f'verify_chain_{k}'] = 'accepted: chain OK'
    proc = tool('verify_chain.py', root / TOKENS['nonced'], root / FILES['leaf'], '--ca', root / FILES['issuer'],
                '--require-secured', '--expect-nspe', f['digest'])
    require(proc.returncode == 0, 'verify_chain.py rejected the nonced token under the full policy')
    existing['verify_chain_nonced_require_secured_expect_nspe'] = 'accepted'
    proc = tool('recover_issuer.py', root / FILES['leaf'], root / FILES['fig7_leaf'])
    require(proc.returncode == 0 and xy(issuer).hex() in proc.stdout and '1 key(s)' in proc.stdout, 'recover_issuer.py disagreed')
    existing['recover_issuer'] = 'intersection across 2 dies: 1 key = recovered-issuer.pem'
    def existing_rejects(raw, *extra, token=None):
        with tempfile.NamedTemporaryFile('w', suffix='.hex') as scratch:
            scratch.write('' if raw is None else raw.hex())
            scratch.flush()
            proc = tool('verify_chain.py', token or scratch.name, root / FILES['leaf'], '--ca', root / FILES['issuer'], *extra)
        if proc.returncode == 0:
            raise ValueError('verify_chain.py accepted a negative control')
        return f'rejected: exit {proc.returncode}'

    raw = raws['nonced']
    ca_key_at = leaf.tbs_certificate_bytes.index(xy(iak)) + 10
    fig7_sig_broken = fig7.public_bytes(serialization.Encoding.DER)
    fig7_sig_broken = flip(fig7_sig_broken, len(fig7_sig_broken) - 3)
    pk_at = image_bytes.index(f['pubkey']) + 40

    def leaf_with_flipped_key():
        from cryptography import x509
        der = leaf.public_bytes(serialization.Encoding.DER)
        return issued(x509.load_der_x509_certificate(flip(der, der.index(leaf.tbs_certificate_bytes) + ca_key_at)), issuer)

    def broken_fig7_intersection():
        from cryptography import x509
        require(board_set & recover(x509.load_der_x509_certificate(fig7_sig_broken)) == {xy(issuer).hex()},
                'intersection no longer yields the pinned key')

    negative = {
        'token_payload_byte_flipped': rejects(lambda: cose(flip(raw, len(raw) - 80), iak)),
        'token_signature_byte_flipped': rejects(lambda: cose(flip(raw, len(raw) - 1), iak)),
        'token_checked_with_um3254_fig7_leaf_key': rejects(lambda: cose(raw, fig7.public_key())),
        'leaf_public_key_byte_flipped': rejects(leaf_with_flipped_key),
        'st_user_ca_key_substituted_for_recovered_issuer': rejects(lambda: issued(leaf, c['user_ca'].public_key())),
        'fig7_leaf_signature_byte_flipped_breaks_intersection': rejects(broken_fig7_intersection),
        'pack1_public_key_byte_flipped': rejects(lambda: pack_binding(flip(read(root, 'pack1'), 160), leaf, PACK_OFFSETS['pack1'])),
        'recorded_build_measurement_altered_vs_image_tlv': rejects(lambda: require(
            flip(bytes.fromhex(f['digest']), 31).hex() == f['sha_tlv'], 'altered measurement differs from IMAGE_TLV_SHA256')),
        'expected_nspe_reference_altered': rejects(lambda: admit(claims['nonced'], flip(bytes.fromhex(f['digest']), 0).hex())),
        'image_signature_over_altered_digest': rejects(lambda: image_key.verify(
            f['signature'], flip(bytes.fromhex(f['digest']), 0), ec.ECDSA(utils.Prehashed(hashes.SHA256())))),
        'image_pubkey_tlv_byte_flipped_vs_signer_id': rejects(lambda: require(
            decode.image_facts(flip(image_bytes, pk_at))['signer_id'] == n[5].hex(), 'signer id differs from altered key')),
        'closed_token_vs_retained_image_reference': rejects(lambda: admit(claims['closed'], f['digest'])),
        'live_token_secured_lifecycle_predicate': rejects(lambda: secured(claims['live'])),
        'closed_token_host_nonce_predicate': rejects(lambda: fresh(claims['closed'])),
        'existing_verify_chain_altered_token': existing_rejects(flip(raw, len(raw) - 80)),
        'existing_verify_chain_live_require_secured': existing_rejects(None, '--require-secured', token=root / TOKENS['live']),
        'existing_verify_chain_closed_expect_retained_nspe': existing_rejects(None, '--expect-nspe', f['digest'], token=root / TOKENS['closed']),
    }
    candidates_verify = sum(1 for k in board_set if not issued(leaf, ec.EllipticCurvePublicKey.from_encoded_point(
        ec.SECP256R1(), bytes.fromhex(k))))
    return {
        'token_signatures': 'pass: all three COSE_Sign1 (ES256) verify under the IAK in h573_dua_initattest_leaf.pem',
        'leaf_under_recovered_issuer': 'pass: board leaf and UM3254 Figure 7 leaf verify under recovered-issuer.pem; board leaf valid at 2026-08-23 (the Figure 7 leaf verifies by construction of the recovery)',
        'issuer_recovery': f'pass: 2 candidates per leaf; intersection = recovered-issuer.pem {xy(issuer).hex()[:20]}...',
        'single_leaf_ambiguity': f'{candidates_verify} of 2 candidates recovered from the board leaf alone verify it; one leaf cannot choose',
        'recovery_positive_control': 'pass: ST CA 01 for STM32 User key is among the candidates recovered from the H573 DUA user leaf, and that leaf verifies under it',
        'pack_binding': 'pass: PACK1 offsets 152/216/484 hold the leaf public key, signature r||s, and serial; PACK2 12/76/140 likewise for the user leaf',
        'instance_id': 'pass: -75009 = 0x01 || SHA-256(04 || X || Y of the IAK) in all three tokens',
        'nspe_vs_retained_image': f"pass: IMAGE_TLV_SHA256 of the retained image header/TLV areas = nonced NSPE = build-time SHA-256(header || plaintext || zeros || protected TLVs) {f['digest']}",
        'recorded_at_build_not_repeatable_here': record_at_build['build_time_checks'],
        'boot_record_vs_token': 'pass: IMAGE_TLV_BOOT_RECORD equals the nonced NSPE entry except MEASUREMENT_VALUE (zeros in the image)',
        'signer_id': f"pass: NSPE SIGNER_ID = SHA-256(IMAGE_TLV_PUBKEY) {f['signer_id'][:16]}...; image ECDSA signature over the digest verifies; same signer in all three tokens",
        'measurement_tracks_code': f"closed/live NSPE {old.hex()[:16]}... differs from the retained image; that earlier image is not retained",
        'live_vs_closed': 'only -75002 (lifecycle) and -75004 (boot seed) differ',
        'challenge': 'nonced -75008 equals the host nonce recorded in FINDINGS.md; closed and live carry 32 zero bytes',
        'policy_secured_exact_nspe_fresh': 'pass for the nonced token',
        'st_iat_verifier_output_matches': st,
        'existing_tools': existing,
        'negative_controls': negative,
        'not_checked': ['recomputing the measurement from the plaintext (not included: it embeds RSA test private keys; see evidence/plaintext-measurement.json)',
                        'the full appli_enc_sign.bin SHA-256 (encrypted payload not included here; the value is recorded)',
                        'revocation (no CRL or status service is known for this CA)', 'official ST CA certificate, its validity, usage, and name',
                        'SPE and BL measurements (compared at the original bundle build with the licensed package; not rerunnable here)',
                        'IMPLEMENTATION_ID and HARDWARE_ID against ST reference values', 'freshness beyond equality with the recorded nonce (no host log)',
                        'installed image for the closed/live tokens', 'Stm32SecureManagerVerifier contract execution'],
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
