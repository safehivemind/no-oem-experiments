#!/usr/bin/env python3
"""Check the Play Integrity (standard) page and its evidence in place.

python3 check.py           page consistency: embedded model, hashes, annotations, source excerpts,
                           and re-decoding of every object into the displayed tree (standard library only).
python3 check.py --crypto  also: requestHash = base64url(SHA-256(receipt)) at the phone, in Google's
                           verdict and in the earlier pair; receipt signature under the attested leaf key;
                           signer digest three ways (key attestation, verdict, release certificate);
                           Key Attestation chain to the published Google root; the sealed result bytes vs
                           report_data in the TDX quote, the quote signature under its embedded key, and
                           the measurements vs the recorded DCAP appraisal; negative controls.
"""
import argparse
import base64
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / 'common'), str(HERE.parent / 'pixel6a')]
import check_page  # noqa: E402
import decode  # noqa: E402  (../pixel6a/decode.py, the Key Attestation decoder)
import pi_decode  # noqa: E402

E = 'evidence/'
FILES = {'capture': E + 'capture-e93114ac.json', 'recorded': E + 'independent-verification.json',
         'first_decode': E + 'first-play-decode.json', 'first_capture': E + 'capture-809337b5.json',
         'chain': 'decoded/key-attestation-chain.pem', 'roots': '../../data/pixel/roots.json'}
VERDICT_TIME = datetime.fromtimestamp(1790530752693 / 1000, timezone.utc)
PACKAGE = 'computer.teleport.tracedemo'


def read(root, key):
    return (root / FILES[key]).read_bytes()


def load(root):
    """The archived server response for capture e93114ac and the byte strings inside it."""
    cap = json.loads(read(root, 'capture'))
    sr = cap['server_result']
    if cap['capture'] != sr['phone_evidence']:
        raise ValueError('Phone submission differs from the server’s copy of it')
    result = base64.b64decode(sr['result_b64'])
    if json.loads(result) != sr['result']:
        raise ValueError('result_b64 does not decode to result')
    return {'cap': cap, 'sr': sr, 'result': result, 'receipt': base64.b64decode(cap['capture']['receipt_b64']),
            'quote': bytes.fromhex(sr['seal']['quote']['quote']), 'statement': base64.b64decode(sr['release']['statement_b64']),
            'release_quote': bytes.fromhex(sr['release']['seal']['quote']['quote'])}


def chain_pem(cap):
    return ''.join('-----BEGIN CERTIFICATE-----\n' + base64.encodebytes(base64.b64decode(c)).decode() + '-----END CERTIFICATE-----\n'
                   for c in cap['capture']['certificate_chain'])


def chain_texts(root, obj):
    return (root / obj['decoder']['output']).read_text().split('\f\n')


def trees(root, model):
    """Re-derive every displayed tree from the packaged evidence and decoder output."""
    objs = {o['id']: o for o in model['objects']}
    ev = load(root)
    if read(root, 'chain').decode() != chain_pem(ev['cap']):
        raise ValueError('Packaged chain.pem differs from the certificates in the capture')
    ders = decode.pem_ders(read(root, 'chain').decode())
    parts = chain_texts(root, objs['chain'])
    kd = decode.keydesc_tree(decode.leaf_extension(ders[0]), decode.ext_node_path(0))
    if parts[-1] != '\n'.join(decode.diag_text({'p': '', 'o': 'SEQUENCE {', 'e': '}', 'c': kd})) + '\n':
        raise ValueError('KeyDescription decoder output differs from re-decoded extension')
    names = [n['k'].split('] ', 1)[1] for n in objs['chain']['tree']['c']]
    out = {'chain': decode.chain_tree(parts[:-1], names, decode.leaf_extension(ders[0])),
           'verdict': pi_decode.tree(json.loads(ev['result'])['play_integrity']['payload']),
           'phone': pi_decode.tree(ev['cap']['capture']),
           'seal': pi_decode.quote_tree(ev['quote'])}
    for k, t in out.items():
        if t != objs[k]['tree']:
            raise ValueError('Displayed tree differs from re-decoded object: ' + k)
        if k != 'chain' and (root / objs[k]['decoder']['output']).read_text() != pi_decode.text(t):
            raise ValueError('Decoder output differs from re-decoded object: ' + k)
    return out


def validate(root):
    model, summary = check_page.validate(root)
    trees(root, model)
    return model, summary


def request_hash(receipt):
    return base64.urlsafe_b64encode(hashlib.sha256(receipt).digest()).rstrip(b'=').decode()


def crypto(root):
    from cryptography import x509
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils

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

    def spki(pub):
        return pub.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)

    def chain_check(ders, anchor_spki):
        certs = [x509.load_der_x509_certificate(d) for d in ders]
        for child, parent in zip(certs, certs[1:] + certs[-1:]):
            require(child.issuer == parent.subject, 'Issuer/subject link broken')
            pub = parent.public_key()
            if isinstance(pub, rsa.RSAPublicKey):
                pub.verify(child.signature, child.tbs_certificate_bytes, padding.PKCS1v15(), child.signature_hash_algorithm)
            else:
                pub.verify(child.signature, child.tbs_certificate_bytes, ec.ECDSA(child.signature_hash_algorithm))
        require(spki(certs[-1].public_key()) == anchor_spki, 'Chain root key is not the pinned published Google root key')
        for c in certs[:-1]:
            require(c.not_valid_before_utc <= VERDICT_TIME <= c.not_valid_after_utc, 'Certificate not valid at capture time')
        return certs

    def quote_signature(q):
        pub = ec.EllipticCurvePublicNumbers(int.from_bytes(q[700:732], 'big'), int.from_bytes(q[732:764], 'big'), ec.SECP256R1()).public_key()
        pub.verify(utils.encode_dss_signature(int.from_bytes(q[636:668], 'big'), int.from_bytes(q[668:700], 'big')), q[:632], ec.ECDSA(hashes.SHA256()))

    def sealed(data, q):
        require(q[568:632] == hashlib.sha256(data).digest() + bytes(32), 'report_data is not SHA-256(sealed bytes) || 32 zero bytes')
        quote_signature(q)

    ev = load(root)
    cap, sr, receipt, result = ev['cap'], ev['sr'], ev['receipt'], ev['result']
    verdict = json.loads(result)['play_integrity']['payload']
    statement = json.loads(ev['statement'])

    # 1. request hash: phone's request, Google's verdict, and the earlier token/verdict pair
    def hash_binding(receipt_bytes, phone_hash, verdict_hash):
        require(request_hash(receipt_bytes) == phone_hash == verdict_hash, 'requestHash differs from base64url(SHA-256(receipt))')
    hash_binding(receipt, cap['capture']['play_integrity']['request_hash'], verdict['requestDetails']['requestHash'])
    first = json.loads(read(root, 'first_capture'))['capture']
    first_verdict = json.loads(read(root, 'first_decode'))['tokenPayloadExternal']
    hash_binding(base64.b64decode(first['receipt_b64']), first['play_integrity']['request_hash'], first_verdict['requestDetails']['requestHash'])
    require(verdict['requestDetails']['requestPackageName'] == PACKAGE == json.loads(receipt)['app_package'], 'package differs')

    # 2. Key Attestation chain and receipt signature
    ders = decode.pem_ders(read(root, 'chain').decode())
    roots = [x509.load_pem_x509_certificate(p.encode()) for p in json.loads(read(root, 'roots'))]
    google = spki(roots[0].public_key())
    certs = chain_check(ders, google)
    leaf = certs[0].public_key()
    sig = base64.b64decode(cap['capture']['signature_b64'])
    leaf.verify(sig, receipt, ec.ECDSA(hashes.SHA256()))
    require(base64.b64decode(json.loads(receipt)['signing_public_key_spki_b64']) == spki(leaf), 'receipt names a different key')
    fields = {n['k']: n for n in decode.keydesc_tree(decode.leaf_extension(ders[0]), '')}
    hw = {n['k']: n for n in fields['hardwareEnforced']['c']}
    sw = {n['k']: n for n in fields['softwareEnforced']['c']}
    rot = {n['k']: n for n in hw['rootOfTrust']['c']}
    octet = lambda node: bytes.fromhex(node['v'][1:-2])
    require(fields['attestationSecurityLevel']['v'] == 'StrongBox' and rot['deviceLocked']['v'] == 'TRUE'
            and rot['verifiedBootState']['v'] == 'Verified', 'not StrongBox, locked, Verified')
    challenge = octet(fields['attestationChallenge'])
    require(challenge == json.loads(receipt)['challenge'].encode(), 'attestation challenge differs from the receipt challenge')

    # 3. one signer, three encodings
    aaid = sw['attestationApplicationId']['c']
    att_digest = octet(aaid[1]['c'][0])
    play_digest = base64.urlsafe_b64decode(verdict['appIntegrity']['certificateSha256Digest'][0] + '=')
    cert_digest = hashlib.sha256(base64.b64decode(statement['signing_certificate_der_b64'])).digest()
    require(len(play_digest) == 32 and att_digest == play_digest == cert_digest
            and statement['signing_certificate_sha256'] == cert_digest.hex(), 'signer digests differ')
    require(verdict['appIntegrity']['packageName'] == statement['package_name'] == PACKAGE
            and verdict['appIntegrity']['versionCode'] == str(statement['version_code']), 'package/version differ from the release')

    manifest = statement['build_manifest']['files']['app/src/main/java/computer/teleport/tracedemo/ReceiptEncoding.java']
    require(hashlib.sha256((root / 'sources/ReceiptEncoding.java').read_bytes()).hexdigest() == manifest, 'ReceiptEncoding.java differs from the release manifest')

    # 4. TDX seals: result (with the verdict) and release statement; the result names the release
    sealed(result, ev['quote'])
    sealed(ev['statement'], ev['release_quote'])
    require(json.loads(result)['release_sha256'] == hashlib.sha256(ev['statement']).hexdigest(), 'result does not name the sealed release')
    require(sr['seal']['report_data_sha256'] == hashlib.sha256(result).hexdigest(), 'recorded report_data_sha256 differs')
    recorded = json.loads(read(root, 'recorded'))
    m = recorded['capture_tdx_seal']['measurements']
    q = ev['quote']
    require(q[184:232].hex() == m['mrtd'] and [q[376 + 48 * i:424 + 48 * i].hex() for i in range(3)] == [m['rtmr0'], m['rtmr1'], m['rtmr2']],
            'quote measurements differ from the recorded DCAP appraisal')
    require(recorded['play_integrity'] == json.loads(result)['play_integrity'], 'recorded verdict differs from the sealed one')

    negative = {
        'receipt_byte_flipped_vs_request_hash': rejects(lambda: hash_binding(flip(receipt, 40), cap['capture']['play_integrity']['request_hash'],
                                                                             verdict['requestDetails']['requestHash'])),
        'earlier_verdict_paired_with_this_receipt': rejects(lambda: hash_binding(receipt, cap['capture']['play_integrity']['request_hash'],
                                                                                 first_verdict['requestDetails']['requestHash'])),
        'receipt_byte_flipped_vs_leaf_signature': rejects(lambda: leaf.verify(sig, flip(receipt, 40), ec.ECDSA(hashes.SHA256()))),
        'leaf_signature_byte_flipped': rejects(lambda: chain_check([flip(ders[0], len(ders[0]) - 3)] + ders[1:], google)),
        'other_published_google_root_as_anchor': rejects(lambda: chain_check(ders, spki(roots[1].public_key()))),
        'verdict_digest_byte_flipped': rejects(lambda: require(flip(play_digest, 0) == att_digest, 'signer digests differ')),
        'hex_text_of_digest_compared_as_base64url': rejects(lambda: require(
            verdict['appIntegrity']['certificateSha256Digest'][0] == att_digest.hex(), 'encodings differ: compare bytes')),
        'sealed_result_byte_flipped': rejects(lambda: sealed(flip(result, 100), q)),
        'release_statement_sealed_by_result_quote': rejects(lambda: sealed(ev['statement'], q)),
        'quote_report_data_byte_flipped_vs_signature': rejects(lambda: quote_signature(flip(q, 600))),
    }
    return {
        'request_hash': (f'pass: base64url(SHA-256(receipt, {len(receipt)} bytes)) = phone request_hash = verdict requestDetails.requestHash '
                         f'{verdict["requestDetails"]["requestHash"]}; same for the earlier pair (capture 809337b5, first-play-decode.json)'),
        'key_attestation_chain': (f'pass: {len(certs)} certificates, issuer links and signatures; root key = published Google root (roots.json[0] SPKI); '
                                  f'leaf and intermediates valid at {VERDICT_TIME:%Y-%m-%dT%H:%M:%SZ}; embedded root cert expired '
                                  f'{certs[-1].not_valid_after_utc:%Y-%m-%d}, anchored by its published key'),
        'key_attestation_fields': 'pass: StrongBox, deviceLocked TRUE, verifiedBootState Verified; attestationChallenge = receipt challenge (ASCII hex)',
        'receipt_signature': 'pass: ECDSA P-256 over the receipt bytes under the leaf key; receipt signing_public_key_spki = leaf SPKI',
        'signer_digest': (f'pass: attestationApplicationId signature digest = base64url-decoded certificateSha256Digest '
                          f'({verdict["appIntegrity"]["certificateSha256Digest"][0]}) = SHA-256(release signing certificate) = {att_digest.hex()}'),
        'receipt_encoding_source': 'pass: SHA-256(sources/ReceiptEncoding.java) = its entry in the sealed release statement build_manifest',
        'tdx_seal': ('pass: quote report_data = SHA-256(result bytes) || 0^32 and quote bytes [0, 632) verify under the embedded attestation key; '
                     'release quote likewise over the release statement; result.release_sha256 = SHA-256(statement); '
                     'MRTD and RTMR0-2 equal the recorded DCAP appraisal'),
        'negative_controls': negative,
        'not_checked': ['decoding the integrity token: it is encrypted for Google, and only the linked Cloud project can ask Google to decode it',
                        'that Google produced the verdict JSON: the decode response carries no signature a third party can verify; '
                        'the verdict is authenticated here only as bytes the TDX quote seals',
                        'Intel endorsement of the quote key (QE report, PCK chain, Intel root, CRLs, TCB status): recorded as verified with '
                        'UpToDate in independent-verification.json on 2026-09-27, not rerun; no collateral is packaged',
                        'RTMR3 replay and which server code ran in the CVM (event log not packaged; the evidence scope says daemon-vouched, operator trusted)',
                        'Google revocation status list for the Key Attestation chain (not fetched)',
                        'the session challenge’s freshness (checked by the live server; archived challenge is not independently fresh)'],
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
