#!/usr/bin/env python3
"""Check the SiMG301 page and its evidence in place.

python3 check.py           page consistency: embedded model, hashes, annotations, source excerpts,
                           and re-decoding of every object into the displayed tree.
python3 check.py --crypto  also: certificate chain, token signatures, UEID binding, ARoT
                           versus the signed image, owner key and OTP flags, the existing
                           verify_token.py, and negative controls that must be rejected.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import re
from pathlib import Path
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / 'common')]
import check_page  # noqa: E402
import decode  # noqa: E402

ROOT_PIN = 'dbf5f0b3b3fded073c5f19289548e626adcb1f8f5346b93351c2d5775fa72153'
CAPTURE_DATE = datetime(2026, 6, 12, tzinfo=timezone.utc)
E, DATA = 'evidence/', '../../data/silabs/identity/'
FILES = {'iat': DATA + 'token-iat-AROT.hex', 'config': E + 'config-token.hex', 'preburn': E + 'psa-iat-preprovisioning.hex',
         'session': E + 'vcom-session.txt', 'transcript': DATA + 'token-verification.txt',
         'image': E + 'se_manager_attestation-signed.s37', 'owner': E + 'secureboot_20a716fffeb31dae_pub.pem',
         'userconfig': 'sources/user_configuration.json'}
CHAIN = [DATA + 'se.pem', DATA + 'batch.pem', DATA + 'factory-prod.pem', DATA + 'device-root-prod.pem']


def read(root, key):
    return (root / FILES[key]).read_bytes()


def token(root, key):
    return bytes.fromhex(read(root, key).decode().strip())


def validate(root):
    model, summary = check_page.validate(root)
    objs = {o['id']: o for o in model['objects']}
    for key in ('iat', 'config'):
        tree = decode.cose_tree(token(root, key))
        if tree != objs[key]['tree']:
            raise ValueError('Displayed tree differs from re-decoded token: ' + key)
        if (root / objs[key]['decoder']['output']).read_text() != '\n'.join(decode.diag_text(tree)) + '\n':
            raise ValueError('Decoder output differs from re-decoded token: ' + key)
    parts = (root / objs['chain']['decoder']['output']).read_text().split('\f\n')
    certs = objs['chain']['tree']['c']
    if len(parts) != len(certs) or any(n['c'] != decode.openssl_tree(t, n['p']) for n, t in zip(certs, parts)):
        raise ValueError('Displayed certificate tree differs from packaged openssl output')
    if objs['image']['tree'] != decode.image_tree(read(root, 'image'), Path(FILES['image']).name):
        raise ValueError('Displayed image tree differs from re-decoded S-record')
    session = decode.session_tokens(read(root, 'session').decode())
    if session[0] != token(root, 'iat') or session[2] != token(root, 'config'):
        raise ValueError('Packaged tokens differ from the raw tokens in the serial log')
    return model, summary


def crypto(root):
    import cbor2
    from cryptography import x509
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, utils

    def ecdsa(pub, digest, rs):
        pub.verify(utils.encode_dss_signature(int.from_bytes(rs[:32], 'big'), int.from_bytes(rs[32:], 'big')),
                   digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))

    def xy(pub):
        return pub.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)[1:]

    def chain_check(ders, pin):
        certs = [x509.load_der_x509_certificate(d) for d in ders]
        for child, parent in zip(certs, certs[1:] + certs[-1:]):
            if child.issuer != parent.subject:
                raise ValueError('Issuer/subject link broken')
            parent.public_key().verify(child.signature, child.tbs_certificate_bytes, ec.ECDSA(child.signature_hash_algorithm))
            if not child.not_valid_before_utc <= CAPTURE_DATE <= child.not_valid_after_utc:
                raise ValueError('Certificate not valid at capture date')
        ca = [c.extensions.get_extension_for_class(x509.BasicConstraints).value.ca for c in certs]
        if ca != [False, True, True, True]:
            raise ValueError('Unexpected CA flags')
        if hashlib.sha256(ders[-1]).hexdigest() != pin:
            raise ValueError('Root fingerprint is not the pinned Silicon Labs Device Root CA')
        return certs[0].public_key()

    def cose(raw, pub):
        tag = cbor2.loads(raw)
        protected, _, payload, sig = tag.value
        if tag.tag != 18 or protected != bytes.fromhex('a10126'):
            raise ValueError('Not an ES256 COSE_Sign1')
        ecdsa(pub, hashlib.sha256(cbor2.dumps(['Signature1', protected, b'', payload])).digest(), sig)
        return cbor2.loads(payload)

    def arot(claims):
        found = [c for c in claims[-75006] if c[1] == 'ARoT']
        if len(found) != 1:
            raise ValueError('ARoT absent')
        return found[0]

    def secured(claims):
        if claims[-75002] & 0xffffff00 != 0x3000:
            raise ValueError(f'lifecycle 0x{claims[-75002]:04x} is outside SECURED 0x30xx')

    def rejects(fn):
        try:
            fn()
        except (ValueError, InvalidSignature, KeyError, IndexError) as exc:
            return f'rejected: {type(exc).__name__} {exc}'.strip()
        raise ValueError('Negative control was accepted')

    def require(ok, msg):
        if not ok:
            raise ValueError(msg)

    def flip(b, i):
        b = bytearray(b)
        b[i] ^= 1
        return bytes(b)

    ders = [x509.load_pem_x509_certificate((root / p).read_bytes()).public_bytes(serialization.Encoding.DER) for p in CHAIN]
    leaf = chain_check(ders, ROOT_PIN)
    iat, config, preburn = (token(root, k) for k in ('iat', 'config', 'preburn'))
    claims = {k: cose(t, leaf) for k, t in (('iat', iat), ('config', config), ('preburn', preburn))}
    ueid = b'\x01' + hashlib.sha256(xy(leaf)).digest()
    if any(c[-75009] != ueid for c in claims.values()):
        raise ValueError('UEID is not 0x01 || SHA-256(SE key X||Y)')
    image = decode.image_facts(read(root, 'image'))
    a = arot(claims['iat'])
    if a[2].hex() != image['digest'] or int(a[4], 16) != image['app_version']:
        raise ValueError('ARoT does not match the signed image')
    owner = serialization.load_pem_public_key(read(root, 'owner'))
    ecdsa(owner, bytes.fromhex(image['digest']), image['signature'])
    if claims['config'][-76002] != xy(owner):
        raise ValueError('OTP boot key differs from the owner public key')
    flags = decode.otp_flags(claims['config'][-76001])
    mcu = json.loads(read(root, 'userconfig'))['mcu_flags']
    if {k: flags[k] for k in mcu} != mcu:
        raise ValueError('OTP flags differ from the owner configuration file')
    status = decode.se_status(claims['config'][-76000])
    if not status['secure_boot_enabled'] or status['host_fw_version'] != image['app_version']:
        raise ValueError('SE status does not show secure boot with this application version')
    transcript = read(root, 'transcript').decode()
    if f"-75008: {claims['preburn'][-75008].hex()}" not in transcript or f"-75004: {claims['preburn'][-75004].hex()}" not in transcript:
        raise ValueError('Pre-provisioning token does not match the 2026-06-12T02:55Z transcript')
    batch = x509.load_der_x509_certificate(ders[1]).public_key()
    existing = [sys.executable, str(root / E / 'verify_token.py')]
    for k in ('iat', 'config', 'preburn'):
        out = subprocess.run(existing + [str(root / FILES[k]), str(root / CHAIN[0])], capture_output=True, text=True, check=True).stdout
        if 'valid against se.pem device key: True' not in out:
            raise ValueError('verify_token.py did not accept ' + k)
    def existing_rejects(raw):
        with tempfile.NamedTemporaryFile('w', suffix='.hex') as scratch:
            scratch.write(raw.hex())
            scratch.flush()
            proc = subprocess.run(existing + [scratch.name, str(root / CHAIN[0])], capture_output=True, text=True)
        if proc.returncode == 0:
            raise ValueError('verify_token.py accepted an altered token')
        return 'rejected: exit ' + str(proc.returncode)

    key_at = ders[0].index(xy(leaf)) + 10  # a byte of the certified public key inside the TBS
    negative = {
        'psa_token_payload_byte_flipped': rejects(lambda: cose(flip(iat, len(iat) - 70), leaf)),
        'psa_token_signature_byte_flipped': rejects(lambda: cose(flip(iat, len(iat) - 1), leaf)),
        'psa_token_checked_with_batch_key': rejects(lambda: cose(iat, batch)),
        'config_token_boot_key_byte_flipped': rejects(lambda: cose(config.replace(claims['config'][-76002], flip(claims['config'][-76002], 5)), leaf)),
        'leaf_certificate_public_key_byte_flipped': rejects(lambda: chain_check([flip(ders[0], key_at)] + ders[1:], ROOT_PIN)),
        'different_root_pin': rejects(lambda: chain_check(ders, hashlib.sha256(b'other root').hexdigest())),
        'signed_image_byte_flipped_vs_arot': rejects(lambda: require(
            hashlib.sha256(flip(image['measured'], 0x200)).digest() == a[2], 'ARoT differs from altered image hash')),
        'signed_image_byte_flipped_vs_owner_signature': rejects(lambda: ecdsa(
            owner, hashlib.sha256(flip(image['measured'], 0x200)).digest(), image['signature'])),
        'expected_arot_reference_altered': rejects(lambda: require(flip(a[2], 0).hex() == image['digest'], 'ARoT differs from altered reference')),
        'image_signature_checked_with_se_key': rejects(lambda: ecdsa(leaf, bytes.fromhex(image['digest']), image['signature'])),
        'owner_key_substituted_with_se_key': rejects(lambda: require(claims['config'][-76002] == xy(leaf), 'OTP boot key differs from substituted key')),
        'preprovisioning_token_requires_arot': rejects(lambda: arot(claims['preburn'])),
        'existing_verify_token_py_altered_token': existing_rejects(flip(iat, len(iat) - 70)),
    }
    return {
        'certificate_chain': 'pass: SE leaf -> Batch -> Factory -> Device Root CA signatures, issuer links, CA flags, validity at 2026-06-12, root SHA-256 pin',
        'token_signatures': 'pass: PSA token, configuration token, pre-provisioning token under the SE leaf key (ES256)',
        'existing_verify_token_py': 'pass: evidence/verify_token.py (unchanged research-repo verifier) accepted all three tokens',
        'ueid_binding': 'pass: -75009 = 0x01 || SHA-256(SE key X||Y) in all three tokens',
        'arot_vs_signed_image': f"pass: ARoT {a[2].hex()} = SHA-256 of image [0x{image['base']:08x}, 0x{image['sig_loc']:08x}); version {image['app_version']}",
        'owner_image_signature': 'pass: appended signature verifies under the owner public key',
        'otp_boot_key': 'pass: config -76002 = owner public key X||Y',
        'otp_flags_vs_owner_config': f'pass: {flags}',
        'se_status_interpretation': {k: status[k] for k in ('secure_boot_enabled', 'debug_port_lock_applied', 'device_erase_enabled', 'host_fw_version')},
        'preprovisioning_transcript_match': 'pass: nonce and boot seed equal the 2026-06-12T02:55Z transcript',
        'policy_secured_lifecycle': {k: rejects(lambda c=c: secured(c)) for k, c in claims.items() if k != 'config'},
        'negative_controls': negative,
        'not_checked': ['certificate revocation (CRL not fetched)', 'freshness (device-generated nonces)',
                        'rebuild of the application image from SDK source', 'PRoT against a Silicon Labs SE firmware image',
                        'SilabsVerifier/SilabsAdmissionV1 contract execution'],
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
