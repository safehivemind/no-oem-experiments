#!/usr/bin/env python3
"""Check the STM32U385 page and its evidence in place.

python3 check.py           page consistency: embedded model, hashes, annotations, source excerpts,
                           and re-decoding of every object into the displayed tree.
python3 check.py --crypto  also: PACK2 -> leaf reconstruction, leaf -> pinned ST root, EAT
                           signature under the matching die's key, nonce, measurement vs the
                           retained image, the existing verify_eat.py / verify.py, a Python
                           emulation of Stm32DuaVerifier, and negative controls.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / 'common')]
import check_page  # noqa: E402
import decode  # noqa: E402

ROOT_PIN = 'd2d059252ac5ddc49f8c17df89bdce8cb7f42475985c2e36e8c7924af70481c5'
EAT_DATE = datetime(2026, 6, 5, 1, 27, tzinfo=timezone.utc)
ID_DATE = datetime(2026, 5, 27, tzinfo=timezone.utc)
# SHA-256 of the whole attest.bin; only the measured prefix is here (the rest holds the wrapped DUA key blob).
ATTEST_BIN_SHA256 = '7be64892e0c096b852cd4f9774e669427fff7d20c29f44c9a698c11df0c977ce'
E, DATA, I, F = 'evidence/', '../../data/stm32u3/', 'evidence/identity/', 'evidence/firmware/'
FILES = {'eat': DATA + 'eat_board1.hex', 'nonce': DATA + 'nonce_board1.hex', 'bundle': DATA + 'proof_bundle.json',
         'onchain': E + 'proof_onchain_fields.json', 'uid': E + 'board1_uid.txt', 'pack2': DATA + 'pack2_board1.bin',
         'leaf': DATA + 'dua_fu_leaf_board1.pem', 'root': DATA + 'st_ca_01_root.pem',
         'id_pack2': DATA + 'pack2_u385.bin', 'id_leaf': DATA + 'dua_fu_leaf_u385.pem',
         'id_verify': I + 'verify.py', 'id_output': I + 'verification_output.txt',
         'prefix': F + 'attest-measured-prefix.bin', 'nm': F + 'attest.elf.nm.txt',
         'st_root_source': 'sources/stm32u375xx-u385xx_st_ca_01_dua_user_FU_certificate.pem',
         'template': 'sources/stm32_cert.c', 'host': 'evidence/host/'}


def read(root, key):
    return (root / FILES[key]).read_bytes()


def hexfile(root, key):
    return bytes.fromhex(read(root, key).decode().strip())


def openssl(path):
    return subprocess.run(['openssl', 'x509', '-in', str(path), '-text', '-noout'], capture_output=True, text=True, check=True).stdout


def validate(root):
    model, summary = check_page.validate(root)
    objs = {o['id']: o for o in model['objects']}
    tree = decode.cose_tree(hexfile(root, 'eat'))
    if tree != objs['eat']['tree'] or (root / objs['eat']['decoder']['output']).read_text() != '\n'.join(decode.diag_text(tree)) + '\n':
        raise ValueError('Displayed EAT differs from the re-decoded token')
    if objs['pack2']['tree'] != decode.pack2_tree(read(root, 'pack2'), Path(FILES['pack2']).name):
        raise ValueError('Displayed PACK2 view differs from the re-decoded dump')
    if objs['image']['tree'] != decode.image_tree(read(root, 'prefix'), read(root, 'nm').decode(), ATTEST_BIN_SHA256):
        raise ValueError('Displayed image view differs from the retained prefix and symbols')
    for key, paths in (('chain', [FILES['leaf'], FILES['root']]), ('identity', [FILES['id_leaf']])):
        parts = (root / objs[key]['decoder']['output']).read_text().split('\f\n')
        certs = objs[key]['tree']['c']
        if parts != [openssl(root / p) for p in paths] or any(n['c'] != decode.openssl_tree(t, n['p']) for n, t in zip(certs, parts)):
            raise ValueError('Displayed certificate tree differs from openssl output: ' + key)
    return model, summary


def crypto(root):
    import cbor2
    from cryptography import x509
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, utils
    sys.path.insert(0, str(root / FILES['host']))
    import reconstruct_cert

    def rs_to_der(rs):
        return utils.encode_dss_signature(int.from_bytes(rs[:32], 'big'), int.from_bytes(rs[32:], 'big'))

    def signed_by(cert, parent_key):
        sig = cert.signature if len(cert.signature) != 64 else rs_to_der(cert.signature)
        parent_key.verify(sig, cert.tbs_certificate_bytes, ec.ECDSA(cert.signature_hash_algorithm))

    def chain_check(leaf_der, root_der, pin, when):
        leaf, anchor = x509.load_der_x509_certificate(leaf_der), x509.load_der_x509_certificate(root_der)
        if hashlib.sha256(root_der).hexdigest() != pin:
            raise ValueError('Root fingerprint is not the pinned ST CA 01 for STM32 User (U375/U385)')
        if leaf.issuer != anchor.subject or anchor.issuer != anchor.subject:
            raise ValueError('Issuer/subject link broken')
        signed_by(anchor, anchor.public_key())
        signed_by(leaf, anchor.public_key())
        for c in (leaf, anchor):
            if not c.not_valid_before_utc <= when <= c.not_valid_after_utc:
                raise ValueError('Certificate not valid at capture date')
        ca = [c.extensions.get_extension_for_class(x509.BasicConstraints).value.ca for c in (leaf, anchor)]
        if ca != [False, True]:
            raise ValueError('Unexpected CA flags')
        return leaf.public_key()

    def cose(raw, pub):
        tag = cbor2.loads(raw)
        protected, _, payload, sig = tag.value
        if tag.tag != 18 or protected != bytes.fromhex('a10126') or len(sig) != 64:
            raise ValueError('Not an ES256 COSE_Sign1')
        pub.verify(rs_to_der(sig), cbor2.dumps(['Signature1', protected, b'', payload]), ec.ECDSA(hashes.SHA256()))
        return cbor2.loads(payload)

    def key_from_xy(xy):
        return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), b'\x04' + xy)

    def contract(proof, allowed):
        """Python rendering of Stm32DuaVerifier._verifyProof (source/Stm32DuaVerifier.sol:79-102); not the EVM."""
        pub, digest, r, s, measurement, nonce, fp = proof
        if fp not in allowed:
            raise ValueError('RootNotAllowed')
        if len(pub) != 65 or pub[0] != 4:
            raise ValueError('InvalidSignature')
        key_from_xy(pub[1:]).verify(utils.encode_dss_signature(int.from_bytes(r, 'big'), int.from_bytes(s, 'big')),
                                    digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
        return measurement, pub, nonce

    def rejects(fn):
        try:
            fn()
        except subprocess.CalledProcessError as exc:
            return f'rejected: exit {exc.returncode}: {exc.stderr.strip().splitlines()[-1]}'
        except (ValueError, InvalidSignature, KeyError) as exc:
            return f'rejected: {type(exc).__name__} {exc}'.strip()
        raise ValueError('Negative control was accepted')

    def require(ok, msg):
        if not ok:
            raise ValueError(msg)

    def flip(b, i):
        b = bytearray(b)
        b[i] ^= 1
        return bytes(b)

    der = lambda key: x509.load_pem_x509_certificate(read(root, key)).public_bytes(serialization.Encoding.DER)
    root_der = der('root')
    require(read(root, 'root') == read(root, 'st_root_source'), 'Root differs from the STM32CubeU3 file')
    template = reconstruct_cert.load_template_fu(root / FILES['template'])
    pack2, id_pack2 = read(root, 'pack2'), read(root, 'id_pack2')
    require(reconstruct_cert.reconstruct_fu(pack2, template) == der('leaf'), 'board1 PACK2 does not rebuild the board1 leaf')
    require(reconstruct_cert.reconstruct_fu(id_pack2, template) == der('id_leaf'), '105f3e PACK2 does not rebuild its leaf')
    leaf_key = chain_check(der('leaf'), root_der, ROOT_PIN, EAT_DATE)
    id_key = chain_check(der('id_leaf'), root_der, ROOT_PIN, ID_DATE)

    eat, nonce = hexfile(root, 'eat'), hexfile(root, 'nonce')
    claims = cose(eat, leaf_key)
    measurement = claims[396][0][2]
    require(claims[10] == nonce, 'EAT nonce differs from the retained challenge')
    require(claims[256] == hexfile(root, 'uid'), 'UEID differs from board1_uid.txt')
    prefix, nm = read(root, 'prefix'), read(root, 'nm').decode()
    image = decode.image_facts(prefix, nm)
    require(measurement.hex() == image['digest'], 'measurement differs from SHA-256 of the retained image prefix')

    bundle = json.loads(read(root, 'bundle'))
    tbs = cbor2.dumps(['Signature1', bytes.fromhex('a10126'), b'', cbor2.loads(eat).value[2]])
    require(bundle['eat_cose_hex'] == eat.hex() and bytes.fromhex(bundle['dua_leaf_der_hex']) == der('leaf')
            and bundle['cose_tbs_hex'] == tbs.hex() and bundle['measurement_hex'] == measurement.hex()
            and bundle['st_root_fingerprint'] == ROOT_PIN, 'proof_bundle.json differs from the retained objects')
    onchain = {k: bytes.fromhex(v[2:]) for k, v in json.loads(read(root, 'onchain')).items()}
    sig = cbor2.loads(eat).value[3]
    proof = (onchain['devicePubkeyXY'], onchain['cosePayloadDigest'], onchain['r'], onchain['s'],
             onchain['measurement'], onchain['nonce'], onchain['stRootFingerprint'])
    require(onchain['cosePayloadDigest'] == hashlib.sha256(tbs).digest() and onchain['r'] + onchain['s'] == sig
            and onchain['measurement'] == measurement and onchain['nonce'] == nonce
            and onchain['devicePubkeyXY'][1:] == pack2[12:76], 'proof_onchain_fields.json differs from the EAT')
    allowed = {bytes.fromhex(ROOT_PIN)}
    require(contract(proof, allowed)[0] == measurement, 'Contract emulation returned a different codeId')

    host = root / FILES['host']
    with tempfile.TemporaryDirectory() as tmp:
        run = lambda eat_path, n: subprocess.run(
            [sys.executable, '-B', str(host / 'verify_eat.py'), '--eat', str(eat_path), '--leaf', str(root / FILES['leaf']),
             '--root', str(root / FILES['root']), '--nonce', n, '--out', str(Path(tmp) / 'proof.json')],
            capture_output=True, text=True, check=True, cwd=tmp)
        run(root / FILES['eat'], nonce.hex())
        require(json.loads((Path(tmp) / 'proof.json').read_text()) == bundle, 'verify_eat.py output differs from proof_bundle.json')
        altered = Path(tmp) / 'altered.hex'
        altered.write_text(flip(eat, len(eat) - 70).hex())
        verify_eat_altered = rejects(lambda: run(altered, nonce.hex()))
        verify_eat_wrong_nonce = rejects(lambda: run(root / FILES['eat'], flip(nonce, 0).hex()))
    # The unchanged verify.py opens dua_fu_leaf_u385.pem and st_ca_01_root.pem from its cwd; both are in data/stm32u3/.
    out = subprocess.run([sys.executable, '-B', str(root / FILES['id_verify'])], cwd=root / DATA, capture_output=True, text=True, check=True).stdout
    require(out == read(root, 'id_output').decode(), 'Identity verify.py output differs from verification_output.txt')

    forged = ec.derive_private_key(int.from_bytes(hashlib.sha256(b'not an ST-certified key').digest(), 'big'), ec.SECP256R1())
    forged_rs = utils.decode_dss_signature(forged.sign(hashlib.sha256(tbs).digest(), ec.ECDSA(utils.Prehashed(hashes.SHA256()))))
    forged_pub = forged.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    other = hashlib.sha256(b'any other firmware').digest()
    swapped = contract(proof[:4] + (other,) + proof[5:], allowed)
    renonced = contract(proof[:5] + (other,) + proof[6:], allowed)
    foreign = contract((forged_pub, hashlib.sha256(tbs).digest(), forged_rs[0].to_bytes(32, 'big'), forged_rs[1].to_bytes(32, 'big')) + proof[4:], allowed)
    require(swapped[0] == other and renonced[2] == other and foreign[1] == forged_pub, 'Contract emulation returned unexpected fields')
    gaps = {
        'contract_accepts_substituted_measurement': f"accepted: codeId = SHA-256('any other firmware') {other.hex()[:16]}…, same signature",
        'contract_accepts_substituted_nonce': f"accepted: userData nonce = {other.hex()[:16]}…, same signature",
        'contract_accepts_non_st_key': f"accepted: pubkey {forged_pub.hex()[:18]}… (not ST-certified) with an allowed root fingerprint",
    }
    leaf_der = der('leaf')
    key_at = leaf_der.index(pack2[12:76]) + 10
    lu_key = key_from_xy(pack2[162:226])
    negative = {
        'eat_payload_byte_flipped': rejects(lambda: cose(flip(eat, len(eat) - 70), leaf_key)),
        'eat_signature_byte_flipped': rejects(lambda: cose(flip(eat, len(eat) - 1), leaf_key)),
        'eat_checked_with_identity_die_key_105f3e': rejects(lambda: cose(eat, id_key)),
        'eat_checked_with_board1_DUA_USER_LU_key': rejects(lambda: cose(eat, lu_key)),
        'leaf_public_key_byte_flipped': rejects(lambda: chain_check(flip(leaf_der, key_at), root_der, ROOT_PIN, EAT_DATE)),
        'pack2_public_key_byte_flipped_then_rebuilt': rejects(lambda: chain_check(
            reconstruct_cert.reconstruct_fu(flip(pack2, 20), template), root_der, ROOT_PIN, EAT_DATE)),
        'different_root_pin': rejects(lambda: chain_check(leaf_der, root_der, hashlib.sha256(b'other root').hexdigest(), EAT_DATE)),
        'expected_nonce_altered': rejects(lambda: require(claims[10] == flip(nonce, 0), 'nonce differs from altered reference')),
        'image_prefix_byte_flipped_vs_measurement': rejects(lambda: require(
            hashlib.sha256(flip(prefix, 0x1000)).digest() == measurement, 'measurement differs from altered image hash')),
        'expected_measurement_altered': rejects(lambda: require(flip(measurement, 0).hex() == image['digest'], 'measurement differs from altered reference')),
        'existing_verify_eat_py_altered_token': verify_eat_altered,
        'existing_verify_eat_py_wrong_nonce': verify_eat_wrong_nonce,
        'contract_emulation_signature_flipped': rejects(lambda: contract(proof[:2] + (flip(proof[2], 5),) + proof[3:], allowed)),
        'contract_emulation_unlisted_root': rejects(lambda: contract(proof, {hashlib.sha256(b'other root').digest()})),
    }
    return {
        'pack2_rebuilds_leaf': 'pass: both PACK2 dumps rebuild their leaf DER byte for byte with reconstruct_cert.py and the pinned stm32_cert.c template',
        'certificate_chains': 'pass: leaf 105f3a and leaf 105f3e -> ST CA 01 for STM32 User (raw r||s root self-signature), issuer links, CA flags, validity at capture dates, root SHA-256 pin, root bytes = STM32CubeU3 file',
        'eat_signature': 'pass: ES256 COSE_Sign1 under the board1 (105f3a) DUA_USER_FU key from the rebuilt leaf',
        'nonce': f'pass: claim 10 = nonce_board1.hex {nonce.hex()[:16]}…; freshness not established',
        'ueid': 'pass: claim 256 = board1_uid.txt (application-read UID; not bound to the certificate)',
        'measurement_vs_retained_image': f"pass: claim 396[0][2] = SHA-256 [0x08000000, 0x{image['end']:08x}) of the retained build; the value is application-reported",
        'existing_verify_eat_py': 'pass: evidence/host/verify_eat.py reproduces proof_bundle.json exactly',
        'existing_identity_verify_py': 'pass: identity-package verify.py output = verification_output.txt',
        'onchain_fields': 'pass: proof_onchain_fields.json = SHA-256(Sig_structure), r||s, measurement, nonce, device key from PACK2',
        'contract_emulation': 'pass: Python rendering of Stm32DuaVerifier._verifyProof returns codeId = the measurement',
        'gap_demonstrations': gaps,
        'negative_controls': negative,
        'not_checked': ['Solidity/EVM execution of Stm32DuaVerifier or TEEBridge (Stm32DuaVerifierRealProof.t.sol exists, uncommitted, not run here)',
                        'freshness: who chose nonce_board1.hex and when is not retained',
                        'rebuild of attest.bin from main.c and ST sources',
                        'which code actually ran on the device (the claim is self-reported)',
                        'OEMiRoT boot configuration, RDP/TZEN option bytes at capture (no claim in the token)',
                        'DUA_USER_LU certificate chain', 'revocation: neither certificate names a CRL or OCSP location'],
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
