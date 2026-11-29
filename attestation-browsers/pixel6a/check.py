#!/usr/bin/env python3
"""Check the Pixel 6a page and its evidence in place.

python3 check.py           page consistency: embedded model, hashes, annotations, source excerpts,
                           and re-decoding of every object into the displayed tree
                           (standard library only).
python3 check.py --crypto  also: certificate chain to the published Google root, the unchanged
                           verify.py, owner AVB key and vbmeta digest against the attestation,
                           the capture-head signature and challenge, the transcript links that
                           can be recomputed without the withheld frames, the factory/RKP chain
                           shape, and negative controls that must be rejected.
"""
import argparse
import base64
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

E, DATA = 'evidence/', '../../data/pixel/'
FILES = {'chain': DATA + 'measured-supervisor/chain.pem', 'attestation': E + 'attestation.json',
         'head_signed': E + 'head.signed', 'head_sig': E + 'head.sig', 'head_txt': E + 'head.txt',
         'transcript': E + 'transcript.json', 'vbmeta': E + 'vbmeta-v4.img', 'pkmd': E + 'avb_pkmd.bin',
         'roots': DATA + 'roots.json', 'verify': 'sources/verify.py',
         'avbtool': 'sources/avbtool.py', 'rkp_sample': E + 'SB_EC_RKP.pem', 'factory_sample': E + 'SB_RSA_NONE.pem',
         'excerpt': 'sources/session-2026-09-03-excerpt.txt', 'ota_readme': 'sources/ota-evidence-README.md'}
CAPTURE_START = datetime(2026, 9, 3, 19, 23, 35, tzinfo=timezone.utc)
CHAIN_DOMAIN, HEAD_DOMAIN = 'edgetee-capture-v1', 'edgetee-capture-head-v1'
PACKAGE = 'com.edgetee.supervisor'
PROVISIONING_OID = '1.3.6.1.4.1.11129.2.1.30'
# Runs the unchanged verify.py with its roots path pointed at ../../data/pixel/roots.json
# (the file hard-codes <its parent's parent>/refs/android-keyattestation/roots.json).
VERIFY_WRAPPER = ('import importlib.util as u, pathlib, sys; sys.dont_write_bytecode = True; s = u.spec_from_file_location("verify", sys.argv[1]); '
                  'm = u.module_from_spec(s); s.loader.exec_module(m); m.GOOGLE_ROOTS_JSON = pathlib.Path(sys.argv[2]); '
                  'sys.argv = sys.argv[:1] + sys.argv[3:]; m.main()')


def read(root, key):
    return (root / FILES[key]).read_bytes()


def field(b):
    b = b if isinstance(b, bytes) else str(b).encode()
    return len(b).to_bytes(4, 'big') + b


def canon(*parts):
    return b''.join(field(p) for p in parts)


def transcript_links(entries, frames=None):
    """Recompute the capture hash chain (format of the 2026-09-03 v4 image: no signer/source in
    frame entries). A frame link needs the PNG bytes; without `frames` it is counted, not checked."""
    start = entries[0]
    head = hashlib.sha256(canon(CHAIN_DOMAIN, start['session'], start['t'])).digest()
    if start['type'] != 'start' or head.hex() != start['head']:
        raise ValueError('Start head does not recompute')
    checked, unchecked, n = 1, 0, 0
    for e in entries[1:]:
        t = e['type']
        if t == 'frame':
            if 'signer' in e or 'source' in e:
                raise ValueError('Frame entry is not in the v4-image format')
            if frames is None:
                head = bytes.fromhex(e['head'])
                unchecked, n = unchecked + 1, n + 1
                continue
            if hashlib.sha256(frames[n]).hexdigest() != e['sha256']:
                raise ValueError(f'frame {n} bytes differ from the recorded sha256')
            entry = canon('frame', e['t'], frames[n], e['foreground'], e['overlay_capable'], e['accessibility'])
            n += 1
        elif t == 'action':
            entry = canon('action', e['t'], e['by'], e['verb'], e['detail'])
        elif t == 'blind':
            entry = canon('blind', e['t'], e['foreground'], e['why'])
        elif t == 'gap':
            entry = canon('gap', e['t'], e['reason'], e['requested_by'])
        else:
            raise ValueError('Unknown entry type ' + t)
        head = hashlib.sha256(canon(head, entry)).digest()
        if head.hex() != e['head']:
            raise ValueError(f'{t} entry at t={e["t"]} does not recompute')
        checked += 1
    return head.hex(), {'links_recomputed': checked, 'frame_links_not_recomputed': unchecked}


def chain_texts(root, obj):
    return (root / obj['decoder']['output']).read_text().split('\f\n')


def trees(root, model):
    """Re-derive every displayed tree from packaged bytes and packaged decoder output."""
    objs = {o['id']: o for o in model['objects']}
    parts = chain_texts(root, objs['chain'])
    ders = decode.pem_ders(read(root, 'chain').decode())
    names = [n['k'].split('] ', 1)[1] for n in objs['chain']['tree']['c']]
    kd = decode.keydesc_tree(decode.leaf_extension(ders[0]), decode.ext_node_path(0))
    keydesc_text = '\n'.join(decode.diag_text({'p': '', 'o': 'SEQUENCE {', 'e': '}', 'c': kd})) + '\n'
    if parts[-1] != keydesc_text:
        raise ValueError('KeyDescription decoder output differs from re-decoded extension')
    out = {'chain': decode.chain_tree(parts[:-1], names, decode.leaf_extension(ders[0]))}
    text = avbtool_text(root)
    if (root / objs['vbmeta']['decoder']['output']).read_text() != text:
        raise ValueError('avbtool output differs from the packaged vbmeta decoder output')
    out['vbmeta'] = vbmeta_tree(text)
    out['owner'] = decode.pkmd_tree(read(root, 'pkmd'), Path(FILES['pkmd']).name)
    out['capture'] = decode.json_tree(json.loads(read(root, 'attestation')))
    out['allowlist'] = decode.allowlist_tree(read(root, 'ota_readme').decode(), read(root, 'excerpt').decode())
    for k, t in out.items():
        if t != objs[k]['tree']:
            raise ValueError('Displayed tree differs from re-decoded object: ' + k)
    for k in ('owner', 'capture', 'allowlist'):
        if (root / objs[k]['decoder']['output']).read_text() != '\n'.join(decode.diag_text(out[k])) + '\n':
            raise ValueError('Decoder output differs from re-decoded object: ' + k)
    return out


def avbtool_text(root):
    """Unchanged output of the packaged AOSP avbtool: info_image, then calculate_vbmeta_digest."""
    run = lambda *a: subprocess.run([sys.executable, str(root / FILES['avbtool']), *a, '--image', str(root / FILES['vbmeta'])],
                                    capture_output=True, text=True, check=True).stdout
    return run('info_image') + '\f\n' + VBMETA_DIGEST_CMD + '\n' + run('calculate_vbmeta_digest', '--hash_algorithm', 'sha256')


VBMETA_DIGEST_CMD = 'avbtool calculate_vbmeta_digest --hash_algorithm sha256'


def vbmeta_tree(text):
    info, digest = text.split('\f\n')
    value = re.fullmatch(VBMETA_DIGEST_CMD + r'\n([0-9a-f]{64})\n', digest).group(1)
    return {'p': '', 'o': '', 'm': 'avbtool info_image, then avbtool calculate_vbmeta_digest', 'c': decode.openssl_tree(info, '') + [
        {'p': '/calculate_vbmeta_digest', 'k': 'calculate_vbmeta_digest (sha256)', 'v': value}]}


def validate(root):
    model, summary = check_page.validate(root)
    trees(root, model)
    return model, summary


def classify(certs):
    """Chain shape: RKP-issued attestation keys carry the provisioning-information extension
    and a short validity; factory keys in Google's samples carry neither."""
    key_cert = certs[1]
    rkp = any(e.oid.dotted_string == PROVISIONING_OID for c in certs for e in c.extensions)
    days = (key_cert.not_valid_after_utc - key_cert.not_valid_before_utc).days
    if rkp:
        return f'rkp-shaped: provisioning-information extension present, attestation-key cert valid {days} days'
    if days < 3650:
        raise ValueError(f'unclassified: no provisioning extension but attestation-key cert valid only {days} days')
    return f'factory-shaped: no provisioning-information extension, attestation-key cert valid {days} days'


def crypto(root):
    from cryptography import x509
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
    sys.path.insert(0, str(root / 'sources'))
    import avbtool

    def signed_by(child_tbs, sig, alg, pub):
        if isinstance(pub, rsa.RSAPublicKey):
            pub.verify(sig, child_tbs, padding.PKCS1v15(), alg)
        else:
            pub.verify(sig, child_tbs, ec.ECDSA(alg))

    def spki(pub):
        return pub.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)

    def chain_check(ders, anchor_spki):
        certs = [x509.load_der_x509_certificate(d) for d in ders]
        for child, parent in zip(certs, certs[1:] + certs[-1:]):
            if child.issuer != parent.subject:
                raise ValueError('Issuer/subject link broken')
            signed_by(child.tbs_certificate_bytes, child.signature, child.signature_hash_algorithm, parent.public_key())
        if spki(certs[-1].public_key()) != anchor_spki:
            raise ValueError('Chain root key is not the pinned published Google root key')
        for c in certs[:-1]:
            if not c.not_valid_before_utc <= CAPTURE_START <= c.not_valid_after_utc:
                raise ValueError('Certificate not valid at capture time')
        return certs

    def vbmeta_digest(blob):
        h = avbtool.AvbVBMetaHeader(blob[:256])
        n = 256 + h.authentication_data_block_size + h.auxiliary_data_block_size
        return h, blob[:n], hashlib.sha256(blob[:n]).digest()

    def embedded_key(h, struct_bytes):
        aux = 256 + h.authentication_data_block_size
        return struct_bytes[aux + h.public_key_offset:aux + h.public_key_offset + h.public_key_size]

    def vbmeta_check(blob, expected_hash, expected_key_hash):
        h, struct_bytes, digest = vbmeta_digest(blob)
        if not avbtool.verify_vbmeta_signature(h, struct_bytes):
            raise ValueError('vbmeta signature does not verify under its embedded key')
        if hashlib.sha256(embedded_key(h, struct_bytes)).digest() != expected_key_hash:
            raise ValueError('vbmeta signing key hash differs from verifiedBootKey')
        if digest != expected_hash:
            raise ValueError('SHA-256 of the vbmeta struct differs from verifiedBootHash')
        return h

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

    ders = decode.pem_ders(read(root, 'chain').decode())
    roots = [x509.load_pem_x509_certificate(p.encode()) for p in json.loads(read(root, 'roots'))]
    google = spki(roots[0].public_key())
    certs = chain_check(ders, google)
    leaf = certs[0].public_key()
    ext = decode.leaf_extension(ders[0])
    fields = {n['k']: n for n in decode.keydesc_tree(ext, '')}
    hw = {n['k']: n for n in fields['hardwareEnforced']['c']}
    sw = {n['k']: n for n in fields['softwareEnforced']['c']}
    rot = {n['k']: n for n in hw['rootOfTrust']['c']}
    octet = lambda node: bytes.fromhex(node['v'][1:-2])
    boot_key, boot_hash = octet(rot['verifiedBootKey']), octet(rot['verifiedBootHash'])
    require(fields['attestationSecurityLevel']['v'] == 'StrongBox' and fields['keymintSecurityLevel']['v'] == 'StrongBox', 'not StrongBox')
    require(rot['deviceLocked']['v'] == 'TRUE' and rot['verifiedBootState']['v'] == 'SelfSigned', 'not locked/SelfSigned')

    existing = [sys.executable, '-c', VERIFY_WRAPPER, str(root / FILES['verify']), str(root / FILES['roots'])]
    policy = ['--require-strongbox', '--require-verified-boot', '--expect-package', PACKAGE,
              '--expect-vbhash', base64.b64encode(boot_hash).decode()]
    out = subprocess.run(existing + [str(root / FILES['chain'])] + policy, capture_output=True, text=True, check=True).stdout
    parsed = json.loads(out[out.index('{'):out.rindex('}') + 1])
    require(out.rstrip().endswith('OK'), 'verify.py did not print OK')
    require(base64.b64decode(parsed['hardwareEnforced']['rootOfTrust']['verifiedBootHash']) == boot_hash
            and base64.b64decode(parsed['attestationChallenge']) == octet(fields['attestationChallenge'])
            and parsed['softwareEnforced']['attestationApplicationId']['signatureDigests'][0] == octet(
                sw['attestationApplicationId']['c'][1]['c'][0]).hex(), 'verify.py and decode.py disagree')

    pkmd = read(root, 'pkmd')
    require(hashlib.sha256(pkmd).digest() == boot_key, 'SHA-256(owner pkmd) differs from verifiedBootKey')
    vbmeta = read(root, 'vbmeta')
    h = vbmeta_check(vbmeta, boot_hash, boot_key)
    _, struct_bytes, _ = vbmeta_digest(vbmeta)
    require(embedded_key(h, struct_bytes) == pkmd, 'vbmeta embedded key differs from the owner pkmd file')
    avb_out = subprocess.run([sys.executable, str(root / FILES['avbtool']), 'calculate_vbmeta_digest', '--image',
                              str(root / FILES['vbmeta']), '--hash_algorithm', 'sha256'], capture_output=True, text=True, check=True).stdout
    require(avb_out.strip() == boot_hash.hex(), 'avbtool calculate_vbmeta_digest differs from verifiedBootHash')
    chained = [d for d in avbtool.parse_descriptors(struct_bytes[256 + h.authentication_data_block_size + h.descriptors_offset:][:h.descriptors_size])
               if isinstance(d, avbtool.AvbChainPartitionDescriptor)]
    require(not chained, 'vbmeta has chained partitions; the digest would need their structs too')

    att = json.loads(read(root, 'attestation'))
    entries = json.loads(read(root, 'transcript'))['entries']
    head_hex, link_counts = transcript_links(entries)
    challenge = re.search(r'CHALLENGE=([0-9a-f]{64})', read(root, 'excerpt').decode()).group(1)
    head_signed, head_sig = read(root, 'head_signed'), read(root, 'head_sig')
    message = canon(HEAD_DOMAIN, att['session'], att['challenge'], bytes.fromhex(head_hex))

    def head_check(msg, sig, pub, expect_challenge):
        require(att['challenge'] == expect_challenge, 'capture challenge is not the verifier-chosen value')
        pub.verify(sig, msg, ec.ECDSA(hashes.SHA256()))

    require(att['domain'] == HEAD_DOMAIN and att['session'] == entries[0]['session'] and att['head'] == head_hex
            and read(root, 'head_txt').decode().strip() == head_hex and base64.b64decode(att['sig']) == head_sig
            and message == head_signed, 'capture head records disagree')
    head_check(message, head_sig, leaf, challenge)
    created = int(sw['creationDateTime']['v'])
    require(entries[0]['t'] <= created <= entries[-1]['t'] + 1000, 'node key was not created during this capture')

    shape = classify(certs)
    require(shape.startswith('factory'), 'chain is not factory-shaped')
    rkp_sample = x509.load_pem_x509_certificates(read(root, 'rkp_sample'))
    factory_sample = x509.load_pem_x509_certificates(read(root, 'factory_sample'))

    leaf_hash_at = ders[0].index(boot_hash) + 5
    aux_at = 256 + h.authentication_data_block_size + h.descriptors_offset + 40
    other_image = bytes.fromhex('9b87343e4a7f6befd7be702fb2c0392a91818c61c6edf9e1a4ed1c067259dbca')

    def existing_rejects(chain_bytes, extra):
        with tempfile.NamedTemporaryFile(suffix='.pem') as scratch:
            scratch.write(chain_bytes)
            scratch.flush()
            proc = subprocess.run(existing + [scratch.name] + extra, capture_output=True, text=True)
        if proc.returncode == 0:
            raise ValueError('verify.py accepted an altered input')
        return 'rejected: exit ' + str(proc.returncode)

    def pem(ds):
        return b''.join(b'-----BEGIN CERTIFICATE-----\n' + base64.encodebytes(d) + b'-----END CERTIFICATE-----\n' for d in ds)

    negative = {
        'leaf_verifiedBootHash_byte_flipped': rejects(lambda: chain_check([flip(ders[0], leaf_hash_at)] + ders[1:], google)),
        'leaf_signature_byte_flipped': rejects(lambda: chain_check([flip(ders[0], len(ders[0]) - 3)] + ders[1:], google)),
        'other_published_google_root_as_anchor': rejects(lambda: chain_check(ders, spki(roots[1].public_key()))),
        'existing_verify_py_altered_leaf': existing_rejects(pem([flip(ders[0], leaf_hash_at)] + ders[1:]), []),
        'existing_verify_py_expects_v5_image': existing_rejects(read(root, 'chain'), ['--expect-vbhash', base64.b64encode(other_image).decode()]),
        'expected_vbmeta_digest_is_v5_image': rejects(lambda: vbmeta_check(vbmeta, other_image, boot_key)),
        'vbmeta_descriptor_byte_flipped': rejects(lambda: vbmeta_check(flip(vbmeta, aux_at), boot_hash, boot_key)),
        'owner_pkmd_byte_flipped': rejects(lambda: require(hashlib.sha256(flip(pkmd, 100)).digest() == boot_key, 'SHA-256 differs from verifiedBootKey')),
        'head_message_byte_flipped': rejects(lambda: head_check(flip(message, len(message) - 1), head_sig, leaf, challenge)),
        'head_signature_byte_flipped': rejects(lambda: head_check(message, flip(head_sig, len(head_sig) - 2), leaf, challenge)),
        'head_checked_with_attestation_key_cert': rejects(lambda: head_check(message, head_sig, certs[1].public_key(), challenge)),
        'different_verifier_challenge': rejects(lambda: head_check(message, head_sig, leaf, hashlib.sha256(b'other').hexdigest())),
        'transcript_action_field_altered': rejects(lambda: transcript_links(
            [entries[0], dict(entries[1], by='someone-else')] + entries[2:])),
        'rkp_sample_classified_as_rkp': rejects(lambda: require(classify(rkp_sample).startswith('factory'), classify(rkp_sample))),
    }
    return {
        'certificate_chain': (f'pass: 4 certificates, issuer links and signatures; root key = published Google root (roots.json[0] SPKI); '
                              f'leaf and intermediates valid at {CAPTURE_START:%Y-%m-%dT%H:%MZ}; embedded root cert expired '
                              f'{certs[-1].not_valid_after_utc:%Y-%m-%d}, anchored by its published key, not its validity'),
        'existing_verify_py': 'pass: sources/verify.py (unchanged research-repo verifier) --require-strongbox --require-verified-boot --expect-package --expect-vbhash printed OK',
        'decoders_agree': 'pass: verify.py JSON and decode.py tree give the same challenge, verifiedBootHash and signer digest',
        'owner_avb_key': 'pass: SHA-256(avb_pkmd.bin) = verifiedBootKey = SHA-256(key embedded in vbmeta-v4.img)',
        'vbmeta_signature': 'pass: avbtool.verify_vbmeta_signature on the v4 vbmeta struct',
        'vbmeta_digest': (f'pass: SHA-256(vbmeta struct, {len(struct_bytes)} bytes: header + authentication + auxiliary blocks) = '
                          f'avbtool calculate_vbmeta_digest = verifiedBootHash {boot_hash.hex()}; no chained partitions'),
        'capture_head': 'pass: head.signed = canon(domain, session, challenge, head); node leaf key signs it (ECDSA P-256); challenge = verifier-chosen value',
        'transcript': dict(link_counts, final_head=head_hex),
        'key_minted_during_capture': f'pass: creationDateTime {created} lies in [{entries[0]["t"]}, {entries[-1]["t"]}] + 1 s',
        'chain_shape': {'capture': shape, 'google_rkp_sample': classify(rkp_sample), 'google_factory_sample': classify(factory_sample)},
        'negative_controls': negative,
        'not_checked': ['frame links of the transcript (PNG frames withheld; recomputed once at the original bundle build from the original directory)',
                        'Google revocation status list (not fetched)', 'on-chain allowlist state (no chain read; recorded 2026-09-03 read-back only)',
                        'partition images named by the vbmeta descriptors (not retained; only vbmeta.img is)',
                        'rebuild of the OS image or supervisor APK from source',
                        'the supervisor APK signing certificate behind signature_digests (not retained)'],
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
