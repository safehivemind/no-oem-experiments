#!/usr/bin/env python3
"""Regenerate the SiMG301 page (index.html, decoded/, sources/*.html) from the files in this directory.

python3 build.py                  use the committed figure/figure.json
python3 build.py --paper DIR      re-resolve the figure number, caption and image from the manuscript in DIR
"""
import argparse
import json
from pathlib import Path
import subprocess
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / 'common')]
import check  # noqa: E402
import decode  # noqa: E402
import lib  # noqa: E402

LABEL = 'fig:attestation-schematics-mcu'
FIG = 'figures/attestation-schematics/'


def resolve_figure(paper, out):
    number, page = lib.aux_labels(paper, LABEL)[LABEL]
    (out / 'microcontrollers.svg').write_bytes((paper / FIG / 'microcontrollers.svg').read_bytes())
    return {'number': number, 'label': LABEL, 'title': 'Four microcontroller interfaces',
            'caption': lib.tex_caption((paper / FIG / 'diagrams.tex').read_text(), LABEL),
            'correspondence': ('Top-left panel, “Silicon Labs · SiMG301” (outlined). “Evidence” is the PSA token below; the dashed '
                               '“Endorsements · public” path is the certificate chain; the blue Attester → App arrow is the ARoT '
                               'measurement. The panel assumes secure boot is enabled, which holds for this capture.'),
            'highlight': {'x': 1, 'y': 1, 'w': 47.5, 'h': 45}, 'src': 'figure/microcontrollers.svg',
            'manuscript': (f'Manuscript source: paper/{FIG}diagrams.tex, label {LABEL}; numbered from paper/{lib.AUX} '
                           f'(page {page}, SHA-256 {lib.sha256((paper / lib.AUX).read_bytes())[:16]}…)')}


def cose_object(key, name):
    tree = decode.cose_tree(check.token(HERE, key))
    rel = f'decoded/{name}.diag.txt'
    (HERE / rel).write_text('\n'.join(decode.diag_text(tree)) + '\n')
    return tree, lib.decoder(HERE, rel, 'CBOR diagnostic notation · repository decoder decode.py (not a Silicon Labs tool)',
                             f'decode.diag_text(decode.cose_tree(bytes.fromhex(open("{check.FILES[key]}").read())))')


def chain_object():
    from cryptography import x509
    certs = {p: x509.load_pem_x509_certificate((HERE / p).read_bytes()) for p in check.CHAIN}
    issuers = {c.issuer for c in certs.values()}
    order = [next(p for p, c in certs.items() if c.subject not in issuers)]  # leaf: issues nothing
    while certs[order[-1]].issuer != certs[order[-1]].subject:
        order.append(next(p for p, c in certs.items() if c.subject == certs[order[-1]].issuer))
    if order != check.CHAIN:
        raise ValueError(f'Content-resolved chain order {order} differs from checker order')
    texts = [subprocess.run(['openssl', 'x509', '-in', str(HERE / p), '-text', '-noout'], capture_output=True, text=True,
                            check=True).stdout for p in order]
    rel = 'decoded/certificate-chain.openssl.txt'
    (HERE / rel).write_text('\f\n'.join(texts))
    cn = lambda n: n.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value
    kids = [{'p': f'/{i}', 'k': f'[{i}] {cn(certs[p].subject)}  ({Path(p).name})', 'o': '', 'c': decode.openssl_tree(t, f'/{i}')}
            for i, (p, t) in enumerate(zip(order, texts))]
    version = subprocess.run(['openssl', 'version'], capture_output=True, text=True, check=True).stdout.strip()
    return {'p': '', 'o': '', 'm': 'leaf → root, ordered by issuer/subject content', 'c': kids}, lib.decoder(
        HERE, rel, f'openssl x509 -text -noout, one block per certificate ({version})', 'openssl x509 -in <pem> -text -noout'), [
        lib.raw(HERE, p, Path(p).name) for p in order]


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--paper', type=Path)
    args = parser.parse_args()
    session = decode.session_tokens(check.read(HERE, 'session').decode())
    if session[0] != check.token(HERE, 'iat') or session[2] != check.token(HERE, 'config'):
        raise ValueError('Tokens differ from the raw tokens in the serial log')
    (HERE / 'decoded').mkdir(exist_ok=True)
    records = lib.sources(HERE)
    fig = lib.figure(HERE, args.paper, resolve_figure)

    trees, decoders = {}, {}
    for key, name in (('iat', 'psa-iat'), ('config', 'config-token')):
        trees[key], decoders[key] = cose_object(key, name)
    trees['chain'], decoders['chain'], chain_raw = chain_object()
    trees['image'] = decode.image_tree(check.read(HERE, 'image'), Path(check.FILES['image']).name)
    (HERE / 'decoded/image.txt').write_text('\n'.join(decode.diag_text(trees['image'])) + '\n')
    decoders['image'] = lib.decoder(HERE, 'decoded/image.txt',
                                    'Signed S-record view · repository decoder decode.py (ApplicationProperties_t per SDK header)',
                                    f'decode.image_tree(open("{check.FILES["image"]}","rb").read(), ...)')
    raws = {'iat': [lib.raw(HERE, check.FILES['iat'], 'Raw token hex'), lib.raw(HERE, check.FILES['session'], 'SDK example printout (serial log)')],
            'config': [lib.raw(HERE, check.FILES['config'], 'Raw token hex (extracted from log)'),
                       lib.raw(HERE, check.FILES['session'], 'SDK example printout (serial log)')],
            'image': [lib.raw(HERE, check.FILES['image'], 'Signed image (.s37)'), lib.raw(HERE, check.FILES['owner'], 'Owner public key')],
            'chain': chain_raw}

    import cbor2
    cfg = cbor2.loads(cbor2.loads(session[2]).value[2])
    st, fl = decode.se_status(cfg[-76000]), decode.otp_flags(cfg[-76001])
    facts = {
        'se_status': (f"Words {' '.join(st['words'])}. Read with the SDK layout: boot status 0x{st['boot_status']:02x}; SE firmware "
                      f"0x{st['se_fw_version']:06x}; application version {st['host_fw_version']}; secure boot enabled = "
                      f"{st['secure_boot_enabled']}; debug word 0x{st['debug_word']:x}: debug port lock applied = "
                      f"{st['debug_port_lock_applied']}, device erase enabled = {st['device_erase_enabled']}, secure debug "
                      f"enabled = {st['secure_debug_enabled']}. The device was still debug-unlocked and erasable."),
        'otp_flags': (f"mcu_settings_flags {fl['mcu_settings_flags']}: SECURE_BOOT_ENABLE = {fl['SECURE_BOOT_ENABLE']}, "
                      f"VERIFY_CERTIFICATE = {fl['SECURE_BOOT_VERIFY_CERTIFICATE']}, ANTI_ROLLBACK = {fl['SECURE_BOOT_ANTI_ROLLBACK']}. "
                      "The remaining 20 bytes hold tamper levels and filter settings.")}
    notes = lib.annotations(HERE, records, facts)

    objects = [
        dict(id='iat', title='PSA initial attestation token',
             subtitle='COSE_Sign1 · captured 2026-06-12 after secure-boot provisioning',
             intro=('The Secure Engine signed this token after the owner enabled secure boot and flashed a signed application. '
                    'Claim keys keep their numeric labels; the comments are the names printed by Silicon Labs’ SDK example. '
                    'Select a line to see its annotation.')),
        dict(id='image', title='Signed application image',
             subtitle='Reference input for the ARoT comparison · the owner’s signed S-record',
             intro=('The expected ARoT value is computed from these bytes. The owner’s appended signature authorizes boot but is '
                    'outside the measured range.')),
        dict(id='config', title='Security configuration token',
             subtitle='SILABS_1 profile · same serial session, one boot later',
             intro=('A second token type from the same Secure Engine. It reports the owner’s OTP boot key, the secure-boot flags, '
                    'and the debug state. It was extracted from the serial log.')),
        dict(id='chain', title='Device certificate chain',
             subtitle='Silicon Labs endorsement of the SE key · order resolved from issuer and subject',
             intro=('Device and Batch certificates were read from the chip; Factory and Device Root are Silicon Labs’ public '
                    'certificates. The chain endorses the device key only.')),
    ]
    select = {'iat': '/2/-75006/1/2', 'image': '/sha256', 'config': '/2/-76002', 'chain': '/3/Certificate/Data/Subject'}
    for o in objects:
        o.update(decoder=decoders[o['id']], raw=raws[o['id']], tree=trees[o['id']], annotations=notes[o['id']], select=select[o['id']])

    lib.render({
        'kicker': 'Attestation browser / Silicon Labs SiMG301',
        'title': 'SiMG301 attestation token · annotated decode',
        'lead': ('A Silicon Labs Secure Engine signed this token on our development board. Three authorities meet in it: '
                 'Silicon Labs endorses the device key, the owner’s key authorizes what may boot, and the verifier compares '
                 'the reported application hash with the image it expects.'),
        'figure': fig,
        'scope': [{'label': 'Development state, visible in signed claims',
                   'text': ('Lifecycle 0x4001 (debug band); the configuration token shows the debug port unlocked and device erase '
                            'enabled. Secure boot is on. The nonces were generated on the device, so freshness is not shown.')}],
        'related': [{'label': 'SiMG301 finality receipt', 'path': '../silabs-finality/index.html',
                     'text': 'A later run on the same chip that binds a light-client receipt into the token nonce.'}],
        'routes': [
            {'authority': 'manufacturer', 'label': 'Silicon Labs · device-key endorsement',
             'text': 'SE leaf ← Batch (both on chip) ← Factory ← Device Root CA (public). Checked offline against a pinned root; no Silicon Labs service is contacted.'},
            {'authority': 'application', 'label': 'Owner · boot-signing key',
             'text': 'The owner wrote a P-256 public key into OTP and enabled secure boot, both irreversibly. The key decides what may boot; the configuration token reports it.'},
            {'authority': 'reconstructed', 'label': 'Verifier · code-hash comparison',
             'text': 'ARoT = SHA-256 of the signed image up to its signature. Compared here with the retained image; any operator’s key could sign the same code.'}],
        'objects': objects,
        'notes': [
            {'title': '1. Is a manufacturer signature required?',
             'text': 'Yes. The token is signed by the SE device key, which only the Silicon Labs chain endorses. That chain says nothing about the application.'},
            {'title': '2. Is enrollment or access gated?',
             'text': 'Not in this path. Device and Batch certificates come from the chip; Factory and Root certificates are public. The chip and kit are catalog parts.'},
            {'title': '3. Can a verifier check it locally?',
             'text': 'Yes. check.py --crypto verifies the chain, tokens, ARoT, owner key and OTP flags offline with pinned inputs.'},
            {'title': '4. Is a manufacturer verdict needed per operation?',
             'text': 'No Silicon Labs appraisal service appears in this path.'},
            {'title': '5. Does the application delegate computation?',
             'text': 'The on-chain SilabsVerifier repeats the chain and token checks; SilabsAdmissionV1 adds an exact ARoT, a 32-byte context nonce and a SECURED lifecycle. Neither ran for this page; this token would fail admission on lifecycle and nonce.'},
            {'title': '6. What expires or needs renewal?',
             'text': 'Certificates run to 2118 (root, Factory, Batch) and 2125 (device). Revocation needs Silicon Labs’ CRL, not fetched. Freshness needs a verifier-chosen nonce, absent here.'}],
        'commands': ('cd attestation-browsers/silabs-simg301\n'
                     'python3 check.py            # page consistency and re-decoding (cbor2, cryptography)\n'
                     'python3 check.py --crypto   # chain, signatures, ARoT, owner key, negative controls'),
        'files': [{'label': 'README: sample, checks, exclusions, gaps', 'path': 'README.md'},
                  {'label': 'Checker (check.py)', 'path': 'check.py'}, {'label': 'Repository decoder (decode.py)', 'path': 'decode.py'},
                  {'label': 'Unchanged research-repo verifier (verify_token.py)', 'path': 'evidence/verify_token.py'},
                  {'label': 'Pre-provisioning PSA token (secure boot off, hex)', 'path': check.FILES['preburn']},
                  {'label': 'Pinned sources index', 'path': 'sources.json'}],
        'meta': f"PSA token hex SHA-256 {lib.sha256(check.read(HERE, 'iat'))} · signed image SHA-256 {lib.sha256(check.read(HERE, 'image'))}",
    }, HERE)
    print(json.dumps(check.validate(HERE)[1]))


if __name__ == '__main__':
    main()
