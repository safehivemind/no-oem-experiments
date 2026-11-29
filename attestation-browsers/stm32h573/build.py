#!/usr/bin/env python3
"""Regenerate the STM32H573 page (index.html, decoded/, sources/*.html) from the files in this directory.

python3 build.py                  use the committed figure/figure.json
python3 build.py --paper DIR      re-resolve the figure number, caption and image from the manuscript in DIR

The comparisons against ST's licensed X-CUBE-SEC-M-H5 package, the plaintext NSPE measurement and ST's
IAT_Verifier runs happened at the original bundle build; their results are recorded in FACTS below,
evidence/plaintext-measurement.json and evidence/*.st-iat-verifier.txt (see README.md).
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
CORE, SMUROT = 'SecureManagerCore_H573_PROD_FWU_Large_v2.1.0.bin', 'SecureManagerSMuRoT_H573_PROD_FWU_Large_v2.0.0.bin'
FACTS = {  # recorded by the original build against the licensed package (not rerunnable here)
    'spe_ref': (f'Equal to the IMAGE_TLV_SHA256 in ST’s encrypted, ST-signed {CORE} from the X-CUBE-SEC-M-H5 v2.1.0 '
                'package (checked when the original bundle was built). In open MCUboot that TLV is the hash the boot stage '
                'verifies and copies into the boot record.'),
    'spe_signer_ref': f'Occurs once in ST’s {CORE} (offset 217120, inside its boot-record TLV); checked when the original bundle was built.',
    'bl_ref': (f'No reference located. The value does not occur in ST’s {SMUROT}, which uses a different image format; '
               'ST publishes no SMuRoT measurement list that was found.'),
    'bl_signer_ref': (f'Occurs in ST’s {SMUROT} at offsets [73343, 73462]; checked when the original bundle was built. '
                      'What those two occurrences are was not parsed.'),
    'nspe_signer_ref': ('SHA-256 of IMAGE_TLV_PUBKEY in the retained image (checked by check.py). The original build also found '
                        'that this key is byte-identical to SM_Authentication_pub.pem in ST’s X-CUBE-SEC-M-H5 v2.1.0 download, '
                        'whose private half SM_Authentication.pem ships beside it: the example’s default signing key was never replaced.'),
}


def resolve_figure(paper, out):
    number, page = lib.aux_labels(paper, LABEL)[LABEL]
    (out / 'microcontrollers.svg').write_bytes((paper / FIG / 'microcontrollers.svg').read_bytes())
    return {'number': number, 'label': LABEL, 'title': 'Four microcontroller interfaces',
            'caption': lib.tex_caption((paper / FIG / 'diagrams.tex').read_text(), LABEL),
            'correspondence': ('Bottom-left panel, “ST · H573” (outlined). “Evidence” is the token below; the blue Attester → App '
                               'arrow is the NSPE measurement of our application. The dashed “Endorsements · restricted” path is ST’s '
                               'initial-attestation CA certificate, which ST delivers under license. It is not held here: '
                               'a recovered issuer key stands in, as the recovery object explains.'),
            'highlight': {'x': 1, 'y': 46.5, 'w': 47.5, 'h': 45}, 'src': 'figure/microcontrollers.svg',
            'manuscript': (f'Manuscript source: paper/{FIG}diagrams.tex, label {LABEL}; numbered from paper/{lib.AUX} '
                           f'(page {page}, SHA-256 {lib.sha256((paper / lib.AUX).read_bytes())[:16]}…)')}


def token_object(key):
    rel = check.TOKENS[key]
    tree = decode.token_tree((HERE / rel).read_text(), Path(rel).name)
    dec = f'decoded/{key}.diag.txt'
    (HERE / dec).write_text('\n'.join(decode.diag_text(tree)) + '\n')
    return tree, lib.decoder(HERE, dec, 'CBOR diagnostic notation · repository decoder decode.py (names from ST IAT_Verifier)',
                             f'decode.diag_text(decode.token_tree(open("{rel}").read(), "{Path(rel).name}"))'), [
        lib.raw(HERE, rel, 'Raw token hex'), lib.raw(HERE, f'evidence/{key}.st-iat-verifier.txt', 'ST IAT_Verifier output')]


def certs_object():
    order = [check.FILES['leaf'], check.FILES['fig7_leaf']]
    texts = [subprocess.run(['openssl', 'x509', '-in', str(HERE / p), '-text', '-noout'], capture_output=True, text=True,
                            check=True).stdout for p in order]
    rel = 'decoded/certificates.openssl.txt'
    (HERE / rel).write_text('\f\n'.join(texts))
    labels = ['[0] this board, die 011700000000001005c2', '[1] UM3254 Rev 8 Figure 7, die 01170000000000014b28']
    kids = [{'p': f'/{i}', 'k': f'{labels[i]}  ({Path(p).name})', 'o': '', 'c': decode.openssl_tree(t, f'/{i}')}
            for i, (p, t) in enumerate(zip(order, texts))]
    version = subprocess.run(['openssl', 'version'], capture_output=True, text=True, check=True).stdout.strip()
    return {'p': '', 'o': '', 'm': 'two DUA initial-attestation leaves; no CA certificate', 'c': kids}, lib.decoder(
        HERE, rel, f'openssl x509 -text -noout, one block per certificate ({version})', 'openssl x509 -in <pem> -text -noout'), [
        *(lib.raw(HERE, p, Path(p).name) for p in order), lib.raw(HERE, check.FILES['pack1'], 'PACK1 system-flash read'),
        lib.raw(HERE, check.FILES['fig7'], 'UM3254 Figure 7 image')]


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--paper', type=Path)
    args = parser.parse_args()
    (HERE / 'decoded').mkdir(exist_ok=True)
    records = lib.sources(HERE)
    fig = lib.figure(HERE, args.paper, resolve_figure)

    trees, decoders, raws = {}, {}, {}
    trees['nonced'], decoders['nonced'], raws['nonced'] = token_object('nonced')
    trees['certs'], decoders['certs'], raws['certs'] = certs_object()
    plain = json.loads(check.read(HERE, 'measurement'))['measure']
    trees['image'] = decode.image_tree(check.image(HERE), check.IMAGE_NAME, plain, check.IMAGE_SHA256)
    (HERE / 'decoded/image.txt').write_text('\n'.join(decode.diag_text(trees['image'])) + '\n')
    decoders['image'] = lib.decoder(HERE, 'decoded/image.txt', 'MCUboot image view · repository decoder decode.py (field names from MCUboot image.h)',
                                    'decode.image_tree(decode.expand(header-and-tlvs), name, plaintext-measurement.json["measure"], sha256)')
    raws['image'] = [lib.raw(HERE, check.FILES['image'], 'Header and TLV areas (payload omitted)'),
                     lib.raw(HERE, check.FILES['measurement'], 'Build-time measurement record')]
    from cryptography.hazmat.primitives import serialization
    c = check.certs(HERE)
    trees['issuer'] = decode.issuer_tree(check.recover_fn(HERE), [('this board', c['leaf']), ('UM3254 Rev 8 Figure 7', c['fig7_leaf'])],
                                         serialization.load_pem_public_key(check.read(HERE, 'issuer')), c['user_leaf'], c['user_ca'])
    (HERE / 'decoded/issuer-recovery.txt').write_text('\n'.join(decode.diag_text(trees['issuer'])) + '\n')
    decoders['issuer'] = lib.decoder(HERE, 'decoded/issuer-recovery.txt',
                                     'Issuer-key recovery · repository computation (recover_issuer.recover from the research repository)',
                                     'decode.issuer_tree(recover_issuer.recover, leaves, pinned, user_leaf, user_ca)')
    raws['issuer'] = [lib.raw(HERE, check.FILES[k], Path(check.FILES[k]).name) for k in ('issuer', 'user_leaf', 'user_ca', 'pack2')]
    notes = lib.annotations(HERE, records, FACTS)

    objects = [
        dict(id='nonced', title='Secure Manager attestation token',
             subtitle='PSA IAT, COSE_Sign1 · 2026-08-23, product state Closed, host-supplied challenge',
             intro=('ST’s Secure Manager signed this token for our nonsecure application. Claim keys keep their numeric labels; '
                    'comments are the names ST’s IAT_Verifier prints. The NSPE entry is the application measurement. '
                    'Select a line to see its annotation.')),
        dict(id='image', title='Installed application image',
             subtitle='Reference input for the NSPE measurement · retained build output, 2026-08-23 19:43',
             intro=('The expected NSPE value was recomputed at build time from the package file SMuRoT installed and the plaintext '
                    'linker output. Only the image’s header and TLV areas are kept here; the encrypted payload and the plaintext are not.')),
        dict(id='certs', title='Device initial-attestation certificates',
             subtitle='ST DUA leaves: this board’s, and the one printed in UM3254 · no CA certificate',
             intro=('The first leaf holds the key that signed the tokens. It was rebuilt from a read of the chip’s system flash. '
                    'The second is transcribed from a figure in ST’s manual. Only their issuer signatures matter for the recovery below.')),
        dict(id='issuer', title='Recovered issuer key: trust input',
             subtitle='Stands in for ST’s license-delivered CA certificate · repository computation',
             intro=('An ECDSA signature and its message leave two possible signing keys. Two leaves from different dies share '
                    'exactly one. That key verifies our leaf. The positive control runs the same method against ST’s user CA.')),
    ]
    select = {'nonced': '/cose/2/-75006/1/2', 'image': '/sha256', 'certs': '/0/Certificate/Signature Value', 'issuer': '/intersection/0'}
    for o in objects:
        o.update(decoder=decoders[o['id']], raw=raws[o['id']], tree=trees[o['id']], annotations=notes[o['id']], select=select[o['id']])

    lib.render({
        'kicker': 'Attestation browser / STM32H573 Secure Manager',
        'title': 'STM32H573 Secure Manager token · annotated decode',
        'lead': ('ST’s closed Secure Manager signed this token on our STM32H573I-DK. It measures our application itself, so the '
                 'reported hash can be compared with the installed image. The key that endorses the device key is the gap: '
                 'ST delivers that CA certificate under license, and this page uses a recovered public key instead.'),
        'figure': fig,
        'scope': [{'label': 'Trust input: recovered issuer key, not ST’s CA certificate',
                   'text': ('The device leaf is checked against a public key recovered from two certificate signatures. The official '
                            'certificate’s name binding, validity, key usage and revocation policy are absent.')}],
        'related': [{'label': 'STM32U385 DUA token', 'path': '../stm32u385/index.html',
                     'text': 'ST’s other path: a public CA, but the application reports its own hash.'}],
        'routes': [
            {'authority': 'manufacturer', 'label': 'ST · device-key endorsement',
             'text': 'Token ← IAK in the DUA leaf ← issuer key. ST delivers that CA certificate under license; here a recovered key stands in, checked offline.'},
            {'authority': 'reconstructed', 'label': 'Verifier · application measurement',
             'text': 'SMuRoT measures the installed NSPE image. The expected value was recomputed from the retained image and plaintext build output at build time; the plaintext is not included.'},
            {'authority': 'application', 'label': 'Owner · signer, version, lifecycle policy',
             'text': 'The image signer is the package’s default key. It authorizes installation and does not identify the code. The relying party chooses which lifecycle to accept.'}],
        'objects': objects,
        'notes': [
            {'title': '1. Is a manufacturer signature required?',
             'text': 'Yes. Secure Manager signs with the ST-provisioned initial-attestation key, and only ST’s CA links that key to ST.'},
            {'title': '2. Is enrollment or access gated?',
             'text': 'Yes, for the endorsement. UM3254 says the CA certificate is delivered under license. The Secure Manager package is an ST download under SLA0048.'},
            {'title': '3. Can a verifier check it locally?',
             'text': 'Yes, with the recovered key: check.py --crypto verifies tokens, leaf and recovery offline, and compares the NSPE measurement with the image’s hash TLV and signature.'},
            {'title': '4. Is a manufacturer verdict needed per operation?',
             'text': 'No ST appraisal service appears. UM3254’s use case has the relying party’s own server authenticate the certificate and token.'},
            {'title': '5. Does the application delegate computation?',
             'text': 'The repository’s Stm32SecureManagerVerifier checks two P-256 signatures over builder-supplied digests without tying the IAK to the leaf or parsing the payload, so those values are the caller’s assertion. Read from source; not executed here.'},
            {'title': '6. What expires or needs renewal?',
             'text': 'The leaf runs 2023–2053. The CA’s validity is unknown without its certificate. Freshness needs a verifier-chosen challenge; this token has one, recorded in notes rather than a host log.'}],
        'commands': ('cd attestation-browsers/stm32h573\n'
                     'python3 check.py            # page consistency and re-decoding (cbor2, cryptography)\n'
                     'python3 check.py --crypto   # signatures, recovery, NSPE vs image, policies, negative controls'),
        'files': [{'label': 'README: sample, checks, exclusions, gaps', 'path': 'README.md'},
                  {'label': 'Checker (check.py)', 'path': 'check.py'}, {'label': 'Repository decoder (decode.py)', 'path': 'decode.py'},
                  {'label': 'Closed token, earlier app (hex)', 'path': check.TOKENS['closed']},
                  {'label': 'TZ-Closed token, earlier app (hex)', 'path': check.TOKENS['live']},
                  {'label': 'Existing verifier verify_chain.py', 'path': 'sources/verify_chain.py'},
                  {'label': 'Pinned sources index', 'path': 'sources.json'}],
        'meta': f"Nonced token hex SHA-256 {lib.sha256((HERE / check.TOKENS['nonced']).read_bytes())} · "
                f"appli_enc_sign.bin SHA-256 {check.IMAGE_SHA256} (recorded)",
    }, HERE)
    print(json.dumps(check.validate(HERE)[1]))


if __name__ == '__main__':
    main()
