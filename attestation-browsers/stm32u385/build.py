#!/usr/bin/env python3
"""Regenerate the STM32U385 page (index.html, decoded/, sources/*.html) from the files in this directory.

python3 build.py                  use the committed figure/figure.json
python3 build.py --paper DIR      re-resolve the figure number, caption and image from the manuscript in DIR
"""
import argparse
import json
from pathlib import Path
import subprocess
import sys

import cbor2

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / 'common')]
import check  # noqa: E402
import decode  # noqa: E402
import lib  # noqa: E402

FILES = check.FILES
LABEL = 'fig:attestation-schematics-mcu'
FIG = 'figures/attestation-schematics/'


def resolve_figure(paper, out):
    number, page = lib.aux_labels(paper, LABEL)[LABEL]
    (out / 'microcontrollers.svg').write_bytes((paper / FIG / 'microcontrollers.svg').read_bytes())
    return {'number': number, 'label': LABEL, 'title': 'Four microcontroller interfaces',
            'caption': lib.tex_caption((paper / FIG / 'diagrams.tex').read_text(), LABEL),
            'correspondence': ('Top-right panel, “ST · U385” (outlined). “Evidence” is the EAT below. The dashed “Endorsements · '
                               'public” path is the DUA leaf rebuilt from PACK2 and ST’s published CA certificate. The App → '
                               'Attester arrow is the reported hash: the application computes it and hands it to the signing '
                               'call, so it is not an independent measurement.'),
            'highlight': {'x': 51, 'y': 1, 'w': 47.5, 'h': 45}, 'src': 'figure/microcontrollers.svg',
            'manuscript': (f'Manuscript source: paper/{FIG}diagrams.tex, label {LABEL}; numbered from paper/{lib.AUX} '
                           f'(page {page}, SHA-256 {lib.sha256((paper / lib.AUX).read_bytes())[:16]}…)')}


def text_decoder(rel, lines, name, command):
    (HERE / rel).write_text('\n'.join(lines) + '\n')
    return lib.decoder(HERE, rel, name, command)


def cert_object(paths, rel, labels):
    texts = [check.openssl(HERE / p) for p in paths]
    (HERE / rel).write_text('\f\n'.join(texts))
    version = subprocess.run(['openssl', 'version'], capture_output=True, text=True, check=True).stdout.strip()
    kids = [{'p': f'/{i}', 'k': f'[{i}] {label}  ({Path(p).name})', 'o': '', 'c': decode.openssl_tree(t, f'/{i}')}
            for i, (p, t, label) in enumerate(zip(paths, texts, labels))]
    return {'p': '', 'o': '', 'm': 'leaf → root' if len(paths) > 1 else 'leaf only; root as in the chain above', 'c': kids}, lib.decoder(
        HERE, rel, f'openssl x509 -text -noout, one block per certificate ({version})', 'openssl x509 -in <pem> -text -noout')


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--paper', type=Path)
    args = parser.parse_args()
    (HERE / 'decoded').mkdir(exist_ok=True)
    records = lib.sources(HERE)
    fig = lib.figure(HERE, args.paper, resolve_figure)
    tree, decoders, raws = {}, {}, {}
    r = lambda label, key: lib.raw(HERE, FILES[key] if key in FILES else key, label)

    eat = check.hexfile(HERE, 'eat')
    tree['eat'] = decode.cose_tree(eat)
    decoders['eat'] = text_decoder('decoded/eat.diag.txt', decode.diag_text(tree['eat']),
                                   'CBOR diagnostic notation · repository decoder decode.py (not an ST tool)',
                                   f'decode.diag_text(decode.cose_tree(bytes.fromhex(open("{FILES["eat"]}").read())))')
    raws['eat'] = [r('EAT hex', 'eat'), r('Expected challenge (nonce_board1.hex)', 'nonce'),
                   r('proof_bundle.json from verify_eat.py', 'bundle'), r('On-chain proof fields', 'onchain')]

    tree['image'] = decode.image_tree(check.read(HERE, 'prefix'), check.read(HERE, 'nm').decode(), check.ATTEST_BIN_SHA256)
    decoders['image'] = text_decoder('decoded/image.txt', decode.diag_text(tree['image']),
                                     'Measured-range view · repository decoder decode.py (formula from main.c measure_firmware)',
                                     f'decode.image_tree(open("{FILES["prefix"]}","rb").read(), open("{FILES["nm"]}").read(), <attest.bin SHA-256>)')
    raws['image'] = [r('Measured prefix of attest.bin', 'prefix'), r('arm-none-eabi-nm lines', 'nm'),
                     r('arm-none-eabi-objdump -h', check.F + 'attest.elf.sections.txt')]

    tree['chain'], decoders['chain'] = cert_object([FILES['leaf'], FILES['root']], 'decoded/chain.openssl.txt',
                                                   ['DUA_USER_FU leaf, die …105f3a', 'ST CA 01 for STM32 User'])
    raws['chain'] = [r('dua_fu_leaf_board1.pem', 'leaf'), r('st_ca_01_root.pem', 'root')]

    tree['pack2'] = decode.pack2_tree(check.read(HERE, 'pack2'), Path(FILES['pack2']).name)
    decoders['pack2'] = text_decoder('decoded/pack2-board1.txt', decode.diag_text(tree['pack2']),
                                     'PACK2 field view · repository decoder decode.py (offsets from ST stm32u385xx.h)',
                                     f'decode.pack2_tree(open("{FILES["pack2"]}","rb").read(), "pack2_board1.bin")')
    raws['pack2'] = [r('pack2_board1.bin (512 bytes)', 'pack2'), r('reconstruct_cert.py', FILES['host'] + 'reconstruct_cert.py')]

    tree['identity'], decoders['identity'] = cert_object([FILES['id_leaf']], 'decoded/identity.openssl.txt',
                                                         ['DUA_USER_FU leaf, die …105f3e'])
    raws['identity'] = [r('dua_fu_leaf_u385.pem', 'id_leaf'), r('pack2_u385.bin', 'id_pack2'),
                        r('Package README (2026-05-27)', check.I + 'README.md'), r('verify.py', 'id_verify'),
                        r('verification_output.txt', 'id_output')]

    claims = cbor2.loads(cbor2.loads(eat).value[2])
    end = decode.image_facts(check.read(HERE, 'prefix'), check.read(HERE, 'nm').decode())['end']
    facts = {'eat_len': str(len(eat)), 'image_end': f'0x{end:08x}', 'measured_len': str(end - decode.FLASH_BASE),
             'attest_bin_sha256': check.ATTEST_BIN_SHA256, 'measurement': claims[396][0][2].hex()}
    notes = lib.annotations(HERE, records, facts)

    objects = [
        dict(id='eat', title='PSA-style EAT signed with the DUA key',
             subtitle='COSE_Sign1 · die …105f3a · captured 2026-06-04 21:27 EDT',
             intro=('Our responder firmware built this claim map, hashed its own flash into claim 396, and asked the Key Wrap Engine '
                    'to sign the result with the wrapped DUA_USER_FU key. Claim keys keep their numeric labels; the comments are the '
                    'names in stm32u3-dua/PROTOCOL.md. Select a line to see its annotation.')),
        dict(id='image', title='Retained firmware build',
             subtitle='The bytes measure_firmware() hashes · attest.bin linked 2026-06-04 21:23 EDT',
             intro=('The reported hash equals the SHA-256 of this build’s flash image. That shows which build the responder claims '
                    'to be. The device did not measure it independently.')),
        dict(id='chain', title='Device certificate and ST CA certificate',
             subtitle='ST endorsement of the die …105f3a DUA key · leaf rebuilt from PACK2',
             intro=('The leaf comes from ST’s template in stm32_cert.c filled with the PACK2 fields below; the CA certificate ships in '
                    'STM32CubeU3. The chain endorses the device key only.')),
        dict(id='pack2', title='PACK2 system-flash record',
             subtitle='Per-die DUA fields at 0x0BF9FC00 · die …105f3a · read 2026-06-04',
             intro='ST writes these fields at manufacture. The responder’s LEAF command and an SWD read both expose them; no private key is here.'),
        dict(id='identity', title='Second die: identity-only package',
             subtitle='Die …105f3e · PACK2 read over SWD 2026-05-27 · no token',
             intro=('A separate board and capture. Its leaf chains to the same ST CA certificate, but its key did not sign the EAT above. '
                    'This package has no signed report; that absence does not apply to die …105f3a.')),
    ]
    select = {'eat': '/2/396/0/2', 'image': '/sha256', 'chain': '/0/Certificate/Data/Subject Public Key Info/Public Key Algorithm/pub',
              'pack2': '/DUA_USER_FU/PUB_KEY', 'identity': '/0/Certificate/Data/Subject'}
    for o in objects:
        o.update(decoder=decoders[o['id']], raw=raws[o['id']], tree=tree[o['id']], annotations=notes[o['id']], select=select[o['id']])

    lib.render({
        'kicker': 'Attestation browser / STMicroelectronics STM32U385',
        'title': 'STM32U385 DUA-signed token · annotated decode',
        'lead': ('An STM32U385 signed this token with its ST-provisioned device key. ST’s public CA certificate authenticates that '
                 'key. The software hash inside was computed and inserted by the application that requested the signature, so a '
                 'valid signature and matching nonce do not establish which code ran.'),
        'figure': fig,
        'scope': [{'label': 'What the signature shows',
                   'text': ('Code on die …105f3a, in the security context the wrapped key was exported for, asked the Key Wrap Engine '
                            'to sign these bytes. ST’s context binding does not name a program, and nothing here measures the '
                            'application independently, records OEMiRoT or option bytes, or shows who chose the nonce.')}],
        'related': [{'label': 'STM32H573 Secure Manager', 'path': '../stm32h573/index.html',
                     'text': 'The other ST part, where Secure Manager measures the application instead of the application reporting itself.'}],
        'routes': [
            {'authority': 'manufacturer', 'label': 'ST · device-key endorsement',
             'text': 'PACK2 fields → leaf (ST template) ← ST CA 01 for STM32 User (published in STM32CubeU3). Checked offline against a pinned root.'},
            {'authority': 'application', 'label': 'Application · self-reported hash',
             'text': 'main.c hashes flash [0x08000000, img_end) and places the digest in claim 396 before signing. Any code holding the key context can report any value.'},
            {'authority': 'neutral', 'label': 'Verifier · challenge and key binding',
             'text': 'Claim 10 must equal the chosen nonce; the signature must verify under the leaf key. Neither check identifies the running code.'}],
        'objects': objects,
        'notes': [
            {'title': '1. Is a manufacturer signature required?',
             'text': 'Yes, for the device key: the leaf is signed by ST CA 01 for STM32 User. No ST signature covers the application or its hash.'},
            {'title': '2. Is enrollment or access gated?',
             'text': 'Not for DUA_USER_FU: the CA certificate is in the public STM32CubeU3 repository and the leaf fields are readable from system flash. Exporting the wrapped private key needs ST’s RSSe KW binary and STM32CubeProgrammer, both from st.com.'},
            {'title': '3. Can a verifier check it locally?',
             'text': 'Yes. check.py --crypto rebuilds both leaves from PACK2, verifies them against the pinned root, verifies the EAT, and reruns verify_eat.py offline.'},
            {'title': '4. Is a manufacturer verdict needed per operation?',
             'text': 'No ST appraisal service appears in this path.'},
            {'title': '5. Does the application delegate computation?',
             'text': ('Stm32DuaVerifier checks a P-256 signature over a caller-supplied digest and root fingerprint, then returns the '
                      'separately supplied measurement as codeId; nothing binds measurement or nonce to the signed payload. check.py '
                      'demonstrates this with a Python rendering of that function; the Solidity was not executed.')},
            {'title': '6. What expires or needs renewal?',
             'text': 'Both certificates run 2024–2054 and name no CRL or OCSP location. The wrapped key is bound to the device and its read-protection context; changing that context requires re-export.'}],
        'commands': ('cd attestation-browsers/stm32u385\n'
                     'python3 check.py            # page consistency and re-decoding (cbor2, cryptography, openssl)\n'
                     'python3 check.py --crypto   # PACK2 rebuild, chains, EAT, nonce, image hash, contract emulation, negative controls'),
        'files': [{'label': 'README: sample, checks, exclusions, gaps', 'path': 'README.md'},
                  {'label': 'Checker (check.py)', 'path': 'check.py'}, {'label': 'Repository decoder (decode.py)', 'path': 'decode.py'},
                  {'label': 'Existing EAT verifier (verify_eat.py)', 'path': FILES['host'] + 'verify_eat.py'},
                  {'label': 'board1 UID text', 'path': FILES['uid']},
                  {'label': 'Pinned sources index', 'path': 'sources.json'}],
        'meta': f"EAT hex SHA-256 {lib.sha256(check.read(HERE, 'eat'))} · measured prefix SHA-256 {facts['measurement']}",
    }, HERE)
    print(json.dumps(check.validate(HERE)[1]))


if __name__ == '__main__':
    main()
